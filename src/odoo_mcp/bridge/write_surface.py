"""The write bridge's tool surface: three write tools, identity per request.

* ``WRITE_BRIDGE_TOOLS`` is a hard-coded constant: ``preview_write``,
  ``validate_write`` and ``execute_approved_write``. After every tool
  registers, anything else is removed and the result is asserted to equal the
  set. ``chatter_post`` and ``execute_method`` are asserted absent by name.
* ``BridgeWriteOdooClient`` can call the read methods plus ``create`` and
  ``write``. ``unlink`` and every other method are refused before any network
  call, whatever write_acl says.
* ``wrap_write_tool`` adds, around the shared write path: the signed-in user,
  the per-user throttle, the staging content check before validate and
  execute, the binding of an approval to the user who validated it, and the
  audit line.
* Service mode adds a fourth, read-only tool, ``health_check``, re-checks the
  pinned Odoo URL and database on the client before every call, spends an
  approval's owner binding on its execute, and writes the caller's connector id
  and the record ids into the audit line.
"""

from __future__ import annotations

import functools
import inspect
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from ..audit import display_instance, display_text
from ..odoo_client import OdooClient
from ..server_core import READ_ONLY_TOOL, mcp
from ..tools_write import request_secrets, safe_error_text
from .client import BRIDGE_RPC_METHODS, BridgeMethodRefused
from .runtime import BridgeAuditError, BridgeIdentityError, BridgeRuntime, current_user
from .surface import SurfaceError, _registry, strip_non_tool_surface

#: The only tools the write bridge exposes.
WRITE_BRIDGE_TOOLS = frozenset({"preview_write", "validate_write", "execute_approved_write"})
#: Service mode adds one read-only tool.
SERVICE_HEALTH_TOOL = "health_check"
SERVICE_BRIDGE_TOOLS = frozenset(WRITE_BRIDGE_TOOLS | {SERVICE_HEALTH_TOOL})
#: Record ids written into one audit line, at most.
MAX_AUDIT_IDS = 100
#: Named here so a future refactor cannot drop the check by accident.
WRITE_BRIDGE_FORBIDDEN = frozenset({"chatter_post", "execute_method", "generate_json2_payload"})
#: RPC methods the write bridge's Odoo client may call. No unlink, ever.
WRITE_BRIDGE_RPC_METHODS = frozenset(BRIDGE_RPC_METHODS | {"create", "write"})
#: Tools that reach Odoo, so the instance is confirmed by content first.
CONTENT_CHECKED_TOOLS = frozenset({"validate_write", "execute_approved_write"})

NEUTRALIZED_PARAM = "database.is_neutralized"
#: Owner of an approval two users validated: matches no uid.
_NOBODY = -1


class BridgeWriteOdooClient(OdooClient):
    """OdooClient limited to read methods plus create and write."""

    @staticmethod
    def _guard(method: str) -> None:
        if method not in WRITE_BRIDGE_RPC_METHODS:
            raise BridgeMethodRefused(
                f"RPC method {method!r} is refused: the write bridge calls only "
                "read methods, create and write"
            )

    def _execute(self, model: str, method: str, *args: Any, **kwargs: Any) -> Any:
        self._guard(method)
        return super()._execute(model, method, *args, **kwargs)

    def _execute_once(
        self,
        model: str,
        method: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> Any:
        self._guard(method)
        return super()._execute_once(model, method, args, kwargs)

    def _json2_call(self, model: str, method: str, payload: dict[str, Any]) -> Any:
        self._guard(method)
        return super()._json2_call(model, method, payload)


def build_user_write_client(
    *,
    url: str,
    db: str,
    login: str,
    key: str,
    timeout: int = 30,
    verify_ssl: bool = True,
) -> BridgeWriteOdooClient:
    return BridgeWriteOdooClient(
        url=url,
        db=db,
        username=login,
        password="",
        timeout=timeout,
        verify_ssl=verify_ssl,
        transport="json2",
        api_key=key,
    )


def read_neutralized(client: Any) -> bool | None:
    """``True`` or ``False`` as the database answers, ``None`` when unreadable or ambiguous."""
    try:
        rows = client.execute_method(
            "ir.config_parameter",
            "search_read",
            domain=[["key", "=", NEUTRALIZED_PARAM]],
            fields=["value"],
        )
    except Exception:  # noqa: BLE001 - unreadable proves nothing
        return None
    values = [
        str(row.get("value") or "").strip().lower()
        for row in rows or []
        if isinstance(row, dict)
    ]
    if len(values) > 1:
        return None
    return len(values) == 1 and values[0] in {"true", "1"}


def staging_content_refusal(client: Any) -> str | None:
    """Confirm by content that ``client`` reaches a neutralized (staging) database.

    Reads ``ir.config_parameter`` ``database.is_neutralized`` as the signed-in
    user. Production is never neutralized; staging is, after every reclone. An
    unreadable or missing setting refuses: it proves nothing either way.
    """
    try:
        rows = client.execute_method(
            "ir.config_parameter",
            "search_read",
            domain=[["key", "=", NEUTRALIZED_PARAM]],
            fields=["value"],
        )
    except Exception as exc:  # noqa: BLE001 - fail closed, never leak detail
        return (
            f"the instance could not be confirmed as staging ({NEUTRALIZED_PARAM} "
            f"unreadable: {type(exc).__name__}); refusing to write"
        )
    values = [
        str(row.get("value") or "").strip().lower()
        for row in rows or []
        if isinstance(row, dict)
    ]
    if len(values) == 1 and values[0] in {"true", "1"}:
        return None
    return (
        f"the Odoo database does not read as neutralized ({NEUTRALIZED_PARAM}); "
        "the write bridge writes to staging only, so it refuses"
    )


@dataclass
class WriteBridgeRuntime(BridgeRuntime):
    """Bridge runtime plus the approval-to-user binding."""

    _owners: OrderedDict[str, tuple[int, float]] = field(default_factory=OrderedDict)
    _owners_lock: threading.Lock = field(default_factory=threading.Lock)
    approval_ttl_seconds: float = 600.0
    max_bound_approvals: int = 1000
    #: Service mode: the pinned Odoo URL (normalized) and database. ``None`` in per-user mode.
    pinned_url: str | None = None
    pinned_db: str | None = None
    #: Service mode: what ``health_check`` reports about the write scope.
    write_models: tuple[str, ...] = ()

    @property
    def service(self) -> bool:
        return self.pinned_url is not None

    def pin_refusal(self, client: Any) -> str | None:
        """Service mode: refuse unless ``client`` targets the pinned URL and database."""
        if not self.service:
            return None
        from .write_config import BridgeConfigError, normalize_odoo_url

        try:
            url = normalize_odoo_url(str(getattr(client, "url", "") or ""))
        except BridgeConfigError:
            url = ""
        db = str(getattr(client, "db", "") or "")
        if url != self.pinned_url or db != self.pinned_db:
            return (
                "the Odoo client does not target the pinned host and database; "
                "the write bridge refuses"
            )
        return None

    def bind_approval(self, token: str, uid: int) -> None:
        now = time.time()
        with self._owners_lock:
            for stale in [t for t, (_, exp) in self._owners.items() if exp <= now]:
                self._owners.pop(stale, None)
            held = self._owners.get(token)
            if held is not None and held[0] != uid:
                # Two users validated the identical payload: the token is the
                # same, so neither may execute it on the other's validation.
                uid = _NOBODY
            self._owners[token] = (uid, now + self.approval_ttl_seconds)
            self._owners.move_to_end(token)
            while len(self._owners) > self.max_bound_approvals:
                self._owners.popitem(last=False)

    def release_approval(self, token: str) -> None:
        """Forget who validated ``token``: it is spent."""
        with self._owners_lock:
            self._owners.pop(token, None)

    def approval_owner(self, token: str) -> int | None:
        with self._owners_lock:
            hit = self._owners.get(token)
        if hit is None or hit[1] <= time.time():
            return None
        return hit[0]


# --------------------------------------------------------------------------
# Surface
# --------------------------------------------------------------------------


def restrict_write_surface(server: Any = mcp) -> list[str]:
    """Remove everything but the three write tools, then assert the surface."""
    return _restrict(server, WRITE_BRIDGE_TOOLS)


def _restrict(server: Any, allowed: frozenset[str]) -> list[str]:
    registry = _registry(server)
    for name in list(registry):
        if name not in allowed:
            del registry[name]
    final = set(registry)
    leaked = sorted(final & WRITE_BRIDGE_FORBIDDEN)
    if leaked:
        raise SurfaceError(f"forbidden tools present on the write bridge: {leaked}")
    if final != set(allowed):
        raise SurfaceError(
            "write bridge tool set differs from its allowlist "
            f"(missing {sorted(allowed - final)}, extra "
            f"{sorted(final - allowed)}); unset ODOO_MCP_TOOLS_INCLUDE/EXCLUDE "
            "and plugins"
        )
    return sorted(final)


# --------------------------------------------------------------------------
# Per-call controls
# --------------------------------------------------------------------------


def _error(tool: str, message: str) -> dict[str, Any]:
    return {"success": False, "tool": tool, "error": message}


def _approval_of(kwargs: dict[str, Any]) -> dict[str, Any]:
    approval = kwargs.get("approval")
    return approval if isinstance(approval, dict) else {}


def _shape(name: str, kwargs: dict[str, Any]) -> tuple[str | None, list[str], int | None]:
    """Model, value field names (never values) and record count, for the audit."""
    source = _approval_of(kwargs) if name == "execute_approved_write" else kwargs
    model = source.get("model")
    names: set[str] = set()
    values = source.get("values")
    values_list = source.get("values_list")
    entries = [values] if isinstance(values, dict) else []
    if isinstance(values_list, list):
        entries += [entry for entry in values_list if isinstance(entry, dict)]
    for entry in entries:
        for key, value in entry.items():
            names.add(str(key)[:80])
            # Fields set inside line commands, as ``line_field.sub_field``.
            for item in value if isinstance(value, list) else []:
                if isinstance(item, list) and len(item) == 3 and isinstance(item[2], dict):
                    names.update(f"{key}.{sub}"[:80] for sub in item[2])
    record_ids = source.get("record_ids")
    if isinstance(record_ids, list) and record_ids:
        count: int | None = len(record_ids)
    elif isinstance(values_list, list):
        count = len(values_list)
    elif isinstance(values, dict):
        count = 1
    else:
        count = None
    return (model if isinstance(model, str) else None), sorted(names)[:50], count


def _before(name: str, runtime: WriteBridgeRuntime, kwargs: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    """Checks that run before the shared write path. Returns (outcome, refusal)."""
    user = current_user()
    assert runtime.limiter is not None
    if runtime.limiter.record(runtime.config.instance, f"uid:{user.uid}")["over_budget"]:
        return "rate_limited", _error(
            name, f"Rate limit exceeded: {runtime.config.calls_per_minute} calls per minute."
        )
    if runtime.service:
        refusal = runtime.pin_refusal(runtime.client_for(user))
        if refusal is not None:
            return "refused:instance", _error(name, refusal)
    if name == "execute_approved_write":
        token = str(_approval_of(kwargs).get("token") or "")
        owner = runtime.approval_owner(token) if token else None
        if token and owner is None:
            # Never validated, expired, or spent by an answered card.
            return "refused:owner", _error(name, _NOT_VALIDATED_TEXT)
        if not token or owner != user.uid:
            return "refused:owner", _error(name, _NOT_SIGNED_IN_VALIDATOR_TEXT)
    if name in CONTENT_CHECKED_TOOLS:
        refusal = staging_content_refusal(runtime.client_for(user))
        if refusal is not None:
            return "refused:instance", _error(name, refusal)
    return "ok", None


_NOT_VALIDATED_TEXT = (
    "approval token has not been validated in this server session "
    "or has expired; call validate_write first"
)
_NOT_SIGNED_IN_VALIDATOR_TEXT = (
    "this approval was not validated by the signed-in user on this bridge "
    "(or it expired); call validate_write first"
)


def _relabel(result: Any) -> None:
    """Show the instance as the bridge names it, in a tool answer.

    Display only. The approval object is left alone: its ``instance`` is part of
    the canonical payload the token covers, so the client must get it back
    unchanged.
    """
    if not isinstance(result, dict):
        return
    if "instance" in result and isinstance(result["instance"], str):
        result["instance"] = display_instance(result["instance"])
    if isinstance(result.get("error"), str):
        result["error"] = display_text(result["error"])


def confirmation_hooks(
    runtime: WriteBridgeRuntime,
) -> tuple[
    Callable[[Any, dict[str, Any]], str | None],
    Callable[[], tuple[str, ...]],
    Callable[[str], None],
]:
    """The bridge's own checks, for the pre-asking pass of a confirmation.

    The SDK resolves the confirmation question before it calls the wrapped tool,
    so ``_before`` has not run when a person would be asked. These hooks repeat
    its checks that need no person (the approval belongs to the signed-in user;
    the database reads as staging) so a refusal comes before the question. The
    rate limit is left out: it counts calls, and ``_before`` counts this one.
    ``_before`` still runs afterwards; this is a second check, not a move.
    Returns ``(check, secrets, release)``; ``release`` drops the owner binding
    of a spent approval.
    """

    def check(_ctx: Any, approval: dict[str, Any]) -> str | None:
        user = current_user()
        token = str(approval.get("token") or "")
        if token and runtime.approval_owner(token) is None:
            # Never validated, expired, or already spent by an answered card:
            # the same text the shared gate gives, with no Odoo read needed.
            return _NOT_VALIDATED_TEXT
        if not token or runtime.approval_owner(token) != user.uid:
            return _NOT_SIGNED_IN_VALIDATOR_TEXT
        return staging_content_refusal(runtime.client_for(user))

    def secrets() -> tuple[str, ...]:
        try:
            user = current_user()
        except BridgeIdentityError:
            return ()
        return (user.odoo_key, user.token)

    return check, secrets, runtime.release_approval


def _after(
    name: str, runtime: WriteBridgeRuntime, result: Any, kwargs: dict[str, Any] | None = None
) -> str:
    """Bind a stored approval to its validator; classify the outcome.

    Service mode has no confirmation card to spend an approval, so its execute
    spends it here: one execute per validate, whatever the result.
    """
    if runtime.service and name == "execute_approved_write":
        token = str(_approval_of(kwargs or {}).get("token") or "")
        if token:
            runtime.release_approval(token)
    if not isinstance(result, dict):
        return "ok"
    _relabel(result)
    if name == "validate_write":
        status = result.get("approval_status")
        approval = result.get("approval")
        if (
            isinstance(status, dict)
            and status.get("stored") is True
            and isinstance(approval, dict)
            and approval.get("token")
        ):
            runtime.bind_approval(str(approval["token"]), current_user().uid)
    return "error" if result.get("success") is False else "ok"


def _caller() -> str | None:
    try:
        return current_user().client_id
    except BridgeIdentityError:
        return None


def _ids(value: Any) -> list[int]:
    if isinstance(value, bool):
        return []
    if isinstance(value, int):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, int) and not isinstance(v, bool)]
    return []


def _service_audit_extra(name: str, kwargs: dict[str, Any], result: Any) -> dict[str, Any]:
    """Who called (the connector's OAuth client id) and which records, for read-back.

    The created ids of a create come from the execute result; the others from
    the payload. Never values.
    """
    source = _approval_of(kwargs) if name == "execute_approved_write" else kwargs
    ids = _ids(source.get("record_ids"))
    if (
        name == "execute_approved_write"
        and isinstance(result, dict)
        and result.get("success") is True
        and str(result.get("operation") or "") == "create"
    ):
        ids = _ids(result.get("result"))
    operation = source.get("operation")
    return {
        "client_id": _caller(),
        "operation": operation if isinstance(operation, str) else None,
        "record_ids": ids[:MAX_AUDIT_IDS],
    }


def wrap_write_tool(tool: Any, runtime: WriteBridgeRuntime) -> None:
    """Wrap ``tool.fn`` (idempotently) with the write bridge's per-call controls.

    The SDK runs a tool's ``Resolve`` dependencies (the confirmation prompt)
    before calling ``tool.fn``, so this wrapper runs after the human answered
    and before the write reaches Odoo.
    """
    original = getattr(tool.fn, "_bridge_original", tool.fn)
    name = tool.name

    def audit(
        started: float,
        uid: int | None,
        login: str | None,
        kwargs: dict[str, Any],
        outcome: str,
        result: Any = None,
    ) -> None:
        model, fields, records = _shape(name, kwargs)
        extra = _service_audit_extra(name, kwargs, result) if runtime.service else None
        runtime.audit.record(
            uid=uid,
            login=login,
            tool=name,
            model=model,
            fields=fields,
            records=records,
            duration_ms=int((time.perf_counter() - started) * 1000),
            outcome=outcome,
            extra=extra,
        )

    def intent_refusal(started: float, uid: int | None, login: str | None, kwargs: dict[str, Any]) -> Any:
        """Service mode: the audit line goes down BEFORE the write reaches Odoo.

        The log is the only record of what a cloud caller wrote. If the line
        cannot be written, the write is not sent.
        """
        if not (runtime.service and name == "execute_approved_write"):
            return None
        try:
            audit(started, uid, login, kwargs, "intent")
        except BridgeAuditError:
            return _error(
                name, "the bridge cannot write its audit log, so the write was not sent to Odoo"
            )
        return None

    def identity() -> tuple[int | None, str | None]:
        try:
            user = current_user()
        except BridgeIdentityError:
            return None, None
        return user.uid, user.login

    def secrets_in_hand() -> tuple[str, ...]:
        """The caller's API key and bearer token: never to be repeated in error text."""
        try:
            user = current_user()
        except BridgeIdentityError:
            return ()
        return (user.odoo_key, user.token)

    def sanitized(exc: BaseException) -> ToolError:
        """An unexpected exception, re-raised with its text scrubbed and bounded.

        The SDK turns a raised exception into the error text the client sees, so
        the original message (which may repeat a secret) never leaves as is.
        """
        with request_secrets(*secrets_in_hand()):
            return ToolError(safe_error_text(exc))

    if inspect.iscoroutinefunction(original):

        @functools.wraps(original)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            started = time.perf_counter()
            uid, login = identity()
            try:
                with request_secrets(*secrets_in_hand()):
                    outcome, refusal = _before(name, runtime, kwargs)
                    if refusal is None:
                        refusal = intent_refusal(started, uid, login, kwargs)
                        if refusal is not None:
                            return refusal
                    if refusal is not None:
                        result: Any = refusal
                    else:
                        result = await original(*args, **kwargs)
                        outcome = _after(name, runtime, result, kwargs)
            except BridgeIdentityError as exc:
                outcome, result = "unauthenticated", _error(name, str(exc))
            except Exception as exc:  # noqa: BLE001 - re-raised, text scrubbed
                audit(started, uid, login, kwargs, f"exception:{type(exc).__name__}")
                raise sanitized(exc) from None
            audit(started, uid, login, kwargs, outcome, result)
            return result

        async_wrapper._bridge_original = original  # type: ignore[attr-defined]
        tool.fn = async_wrapper
        return

    @functools.wraps(original)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        started = time.perf_counter()
        uid, login = identity()
        try:
            with request_secrets(*secrets_in_hand()):
                outcome, refusal = _before(name, runtime, kwargs)
                if refusal is None:
                    refusal = intent_refusal(started, uid, login, kwargs)
                    if refusal is not None:
                        return refusal
                if refusal is not None:
                    result: Any = refusal
                else:
                    result = original(*args, **kwargs)
                    outcome = _after(name, runtime, result, kwargs)
        except BridgeIdentityError as exc:
            outcome, result = "unauthenticated", _error(name, str(exc))
        except Exception as exc:  # noqa: BLE001 - re-raised, text scrubbed
            audit(started, uid, login, kwargs, f"exception:{type(exc).__name__}")
            raise sanitized(exc) from None
        audit(started, uid, login, kwargs, outcome, result)
        return result

    wrapper._bridge_original = original  # type: ignore[attr-defined]
    tool.fn = wrapper


def service_health(runtime: WriteBridgeRuntime) -> dict[str, Any]:
    """What a caller needs to trust the service-mode bridge before writing.

    Reads ``database.is_neutralized`` as the bridge's own Odoo user and checks
    the client's pinned URL and database. ``writes`` is ``on`` only when both
    hold and the write gates are on; nothing here writes.
    """
    from ..write_policy import writes_enabled

    user = current_user()
    client = runtime.client_for(user)
    pinned = runtime.pin_refusal(client) is None
    neutralized = read_neutralized(client) if pinned else None
    on = bool(pinned and neutralized is True and writes_enabled())
    return {
        "success": True,
        "tool": SERVICE_HEALTH_TOOL,
        "instance": runtime.config.instance,
        "mode": "service",
        "writes": "on" if on else "off",
        "confirmation": "none",
        "is_neutralized": neutralized,
        "pinned_host_and_db": pinned,
        "odoo_url": runtime.pinned_url,
        "odoo_db": runtime.pinned_db,
        "signed_in_as": user.login,
        "write_acl_models": list(runtime.write_models),
    }


def _register_service_health(runtime: WriteBridgeRuntime) -> None:
    registry = _registry(mcp)
    registry.pop(SERVICE_HEALTH_TOOL, None)  # the stdio server's own health_check

    def health_check() -> dict[str, Any]:
        """Report the write bridge's instance, mode, write switch and staging check."""
        return service_health(runtime)

    mcp.add_tool(
        health_check,
        name=SERVICE_HEALTH_TOOL,
        description=(
            "Report this write bridge's instance, mode, whether writes are on, and "
            "whether the database reads as neutralized (staging). Writes nothing."
        ),
        annotations=READ_ONLY_TOOL,
        structured_output=True,
    )


def apply_write_surface(runtime: WriteBridgeRuntime) -> list[str]:
    """Build the final write surface for ``runtime``; returns tool names."""
    if runtime.service:
        _register_service_health(runtime)
        names = _restrict(mcp, SERVICE_BRIDGE_TOOLS)
    else:
        names = restrict_write_surface(mcp)
    strip_non_tool_surface()
    for tool in _registry(mcp).values():
        wrap_write_tool(tool, runtime)
    return names


__all__ = [
    "CONTENT_CHECKED_TOOLS",
    "SERVICE_BRIDGE_TOOLS",
    "SERVICE_HEALTH_TOOL",
    "WRITE_BRIDGE_FORBIDDEN",
    "WRITE_BRIDGE_RPC_METHODS",
    "WRITE_BRIDGE_TOOLS",
    "BridgeWriteOdooClient",
    "WriteBridgeRuntime",
    "apply_write_surface",
    "build_user_write_client",
    "confirmation_hooks",
    "read_neutralized",
    "restrict_write_surface",
    "service_health",
    "staging_content_refusal",
    "wrap_write_tool",
]
