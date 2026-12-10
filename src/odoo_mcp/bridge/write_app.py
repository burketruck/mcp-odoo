"""Assemble the write bridge: its own surface, gates, OAuth server and HTTP app.

A second process beside the read-only bridge, never a mode of it: its own
entrypoint (``odoo-mcp-write-bridge``), port, public hostname, seal key, state
directory and audit logs. The read bridge's code path (``app.build_bridge``,
``surface.apply_bridge_surface`` and its 13-tool assert) is not called here and
is not changed by this module.

What it reuses from the read bridge: environment parsing, the OAuth sign-in
(each person's own Odoo login and API key), per-request identity, the audit
line, the per-user throttle and the field-ACL requirement.

What it adds: exactly three tools, the write gates forced on, a write_acl that
must exist and may not allow unlink, the bare-elicitation confirmation posture,
a staging content check before every validate and execute, approvals bound to
the user who validated them, and tokens that live hours.

Service mode (see ``write_config``) changes four things: Odoo calls run as the
bridge's own user, with a key read once from a systemd credential file; the
sign-in must present exactly that login and key (compared before anything is
sent to Odoo); there is no confirmation card; and the database must read as
neutralized at startup, or the process does not start.
"""

from __future__ import annotations

import contextvars
import hmac
import os
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from mcp.server.auth.provider import ProviderTokenVerifier, TokenError
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from ..audit import AUDIT_LOG_ENV
from ..server_core import ELICIT_WRITES_ENV, WRITE_APPROVAL_TTL_SECONDS, mcp
from ..tool_helpers import truthy_env
from ..tools_write import configure_write_bridge_confirmation
from ..write_acl import (
    REQUIRE_WRITE_ACL_ENV,
    current_write_acl,
    report_write_acl,
    write_acl_posture,
)
from ..write_policy import writes_enabled
from .app import default_verifier, ensure_field_policy, transport_security
from .client import BridgeAuthError
from .config import LOCAL_HOSTS, BridgeConfigError
from .netutil import TrustedProxies
from .oauth_routes import IpThrottleMiddleware, build_oauth_routes
from .provider import (
    DEFAULT_SCOPE,
    BridgeOAuthProvider,
    BridgeRefreshToken,
    Verifier,
    _new_jti,
    _secure,
)
from .runtime import AuditLog, ensure_state_dir
from .seal import load_seal_key, seal
from .surface import bridge_lifespan, install_seams
from .write_config import WriteBridgeConfig, normalize_odoo_url
from .write_surface import (
    WriteBridgeRuntime,
    apply_write_surface,
    build_user_write_client,
    confirmation_hooks,
    read_neutralized,
    staging_content_refusal,
)

#: Suffix on the token's instance claim. A write-bridge token names
#: "staging-write"; the read bridge accepts only "staging" (and the reverse),
#: a second lock beside the separate seal keys.
TOKEN_INSTANCE_SUFFIX = "-write"


#: Sign-in text the read bridge's form shows, and what the write bridge shows
#: instead. Each must be found, so a change to the shared form cannot leave the
#: write bridge describing itself as read-only.
SIGNIN_TEXT_REPLACEMENTS = (
    (
        "is asking for read-only access to Odoo as you.",
        (
            "is asking to <strong>change records</strong> in Odoo as you. "
            "Every change is shown to you for approval before it is made."
        ),
    ),
    (
        "expires in one hour.",
        (
            "expires in 30 minutes. This sign-in ends after a fixed number of hours, "
            "however often it is renewed."
        ),
    ),
)

#: Fixed refusal text for a database that does not read as staging. Never built
#: from the key, the database's answer or an exception.
STAGING_REFUSAL_TEXT = (
    "The Odoo database does not read as staging, so the write bridge refuses "
    "to sign you in."
)
REFRESH_REFUSAL_TEXT = (
    "the Odoo database does not read as staging; the write bridge issues no "
    "new tokens"
)


#: Service mode: the sign-in form's wording.
SERVICE_SIGNIN_TEXT_REPLACEMENTS = (
    (
        "is asking for read-only access to Odoo as you.",
        (
            "is asking to <strong>change records</strong> in the staging Odoo database "
            "as its bridge user. Changes run without a per-change approval, inside "
            "this bridge's write scope. Sign in with the bridge user's login and API key."
        ),
    ),
    (
        "expires in one hour.",
        (
            "expires in 30 minutes. This sign-in ends after a fixed number of days, "
            "however often it is renewed."
        ),
    ),
)


class ServiceKeyError(BridgeConfigError):
    """The service-mode key file is missing, unreadable, empty or too open."""


def load_service_key(path: str) -> str:
    """Read the bridge's own Odoo API key from its credential file; never print it.

    The file must hold one line. On POSIX it must not be readable by group or
    others (systemd hands credentials over as 0400 in a private directory).
    """
    try:
        if os.name == "posix":
            mode = stat.S_IMODE(os.stat(path).st_mode)
            if mode & 0o077:
                raise ServiceKeyError(
                    f"service key file is group/world accessible (mode {mode:04o})"
                )
        with open(path, encoding="utf-8") as handle:
            raw = handle.read()
    except ServiceKeyError:
        raise
    except OSError as exc:
        raise ServiceKeyError(
            f"service key credential could not be read ({type(exc).__name__})"
        ) from None
    key = raw.strip()
    if not key or "\n" in key or "\r" in key or any(c.isspace() for c in key):
        raise ServiceKeyError("service key credential must hold exactly one key on one line")
    return key


class ServiceSignInRefused(BridgeAuthError):
    """A service-mode sign-in that did not present the bridge's own login and key."""


def service_verifier(inner: Verifier, *, login: str, key: str) -> Verifier:
    """Accept only the bridge's own login and key, compared before Odoo sees them.

    A wrong login or key is refused here, so a person's own Odoo key is never
    sent anywhere by this process. The match then goes through ``inner`` (Odoo
    authenticates it) and, around this, the staging content check.
    """
    want_login = login.strip().lower()
    want_key = key.encode("utf-8")

    def verify(given_login: str, given_key: str) -> int:
        same_login = hmac.compare_digest(
            given_login.strip().lower().encode("utf-8"), want_login.encode("utf-8")
        )
        same_key = hmac.compare_digest(given_key.encode("utf-8"), want_key)
        if not (same_login and same_key):
            raise ServiceSignInRefused("invalid login or API key")
        return inner(given_login, given_key)

    return verify


def service_client_factory(
    config: WriteBridgeConfig, *, login: str, key: str
) -> Callable[[str, str], Any]:
    """Every Odoo client runs as the bridge's own user, at the pinned URL and database.

    The token's login and key must still equal the bridge's own (a token minted
    before the key was replaced on the host stops working). ``url`` and ``db``
    are checked against the pins again before each client is built.
    """
    base = config.base
    want_login = login.strip().lower()
    want_key = key.encode("utf-8")

    def factory(token_login: str, token_key: str) -> Any:
        if not (
            hmac.compare_digest(token_login.strip().lower().encode("utf-8"), want_login.encode("utf-8"))
            and hmac.compare_digest(token_key.encode("utf-8"), want_key)
        ):
            raise BridgeAuthError("this sign-in no longer matches the bridge's Odoo user; sign in again")
        if normalize_odoo_url(base.odoo_url) != config.required_url or base.odoo_db != config.required_db:
            raise BridgeConfigError("the Odoo URL or database differs from the pinned values")
        return build_user_write_client(
            url=base.odoo_url,
            db=base.odoo_db,
            login=login,
            key=key,
            timeout=base.timeout,
            verify_ssl=base.verify_ssl,
        )

    return factory


def ensure_service_startup(config: WriteBridgeConfig, client: Any) -> None:
    """Refuse to start unless the pinned database reads as neutralized to the bridge's user."""
    if read_neutralized(client) is not True:
        raise BridgeConfigError(
            "the pinned Odoo database does not read as neutralized to the bridge's "
            "own user (or the key does not authenticate there); refusing to start"
        )


class StagingRefused(BridgeAuthError):
    """The sign-in or refresh was refused because the database is not confirmed staging."""


#: A per-request list the verifier appends to when it refuses on content, so the
#: sign-in page and the token error can say why. The verifier runs in a worker
#: thread that shares the list object through the copied context.
_STAGING_REFUSALS: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "write_bridge_staging_refusals", default=None
)


def staging_verifier(inner: Verifier, runtime: WriteBridgeRuntime) -> Verifier:
    """Wrap a login/key verifier with the same content check validate and execute make.

    After the key verifies, read ``database.is_neutralized`` as that user through
    the runtime's own client factory. Fails closed: a missing, false or
    duplicated value, an unreadable one and any error all refuse. No token is
    issued, at sign-in or at a refresh.
    """

    def verify(login: str, key: str) -> int:
        uid = inner(login, key)
        try:
            refusal = staging_content_refusal(runtime.client_factory(login, key))
        except Exception:  # noqa: BLE001 - fail closed; never carry the message
            refusal = "the instance could not be confirmed as staging"
        if refusal is not None:
            seen = _STAGING_REFUSALS.get()
            if seen is not None:
                seen.append("staging")
            raise StagingRefused("database does not read as staging")
        return uid

    return verify


#: The sign-in time, carried from a refresh token into the tokens it mints.
_SIGNED_IN_AT: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "write_bridge_signed_in_at", default=None
)


class WriteBridgeOAuthProvider(BridgeOAuthProvider):
    """The bridge provider with short token lifetimes and a fixed sign-in life.

    Access tokens last ``access_ttl``. A sign-in lasts ``refresh_ttl`` from the
    moment the person signed in: refreshing mints new tokens but never moves
    that end, so a session cannot be kept alive past it by use.
    """

    def __init__(
        self,
        *,
        access_ttl: int,
        refresh_ttl: int,
        signin_text: tuple[tuple[str, str], ...] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.access_ttl = int(access_ttl)
        self.refresh_ttl = int(refresh_ttl)
        self.signin_text = signin_text

    def _issue(
        self, client_id: str, uid: int, login: str, key: str, scopes: list[str]
    ) -> OAuthToken:
        now = int(self._clock())
        signed_in_at = _SIGNED_IN_AT.get()
        if signed_in_at is None:
            signed_in_at = now
        ends = signed_in_at + self.refresh_ttl
        if ends <= now:
            raise TokenError("invalid_grant", "this sign-in has ended; sign in again")
        base = {
            "v": 1,
            "uid": uid,
            "login": login,
            "key": key,
            "instance": self.instance,
            "iat": now,
            "sat": signed_in_at,
            "cid": client_id,
        }
        access_exp = min(now + self.access_ttl, ends)
        access = seal(
            self._key,
            {**base, "typ": "access", "exp": access_exp, "jti": _new_jti()},
        )
        refresh = seal(
            self._key,
            {**base, "typ": "refresh", "exp": ends, "jti": _new_jti()},
        )
        self._touch_client(client_id)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=access_exp - now,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> BridgeRefreshToken | None:
        payload = self._unseal_typed(refresh_token, "refresh")
        if payload is None or not isinstance(payload.get("sat"), int):
            return None  # not minted by this provider: no sign-in time to honour
        return await super().load_refresh_token(client, refresh_token)

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: BridgeRefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        payload = self._unseal_typed(refresh_token.token, "refresh")
        if payload is None or not isinstance(payload.get("sat"), int):
            raise TokenError("invalid_grant", "refresh token is not valid")
        marker = _SIGNED_IN_AT.set(payload["sat"])
        refusals: list[str] = []
        refusal_marker = _STAGING_REFUSALS.set(refusals)
        try:
            return await super().exchange_refresh_token(client, refresh_token, scopes)
        except TokenError:
            if refusals:
                raise TokenError("invalid_grant", REFRESH_REFUSAL_TEXT) from None
            raise
        finally:
            _STAGING_REFUSALS.reset(refusal_marker)
            _SIGNED_IN_AT.reset(marker)

    async def signin_post(self, request: Request) -> Response:
        refusals: list[str] = []
        marker = _STAGING_REFUSALS.set(refusals)
        try:
            return await super().signin_post(request)
        finally:
            _STAGING_REFUSALS.reset(marker)

    def _form(
        self, request_id: str, pending: Any, *, login: str = "", error: str = ""
    ) -> Response:
        if error and _STAGING_REFUSALS.get():
            error = STAGING_REFUSAL_TEXT
        shown = super()._form(request_id, pending, login=login, error=error)
        text = bytes(shown.body).decode("utf-8")
        pairs = self.signin_text if self.signin_text is not None else SIGNIN_TEXT_REPLACEMENTS
        for old, new in pairs:
            if old not in text:
                raise RuntimeError("the shared sign-in form changed; update the write bridge text")
            text = text.replace(old, new)
        return _secure(HTMLResponse(text, status_code=shown.status_code))


@dataclass
class WriteBridgeBuild:
    app: Any
    runtime: WriteBridgeRuntime
    provider: WriteBridgeOAuthProvider
    tools: list[str]
    undo: Callable[[], None]


def ensure_write_gates(*, service: bool = False) -> None:
    """The shared write path reads these at call time: refuse unless all are on.

    Service mode needs writes and write_acl on and the confirmation gate off.
    """
    gates = [
        ("ODOO_MCP_ENABLE_WRITES", writes_enabled()),
        (REQUIRE_WRITE_ACL_ENV, truthy_env(REQUIRE_WRITE_ACL_ENV)),
    ]
    if not service:
        gates.insert(1, (ELICIT_WRITES_ENV, truthy_env(ELICIT_WRITES_ENV)))
    missing = [name for name, on in gates if not on]
    if missing:
        raise BridgeConfigError(f"write gates off in this process: {missing}")
    if service and truthy_env(ELICIT_WRITES_ENV):
        raise BridgeConfigError(
            f"{ELICIT_WRITES_ENV} is on in this process: service mode has no confirmation"
        )


def ensure_write_acl(config: WriteBridgeConfig) -> list[str]:
    """Refuse unless write_acl names models for this instance and allows no unlink.

    ``ensure_field_policy`` has already pinned the startup scope (and refused
    if the key is missing while required). This adds the bridge's own rules.
    """
    acl = current_write_acl()
    key = config.base.policy_instance
    error = getattr(acl, "error", None)
    if error is not None:
        raise BridgeConfigError(f"write_acl unusable: {error}")
    rules = {}
    open_rule = None
    for member in getattr(acl, "members", [acl]):
        by_instance = getattr(member, "_by_instance", None) or {}
        rules.update(by_instance.get(key, {}))
        open_rule = open_rule or (getattr(member, "_open", None) or {}).get(key)
    if open_rule is not None:
        # The open rule's parser already refuses unlink; named rules still checked below.
        unlink = sorted(model for model, rule in rules.items() if "unlink" in rule.operations)
        if unlink:
            raise BridgeConfigError(
                f"write_acl allows unlink on {unlink}: the write bridge never deletes"
            )
        return sorted([*rules, "*"])
    if not rules:
        raise BridgeConfigError(
            f"write_acl names no model under {key!r}: the write bridge would write nothing"
        )
    unlink = sorted(model for model, rule in rules.items() if "unlink" in rule.operations)
    if unlink:
        raise BridgeConfigError(
            f"write_acl allows unlink on {unlink}: the write bridge never deletes"
        )
    return sorted(rules)


def pin_write_acl() -> None:
    """Pin the write_acl scope this process starts with; raise if it cannot be.

    The stdio server pins it in ``app_lifespan``, which the bridge replaces, so
    the bridge pins it here. Once pinned, every write must satisfy both this
    scope and the file as it reads at call time: editing the file while the
    process runs can narrow what it may write, never widen it.
    """
    lines, fatal = report_write_acl()
    for line in lines:
        print(line, file=sys.stderr)
    if fatal is not None:
        raise BridgeConfigError(f"write_acl could not be pinned: {fatal}")
    if not write_acl_posture().get("startup_scope_pinned"):
        raise BridgeConfigError("write_acl startup scope is not pinned")


def build_write_bridge(
    config: WriteBridgeConfig,
    *,
    runtime: WriteBridgeRuntime | None = None,
    verifier: Verifier | None = None,
    seal_key: bytes | None = None,
    service_key: str | None = None,
) -> WriteBridgeBuild:
    """Wire the write bridge onto the shared ``mcp`` server and return the ASGI app.

    Raises on any problem; the caller exits non-zero and nothing is served.
    ``service_key`` replaces reading the credential file (tests only).
    """
    base = config.base
    service = config.service
    ensure_write_gates(service=service)
    write_audit = os.environ.get(AUDIT_LOG_ENV, "").strip()
    if os.path.abspath(write_audit or "") != os.path.abspath(config.write_audit_log):
        raise BridgeConfigError(f"{AUDIT_LOG_ENV} in this process differs from the configuration")
    key = seal_key if seal_key is not None else load_seal_key(base.seal_key_path)
    ensure_field_policy(base)
    models = ensure_write_acl(config)
    pin_write_acl()
    ensure_state_dir(base.state_dir)
    own_key: str | None = None
    if service:
        assert config.service_login is not None and config.service_key_path is not None
        own_key = service_key if service_key is not None else load_service_key(config.service_key_path)
    if runtime is None:
        if service:
            assert own_key is not None and config.service_login is not None
            factory = service_client_factory(config, login=config.service_login, key=own_key)
        else:
            def factory(login: str, odoo_key: str) -> Any:
                return build_user_write_client(
                    url=base.odoo_url,
                    db=base.odoo_db,
                    login=login,
                    key=odoo_key,
                    timeout=base.timeout,
                    verify_ssl=base.verify_ssl,
                )

        runtime = WriteBridgeRuntime(
            config=base,
            audit=AuditLog(base.audit_log, instance=base.instance),
            client_factory=factory,
            approval_ttl_seconds=float(WRITE_APPROVAL_TTL_SECONDS),
        )
    if service:
        assert own_key is not None and config.service_login is not None
        runtime.pinned_url = config.required_url
        runtime.pinned_db = config.required_db
        runtime.write_models = tuple(models)
        startup_client = runtime.client_factory(config.service_login, own_key)
        refusal = runtime.pin_refusal(startup_client)
        if refusal is not None:
            raise BridgeConfigError(refusal)
        ensure_service_startup(config, startup_client)
    runtime.audit.check_writable()
    AuditLog(config.write_audit_log, instance=base.instance).check_writable()
    if service:
        from ..audit import set_instance_label

        set_instance_label(base.instance)
    else:
        precheck, secrets, release = confirmation_hooks(runtime)
        configure_write_bridge_confirmation(
            precheck=precheck,
            secrets=secrets,
            release=release,
            instance_label=config.base.instance,
        )
    trusted = TrustedProxies(base.trusted_proxies)
    print(
        f"odoo-mcp-write-bridge: sign-in allowlist on: {len(base.allowed_logins or ())} login(s)",
        file=sys.stderr,
    )
    print(
        f"odoo-mcp-write-bridge: write_acl models: {', '.join(models)}; unlink: none",
        file=sys.stderr,
    )
    print(
        "odoo-mcp-write-bridge: tokens: access "
        f"{config.access_ttl_seconds // 60} min, refresh {config.refresh_ttl_seconds // 3600} h",
        file=sys.stderr,
    )
    if service:
        print(
            "odoo-mcp-write-bridge: mode service: pinned host and database, own Odoo "
            "user, no per-write confirmation; database reads as neutralized",
            file=sys.stderr,
        )
    sign_in = verifier or default_verifier(base)
    if service:
        assert own_key is not None and config.service_login is not None
        sign_in = service_verifier(sign_in, login=config.service_login, key=own_key)
    provider = WriteBridgeOAuthProvider(
        access_ttl=config.access_ttl_seconds,
        refresh_ttl=config.refresh_ttl_seconds,
        seal_key=key,
        instance=f"{base.instance}{TOKEN_INSTANCE_SUFFIX}",
        public_url=base.public_url,
        state_dir=base.state_dir,
        verifier=staging_verifier(sign_in, runtime),
        signin_text=SERVICE_SIGNIN_TEXT_REPLACEMENTS if service else None,
        allowed_redirect_hosts=base.allowed_redirect_hosts,
        allow_localhost_redirects=base.allow_localhost_redirects,
        client_ip_header=base.client_ip_header,
        trusted_proxies=trusted,
        allowed_logins=base.allowed_logins,
    )
    tools = apply_write_surface(runtime)
    undo = install_seams(runtime)

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "instance": base.instance,
                "mode": "write",
                "write_mode": config.mode,
            }
        )

    mcp._lowlevel_server.lifespan = bridge_lifespan(runtime)  # type: ignore[assignment]
    registration = ClientRegistrationOptions(enabled=True, default_scopes=[DEFAULT_SCOPE])
    revocation = RevocationOptions(enabled=True)
    mcp.settings.auth = AuthSettings(
        issuer_url=base.public_url,  # type: ignore[arg-type]
        resource_server_url=f"{base.public_url}{base.path}",  # type: ignore[arg-type]
        client_registration_options=registration,
        revocation_options=revocation,
    )
    mcp._auth_server_provider = None
    mcp._token_verifier = ProviderTokenVerifier(provider)  # type: ignore[arg-type]
    oauth_routes = build_oauth_routes(
        provider,
        mcp.settings.auth.issuer_url,
        registration,
        revocation,
    )
    mcp._custom_starlette_routes[:] = [
        *oauth_routes,
        *provider.routes(),
        Route("/healthz", healthz, methods=["GET"]),
    ]
    app = mcp.streamable_http_app(
        streamable_http_path=base.path,
        stateless_http=True,
        transport_security=transport_security(base),
        host=base.host,
    )
    app.add_middleware(
        IpThrottleMiddleware,
        client_ip_header=base.client_ip_header,
        trusted_proxies=trusted,
    )
    return WriteBridgeBuild(app=app, runtime=runtime, provider=provider, tools=tools, undo=undo)


def serve(build: WriteBridgeBuild, config: WriteBridgeConfig) -> None:  # pragma: no cover
    import uvicorn

    base = config.base
    print(
        f"odoo-mcp-write-bridge: instance={base.instance} bind={base.host}:{base.port} "
        f"path={base.path} tools={len(build.tools)}",
        file=sys.stderr,
    )
    if base.host not in LOCAL_HOSTS:
        print(
            "odoo-mcp-write-bridge: binding a non-local host; keep it behind TLS and a proxy.",
            file=sys.stderr,
        )
    uvicorn.run(build.app, host=base.host, port=base.port, log_level="info")
