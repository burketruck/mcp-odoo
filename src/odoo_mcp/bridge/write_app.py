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
"""

from __future__ import annotations

import contextvars
import os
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
from .write_config import WriteBridgeConfig
from .write_surface import (
    WriteBridgeRuntime,
    apply_write_surface,
    build_user_write_client,
    confirmation_hooks,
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

    def __init__(self, *, access_ttl: int, refresh_ttl: int, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.access_ttl = int(access_ttl)
        self.refresh_ttl = int(refresh_ttl)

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
        for old, new in SIGNIN_TEXT_REPLACEMENTS:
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


def ensure_write_gates() -> None:
    """The shared write path reads these at call time: refuse unless all are on."""
    missing = [
        name
        for name, on in (
            ("ODOO_MCP_ENABLE_WRITES", writes_enabled()),
            (ELICIT_WRITES_ENV, truthy_env(ELICIT_WRITES_ENV)),
            (REQUIRE_WRITE_ACL_ENV, truthy_env(REQUIRE_WRITE_ACL_ENV)),
        )
        if not on
    ]
    if missing:
        raise BridgeConfigError(f"write gates off in this process: {missing}")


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
    for member in getattr(acl, "members", [acl]):
        by_instance = getattr(member, "_by_instance", None) or {}
        rules.update(by_instance.get(key, {}))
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
) -> WriteBridgeBuild:
    """Wire the write bridge onto the shared ``mcp`` server and return the ASGI app.

    Raises on any problem; the caller exits non-zero and nothing is served.
    """
    base = config.base
    ensure_write_gates()
    write_audit = os.environ.get(AUDIT_LOG_ENV, "").strip()
    if os.path.abspath(write_audit or "") != os.path.abspath(config.write_audit_log):
        raise BridgeConfigError(f"{AUDIT_LOG_ENV} in this process differs from the configuration")
    key = seal_key if seal_key is not None else load_seal_key(base.seal_key_path)
    ensure_field_policy(base)
    models = ensure_write_acl(config)
    pin_write_acl()
    ensure_state_dir(base.state_dir)
    if runtime is None:
        runtime = WriteBridgeRuntime(
            config=base,
            audit=AuditLog(base.audit_log, instance=base.instance),
            client_factory=lambda login, odoo_key: build_user_write_client(
                url=base.odoo_url,
                db=base.odoo_db,
                login=login,
                key=odoo_key,
                timeout=base.timeout,
                verify_ssl=base.verify_ssl,
            ),
            approval_ttl_seconds=float(WRITE_APPROVAL_TTL_SECONDS),
        )
    runtime.audit.check_writable()
    AuditLog(config.write_audit_log, instance=base.instance).check_writable()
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
    provider = WriteBridgeOAuthProvider(
        access_ttl=config.access_ttl_seconds,
        refresh_ttl=config.refresh_ttl_seconds,
        seal_key=key,
        instance=f"{base.instance}{TOKEN_INSTANCE_SUFFIX}",
        public_url=base.public_url,
        state_dir=base.state_dir,
        verifier=staging_verifier(verifier or default_verifier(base), runtime),
        allowed_redirect_hosts=base.allowed_redirect_hosts,
        allow_localhost_redirects=base.allow_localhost_redirects,
        client_ip_header=base.client_ip_header,
        trusted_proxies=trusted,
        allowed_logins=base.allowed_logins,
    )
    tools = apply_write_surface(runtime)
    undo = install_seams(runtime)

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "instance": base.instance, "mode": "write"})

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
