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

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from mcp.server.auth.provider import ProviderTokenVerifier
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.shared.auth import OAuthToken
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ..audit import AUDIT_LOG_ENV
from ..server_core import ELICIT_WRITES_ENV, WRITE_APPROVAL_TTL_SECONDS, mcp
from ..tool_helpers import truthy_env
from ..tools_write import configure_write_bridge_confirmation
from ..write_acl import REQUIRE_WRITE_ACL_ENV, current_write_acl
from ..write_policy import writes_enabled
from .app import default_verifier, ensure_field_policy, transport_security
from .config import LOCAL_HOSTS, BridgeConfigError
from .netutil import TrustedProxies
from .oauth_routes import IpThrottleMiddleware, build_oauth_routes
from .provider import DEFAULT_SCOPE, BridgeOAuthProvider, Verifier, _new_jti
from .runtime import AuditLog, ensure_state_dir
from .seal import load_seal_key, seal
from .surface import bridge_lifespan, install_seams
from .write_config import WriteBridgeConfig
from .write_surface import (
    WriteBridgeRuntime,
    apply_write_surface,
    build_user_write_client,
)

#: Suffix on the token's instance claim. A write-bridge token names
#: "staging-write"; the read bridge accepts only "staging" (and the reverse),
#: a second lock beside the separate seal keys.
TOKEN_INSTANCE_SUFFIX = "-write"


class WriteBridgeOAuthProvider(BridgeOAuthProvider):
    """The bridge provider with short token lifetimes."""

    def __init__(self, *, access_ttl: int, refresh_ttl: int, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.access_ttl = int(access_ttl)
        self.refresh_ttl = int(refresh_ttl)

    def _issue(
        self, client_id: str, uid: int, login: str, key: str, scopes: list[str]
    ) -> OAuthToken:
        now = int(self._clock())
        base = {
            "v": 1,
            "uid": uid,
            "login": login,
            "key": key,
            "instance": self.instance,
            "iat": now,
            "cid": client_id,
        }
        access = seal(
            self._key,
            {**base, "typ": "access", "exp": now + self.access_ttl, "jti": _new_jti()},
        )
        refresh = seal(
            self._key,
            {**base, "typ": "refresh", "exp": now + self.refresh_ttl, "jti": _new_jti()},
        )
        self._touch_client(client_id)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self.access_ttl,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )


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
    ensure_field_policy(base)  # also pins the startup write_acl scope
    models = ensure_write_acl(config)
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
    configure_write_bridge_confirmation()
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
        verifier=verifier or default_verifier(base),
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
