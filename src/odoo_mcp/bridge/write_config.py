"""Write bridge configuration: the read bridge's checks plus the write gates.

``odoo-mcp-write-bridge`` is a separate process from ``odoo-mcp-bridge``. It
reuses the read bridge's environment parsing (:func:`load_config`) for
everything they share, then adds refusals that only make sense for writes:

* the three write switches must all be on (writes, per-write confirmation,
  write_acl required); any of them off is a startup refusal, not a quieter mode;
* the instance must be ``staging`` (production is a later, separate decision);
* exactly one login may sign in;
* nothing that widens the write path may be set (direct chatter, unknown
  methods, server-side file uploads, per-login masks, extra sign-in redirect
  hosts or origins, proxies beyond loopback, unverified TLS to Odoo);
* it listens on loopback only (the tunnel is the one way in);
* the write-event audit log is required and is not the bridge audit log;
* tokens live hours, not days.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from .config import LOCAL_HOSTS, BridgeConfig, BridgeConfigError, load_config

#: All three must be set to 1. They are read by the shared write path at call
#: time, so the bridge refuses to start rather than run with any of them off.
WRITE_REQUIRED_FLAGS = (
    "ODOO_MCP_ENABLE_WRITES",
    "ODOO_MCP_ELICIT_WRITES",
    "ODOO_MCP_REQUIRE_WRITE_ACL",
)
#: Settings that would widen the write path beyond preview/validate/execute
#: under write_acl. None may be present, even empty.
WRITE_FORBIDDEN_ENV = (
    "MCP_CHATTER_DIRECT",
    "ODOO_MCP_ALLOW_UNKNOWN_METHODS",
    "ODOO_MCP_ALLOWED_SIDE_EFFECT_METHODS",
    "ODOO_MCP_ATTACHMENT_UPLOAD_ROOTS",
    "ODOO_MCP_BRIDGE_LOGIN_POLICIES",
    "ODOO_MCP_POLICY_FILE",
    # Sign-in and transport: claude.ai redirects only, loopback proxies only,
    # no extra browser origins, TLS to Odoo always verified.
    "ODOO_MCP_BRIDGE_ALLOW_LOCALHOST_REDIRECTS",
    "ODOO_MCP_BRIDGE_ALLOWED_REDIRECT_HOSTS",
    "ODOO_MCP_BRIDGE_TRUSTED_PROXIES",
    "ODOO_MCP_BRIDGE_ALLOWED_ORIGINS",
    "ODOO_VERIFY_SSL",
)
WRITE_AUDIT_ENV = "ODOO_MCP_AUDIT_LOG"
REFRESH_HOURS_ENV = "ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS"

#: The only instance this release serves.
WRITE_INSTANCES = ("staging",)
DEFAULT_WRITE_PORT = 8767
#: Access tokens: 30 minutes. Refresh tokens: default 8 hours, at most 12.
ACCESS_TTL_SECONDS = 30 * 60
DEFAULT_REFRESH_HOURS = 8
MAX_REFRESH_HOURS = 12


@dataclass(frozen=True)
class WriteBridgeConfig:
    base: BridgeConfig
    write_audit_log: str
    access_ttl_seconds: int = ACCESS_TTL_SECONDS
    refresh_ttl_seconds: int = DEFAULT_REFRESH_HOURS * 3600


def _flag_on(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def check_write_environment(env: Mapping[str, str]) -> None:
    """Refuse to start unless every write gate is on and nothing widens it."""
    for name in WRITE_REQUIRED_FLAGS:
        if not _flag_on(env, name):
            raise BridgeConfigError(
                f"{name} must be 1: the write bridge refuses to start without it"
            )
    for name in WRITE_FORBIDDEN_ENV:
        if name in env:
            raise BridgeConfigError(
                f"{name} is set: the write bridge refuses to start with it"
            )


def _refresh_seconds(env: Mapping[str, str]) -> int:
    raw = env.get(REFRESH_HOURS_ENV, "").strip()
    if not raw:
        return DEFAULT_REFRESH_HOURS * 3600
    try:
        hours = int(raw)
    except ValueError as exc:
        raise BridgeConfigError(f"{REFRESH_HOURS_ENV} must be a whole number of hours") from exc
    if not 1 <= hours <= MAX_REFRESH_HOURS:
        raise BridgeConfigError(
            f"{REFRESH_HOURS_ENV} must be between 1 and {MAX_REFRESH_HOURS} hours"
        )
    return hours * 3600


def _same_path(a: str, b: str) -> bool:
    """True when two paths name one file (symlinks and case folded where the OS does)."""
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def load_write_config(env: Mapping[str, str] | None = None) -> WriteBridgeConfig:
    """Validate the environment for the write bridge; raise on any doubt."""
    source: Mapping[str, str] = os.environ if env is None else env
    check_write_environment(source)

    # The read bridge's loader refuses ODOO_MCP_ENABLE_WRITES; everything else
    # it checks applies unchanged here.
    shared = {k: v for k, v in source.items() if k not in WRITE_REQUIRED_FLAGS}
    shared.setdefault("ODOO_MCP_BRIDGE_PORT", str(DEFAULT_WRITE_PORT))
    base = load_config(shared)

    if base.instance not in WRITE_INSTANCES:
        raise BridgeConfigError(
            f"ODOO_MCP_BRIDGE_INSTANCE is {base.instance!r}: the write bridge serves "
            f"{', '.join(WRITE_INSTANCES)} only"
        )
    if base.host not in LOCAL_HOSTS:
        raise BridgeConfigError(
            f"ODOO_MCP_BRIDGE_HOST is {base.host!r}: the write bridge listens on loopback only"
        )
    if base.allowed_logins is None:
        raise BridgeConfigError(
            "ODOO_MCP_BRIDGE_ALLOWED_LOGINS is required: the write bridge never "
            "opens sign-in to every Odoo user"
        )
    if len(base.allowed_logins) != 1:
        raise BridgeConfigError(
            "ODOO_MCP_BRIDGE_ALLOWED_LOGINS must name exactly one login on the write bridge"
        )
    if base.login_policies:  # pragma: no cover - refused above by WRITE_FORBIDDEN_ENV
        raise BridgeConfigError("per-login policies are not used on the write bridge")

    write_audit = source.get(WRITE_AUDIT_ENV, "").strip()
    if not write_audit:
        raise BridgeConfigError(
            f"{WRITE_AUDIT_ENV} is required: every preview, validate, confirmation "
            "and execute is recorded"
        )
    if _same_path(write_audit, base.audit_log):
        raise BridgeConfigError(
            f"{WRITE_AUDIT_ENV} must be a different file from ODOO_MCP_BRIDGE_AUDIT_LOG"
        )
    return WriteBridgeConfig(
        base=base,
        write_audit_log=write_audit,
        refresh_ttl_seconds=_refresh_seconds(source),
    )


__all__ = [
    "ACCESS_TTL_SECONDS",
    "DEFAULT_WRITE_PORT",
    "MAX_REFRESH_HOURS",
    "WRITE_FORBIDDEN_ENV",
    "WRITE_REQUIRED_FLAGS",
    "WriteBridgeConfig",
    "check_write_environment",
    "load_write_config",
]
