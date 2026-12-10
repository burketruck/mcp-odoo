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

Service mode (``ODOO_MCP_WRITE_BRIDGE_MODE=service``) is a second, narrower
shape for a database that exists only as a disposable test copy:

* the process holds one Odoo credential of its own, read from a systemd
  credential file (never the environment), for a user that exists only in the
  test database, so the key cannot authenticate anywhere else;
* the Odoo URL and database are pinned twice: ``ODOO_URL``/``ODOO_DB`` must
  equal ``ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL``/``..._REQUIRED_DB`` at startup,
  and every call re-checks the client it is about to use;
* there is no per-write confirmation (``ODOO_MCP_ELICIT_WRITES`` must be off):
  the scope is write_acl, the neutralized check and the Odoo user's own rights;
* the connector sign-in must present exactly that login and key, and a sign-in
  may last longer (up to 90 days, the longest an ordinary Odoo API key lives).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from urllib.parse import urlparse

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

MODE_ENV = "ODOO_MCP_WRITE_BRIDGE_MODE"
MODE_PER_USER = "per-user"
MODE_SERVICE = "service"
WRITE_MODES = (MODE_PER_USER, MODE_SERVICE)
REQUIRED_URL_ENV = "ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL"
REQUIRED_DB_ENV = "ODOO_MCP_WRITE_BRIDGE_REQUIRED_DB"
SERVICE_LOGIN_ENV = "ODOO_MCP_WRITE_BRIDGE_SERVICE_LOGIN"
SERVICE_KEY_CREDENTIAL_ENV = "ODOO_MCP_WRITE_BRIDGE_SERVICE_KEY_CREDENTIAL"
DEFAULT_SERVICE_KEY_CREDENTIAL = "odoo-service-key"
#: Set by systemd for a unit with LoadCredential=; the only place the key is read from.
CREDENTIALS_DIRECTORY_ENV = "CREDENTIALS_DIRECTORY"
#: Variables only service mode reads; set in per-user mode they refuse startup.
SERVICE_ONLY_ENV = (
    REQUIRED_URL_ENV,
    REQUIRED_DB_ENV,
    SERVICE_LOGIN_ENV,
    SERVICE_KEY_CREDENTIAL_ENV,
)
#: Flags service mode requires on. ODOO_MCP_ELICIT_WRITES must be off there.
SERVICE_REQUIRED_FLAGS = ("ODOO_MCP_ENABLE_WRITES", "ODOO_MCP_REQUIRE_WRITE_ACL")
SERVICE_OFF_FLAG = "ODOO_MCP_ELICIT_WRITES"

#: The only instance this release serves.
WRITE_INSTANCES = ("staging",)
DEFAULT_WRITE_PORT = 8767
#: Access tokens: 30 minutes. Refresh tokens: default 8 hours, at most 12.
ACCESS_TTL_SECONDS = 30 * 60
DEFAULT_REFRESH_HOURS = 8
MAX_REFRESH_HOURS = 12
#: Service mode: a sign-in may last as long as an ordinary Odoo API key can (90 days).
MAX_SERVICE_REFRESH_HOURS = 90 * 24
DEFAULT_SERVICE_REFRESH_HOURS = 30 * 24


@dataclass(frozen=True)
class WriteBridgeConfig:
    base: BridgeConfig
    write_audit_log: str
    access_ttl_seconds: int = ACCESS_TTL_SECONDS
    refresh_ttl_seconds: int = DEFAULT_REFRESH_HOURS * 3600
    mode: str = MODE_PER_USER
    #: Service mode only: the pinned Odoo URL (normalized) and database.
    required_url: str | None = None
    required_db: str | None = None
    #: Service mode only: the bridge's own Odoo login and the file its key is read from.
    service_login: str | None = None
    service_key_path: str | None = None

    @property
    def service(self) -> bool:
        return self.mode == MODE_SERVICE


def _flag_on(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def write_mode(env: Mapping[str, str]) -> str:
    raw = env.get(MODE_ENV, "").strip().lower()
    if not raw:
        return MODE_PER_USER
    if raw not in WRITE_MODES:
        raise BridgeConfigError(f"{MODE_ENV} must be one of {', '.join(WRITE_MODES)}")
    return raw


def check_write_environment(env: Mapping[str, str]) -> None:
    """Refuse to start unless every write gate is on and nothing widens it."""
    mode = write_mode(env)
    if mode == MODE_SERVICE:
        for name in SERVICE_REQUIRED_FLAGS:
            if not _flag_on(env, name):
                raise BridgeConfigError(
                    f"{name} must be 1: the write bridge refuses to start without it"
                )
        if SERVICE_OFF_FLAG in env and env.get(SERVICE_OFF_FLAG, "").strip() not in ("", "0"):
            raise BridgeConfigError(
                f"{SERVICE_OFF_FLAG} must be unset or 0 in service mode: there is no "
                "per-write confirmation in this mode"
            )
    else:
        for name in WRITE_REQUIRED_FLAGS:
            if not _flag_on(env, name):
                raise BridgeConfigError(
                    f"{name} must be 1: the write bridge refuses to start without it"
                )
        for name in SERVICE_ONLY_ENV:
            if name in env:
                raise BridgeConfigError(
                    f"{name} is set but {MODE_ENV} is not 'service': the write bridge "
                    "refuses to start with it"
                )
    for name in WRITE_FORBIDDEN_ENV:
        if name in env:
            raise BridgeConfigError(
                f"{name} is set: the write bridge refuses to start with it"
            )


def _refresh_seconds(env: Mapping[str, str], *, service: bool = False) -> int:
    default = DEFAULT_SERVICE_REFRESH_HOURS if service else DEFAULT_REFRESH_HOURS
    ceiling = MAX_SERVICE_REFRESH_HOURS if service else MAX_REFRESH_HOURS
    raw = env.get(REFRESH_HOURS_ENV, "").strip()
    if not raw:
        return default * 3600
    try:
        hours = int(raw)
    except ValueError as exc:
        raise BridgeConfigError(f"{REFRESH_HOURS_ENV} must be a whole number of hours") from exc
    if not 1 <= hours <= ceiling:
        raise BridgeConfigError(f"{REFRESH_HOURS_ENV} must be between 1 and {ceiling} hours")
    return hours * 3600


def normalize_odoo_url(raw: str) -> str:
    """``scheme://host[:port][/path]``, lowercased scheme and host, no trailing slash.

    Refuses user info, a query or a fragment: a pinned URL names one server.
    """
    parsed = urlparse(raw.strip())
    if not parsed.scheme or not parsed.hostname:
        raise BridgeConfigError("an Odoo URL must be absolute")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise BridgeConfigError("an Odoo URL must not carry user info, a query or a fragment")
    host = parsed.hostname.lower()
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return f"{parsed.scheme.lower()}://{netloc}{parsed.path.rstrip('/')}"


def _service_settings(source: Mapping[str, str], base: BridgeConfig) -> dict[str, str]:
    """Pins, login and key path for service mode; raise on any mismatch."""
    required_url = source.get(REQUIRED_URL_ENV, "").strip()
    required_db = source.get(REQUIRED_DB_ENV, "").strip()
    if not required_url or not required_db:
        raise BridgeConfigError(
            f"{REQUIRED_URL_ENV} and {REQUIRED_DB_ENV} are required in service mode"
        )
    pinned_url = normalize_odoo_url(required_url)
    if not pinned_url.startswith("https://"):
        raise BridgeConfigError(f"{REQUIRED_URL_ENV} must be https")
    if normalize_odoo_url(base.odoo_url) != pinned_url:
        raise BridgeConfigError(
            f"ODOO_URL differs from {REQUIRED_URL_ENV}: the service-mode bridge "
            "serves the pinned host only"
        )
    if base.odoo_db != required_db:
        raise BridgeConfigError(
            f"ODOO_DB differs from {REQUIRED_DB_ENV}: the service-mode bridge "
            "serves the pinned database only"
        )
    login = source.get(SERVICE_LOGIN_ENV, "").strip()
    if not login:
        raise BridgeConfigError(f"{SERVICE_LOGIN_ENV} is required in service mode")
    if base.allowed_logins != frozenset({login.lower()}):
        raise BridgeConfigError(
            f"ODOO_MCP_BRIDGE_ALLOWED_LOGINS must name exactly {SERVICE_LOGIN_ENV} "
            "in service mode"
        )
    credentials = source.get(CREDENTIALS_DIRECTORY_ENV, "").strip()
    if not credentials:
        raise BridgeConfigError(
            f"{CREDENTIALS_DIRECTORY_ENV} is not set: in service mode the Odoo key is "
            "read only from a systemd credential (LoadCredential=)"
        )
    name = source.get(SERVICE_KEY_CREDENTIAL_ENV, "").strip() or DEFAULT_SERVICE_KEY_CREDENTIAL
    if "/" in name or "\\" in name or name in (".", ".."):
        raise BridgeConfigError(f"{SERVICE_KEY_CREDENTIAL_ENV} must be a bare credential name")
    return {
        "required_url": pinned_url,
        "required_db": required_db,
        "service_login": login,
        "service_key_path": os.path.join(credentials, name),
    }


def _same_path(a: str, b: str) -> bool:
    """True when two paths name one file (symlinks and case folded where the OS does)."""
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def load_write_config(env: Mapping[str, str] | None = None) -> WriteBridgeConfig:
    """Validate the environment for the write bridge; raise on any doubt."""
    source: Mapping[str, str] = os.environ if env is None else env
    check_write_environment(source)

    # The read bridge's loader refuses ODOO_MCP_ENABLE_WRITES; everything else
    # it checks applies unchanged here.
    mode = write_mode(source)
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
    if mode == MODE_SERVICE:
        pins = _service_settings(source, base)
        return WriteBridgeConfig(
            base=base,
            write_audit_log=write_audit,
            refresh_ttl_seconds=_refresh_seconds(source, service=True),
            mode=MODE_SERVICE,
            required_url=pins["required_url"],
            required_db=pins["required_db"],
            service_login=pins["service_login"],
            service_key_path=pins["service_key_path"],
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
    "MAX_SERVICE_REFRESH_HOURS",
    "MODE_ENV",
    "MODE_PER_USER",
    "MODE_SERVICE",
    "SERVICE_ONLY_ENV",
    "normalize_odoo_url",
    "write_mode",
    "WRITE_FORBIDDEN_ENV",
    "WRITE_REQUIRED_FLAGS",
    "WriteBridgeConfig",
    "check_write_environment",
    "load_write_config",
]
