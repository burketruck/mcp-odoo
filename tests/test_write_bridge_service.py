"""The write bridge in service mode: pinned host, own Odoo user, no card.

Generic values only (example.com, exampledb). No network, no Odoo.
"""

from __future__ import annotations

import json
import os

import pytest

from odoo_mcp import tools_write
from odoo_mcp.bridge.client import BridgeAuthError
from odoo_mcp.bridge.config import BridgeConfigError
from odoo_mcp.bridge.runtime import AuditLog
from odoo_mcp.bridge.surface import BridgeAppContext
from odoo_mcp.bridge.write_app import (
    ServiceKeyError,
    ServiceSignInRefused,
    build_write_bridge,
    load_service_key,
    service_client_factory,
    service_verifier,
)
from odoo_mcp.bridge.write_config import (
    MAX_SERVICE_REFRESH_HOURS,
    MODE_SERVICE,
    SERVICE_ONLY_ENV,
    load_write_config,
)
from odoo_mcp.bridge.write_surface import (
    SERVICE_BRIDGE_TOOLS,
    BridgeWriteOdooClient,
    WriteBridgeRuntime,
)
from odoo_mcp.server_core import mcp
from tests import test_write_bridge as _base
from tests.test_write_bridge import (
    DIRECT,
    FakeStagingOdoo,
    State,
    make_env,
    run,
    signed_in,
    write_policy,
)

BOT = "bridge-bot@example.com"
BOT_KEY = "service-key-SECRET-123"
URL = "https://staging.example.com"
DB = "stagingdb"

_clean_process_env = _base._clean_process_env
restore_global_mcp = _base.restore_global_mcp


def service_env(tmp_path, **overrides):
    creds = tmp_path / "creds"
    creds.mkdir(exist_ok=True)
    base = {
        "ODOO_URL": URL,
        "ODOO_DB": DB,
        "ODOO_MCP_WRITE_BRIDGE_MODE": "service",
        "ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL": URL + "/",
        "ODOO_MCP_WRITE_BRIDGE_REQUIRED_DB": DB,
        "ODOO_MCP_WRITE_BRIDGE_SERVICE_LOGIN": BOT,
        "ODOO_MCP_BRIDGE_ALLOWED_LOGINS": BOT,
        "ODOO_MCP_ELICIT_WRITES": None,
        "CREDENTIALS_DIRECTORY": str(creds),
    }
    base.update(overrides)
    return make_env(tmp_path, write_policy(tmp_path), **base)


class FakeServiceOdoo(FakeStagingOdoo):
    def __init__(self, state, login, url=URL, db=DB):
        super().__init__(state, login)
        self.url, self.db = url, db

    def execute_method(self, model, method, *args, **kwargs):
        if method == "fields_get":
            self.state.rpcs.append((model, method, args, kwargs))
            return {name: {"store": True, **meta} for name, meta in self.FIELDS.items()}
        return super().execute_method(model, method, *args, **kwargs)


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------


def test_service_environment_loads(tmp_path):
    cfg = load_write_config(service_env(tmp_path))
    assert cfg.mode == MODE_SERVICE and cfg.service
    assert cfg.required_url == URL and cfg.required_db == DB
    assert cfg.service_login == BOT
    assert cfg.service_key_path == os.path.join(str(tmp_path / "creds"), "odoo-service-key")
    assert cfg.refresh_ttl_seconds == 30 * 24 * 3600


def test_service_refresh_may_reach_ninety_days_and_no_further(tmp_path):
    hours = str(MAX_SERVICE_REFRESH_HOURS)
    assert load_write_config(service_env(tmp_path, ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS=hours)).refresh_ttl_seconds == 90 * 86400
    with pytest.raises(BridgeConfigError, match="REFRESH_HOURS"):
        load_write_config(service_env(tmp_path, ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS=str(MAX_SERVICE_REFRESH_HOURS + 1)))


@pytest.mark.parametrize(
    "overrides, match",
    [
        ({"ODOO_MCP_ELICIT_WRITES": "1"}, "ELICIT_WRITES"),
        ({"ODOO_URL": "https://production.example.com"}, "ODOO_URL differs"),
        ({"ODOO_URL": "http://staging.example.com"}, "ODOO_URL differs"),
        ({"ODOO_DB": "proddb"}, "ODOO_DB differs"),
        ({"ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL": "http://staging.example.com", "ODOO_URL": "http://staging.example.com"}, "must be https"),
        ({"ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL": None}, "REQUIRED_URL"),
        ({"ODOO_MCP_WRITE_BRIDGE_REQUIRED_DB": None}, "REQUIRED_DB"),
        ({"ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL": "https://user:pw@staging.example.com"}, "user info"),
        ({"ODOO_MCP_WRITE_BRIDGE_SERVICE_LOGIN": None}, "SERVICE_LOGIN"),
        ({"ODOO_MCP_BRIDGE_ALLOWED_LOGINS": "owner@example.com"}, "exactly"),
        ({"CREDENTIALS_DIRECTORY": None}, "CREDENTIALS_DIRECTORY"),
        ({"ODOO_MCP_WRITE_BRIDGE_SERVICE_KEY_CREDENTIAL": "../key"}, "bare credential name"),
        ({"ODOO_MCP_WRITE_BRIDGE_MODE": "shared"}, "MODE"),
        ({"ODOO_MCP_ENABLE_WRITES": "0"}, "ENABLE_WRITES"),
        ({"ODOO_MCP_REQUIRE_WRITE_ACL": None}, "REQUIRE_WRITE_ACL"),
        ({"ODOO_API_KEY": "x"}, "ODOO_API_KEY"),
    ],
)
def test_service_mode_refuses_to_start(tmp_path, overrides, match):
    with pytest.raises(BridgeConfigError, match=match):
        load_write_config(service_env(tmp_path, **overrides))


@pytest.mark.parametrize("name", SERVICE_ONLY_ENV)
def test_service_variables_refuse_per_user_mode(tmp_path, name):
    env = make_env(tmp_path, write_policy(tmp_path), **{name: "x"})
    with pytest.raises(BridgeConfigError, match="not 'service'"):
        load_write_config(env)


def test_url_pin_ignores_case_and_trailing_slash(tmp_path):
    env = service_env(tmp_path, ODOO_URL="HTTPS://Staging.Example.com/")
    assert load_write_config(env).required_url == URL


# --------------------------------------------------------------------------
# Key file
# --------------------------------------------------------------------------


def test_service_key_is_read_from_its_file(tmp_path):
    path = tmp_path / "k"
    path.write_text(BOT_KEY + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o400)
    assert load_service_key(str(path)) == BOT_KEY


@pytest.mark.parametrize("content", ["", "   \n", "a b", "one\ntwo"])
def test_service_key_file_must_hold_one_key(tmp_path, content):
    path = tmp_path / "k"
    path.write_text(content, encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o400)
    with pytest.raises(ServiceKeyError):
        load_service_key(str(path))


def test_missing_service_key_file_refuses_without_the_path_contents(tmp_path):
    with pytest.raises(ServiceKeyError, match="could not be read"):
        load_service_key(str(tmp_path / "missing"))


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX")
def test_open_service_key_file_refuses(tmp_path):
    path = tmp_path / "k"
    path.write_text(BOT_KEY, encoding="utf-8")
    os.chmod(path, 0o644)
    with pytest.raises(ServiceKeyError, match="group/world"):
        load_service_key(str(path))


# --------------------------------------------------------------------------
# Sign-in and clients
# --------------------------------------------------------------------------


def test_sign_in_accepts_only_the_bridge_login_and_key_before_odoo_sees_it():
    seen = []

    def inner(login, key):
        seen.append(login)
        return 7

    verify = service_verifier(inner, login=BOT, key=BOT_KEY)
    for login, key in [(BOT, "wrong"), ("owner@example.com", BOT_KEY), ("", "")]:
        with pytest.raises(ServiceSignInRefused):
            verify(login, key)
    assert seen == []
    assert verify(BOT.upper(), BOT_KEY) == 7
    assert seen == [BOT.upper()]


def test_service_clients_use_the_bridge_key_and_refuse_a_stale_token(tmp_path, monkeypatch):
    import odoo_mcp.bridge.write_app as write_app_module

    built = []

    def fake_client(**kwargs):
        built.append(kwargs)
        return BridgeWriteOdooClient.__new__(BridgeWriteOdooClient)

    monkeypatch.setattr(write_app_module, "build_user_write_client", fake_client)
    cfg = load_write_config(service_env(tmp_path))
    factory = service_client_factory(cfg, login=BOT, key=BOT_KEY)
    assert isinstance(factory(BOT, BOT_KEY), BridgeWriteOdooClient)
    assert built == [
        {"url": URL, "db": DB, "login": BOT, "key": BOT_KEY, "timeout": 30, "verify_ssl": True}
    ]
    with pytest.raises(BridgeAuthError):
        factory(BOT, "an-old-key")
    with pytest.raises(BridgeAuthError):
        factory("owner@example.com", BOT_KEY)


# --------------------------------------------------------------------------
# A built bridge
# --------------------------------------------------------------------------


class World(_base.World):
    pass


def build(tmp_path, monkeypatch, *, state=None, client_url=URL, client_db=DB, write_acl=None):
    env = service_env(tmp_path)
    if write_acl is not None:
        write_policy(tmp_path, write_acl=write_acl)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("ODOO_MCP_ELICIT_WRITES", raising=False)
    cfg = load_write_config(env)
    state = state or State()
    runtime = WriteBridgeRuntime(
        config=cfg.base,
        audit=AuditLog(cfg.base.audit_log, instance=cfg.base.instance),
        client_factory=lambda login, key: FakeServiceOdoo(state, login, client_url, client_db),
    )
    built = build_write_bridge(
        cfg,
        runtime=runtime,
        verifier=lambda login, key: 1,
        seal_key=os.urandom(32),
        service_key=BOT_KEY,
    )
    return World(built, state, env, BridgeAppContext(runtime))


@pytest.fixture
def world(tmp_path, monkeypatch, restore_global_mcp):
    w = build(tmp_path, monkeypatch)
    try:
        yield w
    finally:
        w.build.undo()


def bot():
    return signed_in(1, BOT, BOT_KEY)


def validated(world, record_ids=(1,)):
    args = {"model": "project.task", "operation": "write", "values": {"stage_id": 2}, "record_ids": list(record_ids)}
    with bot():
        assert world.fn("preview_write")(**args)["success"] is True
        report = world.fn("validate_write")(ctx=world.ctx(), **args)
    assert report["approval_status"]["stored"] is True, report
    return report["approval"]


def execute(world, approval, ctx=None):
    with bot():
        return run(world.fn("execute_approved_write")(ctx=ctx or world.ctx(), approval=approval, confirm=True, review=DIRECT))


def test_service_surface_is_the_three_write_tools_plus_health(world):
    assert set(SERVICE_BRIDGE_TOOLS) == {"preview_write", "validate_write", "execute_approved_write", "health_check"}
    assert set(mcp._tool_manager._tools) == set(SERVICE_BRIDGE_TOOLS)
    assert tools_write.write_bridge_confirmation_active() is False


def test_health_check_names_staging_and_reports_writes_on(world):
    with bot():
        report = world.fn("health_check")()
    assert report["instance"] == "staging"
    assert report["mode"] == "service"
    assert report["writes"] == "on"
    assert report["confirmation"] == "none"
    assert report["is_neutralized"] is True
    assert report["pinned_host_and_db"] is True
    assert report["write_acl_models"] == ["project.task"]
    assert "key" not in json.dumps(report).lower().replace("signed_in_as", "")


def test_health_check_reports_writes_off_when_not_neutralized(world):
    world.state.neutralized = [{"value": "False"}]
    with bot():
        report = world.fn("health_check")()
    assert report["writes"] == "off" and report["is_neutralized"] is False


def test_write_runs_without_asking_and_is_audited_with_caller_and_ids(world):
    approval = validated(world, record_ids=(4, 5))
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    assert result["success"] is True, result
    assert ctx.elicits == []
    assert [m for m in world.state.mutations()] == [("project.task", "write", ([4, 5], {"stage_id": 2}), {})]
    rows = [r for r in world.bridge_audit() if r["tool"] == "execute_approved_write"]
    assert rows[-1]["client_id"] == "c"
    assert rows[-1]["record_ids"] == [4, 5]
    assert rows[-1]["fields"] == ["stage_id"]
    assert rows[-1]["outcome"] == "ok"
    assert rows[-1]["instance"] == "staging"
    events = [e for e in world.audit_events() if e["event"] == "execute"]
    assert events[-1]["record_ids"] == [4, 5] and events[-1]["instance"] == "staging"


def test_an_approval_runs_once(world):
    approval = validated(world)
    assert execute(world, approval)["success"] is True
    again = execute(world, approval)
    assert again["success"] is False
    assert len(world.state.mutations()) == 1


def test_a_tampered_payload_is_refused_without_writing(world):
    approval = dict(validated(world))
    approval["values"] = {"name": "changed"}
    result = execute(world, approval)
    assert result["success"] is False
    assert world.state.mutations() == []


def test_execute_refuses_when_the_database_stops_reading_as_staging(world):
    approval = validated(world)
    world.state.neutralized = []
    result = execute(world, approval)
    assert result["success"] is False and "neutralized" in result["error"]
    assert world.state.mutations() == []


def test_out_of_scope_write_is_refused_at_validate(world):
    with bot():
        report = world.fn("validate_write")(
            ctx=world.ctx(), model="res.users", operation="write", values={"name": "x"}, record_ids=[1]
        )
    assert report["approval_status"]["stored"] is False
    assert world.state.mutations() == []


def test_a_client_off_the_pinned_host_is_refused_on_every_call(tmp_path, monkeypatch, restore_global_mcp):
    w = None
    with pytest.raises(BridgeConfigError, match="pinned"):
        w = build(tmp_path, monkeypatch, client_url="https://production.example.com")
    assert w is None


def test_startup_refuses_a_database_that_is_not_neutralized(tmp_path, monkeypatch, restore_global_mcp):
    state = State()
    state.neutralized = [{"value": "False"}]
    with pytest.raises(BridgeConfigError, match="neutralized"):
        build(tmp_path, monkeypatch, state=state)


def test_startup_refuses_when_the_key_cannot_read_the_flag(tmp_path, monkeypatch, restore_global_mcp):
    state = State()
    state.content_error = PermissionError("no access")
    with pytest.raises(BridgeConfigError, match="neutralized"):
        build(tmp_path, monkeypatch, state=state)


def test_per_call_pin_check_refuses_a_moved_client(world):
    approval = validated(world)
    world.runtime.pinned_url = "https://elsewhere.example.com"
    result = execute(world, approval)
    assert result["success"] is False and "pinned" in result["error"]
    assert world.state.mutations() == []


OPEN_ACL = {
    "default": {
        "*": {
            "operations": {"create": {"max_records": 100}, "write": {"max_records": 100}},
            "deny_models": ["account.*", "mail.*"],
        }
    }
}


def test_an_open_rule_write_runs_with_notifications_off(tmp_path, monkeypatch, restore_global_mcp):
    w = build(tmp_path, monkeypatch, write_acl=OPEN_ACL)
    try:
        approval = validated(w, record_ids=(7,))
        assert execute(w, approval)["success"] is True
        ((model, op, args, kwargs),) = w.state.mutations()
        assert (model, op, args) == ("project.task", "write", ([7], {"stage_id": 2}))
        assert kwargs["context"]["tracking_disable"] is True
        assert kwargs["context"]["mail_create_nosubscribe"] is True
        assert kwargs["context"]["mail_auto_subscribe_no_notify"] is True
    finally:
        w.build.undo()


def test_the_caller_still_cannot_set_the_quiet_keys(tmp_path, monkeypatch, restore_global_mcp):
    w = build(tmp_path, monkeypatch, write_acl=OPEN_ACL)
    try:
        args = {
            "model": "project.task",
            "operation": "write",
            "values": {"stage_id": 2},
            "record_ids": [7],
            "context": {"tracking_disable": True},
        }
        with bot():
            preview = w.fn("preview_write")(**args)
        assert preview["success"] is False
        assert w.state.mutations() == []
    finally:
        w.build.undo()


def test_execute_writes_an_intent_line_before_the_odoo_call(world):
    approval = validated(world, record_ids=(4,))
    assert execute(world, approval)["success"] is True
    rows = [r for r in world.bridge_audit() if r["tool"] == "execute_approved_write"]
    assert [r["outcome"] for r in rows[-2:]] == ["intent", "ok"]
    assert rows[-2]["record_ids"] == [4] and rows[-2]["client_id"] == "c"


def test_execute_is_refused_when_the_intent_line_cannot_be_written(world, monkeypatch):
    from odoo_mcp.bridge.runtime import BridgeAuditError

    approval = validated(world)
    real = world.build.runtime.audit.record

    def failing(**kwargs):
        if kwargs.get("outcome") == "intent":
            raise BridgeAuditError("disk full")
        return real(**kwargs)

    monkeypatch.setattr(world.build.runtime.audit, "record", failing)
    result = execute(world, approval)
    assert result["success"] is False and "audit log" in result["error"]
    assert world.state.mutations() == []


def test_audit_names_fields_set_inside_line_commands():
    from odoo_mcp.bridge.write_surface import _shape

    model, fields, count = _shape(
        "preview_write",
        {"model": "sale.order", "values": {"note": "x", "order_line": [[0, 0, {"name": "a", "price_unit": 1}]]}, "record_ids": [1]},
    )
    assert fields == ["note", "order_line", "order_line.name", "order_line.price_unit"]
