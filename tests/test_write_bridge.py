"""The hosted write bridge: surface, startup refusals, scope, confirmation, identity.

``odoo-mcp-write-bridge`` is a second process beside the read-only bridge. These
tests hold the properties that make it safe to expose:

* exactly three tools, and the build refuses to serve anything else;
* it refuses to start unless every write gate is on, a write_acl exists, allows
  no unlink and names models, one login is allowlisted, and the instance is
  staging;
* the shared write path refuses out-of-scope writes for the signed-in user
  before any create/write reaches Odoo;
* the human confirmation fails closed (no capability, wrong protocol, decline,
  cancel, error, timeout, expired approval);
* an approval belongs to the user who validated it, tokens are short-lived, and
  a read-bridge provider cannot honor a write-bridge token.

Generic values only: example.com, exampledb, owner@example.com. No test touches
a network or an Odoo instance.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from contextlib import contextmanager
from types import SimpleNamespace
from typing import ClassVar

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

from odoo_mcp import server as srv
from odoo_mcp import tools_write
from odoo_mcp.bridge.client import BridgeMethodRefused
from odoo_mcp.bridge.config import BridgeConfigError
from odoo_mcp.bridge.provider import BridgeAccessToken, BridgeOAuthProvider
from odoo_mcp.bridge.runtime import AuditLog
from odoo_mcp.bridge.seal import unseal
from odoo_mcp.bridge.surface import SurfaceError, _registry
from odoo_mcp.bridge.write_app import (
    TOKEN_INSTANCE_SUFFIX,
    WriteBridgeOAuthProvider,
    build_write_bridge,
    ensure_write_gates,
)
from odoo_mcp.bridge.write_config import (
    ACCESS_TTL_SECONDS,
    DEFAULT_WRITE_PORT,
    WRITE_FORBIDDEN_ENV,
    WRITE_REQUIRED_FLAGS,
    load_write_config,
)
from odoo_mcp.bridge.write_surface import (
    WRITE_BRIDGE_TOOLS,
    BridgeWriteOdooClient,
    WriteBridgeRuntime,
    build_user_write_client,
    restrict_write_surface,
    staging_content_refusal,
)
from odoo_mcp.field_policy import reset_field_policy
from odoo_mcp.odoo_client import OdooClient
from odoo_mcp.server_core import mcp
from odoo_mcp.write_acl import WriteAclError, reset_write_acl_snapshot

OWNER = "owner@example.com"
OTHER = "other@example.com"
KEY_A = "api-key-for-user-a-SECRET"
KEY_B = "api-key-for-user-b-SECRET"
DIRECT = tools_write._DIRECT_CALL_REVIEW

#: Generic policy: one model, write only, one field, 100 records a call.
WRITE_ACL = {
    "default": {
        "project.task": {
            "operations": {"write": {"fields": ["stage_id"], "max_records": 100}}
        }
    }
}
FIELD_ACL = {"default": {"res.partner": {"deny": ["credit_limit"]}}}

MUTATING = {"create", "write", "unlink"}


# --------------------------------------------------------------------------
# Environment and global-state fixtures
# --------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clean_process_env(_isolate_developer_odoo_config, monkeypatch):
    """No inherited ODOO_* / MCP_* variable reaches a test in this module.

    The machine running the suite may carry a real Odoo setup. The conftest pin
    for ODOO_CONFIG_FILE (a missing file) is put back after the sweep so the
    box's own instance config is still never discovered.
    """
    pinned = os.environ.get("ODOO_CONFIG_FILE")
    for key in list(os.environ):
        if key.startswith(("ODOO_", "MCP_")):
            monkeypatch.delenv(key, raising=False)
    if pinned is not None:
        monkeypatch.setenv("ODOO_CONFIG_FILE", pinned)
    reset_write_acl_snapshot()
    tools_write.reset_write_bridge_confirmation()
    reset_field_policy()
    yield
    reset_write_acl_snapshot()
    tools_write.reset_write_bridge_confirmation()
    reset_field_policy()


@pytest.fixture
def restore_global_mcp():
    """Building a bridge mutates the shared ``mcp`` singleton; put it all back."""
    tm, rm, pm = mcp._tool_manager, mcp._resource_manager, mcp._prompt_manager
    tools = dict(tm._tools)
    fns = {name: tool.fn for name, tool in tools.items()}
    resources, templates, prompts = dict(rm._resources), dict(rm._templates), dict(pm._prompts)
    lifespan = mcp._lowlevel_server.lifespan
    auth, provider, verifier = mcp.settings.auth, mcp._auth_server_provider, mcp._token_verifier
    routes = list(mcp._custom_starlette_routes)
    seams = {
        n: getattr(srv, n)
        for n in (
            "get_odoo_client",
            "get_odoo_client_for",
            "resolve_default_instance_name",
            "resolve_instance_name",
            "load_instances_config",
        )
    }
    yield
    tm._tools.clear()
    tm._tools.update(tools)
    for name, fn in fns.items():
        tools[name].fn = fn
    rm._resources.clear()
    rm._resources.update(resources)
    rm._templates.clear()
    rm._templates.update(templates)
    pm._prompts.clear()
    pm._prompts.update(prompts)
    mcp._lowlevel_server.lifespan = lifespan
    mcp.settings.auth, mcp._auth_server_provider, mcp._token_verifier = auth, provider, verifier
    mcp._custom_starlette_routes[:] = routes
    for name, value in seams.items():
        setattr(srv, name, value)
    reset_write_acl_snapshot()
    tools_write.reset_write_bridge_confirmation()
    reset_field_policy()


def write_policy(tmp_path, write_acl=WRITE_ACL, name="policy.json"):
    data = {"field_acl": FIELD_ACL}
    if write_acl is not None:
        data["write_acl"] = write_acl
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def make_env(tmp_path, policy, **overrides):
    """A valid write-bridge environment; ``None`` removes a key."""
    env = {
        "ODOO_URL": "https://odoo.example.com",
        "ODOO_DB": "exampledb",
        "ODOO_MCP_BRIDGE_INSTANCE": "staging",
        "ODOO_MCP_BRIDGE_PUBLIC_URL": "https://write.example.com",
        "ODOO_MCP_BRIDGE_SEAL_KEY_FILE": str(tmp_path / "seal.key"),
        "ODOO_MCP_BRIDGE_STATE_DIR": str(tmp_path / "state"),
        "ODOO_MCP_BRIDGE_AUDIT_LOG": str(tmp_path / "bridge-audit.jsonl"),
        "ODOO_MCP_AUDIT_LOG": str(tmp_path / "write-audit.jsonl"),
        "ODOO_MCP_FIELD_POLICY_FILE": str(policy),
        "ODOO_MCP_ENABLE_WRITES": "1",
        "ODOO_MCP_ELICIT_WRITES": "1",
        "ODOO_MCP_REQUIRE_WRITE_ACL": "1",
        "ODOO_MCP_BRIDGE_ALLOWED_LOGINS": OWNER,
    }
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


@pytest.fixture
def env(tmp_path):
    return make_env(tmp_path, write_policy(tmp_path))


# --------------------------------------------------------------------------
# Doubles
# --------------------------------------------------------------------------


class FakeStagingOdoo:
    """Answers the content check and records every RPC it receives."""

    FIELDS: ClassVar[dict] = {
        "stage_id": {"type": "many2one", "relation": "project.task.type", "readonly": False},
        "name": {"type": "char", "readonly": False},
    }

    def __init__(self, state, login):
        self.state, self.login = state, login

    def execute_method(self, model, method, *args, **kwargs):
        self.state.rpcs.append((model, method, args, kwargs))
        if model == "ir.config_parameter" and method == "search_read":
            if self.state.content_error is not None:
                raise self.state.content_error
            return self.state.neutralized
        return True

    def get_model_fields(self, model):
        self.state.rpcs.append((model, "fields_get", (), {}))
        return dict(self.FIELDS)

    def read_records(self, model, ids, fields=None):
        self.state.rpcs.append((model, "read", (list(ids),), {"fields": fields}))
        return [{"id": i, "display_name": f"T{i}", "stage_id": [1, "New"]} for i in ids]


class State:
    def __init__(self):
        self.rpcs = []
        self.neutralized = [{"value": "True"}]
        self.content_error = None

    def mutations(self):
        return [r for r in self.rpcs if r[1] in MUTATING]

    def methods(self):
        return [r[1] for r in self.rpcs]


class Elicit:
    """A form-capable (or not) client; ``answer`` is what the human did."""

    def __init__(self, form=None, url=None):
        self.form, self.url = form, url


BARE = SimpleNamespace(elicitation=Elicit())  # elicitation: {}  (claude.ai shape)
FORM = SimpleNamespace(elicitation=Elicit(form=object()))
URL_ONLY = SimpleNamespace(elicitation=Elicit(url="https://example.com/confirm"))
NO_ELICITATION = SimpleNamespace(elicitation=None)
MODERN = "2026-07-28"
OLD = "2025-11-25"


def accept(approve=True):
    return SimpleNamespace(action="accept", data=SimpleNamespace(approve=approve))


class BridgeCtx:
    """The slice of MCP ``Context`` the write path reads."""

    def __init__(self, app_ctx, *, capabilities=BARE, protocol=MODERN, answer=None, hook=None):
        self.request_context = SimpleNamespace(lifespan_context=app_ctx)
        self.client_capabilities = capabilities
        self.protocol_version = protocol
        self.answer = accept() if answer is None else answer
        self.hook = hook
        self.elicits = []

    async def elicit(self, message, schema=None):
        self.elicits.append(message)
        if self.hook is not None:
            return await self.hook()
        return self.answer


def token_for(uid, login, key):
    return BridgeAccessToken(
        jti=f"jti-{uid}",
        token=f"raw-{uid}",
        client_id="c",
        scopes=["odoo.read"],
        expires_at=4_000_000_000,
        uid=uid,
        login=login,
        odoo_key=key,
    )


@contextmanager
def signed_in(uid=1, login=OWNER, key=KEY_A):
    handle = auth_context_var.set(AuthenticatedUser(token_for(uid, login, key)))
    try:
        yield
    finally:
        auth_context_var.reset(handle)


class World:
    def __init__(self, build, state, env, app_ctx):
        self.build, self.state, self.env, self.app_ctx = build, state, env, app_ctx
        self.runtime = build.runtime

    @staticmethod
    def fn(name):
        return mcp._tool_manager._tools[name].fn

    def ctx(self, **kw):
        return BridgeCtx(self.app_ctx, **kw)

    def audit_events(self):
        with open(self.env["ODOO_MCP_AUDIT_LOG"], encoding="utf-8") as handle:
            return [json.loads(line) for line in handle]

    def bridge_audit(self):
        with open(self.runtime.audit.path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle]

    def validated_approval(self, uid=1, login=OWNER, key=KEY_A, record_ids=(1,)):
        """preview_write then validate_write through the wrapped tools."""
        args = {"model": "project.task", "operation": "write", "values": {"stage_id": 2}}
        args["record_ids"] = list(record_ids)
        with signed_in(uid, login, key):
            preview = self.fn("preview_write")(**args)
            assert preview["success"] is True, preview
            report = self.fn("validate_write")(ctx=self.ctx(), **args)
        assert report["approval_status"]["stored"] is True, report
        return report["approval"]


@pytest.fixture
def world(tmp_path, monkeypatch, restore_global_mcp, env):
    from odoo_mcp.bridge.surface import BridgeAppContext

    for key, value in env.items():
        monkeypatch.setenv(key, value)
    config = load_write_config(env)
    state = State()
    runtime = WriteBridgeRuntime(
        config=config.base,
        audit=AuditLog(config.base.audit_log, instance=config.base.instance),
        client_factory=lambda login, key: FakeStagingOdoo(state, login),
    )
    build = build_write_bridge(
        config, runtime=runtime, verifier=lambda login, key: 1, seal_key=os.urandom(32)
    )
    try:
        yield World(build, state, env, BridgeAppContext(runtime))
    finally:
        build.undo()


def run(coro):
    return asyncio.run(coro)


def execute(world, approval, ctx, *, wrapped=False, uid=1, login=OWNER, key=KEY_A):
    fn = world.fn("execute_approved_write") if wrapped else tools_write.execute_approved_write_tool
    with signed_in(uid, login, key):
        return run(fn(ctx=ctx, approval=approval, confirm=True, review=DIRECT))


# --------------------------------------------------------------------------
# 1. Tool surface
# --------------------------------------------------------------------------


def test_build_exposes_exactly_the_three_write_tools(world):
    expected = {"preview_write", "validate_write", "execute_approved_write"}
    assert set(WRITE_BRIDGE_TOOLS) == expected
    assert sorted(world.build.tools) == sorted(expected)
    assert set(mcp._tool_manager._tools) == expected
    assert not mcp._resource_manager._resources
    assert not mcp._resource_manager._templates
    assert not mcp._prompt_manager._prompts
    for name in expected:
        assert hasattr(mcp._tool_manager._tools[name].fn, "_bridge_original")


def test_build_switches_the_confirmation_posture_on_and_reset_restores_it(world):
    assert tools_write.write_bridge_confirmation_active() is True
    assert tools_write._MAX_LISTED_RECORDS == 100
    tools_write.reset_write_bridge_confirmation()
    assert tools_write.write_bridge_confirmation_active() is False
    assert tools_write._MAX_LISTED_RECORDS == 20


def _fake_server(names, registry_type=dict):
    tools = registry_type(
        {n: SimpleNamespace(name=n, annotations=None, fn=lambda: None) for n in names}
    )
    return SimpleNamespace(_tool_manager=SimpleNamespace(_tools=tools)), tools


def test_restriction_strips_everything_but_the_three():
    server, tools = _fake_server(set(WRITE_BRIDGE_TOOLS) | {"chatter_post", "execute_method", "x"})
    assert restrict_write_surface(server) == sorted(WRITE_BRIDGE_TOOLS)
    assert set(tools) == set(WRITE_BRIDGE_TOOLS)


class _StickyRegistry(dict):
    """A registry that cannot drop entries: the surface check must still catch it."""

    def __delitem__(self, key):
        return None


@pytest.mark.parametrize("forbidden", ["chatter_post", "execute_method"])
def test_restriction_raises_when_a_forbidden_tool_would_remain(forbidden):
    server, _ = _fake_server(set(WRITE_BRIDGE_TOOLS) | {forbidden}, _StickyRegistry)
    with pytest.raises(SurfaceError, match="forbidden tools present"):
        restrict_write_surface(server)


@pytest.mark.parametrize("missing", sorted(WRITE_BRIDGE_TOOLS))
def test_restriction_raises_when_one_of_the_three_is_missing(missing):
    server, _ = _fake_server(set(WRITE_BRIDGE_TOOLS) - {missing})
    with pytest.raises(SurfaceError, match="differs from its allowlist"):
        restrict_write_surface(server)


def test_restriction_rejects_a_registry_of_unexpected_shape():
    with pytest.raises(SurfaceError, match="unexpected shape"):
        restrict_write_surface(SimpleNamespace(_tool_manager=SimpleNamespace(_tools=[])))


def test_a_narrowed_registry_refuses_the_surface(world):
    # As ODOO_MCP_TOOLS_INCLUDE would leave it: one of the three gone.
    registry = _registry(mcp)
    del registry["validate_write"]
    with pytest.raises(SurfaceError):
        restrict_write_surface(mcp)


# --------------------------------------------------------------------------
# 2. Startup refusals
# --------------------------------------------------------------------------


def test_valid_environment_loads(env):
    cfg = load_write_config(env)
    assert cfg.base.instance == "staging"
    assert cfg.base.allowed_logins == frozenset({OWNER})
    assert cfg.access_ttl_seconds == ACCESS_TTL_SECONDS == 1800
    assert cfg.refresh_ttl_seconds == 8 * 3600
    assert cfg.write_audit_log == env["ODOO_MCP_AUDIT_LOG"]


@pytest.mark.parametrize("name", WRITE_REQUIRED_FLAGS)
@pytest.mark.parametrize("value", [None, "0", "", "false", "off"])
def test_every_write_gate_must_be_on(tmp_path, name, value):
    env = make_env(tmp_path, write_policy(tmp_path), **{name: value})
    with pytest.raises(BridgeConfigError, match=name):
        load_write_config(env)


def test_the_three_required_flags_are_the_expected_ones():
    assert set(WRITE_REQUIRED_FLAGS) == {
        "ODOO_MCP_ENABLE_WRITES",
        "ODOO_MCP_ELICIT_WRITES",
        "ODOO_MCP_REQUIRE_WRITE_ACL",
    }


@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_truthy_spellings_of_a_gate_are_accepted(tmp_path, value):
    env = make_env(tmp_path, write_policy(tmp_path), ODOO_MCP_REQUIRE_WRITE_ACL=value)
    assert load_write_config(env).base.instance == "staging"


@pytest.mark.parametrize(
    "name",
    sorted(
        {
            "MCP_CHATTER_DIRECT",
            "ODOO_MCP_ATTACHMENT_UPLOAD_ROOTS",
            "ODOO_MCP_ALLOW_UNKNOWN_METHODS",
            "ODOO_MCP_BRIDGE_LOGIN_POLICIES",
        }
        | set(WRITE_FORBIDDEN_ENV)
    ),
)
@pytest.mark.parametrize("value", ["", "1"])
def test_forbidden_environment_refuses_even_when_empty(tmp_path, name, value):
    env = make_env(tmp_path, write_policy(tmp_path), **{name: value})
    with pytest.raises(BridgeConfigError, match=name):
        load_write_config(env)


def test_the_four_named_variables_are_all_forbidden():
    assert {
        "MCP_CHATTER_DIRECT",
        "ODOO_MCP_ATTACHMENT_UPLOAD_ROOTS",
        "ODOO_MCP_ALLOW_UNKNOWN_METHODS",
        "ODOO_MCP_BRIDGE_LOGIN_POLICIES",
    } <= set(WRITE_FORBIDDEN_ENV)


@pytest.mark.parametrize("name", ["ODOO_MCP_TOOLS_INCLUDE", "ODOO_MCP_TOOLS_EXCLUDE", "ODOO_MCP_PLUGINS"])
def test_read_bridge_surface_overrides_still_refuse(tmp_path, name):
    env = make_env(tmp_path, write_policy(tmp_path), **{name: "*"})
    with pytest.raises(BridgeConfigError, match=name):
        load_write_config(env)


def test_write_audit_log_is_required(tmp_path):
    for value in (None, "", "   "):
        env = make_env(tmp_path, write_policy(tmp_path), ODOO_MCP_AUDIT_LOG=value)
        with pytest.raises(BridgeConfigError, match="ODOO_MCP_AUDIT_LOG is required"):
            load_write_config(env)


def test_write_audit_log_must_differ_from_the_bridge_audit_log(tmp_path):
    same = str(tmp_path / "same.jsonl")
    env = make_env(
        tmp_path,
        write_policy(tmp_path),
        ODOO_MCP_AUDIT_LOG=same,
        ODOO_MCP_BRIDGE_AUDIT_LOG=same,
    )
    with pytest.raises(BridgeConfigError, match="different file"):
        load_write_config(env)
    respelled = str(tmp_path / "sub" / ".." / "same.jsonl")
    env["ODOO_MCP_AUDIT_LOG"] = respelled
    with pytest.raises(BridgeConfigError, match="different file"):
        load_write_config(env)


@pytest.mark.parametrize("hours", ["0", "13", "-1", "abc", "8.5"])
def test_refresh_hours_out_of_range_refuse(tmp_path, hours):
    env = make_env(
        tmp_path, write_policy(tmp_path), ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS=hours
    )
    with pytest.raises(BridgeConfigError, match="ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS"):
        load_write_config(env)


@pytest.mark.parametrize("hours, seconds", [("12", 43200), ("1", 3600), ("8", 28800)])
def test_refresh_hours_in_range_are_accepted(tmp_path, hours, seconds):
    env = make_env(
        tmp_path, write_policy(tmp_path), ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS=hours
    )
    assert load_write_config(env).refresh_ttl_seconds == seconds


def test_default_port_is_8767_and_an_explicit_port_wins(tmp_path, env):
    assert DEFAULT_WRITE_PORT == 8767
    assert load_write_config(env).base.port == 8767
    env["ODOO_MCP_BRIDGE_PORT"] = "9100"
    assert load_write_config(env).base.port == 9100


def test_load_write_config_reads_the_process_environment_by_default(env, monkeypatch):
    monkeypatch.delenv("ODOO_CONFIG_FILE", raising=False)  # the conftest pin is itself refused
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert load_write_config().base.port == 8767


def _build_with(tmp_path, monkeypatch, restore_global_mcp, write_acl, **overrides):
    policy = write_policy(tmp_path, write_acl=write_acl)
    env = make_env(tmp_path, policy, **overrides)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    config = load_write_config(env)
    before = set(mcp._tool_manager._tools)
    try:
        build_write_bridge(config, seal_key=os.urandom(32))
    finally:
        # A refused build must leave nothing half-applied.
        assert set(mcp._tool_manager._tools) == before
        assert tools_write.write_bridge_confirmation_active() is False


def test_build_refuses_a_policy_with_no_write_acl_key(tmp_path, monkeypatch, restore_global_mcp):
    with pytest.raises((BridgeConfigError, WriteAclError), match="write_acl"):
        _build_with(tmp_path, monkeypatch, restore_global_mcp, write_acl=None)


def test_build_refuses_a_write_acl_that_allows_unlink(tmp_path, monkeypatch, restore_global_mcp):
    acl = {
        "default": {
            "project.task": {"operations": {"write": {"fields": ["stage_id"], "max_records": 5}}},
            "res.partner": {"operations": {"unlink": {"fields": [], "max_records": 1}}},
        }
    }
    with pytest.raises(BridgeConfigError, match="never deletes"):
        _build_with(tmp_path, monkeypatch, restore_global_mcp, write_acl=acl)


@pytest.mark.parametrize(
    "acl",
    [
        {"default": {}},
        {},
        {"other": {"project.task": {"operations": {"write": {"fields": ["a"], "max_records": 1}}}}},
    ],
    ids=["empty-default", "empty-acl", "other-instance-only"],
)
def test_build_refuses_a_write_acl_with_no_models_under_default(
    acl, tmp_path, monkeypatch, restore_global_mcp
):
    with pytest.raises(BridgeConfigError, match="names no model"):
        _build_with(tmp_path, monkeypatch, restore_global_mcp, write_acl=acl)


def test_build_refuses_when_a_gate_is_off_in_the_process(tmp_path, monkeypatch, restore_global_mcp):
    policy = write_policy(tmp_path)
    env = make_env(tmp_path, policy)
    config = load_write_config(env)  # config passed; the process environment did not
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("ODOO_MCP_ELICIT_WRITES")
    with pytest.raises(BridgeConfigError, match="ODOO_MCP_ELICIT_WRITES"):
        build_write_bridge(config, seal_key=os.urandom(32))
    with pytest.raises(BridgeConfigError, match="gates off"):
        ensure_write_gates()


def test_build_refuses_when_the_process_audit_log_differs(tmp_path, monkeypatch, restore_global_mcp):
    env = make_env(tmp_path, write_policy(tmp_path))
    config = load_write_config(env)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("ODOO_MCP_AUDIT_LOG", str(tmp_path / "elsewhere.jsonl"))
    with pytest.raises(BridgeConfigError, match="differs from the configuration"):
        build_write_bridge(config, seal_key=os.urandom(32))


# --------------------------------------------------------------------------
# 3. Out-of-scope refusals through the wrapped tools
# --------------------------------------------------------------------------

OUT_OF_SCOPE = [
    pytest.param(
        {"model": "account.move", "operation": "write", "record_ids": [1], "values": {"stage_id": 2}},
        "not writable",
        id="model-not-in-write-acl",
    ),
    pytest.param(
        {"model": "project.task", "operation": "unlink", "record_ids": [1]},
        "not allowed",
        id="operation-unlink",
    ),
    pytest.param(
        {
            "model": "project.task",
            "operation": "write",
            "record_ids": [1],
            "values": {"stage_id": 2, "name": "x"},
        },
        "not writable",
        id="extra-field",
    ),
    pytest.param(
        {
            "model": "project.task",
            "operation": "write",
            "record_ids": list(range(1, 102)),
            "values": {"stage_id": 2},
        },
        "100-record limit",
        id="101-records",
    ),
]


@pytest.mark.parametrize("args, reason", OUT_OF_SCOPE)
def test_preview_refuses_out_of_scope_writes(world, args, reason):
    with signed_in():
        result = world.fn("preview_write")(**args)
    assert result["success"] is False
    assert reason in result["error"]
    assert "approval" not in result
    assert world.state.mutations() == []


@pytest.mark.parametrize("args, reason", OUT_OF_SCOPE)
def test_validate_refuses_out_of_scope_writes(world, args, reason):
    with signed_in():
        result = world.fn("validate_write")(ctx=world.ctx(), **args)
    assert result["success"] is False
    assert reason in result["error"]
    assert result["approval_status"]["stored"] is False
    assert world.state.mutations() == []
    assert world.app_ctx.write_approvals == {}


def test_preview_never_reaches_odoo(world):
    with signed_in():
        result = world.fn("preview_write")(
            model="project.task", operation="write", record_ids=[1], values={"stage_id": 2}
        )
    assert result["success"] is True
    assert world.state.rpcs == []


def test_in_scope_write_validates_and_binds_the_approval(world):
    approval = world.validated_approval()
    assert world.runtime.approval_owner(approval["token"]) == 1
    assert world.state.mutations() == []


def test_the_wrapper_audits_a_refusal_without_values(world):
    with signed_in():
        world.fn("preview_write")(
            model="account.move", operation="write", record_ids=[1], values={"stage_id": 2}
        )
    line = world.bridge_audit()[-1]
    assert line["tool"] == "preview_write"
    assert line["model"] == "account.move"
    assert line["login"] == OWNER
    assert "values" not in line
    assert line["outcome"] == "error"


def test_unauthenticated_calls_are_refused_and_reach_nothing(world):
    result = world.fn("preview_write")(
        model="project.task", operation="write", record_ids=[1], values={"stage_id": 2}
    )
    assert result["success"] is False
    assert "authentication required" in result["error"]
    assert world.state.rpcs == []


# --------------------------------------------------------------------------
# 4. Confirmation fails closed (write bridge posture)
# --------------------------------------------------------------------------


def _assert_blocked(world, result, *, in_error):
    assert result["success"] is False
    assert in_error in result["error"]
    assert world.state.mutations() == []
    return world.audit_events()[-1]


def test_gap_refuses_when_capabilities_cannot_be_read(world):
    tools_write.configure_write_bridge_confirmation()
    gap = tools_write._client_elicitation_gap(world.ctx(capabilities=None))
    assert gap is not None and "no capabilities" in gap
    approval = world.validated_approval()
    result = execute(world, approval, world.ctx(capabilities=None))
    event = _assert_blocked(world, result, in_error="no human could be asked")
    assert event["event"] == "elicit" and event["outcome"] == "blocked"


def test_gap_refuses_a_client_with_no_elicitation_capability(world):
    gap = tools_write._client_elicitation_gap(world.ctx(capabilities=NO_ELICITATION))
    assert gap is not None and "no elicitation capability" in gap
    approval = world.validated_approval()
    ctx = world.ctx(capabilities=NO_ELICITATION)
    result = execute(world, approval, ctx)
    _assert_blocked(world, result, in_error="no elicitation capability")
    assert ctx.elicits == []


def test_gap_refuses_url_only_elicitation(world):
    gap = tools_write._client_elicitation_gap(world.ctx(capabilities=URL_ONLY))
    assert gap is not None and "URL-mode" in gap
    approval = world.validated_approval()
    ctx = world.ctx(capabilities=URL_ONLY)
    result = execute(world, approval, ctx)
    _assert_blocked(world, result, in_error="URL-mode")
    assert ctx.elicits == []


def test_gap_refuses_bare_elicitation_below_the_input_required_protocol(world):
    gap = tools_write._client_elicitation_gap(world.ctx(capabilities=BARE, protocol=OLD))
    assert gap is not None and OLD in gap and MODERN in gap
    approval = world.validated_approval()
    ctx = world.ctx(capabilities=BARE, protocol=OLD)
    result = execute(world, approval, ctx)
    _assert_blocked(world, result, in_error="InputRequiredResult")
    assert ctx.elicits == []


@pytest.mark.parametrize("protocol", [None, "", "not-a-version", 20260728])
def test_gap_refuses_an_unknown_or_missing_protocol_version(world, protocol):
    gap = tools_write._client_elicitation_gap(world.ctx(capabilities=BARE, protocol=protocol))
    assert gap is not None and "InputRequiredResult" in gap


def test_gap_refuses_a_form_capable_client_on_an_old_protocol(world):
    assert tools_write._client_elicitation_gap(world.ctx(capabilities=FORM, protocol=OLD))


def test_bare_elicitation_on_the_modern_protocol_is_accepted_as_form(world):
    assert tools_write._client_elicitation_gap(world.ctx(capabilities=BARE, protocol=MODERN)) is None
    assert tools_write._client_elicitation_gap(world.ctx(capabilities=FORM, protocol=MODERN)) is None


def test_an_approved_confirmation_executes_exactly_one_write_once(world):
    approval = world.validated_approval()
    ctx = world.ctx()
    result = execute(world, approval, ctx, wrapped=True)
    assert result["success"] is True, result
    assert [r[1] for r in world.state.mutations()] == ["write"]
    model, _, args, _ = world.state.mutations()[0]
    assert model == "project.task" and args == ([1], {"stage_id": 2})
    assert len(ctx.elicits) == 1 and "project.task" in ctx.elicits[0]
    # the approval is spent: replaying it writes nothing more
    replay = execute(world, approval, world.ctx(), wrapped=True)
    assert replay["success"] is False
    assert len(world.state.mutations()) == 1


def test_a_decline_writes_nothing_and_says_declined(world):
    approval = world.validated_approval()
    result = execute(world, approval, world.ctx(answer=SimpleNamespace(action="decline", data=None)))
    event = _assert_blocked(world, result, in_error="declined by the human reviewer")
    assert event["outcome"] == "declined"


def test_accept_with_approve_false_writes_nothing(world):
    approval = world.validated_approval()
    result = execute(world, approval, world.ctx(answer=accept(approve=False)))
    _assert_blocked(world, result, in_error="declined")


def test_a_cancel_writes_nothing(world):
    approval = world.validated_approval()
    result = execute(world, approval, world.ctx(answer=SimpleNamespace(action="cancel", data=None)))
    event = _assert_blocked(world, result, in_error="declined")
    assert event["outcome"] == "cancelled"
    assert "cancel" in event["detail"]


def test_an_elicit_that_raises_blocks_the_write(world):
    async def boom():
        raise RuntimeError("transport closed")

    approval = world.validated_approval()
    result = execute(world, approval, world.ctx(hook=boom))
    event = _assert_blocked(world, result, in_error="transport closed")
    assert event["outcome"] == "blocked"


def test_an_elicit_that_never_returns_times_out_and_blocks(world, monkeypatch):
    monkeypatch.setattr(tools_write, "_WRITE_BRIDGE_ELICIT_TIMEOUT_SECONDS", 0.05)

    async def hang():
        await asyncio.sleep(60)

    approval = world.validated_approval()
    started = time.monotonic()
    result = execute(world, approval, world.ctx(hook=hang))
    assert time.monotonic() - started < 5
    event = _assert_blocked(world, result, in_error="no human could be asked")
    assert event["outcome"] == "timed_out"


def test_the_production_timeout_constant_is_five_minutes():
    assert tools_write._WRITE_BRIDGE_ELICIT_TIMEOUT_SECONDS == 300.0


def test_an_accepted_confirmation_cannot_revive_an_expired_approval(world):
    approval = world.validated_approval()
    world.app_ctx.write_approvals[approval["token"]]["expires_at"] = time.time() - 1
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    assert result["success"] is False
    assert "expired" in result["error"]
    assert world.state.mutations() == []
    assert world.app_ctx.write_approvals == {}


def test_an_expired_owner_binding_blocks_the_wrapped_execute(world):
    approval = world.validated_approval()
    world.runtime._owners[approval["token"]] = (1, time.time() - 1)
    ctx = world.ctx()
    result = execute(world, approval, ctx, wrapped=True)
    assert result["success"] is False
    assert "expired" in result["error"]
    assert ctx.elicits == []
    assert world.state.mutations() == []


def test_stdio_posture_is_unchanged_by_the_bridge_code():
    """The read side keeps its posture: bare elicitation is refused, None is trusted."""
    tools_write.reset_write_bridge_confirmation()
    assert tools_write.write_bridge_confirmation_active() is False
    bare = SimpleNamespace(client_capabilities=BARE, protocol_version=MODERN)
    gap = tools_write._client_elicitation_gap(bare)
    assert gap is not None
    assert tools_write._client_elicitation_gap(
        SimpleNamespace(client_capabilities=None, protocol_version=MODERN)
    ) is None
    # protocol version is not consulted outside the bridge
    form_old = SimpleNamespace(client_capabilities=FORM, protocol_version=OLD)
    assert tools_write._client_elicitation_gap(form_old) is None
    assert tools_write._MAX_LISTED_RECORDS == 20


# --------------------------------------------------------------------------
# 5. Login allowlist
# --------------------------------------------------------------------------


def test_allowlist_is_required(tmp_path):
    env = make_env(tmp_path, write_policy(tmp_path), ODOO_MCP_BRIDGE_ALLOWED_LOGINS=None)
    with pytest.raises(BridgeConfigError, match="ALLOWED_LOGINS is required"):
        load_write_config(env)


@pytest.mark.parametrize("value", ["", "   ", " , ,"])
def test_an_empty_allowlist_refuses(tmp_path, value):
    env = make_env(tmp_path, write_policy(tmp_path), ODOO_MCP_BRIDGE_ALLOWED_LOGINS=value)
    with pytest.raises(BridgeConfigError, match="ALLOWED_LOGINS"):
        load_write_config(env)


def test_two_logins_refuse(tmp_path):
    env = make_env(
        tmp_path,
        write_policy(tmp_path),
        ODOO_MCP_BRIDGE_ALLOWED_LOGINS=f"{OWNER},{OTHER}",
    )
    with pytest.raises(BridgeConfigError, match="exactly one login"):
        load_write_config(env)


def test_built_provider_admits_only_the_listed_login(world):
    provider = world.build.provider
    assert provider.login_allowed(OWNER) is True
    assert provider.login_allowed("OWNER@Example.COM") is True
    assert provider.login_allowed(f"  {OWNER} ") is True
    assert provider.login_allowed(OTHER) is False
    assert provider.login_allowed("") is False
    assert provider.login_allowed("owner@example.org") is False


def test_a_listed_login_in_mixed_case_is_stored_lowercase(tmp_path):
    env = make_env(
        tmp_path, write_policy(tmp_path), ODOO_MCP_BRIDGE_ALLOWED_LOGINS="Owner@Example.com"
    )
    assert load_write_config(env).base.allowed_logins == frozenset({OWNER})


# --------------------------------------------------------------------------
# 6. Production refusal and the staging content check
# --------------------------------------------------------------------------


def test_production_instance_is_refused(tmp_path):
    env = make_env(tmp_path, write_policy(tmp_path), ODOO_MCP_BRIDGE_INSTANCE="production")
    with pytest.raises(BridgeConfigError, match="staging only"):
        load_write_config(env)


@pytest.mark.parametrize("value", ["", "demo", "prod"])
def test_any_other_instance_label_is_refused(tmp_path, value):
    env = make_env(tmp_path, write_policy(tmp_path), ODOO_MCP_BRIDGE_INSTANCE=value)
    with pytest.raises(BridgeConfigError):
        load_write_config(env)


class _Client:
    def __init__(self, rows=None, error=None):
        self.rows, self.error, self.calls = rows, error, []

    def execute_method(self, model, method, *args, **kwargs):
        self.calls.append((model, method, args, kwargs))
        if self.error is not None:
            raise self.error
        return self.rows


@pytest.mark.parametrize(
    "rows",
    [
        [],
        None,
        [{"value": "False"}],
        [{"value": ""}],
        [{"value": None}],
        [{}],
        [{"value": "True"}, {"value": "True"}],
        ["True"],
    ],
    ids=["empty", "none", "false", "blank", "null", "no-value", "two-rows", "not-a-dict"],
)
def test_content_check_refuses_anything_but_one_true_row(rows):
    refusal = staging_content_refusal(_Client(rows))
    assert refusal is not None
    assert "neutralized" in refusal


def test_content_check_refuses_when_the_client_raises():
    refusal = staging_content_refusal(_Client(error=RuntimeError("secret detail")))
    assert refusal is not None
    assert "RuntimeError" in refusal
    assert "secret detail" not in refusal


@pytest.mark.parametrize("value", ["True", "true", "TRUE", " true ", "1"])
def test_content_check_accepts_a_single_neutralized_row(value):
    client = _Client([{"value": value}])
    assert staging_content_refusal(client) is None
    model, method, _, kwargs = client.calls[0]
    assert (model, method) == ("ir.config_parameter", "search_read")
    assert kwargs["domain"] == [["key", "=", "database.is_neutralized"]]


def test_validate_is_refused_before_any_write_when_the_content_check_fails(world):
    world.state.neutralized = [{"value": "False"}]
    args = {"model": "project.task", "operation": "write", "record_ids": [1], "values": {"stage_id": 2}}
    with signed_in():
        result = world.fn("validate_write")(ctx=world.ctx(), **args)
    assert result["success"] is False
    assert "neutralized" in result["error"]
    assert world.state.mutations() == []
    assert "fields_get" not in world.state.methods()
    assert world.app_ctx.write_approvals == {}
    assert world.bridge_audit()[-1]["outcome"] == "refused:instance"


def test_validate_is_refused_when_the_content_check_cannot_run(world):
    world.state.content_error = ConnectionError("down")
    with signed_in():
        result = world.fn("validate_write")(
            ctx=world.ctx(),
            model="project.task",
            operation="write",
            record_ids=[1],
            values={"stage_id": 2},
        )
    assert result["success"] is False
    assert "could not be confirmed as staging" in result["error"]
    assert world.state.mutations() == []


def test_execute_is_refused_before_the_prompt_when_the_content_check_fails(world):
    approval = world.validated_approval()  # checked while staging read as neutralized
    world.state.neutralized = []  # the instance now reads as something else
    ctx = world.ctx()
    result = execute(world, approval, ctx, wrapped=True)
    assert result["success"] is False
    assert "neutralized" in result["error"]
    assert ctx.elicits == []
    assert world.state.mutations() == []
    assert world.bridge_audit()[-1]["outcome"] == "refused:instance"


# --------------------------------------------------------------------------
# 7. Extras: client guard, approval owner, token lifetimes, token separation
# --------------------------------------------------------------------------


_REAL_EXECUTE = OdooClient._execute
_REAL_EXECUTE_ONCE = OdooClient._execute_once


@pytest.fixture
def transport(monkeypatch):
    """Replace the parent transport layer; any call that gets here reached 'the network'.

    Installed before the client is built because ``OdooClient.__init__`` makes a
    JSON-2 call; the list is emptied once the client exists.
    """
    reached = []

    def record(name):
        def fake(self, *args, **kwargs):
            reached.append((name, args))
            return True

        return fake

    for name in ("_execute", "_execute_once", "_json2_call"):
        monkeypatch.setattr(OdooClient, name, record(name))
    return reached


@pytest.fixture
def write_client(transport):
    client = build_user_write_client(
        url="https://odoo.example.com", db="exampledb", login=OWNER, key=KEY_A
    )
    transport.clear()
    return client


@pytest.mark.parametrize(
    "method",
    ["unlink", "action_confirm", "action_post", "message_post", "copy", "toggle_active", "sudo"],
)
def test_client_refuses_other_methods_before_any_network_call(write_client, transport, method):
    assert isinstance(write_client, BridgeWriteOdooClient)
    with pytest.raises(BridgeMethodRefused):
        write_client._json2_call("project.task", method, {"ids": [1]})
    with pytest.raises(BridgeMethodRefused):
        write_client._execute_once("project.task", method, ([1],), {})
    with pytest.raises(BridgeMethodRefused):
        write_client._execute("project.task", method, [1])
    with pytest.raises(BridgeMethodRefused):
        write_client.execute_method("project.task", method, [1])
    assert transport == []


@pytest.mark.parametrize("method", ["create", "write", "search_read", "read", "fields_get"])
def test_client_permits_create_write_and_reads(write_client, transport, method):
    assert write_client.execute_method("project.task", method, [1]) is True
    assert transport == [("_execute", ("project.task", method, [1]))]


@pytest.mark.parametrize("method", ["create", "write"])
def test_client_sends_create_and_write_as_json2_calls(write_client, monkeypatch, method):
    seen = []

    def fake_json2(self, model, name, payload):
        seen.append((model, name, payload))
        return True

    # the real _execute/_execute_once chain, with only the HTTP call replaced
    monkeypatch.setattr(OdooClient, "_execute", _REAL_EXECUTE)
    monkeypatch.setattr(OdooClient, "_execute_once", _REAL_EXECUTE_ONCE)
    monkeypatch.setattr(OdooClient, "_json2_call", fake_json2)
    args = ([1], {"stage_id": 2}) if method == "write" else ([{"name": "x"}],)
    assert write_client.execute_method("project.task", method, *args) is True
    assert [(m, n) for m, n, _ in seen] == [("project.task", method)]
    payload = seen[0][2]
    if method == "write":
        assert payload["ids"] == [1] and payload["vals"] == {"stage_id": 2}
    else:
        assert payload["vals_list"] == [{"name": "x"}]


def test_runtime_binds_an_approval_to_its_validator(world):
    runtime = world.runtime
    runtime.bind_approval("tok-1", 7)
    assert runtime.approval_owner("tok-1") == 7
    assert runtime.approval_owner("unknown") is None
    runtime.bind_approval("tok-1", 7)  # the same validator again keeps it
    assert runtime.approval_owner("tok-1") == 7


def test_an_approval_two_users_validated_belongs_to_neither(world):
    runtime = world.runtime
    runtime.bind_approval("tok-1", 7)
    runtime.bind_approval("tok-1", 9)
    assert runtime.approval_owner("tok-1") not in (7, 9)


def test_bare_capability_is_audited_as_bare_as_form_on_the_bridge_only():
    ctx = SimpleNamespace(client_capabilities=BARE, protocol_version=MODERN)
    tools_write.configure_write_bridge_confirmation()
    assert tools_write._client_elicitation_posture(ctx).startswith("bare-as-form")
    tools_write.reset_write_bridge_confirmation()
    assert tools_write._client_elicitation_posture(ctx).startswith("declared-empty")


def test_runtime_forgets_expired_bindings(world, monkeypatch):
    runtime = world.runtime
    runtime.bind_approval("tok-1", 7)
    real = time.time()
    monkeypatch.setattr(time, "time", lambda: real + runtime.approval_ttl_seconds + 1)
    assert runtime.approval_owner("tok-1") is None


def test_runtime_bounds_the_number_of_bound_approvals(world):
    runtime = world.runtime
    runtime.max_bound_approvals = 3
    for i in range(5):
        runtime.bind_approval(f"t{i}", i)
    assert runtime.approval_owner("t0") is None
    assert runtime.approval_owner("t4") == 4
    assert len(runtime._owners) == 3


def test_an_approval_validated_by_one_user_is_refused_for_another(world):
    approval = world.validated_approval(uid=1, login=OWNER, key=KEY_A)
    ctx = world.ctx()
    result = execute(world, approval, ctx, wrapped=True, uid=2, login=OTHER, key=KEY_B)
    assert result["success"] is False
    assert "not validated by the signed-in user" in result["error"]
    assert ctx.elicits == []
    assert world.state.mutations() == []
    assert world.bridge_audit()[-1]["outcome"] == "refused:owner"
    # the validator can still use it
    allowed = execute(world, approval, world.ctx(), wrapped=True, uid=1)
    assert allowed["success"] is True
    assert len(world.state.mutations()) == 1


def test_an_unvalidated_token_is_refused_by_the_wrapper(world):
    with signed_in():
        preview = world.fn("preview_write")(
            model="project.task", operation="write", record_ids=[1], values={"stage_id": 2}
        )
    ctx = world.ctx()
    result = execute(world, preview["approval"], ctx, wrapped=True)
    assert result["success"] is False
    assert "call validate_write first" in result["error"]
    assert ctx.elicits == []
    assert world.state.mutations() == []


@pytest.fixture
def provider_pair(tmp_path):
    clock = [1_800_000_000.0]
    seal_key = bytes(range(32))
    common = {
        "seal_key": seal_key,
        "public_url": "https://write.example.com",
        "verifier": lambda login, key: 1,
        "allow_localhost_redirects": True,
        "clock": lambda: clock[0],
    }
    write = WriteBridgeOAuthProvider(
        access_ttl=ACCESS_TTL_SECONDS,
        refresh_ttl=12 * 3600,
        instance=f"staging{TOKEN_INSTANCE_SUFFIX}",
        state_dir=tmp_path / "write-state",
        **common,
    )
    read = BridgeOAuthProvider(
        instance="staging", state_dir=tmp_path / "read-state", **common
    )
    return SimpleNamespace(write=write, read=read, clock=clock, seal_key=seal_key)


def test_write_provider_issues_short_tokens(provider_pair):
    token = provider_pair.write._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    assert token.expires_in == 1800
    now = int(provider_pair.clock[0])
    access = unseal(provider_pair.seal_key, token.access_token)
    refresh = unseal(provider_pair.seal_key, token.refresh_token)
    assert access["exp"] == now + 1800
    assert refresh["exp"] <= now + 12 * 3600
    assert access["instance"] == refresh["instance"] == "staging-write"
    assert access["jti"] != refresh["jti"]


def test_built_provider_uses_the_configured_lifetimes(world):
    provider = world.build.provider
    assert isinstance(provider, WriteBridgeOAuthProvider)
    assert provider.instance == "staging-write"
    assert provider.access_ttl == 1800
    assert provider.refresh_ttl == 8 * 3600
    token = provider._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    assert token.expires_in == 1800


def test_access_token_expires_after_thirty_minutes(provider_pair):
    token = provider_pair.write._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    assert run(provider_pair.write.load_access_token(token.access_token)) is not None
    provider_pair.clock[0] += 1801
    assert run(provider_pair.write.load_access_token(token.access_token)) is None


def test_a_write_token_is_rejected_by_a_read_provider_with_the_same_key(provider_pair):
    token = provider_pair.write._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    assert run(provider_pair.write.load_access_token(token.access_token)) is not None
    assert run(provider_pair.read.load_access_token(token.access_token)) is None
    client = SimpleNamespace(client_id="c")
    assert run(provider_pair.write.load_refresh_token(client, token.refresh_token)) is not None
    assert run(provider_pair.read.load_refresh_token(client, token.refresh_token)) is None


def test_a_read_token_is_rejected_by_the_write_provider(provider_pair):
    token = provider_pair.read._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    assert run(provider_pair.read.load_access_token(token.access_token)) is not None
    assert run(provider_pair.write.load_access_token(token.access_token)) is None


# --------------------------------------------------------------------------
# Review fixes: write_acl pin, sign-in life, sign-in text, transport, prompt
# --------------------------------------------------------------------------


def test_build_pins_the_startup_write_acl_scope(world):
    from odoo_mcp import write_acl

    assert write_acl.write_acl_posture()["startup_scope_pinned"] is True


def test_widening_the_policy_file_while_running_does_not_widen_the_scope(world):
    from odoo_mcp import write_acl

    policy = world.env["ODOO_MCP_FIELD_POLICY_FILE"]
    instance = srv.resolve_default_instance_name()
    wide = {"model": "res.users", "operation": "write", "values": {"name": "x"}, "record_ids": [2]}

    def refusal():
        return write_acl.current_write_acl().check_write(
            instance, wide["model"], wide["operation"],
            values=wide["values"], record_ids=wide["record_ids"],
        )

    assert refusal() is not None
    with open(policy, encoding="utf-8") as fh:
        data = json.load(fh)
    for scope in data["write_acl"].values():
        scope["res.users"] = {
            "operations": {
                "write": {"fields": ["name"], "max_records": 100},
                "unlink": {"fields": [], "max_records": 100},
            }
        }
    with open(policy, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    assert refusal() is not None
    assert write_acl.current_write_acl().check_write(
        instance, "res.users", "unlink", record_ids=[2]
    ) is not None


def test_build_refuses_when_the_write_acl_cannot_be_pinned(
    tmp_path, monkeypatch, restore_global_mcp
):
    import odoo_mcp.bridge.write_app as write_app_module

    def broken():
        return ["[odoo-mcp] WRITE ACL ERROR: broken"], WriteAclError("broken")

    monkeypatch.setattr(write_app_module, "report_write_acl", broken)
    with pytest.raises(BridgeConfigError, match="pinned"):
        _build_with(tmp_path, monkeypatch, restore_global_mcp, WRITE_ACL)


@pytest.mark.parametrize("host", ["0.0.0.0", "10.0.0.5", "::"])
def test_a_non_loopback_listen_address_refuses(tmp_path, host):
    env = make_env(tmp_path, write_policy(tmp_path), ODOO_MCP_BRIDGE_HOST=host)
    with pytest.raises(BridgeConfigError, match="loopback"):
        load_write_config(env)


@pytest.mark.parametrize(
    "name",
    [
        "ODOO_MCP_BRIDGE_ALLOW_LOCALHOST_REDIRECTS",
        "ODOO_MCP_BRIDGE_ALLOWED_REDIRECT_HOSTS",
        "ODOO_MCP_BRIDGE_TRUSTED_PROXIES",
        "ODOO_MCP_BRIDGE_ALLOWED_ORIGINS",
        "ODOO_VERIFY_SSL",
    ],
)
def test_sign_in_and_transport_widening_variables_are_forbidden(name):
    assert name in WRITE_FORBIDDEN_ENV


def _refresh(provider, token):
    client = SimpleNamespace(client_id="c")
    loaded = run(provider.load_refresh_token(client, token.refresh_token))
    if loaded is None:
        return None
    return run(provider.exchange_refresh_token(client, loaded, []))


def test_refresh_keeps_the_original_sign_in_end(provider_pair):
    write, clock = provider_pair.write, provider_pair.clock
    signed_in = int(clock[0])
    first = write._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    clock[0] += 7 * 3600
    second = _refresh(write, first)
    assert second is not None
    refresh = unseal(provider_pair.seal_key, second.refresh_token)
    assert refresh["sat"] == signed_in
    assert refresh["exp"] == signed_in + 12 * 3600


def test_access_token_never_outlives_the_sign_in(provider_pair):
    write, clock = provider_pair.write, provider_pair.clock
    signed_in = int(clock[0])
    first = write._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    clock[0] += 12 * 3600 - 600
    late = _refresh(write, first)
    assert late is not None
    access = unseal(provider_pair.seal_key, late.access_token)
    assert access["exp"] == signed_in + 12 * 3600
    assert late.expires_in == 600


def test_a_sign_in_cannot_be_renewed_past_its_end(provider_pair):
    write, clock = provider_pair.write, provider_pair.clock
    token = write._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    for _ in range(5):
        clock[0] += 3 * 3600 - 60
        renewed = _refresh(write, token)
        if renewed is None:
            break
        token = renewed
    assert int(clock[0]) - 1_800_000_000 > 12 * 3600 - 300
    clock[0] = 1_800_000_000 + 12 * 3600 + 1
    assert _refresh(write, token) is None
    assert run(write.load_access_token(token.access_token)) is None


def test_a_refresh_token_without_a_sign_in_time_is_refused(provider_pair):
    from odoo_mcp.bridge.seal import seal

    token = provider_pair.write._issue("c", 1, OWNER, KEY_A, ["odoo.read"])
    payload = unseal(provider_pair.seal_key, token.refresh_token)
    payload.pop("sat")
    forged = SimpleNamespace(refresh_token=seal(provider_pair.seal_key, payload))
    assert _refresh(provider_pair.write, forged) is None


def _form_text(provider):
    pending = SimpleNamespace(
        client_id="c",
        params=SimpleNamespace(redirect_uri="https://claude.ai/api/callback"),
        csrf="token",
    )
    return bytes(provider._form("req", pending).body).decode("utf-8")


def test_sign_in_page_says_it_changes_records(provider_pair):
    write_text = _form_text(provider_pair.write)
    assert "read-only" not in write_text
    assert "change records" in write_text
    assert "one hour" not in write_text
    assert "30 minutes" in write_text
    read_text = _form_text(provider_pair.read)
    assert "read-only access" in read_text


def test_sign_in_page_refuses_to_render_if_the_shared_text_moved(provider_pair, monkeypatch):
    import odoo_mcp.bridge.write_app as write_app_module

    monkeypatch.setattr(
        write_app_module,
        "SIGNIN_TEXT_REPLACEMENTS",
        (("text that is not on the form", "x"),),
    )
    with pytest.raises(RuntimeError, match="sign-in form changed"):
        _form_text(provider_pair.write)


def test_bridge_prompt_shows_long_values_and_counts_what_it_leaves_out():
    tools_write.configure_write_bridge_confirmation()
    medium = "a" * 1500
    assert tools_write._render_value(medium) == json.dumps(medium)
    long = "b" * 2600
    shown = tools_write._render_value(long)
    assert shown.startswith(json.dumps(long)[:2000])
    assert shown.endswith(f"[{len(json.dumps(long)) - 2000} more characters not shown]")


def test_stdio_prompt_value_cap_is_unchanged():
    tools_write.reset_write_bridge_confirmation()
    shown = tools_write._render_value("c" * 200)
    assert shown == json.dumps("c" * 200)[:80] + "..."
