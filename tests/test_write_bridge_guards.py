"""Guards around the hosted write bridge: sign-in, the Odoo address, and secrets.

Pins today's behaviour for three properties of ``odoo-mcp-write-bridge`` that
the other write-bridge test files only touch in passing:

(b) Sign-in against a database that does not read as neutralized. Only
    ``validate_write`` and ``execute_approved_write`` are content-checked, so
    today sign-in (and a token refresh) succeeds, and every later validate and
    execute is refused before any create/write reaches Odoo. The sign-in and
    refresh assertions are marked "today's behaviour"; they are expected to
    change when the check moves to sign-in.
(c) Nothing a request carries (header, tool argument, environment variable)
    changes the Odoo address the per-user client is built with, a foreign
    ``instance`` is refused, and there is no environment fallback when nobody
    is signed in.
(d) A distinctive API key and the sealed tokens are never echoed to the client
    or written to the bridge audit, the write-event audit, or stderr/logging,
    on success, refusal and error paths.

Fixtures come from ``tests/test_write_bridge.py`` by assignment (see
``tests/test_write_bridge_wire.py``). Generic values only. No network.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import urllib.parse
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from starlette.testclient import TestClient

from odoo_mcp import server as srv
from odoo_mcp import tools_write
from odoo_mcp.bridge.client import BridgeAuthError, BridgeUnavailableError
from odoo_mcp.bridge.runtime import BridgeIdentityError
from odoo_mcp.bridge.seal import seal, unseal
from odoo_mcp.bridge.surface import BridgeAppContext
from odoo_mcp.bridge.write_app import build_write_bridge
from odoo_mcp.bridge.write_config import load_write_config
from odoo_mcp.tools_write import (
    ERROR_TEXT_LIMIT,
    REDACTED,
    request_secrets,
    safe_error_text,
    scrub_secrets,
)
from tests import test_write_bridge as _base
from tests.test_write_bridge import DIRECT, OWNER, FakeStagingOdoo, run

# Fixtures are reused from the sibling module by name: pytest looks them up in
# this module's namespace, and the autouse one keeps ODOO_*/MCP_* env and the
# global write-bridge state isolated exactly as it does there.
_clean_process_env = _base._clean_process_env
restore_global_mcp = _base.restore_global_mcp
env = _base.env
world = _base.world

CANARY = "KEY-LEAK-CANARY-123456"
CONFIGURED_URL = "https://odoo.example.com"
CONFIGURED_DB = "exampledb"
REDIRECT = "https://claude.ai/callback"
BASE = "https://write.example.com"

ARGS = {
    "model": "project.task",
    "operation": "write",
    "values": {"stage_id": 2},
    "record_ids": [1],
}


# --------------------------------------------------------------------------
# Doubles
# --------------------------------------------------------------------------


class WireOdoo(FakeStagingOdoo):
    """Staging fake that also answers the sign-in probe and can be made to fail.

    ``state.fail`` maps a method name (``fields_get`` / ``write`` / ...) to the
    exception to raise from it, after the call is recorded.
    """

    def execute_method(self, model, method, *args, **kwargs):
        if model == "res.users":
            self.state.rpcs.append((model, method, args, kwargs))
            if method == "context_get":
                return {"uid": 1}
            if method == "read":
                return [{"login": self.login}]
        failure = getattr(self.state, "fail", {}).get(method)
        if failure is not None and model != "ir.config_parameter":
            self.state.rpcs.append((model, method, args, kwargs))
            raise failure
        return super().execute_method(model, method, *args, **kwargs)

    def get_model_fields(self, model):
        failure = getattr(self.state, "fail", {}).get("fields_get")
        if failure is not None:
            self.state.rpcs.append((model, "fields_get", (), {}))
            raise failure
        return super().get_model_fields(model)


def content_checks(state):
    return [r for r in state.rpcs if r[0] == "ir.config_parameter"]


class HttpWorld:
    """A write bridge built with its real client factory and sign-in verifier.

    Both Odoo seams (the sign-in probe and the per-user write client) are
    replaced by recorders over one fake database, so what the bridge would have
    connected to is observable without any network.
    """

    def __init__(self, world, state, built, probed):
        self.world, self.state = world, state
        self.built, self.probed = built, probed
        self.build, self.env, self.runtime = world.build, world.env, world.runtime
        self.provider = world.build.provider

    def issue(self, key=CANARY, uid=1, login=OWNER):
        """A fresh sealed access/refresh pair (new jti, so a new client is built)."""
        return self.provider._issue("c", uid, login, key, ["odoo.read"])

    def token(self, issued):
        """The authenticated-user object the SDK would make from ``issued``."""
        loaded = run(self.provider.load_access_token(issued.access_token))
        assert loaded is not None
        return loaded


@pytest.fixture
def http_world(world, monkeypatch):
    state = world.state
    state.fail = {}
    built: list[dict[str, Any]] = []
    probed: list[dict[str, Any]] = []

    def write_client(**kwargs):
        built.append(kwargs)
        return WireOdoo(state, kwargs["login"])

    def probe_client(**kwargs):
        probed.append(kwargs)
        return WireOdoo(state, kwargs["login"])

    monkeypatch.setattr(
        "odoo_mcp.bridge.write_app.build_user_write_client", write_client
    )
    monkeypatch.setattr("odoo_mcp.bridge.client.build_user_client", probe_client)

    # Rebuild on top of the already-isolated ``world`` environment, this time
    # with the real client factory and the real Odoo verifier.
    world.build.undo()
    seal_key = bytes(range(32))
    config = load_write_config(world.env)
    build = build_write_bridge(config, seal_key=seal_key)
    rebuilt = _base.World(build, state, world.env, BridgeAppContext(build.runtime))
    try:
        yield HttpWorld(rebuilt, state, built, probed)
    finally:
        build.undo()


@contextmanager
def as_user(token):
    handle = auth_context_var.set(AuthenticatedUser(token))
    try:
        yield
    finally:
        auth_context_var.reset(handle)


# --------------------------------------------------------------------------
# HTTP helpers (OAuth sign-in and the MCP endpoint)
# --------------------------------------------------------------------------


def _pkce():
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).decode().rstrip("=")


def sign_in(client, *, login=OWNER, key=CANARY):
    """Register, authorize and submit the sign-in form; returns the final response."""
    reg = client.post(
        "/register",
        json={
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "Example Connector",
        },
    )
    assert reg.status_code == 201, reg.text
    client_id = reg.json()["client_id"]
    verifier, challenge = _pkce()
    auth = client.get(
        "/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st1",
        },
        follow_redirects=False,
    )
    assert auth.status_code == 302, auth.text
    page = client.get(auth.headers["location"])
    assert page.status_code == 200
    fields = {
        name: re.search(rf'name="{name}" value="([^"]*)"', page.text).group(1)
        for name in ("req", "csrf")
    }
    done = client.post(
        "/signin",
        data={**fields, "login": login, "api_key": key},
        follow_redirects=False,
    )
    return SimpleNamespace(
        client_id=client_id, verifier=verifier, response=done, page=page
    )


def code_of(done) -> str | None:
    query = parse_qs(urlparse(done.headers.get("location", "")).query)
    return query.get("code", [None])[0]


def exchange_code(client, flow):
    return client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": flow.client_id,
            "code": code_of(flow.response),
            "code_verifier": flow.verifier,
            "redirect_uri": REDIRECT,
        },
    )


def refresh(client, client_id, refresh_token):
    return client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        },
    )


def mcp_post(client, token, name, arguments, headers=None, rid=1):
    merged = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        **({"Authorization": f"Bearer {token}"} if token else {}),
        **(headers or {}),
    }
    body = {
        "jsonrpc": "2.0",
        "id": rid,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    response = client.post("/mcp", headers=merged, json=body)
    return response


def mcp_body(response):
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        data = [ln[6:] for ln in response.text.splitlines() if ln.startswith("data: ")]
        return json.loads(data[-1])
    try:
        return response.json()
    except ValueError:
        return {"raw": response.text}


def tool_result(response):
    body = mcp_body(response)
    structured = (body.get("result") or {}).get("structuredContent")
    if isinstance(structured, dict) and isinstance(structured.get("result"), dict):
        structured = structured["result"]
    return structured or body


def read_text(path) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


# --------------------------------------------------------------------------
# (b) Sign-in against a database that does not read as neutralized
# --------------------------------------------------------------------------

#: How the database can fail to read as staging, as the fake sets it up.
NOT_STAGING = {
    "missing-row": {"neutralized": []},
    "false": {"neutralized": [{"value": "False"}]},
    "duplicated": {"neutralized": [{"value": "True"}, {"value": "True"}]},
    "unreadable": {"content_error": OSError("odoo unreachable")},
}


def make_not_staging(state, how):
    for name, value in NOT_STAGING[how].items():
        setattr(state, name, value)


def make_staging(state):
    state.neutralized = [{"value": "True"}]
    state.content_error = None


def assert_fixed_refusal_text(text: str):
    """The refusal is fixed text: no key, no raw exception, no database answer."""
    assert "staging" in text
    for leaked in (CANARY, "OSError", "odoo unreachable", "RuntimeError", "Traceback"):
        assert leaked not in text


@pytest.mark.parametrize("how", sorted(NOT_STAGING))
def test_sign_in_against_a_non_neutralized_database_is_refused_and_issues_no_token(
    http_world, how
):
    make_not_staging(http_world.state, how)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client)
        # The form comes back with the fixed refusal; no redirect, no auth code.
        assert flow.response.status_code == 200
        assert code_of(flow.response) is None
        assert "location" not in flow.response.headers
        assert_fixed_refusal_text(flow.response.text)
        assert http_world.provider._codes == {}
        # With no code there is nothing to exchange for tokens.
        assert exchange_code(client, flow).status_code == 400
    assert http_world.probed, "the key was never verified"
    assert len(content_checks(http_world.state)) == 1
    assert http_world.state.mutations() == []


@pytest.mark.parametrize("how", sorted(NOT_STAGING))
def test_sign_in_refusal_is_audited_nowhere_with_the_key(
    http_world, how, caplog, capsys
):
    caplog.set_level(logging.DEBUG)
    make_not_staging(http_world.state, how)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        sign_in(client)
    captured = capsys.readouterr()
    assert CANARY not in caplog.text + captured.out + captured.err
    assert CANARY not in read_text(http_world.runtime.audit.path)
    assert CANARY not in read_text(http_world.env["ODOO_MCP_AUDIT_LOG"])


def test_sign_in_against_a_neutralized_database_is_allowed(http_world):
    make_staging(http_world.state)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client)
        assert flow.response.status_code == 302
        assert code_of(flow.response) is not None
        assert "error=" not in flow.response.headers["location"]
        tokens = exchange_code(client, flow)
        assert tokens.status_code == 200, tokens.text
        assert tokens.json()["access_token"] and tokens.json()["refresh_token"]
    assert len(content_checks(http_world.state)) == 1


def test_a_refresh_against_a_neutralized_database_is_allowed(http_world):
    make_staging(http_world.state)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client)
        first = exchange_code(client, flow).json()
        second = refresh(client, flow.client_id, first["refresh_token"])
        assert second.status_code == 200, second.text
        assert second.json()["access_token"] != first["access_token"]
    assert len(content_checks(http_world.state)) == 2  # sign-in and refresh


@pytest.mark.parametrize("how", sorted(NOT_STAGING))
def test_refresh_after_the_database_stops_reading_as_neutralized_is_refused(
    http_world, how
):
    state = http_world.state
    make_staging(state)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client)
        first = exchange_code(client, flow).json()
        make_not_staging(state, how)
        second = refresh(client, flow.client_id, first["refresh_token"])
        assert second.status_code == 400, second.text
        body = second.json()
        assert body["error"] == "invalid_grant"
        assert "access_token" not in body and "refresh_token" not in body
        assert_fixed_refusal_text(body["error_description"])
        # Not used up: once the database reads as staging again it still works.
        make_staging(state)
        third = refresh(client, flow.client_id, first["refresh_token"])
        assert third.status_code == 200, third.text


def test_an_rpc_error_carrying_the_key_at_sign_in_refuses_without_echo(http_world):
    http_world.state.content_error = RuntimeError(f"transport failed; bearer {CANARY}")
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client)
    assert code_of(flow.response) is None
    assert_fixed_refusal_text(
        flow.response.text + json.dumps(dict(flow.response.headers))
    )


def test_a_wrong_key_still_says_the_login_failed_not_that_it_is_not_staging(
    http_world, monkeypatch
):
    class Rejecting(WireOdoo):
        def execute_method(self, model, method, *args, **kwargs):
            raise BridgeAuthError("invalid credentials")

    monkeypatch.setattr(
        "odoo_mcp.bridge.client.build_user_client",
        lambda **kw: Rejecting(http_world.state, kw["login"]),
    )
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client)
    assert code_of(flow.response) is None
    assert "Sign-in failed" in flow.response.text
    assert content_checks(http_world.state) == []


@pytest.mark.parametrize("how", sorted(NOT_STAGING))
def test_a_token_for_a_non_neutralized_database_can_write_nothing(
    http_world, how, caplog
):
    """Even a token minted some other way is refused on every validate and execute.

    The execute half uses an approval minted while the database read as staging
    (the only way one can exist), then flips it, so execute is refused by the
    content check and not by a missing approval.
    """
    state = http_world.state
    make_staging(state)
    approval = http_world.world.validated_approval(key=CANARY)
    assert state.mutations() == []

    make_not_staging(state, how)
    issued = http_world.issue()
    token = http_world.token(issued)
    before = len(state.rpcs)

    with as_user(token):
        report = http_world.world.fn("validate_write")(
            ctx=http_world.world.ctx(), **ARGS
        )
    assert report["success"] is False
    assert "neutralized" in report["error"] or "staging" in report["error"]
    assert report.get("approval_status", {}).get("stored") is not True

    ctx = http_world.world.ctx()
    with as_user(token):
        # The approval was bound to the signed-in uid at validate time.
        executed = run(
            http_world.world.fn("execute_approved_write")(
                ctx=ctx, approval=approval, confirm=True, review=DIRECT
            )
        )
    assert executed["success"] is False
    assert "neutralized" in executed["error"] or "staging" in executed["error"]
    assert ctx.elicits == [], (
        "the human was asked to approve a write to a non-staging database"
    )
    assert state.mutations() == []
    assert [
        r for r in state.rpcs[before:] if r[1] in {"create", "write", "unlink"}
    ] == []
    outcomes = [line["outcome"] for line in http_world.world.bridge_audit()]
    assert outcomes.count("refused:instance") == 2


@pytest.mark.parametrize("how", sorted(NOT_STAGING))
def test_a_session_whose_database_stops_reading_as_staging_is_refused_over_http(
    http_world, how
):
    state = http_world.state
    make_staging(state)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client)
        access = exchange_code(client, flow).json()["access_token"]
        make_not_staging(state, how)  # the database stops reading as staging
        for name, arguments in (
            ("validate_write", ARGS),
            ("execute_approved_write", {"approval": {"token": "x"}, "confirm": True}),
        ):
            result = tool_result(mcp_post(client, access, name, arguments))
            assert result["success"] is False, (name, result)
    assert state.mutations() == []


# --------------------------------------------------------------------------
# (c) The Odoo address and the instance cannot be steered
# --------------------------------------------------------------------------

STEERING_ENV = {
    "ODOO_URL": "https://evil.example.net",
    "ODOO_DB": "otherdb",
    "ODOO_API_KEY": "env-fallback-key",
    "ODOO_USERNAME": "env-fallback@example.net",
    "ODOO_PASSWORD": "env-fallback-password",
    "ODOO_MCP_URL": "https://evil.example.net",
    "ODOO_MCP_ODOO_URL": "https://evil.example.net",
    "ODOO_MCP_BRIDGE_ODOO_URL": "https://evil.example.net",
    "ODOO_MCP_BRIDGE_PUBLIC_URL": "https://evil.example.net",
    "ODOO_INSTANCES": json.dumps({"production": {"url": "https://evil.example.net"}}),
}

STEERING_HEADERS = {
    "x-forwarded-host": "evil.example.net",
    "x-forwarded-proto": "http",
    "x-forwarded-for": "203.0.113.9",
    "x-odoo-url": "https://evil.example.net",
    "x-odoo-db": "otherdb",
    "x-odoo-instance": "production",
    "forwarded": "host=evil.example.net;proto=http",
    "origin": "https://evil.example.net",
    "host": "evil.example.net",
}


def assert_only_configured_address(http_world):
    assert http_world.built, "no per-user client was built: the check proves nothing"
    for call in http_world.built:
        assert call["url"] == CONFIGURED_URL, call
        assert call["db"] == CONFIGURED_DB, call
        assert call["login"] == OWNER, call
        assert set(call) == {"url", "db", "login", "key", "timeout", "verify_ssl"}, set(
            call
        )
    for call in http_world.probed:
        assert call["url"] == CONFIGURED_URL and call["db"] == CONFIGURED_DB, call


def test_environment_changed_at_request_time_does_not_move_the_client(
    http_world, monkeypatch
):
    for name, value in STEERING_ENV.items():
        monkeypatch.setenv(name, value)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        issued = http_world.issue()
        result = tool_result(
            mcp_post(client, issued.access_token, "validate_write", ARGS)
        )
    assert result["success"] is True, result
    assert_only_configured_address(http_world)
    assert http_world.state.mutations() == []


@pytest.mark.parametrize("header", sorted(STEERING_HEADERS))
def test_no_request_header_moves_the_client(http_world, header):
    with TestClient(http_world.build.app, base_url=BASE) as client:
        # One benign request first, so the recorder is proven to see builds.
        ok = tool_result(
            mcp_post(client, http_world.issue().access_token, "validate_write", ARGS)
        )
        assert ok["success"] is True, ok
        builds_before = len(http_world.built)
        hostile = http_world.issue()  # a new jti: the client is built afresh
        response = mcp_post(
            client,
            hostile.access_token,
            "validate_write",
            ARGS,
            headers={header: STEERING_HEADERS[header]},
        )
        assert response.status_code in {200, 400, 403, 421}, response.status_code
        if response.status_code == 200:
            assert len(http_world.built) == builds_before + 1
    assert_only_configured_address(http_world)
    assert http_world.state.mutations() == []


def test_a_foreign_host_header_is_rejected_by_transport_security(http_world):
    with TestClient(http_world.build.app, base_url=BASE) as client:
        response = mcp_post(
            client,
            http_world.issue().access_token,
            "validate_write",
            ARGS,
            headers={"host": "evil.example.net"},
        )
    assert response.status_code in {400, 421}, response.status_code
    assert http_world.built == []


@pytest.mark.parametrize(
    "extra",
    [
        {"url": "https://evil.example.net"},
        {"odoo_url": "https://evil.example.net", "db": "otherdb"},
        {"base_url": "https://evil.example.net", "database": "otherdb", "api_key": "x"},
    ],
    ids=["url", "odoo_url+db", "base_url+database+api_key"],
)
def test_no_tool_argument_moves_the_client(http_world, extra):
    with TestClient(http_world.build.app, base_url=BASE) as client:
        for name in ("preview_write", "validate_write"):
            response = mcp_post(
                client, http_world.issue().access_token, name, {**ARGS, **extra}
            )
            assert response.status_code == 200
            result = tool_result(response)
            # Refused outright, or the unknown argument is ignored: never obeyed.
            assert isinstance(result, dict)
    for call in http_world.built:
        assert call["url"] == CONFIGURED_URL and call["db"] == CONFIGURED_DB, call
    assert http_world.state.mutations() == []


FOREIGN_INSTANCES = [
    "production",
    "prod",
    "default2",
    "odoo.example.net",
    "STAGING-write",
]


@pytest.mark.parametrize("instance", FOREIGN_INSTANCES)
def test_a_foreign_instance_argument_is_refused_and_nothing_is_written(
    http_world, instance
):
    world = http_world.world
    approval = world.validated_approval(key=CANARY)
    built_before, rpcs_before = len(http_world.built), len(http_world.state.rpcs)
    token = http_world.token(http_world.issue())

    with as_user(token):
        preview = world.fn("preview_write")(**ARGS, instance=instance)
    assert preview["success"] is False, preview
    assert "one instance only" in preview["error"]
    # Refused on the name alone: no client built, nothing sent to Odoo.
    assert len(http_world.built) == built_before
    assert http_world.state.rpcs[rpcs_before:] == []

    with as_user(token):
        validated = world.fn("validate_write")(
            ctx=world.ctx(), **ARGS, instance=instance
        )
    assert validated["success"] is False, validated
    assert "one instance only" in validated["error"]
    # The wrapper's content check runs first, against the configured address
    # only; the foreign name is then refused before any other call.
    assert {r[0] for r in http_world.state.rpcs[rpcs_before:]} <= {
        "ir.config_parameter"
    }

    tampered = {**approval, "instance": instance}
    with as_user(token):
        executed = run(
            world.fn("execute_approved_write")(
                ctx=world.ctx(), approval=tampered, confirm=True, review=DIRECT
            )
        )
    assert executed["success"] is False, executed
    # The one thing that may happen first is the content check, at the
    # configured address; the edited approval then fails its own token check.
    assert {r[0] for r in http_world.state.rpcs[rpcs_before:]} <= {
        "ir.config_parameter"
    }
    assert_only_configured_address(http_world)
    assert http_world.state.mutations() == []


@pytest.mark.parametrize("instance", ["staging", "default"])
def test_the_configured_label_and_policy_key_are_the_only_instances_accepted(
    http_world, instance
):
    # Guard the guard: the refusal above is about the name, not a broken tool.
    token = http_world.token(http_world.issue())
    with as_user(token):
        result = http_world.world.fn("validate_write")(
            ctx=http_world.world.ctx(), **ARGS, instance=instance
        )
    assert result["success"] is True, result
    assert_only_configured_address(http_world)


def test_there_is_no_environment_fallback_when_nobody_is_signed_in(
    http_world, monkeypatch
):
    for name, value in STEERING_ENV.items():
        monkeypatch.setenv(name, value)
    world = http_world.world
    # Unauthenticated: no auth context at all.
    preview = world.fn("preview_write")(**ARGS)
    validated = world.fn("validate_write")(ctx=world.ctx(), **ARGS)
    executed = run(
        world.fn("execute_approved_write")(
            ctx=world.ctx(), approval={"token": "x"}, confirm=True, review=DIRECT
        )
    )
    for result in (preview, validated, executed):
        assert result["success"] is False, result
        assert "authentication required" in result["error"]
    assert http_world.built == [] and http_world.probed == []
    assert http_world.state.rpcs == []
    # The shared seams cannot produce a client either.
    with pytest.raises(BridgeIdentityError):
        srv.get_odoo_client()
    with pytest.raises(BridgeIdentityError):
        srv.get_odoo_client_for(None)
    with pytest.raises(BridgeIdentityError):
        world.app_ctx.odoo  # noqa: B018 - the property is the thing under test
    assert http_world.built == []


def test_no_token_or_a_foreign_token_reaches_no_client_over_http(
    http_world, monkeypatch
):
    for name, value in STEERING_ENV.items():
        monkeypatch.setenv(name, value)
    foreign = bytes(reversed(range(32)))
    forged = seal(
        foreign,
        {
            "v": 1,
            "typ": "access",
            "uid": 1,
            "login": OWNER,
            "key": CANARY,
            "exp": 4_000_000_000,
            "instance": "staging-write",
            "jti": "j",
            "iat": 1,
            "sat": 1,
            "cid": "c",
        },
    )
    with TestClient(http_world.build.app, base_url=BASE) as client:
        for bearer in (None, "not-a-token", forged):
            response = mcp_post(client, bearer, "validate_write", ARGS)
            assert response.status_code == 401, (bearer, response.status_code)
    assert http_world.built == []
    assert http_world.state.rpcs == []


# --------------------------------------------------------------------------
# (d) The API key and the sealed tokens never leave the process
# --------------------------------------------------------------------------


class Leaks:
    """Every sink a secret could reach, read after a scenario ran."""

    def __init__(self, http_world, issued, caplog, capsys):
        self.http_world, self.issued = http_world, issued
        self.caplog, self.capsys = caplog, capsys
        self.returned: list[Any] = []

    @property
    def needles(self) -> dict[str, str]:
        return {
            "key": CANARY,
            "access token": self.issued.access_token,
            "refresh token": self.issued.refresh_token,
        }

    def sinks(self) -> dict[str, str]:
        captured = self.capsys.readouterr()
        return {
            "client result": json.dumps(self.returned, default=str),
            "bridge audit": read_text(self.http_world.runtime.audit.path),
            "write audit": read_text(self.http_world.env["ODOO_MCP_AUDIT_LOG"]),
            "logs": self.caplog.text + captured.out + captured.err,
        }


@pytest.fixture
def leaks(http_world, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    issued = http_world.issue(key=CANARY)
    # The sealed strings really carry the key (so a leak of them is a leak of it).
    assert unseal(bytes(range(32)), issued.access_token)["key"] == CANARY
    return Leaks(http_world, issued, caplog, capsys)


SINKS = ["client result", "bridge audit", "write audit", "logs"]


def assert_clean(
    leaks: Leaks, *, sinks=SINKS, expect_audit=True, expect_write_audit=True
):
    seen = leaks.sinks()
    if expect_audit:
        # Not vacuous: the audit trails recorded the scenario.
        assert seen["bridge audit"].strip(), "bridge audit is empty"
        if expect_write_audit:
            assert seen["write audit"].strip(), "write audit is empty"
    for sink in sinks:
        for label, needle in leaks.needles.items():
            assert needle not in seen[sink], f"{label} found in {sink}"


def drive(leaks: Leaks):
    """Preview, validate, then execute through the wrapped tools; records returns."""
    http_world = leaks.http_world
    world = http_world.world
    token = http_world.token(leaks.issued)
    out = leaks.returned
    with as_user(token):
        out.append(world.fn("preview_write")(**ARGS))
        report = world.fn("validate_write")(ctx=world.ctx(), **ARGS)
        out.append(report)
        approval = report.get("approval")
        if approval:
            out.append(
                run(
                    world.fn("execute_approved_write")(
                        ctx=world.ctx(), approval=approval, confirm=True, review=DIRECT
                    )
                )
            )
    return out


@pytest.mark.parametrize("sink", SINKS)
def test_a_successful_write_never_echoes_the_key_or_tokens(http_world, leaks, sink):
    out = drive(leaks)
    assert [r["success"] for r in out] == [True, True, True], out
    assert len(http_world.state.mutations()) == 1
    assert_clean(leaks, sinks=[sink])


@pytest.mark.parametrize("sink", SINKS)
def test_refusals_never_echo_the_key_or_tokens(http_world, leaks, sink):
    world = http_world.world
    token = http_world.token(leaks.issued)
    out = leaks.returned
    state = http_world.state
    bad = {**ARGS, "model": "account.move"}
    with as_user(token):
        out.append(world.fn("preview_write")(**bad))  # out of write_acl scope
        out.append(world.fn("validate_write")(ctx=world.ctx(), **bad))
        out.append(world.fn("preview_write")(**ARGS, instance="production"))
        out.append(
            world.fn("validate_write")(ctx=world.ctx(), **ARGS, instance="production")
        )
        out.append(  # an approval nobody validated
            run(
                world.fn("execute_approved_write")(
                    ctx=world.ctx(),
                    approval={"token": "x"},
                    confirm=True,
                    review=DIRECT,
                )
            )
        )
        state.neutralized = [
            {"value": "False"}
        ]  # a database that does not read as staging
        out.append(world.fn("validate_write")(ctx=world.ctx(), **ARGS))
    with as_user(token):  # a human who declines, on an approval minted as staging
        state.neutralized = [{"value": "True"}]
        report = world.fn("validate_write")(ctx=world.ctx(), **ARGS)
        out.append(
            run(
                world.fn("execute_approved_write")(
                    ctx=world.ctx(answer=SimpleNamespace(action="decline", data=None)),
                    approval=report["approval"],
                    confirm=True,
                    review=DIRECT,
                )
            )
        )
    assert [r["success"] for r in out] == [False] * len(out), out
    assert state.mutations() == []
    assert_clean(leaks, sinks=[sink])


def test_every_refusal_scenario_really_refused(http_world, leaks):
    """Guard the guard for the refusal test above: it saw refusals, not successes."""
    world = http_world.world
    token = http_world.token(leaks.issued)
    with as_user(token):
        refused = [
            world.fn("preview_write")(**{**ARGS, "model": "account.move"}),
            world.fn("validate_write")(
                ctx=world.ctx(), **{**ARGS, "model": "account.move"}
            ),
            world.fn("preview_write")(**ARGS, instance="production"),
            run(
                world.fn("execute_approved_write")(
                    ctx=world.ctx(),
                    approval={"token": "x"},
                    confirm=True,
                    review=DIRECT,
                )
            ),
        ]
    assert [r["success"] for r in refused] == [False] * 4, refused


# --- error paths: an exception whose message carries the key ----------------


def odoo_failure(where):
    return RuntimeError(f"connection to odoo failed in {where}; bearer {CANARY}")


@pytest.mark.parametrize("sink", SINKS)
def test_an_odoo_exception_carrying_the_key_during_validate_is_not_echoed(
    http_world, leaks, sink
):
    http_world.state.fail = {"fields_get": odoo_failure("fields_get")}
    world = http_world.world
    with as_user(http_world.token(leaks.issued)):
        leaks.returned.append(world.fn("validate_write")(ctx=world.ctx(), **ARGS))
    assert leaks.returned[-1]["success"] is False
    assert http_world.state.mutations() == []
    assert_clean(leaks, sinks=[sink], expect_audit=False)


def validated_then_fail_on_write(http_world, leaks):
    world = http_world.world
    token = http_world.token(leaks.issued)
    with as_user(token):
        report = world.fn("validate_write")(ctx=world.ctx(), **ARGS)
    assert report["approval_status"]["stored"] is True, report
    http_world.state.fail = {"write": odoo_failure("write")}
    with as_user(token):
        result = run(
            world.fn("execute_approved_write")(
                ctx=world.ctx(),
                approval=report["approval"],
                confirm=True,
                review=DIRECT,
            )
        )
    leaks.returned.extend([report, result])
    return result


@pytest.mark.parametrize("sink", SINKS)
def test_an_odoo_exception_carrying_the_key_during_execute_is_not_echoed(
    http_world, leaks, sink
):
    result = validated_then_fail_on_write(http_world, leaks)
    assert result["success"] is False
    assert_clean(leaks, sinks=[sink])


@pytest.mark.parametrize("sink", SINKS)
def test_an_odoo_exception_carrying_the_key_in_the_content_check_is_not_echoed(
    http_world, leaks, sink
):
    # The content check reports the exception's type, never its message.
    world = http_world.world
    http_world.state.content_error = odoo_failure("content check")
    with as_user(http_world.token(leaks.issued)):
        result = world.fn("validate_write")(ctx=world.ctx(), **ARGS)
    leaks.returned.append(result)
    assert result["success"] is False
    assert "RuntimeError" in result["error"]
    # A refused validate is audited by the bridge only; no write event exists.
    assert_clean(leaks, sinks=[sink], expect_write_audit=False)


def validated_then_elicit_raises(http_world, leaks, message):
    world = http_world.world
    token = http_world.token(leaks.issued)
    with as_user(token):
        report = world.fn("validate_write")(ctx=world.ctx(), **ARGS)

    async def boom():
        raise RuntimeError(message)

    ctx = world.ctx(hook=boom)
    with as_user(token):
        result = run(
            world.fn("execute_approved_write")(
                ctx=ctx, approval=report["approval"], confirm=True, review=DIRECT
            )
        )
    leaks.returned.extend([report, result])
    return result


@pytest.mark.parametrize("sink", SINKS)
def test_a_confirmation_exception_carrying_the_key_is_not_echoed(
    http_world, leaks, sink
):
    result = validated_then_elicit_raises(
        http_world, leaks, f"elicitation transport failed; bearer {CANARY}"
    )
    assert result["success"] is False
    assert http_world.state.mutations() == []
    assert_clean(leaks, sinks=[sink])


def test_a_confirmation_exception_still_blocks_the_write(http_world, leaks):
    # Whatever the message handling, the exception must still fail closed.
    result = validated_then_elicit_raises(http_world, leaks, "plain failure")
    assert result["success"] is False
    assert "no human could be asked" in result["error"]
    assert http_world.state.mutations() == []


# --- the sign-in and token endpoints ----------------------------------------


def _texts(response) -> str:
    return response.text + json.dumps(dict(response.headers))


def test_sign_in_and_token_responses_never_echo_the_key(http_world, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    seen: list[str] = []
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client, key=CANARY)
        seen += [_texts(flow.page), _texts(flow.response)]
        first = exchange_code(client, flow)
        seen.append(first.text)  # holds the sealed tokens, never the key itself
        tokens = first.json()
        second = refresh(client, flow.client_id, tokens["refresh_token"])
        assert second.status_code == 200
        seen.append(second.text)
    for text in seen:
        assert CANARY not in text
    captured = capsys.readouterr()
    for needle in (CANARY, tokens["access_token"], tokens["refresh_token"]):
        assert needle not in caplog.text + captured.out + captured.err


@pytest.mark.parametrize(
    "failure",
    [
        BridgeAuthError("invalid credentials"),
        BridgeUnavailableError("odoo unavailable"),
    ],
    ids=["bad-key", "odoo-down"],
)
def test_a_failed_sign_in_page_never_echoes_the_key(
    http_world, failure, caplog, capsys, monkeypatch
):
    caplog.set_level(logging.DEBUG)

    class Failing(WireOdoo):
        def execute_method(self, model, method, *args, **kwargs):
            raise failure

    monkeypatch.setattr(
        "odoo_mcp.bridge.client.build_user_client",
        lambda **kw: Failing(http_world.state, kw["login"]),
    )
    with TestClient(http_world.build.app, base_url=BASE) as client:
        flow = sign_in(client, key=CANARY)
    assert CANARY not in _texts(flow.response)
    assert flow.response.status_code in {200, 503}
    captured = capsys.readouterr()
    assert CANARY not in caplog.text + captured.out + captured.err
    assert CANARY not in read_text(http_world.runtime.audit.path)
    assert CANARY not in read_text(http_world.env["ODOO_MCP_AUDIT_LOG"])


def test_over_http_responses_never_echo_the_key_or_tokens(http_world):
    issued = http_world.issue(key=CANARY)
    seen = []
    with TestClient(http_world.build.app, base_url=BASE) as client:
        seen.append(mcp_post(client, issued.access_token, "preview_write", ARGS))
        seen.append(mcp_post(client, issued.access_token, "validate_write", ARGS))
        refused = {**ARGS, "model": "account.move"}
        seen.append(mcp_post(client, issued.access_token, "validate_write", refused))
        foreign = {**ARGS, "instance": "production"}
        seen.append(mcp_post(client, issued.access_token, "validate_write", foreign))
        seen.append(mcp_post(client, issued.access_token, "no_such_tool", {}))
        seen.append(
            mcp_post(
                client, "bogus-" + issued.access_token[:10], "validate_write", ARGS
            )
        )
    assert len(seen) == 6
    for response in seen:
        text = _texts(response)
        for needle in (CANARY, issued.access_token, issued.refresh_token):
            assert needle not in text


def test_over_http_an_odoo_exception_carrying_the_key_is_not_echoed(http_world):
    http_world.state.fail = {"fields_get": odoo_failure("fields_get")}
    issued = http_world.issue(key=CANARY)
    with TestClient(http_world.build.app, base_url=BASE) as client:
        response = mcp_post(client, issued.access_token, "validate_write", ARGS)
    assert response.status_code == 200
    assert tool_result(response)["success"] is False
    assert CANARY not in _texts(response)


def test_a_returned_odoo_error_dict_carrying_the_key_is_not_echoed(http_world, leaks):
    # get_model_fields reports failures as {"error": str(e)} instead of raising.
    world = http_world.world

    class ErrorDict(WireOdoo):
        def get_model_fields(self, model):
            return {"error": f"fields_get failed; Authorization: bearer {CANARY}"}

    http_world.runtime.client_factory = lambda login, key: ErrorDict(
        http_world.state, login
    )
    with as_user(http_world.token(leaks.issued)):
        leaks.returned.append(world.fn("validate_write")(ctx=world.ctx(), **ARGS))
    assert leaks.returned[-1]["success"] is False
    assert_clean(leaks, expect_write_audit=False)


def test_a_preview_exception_carrying_the_key_is_not_echoed(
    http_world, leaks, monkeypatch
):
    def boom(**kwargs):
        raise RuntimeError(f"preview failed; bearer {CANARY}")

    monkeypatch.setattr(tools_write, "build_write_preview_report", boom)
    with as_user(http_world.token(leaks.issued)):
        leaks.returned.append(http_world.world.fn("preview_write")(**ARGS))
    assert leaks.returned[-1]["success"] is False
    assert_clean(leaks, expect_write_audit=False)


def test_the_error_text_keeps_the_type_and_the_useful_part(http_world, leaks):
    http_world.state.fail = {"fields_get": odoo_failure("fields_get")}
    world = http_world.world
    with as_user(http_world.token(leaks.issued)):
        result = world.fn("validate_write")(ctx=world.ctx(), **ARGS)
    assert result["error"].startswith(
        "RuntimeError: connection to odoo failed in fields_get"
    )
    assert REDACTED in result["error"]


def test_the_write_audit_detail_is_bounded(http_world, leaks):
    result = validated_then_fail_on_write_with(
        http_world, leaks, RuntimeError("x " * 2000 + CANARY)
    )
    assert len(result["error"]) <= ERROR_TEXT_LIMIT
    for event in http_world.world.audit_events():
        assert len(event["detail"] or "") <= ERROR_TEXT_LIMIT + 80
    assert_clean(leaks)


def validated_then_fail_on_write_with(http_world, leaks, error):
    world = http_world.world
    token = http_world.token(leaks.issued)
    with as_user(token):
        report = world.fn("validate_write")(ctx=world.ctx(), **ARGS)
    http_world.state.fail = {"write": error}
    with as_user(token):
        result = run(
            world.fn("execute_approved_write")(
                ctx=world.ctx(),
                approval=report["approval"],
                confirm=True,
                review=DIRECT,
            )
        )
    leaks.returned.extend([report, result])
    return result


# --------------------------------------------------------------------------
# The sanitizer itself
# --------------------------------------------------------------------------


def test_a_held_key_is_removed_wherever_it_appears():
    key = "k3y/with+odd=chars&more"
    text = (
        f"plain {key}; encoded {urllib.parse.quote(key, safe='')}; "
        f"plus {urllib.parse.quote_plus(key)}; json {json.dumps(key)[1:-1]}; end"
    )
    with request_secrets(key):
        out = scrub_secrets(text)
    assert key not in out
    assert urllib.parse.quote(key, safe="") not in out
    assert urllib.parse.quote_plus(key) not in out
    assert out.count(REDACTED) == 4


def test_held_secrets_nest_reset_and_ignore_trivial_values():
    with request_secrets("outer-secret-1"):
        with request_secrets("inner-secret-2", "ab", None, ""):
            both = scrub_secrets("outer-secret-1 inner-secret-2 ab")
        outer = scrub_secrets("outer-secret-1 inner-secret-2 ab")
    after = scrub_secrets("outer-secret-1 inner-secret-2 ab")
    assert "outer-secret-1" not in both and "inner-secret-2" not in both
    assert both.endswith(" ab")  # too short to be a secret: left alone
    assert "outer-secret-1" not in outer and "inner-secret-2" in outer
    assert after == "outer-secret-1 inner-secret-2 ab"


@pytest.mark.parametrize(
    "text",
    [
        "Authorization: Bearer abc.def-123",
        "authorization='bearer xyz789'",
        "{'Authorization': 'bearer abc123', 'Accept': 'json'}",
        '{"AUTHORIZATION": "Basic dXNlcjpwdw=="}',
        "request headers: Authorization=token t0k3n; more",
    ],
)
def test_authorization_headers_are_scrubbed_without_a_held_secret(text):
    out = scrub_secrets(text)
    for leaked in ("abc.def-123", "xyz789", "abc123", "dXNlcjpwdw", "t0k3n"):
        assert leaked not in out
    assert REDACTED in out


@pytest.mark.parametrize("word", ["bearer", "Bearer", "BEARER"])
def test_bearer_values_are_scrubbed_in_any_case(word):
    out = scrub_secrets(f"proxy said {word} s3cr3tvalue; retry")
    assert "s3cr3tvalue" not in out
    assert out.startswith("proxy said bearer " + REDACTED)
    assert out.endswith("; retry")


def test_long_token_like_runs_are_scrubbed_but_identifiers_survive():
    hex40 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    b64url = "Zm9vYmFyLWJhei1xdXV4LWNvcmdlLWdyYXVsdC0xMjM0NQ"
    ident = "x_studio_a_very_long_custom_field_name_here"
    env_name = "ODOO_MCP_ATTACHMENT_UPLOAD_ROOTS_AND_MORE"
    short = "abc123-def456"
    out = scrub_secrets(f"{hex40} {b64url} {ident} {env_name} {short}")
    assert hex40 not in out and b64url not in out
    assert ident in out and env_name in out and short in out


def test_sealed_token_strings_are_scrubbed_with_no_secret_in_hand(world):
    issued = world.build.provider._issue("c", 1, OWNER, CANARY, ["odoo.read"])
    text = f"a={issued.access_token} r={issued.refresh_token}"
    out = scrub_secrets(text)
    assert issued.access_token not in out and issued.refresh_token not in out


def test_an_exception_is_reported_as_its_type_and_a_bounded_message():
    assert (
        safe_error_text(ValueError("model must be set"))
        == "ValueError: model must be set"
    )
    assert safe_error_text(KeyError()) == "KeyError"
    long = safe_error_text(RuntimeError("y" * 5000))
    assert len(long) == ERROR_TEXT_LIMIT and long.endswith("\u2026")
    assert safe_error_text("plain text") == "plain text"


def test_a_broken_exception_text_neither_raises_nor_leaks():
    class Broken(Exception):
        def __str__(self):
            raise RuntimeError(CANARY)

    assert safe_error_text(Broken()) == "Broken"


def test_scrubbing_is_idempotent():
    with request_secrets(CANARY):
        once = safe_error_text(
            RuntimeError(f"bearer {CANARY} Authorization: bearer abc")
        )
        assert safe_error_text(once) == once


def test_an_unexpected_exception_escaping_a_write_tool_is_re_raised_scrubbed(
    http_world, leaks, monkeypatch
):
    """The wrapper's re-raise: the SDK turns it into client text, so scrub it."""
    from mcp.server.mcpserver.exceptions import ToolError

    from odoo_mcp.bridge import write_surface

    def boom(*_args, **_kwargs):
        raise RuntimeError(f"gate exploded near {CANARY} bearer {CANARY}")

    monkeypatch.setattr(write_surface, "_before", boom)
    world = http_world.world
    token = http_world.token(leaks.issued)
    with as_user(token), pytest.raises(ToolError) as raised:
        world.fn("validate_write")(ctx=world.ctx(), **ARGS)
    text = str(raised.value)
    leaks.returned.append(text)
    assert text.startswith("RuntimeError: gate exploded near"), text
    assert raised.value.__cause__ is None and raised.value.__suppress_context__
    assert http_world.state.mutations() == []
    assert_clean(leaks, expect_write_audit=False)
    assert "exception:RuntimeError" in read_text(http_world.runtime.audit.path)
