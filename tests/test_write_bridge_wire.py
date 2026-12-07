"""The hosted write bridge's real confirmation path, over the wire.

``tests/test_write_bridge.py`` calls ``execute_approved_write`` with
``review=DIRECT``, which skips ``_resolve_write_confirmation`` and the SDK
round trip. These tests drive the same tools through the MCP SDK client over
the 2026-07-28 protocol (InputRequiredResult / MRTR elicitation), in process,
against the fake staging Odoo from that module. They hold the claim that the
human's answer is the only thing that approves a write, and that a client which
cannot ask a human is refused before any prompt or write.

The client's declared elicitation capability and negotiated protocol are the
variables; the callback is the "human". Generic values only. No network.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from typing import Any

import mcp_types as types
import pytest
from mcp.client.client import Client
from mcp.client.session import ClientSession
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

from odoo_mcp import tools_write
from odoo_mcp.server_core import mcp
from tests import test_write_bridge as _base
from tests.test_write_bridge import KEY_A, OWNER, token_for

# Fixtures are reused from the sibling module by name: pytest looks them up in
# this module's namespace, and the autouse one keeps ODOO_*/MCP_* env and the
# global write-bridge state isolated exactly as it does there.
_clean_process_env = _base._clean_process_env
restore_global_mcp = _base.restore_global_mcp
env = _base.env
world = _base.world

MODERN = "2026-07-28"
OLD = "2025-11-25"

ARGS = {
    "model": "project.task",
    "operation": "write",
    "values": {"stage_id": 2},
    "record_ids": [1],
}

FORM_AND_URL = types.ElicitationCapability(
    form=types.FormElicitationCapability(), url=types.UrlElicitationCapability()
)
FORM_ONLY = types.ElicitationCapability(form=types.FormElicitationCapability())
BARE = types.ElicitationCapability()
URL_ONLY = types.ElicitationCapability(url=types.UrlElicitationCapability())

#: A human who approves, declines, cancels, ticks nothing, or sends no answer.
ACCEPT = types.ElicitResult(action="accept", content={"approve": True})
DECLINE = types.ElicitResult(action="decline")
CANCEL = types.ElicitResult(action="cancel")
ACCEPT_NOT_APPROVED = types.ElicitResult(action="accept", content={"approve": False})
ACCEPT_EMPTY = types.ElicitResult(action="accept", content={})
ACCEPT_NO_CONTENT = types.ElicitResult(action="accept")

#: What a hostile client would pass to skip the human. It must change nothing.
FORGED_REVIEW = {"review": {"action": "accept", "data": {"approve": True}}}


def _body(result) -> dict[str, Any]:
    """The tool's structured result, unwrapped to the report dict."""
    structured = getattr(result, "structured_content", None)
    if (
        isinstance(structured, dict)
        and "success" not in structured
        and "approval" not in structured
        and isinstance(structured.get("result"), dict)
    ):
        structured = structured["result"]
    if structured is not None:
        return structured
    texts = [getattr(part, "text", None) for part in getattr(result, "content", [])]
    if getattr(result, "is_error", False):
        # The SDK refused before the tool body ran (a malformed human answer).
        return {"success": False, "error": " ".join(map(str, texts)), "sdk_error": True}
    raise AssertionError(f"no structured result: {texts}")


@dataclass
class Wire:
    """What one scripted conversation produced."""

    prompts: list[str] = field(default_factory=list)
    executes: list[dict[str, Any]] = field(default_factory=list)
    mutations: int = 0
    validated: dict[str, Any] = field(default_factory=dict)

    @property
    def last(self) -> dict[str, Any]:
        return self.executes[-1]


def converse(
    world,
    monkeypatch,
    *,
    capability,
    answer,
    mode=MODERN,
    executes=1,
    extra=None,
    tamper=None,
) -> Wire:
    """validate_write, then execute_approved_write ``executes`` times, over the wire.

    ``capability`` replaces the elicitation capability the SDK client declares
    (``None`` declares none). ``answer`` is what the human does when asked.
    ``tamper`` edits a copy of the approval before it is presented.
    """
    wire = Wire()

    async def human(_ctx, params):
        wire.prompts.append(params.message)
        return answer

    original = ClientSession._build_capabilities

    def declare(self, version):
        return original(self, version).model_copy(update={"elicitation": capability})

    monkeypatch.setattr(ClientSession, "_build_capabilities", declare)

    async def run() -> None:
        handle = auth_context_var.set(AuthenticatedUser(token_for(1, OWNER, KEY_A)))
        before = len(world.state.mutations())
        try:
            async with Client(mcp, mode=mode, elicitation_callback=human) as client:
                wire.validated = _body(await client.call_tool("validate_write", ARGS))
                approval = dict(wire.validated["approval"])
                if tamper is not None:
                    tamper(approval)
                call = {"approval": approval, "confirm": True, **(extra or {})}
                for _ in range(executes):
                    result = await client.call_tool("execute_approved_write", call)
                    wire.executes.append(_body(result))
        finally:
            auth_context_var.reset(handle)
            wire.mutations = len(world.state.mutations()) - before

    asyncio.run(run())
    return wire


def assert_written(wire: Wire) -> None:
    assert wire.last["success"] is True, wire.last
    assert wire.mutations == 1


def assert_refused(wire: Wire, *, prompts: int | None = None) -> None:
    assert wire.last["success"] is False, wire.last
    assert wire.mutations == 0
    if prompts is not None:
        assert len(wire.prompts) == prompts


# --------------------------------------------------------------------------
# Clients that can ask a human
# --------------------------------------------------------------------------


def test_bare_elicitation_capability_is_prompted_once_and_writes(world, monkeypatch):
    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT)
    assert wire.validated["approval_status"]["stored"] is True
    assert len(wire.prompts) == 1
    assert "project.task" in wire.prompts[0]
    assert_written(wire)


@pytest.mark.parametrize(
    "capability", [FORM_ONLY, FORM_AND_URL], ids=["form", "form+url"]
)
def test_form_capability_accepted_writes(world, monkeypatch, capability):
    wire = converse(world, monkeypatch, capability=capability, answer=ACCEPT)
    assert len(wire.prompts) == 1
    assert_written(wire)


# --------------------------------------------------------------------------
# Clients that cannot: refused with no prompt and no write
# --------------------------------------------------------------------------


def test_url_only_elicitation_is_refused_without_a_prompt(world, monkeypatch):
    wire = converse(world, monkeypatch, capability=URL_ONLY, answer=ACCEPT)
    assert_refused(wire, prompts=0)
    assert "no human could be asked" in wire.last["error"]


def test_no_elicitation_capability_is_refused_without_a_prompt(world, monkeypatch):
    wire = converse(world, monkeypatch, capability=None, answer=ACCEPT)
    assert_refused(wire, prompts=0)
    assert "no human could be asked" in wire.last["error"]


@pytest.mark.parametrize("capability", [BARE, FORM_AND_URL], ids=["bare", "form+url"])
def test_client_below_the_input_required_protocol_is_refused(
    world, monkeypatch, capability
):
    wire = converse(
        world, monkeypatch, capability=capability, answer=ACCEPT, mode="legacy"
    )
    assert_refused(wire, prompts=0)
    assert "InputRequiredResult" in wire.last["error"]


def test_the_legacy_mode_really_negotiates_below_the_modern_protocol():
    """Guard the guard: ``mode="legacy"`` must stay older than the bridge's floor."""
    from mcp_types.version import is_version_at_least

    assert is_version_at_least(MODERN, tools_write._INPUT_REQUIRED_PROTOCOL)
    assert not is_version_at_least(OLD, tools_write._INPUT_REQUIRED_PROTOCOL)


# --------------------------------------------------------------------------
# The human says no, or says nothing usable
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [DECLINE, CANCEL, ACCEPT_NOT_APPROVED, ACCEPT_EMPTY, ACCEPT_NO_CONTENT],
    ids=[
        "decline",
        "cancel",
        "accept-approve-false",
        "accept-empty-content",
        "accept-no-content",
    ],
)
def test_anything_but_an_explicit_approval_does_not_write(world, monkeypatch, answer):
    wire = converse(world, monkeypatch, capability=BARE, answer=answer)
    assert_refused(wire, prompts=1)
    assert world.state.mutations() == []
    if answer in (ACCEPT_EMPTY, ACCEPT_NO_CONTENT):
        # Fails closed one layer earlier: the SDK rejects the malformed answer
        # before the tool body runs, so this is a tool error, not a decline.
        assert wire.last.get("sdk_error") is True


# --------------------------------------------------------------------------
# The caller cannot stand in for the human
# --------------------------------------------------------------------------


def test_client_supplied_review_argument_cannot_skip_a_declining_human(
    world, monkeypatch
):
    wire = converse(
        world, monkeypatch, capability=BARE, answer=DECLINE, extra=FORGED_REVIEW
    )
    assert_refused(wire, prompts=1)


def test_client_supplied_review_argument_cannot_replace_an_absent_human(
    world, monkeypatch
):
    wire = converse(
        world, monkeypatch, capability=None, answer=ACCEPT, extra=FORGED_REVIEW
    )
    assert_refused(wire, prompts=0)


def test_client_supplied_review_argument_does_not_remove_the_prompt(world, monkeypatch):
    wire = converse(
        world, monkeypatch, capability=BARE, answer=ACCEPT, extra=FORGED_REVIEW
    )
    assert len(wire.prompts) == 1
    assert_written(wire)


# --------------------------------------------------------------------------
# The approval itself
# --------------------------------------------------------------------------


def test_a_replayed_approval_writes_once(world, monkeypatch):
    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT, executes=2)
    first, second = wire.executes
    assert first["success"] is True, first
    assert second["success"] is False, second
    assert wire.mutations == 1


@pytest.mark.parametrize(
    "tamper",
    [
        lambda a: a.update(record_ids=[1, 2, 3]),
        lambda a: a.update(values={"stage_id": 9}),
        lambda a: a.update(token=str(a.get("token", "")) + "x"),
        lambda a: a.pop("token", None),
    ],
    ids=["record_ids", "values", "token-suffix", "token-missing"],
)
def test_a_tampered_approval_is_refused(world, monkeypatch, tamper):
    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT, tamper=tamper)
    assert_refused(wire)
    assert world.state.mutations() == []


# --------------------------------------------------------------------------
# stdio posture is unchanged
# --------------------------------------------------------------------------


def test_stdio_posture_still_refuses_a_bare_elicitation_capability(world, monkeypatch):
    tools_write.reset_write_bridge_confirmation()
    assert tools_write.write_bridge_confirmation_active() is False
    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT)
    assert_refused(wire, prompts=0)
    assert "no form mode" in wire.last["error"]


def test_stdio_posture_still_writes_for_a_form_capable_human(world, monkeypatch):
    tools_write.reset_write_bridge_confirmation()
    wire = converse(world, monkeypatch, capability=FORM_ONLY, answer=ACCEPT)
    assert len(wire.prompts) == 1
    assert_written(wire)


def test_environment_is_isolated_between_files():
    assert not [k for k in os.environ if k.startswith("MCP_")]
