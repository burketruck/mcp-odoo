"""Check before asking, single use, and an audit row for every confirmation.

``execute_approved_write``'s confirmation question is resolved by the SDK
before the tool body runs, so every refusal that needs no human has to be made
by the resolver, before anyone is asked. These tests hold:

* a failed check (tampered, unvalidated, out-of-policy, non-neutralized)
  produces no question and no write, on the direct path and over the wire;
* a valid approval is asked exactly once;
* an approval is spent by the first answer of any kind;
* every confirmation request leaves one ``elicit`` write-event row, and the
  bridge shows its instance as ``staging`` while the approval's own
  ``instance`` field (part of its token) stays as it was.

Generic values only. No network.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace

import pytest

from odoo_mcp import agent_tools, server_core, tools_write
from tests import test_write_bridge as _base
from tests.test_write_bridge import KEY_A, OWNER, accept, execute
from tests.test_write_bridge_wire import (
    ACCEPT,
    BARE,
    CANCEL,
    DECLINE,
    assert_refused,
    converse,
)

# Fixtures are reused from the sibling modules by name.
_clean_process_env = _base._clean_process_env
restore_global_mcp = _base.restore_global_mcp
env = _base.env
world = _base.world

TOKEN_MISMATCH = "does not match the canonical payload"
NOT_VALIDATED = "has not been validated"


def elicit_rows(world):
    return [row for row in world.audit_events() if row["event"] == "elicit"]


def forged(world, *, model, values, record_ids, uid=1):
    """An approval validated by the signed-in user, whatever the policy says.

    Built with the shared report functions and stored directly, so it carries a
    genuine token and a genuine validation record for a payload the write_acl
    would never have let ``validate_write`` store.
    """
    report = agent_tools.validate_write_report(
        model=model,
        operation="write",
        values=values,
        record_ids=record_ids,
        fields_metadata=None,
        metadata_source="none",
    )
    assert report["success"] is True, report
    assert server_core.register_write_approval(world.app_ctx, report) is True
    approval = report["approval"]
    world.runtime.bind_approval(approval["token"], uid)
    return approval


# --------------------------------------------------------------------------
# Direct path: a failed check refuses before any question
# --------------------------------------------------------------------------


def refused_unasked(world, result, ctx, *, error):
    assert result["success"] is False
    texts = (error,) if isinstance(error, str) else error
    assert any(text in result["error"] for text in texts), result
    assert ctx.elicits == []
    assert world.state.mutations() == []
    rows = elicit_rows(world)
    assert len(rows) == 1
    assert rows[0]["outcome"] == "blocked"
    assert "refused before asking" in rows[0]["detail"]
    return rows[0]


@pytest.mark.parametrize(
    "tamper",
    [
        lambda a: a.update(values={"stage_id": 9}),
        lambda a: a.update(record_ids=[1, 2, 3]),
        lambda a: a.update(token=str(a["token"]) + "x"),
        lambda a: a.pop("token"),
    ],
    ids=["values", "record_ids", "token-suffix", "token-missing"],
)
def test_direct_tampered_approval_is_refused_before_the_question(world, tamper):
    approval = dict(world.validated_approval())
    tamper(approval)
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    # A missing token has no owner to look up; the rest fail the token check
    # or, for an unknown token, the validation lookup.
    refused_unasked(world, result, ctx, error=("approval", "validated"))


def test_direct_t4c_a_token_validated_for_another_payload_is_refused(world):
    """The live card: the token covers other values than the ones presented."""
    approval = dict(world.validated_approval(record_ids=(1,)))
    approval.update(
        model="project.task",
        operation="write",
        record_ids=[3501],
        values={"name": "t4 test"},
    )
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    refused_unasked(world, result, ctx, error=TOKEN_MISMATCH)


def test_direct_unvalidated_approval_is_refused_before_the_question(world):
    preview = agent_tools.build_write_preview_report(
        model="project.task",
        operation="write",
        values={"stage_id": 2},
        record_ids=[1],
    )
    ctx = world.ctx()
    result = execute(world, preview["approval"], ctx)
    refused_unasked(world, result, ctx, error=NOT_VALIDATED)


@pytest.mark.parametrize(
    "model, values, record_ids",
    [
        ("res.partner", {"stage_id": 2}, [1]),
        ("project.task", {"name": "renamed"}, [1]),
        ("project.task", {"stage_id": 2}, list(range(1, 102))),
    ],
    ids=["model", "field", "101-records"],
)
def test_direct_out_of_policy_payload_is_refused_before_the_question(
    world, model, values, record_ids
):
    approval = forged(world, model=model, values=values, record_ids=record_ids)
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    refused_unasked(world, result, ctx, error="write_acl")


def test_direct_non_neutralized_database_is_refused_before_the_question(world):
    approval = world.validated_approval()
    world.state.neutralized = []
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    refused_unasked(world, result, ctx, error="neutralized")


def test_direct_an_approval_validated_by_someone_else_is_refused_unasked(world):
    approval = world.validated_approval(uid=1)
    ctx = world.ctx()
    result = execute(world, approval, ctx, uid=2, login=OWNER, key=KEY_A)
    refused_unasked(world, result, ctx, error="not validated by the signed-in user")


def test_direct_writes_disabled_is_refused_before_the_question(world, monkeypatch):
    approval = world.validated_approval()
    monkeypatch.setenv("ODOO_MCP_ENABLE_WRITES", "0")
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    refused_unasked(world, result, ctx, error="write execution disabled")


def test_direct_a_pre_check_that_errors_refuses(world, monkeypatch):
    approval = world.validated_approval()

    def boom(ctx, approval_):
        raise RuntimeError("check could not run")

    monkeypatch.setattr(tools_write, "_BRIDGE_PRECHECK", boom)
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    refused_unasked(world, result, ctx, error="check could not run")


def test_direct_a_valid_approval_is_asked_exactly_once_and_writes(world):
    approval = world.validated_approval()
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    assert result["success"] is True, result
    assert len(ctx.elicits) == 1
    assert len(world.state.mutations()) == 1
    (row,) = elicit_rows(world)
    assert row["outcome"] == "accepted"


# --------------------------------------------------------------------------
# Wire (MRTR): the same refusals, with no question reaching the client
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tamper",
    [
        lambda a: a.update(values={"stage_id": 9}),
        lambda a: a.update(record_ids=[1, 2, 3]),
        lambda a: a.update(token=str(a["token"]) + "x"),
        lambda a: a.pop("token", None),
    ],
    ids=["values", "record_ids", "token-suffix", "token-missing"],
)
def test_wire_tampered_approval_reaches_no_question(world, monkeypatch, tamper):
    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT, tamper=tamper)
    assert_refused(wire, prompts=0)
    assert world.state.mutations() == []
    rows = elicit_rows(world)
    assert [r["outcome"] for r in rows] == ["blocked"]
    assert "refused before asking" in rows[0]["detail"]


def test_wire_t4c_a_token_validated_for_another_payload_is_refused(world, monkeypatch):
    def tamper(approval):
        approval.update(
            model="project.task",
            operation="write",
            record_ids=[3501],
            values={"name": "t4 test"},
        )

    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT, tamper=tamper)
    assert_refused(wire, prompts=0)
    assert TOKEN_MISMATCH in wire.last["error"]


def test_wire_unvalidated_approval_reaches_no_question(world, monkeypatch):
    other = agent_tools.build_write_preview_report(
        model="project.task",
        operation="write",
        values={"stage_id": 3},
        record_ids=[1],
    )["approval"]

    def tamper(approval):
        approval.clear()
        approval.update(other)

    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT, tamper=tamper)
    assert_refused(wire, prompts=0)
    assert NOT_VALIDATED in wire.last["error"]


def test_wire_out_of_policy_field_reaches_no_question(world, monkeypatch):
    """Policy narrowed after validation: the file as it reads now decides."""
    policy = world.env["ODOO_MCP_FIELD_POLICY_FILE"]

    def tamper(_approval):
        with open(policy, encoding="utf-8") as handle:
            data = json.load(handle)
        for scope in data["write_acl"].values():
            scope["project.task"]["operations"]["write"]["fields"] = ["name"]
        with open(policy, "w", encoding="utf-8") as handle:
            json.dump(data, handle)

    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT, tamper=tamper)
    assert_refused(wire, prompts=0)
    assert "write_acl" in wire.last["error"]


def test_wire_non_neutralized_database_reaches_no_question(world, monkeypatch):
    def tamper(_approval):
        world.state.neutralized = []

    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT, tamper=tamper)
    assert_refused(wire, prompts=0)
    assert "neutralized" in wire.last["error"]


def test_wire_a_valid_approval_is_asked_exactly_once(world, monkeypatch):
    wire = converse(world, monkeypatch, capability=BARE, answer=ACCEPT)
    assert wire.last["success"] is True, wire.last
    assert len(wire.prompts) == 1
    assert wire.mutations == 1
    assert [r["outcome"] for r in elicit_rows(world)] == ["accepted"]


# --------------------------------------------------------------------------
# Single use
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "answer, outcome",
    [(DECLINE, "declined"), (CANCEL, "cancelled")],
    ids=["declined", "cancelled"],
)
def test_wire_an_answered_card_spends_the_approval(world, monkeypatch, answer, outcome):
    wire = converse(world, monkeypatch, capability=BARE, answer=answer, executes=2)
    first, second = wire.executes
    assert first["success"] is False
    assert second["success"] is False
    assert NOT_VALIDATED in second["error"], second
    assert len(wire.prompts) == 1  # the second attempt showed no card
    assert wire.mutations == 0
    rows = elicit_rows(world)
    assert [r["outcome"] for r in rows] == [outcome, "blocked"]


def test_direct_a_declined_card_spends_the_approval_and_the_owner_binding(world):
    approval = world.validated_approval()
    token = approval["token"]
    assert world.runtime.approval_owner(token) == 1
    first_ctx = world.ctx(answer=SimpleNamespace(action="decline", data=None))
    first = execute(world, approval, first_ctx)
    assert first["success"] is False
    assert len(first_ctx.elicits) == 1
    assert token not in world.app_ctx.write_approvals
    assert world.runtime.approval_owner(token) is None
    second_ctx = world.ctx()
    second = execute(world, approval, second_ctx)
    assert second["success"] is False
    assert NOT_VALIDATED in second["error"]
    assert second_ctx.elicits == []
    assert world.state.mutations() == []


def test_direct_a_cancelled_card_spends_the_approval(world):
    approval = world.validated_approval()
    execute(
        world, approval, world.ctx(answer=SimpleNamespace(action="cancel", data=None))
    )
    second_ctx = world.ctx()
    second = execute(world, approval, second_ctx)
    assert NOT_VALIDATED in second["error"]
    assert second_ctx.elicits == []


def test_direct_a_timed_out_card_spends_the_approval(world, monkeypatch):
    import asyncio

    monkeypatch.setattr(tools_write, "_WRITE_BRIDGE_ELICIT_TIMEOUT_SECONDS", 0.05)

    async def hang():
        await asyncio.sleep(60)

    approval = world.validated_approval()
    execute(world, approval, world.ctx(hook=hang))
    second_ctx = world.ctx()
    second = execute(world, approval, second_ctx)
    assert NOT_VALIDATED in second["error"]
    assert second_ctx.elicits == []
    assert [r["outcome"] for r in elicit_rows(world)] == ["timed_out", "blocked"]


def test_direct_an_accepted_card_spends_the_approval_even_if_the_write_fails(
    world, monkeypatch
):
    original = _base.FakeStagingOdoo.execute_method

    def failing(self, model, method, *args, **kwargs):
        if method in _base.MUTATING:
            raise RuntimeError("write failed")
        return original(self, model, method, *args, **kwargs)

    monkeypatch.setattr(_base.FakeStagingOdoo, "execute_method", failing)
    approval = world.validated_approval()
    ctx = world.ctx()
    first = execute(world, approval, ctx)
    assert first["success"] is False
    second_ctx = world.ctx()
    second = execute(world, approval, second_ctx)
    assert NOT_VALIDATED in second["error"]
    assert second_ctx.elicits == []


# --------------------------------------------------------------------------
# Audit: one row per confirmation request
# --------------------------------------------------------------------------


def test_direct_each_outcome_is_one_row_with_posture_and_elapsed(world):
    approval = world.validated_approval()
    execute(world, approval, world.ctx())
    (row,) = elicit_rows(world)
    assert row["outcome"] == "accepted"
    assert "client_elicitation=bare-as-form" in row["detail"]
    assert re.search(r"elapsed_ms=\d+", row["detail"])


def test_direct_a_client_that_cannot_ask_is_one_blocked_row(world):
    approval = world.validated_approval()
    ctx = world.ctx(capabilities=_base.NO_ELICITATION)
    result = execute(world, approval, ctx)
    assert "no human could be asked" in result["error"]
    (row,) = elicit_rows(world)
    assert row["outcome"] == "blocked"
    assert ctx.elicits == []


def test_wire_elapsed_is_not_available_over_mrtr(world, monkeypatch):
    converse(world, monkeypatch, capability=BARE, answer=ACCEPT)
    (row,) = elicit_rows(world)
    assert "elapsed_ms=n/a" in row["detail"]


def test_audit_detail_goes_through_the_sanitizer_and_says_what_it_proves():
    assert "observability only" in tools_write._audit_elicit.__doc__.lower() or (
        "proves nothing" in tools_write._elicit_audit_detail.__doc__.lower()
    )
    secret = "k" * 40 + "A1"
    with tools_write.request_secrets(secret):
        text = tools_write._elicit_audit_detail(
            SimpleNamespace(), f"client said {secret}", 5
        )
    assert secret not in text
    assert "elapsed_ms=5" in text


def test_a_confirmation_gate_that_is_off_writes_no_elicit_row_over_mrtr(
    monkeypatch, tmp_path
):
    """Nobody was asked, so there is no confirmation to audit."""
    import asyncio

    from odoo_mcp import audit
    from tests.test_audit import _ElicitCtx

    log = tmp_path / "audit.jsonl"
    monkeypatch.setenv(audit.AUDIT_LOG_ENV, str(log))
    monkeypatch.setenv("ODOO_MCP_ENABLE_WRITES", "1")
    monkeypatch.delenv(tools_write.ELICIT_WRITES_ENV, raising=False)
    from odoo_mcp import server

    ctx = _ElicitCtx()
    approval = ctx.valid_approval(server)
    result = asyncio.run(
        server.execute_approved_write_tool(ctx, approval, confirm=True, review=accept())
    )
    assert result["success"] is True, result
    events = [json.loads(line)["event"] for line in log.read_text().splitlines()]
    assert "elicit" not in events


# --------------------------------------------------------------------------
# Instance name: shown as staging, never in the canonical payload
# --------------------------------------------------------------------------


def test_the_bridge_shows_staging_and_leaves_the_approval_alone(world):
    approval = world.validated_approval()
    assert approval["instance"] == "default"  # canonical payload, in the token
    assert agent_tools.verify_write_approval(approval)[0] is True
    ctx = world.ctx()
    result = execute(world, approval, ctx)
    assert result["instance"] == "staging"
    assert "Instance: staging" in ctx.elicits[0]
    assert "Instance: default" not in ctx.elicits[0]
    for row in world.audit_events():
        assert row["instance"] == "staging", row


def test_a_refusal_naming_the_instance_says_staging_too(world):
    approval = forged(
        world, model="res.partner", values={"stage_id": 2}, record_ids=[1]
    )
    result = execute(world, approval, world.ctx(), wrapped=True)
    assert result["success"] is False
    assert "'default'" not in result["error"]


def test_the_instance_label_is_cleared_with_the_posture():
    from odoo_mcp import audit

    tools_write.configure_write_bridge_confirmation(instance_label="staging")
    assert audit.display_instance("default") == "staging"
    assert audit.display_instance("other") == "other"
    tools_write.reset_write_bridge_confirmation()
    assert audit.display_instance("default") == "default"
