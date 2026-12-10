"""write_acl open rule (``"*"``): every model and field but the denied ones.

Generic names only. The deny lists here are examples, not any deployment's.
"""

from __future__ import annotations

from typing import Any

import pytest

from odoo_mcp.write_acl import (
    WriteAclError,
    WriteAclSet,
    check_guards,
    parse_write_acl,
)

DENY_MODELS = ["account.*", "stock.quant", "res.users", "hr.*"]
DENY_FIELDS = ["standard_price", "property_account_*"]


def open_acl(extra: dict[str, Any] | None = None, **rule: Any):
    spec = {
        "operations": {"create": {"max_records": 100}, "write": {"max_records": 100}},
        "deny_models": DENY_MODELS,
        "deny_fields": DENY_FIELDS,
    }
    spec.update(rule)
    block: dict[str, Any] = {"*": spec}
    block.update(extra or {})
    return parse_write_acl({"write_acl": {"default": block}}, "policy.json")


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def test_open_rule_parses_and_shows_in_the_acl():
    acl = open_acl()
    assert acl.open_rule("default", "sale.order") is not None
    assert acl.open_rule("default", "account.move") is None
    assert acl.open_rule("other", "sale.order") is None


@pytest.mark.parametrize(
    "rule, match",
    [
        ({"operations": {"unlink": {"max_records": 1}}}, "only create and write"),
        ({"operations": {"write": {"max_records": 1, "fields": ["x"]}}}, "takes only max_records"),
        ({"operations": {"write": {"max_records": 0}}}, "positive integer"),
        ({"operations": {}}, "non-empty"),
        ({"deny_models": []}, "must not be empty"),
        ({"deny_models": "account.*"}, "list of names"),
        ({"deny_fields": [""]}, "list of names"),
        ({"surprise": 1}, "unknown keys"),
    ],
)
def test_open_rule_refuses_bad_shapes(rule, match):
    with pytest.raises(WriteAclError, match=match):
        open_acl(**rule)


def test_open_rule_needs_deny_models():
    with pytest.raises(WriteAclError, match="deny_models"):
        parse_write_acl(
            {"write_acl": {"default": {"*": {"operations": {"write": {"max_records": 5}}}}}}
        )


def test_a_named_rule_cannot_reopen_a_denied_model():
    named = {"account.move": {"operations": {"write": {"fields": ["ref"], "max_records": 5}}}}
    with pytest.raises(WriteAclError, match="open rule denies"):
        open_acl(extra=named)


def test_a_named_rule_takes_an_exact_model_name():
    named = {"sale.*": {"operations": {"write": {"fields": ["note"], "max_records": 5}}}}
    with pytest.raises(WriteAclError, match="exact model name"):
        open_acl(extra=named)


# --------------------------------------------------------------------------
# Static checks
# --------------------------------------------------------------------------


def test_any_undenied_model_and_field_may_be_written_and_created():
    acl = open_acl()
    assert acl.check_write("default", "sale.order", "write", values={"note": "x"}, record_ids=[1]) is None
    assert acl.check_write("default", "mrp.bom", "create", values={"product_qty": 2}) is None
    assert acl.check_write(
        "default", "product.template", "create", values_list=[{"name": "a"}, {"name": "b"}]
    ) is None


@pytest.mark.parametrize("model", ["account.move", "account.move.line", "stock.quant", "res.users", "hr.employee"])
def test_denied_models_are_refused(model):
    refusal = open_acl().check_write("default", model, "write", values={"name": "x"}, record_ids=[1])
    assert refusal is not None and "denied" in refusal


@pytest.mark.parametrize("field", ["standard_price", "property_account_income_id"])
def test_denied_fields_are_refused_by_name_and_glob(field):
    refusal = open_acl().check_write("default", "product.template", "write", values={field: 1}, record_ids=[1])
    assert refusal is not None and field in refusal


def test_unlink_is_never_allowed():
    refusal = open_acl().check_write("default", "sale.order", "unlink", record_ids=[1])
    assert refusal is not None and "unlink" in refusal


def test_default_context_keys_are_refused():
    refusal = open_acl().check_write(
        "default", "sale.order", "create", values={"note": "x"}, context={"default_state": "sale"}
    )
    assert refusal is not None and "context" in refusal


def test_record_limit_applies():
    refusal = open_acl(operations={"write": {"max_records": 2}}).check_write(
        "default", "sale.order", "write", values={"note": "x"}, record_ids=[1, 2, 3]
    )
    assert refusal is not None and "limit" in refusal


def test_an_empty_payload_is_refused():
    assert open_acl().check_write("default", "sale.order", "write", values={}, record_ids=[1])


@pytest.mark.parametrize(
    "value",
    [
        [[2, 5, 0]],  # delete
        [[5, 0, 0]],  # clear
        [[0, 0, {"tag_ids": [[0, 0, {"name": "deep"}]]}]],  # nested create
        [[0, 0, {"standard_price": 1}]],  # denied field inside a line
        [[0, 7, {"name": "x"}]],  # malformed create
        [[1, "x", {"name": "x"}]],  # malformed update
        {"not": "a list"},
    ],
)
def test_relational_shapes_outside_the_rule_are_refused(value):
    refusal = open_acl().check_write("default", "sale.order", "write", values={"order_line": value}, record_ids=[1])
    assert refusal is not None


@pytest.mark.parametrize(
    "value",
    [[1, 2], [[4, 3]], [[3, 3]], [[6, 0, [1, 2]]], [[0, 0, {"name": "line", "tax_ids": [1]}]]],
)
def test_allowed_relational_shapes_pass_the_static_check(value):
    assert open_acl().check_write("default", "sale.order", "write", values={"x_ids": value}, record_ids=[1]) is None


def test_a_named_rule_wins_over_the_open_rule():
    named = {"sale.order": {"operations": {"write": {"fields": ["note"], "max_records": 5}}}}
    acl = open_acl(extra=named)
    assert acl.check_write("default", "sale.order", "write", values={"note": "x"}, record_ids=[1]) is None
    refusal = acl.check_write("default", "sale.order", "write", values={"client_order_ref": "x"}, record_ids=[1])
    assert refusal is not None and "not writable" in refusal


def test_a_set_must_pass_every_member():
    wide, narrow = open_acl(), open_acl(deny_models=[*DENY_MODELS, "sale.order"])
    both = WriteAclSet([wide, narrow])
    assert both.check_write("default", "sale.order", "write", values={"note": "x"}, record_ids=[1])
    assert both.check_write("default", "mrp.bom", "write", values={"code": "x"}, record_ids=[1]) is None


# --------------------------------------------------------------------------
# Live checks (field types)
# --------------------------------------------------------------------------


FIELDS = {
    "sale.order": {
        "note": {"type": "html"},
        "partner_id": {"type": "many2one", "relation": "res.partner"},
        "order_line": {"type": "one2many", "relation": "sale.order.line", "relation_field": "order_id"},
        "tag_ids": {"type": "many2many", "relation": "crm.tag"},
        "move_ids": {"type": "one2many", "relation": "stock.quant", "relation_field": "order_id"},
        "invoice_ids": {"type": "many2many", "relation": "account.move"},
    },
    "sale.order.line": {
        "name": {"type": "char"},
        "order_id": {"type": "many2one", "relation": "sale.order"},
        "tax_ids": {"type": "many2many", "relation": "account.tax"},
        "route_line_ids": {"type": "one2many", "relation": "x.route", "relation_field": "line_id"},
    },
    "crm.tag": {"name": {"type": "char"}},
}


class FakeOdoo:
    def __init__(self, lines=None, fail=False):
        self.lines = lines or {}
        self.fail = fail
        self.calls: list[tuple] = []

    def execute_method(self, model, method, *args, **kwargs):
        self.calls.append((model, method, args))
        if self.fail:
            raise RuntimeError("boom")
        if method == "fields_get":
            return FIELDS.get(model, {})
        if method == "read":
            ids, fields = args
            return [{"id": i, fields[0]: self.lines[i]} for i in ids if i in self.lines]
        raise AssertionError(f"unexpected {model}.{method}")


def live(values, op="write", ids=(1,), odoo=None, values_list=None):
    acl = open_acl()
    assert acl.check_write("default", "sale.order", op, values=values, values_list=values_list, record_ids=list(ids)) is None
    return check_guards(acl, odoo or FakeOdoo(), "default", "sale.order", op, values, list(ids), values_list)


def test_live_scalar_and_link_writes_pass():
    assert live({"note": "x", "partner_id": 3, "tag_ids": [[6, 0, [1, 2]]]}) is None
    assert live({"invoice_ids": [[4, 9]]}) is None  # a link only touches the relation table


def test_live_unknown_field_is_refused():
    refusal = live({"nope": 1})
    assert refusal is not None and "no field nope" in refusal


def test_live_one2many_takes_only_create_and_update():
    refusal = live({"order_line": [[4, 5]]})
    assert refusal is not None and "one2many" in refusal
    refusal = live({"order_line": [7, 8]})
    assert refusal is not None and "one2many" in refusal


def test_live_one2many_create_line_passes_and_checks_line_fields():
    assert live({"order_line": [[0, 0, {"name": "l", "tax_ids": [[6, 0, [1]]]}]]}) is None
    refusal = live({"order_line": [[0, 0, {"bogus": 1}]]})
    assert refusal is not None and "no field bogus" in refusal
    refusal = live({"order_line": [[0, 0, {"route_line_ids": [1]}]]})
    assert refusal is not None and "many2many only" in refusal


def test_live_update_only_own_lines():
    odoo = FakeOdoo(lines={10: [1, "SO1"], 11: [2, "SO2"]})
    assert live({"order_line": [[1, 10, {"name": "ok"}]]}, odoo=odoo) is None
    refusal = live({"order_line": [[1, 11, {"name": "other"}]]}, odoo=odoo)
    assert refusal is not None and "do not belong" in refusal
    refusal = live({"order_line": [[1, 12, {"name": "missing"}]]}, odoo=odoo)
    assert refusal is not None and "do not belong" in refusal


def test_live_update_command_needs_a_write():
    refusal = live({"order_line": [[1, 10, {"name": "x"}]]}, op="create", ids=())
    assert refusal is not None


def test_live_line_commands_cannot_reach_a_denied_model():
    refusal = live({"move_ids": [[0, 0, {"name": "x"}]]})
    assert refusal is not None and "denied" in refusal
    refusal = live({"invoice_ids": [[0, 0, {"name": "x"}]]})
    assert refusal is not None and "denied" in refusal


def test_live_many2many_create_on_an_allowed_comodel_passes():
    assert live({"tag_ids": [[0, 0, {"name": "new"}]]}) is None


def test_live_relational_list_on_a_scalar_field_is_refused():
    refusal = live({"note": [1, 2]})
    assert refusal is not None


def test_live_read_errors_fail_closed():
    refusal = live({"note": "x"}, odoo=FakeOdoo(fail=True))
    assert refusal is not None and "could not be checked" in refusal


def test_live_checks_every_entry_of_a_batch_create():
    refusal = live(None, op="create", ids=(), values_list=[{"note": "a"}, {"nope": 1}])
    assert refusal is not None and "no field nope" in refusal


# --------------------------------------------------------------------------
# Model-qualified and write-only field denials
# --------------------------------------------------------------------------


def qualified_acl():
    return open_acl(
        deny_fields=["standard_price", "product.*:is_storable"],
        deny_write_fields=["product.template:categ_id", "sale.order.line:name"],
    )


def test_a_qualified_field_pattern_applies_only_to_its_models():
    acl = qualified_acl()
    assert acl.check_write("default", "product.template", "create", values={"is_storable": True})
    assert acl.check_write("default", "stock.lot", "write", values={"is_storable": True}, record_ids=[1]) is None


def test_write_only_denials_let_a_create_set_the_field():
    acl = qualified_acl()
    assert acl.check_write("default", "product.template", "create", values={"categ_id": 3}) is None
    refusal = acl.check_write("default", "product.template", "write", values={"categ_id": 3}, record_ids=[1])
    assert refusal is not None and "categ_id" in refusal


def test_live_check_applies_qualified_patterns_to_line_comodels():
    acl = qualified_acl()
    odoo = FakeOdoo(lines={10: [1, "SO1"]})
    create_line = {"order_line": [[0, 0, {"name": "new"}]]}
    assert acl.check_write("default", "sale.order", "write", values=create_line, record_ids=[1]) is None
    assert check_guards(acl, odoo, "default", "sale.order", "write", create_line, [1]) is None
    update_line = {"order_line": [[1, 10, {"name": "renamed"}]]}
    assert acl.check_write("default", "sale.order", "write", values=update_line, record_ids=[1]) is None
    refusal = check_guards(acl, odoo, "default", "sale.order", "write", update_line, [1])
    assert refusal is not None and "denied" in refusal


def test_deny_write_fields_must_be_a_list():
    with pytest.raises(WriteAclError, match="deny_write_fields"):
        open_acl(deny_write_fields="categ_id")


def test_open_rule_writes_get_the_quiet_context_and_named_rules_do_not():
    from odoo_mcp.write_acl import OPEN_RULE_QUIET_CONTEXT

    acl = open_acl({"project.task": {"operations": {"write": {"fields": ["name"], "max_records": 5}}}})
    assert acl.forced_context("default", "sale.order") == OPEN_RULE_QUIET_CONTEXT
    assert acl.forced_context("default", "project.task") == {}
    assert acl.forced_context("default", "account.move") == {}
    both = WriteAclSet([acl, open_acl()])
    assert both.forced_context("default", "project.task") == OPEN_RULE_QUIET_CONTEXT
