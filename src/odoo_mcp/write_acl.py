"""Write-path model and field allowlist (``write_acl``), fail closed.

The read-path ``field_acl`` (:mod:`field_policy`) decides what a profile may
*see*. Nothing decided what a write-enabled profile may *change*: with
``ODOO_MCP_ENABLE_WRITES=1`` every model and field the Odoo user can write was
reachable through ``preview_write`` -> ``validate_write`` ->
``execute_approved_write``, plus ``chatter_post`` and allowlisted side-effect
methods. ``write_acl`` narrows a write-enabled profile to named record classes.

It lives in the same policy file as ``field_acl`` (``ODOO_MCP_FIELD_POLICY_FILE``,
else ``ODOO_MCP_POLICY_FILE``, else ``./odoo_mcp_policy.json``)::

    {
      "write_acl": {
        "default": {
          "product.supplierinfo": {
            "operations": {
              "create": {"fields": ["product_tmpl_id", "partner_id", "price"],
                         "max_records": 20},
              "write":  {"fields": ["price", "delay"], "max_records": 100}
            }
          },
          "product.template": {
            "operations": {"write": {"fields": ["categ_id", "barcode"],
                                     "max_records": 100}},
            "guards": [{"field": "categ_id", "comodel": "product.category",
                        "must_match": ["property_cost_method"]}]
          }
        }
      }
    }

Semantics:

- **No ``write_acl`` key: no change.** Existing deployments are unaffected.
- **A ``write_acl`` key governs every instance.** An instance with no entry may
  write nothing; there is no ``*`` wildcard and no inherited fallback, so a
  rule written for staging never opens production.
- On a governed instance a write is refused unless its model is listed, its
  operation is listed for that model, every value key is in that operation's
  ``fields``, the record count is within ``max_records``, and the ``context``
  carries no key outside :data:`ALLOWED_CONTEXT_KEYS` (a ``default_*`` key
  would set a field the list does not name).
- A **guard** applies when its ``field`` is in the values of a ``write``: every
  touched record's current value of ``field`` and the new value must point at
  ``comodel`` records that are equal on every ``must_match`` field. Any read
  failure, missing record or missing field refuses the write.
- **Record scope** (optional): ``create_context`` pins ``default_*`` keys a
  create must carry; ``record_domain`` must match every record a write or
  unlink names, read from Odoo; ``one2many`` limits line commands to create
  and update, with listed line fields, on the touched records' own lines.
- **Open rule** (optional, one per instance, key ``"*"``): any model not listed
  by name and not matching ``deny_models`` may be created or written, every
  field except those matching ``deny_fields``, up to ``max_records``. Never
  unlink, never ``default_*`` context. Relational values are checked twice:
  statically for shape, then against live ``fields_get`` (a one2many takes
  only create and update line commands on the touched records' own lines, a
  many2many only links unless its comodel is allowed, and no nested command
  reaches a denied model or field). Meant for a disposable test database; the
  Odoo user's own rights remain the boundary for what Odoo's own code does.
- ``chatter_post`` is refused on a governed instance, and ``execute_method``
  runs only methods the classifier calls read-only there: the side-effect
  allowlist and ``ODOO_MCP_ALLOW_UNKNOWN_METHODS`` do not apply.
- The policy is re-read on every check, and checked again at execute time, so
  tightening the file takes effect without a restart and a token validated
  under an older file cannot execute past a newer one. The scope loaded at
  startup is kept too, and a write must pass both: editing the file while the
  server runs can narrow the scope but never widen or remove it.
- ``ODOO_MCP_REQUIRE_WRITE_ACL=1`` makes the key mandatory: a missing file or
  key aborts startup and, at runtime, refuses every write, as a malformed
  block does. A scoped connector sets it, so deleting the key is no way out.
- A malformed ``write_acl`` refuses every write at check time and aborts
  startup (:func:`report_write_acl`), as a malformed ``field_acl`` does.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from .field_policy import field_policy_file_path
from .tool_helpers import truthy_env

WRITE_ACL_KEY = "write_acl"
REQUIRE_WRITE_ACL_ENV = "ODOO_MCP_REQUIRE_WRITE_ACL"
OPERATIONS = frozenset({"create", "write", "unlink"})
# Context keys that cannot change which fields a write sets. Everything else
# is refused: ``default_*`` keys set fields on create, and keys such as
# ``tracking_disable`` hide the change from the record's chatter.
ALLOWED_CONTEXT_KEYS = frozenset({"lang", "tz"})


class WriteAclError(ValueError):
    """Raised when a ``write_acl`` block is present but malformed (fail closed)."""


@dataclass(frozen=True)
class OperationRule:
    fields: FrozenSet[str]
    max_records: int


@dataclass(frozen=True)
class Guard:
    field: str
    comodel: str
    must_match: Tuple[str, ...]


@dataclass(frozen=True)
class One2manyRule:
    """Line edits through a one2many: which line fields, and on which comodel."""

    comodel: str
    inverse: str
    fields: FrozenSet[str]
    # Line fields that take a list of existing ids (a many2many such as
    # tax_ids): only link, unlink, clear and replace-with-ids commands, never
    # a nested create, update or delete. Every other line value is a scalar.
    id_list_fields: FrozenSet[str] = frozenset()
    # Every line an update (1) names must match this domain when read.
    line_domain: Tuple[Any, ...] = ()


def _is_int_id(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_id_list(value: Any) -> bool:
    """A many2many value that only picks existing records.

    A plain list of ids, or commands (6, 0, [ids]), (4, id), (3, id) and (5,).
    A nested create (0), update (1) or delete (2) is refused: those maintain
    the comodel's table, not the link.
    """
    if not isinstance(value, (list, tuple)):
        return False
    for item in value:
        if _is_int_id(item):
            continue
        if not isinstance(item, (list, tuple)) or not item:
            return False
        code = item[0]
        if code == 6 and len(item) == 3 and item[1] in (0, False):
            ids = item[2]
            if not isinstance(ids, (list, tuple)) or not all(map(_is_int_id, ids)):
                return False
        elif code in (3, 4) and len(item) in (2, 3) and _is_int_id(item[1]):
            pass
        elif code == 5 and len(item) in (1, 3):
            pass
        else:
            return False
    return True


@dataclass(frozen=True)
class ModelWriteRule:
    operations: Dict[str, OperationRule]
    guards: Tuple[Guard, ...]
    # Context keys a create must carry, each pinned to allowed values. This
    # is how a readonly selection such as account.move move_type is chosen:
    # through its default_* key, never as a value.
    create_context: Dict[str, FrozenSet[Any]] = field(default_factory=dict)
    # Every record a write or unlink touches must match this domain when the
    # guard reads it (for example state = draft).
    record_domain: Tuple[Any, ...] = ()
    one2many: Dict[str, One2manyRule] = field(default_factory=dict)


#: Operations an open rule may allow. Never unlink.
OPEN_OPERATIONS = frozenset({"create", "write"})
#: The open rule's key in an instance's block.
OPEN_RULE_KEY = "*"
#: Context the server itself adds to every create and write the open rule
#: governs: no tracking messages, no creation log, no follower subscription and
#: no assignment notice. The caller still cannot set any of these keys.
OPEN_RULE_QUIET_CONTEXT: Dict[str, Any] = {
    "tracking_disable": True,
    "mail_notrack": True,
    "mail_create_nolog": True,
    "mail_create_nosubscribe": True,
    "mail_auto_subscribe_no_notify": True,
}
#: Line commands an open rule accepts before field types are known:
#: create (0), update (1), unlink-link (3), link (4), replace-with-ids (6).
_OPEN_STATIC_CODES = frozenset({0, 1, 3, 4, 6})


def _matches(name: str, patterns: Tuple[str, ...]) -> bool:
    """Case-sensitive glob match (``account.*``, ``property_account_*``)."""
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _field_matches(model: Optional[str], name: str, patterns: Tuple[str, ...]) -> bool:
    """A field pattern is ``field_glob`` or ``model_glob:field_glob``.

    With ``model`` unknown (``None``), only unqualified patterns are tried; the
    live check, which knows every comodel, tries them all.
    """
    for pattern in patterns:
        model_glob, sep, field_glob = pattern.rpartition(":")
        if not sep:
            if fnmatch.fnmatchcase(name, pattern):
                return True
        elif model is not None and fnmatch.fnmatchcase(model, model_glob) and fnmatch.fnmatchcase(name, field_glob):
            return True
    return False


@dataclass(frozen=True)
class OpenRule:
    """Every model but the denied ones, every field but the denied ones."""

    max_records: Dict[str, int]
    deny_models: Tuple[str, ...]
    deny_fields: Tuple[str, ...]
    #: Denied on write (and line update) only; a create may set them.
    deny_write_fields: Tuple[str, ...] = ()
    #: Computed, unstored fields (whose inverse runs business code) the rule
    #: still lets a payload set. Empty by default: every such field is refused.
    allow_unstored_fields: Tuple[str, ...] = ()

    def covers(self, model: str) -> bool:
        return not _matches(model, self.deny_models)

    def denies_field(self, model: Optional[str], name: str, op: str) -> bool:
        if _field_matches(model, name, self.deny_fields):
            return True
        return op == "write" and _field_matches(model, name, self.deny_write_fields)


class WriteAcl:
    """Validated per-(instance, model) write rules."""

    def __init__(
        self,
        by_instance: Optional[Dict[str, Dict[str, ModelWriteRule]]],
        path: Optional[str] = None,
        open_rules: Optional[Dict[str, OpenRule]] = None,
    ) -> None:
        # ``None`` means no write_acl key at all (pass-through); an empty
        # mapping means the key is present and allows nothing anywhere.
        self._by_instance = by_instance
        self.path = path
        self._open: Dict[str, OpenRule] = dict(open_rules or {})

    def open_rule(self, instance: str, model: str) -> Optional[OpenRule]:
        """The open rule that governs ``model``, when no named rule does."""
        if self._by_instance is None or self.rule(instance, model) is not None:
            return None
        rule = self._open.get(instance)
        if rule is None or not rule.covers(model):
            return None
        return rule

    def forced_context(self, instance: str, model: str) -> Dict[str, Any]:
        """Context the server adds to an allowed write on ``model``."""
        return dict(OPEN_RULE_QUIET_CONTEXT) if self.open_rule(instance, model) else {}

    def active(self) -> bool:
        return self._by_instance is not None

    def instances(self) -> List[str]:
        return sorted(self._by_instance or {})

    def governs(self, instance: str) -> bool:
        """True when writes on ``instance`` are limited by this policy."""
        return self._by_instance is not None

    def rule(self, instance: str, model: str) -> Optional[ModelWriteRule]:
        if self._by_instance is None:
            return None
        return self._by_instance.get(instance, {}).get(model)

    def check_write(
        self,
        instance: str,
        model: str,
        operation: str,
        values: Optional[Dict[str, Any]] = None,
        values_list: Optional[List[Dict[str, Any]]] = None,
        record_ids: Optional[Iterable[Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """Return a refusal string, or ``None`` when the payload is in scope.

        Reads nothing from Odoo; guards are checked by :func:`check_guards`.
        Refusals name the model, operation and field names, never a value.
        """
        if self._by_instance is None:
            return None
        op = str(operation or "").strip().lower()
        rule = self.rule(instance, model)
        open_rule = self.open_rule(instance, model) if rule is None else None
        if open_rule is not None:
            return self._check_open(
                model, op, open_rule, values, values_list, record_ids, context
            )
        if rule is None:
            if self._open.get(instance) is not None:
                return (
                    f"write_acl ({self.path}): model {model} is denied on instance "
                    f"'{instance}' with this connector (Tier 3 / deny list)."
                )
            return (
                f"write_acl ({self.path}): model {model} is not writable on "
                f"instance '{instance}' with this connector."
            )
        op_rule = rule.operations.get(op)
        if op_rule is None:
            return (
                f"write_acl ({self.path}): operation '{op}' is not allowed on "
                f"{model} (allowed: {sorted(rule.operations) or 'none'})."
            )
        pinned = rule.create_context if op == "create" else {}
        allowed_context = ALLOWED_CONTEXT_KEYS | set(pinned)
        if context:
            extra = sorted(str(key) for key in context if key not in allowed_context)
            if extra:
                return (
                    f"write_acl ({self.path}): context keys {extra} are not "
                    f"allowed on a scoped write (allowed: {sorted(allowed_context)})."
                )
        for key, allowed_values in sorted(pinned.items()):
            if (context or {}).get(key) not in allowed_values:
                return (
                    f"write_acl ({self.path}): a create on {model} must set context "
                    f"{key} to one of {sorted(allowed_values)} with this connector."
                )
        # Every shape a caller can pass is checked, whichever one the
        # operation actually uses: values and values_list both, and record_ids
        # for any write or unlink.
        entries: List[Dict[str, Any]] = [values] if values else []
        if values_list is not None:
            entries += [entry for entry in values_list if isinstance(entry, dict)]
        if op in {"write", "unlink"}:
            count = len(list(record_ids or []))
        else:
            count = len(values_list) if values_list is not None else 1
        if count > op_rule.max_records:
            return (
                f"write_acl ({self.path}): {count} records exceeds the "
                f"{op_rule.max_records}-record limit for {op} on {model}; split "
                "the batch."
            )
        names: set[str] = set()
        for entry in entries:
            names.update(str(key) for key in entry)
        denied = sorted(names - op_rule.fields)
        if denied:
            return (
                f"write_acl ({self.path}): fields {denied} are not writable on "
                f"{model} for {op} with this connector (allowed: "
                f"{sorted(op_rule.fields)})."
            )
        for entry in entries:
            for name, sub in sorted(rule.one2many.items()):
                if name in entry:
                    refusal = self._check_line_commands(
                        model, op, name, sub, entry[name]
                    )
                    if refusal is not None:
                        return refusal
        return None

    def _check_open(
        self,
        model: str,
        op: str,
        rule: OpenRule,
        values: Optional[Dict[str, Any]],
        values_list: Optional[List[Dict[str, Any]]],
        record_ids: Optional[Iterable[Any]],
        context: Optional[Dict[str, Any]],
    ) -> Optional[str]:
        """Static checks of the open rule: operation, count, context, names, shapes."""
        limit = rule.max_records.get(op)
        if limit is None:
            return (
                f"write_acl ({self.path}): operation '{op}' is not allowed on "
                f"{model} (allowed: {sorted(rule.max_records)})."
            )
        if context:
            extra = sorted(str(key) for key in context if key not in ALLOWED_CONTEXT_KEYS)
            if extra:
                return (
                    f"write_acl ({self.path}): context keys {extra} are not "
                    f"allowed on a scoped write (allowed: {sorted(ALLOWED_CONTEXT_KEYS)})."
                )
        entries: List[Dict[str, Any]] = [values] if values else []
        if values_list is not None:
            entries += [entry for entry in values_list if isinstance(entry, dict)]
        if op == "write":
            count = len(list(record_ids or []))
        else:
            count = len(values_list) if values_list is not None else 1
        # Line creates (0) and updates (1) write records too: they count.
        nested = sum(
            1
            for entry in entries
            for value in entry.values()
            if isinstance(value, (list, tuple))
            for item in value
            if isinstance(item, (list, tuple)) and item and item[0] in (0, 1)
        )
        if count + nested > limit:
            return (
                f"write_acl ({self.path}): {count} records and {nested} line "
                f"creates or updates exceed the {limit}-record limit for {op} on "
                f"{model}; split the batch."
            )
        if not entries:
            return f"write_acl ({self.path}): a {op} on {model} must carry values."
        for entry in entries:
            denied = sorted(str(k) for k in entry if rule.denies_field(model, str(k), op))
            if denied:
                return (
                    f"write_acl ({self.path}): fields {denied} on {model} are denied "
                    "with this connector (Tier 3 / deny list)."
                )
            for key, value in sorted(entry.items(), key=lambda kv: str(kv[0])):
                refusal = self._open_value_shape(model, str(key), value, rule, nested=False)
                if refusal is not None:
                    return refusal
        return None

    def _open_value_shape(
        self, model: str, name: str, value: Any, rule: OpenRule, *, nested: bool
    ) -> Optional[str]:
        """Scalars pass; lists must be ids or allowed commands; one level of nesting."""
        if value is None or isinstance(value, (bool, int, float, str)):
            return None
        if not isinstance(value, (list, tuple)):
            return (
                f"write_acl ({self.path}): {model}.{name} takes a single value, a list "
                "of ids or line commands with this connector."
            )
        if nested:
            if _is_id_list(value):
                return None
            return (
                f"write_acl ({self.path}): {model}.{name} inside a line command "
                "takes existing ids only with this connector (no nested create, "
                "update or delete)."
            )
        for item in value:
            if _is_int_id(item):
                continue
            if not isinstance(item, (list, tuple)) or not item or item[0] not in _OPEN_STATIC_CODES:
                return (
                    f"write_acl ({self.path}): {model}.{name} takes only create (0), "
                    "update (1), unlink-link (3), link (4) and replace (6) commands "
                    "with this connector; never delete (2) or clear (5)."
                )
            code = item[0]
            if code in (0, 1):
                if len(item) != 3 or not isinstance(item[2], dict):
                    return (
                        f"write_acl ({self.path}): {model}.{name} line command "
                        f"{code} needs a values object."
                    )
                if code == 0 and item[1] not in (0, False):
                    return f"write_acl ({self.path}): {model}.{name} create command is malformed."
                if code == 1 and not _is_int_id(item[1]):
                    return f"write_acl ({self.path}): {model}.{name} update command needs a line id."
                line = item[2]
                # The comodel is not known here; the live check tries qualified patterns.
                line_op = "create" if code == 0 else "write"
                denied = sorted(str(k) for k in line if rule.denies_field(None, str(k), line_op))
                if denied:
                    return (
                        f"write_acl ({self.path}): line fields {denied} on "
                        f"{model}.{name} are denied with this connector."
                    )
                for key, sub in sorted(line.items(), key=lambda kv: str(kv[0])):
                    refusal = self._open_value_shape(model, f"{name}.{key}", sub, rule, nested=True)
                    if refusal is not None:
                        return refusal
            elif not _is_id_list([item]):
                return f"write_acl ({self.path}): {model}.{name} link command is malformed."
        return None

    def _check_line_commands(
        self, model: str, op: str, name: str, sub: One2manyRule, commands: Any
    ) -> Optional[str]:
        """Static shape check of one2many commands: create (0) and update (1) only.

        Update ids are checked against the touched records by
        :func:`check_guards`, which reads them.
        """
        bad = (
            f"write_acl ({self.path}): {model}.{name} takes only create (0) and "
            f"update (1) line commands with this connector, each with a values "
            f"object limited to {sorted(sub.fields)}"
        )
        if not isinstance(commands, (list, tuple)):
            return f"{bad}."
        for command in commands:
            if (
                not isinstance(command, (list, tuple))
                or len(command) != 3
                or not isinstance(command[2], dict)
            ):
                return f"{bad}."
            code, line_id, line_values = command
            if code == 0 and line_id in (0, False):
                pass
            elif (
                code == 1
                and op == "write"
                and isinstance(line_id, int)
                and not isinstance(line_id, bool)
            ):
                pass
            else:
                return f"{bad}; update (1) is allowed only on a write."
            denied = sorted(set(map(str, line_values)) - sub.fields)
            if denied:
                return (
                    f"write_acl ({self.path}): line fields {denied} are not "
                    f"writable on {model}.{name} with this connector (allowed: "
                    f"{sorted(sub.fields)})."
                )
            for key, value in sorted(line_values.items()):
                if key in sub.id_list_fields:
                    if not _is_id_list(value):
                        return (
                            f"write_acl ({self.path}): line field {key} on "
                            f"{model}.{name} takes existing ids only (a list of "
                            "ids, or commands 6, 4, 3 or 5) with this connector."
                        )
                elif value is not None and not isinstance(
                    value, (bool, int, float, str)
                ):
                    return (
                        f"write_acl ({self.path}): line field {key} on "
                        f"{model}.{name} takes a single value with this connector."
                    )
        return None

    def check_chatter(self, instance: str) -> Optional[str]:
        if self._by_instance is None:
            return None
        return (
            f"write_acl ({self.path}): chatter_post is not available on instance "
            f"'{instance}' with this connector; it is limited to the record "
            "edits its write_acl lists."
        )

    def check_side_effect_method(
        self, instance: str, model: str, method: str
    ) -> Optional[str]:
        if self._by_instance is None:
            return None
        return (
            f"write_acl ({self.path}): {model}.{method} is not a read-only "
            f"method, and instance '{instance}' runs only read-only methods "
            "with this connector."
        )


def _id_of(value: Any) -> Any:
    """Normalize a many2one read value ([id, name] / id / False) to an id."""
    if isinstance(value, (list, tuple)):
        return value[0] if value else False
    return value


def _comparable(value: Any) -> Any:
    """Make a read value comparable: many2one -> id, x2many -> sorted ids."""
    if isinstance(value, (list, tuple)):
        if len(value) == 2 and isinstance(value[0], int) and isinstance(value[1], str):
            return value[0]
        return tuple(sorted(value))
    return value


def _check_record_scope(
    acl: WriteAcl,
    odoo: Any,
    model: str,
    op: str,
    rule: ModelWriteRule,
    values: Optional[Dict[str, Any]],
    record_ids: Optional[Iterable[Any]],
) -> Optional[str]:
    """Refuse unless every touched record matches ``record_domain`` and every
    line a one2many update (1) names belongs to a touched record."""
    if op not in {"write", "unlink"}:
        return None
    ids = sorted({int(rid) for rid in record_ids or []})
    line_updates: Dict[str, List[int]] = {}
    for name in rule.one2many:
        commands = (values or {}).get(name)
        if not isinstance(commands, (list, tuple)):
            commands = []
        line_updates[name] = sorted(
            {
                cmd[1]
                for cmd in commands
                if isinstance(cmd, (list, tuple))
                and len(cmd) == 3
                and cmd[0] == 1
                and isinstance(cmd[1], int)
                and not isinstance(cmd[1], bool)
            }
        )
    if not rule.record_domain and not any(line_updates.values()):
        return None
    if not ids:
        return f"write_acl ({acl.path}): a {op} on {model} must name its records."
    try:
        if rule.record_domain:
            found = odoo.execute_method(
                model,
                "search",
                [["id", "in", ids], *rule.record_domain],
                context={"active_test": False},
            )
            if sorted(int(i) for i in found or []) != ids:
                return (
                    f"write_acl ({acl.path}): some {model} records are outside "
                    f"this connector's scope {list(rule.record_domain)}; nothing "
                    "was changed. Ask Dalton."
                )
        for name, line_ids in sorted(line_updates.items()):
            if not line_ids:
                continue
            sub = rule.one2many[name]
            lines = odoo.execute_method(
                sub.comodel,
                "read",
                line_ids,
                [sub.inverse],
                context={"active_test": False},
            )
            owners = {_id_of(row.get(sub.inverse)) for row in lines or []}
            if len(lines or []) != len(line_ids) or not owners <= set(ids):
                return (
                    f"write_acl ({acl.path}): {model}.{name} updates lines that "
                    f"do not belong to the {model} records named; refusing the write."
                )
            if sub.line_domain:
                found = odoo.execute_method(
                    sub.comodel,
                    "search",
                    [["id", "in", line_ids], *sub.line_domain],
                    context={"active_test": False},
                )
                if sorted(int(i) for i in found or []) != line_ids:
                    return (
                        f"write_acl ({acl.path}): {model}.{name} updates lines "
                        f"outside {list(sub.line_domain)} (for example tax or "
                        "payment-term lines); refusing the write."
                    )
    except Exception as exc:  # fail closed on any read error
        return (
            f"write_acl ({acl.path}): the scope of {model} records could not be "
            f"checked ({type(exc).__name__}); refusing the write."
        )
    return None


_FIELDS_GET_ATTRIBUTES = ["type", "relation", "relation_field", "store", "related", "readonly"]
_X2MANY = ("one2many", "many2many")
#: How many hops a related path may take before the check gives up (refuses).
_MAX_RELATED_HOPS = 6


def _fields_of(odoo: Any, model: str) -> Dict[str, Any]:
    fields = odoo.execute_method(model, "fields_get", attributes=_FIELDS_GET_ATTRIBUTES)
    if not isinstance(fields, dict) or not fields:
        raise ValueError("fields_get returned nothing")
    return fields


def _related_path(meta: Dict[str, Any]) -> List[str]:
    related = meta.get("related")
    if not related:
        return []
    if isinstance(related, str):
        return [part for part in related.split(".") if part]
    if isinstance(related, (list, tuple)) and all(isinstance(p, str) for p in related):
        return [str(p) for p in related]
    raise ValueError("related path has an unexpected shape")


class _FieldCache:
    def __init__(self, odoo: Any) -> None:
        self.odoo = odoo
        self.models: Dict[str, Dict[str, Any]] = {}

    def __call__(self, model: str) -> Dict[str, Any]:
        if model not in self.models:
            self.models[model] = _fields_of(self.odoo, model)
        return self.models[model]


def _open_field_refusal(
    acl: WriteAcl,
    rule: OpenRule,
    fields_of: _FieldCache,
    model: str,
    name: str,
    op: str,
    depth: int = 0,
    entry: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Where does a write to ``model.name`` really land? Refuse if denied or unknown.

    ``entry`` is the payload (or line) the field sits in. On a create that also
    sets the path's first hop to an existing record, the related field writes
    that existing record, so its end is checked as a write.

    A related field (delegated ``_inherits`` fields are related fields) writes
    to the end of its path: every hop's comodel must be allowed, and the last
    field is checked again on its own model. A computed field that is neither
    stored nor related runs its inverse, which is business code on other
    models: refused unless the rule names it in ``allow_unstored_fields``.
    Metadata without ``store`` refuses (the server cannot tell).
    """
    where = f"write_acl ({acl.path})"
    if depth > _MAX_RELATED_HOPS:
        return f"{where}: {model}.{name} is related through too many hops; refusing."
    if rule.denies_field(model, name, op):
        return f"{where}: {model}.{name} is denied with this connector (Tier 3 / deny list)."
    meta = fields_of(model).get(name)
    if not isinstance(meta, dict):
        return f"{where}: {model} has no field {name} this connector can write."
    if not isinstance(meta.get("store"), bool) or "type" not in meta:
        return (
            f"{where}: field metadata for {model}.{name} does not say whether it is "
            "stored; refusing."
        )
    path = _related_path(meta)
    if path:
        current = model
        for hop in path[:-1]:
            hop_meta = fields_of(current).get(hop)
            if not isinstance(hop_meta, dict) or not hop_meta.get("relation"):
                return f"{where}: {model}.{name} is related through {current}.{hop}, which cannot be followed; refusing."
            current = str(hop_meta["relation"])
            if _matches(current, rule.deny_models):
                return (
                    f"{where}: {model}.{name} is related to {current}, which is "
                    "denied with this connector (Tier 3 / deny list)."
                )
        end_op = op
        if op == "create" and entry is not None and entry.get(path[0]):
            end_op = "write"
        return _open_field_refusal(acl, rule, fields_of, current, path[-1], end_op, depth + 1)
    if not meta["store"] and not _field_matches(model, name, rule.allow_unstored_fields):
        return (
            f"{where}: {model}.{name} is computed and not stored; writing it runs "
            "Odoo's inverse code on other records, which this connector does not allow."
        )
    return None


def _check_open_live(
    acl: WriteAcl,
    odoo: Any,
    instance: str,
    model: str,
    op: str,
    rule: OpenRule,
    values: Optional[Dict[str, Any]],
    record_ids: Optional[Iterable[Any]],
    values_list: Optional[List[Dict[str, Any]]],
) -> Optional[str]:
    """Check an open-rule payload against live field metadata. Fails closed.

    Every field must exist (a field the read mask hides does not) and land
    where the rule allows (see :func:`_open_field_refusal`). A one2many takes
    only create (0) and, on a write, update (1) of lines that belong to the
    touched records. A many2many may link and unlink, and create (0), but
    never update (1) a record in place. Line commands may not reach a denied
    comodel, nor a comodel that has its own named rule (it would bypass that
    rule's field list). Line values get the same field checks on the comodel.
    """
    entries: List[Dict[str, Any]] = [values] if values else []
    entries += [e for e in values_list or [] if isinstance(e, dict)]
    ids = sorted({int(r) for r in record_ids or []})
    where = f"write_acl ({acl.path})"
    try:
        fields_of = _FieldCache(odoo)
        fields = fields_of(model)
        for entry in entries:
            for name, value in sorted(entry.items(), key=lambda kv: str(kv[0])):
                refusal = _open_field_refusal(
                    acl, rule, fields_of, model, str(name), op, entry=entry
                )
                if refusal is not None:
                    return refusal
                meta = fields[name]
                ftype = meta.get("type")
                if ftype not in _X2MANY:
                    if isinstance(value, (list, tuple)) and ftype != "many2one":
                        return f"{where}: {model}.{name} is not a relational list field."
                    if ftype == "many2one" and isinstance(value, (list, tuple)):
                        return f"{where}: {model}.{name} takes one id."
                    continue
                comodel = str(meta.get("relation") or "")
                commands = list(value) if isinstance(value, (list, tuple)) else []
                writes_comodel = any(
                    isinstance(c, (list, tuple)) and c and c[0] in (0, 1) for c in commands
                )
                if ftype == "many2many" and any(
                    isinstance(c, (list, tuple)) and c and c[0] == 1 for c in commands
                ):
                    return (
                        f"{where}: {model}.{name} is a many2many: update (1) would "
                        "change a shared record in place; not with this connector."
                    )
                if ftype == "one2many":
                    if not isinstance(value, (list, tuple)) or not all(
                        isinstance(c, (list, tuple)) and c and c[0] in (0, 1) for c in value
                    ):
                        return (
                            f"{where}: {model}.{name} is a one2many: only create (0) "
                            "and update (1) line commands with this connector."
                        )
                    if any(c[0] == 1 for c in value):
                        if op != "write" or not ids:
                            return (
                                f"{where}: {model}.{name} update (1) is allowed only "
                                "on a write of named records."
                            )
                        inverse = str(meta.get("relation_field") or "")
                        line_ids = sorted({int(c[1]) for c in value if c[0] == 1})
                        if not inverse:
                            return (
                                f"{where}: {model}.{name} has no inverse field to "
                                "check line owners; refusing."
                            )
                        lines = odoo.execute_method(
                            comodel, "read", line_ids, [inverse],
                            context={"active_test": False},
                        )
                        owners = {_id_of(row.get(inverse)) for row in lines or []}
                        if len(lines or []) != len(line_ids) or not owners <= set(ids):
                            return (
                                f"{where}: {model}.{name} updates lines that do not "
                                f"belong to the {model} records named."
                            )
                if not writes_comodel:
                    continue
                if _matches(comodel, rule.deny_models):
                    return (
                        f"{where}: {model}.{name} would create or change {comodel} "
                        "records, which are denied with this connector (Tier 3 / deny list)."
                    )
                if acl.rule(instance, comodel) is not None:
                    return (
                        f"{where}: {model}.{name} would create or change {comodel} "
                        "records, which have their own write rule; write them directly."
                    )
                sub_fields = fields_of(comodel)
                for command in commands:
                    if not (isinstance(command, (list, tuple)) and command[0] in (0, 1)):
                        continue
                    line_op = "create" if command[0] == 0 else "write"
                    for key, sub in sorted(command[2].items(), key=lambda kv: str(kv[0])):
                        refusal = _open_field_refusal(
                            acl, rule, fields_of, comodel, str(key), line_op, entry=command[2]
                        )
                        if refusal is not None:
                            return refusal
                        sub_meta = sub_fields[key]
                        if isinstance(sub, (list, tuple)) and sub_meta.get("type") != "many2many":
                            return (
                                f"{where}: {comodel}.{key} inside a line command takes "
                                "existing ids on a many2many only."
                            )
    except Exception as exc:  # fail closed on any read error
        return (
            f"{where}: the write on {model} could not be checked against live field "
            f"metadata ({type(exc).__name__}); refusing the write."
        )
    return None


def check_guards(
    acl: WriteAcl,
    odoo: Any,
    instance: str,
    model: str,
    operation: str,
    values: Optional[Dict[str, Any]],
    record_ids: Optional[Iterable[Any]],
    values_list: Optional[List[Dict[str, Any]]] = None,
) -> Optional[str]:
    """Return a refusal string unless every applicable guard holds.

    Reads the touched records' current ``field`` and the old and new
    ``comodel`` records through ``odoo``. Fails closed on every error.
    """
    if isinstance(acl, WriteAclSet):
        for member in acl.members:
            refusal = check_guards(
                member,
                odoo,
                instance,
                model,
                operation,
                values,
                record_ids,
                values_list,
            )
            if refusal is not None:
                return refusal
        return None
    rule = acl.rule(instance, model)
    if rule is None:
        open_rule = acl.open_rule(instance, model)
        if open_rule is None:
            return None
        return _check_open_live(
            acl, odoo, instance, model, str(operation or "").strip().lower(), open_rule,
            values, record_ids, values_list,
        )
    op = str(operation or "").strip().lower()
    refusal = _check_record_scope(acl, odoo, model, op, rule, values, record_ids)
    if refusal is not None:
        return refusal
    if not rule.guards:
        return None
    create_entries = [values or {}]
    create_entries += [e for e in values_list or [] if isinstance(e, dict)]
    for guard in rule.guards:
        if op == "create" and any(guard.field in entry for entry in create_entries):
            return (
                f"write_acl ({acl.path}): {guard.field} cannot be set on create "
                f"of {model} with this connector; it is guarded on write only."
            )
        if op != "write" or not values or guard.field not in values:
            continue
        ids = [int(rid) for rid in record_ids or []]
        new_id = _id_of(values[guard.field])
        if not isinstance(new_id, int) or isinstance(new_id, bool) or not ids:
            return (
                f"write_acl ({acl.path}): {guard.field} on {model} must be set "
                f"to one {guard.comodel} id on named records."
            )
        try:
            current = odoo.execute_method(
                model,
                "read",
                ids,
                [guard.field],
                context={"active_test": False},
            )
            old_ids = {_id_of(row.get(guard.field)) for row in current}
            if len(current) != len(set(ids)):
                return (
                    f"write_acl ({acl.path}): could not read {guard.field} on "
                    f"every {model} record; refusing the write."
                )
            if False in old_ids:
                # No current target means nothing to compare against, so this
                # is not a move between equal records. Ask Dalton.
                return (
                    f"write_acl ({acl.path}): some {model} records have no "
                    f"{guard.field} now; setting a first {guard.comodel} is not a "
                    "move between equal ones, so this connector refuses it. Ask Dalton."
                )
            category_ids = sorted({new_id, *old_ids})
            categories = odoo.execute_method(
                guard.comodel,
                "read",
                category_ids,
                list(guard.must_match),
                context={"active_test": False},
            )
        except Exception as exc:  # fail closed on any read error
            return (
                f"write_acl ({acl.path}): guard on {model}.{guard.field} could "
                f"not be checked ({type(exc).__name__}); refusing the write."
            )
        by_id = {row.get("id"): row for row in categories if isinstance(row, dict)}
        if set(by_id) != set(category_ids):
            return (
                f"write_acl ({acl.path}): {guard.comodel} records "
                f"{sorted(set(category_ids) - set(by_id))} could not be read; "
                "refusing the write."
            )
        target = by_id[new_id]
        for old_id in sorted(old_ids):
            source = by_id[old_id]
            missing = [
                name
                for name in guard.must_match
                if name not in source or name not in target
            ]
            if missing:
                return (
                    f"write_acl ({acl.path}): {guard.comodel} fields {missing} "
                    "could not be read; refusing the write."
                )
            differ = [
                name
                for name in guard.must_match
                if _comparable(source[name]) != _comparable(target[name])
            ]
            if differ:
                return (
                    f"write_acl ({acl.path}): moving {model} from {guard.comodel} "
                    f"{old_id} to {new_id} changes {differ}; this connector moves "
                    "only between categories equal on those fields. Ask Dalton."
                )
    return None


def _parse_operation(where: str, spec: Any) -> OperationRule:
    if not isinstance(spec, dict):
        raise WriteAclError(f"{where} must be an object")
    fields = spec.get("fields")
    if not isinstance(fields, list) or not all(isinstance(f, str) for f in fields):
        raise WriteAclError(f"{where}.fields must be a list of field names")
    max_records = spec.get("max_records")
    if (
        not isinstance(max_records, int)
        or isinstance(max_records, bool)
        or max_records < 1
    ):
        raise WriteAclError(f"{where}.max_records must be a positive integer")
    return OperationRule(
        fields=frozenset(f.strip() for f in fields if f.strip()),
        max_records=max_records,
    )


def _parse_guard(where: str, spec: Any) -> Guard:
    if not isinstance(spec, dict):
        raise WriteAclError(f"{where} must be an object")
    field = spec.get("field")
    comodel = spec.get("comodel")
    must_match = spec.get("must_match")
    if not isinstance(field, str) or not field.strip():
        raise WriteAclError(f"{where}.field must be a field name")
    if not isinstance(comodel, str) or not comodel.strip():
        raise WriteAclError(f"{where}.comodel must be a model name")
    if (
        not isinstance(must_match, list)
        or not must_match
        or not all(isinstance(f, str) and f.strip() for f in must_match)
    ):
        raise WriteAclError(
            f"{where}.must_match must be a non-empty list of field names"
        )
    return Guard(
        field=field.strip(),
        comodel=comodel.strip(),
        must_match=tuple(f.strip() for f in must_match),
    )


def _parse_create_context(
    where: str, spec: Any, ops: Dict[str, Any]
) -> Dict[str, FrozenSet[Any]]:
    if not isinstance(spec, dict):
        raise WriteAclError(f"{where} must be an object")
    if spec and "create" not in ops:
        raise WriteAclError(f"{where} needs a create operation")
    pinned: Dict[str, FrozenSet[Any]] = {}
    for key, allowed in spec.items():
        if not str(key).startswith("default_"):
            raise WriteAclError(f"{where}: only default_* keys can be pinned")
        if (
            not isinstance(allowed, list)
            or not allowed
            or not all(isinstance(v, str) for v in allowed)
        ):
            raise WriteAclError(f"{where}.{key} must be a non-empty list of values")
        pinned[str(key)] = frozenset(allowed)
    return pinned


def _parse_record_domain(where: str, spec: Any) -> Tuple[Any, ...]:
    if not isinstance(spec, list) or not all(
        isinstance(term, list)
        and len(term) == 3
        and isinstance(term[0], str)
        and isinstance(term[1], str)
        for term in spec
    ):
        # Plain [field, operator, value] terms only, implicitly ANDed: no
        # '|' or '!' that could turn a narrowing domain into a wider one.
        raise WriteAclError(f"{where} must be a list of [field, operator, value] terms")
    return tuple(spec)


def _parse_one2many(
    where: str, spec: Any, ops: Dict[str, Any]
) -> Dict[str, One2manyRule]:
    if not isinstance(spec, dict):
        raise WriteAclError(f"{where} must be an object")
    rules: Dict[str, One2manyRule] = {}
    for name, sub in spec.items():
        if not isinstance(sub, dict) or set(sub) - {
            "comodel",
            "inverse",
            "fields",
            "id_list_fields",
            "line_domain",
        }:
            raise WriteAclError(
                f"{where}.{name} must be an object with comodel, inverse and "
                "fields (and optionally id_list_fields, line_domain)"
            )
        id_lists = sub.get("id_list_fields", [])
        if not isinstance(id_lists, list) or not all(
            isinstance(f, str) and f in (sub.get("fields") or []) for f in id_lists
        ):
            raise WriteAclError(
                f"{where}.{name}.id_list_fields must list names from its fields"
            )
        comodel, inverse, fields = (
            sub.get("comodel"),
            sub.get("inverse"),
            sub.get("fields"),
        )
        if not isinstance(comodel, str) or not comodel.strip():
            raise WriteAclError(f"{where}.{name}.comodel must be a model name")
        if not isinstance(inverse, str) or not inverse.strip():
            raise WriteAclError(f"{where}.{name}.inverse must be a field name")
        if not isinstance(fields, list) or not all(isinstance(f, str) for f in fields):
            raise WriteAclError(f"{where}.{name}.fields must be a list of field names")
        if not any(
            name in (op_spec or {}).get("fields", []) for op_spec in ops.values()
        ):
            raise WriteAclError(f"{where}.{name} is not in any operation's fields")
        rules[str(name)] = One2manyRule(
            comodel=comodel.strip(),
            inverse=inverse.strip(),
            fields=frozenset(f.strip() for f in fields if f.strip()),
            id_list_fields=frozenset(id_lists),
            line_domain=_parse_record_domain(
                f"{where}.{name}.line_domain", sub.get("line_domain", [])
            ),
        )
    return rules


def parse_write_acl(data: Dict[str, Any], path: Optional[str] = None) -> WriteAcl:
    """Validate the ``write_acl`` block of a policy object."""
    if WRITE_ACL_KEY not in data:
        return WriteAcl(None, path)
    acl = data[WRITE_ACL_KEY]
    if not isinstance(acl, dict):
        raise WriteAclError(f"'{WRITE_ACL_KEY}' must be an object")
    by_instance: Dict[str, Dict[str, ModelWriteRule]] = {}
    open_rules: Dict[str, OpenRule] = {}
    for instance, models in acl.items():
        if not isinstance(models, dict):
            raise WriteAclError(f"write_acl['{instance}'] must be an object")
        rules: Dict[str, ModelWriteRule] = {}
        for model, spec in models.items():
            where = f"write_acl['{instance}']['{model}']"
            if model == OPEN_RULE_KEY:
                open_rules[str(instance)] = _parse_open_rule(where, spec)
                continue
            if "*" in model or "?" in model or "[" in model:
                raise WriteAclError(f"{where}: a named rule takes one exact model name")
            if not isinstance(spec, dict):
                raise WriteAclError(f"{where} must be an object")
            unknown = sorted(
                set(spec)
                - {
                    "operations",
                    "guards",
                    "comment",
                    "create_context",
                    "record_domain",
                    "one2many",
                }
            )
            if unknown:
                raise WriteAclError(f"{where} has unknown keys {unknown}")
            ops = spec.get("operations")
            if not isinstance(ops, dict) or not ops:
                raise WriteAclError(f"{where}.operations must be a non-empty object")
            bad_ops = sorted(set(ops) - OPERATIONS)
            if bad_ops:
                raise WriteAclError(
                    f"{where}.operations has unknown operations {bad_ops}"
                )
            guards_raw = spec.get("guards", [])
            if not isinstance(guards_raw, list):
                raise WriteAclError(f"{where}.guards must be a list")
            rules[model] = ModelWriteRule(
                operations={
                    op: _parse_operation(f"{where}.operations.{op}", op_spec)
                    for op, op_spec in ops.items()
                },
                guards=tuple(
                    _parse_guard(f"{where}.guards[{i}]", g)
                    for i, g in enumerate(guards_raw)
                ),
                create_context=_parse_create_context(
                    f"{where}.create_context", spec.get("create_context", {}), ops
                ),
                record_domain=_parse_record_domain(
                    f"{where}.record_domain", spec.get("record_domain", [])
                ),
                one2many=_parse_one2many(
                    f"{where}.one2many", spec.get("one2many", {}), ops
                ),
            )
        open_rule = open_rules.get(str(instance))
        if open_rule is not None:
            clash = sorted(m for m in rules if _matches(m, open_rule.deny_models))
            if clash:
                raise WriteAclError(
                    f"write_acl['{instance}'] names {clash} by name, but its open "
                    "rule denies them; remove one"
                )
        by_instance[str(instance)] = rules
    return WriteAcl(by_instance, path, open_rules)


def _patterns(where: str, raw: Any, *, required: bool) -> Tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(p, str) and p.strip() for p in raw):
        raise WriteAclError(f"{where} must be a list of names or glob patterns")
    if required and not raw:
        raise WriteAclError(f"{where} must not be empty")
    return tuple(sorted({p.strip() for p in raw}))


def _parse_open_rule(where: str, spec: Any) -> OpenRule:
    """Parse the ``"*"`` rule: create/write only, a non-empty deny list."""
    if not isinstance(spec, dict):
        raise WriteAclError(f"{where} must be an object")
    unknown = sorted(
        set(spec)
        - {
            "operations",
            "deny_models",
            "deny_fields",
            "deny_write_fields",
            "allow_unstored_fields",
            "comment",
        }
    )
    if unknown:
        raise WriteAclError(f"{where} has unknown keys {unknown}")
    ops = spec.get("operations")
    if not isinstance(ops, dict) or not ops:
        raise WriteAclError(f"{where}.operations must be a non-empty object")
    bad = sorted(set(ops) - OPEN_OPERATIONS)
    if bad:
        raise WriteAclError(
            f"{where}.operations may name only create and write (never {bad})"
        )
    limits: Dict[str, int] = {}
    for op, op_spec in ops.items():
        if not isinstance(op_spec, dict) or set(op_spec) - {"max_records"}:
            raise WriteAclError(
                f"{where}.operations.{op} takes only max_records (every field but "
                "deny_fields is writable)"
            )
        limit = op_spec.get("max_records")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise WriteAclError(f"{where}.operations.{op}.max_records must be a positive integer")
        limits[op] = limit
    return OpenRule(
        max_records=limits,
        deny_models=_patterns(f"{where}.deny_models", spec.get("deny_models"), required=True),
        deny_fields=_patterns(f"{where}.deny_fields", spec.get("deny_fields", []), required=False),
        deny_write_fields=_patterns(
            f"{where}.deny_write_fields", spec.get("deny_write_fields", []), required=False
        ),
        allow_unstored_fields=_patterns(
            f"{where}.allow_unstored_fields", spec.get("allow_unstored_fields", []), required=False
        ),
    )


def load_write_acl() -> WriteAcl:
    """Load ``write_acl`` from the field-policy file; raise WriteAclError if malformed.

    Re-read on every call: writes are rare next to reads, and a cached copy
    would let a token validated under an older, wider file execute after the
    file was narrowed.
    """
    path = field_policy_file_path()
    if path is None:
        return WriteAcl(None, None)
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WriteAclError(f"Cannot read write policy file {path}: {exc}")
    if not isinstance(data, dict):
        raise WriteAclError(f"Write policy file {path} must contain an object")
    return parse_write_acl(data, path)


class _BrokenWriteAcl(WriteAcl):
    """Stand-in for a malformed or required-but-missing scope: allows nothing."""

    def __init__(self, error: str) -> None:
        super().__init__({}, None)
        self.error = error

    def check_write(
        self, instance: str, model: str, *args: Any, **kwargs: Any
    ) -> Optional[str]:
        return f"write_acl cannot be used, so every write is refused: {self.error}"

    def check_chatter(self, instance: str) -> Optional[str]:
        return f"write_acl cannot be used, so chatter_post is refused: {self.error}"

    def check_side_effect_method(
        self, instance: str, model: str, method: str
    ) -> Optional[str]:
        return f"write_acl cannot be used, so side-effect methods are refused: {self.error}"


class WriteAclSet(WriteAcl):
    """Several scopes a write must satisfy at once (startup and current file)."""

    def __init__(self, members: List[WriteAcl]) -> None:
        super().__init__(None, None)
        self.members = members

    def active(self) -> bool:
        return any(m.active() for m in self.members)

    def governs(self, instance: str) -> bool:
        return any(m.governs(instance) for m in self.members)

    def check_write(self, *args: Any, **kwargs: Any) -> Optional[str]:
        for member in self.members:
            refusal = member.check_write(*args, **kwargs)
            if refusal is not None:
                return refusal
        return None

    def forced_context(self, instance: str, model: str) -> Dict[str, Any]:
        forced: Dict[str, Any] = {}
        for member in self.members:
            forced.update(member.forced_context(instance, model))
        return forced

    def check_chatter(self, instance: str) -> Optional[str]:
        for member in self.members:
            refusal = member.check_chatter(instance)
            if refusal is not None:
                return refusal
        return None

    def check_side_effect_method(
        self, instance: str, model: str, method: str
    ) -> Optional[str]:
        for member in self.members:
            refusal = member.check_side_effect_method(instance, model, method)
            if refusal is not None:
                return refusal
        return None


# The scope the server started with (set by report_write_acl at startup).
_startup_acl: Optional[WriteAcl] = None


def reset_write_acl_snapshot() -> None:
    """Drop the startup scope (intended for tests)."""
    global _startup_acl
    _startup_acl = None


def _load_checked() -> WriteAcl:
    """Load the file, then enforce ODOO_MCP_REQUIRE_WRITE_ACL; raise if unusable."""
    acl = load_write_acl()
    if truthy_env(REQUIRE_WRITE_ACL_ENV) and not acl.active():
        raise WriteAclError(
            f"{REQUIRE_WRITE_ACL_ENV} is set but the policy file "
            f"({acl.path or 'none configured'}) has no '{WRITE_ACL_KEY}' key"
        )
    return acl


def current_write_acl() -> WriteAcl:
    """The scope for this call: the startup scope and the file as it reads now.

    A malformed file, or a missing scope while one is required, yields a
    refuse-all policy. Once the server started scoped, the startup scope stays
    in force, so the file can narrow it but not widen or remove it.
    """
    try:
        current = _load_checked()
    except WriteAclError as exc:
        current = _BrokenWriteAcl(str(exc))
    if _startup_acl is None or not _startup_acl.active():
        return current
    return WriteAclSet([_startup_acl, current])


def write_acl_posture() -> Dict[str, Any]:
    """Non-secret posture: whether write_acl is active and what it names."""
    try:
        acl = load_write_acl()
    except WriteAclError as exc:
        return {"active": True, "error": str(exc), "writable": {}}
    if not acl.active():
        return {"active": False, "required": truthy_env(REQUIRE_WRITE_ACL_ENV)}
    writable: Dict[str, Dict[str, List[str]]] = {}
    for instance in acl.instances():
        writable[instance] = {
            model: sorted(rule.operations)
            for model, rule in sorted((acl._by_instance or {})[instance].items())
        }
        open_rule = acl._open.get(instance)
        if open_rule is not None:
            writable[instance][OPEN_RULE_KEY] = sorted(open_rule.max_records)
    return {
        "active": True,
        "required": truthy_env(REQUIRE_WRITE_ACL_ENV),
        "startup_scope_pinned": _startup_acl is not None and _startup_acl.active(),
        "file": acl.path,
        "writable": writable,
    }


def report_write_acl() -> Tuple[List[str], Optional[WriteAclError]]:
    """Startup lines for write_acl plus a fatal error when it is malformed.

    Also records the startup scope that every later write must satisfy.
    """
    global _startup_acl
    try:
        acl = _load_checked()
    except WriteAclError as exc:
        return (
            [
                f"[odoo-mcp] WRITE ACL ERROR: {exc} — refusing to start rather "
                "than running with an unreadable write scope."
            ],
            exc,
        )
    _startup_acl = acl
    if not acl.active():
        return (
            ["[odoo-mcp] write ACL: none — writes are not narrowed by model."],
            None,
        )
    posture = write_acl_posture()
    scoped = "; ".join(
        f"{instance}: {', '.join(models) or 'nothing'}"
        for instance, models in posture["writable"].items()
    )
    return (
        [
            f"[odoo-mcp] write ACL: {acl.path} (writable models — {scoped or 'none'}; "
            "an instance with no key writes nothing)"
        ],
        None,
    )
