# Write ACL (`write_acl`)

`field_acl` decides what a connector may **read**. `write_acl` decides what a
write-enabled connector may **change**. Without it, `ODOO_MCP_ENABLE_WRITES=1`
reaches every model and field the Odoo user can write. With it, the connector
writes only the record classes the file names.

It is a key in the same policy file as `field_acl`
(`ODOO_MCP_FIELD_POLICY_FILE`, else `ODOO_MCP_POLICY_FILE`, else
`./odoo_mcp_policy.json`).

```json
{
  "write_acl": {
    "default": {
      "product.supplierinfo": {
        "operations": {
          "create": {"fields": ["product_tmpl_id", "partner_id", "price"], "max_records": 20},
          "write":  {"fields": ["price", "delay"], "max_records": 100}
        }
      },
      "product.template": {
        "operations": {"write": {"fields": ["categ_id", "barcode"], "max_records": 100}},
        "guards": [
          {"field": "categ_id", "comodel": "product.category",
           "must_match": ["property_cost_method", "property_valuation"]}
        ]
      }
    }
  }
}
```

## Rules

| Situation | Result |
|---|---|
| No `write_acl` key | No change. Writes behave as before. |
| `write_acl` present, instance has no entry | That instance writes nothing. No fallback between instances. |
| Model not listed | Refused. |
| Operation not listed for the model (`unlink` included) | Refused. |
| A value key not in that operation's `fields` | Refused. Applies to every entry of a `values_list`. |
| More records than `max_records` | Refused; split the batch. Counts `record_ids` for write/unlink and entries for create. |
| A `context` key other than `lang` or `tz` | Refused. `default_*` keys would set unlisted fields on create; `tracking_disable` would hide the change from the chatter. |
| Guard `field` in a write's values | Each touched record's current `comodel` and the new one are read; the write runs only if they are equal on every `must_match` field. Any read error, missing record or missing field refuses. A guarded field cannot be set on create. |
| `chatter_post` | Refused on a governed instance. |
| `execute_method` | Only methods the classifier calls read-only. The side-effect allowlist and `ODOO_MCP_ALLOW_UNKNOWN_METHODS` do not apply. |
| Malformed `write_acl` | Startup aborts. If the file breaks while running, every write is refused. |
| `ODOO_MCP_REQUIRE_WRITE_ACL=1` and no file or no key | Startup aborts; at runtime every write is refused. A scoped connector sets it. |
| File edited while the server runs | A write must pass both the scope loaded at startup and the file as it reads now. Narrowing works at once; widening or deleting the key changes nothing until a restart, and with the require flag a restart without the key does not start. |

## Record scope: pinned create context, record domain, line rules

Three optional keys on a model rule narrow which records a write may touch,
not only which fields:

```json
"account.move": {
  "operations": {"create": {"fields": ["partner_id", "ref", "invoice_line_ids"], "max_records": 20},
                 "write":  {"fields": ["partner_id", "ref", "invoice_line_ids"], "max_records": 20}},
  "create_context": {"default_move_type": ["in_invoice", "in_refund"]},
  "record_domain": [["move_type", "in", ["in_invoice", "in_refund"]], ["state", "=", "draft"]],
  "one2many": {"invoice_line_ids": {"comodel": "account.move.line", "inverse": "move_id",
                                    "fields": ["product_id", "name", "quantity", "price_unit", "tax_ids"],
                                    "id_list_fields": ["tax_ids"],
                                    "line_domain": [["display_type", "in", ["product", "line_section", "line_note"]]]}}
}
```

| Key | Effect |
|---|---|
| `create_context` | A create must carry each named `default_*` key set to one of its listed values. A readonly selection (`move_type`) is chosen this way, never as a value. The keys are refused on write. |
| `record_domain` | Plain `[field, operator, value]` terms, ANDed; no `|` or `!`. Every record a write or unlink names must match, read with `active_test` off on validate and again on execute. A read error refuses. |
| `one2many` | Line commands on the named field are create `[0, 0, {...}]` and update `[1, id, {...}]` only, with line keys limited to `fields`. An update must name a line whose `inverse` is one of the touched records. Delete, unlink, link, clear and replace commands are refused. |
| `one2many.id_list_fields` | Line fields that pick existing records (a many2many such as `tax_ids`): a plain list of ids, or commands `6`, `4`, `3`, `5`. A nested create, update or delete is refused. Every other line value must be a single value (string, number, boolean or null). |
| `one2many.line_domain` | Plain terms every line an update names must match when read, for example `display_type in (product, line_section, line_note)`, so tax and payment-term lines are left to Odoo. |

A create cannot set fields the operation does not list, so a state field left
out of `fields` stays at Odoo's default (draft for `account.move`).

## Open rule: every model but a deny list (test databases)

One key per instance, `"*"`, opens every model the instance's named rules do
not list, except those matching `deny_models`, for `create` and `write` only,
every field except those matching `deny_fields`. Patterns are case-sensitive
globs (`account.*`, `property_account_*`); a field pattern may name its
models as `model_glob:field_glob` (`product.*:is_storable`). It is meant for a disposable,
neutralized test database behind a dedicated Odoo user; never for production.

Every create and write the open rule governs runs with `tracking_disable`,
`mail_notrack`, `mail_create_nolog`, `mail_create_nosubscribe` and
`mail_auto_subscribe_no_notify` set by the server: no tracking message, no
creation log, no follower added, no assignment notice. A caller still cannot
put any of these keys in its own payload.

```json
"write_acl": {
  "default": {
    "*": {
      "operations": {"create": {"max_records": 100}, "write": {"max_records": 100}},
      "deny_models": ["account.*", "res.users", "res.groups", "ir.rule"],
      "deny_fields": ["standard_price", "property_account_*"],
      "deny_write_fields": ["product.template:categ_id"],
      "allow_unstored_fields": []
    }
  }
}
```

| Situation | Result |
|---|---|
| Model named by its own rule | That rule decides; the open rule does not apply. |
| A named rule for a model the open rule denies | Startup aborts: remove one. |
| Model matches `deny_models` | Refused. |
| `unlink`, or any operation key but `create`/`write` | Refused at parse time; there is no way to allow it here. |
| `fields` in an operation | Refused at parse time: every field but `deny_fields` is writable. |
| A value key matching `deny_fields` (also inside a line command) | Refused. |
| Any `context` key but `lang`, `tz` | Refused. |
| An empty payload | Refused. |
| A list value | Static: ids, or commands create (0), update (1), unlink-link (3), link (4), replace (6); never delete (2) or clear (5); a line command's values hold single values or id lists only. |
| Line creates (0) and updates (1) | Count toward `max_records` with the top-level records. |
| Live, at validate and execute (`fields_get` with `type`, `relation`, `relation_field`, `store`, `related`, `readonly`) | Every field must exist for the connector's user (a read-masked field does not) and the metadata must say whether it is stored. A related field (delegated `_inherits` fields are related fields) is followed to the end of its path: every hop's comodel must not be denied, and the last field is checked again on its model (as a write when a create also sets the path's first hop: a new variant of an existing template writes that template). A computed field that is neither stored nor related (its inverse runs business code on other records) is refused unless `allow_unstored_fields` names it. A one2many takes only create (0), and on a write update (1) of lines whose inverse is a touched record. A many2many takes links, replace and create (0), never update (1) of a shared record in place. Create or update through any x2many is refused when the comodel is denied or has its own named rule; line fields get the same checks on the comodel, and an id list there must be a many2many. Any read error refuses. |

What it does not check: values (a price of 0 is a price), what Odoo's own
`create` and `write` overrides do on an allowed model, and the parent record an
`_inherits` model creates from defaults (deny the child model when its parent
is denied). The Odoo user's own access rights stay the boundary for those.

## Where it is checked

`preview_write` (no token for an out-of-scope payload), `validate_write` (no
approval stored; the guard runs here with the live client), and
`execute_approved_write` (static check and guard again, against the file as it
reads at that moment, intersected with the scope loaded at startup). The
file is re-read on every check, so narrowing it takes effect without a
restart, and a token validated under a wider file cannot execute after it
narrows; widening it does nothing until a restart.

`health_check` reports `write_acl.active` and, per instance, the writable
models and operations. Startup prints one `write ACL:` line.

## What it does not do

- It does not replace Odoo's own access rights. The connector still runs as
  its Odoo user, and Odoo refuses what that user cannot do.
- It does not prompt anyone. The per-call human prompt is the client's
  permission rule on `execute_approved_write`.
- It does not check values beyond the guard. A price of 0 is a valid price.
- It does not protect the policy file. Anyone, or any agent, who can edit the
  file and restart the server can change the scope at that restart. The
  deployment's posture check compares the installed file with the reviewed one.
