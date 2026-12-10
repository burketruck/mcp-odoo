# odoo-mcp-write-bridge: hosted, per-user, gated writes (staging only)

`odoo-mcp-write-bridge` is a third entrypoint of this package. It is a separate
process from the read-only [`odoo-mcp-bridge`](bridge.md): its own port,
public hostname, seal key, state directory and audit logs. It reuses the read
bridge's sign-in (each person's own Odoo login and API key over OAuth), its
per-request identity, throttle and field-ACL requirement. Nothing in the read
bridge's code path changes, and the read bridge still asserts its 13 read
tools at startup.

This release serves a **staging** instance only.

## What it exposes

Exactly three tools, asserted after registration (anything else is removed,
and startup fails if the set is not exact; `chatter_post` and `execute_method`
are checked by name):

`preview_write`, `validate_write`, `execute_approved_write`.

Reads go through the read bridge. Resources and prompts are removed.

## Gates, in the order a write meets them

| Gate | Where | Fails |
|---|---|---|
| `ODOO_MCP_ENABLE_WRITES`, `ODOO_MCP_ELICIT_WRITES`, `ODOO_MCP_REQUIRE_WRITE_ACL` all `1` | startup | closed: the process does not start |
| `write_acl` present, names models for the policy key, allows no `unlink` | startup | closed |
| `write_acl` scope pinned as loaded at startup | startup; every write | closed: editing the file while the process runs can narrow the scope, never widen it |
| Listens on loopback only; no extra redirect hosts, origins or proxies; TLS to Odoo verified | startup | closed |
| Instance label `staging` | startup | closed |
| Exactly one login on `ODOO_MCP_BRIDGE_ALLOWED_LOGINS` | startup; every token | closed |
| `write_acl` scope (model, operation, fields, `max_records`, `record_domain`, guards) | `preview_write`, `validate_write`, `execute_approved_write` | closed |
| Content check: `ir.config_parameter` `database.is_neutralized` reads true, as the signed-in user | sign-in (before any token), every refresh (before new tokens), and before every `validate_write` and `execute_approved_write` | closed (unreadable, missing, duplicated or false all refuse; the sign-in page and token error carry fixed text, never the key or the raw error) |
| Per-write human confirmation (MCP elicitation) | `execute_approved_write` | closed, see below |
| Approval bound to the user who validated it; content check again | `execute_approved_write`, after the confirmation | closed |
| Odoo client method set: read methods, `create`, `write` | every RPC | closed: `unlink` and every other method are refused before the network |
| Odoo's own access rights | Odoo | the boundary |

The instance is confirmed **by content**, not only by URL at startup: the
bridge has no Odoo identity of its own, so there is nothing to read with until
a person presents a key. At sign-in, once the key verifies, the bridge reads the
flag as that person and issues no authorization code unless it reads true. Each
refresh reads it again before new tokens are minted (the refresh token is not
used up by a refusal). Every write checks it once more. Production databases are
never neutralized; a staging rebuild that comes back without the flag is refused
until the flag is restored.

Error text that reaches the client or either audit log is the exception type
plus a bounded (300 characters), scrubbed message: the caller's API key and
tokens, `Authorization`/`bearer` values and long token-like runs are removed.

## The confirmation gate

The server sends one form-mode elicitation per `execute_approved_write`,
listing every record (up to 100, the largest call `write_acl` should allow)
with its display name and `before -> after` per field. Each new value is shown
in full up to 2000 characters; past that the prompt says how many characters
it left out. It writes only on an accepted form with `approve: true`.

The SDK resolves the confirmation before the tool body runs, so the checks
that need no person run first, inside that resolution, and nobody is asked
unless all of them pass: the approval token against its payload, the stored
validation record and its payload, `confirm`, writes enabled, `write_acl` and
its guards as the file reads now, that the approval was validated by the
signed-in user, and that the database still reads as neutralized. A failed
check returns the same refusal text the tool gives after an answer, with no
question and no write; a check that cannot run refuses. Every one of these
checks runs again after the answer (defence in depth), and the rate limit still
counts the call once, in the wrapper.

An approval is single use. The first answer of any kind (accepted, declined,
cancelled, timed out) drops the validation record and the bridge's owner
binding; a second execute needs a fresh `validate_write` and is refused
("has not been validated") without a card. An accepted answer drops them after
the write, whether it landed or failed.

Known gap (review of 2026-12-08): an answer that a later no-human check then
refuses (the rate limit in the wrapper, a failed staging read in the second
round, or a malformed answer the SDK rejects) is neither spent nor audited, so
the next execute asks again. It never lets a write through without a fresh
answer.

| Client posture | Result |
|---|---|
| `elicitation: {"form": {...}}` at protocol 2026-07-28 or later | asked |
| bare `elicitation: {}` at 2026-07-28 or later | asked (the specification reads a bare capability as form mode; this is what claude.ai connectors declare) |
| URL-only elicitation | refused, audited `blocked` |
| no elicitation capability, or no capabilities at all | refused, `blocked` |
| protocol older than 2026-07-28 | refused, `blocked`: over stateless HTTP an older client has no channel to answer a standalone elicitation request |
| decline | refused, `declined` |
| cancel | refused, `cancelled` |
| no answer within 5 minutes (direct calls only) | refused, `timed_out` |
| an elicitation error | refused, `blocked` |
| a check failed before the question | refused, `blocked`, detail `refused before asking: ...`; no card |
| an answer after the approval expired (10 minutes) | refused: the approval is gone |

At 2026-07-28 the confirmation travels inside `InputRequiredResult`; the SDK
seals `requestState` (AES-GCM, per-process key, bound to the signed-in
principal, 10-minute expiry), so a client cannot forge an earlier answer.

This posture is switched on only by the write bridge's startup
(`tools_write.configure_write_bridge_confirmation()`), never by an environment
variable. The stdio connector keeps Burke behavior 3 unchanged: a bare
capability is refused there, and an uninspectable client is left to
`ctx.elicit`.

The server can record what a client claimed it could show; it cannot prove a
human saw it. A client that renders the form and answers for the person is
indistinguishable from the person. The `elapsed_ms` in a confirmation row is
observability only and proves nothing about a person being present: a hook or
an agent can answer, and can wait. Over the 2026-07-28 protocol the server
cannot time the round trip (the SDK owns the sealed request state and offers no
server-side field in it), so those rows say `elapsed_ms=n/a`; direct calls
measure it with a monotonic clock.

## Tokens

Access tokens live 30 minutes. A sign-in lives
`ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS` (default 8, at most 12) from the moment
the person signed in: a refresh mints new tokens but never moves that end, and
no token outlives it. Every refresh re-verifies the API key against Odoo. The
sign-in page says the connector will change records. Tokens carry the instance claim
`<label>-write`, so even with an identical seal key the read bridge refuses a
write-bridge token and the reverse.

## Environment

Everything in [bridge.md](bridge.md#environment) applies, with these
differences:

| Variable | Write bridge |
|---|---|
| `ODOO_MCP_ENABLE_WRITES`, `ODOO_MCP_ELICIT_WRITES`, `ODOO_MCP_REQUIRE_WRITE_ACL` | required, `1` |
| `ODOO_MCP_BRIDGE_INSTANCE` | `staging` only |
| `ODOO_MCP_BRIDGE_ALLOWED_LOGINS` | required, exactly one login |
| `ODOO_MCP_AUDIT_LOG` | required: the write-event log (preview, validate, confirmation outcome, execute); must differ from `ODOO_MCP_BRIDGE_AUDIT_LOG` |
| `ODOO_MCP_FIELD_POLICY_FILE` | required; must carry both `field_acl` and `write_acl` under the policy key |
| `ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS` | optional, 1 to 12, default 8 |
| `ODOO_MCP_BRIDGE_PORT` | default 8767 |
| `ODOO_MCP_BRIDGE_HOST` | loopback only (`127.0.0.1`, `localhost`, `::1`) |
| Refused at startup, even empty | `MCP_CHATTER_DIRECT`, `ODOO_MCP_ALLOW_UNKNOWN_METHODS`, `ODOO_MCP_ALLOWED_SIDE_EFFECT_METHODS`, `ODOO_MCP_ATTACHMENT_UPLOAD_ROOTS`, `ODOO_MCP_BRIDGE_LOGIN_POLICIES`, `ODOO_MCP_POLICY_FILE`, `ODOO_MCP_BRIDGE_ALLOW_LOCALHOST_REDIRECTS`, `ODOO_MCP_BRIDGE_ALLOWED_REDIRECT_HOSTS`, `ODOO_MCP_BRIDGE_TRUSTED_PROXIES`, `ODOO_MCP_BRIDGE_ALLOWED_ORIGINS`, `ODOO_VERIFY_SSL` |

Generate its own seal key on the host:

```bash
odoo-mcp-write-bridge --generate-seal-key /path/to/write-bridge/seal.key
```

## Audit

Two files. The bridge audit (`ODOO_MCP_BRIDGE_AUDIT_LOG`) has one line per
call with uid, login, tool, model, value field names (never values), record
count and outcome (`ok`, `error`, `refused:instance`, `refused:owner`,
`rate_limited`, `unauthenticated`, `exception:<Type>`). The write-event log
(`ODOO_MCP_AUDIT_LOG`) records each preview, validate, confirmation
and execute. Every confirmation request that the tool body sees writes one `elicit` row (see the known gap above),
accepts included, with outcome `accepted`, `declined`, `cancelled`, `blocked`
or `timed_out`, plus the client's name, version and declared posture and
`elapsed_ms`. All detail text goes through the same sanitizer as error text.
Rows, tool answers and refusals name the instance `staging`; the approval's own
`instance` field is part of its token and stays as issued.

## Service mode (a disposable test database)

`ODOO_MCP_WRITE_BRIDGE_MODE=service` is a second shape for a database that is a
neutralized test copy, where agents may write without a person approving each
change. Everything above holds except where this section says otherwise.

| | Service mode |
|---|---|
| Odoo identity | The bridge's own user. Its API key is read once from a systemd credential (`LoadCredential=`, `$CREDENTIALS_DIRECTORY/<name>`, default `odoo-service-key`), never from the environment. Create that user only in the test database, so its key authenticates nowhere else. |
| Pins | `ODOO_URL`/`ODOO_DB` must equal `ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL` (https) / `..._REQUIRED_DB` at startup; the client is checked against the pins again before every call. |
| Startup | The pinned database must read `database.is_neutralized` = true to the bridge's user, or the process does not start. The user therefore needs read access to that one parameter (for example a group with read on `ir.config_parameter` and a record rule limited to that key). |
| Every validate and execute | The neutralized check again, as today. |
| Confirmation | None. `ODOO_MCP_ELICIT_WRITES` must be unset or `0`. An approval still comes only from `validate_write` and is spent by its execute, whatever the result. |
| Sign-in | The connector signs in with exactly the bridge's login and API key, compared before anything reaches Odoo. A token whose key no longer equals the file's stops working. Sign-in life `ODOO_MCP_WRITE_BRIDGE_REFRESH_HOURS`, default 720, at most 2160 (90 days). |
| Tools | The three write tools plus a read-only `health_check`: instance, mode, `writes` on/off, `confirmation: none`, `is_neutralized`, whether the client matches the pins, and the write_acl models. |
| Audit | Bridge audit lines also carry `client_id` (the OAuth client that called), `operation` and `record_ids` (created ids for a create; at most 100). An execute writes an `intent` line before the write reaches Odoo; if that line cannot be written, the write is not sent. Field names include those set inside line commands (`order_line.name`). |
| Variables refused in per-user mode | `ODOO_MCP_WRITE_BRIDGE_REQUIRED_URL`, `..._REQUIRED_DB`, `..._SERVICE_LOGIN`, `..._SERVICE_KEY_CREDENTIAL`. |

Stopping it: revoke or archive the Odoo user (every call then fails closed),
stop the unit, remove its public route. Rebuilding the test database from a
production copy removes the user and its key, so the bridge refuses until both
are made again.

## What it does not do

- It does not read the deployment's tier rules. `write_acl` is the only scope
  it enforces; conditions the engine cannot express (append-only text, value
  formats, x2many command shapes on a top-level field, who supplied a list,
  read-back after the write) stay with the operator.
- It does not cap a call below `max_records`. Keep the per-call cap in the
  policy file.
- It does not confirm the instance by content at startup (it has no Odoo
  identity until someone signs in). A person's API key is sent to `ODOO_URL`
  at sign-in, to verify it and to read the neutralized flag, before any token
  is issued; deployment checks must pin that URL. JSON-2 calls refuse
  redirects, so a misconfigured URL fails instead of forwarding the key.
- The OAuth scope name is still the read bridge's `odoo.read`; what a token
  may do is decided by this process, not by the scope string.
- It does not serve production. That is a later release.
