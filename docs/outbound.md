# Outbound custody foundation

A configured lifetime L guarantees eligibility for at least L seconds and expires
observable access before L+1 seconds, using one checked ceiling of the sub-second
observation instant. Repeated access never extends an existing stored expiry.
Physical reclaim follows the existing access/heartbeat cadence, which bounds its
lag; no background purger is introduced.

The Rust listener exposes this library through `xmsg_list`, `xmsg_send` and `xmsg_reply` when
an owner-file `messaging` profile is configured and the verifier scopes and
owner-set grant policy permit each operation. Without that section the listener
serves identity only. Invalid or incomplete messaging configuration refuses
startup; it does not fall back to identity-only serving. Registration, effective
node limits and explicit schema migrations are checked before readiness. See the
[current messaging profile](serving.md#optional-messaging-profile).

Real-node MCP behavior is covered by
[`real_mcp_send_keeps_request_identity_and_owner_policy`](../tests/messaging.rs),
[`mcp_replies_use_owned_custody_and_the_original_bus_receipt`](../tests/messaging.rs)
and [`absent_messaging_is_identity_only_and_partial_messaging_is_not`](../tests/messaging.rs).
These local cells do not select a live deployment, start an inbound worker or
implement Rust Events. The [deployment boundaries](serving.md#deployment-boundaries)
remain in force.

The owner runs `migrate-custody` (schema 1 to 2), then `migrate-outbound`
(2 to 3), then `migrate-retirement`, each with `--state FILE`. The retirement
migration is explicit and works before or after the separate Events migration.
Opening state never migrates it. Take a database backup before migrating.
The retirement migration changes the database application marker atomically.
Older gateway binaries refuse to open the migrated database. Rolling back to an
older gateway binary requires restoring a pre-migration database backup; the
migrated database cannot be used by that older binary. Outbound
operations refuse a pre-migration store; inbound custody remains valid at 2 or 3.
`set-outbound-policy GRANT REVISION FILE` is an owner CLI verb, with a matching
Store API. Policy is empty until explicitly written; writing policy increments
the grant revision and never enables it. There is no MCP policy mutation tool,
automatic population, or fixture-only constructor.

For repeatable configuration, use the idempotent owner command:

```sh
xmsg-mcp-gateway --state FILE apply --id GRANT --policy POLICY.json --enabled
```

Omit both state flags to preserve the grant's current enablement. Use `--disabled`
to explicitly disable it; `--enabled` and `--disabled` conflict. An already matching
policy and requested state print `unchanged at revision N` and exit successfully.
Policies are compared as typed values, so JSON key order, whitespace, target order
and duplicate targets do not cause a write. A policy change on an enabled grant
keeps it enabled unless `--disabled` is specified.

Each actual policy change writes policy once and advances the revision by one;
an enablement change advances it by one more. Thus policy-only and enable-only
changes are +1, both changes are +2, and an unchanged apply is +0. All changes,
including Events transitions, commit atomically under the existing service lease.
Apply snapshots the revision before waiting on that lease and rechecks it even
for a prospective no-op. Invalid policy, missing grants, a concurrent revision
change or an enable-uniqueness conflict refuse without changing business state.
Retry a refused concurrent apply after inspecting the winning configuration.
The existing `set-outbound-policy`, `enable` and `disable` commands remain
available with their explicit revision arguments and existing behavior.

For example, an owner policy document can allow one exact destination:

```json
{"send":{"targets":["receiver@example.node"],"required_scope":"xmsg:send"},"reply":null}
```

The configured verifier must require `xmsg:send` too. This policy file is an owner
input to the CLI, not an MCP argument or listener activation switch.

Policy has optional `send` and `reply` permissions, each naming exact service
addresses (`<service>@<node>`) or node-scoped wildcards (`*@<node>`) in `targets`
and a `required_scope`. Partial globs (`foo*@node`, `*@*`) are refused. A node-scoped
`*@<node>` entry admits any live recipient on `<node>` (an `svc` service, an `instance`,
or a `subagent`). The verifier must require that
scope and verify it on the actual token. In `Policy::validate`, `send.targets`
may be empty (an empty allowlist is valid: `xmsg_send` is not advertised or
callable, while `xmsg_list` is advertised when `send.required_scope` is held
and returns `{"recipients": []}`), whereas `reply.targets` must still be
non-empty:

```rust
if self
    .reply
    .as_ref()
    .is_some_and(|permission| permission.targets.is_empty())
{
    return Err(Error::Configuration);
}
```

`xmsg_list(node?, kind?, status?, within?, tag?)` is gated by `send.required_scope`
(no new scope). It queries the leaf's existing `xmsg list` and filters the
returned recipients to `send.targets` with live status on healthy nodes: exact
`<service>@<node>` entries admit only `svc` services, while `*@<node>` entries
admit that node's live `svc` services, `instance` sessions and `subagent`s.
Optional filters (`node`, `kind`, `status`, `within` in `1..=604800` when
`status` is `"inactive"`) only narrow that permitted set and never widen it:
a `node` outside `send.targets` returns `{"recipients": [], "nodes": [], "total": 0, "truncated": false}`
without querying the daemon; a policy-named `node` with no direct peer entry on the
leaf returns either `{"recipients": [], "nodes": [{"node": "<node>", "status": "no_route"}], "total": 0, "truncated": false}`
or (when the leaf refuses the unknown node with `not_found`) `{"recipients": [], "nodes": [], "total": 0, "truncated": false}` instead of `-32004`.
The gateway handles both leaf responses.
An empty policy returns `{"recipients": [], "nodes": [], "total": 0, "truncated": ...}` with no unpermitted
node metadata or unpermitted target counts. Permitted recipients carry full upstream metadata (`address`,
`kind`, `harness`, `label`, `status`, `node`, `user`, `registered_at`,
`last_seen`), `nodes` carries `node` and `status` only for nodes named by
some `send.targets` entry, `total` is the count of permitted recipients in this
page (`recipients.len()`), and `truncated` passes through from the daemon's capped
`list` response (default cap 50, max 500) so an incomplete inventory never reads
as complete without disclosing how many unauthorized targets exist.

**Planned.** Visible live instance rows carry up to eight validated session
`tags` when present. Use `xmsg_list(tag: "orchestrator.proj")` to find a
session with that exact tag on the current capped page. Tags match
`^[a-z0-9][a-z0-9._-]{0,63}$`, and `tag` requires a live query. The gateway
applies the filter after the daemon's page cap so hidden tags cannot change
which rows the gateway receives. If `truncated` is true, narrow by `node` or
`kind: "instance"` to inspect a smaller page.

For a tagged query, the gateway makes a separate, bounded coverage request.
It includes `coverage` when the daemon supplies it within the request deadline.
`unanswered` and `tag_incapable` name nodes within both the query and the
grant. `complete` is true when both scoped lists are empty. `truncated` still
indicates the daemon page cap.

For `xmsg_send`, exact `<service>@<node>` entries admit only live
`svc` services. The gateway submits confirmed exact-service targets through
strict service delivery, with staged attachment references when present.
That requires a gateway-side daemon with strict service delivery and its
attachment extension, and peers with strict delivery support. At startup,
the gateway warns when an enabled exact-only send grant needs
`strict_service_send` and the local daemon hello does not advertise it.
Restart the gateway after upgrading the local daemon to recheck the hello. Leaf
mailboxes cannot carry strict service sends. A refusal follows the
existing outcome handling without a second submission.

`*@<node>` entries resolve `<instance-id or label>@<node>`,
`<parent>/<child>@<node>` and `<service>@<node>` through the leaf's live
`xmsg list` view on healthy `<node>`, refusing ambiguous labels (`> 1` live
matches). When `*@<node>` is admitted and the sidecar's `list` reports `<node>` specifically as
having no direct route (either `status: "no_route"` with empty `recipients`, or
`not_found` — e.g., a peer reachable only through the leaf's `default_route` hub; the gateway handles both), only exact instance or subagent IDs
(`<instance-uuid>@<node>` and `<uuid>/<child_id>@<node>`) skip the `list`
check (`hub_routed_unverified`) and let the send's own outcome decide. Labels,
bare names, subaddress parent lookups, and service-shaped names cannot be
distinguished from labels without a `list` view, so they fail closed
(`not_verifiable_via_hub`); services on hub-routed nodes are not reachable
from a dot until list forwarding exists. Other `list` errors and non-`*` policy
entries still fail closed. Reply targets come from an owned, attested inbound correlation in
this store, rather than caller-selected reply addresses: an inbound service
origin (`origin.service` set, `origin.id` unset) is admitted by either exact
`<service>@<origin.node>` or `*@<origin.node>` in `reply.targets`, whereas an
inbound session or subagent origin (`origin.id` set, `origin.service` unset)
requires `*@<origin.node>` specifically in `reply.targets` (exact
`<service>@<node>` never admits replies to sessions on that node).

`RequestId` is required and explicitly parsed. It accepts 1 to 128 ASCII letters,
digits and `.`, `_`, `:`, `-`. Missing, null, numeric and unknown arguments refuse.
There is no default or conversion from a JSON-RPC value. The dispatcher has no
JSON-RPC ID input. Reservations are unique on the verified owner profile,
and raw request ID across operations, with a canonical payload fingerprint. Changed payloads
conflict. A confirmed duplicate returns the stored original xmsg receipt even
through its result recovery deadline, including after a policy revision or expiry
of its inbound reply correlation, provided
current authority still permits that operation and target. Expired unresolved
work becomes unknown before stale acceptance revisions are considered.

The reservation commits as pending before submission. Its stable key and framed
bytes survive a process crash. Pending means possibly submitted; unknown means
no confirmed receipt is available. Recovery can retry only the same stored key
before the conservative deadline anchored at reservation. An elapsed deadline
requires reconciliation; it never authorizes a blind new send. These states do
not promise exactly-once execution or recipient processing. Send and reply
receipts preserve xmsg's fields and outcome vocabulary, including stored replies.

When the **first** submission of a reservation receives a definite wire refusal from the allow-listed set (`not_found`, `no_listener`, `not_live`, `live_elsewhere`, `ambiguous` — codes that cannot follow an acceptance), nothing was sent and the reservation is recorded as `state = 'unknown'` with `receipt = NULL`, `refusal_reason = 'target_unavailable'`, and `retry_until = created_at`. The caller receives `state: "refused"`, `reason: "target_unavailable"`, and `reconciliation_required: false` (the exact wire code is logged to operator diagnostics only, without the target or message text). Repeating that `request_id` returns the stored `refused` result without resubmitting and instructs the caller to use a new `request_id` after correcting the target; `xmsg_message_status` reports `state: "refused"` with `reason: "target_unavailable"` and no `reconciliation_required`, and retention, retirement, and quotas keep the row for its full recovery window. If an older gateway version opens a database containing a refused row, it ignores `refusal_reason`, sees `retry_until <= now`, does not resend, and reports `expired_unknown` with `reconciliation_required: true`. Restoring an older copy of the database forgets sends made since, so check those before repeating them. Any other error — `gone`, `denied`, `payload_too_large`, `bad_request`, timeouts, I/O or protocol failures, rate limits, unrecognized codes, or any refusal after an earlier ambiguous attempt or gateway restart (`may_have_submitted`) — remains `unknown`.

Retry deadlines round the reservation time plus the configured lifetime up to a
whole second, so a fractional creation time cannot shorten that lifetime. Stored
creation times remain floored for clock-rollback detection. Existing reservations
keep their recorded deadline; changing the rounding never extends an old row.
The boundary guard pins the reviewed upstream retention rule and must be reviewed
again when the xmsg pin changes.

An endpoint captures the address and AgentClient only from a RegisteredService.
The registration handle stays alive for the operation; its separate poll/ACK
channel can continue while outbound AgentClient I/O waits. The fixed external
message preamble names that actual sender and the stable gateway correlation.
The entire UTF-8 text, including this preamble, must fit both the supplied bound
and 65536 bytes, the pinned daemon's default ceiling. Nothing is truncated.

Reservation recovery also requires the original grant and registered sender.
This intentionally narrows the earlier contention behavior: a different sender
probing another sender's live reservation now receives `Denied`, rather than its
pending state or receipt. For example, `receiver@node` cannot probe a reservation
owned by `gateway@node`, even with the same bearer. The owning gateway still gets
`Pending` while its service lease is held, without changing the stored reservation.
The positive control is
`foreign_pending_and_confirmed_reservations_are_denied_before_reverification`
in `tests/profile_outbound.rs`; the private-node crash controls also retain the
owning gateway's recovery with its original key and message ID.

The durable operation guard is an OS file lease per xmsg service,
independent of SQLite. Submitters acquire it nonblocking; contention returns
pending without a second submission. The private 0600 regular file is opened
with O_NOFOLLOW, checked for owner and single-link custody, and never removed.
Authentication profiles for one service share its lease; distinct services have
distinct leases. Kernel release permits recovery after
process death. Disable and owner policy changes acquire the same lease before
committing, so no later authorized submission begins after disable commits.
An in-flight accepted submission cannot be recalled by disabling the grant.

The dispatcher accepts a total asynchronous operation budget of at most 25 seconds
for verification, discovery and submission. It opens a dedicated SQLite connection
with no busy wait; the caller's Store retains its own custody wait behavior.
Owner disable/policy changes wait at most 30 seconds for the lease, then
fail visibly without changing authority. Synchronous filesystem/database I/O is
not a hard real-time guarantee. No SQLite transaction spans network I/O, and
inbound custody commits and ACKs never acquire this lease. Outcome commit records
the grant revision at submission and whether it changed afterward.
If SQLite is busy before reservation, the dispatcher returns a transient busy
refusal with no row or submission; retry uses the same request ID. If the outcome
commit is busy after xmsg accepted, it returns pending rather than reporting a
failed send. The existing durable pending row recovers with its stored key and
original upstream message ID. The schema permits no fabricated failed state.

Send and reply calls verify the bearer with the provider once at public entry.
A crate-private `VerifiedContext` carries that verified identity and the entry grant
revision through dispatch; the standalone token-taking dispatcher also verifies once
before entering that path. Immediately before a bus send or reply, one freshness
check enforces the captured expiry and live store authorization: the enabled grant,
revision, credential/client and owner binding must still match. Reply custody and
target authorization are rechecked at the same boundary. Provider-side revocation
after entry takes effect on the next call; store/grant revocation is checked before
the effect. No token or provider result is cached across calls. `xmsg_list` and broker
dispatch reuse their entry context too; broker result reads retain local freshness
checks. Events subscribe/unsubscribe retain their separate authentication contract.

An asynchronous deadline before any possible submission is a transient refusal,
not unknown. A resumed unconfirmed reservation is already possibly submitted;
its deadline cannot be treated as proof of refusal.

The caller supplies explicit dedup lifetime and reservation count/byte bounds.
There is no automatic ledger eviction that could forget an old request ID and
turn a repeat into a fresh send. Exhaustion refuses new reservations; reconciliation
and archival require a later owner workflow. The actual daemon TTL/queue checks
remain the prerequisite startup work rather than guessed manifest values.

The mandatory private-node profile runs 17 named cases with completion markers,
missing-fixture and early-return refusals. It covers both process-crash cuts,
same-ID receipts and payload conflicts, expired uncertainty, held revisions,
owned replies, disable ordering, inbound progress during stalled acceptance, and
both SQLite BUSY phases. Portable tests cover the explicit migrations, strict
request IDs (including a committed trybuild snapshot), per-service lease custody
and the real owner's 30-second timeout. Recovery that stalls while an unconfirmed
reservation exists remains unknown, as does a new send whose accepted response
is withheld beyond its budget. The 36 single-site source mutants must
fail their named assertions; compile failures, cached artifacts and harness
timeouts do not count as kills. A source control advances the supported schema
ceiling while requiring outbound schema 3 to remain usable. The later serving unit owns the end-to-end MCP
JSON-RPC-ID, missing-request-ID and default-empty-policy acceptance cells.

## Session context tags (planned)

**Planned, not yet released.** For each recipient admitted by `xmsg_list`,
the gateway can include the daemon's optional `context` object. A matching
grant and scope still control which recipients appear. Context values are
self-reported session metadata.

The optional tag keys are `repo`, `branch`, `worktree`, `task`, and `pr`.
Published context also includes the daemon's `updated_at` timestamp in Unix seconds,
`generation`, and `stale` flag. The gateway applies its owner-configured
mask before returning the list. When the daemon supplies no context or the
mask removes every tag, the gateway omits `context` from that recipient.
See [gateway mask configuration](serving.md#session-context-tags-planned).

## Reservation retirement

New effect retries are covered by the registered xmsg idempotency TTL. The
manifest's `dedup_lifetime_secs` remains accepted for configuration compatibility;
it cannot extend that TTL. Existing stored effect deadlines are never extended.
`messaging.result_recovery_secs` defaults to 86400 seconds (24 hours) and must be
at least the registered idempotency TTL. A node with a longer TTL requires an
explicitly longer result recovery setting; otherwise startup refuses.

Effect retry and result recovery are separate lifetimes anchored at acceptance.
Configuration shrink can shorten persisted deadlines; later increases, duplicate
requests and status reads cannot reopen them. Clock rollback conservatively closes
effect retries. Expiry never cancels an original operation already accepted upstream.

Retirement runs on demand during messaging and recovery, without a new daemon.
It shares the operation lease with publishers, so an in-flight publisher cannot
lose its reservation before recording its receipt or uncertainty. One SQLite
transaction records the refusal witness and removes retired large request/receipt
content. Crashes leave either the original record or the witness. An unavailable
archive is an error, never permission to treat an old ID as new.

The permanent witness is keyed by authenticated owner and raw `request_id`, across
send, reply and gist operations. Reusing an ID for a different operation is not a
new request. Migration preserves both already-recorded outcomes when a legacy
send and reply shared an ID, while fencing further effects under that ID.

After result recovery expires, retry and status return `state: "expired"` with
`not_reexecuted: true` and an explicit reconciliation requirement. This describes
the retry: it does not mean the original operation failed or was cancelled. No
new upstream call occurs. The gateway never silently substitutes a new ID.

The broker keeps the accepted proposal and its send receipt/correlation linkage
through the result recovery window, independently of the shorter retry window.
Result reads still require current authority and an attested, owned correlated
reply. A bus receipt does not prove GitHub processing. Once content is retired,
an old ID stays refusable even though its original result is unavailable.

`max_reservations` and `max_retained_bytes` bound the active working set, not the
lifetime number of accepted IDs. Retired large content no longer consumes those
quotas. The exact permanent ID archive grows with historical requests: total
metadata storage is unbounded over an unlimited lifetime. SQLite pages, indexes
and WAL overhead also remain outside the framed-content byte limit. Archive
capacity failures fail closed; deleting its witnesses is not a safe cleanup.

A policy-only edit carries only this grant's currently authorized Events custody
and current subscription revision to the new revision. It keeps the subscription
active without rotating its generation or secrets, resetting expiry/cursors, or
holding pending wakes. Older or NULL authority, foreign grants, and original
acceptance snapshots remain unchanged. Existing callback verification and delivery
hold the service lease through receipt commit, so a concurrent policy edit cannot
lose an accepted callback outcome. `apply` followed by an actual enablement change
still performs that enablement transition and its existing fences atomically.

Events replies still require exact current authorization, ownership and current
reply targets, including same-request-ID receipt replay. Carry-forward preserves
reply eligibility across policy-only edits; disable/re-enable cycles, new bindings
and explicit rebinds retain their fences. Legacy custody has no Events authority
witness, so its conservative exact accepted-revision guard remains unchanged.
Recovery item visibility survives policy-only edits, but revision-bound inbox
pagination cursors must be restarted. Recovery reads do not mutate custody.


## Inline files (planned)

Planned MIME defaults: omitting `media_type` on an inline `text` file uses
`text/plain; charset=utf-8`. A `base64` file without a type remains
`application/octet-stream`, including UTF-8 bytes or a `.txt` name. Explicit media types are
preserved. The exact canonical UTF-8 value is accepted alongside bare media types; other
parameters, including `charset=latin1`, remain invalid.

Deploy the native xmsg leaf's canonical media-type validation before deploying this gateway
default. An older leaf rejects the new canonical value during attachment staging.

`xmsg_send` and `xmsg_reply` accept up to eight inline text/base64 files. Pure decoding and
canonical name/media/hash calculation precede request-identity comparisons in both the
busy-lease and submission paths. After scope, target and owned-reply checks, staging occurs
before the durable outbound reservation. Each stage, chunk, finalization and message effect
checks current authority. Staging alone never marks a message as submitted.

The planned `tools/list` input schema describes the same attachment entries on both tools:

| Field | Meaning |
| --- | --- |
| `name` | Required string: a nonempty display filename, normalized before storage. |
| `text` | Literal UTF-8 file contents; use exactly one of `text` or `base64`. |
| `base64` | Standard Base64-encoded file bytes, without a data URL prefix. |
| `media_type` | Optional string; defaults to `text/plain; charset=utf-8` for `text` or `application/octet-stream` for `base64`. |

Unknown entry fields are refused. Each file's decoded byte length must fit the current
registered node's per-file attachment limit; the schema states that limit from the current
registration, rather than assuming the daemon's default. The complete JSON request must also
fit the gateway's configured `max_request_body_bytes`, including Base64 and JSON overhead.
During a registration outage, the schema describes the registered-node bound without
inventing a numeric value; submission still requires a healthy registration.

For example, add `"attachments":[{"name":"note.txt","text":"hello"}]` to either tool's
ordinary arguments. Binary input instead uses an entry such as
`{"name":"sample.bin","base64":"AAEC"}`, which decodes to three bytes.

The reservation stores canonical references and correlation, not file bytes. Reference JSON
counts toward both existing-row and new-row retention bounds. Submission uses those stored
references with the original `gw-` key. Same-key retries after uncertainty therefore preserve
one bus effect; altered file bytes or metadata conflict. Confirmed receipt lookup does not
require re-uploading an expired stage. Plain requests preserve their earlier fingerprints.

The current recovery contract is status/ack plus a same-key client retry. This extends that
contract; it does not add an autonomous resubmission worker. An expired bus stage fails
without delivering a substitute file. Provider revocation remains visible on the next call;
store/grant/revision/credential/owner changes and token expiry are fenced before later file
staging or delivery effects. See [file tools and deployment](serving.md#file-tools-planned).
