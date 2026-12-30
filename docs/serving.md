# Rust MCP listener

The Rust listener serves OAuth-protected MCP identity reads with durable local
grants. Its public resource metadata advertises the canonical resource and issuer
from the owner's configuration. `initialize`, `ping`, `tools/list`,
`notifications/initialized` and `xmsg_identity` are implemented. Standard `_meta`
progress tokens are accepted but unused. An optional owner-file messaging section
enables authorized `xmsg_list`, `xmsg_send` and `xmsg_reply`, plus mailbox-scoped
`xmsg_inbox` and `xmsg_read_message` recovery reads. An optional [Events profile](events.md)
adds subscription methods, inbound polling, signed callback delivery,
`xmsg_message_status` and `xmsg_ack`. An optional [gist broker](#optional-gist-broker)
profile exposes typed gist operations through the configured service destination.

The existing xmsg MCP entry point is a harness-associated stdio adapter behind its
daemon feature. Service-node I/O belongs to the shared `xmsg::client` boundary.
Without a messaging section, serving opens no xmsg socket. The identity
result describes the verified OAuth service profile and grant revision; it claims
no bus registration or node address.

The optional owner-file `max_connections` defaults to 128 and must be a positive
integer no larger than the runtime semaphore capacity. The bound covers complete
TCP connections, including idle sockets and HTTP keepalive, rather than individual
requests. At capacity the listener promptly closes excess sockets before spawning
a handler; admitted connections remain usable. Closing an admitted connection
releases its slot. Capacity refusals have the typed `ConnectionCapacityRefusal`
reason and never include request content. Invalid values refuse startup with
`StartupError::Configuration`.

## Discovery outage

A successful legacy-only discovery result stops the measured ChatGPT connector, so the gateway leaves `server/discover` unanswered and the client falls back to `initialize`.

## Optional messaging profile

The owner-file constructor is asynchronous: registration, manifest validation and
schema readiness finish before a router is returned. A broken messaging section
refuses startup; it never degrades to identity-only serving. A present `null` messaging section
is invalid. No request can supply messaging configuration or choose a mailbox.

`messaging` denies unknown fields. Every manifest value that must agree with the
node is required: reply TTL, idempotency TTL, service queue capacity, gateway dedup
lifetime and complete framed bound. The other fields in the table are also required, except `result_recovery_secs` and the planned `context_mask`.
Gateway-local connection tunables retain their existing documented defaults:
`xmsg.max_frame_bytes` is 1,048,576 bytes and `xmsg.operation_timeout_ms` is 15,000 ms.
These are transport limits, distinct from the required node-bound manifest values.

| Field | Meaning |
|---|---|
| `xmsg` | Existing strict connection configuration: service, expected node, daemon UID and socket paths |
| `manifest.reply_ttl_secs` | Declared effective reply TTL |
| `manifest.idempotency_ttl_secs` | Declared effective upstream deduplication TTL |
| `manifest.svc_queue_cap` | Declared effective service queue capacity |
| `manifest.dedup_lifetime_secs` | Compatibility value; positive and at most the upstream TTL. New retries use the registered idempotency TTL |
| `manifest.max_framed_bytes` | Complete framed message including the gateway preamble, in bytes |
| `submission_timeout_ms` | Positive dispatcher deadline, at most 25 seconds |
| `result_recovery_secs` | Result recovery lifetime, default 86400 seconds; at least the registered idempotency TTL |
| `max_reservations` | Positive active outbound-operation limit |
| `max_retained_bytes` | Positive outbound-ledger byte limit |
| `context_mask` | Planned, optional list of session context fields to omit from gateway list results |

The service name uses xmsg's shared validator. The retained registration supplies
the actual mailbox, node and effective TTL/capacity values; config supplies no bus
address. Explicit custody, outbound and retirement migrations are required before messaging.
Only the owner CLI/store changes per-grant policy. Empty send/reply policy
(`{"send":null,"reply":null}`) advertises no `xmsg_list`, `xmsg_send` or
`xmsg_reply` tools and refuses those calls. In `Policy::validate`,
`send.targets` may be empty (`{"send":{"targets":[],"required_scope":"..."},"reply":null}`),
while `reply.targets` must still be non-empty (`if self.reply.as_ref().is_some_and(|permission| permission.targets.is_empty()) { return Err(Error::Configuration); }`).
When `send` is configured and its `required_scope` is required by the verifier,
`xmsg_list(node?, kind?, status?, within?, tag?)` (`within` integer `1..=604800`) is
advertised and returns only the grant's `send.targets` with full upstream
recipient metadata (`address`, `kind`, `harness`, `label`, `status`, `node`,
`user`, `registered_at`, `last_seen`) and `nodes` (`node`, `status`) restricted
to nodes named by `send.targets` (returning `{"recipients": [], "nodes": [], "total": 0, "truncated": ...}`
when `send.targets` is empty, and omitting `xmsg_send` unless `send.targets` is
non-empty); `total` is the number of permitted recipients in this page (`recipients.len()`,
never the daemon's unpermitted count), and `truncated` passes through from the
daemon's capped `list` response so an incomplete inventory never reads as complete;
optional filters only narrow that set and never widen it. An enabled grant with
a registered mailbox still exposes its scoped recovery reads.

**Planned.** Connector tools can read session `tags` on visible live
instances and pass `tag` to select an exact match. No tag-writing tool is
exposed. Tagged responses may include coverage for requested nodes named in
the connector's send policy. See [Outbound list behavior](outbound.md)
for the tag format and coverage fields.

The real-node cells
[`real_mcp_send_keeps_request_identity_and_owner_policy`](../tests/messaging.rs),
[`mcp_replies_use_owned_custody_and_the_original_bus_receipt`](../tests/messaging.rs)
and [`absent_messaging_is_identity_only_and_partial_messaging_is_not`](../tests/messaging.rs)
cover configured sends, owned replies and the identity-only/invalid-profile
boundary respectively.

The handler budget must cover initial verification, the store's actual SQLite
busy wait and the submission deadline, within the existing 60-second ceiling.
The dispatcher uses a dedicated connection with a 250 ms SQLite busy wait for each
short transaction, within that budget. A longer lock yields a retryable refusal
before submission; after acceptance the durable reservation stays pending.
Dispatch runs in a separate task that owns its store and registration context.
Handler timeout returns pending with the same request ID; disconnect does not
cancel the outcome commit. Accepted packets cannot be recalled by disconnect.

The complete framed bound must fit the node's reported `max_body_bytes` as well
as the gateway's 65536-byte ceiling. A missing report or a smaller effective limit
refuses startup; the gateway never guesses it from launch arguments. The committed Cargo lockfile pins the shared xmsg client, including registration
health and socket activation. Live activation and exposure requirements below
still apply.

When messaging is configured, one session owner retains the registration. It
samples non-consuming registration health at most one second apart. Healthy bus
observations are coalesced in the existing bounded custody ledger to
`min(reply_ttl / 2, 60 seconds)`, while disconnect/reconnect transitions remain
durable before readiness. A disconnect invalidates the
old handle and withdraws dispatch snapshots. Re-registration uses the same
identity validation and Q1 checks. Startup and recovery share a capped
exponential backoff with jitter. Each wait is between half the current ceiling
and the ceiling, starting with a one-second ceiling and doubling up to 30
seconds. When the daemon is temporarily unavailable at startup, the gateway
waits without binding its HTTP listener. Readiness follows validated
registration, a durable link record, and a final health check. Changed limits or ledger failure keep messaging unavailable;
the manifest is never adapted automatically. While blocked on changed limits, the
owner keeps trying registration and drops each rejected handle. The status
remains blocked throughout that register/drop cycle. An explicit authorization
refusal stops retries. At startup it exits with the refusal code. During
recovery, identity reports `blocked` with `registration_refused`, the code
and the action to take.

`xmsg_identity` includes `messaging_status` only in this profile: `ready` with the
registered mailbox, `reconnecting`, or `blocked` with a reason. Sends and replies
return 503 while unavailable. Retained mailbox reads, Events status and explicit
consumer ACKs use the last validated registered mailbox during a temporary outage.
Recovery reads never poll or ACK xmsg, submit work, mint an idempotency key,
or authorize replay. A caller retries uncertain
work with its original request ID. Link records retain the custody ledger's
existing seven-day / 1000-gap bounds and capacity costs; an exhausted ledger also
blocks messaging until a durable update can succeed.

The detached task's `Send` requirement statically rejects a SQLite Transaction
held across an await. A trybuild refusal and commit-before-await positive control
cover that boundary. The runtime ordering mutant instead submits before opening
the reservation transaction; the crash cell detects the premature delivery.

### Session context tags (planned)

**Planned, not yet released.** The owner can set `messaging.context_mask` in
the JSON serving file. The following fragment omits `branch` and `task`
from the context of every authorized `xmsg_list` result.

```json
{
  "messaging": {
    "context_mask": ["branch", "task"]
  }
}
```

The other required messaging settings still apply. Entries can be `repo`,
`branch`, `worktree`, `task`, `pr`, or `*`. Use `["*"]` to omit the
whole context object. An unknown mask entry refuses startup. Omitting `context_mask` or setting it to `[]` publishes
the context supplied by the daemon. Daemon-side omissions also apply at the
gateway. See [the outbound list contract](outbound.md#session-context-tags-planned).

Deploy the xmsg daemon and clients together, then re-pin and deploy the gateway
using the landed xmsg main revision. An older strict client may reject list
responses containing the new field.

## Optional Events profile

An `events` section requires messaging, an explicit Events schema migration and an
owner-private 32-byte key. It selects `grant_id`, `key_file`,
`dispatch_timeout_ms` and optional `custody_limits`. Required verifier scopes
include `identity:read` and `events:subscribe`. The configured custody limits are
shared by the session and incoming receiver. Planned custody capacity diagnostics
are described in [Events setup](events.md#configure-and-migrate).

Startup requires `dispatch_timeout_ms >= verifier.timeout_ms + 11000` and
`request_timeout_ms >= 2 * verifier.timeout_ms + 41000`; both are at most 60000 ms.
The ordinary messaging submission/store-wait budget also applies. No Events
worker starts when the section is absent. See [Events setup](events.md) for the
exact migration order, key provisioning, subscription lifecycle, bounded retries,
status, responsibility checkpoints and local owner commands.

## Optional gist broker

An optional owner-file section fixes the broker service destination:

```json
"broker": { "destination": "genie@example.node" }
```

This requires both messaging and Events configuration. The selected Events grant
owns the reply mailbox. The four tools `gist`, `gist_read`, `gist_update` and
`gist_comment` are advertised only to that current grant when its send policy
allows the exact broker destination and required scope. Calls repeat those checks
before publication. Granting a gateway principal send to the broker service grants
it the broker's gist operations. The broker must separately allowlist the gateway's
attested service and node; body labels do not identify the caller.

Arguments are the existing typed gist proposal fields plus `request_id`; callers
cannot choose a destination, identity or credential. Creation defaults to an
unlisted gist unless `public` is explicitly true. Requests use the ordinary Send
reservation, framing, complete UTF-8 byte bound and grant ceiling. Retrying requires
identical arguments and the same request ID. A conflicting payload is refused.

The call waits at most ten seconds including submission, then returns `pending` or
`unknown`. A timeout or disconnect does not cancel work already submitted. Retry
the identical call or use the read-only `xmsg_message_status`. A confirmed bus
receipt proves submission, not that GitHub processed the operation. A completed
broker result appears under `broker.result`; gist-read data retains `untrusted:
true` and may exceed the ordinary message preview length. The gateway accepts
only a retained, currently authorized mailbox reply with the exact correlation
and configured service/node origin, and validates its Action shape against the
reserved proposal. Conflicting authenticated result bodies yield `unknown` and
require reconciliation. Expired or oversized result content is unavailable; it is
never silently truncated or automatically republished. Earlier grant revisions
remain held until explicitly released by the owner.

## Owner configuration

`serve --config FILE` is the only serving configuration entry. Request arguments,
metadata, sessions and connection headers cannot select or replace it. The nonsecret
configuration file may be read-only world-readable (such as mode 0444 in the Nix
store) or owner-private (mode 0600 or 0400), and must not be group- or world-writable
on Unix; credential files remain owner-private (mode 0600 or 0400). Unknown fields are refused.
Relative state, lookup-secret, root-certificate and Events-key paths resolve against its
containing directory. The listener requires a loopback bind by default; it accepts
OAuth credentials and has no local bearer/no-authentication mode.

Example identity-only `.state/serving.json`, with every provider/client/owner value replaced by
the values from the actual provider setup:

```json
{
  "bind": "127.0.0.1:8787",
  "grant_store": "grants.db",
  "request_timeout_ms": 10000,
  "allowed_hosts": ["127.0.0.1", "localhost", "gateway.example"],
  "allowed_origins": [],
  "verifier": {
    "service": "gateway",
    "issuer": "https://issuer.example/",
    "resource": "https://gateway.example/mcp",
    "subject": "owner-subject",
    "hosted_client": "approved-hosted-client",
    "introspection_url": "https://issuer.example/introspect",
    "introspection_client": "lookup-client",
    "client_secret_file": "lookup-secret",
    "provider_addresses": ["192.0.2.10"],
    "required_scopes": ["identity:read"],
    "timeout_ms": 5000
  }
}
```

Optional `verifier.audience` selects the expected introspection `aud` value;
when omitted, it defaults to `verifier.resource`. An override must be nonempty
and contain no whitespace. Only an exact string or singleton array is accepted,
and the returned `client_id` must still equal `verifier.hosted_client`. This
changes only the audience comparison: resource metadata, verified identity and
grant enrollment continue to use the canonical resource URL. If the audience is
a different identifier, require a dedicated one-to-one OAuth client for that
resource, with its origin set to the resource origin and no reuse for other
applications. See [provider setup](provider-setup.md) for direct Kanidm 1.11.2 and
the separate, unchanged strict-resource Python reference.

An optional `verifier.root_certificate_file` supplies a PEM root for private PKI.
Optional `verifier.provider_addresses` supply explicit connection pins, independent of
callback policy; when omitted or empty, standard DNS resolution and `HTTPS_PROXY`/`NO_PROXY`
environment settings apply, while configured pins connect directly (`.no_proxy()`).
Lookup credentials stay in the private secret file. The introspection client and
approved hosted client have separate roles. See [provider setup](provider-setup.md)
and [verified-token foundation](verified-identity.md).

Initialize and enroll the matching service/issuer/resource/owner profile through
the existing owner CLI before starting. Enrollment remains disabled at revision 1;
only an explicit owner enable admits authenticated requests. The loader rejects
empty or mixed service/resource/owner stores and never creates or resets one.
Disabled records for earlier hosted clients can remain in the same profile.

```sh
chmod 600 .state/serving.json .state/lookup-secret
cargo run --locked -- serve --config .state/serving.json
```

The `--state` grant-management override is refused with `serve`, `events-rebind`
and `events-replay`; their store paths come from the owner file. Editing provider settings requires restarting the
listener. Origins must be explicitly listed when an Origin header is present.

## Request enforcement

The optional `max_request_body_bytes` defaults to 1,048,576 bytes and must be positive.
An advertised Content-Length above this bound receives 413 before body reading;
streaming requests retain the same byte ceiling. An unreadable body receives 400;
only a size violation receives 413. The owner-file read bound stays
64 KiB independently. With messaging configured, startup requires
`max_request_body_bytes >= 6 * max_framed_bytes + 16384`, using checked arithmetic.
The envelope allowance assumes typical id/_meta sizes; larger metadata counts
against max_request_body_bytes.

The handler bounds the request body at that limit and the handler, once headers are
parsed, at the configured deadline (1–60000 ms). This covers body reading,
verification, policy lookup and dispatch. The separate `header_read_timeout_ms`
bounds HTTP header reads, including the next header read while a keep-alive
connection is idle. After reading the body, each request obtains a fresh verified
identity from the configured provider and reads the current grant from the store. SQL runs off the async reactor with tracing context preserved.
Expiry is checked again after the policy read, so waiting on a store lock cannot
carry an expired credential into dispatch. No identity is cached per session or
connection.

Invalid or unapproved credentials receive 401 with the protected-resource metadata
challenge. Disabled or missing grants receive 403; request arguments and metadata
never select or override the verified identity or grant. Failures before authenticated tool dispatch (including provider/store
admission and body deadlines) retain HTTP 503 with `Retry-After: 1`; authentication
and authorization failures retain their 401/403 responses. Once a tool or Events
operation is dispatched, unavailable state returns an HTTP 200 JSON-RPC error
with the original request ID and code `-32004`, rather than an empty response.
For send, reply and gist failures proved to precede any new effect in that attempt,
`error.data` is `{"submitted":false,"retry":"same request_id"}`. This describes
the current attempt only: an older attempt with that ID may already have submitted.
Retry with the same ID and identical arguments; never create a fresh ID to bypass
an uncertain result.

After submission may have occurred, a deadline/disconnect does not cancel it.
The existing `pending`/`unknown` result and read-only `xmsg_message_status` remain
the recovery path; a definite refusal on the first submission (`not_found`,
`no_listener`, `denied`, `gone`, `not_live`, `live_elsewhere`, `ambiguous`, or
`payload_too_large`) instead returns `state: "refused"` (`target_unavailable` or
`payload_too_large`, `reconciliation_required: false`, nothing sent, new
`request_id` required to retry) and is reported the same way by
`xmsg_message_status`. Gist result lookup or provider failures after a confirmed
submission return pending recovery, never `submitted:false`. Revocation still
withholds the broker result. Unavailable reads, Events operations and local ACK
writes have a JSON-RPC error body without a claim that a local commit rolled back.
`tools/list` retains the shared predispatch authentication/admission behavior.

The CLI defaults to
`warn,gateway_dispatch=info,gateway_events=info,gateway_oauth_refresh=info,gateway_oauth_authentication=info,gateway_attachments=info`:
dispatch, Events, OAuth refresh/authentication and attachment configuration INFO are visible
while other targets remain at WARN. Set `RUST_LOG` to replace this default with an explicit
level/target filter; for example, `RUST_LOG=warn` hides these INFO events.
An invalid explicit filter is rejected rather than falling back to the default.

At INFO level, `gateway_dispatch` also emits one `dispatch outcome`
record for each non-success tool result. Its `operation`, `class` and `kind` are
closed static labels. Classes are `pre_effect_unavailable`, `pending`, `unknown`,
`denied`, `conflict` and `invalid`. Known xmsg refusal codes use static labels;
other peer-supplied codes become `unrecognized`. No addresses, request IDs,
arguments, bodies, tokens or error Debug/Display values are logged.
`xmsg_list` and `xmsg_read_message` each log a content-free dispatch start naming
the authenticated peer's `service`. For these two operations, the handler also
logs one `class="success" kind="ok"` outcome with `service` when it prepares a
successful response.
This includes an empty authorized list and a completed lookup that finds no
message. It does not prove the client received the response. Other successful
calls stay quiet, including status reads of pending or unknown results.

Pending/unknown results can already have lost the original cause; their kind is
honestly `pending` or `unknown`, rather than a guessed transport error. A local
ACK with uncertain commit state logs `unknown`. The existing unknown-peer list
fallback still returns an empty list, but now records the static
`xmsg_list/pre_effect_unavailable/unknown_peer` diagnostic instead of a success record.
Predispatch rejection and protocol Events calls are outside this tool
outcome stream.

A content-free event marks each real store-open attempt and identity-tool dispatch;
no token, request content, subject or secret is logged by these events.

The six privacy arms include a handler module compiled beside the real verifier
source. Public-field mutation must make both the external and same-crate mint arms
compile unexpectedly. Runtime misuse cells cover fail-open responses, changed and
revoked credentials, caller-data precedence, and policy lookup before token
verification. The order fixture requires 401/zero opens for an invalid credential
with unavailable state, 503/one open for a valid credential with unavailable state,
and success/one open for a valid credential with available state.

## Deployment boundaries

Local fixtures establish Rust custody, subscription, delivery and recovery behavior;
they do not establish a deployed hosted OAuth, tunnel or federation configuration.
Provision a compatible provider or broker, dedicated identities and grants, and
hosted workspace/tunnel credentials before rollout. The [hosted probe guide](hosted-dots-setup.md)
describes the synthetic reference separately; [Rust Events setup](events.md)
describes the production implementation's configuration and migration.

Events ingestion starts only with an explicit Events profile. First enable audits
release of proven never-enabled traffic. Earlier-revision and ambiguous legacy
custody stays held until an explicit local owner-selected release. Subscription
renewal, rebind and read tools cannot authorize that release.

## Exposure and request protection

The listener remains OAuth-only. The optional owner-file boolean
`allow_non_loopback_bind` defaults to `false`; non-loopback `bind` addresses refuse
startup unless it is explicitly `true`. For an ingress-fronted listener, set it to
`true` with the required address, for example `"bind": "0.0.0.0:8787"`. A wildcard
listener also accepts the existing tunnel sidecar's loopback connection.

TLS termination and public exposure belong to the deployment. Restrict plaintext
upstream access to the trusted ingress and tunnel sidecar using deployment network
controls; the switch supplies no TLS or network isolation. Preserve the public Host,
Authorization, Origin and MCP headers and all protected-resource metadata paths.
Keep the same configured HTTPS resource URL for both routes: metadata and the 401
challenge derive from `verifier.resource`, never the bind address or proxy headers.
OAuth verification, grants, Host/Origin checks and body budgets apply identically
after opting in. This switch does not add support for multiple OAuth client profiles.

Header deadlines and a connection cap bound admission and idle keepalive.
A declared Content-Length above the request limit returns 413 before body reading,
provider requests or dispatch. Streamed bodies retain the configured byte bound.

Resource metadata uses the RFC 9728 path insertion form and must match the
configured `/mcp` resource. Unsupported resource paths refuse configuration rather
than assuming a path-rewriting tunnel. SQLite waits and the handler deadline
bound request work; a store lock produces a retryable unavailable result.

The real CLI cells in [header timeout tests](../tests/header_timeout.rs),
[connection cap tests](../tests/connection_cap.rs), and
[serving tests](../tests/serving.rs) exercise these boundaries. The provider,
transport, custody and actual hosted rollout checks remain distinct.

Registration health errors do not prove that an operation was never submitted.
The session owner withdraws an unhealthy handle and re-registers through the
same identity and effective-limit checks, regardless of the original transport
error. A health probe can replace that error, so recovery never uses its exact
variant to infer acceptance. Once submission may have begun, every transport
error, including `Disconnected`, leaves the durable reservation unknown. A
retry uses its stored idempotency key within the dedup lifetime; after expiry
it requires reconciliation. Successful receipts remain confirmed.

Inside the stored dedup lifetime, an unknown result has
`reconciliation_required: false` and instructs the caller to retry with the same
`request_id` and identical arguments. Once the stored deadline expires, or cannot
be read, it has `reconciliation_required: true` and offers no blind retry. Either
response remains uncertain; neither fabricates a receipt.

SIGTERM and Ctrl-C drain HTTP handlers and detached dispatch tasks before stopping
the registration owner. A healthy stop writes a final observation and disconnect
record, so a clean restart measures the stopped interval without the normal
coalescing over-estimate. A failure to persist that observation exits visibly.

`header_read_timeout_ms` defaults to 5000 and accepts integers from 1 through
60000. Each HTTP/1 request must complete its headers within this absolute deadline;
receiving another byte does not renew it. Expiry closes the connection. If the
gateway has received incomplete request headers on that connection (either on a first
request or after a completed request), it logs a WARN with the `HeaderReadTimeout`
reason, the remote socket address (`peer`) and the total bytes read on the
connection (`bytes_read`). Connections that close or time out before sending any
bytes, or that time out while idle between completed keep-alive requests with no
bytes sent for a next request, are logged at DEBUG (`empty connection timed out`,
`empty connection closed`, or `idle connection closed`). Set
`RUST_LOG=gateway_transport=debug` to see those events on stderr.
Completed headers release the
deadline, so it does not limit request body delivery or response work. Hyper
re-arms it for the next request, bounding idle keep-alive with the same setting
rather than a separate idle deadline.

`cargo test --test header_timeout` exercises this bound through the real CLI and
listener, including a delayed-body positive control. Run
`python3 scripts/header_timeout_mutants.py` to fresh-build the control and source
mutants that disable the header deadline, remove its diagnostic, make accept
errors fatal, or prevent shutdown from interrupting accept-error backoff. The driver requires the intended slow-header, idle keep-alive,
diagnostic and descriptor-exhaustion assertions to reject their mutants. It
records source, library, app and test hashes plus an executed nonce per arm.
The descriptor-exhaustion cell runs on Linux with `prlimit` available; it holds
100 connections against a 64-descriptor limit, then releases them and requires
normal requests to succeed again.

The Linux `shutdown_is_not_delayed_by_accept_backoff` cell confirms accept
backoff through stderr under the same descriptor pressure, releases the held
clients and sends SIGTERM to its owned CLI process. Shutdown must succeed within
750 ms, below the one-second backoff; replacing the shutdown select with an
uninterruptible sleep must fail that cell.


## Mailbox recovery reads

With a registered messaging profile, `xmsg_inbox(after?, limit?)` returns
`items` containing message IDs, mailbox, attested origin, correlation, the durable
observation time, previews of at most 256 Unicode characters and
`body_available: true`. The default page is 20 items; valid limits are 1 through
100. `next` is an opaque cursor only when another eligible item exists; otherwise
it is null. Query order follows custody insertion order, not upstream IDs or
client-supplied timestamps.

`xmsg_read_message(message_id, offset?, limit?)` returns `state: "found"`, the
same identity metadata, `offset`, `text` and `next_offset`. Offsets count Unicode
scalar values, starting at zero. The default and maximum page is 4096 characters
(at most 16 KiB of UTF-8 text); valid limits are 1 through 4096. Embedded NULs and
other valid JSON string characters survive reads. An offset at or past the end
returns an empty text and null next offset. A foreign, expired, redacted,
unreleased pre-enable, earlier-revision or unknown message returns `state: "not_found"`
without metadata. No upstream read-by-ID operation is performed.

Every read reauthorizes the verified OAuth binding against the currently enabled
grant in the same SQLite read transaction as the custody query. The mailbox and
bus come from the validated registered handle, cached for reads during a temporary
daemon outage. Startup still requires a live registration and manifest check. Ownership also requires the stored
owner, service, issuer, resource, hosted client and grant ID to match. Eligibility
requires the current grant revision, or a separate audited dispatch authorization
created by first enable or explicit local selected release. The original acceptance
snapshot is never rewritten. Reads may expose held custody accepted under the
current enabled grant revision. They never release events, authorize a subscription,
or record consumer responsibility. Disable/re-enable changes the revision and
does not rebind prior custody. The [Events profile](events.md) starts ingestion
and implements the explicit release/replay policy.

Cursors bind their event anchor to that mailbox, bus, identity binding and grant
revision. They resolve the anchor's current insertion position, so deleting earlier
rows or vacuuming the database does not change the anchor identity. An expired,
purged, foreign or differently bound anchor returns JSON-RPC invalid params
(-32602). Restart `xmsg_inbox` without `after` in that case. This intentionally does
not promise that a cursor survives retention; it prevents a recycled SQLite row ID
from silently skipping later messages. Unknown arguments and limits outside the
advertised bounds also return -32602.

Portable tests in `tests/reads.rs` exercise the real OAuth verifier over a local
TLS introspection fixture and actual service registration/poll over a fixture Unix
socket. They verify ownership through real `accept_delivery` calls, without a
private daemon binary or a deployed service.

## File tools (planned)

File exchange is planned for the next release. After `migrate-attachments`, a registered node
that advertises `max_attachment_bytes` enables inline files on `xmsg_send` and `xmsg_reply`,
and the read-only `xmsg_read_attachment` tool. The existing grant, profile, scopes, outbound
policy and custody ownership apply. There is no caller-supplied filesystem path or bare-hash
attachment operation.

A planned startup diagnostic emits one INFO event on target `gateway_attachments`, enabled by
the default CLI filter, with
`class=configuration`, an `enabled` boolean, and one fixed `reason`: `enabled`,
`migration_missing`, or `leaf_without_attachments`. It reports the existing readiness
decision: both the attachment migration marker and the registered leaf capability must be
present. `migration_missing` takes precedence when both are absent. With no messaging
configuration, it reports disabled with `leaf_without_attachments` without probing a leaf or
checking an additional migration. The event is emitted after successful startup validation
and session setup, and contains no paths, grant IDs, tokens or file contents.

```json
{"name":"xmsg_send","arguments":{"request_id":"report-1","to":"agent@node","text":"Here is the report.","attachments":[{"name":"report.txt","media_type":"text/plain","text":"report contents"}]}}
```

Each entry contains `name`, optional `media_type`, and exactly one of `text` or `base64`.
There are at most eight files; decoded bytes must fit the registered node's per-file cap
(default 8 MiB). The entire encoded MCP call must still fit `max_request_body_bytes`
(default 1,048,576 bytes). Raising that HTTP bound is necessary for larger inline files.
Staging uses bounded agent frames, and metadata returned by the node must match the
locally computed canonical reference. File bytes remain in xmsg; custody and reservations
retain references only, counted toward their existing byte budgets.

`xmsg_inbox` previews and `xmsg_read_message` expose an `attachments` array. Its zero-based
position is the file index. Read it with:

```json
{"name":"xmsg_read_attachment","arguments":{"message_id":"<owned-message-id>","index":0,"offset":0,"limit":8192}}
```

Offsets and limits count bytes. The default limit is 8192, the maximum 32768; zero and larger
limits are invalid. The configured client-frame budget can reduce the returned slice.

## Tool annotations

Every tool advertised by `tools/list` carries explicit MCP `annotations`. Tool annotations are
truthful UX hints only (so clients do not treat read-only or non-destructive tools as unannotated
destructive actions); authorization and policy enforcement never read or depend on these hints.

| Tool | `readOnlyHint` | `destructiveHint` | `openWorldHint` | `idempotentHint` |
| --- | --- | --- | --- | --- |
| `xmsg_identity` | `true` | `false` | `false` | — |
| `xmsg_inbox` | `true` | `false` | `false` | — |
| `xmsg_read_message` | `true` | `false` | `false` | — |
| `xmsg_read_attachment` | `true` | `false` | `false` | — |
| `xmsg_list` | `true` | `false` | `false` | — |
| `xmsg_message_status` | `true` | `false` | `false` | `true` |
| `xmsg_ack` | `false` | `false` | `false` | `true` |
| `xmsg_send` | `false` | `false` | `true` | `true` |
| `xmsg_reply` | `false` | `false` | `true` | `true` |
| `gist_read` | `true` | `false` | `true` | `true` |
| `gist` | `false` | `false` | `true` | `true` |
| `gist_update` | `false` | `false` | `true` | `true` |
| `gist_comment` | `false` | `false` | `true` | `true` |
Successful results contain the reference, `offset`, `length`, `next_offset`, `encoding`
(`utf-8` or `base64`), `data`, and `untrusted: true`. Follow `next_offset` for more bytes;
file contents remain data and are never interpreted by the gateway. A `pending` result
contains no file bytes; retry the same item and range later. Missing or expired files and
upstream failures remain distinct bounded states. Reads recheck the full custody binding
and live grant/revision/credential/owner authorization immediately before bus I/O and
before returning its result. Each public call verifies its provider credential once.

The xmsg daemon can wait ten seconds before returning `pending`. With file tools enabled,
startup refuses `operation_timeout_ms <= 11000` and names that pending wait in its error.
The default is 15000 ms. The outer request budget must also cover verification, SQLite wait
and the read-operation budget, as well as the existing submission budget.

### Deploying file exchange

Use the attachment-capable shared-client revision in the gateway lockfile **and** an
attachment-capable xmsg leaf image. Cross-node reads require the federated attachment
transport on that leaf and its peers. Updating the gateway image alone leaves the bus
protocol behind. Check deployed `operation_timeout_ms` overrides too: they must exceed
11000 ms. Stop gateway writers, back up state, and explicitly run
`xmsg-mcp-gateway --state FILE migrate-attachments --if-needed`. The migration adds reference JSON to custody and
outbound reservations without changing the global schema version. Opening state never
migrates it. Existing plain messaging remains usable without the extension.

A repeated `request_id` must carry the same canonical references and file bytes. A changed
file conflicts; a matching retry keeps the existing bus key and receipt. Recovery remains
status/ack plus same-key client retry; an autonomous resubmission worker is separate work.

## Repeatable migrations in a shell-less init chain

The owner can repeat `--state /state/grants.db init --if-needed`: it creates a
missing store or validates an existing one without resetting authority. Enrollment
also accepts `--if-needed`:

```sh
xmsg-mcp-gateway --state /state/grants.db enroll --if-needed grant-id /config/binding.json
```

A new ID starts disabled at revision 1. An existing ID must match every binding
field exactly; success preserves enabled state, revision, policies, callbacks and
history. A different binding is refused, including when the old grant is disabled.
Neither command repairs an unrecognized store or enables authority. Keep explicit
owner enablement separate from routine restarts.

Each existing `migrate-*` command accepts `--if-needed`. It performs a needed
migration normally, or prints `already migrated` and exits 0 without writing an
already-migrated database. Without that flag, existing strict refusal behavior
remains. Unknown markers, unsupported schemas, malformed or partial migrations
still fail; errors are never treated as successful no-ops.

For an already initialized and enrolled state volume, run these init steps in
order. Each row is a separate container's `args` array, using the gateway image's
existing entrypoint; no shell, conditional command or scratch database is needed.

| Step | Container `args` |
|---|---|
| Custody | `["--state", "/state/grants.db", "migrate-custody", "--if-needed"]` |
| Outbound | `["--state", "/state/grants.db", "migrate-outbound", "--if-needed"]` |
| Retirement | `["--state", "/state/grants.db", "migrate-retirement", "--if-needed"]` |
| Custody summaries | `["--state", "/state/grants.db", "migrate-custody-summaries", "--if-needed"]` |
| Events, when used | `["--state", "/state/grants.db", "migrate-events", "--if-needed", "--key-file", "/config/events-key"]` |
| Owner policy | `["--state", "/state/grants.db", "apply", "--id", "grant-id", "--policy", "/config/policy.json"]` |

For example, this init container preserves the OCI entrypoint:

```yaml
initContainers:
  - name: migrate-custody
    image: gateway-image
    args: ["--state", "/state/grants.db", "migrate-custody", "--if-needed"]
    volumeMounts:
      - {name: state, mountPath: /state}
      - {name: config, mountPath: /config, readOnly: true}
```

Use the same pinned gateway image and state mount for every step and for the main
container; mount the policy and optional Events key where the args specify. Add
one init container per remaining row. Initial database creation and enrollment
remain explicit owner actions, with the idempotent flags above available for a
repeatable owner bootstrap. The policy row deliberately omits `--enabled` to
preserve the existing enabled state; enable new grants only as an explicit owner
action at their current revision. Stop all gateway processes and take a backup before
running migrations; follow the existing backup/rollback requirements. This recipe
is a deployment example, not an instruction to change a running service.

Events needs a key only when its migration actually runs. Thus
`migrate-events --if-needed` can skip completed Events state even without a key
argument; if migration is needed, `--key-file` is required. Skipping is not key
validation: normal Events startup still verifies the configured key. Marker
lineage is recognized explicitly, not by numeric ordering. A summarized store
with valid retirement metadata already satisfies retirement; fresh custody
summaries alone, before outbound retirement is installed, do not.

### Inspect pending migrations

Run `xmsg-mcp-gateway --state /state/grants.db migrations-pending` before
maintenance. Ordinary inspection reads one consistent snapshot without loading an Events key
or changing the database; crash recovery is the conditional exception described below. Exit 0 with empty stdout means complete; exit 10 prints
pending `migrate-*` commands, one per line in prerequisite order. Missing, corrupt
or unsupported stores return the normal error exit 1.

If exit 10 reports work, stop every gateway process, back up the database, then
run the existing shellless init chain above. Restart only after migration succeeds;
rollback requires the pre-migration backup. Ordinary inspection itself needs no backup.

### Snapshot before a pending migration

The owner CLI can back up a store without shell conditionals:

```sh
xmsg-mcp-gateway --state /state/grants.db backup-if-pending --backup-dir /state/backups --keep 5
```

`--keep` is required and must be at least 1. Exit 0 means either no migration is
pending or a completed backup was published and retention finished. A normal
complete-store check does not create or enumerate the backup directory, publish a
snapshot or prune old backups, even if the requested retention is smaller. Missing,
unrecognized or corrupt stores fail instead of creating a replacement database.
The existing conditional hot-journal recovery described below still applies before
inspection can determine the committed migration state.

An initial read-only complete-store check returns without creating or locking the
backup root. For pending work, directory coordination precedes a fresh read-only
store open and final pending check; the final decision and backup share that new
SQLite snapshot. Work that became complete while waiting publishes and prunes
nothing. Both read-only opens retain the conditional hot-journal recovery below.
The backup API itself does not write the source. The implementation
uses the [SQLite online backup API](https://www.sqlite.org/backup.html), so committed
WAL data is included rather than copying only the main file. The command does not
migrate, enroll, enable a grant or change authority. Stop gateway writers before
the backup/migration chain and follow the existing rollback procedure.

Run as the store owner and choose an owner-controlled backup directory. It must
have private permission bits `0700` and the store's UID; existing unsafe directories
are refused, not repaired. Each completed private directory contains `database`
and `manifest.json`, both mode `0600`. A pending snapshot is synced before atomic
publication into an exclusively reserved destination; a changed destination is
refused. Publication and its parent-directory sync finish before any pruning.
Failure retains available incomplete evidence and never prunes preexisting
completed backups before successful publication.

An exclusive advisory lock on the backup directory coordinates publication through
retention across concurrent CLI publishers; no lock file or authority-store write
is needed. Waiting is bounded to 30 seconds. Unsupported locking and other lock
errors refuse before publication or pruning, with no unsafe fallback. The normal
no-pending path does not create the directory or acquire this lock.

Retention recognizes only completed directories whose versioned name, private
regular files, exact inventory, database checksum and manifest match. Identity is
the exact canonical store path, recorded as encoded bytes in the manifest and a
SHA256 namespace in the name; it is not a permanent database UUID or inode.
Another canonical path has a different namespace. Replacing a store at the same
canonical path reuses that identity: choose a different backup directory first if
its earlier incarnation's history must be retained separately.

The current publication is always retained as the newest rollback point, even if
a previous host clock was ahead. Remaining slots among the newest `N` are selected
by recorded creation time, with `N` at least 1. Unknown, foreign-store,
checksum/name/inventory-mismatched, legacy or incomplete entries are left alone, including files that merely share the prefix. Crash-recovery pairs below
`<store>.recovery/` are a separate forensic record and are not managed by this
retention. Inspect incomplete records manually while maintenance is stopped;
this command does not delete them automatically.

### Crash recovery during inspection

A killed writer can leave a hot SQLite rollback journal. A read-only connection cannot roll it
back, so `migrations-pending` previously failed with `authority store unavailable`. Read-only
store inspection now tries the normal read first. Only SQLite's rollback-required error plus a
non-empty journal can enter one-shot recovery. A live writer's non-hot journal, an empty/zero
header whose read succeeds, or a store without a journal stays on the read-only path.

Before any recovery write, the gateway byte-copies the database and journal as found into
`<canonical-store-path>.recovery/<random-hex>/database` and `journal`. For
`/state/grants.db`, this is `/state/grants.db.recovery/<random-hex>/`. The directory is beside
the store on the same volume, mode `0700`; the copies are mode `0600`, created without
clobbering earlier evidence and synced before recovery. These authority-store copies are
private and accumulate once per crash; this command does not prune them.

Only the standard eight-byte rollback-journal magic is recognized. An unrecognized journal
gets the `unrecognized-journal` diagnostic class and retained as-found copies for manual
handling; it never gets a read-write open. The header check is bounded and does not replace
SQLite's lock, hot-journal or rollback logic.

For a recognized crash, the gateway opens the existing database read-write once without
creating it, lets SQLite perform the rollback, requires `quick_check` to return exactly `ok`
and validates the authority schema. It closes that connection and reopens read-only before
reporting migrations. Committed state is retained and incomplete writes are rolled back.
Normal exit 0/10 and migration-command stdout are unchanged; recovery diagnostics go to
stderr. This operation does not migrate, enroll, mint credentials or repair general corruption.

Copy, changed-source, recovery or integrity failures stop with an error and preserve available
evidence. No recovery loop or manual journal deletion runs. Inspect the fixed recovery class
and handle corrupt/unrecognized state manually while the gateway is stopped; do not delete
its journal or restore an isolated database copy over a running service. Keep recovery pairs
together with the store's existing backup/rollback controls.

## Multiple authentication profiles

Planned, not yet released: [authentication profiles](auth-profiles.md) describes exact issuer/client/audience selection, the explicit grant migration, configuration compatibility and owner-run Events cutover. Use `verifier_profiles` instead of `verifier` when configuring more than one accepted binding.

## Planned authorization-server configuration and commands

The optional `authorization_server` object and exactly one local `verifier_profiles` entry enable the [gateway OAuth authority](authorization-server.md). That guide is the field reference, example, lifetime/cap reference and owner cutover runbook. Legacy `verifier` configurations without this object retain their existing behavior. Unknown fields and incomplete local/AS combinations refuse startup; relative upstream lookup-secret, root-certificate, downstream client-secret and liveness-token paths resolve against the owner file directory.

The new explicit owner command `--state <store> migrate-authorization-server [--if-needed]` follows the required existing schema migrations, including `migrate-profiles`. `migrate-peer-identity [--if-needed]` and `migrate-outbound-owner [--if-needed]` follow `migrate-authorization-server` in order. Read `migrations-pending` afterwards; serving does not migrate implicitly. The migration adds hash-only OAuth authority/family state and changes Events to store exactly one of an encrypted legacy bearer or a local `token_family`.

`cutover-events --config <owner-file> --from <grant> --to <grant> --operator <operator> --reason <reason> [--abandon-unread]` obtains state from the owner file, not `--state`. Run it offline in an owner maintenance window. Busy exits 4; unread exits 3; success exits 0. It guards unread content on both grants, writes a durable marker and audits explicit abandonment. Startup and custody acceptance enforce the latest marker's selected grant. Follow the [read-back and rollback procedure](authorization-server.md#owner-run-migration-cutover-and-rollback); this command does not move existing subscriptions or custody.

Public HTTPS access to AS discovery and `/oauth/*` is required even for tunneled MCP. Omit query strings from ingress access logs for `/oauth/*`; never log callback code/state. The hosted flow remains planned until its owner-run acceptance; existing 2026-11-10 hosted observations concern the legacy path.

For local AS calls, normal sends, broker calls and stored reply receipt/reservation recovery use captured admission identity/grant and in-memory outbound policy through the request budget; later policy edits do not alter an admitted send. Custody reads (including attachment reads before and after the bus read)/ACK and reply-target ownership lookup with its pre-effect recheck retain the effect-point grant/revision fence. Disable before reply-target lookup refuses a new reply without a reservation or effect. Events subscribe/renew separately freshly verifies future wake authority. No durable policy snapshot or eligibility history is added; remote-profile behavior is unchanged.

## Multi-peer sessions (planned)

Planned, not yet released: `messaging.peers` configures an array of `xmsg` peer entries (each with its own `service`, `register_socket`, and `agent_socket`) instead of or alongside `messaging.xmsg`. Static clients in `authorization_server.clients` may set `service` (matching an entry in `messaging.xmsg` or `messaging.peers`). With two or more identity bindings in total (counting both static clients and remote profiles), every resolved `service` across static clients must be distinct and, when `messaging` is configured, every binding's `service` must match a configured session in `messaging.xmsg` or `messaging.peers`, and the `single_peer` fallback is disabled; with `messaging.peers` set, every binding must match a configured session, including a single binding (upgrade note: an existing multi-binding configuration—such as several clients omitting `service`, multiple remote profiles with an unmatched `service`, or a local client paired with an unmatched remote profile—or a single-binding configuration with an unmatched `messaging.peers`—which previously started and returned `403`—now refuses to start unless every binding matches a configured session; going back to `messaging.xmsg` alone with both profiles kept refuses to start when the retired profile has a different `service`, so the supported way to return to one active peer is to disable the retired peer's grant while keeping its profile/client and `messaging.peers` entry); a single identity binding with `messaging.xmsg` alone and omitting `client.service` keeps its default and single-session fallback. Multi-service leaves require an `xmsg` leaf with `leaf_bind_v1` (commit `392bb91c` or later) and a gateway build with multi-service `xmsg` client support. Upgrade both the leaf sidecar and the gateway first while still running one principal, then add the second principal: a leaf started with two principals refuses every `agent.sock` connection whose first frame is not `bind_service` (so an older gateway loses its existing principal too), and a second principal on an older leaf (such as `eac9136`) is refused at `register.sock` and stops the whole gateway from starting, the first principal included (single-principal deployments keep working against an older leaf such as `eac9136`). Per-client `scopes` gate runtime tools (`xmsg_identity` needs only an enabled grant; `xmsg_inbox`, `xmsg_read_message`, `xmsg_read_attachment`, `xmsg_ack`, and `xmsg_message_status` require `identity:read`; `xmsg_send`, `xmsg_list`, and broker tools `gist`/`gist_read`/`gist_update`/`gist_comment` require `policy.send.required_scope`; `xmsg_reply` requires `policy.reply.required_scope`; Events requires `events:subscribe`; upgrade note: a client whose `scopes` omit `identity:read` loses its mailbox tools). Single-peer deployments keep `messaging.xmsg` unchanged. At startup, the gateway registers one `Session` per configured peer `service`; duplicate `service` names or an empty peer set refuse startup.

Before any inbox, custody, receipt, attachment, cursor, outbound, or Events operation, the request binds `VerifiedIdentity::service()` to its exact `Session` (`resolve_peer_session`) and, where Events/custody apply, its exact configured grant (`resolve_peer_events` via `events.grant_id` or `events.grants`). With `messaging.peers` (or multiple bindings), an unmapped principal or unknown service is refused at startup, with the runtime `403 Forbidden` check in `resolve_peer_session` acting as a backstop and no default-first fallback (single-peer `messaging.xmsg` with one binding and empty `messaging.peers` retains single-session fallback), cross-peer reads or cursors are rejected, and disabling/revoking a grant stops new work and custody intake without releasing buffered rows or reattributing durable receipts. Startup rejects any `grants` row—even a disabled one—that matches no configured client or profile, so back up the store before enrolling a second peer, retire a peer by disabling its grant while keeping its client and `messaging.peers` entries, and do not remap a service in place; rolling back to an older binary that lacks per-client `service` stops the gateway unless a matching `verifier_profiles` entry is kept or the pre-enrollment backup is restored (an older binary also rejects the unknown `service` key, so the config must be rolled back too, and restoring the backup loses state written since), and owner Events CLI commands (`cutover-events` and related commands) require a one-grant `events` configuration.

### Per-peer bounds and shared-process limits (planned)

Optional per-peer bounds (`messaging.per_peer_max_in_flight`, default `32`; `messaging.per_peer_max_reservations`, `messaging.per_peer_max_retained_bytes`, `events.per_peer_max_items`, `events.per_peer_max_bytes`) prevent one peer's concurrency burst or backlog from exhausting another peer's share while leaving single-peer defaults unchanged. A full per-peer concurrency or outbound storage cap returns `503 Service Unavailable` with `Retry-After: 1` and a typed JSON-RPC error (`-32004`, `data.retryable = true`, `data.reason = "peer_concurrency_limit" | "peer_storage_limit"`); calls that take a `request_id` (`xmsg_send`, `xmsg_reply`, and broker submit) also include `data.submitted = false` (describing that attempt only, because an earlier attempt with the same `request_id` may still be pending or committed) and `data.retry = "same request_id"`, while reads and Events calls omit both. Per-peer storage caps never evict already-accepted reservations or custody items, rejecting new outbound reservations only (after replay lookup and expired-row retirement) and applying backpressure without acking on inbound custody (`custody_paused: true` in `messaging_status`). Global `max_reservations`, `max_retained_bytes`, and `custody_limits` still apply across all peers.

Shared-process outage and isolation limits: all configured peers share one gateway process, one `max_connections` pool, and one SQLite store connection/lock (`busy_timeout`). One peer's refused xmsg registration stops gateway startup, with one replica and `Recreate` a deploy or migration takes all peers offline together (an outage window, not data loss), and there is no claim of hard tenant or kernel isolation between peers inside the process.
