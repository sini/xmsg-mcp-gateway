# Deploy on Kubernetes

`charts/xmsg-mcp-gateway/` is a **reference; adapt** Helm chart for one gateway pod:
the gateway, its `xmsg --leaf` sidecar, and an optional OpenAI `tunnel-client`. It
renders the pod's structure: hardening, the grant-store init chain, sockets and
paths. Your cluster supplies everything instance-specific through values. It
creates no credentials, certificates, issuers, DNS, network policy or proxy.

Every hostname and identity below (`example.com`, `owner.hub`,
`00000000-0000-4000-8000-000000000001`) is a placeholder. Complete example values
are in `charts/xmsg-mcp-gateway/ci/`: `loopback-values.yaml` (tunnel-only, fresh-store
bootstrap) and `podnetwork-values.yaml` (in-cluster proxy, tunnel, routes, alerts).

```sh
helm template gw charts/xmsg-mcp-gateway -f my-values.yaml
```

The [serving configuration](serving.md), [Events](events.md) and
[hosted setup](hosted-dots-setup.md) guides remain the reference for what the
configuration means. This page covers only how the chart lays it out.

## Deploy

You create these before installing. The chart references each by name and never
creates any of them:

1. A Secret holding the gateway's credentials (the lookup secret, the Events key, and
   any authorization-server secrets), named by `secrets.existingSecret`.
2. A `kubernetes.io/tls` Secret with the leaf's federation identity, named by
   `xmsg.tls.existingSecret`. Its certificate must be one your xmsg hubs trust.
3. With the tunnel: a Secret with the tunnel runtime key (`tunnel.apiKeySecret`).
4. Your leaf's peers file, either as `xmsg.peers` or as a complete bundle
   (`xmsg.peersBundle`; see [leaf peers](#leaf-peers)).

Then pin every image by digest and install:

```sh
helm install gw charts/xmsg-mcp-gateway -n xmsg-gateway -f my-values.yaml \
  --set-file xmsg.peersBundle=peers.json
```

The pod is Ready when its init chain has finished and, with `gateway.podNetwork`,
the readiness probe passes. A new grant is disabled until you enable it
([init chain](#the-grant-store-init-chain)). Network policy, the proxy in front of
the listener and the issuer of the leaf's certificate are yours to configure.

## Values

Every value, its default, and what it controls. `values.schema.json` rejects
unknown keys and wrong types at render time.

| Value | Default | Meaning |
|---|---|---|
| `uid` | `10001` | The uid and gid of every container, and `messaging.xmsg.daemon_uid`. |
| `fullnameOverride` | `""` | Resource name prefix; empty means `<release>-xmsg-mcp-gateway`. |
| `serviceAccount.name` | `""` | ServiceAccount name; empty means the full name. It is the `sa/<name>` part of a SPIFFE identity. |
| `image.repository`, `tag`, `digest`, `pullPolicy` | `ghcr.io/sini/xmsg-mcp-gateway`, `latest`, `""`, `IfNotPresent` | The gateway image, also used by every store step. A digest takes precedence over the tag. |
| `helperImage.repository`, `tag`, `digest` | `docker.io/library/busybox`, `1.37`, `""` | A shell image for `prepare`. |
| `gateway.port` | `8787` | The listener port. |
| `gateway.podNetwork` | `false` | Bind the pod network and render the Service and probes; see [exposure and probes](#exposure-and-probes). |
| `gateway.resources` | `{}` | The gateway container's resources. |
| `gateway.probes.readiness.*`, `gateway.probes.liveness.*` | enabled; period 10 s / 20 s; liveness delay 30 s | `enabled`, `initialDelaySeconds`, `periodSeconds`, `timeoutSeconds`, `failureThreshold`. `null` uses the Kubernetes default. |
| `serving` | `{}` (required) | `serving.json` without the [pod-owned fields](#pod-owned-paths). |
| `secrets.existingSecret` | `""` (required) | The credentials Secret. |
| `secrets.items[]` | `[]` | `key`, `mode` (default `"0400"`), `base64Decode`: each becomes `/run/xmsg-mcp-gateway/keys/<key>`. |
| `store.eventsKey` | `""` | The `secrets.items` key passed to `migrate-events --key-file`. |
| `store.authorizationServer` | `false` | Add `migrate-authorization-server` to the chain. |
| `store.grants[]` | `[]` | `id`, `binding`, `policy`: one `store-apply-<id>` each (and `store-enroll-<id>` with bootstrap). |
| `store.bootstrap.enabled` | `false` | Run `init --if-needed` and `enroll --if-needed`. |
| `store.preMigrate[]` | `[]` | Init containers, verbatim, before the migrations (for example a backup). |
| `xmsg.image.repository`, `tag`, `digest` | `ghcr.io/sini/xmsg`, `latest`, `""` | The leaf sidecar's image. |
| `xmsg.principal` | `""` (required) | The leaf principal and `messaging.xmsg.service`. |
| `xmsg.extraPrincipals[]` | `[]` | Additional bare service names for a multi-service leaf (commit `392bb91c` or later with `leaf_bind_v1`); when non-empty, every `--leaf-principal` (including `xmsg.principal`) is emitted as `svc:<name>`, while `messaging.xmsg.service` stays bare. Requires a gateway build with multi-service `xmsg` client support. Upgrade both the leaf sidecar and the gateway first while still running one principal, then add the second principal: a leaf started with two principals refuses every `agent.sock` connection whose first frame is not `bind_service` (so an older gateway loses its existing principal too), and a second principal on an older leaf (such as `eac9136`) stops the whole gateway from starting, the first principal included (single-principal deployments keep working against older leaves such as `eac9136`). |
| `xmsg.tls.existingSecret` | `""` (required) | The leaf's `kubernetes.io/tls` federation identity. |
| `xmsg.peers` | unset | The hubs map, written as `{"peers": ...}`. |
| `xmsg.peersBundle` | unset | The complete `peers.json` text (with `reverse_observe` if any), written verbatim. Not with `xmsg.peers`. |
| `xmsg.limits.replyTtl`, `idempotencyTtl`, `svcQueueCap`, `maxBody` | `604800`, `86400`, `100`, `65536` | Node limits, passed to the leaf and copied into `messaging.manifest`. |
| `xmsg.extraArgs[]`, `xmsg.resources` | `[]`, `{}` | Extra `xmsg serve` arguments; the leaf container's resources. |
| `tunnel.enabled` | `false` | Add the `tunnel-client` sidecar; see [tunnel sidecar](#tunnel-sidecar). |
| `tunnel.image.*`, `tunnel.id`, `tunnel.controlPlaneBaseUrl` | `ghcr.io/openai/tunnel-client`, `""`, `https://api.openai.com` | The sidecar's image, Platform tunnel id and control plane. |
| `tunnel.apiKeySecret.name`, `key` | `""`, `tunnel-runtime-key` | The tunnel runtime key's Secret. |
| `tunnel.oauthOrigins[]`, `extraArgs[]`, `resources` | `[]`, `[]`, `{}` | Trusted OAuth origins; extra arguments; resources. |
| `persistence.existingClaim` | `""` | Use this claim instead of creating one. |
| `persistence.size`, `storageClassName`, `labels` | `1Gi`, `""`, `{}` | The created claim (for example a backup-group label). |
| `httpRoute.enabled`, `hostnames[]`, `parentRefs[]`, `mcp` | `false`, `[]`, `[]`, `false` | Gateway API routes; see [public OAuth paths](#public-oauth-paths). |
| `custodyAlerts.enabled`, `namespace`, `labels`, `selector` | `false`, `""`, `{}`, `""` | The Loki rule ConfigMap; see [custody alerts](#custody-alerts). |
| `podAnnotations`, `nodeSelector`, `tolerations`, `affinity` | empty | Standard pod scheduling and annotations. |
| `extraVolumes[]` | `[]` | Extra pod volumes, for `store.preMigrate` hooks. |

## What the chart renders

| Resource | Notes |
|---|---|
| `Deployment` | `replicas: 1` and `strategy: Recreate`: one SQLite writer on a `ReadWriteOnce` volume, and the old pod stops before the new one migrates. Pod `fsGroup` with `fsGroupChangePolicy: OnRootMismatch`, so kubelet never re-adds group access to the `0700` state directories. `seccompProfile: RuntimeDefault`, no service-account token, no service links. |
| `ServiceAccount` | `automountServiceAccountToken: false`. |
| `ConfigMap` `-config` | `serving.json`, plus `binding-<id>.json` and `policy-<id>.json` per grant. World-readable, never writable. A checksum annotation restarts the pod when it changes, because the gateway and the leaf read configuration only at start. |
| `ConfigMap` `-peers` | The leaf's [`peers.json`](#leaf-peers). |
| `PersistentVolumeClaim` | Unless `persistence.existingClaim` is set. It holds the grant store, custody and the leaf's database. |
| `Service` | Only with `gateway.podNetwork`. |
| `HTTPRoute` | Only with `httpRoute.enabled`. See [public OAuth paths](#public-oauth-paths). |
| `ConfigMap` `-custody-alerts` | Only with `custodyAlerts.enabled`. See [custody alerts](#custody-alerts). |

Every container runs as one uid (`uid`, default 10001, the image's user) with
`runAsNonRoot`, `readOnlyRootFilesystem`, no privilege escalation and every
capability dropped. The uid must be shared: the leaf admits `register.sock` and
`agent.sock` callers by peer uid, and the chart writes the same uid into
`serving.json` as `messaging.xmsg.daemon_uid`.

## Leaf peers

With `xmsg.peers`, the chart writes `{"peers": <xmsg.peers>}` to the leaf's
`peers.json`. When neither option is set, it writes `{"peers":{}}`.

To supply a complete peers file, set `xmsg.peersBundle` to its JSON text or
load it directly from a file:

```sh
helm template gw charts/xmsg-mcp-gateway -f my-values.yaml \
  --set-file xmsg.peersBundle=peers.json
```

Omit `xmsg.peers` when providing a bundle. The chart checks that the bundle
is a JSON object with a `peers` key, then writes the original text, including
an optional `reverse_observe` section, to the ConfigMap. The leaf reads and
validates the file at startup.

## Pod-owned paths

The chart owns the in-pod paths and writes them into `serving.json` over your
`serving` values, so every container agrees on them:

| Field | Value |
|---|---|
| `bind` | `127.0.0.1:<gateway.port>`, or `0.0.0.0:<port>` with `gateway.podNetwork` |
| `allow_non_loopback_bind` | `true` only with `gateway.podNetwork`; otherwise removed |
| `grant_store` | `/var/lib/xmsg-mcp-gateway/state/grants.db` |
| `messaging.xmsg.service` | `xmsg.principal`, which is also the leaf's `--leaf-principal` |
| `messaging.xmsg.daemon_uid` | `uid` |
| `messaging.xmsg.register_socket`, `agent_socket` | `/run/user/xmsg/register.sock`, `/run/user/xmsg/agent.sock`, on a shared memory `emptyDir` |
| `messaging.manifest.reply_ttl_secs`, `idempotency_ttl_secs`, `svc_queue_cap` | `xmsg.limits`, which are also passed to the leaf as `--reply-ttl`, `--idempotency-ttl` and `--svc-queue-cap` |
| `messaging.manifest.dedup_lifetime_secs`, `max_framed_bytes` | Your value, or half the idempotency TTL and `xmsg.limits.maxBody` |

You write the rest: the verifier or verifier profiles, `allowed_hosts`, `events`,
timeouts and limits. Reference key files as `/run/xmsg-mcp-gateway/keys/<key>`,
where `<key>` is the Secret item key.

Rendering refuses the gateway's budget rules early (the gateway also refuses them at
startup): `events.dispatch_timeout_ms` against the verifier timeout,
`request_timeout_ms` against the verifier timeout, the 30 s store wait, and the
submission and operation timeouts.

## Secrets

Kubernetes Secret files are root-owned and group-readable, and the gateway refuses
group-accessible credentials. The `prepare` init container (`helperImage`, which
needs a POSIX shell, because the gateway image has none) copies each `secrets.items`
entry from `secrets.existingSecret` into a memory `emptyDir` with the given mode:

```yaml
secrets:
  existingSecret: gateway
  items:
    - {key: lookup-secret, mode: "0400"}
    - {key: events-key, mode: "0600", base64Decode: true}  # 32 raw bytes
```

`prepare` also creates `state/` and `xmsg/` on the volume at `0700`. The leaf's
database lives in `xmsg/`, and xmsg requires that directory to be owner-only.

The leaf's federation identity comes from `xmsg.tls.existingSecret`, a
`kubernetes.io/tls` Secret (for example a cert-manager `Certificate` with the leaf's
SPIFFE URI SAN). The tunnel runtime key comes from `tunnel.apiKeySecret`.

## The grant-store init chain

The init containers run in this order. Each store step is the gateway image with its
own entrypoint, `--state <store> <command>`, with no shell:

1. `prepare`.
2. With `store.bootstrap.enabled`: `store-init` runs `init --if-needed` on the real
   store. A valid existing store is preserved; corrupt or incompatible state refuses.
3. `store.preMigrate`: your own init containers, verbatim. This is the slot for a
   pre-migration backup.
4. `store-migrate-*` on the real store, in the gateway's order, each with
   `--if-needed`: `migrate-custody`, `migrate-outbound`, `migrate-retirement`,
   `migrate-custody-summaries`, `migrate-events` (with `--key-file` when
   `store.eventsKey` is set), `migrate-profiles`, `migrate-attachments`,
   `migrate-authorization-server` when `store.authorizationServer` is set (run that
   one only in a maintenance window; see the [authorization server](authorization-server.md)
   guide), `migrate-peer-identity`, and `migrate-outbound-owner`.
5. With `store.bootstrap.enabled`: `store-enroll-<id>` runs `enroll --if-needed`
   after migrations. An exact existing binding preserves revision and enablement;
   a different binding refuses without replacement. A newly enrolled grant is disabled.
6. `store-apply-<id>` per grant: `apply --id <id> --policy policy-<id>.json`. It
   passes no `--enabled` or `--disabled`, so enablement is unchanged. An unchanged
   policy writes nothing.

The chart never runs `enable`. Enabling a grant is a deliberate owner step.

Use a gateway image built from this release or later for `init --if-needed`,
`enroll --if-needed`, and `backup-if-pending` in the updated chain. There
is no staging store or shell install step. A restart resumes the idempotent chain;
initialization never resets an existing store.

`store.preMigrate` remains an explicit owner-configured slot. For example, add a
same-UID gateway container with these arguments and a `data` volume mount at
`/var/lib/xmsg-mcp-gateway` (use top-level `extraVolumes` if a `store.preMigrate`
hook needs additional pod volumes):

```yaml
args:
  - --state
  - /var/lib/xmsg-mcp-gateway/state/grants.db
  - backup-if-pending
  - --backup-dir
  - /var/lib/xmsg-mcp-gateway/backups
  - --keep
  - "3"
```

Use the same pinned gateway image and hardened security context as the other store
steps; do not override its command or pass credentials through environment variables.
The command publishes a private consistent snapshot before pruning only completed
backups of this store. It creates nothing and prunes nothing when no migration is
pending. The chart does not configure backups automatically. Rolling back an image
that changed the schema means restoring a compatible backup; see
[store maintenance](serving.md#snapshot-before-a-pending-migration).

To preserve an existing workload's object names and SPIFFE `sa/<name>` identity, set
`fullnameOverride` (which overrides the `<release>-xmsg-mcp-gateway` prefix on every
rendered resource) and optionally `serviceAccount.name` (which overrides the
ServiceAccount name and `pod.serviceAccountName` independently).

## Exposure and probes

With `gateway.podNetwork: false` (the default), the gateway listens on loopback
only. The tunnel-client reaches it there, and nothing else in the cluster can.
Kubelet cannot reach a loopback listener and the image has no shell, so the chart
renders no probes in this mode.

With `gateway.podNetwork: true`, the gateway binds `0.0.0.0` with
`allow_non_loopback_bind`, and the chart adds:

- a `Service`;
- a readiness probe, `GET /.well-known/oauth-protected-resource` with `Host: 127.0.0.1`
  (this path is unauthenticated, and `127.0.0.1` must be in `serving.allowed_hosts`
  when the readiness probe is enabled);
- a liveness probe, a TCP check on the listener.

Both probes are enabled by default under `gateway.podNetwork: true` and can be
disabled or tuned via `gateway.probes.readiness` and `gateway.probes.liveness`
(`enabled`, `initialDelaySeconds`, `periodSeconds`, `timeoutSeconds`,
`failureThreshold`). Disabling `gateway.probes.readiness.enabled` lifts the
`127.0.0.1` `serving.allowed_hosts` requirement unless `tunnel.enabled` is true.

Restrict ingress to your proxy with a NetworkPolicy: the listener is plain HTTP.

## Public OAuth paths

The proxy routes only OAuth discovery and the authorization server's endpoints.
Every other path on the host, `/mcp` included, stays unrouted unless you opt in:

| Match | Path |
|---|---|
| `PathPrefix` | `/.well-known/oauth-protected-resource` |
| `Exact` | `/.well-known/oauth-authorization-server` |
| `PathPrefix` | `/oauth` |
| `PathPrefix` | `/oauth/authorize` (its own route, so a rate-limit policy can target it) |
| `PathPrefix` | `/mcp`, only with `httpRoute.mcp` (direct HTTPS MCP) |

With Gateway API:

```yaml
gateway: {podNetwork: true}
httpRoute:
  enabled: true
  hostnames: [gateway.example.com]
  parentRefs: [{name: public-gateway, namespace: gateways}]
```

The chart does not render an Ingress. For an Ingress controller, the equivalent is
(reference; adapt):

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: gw-xmsg-mcp-gateway
spec:
  rules:
    - host: gateway.example.com
      http:
        paths:
          - {path: /.well-known/oauth-protected-resource, pathType: Prefix, backend: {service: {name: gw-xmsg-mcp-gateway, port: {name: http}}}}
          - {path: /.well-known/oauth-authorization-server, pathType: Exact, backend: {service: {name: gw-xmsg-mcp-gateway, port: {name: http}}}}
          - {path: /oauth, pathType: Prefix, backend: {service: {name: gw-xmsg-mcp-gateway, port: {name: http}}}}
  tls:
    - hosts: [gateway.example.com]
      secretName: gateway-example-com-tls
```

Add the public hostname to `serving.allowed_hosts`. Drop query strings from `/oauth/*`
access logs, and never log callback codes or state
([serving](serving.md#planned-authorization-server-configuration-and-commands)).

## Tunnel sidecar

With `tunnel.enabled`, the chart adds `tunnel-client` and points it at
`http://127.0.0.1:<port>/mcp`. Set `tunnel.id`, `tunnel.apiKeySecret` and a pinned
`tunnel.image`. Each `tunnel.oauthOrigins` entry (your authorization server's origin
and the gateway's public origin) becomes both `--mcp.oauth-trusted-origin` and
`--harpoon.oauth-forward-origin`, and `--harpoon.allow-plaintext-http` permits the
loopback target. `MCP_STARTUP_WAIT_TIMEOUT` is 60 s, because the gateway may bind
after the sidecar starts. See [hosted setup](hosted-dots-setup.md).

## Custody alerts

With `custodyAlerts.enabled`, the chart renders a ConfigMap of five LogQL rules over
the gateway container's log, for a Loki ruler that loads rule ConfigMaps (set
`custodyAlerts.labels` and `namespace` to what your ruler's sidecar selects):

| Alert | Fires on |
|---|---|
| `XmsgGatewayCustodyDeferred` (critical) | any `custody intake deferred` line in 5 m, by `reason`. New messages are not stored or acked. |
| `XmsgGatewayCustodyUnavailable` (critical) | any `custody unavailable` or `custody store unavailable` line in 5 m |
| `XmsgGatewayCustodyNearFull` (warning) | `active_rows / max_items >= 0.8` on the `custody capacity` line |
| `XmsgGatewayCustodyRetiredNearFull` (warning) | `retired_rows / max_retired_items >= 0.8` |
| `XmsgGatewayCustodyCapacityLogMissing` (warning) | no `custody capacity` line in 20 m, so the other rules are blind |

The default stream selector is `{namespace="<release namespace>", container="gateway"}`.
Override it with `custodyAlerts.selector` if your log shipper labels streams
differently. These are log rules, not Prometheus rules, so the chart renders no
`PrometheusRule`.

## Checks

`nix build .#checks.x86_64-linux.k8s` renders the chart with each `ci/*-values.yaml`
file and asserts the structural invariants: one uid across containers and
`daemon_uid`, hardening on every container, the init-chain order with `--if-needed`
and no enablement change, no non-loopback bind without `allow_non_loopback_bind`,
only the public OAuth route paths, the single-writer envelope, and a refused budget
violation. Every rendered object is also validated with `kubeconform -strict`
against Kubernetes and Gateway API schemas pinned in `flake.nix`, so an unknown
field or a kind without a schema fails. It then applies each mutant listed in `nix/check_k8s.py` to a copy of the
chart and requires its assertion to fail.
