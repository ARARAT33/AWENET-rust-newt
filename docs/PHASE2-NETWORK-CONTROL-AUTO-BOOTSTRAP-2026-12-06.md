# Phase 2 — Network Control automatic follower bootstrap (2026-12-06)

## Scope

A follower configured with an out-of-band pinned Founder public key can start without a local
`network-control.json`. It waits for the already-admitted Founder to deliver the signed Network
Control snapshot over the existing authenticated P2P stream 204.

This removes manual snapshot-file provisioning. It does **not** automatically admit unknown Nodes:
the Founder must already have admitted the follower's AWEID/public key in its authoritative
Network Control topology, and the follower still needs a bootstrap endpoint from its federation
configuration or an explicit connection operation.

## Trust and readiness

- The follower derives the expected Founder AWEID from
  `AWE_NETWORK_FOUNDER_PUBLIC_KEY`; the key embedded in a received file is never used as a
  trust root.
- While waiting, the provisional in-memory control plane authorizes only the pinned Founder.
- The provisional topology is not exposed through the topology API. Network Control, AWEID,
  user, admin and site API routes return HTTP 503 with
  `network_control_bootstrap_pending`.
- After the signed snapshot is verified and durably applied, the readiness flag is published.
  User Registry-dependent routes remain separately gated until the User Registry snapshot is
  also verified and durably applied.
- The Founder continues to push snapshots only to peers that are admitted in its own topology.
  The follower acknowledges application only after local persistence succeeds.

## Durable first-snapshot application

The follower validates the Founder signature, snapshot sequence and digest, then persists:

1. A local Node-signed bootstrap marker.
2. The exact Founder-signed snapshot envelope.
3. A local Node-signed checkpoint.

The live in-memory topology is replaced only after the durable writes succeed. A marker-only
state can recover a missing checkpoint when the incoming Founder snapshot matches or advances
the signed high-water value. Legacy marker v1 files without a checkpoint cannot establish a
high-water value and fail closed.

A checkpoint-only state is also validated and can be paired with a newly written marker when a
valid Founder snapshot arrives. Corrupt or wrong-Node anchors are not reset.

## Recovery limits

The two local anchors prevent replay of an older signed snapshot when at least one valid local
anchor survives. They do not prevent an attacker or full-disk rollback from restoring the
snapshot and both local anchors together. Production deployments still need protected backups
or an external monotonic trust anchor.

## Bounded Founder snapshot reads

The Founder sender uses `network_control::read_snapshot_bytes()` rather than an unbounded
filesystem read. It checks file metadata, caps the actual read at the persisted 64 MiB limit
plus one byte, and rejects concurrent file growth before signature verification or chunking.
This is separate from the stricter 16 MiB Network Control transport limit: a valid local
snapshot that exceeds the transport limit remains non-transferable and is not partially sent.

## Runtime verification

The two-Node product smoke test now starts the follower without either
`network-control.json` or `users.json`, connects it to the Founder, and verifies:

- Topology and registry-dependent APIs fail closed while Network Control is pending.
- The Founder delivers a signed snapshot over authenticated P2P stream 204.
- The follower persists the snapshot, checkpoint and bootstrap marker.
- The restored snapshot proves the follower's admitted AWEID/public key.
- The follower's topology API becomes available only after the first snapshot is durable.
- The existing User Registry bootstrap, user mutation replication and application ACK checks
  continue after Network Control readiness.

## Operational requirements

- Set `AWE_REQUIRE_ADMITTED_PEERS=1`.
- Set `AWE_NETWORK_FOUNDER_PUBLIC_KEY` to the trusted 32-byte Founder public key in hex.
- Configure at least one reachable Founder bootstrap endpoint in the federation configuration
  or connect through the local peer-connect API.
- The Founder must have an active `AdmitNode` record for the follower's AWEID/public key.
- Keep the Founder snapshot sync stream 204 enabled in the local network policy.

The one-time `AWE_NETWORK_ALLOW_CHECKPOINT_BOOTSTRAP=1` flag remains only for explicitly
bootstrapping an already-present, pinned Founder snapshot from disk. It is not required for the
new authenticated P2P enrollment path.


## 2026-12-09 — headless `awe-node run` bootstrap

The lower-level `awe-node run` command now uses the same pinned-Founder bootstrap
state machine as product mode when `AWE_REQUIRE_ADMITTED_PEERS=1`.

- A follower may start without `network-control.json`; its provisional control plane
  admits only the out-of-band pinned Founder and keeps rollback anchors authoritative.
- The headless runtime consumes only stream 204 through a stream-selective inbox drain,
  preserving unrelated application messages for other dispatchers.
- It verifies the chunk sender, signed snapshot, sequence and digest, durably writes the
  local Node-signed bootstrap marker, Founder snapshot and checkpoint, and only then
  publishes the ready state.
- It sends a confirmed application ACK after durable apply. A local Founder accepts ACKs
  only from a currently admitted Node and only when the ACK matches an outstanding
  sequence/digest transfer.
- The headless Founder starts the existing bounded snapshot sender; a follower starts
  the existing verified snapshot refresh loop. Both reload local network policy and
  fail closed when stream 204 is disabled.

The new runtime acceptance test starts two independent `Node` listeners, pins the
Founder public key on the follower, admits the follower through a Founder-signed
`AdmitNode` action, transfers a real signed snapshot over authenticated P2P, verifies
the follower's durable snapshot/checkpoint, and waits for the Founder to accept the
application ACK. This test is separate from the product HTTP smoke test.

This increment covers Network Control only. The lower-level command does not expose the
product HTTP API or User Registry routes, so stream 205 and User Registry session APIs
remain product-runtime functionality.


## 2026-12-09 follow-up — Clippy and dependency security

The headless dispatcher dependencies were grouped into a private
`HeadlessNetworkControlSync` context struct rather than suppressing
`clippy::too_many_arguments`. The test-only unused import reported by Clippy was removed.
The first run had passed Ubuntu unit/integration tests and the product smoke test, but Clippy
failed on those two issues; the context refactor is awaiting a fresh full validation.

The Phase 2 integration branch also now pins `serde_json 1.0.157` in both the workspace
manifest and lockfile. This carries the already workspace-tested dependency patch from PR #163
into the integrated Phase 2 branch and removes the three `serde_json 1.0.151` advisories from
this branch's dependency set. The Curve25519 finding remains unresolved and is not suppressed.
