# AWEP2P Daily Engineering Status — updated 2026-12-15

## Latest main state

- Current main head at this update: `343f1eb3d9b22ed6d27c616a799a2aed91a4057f`.
- Commit `f42b6ad080c691dfb10e296671837cd0b1f02020` adds `core/src/storage_pending.rs`: 128-bit CSPRNG IDs, a 4,096-entry bound, expected-peer/operation/resource binding, deadline and one-use ACK logic, plus 12 unit tests. It is not yet integrated into the Node API/dispatcher and has no transfer-response correlation method.
- Rust Format Check #49528432530 passed after formatting-only commit 343f1eb3. Workspace CI #49528432552 had Ubuntu format/build and architecture/frontend checks passed; unit tests and Windows build were still running. Security Audit #49528433507 and Cross-Platform Product #49528432567 were still in progress. No Rust test-suite pass is claimed yet.
- The local execution container has no cargo/rustc. The GitHub Actions runners are the only Rust validation environment in this run.
- Main is unprotected (branch endpoint reports `protected=false` and no required checks). 18 open PRs remain drafts; no branches or PRs were created or used. PR #93 and #118 were inspected read-only for storage ACK/atomic-write patterns only.

## Current storage blockers

1. The new core tracker is not wired into `apps/awe-node/src/main.rs`; upload/download/repair still use deterministic timestamp-derived request IDs.
2. The tracker has ACK validation but no transfer-response correlation method; the receive dispatcher still does not populate pending download responses.
3. The tracker must enforce operation types (upload/repair ACKs versus download/repair transfers) before integration.
4. Existing ACK and transfer-response maps are not peer-bound by the tracker; the dispatcher still discards authenticated sender identity for ACKs.
5. Placement manifests still record planned peers and their write failures are ignored; the existing `core::storage::save_manifest` helper is not used by the storage API/repair path.
6. No source-loss remote-only reconstruction test exists; the three-process smoke test's storage path remains same-node.

## Evidence classification update

The new tracker is source-present. Ubuntu `cargo check --workspace --all-targets` passed on the formatting-corrected head; unit-test status was still pending at this update. It is not yet integration-tested, multi-node-tested, independent-device-tested or release-verified.

## Previous baseline

## Evidence classification

| Capability | Source-present | Compiled | Unit-tested | Integration-tested | Multi-node-tested | Independent-device-tested | Release-verified |
|---|---|---|---|---|---|---|---|
| Stream-200 payload demux | Yes | Yes | Yes | Runtime dispatcher test pending | No storage proof | No | No |
| Local content-addressed store | Yes | Yes | Yes | Same-node put/get in product smoke | No remote-only proof | No | No |
| Remote storage upload | Yes | Yes | Demux only; ACK contract incomplete | Not proven | Not proven | No | No |
| Remote storage retrieval/repair | Partial runtime path | Yes | No response-routing test | Not proven | Not proven | No | No |
| Network Control / three-node bootstrap | Yes | Yes | Yes | Yes | Yes, control-plane smoke | No | No |
| Messenger E2E runtime | Core crypto primitive only | Yes | Primitive tests | API integration absent | No | No | No |
| Desktop and Android packages | Yes | Build passed | Build checks | Artifact creation only | No | No | No |

“Compiled” and “source-present” are not equivalent to operational readiness. The product-smoke test's three processes validate network/control-plane paths, not remote storage durability.

## Current release blockers

1. The pending-shard map used by /api/storage/get and repair is never populated by the receive dispatcher; incoming StorageShardTransfer messages are stored as unsolicited uploads instead of satisfying a pending remote response.
2. ACK tracking discards the authenticated sender. Request IDs are deterministic hashes with second-resolution inputs, not random one-use CSPRNG values.
3. Upload metadata records planned placements and transport-send counts, not confirmed distinct durable peers. Manifest directory/write errors are ignored and writes are not atomic.
4. Messenger's runtime API still carries plaintext user message content inside hop-encrypted transport and has no recipient durable ACK.
5. Tauri sidecar lifecycle, Android JNI linkage, Windows/Linux service supervision and AWEOS OS-provider integration remain incomplete.
6. The security audit and locked Cargo reproducibility gate remain red.

## Historical architecture consolidation

The original 2026-10-02 architecture baseline is retained below for context.

## Architecture consolidation

This pass keeps the original large AWEP2P architecture but makes its product
boundary explicit. The existing identity, security, protocol, discovery,
routing, storage, replication, repair, namespace, host, store, messenger and
platform modules remain the implementation layers.

A new small product facade, core/src/product.rs, now provides shared types for
resource identity, manifests, capacity, peers, transfers, placement policy and
product snapshots. This is intended to prevent the end-user product from
becoming a collection of disconnected subsystem APIs.

## What is implemented

- Rust workspace and AWE node executable.
- Identity and cryptographic primitives.
- Authenticated transport and replay defenses.
- Peer, discovery and routing primitives.
- Content-addressed storage and replication/repair models.
- Namespace, host/site, Store and Messenger foundations.
- Desktop and platform scaffolding.
- CI workflows.
- Unified product orchestration model with unit tests.

## What still needs end-to-end proof

The following remain release gates rather than claims of completion:

1. Two independently launched nodes connect and reconnect.
2. Discovery finds usable peers without manual configuration.
3. A resource uploads over the real authenticated data path.
4. A remote node durably verifies and stores the received bytes.
5. A resource downloads and reconstructs correctly after interruption.
6. Replica loss is detected and repaired with real bytes.
7. Namespace/site content resolves and retrieves remotely.
8. Store packages are verified and capability boundaries are enforced.
9. Messenger delivery works across independent nodes.
10. Desktop launch, onboarding and clean-machine installation work without a terminal.

## Validation rule

The project is not marked production-ready merely because the source tree has
all architectural modules. The release percentage must move to 100 only after
the acceptance evidence above is actually passing.
