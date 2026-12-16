# AWEP2P Daily Engineering Status — updated 2026-12-16

## Latest main state

- Main HEAD at source-audit start: `a80b92365d4dd62875f27a7f9bbbb42b738cd17c`; Run 58 documentation updates were committed as `40e4dbf` and `a4b879d`.
- Latest Rust source head: `a80b92365d4dd62875f27a7f9bbbb42b738cd17c`.
- Default branch remains `main`; no non-main branch was used, created, updated or deleted. No PR was created.
- Repository tree: 271 entries, not truncated. 18 open PRs were all drafts at inspection; no non-PR open issues were found.
- Branch-protection reads returned HTTP 403, so main protection could not be verified. No protection setting was changed.
- The latest source commit partially wires the bounded CSPRNG/peer-bound ACK tracker into upload/download-request/repair. It does not complete remote retrieval or durable placement metadata.

### CI evidence for source head a80b923

- Workspace CI [#49729091106](https://github.com/ARARAT33/AWENET/actions/runs/49729091106) and Rust Format Check [#49729091127](https://github.com/ARARAT33/AWENET/actions/runs/49729091127) failed at rustfmt on both Ubuntu and Windows. The reported diff is a multiline formatting change in `record_durable_ack` plus one extra blank line at EOF. Workspace build, tests, product smoke and Clippy were skipped.
- Architecture integrity and frontend syntax/UI contract jobs passed in Workspace CI.
- Cross-Platform Product [#49729091074](https://github.com/ARARAT33/AWENET/actions/runs/49729091074) passed six package-build jobs (Linux x64/ARM64, Windows x64, macOS Intel/Apple Silicon, Android APK/AAB). Release publication was skipped.
- Security Audit [#49729091114](https://github.com/ARARAT33/AWENET/actions/runs/49729091114) failed on `curve25519-dalek 4.1.3` / RUSTSEC-2026-0620 and a stale Cargo.lock detected by `cargo test --locked --workspace`. Candidate artifact [16968080777](https://github.com/ARARAT33/AWENET/actions/runs/49729091114/artifacts/16968080777) is not a verified fix.
- No local Rust build/test was run: the execution container has no cargo/rustc and direct GitHub DNS resolution failed. No Rust test pass is claimed for a80b923.

## Current storage blockers

1. The receive dispatcher never populates `PendingShards`. Incoming transfers are stored as inbound objects and ACKed rather than delivered to the waiting download/repair request.
2. `PendingStorageTracker::record_ack` does not restrict ACKs to Upload/Repair operations. Repair-source requests currently use the Download operation.
3. `PendingAcks` is unbounded and retains arbitrary ACK IDs before tracker validation; `PendingShards` also needs an explicit bound and one-use correlation.
4. `/api/storage/push` still uses a timestamp-derived BLAKE3 request ID.
5. Upload counts transport sends as `sent_remote`, persists planned placements, ignores manifest-write errors and can return `stored` when only ACK warnings exist.
6. The desktop storage helper/tests still say ACKs are “not peer-bound”; that wording is stale for upload/repair ACKs, but the backend still needs explicit confirmed/unknown placement counts.
7. Remote-only three-node reconstruction after source loss is not demonstrated.
8. Economy snapshots and ONECOIN ledger persistence in `economy_api.rs` still use direct `std::fs::write` and need atomic crash-safe persistence.

## Current evidence classification

| Capability | Source | Build/compile evidence | Test evidence | Multi-node / device / release |
|---|---|---|---|---|
| Stream-200 payload demux | Present | Earlier Linux/Windows workspace build passed | Demux unit tests passed on source head 706ff9d | Runtime storage proof still open |
| Pending-storage tracker core | Present | Latest Workspace CI stopped at rustfmt; cross-platform package builds passed | 12 unit tests exist; not run on a80b923 | Not proven |
| Upload/repair peer-bound ACK path | Partially integrated | Six cross-platform package builds passed; workspace validation skipped | No latest-head runtime ACK tests | Not proven |
| Remote storage retrieval | Incomplete | Not established as working | No response-correlation test | No remote-only recovery |
| Network Control / three-node bootstrap | Present | Previously compiled | Product control-plane smoke passed on earlier validated head | Control-plane only; not storage durability |
| Messenger E2E runtime | Core primitive only | Earlier compile evidence | Primitive tests only | API integration/device proof absent |
| Desktop/Android packages | Present | Six package-build jobs passed | Build checks only | Installation/device/release proof absent |

`Compiled`, `unit-tested`, `integration-tested`, `multi-node-tested`, `independent-device-tested` and `release-verified` remain separate evidence levels.

## Historical baseline — 2026-12-15

## Evidence classification (historical)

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

1. Remote download and repair-source responses are still not correlated: the dispatcher never inserts a matching `StorageShardTransfer` into `PendingShards`; it stores the frame as an inbound upload instead.
2. `PendingStorageTracker::record_ack` does not restrict ACKs to Upload/Repair operations. The pending-ACK map is unbounded and retains unknown ACK IDs before tracker validation.
3. `/api/storage/push` still uses a timestamp-derived request ID; upload/download/repair request paths use the CSPRNG tracker.
4. Upload manifests still record planned placements, not distinct peer-bound durable ACKs. The API counts transport sends as `sent_remote`, ignores manifest write errors, and can report `stored` when only ACK warnings exist.
5. The desktop storage helper and tests retain stale “not peer-bound” wording even though the upload/repair ACK path now captures and validates the authenticated sender. Backend confirmed/unknown placement counts are not yet exposed.
6. Security Audit remains red: `curve25519-dalek 4.1.3` is reported under RUSTSEC-2026-0620, and `cargo test --locked --workspace` cannot update the committed lockfile. The candidate lockfile artifact is not a verified fix.
7. Messenger user content is still plaintext inside hop-encrypted transport; recipient end-to-end encryption and durable application ACKs are not wired into the runtime.
8. Tauri sidecar lifecycle, Android JNI linkage, Windows/Linux service supervision and AWEOS provider integration remain incomplete.
9. Economy snapshots and ledger persistence in `economy_api.rs` still use direct `std::fs::write`; they need atomic, crash-safe persistence and restart/corruption tests.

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

## Run 58 update — 2026-12-16

- Main head at audit: [a80b923](https://github.com/ARARAT33/AWENET/commit/a80b92365d4dd62875f27a7f9bbbb42b738cd17c). The pending-storage tracker is now partially wired into upload/download-request/repair request creation and upload/repair ACK validation.
- Rust Format Check [#49729091127](https://github.com/ARARAT33/AWENET/actions/runs/49729091127) failed on a rustfmt line-wrap in `record_durable_ack` and an extra trailing blank line. Workspace CI [#49729091106](https://github.com/ARARAT33/AWENET/actions/runs/49729091106) failed at the formatting step on Ubuntu and Windows; workspace build, unit/integration tests, product smoke and Clippy were skipped.
- Architecture integrity and frontend syntax/UI contract jobs passed in #49729091106. Cross-Platform Product [#49729091074](https://github.com/ARARAT33/AWENET/actions/runs/49729091074) passed Linux x64/ARM64, Windows x64, macOS Intel/Apple Silicon and Android APK/AAB build jobs. Release publication was skipped.
- Security Audit [#49729091114](https://github.com/ARARAT33/AWENET/actions/runs/49729091114) failed on RUSTSEC-2026-0620 (`curve25519-dalek 4.1.3`) and a stale Cargo.lock detected by `cargo test --locked --workspace`. Candidate lockfile artifact: [16968080777](https://github.com/ARARAT33/AWENET/actions/runs/49729091114/artifacts/16968080777); not committed or treated as a fix.
- No Rust source change was made in this run: this execution environment has no cargo/rustc and cannot resolve GitHub DNS, while the current source head has not passed rustfmt. Do not infer Rust test success from the six package-build jobs.
