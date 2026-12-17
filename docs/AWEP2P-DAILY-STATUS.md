# AWEP2P Daily Engineering Status — updated 2026-12-17

## Latest main state — 2026-12-17

- Current source HEAD at audit: `fccd3575a9c19c2f4b9df334ebce21f2d9efc535`, default branch `main`.
- Four source-sync commits landed on main during this run: `774eab3`, `141bd61`, `fe7fc5e`, `fccd357`. They add E2E Messenger/group crypto, identity/account aggregation, NAT traversal, contribution/transfer logic, UI and tests. These were observed, not authored in this run.
- Storage source now includes a three-process source-loss recovery test; economy and ledger snapshots now use `core::storage::atomic_write`.
- Current Messenger E2E source lacks recipient ACK correlation; identity-sealed messages have no persistent replay guard; invalid prekey ciphertext can consume one-time prekeys before authentication; prekey/group secrets are serialized to local JSON without an at-rest encryption layer.
- The seven historical workflow files under `.github/workflows` were removed in the merge recorded by `fb3d061`. Current main has no workflow files and no current commit statuses. Historical runs on `a80b923` are not evidence for `fccd357`.
- No Rust tests/builds were run in this environment: `cargo` and `rustc` are absent and GitHub DNS resolution failed. No pass is claimed. Source-present tests are not counted as executed evidence.
- Platform lifecycle remains incomplete: Tauri drops the spawned node child handle; Android native lifecycle declarations have no matching Rust JNI exports in the current tree; Windows/Linux modules only generate service templates.

## Historical main state — 2026-12-16 (superseded by 2026-12-17 audit)

## Historical main state — 2026-12-16 (superseded by 2026-12-17 audit)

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

## Local branch update — 2026-12-16 (not pushed, not compiled)

- Branch `feat/storage-pending-bounds-20261216`, stacked on `cf4d478` (which fixed blocker 2 below: durable ACKs are now rejected for Download requests). Neither commit is compiled or tested locally: this container has no cargo/rustc. CI must verify; no test pass is claimed.
- Blocker 1 addressed in code: `PendingStorageTracker::record_transfer` one-use-correlates an inbound shard transfer to a waiting Download request (expected peer, file/shard/hash, deadline; Upload/Repair rejected). The dispatcher now delivers a correlated transfer to `PendingShards` for the waiting download/repair-source consumer instead of storing it as an inbound upload and ACKing it. Unmatched frames keep the previous inbound-upload behavior.
- Blocker 3 addressed in code: `PendingAcks` is bounded at 4096 and `PendingShards` at 256, first-response-wins, new frames dropped when full (waiting entries are never evicted). The consumer-side one-use tracker validation is unchanged.
- Root `33id.json` added per the 33ID project-manifest schema: 33ID identity compatibility is honestly `not-implemented`, score is `null` / grade `Not graded`, and capabilities distinguish implemented vs simulated (`core/src/simulator.rs` is simulation only, not a real network) vs planned vs missing.
- Still open: remote-only three-node reconstruction proof, `/api/storage/push` timestamp request ID, confirmed/unknown placement counts, Security Audit red (RUSTSEC-2026-0620, stale Cargo.lock), rustfmt/CI verification of `cf4d478` and this branch.

### Cycle 2 local branch — 2026-12-16 (not pushed, not compiled)

- Branch `feat/storage-push-csprng-id-20261216`, stacked on `57db13b`. Blocker 4 addressed in code: `/api/storage/push` now issues its request ID through `PendingStorageTracker::open` (OS CSPRNG via the existing `rand_core` dependency, bound to recipient peer/file/shard/payload hash, one-use, fail-closed with HTTP 503 when the tracker refuses) instead of the predictable, same-second-colliding `blake3(file_id:shard_index:now_unix())` derivation. The success response additively includes `request_id`; other fields and behavior are unchanged. Two unit tests added (identical pushes get distinct non-timestamp IDs; durable ACK correlates one-use). Not compiled or run locally — no cargo/rustc in this container; CI must verify. No test pass is claimed.
- Still open: remote-only three-node reconstruction proof, confirmed/unknown placement counts (blocker 5), Security Audit red, rustfmt/CI verification of the stacked local branches, and pushing (GitHub contents-write currently returns 403).

## Current storage blockers

1. The receive dispatcher never populates `PendingShards`. Incoming transfers are stored as inbound objects and ACKed rather than delivered to the waiting download/repair request. *(Addressed in code on the local branch above; uncompiled, runtime proof still open.)*
2. `PendingStorageTracker::record_ack` does not restrict ACKs to Upload/Repair operations. Repair-source requests currently use the Download operation. *(Fixed in `cf4d478`; uncompiled.)*
3. `PendingAcks` is unbounded and retains arbitrary ACK IDs before tracker validation; `PendingShards` also needs an explicit bound and one-use correlation. *(Addressed in code on the local branch above; uncompiled.)*
4. `/api/storage/push` still uses a timestamp-derived BLAKE3 request ID. *(Addressed in code on `feat/storage-push-csprng-id-20261216`; uncompiled.)*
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
3. `/api/storage/push` timestamp-derived request ID. *(Addressed in code on the cycle-2 local branch; uncompiled, CI proof still open.)*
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

## 2026-12-16 — audit hardening batch (local branch feat/audit-hardening-batch-20261216, uncompiled)

Deep audit (TODO/FIXME/placeholder grep: no markers in core/apps; timestamp-ID
grep found group/channel/message IDs) and fixes, each its own local commit.
cargo/rustc absent locally: NO compile/test pass is claimed; CI must verify.

- f228dac CSPRNG group/channel/message IDs (core/src/random_id.rs), fail-closed
  on entropy failure; old blake3(owner:title:now_unix) IDs were predictable and
  collided within one second. 3 tests added.
- a332112 Fail-closed user-controlled resource-sharing limits
  (core/src/resource_limits.rs): sharing disabled by default, per-dimension
  caps, report clamping. Not yet wired into task admission API. 5 tests added.
- 49478bc Full-jitter reconnect backoff in peer supervisor. 1 test added.
- b3c8584 Scheduler saturating ticks, bounded jobs (256) and name length.
  2 tests added.
- 7442e33 + e35dacb Admission eviction fix: PeerAdmission/IpAdmission evicted
  the most-throttled bucket, letting a flood reset it to full; now only idle
  buckets evict, otherwise newcomers fail closed. Refill-aware idle check.
  2 tests added, 1 existing test updated to fail-closed semantics.
- f2cba81 CRITICAL vault fix: LocalVault::open derived the decryption key
  from the stored PHC hash, so the vault file alone decrypted itself without
  the password. Now recomputes Argon2(password, salt); stored hash ignored;
  existing vault files remain readable. 1 regression test added.

Deferred audit findings: AweSecret integrity signature covers the secret key
string (file contains the secret by design; authenticate() does verify
key/public consistency); call/message signing digests include timestamps as
content binding, not as IDs; ~69 unwrap() in awe-node main.rs need triage
after CI gives a compile baseline; resource limits need API wiring;
three-node remote-only reconstruction still not demonstrated; simulator
remains simulation only, not a real decentralized network.

## Maximum-mode batch 2 (2026-12-16, local, uncompiled, push 403-blocked)
- e748d25 Owner resource limits wired: GET/POST /api/resources/limits
  (persisted, invalid rejected, corrupt file fails closed to disabled),
  POST /api/resources/admit task-admission decision. 2 tests added.
- f852f15 Unwrap triage: all 69 unwrap() in awe-node main.rs are in test
  code; the 3 non-test expect() panic paths removed — entropy failure in
  group/channel/message creation is now 503, replica/assembler invariants
  fail closed with errors. 1 test added.
- core/tests/multinode.rs: real three-node in-process integration test
  (real identities, TCP loopback listeners, authenticated transport,
  chain bootstrap A-B-C, payload + sender-identity assertions, stream
  isolation). Not the simulator; no WAN/NAT claim. Not yet executed:
  no local cargo; CI must run it. Three-node remote-only storage
  reconstruction remains not demonstrated.
