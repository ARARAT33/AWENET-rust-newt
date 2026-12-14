# AWENET AI Development Log

## 2026-12-13 - Run 51: measured peer latency tracking (core)

Audit: main head 65083923 (Ararat 2026-12-10 merges of #133, #135, #161,
#162, #163). Note for the record: the commits reported by the two previous
runs (12cff6cf, 0b3f343b7) do not exist on GitHub, and the repo has no
boot/ directory, so those claims were not landed work; this run treats the
actual repository state as truth.

Change: new core/src/latency.rs - a bounded, deterministic, integer-only
measured-latency layer for the network stack:

- LatencyTable (max 4096 peers, least-recently-updated eviction) and
  PeerLatency per peer: EWMA round-trip estimate (alpha = 1/8),
  RFC 3550-style jitter (mean deviation), and loss estimate in basis
  points computed only from locally observed acks and timeouts.
- route_latency_ms() feeds the existing routing::PeerRoute::latency_ms
  field, saturated to u32::MAX; evict_stale() removes peers idle for
  more than STALE_TICKS.
- No self-reported peer data is trusted; every value derives from
  samples the node itself observed. 13 unit tests incl. serde roundtrip.

Registered in core/src/lib.rs. No production caller wired yet (honest
limit): awe-node transport should call record_ack/record_timeout at its
request/response boundary in a follow-up run.

CI: pushed directly to main; not validated locally (no Rust toolchain in
the sandbox), no CI pass claimed at run end.

## 2026-12-13 - Run 52: main-only CI hardening and storage evidence audit

### Repository baseline and operating constraints

- Worked only on the actual `main` branch. No branch was created, checked out, pushed, or used; no PR was created or merged.
- Starting main HEAD: `4584af83995e684f7a9c31d27094904b14b9c6aa`.
- Repository tree: 266 entries; 152 branches (none protected); 18 open PRs (all Draft); 0 open issues. The default branch is `main`.
- The current main head immediately before this log update was `e583f1c2baa0cefe43c1657c43ba02eeec40e072`.
- The local execution container has Node 22.16.0 and PyYAML 6.0.3, but no `rustc` or `cargo`. A depth-1 clone of GitHub failed because the container could not resolve `github.com`. No local Rust build/test result is claimed.

### Main-only CI changes

These commits were made directly to `main`, after re-reading the branch head and target file SHA before each write:

- `8eef1ba043fd5338bf239a6e5a4e986c4e55e1bb` — added `workflow_dispatch` to `.github/workflows/core.yml`.
- `184db3bf9a2de0af3f75eb07d8321589bddf0ddd` — changed `.github/workflows/format.yml` to a read-only `cargo fmt --all -- --check` job; removed the automatic formatting commit/push and reduced contents permission to read-only.
- `fb45d8d6f18bd1de3e5675fc93685aca0ef16462` — added `workflow_dispatch` to `.github/workflows/security-audit.yml` and made the workspace test step run with `if: always()`, so a failed advisory audit no longer skips tests.

The updated format workflow YAML parsed successfully with PyYAML 6.0.3. Follow-up CI evidence is now available:
- [AWEp2P Workspace CI #49104853940](https://github.com/ARARAT33/AWENET/actions/runs/49104853940) completed successfully on `main` at `8eef1ba043fd5338bf239a6e5a4e986c4e55e1bb`. Ubuntu passed formatting, workspace build, 661 core tests, 20 Node tests, 4 product-smoke tests and Clippy. Windows passed formatting, workspace build, 657 core tests, 20 Node tests, 4 product-smoke tests and Clippy. Architecture checks passed on both.
- The Rust source tree at current main is unchanged from that tested commit; the commits after it changed workflows, documentation and desktop JavaScript only.
- [Rust Format Check #49105317028](https://github.com/ARARAT33/AWENET/actions/runs/49105317028) passed on `184db3bf`.
- The later frontend job on `b619d0e6` passed all desktop JavaScript `node --check` checks, both UI contract tests and Tauri/package JSON parsing. The overall Workspace CI Rust jobs are still running.
- [Security Audit #49105751140](https://github.com/ARARAT33/AWENET/actions/runs/49105751140) failed with the Curve25519 advisory and nine allowed warnings. Its new `if: always()` behavior did run the tests after the audit failure, but `cargo test --locked --workspace` failed because Cargo reports that `Cargo.lock` needs updating. Do not remove `--locked`; generate and inspect a lockfile candidate, then commit the reviewed result.
- The current [Security Audit #49106455291](https://github.com/ARARAT33/AWENET/actions/runs/49106455291) is still installing `cargo-audit`; the latest cross-platform run is queued. No final result is claimed for either.

### CI evidence recovered from the actual main history

The source change under validation was `52d11b8d12a5afd6f4e93a0f288dcfff422665a4` (measured peer latency tracking):

- [Workspace CI #49071532250](https://github.com/ARARAT33/AWENET/actions/runs/49071532250) failed at `cargo fmt --all -- --check`. The build, workspace tests, product smoke and Clippy steps were skipped. The log showed formatting differences in `core/src/latency.rs` and module ordering in `core/src/lib.rs`.
- [Rust Format Check #49071532263](https://github.com/ARARAT33/AWENET/actions/runs/49071532263) passed and created `4584af83995e684f7a9c31d27094904b14b9c6aa` using `GITHUB_TOKEN`. That bot push did not trigger a second Workspace CI run, so the formatted tree has no fresh full test result.
- [Cross-Platform Product #49071532239](https://github.com/ARARAT33/AWENET/actions/runs/49071532239) passed builds for Windows x64, Linux x64/arm64, macOS Intel/Apple Silicon, and Android APK/AAB. This is compile/package-build evidence, not installation or independent-device runtime evidence.
- [Security Audit #49071532241](https://github.com/ARARAT33/AWENET/actions/runs/49071532241) failed with one vulnerability: `curve25519-dalek 4.1.3`, `RUSTSEC-2026-0620` (AVX-512 scalar multiplication arithmetic bug; advisory says upgrade to >=5.1.0). Nine allowed warnings remain: `instant 0.1.13`, `lru 0.7.8`, `rustix 1.1.5`, `tokio 1.53.2`, `clipboard-win 5.4.1`, `pin-project-lite 0.2.17`, `serde 1.0.229`, `serde_core 1.0.229`, and `serde_derive 1.0.229`. The old audit workflow skipped tests after the audit failure; the new `if: always()` change is not yet executed.

### Core/network telemetry audit

- `core/src/latency.rs` is source-present and contains 13 latency unit tests (EWMA RTT, jitter, timeout loss, bounded history/table, staleness and serde). The cross-platform node builds compiled this code on the listed targets.
- A repository-wide code search found no production `LatencyTable` caller outside the module and this log. `Node` has no latency-table field; `/api/status` returns known peers and an aggregate active-connection count but no per-peer measured RTT/jitter/loss. Desktop `peerRows()` labels every known peer as `Discovered`, without distinguishing active authenticated connections.
- In `core/src/network.rs`, the receiver sends `Control::DataAck` only after placing the payload into its bounded in-memory inbox. This is transport receipt, not application processing or durable storage. The new architecture contract explicitly preserves this distinction.
- The next telemetry slice is to wire only authenticated round-trip ACK samples and locally observed timeouts into `Node`, expose per-peer values through `/api/status`, and render known/active/transport-ACK states in the bilingual Network UI. Unconfirmed one-way `send_to_peer` writes must not count as ACK samples.

### Critical storage replication findings (not changed without Rust validation)

Source inspection found a correctness/security issue in the current storage upload path:

- `apps/awe-node/src/main.rs:76` defines `PendingAcks` as a map from request ID to `StorageShardAck` only.
- Around `main.rs:6231`, the dispatcher receives the transport-authenticated `sender` from the inbox but inserts a parsed `StorageShardAck` keyed only by `request_id`; it does not bind the ACK to the expected peer.
- Around `main.rs:4008`, upload request IDs are deterministic BLAKE3 values over file ID, shard index, target and `now_unix()`, rather than random one-use nonces. Concurrent same-content uploads in the same second can collide; a malicious admitted peer may also be able to predict/forge an ACK if it learns the transfer fields.
- Around `main.rs:4032-4081`, the sender waits for an application ACK and verifies file ID, shard index and stored object ID. However, when the ACK is missing it still returns count `1` with a warning, and the collector increments `sent_remote` by that count.
- Around `main.rs:4118`, the final status checks only whether entries contain an `error`; a warning-only missing-ACK entry is ignored, so the endpoint can return `status: stored` without a confirmed durable remote ACK.
- Around `main.rs:4114`, the placement manifest is written with plain `fs::write`; directory creation/write errors are ignored. The manifest includes planned placements and a remote count that can include unacknowledged transfers.
- The receiver does call `LocalNodeStore.put` before sending its application ACK (around `main.rs:6278`). `LocalNodeStore.put` uses the core atomic-write helper with file `sync_all` and rename, so the receiver-side write path is stronger than the sender-side accounting. The sender still must bind the ACK to the actual authenticated target and only count a replica after that matching ACK.
- `apps/awe-node/tests/product_smoke.rs:329` starts three independent processes. Its storage section uploads and downloads from node 1 around lines 2640-2667, then kills/restarts node 1 around line 2674; it does not prove reconstruction from remote-only shards after source loss. The same smoke test does exercise other multi-node paths (including Messenger delivery and account/session changes), but it is not remote-storage durability proof.

Required fix before claiming replicated storage: random 128-bit request IDs; pending requests record expected peer/file/index/hash; ACK acceptance binds the inbox-authenticated sender to that expected peer; late/replayed/duplicate ACKs are rejected; missing ACK remains pending/unknown; only confirmed distinct peers count as replicas; placement manifests use atomic persistence and fail the API on write error. Add a three-process test that stops the source after upload and reconstructs from remote peers only, plus wrong-peer, duplicate-ID, replayed-ACK and lost-ACK tests.

### Desktop/platform audit

- `apps/awe-app/src-tauri/src/lib.rs:14` spawns the bundled node with `Command::new(...).spawn()` but discards the child handle; there is no process health handshake or stop/cleanup path in this file. The desktop sidecar lifecycle is therefore not proven.
- `apps/awe-app/src-tauri/tauri.conf.json` sets `csp: null`; a restrictive Content Security Policy needs explicit review.
- `platforms/android/AweNodeService.kt:19-20` declares external `nativeStartNode`/`nativeStopNode` methods. Repository code search found no JNI implementation for these symbols. The cross-platform workflow runs Tauri Android initialization/build but does not demonstrate that this service and native bridge are packaged and operational on a device.
- `platforms/windows/service.rs` generates an `sc create` command but has no Windows service control handler; `platforms/linux/daemon.rs` generates a systemd unit string but does not implement service lifecycle/IPC; `platforms/aweos/integration.rs` constructs `Node::new` but has no start/stop/provider lifecycle.
- `apps/awe-app/package.json` has only the Tauri CLI script; no JavaScript syntax, API-contract or interaction test script is present. The desktop `i18n.js` refresh selector looks for active anchor elements, while `index.html` uses active nav buttons, so locale changes do not currently re-render the selected button-based screen.

### Documentation updates

- `docs/PRODUCT-READINESS-GATES.md` now requires locally measured peer telemetry, sender-bound durable storage ACKs, atomic placement manifests, remote-only recovery, actual platform lifecycle tests, and UI contract tests. It also clarifies that the existing three-process smoke does not prove remote-only storage recovery.
- `docs/AWENET-ARCHITECTURE.md` now distinguishes transport inbox ACKs from durable storage ACKs and defines replica/telemetry evidence semantics.
- `docs/ROADMAP.md` now marks the data plane as in progress until durable remote ACK, remote-only recovery and repair acceptance are demonstrated.

No Rust source was changed in this run. The local environment lacks a Rust toolchain and could not clone the repository; Rust validation was obtained from the GitHub runners. The storage ACK and manifest correctness findings remain unpatched because changing that Rust path without a local reproducible build and the required remote-ACK tests would be unsafe. The next implementation priority is storage ACK sender binding and truthful durable-replica accounting, followed by remote-only three-process recovery; peer latency wiring comes after that trust boundary is corrected.

### Follow-up: desktop localization and Browser syntax regression

- `723638133827f529eb5419f4f064e903263e9ad0` fixed `apps/awe-desktop/ui/i18n.js`: the old refresh selector searched only for active anchors, while `index.html` uses `.sidebar .nav` buttons. Locale switching now re-clicks the active button and re-renders the selected screen.
- The same commit added `apps/awe-desktop/ui/tests/i18n.test.js`, `test:ui` in `apps/awe-app/package.json`, and a Workspace CI frontend job that runs `node --check` on every desktop JS file, the UI tests, and JSON parsing for the Tauri configs.
- The first frontend run exposed a pre-existing syntax error in `apps/awe-desktop/ui/app.js`: the `awe://fid-...` branch dereferenced `awe[1]` without guarding the regex match, leaving the surrounding braces unbalanced. `a5d89e60666185a0ff8fb0ae134beedbc054bfbf` added the missing `if (awe) {` guard.
- The first regression test itself had an over-escaped whitespace regex. `b619d0e6d15c47d13bb4eaf6d0716c1d52711d27` corrected the test. The frontend job on this commit passed: all JS syntax checks, 2/2 UI contract tests, and Tauri JSON validation.
- The first UI contract test verifies Armenian/English locale switching updates the document language, persists the locale, refreshes the active button-based screen, and uses the backend catalog endpoint. The second guards the AWE file-ID route before reading the regex capture.

### New lockfile reproducibility blocker

The Security Audit workflow now runs tests even after an advisory failure, as intended. The completed run `49105751140` proves the test command executes, but it fails before compilation because `cargo test --locked --workspace` reports: `cannot update the lock file ... because --locked was passed`. The ordinary Workspace CI commands currently omit `--locked`, so they can resolve a newer lockfile in the runner and pass while the committed lockfile remains stale. Next: capture the lockfile diff produced by a normal workspace resolution as a CI artifact, inspect the exact dependency changes, commit the reviewed `Cargo.lock`, then make the main build/test checks use `--locked`.

### Follow-up 2: current main and reproducibility diagnostics

- Main-only follow-up commits: `723638133827f529eb5419f4f064e903263e9ad0` (locale refresh, UI test, frontend CI, source/workflow path filters), `a5d89e60666185a0ff8fb0ae134beedbc054bfbf` (guard AWE file-ID route), `b619d0e6d15c47d13bb4eaf6d0716c1d52711d27` (correct UI regression test), `d5940ab571a5590649fdeb23d9db809598ffa754` (lockfile-candidate artifact on locked-test failure), and `ea3f0edbc0f5185f109bf6246d3397fe1a53fba4` (locked Cargo readiness gate).
- The first frontend run on `a5d89e60` correctly failed because the test's whitespace regex was over-escaped. That test was corrected in `b619d0e6`; the frontend job on that commit passed all desktop JS `node --check` checks, both UI contract tests, and Tauri/package JSON parsing.
- The security workflow now captures `Cargo.lock`, the pre-generation lockfile, a unified diff, and generator log as a short-retention artifact if `cargo test --locked` fails. This is diagnostic only; it does not write the candidate into the repository. The readiness checklist now requires `cargo metadata --locked`, locked workspace check/test and locked Clippy.
- [Current Workspace CI #49106455290](https://github.com/ARARAT33/AWENET/actions/runs/49106455290) is still running its Ubuntu and Windows Rust test steps; its frontend and architecture jobs have passed. The prior full Rust run #49104853940 passed both OSes as recorded above.
- [Current Security Audit #49106687865](https://github.com/ARARAT33/AWENET/actions/runs/49106687865) is still at the `Install cargo-audit` step; no audit or lockfile artifact result is available yet.
- [Current Cross-Platform Product #49106455312](https://github.com/ARARAT33/AWENET/actions/runs/49106455312) is queued behind the earlier run. The earlier run has cancelled desktop/Android jobs and still has Linux arm64 in progress; no current-main package result is claimed.

The new frontend test job is a meaningful UI gate, not proof of complete UI behavior: only locale re-render and AWE file-ID route guarding are currently covered. Browser rendering, auth/error states, offline behavior, accessibility, and API-to-view flows still need broader tests.



## 2026-12-13 - Run 53: truthful storage-upload status and main audit

### Repository baseline and operating constraints

- Re-inspected the actual default branch and full repository tree. Default branch is `main`; starting HEAD for this run was `3fd8f601443ab875dc1ea196193cdfa7a2209a5f`. The tree has 268 entries, 152 branches, 18 open pull requests (all Draft), and no open non-PR issues. No branch was created, checked out, pushed, deleted, or used; no PR was created.
- Main is not protected (the branch object reports `protected: false`); the ruleset list is empty. The GitHub App connection cannot read the branch-protection endpoint (403), so no protection change was attempted.
- The local container has Node 22.16.0 but no `cargo` or `rustc`; a depth-1 clone failed because the container could not resolve `github.com`. No local Rust build or test is claimed.
- The existing `docs/AI-DEVELOPMENT-LOG.md` was read before this entry was appended.

### Whole-product audit highlights

- The workspace is a two-member Rust workspace: `core` and `apps/awe-node`. The main runtime is still concentrated in `apps/awe-node/src/main.rs` (about 352 KB / 7,267 lines) and `apps/awe-node/src/economy_api.rs` (about 121 KB / 3,325 lines). These are the highest-priority future modularization targets, but no broad refactor was attempted without Rust validation.
- The desktop product is served from `apps/awe-desktop/ui`; the Tauri shell is in `apps/awe-app/src-tauri`; platform adapters exist for Windows, Linux, Android and AWEOS. The readiness checklist correctly keeps real service lifecycle, Android JNI and clean-machine install as open gates.
- The current product readiness document explicitly says the three-process smoke does not yet prove remote-only storage reconstruction after source loss. The current network/data-plane message types exist, but they are not themselves proof of remote durable placement.
- `core/src/host.rs` verifies manifest signatures, content hashes, owner continuity and rollback sequence. The current Site Manifest hardening work in the prior history is present on main; no duplicate implementation was added.

### Coherent vertical slice: storage upload result truthfulness

Source audit reconfirmed a critical backend trust-boundary gap in `apps/awe-node/src/main.rs`:

- `PendingAcks` is still a map from request ID to `StorageShardAck` only; it does not retain the expected peer identity.
- The stream-200 dispatcher receives the transport-authenticated `sender`, but the ACK branch inserts the ACK by request ID without comparing that sender to the peer selected for the transfer.
- Upload request IDs are deterministic BLAKE3 values derived from file ID, shard index, target and second-resolution time rather than random one-use nonces.
- A missing application ACK is recorded as a warning while the remote job still returns count 1; the aggregate can therefore return `status: stored` and increment `sent_remote` without a matching durable application ACK.
- The placement manifest is written with plain `fs::write`; directory creation and manifest-write errors are ignored.
- The receiver does persist the shard with `LocalNodeStore.put` before sending its application ACK, but the sender-side accounting and peer binding are not yet trustworthy.

This run made a focused desktop-side correction rather than an unvalidated Rust backend edit:

- `apps/awe-desktop/ui/app.js` now interprets the response's ACK warning/error entries and never labels unbound ACK responses as verified replicas. It explicitly says remote ACK responses are not peer-bound and that verified remote replicas are not established until the backend enforces that binding.
- The upload result is restored into the newly rendered storage screen after refresh; previously the code wrote to the old DOM node and immediately re-rendered the screen, losing the user's result.
- `apps/awe-desktop/ui/tests/storage-upload-status.test.js` adds five contract tests for missing ACKs, ACK responses without peer binding, local-only success, partial failures, and result persistence after re-render.
- `docs/PRODUCT-READINESS-GATES.md` now states that `sent_remote`, transport receipt and unbound ACK responses must never be displayed as verified replicas.

### Validation and current CI evidence

- The modified `app.js` parses in the available V8 runtime; the extracted status helper was exercised against missing-ACK, unbound-ACK, local-only and partial-failure cases. The repository test is also covered by the existing `npm run test:ui` wildcard.
- Latest Workspace CI run at this audit point: [#49106455290](https://github.com/ARARAT33/AWENET/actions/runs/49106455290), head `b619d0e6d15c47d13bb4eaf6d0716c1d52711d27`. Ubuntu formatting, workspace build, all tests, product smoke and Clippy passed; frontend syntax/UI contracts and architecture checks passed. Windows formatting, build and workspace tests passed; the Windows product smoke was still running at the time of this entry.
- [Security Audit #49106687865](https://github.com/ARARAT33/AWENET/actions/runs/49106687865) failed with one vulnerability (`curve25519-dalek 4.1.3`, `RUSTSEC-2026-0620`) and nine allowed warnings. Its `cargo test --locked --workspace` step failed before compilation because the committed lockfile is stale.
- The audit uploaded lockfile candidate artifact [16673176622](https://github.com/ARARAT33/AWENET/actions/runs/49106687865/artifacts/16673176622). I downloaded and inspected it: the candidate resolves 350 packages versus 358 in the committed lockfile (83 package versions added, 91 removed). It keeps `curve25519-dalek 4.1.3` and `serde_json 1.0.157`. The candidate is not committed because the exact candidate has not yet been re-run with `--locked` on both platforms; broad lockfile replacement without that evidence would be unsafe.
- The most recent completed full Rust validation remains [#49104853940](https://github.com/ARARAT33/AWENET/actions/runs/49104853940) on commit `8eef1ba`: Ubuntu 661 core tests, 20 node tests, 4 smoke tests; Windows 657 core tests, 20 node tests, 4 smoke tests; Clippy and builds passed. Later UI-only changes have their own frontend CI, but the latest Windows smoke result above was still in progress at audit time.

### Remaining blocker and next step

- The backend storage ACK fix remains release-blocking: use CSPRNG 128-bit one-use IDs; register expected peer/file/index/hash before send; accept ACK only from the expected transport-authenticated peer; consume once; reject late/duplicate/wrong-peer ACKs; count only distinct peer-bound durable ACKs; atomically persist placement metadata and fail the upload when manifest persistence fails.
- Add wrong-peer, replay, duplicate-ID and lost-ACK tests, then a three-independent-process test that stops the source before reconstructing using only remote verified shards.
- Do not change Rust source until a Rust toolchain or a reproducible CI-driven validation path is available. No Rust result is inferred from the UI checks.


### Follow-up: main commit and critical stream-200 dispatch collision

Main-only commit for this run: `7cd0711c7e1feed545249df26b4a8e0c81157507` (`fix(ui): report storage ACK evidence truthfully`). It changes `apps/awe-desktop/ui/app.js`, adds `apps/awe-desktop/ui/tests/storage-upload-status.test.js`, and updates the readiness gate and this log. The commit was created directly on `main` with an expected-head check; no branch or PR was created.

- The frontend job in [Workspace CI #49108020046](https://github.com/ARARAT33/AWENET/actions/runs/49108020046) passed: all desktop JS syntax checks, all 7 UI tests, and Tauri/package JSON validation. Architecture integrity passed. Ubuntu and Windows formatting and workspace builds passed; Rust tests were still running at the time of this follow-up.
- [Security Audit #49108020079](https://github.com/ARARAT33/AWENET/actions/runs/49108020079) failed with the same one Curve25519 vulnerability and nine allowed warnings. Its `cargo test --locked --workspace` again failed before compilation because `Cargo.lock` needs updating. It uploaded a second candidate artifact (ID `16673532470`); no lockfile replacement was made.
- [Cross-Platform Product #49108020077](https://github.com/ARARAT33/AWENET/actions/runs/49108020077) was still building Android and desktop targets; no package result is claimed.

A deeper dispatcher audit found a more immediate data-plane blocker than the previously recorded ACK-sender gap:

- `core/src/data_plane.rs` declares `STORAGE_STREAM = 200`.
- `core/src/onecoin_consensus_runtime.rs` also declares `ONECOIN_CONSENSUS_STREAM = 200`.
- `apps/awe-node/src/main.rs` handles `if stream == ONECOIN_CONSENSUS_STREAM` before the storage handler. That branch unconditionally executes `continue`, including when the consensus runtime is absent (`None => Ok(Vec::new())`) or consensus decoding fails.
- The storage handler later checks `if stream != STORAGE_STREAM` and processes `StorageShardAck`, `StorageShardRequest` and `StorageShardTransfer`. Because both constants are 200, those frames are consumed by the earlier consensus branch and never reach storage.
- Consequently, local storage remains usable, but the current remote storage upload, retrieval and repair paths on stream 200 are not operational. The upload endpoint's warning-only accounting can mask this; the new UI now avoids calling those transfers verified replicas, but it does not repair the backend dispatch.
- Other declared streams are 201 (ONECOIN transfer), 202 (verifier), 203 (marketplace), 204 (Network Control), and 205 (User Registry); Messenger uses 100. The 200 collision is confirmed by repository-wide GitHub code search.

Next Rust fix, when a reproducible Rust validation environment is available: payload-aware demultiplexing on stream 200. Consume the frame as consensus only when `OnecoinConsensusMessage::decode` succeeds; otherwise allow the storage ACK/request/transfer decoders to run. Add tests for each storage message and consensus message, and keep the existing wire ID for compatibility rather than renumbering without a migration plan. Then implement the previously specified random request IDs, expected-peer binding, one-use ACK consumption, truthful durable counts, and atomic placement-manifest persistence.

No Rust source was changed in this run because the local environment still lacks `cargo`/`rustc`. The source audit and frontend fix are real; remote storage replication is not claimed as working.


### Follow-up: Messenger and native-platform integration audit

The same main-only audit also checked the remaining user-facing verticals rather than assuming that source modules are wired into product flows:

- `apps/awe-node/src/main.rs` `/api/messenger/send` constructs a JSON `awe.messenger.v1` envelope with a plaintext `text` field and sends it on stream 100. The receiver parses that plaintext field and records a local `delivered` item. Repository code search found no runtime use of `MessageEnvelope::encrypt`; the encryption primitive exists in `core/src/messenger.rs` but is not connected to the API/dispatcher path. Node-to-node AEAD protects the transport hop, not the user-to-user content from relay nodes.
- The sender reports `sent` after transport send; there is no recipient application ACK path that updates the sender's durable delivery state. The receiver's local `delivered` log entry is not a remote acknowledgement.
- The desktop call UI uses a public STUN server only. ICE candidate send failures are swallowed with `.catch(()=>{})`; there is no TURN/relay fallback or independent-device media acceptance evidence.
- `apps/awe-app/src-tauri/src/lib.rs` starts `awe-node` with `Command::new(...).spawn()`, discards the child handle, and ignores spawn errors. There is no coordinated health monitor, stop/restart, or shutdown path in this file.
- `platforms/android/AweNodeService.kt` declares `nativeStartNode`, `nativeStopNode`, and `nativeGetNodeStatus`, but repository code search found no `JNIEnv` or matching Rust JNI exports. A successful Android package build would therefore not prove that the service can start the Rust node.
- `platforms/windows/service.rs` generates an `sc create` command; `platforms/linux/daemon.rs` generates a systemd unit. Neither file implements service installation, process supervision or local IPC. `platforms/aweos/integration.rs` currently constructs a `Node` wrapper but does not bind actual OS lifecycle/providers.

The readiness gate and roadmap now state these gaps explicitly. These layers were not changed in source because this container has no Rust toolchain; no native-device or call readiness is claimed.

### 2026-12-14 run: stream-200 dispatch collision repaired on main

Scope of this run: the release-blocking data-plane defect recorded in the previous follow-up, the shared stream 200 between `core/src/data_plane.rs` (`STORAGE_STREAM = 200`) and `core/src/onecoin_consensus_runtime.rs` (`ONECOIN_CONSENSUS_STREAM = 200`).

- `core/src/data_plane.rs` now declares `Stream200Frame` (Consensus/StorageAck/StorageRequest/StorageTransfer) and `demux_stream_200(&[u8]) -> Option<Stream200Frame>`: consensus decoding is attempted first (consensus messages are externally tagged, storage frames are versioned structs, so a storage frame cannot decode as consensus), then the three storage decoders; unknown payloads return `None`. The wire stream ID is unchanged for backward compatibility.
- `apps/awe-node/src/main.rs` stream-200 dispatcher branch now uses `demux_stream_200` and consumes a frame as consensus only when the payload actually decodes as a consensus message AND the consensus runtime is present; otherwise the frame falls through to the storage handler, whose ACK/request/transfer decoders run. Previously the consensus branch unconditionally executed `continue`, so `StorageShardAck`, `StorageShardRequest` and `StorageShardTransfer` frames never reached storage and the remote upload/retrieval/repair paths on stream 200 were dead.
- `OnecoinConsensusMessage` was removed from the main.rs import list (now referenced only via the demux helper) to keep clippy clean.
- Tests added in `core/src/data_plane.rs`: storage ack/request/transfer demux routing, consensus vote routing (structurally constructed `SignedBlockVote`), consensus-never-consumed-as-storage, and unknown/empty payload rejection.
- Honest limits: this run's container has no `cargo`/`rustc`, so no local Rust build or test was executed; the change is pushed directly to `main` with CI pending, and no CI pass is claimed. This fix repairs dispatch only; the previously recorded ACK-trust gaps (deterministic request IDs, no expected-peer binding, one-use consumption, atomic placement-manifest persistence) and the Messenger E2E/native-platform gaps remain open.
