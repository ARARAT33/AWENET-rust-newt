## 2026-12-18 - Run 62: storage evidence, API contexts and CI validation

Audited the actual default `main` branch. CI workflows are present again; the
current source head is `124d6d5ea2ef0a61eea7169b6e3b359f631347ff`.
This run made focused Node and desktop changes directly on `main`:

- Boxed both variants of `TransferNetPending` to keep the pending-network
  enum compact; replaced oversized argument lists with typed
  `WalletTransferImportContext`, `AutonomousRepairContext` and economy
  `ApiContext` values. Added explicit aliases for placement jobs and gossip
  payloads, used `Result::inspect` for persistence side effects, and removed
  redundant bindings. No broad lint suppression was retained.
- Updated the desktop storage-upload summary to distinguish transport sends
  from peer-bound durable remote shard placements using
  `confirmed_remote` / `unconfirmed_remote`. Legacy responses without those
  fields fail closed rather than being presented as confirmed replicas.
- Added/updated storage UI contract tests. The current-main frontend job
  passed 125 Node tests.
- Revalidated the three-node remote-only storage test source: it launches
  three separate `awe-node` child processes on loopback, confirms 24 remote
  durable shard placements, kills the source, removes its shard objects,
  restarts it, fetches remote shards, and verifies the reconstructed bytes.
  It passed on earlier main SHA `e7d6b599` in Workspace CI run
  [50291225963](https://github.com/ARARAT33/AWENET/actions/runs/50291225963).
  The same test is being rerun on current SHA `124d6d5`.
- Current source SHA `124d6d5`: Rust format passed; Linux and Windows
  workspace build, unit/integration tests, product smoke and Clippy all
  passed in Workspace CI run [50294251761](https://github.com/ARARAT33/AWENET/actions/runs/50294251761).
  Linux reported 839 unit/integration tests and Windows 834; each platform
  ran 9 product-smoke tests, including `three_node_remote_only_storage_recovery`.
  Frontend syntax/UI contracts passed 125 Node tests and architecture
  integrity passed. The separate security workflow's `cargo audit` step
  passed; its locked test step was still running. Cross-platform package
  builds were in progress: Linux ARM64 and Linux x64 had passed; Android,
  macOS Intel, macOS Apple Silicon and Windows x64 remained.
- The intermediate formatting attempt `29be321` was rejected by CI because
  a test-call prefix was duplicated; it was corrected in
  `124d6d5`. No history was rewritten.

The repository still has 18 open draft PRs and no open non-PR issues; they
were inspected read-only and not used. The default branch is `main`. No
branch was created/checked out, no PR was created, and no force-push occurred.

Important remaining gaps: the Founder-only `/api/network/control` endpoint
exists, and core tests cover DataGroup/CentreGroup actions, but the desktop UI
does not call that endpoint; there is no complete user-facing DC/DG/CG
management flow. Tauri still discards the spawned sidecar child handle;
Android declares native lifecycle methods without matching Rust JNI exports;
WAN NAT traversal is unverified. Messenger still needs recipient application
ACKs, persistent replay protection, safe one-time-prekey consumption and
encrypted-at-rest secret state. `apps/awe-node/src/main.rs` remains an
oversized runtime file.

Next priority: finish the current-main Rust validation; then implement a
session-authorized, signed DC/DG/CG management vertical slice across API and
desktop UI, without weakening Founder Authority. Full run record:
`docs/AI-DEVELOPMENT-LOG-2026-12-18.md`.

# AWENET AI Development Log

## 2026-12-18 - Run 61: main audit after CI restoration (docs only)

Audited main head 768bb9e. The four CI workflows (core,
cross-platform, format, security-audit) restored on 2026-12-17 are on
main, and the automated rustfmt commit 475af11 by github-actions[bot]
proves the format workflow executed. Cargo.lock resolves
curve25519-dalek 5.1.0, ed25519-dalek 3.0.0, x25519-dalek 3.0.0: the
vulnerable 4.x line is gone at lock level. This run changed
documentation only (the execution container has no cargo/rustc, so no
Rust source was touched): corrected the stale CHANGELOG claim that no
CI workflow files exist, added docs/AI-DEVELOPMENT-LOG-2026-12-18.md,
and prepended this entry. Full record, findings and priorities:
docs/AI-DEVELOPMENT-LOG-2026-12-18.md.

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


### 2026-12-14 follow-up: stream-200 dispatch validated; storage correlation gaps remain

This audit began from remote main at 38fd3ae20ec228d76dfb317d7836a239fb77383e. The default branch is still main. All 152 branch refs were enumerated read-only; no non-main branch was checked out, changed, or pushed. There are 18 open pull requests and no open issues; PR #164 remains a draft and was not used. No branch or PR was created. The branch-protection read endpoint returned HTTP 403 (“Resource not accessible by integration”), so protection state could not be verified in this run and was not changed.

The execution container has Node 22 and Git, but no cargo or rustc; DNS access to raw GitHub was unavailable. No local Rust build or test is claimed. Rust evidence below comes from the exact GitHub Actions runs.

#### Main commits now present

- 91ec2f0 (https://github.com/ARARAT33/AWENET/commit/91ec2f096d2834a02ed01d8f29a8991157db1b6e): added Stream200Frame and demux_stream_200 in core/src/data_plane.rs, and changed the Node receive loop to dispatch shared stream 200 by payload rather than stream number alone.
- d5c78ad (https://github.com/ARARAT33/AWENET/commit/d5c78ade3d358a50871d7c7942ae5c2810aaa27c): removed malformed source fragments introduced during the first dispatch edit after CI exposed them.
- fdf3384 (https://github.com/ARARAT33/AWENET/commit/fdf3384536ca90f657c1572eb37ff5820290c362): applied rustfmt to the corrected dispatcher source.
- 706ff9d (https://github.com/ARARAT33/AWENET/commit/706ff9d1ab7c92cc7e36aa1c710ef69d5d3da85e): corrected the optional consensus-runtime borrow after the next compile failure.
- 38fd3ae (https://github.com/ARARAT33/AWENET/commit/38fd3ae20ec228d76dfb317d7836a239fb77383e): changed cross-platform workflow permissions from contents: write to contents: read for build jobs and added bounded retries only for Maven HTTP 429 responses. Release publication retains its separate write permission.

The wire stream ID remains 200 for compatibility. The demultiplexer routes StorageShardAck, StorageShardRequest, and StorageShardTransfer separately from externally tagged consensus messages. Tests cover each storage message, a consensus vote, and unknown/empty payloads.

#### Validation evidence

- Workspace CI #49282357873 (https://github.com/ARARAT33/AWENET/actions/runs/49282357873), Rust source head 706ff9d1ab7c92cc7e36aa1c710ef69d5d3da85e, completed successfully on Ubuntu 24.04 and Windows. Ubuntu: 663 core tests, 20 Node tests, 4 product-smoke tests; Windows: 659 core tests, 20 Node tests, 4 product-smoke tests. Both passed cargo fmt --all -- --check, cargo check --workspace --all-targets, cargo test --workspace --all-targets, cargo test -p awe-node --test product_smoke -- --nocapture, and cargo clippy --workspace --all-targets -- -D warnings. Architecture checks passed. Frontend syntax checks passed and all 7 UI contract tests passed.
- Cross-Platform Product #49286594896 (https://github.com/ARARAT33/AWENET/actions/runs/49286594896), current main head 38fd3ae20ec228d76dfb317d7836a239fb77383e, completed successfully: Linux x64, Linux arm64, Windows x64, macOS Intel, macOS Apple Silicon, and Android APK/AAB build-and-artifact jobs all passed. This proves package builds and artifact uploads, not installation, node startup, or independent-device operation.
- Security Audit #49282357764 (https://github.com/ARARAT33/AWENET/actions/runs/49282357764) failed. cargo audit reports curve25519-dalek 4.1.3 under RUSTSEC-2026-0620. The subsequent cargo test --locked --workspace also failed because the committed Cargo.lock needs updating. CI uploaded candidate artifact 16748009770; it was not committed because it still requires dependency review and a reproducible locked validation. The audit also warns about yanked locked versions including pin-project-lite, serde_core, serde_derive, and serde.
- The three-process three_node_product_smoke passed on both operating systems. Source inspection confirms its storage upload and download are both performed through node 1 before node 1 is stopped and restarted; it does not demonstrate remote-only reconstruction after source loss.

#### New storage audit findings — current source, not assumptions

1. Remote download responses are not delivered to the pending-shard map. PendingShards is declared and the /api/storage/get and repair code wait on it, but the receive dispatcher has no dispatcher_pending_shards capture and no pending_shards.insert call. Incoming StorageShardTransfer frames are always handled as new inbound uploads: the receiver writes the object and sends an ACK, but does not satisfy the outstanding download/repair request. This leaves the remote retrieval response path incomplete even after the stream-200 dispatch fix.
2. ACK sender identity is discarded. PendingAcks is only BTreeMap<[u8; 16], StorageShardAck>. The dispatcher has the authenticated sender but inserts only ack.request_id -> ack. Upload/repair consumers match request ID, file ID, shard index and object hash, but do not verify that the ACK came from the selected placement peer.
3. Request IDs are predictable and second-resolution. Upload, download and repair derive 128-bit IDs from a BLAKE3 hash of operation/file/shard/target plus now_unix(). This is not a CSPRNG-generated one-use nonce and concurrent retries in the same second can collide. The unwrap_or([0; 16]) fallback should not be used as a request-ID strategy.
4. Upload placement is not durable evidence. A successful send_to_peer increments sent_remote even when the application ACK times out. The manifest stores plan.placements (planned peers), not a set of distinct peers whose ACKs were authenticated and verified. ACK timeouts are warnings, and the API status calculation ignores warnings when deciding whether to return stored.
5. Placement-manifest persistence is not fail-closed. The upload path ignores create_dir_all and fs::write errors and serializes with unwrap_or_default(); repair also writes manifests with fs::write and ignores failure. The content-addressed object store uses its own atomic write helper, but that does not make placement metadata atomic or durable.

The desktop helper from commit 7cd0711c correctly labels ACK responses as “not peer-bound” and says verified remote replicas are not established. Its 7 UI tests pass. The backend response contract still needs correction; UI wording is not a substitute for authenticated durable acknowledgements.

#### Whole-product regression check

The large runtime remains concentrated in apps/awe-node/src/main.rs (352,858 bytes); apps/awe-node/tests/product_smoke.rs is 156,316 bytes; core/src/network_control.rs is 136,107 bytes; and apps/awe-node/src/economy_api.rs is 121,349 bytes. The runtime modularization work remains open.

The current Messenger route still sends a plaintext text field inside node-to-node transport encryption; the core MessageEnvelope primitive is not wired into that API/dispatcher path and recipient durable ACK is absent. Tauri still discards the spawned sidecar handle and ignores spawn failure. Android declares JNI start/stop/status methods but the repository has no matching Rust JNI exports. Windows/Linux service files still generate service templates rather than managing a supervised process lifecycle; AWEOS remains a Node wrapper.

#### Next implementation slice

The next Rust change should introduce a bounded pending-storage request tracker shared by upload/download/repair. Each entry must hold a CSPRNG request ID, expected authenticated peer, operation, file ID, shard index, expected hash, deadline, and one-use state. The dispatcher must route a matching remote transfer response into that tracker before treating an unmatched transfer as an inbound upload. ACK handling must retain the transport-authenticated sender and reject wrong-peer, duplicate, late, replayed, and mismatched ACKs. Placement metadata must contain only distinct verified durable peers and be atomically committed; any persistence error must fail/mark the operation partial. Add wrong-peer/replay/duplicate/lost-ACK tests and a three-process test that stops the source before reconstructing solely from remote shards.

No Rust source was changed in this documentation follow-up because this container still has no Rust toolchain. The existing stream-dispatch source fix is validated by CI; the storage ACK, pending-response, manifest-durability, Messenger E2E and native lifecycle gaps remain open.

## 2026-12-15 follow-up — pending-storage tracker source and CI repair

The main-only audit continued from the actual main head. Commit [f42b6ad](https://github.com/ARARAT33/AWENET/commit/f42b6ad080c691dfb10e296671837cd0b1f02020) added `core/src/storage_pending.rs` and registered it in `core/src/lib.rs`. The source defines 128-bit OS-CSPRNG request IDs, a 4,096-entry bounded tracker, expected-peer/operation/file/shard/hash/deadline fields, one-use ACK consumption, and 12 unit tests. It is a core decision primitive, not an operational storage fix: `apps/awe-node/src/main.rs` does not import or use it; there is no transfer-response correlation method; `record_ack` does not yet restrict accepted operation types; and the existing upload/download/repair paths still generate deterministic timestamp-derived IDs.

The first CI attempt on f42b6ad failed at rustfmt before Rust build/tests ran. The format log identified two long `open(...)` calls in the new test module. Commit [343f1eb](https://github.com/ARARAT33/AWENET/commit/343f1eb3d9b22ed6d27c616a799a2aed91a4057f) applied only those rustfmt line-wrap corrections. Rust Format Check [#49528432530](https://github.com/ARARAT33/AWENET/actions/runs/49528432530) passed. At this documentation update, Workspace CI [#49528432552](https://github.com/ARARAT33/AWENET/actions/runs/49528432552) had passed Ubuntu formatting/build, architecture checks and frontend syntax/UI contracts; Ubuntu unit/integration tests were still running and Windows build was still running. Security Audit [#49528433507](https://github.com/ARARAT33/AWENET/actions/runs/49528433507) and Cross-Platform Product [#49528432567](https://github.com/ARARAT33/AWENET/actions/runs/49528432567) were still in progress. No final test or security pass is claimed here.

Source review also confirmed that `core/src/storage.rs` already exposes `save_manifest` for atomic manifest persistence and `core/src/network.rs` exposes `send_to_peer_confirmed`; the storage API/repair path does not yet use these helpers. The transport-level confirmed send is not a durable application ACK. The current `StorageShardAck` wire struct has no explicit durable flag; the new tracker's `StorageAckEvidence.durable` is an internal caller assertion and must only be set after the receiving Node has verified and atomically persisted the object. A peer ACK is still a peer attestation, not independent proof of long-term durability; read-back and restart recovery tests remain required.

Read-only review of open PRs found 18 open drafts and no open issues. PR #93 contains a sender-bound ACK/atomic-manifest approach; PR #118 contains atomic content-addressed object-write/corruption-repair work. Their diffs were inspected read-only only; no PR branch was checked out, used, merged or pushed. The main branch is currently unprotected according to the branch endpoint; required status checks are not enforced.

The next source slice is to add operation-specific transfer-response correlation to the core tracker, restrict ACK operations to upload/repair, wire one shared tracker through Node API and dispatcher, retain the authenticated sender, replace every timestamp-derived request ID in upload/download/repair/push, use atomic manifest persistence, and add runtime dispatcher + wrong-peer/replay/late-response tests. A three-process test must stop the source before remote-only reconstruction. The current container has no `cargo` or `rustc`; CI is the only available Rust execution environment in this run.


### 2026-12-16 follow-up: partial tracker wiring audited; CI blocked at rustfmt

The latest main commit at run start was [a80b923](https://github.com/ARARAT33/AWENET/commit/a80b92365d4dd62875f27a7f9bbbb42b738cd17c). It partially integrates the pending-storage tracker into the Node: upload/download-request/repair request creation now uses CSPRNG IDs bound to expected peer and content, and the dispatcher preserves the authenticated ACK sender. The wire ACK has a serde-default `durable` flag, and the receiver sends a durable ACK only after `LocalNodeStore::put` succeeds.

The full source audit found that this is not yet a working remote retrieval path. The receive dispatcher never populates `PendingShards`; every incoming `StorageShardTransfer` is treated as a new inbound upload, persisted locally and ACKed. The /api/storage/get and repair-source code wait on the pending-shard map, so a remote response does not satisfy the waiting operation. The tracker also lacks an operation guard for `record_ack`, the pending-ACK map is unbounded and accepts unknown IDs before validation, and `/api/storage/push` still uses a timestamp-derived BLAKE3 request ID.

Upload remains misleading at the API boundary: `sent_remote` counts successful transport sends even when the durable ACK times out; the manifest stores planned placements; directory/manifest write errors are ignored; and the status calculation can return `stored` when the only failure entries are warnings. The desktop helper and UI tests still say ACKs are “not peer-bound”, which is stale for the new upload/repair ACK path. The UI still correctly avoids claiming independently verified replicas. `LocalNodeStore::put` uses atomic object writes, but directory fsync is best-effort and a durable ACK remains a peer attestation until read-back/restart/source-loss tests exist.

CI for a80b923:
- Workspace CI [#49729091106](https://github.com/ARARAT33/AWENET/actions/runs/49729091106) failed at rustfmt on both Ubuntu and Windows. The exact diff is a multiline formatting change in `record_durable_ack` and one extra blank line at EOF. Build, unit/integration tests, product smoke and Clippy were skipped.
- Rust Format Check [#49729091127](https://github.com/ARARAT33/AWENET/actions/runs/49729091127) failed on the same diff.
- Architecture checks and frontend syntax/UI contract jobs passed.
- Cross-Platform Product [#49729091074](https://github.com/ARARAT33/AWENET/actions/runs/49729091074) passed all six Linux/Windows/macOS/Android package-build jobs; release publication was skipped.
- Security Audit [#49729091114](https://github.com/ARARAT33/AWENET/actions/runs/49729091114) failed on `curve25519-dalek 4.1.3` / RUSTSEC-2026-0620 and a stale Cargo.lock detected by `cargo test --locked --workspace`. Candidate lockfile artifact [16968080777](https://github.com/ARARAT33/AWENET/actions/runs/49729091114/artifacts/16968080777) is not a verified fix. Workspace `ed25519-dalek 2.x` and `x25519-dalek 2.x` both resolve to the affected curve crate; a patched dependency line requires compatibility review.

Additional whole-product audit: `apps/awe-node/src/economy_api.rs` still persists both economy snapshots and the ONECOIN ledger with direct `std::fs::write`, unlike the atomic persistence helper used by federation configuration. This is a separate crash-durability gap. Large runtime files remain `main.rs` (7,396 lines / 360,560 bytes), product smoke tests (156,316 bytes), `network_control.rs` (136,107 bytes), and `economy_api.rs` (121,349 bytes).

No Rust source change was made in this run. The execution container has Git and Node 22 but no cargo/rustc, and GitHub DNS resolution is unavailable. The current Rust source head has not passed formatting, so unverified code was not pushed. Main-only rules were respected; no branch or PR was created or used. Branch-protection reads returned HTTP 403, so protection state remains unverified.


## 2026-12-16 — Run 58

Main-only source audit of commit [a80b923](https://github.com/ARARAT33/AWENET/commit/a80b92365d4dd62875f27a7f9bbbb42b738cd17c). The pending-storage tracker is now partially wired into upload/download-request/repair and peer-bound upload/repair ACK validation, but remote transfer responses still never populate `PendingShards`; ACK operation guards, bounded pending maps, push-route CSPRNG IDs, verified-placement manifests and truthful upload status remain open. Workspace CI and Format Check failed at rustfmt, so Rust tests/build/product-smoke/Clippy were skipped. Six cross-platform package builds and the architecture/frontend jobs passed. Security Audit remains failed on RUSTSEC-2026-0620 and stale Cargo.lock. Additional finding: economy/ledger snapshots still use direct `fs::write`. Full evidence and next acceptance criteria: [AI-DEVELOPMENT-LOG-2026-12-16.md](AI-DEVELOPMENT-LOG-2026-12-16.md).


## 2026-12-17 — Run 60: audit of the four-part UI-100 main sync

The current source head at audit time was [fccd357](https://github.com/ARARAT33/AWENET/commit/fccd3575a9c19c2f4b9df334ebce21f2d9efc535). Four commits had landed directly on main during this run: [774eab3](https://github.com/ARARAT33/AWENET/commit/774eab3ea446f0ed8511799695f91837893cc6d2), [141bd61](https://github.com/ARARAT33/AWENET/commit/141bd61ce8d86ea93184e71ae1c09692612c9b20), [fe7fc5e](https://github.com/ARARAT33/AWENET/commit/fe7fc5e1e1a785ed0753980a5d939d29beaabe6c), and [fccd357](https://github.com/ARARAT33/AWENET/commit/fccd3575a9c19c2f4b9df334ebce21f2d9efc535). They added substantial identity, messenger, NAT, account aggregation, contribution, wallet-transfer, UI and test source. These commits were observed, not authored in this run.

Important source findings:
- The earlier storage gaps have materially advanced: the three-process `three_node_remote_only_storage_recovery` test now exists in `apps/awe-node/tests/product_smoke.rs`. It uploads to two peers, kills the source, removes local shard objects, restarts the source and attempts remote-only reconstruction. This is test source, not a passed test.
- `economy_api.rs` now routes `save_economy` and `save_ledger` through `core::storage::atomic_write`; the previous direct-write finding is superseded. Crash/failure-injection and restart behavior remain unverified.
- Direct and prekey one-to-one E2E message paths and group sender-key E2E are now present in the Node runtime. The sender returns `sent` after transport send; the receiver records local `delivered` after successful decryption. The prior `awe.messenger.ack.v1` path is absent from current `main.rs`, so no recipient ACK reaches the sender for the E2E message kinds.
- Identity-sealed direct messages have no persistent replay guard in `open_message`; the receive path deduplicates only by the outer message ID in the in-memory log and does not recompute that ID from the ciphertext. Replaying valid ciphertext under a different outer ID can be accepted again.
- `open_message_prekey` removes a one-time prekey before AEAD/signature verification. The receive path saves the mutated state even when opening fails. A peer that knows a published prekey ID can therefore burn one-time prekeys with invalid ciphertext. In addition, `MessengerE2e::save` returns no result and only logs atomic-write failures, so the receive path cannot enforce durable consumption before treating a message as delivered. Prekey and group-chain secrets are serialized into local JSON; this module does not encrypt them at rest.
- The root Cargo manifest and lockfile now use the Dalek 3 / Curve25519 5.1 dependency line, which addresses the previous source-level advisory version issue, but the current dependency migration has not been compiled or audited.
- The four-part sync makes `apps/awe-node/src/main.rs` approximately 880 KB / 18,583 lines. Route extraction is now a maintainability and review priority; do not continue adding unrelated product routes to this file.
- The Tauri desktop shell spawns the node sidecar and discards its child handle. Android declares native lifecycle methods but no corresponding Rust JNI exports are present in the current tree. Windows/Linux service modules generate templates/commands rather than managing the full service lifecycle.

CI and execution:
- Current `.github/workflows` is absent. The seven workflow files present at `a80b923` were removed by the changes merged in [fb3d061](https://github.com/ARARAT33/AWENET/commit/fb3d061623046a8c2cd5ccb5aba6f6e90c3339b3) (historical PR #165). The current tree contains only issue templates under `.github`.
- The latest historical Actions runs are still for `a80b923` on 2026-12-16; `fccd357` has no commit statuses. No current-main formatting, build, test, product-smoke, Clippy, security-audit, frontend or platform result exists.
- This execution container has Node 22 but no `cargo` or `rustc`; `git ls-remote` also failed because GitHub DNS could not be resolved. No Rust or UI test was run here. No test pass is claimed.

Readiness classification for the current main:
- Source-present: three-process storage recovery test; two-process testnet transfer/co-sign tests; direct/prekey E2E and group sender-key E2E; atomic economy/ledger persistence; NAT hole-punch attempt with fallback.
- Compiled / unit-tested / integration-tested / multi-node-tested on current main: not established by available evidence.
- Independent-device-tested: not established.
- Release-verified: not established. Testnet accounting remains explicitly non-paid and non-spendable; no 33ID conformance score is claimed.

Next priorities: restore a reviewed, least-privilege CI workflow set on main; fix prekey consumption ordering and make key-state persistence failures observable/fail-closed; encrypt E2E key state at rest; add persistent replay protection and strict message-ID/ciphertext binding; restore recipient ACKs for E2E message kinds (register before send, ACK only after recipient decrypt and durable acceptance); then execute the three-node storage recovery, two-node Messenger and wallet/receipt tests, Clippy, security audit and cross-platform lifecycle checks. Keep all testnet balances clearly labelled and do not claim real-money settlement.
