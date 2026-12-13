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

The updated format workflow YAML parsed successfully with PyYAML 6.0.3. No Actions run was observed for these API-created commits, and a manual dispatch could not be confirmed. Therefore the current main tree after these commits is not yet validated by a fresh Workspace CI or Security Audit run.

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

No Rust source was changed in this run: the environment lacks a Rust toolchain and could not clone the repository, and no fresh main-HEAD CI run was confirmed. This deliberately avoids pushing uncompiled storage/network changes. The next implementation priority is storage ACK sender binding and truthful durable-replica accounting, followed by remote-only three-process recovery; peer latency wiring comes after that trust boundary is corrected.

