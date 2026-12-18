# AWEP2P Product Readiness Gates

Check an item only when code and repeatable evidence demonstrate it.

## Node lifecycle
- [ ] Clean supported-machine install and first launch.
- [ ] Create/import identity without a central account.
- [ ] Start, inspect, and stop the node without a terminal.
- [ ] Restart preserves identity and durable state; corruption is recoverable.
- [ ] Disk, bandwidth, CPU, memory, and battery policies are enforced.

## Peer networking
- [ ] Independent processes authenticate over real sockets.
- [ ] Peer state is based on observed connections and validated identity.
- [ ] Per-peer RTT/jitter/loss is derived only from locally observed authenticated round-trip ACKs and timeouts; peer-reported values are ignored.
- [ ] API/UI distinguish discovered peers from active authenticated connections and label transport-ACK RTT separately from durable storage state.
- [ ] A transport-level `DataAck` is never treated as application processing or durable storage.
- [ ] Disconnects, timeouts, malformed frames, and reconnects are tested.
- [ ] Discovery survives loss of one discovery source.
- [ ] Multi-hop requests traverse connected peers with bounded hops, correlation, and replay protection.
- [ ] NAT traversal and relay are advertised only after real connectivity tests.

## Distributed Drive
- [ ] Private data is encrypted before leaving the owner device.
- [ ] Upload sends actual shards to remote authenticated peers.
- [ ] Shards are acknowledged only after integrity verification and durable write.
- [ ] A `StorageShardAck` is accepted only from the expected authenticated peer and is bound to a random one-use request ID, file ID, shard index and content hash.
- [x] The bounded tracker is integrated: CSPRNG IDs (including `/api/storage/push`), bounded pending maps, operation-specific ACK/transfer guards and one-use peer-bound transfer correlation. Verified by current-source Linux/Windows Workspace CI run [50294251761](https://github.com/ARARAT33/AWENET/actions/runs/50294251761).
- [x] Core stream-200 payload demultiplexer routes storage ACK/request/transfer frames separately from consensus; unit tests cover all three storage frame types, a consensus vote, and unknown/empty payloads. Verified by Linux and Windows Workspace CI on 706ff9d1ab7c92cc7e36aa1c710ef69d5d3da85e.
- [ ] Runtime dispatcher integration test proves those frames reach the correct handler with the consensus runtime both enabled and disabled; the helper unit tests alone do not prove the complete receive-loop behavior.
- [x] A remote `StorageShardTransfer` response matching a pending download/repair request is routed into a bounded one-use response tracker bound to authenticated sender, request ID, file ID, shard index, expected hash and size; unsolicited uploads remain a separate path. Verified by the three-process recovery test on current source SHA `124d6d5` in Workspace CI run [50294251761](https://github.com/ARARAT33/AWENET/actions/runs/50294251761).
- [x] Desktop upload results distinguish `sent_remote` from `confirmed_remote` / `unconfirmed_remote`, display peer-bound durable shard placements, and fail closed for legacy responses without confirmation fields. Verified by 125 Node UI contract tests on SHA `124d6d5` (Workspace CI run [50294251761](https://github.com/ARARAT33/AWENET/actions/runs/50294251761)).
- [x] Missing, late, wrong-peer, mismatched and replayed ACK/transfer responses are rejected or remain unconfirmed; they do not increase durable placement counts. Tracker tests cover wrong peer, late ACK, wrong operation, content mismatch and one-use replay; `storage_put_status` keeps unknown placements as `stored_unconfirmed`. Verified by current-source Workspace CI run [50294251761](https://github.com/ARARAT33/AWENET/actions/runs/50294251761).
- [ ] Placement manifests are atomically persisted; manifest-write errors fail the upload and no unverified placement is committed.
- [x] A three-process acceptance test kills the source after upload and reconstructs the original bytes using only verified remote shards. Passed on current source SHA `124d6d5` in Linux and Windows Workspace CI run [50294251761](https://github.com/ARARAT33/AWENET/actions/runs/50294251761). This is separate loopback processes, not multi-host WAN evidence.
- [x] Download fetches remote shards and reconstructs the original bytes in the three-process source-loss test on current source SHA `124d6d5` (run [50294251761](https://github.com/ARARAT33/AWENET/actions/runs/50294251761)).
- [ ] Interrupted transfers resume safely.
- [ ] Replica loss is detected from fresh health evidence.
- [ ] Repair moves/rebuilds actual bytes, verifies persistence, and commits metadata safely.
- [ ] Local, remote, missing, and unknown replicas are distinguished.

## Names, hosting, and apps
- [ ] Registry records pass signature, sequence/freshness, and ownership checks.
- [ ] Names resolve from verified records, not UI-only or hard-coded state.
- [ ] Sites are fetched from remote nodes using versioned manifests and content hashes.
- [ ] Store packages are verified before installation.
- [ ] App permissions are enforced at runtime.
- [ ] WASM is advertised only when a real runtime executes it under limits.

## Messenger
- [ ] Delivery state requires remote acknowledgement.
- [ ] User-to-user messages use `MessageEnvelope` encryption with recipient-bound session keys; node-to-node transport encryption alone is not end-to-end privacy.
- [ ] `Delivered` requires a recipient application ACK bound to sender, recipient, message ID and durable inbox persistence; transport ACK is only `Sent`.
- [ ] Offline delivery, retry, duplicate suppression, and recovery are tested.
- [ ] Attachments use verified transfer and bounded storage.
- [ ] Voice/video are advertised only when encrypted media transport works end to end.

## User experience and release
- [ ] Desktop launches without a terminal; UI and CLI report consistent core state.
- [ ] The Tauri sidecar process is retained, health-checked, and stopped/restarted with the desktop lifecycle; spawn failures are visible.
- [ ] Android JNI start/stop/status methods are linked to the actual Rust node runtime and exercised on a packaged device build.
- [ ] Windows/Linux service adapters implement real lifecycle control and local IPC; AWEOS binds actual OS providers and lifecycle.
- [ ] Desktop JavaScript has syntax, API-contract and interaction tests for the user-facing routes.
- [ ] Onboarding, accessibility, errors, and resource controls are usable.
- [ ] Logs/diagnostics exclude secrets and private content.
- [ ] Backup, identity recovery, upgrade, and rollback are tested.
- [ ] Windows/Linux builds are reproducible in CI; Android is validated on declared devices/toolchains.
- [ ] Artifacts include version, target, checksum, signing metadata, and release limitations.
- [ ] Clean-machine install and uninstall are tested.

## Automated evidence
- `cargo fmt --all -- --check` must pass in CI without a write-back formatter job.
- The committed `Cargo.lock` must be current: `cargo metadata --locked --format-version 1` must pass, and CI must not silently rewrite the lockfile.
- `cargo check --locked --workspace --all-targets`, `cargo test --locked --workspace --all-targets`, and `cargo clippy --locked --workspace --all-targets -- -D warnings` are required gates.
- The node product smoke test must start three independent node processes, verify HTTP health, authenticate peer connections, and prove remote-only storage recovery after source loss. The current `three_node_product_smoke` starts three processes, but its storage path downloads from node 1 before restarting node 1; it does not yet prove remote-only recovery.

## Status rule
A checked box requires a linked test, CI run, or reproducible operator procedure. A module existing or compiling is not enough. The current classification and work tracks are in [daily status](AWEP2P-DAILY-STATUS.md).

## Historical CI evidence — 2026-12-15 (in progress at that update)

- Workspace CI #49282357873 (https://github.com/ARARAT33/AWENET/actions/runs/49282357873), Rust source head 706ff9d1ab7c92cc7e36aa1c710ef69d5d3da85e: Ubuntu passed formatting, workspace build, 663 core tests, 20 Node tests, 4 product smoke tests, the separate 4-test product-smoke command, Clippy and architecture checks. Windows passed the same gates with 659 core tests, 20 Node tests and 4 product smoke tests. The frontend job passed JavaScript syntax and all 7 UI contract tests.
- Cross-Platform Product #49286594896 (https://github.com/ARARAT33/AWENET/actions/runs/49286594896), current main head 38fd3ae20ec228d76dfb317d7836a239fb77383e: Linux x64/arm64, Windows x64, macOS Intel/Apple Silicon, and Android APK/AAB build-and-artifact jobs passed. These are package builds, not installation or independent-device acceptance.
- Security Audit #49282357764 (https://github.com/ARARAT33/AWENET/actions/runs/49282357764) failed: curve25519-dalek 4.1.3 is reported under RUSTSEC-2026-0620; cargo test --locked --workspace also fails because the committed lockfile needs an update. The generated candidate is artifact 16748009770; it was not committed or treated as a verified dependency fix.
- The three-process three_node_product_smoke passed, but its storage upload/download happens on node 1 before node 1 is stopped and restarted. It does not prove remote-only recovery after source loss.

- Pending-storage tracker source commit f42b6ad was not Rust-validated because the initial CI stopped at rustfmt. Formatting correction commit 343f1eb passed Rust Format Check #49528432530. Workspace CI #49528432552 had Ubuntu format/build and architecture/frontend jobs passed, but Rust tests and Windows build were still in progress; Security Audit #49528433507 and Cross-Platform Product #49528432567 were also in progress. Do not count tracker unit tests as passed until the run completes.

## Latest CI evidence — 2026-12-16 (main head a80b923)

- Workspace CI [#49729091106](https://github.com/ARARAT33/AWENET/actions/runs/49729091106) failed at `cargo fmt --all -- --check` on both Ubuntu and Windows. The reported diff is limited to formatting `record_durable_ack` as a multiline call and removing one extra blank line at end of `apps/awe-node/src/main.rs`. Build, tests, product smoke and Clippy were skipped; no Rust test result exists for a80b923.
- Rust Format Check [#49729091127](https://github.com/ARARAT33/AWENET/actions/runs/49729091127) failed on the same diff.
- Architecture integrity and frontend syntax/UI contract jobs passed in Workspace CI. Cross-Platform Product [#49729091074](https://github.com/ARARAT33/AWENET/actions/runs/49729091074) passed six package-build jobs: Linux x64/ARM64, Windows x64, macOS Intel/Apple Silicon and Android APK/AAB. The release-publish job was skipped; builds are not installation or multi-node proof.
- Security Audit [#49729091114](https://github.com/ARARAT33/AWENET/actions/runs/49729091114) failed on `curve25519-dalek 4.1.3` / RUSTSEC-2026-0620 and because `cargo test --locked --workspace` found the committed lockfile stale. CI uploaded candidate artifact [16968080777](https://github.com/ARARAT33/AWENET/actions/runs/49729091114/artifacts/16968080777); it has not been reviewed or committed.
- Source inspection shows both workspace crypto dependencies `ed25519-dalek 2.x` and `x25519-dalek 2.x` resolve to `curve25519-dalek 4.1.3`. The advisory's patched line is 5.1.0+, so dependency/API compatibility must be reviewed rather than attempting a lockfile-only change.
- Remote-only three-node storage recovery remains unproven. The current three-process smoke performs upload/download through node 1 before restarting node 1.


## Current main audit delta — 2026-12-17

The following source is now present, but none of these checks is marked complete until it runs successfully on the exact current main commit:

- [ ] Execute `three_node_remote_only_storage_recovery` on current main; it now exists in source and covers source stop, local-shard removal, restart and remote-only reconstruction.
- [ ] Run the two-process wallet-transfer, transfer-delivery and verifier co-sign integration tests on current main.
- [ ] Run direct/prekey Messenger E2E tests on independent processes/devices and prove sender-side delivery ACK semantics. Current E2E routes return `sent` after transport send; the previous `awe.messenger.ack.v1` path is absent.
- [ ] Add persistent replay protection to identity-sealed messages and verify the outer message ID against the ciphertext hash.
- [ ] Prevent invalid prekey ciphertext from consuming one-time prekeys; require durable persistence of consumed-key state before acceptance/ACK.
- [ ] Encrypt persisted prekey and group-chain secrets at rest; make persistence failures observable to the caller.
- [ ] Restore current-main GitHub Actions workflows. The current `.github` tree has no `.github/workflows`; historical workflow runs for a80b923 do not validate fccd357.
- [ ] Verify Tauri sidecar stop/restart, Android JNI native methods, and Windows/Linux service lifecycle on clean supported machines.
- [ ] Run current-main frontend syntax and UI contract tests. Static source-string assertions are not browser interaction or independent-device evidence.
- [ ] Keep all ONECOIN/contribution balances labelled testnet and non-spendable; no real-money settlement is implemented or claimed.

Evidence classification for fccd357: storage recovery, E2E Messenger, group E2E, testnet transfer/co-sign and NAT traversal are source-present. Current-main compile, unit, integration, multi-node execution, independent-device and release verification are not established.
