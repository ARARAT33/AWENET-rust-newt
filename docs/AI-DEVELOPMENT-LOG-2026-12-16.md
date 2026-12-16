# AWENET Run Log — 2026-12-16 (Run 58)

## 1. Main-only repository state

- Default branch: `main`.
- Main HEAD at audit start: `a80b92365d4dd62875f27a7f9bbbb42b738cd17c`.
- Repository tree: 271 entries, not truncated.
- Open pull requests: 18, all drafts at the time of inspection. Non-PR open issues: 0.
- Existing non-main branches were listed read-only. None was checked out, used, updated or deleted. No branch or PR was created.
- Repository permissions report push access. The branch-protection endpoint returned HTTP 403 (“Resource not accessible by integration”), so main protection could not be verified and was not changed.
- Largest files: `apps/awe-node/src/main.rs` 360,560 bytes (7,396 lines); `apps/awe-node/tests/product_smoke.rs` 156,316 bytes; `core/src/network_control.rs` 136,107 bytes; `apps/awe-node/src/economy_api.rs` 121,349 bytes; `core/src/network.rs` 96,905 bytes.

## 2. Existing implementation continued

Source commit [a80b923](https://github.com/ARARAT33/AWENET/commit/a80b92365d4dd62875f27a7f9bbbb42b738cd17c) partially wires `PendingStorageTracker` into `apps/awe-node/src/main.rs`:

- Upload, download-request, repair-source and repair-target request creation use tracker-issued OS-CSPRNG IDs instead of timestamp-derived IDs.
- Requests bind the expected peer, operation, file ID, shard index and expected object hash.
- `PendingAcks` now carries the transport-authenticated sender with each ACK.
- `StorageShardAck` adds a serde-default `durable: bool`; legacy ACKs decode as non-durable. The receiver uses `new_durable` only after `LocalNodeStore::put` succeeds.
- The dispatcher sweeps satisfied/expired tracker entries.

The object store's `put` uses a temporary file, file sync and atomic rename. Parent-directory sync is best-effort. A remote durable ACK is still the remote peer's assertion, not independent proof of long-term storage.

## 3. Critical source findings

### Remote retrieval still does not work end to end

`PendingShards` is used by `/api/storage/get` and repair-source wait loops, but the receive dispatcher has no `dispatcher_pending_shards` reference and no `pending_shards.insert` call. The dispatcher handles an incoming `StorageShardTransfer` by verifying its transport sender/hash, writing it as an inbound object and returning an ACK. It does not recognize a response to a pending download request.

Consequently, the remote shard may be present in the local object store, but the waiting API never receives it through the map it is polling and does not increment its reconstructed-shard count. Remote download and repair-source retrieval remain incomplete.

### Tracker and memory-boundary gaps

- `PendingStorageTracker::record_ack` does not check `PendingOperation`. A durable ACK can satisfy a request opened as `Download`, even though download should complete from a transfer response, not an ACK.
- The repair-source fetch path currently opens `PendingOperation::Download`; operation semantics should distinguish retrieval for user download from retrieval for repair, while allowing only the appropriate transfer response.
- `PendingAcks` is an unbounded `BTreeMap`. The dispatcher inserts decoded ACKs for arbitrary request IDs before checking the tracker. Bound the map and reject unknown/wrong-operation IDs before retaining payloads.
- `PendingShards` is also an unbounded map and currently has no receive-side insertion path. Any future response map must be bounded and one-use.
- `/api/storage/push` still creates a timestamp-derived BLAKE3 request ID; it is not covered by the tracker.

### Upload result and manifest are still misleading

- The upload job increments `sent_remote` when `send_to_peer` succeeds, even if the application ACK times out.
- The manifest persists `plan.placements`, not the distinct peers whose ACKs passed expected-peer, content, deadline, one-use and durable checks.
- `create_dir_all` and `fs::write` errors for the manifest are ignored; serialization falls back to an empty byte vector.
- The status calculation checks only whether failure entries contain an `error`. An ACK timeout is a `warning`, so the API can return `status: stored` with unknown remote durability.
- The desktop helper and its UI tests still label ACK responses “not peer-bound”. That wording is stale for the new upload/repair ACK path, but the UI correctly avoids claiming independently verified replicas. Update the UI after the backend exposes explicit confirmed/unknown placement counts.

### Other product boundary findings

- `apps/awe-node/src/economy_api.rs` uses direct `std::fs::write` for both economy snapshots and ONECOIN ledger persistence. Unlike `federation::save_json`, these writes are not atomic and need crash-safe persistence plus restart/corruption tests.
- AWEID/user registry and DC/DG/CG topology have substantial source foundations, but this run did not reclassify them as end-to-end complete; multi-node admission, membership, revocation and recovery still require independent evidence.
- Messenger still needs recipient-side E2E encryption and durable application ACKs; hop-encrypted transport is not user-to-user E2E.
- Tauri sidecar lifecycle, Android JNI linkage, Windows/Linux service supervision and AWEOS provider integration remain release gaps.

## 4. Exact CI evidence for a80b923

- [Workspace CI #49729091106](https://github.com/ARARAT33/AWENET/actions/runs/49729091106): failed at `cargo fmt --all -- --check` on Ubuntu and Windows. The reported formatting diff is a multiline `record_ack` call in `record_durable_ack` and one extra blank line at EOF. Build, workspace tests, product smoke and Clippy were skipped.
- [Rust Format Check #49729091127](https://github.com/ARARAT33/AWENET/actions/runs/49729091127): failed on the same diff.
- Architecture integrity checks passed.
- Frontend syntax and UI contract job passed, including its JavaScript syntax, UI contract tests and Tauri JSON validation steps.
- [Cross-Platform Product #49729091074](https://github.com/ARARAT33/AWENET/actions/runs/49729091074): all six package-build jobs passed — Linux x64, Linux ARM64, Windows x64, macOS Intel, macOS Apple Silicon, Android APK/AAB. Release publication was skipped. These are build/artifact results, not installation or independent-device operation.
- [Security Audit #49729091114](https://github.com/ARARAT33/AWENET/actions/runs/49729091114): failed on `curve25519-dalek 4.1.3` / RUSTSEC-2026-0620 and because `cargo test --locked --workspace` found the committed Cargo.lock stale. CI generated candidate artifact [16968080777](https://github.com/ARARAT33/AWENET/actions/runs/49729091114/artifacts/16968080777); it was not committed or treated as a fix.
- The root workspace pins `ed25519-dalek 2.x` and `x25519-dalek 2.x`, both resolving to affected `curve25519-dalek 4.1.3`. The advisory's patched line is 5.1.0+, so a compatible dependency/API migration is needed; a lockfile-only refresh is not enough.
- No local Rust command was run: this container has no `cargo` or `rustc`, and direct GitHub DNS resolution failed. No Rust test pass is claimed for a80b923.

## 5. Next acceptance slice

1. Apply the exact rustfmt correction and rerun Format Check.
2. Add operation-specific tracker methods: ACKs only for Upload/Repair; transfers only for Download/Repair retrieval.
3. Route matching transfer responses to a bounded one-use pending-response channel/map using authenticated sender, request ID, file ID, shard index, expected hash and size limit. Keep unsolicited inbound uploads separate.
4. Bound and validate pending ACK state before insertion; remove arbitrary/unknown ACK accumulation.
5. Replace the remaining deterministic `/api/storage/push` request ID.
6. Make upload status reflect only distinct peer-bound durable ACKs. Persist only confirmed placements through `save_manifest`; fail/mark partial on manifest errors.
7. Update desktop storage summary/tests to consume explicit confirmed/unknown placement counts.
8. Add wrong-peer, wrong-operation, replay, duplicate, late, malformed, oversized, lost-ACK and dispatcher response-correlation tests.
9. Extend the three-process test to stop the source node before reconstructing the original bytes from remote shards only.
10. In a separate security slice, review compatible patched versions of the Ed25519/X25519 dependencies and validate the new lockfile with locked Linux/Windows builds, tests and cargo-audit.
