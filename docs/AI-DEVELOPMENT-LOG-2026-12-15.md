# AWENET Run Log — 2026-12-15 (Run 55): bounded pending-storage request tracker

## A. Full inspection
- main head at run start: a3cd4ac1 ("docs: record validated stream dispatch and storage blockers", 2026-12-14).
- Workspace CI #49282357873 green on Rust source head 706ff9d1 (663 core tests ubuntu / 659 windows, product smoke 4/4 both OS); Cross-Platform Product #49286594896 green on 38fd3ae.
- Security Audit still failing on the standing curve25519-dalek RUSTSEC-2026-0620 advisory and a stale Cargo.lock (cargo test --locked fails). Not resolved in this run.
- docs/AI-DEVELOPMENT-LOG.md (2026-12-14 entry) defines the next implementation slice: a bounded pending-storage request tracker with CSPRNG request IDs, expected-peer binding, one-use ACK consumption and deadline expiry.

## B-D. Implementation (core)
New module core/src/storage_pending.rs, registered in core/src/lib.rs as pub mod storage_pending:
- RequestId: 128-bit request ID from the OS CSPRNG (rand_core::OsRng.try_fill_bytes), fail-closed on entropy errors, hex serde round trip.
- PendingStorageRequest: request_id, expected_peer (transport-authenticated sender), operation (Upload/Download/Repair), file_id, shard_index, expected_hash, created_tick, deadline_tick, state.
- PendingStorageTracker: bounded BTreeMap (MAX_PENDING_REQUESTS = 4096). open fails closed when full and no expired entries can be reclaimed; request IDs are regenerated on the (practically impossible) collision with a bounded attempt loop.
- record_ack: one-use consumption. Rejects NotFound, AlreadyConsumed (duplicate/replay), WrongPeer (sender != expected peer), Expired (past deadline), Mismatch (file/shard/hash), NotDurable (no durable-write assertion). A rejected ACK leaves no evidence: the request stays Waiting.
- sweep(now_tick): removes satisfied/expired entries and marks waiting-past-deadline entries expired.
- No I/O, no invented peers, no mock network: this is the decision primitive the node dispatcher must route remote storage responses through.

## E-F. Validation
- 12 new unit tests in the module: CSPRNG distinctness, valid-ACK acceptance + one-use replay rejection + sweep, wrong-peer rejection, late-ACK expiry, content-mismatch (hash/shard/file), non-durable rejection, unknown request id, bound + fail-closed Full, expired-entry reclaim when full, empty-peer rejection, deadline boundary (ack at deadline still accepted), hex serde round trip.
- No Rust toolchain in this run container: no local cargo build/test run or pass claimed. Validation depends on Workspace CI (fmt, check, test, clippy -D warnings, product smoke) on the pushed head.

## G. Not done in this slice (honest limits)
- No wiring into apps/awe-node/src/main.rs yet: the dispatcher, /api/storage/get and repair paths do not call the tracker in this change. PendingShards still lacks dispatcher routing; ACK sender identity is still discarded in main.rs. Wiring is the next slice and requires editing the 352 KB main.rs, which could not be done safely in this run.
- Placement manifests still store planned placements; durable-peer evidence collection is the follow-up once the tracker is wired.
- curve25519-dalek RUSTSEC-2026-0620 and Cargo.lock refresh remain open.
- Messenger E2E wiring, Tauri sidecar lifecycle, Android JNI exports, Windows/Linux service adapters: unchanged.

## I. Main commit
- Single commit pushed directly to main with core/src/storage_pending.rs, core/src/lib.rs registration and this run log. CI pending at run end; no pass claimed.

## J. Next priorities
1. Wire PendingStorageTracker into the awe-node dispatcher: capture the authenticated sender on storage frames, route matching StorageShardTransfer responses into the tracker before treating unmatched transfers as inbound uploads, route ACKs through record_ack.
2. Replace second-resolution BLAKE3 request IDs with tracker-issued CSPRNG IDs in upload/download/repair.
3. Persist placement manifests containing only distinct durable-verified peers, atomically, fail-closed on write errors.
4. Three-process test: stop the source node, reconstruct solely from remote shards.
5. Resolve the curve25519-dalek advisory and refresh Cargo.lock.

## Follow-up Run 56 — formatting correction and tracker validation

- Main at start: `a3cd4ac156d444c81bdedc5d73991de8c9c64877`; a prior direct-main commit `f42b6ad080c691dfb10e296671837cd0b1f02020` had already added the bounded core pending-storage tracker.
- The tracker source has 12 unit tests and covers CSPRNG IDs, expected-peer ACK checks, one-use consumption, deadlines, content mismatch, non-durable evidence rejection and capacity bounds. The initial f42 CI failed at formatting before build/tests, so no test pass was claimed for that commit.
- Commit `343f1eb3d9b22ed6d27c616a799a2aed91a4057f` corrected exactly the two rustfmt line-wrap differences reported by CI. Rust Format Check #49528432530 passed.
- Workspace CI #49528432552: Ubuntu formatting and `cargo check --workspace --all-targets` passed; Ubuntu tests were still running; Windows formatting passed and Windows build was still running. Architecture and frontend syntax/UI jobs passed, including 7/7 UI tests. Cross-platform build #49528432567 and Security Audit #49528433507 were still running at the time of this log update.
- No local Rust commands were run because neither cargo nor rustc is installed in the execution container. Do not mark the 12 tracker tests as passed until the workspace CI reports completion.
- The tracker remains unintegrated into `apps/awe-node/src/main.rs`; no remote storage completion is claimed. The next implementation must add transfer-response correlation and operation guards before wiring it into upload/download/repair.
- Open PRs were inspected read-only; 18 remain drafts, including storage PRs #93 and #118. No branches or PRs were created or used. Main protection is disabled.
