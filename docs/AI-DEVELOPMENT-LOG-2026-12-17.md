# AWENET Engineering Run 60 — 2026-12-17

## Main and concurrent changes

Audited `ARARAT33/AWENET` on the actual default branch `main`. The source head at audit was [`fccd3575a9c19c2f4b9df334ebce21f2d9efc535`](https://github.com/ARARAT33/AWENET/commit/fccd3575a9c19c2f4b9df334ebce21f2d9efc535).

Four commits landed on main during this run:
- [`774eab3`](https://github.com/ARARAT33/AWENET/commit/774eab3ea446f0ed8511799695f91837893cc6d2) — economy/Messenger/identity UI+backend and transfer delivery.
- [`141bd61`](https://github.com/ARARAT33/AWENET/commit/141bd61ce8d86ea93184e71ae1c09692612c9b20) — second UI-100 source-sync part.
- [`fe7fc5e`](https://github.com/ARARAT33/AWENET/commit/fe7fc5e1e1a785ed0753980a5d939d29beaabe6c) — third UI-100 source-sync part.
- [`fccd357`](https://github.com/ARARAT33/AWENET/commit/fccd3575a9c19c2f4b9df334ebce21f2d9efc535) — fourth UI-100 source-sync part.

These commits were already on main when inspected; they were not authored by this run. The comparison from `3c14f2d` to `fccd357` covers 65 files, including 8,867 additions to `apps/awe-node/src/main.rs`, new account aggregation, coin/contribution/receipt, NAT traversal and erasure modules, messenger E2E state, new integration tests and numerous UI contract tests.

## What materially advanced

**Distributed storage:** `apps/awe-node/tests/product_smoke.rs` now contains `three_node_remote_only_storage_recovery`. The test creates three independent node processes, uploads to two peers, checks remote shard objects, kills the source, removes its local shard objects, restarts it, reconnects and requests reconstruction from remote shards. This is an appropriate acceptance test shape. It is not a test result until executed on the current main SHA.

**Economy persistence:** `apps/awe-node/src/economy_api.rs` now uses `awep2p_core::storage::atomic_write` in both `save_economy` and `save_ledger`. The previous direct-`fs::write` finding is superseded. Restart and failure-injection behavior still need execution.

**Economy/transfer vertical slice:** contribution receipts, verifier co-signing, testnet wallet transfers and peer delivery have real two-process test source in `cosign_two_node.rs`, `transfer_delivery_two_node.rs` and `wallet_transfer_two_node.rs`. The changelog correctly says testnet only: no paid, spendable, redeemable or convertible balance is implemented.

**Messenger:** direct identity-sealed and prekey-sealed DM paths, prekey bundle handling and group sender-key E2E/epoch rotation are now wired into the Node and UI. The sender refuses a plaintext fallback when recipient key material is unavailable. This is a significant source-level improvement, but it is not yet a complete delivery/replay/security lifecycle.

**NAT:** hole-punch is attempted in the transport connection path with fallback. No WAN/NAT traversal result is present.

**Dependencies:** the root manifest/lockfile now use `ed25519-dalek 3`, `x25519-dalek 3` and `curve25519-dalek 5.1.0`, replacing the previous vulnerable 4.1.3 dependency line. This is a source-level migration only; compile and cargo-audit results are absent for current main.

## Security and correctness findings

1. **E2E recipient ACK regression.** Current `apps/awe-node/src/main.rs` has no `awe.messenger.ack.v1` handler. The E2E sender returns `sent` after `send_to_peer`; the receiver logs local `delivered` after successful decrypt. No authenticated recipient ACK is returned to the sender for `awe.messenger.e2e.v1` or `awe.messenger.e2e.prekey.v1`. The previous ACK implementation in `f9d68e4` is absent from the current source.
2. **Identity-sealed message replay.** `core/src/messenger.rs::open_message` authenticates ciphertext and sender signature but carries no persistent replay state. The Node receiver deduplicates only by outer message ID in its in-memory log; it does not verify that ID equals the hash of the ciphertext. Replaying valid ciphertext with a changed outer ID can be accepted again, including after restart.
3. **Prekey exhaustion.** `open_message_prekey` removes the referenced one-time prekey before AEAD and inner-signature verification. The dispatcher saves the mutated state even when opening fails. A sender that knows the published one-time prekey ID can burn it with invalid ciphertext. Validate first, then consume only after authenticated success.
4. **Prekey persistence is not fail-closed.** `MessengerE2e::save` uses atomic replacement but returns `()`; failures are logged only. The receive path cannot require durable consumption before acknowledging/recording delivery. A write failure can leave the old one-time key on disk for reuse after restart.
5. **E2E secrets at rest.** `messenger-e2e.json` serializes prekey secrets and group-chain state as JSON. This module uses atomic writes but shows no encryption-at-rest layer. File permissions alone are not equivalent to encrypted secret storage.
6. **Oversized Node runtime.** `apps/awe-node/src/main.rs` is 879,859 bytes and 18,583 lines. Further product routes should be extracted into focused modules rather than increasing this file.
7. **Platform lifecycle:** Tauri spawns the sidecar and drops the child handle; Android declares native lifecycle methods but no corresponding Rust JNI exports appear in the current tree; Windows/Linux modules generate service templates/commands rather than managing complete lifecycle.

## CI and actual execution

The current `.github/workflows` directory is absent. The seven workflow files present at `a80b923` were removed by the changes merged in [`fb3d061`](https://github.com/ARARAT33/AWENET/commit/fb3d061623046a8c2cd5ccb5aba6f6e90c3339b3), historically PR #165. The current `.github` tree contains issue templates only.

The latest historical Actions runs are for `a80b923` on 2026-12-16. Current commit `fccd357` has no commit statuses. Those historical results do not validate the four new source-sync commits.

This container has Node 22 but no `cargo` or `rustc`; `git ls-remote` failed because GitHub DNS could not be resolved. No Rust format, check, test, product smoke, Clippy, security audit or frontend test was executed here. No pass is claimed.

## Evidence classification

| Feature | Current evidence |
|---|---|
| Three-node source-loss storage recovery | Source-present test; not executed on current main |
| Testnet wallet/transfer/co-sign | Two-process test source; not executed on current main |
| Direct/prekey E2E Messenger | Source-present; recipient ACK/replay/persistence gaps remain |
| Group sender-key E2E | Source-present; independent-device test not established |
| Economy/ledger atomic persistence | Source-present; crash/failure-injection tests not executed |
| NAT hole-punch | Source-present attempt with fallback; no WAN test |
| Compile/unit/integration/multi-node pass on fccd357 | Not established |
| Independent-device test | Not established |
| Release verification | Not established |

## Next priorities

1. Restore a reviewed, least-privilege CI workflow set on main; pin third-party actions and run the complete validation matrix on the exact main SHA.
2. Fix prekey consumption ordering and persistence semantics; encrypt prekey/group secret state at rest.
3. Add persistent replay protection and strict ciphertext/message-ID binding for direct E2E messages.
4. Restore sender-bound recipient ACKs for E2E envelope kinds, registering correlation before transport send and acknowledging only after successful recipient decrypt plus durable acceptance.
5. Execute the three-node storage recovery, two-node Messenger and wallet/receipt tests, workspace Clippy and cargo-audit.
6. Validate Tauri sidecar, Android JNI and Windows/Linux service lifecycle on actual supported devices.
7. Modularize the oversized Node runtime.

No Rust source was changed in this run. The only writes below are this audit record, readiness/roadmap corrections and the 33ID manifest's audit metadata/capability evidence. No branch or PR was created or used; no force-push or ref deletion occurred.
