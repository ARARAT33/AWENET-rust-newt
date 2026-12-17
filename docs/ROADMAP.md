# AWENET product roadmap

This roadmap reflects the release acceptance model in
[PRODUCT-ARCHITECTURE.md](PRODUCT-ARCHITECTURE.md) and the readiness gates in
[PRODUCT-READINESS-GATES.md](PRODUCT-READINESS-GATES.md). A phase is done only
when it is proven end-to-end on independent nodes, not when the code exists.

| Phase | Scope | Status |
| --- | --- | --- |
| 1. Sovereign core | Identity vault, authenticated encrypted transport, hostile-traffic defense | Source-present; historical CI validated only older commits. Current main has no active GitHub Actions workflows, so ongoing CI maintenance is not established. |
| 2. Data plane | Content-addressed storage, replication, repair, recovery | Source-present, not verified on current main — bounded peer-bound response correlation, atomic manifest handling and a three-process source-loss recovery test now exist. The test has not run on fccd357; remote durability/recovery is not complete until executed. |
| 3. Product orchestration | `product.rs` facade, health score, readiness gates | Done — health score live |
| 4. Desktop product | Embedded UI, Messenger, calls, groups & channels, Browser, AWEStore | Source-present, not verified — direct/prekey DM E2E and group sender-key E2E are wired into the Node/UI. Remaining: E2E recipient ACK, persistent replay protection, encrypted-at-rest key state and independent-device media tests. |
| 5. AWENET federation | `.awenode` / `.awedc` / `.dgc` memberships across real nodes | In progress — generation & import shipped, real-network evidence pending |
| 6. ONECOIN economy | Ledger, wallet transfers, exchange, contribution tiers | Testnet source present — contribution receipts, verifier co-sign and peer-delivered testnet transfers plus two-process tests exist. No spendable/redeemable balance, real payment, independent consensus finality or current-main test execution is proven. |
| 7. Platform reach | Linux daemon, Windows service, Android, AWEOS | Partial — Tauri discards the sidecar child handle; Android declares native lifecycle methods without matching Rust JNI exports in the current tree; Windows/Linux modules generate service templates rather than managing full lifecycle; AWEOS remains a wrapper. |
| 8. Release acceptance | Clean-machine release tests, independent-node evidence, published binaries | Open — current main has no .github/workflows, no current CI status, no signed release and no clean-device acceptance. |

## Next up

1. Restore a reviewed, least-privilege CI workflow set on main: format, workspace check/test, product smoke, Clippy, security audit, frontend contracts and platform package builds. Pin third-party actions and verify the exact main SHA.
2. Fix Messenger prekey consumption: authenticate/decrypt before consuming a one-time key; make persistence return an error and fail closed if the consumed-key state cannot be durably committed; encrypt prekey/group secrets at rest.
3. Add persistent replay protection for identity-sealed messages, verify that the outer message ID is exactly bound to the ciphertext, and cap ID/metadata sizes.
4. Restore authenticated recipient ACKs for the E2E direct/prekey envelope kinds. Register correlation before transport send and report sender-side `delivered` only after recipient decrypt plus durable acceptance ACK.
5. Execute `cargo fmt --all -- --check`, workspace check/test, `product_smoke`, Clippy, security audit and all new two-/three-process tests on current main.
6. Run independent-device Messenger and Calls tests; validate Android JNI exports and Tauri/Windows/Linux service start-stop-restart lifecycle.
7. Extract `apps/awe-node/src/main.rs` route handlers and domain services into modules without changing API contracts.
8. Keep contribution/wallet figures labelled testnet; no real payment, spendability or 33ID conformance grade is claimed.

## Shipped 2026-10-29 — observability & automation layer

- `events.rs`: bounded, replayable node event log (audit + observability) with
  labeled events, tick filtering and JSON serialization
- `metrics.rs`: in-process metrics registry — counters, gauges and bounded
  latency samples with mean and p95, feeding the product health pipeline
- `search.rs`: local inverted index with term-frequency scoring for the
  Browser and Store screens, with re-index and removal support
- `scheduler.rs`: deterministic tick-driven maintenance scheduler for repair
  sweeps, backups and health recomputation — replay-friendly, fully tested
- All four modules use only std and existing dependencies, with unit tests
  maintained in CI (fmt, test, clippy -D warnings)

