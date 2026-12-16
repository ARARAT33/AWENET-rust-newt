# AWENET product roadmap

This roadmap reflects the release acceptance model in
[PRODUCT-ARCHITECTURE.md](PRODUCT-ARCHITECTURE.md) and the readiness gates in
[PRODUCT-READINESS-GATES.md](PRODUCT-READINESS-GATES.md). A phase is done only
when it is proven end-to-end on independent nodes, not when the code exists.

| Phase | Scope | Status |
| --- | --- | --- |
| 1. Sovereign core | Identity vault, authenticated encrypted transport, hostile-traffic defense | Done — maintained in CI |
| 2. Data plane | Content-addressed storage, replication, repair, recovery | In progress — stream-200 dispatch is CI-validated. Commit a80b923 partially wires the bounded CSPRNG/peer-bound ACK tracker into upload/download-request/repair, but the current head failed rustfmt so workspace tests were skipped. Remote transfer responses still never populate PendingShards; ACK operation guards and bounded pending maps are missing; /api/storage/push still uses deterministic IDs; manifests still record planned placements and ignore write errors; API status can report stored with only ACK warnings. Remote-only recovery is unproven |
| 3. Product orchestration | `product.rs` facade, health score, readiness gates | Done — health score live |
| 4. Desktop product | Embedded UI, Messenger, calls, groups & channels, Browser, AWEStore | In progress — UI flows exist, but `/api/messenger/send` still sends plaintext message JSON inside node-to-node transport encryption; core `MessageEnvelope` E2E encryption and recipient durable ACK are not wired into that route; independent-device calls remain unverified |
| 5. AWENET federation | `.awenode` / `.awedc` / `.dgc` memberships across real nodes | In progress — generation & import shipped, real-network evidence pending |
| 6. ONECOIN economy | Ledger, wallet transfers, exchange, contribution tiers | In progress — consensus runtime shipped, multi-node validation pending |
| 7. Platform reach | Linux daemon, Windows service, Android, AWEOS | Partial — Tauri drops the sidecar child handle; Android JNI declarations have no Rust exports; Windows/Linux code generates service templates but does not manage lifecycle; AWEOS remains a Node wrapper |
| 8. Release acceptance | Clean-machine release tests, independent-node evidence, published binaries | Open — tracked in REAL-NETWORK-TEST.md |

## Next up

- Fix the exact rustfmt diff on a80b923, then complete tracker semantics: add Download/Repair transfer correlation, reject ACKs for non-Upload/Repair operations, bound pending ACK/transfer maps, and remove the remaining deterministic /api/storage/push request ID
- Correct the upload contract: count only distinct peer-bound durable ACKs, persist only confirmed placements via save_manifest, fail closed on manifest errors, and never return stored when required ACKs are unknown
- Add a three-node acceptance test that stops the source before remote-only reconstruction; then update the desktop wording/tests to reflect the explicit confirmed/unknown counts
- Wire measured peer RTT/jitter/loss into the Node transport, /api/status, and bilingual Network UI; distinguish discovered peers, active connections and transport ACKs
- Federation UX tour with two live nodes and recorded evidence
- ONECOIN consensus run on three independent nodes with published transcripts
- Release binaries for Linux, macOS and Windows with clean-machine verification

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

