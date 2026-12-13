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
