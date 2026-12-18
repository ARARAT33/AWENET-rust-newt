# Changelog

All notable changes to AWENET are recorded here, per the 33ID release
standard (`STANDARDS/RELEASES.md` in the 33ID- repository). AWENET has
never published a release: the manifest (`33id.json`) declares
`version 0.1.0` (matching the Cargo workspace version), channel
`testnet`, with no release date. Nothing below is a released version
until a dated `## [x.y.z]` section appears.

Testnet honesty: the contribution/COIN accounting in this codebase is
testnet only. Testnet accrual is not paid, spendable, redeemable or
convertible, and must be labelled testnet wherever a balance, reward
or settlement figure is shown.

## [Unreleased]

### Added
- Rust workspace (`core` + `apps/awe-node`) with cryptographic node
  identity, authenticated transport, peer/discovery/routing
  primitives, and a content-addressed local store with erasure-coded
  shards and replication/repair models.
- Node UI wired to real node endpoints, including a network topology
  panel (`/api/network/topology`) and contribution receipt import via
  the network-verified import endpoint.
- Testnet contribution/COIN accounting: contribution receipts,
  settlement receipts with remote verifier co-signing over peer
  transport, and monthly epoch simulation. Testnet only — no real
  payment, balance or redemption exists.
- Messenger with end-to-end sealed direct and group messages
  (sender keys, epoch rotation on membership change, one-time
  prekey replenishment).
- 33ID account aggregation endpoints (invite, holder-consent
  approval, aggregation) with a live-node smoke test; enrollment is
  linked-local-only and holder consent is local-only, never
  third-party approval.
- Fail-closed resource-sharing limits (disabled by default),
  admission rate limiting, and strict storage-frame validation.
- Testnet coin transfer network delivery and verifier-checked
  sender honesty: signed transfer receipts are delivered to the
  recipient peer over stream 209 and credited automatically with
  a signed ack (manual import remains), and an enrolled verifier
  can attest that a sender's network-verified accrual covers a
  transfer plus its previously attested sends. Unattested
  transfers stay labeled unverified; testnet only — not paid,
  not spendable.

### Changed
- Group end-to-end encryption unified on the `awe.group.e2e.v1`
  implementation (duplicate implementations merged).
- NAT traversal: hole-punch is attempted in the transport connect
  path with honest fallback; no WAN traversal is proven in the
  current environment.

### Security
- Non-contributory (low-order) X25519 public keys rejected in the
  transport handshake, onion layers and messenger sessions.
- Vault key derived from password+salt; secret-file payload keys
  derived with Argon2id; empty vault/secret-file passwords refused.
- CSPRNG identifiers for groups/channels/messages and storage
  requests, replacing predictable timestamp-derived IDs.

Known limits, honestly: a three-process source-loss storage recovery test now exists in source but has not been executed on current main; economy snapshots and the ONECOIN ledger now use `atomic_write`, but restart/failure-injection behavior is unverified; direct/prekey E2E messages still lack a sender-side recipient ACK and persistent replay protection; prekey/group secrets are serialized to local JSON without an at-rest encryption layer; and no 33ID conformance score or grade is claimed (score `null`, "Not graded"). The CI workflow set (core, cross-platform, format, security-audit) was restored on 2026-12-17 and the format workflow demonstrably executed (an automated rustfmt commit by github-actions[bot]); compile, test, product-smoke, Clippy and cargo-audit results for the current main SHA remain not established and must be read from Actions runs before any pass is claimed.
