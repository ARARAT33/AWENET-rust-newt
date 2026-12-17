# Stream 200 collision: ONECOIN consensus renumbered to 208

## The collision

`STORAGE_STREAM` (`core/src/data_plane.rs`) and
`ONECOIN_CONSENSUS_STREAM` (`core/src/onecoin_consensus_runtime.rs`)
both were **200**. The default `NetworkPolicy::allowed_streams`
therefore listed 200 twice, and the node dispatcher had to
demultiplex stream-200 frames by payload (`demux_stream_200`):
consensus messages are externally tagged JSON
(`Proposal`/`Vote`/`Certificate`), storage frames are versioned
structs, so the payloads are unambiguous — but the shared id was
still a standing hazard (any future storage frame shape that
decoded as consensus, or vice versa, would misroute; policy
allowlists could not allow one without the other).

## Analysis of all uses

- Storage senders/receivers in `apps/awe-node/src/main.rs` use
  `STORAGE_STREAM` throughout; storage keeps **200** (it is the
  older, more widely deployed user of the id).
- Consensus had exactly one send site: replies (votes /
  certificates) produced by `OnecoinConsensusRuntime::handle` in
  the node dispatcher. No code initiates a proposal outbound.
  That makes a renumber with reply-on-the-peer's-stream safe:
  there is no initiator that must guess which stream a peer
  understands.
- Stream ids in use: 100 messenger, 200 storage, 201 ONECOIN
  transfer, 202 verifier transport, 203 marketplace sync, 204
  network-control sync, 205 user-registry sync, 206 peer-identity
  gossip, 207 receipt co-signing. **208 was free.**

## The change (2026-12-17)

- `ONECOIN_CONSENSUS_STREAM = 208`;
  `ONECOIN_CONSENSUS_STREAM_LEGACY = 200` (accept-only).
- Receivers dual-accept consensus frames on 208 and on legacy
  200. On 200 the existing payload demux decides: only a frame
  that actually decodes as a consensus message is consumed as
  consensus; storage frames fall through to the storage handler
  exactly as before.
- Replies go back on the stream the peer used
  (`consensus_reply_stream`): an old peer that sent on 200 gets
  its vote/certificate on 200 (its policy may not allow 208);
  a new peer on 208 is answered on 208. New consensus traffic is
  never *initiated* on 200.
- Default policy now lists each id once, including 208. Exact
  historical default policy files — including the pre-renumber
  default that listed 200 twice and had no 208 — migrate to the
  new default on load (`core/src/policy.rs`). Custom operator
  allowlists are untouched, as with streams 203–207 before: a
  custom list must add 208 explicitly to receive new-stream
  consensus, while legacy consensus on 200 keeps working wherever
  storage is allowed.

## Compatibility / transition

- Old ↔ old: unchanged (200).
- New → old: the new node only replies; if the old peer sent on
  200 it is answered on 200. A new node never initiates, so it
  never surprises an old peer with 208.
- Old → new: legacy 200 consensus is dual-accepted and
  payload-demultiplexed; storage on 200 is unaffected.
- New ↔ new: 208, storage alone on 200; policy can now allow
  storage and consensus independently.

## Removing the legacy path later

Once no supported peer sends consensus on 200, drop
`ONECOIN_CONSENSUS_STREAM_LEGACY` acceptance in the dispatcher
(`is_consensus_stream` then matches only 208) and the consensus
arm of `demux_stream_200`. That is a deliberate, announced
protocol change — not done here.

## Verifier certificate expiry (same slice)

Founder-signed verifier certificates
(`core/src/verifier_net.rs::VerifierCertificate`) now carry
`issued_at_unix` / `expires_at_unix` **inside the founder-signed
payload** (default lifetime 90 days, hard ceiling 365 days).
Authority checks are fail-closed at the current time: expired,
not-yet-valid, retired, and legacy pre-expiry certificates (no
signed expiry — their old founder signature still verifies, but
they confer nothing) are all refused for report intake,
contribution-receipt `verify_network`, and co-signing. The
founder renews with `VerifierRegistry::renew` /
`POST /api/founder/verifier/renew` (also: re-enrolling an
expired/legacy verifier renews in place, preserving first
enrollment). API/UI status reports `certificate_status`
(`active`/`expired`/`not_yet_valid`/`retired`/`legacy_no_expiry`)
and the expiry verbatim; nothing is dressed up as approved.
Testnet labels are unchanged: approval/renewal mints nothing,
pays nothing, creates no spendable balance.
