# Founder snapshot delivery over confirmed peer batches

Date: 2026-11-29

The Founder-to-follower network-control sender now transmits all chunks for one
snapshot over a single fresh authenticated TCP connection. Each chunk waits
for the receiving Node's network-level DataAck before the next chunk is sent.
The sender also paces chunk delivery below 75% of the configured per-peer token
refill rate, accounting for the receiver's handshake and serialized message
size, so a large snapshot does not trip the peer-abuse limiter.

This provides bounded per-chunk backpressure and distinguishes transport
delivery from application-level acceptance:

1. The receiving transport validates the authenticated peer and enqueues the
   chunk in its bounded inbox.
2. The transport sends DataAck for that stream and payload length.
3. The product dispatcher reassembles the complete snapshot and verifies the
   Founder signature, sequence, digest, pinned Founder identity, and local
   rollback anchors.
4. The follower sends a separate application acknowledgement (applied,
   already_current, or rejected).
5. The Founder accepts that application acknowledgement only when it matches
   a pending transfer for the currently admitted peer.

If a batch fails partway through, the sender cancels the pending application
acknowledgement and retries after its bounded backoff. Re-sending identical
chunks is safe for the bounded assembler: identical duplicate chunks do not
change the reassembled bytes.

The receiver's current Data admission cost is 1 + floor(serialized_payload_bytes / 4096), with a configured refill of 128 tokens/second. The batch sender reserves a 96-token/second budget (75%) and includes the new inbound handshake in its first window. A full 12 KiB snapshot chunk is hex-encoded in the message, so the effective chunk rate is roughly 13 messages/second; a maximum 16 MiB snapshot can therefore take about 105 seconds plus network round-trip time. The assembler timeout is an inactivity timeout, so a steadily progressing transfer remains live.

The transport acknowledgement is not proof that the snapshot was applied.
Only the separate verified application acknowledgement establishes that.
This remains one-way, single-Founder replication; it is not consensus or
multi-writer conflict resolution. Initial follower provisioning still
requires an out-of-band Founder key and explicit one-time checkpoint bootstrap.

## Revocation and acknowledgement delivery

The sender re-evaluates its local peer-admission policy immediately before
each chunk. If the peer is removed while a long batch is in progress, the
remaining chunks are not sent; the already delivered prefix is harmless
because the follower's assembler requires the complete, digest-matching
Founder envelope before applying it.

The follower sends its application-level acknowledgement with a confirmed
transport send and waits for the Founder's DataAck. This does not replace the
application acknowledgement: the Founder still accepts only the matching
`applied`, `already_current`, or `rejected` message for the pending sequence
and snapshot digest.

## Live policy changes during a batch

The sender re-reads the current local NetworkPolicy after each pacing wait and
immediately before every chunk. Disabling stream 204 or lowering the message
limit therefore stops the remaining chunks of an in-flight snapshot instead
of continuing under the policy snapshot captured when the batch began. The
receiver independently checks its current policy before accepting each chunk.
The partial prefix cannot be applied because the assembler requires every
chunk and the complete transfer digest before snapshot verification.

## Fail-closed policy lock handling

The Founder sender, inbound sync dispatcher, policy refresh task, and autonomous
repair task all use the same `current_policy` accessor. If the policy mutex is
poisoned, it returns a disabled policy instead of falling back to permissive
defaults. This prevents a lock failure from silently re-enabling network-control
snapshot traffic or other policy-governed work.

## Incomplete-transfer cleanup

The follower dispatcher checks the assembler's inactivity deadline on every
dispatch cycle, not only when another chunk arrives. A revoked sender, a
mid-transfer policy change, or a lost connection therefore releases partial
reassembly memory after the 60-second inactivity TTL even if the Founder never
retries. The 16 MiB per-follower cap remains in force.
