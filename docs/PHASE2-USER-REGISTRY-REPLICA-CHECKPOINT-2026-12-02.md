# Phase 2: durable User Registry follower checkpoints

Date: 2026-12-02

## Problem

A Founder signature proves that a User Registry snapshot was authorized. It does
not stop a follower from being shown an older, still-valid signed snapshot after
the follower has already accepted a newer registry sequence.

## Change

The new `user_registry_replica` module adds a follower-side durable store:

- Verifies the existing Founder-signed envelope with the pinned Founder public key.
- Binds the accepted registry sequence and BLAKE3 digest of the exact envelope bytes
  to the local Node identity.
- Stores two independent local-Node-signed anchors: a checkpoint and a one-time
  bootstrap marker, each with domain-separated signing bytes.
- Requires explicit one-time bootstrap only when both anchors are absent.
  If a valid Node-signed marker exists but the checkpoint is missing, the
  snapshot is checked against the marker and the checkpoint is reconstructed
  without silently re-enrolling the follower.
- Rejects a stale signed snapshot and rejects different signed snapshots that
  reuse the same registry sequence.
- Detects rollback of either one anchor by using the higher valid anchor and
  repairing the lagging copy only after the snapshot matches that high-water mark.
- Validates that the snapshot, checkpoint and derived bootstrap-marker paths
  are pairwise distinct, including normalized relative paths and existing
  symlink aliases, before any read or write.
- Publishes the verified snapshot first, then the bootstrap marker, then the
  checkpoint. If a process stops before the marker, startup can accept the
  newer Founder-signed snapshot and advance both anchors. If it stops after
  the marker, startup repairs the lagging checkpoint.
- Advances in-memory state after the snapshot and marker are durable. A retry
  of the same sequence repairs a checkpoint left behind by an interrupted
  write instead of returning early.
- Reuses the existing atomic manifest writer; no dependency or lockfile change.

## Validation added

Eleven tests cover explicit bootstrap, durable newer-snapshot application and
restart rollback rejection, same-sequence equivocation, independent single-anchor
rollback repair, local-Node binding / consumed bootstrap-marker rejection,
snapshot/checkpoint/marker path collisions, recovery after snapshot-first
publication, same-snapshot checkpoint repair after a partial commit, and
reconstruction of a missing checkpoint from the valid Node-signed marker.

## Scope boundary

This is a durable local follower-store primitive. It is **not yet wired** into
the Node runtime's live User Registry mutex, login/session lifecycle, HTTP APIs,
or a network transport stream. No cross-node User Registry replication is
claimed. Full filesystem rollback of both local anchors and the snapshot cannot
be prevented by software-only files; production deployments need protected
backup/host integrity or an external monotonic trust anchor.

## Apply and retry semantics

- `Ok(true)` means a newer snapshot was published and both anchors were
  persisted.
- `Ok(false)` means the same verified snapshot was already active; any
  lagging marker or checkpoint is repaired before returning.
- If snapshot and marker writes succeed but the checkpoint write fails, the
  method returns the storage error while retaining the newer in-memory state.
  Retrying the same snapshot repairs the checkpoint; a restart also repairs it
  from the durable snapshot and marker.
- If marker publication fails after the snapshot write, the in-memory state
  remains unchanged. Retrying the newer snapshot or restarting can safely
  advance the anchors from the Founder-verified snapshot.
