# Phase 2: public-key verification for Founder-signed user registries

Date: 2026-11-29

## Purpose

AWEID account directories are already persisted as atomic Founder-signed
snapshots. The original loader accepted an `Identity`, which is appropriate
for a local Founder that owns the signing key but is unnecessarily restrictive
for a follower that should only verify and consume the public account data.

This increment adds a read-only verification boundary based on a pinned
Founder Ed25519 public key:

- `user_registry::load_verified_bytes(bytes, founder_public_key)`
- `user_registry::load_verified(path, founder_public_key)`

Both APIs verify the snapshot format version, derive and compare the Founder
AWEID from the pinned public key, verify the signature over the domain-separated
serialized registry, and validate every registry invariant before returning
the registry.

The existing `load(path, founder_identity)` API remains available and now
delegates to the same verification implementation.

## Security boundary

The new API does not grant Founder authority, expose a private key, or permit
registry mutations. A follower still needs a separate authorized mutation
path and must not accept a registry merely because it is well-formed JSON.

This increment also does **not** implement replication or anti-rollback for
user-registry snapshots. A future transport integration must add monotonic
sequence/digest persistence, bounded chunking, authenticated peer identity,
application acknowledgements, and crash-safe publication before remote
snapshots can replace a local replica.

## Validation added

- Verify a saved registry using only the pinned Founder public key.
- Reject a snapshot pinned to a different Founder.
- Reject a modified registry payload whose Founder signature no longer matches.
- Preserve the existing local Founder loader behavior.
