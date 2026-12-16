# Phase 2 — Site Manifest Anti-Rollback and Owner Continuity

Date: 2026-12-10

## Problem

The authenticated site HTTP route already requires a strictly increasing version,
but the lower-level `AweHost::save_manifest` persistence boundary previously
accepted any valid Founder/publisher-signed manifest. A caller bypassing the HTTP
route could therefore overwrite a newer persisted site with an older signed
manifest, or replace the stored AWEID owner with another valid owner.

## Persistence rules

The storage boundary now enforces these rules independently of the HTTP route:

- A new site may be saved when no valid manifest exists.
- An exact retry of the already persisted manifest is idempotent.
- A lower version is rejected.
- A different manifest at the same version is rejected as equivocation.
- A higher version must preserve the authenticated AWEID owner.
- The publishing Node key may change for an AWEID-owned site, allowing a site
  to be republished by another Node without transferring account ownership.
- A legacy node-owned manifest may remain legacy only under its original
  publisher key, or be upgraded once to explicit AWEID ownership by that same
  Founder identity.
- An invalid or unreadable existing manifest fails closed; it is not silently
  overwritten by a new write.

The site HTTP API continues to perform its existing account/session ownership
checks. These persistence checks are a second invariant at the durable storage
boundary, not a replacement for API authorization.

Ownership transfer is intentionally not implemented by this change. A future
transfer flow must be explicit and separately authenticated/signed.

## Regression coverage

Three tests were added in `core/src/host.rs`:

1. `save_manifest_rejects_rollback_and_same_version_equivocation`
   verifies idempotent retry, stale-version rejection, same-version conflict,
   and preservation of the newest stored manifest.
2. `save_manifest_keeps_aweid_owner_stable_across_publishers`
   verifies that the publishing Node can change while the AWEID owner remains
   constant, and that a different AWEID owner cannot take over the site.
3. `save_manifest_allows_legacy_founder_owner_upgrade`
   preserves the existing legacy-to-explicit-Founder-AWEID compatibility path.

## Scope

This closes a local persisted-manifest rollback/owner-reassignment gap. It does
not implement cross-Node Site Manifest or content-object replication, distributed
domain-registration consensus, or physical-node failover. Those remain Phase 2
work and require a separate authenticated P2P protocol plus multi-Node runtime
acceptance tests.
