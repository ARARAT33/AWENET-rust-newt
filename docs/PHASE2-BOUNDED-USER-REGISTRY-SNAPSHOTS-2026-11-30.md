# Phase 2: bounded Founder-signed User Registry snapshots

Date: 2026-11-30

## Problem

The public-key-only follower verifier added in PR #157 parsed arbitrary byte slices, while the path-based loader used an unbounded `fs::read`. A malformed or unexpectedly large local/remote registry file could therefore cause excessive memory allocation before the registry's `MAX_USERS` invariant was checked.

## Changes

- Define a 64 MiB maximum serialized User Registry snapshot size.
- Reject oversized byte slices before JSON deserialization.
- Read path-based snapshots through a bounded reader, checking metadata first and then reading at most the configured limit plus one byte. The second check handles a file that grows after metadata inspection.
- Reject oversized Founder-signed snapshots before writing them to disk.
- Preserve the existing atomic write behavior and signature format; no schema or dependency change is introduced.

## Validation added

- Check that the exact configured size is accepted and one byte above it is rejected.
- Exercise bounded file reads at the exact limit and one byte over the limit.

## Scope boundary

This is input-size hardening only. It does not implement User Registry replication, sequence anti-rollback, remote transport, application acknowledgements, or crash-safe replica publication. Those remain separate work items.
