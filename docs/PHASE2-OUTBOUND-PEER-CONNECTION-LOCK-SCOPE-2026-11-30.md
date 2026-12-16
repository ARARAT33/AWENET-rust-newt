# Phase 2: outbound peer connection cache lock scope

Date: 2026-11-30

## Failure observed

The exact-head Workspace CI runs for PRs #155 and #156 were cancelled while the core test
`network::tests::confirmed_sends_reject_a_peer_address_that_resolves_to_another_identity`
was still running. Its log showed that test exceeding 60 seconds; the remaining suite continued
until the workflow was cancelled. The test exercises the uncached `Node::send_to_peer` path.

## Root cause

`send_to_peer` selected a cached connection directly in an `if let` scrutinee:

```rust
if let Some(connection) = self.active.read().await.get(peer_id).cloned() {
    connection
} else {
    // acquire self.active.write().await
}
```

The read guard's temporary lifetime can extend through the `if let` expression, so the
cache-miss branch can wait forever for a write lock while still holding the read lock.

## Fix

Copy the optional connection into a separate lexical scope, ensuring the read guard is
dropped before the cache-miss branch acquires the write lock.

## Regression coverage

- Put a five-second timeout around the previously hanging uncached-send mismatch assertion,
  so a future lock regression fails explicitly rather than hanging the whole workspace suite.
- Add a real two-Node test that sends data to a peer absent from the active-connection cache,
  verifies delivery in the receiver inbox, and verifies the new connection is cached.

## Validation scope

The fix is submitted as a follow-up to PR #156. GitHub Actions must complete on both Linux and
Windows before the change is considered verified. No local Rust execution is claimed when the
Rust toolchain is unavailable.
