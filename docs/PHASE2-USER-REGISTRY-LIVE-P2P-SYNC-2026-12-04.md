# Phase 2: Founder User Registry live P2P synchronization

Date: 2026-12-04

## What is wired into the product runtime

The product-mode Node now uses the same pinned Founder public key for Network Control and the AWEID User Registry.

- A local Founder Node continues to own and sign `users.json`.
- A follower Node loads `users.json` through `UserRegistryReplica`, verifying the Founder signature and its own durable checkpoint/marker.
- The Founder sends the signed registry to admitted peers over authenticated P2P stream **205**.
- The transfer is chunked, bounded by the existing 64 MiB User Registry file limit, and uses network-level delivery acknowledgements plus a separate application ACK tracker.
- A follower accepts chunks only from the AWEID derived from its pinned Founder public key.
- The follower verifies the signed envelope, sequence and exact BLAKE3 digest, then applies it through the durable replica. The application ACK is sent only after the durable apply succeeds.
- If the checkpoint mirror write fails after the snapshot and marker are durable, the live registry is updated to the already-committed replica, the ACK is Rejected, and the Founder retries. The same-sequence retry repairs the checkpoint before an Applied/AlreadyCurrent ACK.
- The receiver reuses the bounded chunk assembler with a User Registry-specific 64 MiB cap; Network Control retains its 16 MiB default cap.

## Follower configuration

A follower must use the same pinned Founder key as its Network Control trust root:

- `AWE_REQUIRE_ADMITTED_PEERS=1`
- `AWE_NETWORK_FOUNDER_PUBLIC_KEY=<64 hex characters>`
- `AWE_NETWORK_ALLOW_CHECKPOINT_BOOTSTRAP=1` only for explicit first Network Control checkpoint enrollment
- `AWE_USER_REGISTRY_ALLOW_CHECKPOINT_BOOTSTRAP=1` only for explicit first User Registry checkpoint enrollment

The follower still needs a valid Founder-signed `network-control.json` for its initial Network Control trust state. A User Registry snapshot no longer needs to be pre-seeded: when `users.json` is absent, the follower starts with registry-dependent APIs returning HTTP 503 and waits for the pinned, admitted Founder to send stream 205. The follower verifies the signed snapshot and sequence, writes its Node-signed bootstrap marker before publishing the snapshot, then writes the checkpoint. A restart can resume from the marker if bootstrap was interrupted. The default durable files are `users.json`, `users.checkpoint.json` and `users.checkpoint.bootstrap.json`.

`AWE_USER_REGISTRY_ALLOW_CHECKPOINT_BOOTSTRAP=1` remains available only for an operator-provisioned Founder-signed `users.json` that has no local anchors. It is not needed for the authenticated P2P first-snapshot path. Unset the explicit bootstrap variables after any manual enrollment.

**Remaining limitation:** automatic first-snapshot bootstrap is implemented for the User Registry, but Network Control still requires a pre-seeded Founder-signed snapshot and its initial checkpoint. The follower does not yet request or bootstrap its first Network Control snapshot over P2P.

## Authority and API behavior

A follower is read-only for Founder-owned state mutations:

- `POST /api/users/register`
- `POST /api/admin/users/role`
- `POST /api/admin/users/status`
- `POST /api/network/control`

Those routes return 403 on followers instead of mutating a local divergent copy. Read-only user queries and AWEID login remain available. Session validation checks the current account status and account-local sequence, so a role/status change invalidates an affected session on its next validation without revoking unrelated users.

Site manifests and Data Centre/Data Group/Group Centre runtime state are not yet replicated by this change.

## Protocol and safety

- Stream ID: `205` (`USER_REGISTRY_SYNC_STREAM`)
- Message framing: existing versioned chunk + application ACK envelope
- Snapshot maximum: 64 MiB
- Sender: pinned Founder AWEID only
- Receiver: local Node identity-bound durable replica
- ACK: separate per-peer/sequence/digest tracker
- Policy migration: exact historical default allowlists gain stream 205; custom operator allowlists remain unchanged and must opt in explicitly

The two local anchors detect rollback of either one anchor, not a complete filesystem rollback restoring both anchors and the snapshot. Production still needs protected backups, host integrity or an external monotonic trust anchor.

## Runtime verification update (2026-12-04)

The product smoke test `product_runtime_founder_pushes_network_control_over_encrypted_transport` now also exercises the live User Registry path:

1. The Founder registers a new AWEID through `POST /api/users/register`.
2. The follower receives the Founder-signed snapshot over authenticated P2P stream 205.
3. The follower's live `GET /api/users` view advances to the expected sequence and contains the new AWEID.
4. The persisted follower `users.json` is re-verified with the pinned Founder public key and checked for the same sequence/account.
5. A follower-side registration attempt is rejected with HTTP 403.
6. The Founder observes an application ACK bound to the exact follower AWEID, sequence and snapshot digest.

The Founder sender now reads `users.json` through `user_registry::read_snapshot_bytes()`, which checks the 64 MiB metadata limit and caps the actual read at limit + 1 to detect concurrent growth. The public reader has an over-limit regression test using a sparse file.

The Founder-to-follower product smoke fixture now deliberately starts without `users.json` and without the User Registry bootstrap environment variable. It verifies that `/api/users` and AWEID login return HTTP 503 before enrollment, then waits for the initial signed snapshot over stream 205, checks the live registry and both durable anchors, and continues with the existing mutation/ACK assertions.

## Validation scope

The core integration test exercises two actual TCP Nodes using authenticated P2P, multi-chunk transfer, Founder-sender binding, follower replica apply and application ACK. The product smoke test additionally exercises the real Node processes, HTTP registration/read-only behavior, persisted snapshot verification and Founder ACK. Three-physical-device acceptance, automatic first Network Control bootstrap, Site Manifest replication and end-to-end session invalidation after a replicated status change remain required before release.

## Cross-Node session invalidation acceptance (2026-12-08)

The product smoke test now extends the Founder-to-follower flow to exercise the account/session lifecycle across the replicated registry:

1. After the follower applies a newly registered AWEID, that user completes AWEID login on the follower and the follower validates the issued bearer session.
2. The Founder suspends the account through its authenticated, Founder-signed Admin API.
3. The test waits until the follower applies the exact suspended registry sequence, then verifies the pre-existing follower session returns HTTP 401.
4. The Founder reactivates the account and the follower applies the next signed sequence.
5. The pre-suspension token must remain invalid after reactivation; a new login must succeed.

This checks that the account-local sequence is enforced against the live replicated registry on a different Node, and that reactivation cannot revive an old bearer token. The test was added in commit `c7f0cc350e87b4eea9d31cdcaf646127e8cc4cd4`; the existing PR formatter produced the rustfmt-only follow-up `81e982b5adabb72800a138253dc5ab482ab45b91`. The scenario is implemented but is **not yet validated**: the first exact-head CI run stopped at formatting before build/tests, and the formatter-generated head's workflows currently require action. Do not count this acceptance case as passed until Linux and Windows workspace tests and the product smoke test complete successfully.
