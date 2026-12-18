# AWENET architecture contract

AWENET is the network. Browser, Messenger, Calls, Groups, Files, Sites, Apps and Store are applications of the same network, not separate networks.

## Invariants

- **AWEID is the identity.** Human-readable names are aliases.
- **Resources have stable cryptographic IDs.** Owners may publish newer name bindings without changing the resource ID.
- **Every resource has placement.** Replication, discovery, repair and routing operate on the same resource identity.
- **Secret resources require authorization.** A name alone never grants access.
- **Open protocol.** Alternative desktop, mobile, server and embedded clients may join AWENET/1 if they validate the same wire limits, security rules and capability negotiation.
- **Local control.** Operators explicitly choose storage, bandwidth, relay and compute contributions.
- **Contribution is useful but not ownership.** Accountable contribution receipts can affect scheduling/priority. They are not a central currency and do not transfer ownership.
- **No impossible security promises.** The network uses authentication, encryption, replay protection, admission limits, bounded state and repair, but attacks can never be promised to be impossible.
- **Simple UX.** Everyday users get Browser, Messenger, Groups, Files and Store first; operators/developers get Node, Network, Security and Developer views.

## Founder Authority — network-wide control plane

The Founder Authority is a first-class control-plane subsystem of AWENET, not a separate application role and not a node operator account. The sole founder identity is `AWENeter`; its AWEID and founder trust root are established once by signed Genesis and cannot be replaced by member votes, Neters, validators, public visitors or ordinary nodes.

The founder does not need to host a node or operate infrastructure. Founder actions are signed by an explicitly approved founder device and validated against the network's pinned Genesis, device status, session, operation scope, governance sequence and emergency-lock state. New devices remain pending until the configured existing-device approval policy is satisfied. Founder-offline requests remain pending; no public or email-only fallback can self-approve.

The Founder Authority governs network policy and delegated administration. It does not grant blanket access to private user files, messages or secret resources. Resource owners' access descriptors, encryption and authorization remain authoritative. Node operators retain control over their own contributed resources and can stop contribution.

Neters receive only explicit, bounded, expiring scopes. They cannot change founder identity/rules, appoint outside their delegation, modify their compensation, or override founder decisions. Community votes and messenger groups provide advice; only a valid founder-signed governance update changes founder-controlled policy.

Two independent emergency locks are part of the control plane: account/login lock and governance lock. Privileged APIs, node administration, Neter actions, governance changes and ONECOIN policy operations must all use the same fail-closed authorization middleware. A UI-only role check is never sufficient.

The complete normative design, threat model, persistence/recovery requirements, Control Center specification, implementation status and release acceptance checklist live in [Founder Authority — Canonical Specification](FOUNDER-AUTHORITY.md). Code must not be called production-ready while any required integration or release check in that specification remains outstanding.

## Layers

Applications -> application protocols -> resource/placement -> identity/access -> discovery/routing -> encrypted data plane -> transport/relay -> node resources.

## Delivery evidence and peer telemetry

Delivery states are not interchangeable:

- A transport `Control::DataAck` confirms that the receiver accepted a frame into its bounded in-memory inbox. It does **not** prove that an application handler processed the payload, that an object was verified, or that data reached durable storage.
- A storage replica is counted only after the receiving node verifies the shard's content hash and completes its atomic content-addressed write, then returns an application-level `StorageShardAck`.
- Shared numeric stream IDs must be demultiplexed by a strict, versioned message envelope. A failed decoder for one protocol must not consume a frame belonging to another protocol.
- The sender must bind that ACK to the authenticated peer that was selected for the placement, plus a random one-use request ID, file ID, shard index and expected object hash. A peer's self-asserted sender field is not sufficient; the transport-authenticated inbox sender is authoritative.
- A missing, late, replayed or mismatched ACK means the replica is **unknown/pending**, not stored. A transport write or queue acceptance must never increment durable replica counts.
- Placement manifests are committed atomically and contain only confirmed distinct peers. Manifest persistence failure is a failed/partial operation, not a successful upload.
- Peer RTT/jitter/loss is derived locally from authenticated round-trip ACK samples and locally observed timeouts. Unconfirmed one-way sends and peer-reported metrics do not contribute.

Product APIs and the UI must preserve the lifecycle distinction: `queued`, `sent`, `received`, `verified`, `durable`, and `replicated`. User-visible labels must not collapse these into a single `delivered` or `stored` state.


### Current data-plane implementation status — 2026-12-14

Update 2026-12-17: ONECOIN consensus was renumbered from the shared stream 200 to **208**, with dual-accept of legacy consensus frames on 200 (payload-demultiplexed) and replies on the stream the peer used; storage keeps 200. See docs/STREAM-200-CONSENSUS-RENUMBER.md. The paragraph below describes the earlier state. Main now has a payload-aware demux_stream_200 helper in core/src/data_plane.rs: it distinguishes consensus envelopes from StorageShardAck, StorageShardRequest, and StorageShardTransfer payloads without changing the wire stream ID. Unit tests cover all three storage variants, a consensus vote, and unknown/empty payloads. The Node receive loop now consumes a frame as consensus only when it decodes as consensus and the consensus runtime is available; otherwise it falls through to storage handling. The exact source was validated by Linux and Windows Workspace CI on commit 706ff9d1ab7c92cc7e36aa1c710ef69d5d3da85e (run https://github.com/ARARAT33/AWENET/actions/runs/49282357873).

The storage transaction now has an end-to-end three-process loopback acceptance path. Upload/download/repair and `/api/storage/push` use random request IDs; bounded pending maps correlate ACKs and transfer responses with the expected authenticated peer, file, shard, hash and operation; the receive dispatcher validates remote transfer bytes before satisfying the pending download; and upload results distinguish transport sends from peer-bound durable placements. Placement manifests use atomic persistence helpers, and unknown remote placements produce `stored_unconfirmed` rather than being counted as durable. The desktop summary consumes `confirmed_remote` and `unconfirmed_remote` and fails closed for older responses that lack those fields.

The test `three_node_remote_only_storage_recovery` starts three separate `awe-node` processes on loopback, confirms remote shard writes, kills the source, deletes its local shard objects, restarts it, retrieves the remote shards and verifies the reconstructed bytes. It passed on source SHA `e7d6b599` in Workspace CI run [50291225963](https://github.com/ARARAT33/AWENET/actions/runs/50291225963). The same acceptance test is being rerun on current main SHA `124d6d5`; WAN/multi-host traversal, partition recovery and independent-device evidence remain open.

## Messenger and calls

- Node-to-node transport encryption is not end-to-end user-message encryption. User payloads must use the shared `MessageEnvelope` encryption state machine with recipient-bound keys so relay nodes cannot read message content.
- `Sent` means the sender's transport accepted the frame. `Delivered` requires a recipient-side application ACK after identity, recipient, message ID, replay/idempotency and durable inbox checks.
- Call signaling failures must be visible to the user; ICE candidates may not be silently dropped. Voice/video readiness requires independent-device media tests across direct and relayed/NAT-constrained paths.

## Freedom

AWEp2P is a reference implementation, not a lock-in requirement. A compatible implementation can replace its UI, storage engine, scheduler or internal services while remaining an AWENET node. The compatibility boundary is the versioned protocol plus signed identity/resource rules.

## Resource economics

A node can voluntarily offer storage, bandwidth, relay, compute and uptime. The scheduler can prefer healthy contributors and use contribution receipts to provide better priority while retaining a free baseline. Operators may reduce or withdraw their offer; replication and repair move data to other available nodes.


## ONECOIN monetary protocol

ONECOIN is the native economic unit of AWENET. It is not mined.

### Genesis and network-growth distribution

- The initial deterministic genesis set receives exactly **10 ONECOIN per member**.
- When a new member joins, exactly **1 ONECOIN** is allocated as a network-growth dividend and divided equally among all members after the join, including the new member.
- Balances use 18 decimal atomic units; no floating-point arithmetic is permitted.
- Any indivisible remainder is retained by the protocol as join-distribution remainder and is not silently assigned to a user.
- The join dividend stops permanently when the equal share is below one atomic unit; no zero-value distribution event is emitted.

### Contribution rewards

ONECOIN can also be minted as a reward for verified AWENET contribution. A reward must reference a measured ContributionReceipt signed by an explicitly authorized reward verifier; a node cannot mint coins merely by claiming capacity. The reward amount is deterministic from the network ContributionRewardPolicy and is capped per accounting period. The same signed receipt cannot be rewarded twice. Reward verifier authority is initialized explicitly at genesis and can be delegated only by an existing authorized verifier.

### Transfers and privacy boundary

Transfers are signed by the sender's AWEID key, use a per-account nonce to prevent replay within an ordered ledger state, and carry no human-readable username. AWEIDs are cryptographic identities; this is pseudonymous addressing, not absolute anonymity. Stronger privacy and regulated exchange gateways are separate layers.

### Price policy

The reference implementation records a non-decreasing protocol floor. The floor starts at **$1** and rises by **$20** whenever a new **$100** price band is crossed. This is a protocol policy, not a promise that an external exchange will trade at that price. External exchange listing, fiat conversion and regulated services require separate market/liquidity and legal layers.

### AWESTORE and services

ONECOIN is intended to be usable by AWESTORE and future AWENET services as a native payment unit. Applications should consume the signed transaction/ledger primitives instead of inventing independent currencies.


## Security and failure containment

The reference node now applies defense-in-depth at several independent boundaries:

- authenticated encrypted sessions with replay windows and sequence-bound AEAD;
- bounded frame, peer, routing, inbox, connection and discovery state to prevent memory amplification;
- pre-authentication IP admission plus authenticated-peer token buckets;
- per-peer quarantine/strike escalation with a bounded defense table, ending in a local ban after repeated protocol abuse;
- circuit-breaker primitives for expensive subsystems so repeated failures can temporarily isolate a workload;
- content-addressed storage integrity checks and atomic manifest writes so interrupted writes do not replace valid state with partial files;
- signed application manifests bind the developer AWEID to the developer public key and reject unsafe application IDs/path traversal;
- persistent ONECOIN state is written atomically and validated on reload, including member/AWEID consistency and supply invariants.

These controls are failure-containment mechanisms, not a claim of absolute immunity. A compatible implementation must preserve the same protocol invariants and must not silently weaken authentication, bounds, replay protection or resource accounting.

## Durable ONECOIN boundary

The ledger is no longer only an in-memory protocol object: PersistentOnecoinLedger provides an atomic on-disk state boundary and reload validation. Transfers are persisted only after the signed transaction passes membership, nonce, signature and balance checks. Distributed ordering/consensus is still a separate network layer; local persistence alone cannot solve Byzantine double-spending across independent nodes.


## Native payments and monetary governance

AWESTORE and AWENET services can use `OnecoinPaymentRequest` instead of inventing application-specific payment formats. A signed invoice binds seller AWEID, buyer AWEID, resource ID, amount and expiry; the buyer's normal nonce-protected ONECOIN transaction must match that invoice before settlement.

A price-floor reduction is not unilateral. `PriceFloorGovernance` requires a verified supermajority of eligible network members (at least 66.67% by protocol basis points) for an explicit reduction proposal. Normal price-band increases remain monotonic and do not require a vote.


## ONECOIN distributed finality

A local ONECOIN ledger is not treated as network truth. Finalized transfers are grouped into canonical blocks ordered by `(sender, nonce, transaction-id)`, chained by the previous finalized block hash, signed by a validator proposer, and accepted only with a verified validator quorum of at least 66.67%. Nodes execute a candidate block against a cloned ledger before committing it, so a failed transaction cannot partially mutate finalized state.

`OnecoinFinalizedState` is the deterministic state machine boundary. `PersistentOnecoinState` stores that finalized state atomically so a restart does not silently reset the consensus height or tip. This still requires the live network to agree on the validator set and transport proposals/votes; those are network-control-plane responsibilities, not a reason to fall back to unsafe local acceptance.

### Pending storage tracker — partial runtime integration (2026-12-16)

Commit [a80b923](https://github.com/ARARAT33/AWENET/commit/a80b92365d4dd62875f27a7f9bbbb42b738cd17c) wires the bounded core tracker into the Node's upload, download-request and repair paths. These paths now obtain CSPRNG request IDs and bind the request to the expected authenticated peer, operation, file ID, shard index and expected hash. The receive loop preserves the transport-authenticated sender alongside each storage ACK. The wire ACK has a serde-default `durable` field, and the receiver constructs a durable ACK only after `LocalNodeStore::put` succeeds.

This is a partial integration, not a completed storage data plane:

- The tracker has `record_ack`, but no operation guard. It can accept a durable ACK for a request opened as `Download`; ACKs should be valid only for upload/repair operations.
- There is no transfer-response correlation method. The dispatcher has no pending-shard map reference and never inserts a matching `StorageShardTransfer` into `PendingShards`. It treats every incoming transfer as a new inbound upload, persists it and sends an ACK. The waiting download/repair code therefore never receives the response through its expected map.
- The `PendingAcks` map is unbounded and accepts decoded ACK frames before checking whether the request ID is outstanding. It must be bounded and reject unknown/unexpected IDs before retaining them.
- `/api/storage/push` still constructs a timestamp-derived BLAKE3 request ID; it is outside the new tracker path.
- Upload still increments `sent_remote` after transport send even when the durable ACK times out, persists planned `plan.placements`, ignores manifest directory/write errors, and can return `status: stored` when the only failure entries are ACK warnings. It must persist only distinct peer-bound durable ACK evidence and fail/mark partial when manifest persistence fails.
- The desktop upload helper and its tests still describe ACKs as “not peer-bound”. That wording is stale for the new upload/repair ACK path, but the UI still correctly avoids claiming independently verified replicas. Update the UI contract only after the backend exposes explicit confirmed and unknown placement counts.

`LocalNodeStore::put` uses the atomic object-write helper (temporary file, file sync and rename). Parent-directory sync is best-effort, and the `durable` bit remains a remote peer attestation, not independent proof of long-term storage. Read-back, restart, source-loss and repair tests are still required.

The latest CI for a80b923 did not run the Rust test suite: formatting failed first on both Linux and Windows. The cross-platform packaging workflow did pass all six target jobs; this is build evidence, not remote-storage or clean-device acceptance. See the 2026-12-16 development log and readiness gates for exact run links.


## Current main audit — 2026-12-17 (source head `fccd357`)

The four-part UI-100 sync adds source for direct/prekey one-to-one E2E, group sender-key E2E, NAT hole-punch attempts, account aggregation, contribution receipts and testnet wallet transfers. It also adds a three-process source-loss storage recovery test and changes economy/ledger snapshots to `core::storage::atomic_write`. These are source-presence statements only: current main has no CI workflows and none of the new Rust tests has been executed in this run.

Messenger security and delivery contract:
- The sender reports `sent` after transport send; current E2E envelopes do not receive a recipient ACK. The earlier `awe.messenger.ack.v1` correlation path is not present in current `main.rs`.
- The identity-sealed `open_message` path verifies AEAD and sender signature but has no persistent replay state. The Node receiver deduplicates only by outer ID in its in-memory log; it does not bind the outer ID to the ciphertext hash.
- The prekey path removes a one-time secret before ciphertext authentication, and the dispatcher persists the mutated state even when opening fails. This permits prekey exhaustion by invalid messages. `MessengerE2e::save` logs persistence errors but returns no `Result`, so the caller cannot require durable key consumption.
- `messenger-e2e.json` serializes prekey and group-chain secrets as JSON. Atomic replacement protects file integrity against partial writes, but this module does not encrypt those secrets at rest.

Storage and economy:
- The three-process `three_node_remote_only_storage_recovery` test is now present: it removes the source node's local shard objects, restarts it, and attempts reconstruction from remote shards. Until this test runs successfully on current main, remote-only durability remains unverified.
- `save_economy` and `save_ledger` now use the core atomic-write helper. Failure-injection and restart recovery still need execution.

Platform lifecycle:
- Tauri currently spawns the node sidecar without retaining its child handle.
- Android declares external native lifecycle methods, but the current repository tree has no matching Rust JNI exports.
- Windows/Linux platform modules currently generate service commands/unit templates; clean install/start/stop/upgrade/uninstall remain unverified.

Repository/CI:
- `.github/workflows` is absent on current main. Seven workflow files present at `a80b923` were removed in the merge recorded by `fb3d061`. The historical Actions runs therefore do not validate `fccd357`.
- `apps/awe-node/src/main.rs` is approximately 880 KB and 18,583 lines; further feature work should extract route/domain modules instead of increasing this file.

Do not label any of these source additions compiled, integration-tested, independent-device-tested or release-verified until repeatable evidence is attached to the exact main commit.
