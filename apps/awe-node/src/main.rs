mod economy_api;
mod messenger_e2e;
mod native_ui;
use anyhow::{Context, Result};
use awep2p_core::coin_transfer::{TransferError, TransferLedger, TransferReceipt, TRANSFER_STATUS};
use awep2p_core::contribution_accounting::{
    compute_accrual, AccrualBreakdown, AccrualRates, ContributionAccountingError,
    ContributionLedger, ContributionMeasurement, NETWORK_LABEL, PAYOUT_STATUS,
};
use awep2p_core::contribution_receipt::{
    ContributionReceipt, ReceiptError, ReceiptStore, VerifierKind,
};
use awep2p_core::data_plane::{
    ManifestAckStatus, StorageManifestAck, StorageManifestTransfer, StorageShardAck,
    StorageShardRequest, StorageShardTransfer, MAX_MANIFEST_ACK_REASON_BYTES, STORAGE_STREAM,
};
use awep2p_core::federation::{
    self, AweNetConfig, AweNodeConfig, DataCentreConfig, DataGroupConfig,
};
use awep2p_core::founder_guard::FounderGuard;
use awep2p_core::host::{AweHost, HostPolicy};
use awep2p_core::identity::{AweId, AweSecret, Identity, LocalVault, Username};
use awep2p_core::lan_mesh::LanPeerBeacon;
use awep2p_core::marketplace_sync::{
    self as marketplace_sync, RemoteCatalog, MARKETPLACE_SYNC_STREAM,
};
use awep2p_core::messenger::{
    format_uid, open_message, open_message_prekey, seal_message, seal_message_prekey,
    GroupReceiverState, GroupSealedMessage, GroupSenderKeyDistribution, GroupSenderState,
    PrekeyBundle, PrekeySealedMessage, SealedMessage,
};
use awep2p_core::messenger_runtime::MAX_ENVELOPE_CIPHERTEXT_BYTES;
use awep2p_core::nat_traversal::{NatTraversal, TransportPunchConfig, TransportPunchReport};
use awep2p_core::network::{format_node_descriptor, NetworkError, Node};
use awep2p_core::network_control::{self, NetworkAction, NetworkControlError, NetworkControlPlane};
use awep2p_core::network_control_sync::{
    self as network_control_sync, NetworkControlSyncMessage, SnapshotAck, SnapshotAckStatus,
    SnapshotAssembler, NETWORK_CONTROL_SYNC_STREAM, NETWORK_CONTROL_SYNC_VERSION,
};
use awep2p_core::onebank::{classify_tier, ResourceContribution};
use awep2p_core::onecoin::{OnecoinLedger, OnecoinTransaction, ATOMS_PER_COIN};
use awep2p_core::onecoin_consensus_runtime::{
    consensus_reply_stream, is_consensus_stream, OnecoinConsensusRuntime,
};
use awep2p_core::passkey_store;
use awep2p_core::peer_identity::{self, PEER_IDENTITY_GOSSIP_STREAM};
use awep2p_core::policy::{self, NetworkPolicy};
use awep2p_core::random_id::random_hex_id;
use awep2p_core::receipt_cosign::{
    classify_receipt_trust, decode_transport as decode_cosign_transport,
    encode_transport as encode_cosign_transport, CoSignOutcome, CoSignRequest, CoSignService,
    CoSignTransportMessage, CoSignedReceipt, CoSignedReceiptStore, ReceiptTrustLevel,
    RECEIPT_COSIGN_STREAM,
};
use awep2p_core::reputation::NodeReputation;
use awep2p_core::resource_limits::{
    Admission, ResourceLimits as OwnerResourceLimits, ResourceRequest,
};
use awep2p_core::storage::{
    atomic_write, atomic_write_json_pretty, encode_shards, recover_shards, LocalNodeStore,
    StoragePolicy,
};
use awep2p_core::storage_pending::{
    PendingOperation, PendingState, PendingStorageTracker, RequestId, StorageTransferEvidence,
    DEFAULT_REQUEST_TTL_TICKS,
};
use awep2p_core::store::{AppCapability, Store};
use awep2p_core::supervisor::{PeerSupervisor, SupervisorConfig};
use awep2p_core::transfer_delivery::{
    classify_transfer_trust, decode_transfer_net, encode_transfer_net, AccrualEvidence,
    AttestationVerifyError, DeliveryAckStatus, TransferAttestOutcome, TransferAttestRequest,
    TransferAttestService, TransferAttestation, TransferAttestationStore, TransferDelivery,
    TransferDeliveryAck, TransferNetMessage, TransferTrustLevel, TRANSFER_DELIVERY_STREAM,
};
use awep2p_core::user_auth::{user_login_message, UserLogin, UserLoginError};
use awep2p_core::user_registry::{
    self, UserAccount, UserRegistry, UserRegistryError, UserRole, UserStatus,
};
use awep2p_core::user_registry_replica::UserRegistryReplica;
use awep2p_core::user_registry_sync::{
    self as user_registry_sync, UserRegistrySyncMessage, USER_REGISTRY_SYNC_STREAM,
};
use awep2p_core::verifier_net::{self as verifier_net_store, VerifierNet, VerifierRegistry};
use awep2p_core::verifier_transport::{
    self as verifier_transport, VerifierSide, VERIFIER_TRANSPORT_STREAM,
};
use messenger_e2e::{group_key_id, hex32, receiver_key, MessengerE2e, MessengerE2eState};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const UI_HTML: &str = include_str!("../../awe-desktop/ui/index.html");
const UI_CSS: &str = include_str!("../../awe-desktop/ui/style.css");
const UI_JS: &str = include_str!("../../awe-desktop/ui/app.js");
const ONECOIN_JS: &str = include_str!("../../awe-desktop/ui/onecoin.js");
const ONECOIN_CSS: &str = include_str!("../../awe-desktop/ui/onecoin.css");
const ECONOMY_CSS: &str = include_str!("../../awe-desktop/ui/economy.css");
const AWENETWORK_JS: &str = include_str!("../../awe-desktop/ui/awenetwork.js");
const STOREFRONT_JS: &str = include_str!("../../awe-desktop/ui/storefront.js");
const FOUNDER_JS: &str = include_str!("../../awe-desktop/ui/founder.js");
const QR_JS: &str = include_str!("../../awe-desktop/ui/vendor/qrcode.js");
const I18N_JS: &str = include_str!("../../awe-desktop/ui/i18n.js");
const LAUNCHER_JS: &str = include_str!("../../awe-desktop/ui/launcher.js");
const DEFAULT_UI_ADDR: &str = "127.0.0.1:41800";

type MessengerLog = Arc<Mutex<Vec<serde_json::Value>>>;
type FederationState = Arc<Mutex<AweNetConfig>>;
type StorageState = Arc<LocalNodeStore>;
/// Correlated responses carry their insertion time (unix seconds) so
/// entries nobody consumes can expire instead of leaking bounded capacity.
type PendingAcks = Arc<Mutex<BTreeMap<[u8; 16], (u64, (String, StorageShardAck))>>>;
type PendingShards = Arc<Mutex<BTreeMap<[u8; 16], (u64, StorageShardTransfer)>>>;

/// Correlation key for one manifest-replication ACK wait: the peer expected
/// to acknowledge, the file, and the blake3 hash of the exact manifest
/// bytes sent (all hex). Binding to the manifest hash means an ACK for a
/// different copy of the manifest can never confirm this send.
type ManifestAckKey = (String, String, String);

#[derive(Clone, Debug, PartialEq, Eq)]
enum ManifestAckWait {
    /// Registered before sending; no ACK from the peer yet.
    Waiting,
    /// The peer's validated ACK, kept until expiry so concurrent waiters
    /// for the same peer/file/manifest all observe the same answer.
    Answered(StorageManifestAck),
}

type PendingManifestAcks = Arc<Mutex<BTreeMap<ManifestAckKey, (u64, ManifestAckWait)>>>;
type RemotePlacementOutcome = (
    usize,
    usize,
    Option<serde_json::Value>,
    Option<serde_json::Value>,
);
type RemotePlacementJob = Result<RemotePlacementOutcome, String>;
type RemotePlacementJobs = tokio::task::JoinSet<RemotePlacementJob>;
type GossipPayload = (Vec<u8>, Vec<String>);
type GossipPayloadBatch = Vec<GossipPayload>;
type GossipPayloadPlan = (GossipPayloadBatch, Vec<String>);

/// Manifest ACK waits are created only by a local replicate request (never
/// by inbound frames), so a tight bound is plenty; inbound ACKs that match
/// no waiting entry are dropped instead of occupying capacity.
const MAX_PENDING_MANIFEST_ACKS: usize = 256;

/// How long the replicate endpoint waits for the peer's manifest ACK after
/// the transport accepts the frame, matching the shard-ACK wait. On
/// timeout the delivery is reported unconfirmed, never as stored.
const MANIFEST_ACK_TIMEOUT_SECS: u64 = 5;

fn manifest_ack_key(
    peer_id: &[u8; 32],
    file_id: &[u8; 32],
    manifest_hash: &[u8; 32],
) -> ManifestAckKey {
    (
        hex::encode(peer_id),
        hex::encode(file_id),
        hex::encode(manifest_hash),
    )
}

/// Register (or join) the ACK wait for one manifest replication before the
/// frame is sent, so a fast ACK cannot arrive before anyone is waiting.
/// A stale answered entry from an earlier replication of the same manifest
/// is replaced: confirmation must come from an ACK to this send. Returns
/// false when the bounded map is full, in which case the caller still
/// sends but must report the delivery unconfirmed.
fn register_manifest_ack_wait(
    pending: &mut BTreeMap<ManifestAckKey, (u64, ManifestAckWait)>,
    key: ManifestAckKey,
    now_unix: u64,
) -> bool {
    // Same expiry rule as prune_expired_pending, inlined because that
    // helper is keyed by request ID.
    pending.retain(|_, (inserted_at, _)| {
        now_unix.saturating_sub(*inserted_at) <= PENDING_RESPONSE_TTL_SECS
    });
    match pending.get(&key) {
        Some((_, ManifestAckWait::Waiting)) => true,
        Some((_, ManifestAckWait::Answered(_))) => {
            pending.insert(key, (now_unix, ManifestAckWait::Waiting));
            true
        }
        None if pending.len() < MAX_PENDING_MANIFEST_ACKS => {
            pending.insert(key, (now_unix, ManifestAckWait::Waiting));
            true
        }
        None => false,
    }
}

/// Record an inbound manifest ACK. Only an ACK that verifies, whose claimed
/// sender is the transport-authenticated sender, and that matches a
/// currently waiting replication is stored; anything else (unknown,
/// wrong-peer, wrong-manifest, duplicate after answering) is dropped so
/// peers cannot fill the bounded map or overwrite a waiter's answer.
fn record_manifest_ack(
    pending: &mut BTreeMap<ManifestAckKey, (u64, ManifestAckWait)>,
    ack: StorageManifestAck,
    transport_sender: &[u8; 32],
    now_unix: u64,
) -> bool {
    if ack.verify().is_err() || ack.sender != *transport_sender {
        return false;
    }
    let key = manifest_ack_key(transport_sender, &ack.file_id, &ack.manifest_hash);
    match pending.get_mut(&key) {
        Some(entry @ (_, ManifestAckWait::Waiting)) => {
            *entry = (now_unix, ManifestAckWait::Answered(ack));
            true
        }
        _ => false,
    }
}

/// The peer's ACK for a registered wait, once it has arrived.
fn manifest_ack_answer(
    pending: &BTreeMap<ManifestAckKey, (u64, ManifestAckWait)>,
    key: &ManifestAckKey,
) -> Option<StorageManifestAck> {
    match pending.get(key) {
        Some((_, ManifestAckWait::Answered(ack))) => Some(ack.clone()),
        _ => None,
    }
}

/// Await the peer's manifest ACK with a bounded timeout, polling like the
/// shard-ACK consumers. `None` on timeout: the caller must report the
/// delivery unconfirmed (the peer may be an older node that never ACKs,
/// may have dropped the frame, or may simply be slow).
async fn wait_for_manifest_ack(
    pending: &PendingManifestAcks,
    key: &ManifestAckKey,
    timeout: std::time::Duration,
) -> Option<StorageManifestAck> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(pending) = pending.lock() {
            if let Some(ack) = manifest_ack_answer(&pending, key) {
                return Some(ack);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Distinct remote placement nodes a manifest should be auto-replicated
/// to after `/api/storage/put`: every non-local node named in the shard
/// placement plan that is still a known peer, deduplicated in plan
/// order. Unknown or local nodes are skipped, never invented.
fn manifest_replication_targets(
    placement_nodes: &[String],
    local_id: &str,
    peer_ids: &std::collections::BTreeMap<String, [u8; 32]>,
) -> Vec<(String, [u8; 32])> {
    let mut targets: Vec<(String, [u8; 32])> = Vec::new();
    for node in placement_nodes {
        if node == local_id || targets.iter().any(|(name, _)| name == node) {
            continue;
        }
        if let Some(peer_id) = peer_ids.get(node) {
            targets.push((node.clone(), *peer_id));
        }
    }
    targets
}

/// Send one manifest to one peer and await its bound ACK. The returned
/// JSON is honest by construction: `confirmed:true` only for an
/// accepted/already_present ACK from the transport-authenticated peer
/// within the bounded wait; rejection, timeout, a full ACK-wait map and
/// transport failure all report `confirmed:false` with the reason.
async fn replicate_manifest_to_peer(
    node: &Node,
    pending_manifest_acks: &PendingManifestAcks,
    peer_id: [u8; 32],
    file_id: [u8; 32],
    manifest_json: String,
) -> serde_json::Value {
    let recipient = hex::encode(peer_id);
    let transfer = StorageManifestTransfer::new(
        *node.identity.public.awe_id.as_bytes(),
        file_id,
        manifest_json,
    );
    if let Err(error) = transfer.verify() {
        return serde_json::json!({"recipient": recipient, "status": "error",
            "confirmed": false, "error": error});
    }
    let manifest_hash = *blake3::hash(transfer.manifest_json.as_bytes()).as_bytes();
    let ack_key = manifest_ack_key(&peer_id, &file_id, &manifest_hash);
    let registered = pending_manifest_acks
        .lock()
        .map(|mut pending| register_manifest_ack_wait(&mut pending, ack_key.clone(), now_unix()))
        .unwrap_or(false);
    let bytes = match serde_json::to_vec(&transfer) {
        Ok(bytes) => bytes,
        Err(error) => {
            return serde_json::json!({"recipient": recipient, "status": "error",
                "confirmed": false, "error": error.to_string()});
        }
    };
    match node.send_to_peer(&peer_id, STORAGE_STREAM, bytes).await {
        Err(error) => serde_json::json!({"recipient": recipient, "status": "error",
            "confirmed": false, "error": error.to_string()}),
        Ok(rtt) => {
            let ack = if registered {
                wait_for_manifest_ack(
                    pending_manifest_acks,
                    &ack_key,
                    std::time::Duration::from_secs(MANIFEST_ACK_TIMEOUT_SECS),
                )
                .await
            } else {
                None
            };
            match ack {
                Some(ack) if ack.is_confirmation() => {
                    let ack_status = match ack.status {
                        ManifestAckStatus::Accepted => "accepted",
                        ManifestAckStatus::AlreadyPresent => "already_present",
                        ManifestAckStatus::Rejected => "rejected",
                    };
                    serde_json::json!({"recipient": recipient, "status": "sent",
                        "confirmed": true, "ack_status": ack_status,
                        "rtt_ms": rtt.as_millis()})
                }
                Some(ack) => serde_json::json!({"recipient": recipient,
                    "status": "rejected", "confirmed": false,
                    "ack_status": "rejected", "ack_reason": ack.reason,
                    "rtt_ms": rtt.as_millis()}),
                None => serde_json::json!({"recipient": recipient, "status": "sent",
                    "confirmed": false,
                    "ack_status": if registered { "timeout" } else { "unavailable" },
                    "rtt_ms": rtt.as_millis()}),
            }
        }
    }
}

/// Hard bounds for the dispatcher's response-correlation maps. ACK frames are
/// small, so they share the pending-storage tracker's 4096-request ceiling.
/// Shard transfers carry payloads (up to the 4 MiB request cap), so their map
/// is bounded far tighter. Without these bounds any peer could grow either
/// map without limit by sending frames with arbitrary request IDs.
const MAX_PENDING_ACKS: usize = 4096;
const MAX_PENDING_SHARDS: usize = 256;

/// Insert a correlated response without ever growing `pending` past `max`.
/// Rejection semantics: a duplicate request ID keeps the first response
/// (one-use correlation; a later frame cannot overwrite the waiter's answer)
/// and, when full, the new frame is dropped rather than evicting a waiting
/// entry — eviction would let a flooding peer flush legitimate responses.
/// Returns true only when the value was stored.
fn insert_pending_bounded<V>(
    pending: &mut BTreeMap<[u8; 16], V>,
    request_id: [u8; 16],
    value: V,
    max: usize,
) -> bool {
    if pending.contains_key(&request_id) || pending.len() >= max {
        return false;
    }
    pending.insert(request_id, value);
    true
}

/// How long a correlated response may wait for its consumer. Every waiter
/// (upload/download/repair) polls for 5s, so 30s is generous headroom for
/// scheduling delays while still reclaiming capacity promptly.
const PENDING_RESPONSE_TTL_SECS: u64 = 30;

/// Drop correlated responses older than `ttl_secs`. Without this, a
/// response arriving after its waiter timed out — or a push ACK, which
/// has no waiter at all — occupied bounded map capacity forever: 4096
/// stray ACKs or 256 late shard transfers permanently filled the maps
/// and every later legitimate response was dropped until restart.
/// Returns how many entries were pruned. A backwards clock step prunes
/// nothing (`saturating_sub`).
fn prune_expired_pending<V>(
    pending: &mut BTreeMap<[u8; 16], (u64, V)>,
    now_unix: u64,
    ttl_secs: u64,
) -> usize {
    let before = pending.len();
    pending.retain(|_, (inserted_at, _)| now_unix.saturating_sub(*inserted_at) <= ttl_secs);
    before - pending.len()
}

/// Hard bounds for state a remote peer can grow through stream 100
/// (messenger / groups / channels). Every list below was previously an
/// unbounded `push`, so any authenticated peer could grow node memory
/// without limit with small repeated frames.
const MAX_MESSENGER_LOG_ENTRIES: usize = 4096;
const MAX_COMMUNITY_GROUPS: usize = 512;
const MAX_COMMUNITY_CHANNELS: usize = 512;
const MAX_COMMUNITY_MESSAGES: usize = 4096;
const MAX_COMMUNITY_MEMBERS: usize = 4096;

/// Append to a peer-growable JSON list without exceeding `max`. When full
/// the new entry is dropped rather than evicting existing history, so a
/// flood cannot flush legitimate messages/groups out of local state.
fn push_json_bounded(
    list: &mut Vec<serde_json::Value>,
    item: serde_json::Value,
    max: usize,
) -> bool {
    if list.len() >= max {
        return false;
    }
    list.push(item);
    true
}

/// Bounded append for group/channel messages, deduplicated by message
/// `id`: channel publish deliberately delivers both a channel event and a
/// messenger fallback carrying the same message, and retransmits must not
/// duplicate it in history.
fn push_community_message_bounded(
    list: &mut Vec<serde_json::Value>,
    item: serde_json::Value,
) -> bool {
    if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
        if !id.is_empty()
            && list
                .iter()
                .any(|existing| existing.get("id").and_then(|v| v.as_str()) == Some(id))
        {
            return false;
        }
    }
    push_json_bounded(list, item, MAX_COMMUNITY_MESSAGES)
}

/// A peer-supplied group/channel object must not smuggle unbounded member
/// or message arrays inside a single upsert frame.
fn community_object_within_bounds(object: &serde_json::Value, members_key: &str) -> bool {
    let members_ok = object
        .get(members_key)
        .and_then(|v| v.as_array())
        .map(|a| a.len() <= MAX_COMMUNITY_MEMBERS)
        .unwrap_or(true);
    let messages_ok = object
        .get("messages")
        .and_then(|v| v.as_array())
        .map(|a| a.len() <= MAX_COMMUNITY_MESSAGES)
        .unwrap_or(true);
    members_ok && messages_ok
}

/// Stream-100 envelopes name their recipient as a UID (`format_uid`) or a
/// raw hex AWE-ID. Only envelopes addressed to this node may enter the
/// local messenger/call log; otherwise any peer could inject messages
/// purporting to be for someone else into this node's history.
fn recipient_is_local(recipient: &str, local_awe_id: &[u8; 32]) -> bool {
    recipient == format_uid(local_awe_id)
        || recipient.eq_ignore_ascii_case(&hex::encode(local_awe_id))
}

type PendingStorageTrackerState = Arc<Mutex<PendingStorageTracker>>;

/// Issue the request ID for an `/api/storage/push` transfer through the
/// bounded pending-storage tracker, exactly like the upload/download/repair
/// paths: CSPRNG (OS entropy via `RequestId::generate`), bound to the
/// expected recipient peer, file, shard and payload hash, one-use. The push
/// handler previously derived the ID from
/// `blake3(file_id:shard_index:now_unix())`, which is predictable to anyone
/// who knows the file and approximate time and collides for two pushes of
/// the same shard within one second. Returns `None` (fail closed) when the
/// tracker is poisoned, full, or entropy is unavailable.
fn tracked_push_request_id(
    tracker: &PendingStorageTrackerState,
    peer_id: &[u8; 32],
    file_id: [u8; 32],
    shard_index: u32,
    payload: &[u8],
) -> Option<[u8; 16]> {
    tracker.lock().ok().and_then(|mut tracker| {
        tracker
            .open(
                now_unix(),
                DEFAULT_REQUEST_TTL_TICKS,
                &hex::encode(peer_id),
                PendingOperation::Upload,
                file_id,
                shard_index,
                *blake3::hash(payload).as_bytes(),
            )
            .ok()
            .map(|request| request.request_id.0)
    })
}

/// Withdraw a tracked request whose frame definitively never left this
/// node (serialization failure, or the send task was never scheduled), so
/// it does not dangle in the bounded tracker until its deadline. Never
/// call this after a send attempt: a failed `send_to_peer` may still have
/// delivered the frame, and cancelling would reject its legitimate ACK.
/// Returns false (no-op) for unknown/terminal IDs or a poisoned lock.
fn cancel_tracked_request(tracker: &PendingStorageTrackerState, request_id: &[u8; 16]) -> bool {
    tracker
        .lock()
        .map(|mut tracker| tracker.cancel(&RequestId(*request_id)))
        .unwrap_or(false)
}

/// Whether an inbound ACK could still validate against the tracker: the
/// request exists, is still `Waiting`, expects a durable ACK (not a
/// `Download`, which expects shard bytes), and the transport-authenticated
/// sender is the expected peer. The dispatcher must check this before
/// inserting into `PendingAcks`; otherwise any peer could fill the
/// bounded map with ACKs for arbitrary unknown request IDs that no
/// consumer will ever remove, starving legitimate ACKs. The consumer
/// still performs the full one-use `record_ack` validation (content,
/// durability, deadline) — this gate only protects correlation capacity.
/// The tracker lock is released before the caller locks `PendingAcks`,
/// matching the consumers' lock order (acks, then tracker).
fn ack_is_expected(
    tracker: &PendingStorageTrackerState,
    request_id: &[u8; 16],
    sender_peer: &str,
) -> bool {
    tracker
        .lock()
        .map(|tracker| {
            tracker.get(&RequestId(*request_id)).is_some_and(|request| {
                request.state == PendingState::Waiting
                    && request.operation != PendingOperation::Download
                    && request.expected_peer == sender_peer
            })
        })
        .unwrap_or(false)
}

/// Try to deliver an inbound shard transfer to the waiter of the
/// `Download` request it answers. Returns `None` when the transfer was
/// correlated (tracker request consumed one-use) and queued in
/// `PendingShards` for its consumer; returns the transfer back when it
/// was not delivered — unknown/wrong-peer/wrong-content/expired/replayed
/// (an ordinary unsolicited inbound upload), a poisoned lock, or no
/// correlation capacity — so the caller can still persist it through
/// the inbound-upload path instead of dropping the bytes.
///
/// Capacity is checked (after pruning expired entries) while holding
/// the `PendingShards` lock, and the tracker request is consumed only
/// once delivery is guaranteed. The dispatcher previously called
/// `record_transfer` first and inserted afterwards: when the bounded
/// map was full (256 unconsumed responses), the one-use request was
/// already consumed, the shard was neither delivered nor stored, and
/// the waiter timed out with no way for a retransmit to ever match.
/// Lock order is pending-then-tracker, matching the ACK consumers.
fn correlate_shard_transfer(
    pending_shards: &PendingShards,
    tracker: &PendingStorageTrackerState,
    transfer: StorageShardTransfer,
    sender_peer: &str,
    now_unix: u64,
) -> Option<StorageShardTransfer> {
    let Ok(mut pending) = pending_shards.lock() else {
        return Some(transfer);
    };
    prune_expired_pending(&mut pending, now_unix, PENDING_RESPONSE_TTL_SECS);
    if pending.contains_key(&transfer.request_id) || pending.len() >= MAX_PENDING_SHARDS {
        return Some(transfer);
    }
    let evidence = StorageTransferEvidence {
        file_id: transfer.file_id,
        shard_index: u32::from(transfer.shard_index),
        object_hash: transfer.payload_hash,
    };
    let correlated = tracker
        .lock()
        .map(|mut tracker| {
            tracker
                .record_transfer(
                    now_unix,
                    &RequestId(transfer.request_id),
                    sender_peer,
                    &evidence,
                )
                .is_ok()
        })
        .unwrap_or(false);
    if !correlated {
        return Some(transfer);
    }
    // Capacity and absence of a duplicate were verified above under
    // this same lock, so the bounded insert cannot refuse.
    let request_id = transfer.request_id;
    let stored = insert_pending_bounded(
        &mut pending,
        request_id,
        (now_unix, transfer),
        MAX_PENDING_SHARDS,
    );
    debug_assert!(stored);
    None
}

type PolicyState = Arc<Mutex<NetworkPolicy>>;

/// Read runtime policy without silently replacing a poisoned policy with permissive defaults.
/// A poisoned policy lock disables policy-controlled operations until restart/recovery.
fn current_policy(state: &PolicyState) -> NetworkPolicy {
    match state.lock() {
        Ok(policy) => policy.clone(),
        Err(_) => NetworkPolicy {
            enabled: false,
            ..NetworkPolicy::default()
        },
    }
}

type CommunityState = Arc<Mutex<serde_json::Value>>;
type ConsensusState = Arc<Mutex<Option<OnecoinConsensusRuntime>>>;
type OnecoinLedgerState = Arc<Mutex<OnecoinLedger>>;
type ContributionState = Arc<Mutex<ResourceContribution>>;
type ResourceLimitsState = Arc<Mutex<OwnerResourceLimits>>;

/// Current owner limits; a poisoned lock fails closed (sharing disabled),
/// never falls back to permissive defaults.
fn current_resource_limits(state: &ResourceLimitsState) -> OwnerResourceLimits {
    state
        .lock()
        .map(|limits| *limits)
        .unwrap_or_else(|_| OwnerResourceLimits::disabled())
}

/// Task-admission decision surface: pure and testable. Returns the HTTP
/// status and JSON body for an admission request under the owner's limits.
fn resource_admission_response(
    limits: &OwnerResourceLimits,
    request: &ResourceRequest,
) -> (&'static str, String) {
    match limits.admit(request) {
        Admission::Admitted => (
            "200 OK",
            serde_json::json!({"status":"admitted","admitted":true}).to_string(),
        ),
        Admission::SharingDisabled => (
            "403 Forbidden",
            serde_json::json!({"status":"rejected","admitted":false,
                "reason":"sharing_disabled_by_owner"})
            .to_string(),
        ),
        Admission::ExceedsCap(dimension) => (
            "403 Forbidden",
            serde_json::json!({"status":"rejected","admitted":false,
                "reason":"exceeds_owner_cap","dimension":dimension})
            .to_string(),
        ),
    }
}
type ContributionAccountingState = Arc<Mutex<ContributionLedger>>;
/// Signed contribution receipts. A corrupt existing store file
/// fails closed (endpoints 500) instead of silently reporting zero
/// receipts and losing signed history.
type ContributionReceiptsState = Arc<Mutex<Result<ReceiptStore, String>>>;

fn load_contribution_receipts(path: &Path) -> Result<ReceiptStore, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<ReceiptStore>(&bytes)
            .map_err(|e| format!("contribution receipt store is corrupt: {e}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ReceiptStore::new()),
        Err(error) => Err(format!("contribution receipt store unreadable: {error}")),
    }
}
/// Remote co-signing state: the verifier-side replay/entry memory
/// and the contributor-side store of network-verified co-signed
/// receipts, persisted together. A corrupt file fails closed at
/// the endpoints, never silently emptied (forgetting replay
/// history would reopen the replay window).
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct ContributionCoSignNodeState {
    #[serde(default)]
    service: CoSignService,
    #[serde(default)]
    store: CoSignedReceiptStore,
}
type ContributionCoSignState = Arc<Mutex<Result<ContributionCoSignNodeState, String>>>;
/// Co-sign outcomes delivered by the peer transport, keyed by
/// request id: (authenticated sender hex, inserted-at, outcome).
/// The requesting handler polls this; entries expire and the map
/// is bounded, so an unsolicited outcome settles nothing.
type CoSignPendingState = Arc<Mutex<BTreeMap<String, (String, u64, CoSignOutcome)>>>;

fn load_contribution_cosign(path: &Path) -> Result<ContributionCoSignNodeState, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<ContributionCoSignNodeState>(&bytes)
            .map_err(|e| format!("contribution co-sign store is corrupt: {e}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(ContributionCoSignNodeState::default())
        }
        Err(error) => Err(format!("contribution co-sign store unreadable: {error}")),
    }
}
/// Wallet-to-wallet testnet coin transfers (signed receipts issued
/// and imported). A corrupt existing store file fails closed
/// (endpoints 500) instead of silently reporting an empty history —
/// forgetting a sent receipt would resurrect spent testnet atoms.
type CoinTransferState = Arc<Mutex<Result<TransferLedger, String>>>;

fn load_coin_transfers(path: &Path) -> Result<TransferLedger, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<TransferLedger>(&bytes)
            .map_err(|e| format!("coin transfer store is corrupt: {e}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(TransferLedger::new()),
        Err(error) => Err(format!("coin transfer store unreadable: {error}")),
    }
}
/// Transfer network state: the verifier-side attestation service
/// (replay memory + cumulative attested-sent totals per sender)
/// and the store of network-verified attestations this node
/// holds, persisted together. A corrupt file fails closed at the
/// endpoints, never silently emptied (forgetting cumulative
/// attested totals would let the same accrual be attested twice).
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct TransferNetNodeState {
    #[serde(default)]
    service: TransferAttestService,
    #[serde(default)]
    store: TransferAttestationStore,
}
type TransferNetState = Arc<Mutex<Result<TransferNetNodeState, String>>>;
/// Delivery acks and attestation outcomes delivered by the peer
/// transport, keyed `ack:<transfer_id>` / `attest:<request_id>`:
/// (authenticated sender hex, inserted-at, message). The waiting
/// handler polls this; entries expire and the map is bounded, so
/// an unsolicited ack/outcome settles nothing.
enum TransferNetPending {
    Ack(Box<TransferDeliveryAck>),
    Outcome(Box<TransferAttestOutcome>),
}
type TransferNetPendingState = Arc<Mutex<BTreeMap<String, (String, u64, TransferNetPending)>>>;

fn load_transfer_net(path: &Path) -> Result<TransferNetNodeState, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<TransferNetNodeState>(&bytes)
            .map_err(|e| format!("transfer attestation store is corrupt: {e}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(TransferNetNodeState::default())
        }
        Err(error) => Err(format!("transfer attestation store unreadable: {error}")),
    }
}
type BytesServedCounter = Arc<AtomicU64>;

/// 33ID one-account root identity for this node, persisted in the
/// data dir so the account ID is stable across restarts. The secret
/// never leaves this file: the manifest carries only public keys and
/// signatures. A corrupt/unreadable existing file fails closed
/// (endpoint 500) instead of silently minting a new account.
type AccountRootState = Arc<Result<Identity, String>>;
/// NAT traversal state (STUN discovery + hole punch). In-memory only:
/// a restart honestly returns to idle/unknown, never a stale success.
type NatState = Arc<Mutex<NatTraversal>>;

fn load_or_create_account_root(path: &Path) -> Result<Identity, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                format!("account root file is corrupt, refusing to replace it: {e}")
            })?;
            let secret_hex = value
                .get("secret_hex")
                .and_then(|v| v.as_str())
                .ok_or("account root file missing secret_hex, refusing to replace it")?;
            let secret = hex::decode(secret_hex)
                .map_err(|_| "account root secret is not hex, refusing to replace it")?;
            let secret: [u8; 32] = secret
                .try_into()
                .map_err(|_| "account root secret is not 32 bytes, refusing to replace it")?;
            let username = Username::new("account-root".to_string()).map_err(|e| e.to_string())?;
            Ok(Identity::from_secret(username, secret))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let username = Username::new("account-root".to_string()).map_err(|e| e.to_string())?;
            let identity = Identity::generate(username);
            let body = serde_json::json!({
                "kind": "awenet-account-root-v1",
                "secret_hex": hex::encode(identity.export_secret()),
            });
            awep2p_core::storage::atomic_write(
                path,
                &serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("account root persist failed: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("account root chmod 0600 failed: {e}"))?;
            }
            Ok(identity)
        }
        Err(error) => Err(format!("account root read failed: {error}")),
    }
}

/// `GET /api/account/aggregation`: signed 33ID account-aggregation
/// manifest v1 for this node (AWENET enrolled under the persisted
/// account root; other projects honestly missing until their keys
/// consent). Status is linked-local-only, approved 0 -- this is not
/// authentication and grants nothing.
fn account_aggregation_response(
    account_root: &AccountRootState,
    node_identity: &Identity,
    now_epoch: i64,
) -> (&'static str, String) {
    let root = match account_root.as_ref() {
        Ok(root) => root,
        Err(error) => {
            return (
                "500 Internal Server Error",
                serde_json::json!({"status":"error","error":error}).to_string(),
            )
        }
    };
    match awep2p_core::account_aggregation::build_awenet_account_manifest(
        root,
        node_identity,
        &["storage", "messenger"],
        now_epoch,
        3600,
    ) {
        Ok(manifest) => ("200 OK", manifest.to_string()),
        Err(error) => (
            "500 Internal Server Error",
            serde_json::json!({"status":"error","error":error}).to_string(),
        ),
    }
}

fn account_error(status: &'static str, error: String) -> (&'static str, String) {
    (
        status,
        serde_json::json!({"status":"error","error":error}).to_string(),
    )
}

fn account_root_or_500(
    account_root: &AccountRootState,
) -> Result<&Identity, (&'static str, String)> {
    account_root
        .as_ref()
        .as_ref()
        .map_err(|error| account_error("500 Internal Server Error", error.clone()))
}

/// `POST /api/account/enrollment/invite` {project, ttl_sec?}: holder
/// side of the 33ID enrollment exchange. The persisted account root
/// signs an invite asking that project's identity to consent to
/// link; AWENET's holder enrollment for the same nonce/window rides
/// alongside for the later countersign. linked-local-only, approved
/// 0 -- an invite enrolls nothing by itself.
fn account_enrollment_invite_response(
    account_root: &AccountRootState,
    node_identity: &Identity,
    body: &serde_json::Value,
    now_epoch: i64,
) -> (&'static str, String) {
    let root = match account_root_or_500(account_root) {
        Ok(root) => root,
        Err(response) => return response,
    };
    let Some(obj) = body.as_object() else {
        return account_error("400 Bad Request", "invite request must be an object".into());
    };
    if obj.keys().any(|k| k != "project" && k != "ttl_sec") {
        return account_error(
            "400 Bad Request",
            "invite request fields are closed: project, ttl_sec".into(),
        );
    }
    let Some(project) = obj.get("project").and_then(|v| v.as_str()) else {
        return account_error("400 Bad Request", "project is required".into());
    };
    let ttl_sec = match obj.get("ttl_sec") {
        None => 1800,
        Some(v) => match v.as_i64() {
            Some(ttl) => ttl,
            None => return account_error("400 Bad Request", "ttl_sec must be an integer".into()),
        },
    };
    match awep2p_core::account_aggregation::create_awenet_invite_with_holder(
        root,
        node_identity,
        project,
        &["storage", "messenger"],
        now_epoch,
        ttl_sec,
    ) {
        Ok((invite, holder_enrollment)) => (
            "200 OK",
            serde_json::json!({
                "invite": invite,
                "holder_enrollment": holder_enrollment,
                "status": "linked-local-only",
                "approval": "not-approved",
                "note": "Give the bare invite object to the invited program; keep holder_enrollment for the countersign. linked-local-only: not approval, not authentication.",
            })
            .to_string(),
        ),
        Err(error) => account_error("400 Bad Request", error),
    }
}

/// `POST /api/account/enrollment/bundle` {invite, announcement}:
/// invited side. Verifies the invite (account-root signature,
/// window, project AWENET, linked-local-only) and this node's
/// covering announcement, then the node key signs the link consent.
/// Forged/expired/wrong-project invites get no consent.
fn account_enrollment_bundle_response(
    node_identity: &Identity,
    body: &serde_json::Value,
    now_epoch: i64,
) -> (&'static str, String) {
    let Some(obj) = body.as_object() else {
        return account_error("400 Bad Request", "bundle request must be an object".into());
    };
    if obj.keys().any(|k| k != "invite" && k != "announcement") {
        return account_error(
            "400 Bad Request",
            "bundle request fields are closed: invite, announcement".into(),
        );
    }
    let (Some(invite), Some(announcement)) = (obj.get("invite"), obj.get("announcement")) else {
        return account_error(
            "400 Bad Request",
            "invite and announcement are required (announce first via GET /api/identity/announcement, before the holder issues the invite)".into(),
        );
    };
    if invite.get("project").and_then(|v| v.as_str()) != Some("AWENET") {
        return account_error(
            "400 Bad Request",
            "invite is not for AWENET; refusing to consent for another program".into(),
        );
    }
    match awep2p_core::account_aggregation::create_enrollment_bundle(
        node_identity,
        announcement,
        invite,
        now_epoch,
    ) {
        Ok(bundle) => ("200 OK", bundle.to_string()),
        Err(error) => account_error("400 Bad Request", error),
    }
}

/// `POST /api/account/enrollment/assemble`
/// {invite, bundle, holder_enrollments}: holder countersign. The
/// invite must name this node's account root; bundle and holder
/// enrollments are fully re-verified before the root signs the
/// enrollment list. The result enrolls every consenting program in
/// one manifest; the rest stay honestly missing, approved 0.
fn account_enrollment_assemble_response(
    account_root: &AccountRootState,
    body: &serde_json::Value,
    now_epoch: i64,
) -> (&'static str, String) {
    let root = match account_root_or_500(account_root) {
        Ok(root) => root,
        Err(response) => return response,
    };
    let Some(obj) = body.as_object() else {
        return account_error(
            "400 Bad Request",
            "assemble request must be an object".into(),
        );
    };
    if obj
        .keys()
        .any(|k| k != "invite" && k != "bundle" && k != "holder_enrollments")
    {
        return account_error(
            "400 Bad Request",
            "assemble request fields are closed: invite, bundle, holder_enrollments".into(),
        );
    }
    let (Some(invite), Some(bundle), Some(holder)) = (
        obj.get("invite"),
        obj.get("bundle"),
        obj.get("holder_enrollments").and_then(|v| v.as_array()),
    ) else {
        return account_error(
            "400 Bad Request",
            "invite, bundle and holder_enrollments (array) are required".into(),
        );
    };
    match awep2p_core::account_aggregation::assemble_account_manifest(
        root, invite, bundle, holder, now_epoch,
    ) {
        Ok(manifest) => ("200 OK", manifest.to_string()),
        Err(error) => account_error("400 Bad Request", error),
    }
}

/// `POST /api/account/holder-consent` {manifest, ttl_sec?}: holder
/// approval step. The persisted account root approves exactly the
/// enrollments of exactly one manifest it issued (fully re-verified
/// in core before signing; foreign/tampered/expired/already-approved
/// manifests get no consent). Result is holder-approved-local-only:
/// not third-party or governance approval, not authentication.
fn account_holder_consent_response(
    account_root: &AccountRootState,
    body: &serde_json::Value,
    now_epoch: i64,
) -> (&'static str, String) {
    let root = match account_root_or_500(account_root) {
        Ok(root) => root,
        Err(response) => return response,
    };
    let Some(obj) = body.as_object() else {
        return account_error(
            "400 Bad Request",
            "holder-consent request must be an object".into(),
        );
    };
    if obj.keys().any(|k| k != "manifest" && k != "ttl_sec") {
        return account_error(
            "400 Bad Request",
            "holder-consent request fields are closed: manifest, ttl_sec".into(),
        );
    }
    let Some(manifest) = obj.get("manifest") else {
        return account_error("400 Bad Request", "manifest is required".into());
    };
    let ttl_sec = match obj.get("ttl_sec") {
        None => None,
        Some(v) => match v.as_i64() {
            Some(ttl) => Some(ttl),
            None => {
                return account_error(
                    "400 Bad Request",
                    "ttl_sec must be an integer number of seconds".into(),
                )
            }
        },
    };
    match awep2p_core::account_aggregation::approve_account_manifest(
        root, manifest, now_epoch, ttl_sec,
    ) {
        Ok(approved) => ("200 OK", approved.to_string()),
        Err(error) => account_error("400 Bad Request", error),
    }
}

/// In-memory baseline for the current measured-contribution period.
/// `stored_bytes_at_period_start` is the confirmed on-disk gauge when
/// the period opened; accrual uses the minimum of the opening and
/// current gauges so bytes stored only at the end of a period cannot
/// claim the whole period. `None` (opening scan failed) fails closed.
#[derive(Clone, Copy)]
struct ContributionMeter {
    period_start_unix: u64,
    bytes_served_baseline: u64,
    stored_bytes_at_period_start: Option<u64>,
}
type ContributionMeterState = Arc<Mutex<ContributionMeter>>;

fn contribution_measurement(
    meter: &ContributionMeter,
    stored_bytes_now: u64,
    bytes_served_counter: u64,
    now: u64,
) -> ContributionMeasurement {
    ContributionMeasurement {
        period_start_unix: meter.period_start_unix,
        period_end_unix: now,
        stored_bytes_confirmed: meter
            .stored_bytes_at_period_start
            .map(|opening| opening.min(stored_bytes_now)),
        bytes_served: bytes_served_counter.checked_sub(meter.bytes_served_baseline),
        uptime_seconds: now.checked_sub(meter.period_start_unix),
    }
}

/// Honest contribution response: measured values, the accrual they
/// would earn, and explicit testnet / not-paid labeling. There is
/// deliberately no balance field: accrual is accounting, not money,
/// and settlement requires the multi-signal verifier path.
fn contribution_response_json(
    node_hex: &str,
    measurement: &ContributionMeasurement,
    preview: &Result<AccrualBreakdown, ContributionAccountingError>,
    ledger: &ContributionLedger,
) -> serde_json::Value {
    let recent: Vec<&awep2p_core::contribution_accounting::AccrualEntry> =
        ledger.entries().iter().rev().take(20).collect();
    serde_json::json!({
        "node": node_hex,
        "network": NETWORK_LABEL,
        "payout_status": PAYOUT_STATUS,
        "is_spendable_balance": false,
        "settlement": "requires_multi_signal_verifier_settlement_not_this_endpoint",
        "measured": {
            "period_start_unix": measurement.period_start_unix,
            "period_end_unix": measurement.period_end_unix,
            "stored_bytes_confirmed": measurement.stored_bytes_confirmed,
            "storage_basis": "min(confirmed_on_disk_at_period_start, confirmed_on_disk_now)",
            "bytes_served": measurement.bytes_served,
            "bytes_served_basis": "shard payload bytes sent to peers on successful shard-request responses in the period",
            "uptime_seconds": measurement.uptime_seconds,
            "uptime_basis": "node process running seconds in the period",
        },
        "rates_testnet_atoms": AccrualRates::default(),
        "accrual_preview": preview.as_ref().ok(),
        "accrual_preview_error": preview.as_ref().err().map(|e| e.to_string()),
        "accrued_total_testnet_atoms": ledger.total_accrued_atoms(),
        "accrued_entries": ledger.entries().len(),
        "recent_entries": recent,
    })
}

fn contribution_status(
    node: &AweId,
    storage: &LocalNodeStore,
    bytes_served: &BytesServedCounter,
    meter_state: &ContributionMeterState,
    ledger_state: &ContributionAccountingState,
) -> (&'static str, String) {
    let stored_now = match storage.stats() {
        Ok(stats) => stats.used,
        Err(error) => return (
            "500 Internal Server Error",
            serde_json::json!({
                "status": "error",
                "network": NETWORK_LABEL,
                "payout_status": PAYOUT_STATUS,
                "error": format!("stored bytes measurement failed, accrual unavailable: {error}"),
            })
            .to_string(),
        ),
    };
    let now = now_unix();
    let counter = bytes_served.load(Ordering::Relaxed);
    let meter = match meter_state.lock() {
        Ok(mut meter) => {
            // Opening scan had failed: restart the period from this
            // first successful measurement instead of guessing.
            if meter.stored_bytes_at_period_start.is_none() {
                *meter = ContributionMeter {
                    period_start_unix: now,
                    bytes_served_baseline: counter,
                    stored_bytes_at_period_start: Some(stored_now),
                };
            }
            *meter
        }
        Err(_) => {
            return (
                "500 Internal Server Error",
                serde_json::json!({"status":"error","network":NETWORK_LABEL,
                    "error":"contribution meter lock failed"})
                .to_string(),
            )
        }
    };
    let measurement = contribution_measurement(&meter, stored_now, counter, now);
    let preview = compute_accrual(&measurement, &AccrualRates::default());
    let ledger = ledger_state
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    (
        "200 OK",
        contribution_response_json(&node.to_hex(), &measurement, &preview, &ledger).to_string(),
    )
}

/// Record the current measured period into the persistent testnet
/// accrual ledger and open a fresh period. The ledger is accrued on a
/// clone and persisted before any in-memory state moves, so a failed
/// write accrues nothing and the period stays open for retry.
fn contribution_accrue(
    node: &AweId,
    storage: &LocalNodeStore,
    bytes_served: &BytesServedCounter,
    meter_state: &ContributionMeterState,
    ledger_state: &ContributionAccountingState,
    ledger_path: &Path,
) -> (&'static str, String) {
    let stored_now =
        match storage.stats() {
            Ok(stats) => stats.used,
            Err(error) => return (
                "500 Internal Server Error",
                serde_json::json!({
                    "status": "error",
                    "network": NETWORK_LABEL,
                    "payout_status": PAYOUT_STATUS,
                    "error": format!("stored bytes measurement failed, nothing accrued: {error}"),
                })
                .to_string(),
            ),
        };
    let now = now_unix();
    let counter = bytes_served.load(Ordering::Relaxed);
    let meter = match meter_state.lock() {
        Ok(meter) => *meter,
        Err(_) => {
            return (
                "500 Internal Server Error",
                serde_json::json!({"status":"error","network":NETWORK_LABEL,
                    "error":"contribution meter lock failed"})
                .to_string(),
            )
        }
    };
    let measurement = contribution_measurement(&meter, stored_now, counter, now);
    let mut ledger = match ledger_state.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => {
            return (
                "500 Internal Server Error",
                serde_json::json!({"status":"error","network":NETWORK_LABEL,
                    "error":"contribution ledger lock failed"})
                .to_string(),
            )
        }
    };
    let entry = match ledger.accrue(node, &measurement, &AccrualRates::default(), now) {
        Ok(entry) => entry,
        Err(
            error @ (ContributionAccountingError::AlreadyAccrued
            | ContributionAccountingError::LedgerFull),
        ) => {
            return (
                "409 Conflict",
                serde_json::json!({
                    "status": "error",
                    "network": NETWORK_LABEL,
                    "payout_status": PAYOUT_STATUS,
                    "error": error.to_string(),
                })
                .to_string(),
            )
        }
        Err(error) => {
            return (
                "400 Bad Request",
                serde_json::json!({
                    "status": "error",
                    "network": NETWORK_LABEL,
                    "payout_status": PAYOUT_STATUS,
                    "error": error.to_string(),
                })
                .to_string(),
            )
        }
    };
    if let Err(error) = atomic_write_json_pretty(ledger_path, &ledger) {
        return (
            "500 Internal Server Error",
            serde_json::json!({
                "status": "error",
                "network": NETWORK_LABEL,
                "payout_status": PAYOUT_STATUS,
                "error": format!("accrual ledger persist failed, nothing accrued: {error}"),
            })
            .to_string(),
        );
    }
    if let Ok(mut guard) = ledger_state.lock() {
        *guard = ledger.clone();
    }
    if let Ok(mut guard) = meter_state.lock() {
        *guard = ContributionMeter {
            period_start_unix: now,
            bytes_served_baseline: counter,
            stored_bytes_at_period_start: Some(stored_now),
        };
    }
    (
        "200 OK",
        serde_json::json!({
            "status": "accrued",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "entry": entry,
            "accrued_total_testnet_atoms": ledger.total_accrued_atoms(),
            "accrued_entries": ledger.entries().len(),
        })
        .to_string(),
    )
}

/// `GET /api/contribution/epochs`: monthly coin cycle over the
/// real accrual ledger — UTC calendar-month epoch boundaries,
/// per-epoch totals summed from measured entries, and the payout
/// schedule *simulation* (epoch close + 7 days). Simulation rows
/// are labeled simulation/not-paid/not-spendable in the payload
/// itself; this endpoint mints, pays and promises nothing, and
/// there is deliberately no balance field.
fn contribution_epochs(
    ledger_state: &ContributionAccountingState,
    now: u64,
) -> (&'static str, String) {
    let ledger = match ledger_state.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => return (
            "500 Internal Server Error",
            serde_json::json!({
                "status": "error",
                "network": NETWORK_LABEL,
                "payout_status": PAYOUT_STATUS,
                "is_spendable_balance": false,
                "error": "contribution ledger lock failed; epoch totals unavailable, none invented",
            })
            .to_string(),
        ),
    };
    let report = awep2p_core::coin_epoch::monthly_cycle_report(ledger.entries(), now);
    match serde_json::to_value(&report) {
        Ok(mut value) => {
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "settlement".to_string(),
                    serde_json::Value::String(
                        "simulation_only; real settlement requires the verifier path, not this endpoint"
                            .to_string(),
                    ),
                );
            }
            ("200 OK", value.to_string())
        }
        Err(error) => (
            "500 Internal Server Error",
            serde_json::json!({
                "status": "error",
                "network": NETWORK_LABEL,
                "payout_status": PAYOUT_STATUS,
                "is_spendable_balance": false,
                "error": format!("epoch report serialization failed: {error}"),
            })
            .to_string(),
        ),
    }
}

/// Receipt JSON with an honest verification annotation, re-checked
/// at read time. `network_verified` is true only when
/// `verify_network` succeeds against the approved-verifier registry
/// (network_enrolled signer with an active founder-signed
/// certificate, signature pinned to that key). Self-signed receipts
/// and receipts from pending/rejected/retired/unknown verifiers are
/// always false, with the refusal reason named; a missing registry
/// (lock failure) also fails closed to false. Signature
/// self-consistency alone is reported as exactly that, never trust.
fn contribution_receipt_json(
    receipt: &ContributionReceipt,
    cosigned: Option<&CoSignedReceipt>,
    now: u64,
    registry: Option<&VerifierRegistry>,
) -> serde_json::Value {
    // One classification for every surface: self-signed local,
    // network-enrolled signer, or remote co-signed — network
    // verification only when the registry check passes right now.
    let (trust_level, network_verified, trust_error) =
        classify_receipt_trust(receipt, cosigned, registry, now);
    let verification_status = if trust_level == ReceiptTrustLevel::RemoteCoSigned {
        "remote_co_signed_network_verified".to_string()
    } else if network_verified {
        "network_verified_approved_verifier".to_string()
    } else {
        let trusted = hex::decode(&receipt.verifier_public_key)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok());
        match trusted {
            Some(key) => match receipt.verify(&key, now) {
                Ok(()) => "signature_valid_self_consistent".to_string(),
                Err(error) => format!("invalid: {error}"),
            },
            None => "invalid: verifier public key is malformed".to_string(),
        }
    };
    let mut value = serde_json::to_value(receipt).unwrap_or_default();
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "verification_status".to_string(),
            serde_json::Value::String(verification_status),
        );
        object.insert(
            "network_verified".to_string(),
            serde_json::Value::Bool(network_verified),
        );
        object.insert(
            "trust_level".to_string(),
            serde_json::Value::String(trust_level.as_str().to_string()),
        );
        object.insert(
            "network_verification_error".to_string(),
            trust_error.map_or(serde_json::Value::Null, serde_json::Value::String),
        );
        if let Some(cosigned) = cosigned {
            object.insert(
                "co_signer".to_string(),
                serde_json::Value::String(cosigned.co_signer.clone()),
            );
            object.insert(
                "co_signer_public_key".to_string(),
                serde_json::Value::String(cosigned.co_signer_public_key.clone()),
            );
            object.insert(
                "cosign_id".to_string(),
                serde_json::Value::String(cosigned.cosign_id.clone()),
            );
            object.insert(
                "co_signed_at_unix".to_string(),
                serde_json::Value::Number(cosigned.co_signed_at_unix.into()),
            );
        }
    }
    value
}

/// Snapshot of the co-signed receipt store, or `None` when the
/// store is corrupt/locked — callers then annotate receipts as
/// not co-signed (fail closed, never upgraded).
fn cosigned_store_snapshot(cosign_state: &ContributionCoSignState) -> Option<CoSignedReceiptStore> {
    cosign_state
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().ok().map(|state| state.store.clone()))
}

/// Snapshot of the approved-verifier registry for receipt checks.
/// `None` on lock failure, which every caller treats as
/// not-network-verified (fail closed).
fn verifier_registry_snapshot(
    verifier_net: &economy_api::VerifierNetState,
) -> Option<VerifierRegistry> {
    verifier_net.lock().ok().map(|net| net.registry().clone())
}

fn contribution_receipts_error(status: &'static str, message: String) -> (&'static str, String) {
    (
        status,
        serde_json::json!({
            "status": "error",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "error": message,
        })
        .to_string(),
    )
}

/// GET /api/contribution/receipts: every issued receipt, newest
/// last, with labels and read-time verification status.
fn contribution_receipts_list(
    receipts_state: &ContributionReceiptsState,
    cosign_state: &ContributionCoSignState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let store = match receipts_state.lock() {
        Ok(guard) => match &*guard {
            Ok(store) => store.clone(),
            Err(message) => {
                return contribution_receipts_error("500 Internal Server Error", message.clone())
            }
        },
        Err(_) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                "contribution receipt store lock failed".to_string(),
            )
        }
    };
    let now = now_unix();
    let registry = verifier_registry_snapshot(verifier_net);
    let cosigned_store = cosigned_store_snapshot(cosign_state);
    let receipts: Vec<serde_json::Value> = store
        .receipts()
        .iter()
        .map(|receipt| {
            contribution_receipt_json(
                receipt,
                cosigned_store
                    .as_ref()
                    .and_then(|store| store.for_entry(&receipt.entry_id)),
                now,
                registry.as_ref(),
            )
        })
        .collect();
    // Top-level flag means "the latest receipt is network-verified";
    // per-receipt flags are authoritative. Never upgraded by fiat.
    let latest_network_verified = receipts
        .last()
        .and_then(|receipt| receipt.get("network_verified"))
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let latest_verifier_kind = store
        .receipts()
        .last()
        .map(|receipt| receipt.verifier_kind.as_str())
        .unwrap_or(VerifierKind::SelfLocalUnapproved.as_str());
    (
        "200 OK",
        serde_json::json!({
            "status": "ok",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "network_verified": latest_network_verified,
            "verifier_kind": latest_verifier_kind,
            "receipts_count": receipts.len(),
            "receipts": receipts,
        })
        .to_string(),
    )
}

/// POST /api/contribution/receipts/import: import a receipt signed
/// by an approved network verifier (`{"receipt": {...}}` or the bare
/// receipt). Stored only if it network-verifies against the
/// approved-verifier registry right now — unapproved, forged,
/// tampered or expired receipts are refused and change nothing. A
/// network-verified receipt upgrades a self-signed one for the same
/// entry exactly once. Still testnet: not paid, not spendable.
fn contribution_receipt_import(
    receipt: ContributionReceipt,
    receipts_state: &ContributionReceiptsState,
    receipts_path: &Path,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let Some(registry) = verifier_registry_snapshot(verifier_net) else {
        return contribution_receipts_error(
            "500 Internal Server Error",
            "verifier registry unavailable; refusing import (fail closed)".to_string(),
        );
    };
    let mut store = match receipts_state.lock() {
        Ok(guard) => match &*guard {
            Ok(store) => store.clone(),
            Err(message) => {
                return contribution_receipts_error("500 Internal Server Error", message.clone())
            }
        },
        Err(_) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                "contribution receipt store lock failed".to_string(),
            )
        }
    };
    let now = now_unix();
    let replaced_self_receipt = match store.import_network_verified(receipt.clone(), &registry, now)
    {
        Ok(replaced) => replaced,
        Err(error) => {
            return (
                "400 Bad Request",
                serde_json::json!({
                    "status": "rejected",
                    "network": NETWORK_LABEL,
                    "payout_status": PAYOUT_STATUS,
                    "is_spendable_balance": false,
                    "network_verified": false,
                    "error": error.to_string(),
                })
                .to_string(),
            );
        }
    };
    if let Err(error) = atomic_write_json_pretty(receipts_path, &store) {
        return contribution_receipts_error(
            "500 Internal Server Error",
            format!("receipt store persist failed, nothing imported: {error}"),
        );
    }
    if let Ok(mut guard) = receipts_state.lock() {
        *guard = Ok(store.clone());
    }
    (
        "200 OK",
        serde_json::json!({
            "status": "imported",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "network_verified": true,
            "verifier_kind": VerifierKind::NetworkEnrolled.as_str(),
            "replaced_self_receipt": replaced_self_receipt,
            "receipt": contribution_receipt_json(&receipt, None, now, Some(&registry)),
            "receipts_count": store.receipts().len(),
        })
        .to_string(),
    )
}

/// POST /api/contribution/receipts/verify: verify one exported
/// receipt against a caller-pinned trusted verifier key. The pinned
/// key is REQUIRED: defaulting to the receipt's embedded key would
/// prove only self-consistency and dress it up as trust. A valid
/// result means the signature/labels/breakdown check out against
/// that exact key. Enrollment is checked separately against the
/// approved-verifier registry: `network_verified` is true only when
/// the pinned key is the receipt signer AND that signer holds an
/// active founder-signed certificate (approved, not retired) AND
/// the receipt network-verifies. Self-signed, unapproved, forged
/// and expired receipts stay false with the reason named.
/// Read-only: no state moves.
fn contribution_receipt_verify(
    raw_body: &str,
    now: u64,
    registry: Option<&VerifierRegistry>,
) -> (&'static str, String) {
    let value: serde_json::Value = match serde_json::from_str(raw_body) {
        Ok(value) => value,
        Err(error) => {
            return contribution_receipts_error(
                "400 Bad Request",
                format!("invalid verify JSON: {error}"),
            )
        }
    };
    let Some(receipt_value) = value.get("receipt") else {
        return contribution_receipts_error("400 Bad Request", "receipt is required".to_string());
    };
    let receipt: ContributionReceipt = match serde_json::from_value(receipt_value.clone()) {
        Ok(receipt) => receipt,
        Err(error) => {
            return contribution_receipts_error(
                "400 Bad Request",
                format!("receipt does not parse: {error}"),
            )
        }
    };
    let Some(pinned_hex) = value
        .get("trusted_verifier_public_key_hex")
        .and_then(|v| v.as_str())
    else {
        return contribution_receipts_error(
            "400 Bad Request",
            "trusted_verifier_public_key_hex is required: pin a verifier key obtained independently; the receipt's embedded key is never trusted by default"
                .to_string(),
        );
    };
    let pinned = hex::decode(pinned_hex)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok());
    let Some(pinned) = pinned else {
        return contribution_receipts_error(
            "400 Bad Request",
            "trusted_verifier_public_key_hex must be 64 hex chars (32 bytes)".to_string(),
        );
    };
    let (valid, error) = match receipt.verify(&pinned, now) {
        Ok(()) => (true, serde_json::Value::Null),
        Err(error) => (false, serde_json::Value::String(error.to_string())),
    };
    // Network verification additionally requires the caller's pinned
    // key to be the signer and the signer to be an approved,
    // active verifier in the registry. No registry => fail closed.
    let signer_key = hex::decode(&receipt.verifier_public_key)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok());
    let (network_verified, network_error) = match (registry, signer_key) {
        (Some(registry), Some(signer)) if signer == pinned => {
            match receipt.verify_network(registry, now) {
                Ok(()) => (true, serde_json::Value::Null),
                Err(error) => (false, serde_json::Value::String(error.to_string())),
            }
        }
        (Some(_), _) => (
            false,
            serde_json::Value::String(
                "pinned key is not the receipt signer; not network-verified".to_string(),
            ),
        ),
        (None, _) => (
            false,
            serde_json::Value::String("verifier registry unavailable; failing closed".to_string()),
        ),
    };
    (
        "200 OK",
        serde_json::json!({
            "status": if valid { "valid" } else { "invalid" },
            "valid": valid,
            "error": error,
            "receipt_id": receipt.receipt_id,
            "verifier_kind": receipt.verifier_kind.as_str(),
            "pinned_verifier_public_key_hex": pinned_hex,
            "enrollment_checked": registry.is_some(),
            "network_verified": network_verified,
            "network_verification_error": network_error,
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
        })
        .to_string(),
    )
}

/// POST /api/contribution/settle: issue a verifier-signed receipt
/// for one accrued entry (the latest unreceipted one, or the
/// `entry_id` named in the body). No remote verifier attests this
/// node yet, so the node signs as `self_local_unapproved` — labeled
/// as such in the signed bytes, never as network-verified. The
/// receipt is issued on a clone and persisted before in-memory
/// state moves, so a failed write issues nothing.
fn contribution_settle(
    identity: &Identity,
    requested_entry_id: Option<&str>,
    ledger_state: &ContributionAccountingState,
    receipts_state: &ContributionReceiptsState,
    receipts_path: &Path,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let ledger = match ledger_state.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                "contribution ledger lock failed".to_string(),
            )
        }
    };
    let mut store = match receipts_state.lock() {
        Ok(guard) => match &*guard {
            Ok(store) => store.clone(),
            Err(message) => {
                return contribution_receipts_error("500 Internal Server Error", message.clone())
            }
        },
        Err(_) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                "contribution receipt store lock failed".to_string(),
            )
        }
    };
    let entry = match requested_entry_id {
        Some(entry_id) => match ledger.entries().iter().find(|e| e.entry_id == entry_id) {
            Some(entry) => entry.clone(),
            None => {
                return contribution_receipts_error(
                    "404 Not Found",
                    format!("no accrued entry with entry_id {entry_id}"),
                )
            }
        },
        None => match ledger
            .entries()
            .iter()
            .rev()
            .find(|e| store.for_entry(&e.entry_id).is_none())
        {
            Some(entry) => entry.clone(),
            None if ledger.entries().is_empty() => {
                return contribution_receipts_error(
                    "409 Conflict",
                    "nothing to settle: no measured period has been accrued yet; accrue first"
                        .to_string(),
                )
            }
            None => {
                return contribution_receipts_error(
                    "409 Conflict",
                    "every accrued entry already has a receipt; nothing new to settle".to_string(),
                )
            }
        },
    };
    let now = now_unix();
    let receipt = match store.issue(
        &entry,
        &identity.public.public_key,
        identity,
        VerifierKind::SelfLocalUnapproved,
        now,
    ) {
        Ok(receipt) => receipt,
        Err(ReceiptError::AlreadyReceipted) => {
            return contribution_receipts_error(
                "409 Conflict",
                "this accrual entry already has a receipt".to_string(),
            )
        }
        Err(error) => {
            return contribution_receipts_error("409 Conflict", error.to_string());
        }
    };
    if let Err(error) = atomic_write_json_pretty(receipts_path, &store) {
        return contribution_receipts_error(
            "500 Internal Server Error",
            format!("receipt store persist failed, no receipt issued: {error}"),
        );
    }
    if let Ok(mut guard) = receipts_state.lock() {
        *guard = Ok(store.clone());
    }
    (
        "200 OK",
        serde_json::json!({
            "status": "receipt_issued",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "network_verified": false,
            "verifier_kind": VerifierKind::SelfLocalUnapproved.as_str(),
            "receipt": contribution_receipt_json(&receipt, None, now, verifier_registry_snapshot(verifier_net).as_ref()),
            "receipts_count": store.receipts().len(),
        })
        .to_string(),
    )
}

fn wallet_error(
    status: &'static str,
    reason_code: &str,
    message: String,
) -> (&'static str, String) {
    (
        status,
        serde_json::json!({
            "status": "error",
            "reason_code": reason_code,
            "network": NETWORK_LABEL,
            "payout_status": TRANSFER_STATUS,
            "is_spendable_balance": false,
            "error": message,
        })
        .to_string(),
    )
}

fn transfer_error_code(error: &TransferError) -> (&'static str, &'static str) {
    match error {
        TransferError::ZeroAmount => ("400 Bad Request", "zero_amount"),
        TransferError::InvalidRecipient => ("400 Bad Request", "invalid_recipient_wallet"),
        TransferError::SelfTransfer => ("400 Bad Request", "self_transfer"),
        TransferError::InvalidIdempotencyKey => ("400 Bad Request", "invalid_idempotency_key"),
        TransferError::MemoTooLong => ("400 Bad Request", "memo_too_long"),
        TransferError::InsufficientBalance { .. } => ("409 Conflict", "insufficient_testnet_atoms"),
        TransferError::IdempotencyConflict => ("409 Conflict", "idempotency_conflict"),
        TransferError::LedgerInconsistent => ("409 Conflict", "transfer_ledger_inconsistent"),
        TransferError::StoreFull => ("409 Conflict", "transfer_store_full"),
        TransferError::AlreadyImported => ("409 Conflict", "transfer_already_imported"),
        TransferError::WrongRecipient => ("403 Forbidden", "transfer_wrong_recipient"),
        TransferError::InvalidReceipt(_) => ("400 Bad Request", "transfer_receipt_invalid"),
    }
}

fn transfer_error_response(error: &TransferError) -> (&'static str, String) {
    let (status, reason_code) = transfer_error_code(error);
    wallet_error(status, reason_code, error.to_string())
}

/// Snapshot of stored transfer attestations. `None` on lock
/// failure or a corrupt store, which every caller treats as
/// not-network-verified (fail closed).
fn attestation_store_snapshot(attest_state: &TransferNetState) -> Option<TransferAttestationStore> {
    attest_state
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().ok().map(|state| state.store.clone()))
}

/// Accrued testnet atoms from the measured-contribution ledger: the
/// only earned input to the wallet balance. Lock failure fails
/// closed instead of reporting a zero that would hide accrual.
fn accrued_atoms_total(
    ledger_state: &ContributionAccountingState,
) -> Result<u128, (&'static str, String)> {
    ledger_state
        .lock()
        .map(|guard| guard.total_accrued_atoms())
        .map_err(|_| {
            wallet_error(
                "500 Internal Server Error",
                "contribution_ledger_lock_failed",
                "contribution ledger lock failed".to_string(),
            )
        })
}

fn wallet_balance_json(
    identity: &Identity,
    accrued: u128,
    transfers: &TransferLedger,
) -> Result<serde_json::Value, (&'static str, String)> {
    let wallet = identity.public.awe_id.to_hex();
    let balance = transfers
        .balance(&wallet, accrued)
        .map_err(|error| transfer_error_response(&error))?;
    Ok(serde_json::json!({
        "wallet_id": wallet,
        "network": NETWORK_LABEL,
        "payout_status": TRANSFER_STATUS,
        "is_spendable_balance": false,
        "accrued_testnet_atoms": balance.accrued_testnet_atoms,
        "received_testnet_atoms": balance.received_testnet_atoms,
        "sent_testnet_atoms": balance.sent_testnet_atoms,
        "available_testnet_atoms": balance.available_testnet_atoms,
        "balance_basis": "available = measured-accrued + imported signed transfer receipts - issued signed transfer receipts; testnet accounting only, never minted, never paid",
    }))
}

/// Received atoms split by sender-honesty verdict, re-checked
/// against the registry at read time: network-verified only with
/// a verifier attestation that verifies now; everything else
/// stays honestly unverified. Neither figure is paid/spendable.
fn received_trust_split(
    transfers: &TransferLedger,
    local_wallet: &str,
    store: Option<&TransferAttestationStore>,
    registry: Option<&VerifierRegistry>,
) -> (u128, u128) {
    let now = now_unix();
    let (mut verified, mut unverified) = (0u128, 0u128);
    for receipt in transfers.receipts() {
        if receipt.to_wallet != local_wallet {
            continue;
        }
        let attestation = store.and_then(|store| store.for_transfer(&receipt.transfer_id));
        let (_, network_verified, _) = classify_transfer_trust(receipt, attestation, registry, now);
        if network_verified {
            verified = verified.saturating_add(receipt.amount_testnet_atoms);
        } else {
            unverified = unverified.saturating_add(receipt.amount_testnet_atoms);
        }
    }
    (verified, unverified)
}

/// GET /api/wallet: this node's testnet coin wallet — accrued,
/// received, sent and available atoms, honestly labeled. This is
/// the contribution-coin wallet; the ONECOIN ledger wallet stays at
/// /api/onebank/wallet and the two are never added together.
fn wallet_status(
    identity: &Identity,
    ledger_state: &ContributionAccountingState,
    transfers_state: &CoinTransferState,
    attest_state: &TransferNetState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let accrued = match accrued_atoms_total(ledger_state) {
        Ok(accrued) => accrued,
        Err(response) => return response,
    };
    let transfers = match transfers_state.lock() {
        Ok(guard) => match &*guard {
            Ok(transfers) => transfers.clone(),
            Err(message) => {
                return wallet_error(
                    "500 Internal Server Error",
                    "coin_transfer_store_unavailable",
                    message.clone(),
                )
            }
        },
        Err(_) => {
            return wallet_error(
                "500 Internal Server Error",
                "coin_transfer_store_lock_failed",
                "coin transfer store lock failed".to_string(),
            )
        }
    };
    match wallet_balance_json(identity, accrued, &transfers) {
        Ok(mut body) => {
            body["status"] = serde_json::json!("ok");
            body["transfers_count"] = serde_json::json!(transfers.receipts().len());
            let local_wallet = identity.public.awe_id.to_hex();
            let store = attestation_store_snapshot(attest_state);
            let registry = verifier_registry_snapshot(verifier_net);
            let (verified_received, unverified_received) =
                received_trust_split(&transfers, &local_wallet, store.as_ref(), registry.as_ref());
            body["received_network_verified_testnet_atoms"] = serde_json::json!(verified_received);
            body["received_unverified_testnet_atoms"] = serde_json::json!(unverified_received);
            body["attestations_count"] =
                serde_json::json!(store.map(|store| store.attestations().len()).unwrap_or(0));
            ("200 OK", body.to_string())
        }
        Err(response) => response,
    }
}

/// Receipt JSON with direction and the honest sender-honesty
/// verdict: `network_verified` is true only when a stored
/// attestation for this exact receipt verifies against the
/// registry right now; otherwise the transfer is labeled
/// `unverified_sender_signature_only` with the reason.
fn transfer_receipt_json(
    receipt: &TransferReceipt,
    local_wallet: &str,
    attestations: Option<&TransferAttestationStore>,
    registry: Option<&VerifierRegistry>,
) -> serde_json::Value {
    let mut value = serde_json::to_value(receipt).unwrap_or(serde_json::Value::Null);
    value["direction"] = serde_json::json!(if receipt.from_wallet == local_wallet {
        "sent"
    } else {
        "received"
    });
    let attestation = attestations.and_then(|store| store.for_transfer(&receipt.transfer_id));
    let (trust_level, network_verified, error) =
        classify_transfer_trust(receipt, attestation, registry, now_unix());
    value["trust_level"] = serde_json::json!(trust_level.as_str());
    value["network_verified"] = serde_json::json!(network_verified);
    value["network_verification_error"] = match error {
        Some(error) => serde_json::json!(error),
        None => serde_json::Value::Null,
    };
    if let Some(attestation) = attestation {
        value["attestation"] = serde_json::json!({
            "attestation_id": attestation.attestation_id,
            "verifier": attestation.verifier,
            "verifier_public_key": attestation.verifier_public_key,
            "verified_accrual_testnet_atoms": attestation.verified_accrual_testnet_atoms,
            "previously_attested_sent_testnet_atoms": attestation.previously_attested_sent_testnet_atoms,
            "attested_amount_testnet_atoms": attestation.attested_amount_testnet_atoms,
            "remaining_verified_testnet_atoms": attestation.remaining_verified_testnet_atoms,
            "attested_at_unix": attestation.attested_at_unix,
            "expires_at_unix": attestation.expires_at_unix,
            "network": attestation.network,
            "payout_status": attestation.payout_status,
            "is_spendable_balance": attestation.is_spendable_balance,
        });
    }
    value
}

/// GET /api/wallet/transfers: signed transfer history (issued and
/// imported), oldest first, with the derived balance.
fn wallet_transfers_list(
    identity: &Identity,
    ledger_state: &ContributionAccountingState,
    transfers_state: &CoinTransferState,
    attest_state: &TransferNetState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let accrued = match accrued_atoms_total(ledger_state) {
        Ok(accrued) => accrued,
        Err(response) => return response,
    };
    let transfers = match transfers_state.lock() {
        Ok(guard) => match &*guard {
            Ok(transfers) => transfers.clone(),
            Err(message) => {
                return wallet_error(
                    "500 Internal Server Error",
                    "coin_transfer_store_unavailable",
                    message.clone(),
                )
            }
        },
        Err(_) => {
            return wallet_error(
                "500 Internal Server Error",
                "coin_transfer_store_lock_failed",
                "coin transfer store lock failed".to_string(),
            )
        }
    };
    match wallet_balance_json(identity, accrued, &transfers) {
        Ok(mut body) => {
            let local_wallet = identity.public.awe_id.to_hex();
            body["status"] = serde_json::json!("ok");
            body["transfers_count"] = serde_json::json!(transfers.receipts().len());
            let store = attestation_store_snapshot(attest_state);
            let registry = verifier_registry_snapshot(verifier_net);
            let (verified_received, unverified_received) =
                received_trust_split(&transfers, &local_wallet, store.as_ref(), registry.as_ref());
            body["received_network_verified_testnet_atoms"] = serde_json::json!(verified_received);
            body["received_unverified_testnet_atoms"] = serde_json::json!(unverified_received);
            body["transfers"] = serde_json::json!(transfers
                .receipts()
                .iter()
                .map(|receipt| transfer_receipt_json(
                    receipt,
                    &local_wallet,
                    store.as_ref(),
                    registry.as_ref(),
                ))
                .collect::<Vec<_>>());
            ("200 OK", body.to_string())
        }
        Err(response) => response,
    }
}

/// Amounts arrive as a JSON number or a decimal string (string form
/// keeps full u128 precision); anything else is refused, never
/// rounded or defaulted.
fn parse_amount_atoms(value: Option<&serde_json::Value>) -> Result<u128, String> {
    match value {
        Some(serde_json::Value::Number(number)) => number
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| "amount_testnet_atoms must be a non-negative integer".to_string()),
        Some(serde_json::Value::String(text)) => text
            .trim()
            .parse::<u128>()
            .map_err(|_| "amount_testnet_atoms must be a non-negative integer".to_string()),
        _ => Err("amount_testnet_atoms is required (integer or decimal string)".to_string()),
    }
}

/// POST /api/wallet/transfer (issuance half): send accrued
/// testnet atoms to a peer wallet id. Debits immediately and
/// returns the signed receipt; the async wrapper then attempts
/// network delivery to the recipient peer. Idempotent per
/// idempotency_key; insufficient balance refuses and records
/// nothing. The transfer lock is held across mutate+persist so
/// concurrent sends cannot both draw on the same atoms, and a
/// failed persist debits nothing.
fn wallet_transfer(
    identity: &Identity,
    raw_body: &str,
    ledger_state: &ContributionAccountingState,
    transfers_state: &CoinTransferState,
    transfers_path: &Path,
    attest_state: &TransferNetState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let parsed: serde_json::Value = match serde_json::from_str(raw_body) {
        Ok(value) => value,
        Err(error) => {
            return wallet_error(
                "400 Bad Request",
                "invalid_transfer_json",
                format!("invalid transfer JSON: {error}"),
            )
        }
    };
    let to_wallet = match parsed.get("to_wallet").and_then(|v| v.as_str()) {
        Some(text) => text.to_string(),
        None => {
            return wallet_error(
                "400 Bad Request",
                "invalid_recipient_wallet",
                "to_wallet (recipient wallet AWE id hex) is required".to_string(),
            )
        }
    };
    let amount = match parse_amount_atoms(parsed.get("amount_testnet_atoms")) {
        Ok(amount) => amount,
        Err(message) => return wallet_error("400 Bad Request", "invalid_amount", message),
    };
    let idempotency_key = match parsed.get("idempotency_key").and_then(|v| v.as_str()) {
        Some(text) => text.to_string(),
        None => {
            return wallet_error(
                "400 Bad Request",
                "invalid_idempotency_key",
                "idempotency_key is required so a retry cannot debit twice".to_string(),
            )
        }
    };
    let memo = match parsed.get("memo") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(_) => {
            return wallet_error(
                "400 Bad Request",
                "invalid_memo",
                "memo must be a string".to_string(),
            )
        }
    };
    let accrued = match accrued_atoms_total(ledger_state) {
        Ok(accrued) => accrued,
        Err(response) => return response,
    };
    let mut guard = match transfers_state.lock() {
        Ok(guard) => guard,
        Err(_) => {
            return wallet_error(
                "500 Internal Server Error",
                "coin_transfer_store_lock_failed",
                "coin transfer store lock failed".to_string(),
            )
        }
    };
    let mut transfers = match &*guard {
        Ok(transfers) => transfers.clone(),
        Err(message) => {
            return wallet_error(
                "500 Internal Server Error",
                "coin_transfer_store_unavailable",
                message.clone(),
            )
        }
    };
    let (receipt, replayed) = match transfers.send(
        identity,
        &to_wallet,
        amount,
        &idempotency_key,
        &memo,
        accrued,
        now_unix(),
    ) {
        Ok(outcome) => outcome,
        Err(error) => return transfer_error_response(&error),
    };
    if !replayed {
        if let Err(error) = atomic_write_json_pretty(transfers_path, &transfers) {
            return wallet_error(
                "500 Internal Server Error",
                "coin_transfer_persist_failed",
                format!("transfer store persist failed, nothing debited: {error}"),
            );
        }
        *guard = Ok(transfers.clone());
    }
    let local_wallet = identity.public.awe_id.to_hex();
    match wallet_balance_json(identity, accrued, &transfers) {
        Ok(mut body) => {
            body["status"] = serde_json::json!(if replayed {
                "transfer_replayed_idempotent"
            } else {
                "transfer_issued"
            });
            body["idempotent_replay"] = serde_json::json!(replayed);
            let store = attestation_store_snapshot(attest_state);
            let registry = verifier_registry_snapshot(verifier_net);
            body["receipt"] =
                transfer_receipt_json(&receipt, &local_wallet, store.as_ref(), registry.as_ref());
            ("200 OK", body.to_string())
        }
        Err(response) => response,
    }
}

fn parse_transfer_receipt(raw_body: &str) -> Result<TransferReceipt, (&'static str, String)> {
    let value: serde_json::Value = serde_json::from_str(raw_body).map_err(|error| {
        wallet_error(
            "400 Bad Request",
            "invalid_transfer_json",
            format!("invalid transfer JSON: {error}"),
        )
    })?;
    let receipt_value = value.get("receipt").cloned().unwrap_or(value);
    serde_json::from_value::<TransferReceipt>(receipt_value).map_err(|error| {
        wallet_error(
            "400 Bad Request",
            "transfer_receipt_invalid",
            format!("invalid transfer receipt: {error}"),
        )
    })
}

/// Store a presented attestation for `receipt` only when it
/// attests this exact receipt and network-verifies against the
/// local registry right now (persist before in-memory state
/// moves). Returns the honest attestation status for API/ack
/// reporting; anything else stores nothing and the transfer stays
/// labeled unverified.
fn store_attestation_if_verified(
    attestation: &TransferAttestation,
    receipt: &TransferReceipt,
    attest_state: &TransferNetState,
    attest_path: &Path,
    registry: Option<&VerifierRegistry>,
) -> (&'static str, Option<String>) {
    if attestation.receipt.transfer_id != receipt.transfer_id || attestation.receipt != *receipt {
        return (
            "rejected_mismatched",
            Some("attestation does not attest this exact transfer receipt".to_string()),
        );
    }
    let Some(registry) = registry else {
        return (
            "rejected_not_network_verified",
            Some("verifier registry unavailable; failing closed".to_string()),
        );
    };
    let mut state = match attest_state.lock() {
        Ok(guard) => match &*guard {
            Ok(state) => state.clone(),
            Err(message) => return ("store_unavailable", Some(message.clone())),
        },
        Err(_) => {
            return (
                "store_unavailable",
                Some("transfer attestation store lock failed".to_string()),
            )
        }
    };
    match state
        .store
        .import_network_verified(attestation.clone(), registry, now_unix())
    {
        Ok(()) => {
            if let Err(error) = atomic_write_json_pretty(attest_path, &state) {
                return (
                    "store_unavailable",
                    Some(format!("attestation store persist failed: {error}")),
                );
            }
            if let Ok(mut guard) = attest_state.lock() {
                *guard = Ok(state);
            }
            ("stored_network_verified", None)
        }
        Err(AttestationVerifyError::AlreadyAttested) => ("already_stored", None),
        Err(error) => ("rejected_not_network_verified", Some(error.to_string())),
    }
}

/// Parse an optional attestation riding alongside a receipt in an
/// import/verify body: `{"receipt": {...}, "attestation": {...}}`.
fn parse_optional_attestation(
    raw_body: &str,
) -> Result<Option<TransferAttestation>, (&'static str, String)> {
    let value: serde_json::Value = serde_json::from_str(raw_body).map_err(|error| {
        wallet_error(
            "400 Bad Request",
            "invalid_transfer_json",
            format!("invalid transfer JSON: {error}"),
        )
    })?;
    match value.get("attestation") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(attestation_value) => {
            serde_json::from_value::<TransferAttestation>(attestation_value.clone())
                .map(Some)
                .map_err(|error| {
                    wallet_error(
                        "400 Bad Request",
                        "transfer_attestation_invalid",
                        format!("invalid transfer attestation: {error}"),
                    )
                })
        }
    }
}

/// POST /api/wallet/transfers/import: credit this wallet from a
/// signed receipt another wallet issued (manual path; network
/// delivery runs the same checks automatically). Verifies
/// signature and labels, requires the receipt be addressed to
/// this wallet, and refuses replays. An optional verifier
/// attestation is stored only when it network-verifies against
/// this node's registry; otherwise the credit stands but stays
/// labeled unverified. Credits testnet accounting only.
struct WalletTransferImportContext<'a> {
    identity: &'a Identity,
    ledger_state: &'a ContributionAccountingState,
    transfers_state: &'a CoinTransferState,
    transfers_path: &'a Path,
    attest_state: &'a TransferNetState,
    attest_path: &'a Path,
    verifier_net: &'a economy_api::VerifierNetState,
}

fn wallet_transfer_import(
    raw_body: &str,
    context: WalletTransferImportContext<'_>,
) -> (&'static str, String) {
    let WalletTransferImportContext {
        identity,
        ledger_state,
        transfers_state,
        transfers_path,
        attest_state,
        attest_path,
        verifier_net,
    } = context;
    let receipt = match parse_transfer_receipt(raw_body) {
        Ok(receipt) => receipt,
        Err(response) => return response,
    };
    let attestation = match parse_optional_attestation(raw_body) {
        Ok(attestation) => attestation,
        Err(response) => return response,
    };
    let accrued = match accrued_atoms_total(ledger_state) {
        Ok(accrued) => accrued,
        Err(response) => return response,
    };
    let local_wallet = identity.public.awe_id.to_hex();
    let mut guard = match transfers_state.lock() {
        Ok(guard) => guard,
        Err(_) => {
            return wallet_error(
                "500 Internal Server Error",
                "coin_transfer_store_lock_failed",
                "coin transfer store lock failed".to_string(),
            )
        }
    };
    let mut transfers = match &*guard {
        Ok(transfers) => transfers.clone(),
        Err(message) => {
            return wallet_error(
                "500 Internal Server Error",
                "coin_transfer_store_unavailable",
                message.clone(),
            )
        }
    };
    let stored = match transfers.import(receipt, &local_wallet, now_unix()) {
        Ok(stored) => stored,
        Err(error) => return transfer_error_response(&error),
    };
    if let Err(error) = atomic_write_json_pretty(transfers_path, &transfers) {
        return wallet_error(
            "500 Internal Server Error",
            "coin_transfer_persist_failed",
            format!("transfer store persist failed, nothing credited: {error}"),
        );
    }
    *guard = Ok(transfers.clone());
    drop(guard);
    let registry = verifier_registry_snapshot(verifier_net);
    let (attestation_status, attestation_error) = match &attestation {
        Some(attestation) => store_attestation_if_verified(
            attestation,
            &stored,
            attest_state,
            attest_path,
            registry.as_ref(),
        ),
        None => ("none", None),
    };
    match wallet_balance_json(identity, accrued, &transfers) {
        Ok(mut body) => {
            body["status"] = serde_json::json!("transfer_imported");
            let store = attestation_store_snapshot(attest_state);
            body["receipt"] =
                transfer_receipt_json(&stored, &local_wallet, store.as_ref(), registry.as_ref());
            body["attestation_status"] = serde_json::json!(attestation_status);
            body["attestation_error"] = match attestation_error {
                Some(error) => serde_json::json!(error),
                None => serde_json::Value::Null,
            };
            ("200 OK", body.to_string())
        }
        Err(response) => response,
    }
}

/// POST /api/wallet/transfers/verify: standalone receipt check
/// (signature + labels + expiry), plus the sender-honesty
/// verdict when an attestation is presented or stored:
/// `network_verified` is true only when the attestation verifies
/// against this node's registry now. Valid never means paid or
/// spendable.
fn wallet_transfer_verify(
    raw_body: &str,
    attest_state: &TransferNetState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let receipt = match parse_transfer_receipt(raw_body) {
        Ok(receipt) => receipt,
        Err(response) => return response,
    };
    let presented = match parse_optional_attestation(raw_body) {
        Ok(attestation) => attestation,
        Err(response) => return response,
    };
    match receipt.verify(now_unix()) {
        Ok(()) => {
            let registry = verifier_registry_snapshot(verifier_net);
            let store = attestation_store_snapshot(attest_state);
            let stored = store
                .as_ref()
                .and_then(|store| store.for_transfer(&receipt.transfer_id));
            let attestation = presented.as_ref().or(stored);
            let (trust_level, network_verified, error) =
                classify_transfer_trust(&receipt, attestation, registry.as_ref(), now_unix());
            (
                "200 OK",
                serde_json::json!({
                    "status": "ok",
                    "valid": true,
                    "network": NETWORK_LABEL,
                    "payout_status": TRANSFER_STATUS,
                    "is_spendable_balance": false,
                    "transfer_id": receipt.transfer_id,
                    "from_wallet": receipt.from_wallet,
                    "to_wallet": receipt.to_wallet,
                    "amount_testnet_atoms": receipt.amount_testnet_atoms,
                    "trust_level": trust_level.as_str(),
                    "network_verified": network_verified,
                    "network_verification_error": error,
                    "meaning": if network_verified {
                        "the named sender signed these testnet terms and an enrolled verifier attested its verified accrual covers this transfer; still not paid and not spendable"
                    } else {
                        "the named sender signed these testnet terms; not paid, not spendable, and not proof the sender accrued the atoms"
                    },
                })
                .to_string(),
            )
        }
        Err(error) => (
            "200 OK",
            serde_json::json!({
                "status": "ok",
                "valid": false,
                "network": NETWORK_LABEL,
                "payout_status": TRANSFER_STATUS,
                "is_spendable_balance": false,
                "trust_level": TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
                "network_verified": false,
                "error": error.to_string(),
            })
            .to_string(),
        ),
    }
}

/// Verifier-side attestation handling shared by the peer-transport
/// dispatcher (stream 209, authenticated sender bound) and the
/// local HTTP twin (`POST /api/wallet/transfers/attest/intake`).
/// The updated replay/cumulative state is persisted before the
/// outcome is returned: this node never emits an attestation it
/// cannot remember, so a restart cannot reopen replay or
/// double-attestation of the same accrual.
fn handle_attest_request(
    request: &TransferAttestRequest,
    identity: &Identity,
    economy: &economy_api::EconomyState,
    verifier_net: &economy_api::VerifierNetState,
    attest_state: &TransferNetState,
    attest_path: &Path,
    authenticated_sender: Option<&str>,
) -> Result<TransferAttestOutcome, (&'static str, String)> {
    let Some(registry) = verifier_registry_snapshot(verifier_net) else {
        return Err(wallet_error(
            "500 Internal Server Error",
            "verifier_registry_unavailable",
            "verifier registry unavailable; refusing to attest (fail closed)".to_string(),
        ));
    };
    let book = enrollment_book_snapshot(economy);
    let mut state = match attest_state.lock() {
        Ok(guard) => match &*guard {
            Ok(state) => state.clone(),
            Err(message) => {
                return Err(wallet_error(
                    "500 Internal Server Error",
                    "transfer_attestation_store_unavailable",
                    message.clone(),
                ))
            }
        },
        Err(_) => {
            return Err(wallet_error(
                "500 Internal Server Error",
                "transfer_attestation_store_lock_failed",
                "transfer attestation store lock failed".to_string(),
            ))
        }
    };
    let outcome = state.service.handle(
        request,
        identity,
        &registry,
        book.as_ref(),
        authenticated_sender,
        now_unix(),
    );
    if let Err(error) = atomic_write_json_pretty(attest_path, &state) {
        return Err(wallet_error(
            "500 Internal Server Error",
            "transfer_attestation_persist_failed",
            format!("attestation state persist failed, outcome withheld: {error}"),
        ));
    }
    if let Ok(mut guard) = attest_state.lock() {
        *guard = Ok(state);
    }
    Ok(outcome)
}

/// JSON for one attestation outcome. `network_verified` is
/// re-checked against `registry` at answer time and means exactly
/// what `TransferAttestation::verify_network` means there —
/// never upgraded because a signature merely exists.
fn attest_outcome_json(
    outcome: &TransferAttestOutcome,
    registry: Option<&VerifierRegistry>,
    now: u64,
) -> serde_json::Value {
    match outcome {
        TransferAttestOutcome::Attested(attestation) => {
            let (network_verified, error) = match registry {
                Some(registry) => match attestation.verify_network(registry, now) {
                    Ok(()) => (true, serde_json::Value::Null),
                    Err(error) => (false, serde_json::Value::String(error.to_string())),
                },
                None => (
                    false,
                    serde_json::Value::String(
                        "verifier registry unavailable; failing closed".to_string(),
                    ),
                ),
            };
            serde_json::json!({
                "status": if network_verified { "attested" } else { "attested_not_network_verified" },
                "network": NETWORK_LABEL,
                "payout_status": TRANSFER_STATUS,
                "is_spendable_balance": false,
                "network_verified": network_verified,
                "network_verification_error": error,
                "trust_level": if network_verified {
                    TransferTrustLevel::VerifierAttested.as_str()
                } else {
                    TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str()
                },
                "request_id": attestation.request_id,
                "transfer_id": attestation.receipt.transfer_id,
                "verifier": attestation.verifier,
                "verifier_public_key": attestation.verifier_public_key,
                "verified_accrual_testnet_atoms": attestation.verified_accrual_testnet_atoms,
                "previously_attested_sent_testnet_atoms": attestation.previously_attested_sent_testnet_atoms,
                "attested_amount_testnet_atoms": attestation.attested_amount_testnet_atoms,
                "remaining_verified_testnet_atoms": attestation.remaining_verified_testnet_atoms,
                "attestation": attestation,
            })
        }
        TransferAttestOutcome::Rejected(rejection) => serde_json::json!({
            "status": "rejected",
            "network": NETWORK_LABEL,
            "payout_status": TRANSFER_STATUS,
            "is_spendable_balance": false,
            "network_verified": false,
            "trust_level": TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
            "request_id": rejection.request_id,
            "transfer_id": rejection.transfer_id,
            "reason_code": rejection.reason_code.as_str(),
            "error": rejection.reason,
            "rejection": rejection,
        }),
    }
}

/// POST /api/wallet/transfers/attest/intake: HTTP twin of the
/// peer-transport attestation intake (stream 209). Body is
/// `{"request": {...}}` or the bare signed request. The same
/// checks run either way; the transport path additionally binds
/// the authenticated sender. An attestation is emitted only by an
/// enrolled, approved, non-retired verifier identity whose
/// registry network-verifies the sender's accrual evidence.
fn wallet_transfer_attest_intake(
    raw_body: &str,
    identity: &Identity,
    economy: &economy_api::EconomyState,
    verifier_net: &economy_api::VerifierNetState,
    attest_state: &TransferNetState,
    attest_path: &Path,
) -> (&'static str, String) {
    let request: TransferAttestRequest = match serde_json::from_str::<serde_json::Value>(raw_body)
        .map_err(|error| format!("invalid attestation JSON: {error}"))
        .and_then(|value| {
            let request_value = value.get("request").cloned().unwrap_or(value);
            serde_json::from_value::<TransferAttestRequest>(request_value)
                .map_err(|error| format!("invalid attestation request: {error}"))
        }) {
        Ok(request) => request,
        Err(message) => {
            return wallet_error("400 Bad Request", "invalid_attestation_request", message)
        }
    };
    match handle_attest_request(
        &request,
        identity,
        economy,
        verifier_net,
        attest_state,
        attest_path,
        None,
    ) {
        Ok(outcome) => {
            let status = if outcome.is_attested() {
                "200 OK"
            } else {
                "403 Forbidden"
            };
            let registry = verifier_registry_snapshot(verifier_net);
            (
                status,
                attest_outcome_json(&outcome, registry.as_ref(), now_unix()).to_string(),
            )
        }
        Err(error) => error,
    }
}

/// This node's network-verified accrual evidence for attestation
/// requests: co-signed contribution receipts it holds plus any
/// network-enrolled receipts, newest first, bounded so the
/// request fits the transport message limit. Self-signed receipts
/// are never evidence. The verifier re-verifies everything
/// against its own registry regardless.
fn assemble_accrual_evidence(
    identity: &Identity,
    receipts_state: &ContributionReceiptsState,
    cosign_state: &ContributionCoSignState,
) -> Vec<AccrualEvidence> {
    const MAX_EVIDENCE_SENT: usize = 16;
    let local = identity.public.awe_id.to_hex();
    let mut evidence: Vec<AccrualEvidence> = Vec::new();
    let mut covered_entries: std::collections::BTreeSet<String> = Default::default();
    if let Some(store) = cosigned_store_snapshot(cosign_state) {
        for cosigned in store.cosigned().iter().rev() {
            if cosigned.receipt.node == local
                && covered_entries.insert(cosigned.receipt.entry_id.clone())
            {
                evidence.push(AccrualEvidence::CoSigned(cosigned.clone()));
            }
            if evidence.len() >= MAX_EVIDENCE_SENT {
                return evidence;
            }
        }
    }
    if let Ok(guard) = receipts_state.lock() {
        if let Ok(store) = &*guard {
            for receipt in store.receipts().iter().rev() {
                if receipt.node == local
                    && receipt.verifier_kind == VerifierKind::NetworkEnrolled
                    && covered_entries.insert(receipt.entry_id.clone())
                {
                    evidence.push(AccrualEvidence::NetworkEnrolled(receipt.clone()));
                }
                if evidence.len() >= MAX_EVIDENCE_SENT {
                    break;
                }
            }
        }
    }
    evidence
}

/// Find a transfer receipt this node issued, by transfer_id.
fn find_sent_receipt(
    transfers_state: &CoinTransferState,
    local_wallet: &str,
    transfer_id: &str,
) -> Result<TransferReceipt, (&'static str, String)> {
    let guard = transfers_state.lock().map_err(|_| {
        wallet_error(
            "500 Internal Server Error",
            "coin_transfer_store_lock_failed",
            "coin transfer store lock failed".to_string(),
        )
    })?;
    let transfers = match &*guard {
        Ok(transfers) => transfers,
        Err(message) => {
            return Err(wallet_error(
                "500 Internal Server Error",
                "coin_transfer_store_unavailable",
                message.clone(),
            ))
        }
    };
    transfers
        .receipts()
        .iter()
        .find(|receipt| receipt.transfer_id == transfer_id && receipt.from_wallet == local_wallet)
        .cloned()
        .ok_or_else(|| {
            wallet_error(
                "404 Not Found",
                "transfer_not_found",
                "no sent transfer with that transfer_id in this wallet".to_string(),
            )
        })
}

/// POST /api/wallet/transfers/attest: ask a *remote* enrolled
/// verifier node to check this node's sender honesty for one sent
/// transfer, over the authenticated peer transport (stream 209)
/// — the verifier must be a connected peer. Body:
/// `{"transfer_id": "...", "verifier_public_key_hex": "..."}`.
/// The verifier re-verifies this node's network-verified accrual
/// evidence against its own registry and attests only when it
/// covers this transfer plus everything it already attested for
/// this sender. An attestation from a verifier this node's
/// founder has not approved is reported as attested but *not*
/// network-verified and is not stored. A signed rejection is
/// surfaced with its reason code. Nothing is paid or spendable.
#[allow(clippy::too_many_arguments)]
async fn wallet_transfer_attest_remote(
    node: &Node,
    raw_body: &str,
    transfers_state: &CoinTransferState,
    receipts_state: &ContributionReceiptsState,
    cosign_state: &ContributionCoSignState,
    attest_state: &TransferNetState,
    attest_path: &Path,
    pending: &TransferNetPendingState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let parsed: serde_json::Value = match serde_json::from_str(raw_body) {
        Ok(value) => value,
        Err(error) => {
            return wallet_error(
                "400 Bad Request",
                "invalid_attestation_json",
                format!("invalid attestation JSON: {error}"),
            )
        }
    };
    let Some(transfer_id) = parsed.get("transfer_id").and_then(|v| v.as_str()) else {
        return wallet_error(
            "400 Bad Request",
            "invalid_transfer_id",
            "transfer_id is required".to_string(),
        );
    };
    let Some(target_hex) = parsed
        .get("verifier_public_key_hex")
        .and_then(|value| value.as_str())
    else {
        return wallet_error(
            "400 Bad Request",
            "invalid_verifier_key",
            "verifier_public_key_hex is required (the remote verifier node's public key)"
                .to_string(),
        );
    };
    let target_key = match hex::decode(target_hex)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
    {
        Some(key) => key,
        None => {
            return wallet_error(
                "400 Bad Request",
                "invalid_verifier_key",
                "verifier_public_key_hex must be 64 hex chars (32 bytes)".to_string(),
            )
        }
    };
    if target_key == node.identity.public.public_key {
        return wallet_error(
            "400 Bad Request",
            "self_attestation_forbidden",
            "a node cannot attest its own transfer; name a remote enrolled verifier".to_string(),
        );
    }
    let local_wallet = node.identity.public.awe_id.to_hex();
    let receipt = match find_sent_receipt(transfers_state, &local_wallet, transfer_id) {
        Ok(receipt) => receipt,
        Err(response) => return response,
    };
    // Already attested and still network-verified here: asking
    // again would only earn an already_attested refusal.
    let registry = verifier_registry_snapshot(verifier_net);
    if let Some(store) = attestation_store_snapshot(attest_state) {
        if let Some(existing) = store.for_transfer(transfer_id) {
            let (_, network_verified, _) =
                classify_transfer_trust(&receipt, Some(existing), registry.as_ref(), now_unix());
            if network_verified {
                return wallet_error(
                    "409 Conflict",
                    "already_attested",
                    "this transfer already has a network-verified attestation".to_string(),
                );
            }
        }
    }
    let evidence = assemble_accrual_evidence(&node.identity, receipts_state, cosign_state);
    if evidence.is_empty() {
        return wallet_error(
            "409 Conflict",
            "no_verified_accrual_evidence",
            "no network-verified accrual evidence to present; settle a measured period and get its receipt co-signed by an enrolled verifier first (POST /api/contribution/settle, POST /api/contribution/cosign/request)"
                .to_string(),
        );
    }
    let target_id = AweId::from_public_key(&target_key);
    let target_id_bytes = *target_id.as_bytes();
    if !node
        .peers()
        .await
        .iter()
        .any(|peer| peer.awe_id == target_id_bytes)
    {
        return wallet_error(
            "409 Conflict",
            "verifier_peer_not_connected",
            "verifier peer is not connected; connect to the verifier node first (POST /api/connect)"
                .to_string(),
        );
    }
    let nonce_hex = match random_hex_id(16) {
        Ok(nonce) => nonce,
        Err(error) => {
            return wallet_error(
                "500 Internal Server Error",
                "attestation_nonce_failed",
                format!("attestation nonce generation failed: {error}"),
            )
        }
    };
    let nonce: [u8; 16] = match hex::decode(&nonce_hex)
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok())
    {
        Some(nonce) => nonce,
        None => {
            return wallet_error(
                "500 Internal Server Error",
                "attestation_nonce_failed",
                "attestation nonce generation failed".to_string(),
            )
        }
    };
    let request = match TransferAttestRequest::create(
        &node.identity,
        receipt,
        evidence,
        &target_key,
        &nonce,
        now_unix(),
    ) {
        Ok(request) => request,
        Err(error) => {
            return wallet_error(
                "409 Conflict",
                "attestation_request_invalid",
                error.to_string(),
            )
        }
    };
    let payload = match encode_transfer_net(&TransferNetMessage::AttestRequest(request.clone())) {
        Ok(payload) => payload,
        Err(error) => {
            return wallet_error(
                "413 Payload Too Large",
                "attestation_request_too_large",
                format!("attestation request encoding failed: {error}"),
            )
        }
    };
    if let Err(error) = node
        .send_to_peer(&target_id_bytes, TRANSFER_DELIVERY_STREAM, payload)
        .await
    {
        return wallet_error(
            "502 Bad Gateway",
            "attestation_delivery_failed",
            format!("attestation request delivery to the verifier peer failed: {error}"),
        );
    }
    // Wait for the verifier's signed outcome on the same stream.
    // The dispatcher records outcomes by request id with their
    // authenticated sender; only the addressed verifier settles it.
    let pending_key = format!("attest:{}", request.request_id);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let outcome = loop {
        let taken = pending.lock().ok().and_then(|mut pending| {
            let now = now_unix();
            pending.retain(|_, (_, inserted, _)| now.saturating_sub(*inserted) <= 120);
            pending.remove(&pending_key)
        });
        if let Some((sender, _, TransferNetPending::Outcome(outcome))) = taken {
            if !sender.eq_ignore_ascii_case(&target_id.to_hex()) {
                return wallet_error(
                    "502 Bad Gateway",
                    "attestation_outcome_wrong_peer",
                    "attestation outcome arrived from a different peer than the addressed verifier; discarded"
                        .to_string(),
                );
            }
            break *outcome;
        }
        if std::time::Instant::now() >= deadline {
            return wallet_error(
                "504 Gateway Timeout",
                "attestation_timeout",
                "verifier peer did not answer the attestation request within 15s; nothing stored"
                    .to_string(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    match &outcome {
        TransferAttestOutcome::Attested(attestation) => {
            if attestation.request_id != request.request_id
                || attestation.verifier_public_key != hex::encode(target_key)
                || attestation.receipt.transfer_id != request.receipt.transfer_id
            {
                return wallet_error(
                    "502 Bad Gateway",
                    "attestation_mismatch",
                    "attestation does not match the request or the addressed verifier; discarded"
                        .to_string(),
                );
            }
            let mut body = attest_outcome_json(&outcome, registry.as_ref(), now_unix());
            body["request"] = serde_json::to_value(&request).unwrap_or_default();
            body["transport"] = serde_json::Value::String("peer_transport_stream_209".to_string());
            if body["network_verified"] != serde_json::Value::Bool(true) {
                // Attested, but this node's founder has not
                // approved the verifier: honest
                // not-network-verified, not stored.
                return ("200 OK", body.to_string());
            }
            let (attestation_status, attestation_error) = store_attestation_if_verified(
                attestation,
                &request.receipt,
                attest_state,
                attest_path,
                registry.as_ref(),
            );
            body["attestation_status"] = serde_json::json!(attestation_status);
            if let Some(error) = attestation_error {
                body["attestation_error"] = serde_json::json!(error);
            }
            ("200 OK", body.to_string())
        }
        TransferAttestOutcome::Rejected(rejection) => {
            if rejection.request_id != request.request_id
                || rejection.verify(&target_key, now_unix()).is_err()
            {
                return wallet_error(
                    "502 Bad Gateway",
                    "attestation_rejection_untrusted",
                    "attestation rejection is not signed by the addressed verifier; discarded"
                        .to_string(),
                );
            }
            let mut body = attest_outcome_json(&outcome, registry.as_ref(), now_unix());
            body["request"] = serde_json::to_value(&request).unwrap_or_default();
            body["transport"] = serde_json::Value::String("peer_transport_stream_209".to_string());
            ("403 Forbidden", body.to_string())
        }
    }
}

/// Deliver one sent receipt (with its stored attestation, when
/// held) to the recipient peer over stream 209 and wait for the
/// recipient's signed ack. The report is honest about every
/// outcome: credited, already imported, refused by the
/// recipient, recipient not connected, delivery failed, or no
/// ack — delivery is never claimed without the recipient's ack.
async fn deliver_receipt_to_recipient(
    node: &Node,
    receipt: &TransferReceipt,
    attest_state: &TransferNetState,
    pending: &TransferNetPendingState,
) -> serde_json::Value {
    let recipient_bytes = match AweId::from_hex(&receipt.to_wallet) {
        Ok(id) => *id.as_bytes(),
        Err(_) => {
            return serde_json::json!({
                "delivery_status": "invalid_recipient_wallet",
                "network_verified": false,
                "trust_level": TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
            })
        }
    };
    if !node
        .peers()
        .await
        .iter()
        .any(|peer| peer.awe_id == recipient_bytes)
    {
        return serde_json::json!({
            "delivery_status": "recipient_not_connected",
            "delivery": "recipient peer is not connected; the signed receipt can be delivered later (POST /api/wallet/transfers/deliver) or imported manually by the recipient (POST /api/wallet/transfers/import)",
            "network_verified": false,
            "trust_level": TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
        });
    }
    let attestation = attestation_store_snapshot(attest_state)
        .and_then(|store| store.for_transfer(&receipt.transfer_id).cloned());
    let delivery = TransferDelivery::new(receipt.clone(), attestation, now_unix());
    let payload = match encode_transfer_net(&TransferNetMessage::Deliver(delivery)) {
        Ok(payload) => payload,
        Err(error) => {
            return serde_json::json!({
                "delivery_status": "delivery_encoding_failed",
                "delivery_error": error.to_string(),
                "network_verified": false,
                "trust_level": TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
            })
        }
    };
    if let Err(error) = node
        .send_to_peer(&recipient_bytes, TRANSFER_DELIVERY_STREAM, payload)
        .await
    {
        return serde_json::json!({
            "delivery_status": "delivery_failed",
            "delivery_error": error.to_string(),
            "network_verified": false,
            "trust_level": TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
        });
    }
    let pending_key = format!("ack:{}", receipt.transfer_id);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let taken = pending.lock().ok().and_then(|mut pending| {
            let now = now_unix();
            pending.retain(|_, (_, inserted, _)| now.saturating_sub(*inserted) <= 120);
            pending.remove(&pending_key)
        });
        if let Some((sender, _, TransferNetPending::Ack(ack))) = taken {
            // Only the addressed recipient's signed ack settles
            // delivery; anything else is discarded and we keep
            // waiting until the deadline.
            if sender.eq_ignore_ascii_case(&receipt.to_wallet)
                && ack.recipient == receipt.to_wallet
                && ack.transfer_id == receipt.transfer_id
                && ack.verify(now_unix()).is_ok()
            {
                let ack = *ack;
                let delivery_status = match ack.status {
                    DeliveryAckStatus::Credited => "credited_by_recipient",
                    DeliveryAckStatus::AlreadyImported => "already_imported_by_recipient",
                    DeliveryAckStatus::Rejected => "rejected_by_recipient",
                };
                return serde_json::json!({
                    "delivery_status": delivery_status,
                    "delivery_transport": "peer_transport_stream_209",
                    "network_verified": ack.network_verified,
                    "trust_level": ack.trust_level,
                    "delivery_ack": ack,
                });
            }
        }
        if std::time::Instant::now() >= deadline {
            return serde_json::json!({
                "delivery_status": "no_ack_within_timeout",
                "delivery": "receipt sent to the recipient peer but no signed ack arrived within 10s; delivery is not claimed — retry with POST /api/wallet/transfers/deliver",
                "network_verified": false,
                "trust_level": TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// POST /api/wallet/transfers/deliver: (re)deliver one sent
/// transfer receipt to its recipient peer over stream 209, with
/// the stored attestation when held. Body: `{"transfer_id": ...}`.
async fn wallet_transfer_deliver(
    node: &Node,
    raw_body: &str,
    transfers_state: &CoinTransferState,
    attest_state: &TransferNetState,
    pending: &TransferNetPendingState,
) -> (&'static str, String) {
    let parsed: serde_json::Value = match serde_json::from_str(raw_body) {
        Ok(value) => value,
        Err(error) => {
            return wallet_error(
                "400 Bad Request",
                "invalid_delivery_json",
                format!("invalid delivery JSON: {error}"),
            )
        }
    };
    let Some(transfer_id) = parsed.get("transfer_id").and_then(|v| v.as_str()) else {
        return wallet_error(
            "400 Bad Request",
            "invalid_transfer_id",
            "transfer_id is required".to_string(),
        );
    };
    let local_wallet = node.identity.public.awe_id.to_hex();
    let receipt = match find_sent_receipt(transfers_state, &local_wallet, transfer_id) {
        Ok(receipt) => receipt,
        Err(response) => return response,
    };
    let report = deliver_receipt_to_recipient(node, &receipt, attest_state, pending).await;
    let status = match report["delivery_status"].as_str() {
        Some("credited_by_recipient") | Some("already_imported_by_recipient") => "200 OK",
        Some("recipient_not_connected") => "409 Conflict",
        Some("rejected_by_recipient") => "403 Forbidden",
        _ => "502 Bad Gateway",
    };
    let mut body = serde_json::json!({
        "status": "delivery_attempted",
        "network": NETWORK_LABEL,
        "payout_status": TRANSFER_STATUS,
        "is_spendable_balance": false,
        "transfer_id": receipt.transfer_id,
        "to_wallet": receipt.to_wallet,
        "amount_testnet_atoms": receipt.amount_testnet_atoms,
    });
    if let (Some(body_obj), Some(report_obj)) = (body.as_object_mut(), report.as_object()) {
        for (key, value) in report_obj {
            body_obj.insert(key.clone(), value.clone());
        }
    }
    (status, body.to_string())
}

/// POST /api/wallet/transfer: issue the transfer (debit +
/// signed receipt), then attempt automatic network delivery to
/// the recipient peer. The transfer stands whatever delivery
/// does; the response reports the delivery outcome honestly,
/// including the recipient's signed ack when one arrives.
#[allow(clippy::too_many_arguments)]
async fn wallet_transfer_and_deliver(
    node: &Node,
    raw_body: &str,
    ledger_state: &ContributionAccountingState,
    transfers_state: &CoinTransferState,
    transfers_path: &Path,
    attest_state: &TransferNetState,
    pending: &TransferNetPendingState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let (status, body) = wallet_transfer(
        &node.identity,
        raw_body,
        ledger_state,
        transfers_state,
        transfers_path,
        attest_state,
        verifier_net,
    );
    if status != "200 OK" {
        return (status, body);
    }
    let mut value: serde_json::Value = match serde_json::from_str(&body) {
        Ok(value) => value,
        Err(_) => return (status, body),
    };
    let receipt: Option<TransferReceipt> = value
        .get("receipt")
        .and_then(|receipt| serde_json::from_value(receipt.clone()).ok());
    let Some(receipt) = receipt else {
        return (status, body);
    };
    let report = deliver_receipt_to_recipient(node, &receipt, attest_state, pending).await;
    if let (Some(body_obj), Some(report_obj)) = (value.as_object_mut(), report.as_object()) {
        for (key, item) in report_obj {
            body_obj.insert(key.clone(), item.clone());
        }
    }
    (status, value.to_string())
}

/// Recipient side of stream-209 delivery: validate and credit a
/// delivered receipt automatically — the same checks manual
/// import runs — store a presented attestation only when it
/// network-verifies here, and answer with a signed ack stating
/// the outcome and this node's honest trust verdict. The
/// authenticated transport sender must be the named sender, so a
/// relayed or spoofed delivery credits nothing; replay credits
/// nothing twice.
#[allow(clippy::too_many_arguments)]
fn handle_transfer_delivery(
    delivery: &TransferDelivery,
    identity: &Identity,
    transfers_state: &CoinTransferState,
    transfers_path: &Path,
    attest_state: &TransferNetState,
    attest_path: &Path,
    verifier_net: &economy_api::VerifierNetState,
    authenticated_sender: &str,
) -> TransferDeliveryAck {
    let now = now_unix();
    let receipt = &delivery.receipt;
    let ack = |status: DeliveryAckStatus,
               reason_code: &str,
               attestation_status: &str,
               trust_level: &str,
               network_verified: bool| {
        TransferDeliveryAck::create(
            identity,
            &receipt.transfer_id,
            status,
            reason_code,
            attestation_status,
            trust_level,
            network_verified,
            now,
        )
    };
    let unverified = TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str();
    if let Err(error) = delivery.verify_envelope() {
        eprintln!("AWENET transfer delivery refused: {error}");
        return ack(
            DeliveryAckStatus::Rejected,
            "delivery_envelope_invalid",
            "none",
            unverified,
            false,
        );
    }
    if !authenticated_sender.eq_ignore_ascii_case(&receipt.from_wallet) {
        return ack(
            DeliveryAckStatus::Rejected,
            "sender_mismatch",
            "none",
            unverified,
            false,
        );
    }
    let local_wallet = identity.public.awe_id.to_hex();
    // Credit (or detect replay) under the transfer lock,
    // persisted before the ack is emitted.
    let credit = (|| -> Result<&'static str, (&'static str, String)> {
        let mut guard = transfers_state.lock().map_err(|_| {
            (
                "coin_transfer_store_lock_failed",
                "coin transfer store lock failed".to_string(),
            )
        })?;
        let mut transfers = match &*guard {
            Ok(transfers) => transfers.clone(),
            Err(message) => {
                return Err(("coin_transfer_store_unavailable", message.clone()));
            }
        };
        match transfers.import(receipt.clone(), &local_wallet, now) {
            Ok(_) => {
                atomic_write_json_pretty(transfers_path, &transfers).map_err(|error| {
                    (
                        "coin_transfer_persist_failed",
                        format!("transfer store persist failed, nothing credited: {error}"),
                    )
                })?;
                *guard = Ok(transfers);
                Ok("credited")
            }
            Err(TransferError::AlreadyImported) => Ok("already_imported"),
            Err(error) => Err((transfer_error_code(&error).1, error.to_string())),
        }
    })();
    let (status, reason_code) = match credit {
        Ok("credited") => (DeliveryAckStatus::Credited, "credited"),
        Ok(_) => (
            DeliveryAckStatus::AlreadyImported,
            "transfer_already_imported",
        ),
        Err((code, message)) => {
            eprintln!("AWENET transfer delivery refused: {message}");
            return ack(DeliveryAckStatus::Rejected, code, "none", unverified, false);
        }
    };
    // Attestation: store only when it network-verifies here.
    let registry = verifier_registry_snapshot(verifier_net);
    let (attestation_status, attestation_error) = match &delivery.attestation {
        Some(attestation) => store_attestation_if_verified(
            attestation,
            receipt,
            attest_state,
            attest_path,
            registry.as_ref(),
        ),
        None => ("none", None),
    };
    if let Some(error) = attestation_error {
        eprintln!("AWENET transfer attestation not stored: {error}");
    }
    let store = attestation_store_snapshot(attest_state);
    let stored = store
        .as_ref()
        .and_then(|store| store.for_transfer(&receipt.transfer_id));
    let (trust_level, network_verified, _) =
        classify_transfer_trust(receipt, stored, registry.as_ref(), now);
    ack(
        status,
        reason_code,
        attestation_status,
        trust_level.as_str(),
        network_verified,
    )
}

/// Snapshot of the verifier enrollment book (pending/rejected
/// distinction for co-sign refusals). `None` on lock failure: the
/// registry alone still decides approval, fail-closed.
fn enrollment_book_snapshot(
    economy: &economy_api::EconomyState,
) -> Option<awep2p_core::verifier_enrollment::EnrollmentBook> {
    economy
        .lock()
        .ok()
        .map(|economy| economy.verifier_enrollment.clone())
}

/// Verifier-side co-sign handling shared by the peer-transport
/// dispatcher (stream 207, authenticated sender bound) and the
/// local HTTP twin (`POST /api/contribution/cosign`). The updated
/// replay/entry state is persisted before the outcome is returned:
/// this node never emits a co-signature it cannot remember, so a
/// restart cannot reopen replay or double co-signing.
fn handle_cosign_request(
    request: &CoSignRequest,
    identity: &Identity,
    economy: &economy_api::EconomyState,
    verifier_net: &economy_api::VerifierNetState,
    cosign_state: &ContributionCoSignState,
    cosign_path: &Path,
    authenticated_sender: Option<&str>,
) -> Result<CoSignOutcome, (&'static str, String)> {
    let Some(registry) = verifier_registry_snapshot(verifier_net) else {
        return Err(contribution_receipts_error(
            "500 Internal Server Error",
            "verifier registry unavailable; refusing to co-sign (fail closed)".to_string(),
        ));
    };
    let book = enrollment_book_snapshot(economy);
    let mut state = match cosign_state.lock() {
        Ok(guard) => match &*guard {
            Ok(state) => state.clone(),
            Err(message) => {
                return Err(contribution_receipts_error(
                    "500 Internal Server Error",
                    message.clone(),
                ))
            }
        },
        Err(_) => {
            return Err(contribution_receipts_error(
                "500 Internal Server Error",
                "contribution co-sign store lock failed".to_string(),
            ))
        }
    };
    let outcome = state.service.handle(
        request,
        identity,
        &registry,
        book.as_ref(),
        authenticated_sender,
        now_unix(),
    );
    if let Err(error) = atomic_write_json_pretty(cosign_path, &state) {
        return Err(contribution_receipts_error(
            "500 Internal Server Error",
            format!("co-sign state persist failed, outcome withheld: {error}"),
        ));
    }
    if let Ok(mut guard) = cosign_state.lock() {
        *guard = Ok(state);
    }
    Ok(outcome)
}

/// JSON for one co-sign outcome. `network_verified` is re-checked
/// against `registry` at answer time and means exactly what
/// `CoSignedReceipt::verify_network` means there — never upgraded
/// because a signature merely exists.
fn cosign_outcome_json(
    outcome: &CoSignOutcome,
    registry: Option<&VerifierRegistry>,
    now: u64,
) -> serde_json::Value {
    match outcome {
        CoSignOutcome::CoSigned(cosigned) => {
            let (network_verified, error) = match registry {
                Some(registry) => match cosigned.verify_network(registry, now) {
                    Ok(()) => (true, serde_json::Value::Null),
                    Err(error) => (false, serde_json::Value::String(error.to_string())),
                },
                None => (
                    false,
                    serde_json::Value::String(
                        "verifier registry unavailable; failing closed".to_string(),
                    ),
                ),
            };
            serde_json::json!({
                "status": if network_verified { "co_signed" } else { "co_signed_not_network_verified" },
                "network": NETWORK_LABEL,
                "payout_status": PAYOUT_STATUS,
                "is_spendable_balance": false,
                "network_verified": network_verified,
                "network_verification_error": error,
                "trust_level": if network_verified {
                    ReceiptTrustLevel::RemoteCoSigned.as_str()
                } else {
                    ReceiptTrustLevel::SelfSignedLocal.as_str()
                },
                "request_id": cosigned.request_id,
                "co_signer": cosigned.co_signer,
                "co_signer_public_key": cosigned.co_signer_public_key,
                "cosigned_receipt": cosigned,
            })
        }
        CoSignOutcome::Rejected(rejection) => serde_json::json!({
            "status": "rejected",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "network_verified": false,
            "trust_level": ReceiptTrustLevel::SelfSignedLocal.as_str(),
            "request_id": rejection.request_id,
            "reason_code": rejection.reason_code.as_str(),
            "error": rejection.reason,
            "rejection": rejection,
        }),
    }
}

/// POST /api/contribution/cosign: HTTP twin of the peer-transport
/// co-sign intake (stream 207), mirroring `/api/verifier/reports`.
/// Body is `{"request": {...}}` or the bare signed request. The
/// same checks run either way; the transport path additionally
/// binds the authenticated sender. A co-signature is emitted only
/// by an enrolled, approved, non-retired verifier identity.
fn contribution_cosign_intake(
    raw_body: &str,
    identity: &Identity,
    economy: &economy_api::EconomyState,
    verifier_net: &economy_api::VerifierNetState,
    cosign_state: &ContributionCoSignState,
    cosign_path: &Path,
) -> (&'static str, String) {
    let request: CoSignRequest = match serde_json::from_str::<serde_json::Value>(raw_body)
        .map_err(|error| format!("invalid co-sign JSON: {error}"))
        .and_then(|value| {
            let request_value = value.get("request").cloned().unwrap_or(value);
            serde_json::from_value::<CoSignRequest>(request_value)
                .map_err(|error| format!("invalid co-sign request: {error}"))
        }) {
        Ok(request) => request,
        Err(message) => return contribution_receipts_error("400 Bad Request", message),
    };
    match handle_cosign_request(
        &request,
        identity,
        economy,
        verifier_net,
        cosign_state,
        cosign_path,
        None,
    ) {
        Ok(outcome) => {
            let status = if outcome.is_co_signed() {
                "200 OK"
            } else {
                "403 Forbidden"
            };
            let registry = verifier_registry_snapshot(verifier_net);
            (
                status,
                cosign_outcome_json(&outcome, registry.as_ref(), now_unix()).to_string(),
            )
        }
        Err(error) => error,
    }
}

/// GET /api/contribution/cosign: co-signed receipts this node
/// holds, each re-checked against the approved-verifier registry
/// at read time. Self-signed receipts without a co-signature are
/// not listed here and stay `self_signed_local` on the receipts
/// endpoint; nothing here is paid or spendable.
fn contribution_cosign_status(
    cosign_state: &ContributionCoSignState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let state = match cosign_state.lock() {
        Ok(guard) => match &*guard {
            Ok(state) => state.clone(),
            Err(message) => {
                return contribution_receipts_error("500 Internal Server Error", message.clone())
            }
        },
        Err(_) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                "contribution co-sign store lock failed".to_string(),
            )
        }
    };
    let now = now_unix();
    let registry = verifier_registry_snapshot(verifier_net);
    let items: Vec<serde_json::Value> = state
        .store
        .cosigned()
        .iter()
        .map(|cosigned| {
            let (network_verified, error) = match registry.as_ref() {
                Some(registry) => match cosigned.verify_network(registry, now) {
                    Ok(()) => (true, serde_json::Value::Null),
                    Err(error) => (false, serde_json::Value::String(error.to_string())),
                },
                None => (
                    false,
                    serde_json::Value::String(
                        "verifier registry unavailable; failing closed".to_string(),
                    ),
                ),
            };
            serde_json::json!({
                "cosign_id": cosigned.cosign_id,
                "request_id": cosigned.request_id,
                "entry_id": cosigned.receipt.entry_id,
                "receipt_id": cosigned.receipt.receipt_id,
                "co_signer": cosigned.co_signer,
                "co_signer_public_key": cosigned.co_signer_public_key,
                "co_signed_at_unix": cosigned.co_signed_at_unix,
                "expires_at_unix": cosigned.expires_at_unix,
                "network": cosigned.network,
                "payout_status": cosigned.payout_status,
                "is_spendable_balance": cosigned.is_spendable_balance,
                "network_verified": network_verified,
                "network_verification_error": error,
                "trust_level": if network_verified {
                    ReceiptTrustLevel::RemoteCoSigned.as_str()
                } else {
                    ReceiptTrustLevel::SelfSignedLocal.as_str()
                },
                "cosigned_receipt": cosigned,
            })
        })
        .collect();
    let latest_network_verified = items
        .last()
        .and_then(|item| item.get("network_verified"))
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    (
        "200 OK",
        serde_json::json!({
            "status": "ok",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "network_verified": latest_network_verified,
            "cosigned_count": items.len(),
            "co_signed_entries_by_this_verifier": state.service.co_signed_entries(),
            "cosigned_receipts": items,
        })
        .to_string(),
    )
}

/// POST /api/contribution/cosign/import: import a co-signed receipt
/// obtained earlier (e.g. co-signed before this node's founder
/// approved the verifier). Stored only if it network-verifies
/// against the approved-verifier registry right now; one entry
/// co-signs once. Still testnet: not paid, not spendable.
fn contribution_cosign_import(
    raw_body: &str,
    cosign_state: &ContributionCoSignState,
    cosign_path: &Path,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let cosigned: CoSignedReceipt = match serde_json::from_str::<serde_json::Value>(raw_body)
        .map_err(|error| format!("invalid co-sign import JSON: {error}"))
        .and_then(|value| {
            let item = value.get("cosigned_receipt").cloned().unwrap_or(value);
            serde_json::from_value::<CoSignedReceipt>(item)
                .map_err(|error| format!("invalid co-signed receipt: {error}"))
        }) {
        Ok(cosigned) => cosigned,
        Err(message) => return contribution_receipts_error("400 Bad Request", message),
    };
    let Some(registry) = verifier_registry_snapshot(verifier_net) else {
        return contribution_receipts_error(
            "500 Internal Server Error",
            "verifier registry unavailable; refusing import (fail closed)".to_string(),
        );
    };
    let mut state = match cosign_state.lock() {
        Ok(guard) => match &*guard {
            Ok(state) => state.clone(),
            Err(message) => {
                return contribution_receipts_error("500 Internal Server Error", message.clone())
            }
        },
        Err(_) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                "contribution co-sign store lock failed".to_string(),
            )
        }
    };
    let now = now_unix();
    if let Err(error) = state
        .store
        .import_network_verified(cosigned.clone(), &registry, now)
    {
        return (
            "400 Bad Request",
            serde_json::json!({
                "status": "rejected",
                "network": NETWORK_LABEL,
                "payout_status": PAYOUT_STATUS,
                "is_spendable_balance": false,
                "network_verified": false,
                "trust_level": ReceiptTrustLevel::SelfSignedLocal.as_str(),
                "error": error.to_string(),
            })
            .to_string(),
        );
    }
    if let Err(error) = atomic_write_json_pretty(cosign_path, &state) {
        return contribution_receipts_error(
            "500 Internal Server Error",
            format!("co-sign store persist failed, nothing imported: {error}"),
        );
    }
    if let Ok(mut guard) = cosign_state.lock() {
        *guard = Ok(state.clone());
    }
    (
        "200 OK",
        serde_json::json!({
            "status": "imported",
            "network": NETWORK_LABEL,
            "payout_status": PAYOUT_STATUS,
            "is_spendable_balance": false,
            "network_verified": true,
            "trust_level": ReceiptTrustLevel::RemoteCoSigned.as_str(),
            "cosigned_count": state.store.cosigned().len(),
            "cosigned_receipt": cosigned,
        })
        .to_string(),
    )
}

/// POST /api/contribution/cosign/request: ask a *remote* enrolled
/// verifier node to co-sign this node's self-signed receipt, over
/// the authenticated peer transport (stream 207) — the verifier
/// must be a connected peer. Body:
/// `{"verifier_public_key_hex": "...", "entry_id": "..."?}`.
/// The signed request, the verifier's signed outcome and this
/// node's own registry check decide the result: a co-signature
/// from a verifier this node's founder has not approved is
/// reported as co-signed but *not* network-verified and is not
/// stored (it can be imported after approval). A signed rejection
/// is surfaced with its reason code. Nothing is paid or spendable.
async fn contribution_cosign_request_remote(
    node: &Node,
    raw_body: &str,
    receipts_state: &ContributionReceiptsState,
    cosign_state: &ContributionCoSignState,
    cosign_path: &Path,
    cosign_pending: &CoSignPendingState,
    verifier_net: &economy_api::VerifierNetState,
) -> (&'static str, String) {
    let parsed: serde_json::Value = match serde_json::from_str(raw_body) {
        Ok(value) => value,
        Err(error) => {
            return contribution_receipts_error(
                "400 Bad Request",
                format!("invalid co-sign request JSON: {error}"),
            )
        }
    };
    let Some(target_hex) = parsed
        .get("verifier_public_key_hex")
        .and_then(|value| value.as_str())
    else {
        return contribution_receipts_error(
            "400 Bad Request",
            "verifier_public_key_hex is required (the remote verifier node's public key)"
                .to_string(),
        );
    };
    let target_key = match hex::decode(target_hex)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
    {
        Some(key) => key,
        None => {
            return contribution_receipts_error(
                "400 Bad Request",
                "verifier_public_key_hex must be 64 hex chars (32 bytes)".to_string(),
            )
        }
    };
    if target_key == node.identity.public.public_key {
        return contribution_receipts_error(
            "400 Bad Request",
            "a node cannot co-sign its own receipt; name a remote enrolled verifier".to_string(),
        );
    }
    let requested_entry_id = parsed
        .get("entry_id")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    // Pick the receipt to attest: the named entry, or the latest
    // self-signed receipt without a co-signature yet.
    let receipt = {
        let store = match receipts_state.lock() {
            Ok(guard) => match &*guard {
                Ok(store) => store.clone(),
                Err(message) => {
                    return contribution_receipts_error(
                        "500 Internal Server Error",
                        message.clone(),
                    )
                }
            },
            Err(_) => {
                return contribution_receipts_error(
                    "500 Internal Server Error",
                    "contribution receipt store lock failed".to_string(),
                )
            }
        };
        let cosigned_store = cosigned_store_snapshot(cosign_state);
        let already = |entry_id: &str| {
            cosigned_store
                .as_ref()
                .is_some_and(|store| store.for_entry(entry_id).is_some())
        };
        let picked = match requested_entry_id.as_deref() {
            Some(entry_id) => store.for_entry(entry_id).cloned(),
            None => store
                .receipts()
                .iter()
                .rev()
                .find(|receipt| {
                    receipt.verifier_kind == VerifierKind::SelfLocalUnapproved
                        && !already(&receipt.entry_id)
                })
                .cloned(),
        };
        match picked {
            Some(receipt) if receipt.verifier_kind != VerifierKind::SelfLocalUnapproved => {
                return contribution_receipts_error(
                    "409 Conflict",
                    "that receipt is already network-enrolled signed; co-signing attests self-signed receipts"
                        .to_string(),
                )
            }
            Some(receipt) if already(&receipt.entry_id) => {
                return contribution_receipts_error(
                    "409 Conflict",
                    "this accrual entry already has a co-signed receipt".to_string(),
                )
            }
            Some(receipt) => receipt,
            None => {
                return contribution_receipts_error(
                    "409 Conflict",
                    "no self-signed receipt to co-sign; accrue and settle first".to_string(),
                )
            }
        }
    };
    // The verifier must be a connected peer: co-signing travels the
    // authenticated node transport, not the local UI API.
    let target_id = AweId::from_public_key(&target_key);
    let target_id_bytes = *target_id.as_bytes();
    if !node
        .peers()
        .await
        .iter()
        .any(|peer| peer.awe_id == target_id_bytes)
    {
        return contribution_receipts_error(
            "409 Conflict",
            "verifier peer is not connected; connect to the verifier node first (POST /api/connect)"
                .to_string(),
        );
    }
    let nonce_hex = match random_hex_id(16) {
        Ok(nonce) => nonce,
        Err(error) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                format!("co-sign nonce generation failed: {error}"),
            )
        }
    };
    let nonce: [u8; 16] = match hex::decode(&nonce_hex)
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok())
    {
        Some(nonce) => nonce,
        None => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                "co-sign nonce generation failed".to_string(),
            )
        }
    };
    let now = now_unix();
    let request = match CoSignRequest::create(&node.identity, receipt, &target_key, &nonce, now) {
        Ok(request) => request,
        Err(error) => {
            return contribution_receipts_error("409 Conflict", error.to_string());
        }
    };
    let payload = match encode_cosign_transport(&CoSignTransportMessage::Request(request.clone())) {
        Ok(payload) => payload,
        Err(error) => {
            return contribution_receipts_error(
                "500 Internal Server Error",
                format!("co-sign request encoding failed: {error}"),
            )
        }
    };
    if let Err(error) = node
        .send_to_peer(&target_id_bytes, RECEIPT_COSIGN_STREAM, payload)
        .await
    {
        return contribution_receipts_error(
            "502 Bad Gateway",
            format!("co-sign request delivery to the verifier peer failed: {error}"),
        );
    }
    // Wait for the verifier's signed outcome on the same stream.
    // The dispatcher records outcomes by request id with their
    // authenticated sender; only the addressed verifier settles it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let outcome = loop {
        let taken = cosign_pending.lock().ok().and_then(|mut pending| {
            let now = now_unix();
            pending.retain(|_, (_, inserted, _)| now.saturating_sub(*inserted) <= 120);
            pending.remove(&request.request_id)
        });
        if let Some((sender, _, outcome)) = taken {
            if !sender.eq_ignore_ascii_case(&target_id.to_hex()) {
                return contribution_receipts_error(
                    "502 Bad Gateway",
                    "co-sign outcome arrived from a different peer than the addressed verifier; discarded"
                        .to_string(),
                );
            }
            break outcome;
        }
        if std::time::Instant::now() >= deadline {
            return contribution_receipts_error(
                "504 Gateway Timeout",
                "verifier peer did not answer the co-sign request within 15s; nothing stored"
                    .to_string(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let registry = verifier_registry_snapshot(verifier_net);
    match &outcome {
        CoSignOutcome::CoSigned(cosigned) => {
            if cosigned.request_id != request.request_id
                || cosigned.co_signer_public_key != hex::encode(target_key)
            {
                return contribution_receipts_error(
                    "502 Bad Gateway",
                    "co-signed receipt does not match the request or the addressed verifier; discarded"
                        .to_string(),
                );
            }
            let mut body = cosign_outcome_json(&outcome, registry.as_ref(), now_unix());
            body["request"] = serde_json::to_value(&request).unwrap_or_default();
            body["transport"] = serde_json::Value::String("peer_transport_stream_207".to_string());
            if body["network_verified"] != serde_json::Value::Bool(true) {
                // Co-signed, but this node's founder has not approved
                // the verifier: honest not-network-verified, not
                // stored. The artifact can be imported after approval.
                return ("200 OK", body.to_string());
            }
            // Network-verified against this node's registry: store
            // it (persist before in-memory state moves).
            let Some(registry) = registry else {
                return contribution_receipts_error(
                    "500 Internal Server Error",
                    "verifier registry unavailable; co-signed receipt not stored".to_string(),
                );
            };
            let mut state = match cosign_state.lock() {
                Ok(guard) => match &*guard {
                    Ok(state) => state.clone(),
                    Err(message) => {
                        return contribution_receipts_error(
                            "500 Internal Server Error",
                            message.clone(),
                        )
                    }
                },
                Err(_) => {
                    return contribution_receipts_error(
                        "500 Internal Server Error",
                        "contribution co-sign store lock failed".to_string(),
                    )
                }
            };
            if let Err(error) =
                state
                    .store
                    .import_network_verified(cosigned.clone(), &registry, now_unix())
            {
                return contribution_receipts_error("409 Conflict", error.to_string());
            }
            if let Err(error) = atomic_write_json_pretty(cosign_path, &state) {
                return contribution_receipts_error(
                    "500 Internal Server Error",
                    format!("co-sign store persist failed, nothing stored: {error}"),
                );
            }
            if let Ok(mut guard) = cosign_state.lock() {
                *guard = Ok(state.clone());
            }
            body["cosigned_count"] = state.store.cosigned().len().into();
            ("200 OK", body.to_string())
        }
        CoSignOutcome::Rejected(rejection) => {
            if rejection.request_id != request.request_id
                || rejection.verify(&target_key, now_unix()).is_err()
            {
                return contribution_receipts_error(
                    "502 Bad Gateway",
                    "co-sign rejection is not signed by the addressed verifier; discarded"
                        .to_string(),
                );
            }
            let mut body = cosign_outcome_json(&outcome, registry.as_ref(), now_unix());
            body["request"] = serde_json::to_value(&request).unwrap_or_default();
            body["transport"] = serde_json::Value::String("peer_transport_stream_207".to_string());
            ("403 Forbidden", body.to_string())
        }
    }
}

type FounderGuardState = Arc<Mutex<FounderGuard>>;
type UserRegistryState = Arc<Mutex<UserRegistry>>;
type UserRegistryReplicaState = Arc<Mutex<Option<UserRegistryReplica>>>;
type UserRegistryReadyState = Arc<AtomicBool>;
type UserLoginState = Arc<Mutex<UserLogin>>;
type NetworkControlState = Arc<Mutex<NetworkControlPlane>>;
type NetworkControlReadyState = Arc<AtomicBool>;
type NetworkControlSyncAcks = Arc<Mutex<network_control_sync::SnapshotAckTracker>>;
type UserRegistrySyncAcks = Arc<Mutex<network_control_sync::SnapshotAckTracker>>;
type HostState = Arc<Mutex<AweHost>>;
type PeerIdentityState = Arc<Mutex<awep2p_core::peer_identity::PeerIdentityRegistry>>;
/// Shared stream-206 gossip delta tracker: the relay loop plans
/// and records sends, the inbound dispatcher settles receiver
/// acks against it. Locks are held only for tracker bookkeeping,
/// never across a network send.
type PeerGossipTrackerState = Arc<Mutex<peer_identity::GossipRelayTracker>>;

fn peer_admission_enforcement_enabled() -> bool {
    env::var("AWE_REQUIRE_ADMITTED_PEERS")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn network_checkpoint_bootstrap_enabled() -> bool {
    env::var("AWE_NETWORK_ALLOW_CHECKPOINT_BOOTSTRAP")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn user_registry_checkpoint_bootstrap_enabled() -> bool {
    env::var("AWE_USER_REGISTRY_ALLOW_CHECKPOINT_BOOTSTRAP")
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

fn parse_network_founder_public_key(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.trim())
        .context("AWE_NETWORK_FOUNDER_PUBLIC_KEY must be a 64-character hexadecimal public key")?;
    bytes.try_into().map_err(|_| {
        anyhow::anyhow!("AWE_NETWORK_FOUNDER_PUBLIC_KEY must decode to exactly 32 bytes")
    })
}

fn load_node_network_control_for_app(
    path: &std::path::Path,
    checkpoint_path: &std::path::Path,
    local_identity: &Identity,
) -> Result<(NetworkControlPlane, [u8; 32], bool)> {
    match env::var("AWE_NETWORK_FOUNDER_PUBLIC_KEY") {
        Ok(value) => {
            let trusted_key = parse_network_founder_public_key(&value)?;
            if trusted_key == local_identity.public.public_key {
                let control = network_control::load_or_create(path, local_identity, now_unix())
                    .map_err(anyhow::Error::msg)?;
                return Ok((control, trusted_key, true));
            }

            let allow_checkpoint_bootstrap = network_checkpoint_bootstrap_enabled();
            if allow_checkpoint_bootstrap {
                eprintln!(
                    "WARNING: AWE_NETWORK_ALLOW_CHECKPOINT_BOOTSTRAP is enabled; unset it after this verified startup"
                );
            }
            match fs::symlink_metadata(path) {
                Ok(_) => match network_control::load_verified_with_checkpoint(
                    path,
                    checkpoint_path,
                    &trusted_key,
                    local_identity,
                    allow_checkpoint_bootstrap,
                ) {
                    Ok(control) => Ok((control, trusted_key, true)),
                    Err(
                        NetworkControlError::CheckpointMissing
                        | NetworkControlError::CheckpointBootstrapConsumed
                        | NetworkControlError::StaleSnapshot
                        | NetworkControlError::SnapshotEquivocation
                        | NetworkControlError::TimestampWentBackwards,
                    ) => {
                        network_control::validate_checkpoint_anchors(
                            checkpoint_path,
                            &trusted_key,
                            local_identity,
                        )
                        .map_err(anyhow::Error::msg)?;
                        eprintln!(
                            "AWENET follower waiting for a current durable Founder Network Control snapshot on stream 204; topology and registry-dependent APIs return HTTP 503"
                        );
                        Ok((
                            NetworkControlPlane::bootstrap_pending(&trusted_key, now_unix()),
                            trusted_key,
                            false,
                        ))
                    }
                    Err(error) => Err(anyhow::Error::msg(error)),
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    network_control::validate_checkpoint_anchors(
                        checkpoint_path,
                        &trusted_key,
                        local_identity,
                    )
                    .map_err(anyhow::Error::msg)?;
                    eprintln!(
                        "AWENET follower has no local Network Control snapshot; waiting for the pinned Founder on stream 204"
                    );
                    Ok((
                        NetworkControlPlane::bootstrap_pending(&trusted_key, now_unix()),
                        trusted_key,
                        false,
                    ))
                }
                Err(error) => Err(error.into()),
            }
        }
        Err(env::VarError::NotPresent) => {
            let trusted_key = local_identity.public.public_key;
            let control = network_control::load_or_create(path, local_identity, now_unix())
                .map_err(anyhow::Error::msg)?;
            Ok((control, trusted_key, true))
        }
        Err(env::VarError::NotUnicode(_)) => {
            anyhow::bail!("AWE_NETWORK_FOUNDER_PUBLIC_KEY must be valid UTF-8")
        }
    }
}

fn refresh_network_control_once(
    path: &std::path::Path,
    checkpoint_path: &std::path::Path,
    trusted_founder_public_key: &[u8; 32],
    local_node_identity: &Identity,
    control: &NetworkControlState,
) -> Result<bool> {
    // Serialize file reads with the state transition. Otherwise a refresh can
    // read an old file, wait for a newer network-delivered snapshot to commit,
    // and then try to apply the stale candidate after the newer state.
    let mut active = control
        .lock()
        .map_err(|_| anyhow::anyhow!("network control state lock is poisoned"))?;
    let candidate = network_control::load_verified_snapshot(path, trusted_founder_public_key)
        .map_err(anyhow::Error::msg)?;
    active
        .replace_with_verified_snapshot_and_checkpoint(
            candidate,
            checkpoint_path,
            trusted_founder_public_key,
            local_node_identity,
        )
        .map_err(anyhow::Error::msg)
}

struct NetworkControlSnapshotApplyContext<'a> {
    path: &'a std::path::Path,
    checkpoint_path: &'a std::path::Path,
    trusted_founder_public_key: &'a [u8; 32],
    local_node_identity: &'a Identity,
    control: &'a NetworkControlState,
    ready: &'a NetworkControlReadyState,
}

fn apply_network_control_snapshot_bytes(
    context: NetworkControlSnapshotApplyContext<'_>,
    expected_sequence: u64,
    expected_digest: [u8; 32],
    bytes: &[u8],
) -> Result<bool> {
    network_control_sync::verify_snapshot_metadata(
        bytes,
        expected_sequence,
        expected_digest,
        context.trusted_founder_public_key,
    )
    .map_err(anyhow::Error::msg)?;

    let mut active = context
        .control
        .lock()
        .map_err(|_| anyhow::anyhow!("network control state lock is poisoned"))?;
    if !context.ready.load(Ordering::Acquire) {
        let applied = active
            .bootstrap_from_snapshot_bytes(
                context.path,
                bytes,
                context.checkpoint_path,
                context.trusted_founder_public_key,
                context.local_node_identity,
            )
            .map_err(anyhow::Error::msg)?;
        context.ready.store(true, Ordering::Release);
        eprintln!(
            "AWENET follower completed first Founder Network Control bootstrap at sequence {}",
            active.sequence()
        );
        return Ok(applied);
    }
    active
        .replace_with_verified_snapshot_and_checkpoint_from_bytes(
            context.path,
            bytes,
            context.checkpoint_path,
            context.trusted_founder_public_key,
            context.local_node_identity,
        )
        .map_err(anyhow::Error::msg)
}

struct UserRegistrySnapshotApplyContext<'a> {
    snapshot_path: &'a std::path::Path,
    checkpoint_path: &'a std::path::Path,
    trusted_founder_public_key: &'a [u8; 32],
    local_node_identity: &'a Identity,
    replica: &'a UserRegistryReplicaState,
    registry: &'a UserRegistryState,
    ready: &'a UserRegistryReadyState,
}

fn apply_user_registry_snapshot_bytes(
    context: UserRegistrySnapshotApplyContext<'_>,
    expected_sequence: u64,
    expected_digest: [u8; 32],
    bytes: &[u8],
) -> Result<bool> {
    let candidate = user_registry::load_verified_bytes(bytes, context.trusted_founder_public_key)
        .map_err(anyhow::Error::msg)?;
    if candidate.sequence() != expected_sequence
        || *blake3::hash(bytes).as_bytes() != expected_digest
    {
        anyhow::bail!("Founder User Registry snapshot metadata does not match its signed envelope");
    }

    let mut active = context
        .registry
        .lock()
        .map_err(|_| anyhow::anyhow!("user registry state lock is poisoned"))?;
    let mut replica_guard = context
        .replica
        .lock()
        .map_err(|_| anyhow::anyhow!("user registry replica lock is poisoned"))?;

    if replica_guard.is_none() {
        // The pinned Founder and admitted P2P sender were checked by the
        // dispatcher before this first-snapshot bootstrap path is reached.
        let replica = UserRegistryReplica::bootstrap_from_snapshot_bytes(
            context.snapshot_path,
            bytes,
            context.checkpoint_path,
            context.trusted_founder_public_key,
            context.local_node_identity,
        )
        .map_err(anyhow::Error::msg)?;
        eprintln!(
            "AWENET follower completed first Founder User Registry bootstrap at sequence {}",
            replica.sequence()
        );
        *active = replica.registry().clone();
        *replica_guard = Some(replica);
        context.ready.store(true, Ordering::Release);
        return Ok(true);
    }

    let replica = replica_guard
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("user registry replica missing after bootstrap check"))?;
    if active.sequence() > replica.sequence() {
        anyhow::bail!("live User Registry is ahead of its durable follower replica");
    }

    let previous_sequence = replica.sequence();
    let applied = replica.apply_snapshot_bytes(
        context.snapshot_path,
        bytes,
        context.checkpoint_path,
        context.trusted_founder_public_key,
        context.local_node_identity,
    );
    // Publish the already-committed registry even if the redundant checkpoint
    // mirror needs a retry; the durable snapshot and high-water marker are valid.
    *active = replica.registry().clone();
    if replica.sequence() != previous_sequence
        && (replica.sequence() != expected_sequence
            || replica.snapshot_digest() != &expected_digest)
    {
        anyhow::bail!("durable User Registry replica does not match the transferred snapshot");
    }
    context.ready.store(true, Ordering::Release);
    applied.map_err(anyhow::Error::msg)
}

fn spawn_network_control_refresh_loop(
    path: PathBuf,
    checkpoint_path: PathBuf,
    trusted_founder_public_key: [u8; 32],
    local_node_identity: Arc<Identity>,
    control: NetworkControlState,
) {
    let _refresh_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // interval's first tick is immediate; the startup snapshot was already
        // verified, so wait one full interval before reading it again.
        interval.tick().await;
        let mut last_error: Option<String> = None;

        loop {
            interval.tick().await;
            let refresh_path = path.clone();
            let refresh_checkpoint_path = checkpoint_path.clone();
            let refresh_state = Arc::clone(&control);
            let refresh_local_identity = Arc::clone(&local_node_identity);
            let trusted_key = trusted_founder_public_key;
            let result = tokio::task::spawn_blocking(move || {
                refresh_network_control_once(
                    &refresh_path,
                    &refresh_checkpoint_path,
                    &trusted_key,
                    refresh_local_identity.as_ref(),
                    &refresh_state,
                )
            })
            .await;

            match result {
                Ok(Ok(true)) => {
                    let sequence = control
                        .lock()
                        .map(|state| state.sequence())
                        .unwrap_or_default();
                    eprintln!(
                        "AWENET applied newer Founder-signed network snapshot (sequence {sequence})"
                    );
                    last_error = None;
                }
                Ok(Ok(false)) => {
                    last_error = None;
                }
                Ok(Err(error)) => {
                    let message = error.to_string();
                    if last_error.as_deref() != Some(message.as_str()) {
                        eprintln!(
                            "AWENET rejected network snapshot update; retaining last verified state: {message}"
                        );
                    }
                    last_error = Some(message);
                }
                Err(error) => {
                    let message = format!("snapshot refresh worker failed: {error}");
                    if last_error.as_deref() != Some(message.as_str()) {
                        eprintln!(
                            "AWENET rejected network snapshot update; retaining last verified state: {message}"
                        );
                    }
                    last_error = Some(message);
                }
            }
        }
    });
}

async fn send_network_control_sync_ack(
    node: &Node,
    peer_id: &[u8; 32],
    sequence: u64,
    snapshot_digest: [u8; 32],
    status: SnapshotAckStatus,
) {
    let acknowledgement = NetworkControlSyncMessage::SnapshotAck(SnapshotAck {
        version: NETWORK_CONTROL_SYNC_VERSION,
        sequence,
        snapshot_digest,
        status,
    });
    match network_control_sync::encode(&acknowledgement) {
        Ok(encoded) => {
            if let Err(error) = node
                .send_to_peer_confirmed(peer_id, NETWORK_CONTROL_SYNC_STREAM, encoded)
                .await
            {
                eprintln!("AWENET confirmed snapshot acknowledgement to Founder failed: {error}");
            }
        }
        Err(error) => {
            eprintln!("AWENET snapshot acknowledgement encoding failed: {error}");
        }
    }
}

struct HeadlessNetworkControlSync {
    node: Node,
    snapshot_path: PathBuf,
    checkpoint_path: PathBuf,
    trusted_founder_public_key: [u8; 32],
    control: NetworkControlState,
    ready: NetworkControlReadyState,
    policy: PolicyState,
    acknowledgements: NetworkControlSyncAcks,
}

fn spawn_headless_network_control_dispatcher(sync: HeadlessNetworkControlSync) {
    let HeadlessNetworkControlSync {
        node,
        snapshot_path,
        checkpoint_path,
        trusted_founder_public_key,
        control,
        ready,
        policy,
        acknowledgements,
    } = sync;
    tokio::spawn(async move {
        let mut assembler = SnapshotAssembler::default();
        loop {
            if assembler.expire_if_stale(std::time::Instant::now()) {
                eprintln!(
                    "AWENET headless Node discarded an incomplete Founder snapshot after 60 seconds of inactivity"
                );
            }

            // Do not drain unrelated application streams. The headless
            // Network Control runtime owns only stream 204.
            for (sender, payload) in node.take_inbox_for_stream(NETWORK_CONTROL_SYNC_STREAM) {
                let runtime_policy = current_policy(&policy);
                if !runtime_policy.allows_stream(NETWORK_CONTROL_SYNC_STREAM)
                    || !runtime_policy.allows_message(payload.len())
                {
                    continue;
                }

                match network_control_sync::decode(&payload) {
                    Ok(NetworkControlSyncMessage::SnapshotChunk(chunk)) => {
                        // A local Founder never follows another peer. A
                        // follower accepts chunks only from its pinned key.
                        if trusted_founder_public_key == node.identity.public.public_key {
                            continue;
                        }
                        let expected_founder_id =
                            *AweId::from_public_key(&trusted_founder_public_key).as_bytes();
                        match assembler.push_chunk(
                            &sender,
                            &expected_founder_id,
                            &chunk,
                            std::time::Instant::now(),
                        ) {
                            Ok(Some(completed)) => {
                                let sequence = completed.sequence;
                                let snapshot_digest = completed.snapshot_digest;
                                let path = snapshot_path.clone();
                                let checkpoint_path = checkpoint_path.clone();
                                let trusted_key = trusted_founder_public_key;
                                let local_identity = node.identity.clone();
                                let active_control = control.clone();
                                let ready_state = ready.clone();
                                let bytes = completed.bytes;
                                let applied = tokio::task::spawn_blocking(move || {
                                    apply_network_control_snapshot_bytes(
                                        NetworkControlSnapshotApplyContext {
                                            path: &path,
                                            checkpoint_path: &checkpoint_path,
                                            trusted_founder_public_key: &trusted_key,
                                            local_node_identity: local_identity.as_ref(),
                                            control: &active_control,
                                            ready: &ready_state,
                                        },
                                        sequence,
                                        snapshot_digest,
                                        &bytes,
                                    )
                                })
                                .await;

                                let status = match applied {
                                    Ok(Ok(changed)) => {
                                        let status = if changed {
                                            SnapshotAckStatus::Applied
                                        } else {
                                            SnapshotAckStatus::AlreadyCurrent
                                        };
                                        eprintln!(
                                            "AWENET headless follower applied Founder snapshot sequence {sequence} (changed={changed})"
                                        );
                                        status
                                    }
                                    Ok(Err(error)) => {
                                        eprintln!(
                                            "AWENET headless follower rejected Founder snapshot sequence {sequence}: {error}"
                                        );
                                        SnapshotAckStatus::Rejected
                                    }
                                    Err(error) => {
                                        eprintln!(
                                            "AWENET headless snapshot apply worker failed: {error}"
                                        );
                                        SnapshotAckStatus::Rejected
                                    }
                                };
                                send_network_control_sync_ack(
                                    &node,
                                    &sender,
                                    sequence,
                                    snapshot_digest,
                                    status,
                                )
                                .await;
                            }
                            Ok(None) => {}
                            Err(error) => {
                                eprintln!(
                                    "AWENET headless Network Control snapshot chunk rejected: {error}"
                                );
                            }
                        }
                    }
                    Ok(NetworkControlSyncMessage::SnapshotAck(acknowledgement)) => {
                        // Only the local Founder accepts application ACKs,
                        // and only from a Node admitted by its current state.
                        if trusted_founder_public_key != node.identity.public.public_key {
                            continue;
                        }
                        let peers = node.peers().await;
                        let Some(peer) = peers.into_iter().find(|peer| peer.awe_id == sender)
                        else {
                            continue;
                        };
                        let admitted = control
                            .lock()
                            .map(|state| {
                                state.is_node_admitted(&hex::encode(sender), &peer.public_key)
                            })
                            .unwrap_or(false);
                        if !admitted {
                            continue;
                        }
                        let accepted = acknowledgements
                            .lock()
                            .map(|mut tracker| tracker.accept_ack(sender, &acknowledgement))
                            .unwrap_or(false);
                        if !accepted {
                            eprintln!(
                                "AWENET headless Founder ignored unmatched or stale snapshot ACK from {} for sequence {}",
                                hex::encode(sender),
                                acknowledgement.sequence
                            );
                            continue;
                        }
                        eprintln!(
                            "AWENET headless Founder received snapshot ACK from {} for sequence {} ({:?})",
                            hex::encode(sender),
                            acknowledgement.sequence,
                            acknowledgement.status
                        );
                    }
                    Err(error) => {
                        eprintln!("AWENET headless Network Control message rejected: {error}");
                    }
                }
            }

            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
}

async fn send_user_registry_sync_ack(
    node: &Node,
    peer_id: &[u8; 32],
    sequence: u64,
    snapshot_digest: [u8; 32],
    status: SnapshotAckStatus,
) {
    let acknowledgement = UserRegistrySyncMessage::SnapshotAck(SnapshotAck {
        version: NETWORK_CONTROL_SYNC_VERSION,
        sequence,
        snapshot_digest,
        status,
    });
    match user_registry_sync::encode(&acknowledgement) {
        Ok(encoded) => {
            if let Err(error) = node
                .send_to_peer_confirmed(peer_id, USER_REGISTRY_SYNC_STREAM, encoded)
                .await
            {
                eprintln!(
                    "AWENET confirmed User Registry acknowledgement to Founder failed: {error}"
                );
            }
        }
        Err(error) => {
            eprintln!("AWENET User Registry acknowledgement encoding failed: {error}");
        }
    }
}

fn spawn_user_registry_sync_loop(
    node: Node,
    snapshot_path: PathBuf,
    control: NetworkControlState,
    policy: PolicyState,
    acknowledgements: UserRegistrySyncAcks,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        let mut last_attempts = BTreeMap::<[u8; 32], (u64, [u8; 32], std::time::Instant)>::new();

        loop {
            interval.tick().await;
            let runtime_policy = current_policy(&policy);
            if !runtime_policy.allows_stream(USER_REGISTRY_SYNC_STREAM) {
                continue;
            }

            let read_path = snapshot_path.clone();
            let founder_public_key = node.identity.public.public_key;
            let local_founder_id = node.identity.public.awe_id.to_hex();
            let loaded = tokio::task::spawn_blocking(move || -> Result<_> {
                let bytes =
                    user_registry::read_snapshot_bytes(&read_path).map_err(anyhow::Error::msg)?;
                let registry = user_registry::load_verified_bytes(&bytes, &founder_public_key)
                    .map_err(anyhow::Error::msg)?;
                if registry.founder_awe_id() != local_founder_id {
                    anyhow::bail!(
                        "User Registry sync refused a store not signed by the local Founder"
                    );
                }
                Ok((bytes, registry.sequence()))
            })
            .await;
            let (bytes, sequence) = match loaded {
                Ok(Ok(value)) => value,
                Ok(Err(error)) => {
                    eprintln!("AWENET Founder User Registry sync could not load its signed store: {error}");
                    continue;
                }
                Err(error) => {
                    eprintln!("AWENET Founder User Registry sync worker failed: {error}");
                    continue;
                }
            };

            let digest = *blake3::hash(&bytes).as_bytes();
            let messages = match user_registry_sync::chunk_snapshot(&bytes, sequence, digest) {
                Ok(messages) => messages,
                Err(error) => {
                    eprintln!("AWENET Founder User Registry snapshot is not transferable: {error}");
                    continue;
                }
            };
            let current_control = match control.lock() {
                Ok(state) => state.clone(),
                Err(_) => {
                    eprintln!("AWENET User Registry sync paused: network-control lock is poisoned");
                    continue;
                }
            };
            let peers = node.peers().await;
            let now = std::time::Instant::now();
            let peer_ids = peers
                .iter()
                .map(|peer| peer.awe_id)
                .collect::<BTreeSet<_>>();
            last_attempts.retain(|peer_id, _| peer_ids.contains(peer_id));
            if let Ok(mut tracker) = acknowledgements.lock() {
                tracker.retain_peers(&peer_ids);
            } else {
                eprintln!("AWENET User Registry sync paused: acknowledgement tracker is poisoned");
                continue;
            }

            for peer in peers {
                if !current_control.is_node_admitted(&hex::encode(peer.awe_id), &peer.public_key) {
                    last_attempts.remove(&peer.awe_id);
                    if let Ok(mut tracker) = acknowledgements.lock() {
                        tracker.forget_peer(&peer.awe_id);
                    }
                    continue;
                }

                let acknowledged = acknowledgements
                    .lock()
                    .ok()
                    .and_then(|tracker| tracker.status_for(&peer.awe_id, sequence, &digest));
                match acknowledged {
                    Some(SnapshotAckStatus::Applied | SnapshotAckStatus::AlreadyCurrent) => {
                        last_attempts.remove(&peer.awe_id);
                        continue;
                    }
                    Some(SnapshotAckStatus::Rejected) | None => {}
                }

                if last_attempts.get(&peer.awe_id).is_some_and(
                    |(attempted_sequence, attempted_digest, attempted_at)| {
                        *attempted_sequence == sequence
                            && *attempted_digest == digest
                            && now.saturating_duration_since(*attempted_at)
                                < std::time::Duration::from_secs(30)
                    },
                ) {
                    continue;
                }

                let registered = acknowledgements
                    .lock()
                    .map(|mut tracker| tracker.begin_transfer(peer.awe_id, sequence, digest))
                    .is_ok();
                if !registered {
                    eprintln!("AWENET User Registry sync could not register pending transfer");
                    continue;
                }

                let mut payloads = Vec::with_capacity(messages.len());
                let mut sent_all = true;
                for message in &messages {
                    let payload = match user_registry_sync::encode(message) {
                        Ok(payload) => payload,
                        Err(error) => {
                            eprintln!("AWENET User Registry chunk encoding failed: {error}");
                            sent_all = false;
                            break;
                        }
                    };
                    if !runtime_policy.allows_message(payload.len()) {
                        eprintln!(
                            "AWENET User Registry sync paused: chunk size {} exceeds local policy limit {}",
                            payload.len(),
                            runtime_policy.max_message_bytes
                        );
                        sent_all = false;
                        break;
                    }
                    payloads.push(payload);
                }

                if sent_all {
                    let batch_policy = Arc::clone(&policy);
                    match node
                        .send_to_peer_confirmed_batch_with_guard(
                            &peer.awe_id,
                            USER_REGISTRY_SYNC_STREAM,
                            payloads,
                            move |payload_len| {
                                let latest_policy = current_policy(&batch_policy);
                                if latest_policy.allows_stream(USER_REGISTRY_SYNC_STREAM)
                                    && latest_policy.allows_message(payload_len)
                                {
                                    Ok(())
                                } else {
                                    Err(NetworkError::PolicyDenied)
                                }
                            },
                        )
                        .await
                    {
                        Ok(receipts) => {
                            eprintln!(
                                "AWENET delivered {} Founder User Registry chunks to {} with network-level acknowledgements",
                                receipts.len(),
                                hex::encode(peer.awe_id)
                            );
                        }
                        Err(error) => {
                            eprintln!(
                                "AWENET Founder User Registry batch delivery to {} failed: {error}",
                                hex::encode(peer.awe_id)
                            );
                            sent_all = false;
                        }
                    }
                }

                last_attempts.insert(peer.awe_id, (sequence, digest, std::time::Instant::now()));
                if sent_all {
                    eprintln!(
                        "AWENET sent Founder User Registry sequence {sequence} to admitted Node {}",
                        hex::encode(peer.awe_id)
                    );
                } else if let Ok(mut tracker) = acknowledgements.lock() {
                    tracker.cancel_transfer(peer.awe_id, sequence, digest);
                }
            }
        }
    });
}

fn spawn_network_control_sync_loop(
    node: Node,
    snapshot_path: PathBuf,
    control: NetworkControlState,
    policy: PolicyState,
    acknowledgements: NetworkControlSyncAcks,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        let mut last_attempts = BTreeMap::<[u8; 32], (u64, [u8; 32], std::time::Instant)>::new();

        loop {
            interval.tick().await;
            let runtime_policy = current_policy(&policy);
            if !runtime_policy.allows_stream(NETWORK_CONTROL_SYNC_STREAM) {
                continue;
            }

            let read_path = snapshot_path.clone();
            let founder_public_key = node.identity.public.public_key;
            let loaded = tokio::task::spawn_blocking(move || -> Result<_> {
                let bytes =
                    network_control::read_snapshot_bytes(&read_path).map_err(anyhow::Error::msg)?;
                let snapshot =
                    network_control::load_verified_snapshot_bytes(&bytes, &founder_public_key)
                        .map_err(anyhow::Error::msg)?;
                Ok((bytes, snapshot))
            })
            .await;
            let (bytes, snapshot) = match loaded {
                Ok(Ok(value)) => value,
                Ok(Err(error)) => {
                    eprintln!(
                        "AWENET Founder snapshot sync could not load its signed store: {error}"
                    );
                    continue;
                }
                Err(error) => {
                    eprintln!("AWENET Founder snapshot sync worker failed: {error}");
                    continue;
                }
            };

            let local_founder_id = node.identity.public.awe_id.to_hex();
            if snapshot.control().founder_awe_id() != local_founder_id.as_str() {
                eprintln!("AWENET snapshot sync refused a store not signed by the local Founder");
                continue;
            }
            let sequence = snapshot.sequence();
            let digest = snapshot.digest();
            let messages = match network_control_sync::chunk_snapshot(&bytes, sequence, digest) {
                Ok(messages) => messages,
                Err(error) => {
                    eprintln!("AWENET Founder snapshot is not transferable: {error}");
                    continue;
                }
            };
            let current_control = match control.lock() {
                Ok(state) => state.clone(),
                Err(_) => {
                    eprintln!(
                        "AWENET Founder snapshot sync paused: network-control lock is poisoned"
                    );
                    continue;
                }
            };
            let peers = node.peers().await;
            let now = std::time::Instant::now();
            let peer_ids = peers
                .iter()
                .map(|peer| peer.awe_id)
                .collect::<BTreeSet<_>>();
            last_attempts.retain(|peer_id, _| peer_ids.contains(peer_id));
            if let Ok(mut tracker) = acknowledgements.lock() {
                tracker.retain_peers(&peer_ids);
            } else {
                eprintln!(
                    "AWENET Founder snapshot sync paused: acknowledgement tracker is poisoned"
                );
                continue;
            }

            for peer in peers {
                if !current_control.is_node_admitted(&hex::encode(peer.awe_id), &peer.public_key) {
                    last_attempts.remove(&peer.awe_id);
                    if let Ok(mut tracker) = acknowledgements.lock() {
                        tracker.forget_peer(&peer.awe_id);
                    }
                    continue;
                }

                let acknowledged = acknowledgements
                    .lock()
                    .ok()
                    .and_then(|tracker| tracker.status_for(&peer.awe_id, sequence, &digest));
                match acknowledged {
                    Some(SnapshotAckStatus::Applied | SnapshotAckStatus::AlreadyCurrent) => {
                        last_attempts.remove(&peer.awe_id);
                        continue;
                    }
                    Some(SnapshotAckStatus::Rejected) => {
                        // Retry after the same bounded backoff as a missing ACK.
                    }
                    None => {}
                }

                if last_attempts.get(&peer.awe_id).is_some_and(
                    |(attempted_sequence, attempted_digest, attempted_at)| {
                        *attempted_sequence == sequence
                            && *attempted_digest == digest
                            && now.saturating_duration_since(*attempted_at)
                                < std::time::Duration::from_secs(30)
                    },
                ) {
                    continue;
                }

                let registered = acknowledgements
                    .lock()
                    .map(|mut tracker| tracker.begin_transfer(peer.awe_id, sequence, digest))
                    .is_ok();
                if !registered {
                    eprintln!(
                        "AWENET Founder snapshot sync paused: could not register pending transfer"
                    );
                    continue;
                }
                let mut payloads = Vec::with_capacity(messages.len());
                let mut sent_all = true;
                for message in &messages {
                    let payload = match network_control_sync::encode(message) {
                        Ok(payload) => payload,
                        Err(error) => {
                            eprintln!("AWENET snapshot chunk encoding failed: {error}");
                            sent_all = false;
                            break;
                        }
                    };
                    if !runtime_policy.allows_message(payload.len()) {
                        eprintln!(
                            "AWENET snapshot sync paused: chunk size {} exceeds local policy limit {}",
                            payload.len(),
                            runtime_policy.max_message_bytes
                        );
                        sent_all = false;
                        break;
                    }
                    payloads.push(payload);
                }

                if sent_all {
                    let batch_policy = Arc::clone(&policy);
                    match node
                        .send_to_peer_confirmed_batch_with_guard(
                            &peer.awe_id,
                            NETWORK_CONTROL_SYNC_STREAM,
                            payloads,
                            move |payload_len| {
                                let latest_policy = current_policy(&batch_policy);
                                if latest_policy.allows_stream(NETWORK_CONTROL_SYNC_STREAM)
                                    && latest_policy.allows_message(payload_len)
                                {
                                    Ok(())
                                } else {
                                    Err(NetworkError::PolicyDenied)
                                }
                            },
                        )
                        .await
                    {
                        Ok(acknowledgements) => {
                            eprintln!(
                                "AWENET delivered {} Founder snapshot chunks to {} with network-level acknowledgements",
                                acknowledgements.len(),
                                hex::encode(peer.awe_id)
                            );
                        }
                        Err(error) => {
                            eprintln!(
                                "AWENET Founder snapshot batch delivery to {} failed: {error}",
                                hex::encode(peer.awe_id)
                            );
                            sent_all = false;
                        }
                    }
                }

                // Start retry backoff after the complete delivery attempt, not
                // before it: a maximum-size paced snapshot can take over a minute.
                last_attempts.insert(peer.awe_id, (sequence, digest, std::time::Instant::now()));

                if sent_all {
                    eprintln!(
                        "AWENET sent Founder network snapshot sequence {sequence} to admitted Node {}",
                        hex::encode(peer.awe_id)
                    );
                } else if let Ok(mut tracker) = acknowledgements.lock() {
                    tracker.cancel_transfer(peer.awe_id, sequence, digest);
                }
            }
        }
    });
}

fn install_network_peer_admission(node: &Node, control: NetworkControlState) -> Result<()> {
    node.set_peer_authorizer(move |remote_id, remote_public_key| {
        let remote_awe_id = hex::encode(remote_id);
        control
            .lock()
            .map(|state| {
                state.is_trusted_founder(remote_id, remote_public_key)
                    || state.is_node_admitted(&remote_awe_id, remote_public_key)
            })
            .unwrap_or(false)
    })
    .map_err(anyhow::Error::msg)?;
    Ok(())
}

#[derive(Clone)]
struct UiState {
    node: Node,
    messenger: MessengerLog,
    federation_state: FederationState,
    federation_path: PathBuf,
    storage: StorageState,
    pending_acks: PendingAcks,
    pending_shards: PendingShards,
    pending_manifest_acks: PendingManifestAcks,
    storage_tracker: PendingStorageTrackerState,
    policy_state: PolicyState,
    community: CommunityState,
    onecoin_ledger: OnecoinLedgerState,
    onecoin_path: PathBuf,
    onecoin_offers_path: PathBuf,
    contribution: ContributionState,
    contribution_path: PathBuf,
    contribution_accounting: ContributionAccountingState,
    contribution_accounting_path: PathBuf,
    contribution_meter: ContributionMeterState,
    contribution_receipts: ContributionReceiptsState,
    contribution_receipts_path: PathBuf,
    contribution_cosign: ContributionCoSignState,
    contribution_cosign_path: PathBuf,
    cosign_pending: CoSignPendingState,
    coin_transfers: CoinTransferState,
    coin_transfers_path: PathBuf,
    transfer_net: TransferNetState,
    transfer_net_path: PathBuf,
    transfer_net_pending: TransferNetPendingState,
    bytes_served: BytesServedCounter,
    resource_limits: ResourceLimitsState,
    resource_limits_path: PathBuf,
    founder_guard: FounderGuardState,
    user_registry: UserRegistryState,
    user_registry_ready: UserRegistryReadyState,
    user_registry_path: PathBuf,
    user_login: UserLoginState,
    network_control: NetworkControlState,
    network_control_ready: NetworkControlReadyState,
    network_control_path: PathBuf,
    economy: economy_api::EconomyState,
    economy_path: PathBuf,
    verifier_net: economy_api::VerifierNetState,
    verifier_net_path: PathBuf,
    marketplace_catalog: economy_api::RemoteCatalogState,
    host: HostState,
    peer_identities: PeerIdentityState,
    peer_gossip_tracker: PeerGossipTrackerState,
    account_root: AccountRootState,
    nat_state: NatState,
    messenger_e2e: MessengerE2eState,
    messenger_e2e_path: PathBuf,
    ui_address: String,
}

async fn build_onecoin_validators(
    node: &Node,
    configured: &[String],
) -> BTreeMap<String, [u8; 32]> {
    let wanted = configured
        .iter()
        .map(|v| v.to_lowercase())
        .collect::<std::collections::BTreeSet<_>>();
    let mut validators = BTreeMap::new();
    let local_id = node.identity.public.awe_id.to_hex().to_lowercase();
    if wanted.contains(&local_id) {
        validators.insert(local_id, node.identity.public.public_key);
    }
    for peer in node.peers().await {
        let id = hex::encode(peer.awe_id).to_lowercase();
        if wanted.contains(&id) {
            validators.insert(id, peer.public_key);
        }
    }
    validators
}

fn default_vault() -> PathBuf {
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".awep2p").join("identity.vault");
    }
    if let Some(profile) = env::var_os("USERPROFILE") {
        return PathBuf::from(profile)
            .join(".awep2p")
            .join("identity.vault");
    }
    PathBuf::from("identity.vault")
}

fn usage() -> ! {
    eprintln!("AWEp2P\n\nUsage:\n  awe-node                 Start the complete local product\n  awe-node app             Start UI + local node\n  awe-node secret <username> [out-file]\n  awe-node init <username> [vault-file]\n  awe-node run <vault-file> <password> <listen-addr> [bootstrap-addr ...]\n  awe-node id <vault-file> <password> <username>\n  awe-node status [vault-file]\n  awe-node diagnostics\n  awe-node mesh <listen-port>\n  awe-node health\n  awe-node probe <address>\n  awe-node admission-proof <secret-file> <founder-awe-id> <centre-id> <next-sequence> <at-unix>");
    std::process::exit(2)
}

fn generate_secret_file(username_str: &str, out_path: Option<PathBuf>) -> Result<()> {
    let username = Username::new(username_str).map_err(anyhow::Error::msg)?;
    let identity = Identity::generate(username);
    let secret = AweSecret::generate(&identity);
    let bytes = secret
        .to_bytes()
        .context("failed to serialize .awesecret")?;
    let path = out_path.unwrap_or_else(|| {
        if let Some(home) = env::var_os("HOME") {
            PathBuf::from(home)
                .join(".awep2p")
                .join(format!("{username_str}.awesecret"))
        } else {
            PathBuf::from(format!("{username_str}.awesecret"))
        }
    });
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write(&path, &bytes)?;
    println!("AWE-ID: {}", secret.awe_id);
    println!(
        "Node Descriptor: {}",
        format_node_descriptor(identity.public.awe_id.as_bytes())
    );
    println!("Saved: {}", path.display());
    Ok(())
}

fn init(username: &str, path: PathBuf) -> Result<()> {
    let identity =
        Identity::generate(Username::new(username.to_owned()).map_err(anyhow::Error::msg)?);
    let password = rpassword::prompt_password("Vault password: ")?;
    if password.is_empty() {
        anyhow::bail!("vault password must not be empty");
    }
    let vault = LocalVault::seal(&identity, &password).map_err(anyhow::Error::msg)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write(&path, &vault)?;
    println!("AWE-ID: {}", identity.public.awe_id.to_hex());
    println!("Identity vault: {}", path.display());
    Ok(())
}

fn load_identity(path: &PathBuf, password: &str, username: &str) -> Result<Identity> {
    let data = fs::read(path)?;
    LocalVault::open(
        &data,
        Username::new(username.to_owned()).map_err(anyhow::Error::msg)?,
        password,
    )
    .map_err(anyhow::Error::msg)
}

fn build_node_admission_proof(
    secret_path: &PathBuf,
    founder_awe_id: &str,
    centre_id: &str,
    next_sequence: u64,
    at_unix: u64,
) -> Result<serde_json::Value> {
    if next_sequence == 0 {
        anyhow::bail!("next_sequence must be greater than zero");
    }
    let secret_bytes = fs::read(secret_path)
        .with_context(|| format!("failed to read node secret: {}", secret_path.display()))?;
    let identity = AweSecret::from_bytes(&secret_bytes)
        .map_err(anyhow::Error::msg)?
        .authenticate()
        .map_err(anyhow::Error::msg)?;
    let message = network_control::node_admission_message(
        founder_awe_id,
        centre_id,
        &identity.public.public_key,
        next_sequence,
        at_unix,
    )
    .map_err(anyhow::Error::msg)?;
    let action = NetworkAction::AdmitNode {
        centre_id: centre_id.to_owned(),
        public_key: identity.public.public_key,
        proof_signature: identity.sign(&message),
    };
    Ok(serde_json::json!({
        "node_awe_id": identity.public.awe_id.to_hex(),
        "public_key": hex::encode(identity.public.public_key),
        "founder_awe_id": founder_awe_id,
        "centre_id": centre_id,
        "next_sequence": next_sequence,
        "at_unix": at_unix,
        "action": action
    }))
}

fn http_response(status: &str, content_type: &str, body: &str) -> Vec<u8> {
    http_response_with_allow(status, content_type, body, None)
}

/// Same as `http_response`, plus the RFC 9110 `Allow` header that a
/// 405 response MUST carry naming the methods the route accepts.
/// `allow` comes only from the static `allowed_methods_for_path`
/// table, never from request input, so it cannot inject headers.
fn http_response_with_allow(
    status: &str,
    content_type: &str,
    body: &str,
    allow: Option<&str>,
) -> Vec<u8> {
    let allow_header = allow.map(|a| format!("Allow: {a}\r\n")).unwrap_or_default();
    format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{allow_header}X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}
fn http_response_bytes(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut response=format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    response.extend_from_slice(body);
    response
}

/// Drop the body of a fully built response, keeping every header
/// (including the Content-Length the equivalent GET would send).
/// This is how HEAD answers: GET's status and headers, no body
/// (RFC 9110 section 9.3.2). Responses built here always contain
/// the header terminator; if it is missing the bytes pass through
/// unchanged rather than being truncated blindly.
fn strip_http_body(response: Vec<u8>) -> Vec<u8> {
    match response.windows(4).position(|window| window == b"\r\n\r\n") {
        Some(end) => response[..end + 4].to_vec(),
        None => response,
    }
}

async fn write_json_error(
    stream: &mut tokio::net::TcpStream,
    head_request: bool,
    status: &str,
    message: &str,
) -> Result<()> {
    let body = serde_json::json!({"status":"error","error":message}).to_string();
    let response = http_response(status, "application/json; charset=utf-8", &body);
    let response = if head_request {
        strip_http_body(response)
    } else {
        response
    };
    stream.write_all(&response).await?;
    stream.shutdown().await?;
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    let hostname = if host.starts_with('[') {
        let Some(close) = host.find(']') else {
            return false;
        };
        let suffix = &host[close + 1..];
        if !suffix.is_empty() {
            let Some(port) = suffix.strip_prefix(':') else {
                return false;
            };
            if port.parse::<u16>().is_err() {
                return false;
            }
        }
        &host[..=close]
    } else if let Some((hostname, port)) = host.rsplit_once(':') {
        if hostname.contains(':') || port.parse::<u16>().is_err() {
            return false;
        }
        hostname
    } else {
        host
    };

    hostname.eq_ignore_ascii_case("localhost") || hostname == "127.0.0.1" || hostname == "[::1]"
}

/// The local control UI must not trust a caller-controlled Host header as proof
/// that a TCP client is local. A listener may be bound to a non-loopback
/// address for other node metadata, so enforce the peer address as well.
fn local_peer_allowed(peer: SocketAddr) -> bool {
    peer.ip().is_loopback()
}

/// Preserve the existing object usage when splitting newly available disk
/// capacity. Quotas are maximum-used-byte limits, not just fresh free space.
fn split_storage_quotas(
    available_free: u64,
    existing_node_bytes: u64,
    existing_site_bytes: u64,
) -> Option<(u64, u64)> {
    let site_growth = available_free / 4;
    let node_growth = available_free.checked_sub(site_growth)?;
    let node_quota = existing_node_bytes.checked_add(node_growth)?;
    let site_quota = existing_site_bytes.checked_add(site_growth)?;
    node_quota.checked_add(site_quota)?;
    if node_quota == 0 && site_quota == 0 {
        None
    } else {
        Some((node_quota, site_quota))
    }
}

fn site_host_id(host: &str) -> Option<String> {
    let (hostname, port) = host.trim().rsplit_once(':')?;
    if port.parse::<u16>().ok()? == 0 {
        return None;
    }
    let id = hostname.strip_suffix(".localhost")?;
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(id.to_ascii_lowercase())
}

/// The tail of a site-scoped path `/site/<id>[/...]`: `""` for
/// the bare prefix, `"/..."` below it, `None` for anything else.
/// The id segment is claimed on a segment boundary only (a
/// suffix glued to the id is another namespace), and hex case
/// is insignificant, matching every other consumer of the id:
/// the host parser and the main-host redirect arm lowercase it
/// and the allowed-methods table accepts any hexdigit. The
/// `/site/` namespace itself stays case-sensitive, as on the
/// main host. Shared by the origin gate and the file mapping
/// so the two claims cannot drift.
fn site_scoped_tail<'a>(id: &str, path: &'a str) -> Option<&'a str> {
    let rest = path.strip_prefix("/site/")?;
    let (segment, tail) = match rest.find('/') {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    segment.eq_ignore_ascii_case(id).then_some(tail)
}

fn site_path_matches(id: &str, path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    if site_scoped_tail(id, path).is_some() {
        return true;
    }

    // A site-specific origin may serve root-relative assets such as /app.js,
    // but must never expose the node control API or another site's namespace.
    let lower = path.to_ascii_lowercase();
    lower != "/api"
        && !lower.starts_with("/api/")
        && lower != "/site"
        && !lower.starts_with("/site/")
}
/// Hosted sites receive a dedicated origin limited to that site's
/// files. This gate checks origin and path only; method honesty is
/// enforced in `serve_ui` dispatch (GET/HEAD serve, OPTIONS answers
/// 204 + Allow, anything else is an honest 405), so a wrong method
/// on the site's own path is a 405 rather than an origin 403. The
/// API and other sites' namespaces stay 403 for every method.
fn local_request_allowed(request: &str) -> bool {
    let line = request.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let _method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    let mut host = None;
    let mut origin = None;
    for line in request.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((n, v)) = line.split_once(':') else {
            continue;
        };
        let n = n.trim();
        let v = v.trim();
        if n.eq_ignore_ascii_case("host") {
            if host.replace(v).is_some() {
                return false;
            }
        } else if n.eq_ignore_ascii_case("origin") && origin.replace(v).is_some() {
            return false;
        }
    }
    let Some(host) = host else { return false };
    if let Some(id) = site_host_id(host) {
        if !site_path_matches(&id, path) {
            return false;
        }
        return origin
            .map(|v| v.eq_ignore_ascii_case(&format!("http://{host}")))
            .unwrap_or(true);
    }
    match origin {
        None => host.eq_ignore_ascii_case("awenet") || is_loopback_host(host),
        Some(v) => is_loopback_host(host) && v.eq_ignore_ascii_case(&format!("http://{host}")),
    }
}
fn decode_site_path(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3
        } else {
            out.push(bytes[i]);
            i += 1
        }
    }
    String::from_utf8(out).ok()
}
fn site_request_file_path(id: &str, path: &str) -> Option<String> {
    let tail = match site_scoped_tail(id, path) {
        Some(tail) => tail.strip_prefix('/').unwrap_or(tail),
        None => path.strip_prefix('/').unwrap_or(path),
    };
    let decoded = decode_site_path(tail)?;
    let raw = if decoded.is_empty() || decoded == "/" {
        "/index.html".to_string()
    } else if decoded.starts_with('/') {
        decoded
    } else {
        format!("/{decoded}")
    };
    awep2p_core::host::normalize_path(&raw).ok()
}
fn valid_site_content_type(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.contains('\r')
        && !value.contains('\n')
        && value.contains('/')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" /;=.+-_".contains(&b))
}

/// Bounds for the local HTTP control API. The header and body size limits
/// predate this hardening; the timeouts, header-line cap, strict
/// Content-Length/Transfer-Encoding validation close slowloris and
/// request-smuggling holes that the size limits alone did not cover (a
/// client could previously hold a connection task forever by trickling
/// bytes, an unparseable or duplicate Content-Length was silently treated
/// as an empty body, and chunked bodies were silently dropped).
const HTTP_HEADER_LIMIT: usize = 64 * 1024;
const HTTP_BODY_LIMIT: usize = 64 * 1024 * 1024;
const HTTP_MAX_HEADER_LINES: usize = 100;
const HTTP_HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const HTTP_BODY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const HTTP_MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Why reading an HTTP request failed, carrying the status to report to the
/// client instead of silently dropping the connection.
#[derive(Debug)]
enum HttpRequestError {
    BadRequest(&'static str),
    HeadersTooLarge(&'static str),
    BodyTooLarge(&'static str),
    Timeout(&'static str),
    Closed(&'static str),
    Io(std::io::Error),
}

impl HttpRequestError {
    fn status(&self) -> &'static str {
        match self {
            Self::BadRequest(_) | Self::Closed(_) | Self::Io(_) => "400 Bad Request",
            Self::HeadersTooLarge(_) => "431 Request Header Fields Too Large",
            Self::BodyTooLarge(_) => "413 Payload Too Large",
            Self::Timeout(_) => "408 Request Timeout",
        }
    }

    fn message(&self) -> &'static str {
        match self {
            Self::BadRequest(message)
            | Self::HeadersTooLarge(message)
            | Self::BodyTooLarge(message)
            | Self::Timeout(message)
            | Self::Closed(message) => message,
            Self::Io(_) => "failed to read HTTP request",
        }
    }
}

impl std::fmt::Display for HttpRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "failed to read HTTP request: {error}"),
            other => f.write_str(other.message()),
        }
    }
}

impl std::error::Error for HttpRequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for HttpRequestError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Validate the header block and return the declared body length.
///
/// A missing Content-Length means an empty body (plain GETs rely on this).
/// Anything ambiguous is rejected rather than guessed: duplicate or
/// unparseable Content-Length values, whitespace-folded or malformed header
/// lines, and any Transfer-Encoding (chunked bodies are not implemented, so
/// accepting the header would silently drop the body).
fn parse_http_content_length(headers: &str) -> Result<usize, HttpRequestError> {
    let mut content_length: Option<usize> = None;
    let mut header_lines = 0usize;
    for line in headers.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        header_lines += 1;
        if header_lines > HTTP_MAX_HEADER_LINES {
            return Err(HttpRequestError::HeadersTooLarge("too many HTTP headers"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpRequestError::BadRequest(
                "folded HTTP headers are not accepted",
            ));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpRequestError::BadRequest("malformed HTTP header line"));
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(HttpRequestError::BadRequest("malformed HTTP header line"));
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpRequestError::BadRequest(
                "Transfer-Encoding is not supported; send Content-Length",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpRequestError::BadRequest(
                    "duplicate Content-Length header",
                ));
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpRequestError::BadRequest(
                    "invalid Content-Length header",
                ));
            }
            // An all-digits value that overflows usize is certainly over
            // the body limit.
            let parsed = value
                .parse::<usize>()
                .map_err(|_| HttpRequestError::BodyTooLarge("HTTP request body too large"))?;
            if parsed > HTTP_BODY_LIMIT {
                return Err(HttpRequestError::BodyTooLarge(
                    "HTTP request body too large",
                ));
            }
            content_length = Some(parsed);
        }
    }
    Ok(content_length.unwrap_or(0))
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Result<String, HttpRequestError> {
    read_http_request_bounded(stream, HTTP_HEADER_READ_TIMEOUT, HTTP_BODY_IDLE_TIMEOUT).await
}

async fn read_http_request_bounded(
    stream: &mut tokio::net::TcpStream,
    header_timeout: std::time::Duration,
    body_idle_timeout: std::time::Duration,
) -> Result<String, HttpRequestError> {
    let mut data = Vec::with_capacity(8192);
    // The whole header block must arrive within header_timeout; without a
    // deadline a trickling client holds its connection task forever.
    let header_end = tokio::time::timeout(header_timeout, async {
        loop {
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(HttpRequestError::Closed(
                    "client closed connection before HTTP headers",
                ));
            }
            data.extend_from_slice(&chunk[..n]);
            // Search before enforcing the size limit: a single segment may
            // legitimately carry the end of a within-limit header block
            // plus body bytes that push the buffer past the header limit.
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let header_end = pos + 4;
                if header_end > HTTP_HEADER_LIMIT {
                    return Err(HttpRequestError::HeadersTooLarge("HTTP headers too large"));
                }
                return Ok(header_end);
            }
            if data.len() > HTTP_HEADER_LIMIT {
                return Err(HttpRequestError::HeadersTooLarge("HTTP headers too large"));
            }
        }
    })
    .await
    .map_err(|_| HttpRequestError::Timeout("timed out reading HTTP headers"))??;

    let content_length = {
        let headers = String::from_utf8_lossy(&data[..header_end]);
        parse_http_content_length(&headers)?
    };

    let target = header_end + content_length;
    if data.len() > target {
        data.truncate(target);
    }
    // Append body bytes as they actually arrive instead of pre-allocating
    // the declared Content-Length, so a bare header cannot force a
    // BODY_LIMIT-sized allocation. Each read must make progress within
    // body_idle_timeout.
    while data.len() < target {
        let mut chunk = [0u8; 16384];
        let n = tokio::time::timeout(body_idle_timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| HttpRequestError::Timeout("timed out reading HTTP request body"))??;
        if n == 0 {
            return Err(HttpRequestError::Closed(
                "client closed connection before request body was complete",
            ));
        }
        let take = n.min(target - data.len());
        data.extend_from_slice(&chunk[..take]);
    }

    String::from_utf8(data).map_err(|_| HttpRequestError::BadRequest("HTTP request must be UTF-8"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_onecoin_atoms(value: &serde_json::Value) -> Result<u128, String> {
    let raw = if let Some(text) = value.as_str() {
        text.trim().to_owned()
    } else if value.is_number() {
        value.to_string()
    } else {
        return Err("amount_coins must be a number or decimal string".into());
    };
    if raw.is_empty() || raw.contains('e') || raw.contains('E') {
        return Err("amount_coins must be a plain decimal value".into());
    }
    let mut parts = raw.split('.');
    let whole = parts.next().unwrap_or("");
    let fraction = parts.next().unwrap_or("");
    if parts.next().is_some() || whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return Err("amount_coins has invalid decimal syntax".into());
    }
    if fraction.len() > 8 || !fraction.chars().all(|c| c.is_ascii_digit()) {
        return Err("amount_coins supports at most 8 decimal places".into());
    }
    let whole_atoms = whole
        .parse::<u128>()
        .map_err(|_| "amount_coins is too large".to_string())?
        .checked_mul(ATOMS_PER_COIN)
        .ok_or_else(|| "amount_coins is too large".to_string())?;
    let padded = format!("{fraction:0<8}");
    let fraction_atoms = if padded.is_empty() {
        0
    } else {
        padded
            .parse::<u128>()
            .map_err(|_| "amount_coins has invalid precision".to_string())?
    };
    whole_atoms
        .checked_add(fraction_atoms)
        .ok_or_else(|| "amount_coins is too large".to_string())
}

fn parse_json_u64(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    value
        .get(field)
        .and_then(|value| value.as_u64())
        .ok_or_else(|| format!("{field} must be a non-negative integer"))
}

fn parse_json_u32(value: &serde_json::Value, field: &str) -> Result<u32, String> {
    u32::try_from(parse_json_u64(value, field)?).map_err(|_| format!("{field} is too large"))
}

fn parse_json_u16(value: &serde_json::Value, field: &str) -> Result<u16, String> {
    u16::try_from(parse_json_u64(value, field)?).map_err(|_| format!("{field} is too large"))
}

fn parse_hex_array<const N: usize>(value: &str, field: &str) -> Result<[u8; N], String> {
    if value.len() != N * 2 {
        return Err(format!(
            "{field} must contain exactly {} hexadecimal characters",
            N * 2
        ));
    }
    let bytes = hex::decode(value).map_err(|_| format!("{field} must be hexadecimal"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{field} must contain exactly {N} bytes"))
}

fn parse_bearer_token(request: &str) -> Result<[u8; 32], String> {
    let value = request
        .lines()
        .skip(1)
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then_some(value.trim())
        })
        .ok_or_else(|| "authorization bearer token is required".to_string())?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next().unwrap_or("");
    let token = parts.next().unwrap_or("");
    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() {
        return Err("authorization must use one Bearer token".into());
    }
    parse_hex_array::<32>(token, "bearer token")
}

fn user_login_error_status(error: &UserLoginError) -> &'static str {
    match error {
        UserLoginError::UnknownOrInactive => "404 Not Found",
        UserLoginError::InvalidChallenge
        | UserLoginError::InvalidSignature
        | UserLoginError::InvalidToken => "401 Unauthorized",
        UserLoginError::ChallengeCapacity | UserLoginError::SessionCapacity => {
            "429 Too Many Requests"
        }
        UserLoginError::TimestampOverflow => "400 Bad Request",
        UserLoginError::RandomnessUnavailable => "503 Service Unavailable",
    }
}

fn validate_user_bearer_session(
    registry: &UserRegistry,
    login: &mut UserLogin,
    token: &[u8; 32],
) -> Result<UserAccount, UserLoginError> {
    login.validate_session(registry, token, now_unix())
}

/// Runs one site-management operation under an active AWEID session.
/// The lock order is User Registry -> User Login -> Site Host, matching the
/// privileged control-plane routes and preventing suspension/logout from
/// racing a site ownership mutation.
fn site_api_with_session<F>(
    request: &str,
    user_registry: &UserRegistryState,
    user_login: &UserLoginState,
    operation: F,
) -> (&'static str, &'static str, String)
where
    F: FnOnce(&UserAccount) -> (&'static str, &'static str, String),
{
    let token = match parse_bearer_token(request) {
        Ok(token) => token,
        Err(error) => {
            return (
                "401 Unauthorized",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":error}).to_string(),
            )
        }
    };

    match user_registry.lock() {
        Ok(registry) => match user_login.lock() {
            Ok(mut login) => match validate_user_bearer_session(&registry, &mut login, &token) {
                Ok(account) => operation(&account),
                Err(_) => (
                    "401 Unauthorized",
                    "application/json; charset=utf-8",
                    r#"{"status":"error","error":"invalid_or_expired_session"}"#.into(),
                ),
            },
            Err(_) => (
                "500 Internal Server Error",
                "application/json; charset=utf-8",
                r#"{"status":"error","error":"user_login_lock_failed"}"#.into(),
            ),
        },
        Err(_) => (
            "500 Internal Server Error",
            "application/json; charset=utf-8",
            r#"{"status":"error","error":"user_registry_lock_failed"}"#.into(),
        ),
    }
}

fn user_account_json(account: &UserAccount) -> serde_json::Value {
    serde_json::json!({
        "awe_id": account.awe_id,
        "username": account.username,
        "public_key": hex::encode(account.public_key),
        "role": account.role.as_str(),
        "status": account.status.as_str(),
        "created_at_unix": account.created_at_unix,
        "updated_at_unix": account.updated_at_unix,
        "sequence": account.sequence
    })
}

fn parse_admin_user_page(request: &str) -> Result<(Option<String>, usize), &'static str> {
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let query = target.split_once('?').map(|(_, query)| query).unwrap_or("");
    let mut after = None;
    let mut limit = 50usize;
    let mut limit_seen = false;

    for pair in query.split('&').filter(|part| !part.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "after" => {
                if after.is_some() {
                    return Err("duplicate_after_cursor");
                }
                let id = AweId::from_hex(value).map_err(|_| "invalid_after_cursor")?;
                after = Some(id.to_hex());
            }
            "limit" => {
                if limit_seen {
                    return Err("duplicate_limit");
                }
                limit_seen = true;
                limit = value.parse::<usize>().map_err(|_| "invalid_limit")?;
                if !(1..=100).contains(&limit) {
                    return Err("limit_out_of_range");
                }
            }
            _ => return Err("unsupported_query_parameter"),
        }
    }

    Ok((after, limit))
}

fn user_registry_error_status(error: &UserRegistryError) -> &'static str {
    match error {
        UserRegistryError::InvalidSignature
        | UserRegistryError::FounderProtected
        | UserRegistryError::WrongFounder
        | UserRegistryError::InvalidStoreSignature
        | UserRegistryError::InsufficientPrivileges
        | UserRegistryError::ProtectedAccount => "403 Forbidden",
        UserRegistryError::UnknownUser => "404 Not Found",
        UserRegistryError::UsernameTaken | UserRegistryError::AlreadyRegistered => "409 Conflict",
        _ => "400 Bad Request",
    }
}

fn network_control_error_status(error: &NetworkControlError) -> &'static str {
    match error {
        NetworkControlError::NotFounder
        | NetworkControlError::InvalidSignature
        | NetworkControlError::InvalidNodeProof
        | NetworkControlError::WrongFounder
        | NetworkControlError::RegistryMismatch
        | NetworkControlError::InsufficientPrivileges
        | NetworkControlError::ProtectedAction => "403 Forbidden",
        NetworkControlError::UnknownActor => "404 Not Found",
        NetworkControlError::SequenceExhausted
        | NetworkControlError::TimestampWentBackwards
        | NetworkControlError::StaleSnapshot
        | NetworkControlError::SnapshotEquivocation
        | NetworkControlError::CheckpointMissing
        | NetworkControlError::CheckpointBootstrapConsumed
        | NetworkControlError::InvalidCheckpoint
        | NetworkControlError::Topology(_) => "409 Conflict",
        NetworkControlError::ActionTooLarge | NetworkControlError::StoreTooLarge => {
            "413 Payload Too Large"
        }
        NetworkControlError::TimestampInFuture
        | NetworkControlError::InvalidIdentifier
        | NetworkControlError::InvalidMetrics => "400 Bad Request",
        NetworkControlError::InvalidState
        | NetworkControlError::InvalidStoreVersion
        | NetworkControlError::Serialization(_)
        | NetworkControlError::Io(_) => "500 Internal Server Error",
    }
}

fn site_manifest_owned_by(
    manifest: &awep2p_core::host::SiteManifest,
    account: &UserAccount,
    node_identity: &Identity,
) -> bool {
    if manifest.owner_awe_id.is_empty() {
        // Backward compatibility: old manifests had only the node publisher
        // key. They remain manageable by the matching local founder AWEID.
        account.awe_id == node_identity.public.awe_id.to_hex()
            && manifest.owner_key.as_slice() == node_identity.public.public_key.as_slice()
    } else {
        manifest.owner_awe_id == account.awe_id
            && manifest.owner_public_key == Some(account.public_key)
    }
}

fn site_api_list(
    host: &HostState,
    identity: &Identity,
    account: &UserAccount,
) -> (&'static str, &'static str, String) {
    let guard = match host.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                "500 Internal Server Error",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"site host lock failed"}).to_string(),
            )
        }
    };
    match guard.list_manifests() {
        Ok(manifests) => {
            let sites = manifests
                .into_iter()
                .filter(|manifest| site_manifest_owned_by(manifest, account, identity))
                .map(|manifest| {
                    let bytes = manifest
                        .files
                        .iter()
                        .fold(0u64, |total, file| total.saturating_add(file.size));
                    let id = hex::encode(manifest.root_hash);
                    let open = manifest.open();
                    serde_json::json!({
                        "site_id": id,
                        "name": manifest.domain,
                        "version": manifest.version,
                        "files": manifest.files.len(),
                        "bytes": bytes,
                        "open": open,
                        "owner_awe_id": account.awe_id,
                        "url": format!("awe://site-{id}")
                    })
                })
                .collect::<Vec<_>>();
            let count = sites.len();
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::json!({
                    "status":"ok",
                    "sites":sites,
                    "count":count,
                    "cleanup_pending":guard.cleanup_pending()
                })
                .to_string(),
            )
        }
        Err(error) => (
            "500 Internal Server Error",
            "application/json; charset=utf-8",
            serde_json::json!({
                "status":"error",
                "error":format!("cannot list site manifests: {error}"),
                "cleanup_pending":guard.cleanup_pending()
            })
            .to_string(),
        ),
    }
}
fn site_api_get(
    domain: &str,
    host: &HostState,
    identity: &Identity,
    account: &UserAccount,
) -> (&'static str, &'static str, String) {
    let domain = domain.trim().to_ascii_lowercase();
    if !awep2p_core::registry::valid_name(&domain) {
        return (
            "400 Bad Request",
            "application/json; charset=utf-8",
            serde_json::json!({"status":"error","error":"invalid site domain"}).to_string(),
        );
    }
    let guard = match host.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                "500 Internal Server Error",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"site host lock failed"}).to_string(),
            )
        }
    };
    match guard.load_manifest(&domain) {
        Ok(manifest) if site_manifest_owned_by(&manifest, account, identity) => {
            let id = hex::encode(manifest.root_hash);
            let name = manifest.domain.clone();
            let version = manifest.version;
            let files = manifest.files.clone();
            let open = manifest.open();
            (
                "200 OK",
                "application/json; charset=utf-8",
                serde_json::json!({
                    "status":"ok",
                    "site_id":id,
                    "name":name,
                    "version":version,
                    "files":files,
                    "open":open,
                    "owner_awe_id":account.awe_id
                })
                .to_string(),
            )
        }
        Ok(_) => (
            "403 Forbidden",
            "application/json; charset=utf-8",
            r#"{"status":"error","error":"site_owner_mismatch"}"#.into(),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (
            "404 Not Found",
            "application/json; charset=utf-8",
            r#"{"status":"error","error":"site_not_found"}"#.into(),
        ),
        Err(error) => (
            "500 Internal Server Error",
            "application/json; charset=utf-8",
            serde_json::json!({
                "status":"error",
                "error":format!("cannot load site manifest: {error}")
            })
            .to_string(),
        ),
    }
}
fn site_api_publish(
    body: &str,
    host: &HostState,
    identity: &Identity,
    account: &UserAccount,
) -> (&'static str, &'static str, String) {
    let payload = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":format!("invalid JSON: {e}")})
                    .to_string(),
            )
        }
    };
    let domain = payload
        .get("domain")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let version = payload
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let files =
        match payload.get("files").and_then(serde_json::Value::as_array) {
            Some(v) if !v.is_empty() && v.len() <= 256 => v,
            _ => return (
                "400 Bad Request",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"files must contain 1-256 entries"})
                    .to_string(),
            ),
        };
    if !awep2p_core::registry::valid_name(&domain) || version == 0 {
        return (
            "400 Bad Request",
            "application/json; charset=utf-8",
            serde_json::json!({"status":"error","error":"invalid domain or version"}).to_string(),
        );
    }
    let (max_file, max_site) = match host.lock() {
        Ok(g) => (g.policy().max_file_bytes, g.policy().max_site_bytes),
        Err(_) => {
            return (
                "500 Internal Server Error",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"site host lock failed"}).to_string(),
            )
        }
    };
    let mut staged = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0u64;
    let mut index = false;
    for f in files {
        let path = match f.get("path").and_then(serde_json::Value::as_str) {
            Some(v) => v,
            None => {
                return (
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"file path required"}).to_string(),
                )
            }
        };
        let path = match awep2p_core::host::normalize_path(path) {
            Ok(v) => v,
            Err(e) => {
                return (
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":e.to_string()}).to_string(),
                )
            }
        };
        if !seen.insert(path.clone()) {
            return (
                "400 Bad Request",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"duplicate file path"}).to_string(),
            );
        }
        index |= path == "/index.html";
        let ct = f
            .get("content_type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("text/plain; charset=utf-8");
        if !valid_site_content_type(ct) {
            return (
                "400 Bad Request",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"invalid content type"}).to_string(),
            );
        }
        let data = if let Some(v) = f.get("content").and_then(serde_json::Value::as_str) {
            v.as_bytes().to_vec()
        } else if let Some(v) = f.get("data_hex").and_then(serde_json::Value::as_str) {
            match hex::decode(v) {
                Ok(v) => v,
                Err(_) => {
                    return (
                        "400 Bad Request",
                        "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":"invalid data_hex"})
                            .to_string(),
                    )
                }
            }
        } else {
            return (
                "400 Bad Request",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"file content required"}).to_string(),
            );
        };
        if data.len() as u64 > max_file {
            return (
                "413 Payload Too Large",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"file exceeds host limit"}).to_string(),
            );
        }
        total = match total.checked_add(data.len() as u64) {
            Some(v) if v <= max_site => v,
            _ => {
                return (
                    "413 Payload Too Large",
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"site exceeds host limit"})
                        .to_string(),
                )
            }
        };
        staged.push((path, ct.to_string(), data));
    }
    if !index {
        return (
            "400 Bad Request",
            "application/json; charset=utf-8",
            serde_json::json!({"status":"error","error":"site requires /index.html"}).to_string(),
        );
    }
    let mut g = match host.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                "500 Internal Server Error",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"site host lock failed"}).to_string(),
            )
        }
    };
    match g.load_manifest(&domain) {
        Ok(old) => {
            if !site_manifest_owned_by(&old, account, identity) {
                return (
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    r#"{"status":"error","error":"site_owner_mismatch"}"#.into(),
                );
            }
            if version <= old.version {
                return (
                    "409 Conflict",
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"version must increase"})
                        .to_string(),
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return (
                "500 Internal Server Error",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":format!("manifest invalid: {e}")})
                    .to_string(),
            )
        }
    }
    let mut hosted = Vec::new();
    for (path, ct, data) in staged {
        match g.publish_file(&path, &data, &ct) {
            Ok(v) => hosted.push(v),
            Err(e) if e.kind() == std::io::ErrorKind::StorageFull => {
                let _ = g.collect_garbage();
                return (
                    "507 Insufficient Storage",
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"site quota exceeded"}).to_string(),
                );
            }
            Err(e) => {
                let _ = g.collect_garbage();
                return (
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":e.to_string()}).to_string(),
                );
            }
        }
    }
    let manifest = match g.publish_manifest_for_user(
        &domain,
        version,
        identity,
        &account.awe_id,
        &account.public_key,
        hosted,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = g.collect_garbage();
            return (
                "400 Bad Request",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":e.to_string()}).to_string(),
            );
        }
    };
    if let Err(e) = g.save_manifest(&manifest) {
        let _ = g.collect_garbage();
        return (
            "500 Internal Server Error",
            "application/json; charset=utf-8",
            serde_json::json!({"status":"error","error":e.to_string()}).to_string(),
        );
    }
    let id = hex::encode(manifest.root_hash);
    let (garbage_collected_objects, cleanup_pending) = match g.collect_garbage() {
        Ok(removed) => (removed, false),
        Err(_) => (0, true),
    };
    (
        "201 Created",
        "application/json; charset=utf-8",
        serde_json::json!({
            "status": "published",
            "name": manifest.domain,
            "version": manifest.version,
            "site_id": id,
            "owner_awe_id": account.awe_id,
            "files": manifest.files.len(),
            "url": format!("awe://site-{id}"),
            "garbage_collected_objects": garbage_collected_objects,
            "cleanup_pending": cleanup_pending
        })
        .to_string(),
    )
}
fn site_api_unpublish(
    domain: &str,
    host: &HostState,
    identity: &Identity,
    account: &UserAccount,
) -> (&'static str, &'static str, String) {
    let domain = domain.trim().to_ascii_lowercase();
    if !awep2p_core::registry::valid_name(&domain) {
        return (
            "400 Bad Request",
            "application/json; charset=utf-8",
            serde_json::json!({"status":"error","error":"invalid site domain"}).to_string(),
        );
    }
    let mut g = match host.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                "500 Internal Server Error",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"site host lock failed"}).to_string(),
            )
        }
    };
    let manifest = match g.load_manifest(&domain) {
        Ok(manifest) => manifest,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (
                "404 Not Found",
                "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"site_not_found"}).to_string(),
            )
        }
        Err(error) => return (
            "500 Internal Server Error",
            "application/json; charset=utf-8",
            serde_json::json!({"status":"error","error":format!("cannot load manifest: {error}")})
                .to_string(),
        ),
    };
    if !site_manifest_owned_by(&manifest, account, identity) {
        return (
            "403 Forbidden",
            "application/json; charset=utf-8",
            r#"{"status":"error","error":"site_owner_mismatch"}"#.into(),
        );
    }
    if let Err(error) = g.remove_manifest(&domain) {
        let (status, message) = if error.kind() == std::io::ErrorKind::NotFound {
            ("404 Not Found", "site_not_found".to_string())
        } else {
            ("500 Internal Server Error", error.to_string())
        };
        return (
            status,
            "application/json; charset=utf-8",
            serde_json::json!({"status":"error","error":message}).to_string(),
        );
    }
    let (garbage_collected_objects, cleanup_pending) = match g.collect_garbage() {
        Ok(removed) => (removed, false),
        Err(_) => (0, true),
    };
    (
        "200 OK",
        "application/json; charset=utf-8",
        serde_json::json!({
            "status": "unpublished",
            "name": domain,
            "site_id": hex::encode(manifest.root_hash),
            "owner_awe_id": account.awe_id,
            "garbage_collected_objects": garbage_collected_objects,
            "cleanup_pending": cleanup_pending
        })
        .to_string(),
    )
}

fn site_file_response(host: &HostState, id: &str, requested: &str) -> Vec<u8> {
    match host.lock() {
        Ok(mut guard) => match guard.find_manifest_by_id(id) {
            Ok(manifest) => {
                let content_type = manifest
                    .files
                    .iter()
                    .find(|file| file.path == requested)
                    .map(|file| file.content_type.clone())
                    .unwrap_or_else(|| "application/octet-stream".into());
                match guard.get_authorized(&manifest, requested, None) {
                    Ok(bytes) => http_response_bytes("200 OK", &content_type, &bytes),
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            || error.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        http_response_bytes(
                            "404 Not Found",
                            "text/plain; charset=utf-8",
                            b"Not Found",
                        )
                    }
                    Err(_) => http_response_bytes(
                        "500 Internal Server Error",
                        "text/plain; charset=utf-8",
                        b"Site read failed",
                    ),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => http_response_bytes(
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"Site not found",
            ),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => http_response_bytes(
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"Invalid site ID",
            ),
            Err(_) => http_response_bytes(
                "500 Internal Server Error",
                "text/plain; charset=utf-8",
                b"Site manifest invalid",
            ),
        },
        Err(_) => http_response_bytes(
            "500 Internal Server Error",
            "text/plain; charset=utf-8",
            b"Site host unavailable",
        ),
    }
}

fn network_control_required_route(path: &str) -> bool {
    path == "/api/network/control" || path == "/api/network/topology"
}

fn user_registry_required_route(method: &str, path: &str) -> bool {
    path.starts_with("/api/auth/")
        || path == "/api/users"
        || path.starts_with("/api/users/")
        || path.starts_with("/api/admin/")
        || path == "/api/sites"
        || path.starts_with("/api/sites/")
        || (path == "/api/network/control" && method == "POST")
}

/// JSON for `GET /api/identity/gossip/metrics`: the live gossip relay
/// counters/backlog from the shared tracker (the same Arc the relay
/// loop sends against and the dispatcher settles acks into). Pure
/// snapshot — reading it settles, expires, and prunes nothing.
/// Counters are cumulative for this process run only; a restart
/// resets them with the delta state, so they never claim delivery
/// across restarts. `ack_keys_unmatched_total` counts acked keys
/// that settled nothing (never sent to that peer, already settled,
/// duplicate, or untracked peer).
fn gossip_metrics_json(
    tracker: &peer_identity::GossipRelayTracker,
    now_epoch: i64,
) -> serde_json::Value {
    let m = tracker.metrics(now_epoch);
    serde_json::json!({
        "status": "ok",
        "scope": "this_process_run",
        "peers_tracked": m.peers_tracked,
        "keys_pending": m.keys_pending,
        "keys_delivered": m.keys_delivered,
        "keys_skipped": m.keys_skipped,
        "peers_in_backoff": m.peers_in_backoff,
        "sent_keys_total": m.sent_keys_total,
        "ack_keys_settled_total": m.ack_keys_settled_total,
        "ack_keys_unmatched_total": m.ack_keys_unmatched_total,
        "skipped_keys_total": m.skipped_keys_total,
        "send_failures_total": m.send_failures_total,
    })
}

/// A known site-host path: `/site/<64-hex site id>` optionally
/// followed by `/...`. Anything else under `/site/` (short or
/// non-hex id, extra characters glued to the id) is not a known
/// route, so it earns no Allow entry and keeps the existing
/// invalid-id 400 / unknown-path 404 handling.
fn is_site_host_path(path: &str) -> bool {
    let Some(route) = path.strip_prefix("/site/") else {
        return false;
    };
    let id = route.split('/').next().unwrap_or("");
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The parameterized user lookup `/api/users/<awe-id>`, shared by
/// dispatch and the allowed-methods table so they cannot drift.
/// The exact sibling `/api/users/register` is POST-only and is
/// not a lookup: without this exclusion `GET /api/users/register`
/// fell into the lookup arm and answered 400 `invalid_awe_id`
/// while OPTIONS advertised Allow: POST and DELETE got the honest
/// 405. (The sites prefix already excluded its exact sibling
/// `/api/sites/publish` the same way.) Other suffixes, including
/// the empty one, keep their existing lookup handling.
fn is_user_lookup_path(path: &str) -> bool {
    path.starts_with("/api/users/") && path != "/api/users/register"
}

/// The parameterized site route `/api/sites/<domain>`, shared by
/// dispatch and the allowed-methods table like
/// `is_user_lookup_path` above. The exact sibling
/// `/api/sites/publish` is POST-only and is not a domain: the
/// exclusion used to be repeated inline in the two dispatch arms
/// and left implicit (exact-match ordering) in the table, so the
/// three claims could drift. Other suffixes, including the empty
/// one and `publish/`, keep their existing domain handling.
fn is_site_domain_path(path: &str) -> bool {
    path.starts_with("/api/sites/") && path != "/api/sites/publish"
}

/// Whether a successful POST to `path` opened a founder verifier
/// window that must be announced right away. The economy handler
/// accepts trailing slashes on its routes, so the announce gate
/// must accept the same forms the handler ran: it used to compare
/// the raw target (query string included) for exact equality, so
/// `POST /api/founder/verifier/window/` or `.../window?x=1`
/// opened a real window that was never announced immediately —
/// exactly the short-window case the immediate announce exists
/// for. Callers pass the query-free `path`.
fn is_founder_window_path(path: &str) -> bool {
    path.trim_end_matches('/') == "/api/founder/verifier/window"
}

/// Whether a successful POST to `path` changed the storefront
/// listing (create, update, or deactivate) and must be announced
/// right away. Claimed on segment boundaries only, mirroring the
/// economy handler's route shapes and its trailing-slash forms:
/// the bare `starts_with("/api/storefront/products")` prefix it
/// replaces also claimed lookalike siblings such as
/// `/api/storefront/productsXYZ` (only the handler's 200 kept
/// those from announcing). Callers pass the query-free `path`.
fn is_storefront_product_mutation_path(path: &str) -> bool {
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/api/storefront/products" {
        return true;
    }
    let Some(rest) = trimmed.strip_prefix("/api/storefront/products/") else {
        return false;
    };
    let mut segments = rest.split('/');
    matches!(
        (segments.next(), segments.next(), segments.next()),
        (Some(id), Some("update" | "deactivate"), None) if !id.is_empty()
    )
}

/// Whether `serve_ui` dispatch hands `path` to the economy
/// handler. The economy namespaces are claimed on a segment
/// boundary only — the exact prefix or the prefix followed by
/// `/` — so lookalike siblings (`/api/awenetworkXYZ`,
/// `/api/founderXYZ/tasks`, ...) are not claimed by the prefix:
/// the allowed-methods table already calls them unknown, and
/// they now reach the same plain 404 (no Allow) as every other
/// unknown path instead of the economy handler's
/// unknown-endpoint answer. The price route keeps the
/// trailing-slash form the economy handler accepts.
fn is_economy_dispatch_path(path: &str) -> bool {
    const PREFIXES: [&str; 5] = [
        "/api/awenetwork",
        "/api/founder",
        "/api/storefront",
        "/api/i18n",
        "/api/verifier",
    ];
    PREFIXES.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) || path.trim_end_matches('/') == "/api/onecoin/price"
}

/// Allowed methods for API routes that only accept specific
/// methods. Used to answer 405 (not 404) when a known route is
/// called with the wrong method. Exact routes are matched first
/// so `/api/users/register` (POST) and `/api/sites/publish`
/// (POST) win over the parameterized prefixes below them.
/// Keep in sync with the route match in `serve_ui`.
fn allowed_methods_for_path(path: &str) -> Option<&'static str> {
    Some(match path {
        // Static UI assets and the read-only status routes below
        // used to answer every method with a 200 body. They are
        // GET-only (HEAD routes as GET); naming them here makes
        // OPTIONS answer 204 + Allow and wrong methods reach the
        // honest 405 arm instead of running the handler.
        "/"
        | "/index.html"
        | "/style.css"
        | "/app.js"
        | "/onecoin.js"
        | "/onecoin.css"
        | "/economy.css"
        | "/awenetwork.js"
        | "/storefront.js"
        | "/founder.js"
        | "/vendor/qrcode.js"
        | "/i18n.js"
        | "/launcher.js"
        | "/api/node"
        | "/api/policy"
        | "/api/status"
        | "/api/federation"
        | "/api/health"
        | "/api/call/signals"
        | "/api/groups"
        | "/api/channels"
        | "/api/messenger"
        | "/api/store/catalog"
        | "/api/security"
        | "/api/storage/get"
        | "/api/storage/health"
        | "/api/storage"
        | "/api/admin/users"
        | "/api/auth/session"
        | "/api/identity/gossip/metrics"
        | "/api/identity/peers"
        | "/api/identity/peers/export"
        | "/api/onebank/wallet"
        | "/api/security/passkeys"
        | "/api/sites"
        | "/api/storage/manifests"
        | "/api/users"
        | "/api/network/topology"
        | "/api/contribution"
        | "/api/messenger/prekeys"
        | "/api/account/aggregation"
        | "/api/contribution/receipts"
        | "/api/contribution/epochs"
        | "/api/network/nat"
        | "/api/wallet"
        | "/api/wallet/transfers" => "GET",
        "/api/admin/users/role"
        | "/api/admin/users/status"
        | "/api/auth/challenge"
        | "/api/auth/login"
        | "/api/auth/logout"
        | "/api/call/signal"
        | "/api/channels/create"
        | "/api/channels/publish"
        | "/api/channels/subscribe"
        | "/api/connect"
        | "/api/federation/generate"
        | "/api/federation/import"
        | "/api/groups/create"
        | "/api/groups/members"
        | "/api/groups/send"
        | "/api/identity/peers/sync"
        | "/api/messenger/send"
        | "/api/onebank/wallet/send"
        | "/api/resources/admit"
        | "/api/sites/publish"
        | "/api/storage/manifests/replicate"
        | "/api/storage/push"
        | "/api/storage/put"
        | "/api/store/install"
        | "/api/users/register"
        | "/api/contribution/accrue"
        | "/api/contribution/settle"
        | "/api/contribution/receipts/verify"
        | "/api/contribution/receipts/import"
        | "/api/contribution/cosign/request"
        | "/api/contribution/cosign/import"
        | "/api/wallet/transfer"
        | "/api/wallet/transfers/import"
        | "/api/wallet/transfers/verify"
        | "/api/wallet/transfers/deliver"
        | "/api/wallet/transfers/attest"
        | "/api/wallet/transfers/attest/intake"
        | "/api/account/enrollment/invite"
        | "/api/account/enrollment/bundle"
        | "/api/account/enrollment/assemble"
        | "/api/account/holder-consent"
        | "/api/network/nat/discover"
        | "/api/messenger/prekeys/publish"
        | "/api/messenger/prekeys/request"
        | "/api/messenger/prekeys/rotate"
        | "/api/messenger/prekeys/import"
        | "/api/messenger/prekeys/replenish"
        | "/api/network/nat/punch" => "POST",
        "/api/identity/announcement"
        | "/api/network/control"
        | "/api/onebank/contribution"
        | "/api/contribution/cosign"
        | "/api/onebank/exchange/offers"
        | "/api/resources/limits" => "GET, POST",
        // Parameterized routes: `/api/users/<awe-id>` is read-only
        // and `/api/sites/<domain>` reads or unpublishes. Their
        // exact siblings above already returned, so the prefix
        // cannot shadow register/publish.
        _ if is_user_lookup_path(path) => "GET",
        _ if is_site_domain_path(path) => "GET, DELETE",
        // Hosted site files are read-only: the main host redirects
        // GET (HEAD routes as GET) to the site origin and the site
        // origin serves GET. Naming the route here makes OPTIONS
        // answer 204 + Allow and wrong methods reach the honest
        // 405 arms in `serve_ui` instead of redirecting or serving.
        _ if is_site_host_path(path) => "GET",
        // Economy-prefix routes keep their own table next to the
        // handler that owns them (economy_api::handle), so the
        // Allow answer cannot drift from the real routing.
        _ => return economy_api::allowed_methods_for_path(path),
    })
}

/// OPTIONS answer for a known route: 204 with the real Allow
/// header from the static table and no body. No handler runs and
/// no state is touched, so this is honest even before bootstrap
/// completes. Unknown paths return None and fall through to
/// normal routing, where they stay 404 without an Allow header.
fn options_response(path: &str) -> Option<Vec<u8>> {
    let allow = allowed_methods_for_path(path)?;
    Some(http_response_with_allow(
        "204 No Content",
        "text/plain; charset=utf-8",
        "",
        Some(allow),
    ))
}

/// Honest 405 for a known route called with the wrong method:
/// the Allow header and JSON field both come from the static
/// `allowed_methods_for_path` table, never from request input.
fn method_not_allowed_response(allow: Option<&str>) -> Vec<u8> {
    let body = serde_json::json!({
        "status": "error",
        "error": "method_not_allowed",
        "allow": allow,
    })
    .to_string();
    http_response_with_allow(
        "405 Method Not Allowed",
        "application/json; charset=utf-8",
        &body,
        allow,
    )
}

/// True only when `method` would actually run the handler for a
/// known route. The bootstrap gates below use this so they block
/// exactly the requests that need bootstrapped state: a wrong
/// method on a known gated route falls through to the honest 405
/// (HEAD already routes as GET, so HEAD on a POST-only gated
/// route is a bodyless 405, not a 503), and an unknown path under
/// a gated prefix (`/api/auth/nope`, `/api/admin/nope`) falls
/// through to the same 404 it gets after bootstrap, instead of
/// a 503 claiming bootstrap is what stands in its way.
fn known_route_accepts_method(method: &str, path: &str) -> bool {
    allowed_methods_for_path(path)
        .is_some_and(|allow| allow.split(", ").any(|allowed| allowed == method))
}

/// JSON snapshot for the NAT panel. `configured_stun_server` reflects
/// AWENET_STUN_SERVER only; there is no built-in external dependency,
/// so without it (or a request-supplied server) discovery is honestly
/// unavailable rather than silently calling a third party.
fn nat_status_json(state: &NatState, transport_punch: Option<TransportPunchReport>) -> String {
    let snapshot = state
        .lock()
        .map(|nat| nat.snapshot())
        .unwrap_or_else(|_| NatTraversal::new().snapshot());
    serde_json::json!({
        "status": "ok",
        "nat": snapshot,
        // Last hole-punch outcome from the transport connect path
        // (Node::connect). not_attempted/failed/blocked_by_environment
        // never claim a punched path; the connection fell back to
        // direct TCP. succeeded requires a real probe ACK.
        "transport_punch": transport_punch.unwrap_or_default(),
        "configured_stun_server": env::var("AWENET_STUN_SERVER").ok().filter(|v| !v.trim().is_empty()),
        "configured_second_stun_server": env::var("AWENET_STUN_SERVER_2").ok().filter(|v| !v.trim().is_empty()),
    })
    .to_string()
}

fn resolve_udp_addr(value: &str) -> Result<SocketAddr, String> {
    use std::net::ToSocketAddrs;
    value
        .trim()
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve '{value}': {e}"))?
        .next()
        .ok_or_else(|| format!("cannot resolve '{value}': no addresses"))
}

/// Enable the transport hole-punch attempt (Node::connect) from
/// operator configuration only: AWENET_STUN_SERVER[_2] enables
/// reflexive discovery + punch; AWENET_HOLEPUNCH_TRANSPORT=1 enables
/// punch-only probing of the peer address. With neither set the
/// attempt stays not_attempted — AWENET never silently contacts a
/// third-party STUN server. An unresolvable STUN server is reported
/// and leaves the attempt disabled rather than faking configuration.
/// (Preserved from the cycle lineage 60104d4 during group-E2E
/// unification; it is not part of either group scheme.)
fn configure_transport_hole_punch(node: &Node) {
    let stun = env::var("AWENET_STUN_SERVER")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let punch_only = env::var("AWENET_HOLEPUNCH_TRANSPORT")
        .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if let Some(server_str) = stun {
        match resolve_udp_addr(&server_str) {
            Ok(server) => {
                let second = env::var("AWENET_STUN_SERVER_2")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .and_then(|v| resolve_udp_addr(&v).ok());
                node.set_transport_punch_config(TransportPunchConfig {
                    enabled: true,
                    stun_server: Some(server),
                    second_stun_server: second,
                    ..TransportPunchConfig::default()
                });
                eprintln!(
                    "AWENET transport hole punch enabled: reflexive discovery via {server_str}, \
                     bounded attempts before direct TCP fallback"
                );
            }
            Err(error) => {
                eprintln!(
                    "AWENET transport hole punch NOT enabled: {error}; \
                     connections use direct TCP and report not_attempted"
                );
            }
        }
    } else if punch_only {
        node.set_transport_punch_config(TransportPunchConfig {
            enabled: true,
            ..TransportPunchConfig::default()
        });
        eprintln!(
            "AWENET transport hole punch enabled (punch-only, no STUN discovery): \
             bounded attempts before direct TCP fallback"
        );
    }
}

/// POST /api/network/nat/discover {stun_server?, second_stun_server?}
/// Runs a real STUN Binding exchange (2s timeout). Failure is recorded
/// in the state machine and returned; no address is ever invented.
async fn nat_discover_response(
    state: &NatState,
    transport_punch: Option<TransportPunchReport>,
    raw_body: &str,
) -> (&'static str, String) {
    let parsed: serde_json::Value = if raw_body.trim().is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_str(raw_body) {
            Ok(v) => v,
            Err(e) => return (
                "400 Bad Request",
                serde_json::json!({"status":"error","error":format!("invalid discover JSON: {e}")})
                    .to_string(),
            ),
        }
    };
    let pick = |key: &str, env_key: &str| -> Option<String> {
        parsed
            .get(key)
            .and_then(|v| v.as_str())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .or_else(|| env::var(env_key).ok().filter(|v| !v.trim().is_empty()))
    };
    let Some(server_str) = pick("stun_server", "AWENET_STUN_SERVER") else {
        return ("400 Bad Request", serde_json::json!({
            "status":"error",
            "error":"no STUN server configured: pass stun_server (host:port) or set AWENET_STUN_SERVER; AWENET does not silently use a third-party server",
            "nat": serde_json::from_str::<serde_json::Value>(&nat_status_json(state, transport_punch.clone())).ok().and_then(|v| v.get("nat").cloned()),
        }).to_string());
    };
    let second_str = pick("second_stun_server", "AWENET_STUN_SERVER_2");
    let server = match resolve_udp_addr(&server_str) {
        Ok(a) => a,
        Err(e) => {
            return (
                "400 Bad Request",
                serde_json::json!({"status":"error","error":e}).to_string(),
            )
        }
    };
    let second = match second_str.as_deref().map(resolve_udp_addr).transpose() {
        Ok(a) => a,
        Err(e) => {
            return (
                "400 Bad Request",
                serde_json::json!({"status":"error","error":e}).to_string(),
            )
        }
    };
    if let Err(e) = state
        .lock()
        .map(|mut nat| nat.begin_discovery(&server_str))
        .unwrap_or_else(|_| Err("nat state lock poisoned".into()))
    {
        return (
            "409 Conflict",
            serde_json::json!({"status":"error","error":e}).to_string(),
        );
    }
    let outcome = tokio::task::spawn_blocking(move || {
        awep2p_core::nat_traversal::discover_reflexive(
            server,
            second,
            std::time::Duration::from_secs(2),
        )
    })
    .await;
    match outcome {
        Ok(Ok(found)) => {
            if let Ok(mut nat) = state.lock() {
                let _ =
                    nat.record_observation(found.local, found.reflexive, found.second_reflexive);
            }
            ("200 OK", nat_status_json(state, transport_punch.clone()))
        }
        Ok(Err(e)) => {
            let reason = format!("STUN discovery via {server_str} failed: {e}");
            if let Ok(mut nat) = state.lock() {
                let _ = nat.record_discovery_failure(reason.clone());
            }
            ("502 Bad Gateway", serde_json::json!({"status":"error","error":reason,"nat":serde_json::from_str::<serde_json::Value>(&nat_status_json(state, transport_punch.clone())).ok().and_then(|v| v.get("nat").cloned())}).to_string())
        }
        Err(e) => {
            let reason = format!("STUN discovery task failed: {e}");
            if let Ok(mut nat) = state.lock() {
                let _ = nat.record_discovery_failure(reason.clone());
            }
            (
                "500 Internal Server Error",
                serde_json::json!({"status":"error","error":reason}).to_string(),
            )
        }
    }
}

/// POST /api/network/nat/punch {peer: "ip:port"} — UDP hole-punch
/// attempt. Success requires a probe ACK from the peer (core logic);
/// a timeout is reported as failed, never as connected.
async fn nat_punch_response(
    state: &NatState,
    transport_punch: Option<TransportPunchReport>,
    raw_body: &str,
) -> (&'static str, String) {
    let parsed: serde_json::Value =
        match serde_json::from_str(raw_body) {
            Ok(v) => v,
            Err(e) => return (
                "400 Bad Request",
                serde_json::json!({"status":"error","error":format!("invalid punch JSON: {e}")})
                    .to_string(),
            ),
        };
    let Some(peer_str) = parsed
        .get("peer")
        .and_then(|v| v.as_str())
        .filter(|v| !v.trim().is_empty())
    else {
        return (
            "400 Bad Request",
            serde_json::json!({"status":"error","error":"peer (ip:port) is required"}).to_string(),
        );
    };
    let peer = match resolve_udp_addr(peer_str) {
        Ok(a) => a,
        Err(e) => {
            return (
                "400 Bad Request",
                serde_json::json!({"status":"error","error":e}).to_string(),
            )
        }
    };
    if let Err(e) = state
        .lock()
        .map(|mut nat| nat.begin_punch(peer))
        .unwrap_or_else(|_| Err("nat state lock poisoned".into()))
    {
        return (
            "409 Conflict",
            serde_json::json!({"status":"error","error":e}).to_string(),
        );
    }
    let nonce = random_hex_id(8).unwrap_or_else(|_| format!("{}", now_unix()));
    let outcome = tokio::task::spawn_blocking(move || {
        awep2p_core::nat_traversal::attempt_hole_punch(
            peer,
            &nonce,
            std::time::Duration::from_secs(3),
        )
    })
    .await;
    match outcome {
        Ok(Ok(true)) => {
            if let Ok(mut nat) = state.lock() {
                let _ = nat.record_punch_result(true, "");
            }
            ("200 OK", nat_status_json(state, transport_punch.clone()))
        }
        Ok(Ok(false)) => {
            let reason = format!("no probe acknowledgement from {peer} within 3s; peer may be unreachable, behind symmetric NAT, or not punching back");
            if let Ok(mut nat) = state.lock() {
                let _ = nat.record_punch_result(false, &reason);
            }
            ("200 OK", nat_status_json(state, transport_punch.clone()))
        }
        Ok(Err(e)) => {
            let reason = format!("hole punch to {peer} failed: {e}");
            if let Ok(mut nat) = state.lock() {
                let _ = nat.record_punch_result(false, &reason);
            }
            ("502 Bad Gateway", serde_json::json!({"status":"error","error":reason,"nat":serde_json::from_str::<serde_json::Value>(&nat_status_json(state, transport_punch.clone())).ok().and_then(|v| v.get("nat").cloned())}).to_string())
        }
        Err(e) => {
            let reason = format!("hole punch task failed: {e}");
            if let Ok(mut nat) = state.lock() {
                let _ = nat.record_punch_result(false, &reason);
            }
            (
                "500 Internal Server Error",
                serde_json::json!({"status":"error","error":reason}).to_string(),
            )
        }
    }
}

async fn serve_ui(mut stream: tokio::net::TcpStream, state: UiState) -> Result<()> {
    let UiState {
        node,
        host,
        messenger,
        federation_state,
        federation_path,
        storage,
        pending_acks,
        pending_shards,
        pending_manifest_acks,
        storage_tracker,
        policy_state,
        community,
        onecoin_ledger,
        onecoin_path,
        onecoin_offers_path,
        contribution,
        contribution_path,
        contribution_accounting,
        contribution_accounting_path,
        contribution_meter,
        contribution_receipts,
        contribution_receipts_path,
        contribution_cosign,
        contribution_cosign_path,
        cosign_pending,
        coin_transfers,
        coin_transfers_path,
        transfer_net,
        transfer_net_path,
        transfer_net_pending,
        bytes_served,
        resource_limits,
        resource_limits_path,
        founder_guard,
        user_registry,
        user_registry_ready,
        user_registry_path,
        user_login,
        network_control,
        network_control_ready,
        network_control_path,
        economy,
        economy_path,
        verifier_net,
        verifier_net_path,
        marketplace_catalog,
        peer_identities,
        peer_gossip_tracker,
        account_root,
        nat_state,
        messenger_e2e,
        messenger_e2e_path,
        ui_address,
    } = state;
    let local_node_awe_id = node.identity.public.awe_id.to_hex();
    let local_founder = network_control
        .lock()
        .map(|control| control.founder_awe_id() == local_node_awe_id.as_str())
        .unwrap_or(false);
    let request = match read_http_request(&mut stream).await {
        Ok(request) => request,
        Err(error) => {
            // Report the bound that rejected the request (400/408/413/431)
            // instead of silently dropping the connection.
            eprintln!("UI request rejected: {error}");
            let _ = write_json_error(&mut stream, false, error.status(), error.message()).await;
            return Ok(());
        }
    };
    let request_line = request.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    // HEAD is GET without a body (RFC 9110 section 9.3.2): route
    // it as GET so it earns GET's real status and headers, then
    // strip the body at every write below. HEAD on a POST-only
    // route therefore reaches the same honest 405 as GET does.
    let head_request = method == "HEAD";
    let method = if head_request { "GET" } else { method };
    if !local_request_allowed(&request) {
        let response = http_response(
            "403 Forbidden",
            "application/json; charset=utf-8",
            r#"{"status":"error","error":"local_origin_not_allowed"}"#,
        );
        let response = if head_request {
            strip_http_body(response)
        } else {
            response
        };
        stream.write_all(&response).await?;
        stream.shutdown().await?;
        return Ok(());
    }
    // OPTIONS on a known API route is answered from the static
    // table alone; unknown paths fall through and stay 404.
    if method == "OPTIONS" {
        if let Some(response) = options_response(path) {
            stream.write_all(&response).await?;
            stream.shutdown().await?;
            return Ok(());
        }
    }
    if !network_control_ready.load(Ordering::Acquire)
        && (network_control_required_route(path) || user_registry_required_route(method, path))
        && known_route_accepts_method(method, path)
    {
        return write_json_error(
            &mut stream,
            head_request,
            "503 Service Unavailable",
            "network_control_bootstrap_pending",
        )
        .await;
    }
    if !user_registry_ready.load(Ordering::Acquire)
        && user_registry_required_route(method, path)
        && known_route_accepts_method(method, path)
    {
        return write_json_error(
            &mut stream,
            head_request,
            "503 Service Unavailable",
            "user_registry_bootstrap_pending",
        )
        .await;
    }
    let request_host = request
        .lines()
        .skip(1)
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("host").then_some(v.trim())
        })
        .unwrap_or("");
    if let Some(id) = site_host_id(request_host) {
        // Site files are GET-only (HEAD already routes as GET and
        // strips the body below). OPTIONS on the scoped
        // `/site/<id>/...` path was answered from the static table
        // above; root-relative asset paths reach here instead, so
        // answer OPTIONS and wrong methods honestly here too,
        // deriving Allow from the table's site-host entry. No file
        // is served for a non-GET method.
        if method != "GET" {
            let allow = allowed_methods_for_path(&format!("/site/{id}"));
            let response = if method == "OPTIONS" {
                http_response_with_allow("204 No Content", "text/plain; charset=utf-8", "", allow)
            } else {
                method_not_allowed_response(allow)
            };
            stream.write_all(&response).await?;
            stream.shutdown().await?;
            return Ok(());
        }
        let requested = match site_request_file_path(&id, path) {
            Some(path) => path,
            None => {
                let response = http_response(
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    "Invalid site path",
                );
                let response = if head_request {
                    strip_http_body(response)
                } else {
                    response
                };
                stream.write_all(&response).await?;
                stream.shutdown().await?;
                return Ok(());
            }
        };
        let response = site_file_response(&host, &id, &requested);
        let response = if head_request {
            strip_http_body(response)
        } else {
            response
        };
        stream.write_all(&response).await?;
        stream.shutdown().await?;
        return Ok(());
    }
    if let Some(route) = path.strip_prefix("/site/") {
        let mut parts = route.splitn(2, '/');
        let id = parts.next().unwrap_or("").to_ascii_lowercase();
        if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            let response = http_response(
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "Invalid site ID",
            );
            let response = if head_request {
                strip_http_body(response)
            } else {
                response
            };
            stream.write_all(&response).await?;
            stream.shutdown().await?;
            return Ok(());
        }
        // Only GET (HEAD routes as GET) redirects to the site
        // origin; OPTIONS was answered 204 from the static table
        // above. A wrong method on this known site-host path is an
        // honest 405 naming GET, not a redirect the client would
        // replay against the site origin.
        if method != "GET" {
            let response = method_not_allowed_response(allowed_methods_for_path(path));
            stream.write_all(&response).await?;
            stream.shutdown().await?;
            return Ok(());
        }
        let tail = parts.next().unwrap_or("index.html");
        let tail = if tail.is_empty() { "index.html" } else { tail };
        let port = ui_address
            .rsplit_once(':')
            .map(|(_, port)| port)
            .unwrap_or("41800");
        let expected = format!("{id}.localhost:{port}");
        let query = target.split_once('?').map(|(_, value)| value);
        let query = query.filter(|value| {
            !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_control())
        });
        let location = match query {
            Some(query) => format!("http://{expected}/site/{id}/{tail}?{query}"),
            None => format!("http://{expected}/site/{id}/{tail}"),
        };
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await?;
        return Ok(());
    }
    let (status, mime, body) = match path {
        "/" | "/index.html" if method == "GET" => ("200 OK", "text/html; charset=utf-8", UI_HTML.to_string()),
        "/style.css" if method == "GET" => ("200 OK", "text/css; charset=utf-8", UI_CSS.to_string()),
        "/app.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", UI_JS.to_string()),
        "/onecoin.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", ONECOIN_JS.to_string()),
        "/onecoin.css" if method == "GET" => ("200 OK", "text/css; charset=utf-8", ONECOIN_CSS.to_string()),
        "/economy.css" if method == "GET" => ("200 OK", "text/css; charset=utf-8", ECONOMY_CSS.to_string()),
        "/awenetwork.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", AWENETWORK_JS.to_string()),
        "/storefront.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", STOREFRONT_JS.to_string()),
        "/founder.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", FOUNDER_JS.to_string()),
        "/vendor/qrcode.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", QR_JS.to_string()),
        "/i18n.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", I18N_JS.to_string()),
        "/launcher.js" if method == "GET" => ("200 OK", "application/javascript; charset=utf-8", LAUNCHER_JS.to_string()),
        "/api/resources/limits" if method == "GET" => {
            let limits = current_resource_limits(&resource_limits);
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "limits": limits,
                "sharing_enabled": limits.sharing_enabled,
            }).to_string())
        },
        "/api/resources/limits" if method == "POST" => {
            // Owner settings surface. The UI listener already enforces
            // local-origin for every route; invalid limits are rejected
            // and nothing is persisted or applied.
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: Result<OwnerResourceLimits, String> = serde_json::from_str(body)
                .map_err(|error| format!("invalid resource limits JSON: {error}"))
                .and_then(|limits: OwnerResourceLimits| {
                    limits.validate().map(|()| limits).map_err(|e| e.to_string())
                });
            match parsed {
                Ok(limits) => match serde_json::to_vec_pretty(&limits)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| {
                        atomic_write(&resource_limits_path, &bytes).map_err(|e| e.to_string())
                    })
                {
                    Ok(()) => {
                        if let Ok(mut guard) = resource_limits.lock() { *guard = limits; }
                        ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                            "status":"saved","limits":limits,
                        }).to_string())
                    },
                    Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":error}).to_string()),
                },
                Err(error) => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":error}).to_string()),
            }
        },
        "/api/resources/admit" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: Result<ResourceRequest, String> = (|| {
                let value: serde_json::Value = serde_json::from_str(body)
                    .map_err(|error| format!("invalid resource request JSON: {error}"))?;
                Ok(ResourceRequest {
                    cpu_percent: parse_json_u32(&value, "cpu_percent")?,
                    ram_mb: parse_json_u64(&value, "ram_mb")?,
                    storage_mb: parse_json_u64(&value, "storage_mb")?,
                    bandwidth_kbps: parse_json_u64(&value, "bandwidth_kbps")?,
                })
            })();
            match parsed {
                Ok(request) => {
                    let limits = current_resource_limits(&resource_limits);
                    let (status, body) = resource_admission_response(&limits, &request);
                    (status, "application/json; charset=utf-8", body)
                },
                Err(error) => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":error}).to_string()),
            }
        },
        "/api/network/nat" if method == "GET" => {
            ("200 OK", "application/json; charset=utf-8", nat_status_json(&nat_state, Some(node.transport_punch_report())))
        },
        "/api/network/nat/discover" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = nat_discover_response(&nat_state, Some(node.transport_punch_report()), raw_body).await;
            (status, "application/json; charset=utf-8", body)
        },
        "/api/network/nat/punch" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = nat_punch_response(&nat_state, Some(node.transport_punch_report()), raw_body).await;
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution" if method == "GET" => {
            let (status, body) = contribution_status(
                &node.identity.public.awe_id,
                &storage,
                &bytes_served,
                &contribution_meter,
                &contribution_accounting,
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/epochs" if method == "GET" => {
            let (status, body) = contribution_epochs(&contribution_accounting, now_unix());
            (status, "application/json; charset=utf-8", body)
        },
        "/api/account/aggregation" if method == "GET" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let (status, body) =
                account_aggregation_response(&account_root, &node.identity, now);
            (status, "application/json; charset=utf-8", body)
        },
        "/api/account/enrollment/invite" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let (status, body) = match serde_json::from_str::<serde_json::Value>(raw_body) {
                Ok(parsed) => account_enrollment_invite_response(
                    &account_root, &node.identity, &parsed, now,
                ),
                Err(error) => account_error(
                    "400 Bad Request",
                    format!("invalid invite request JSON: {error}"),
                ),
            };
            (status, "application/json; charset=utf-8", body)
        },
        "/api/account/enrollment/bundle" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let (status, body) = match serde_json::from_str::<serde_json::Value>(raw_body) {
                Ok(parsed) => {
                    account_enrollment_bundle_response(&node.identity, &parsed, now)
                }
                Err(error) => account_error(
                    "400 Bad Request",
                    format!("invalid bundle request JSON: {error}"),
                ),
            };
            (status, "application/json; charset=utf-8", body)
        },
        "/api/account/enrollment/assemble" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let (status, body) = match serde_json::from_str::<serde_json::Value>(raw_body) {
                Ok(parsed) => {
                    account_enrollment_assemble_response(&account_root, &parsed, now)
                }
                Err(error) => account_error(
                    "400 Bad Request",
                    format!("invalid assemble request JSON: {error}"),
                ),
            };
            (status, "application/json; charset=utf-8", body)
        },
        "/api/account/holder-consent" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let (status, body) = match serde_json::from_str::<serde_json::Value>(raw_body) {
                Ok(parsed) => {
                    account_holder_consent_response(&account_root, &parsed, now)
                }
                Err(error) => account_error(
                    "400 Bad Request",
                    format!("invalid holder-consent request JSON: {error}"),
                ),
            };
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/accrue" if method == "POST" => {
            let (status, body) = contribution_accrue(
                &node.identity.public.awe_id,
                &storage,
                &bytes_served,
                &contribution_meter,
                &contribution_accounting,
                &contribution_accounting_path,
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/receipts" if method == "GET" => {
            let (status, body) =
                contribution_receipts_list(&contribution_receipts, &contribution_cosign, &verifier_net);
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/settle" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let requested_entry_id: Result<Option<String>, String> =
                if raw_body.trim().is_empty() {
                    Ok(None)
                } else {
                    serde_json::from_str::<serde_json::Value>(raw_body)
                        .map_err(|error| format!("invalid settle JSON: {error}"))
                        .and_then(|value| match value.get("entry_id") {
                            None | Some(serde_json::Value::Null) => Ok(None),
                            Some(serde_json::Value::String(id)) => Ok(Some(id.clone())),
                            Some(_) => Err("entry_id must be a string".to_string()),
                        })
                };
            match requested_entry_id {
                Ok(entry_id) => {
                    let (status, body) = contribution_settle(
                        &node.identity,
                        entry_id.as_deref(),
                        &contribution_accounting,
                        &contribution_receipts,
                        &contribution_receipts_path,
                        &verifier_net,
                    );
                    (status, "application/json; charset=utf-8", body)
                }
                Err(message) => {
                    let (status, body) =
                        contribution_receipts_error("400 Bad Request", message);
                    (status, "application/json; charset=utf-8", body)
                }
            }
        },
        "/api/contribution/receipts/verify" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let registry = verifier_registry_snapshot(&verifier_net);
            let (status, body) =
                contribution_receipt_verify(raw_body, now_unix(), registry.as_ref());
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/receipts/import" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed_receipt: Result<ContributionReceipt, String> =
                serde_json::from_str::<serde_json::Value>(raw_body)
                    .map_err(|error| format!("invalid import JSON: {error}"))
                    .and_then(|value| {
                        let receipt_value = value.get("receipt").cloned().unwrap_or(value);
                        serde_json::from_value::<ContributionReceipt>(receipt_value)
                            .map_err(|error| format!("invalid receipt: {error}"))
                    });
            match parsed_receipt {
                Ok(receipt) => {
                    let (status, body) = contribution_receipt_import(
                        receipt,
                        &contribution_receipts,
                        &contribution_receipts_path,
                        &verifier_net,
                    );
                    (status, "application/json; charset=utf-8", body)
                }
                Err(message) => {
                    let (status, body) =
                        contribution_receipts_error("400 Bad Request", message);
                    (status, "application/json; charset=utf-8", body)
                }
            }
        },
        "/api/contribution/cosign" if method == "GET" => {
            let (status, body) =
                contribution_cosign_status(&contribution_cosign, &verifier_net);
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/cosign" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = contribution_cosign_intake(
                raw_body,
                &node.identity,
                &economy,
                &verifier_net,
                &contribution_cosign,
                &contribution_cosign_path,
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/cosign/request" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = contribution_cosign_request_remote(
                &node,
                raw_body,
                &contribution_receipts,
                &contribution_cosign,
                &contribution_cosign_path,
                &cosign_pending,
                &verifier_net,
            )
            .await;
            (status, "application/json; charset=utf-8", body)
        },
        "/api/contribution/cosign/import" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = contribution_cosign_import(
                raw_body,
                &contribution_cosign,
                &contribution_cosign_path,
                &verifier_net,
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet" if method == "GET" => {
            let (status, body) = wallet_status(
                &node.identity,
                &contribution_accounting,
                &coin_transfers,
                &transfer_net,
                &verifier_net,
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet/transfers" if method == "GET" => {
            let (status, body) = wallet_transfers_list(
                &node.identity,
                &contribution_accounting,
                &coin_transfers,
                &transfer_net,
                &verifier_net,
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet/transfer" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = wallet_transfer_and_deliver(
                &node,
                raw_body,
                &contribution_accounting,
                &coin_transfers,
                &coin_transfers_path,
                &transfer_net,
                &transfer_net_pending,
                &verifier_net,
            )
            .await;
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet/transfers/import" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = wallet_transfer_import(
                raw_body,
                WalletTransferImportContext {
                    identity: &node.identity,
                    ledger_state: &contribution_accounting,
                    transfers_state: &coin_transfers,
                    transfers_path: &coin_transfers_path,
                    attest_state: &transfer_net,
                    attest_path: &transfer_net_path,
                    verifier_net: &verifier_net,
                },
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet/transfers/verify" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) =
                wallet_transfer_verify(raw_body, &transfer_net, &verifier_net);
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet/transfers/deliver" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = wallet_transfer_deliver(
                &node,
                raw_body,
                &coin_transfers,
                &transfer_net,
                &transfer_net_pending,
            )
            .await;
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet/transfers/attest" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = wallet_transfer_attest_remote(
                &node,
                raw_body,
                &coin_transfers,
                &contribution_receipts,
                &contribution_cosign,
                &transfer_net,
                &transfer_net_path,
                &transfer_net_pending,
                &verifier_net,
            )
            .await;
            (status, "application/json; charset=utf-8", body)
        },
        "/api/wallet/transfers/attest/intake" if method == "POST" => {
            let raw_body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let (status, body) = wallet_transfer_attest_intake(
                raw_body,
                &node.identity,
                &economy,
                &verifier_net,
                &transfer_net,
                &transfer_net_path,
            );
            (status, "application/json; charset=utf-8", body)
        },
        "/api/onebank/wallet" if method == "GET" => {
            let ledger = onecoin_ledger.lock().map(|l| l.clone()).unwrap_or_default();
            let id = node.identity.public.awe_id.clone();
            let balance_atoms = ledger.balance_atoms(&id);
            let contribution_snapshot = contribution.lock().map(|r| r.clone()).unwrap_or_default();
            let tier = classify_tier(&contribution_snapshot).wire_name();
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "awe_id": id.to_hex(),
                "balance_atoms": balance_atoms,
                "balance_coins": balance_atoms / ATOMS_PER_COIN,
                "tier": tier,
                "fee_bps": 100,
                "resource_score": contribution_snapshot.score(),
                "resource": contribution_snapshot,
                "resource_verified": false,
                "exchange": "P2P_ONECOIN_ONLY",
                "fiat_settlement": "EXTERNAL_PERSON_TO_PERSON"
            }).to_string())
        },
        "/api/onebank/contribution" if method == "GET" => {
            let r = contribution.lock().map(|v| v.clone()).unwrap_or_default();
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "resource": r,
                "tier": classify_tier(&r).wire_name(),
                "verified": false,
                "reward_status": "requires_signed_usage_receipt"
            }).to_string())
        },
        "/api/onebank/contribution" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let result: Result<ResourceContribution, String> = (|| {
                let parsed: serde_json::Value = serde_json::from_str(body)
                    .map_err(|error| format!("invalid contribution JSON: {error}"))?;
                Ok(ResourceContribution {
                    storage_bytes: parse_json_u64(&parsed, "storage_bytes")?,
                    cpu_cores: parse_json_u32(&parsed, "cpu_cores")?,
                    ram_bytes: parse_json_u64(&parsed, "ram_bytes")?,
                    gpu_units: parse_json_u32(&parsed, "gpu_units")?,
                    bandwidth_bytes: parse_json_u64(&parsed, "bandwidth_bytes")?,
                    online_hours: parse_json_u16(&parsed, "online_hours")?,
                    node_count: parse_json_u32(&parsed, "node_count")?,
                    server_count: parse_json_u32(&parsed, "server_count")?,
                    uptime_bps: parse_json_u16(&parsed, "uptime_bps")?,
                    utilization_bps: parse_json_u16(&parsed, "utilization_bps")?,
                })
            })();
            match result.and_then(|r| r.validate().map(|()| r)) {
                Ok(r) => {
                    match atomic_write_json_pretty(&contribution_path, &r) {
                        Ok(()) => {
                            if let Ok(mut guard) = contribution.lock() { *guard = r.clone(); }
                            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                                "status":"accepted_for_verification",
                                "tier": classify_tier(&r).wire_name(),
                                "verified":false,
                                "reward_status":"requires_signed_usage_receipt"
                            }).to_string())
                        },
                        Err(e) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":e.to_string()}).to_string())
                    }
                },
                Err(error) => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error}).to_string())
            }
        },
        "/api/onebank/wallet/send" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let recipient_hex = parsed.get("recipient").and_then(|v| v.as_str()).unwrap_or("");
            let amount_value = parsed.get("amount_coins").cloned().unwrap_or(serde_json::Value::Null);
            let memo = parsed.get("memo").and_then(|v| v.as_str()).map(str::to_owned);
            let result: Result<(String, u128, OnecoinTransaction), String> = (|| {
                if recipient_hex.len() != 64 || !recipient_hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("recipient must be a 64-character AWE-ID".into());
                }
                let amount_atoms = parse_onecoin_atoms(&amount_value)?;
                if amount_atoms == 0 {
                    return Err("amount_coins must be positive".into());
                }
                let recipient = AweId::from_hex(recipient_hex)?;
                if recipient == node.identity.public.awe_id {
                    return Err("cannot transfer ONECOIN to the same wallet".into());
                }
                let mut ledger = onecoin_ledger.lock().map_err(|_| "ONECOIN ledger lock failed".to_string())?;
                let sender = node.identity.public.awe_id.clone();
                if ledger.members.is_empty() {
                    ledger.initialize_genesis(std::slice::from_ref(&sender))?;
                }
                ledger.ensure_member(&recipient);
                if ledger.balance_atoms(&sender) < amount_atoms {
                    return Err("insufficient ONECOIN balance".into());
                }
                let nonce = ledger.nonces.get(&sender.to_hex()).copied().unwrap_or(0);
                let tx = OnecoinTransaction::new(&node.identity, nonce, &recipient, amount_atoms, memo);
                let (tx_id, fee_atoms) = ledger.apply_transfer_with_fee(&tx, &node.identity.public.public_key, 100)?;
                atomic_write(&onecoin_path, &serde_json::to_vec_pretty(&*ledger).map_err(|_| "ONECOIN ledger serialization failed".to_string())?)
                    .map_err(|e| e.to_string())?;
                Ok((hex::encode(tx_id), fee_atoms, tx))
            })();
            match result {
                Ok((tx_id, fee_atoms, tx)) => { let recipient_id = tx.recipient; let delivered = if node.peers().await.into_iter().any(|p| p.awe_id == recipient_id) {
                        match serde_json::to_vec(&tx) {
                            Ok(bytes) => {
                                if node
                                    .send_to_peer_confirmed(
                                        &recipient_id,
                                        policy::ONECOIN_TRANSFER_STREAM,
                                        bytes.clone(),
                                    )
                                    .await
                                    .is_ok()
                                {
                                    true
                                } else {
                                    node.send_to_peer(
                                        &recipient_id,
                                        policy::ONECOIN_TRANSFER_STREAM,
                                        bytes,
                                    )
                                    .await
                                    .is_ok()
                                }
                            },
                            Err(_) => false,
                        }
                    } else {
                        false
                    }; ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"accepted","tx_id":tx_id,"fee_atoms":fee_atoms,"fee_bps":100,"recipient_delivered":delivered,"recipient_pending":!delivered}).to_string()) },
                Err(error) => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"rejected","error":error}).to_string())
            }
        },
        "/api/onebank/exchange/offers" if method == "GET" => {
            let offers: Vec<serde_json::Value> = fs::read(&onecoin_offers_path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            ("200 OK", "application/json; charset=utf-8", serde_json::to_string(&offers).unwrap_or_else(|_| "[]".into()))
        },
        "/api/onebank/exchange/offers" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let mut offer: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            if !offer.is_object() {
                offer = serde_json::json!({});
            }
            if let Some(obj) = offer.as_object_mut() {
                obj.insert("owner".into(), serde_json::json!(node.identity.public.awe_id.to_hex()));
                obj.insert("settlement".into(), serde_json::json!("DIRECT_PERSON_TO_PERSON"));
                obj.insert("coin_transfer".into(), serde_json::json!("AWENET_WALLET"));
                obj.insert("fiat_transfer".into(), serde_json::json!("OUTSIDE_AWENET"));
                obj.insert("created_at".into(), serde_json::json!(now_unix()));
            }
            let mut offers: Vec<serde_json::Value> = fs::read(&onecoin_offers_path)
                .ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
            offers.push(offer.clone());
            let response = atomic_write_json_pretty(&onecoin_offers_path, &offers);
            match response {
                Ok(()) => ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"published","offer":offer,"notice":"ONECOIN transfer is handled by AWENET wallet. Fiat is exchanged directly between people outside AWENET."}).to_string()),
                Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error.to_string()}).to_string())
            }
        },
        "/api/network/control" | "/api/network/topology" if method == "GET" => {
            match network_control.lock() {
                Ok(control) => match serde_json::to_value(control.topology()) {
                    Ok(topology) => (
                        "200 OK",
                        "application/json; charset=utf-8",
                        serde_json::json!({
                            "status": "ok",
                            "version": network_control::NETWORK_CONTROL_VERSION,
                            "founder_awe_id": control.founder_awe_id(),
                            "sequence": control.sequence(),
                            "next_sequence": control.next_sequence(),
                            "updated_at_unix": control.updated_at_unix(),
                            "last_actor_awe_id": control.last_actor_awe_id(),
                            "server_time_unix": now_unix(),
                            "topology": topology
                        }).to_string(),
                    ),
                    Err(_) => (
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        r#"{"status":"error","error":"network_topology_serialization_failed"}"# .into(),
                    ),
                },
                Err(_) => (
                    "500 Internal Server Error",
                    "application/json; charset=utf-8",
                    r#"{"status":"error","error":"network_control_lock_failed"}"# .into(),
                ),
            }
        },
        "/api/network/control" if method == "POST" => {
            if !local_founder {
                return write_json_error(
                    &mut stream,
                    head_request,
                    "403 Forbidden",
                    "network_control_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            if body.len() > network_control::MAX_NETWORK_ACTION_BYTES.saturating_add(4096) {
                return write_json_error(&mut stream, head_request, "413 Payload Too Large", "network_action_request_too_large").await;
            }
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let action_value = match parsed.get("action").cloned() {
                Some(value) => value,
                None => return write_json_error(&mut stream, head_request, "400 Bad Request", "action is required").await,
            };
            let action: NetworkAction = match serde_json::from_value(action_value) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &format!("invalid_network_action: {error}")).await,
            };
            let actor_awe_id = match parsed.get("actor_awe_id") {
                None => None,
                Some(value) => match value.as_str() {
                    Some(actor) if !actor.trim().is_empty() => Some(actor.to_string()),
                    _ => return write_json_error(&mut stream, head_request, "400 Bad Request", "actor_awe_id must be a non-empty string").await,
                },
            };
            let at_unix = match parse_json_u64(&parsed, "at_unix") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let signature = match parse_hex_array::<64>(
                parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""),
                "signature",
            ) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "401 Unauthorized", &error).await,
            };

            // Lock order is User Registry -> User Login -> Network Control.
            // Keep both authorization guards through the durable topology
            // commit so logout, suspension, and role changes cannot race it.
            let response = match user_registry.lock() {
                Ok(registry_guard) => match user_login.lock() {
                    Ok(mut login) => match validate_user_bearer_session(&registry_guard, &mut login, &token) {
                        Err(_) => (
                            "401 Unauthorized",
                            "application/json; charset=utf-8",
                            r#"{"status":"error","error":"invalid_or_expired_session"}"#.into(),
                        ),
                        Ok(account) => {
                            let permitted = match actor_awe_id.as_deref() {
                                Some(actor) => {
                                    account.awe_id == actor
                                        && matches!(account.role, UserRole::Founder | UserRole::Admin)
                                }
                                None => {
                                    account.role == UserRole::Founder
                                        && account.awe_id == registry_guard.founder_awe_id()
                                }
                            };
                            if !permitted {
                                (
                                    "403 Forbidden",
                                    "application/json; charset=utf-8",
                                    r#"{"status":"error","error":"session_actor_not_authorized"}"#.into(),
                                )
                            } else {
                                match network_control.lock() {
                                    Ok(mut current) => {
                                        let result = if let Some(actor) = actor_awe_id.as_deref() {
                                            current.apply_and_save_authorized(
                                                &network_control_path,
                                                &node.identity,
                                                &registry_guard,
                                                actor,
                                                &action,
                                                at_unix,
                                                now_unix(),
                                                &signature,
                                            )
                                        } else {
                                            current.apply_and_save(
                                                &network_control_path,
                                                &node.identity,
                                                &action,
                                                at_unix,
                                                now_unix(),
                                                &signature,
                                            )
                                        };
                                        match result {
                                            Ok(sequence) => (
                                                "200 OK",
                                                "application/json; charset=utf-8",
                                                serde_json::json!({
                                                    "status": "applied",
                                                    "actor_awe_id": current.last_actor_awe_id(),
                                                    "sequence": sequence,
                                                    "updated_at_unix": current.updated_at_unix()
                                                }).to_string(),
                                            ),
                                            Err(error) => {
                                                let status = network_control_error_status(&error);
                                                (status, "application/json; charset=utf-8", serde_json::json!({
                                                    "status": "error",
                                                    "error": error.to_string(),
                                                    "sequence": current.sequence()
                                                }).to_string())
                                            }
                                        }
                                    }
                                    Err(_) => (
                                        "500 Internal Server Error",
                                        "application/json; charset=utf-8",
                                        r#"{"status":"error","error":"network_control_lock_failed"}"#.into(),
                                    ),
                                }
                            }
                        }
                    },
                    Err(_) => (
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        r#"{"status":"error","error":"user_login_lock_failed"}"#.into(),
                    ),
                },
                Err(_) => (
                    "500 Internal Server Error",
                    "application/json; charset=utf-8",
                    r#"{"status":"error","error":"user_registry_lock_failed"}"#.into(),
                ),
            };
            response
        },
        "/api/auth/challenge" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let awe_id = match parsed.get("awe_id").and_then(|value| value.as_str()) {
                Some(value) if !value.trim().is_empty() => value,
                _ => return write_json_error(&mut stream, head_request, "400 Bad Request", "awe_id must be a non-empty string").await,
            };
            let ttl_secs = match parsed.get("ttl_secs") {
                None => 120,
                Some(value) => match value.as_u64() {
                    Some(value) => value,
                    None => return write_json_error(&mut stream, head_request, "400 Bad Request", "ttl_secs must be a non-negative integer").await,
                },
            };
            let locked_result = match user_registry.lock() {
                Ok(registry) => match user_login.lock() {
                    Ok(mut login) => Ok(login.request_challenge(&registry, awe_id, now_unix(), ttl_secs)),
                    Err(_) => Err("user_login_lock_failed"),
                },
                Err(_) => Err("user_registry_lock_failed"),
            };
            let result = match locked_result {
                Ok(result) => result,
                Err(error) => {
                    return write_json_error(&mut stream, head_request, "500 Internal Server Error", error).await;
                }
            };
            match result {
                Ok(challenge) => {
                    let message = user_login_message(&challenge);
                    (
                        "201 Created",
                        "application/json; charset=utf-8",
                        serde_json::json!({
                            "status": "challenge_issued",
                            "challenge_id": hex::encode(challenge.challenge_id),
                            "awe_id": challenge.awe_id,
                            "nonce": hex::encode(challenge.nonce),
                            "issued_at_unix": challenge.issued_at_unix,
                            "expires_at_unix": challenge.expires_at_unix,
                            "account_sequence": challenge.account_sequence,
                            "message": hex::encode(message)
                        }).to_string()
                    )
                }
                Err(error) => (
                    user_login_error_status(&error),
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":error.to_string()}).to_string()
                )
            }
        },
        "/api/auth/login" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let challenge_id = match parse_hex_array::<32>(
                parsed.get("challenge_id").and_then(|value| value.as_str()).unwrap_or(""),
                "challenge_id",
            ) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let signature = match parse_hex_array::<64>(
                parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""),
                "signature",
            ) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let session_ttl_secs = match parsed.get("session_ttl_secs") {
                None => 3600,
                Some(value) => match value.as_u64() {
                    Some(value) => value,
                    None => return write_json_error(&mut stream, head_request, "400 Bad Request", "session_ttl_secs must be a non-negative integer").await,
                },
            };
            let locked_result = match user_registry.lock() {
                Ok(registry) => match user_login.lock() {
                    Ok(mut login) => Ok(login.complete_login(
                        &registry,
                        &challenge_id,
                        &signature,
                        now_unix(),
                        session_ttl_secs,
                    )),
                    Err(_) => Err("user_login_lock_failed"),
                },
                Err(_) => Err("user_registry_lock_failed"),
            };
            let result = match locked_result {
                Ok(result) => result,
                Err(error) => {
                    return write_json_error(&mut stream, head_request, "500 Internal Server Error", error).await;
                }
            };
            match result {
                Ok(session) => (
                    "200 OK",
                    "application/json; charset=utf-8",
                    serde_json::json!({
                        "status": "authenticated",
                        "awe_id": session.awe_id.clone(),
                        "token": hex::encode(session.token),
                        "expires_at_unix": session.expires_at_unix,
                        "token_type": "Bearer"
                    }).to_string()
                ),
                Err(error) => (
                    user_login_error_status(&error),
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":error.to_string()}).to_string()
                )
            }
        },
        "/api/auth/session" if method == "GET" => {
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "401 Unauthorized", &error).await,
            };
            let locked_result = match user_registry.lock() {
                Ok(registry) => match user_login.lock() {
                    Ok(mut login) => Ok(login.validate_session(&registry, &token, now_unix())),
                    Err(_) => Err("user_login_lock_failed"),
                },
                Err(_) => Err("user_registry_lock_failed"),
            };
            let result = match locked_result {
                Ok(result) => result,
                Err(error) => {
                    return write_json_error(&mut stream, head_request, "500 Internal Server Error", error).await;
                }
            };
            match result {
                Ok(account) => (
                    "200 OK",
                    "application/json; charset=utf-8",
                    serde_json::json!({
                        "status": "ok",
                        "user": user_account_json(&account)
                    }).to_string()
                ),
                Err(error) => (
                    user_login_error_status(&error),
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":error.to_string()}).to_string()
                )
            }
        },
        "/api/auth/logout" if method == "POST" => {
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "401 Unauthorized", &error).await,
            };
            match user_login.lock() {
                Ok(mut login) => (
                    "200 OK",
                    "application/json; charset=utf-8",
                    serde_json::json!({
                        "status": "logged_out",
                        "revoked": login.revoke_session(&token)
                    }).to_string()
                ),
                Err(_) => (
                    "500 Internal Server Error",
                    "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"user_login_lock_failed"}).to_string()
                )
            }
        },
        "/api/users" if method == "GET" => {
            match user_registry.lock() {
                Ok(registry) => {
                    let users = registry.accounts().iter().map(user_account_json).collect::<Vec<_>>();
                    ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                        "status": "ok",
                        "founder_awe_id": registry.founder_awe_id(),
                        "sequence": registry.sequence(),
                        "next_sequence": registry.sequence().checked_add(1),
                        "server_time_unix": now_unix(),
                        "users": users
                    }).to_string())
                }
                Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"user_registry_lock_failed"}).to_string())
            }
        },
        "/api/users/register" if method == "POST" => {
            if !local_founder {
                return write_json_error(
                    &mut stream,
                    head_request,
                    "403 Forbidden",
                    "user_registry_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed = match serde_json::from_str::<serde_json::Value>(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let username = parsed.get("username").and_then(|value| value.as_str()).unwrap_or("");
            let public_key = parsed.get("public_key").and_then(|value| value.as_str()).unwrap_or("");
            let signature = parsed.get("signature").and_then(|value| value.as_str()).unwrap_or("");
            let public_key = match parse_hex_array::<32>(public_key, "public_key") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let signature = match parse_hex_array::<64>(signature, "signature") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            match user_registry.lock() {
                Ok(mut current) => {
                    let mut candidate = current.clone();
                    match candidate.register(username, &public_key, &signature, now_unix()) {
                        Ok(account) => {
                            let created = candidate.sequence() != current.sequence();
                            if created {
                                if let Err(error) = user_registry::save(&user_registry_path, &candidate, &node.identity) {
                                    ("500 Internal Server Error", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                                } else {
                                    *current = candidate;
                                    ("201 Created", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"created","user":user_account_json(&account),"sequence":current.sequence()}).to_string())
                                }
                            } else {
                                ("200 OK", "application/json; charset=utf-8",
                                    serde_json::json!({"status":"already_registered","user":user_account_json(&account),"sequence":current.sequence()}).to_string())
                            }
                        }
                        Err(error) => (user_registry_error_status(&error), "application/json; charset=utf-8",
                            serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                    }
                }
                Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"user_registry_lock_failed"}).to_string())
            }
        },
        "/api/admin/users/role" if method == "POST" => {
            if !local_founder {
                return write_json_error(
                    &mut stream,
                    head_request,
                    "403 Forbidden",
                    "user_registry_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let target = parsed.get("awe_id").and_then(|value| value.as_str()).unwrap_or("");
            let at_unix = match parse_json_u64(&parsed, "at_unix") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let role = match parsed.get("role").and_then(|value| value.as_str()) {
                Some("founder") => UserRole::Founder,
                Some("admin") => UserRole::Admin,
                Some("user") => UserRole::User,
                _ => return write_json_error(&mut stream, head_request, "400 Bad Request", "role must be founder, admin or user").await,
            };
            let signature = match parse_hex_array::<64>(parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""), "signature") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "401 Unauthorized", &error).await,
            };
            let response = match user_registry.lock() {
                Ok(mut current) => match user_login.lock() {
                    Ok(mut login) => match validate_user_bearer_session(&current, &mut login, &token) {
                        Err(_) => (
                            "401 Unauthorized",
                            "application/json; charset=utf-8",
                            r#"{"status":"error","error":"invalid_or_expired_session"}"#.into(),
                        ),
                        Ok(actor)
                            if actor.role != UserRole::Founder
                                || actor.awe_id != current.founder_awe_id() =>
                        {
                            (
                                "403 Forbidden",
                                "application/json; charset=utf-8",
                                r#"{"status":"error","error":"founder_session_required"}"#.into(),
                            )
                        }
                        Ok(_actor) => {
                            let mut candidate = current.clone();
                            match candidate.set_role(target, role, at_unix, &signature) {
                                Ok(account) => {
                                    if candidate.sequence() != current.sequence() {
                                        if let Err(error) = user_registry::save(&user_registry_path, &candidate, &node.identity) {
                                            ("500 Internal Server Error", "application/json; charset=utf-8",
                                                serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                                        } else {
                                            *current = candidate;
                                            ("200 OK", "application/json; charset=utf-8",
                                                serde_json::json!({"status":"updated","user":user_account_json(&account),"sequence":current.sequence()}).to_string())
                                        }
                                    } else {
                                        ("200 OK", "application/json; charset=utf-8",
                                            serde_json::json!({"status":"unchanged","user":user_account_json(&account),"sequence":current.sequence()}).to_string())
                                    }
                                }
                                Err(error) => (user_registry_error_status(&error), "application/json; charset=utf-8",
                                    serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                            }
                        }
                    },
                    Err(_) => (
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        r#"{"status":"error","error":"user_login_lock_failed"}"#.into(),
                    ),
                },
                Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                    r#"{"status":"error","error":"user_registry_lock_failed"}"#.into())
            };
            response
        },
        "/api/admin/users/status" if method == "POST" => {
            if !local_founder {
                return write_json_error(
                    &mut stream,
                    head_request,
                    "403 Forbidden",
                    "user_registry_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let target = parsed.get("awe_id").and_then(|value| value.as_str()).unwrap_or("");
            let actor_awe_id = match parsed.get("actor_awe_id") {
                None => None,
                Some(value) => match value.as_str() {
                    Some(actor) if !actor.trim().is_empty() => Some(actor),
                    _ => return write_json_error(&mut stream, head_request, "400 Bad Request", "actor_awe_id must be a non-empty string").await,
                },
            };
            let at_unix = match parse_json_u64(&parsed, "at_unix") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let status = match parsed.get("status").and_then(|value| value.as_str()) {
                Some("active") => UserStatus::Active,
                Some("suspended") => UserStatus::Suspended,
                _ => return write_json_error(&mut stream, head_request, "400 Bad Request", "status must be active or suspended").await,
            };
            let signature = match parse_hex_array::<64>(parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""), "signature") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "400 Bad Request", &error).await,
            };
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, head_request, "401 Unauthorized", &error).await,
            };
            let response = match user_registry.lock() {
                Ok(mut current) => match user_login.lock() {
                    Ok(mut login) => match validate_user_bearer_session(&current, &mut login, &token) {
                        Err(_) => (
                            "401 Unauthorized",
                            "application/json; charset=utf-8",
                            r#"{"status":"error","error":"invalid_or_expired_session"}"#.into(),
                        ),
                        Ok(actor) => {
                            let permitted = match actor_awe_id {
                                Some(expected_actor) => {
                                    actor.awe_id == expected_actor
                                        && matches!(actor.role, UserRole::Founder | UserRole::Admin)
                                }
                                None => {
                                    actor.role == UserRole::Founder
                                        && actor.awe_id == current.founder_awe_id()
                                }
                            };
                            if !permitted {
                                (
                                    "403 Forbidden",
                                    "application/json; charset=utf-8",
                                    r#"{"status":"error","error":"session_actor_not_authorized"}"#.into(),
                                )
                            } else {
                                let mut candidate = current.clone();
                                let mutation = if let Some(actor_id) = actor_awe_id {
                                    candidate.admin_set_status(actor_id, target, status, at_unix, now_unix(), &signature)
                                } else {
                                    candidate.set_status(target, status, at_unix, &signature)
                                };
                                match mutation {
                                    Ok(account) => {
                                        if candidate.sequence() != current.sequence() {
                                            if let Err(error) = user_registry::save(&user_registry_path, &candidate, &node.identity) {
                                                ("500 Internal Server Error", "application/json; charset=utf-8",
                                                    serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                                            } else {
                                                *current = candidate;
                                                ("200 OK", "application/json; charset=utf-8",
                                                    serde_json::json!({
                                                        "status":"updated",
                                                        "user":user_account_json(&account),
                                                        "actor_awe_id":actor_awe_id.unwrap_or(current.founder_awe_id()),
                                                        "sequence":current.sequence()
                                                    }).to_string())
                                            }
                                        } else {
                                            ("200 OK", "application/json; charset=utf-8",
                                                serde_json::json!({
                                                    "status":"unchanged",
                                                    "user":user_account_json(&account),
                                                    "actor_awe_id":actor_awe_id.unwrap_or(current.founder_awe_id()),
                                                    "sequence":current.sequence()
                                                }).to_string())
                                        }
                                    }
                                    Err(error) => (user_registry_error_status(&error), "application/json; charset=utf-8",
                                        serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                                }
                            }
                        }
                    },
                    Err(_) => (
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        r#"{"status":"error","error":"user_login_lock_failed"}"#.into(),
                    ),
                },
                Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                    r#"{"status":"error","error":"user_registry_lock_failed"}"#.into())
            };
            response
        },
        "/api/admin/users" if method == "GET" => {
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => {
                    return write_json_error(&mut stream, head_request, "401 Unauthorized", &error).await;
                }
            };
            let (after, limit) = match parse_admin_user_page(&request) {
                Ok(value) => value,
                Err(error) => {
                    return write_json_error(&mut stream, head_request, "400 Bad Request", error).await;
                }
            };

            // Keep the registry and login locks in the same order used by
            // privileged mutations. Expired or revoked sessions are removed
            // while validating, and only active Founder/Admin accounts can
            // enumerate the private account directory.
            match user_registry.lock() {
                Ok(registry) => match user_login.lock() {
                    Ok(mut login) => {
                        match validate_user_bearer_session(&registry, &mut login, &token) {
                            Ok(actor)
                                if matches!(actor.role, UserRole::Founder | UserRole::Admin) =>
                            {
                                let page = registry.accounts_after(
                                    after.as_deref(),
                                    limit.saturating_add(1),
                                );
                                let has_more = page.len() > limit;
                                let users = page.into_iter().take(limit).collect::<Vec<_>>();
                                let next_cursor = if has_more {
                                    users.last().map(|account| account.awe_id.clone())
                                } else {
                                    None
                                };
                                (
                                    "200 OK",
                                    "application/json; charset=utf-8",
                                    serde_json::json!({
                                        "status": "ok",
                                        "users": users.iter().map(user_account_json).collect::<Vec<_>>(),
                                        "total": registry.len(),
                                        "limit": limit,
                                        "next_cursor": next_cursor,
                                        "sequence": registry.sequence()
                                    }).to_string(),
                                )
                            }
                            Ok(_) => (
                                "403 Forbidden",
                                "application/json; charset=utf-8",
                                r#"{"status":"error","error":"admin_session_required"}"#.into(),
                            ),
                            Err(_) => (
                                "401 Unauthorized",
                                "application/json; charset=utf-8",
                                r#"{"status":"error","error":"invalid_or_expired_session"}"#.into(),
                            ),
                        }
                    }
                    Err(_) => (
                        "500 Internal Server Error",
                        "application/json; charset=utf-8",
                        r#"{"status":"error","error":"user_login_lock_failed"}"#.into(),
                    ),
                },
                Err(_) => (
                    "500 Internal Server Error",
                    "application/json; charset=utf-8",
                    r#"{"status":"error","error":"user_registry_lock_failed"}"#.into(),
                ),
            }
        },
        _ if is_user_lookup_path(path) && method == "GET" => {
            let requested = path.strip_prefix("/api/users/").unwrap_or("");
            match AweId::from_hex(requested) {
                Ok(id) => match user_registry.lock() {
                    Ok(registry) => match registry.get(&id.to_hex()) {
                        Some(account) => ("200 OK", "application/json; charset=utf-8",
                            serde_json::json!({"status":"ok","user":user_account_json(account),"sequence":registry.sequence()}).to_string()),
                        None => ("404 Not Found", "application/json; charset=utf-8",
                            serde_json::json!({"status":"error","error":"user_not_found"}).to_string())
                    },
                    Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":"user_registry_lock_failed"}).to_string())
                },
                Err(_) => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"invalid_awe_id"}).to_string())
            }
        },
        "/api/sites" if method == "GET" => site_api_with_session(
            &request,
            &user_registry,
            &user_login,
            |account| site_api_list(&host, &node.identity, account),
        ),
        "/api/sites/publish" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            site_api_with_session(
                &request,
                &user_registry,
                &user_login,
                |account| site_api_publish(&body, &host, &node.identity, account),
            )
        },
        _ if is_site_domain_path(path) && method == "GET" => {
            let domain = path.strip_prefix("/api/sites/").unwrap_or("").to_string();
            site_api_with_session(
                &request,
                &user_registry,
                &user_login,
                |account| site_api_get(&domain, &host, &node.identity, account),
            )
        },
        _ if is_site_domain_path(path) && method == "DELETE" => {
            let domain = path.strip_prefix("/api/sites/").unwrap_or("").to_string();
            site_api_with_session(
                &request,
                &user_registry,
                &user_login,
                |account| site_api_unpublish(&domain, &host, &node.identity, account),
            )
        },
        "/api/identity/announcement" if method == "GET" => {
            // 33ID peer-identity announcement v1: self-signed,
            // expiring, always local-unapproved (key possession only,
            // never approval or account authentication).
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match awep2p_core::peer_identity::build_announcement(
                &node.identity,
                &["storage", "messenger"],
                now,
                3600,
            ) {
                Ok(announcement) => ("200 OK", "application/json; charset=utf-8", announcement.to_string()),
                Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":error}).to_string()),
            }
        },
        "/api/identity/announcement" if method == "POST" => {
            // Consuming side of 33ID announcement v1: verify fully
            // (signature, identity derivation, expiry, closed fields,
            // local-unapproved only) before recording the peer. A
            // recorded entry proves key possession only; it grants no
            // admission or trust.
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(body);
            match parsed {
                Ok(announcement) => match peer_identities.lock() {
                    Ok(mut registry) => match registry.ingest(&announcement, now) {
                        Ok(verified) => ("200 OK", "application/json; charset=utf-8",
                            serde_json::json!({"status":"recorded","identityId":verified.identity_id,
                                "project":verified.project,"subjectKind":verified.subject_kind,
                                "identityStatus":"local-unapproved",
                                "expiresAtEpoch":verified.expires_at_epoch}).to_string()),
                        // A persistence failure is this node's fault
                        // (500), not the announcement's (400); the
                        // ingest was rolled back, nothing recorded.
                        Err(error) if error.starts_with("peer registry persistence failed") => {
                            eprintln!("AWENET: {error}");
                            ("500 Internal Server Error", "application/json; charset=utf-8",
                                serde_json::json!({"status":"error","error":"peer_registry_persistence_failed"}).to_string())
                        }
                        Err(error) => ("400 Bad Request", "application/json; charset=utf-8",
                            serde_json::json!({"status":"error","error":error}).to_string()),
                    },
                    Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":"peer_identity_lock_failed"}).to_string()),
                },
                Err(_) => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"invalid_json"}).to_string()),
            }
        },
        "/api/identity/peers" if method == "GET" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match peer_identities.lock() {
                Ok(mut registry) => {
                    let peers = registry.list(now).iter().map(|e| serde_json::json!({
                        "announcement": e.announcement,
                        "identityId": e.identity_id, "project": e.project,
                        "subjectKind": e.subject_kind, "status": "local-unapproved",
                        "capabilities": e.capabilities,
                        "issuedAtEpoch": e.issued_at_epoch,
                        "expiresAtEpoch": e.expires_at_epoch,
                    })).collect::<Vec<_>>();
                    ("200 OK", "application/json; charset=utf-8",
                        serde_json::json!({"peers": peers}).to_string())
                },
                Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"peer_identity_lock_failed"}).to_string()),
            }
        },
        "/api/identity/peers/sync" if method == "POST" => {
            // Gossip sync: a peer relays announcements it recorded
            // (from GET /api/identity/peers) so registries converge
            // without a central directory. Closed shape
            // {"announcements":[...]}; every entry is re-verified
            // here, relaying grants no trust, and recorded entries
            // remain local-unapproved key-possession proofs only.
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(body);
            match parsed {
                Ok(value) => {
                    let closed = value.as_object().map(|o| {
                        o.len() == 1 && o.contains_key("announcements")
                    }) == Some(true);
                    match (closed, value.get("announcements").and_then(|v| v.as_array())) {
                        (true, Some(batch)) => match peer_identities.lock() {
                            Ok(mut registry) => match registry.ingest_batch(batch, now) {
                                Ok(report) => ("200 OK", "application/json; charset=utf-8",
                                    serde_json::json!({"status":"synced",
                                        "recorded":report.recorded,
                                        "rejected":report.rejected.iter().map(|(i,e)|
                                            serde_json::json!({"index":i,"error":e}))
                                            .collect::<Vec<_>>()}).to_string()),
                                Err(error) if error.starts_with("gossip batch too large") => {
                                    ("413 Payload Too Large", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"error","error":error}).to_string())
                                }
                                Err(error) => {
                                    eprintln!("AWENET: {error}");
                                    ("500 Internal Server Error", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"error","error":"peer_registry_persistence_failed"}).to_string())
                                }
                            },
                            Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                                serde_json::json!({"status":"error","error":"peer_identity_lock_failed"}).to_string()),
                        },
                        _ => ("400 Bad Request", "application/json; charset=utf-8",
                            serde_json::json!({"status":"error","error":"expected closed {\"announcements\":[...]} shape"}).to_string()),
                    }
                }
                Err(_) => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"invalid_json"}).to_string()),
            }
        },
        "/api/identity/peers/export" if method == "GET" => {
            // Gossip export: this node's re-verified peer
            // announcements (own fresh announcement first, then
            // recorded peers) in exactly the closed
            // {"announcements":[...]} shape POST
            // /api/identity/peers/sync accepts, so the response body
            // can be relayed to another node verbatim. At most one
            // sync-sized batch per response; page with ?offset=N
            // (the only supported query parameter) until a
            // short/empty batch. Every entry is local-unapproved:
            // key possession only, never approval or authentication,
            // and the receiving node re-verifies each entry.
            let target = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("");
            let query = target.split_once('?').map(|(_, query)| query).unwrap_or("");
            let mut offset: Option<usize> = None;
            let mut query_valid = true;
            for pair in query.split('&').filter(|pair| !pair.is_empty()) {
                match pair.split_once('=') {
                    Some(("offset", value))
                        if offset.is_none()
                            && !value.is_empty()
                            && value.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        match value.parse::<usize>() {
                            Ok(parsed) => offset = Some(parsed),
                            Err(_) => query_valid = false,
                        }
                    }
                    _ => query_valid = false,
                }
            }
            if !query_valid {
                ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"expected no query or a single ?offset=N"}).to_string())
            } else {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                match awep2p_core::peer_identity::build_announcement(
                    &node.identity,
                    &["storage", "messenger"],
                    now,
                    3600,
                ) {
                    Ok(own) => match peer_identities.lock() {
                        Ok(mut registry) => {
                            match registry.export_batch(now, offset.unwrap_or(0), Some(&own)) {
                                Ok(announcements) => ("200 OK", "application/json; charset=utf-8",
                                    serde_json::json!({"announcements": announcements}).to_string()),
                                Err(error) => {
                                    eprintln!("AWENET: peer export failed: {error}");
                                    ("500 Internal Server Error", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"error","error":"peer_export_failed"}).to_string())
                                }
                            }
                        }
                        Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                            serde_json::json!({"status":"error","error":"peer_identity_lock_failed"}).to_string()),
                    },
                    Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":error}).to_string()),
                }
            }
        },
        "/api/identity/gossip/metrics" if method == "GET" => {
            // Operator visibility into the stream-206 gossip relay:
            // real settled/unmatched ack counters and backlog from
            // the shared tracker. Read-only; a poisoned lock is an
            // honest 500, never invented zeroes.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match peer_gossip_tracker.lock() {
                Ok(tracker) => ("200 OK", "application/json; charset=utf-8",
                    gossip_metrics_json(&tracker, now).to_string()),
                Err(_) => ("500 Internal Server Error", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"gossip_tracker_lock_failed"}).to_string()),
            }
        },
        "/api/node" if method == "GET" => ("200 OK", "application/json; charset=utf-8", serde_json::json!({
            "id": format_uid(node.identity.public.awe_id.as_bytes()),
            "descriptor": node.node_descriptor(),
            "username": node.identity.public.username.as_str(),
            "address": node.listen_addr.to_string(),
            "protocol": 1
        }).to_string()),
        "/api/policy" if method == "GET" => {
            let policy = current_policy(&policy_state);
            ("200 OK", "application/json; charset=utf-8", serde_json::to_string(&policy).unwrap_or_else(|_| "{}".into()))
        },
        "/api/status" if method == "GET" => {
            let peers = node.closest_peers(node.identity.public.awe_id.as_bytes(), 64).await;
            let peer_json = peers.iter().map(|p| serde_json::json!({
                "id": format_uid(&p.awe_id),
                "awe_id": hex::encode(p.awe_id),
                "public_key": hex::encode(p.public_key),
                "address": p.addresses.first().map(ToString::to_string).unwrap_or_else(|| "unknown".into()),
                "last_seen": p.last_seen_unix
            })).collect::<Vec<_>>();
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "product": "AWEp2P", "status": "online",
                "node_id": format_uid(node.identity.public.awe_id.as_bytes()),
                "node_address": node.listen_addr.to_string(),
                "transport": "AWE encrypted TCP", "ui": "connected", "peers": peer_json, "discovered_peers": peer_json.len(), "active_connections": node.active_peer_count().await,
                "peer_admission_enforced": node.peer_admission_enforced()
            }).to_string())
        },
        "/api/security/passkeys" if method == "GET" => {
            let guard = founder_guard.lock().map(|value| value.clone()).unwrap_or_else(|_| {
                FounderGuard::install(&node.identity, 0)
            });
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "storage": "founder_signed_atomic",
                "max_credentials": awep2p_core::founder_guard::MAX_PASSKEYS,
                "enrolled": guard.passkeys().len(),
                "labels": guard.passkeys().iter().map(|key| key.label.clone()).collect::<Vec<_>>(),
                "recovery_codes_remaining": guard.recovery_codes_remaining(),
                "step_up_active": guard.session_active(now_unix())
            }).to_string())
        },
        "/api/connect" if method == "POST" => {
            let address = request.split("address=").nth(1).and_then(|x| x.split_whitespace().next()).unwrap_or("");
            let address = address.replace("%3A", ":").replace("%3a", ":");
            match address.parse::<SocketAddr>() {
                Ok(addr) => {
                    let connect_node = node.clone();
                    tokio::spawn(async move {
                        let _ = connect_node.bootstrap(&[addr]).await;
                    });
                    ("202 Accepted", "application/json; charset=utf-8",
                        serde_json::json!({"status":"connecting","address":addr.to_string()}).to_string())
                },
                Err(_) => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"invalid socket address"}).to_string())
            }
        },
        "/api/federation" if method == "GET" => {
            let state = federation_state.lock().map(|s| s.clone()).unwrap_or_default();
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "format": state.format, "version": state.version, "local_node_id": state.local_node_id,
                "data_centre_id": state.local_data_centre_id, "data_group_id": state.local_data_group_id,
                "joined_data_centres": state.joined_data_centres, "joined_data_groups": state.joined_data_groups,
                "bootstrap_endpoints": state.bootstrap_endpoints
            }).to_string())
        },
        "/api/federation/generate" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let kind = parsed.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let name = parsed.get("name").and_then(|v| v.as_str()).unwrap_or("AWE");
            let now = now_unix();
            let result: Result<(String, String), String> = match kind {
                "awenode" => {
                    let endpoint = parsed.get("endpoint").and_then(|v| v.as_str()).map(str::to_owned).unwrap_or_else(|| node.listen_addr.to_string());
                    let bootstrap = parsed.get("bootstrap").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
                    let dc_id = parsed.get("data_centre_id").and_then(|v| v.as_str()).map(str::to_owned).or_else(|| federation_state.lock().ok().and_then(|s| s.local_data_centre_id.clone())).unwrap_or_else(|| format!("dc-{}", &hex::encode(blake3::hash(format!("AWE/DC/{}", format_uid(node.identity.public.awe_id.as_bytes())).as_bytes()).as_bytes())[..24]));
                    federation::generate_awenode_for_dc(
                        &format_uid(node.identity.public.awe_id.as_bytes()),
                        &dc_id,
                        name,
                        &endpoint,
                        bootstrap,
                        now,
                    )
                    .and_then(|cfg| {
                        serde_json::to_string_pretty(&cfg)
                            .map(|s| ("awenode.awenode".into(), s))
                            .map_err(|e| e.to_string())
                    })
                },
                "awedc" => {
                    let dc_id = parsed.get("data_centre_id").and_then(|v| v.as_str()).unwrap_or("");
                    let endpoints = parsed.get("endpoints").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_else(|| vec![node.listen_addr.to_string()]);
                    let members = parsed.get("member_node_ids").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_else(|| vec![format_uid(node.identity.public.awe_id.as_bytes())]);
                    if dc_id.is_empty() { Err("data_centre_id is required".into()) } else {
                        federation::generate_awedc(
                            &format_uid(node.identity.public.awe_id.as_bytes()),
                            dc_id,
                            name,
                            endpoints,
                            members,
                            now,
                        )
                        .and_then(|cfg| {
                            serde_json::to_string_pretty(&cfg)
                                .map(|s| ("data-centre.awedc".into(), s))
                                .map_err(|e| e.to_string())
                        })
                    }
                },
                "dgc" => {
                    let dc_id = parsed.get("owner_data_centre_id").and_then(|v| v.as_str()).unwrap_or("");
                    let centres = parsed.get("data_centre_ids").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
                    if dc_id.is_empty() { Err("owner_data_centre_id is required".into()) } else {
                        federation::generate_dgc(dc_id, name, centres, now).and_then(|cfg| {
                            serde_json::to_string_pretty(&cfg)
                                .map(|s| ("data-group.dgc".into(), s))
                                .map_err(|e| e.to_string())
                        })
                    }
                },
                _ => Err("kind must be awenode, awedc or dgc".to_string())
            };
            match result {
                Ok((filename, content)) => ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"generated","filename":filename,"content":content}).to_string()),
                Err(error) => {
                    let status = if error == "secure_random_unavailable" {
                        "500 Internal Server Error"
                    } else {
                        "400 Bad Request"
                    };
                    (
                        status,
                        "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":error}).to_string(),
                    )
                }
            }
        },
        "/api/federation/import" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let result: Result<Vec<String>, (u16, String)> = (|| {
                let parsed: serde_json::Value = serde_json::from_str(body)
                    .map_err(|error| (400, format!("invalid federation import JSON: {error}")))?;
                let kind = parsed.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let content = parsed.get("content").and_then(|v| v.as_str()).unwrap_or("");
                if content.is_empty() {
                    return Err((400, "federation invitation content is required".into()));
                }

                // Keep the state lock until the candidate is durably published. This
                // prevents concurrent imports from overwriting one another and ensures
                // the in-memory state is never ahead of the persisted state.
                let mut current = federation_state
                    .lock()
                    .map_err(|_| (500, "federation state lock poisoned".to_string()))?;
                let mut candidate = current.clone();

                match kind {
                    "awenode" => {
                        let cfg: AweNodeConfig = serde_json::from_str(content)
                            .map_err(|error| (400, error.to_string()))?;
                        federation::validate_awenode(&cfg).map_err(|error| (400, error))?;
                        candidate.local_node_id =
                            format_uid(node.identity.public.awe_id.as_bytes());
                        candidate.local_data_centre_id = Some(cfg.data_centre_id.clone());
                        candidate.bootstrap_endpoints = cfg.bootstrap_endpoints.clone();
                        if !candidate.bootstrap_endpoints.contains(&cfg.endpoint) {
                            candidate.bootstrap_endpoints.push(cfg.endpoint);
                        }
                        if !candidate.joined_data_centres.contains(&cfg.data_centre_id) {
                            candidate.joined_data_centres.push(cfg.data_centre_id);
                        }
                    }
                    "awedc" => {
                        let cfg: DataCentreConfig = serde_json::from_str(content)
                            .map_err(|error| (400, error.to_string()))?;
                        federation::validate_awedc(&cfg).map_err(|error| (400, error))?;
                        candidate.local_node_id =
                            format_uid(node.identity.public.awe_id.as_bytes());
                        // A DC invitation adds the remote DC as a peer; it must not
                        // silently replace this node's own data-centre identity.
                        if candidate.local_data_centre_id.is_none() {
                            candidate.local_data_centre_id = Some(format!(
                                "dc-{}",
                                &hex::encode(
                                    blake3::hash(
                                        format!("AWE/DC/{}", candidate.local_node_id).as_bytes()
                                    )
                                    .as_bytes()
                                )[..24]
                            ));
                        }
                        candidate.bootstrap_endpoints.extend(cfg.endpoints);
                        candidate.bootstrap_endpoints.sort();
                        candidate.bootstrap_endpoints.dedup();
                        if !candidate.joined_data_centres.contains(&cfg.data_centre_id) {
                            candidate.joined_data_centres.push(cfg.data_centre_id);
                        }
                    }
                    "dgc" => {
                        let cfg: DataGroupConfig = serde_json::from_str(content)
                            .map_err(|error| (400, error.to_string()))?;
                        federation::validate_dgc(&cfg).map_err(|error| (400, error))?;
                        candidate.local_node_id =
                            format_uid(node.identity.public.awe_id.as_bytes());
                        candidate.local_data_group_id = Some(cfg.data_group_id.clone());
                        for dc in cfg.data_centre_ids {
                            if !candidate.joined_data_centres.contains(&dc) {
                                candidate.joined_data_centres.push(dc);
                            }
                        }
                        if !candidate.joined_data_groups.contains(&cfg.data_group_id) {
                            candidate.joined_data_groups.push(cfg.data_group_id);
                        }
                    }
                    _ => {
                        return Err((
                            400,
                            "kind must be awenode, awedc or dgc".to_string(),
                        ));
                    }
                }

                candidate.format = "awenet".into();
                candidate.version = federation::FORMAT_VERSION;
                let endpoints = candidate.bootstrap_endpoints.clone();
                federation::save_json(&candidate, &federation_path).map_err(|error| {
                    (
                        500,
                        format!("failed to persist federation state: {error}"),
                    )
                })?;
                *current = candidate;
                Ok(endpoints)
            })();

            match result {
                Ok(endpoints) => {
                    let addresses = endpoints
                        .iter()
                        .filter_map(|endpoint| endpoint.parse::<SocketAddr>().ok())
                        .collect::<Vec<_>>();
                    let discovered = if addresses.is_empty() {
                        0
                    } else {
                        node.bootstrap(&addresses).await.unwrap_or(0)
                    };
                    (
                        "200 OK",
                        "application/json; charset=utf-8",
                        serde_json::json!({
                            "status": "imported",
                            "connected_bootstrap_peers": discovered
                        })
                        .to_string(),
                    )
                }
                Err((status, error)) => {
                    let status_text = if status == 500 {
                        "500 Internal Server Error"
                    } else {
                        "400 Bad Request"
                    };
                    (
                        status_text,
                        "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":error}).to_string(),
                    )
                }
            }
        },
        "/api/health" if method == "GET" => ("200 OK", "application/json; charset=utf-8", serde_json::json!({
            "status":"healthy","core":"ready","network":"listening","ui":"ready","api":"ready"
        }).to_string()),
        "/api/call/signals" if method == "GET" => {
            let since = request.lines().next().unwrap_or("").split_whitespace().nth(1)
                .and_then(|p| p.split('?').nth(1))
                .and_then(|q| q.split('&').find_map(|v| v.strip_prefix("since=")))
                .and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let local_uid = format_uid(node.identity.public.awe_id.as_bytes());
            let signals = messenger.lock().map(|log| log.iter().filter(|m| {
                m.get("kind").and_then(|v| v.as_str()) == Some("awe.call.v1")
                    && m.get("recipient").and_then(|v| v.as_str()) == Some(local_uid.as_str())
                    && m.get("timestamp").and_then(|v| v.as_u64()).unwrap_or(0) > since
            }).cloned().collect::<Vec<_>>()).unwrap_or_default();
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"ok","signals":signals}).to_string())
        },
        "/api/call/signal" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let recipient = parsed.get("recipient").and_then(|v| v.as_str()).unwrap_or("").trim();
            let call_id = parsed.get("call_id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let signal_type = parsed.get("signal_type").and_then(|v| v.as_str()).unwrap_or("").trim();
            let data = parsed.get("data").and_then(|v| v.as_str()).unwrap_or("");
            if recipient.is_empty() || call_id.is_empty() || signal_type.is_empty() || data.is_empty() {
                ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"recipient, call_id, signal_type and data are required"}).to_string())
            } else {
                let peers = node.closest_peers(node.identity.public.awe_id.as_bytes(), 64).await;
                let recipient_id = hex::decode(recipient).ok().and_then(|b| <[u8;32]>::try_from(b).ok())
                    .or_else(|| peers.iter().find(|p| format_uid(&p.awe_id) == recipient).map(|p| p.awe_id));
                match recipient_id {
                    None => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"recipient must be a 64-hex AWE ID or discovered UID"}).to_string()),
                    Some(recipient_id) => {
                        let timestamp = now_unix();
                        let digest = blake3::hash(format!("call:{}:{}:{}:{}", call_id, signal_type, timestamp, format_uid(node.identity.public.awe_id.as_bytes())).as_bytes());
                        let id = hex::encode(&digest.as_bytes()[..16]);
                        let envelope = serde_json::json!({
                            "kind":"awe.call.v1","id":id,"call_id":call_id,
                            "sender":format_uid(node.identity.public.awe_id.as_bytes()),
                            "recipient":format_uid(&recipient_id),"signal_type":signal_type,"data":data,"timestamp":timestamp
                        });
                        match serde_json::to_vec(&envelope) {
                            Ok(payload) => match node.send_to_peer(&recipient_id, 100, payload).await {
                                Ok(_) => {
                                    if let Ok(mut log)=messenger.lock(){ log.push(envelope.clone()); }
                                    ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"sent","signal":envelope}).to_string())
                                },
                                Err(error)=>("502 Bad Gateway","application/json; charset=utf-8",serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                            },
                            Err(error)=>("500 Internal Server Error","application/json; charset=utf-8",serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                        }
                    }
                }
            }
        },
        "/api/groups" if method == "GET" => {
            let mut groups = community.lock().map(|s| s.get("groups").cloned().unwrap_or_else(|| serde_json::json!([]))).unwrap_or_else(|_| serde_json::json!([]));
            // Per-group E2E key state on the response copy only (never
            // persisted into community state or sent to peers): own
            // sender epoch + receiver chains known for that group.
            if let Ok(state) = messenger_e2e.lock() {
                if let Some(list) = groups.as_array_mut() {
                    for group in list.iter_mut() {
                        let gid = group.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        if let Some(obj) = group.as_object_mut() {
                            obj.insert("e2e".into(), state.group_status_json(&gid));
                        }
                    }
                }
            }
            let e2e = messenger_e2e.lock().map(|state| state.status_json()).unwrap_or_else(|_| serde_json::json!({"group_e2e":{"plaintext_fallback":false}}));
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"ok","groups":groups,"e2e":e2e}).to_string())
        },
        "/api/groups/create" if method == "POST" => {
            let body=request.split("\r\n\r\n").nth(1).unwrap_or("");
            let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default();
            let title=p.get("title").and_then(|v|v.as_str()).unwrap_or("").trim().to_string();
            let mut members=p.get("members").and_then(|v|v.as_array()).cloned().unwrap_or_default().into_iter().filter_map(|v|v.as_str().map(str::to_string)).filter(|v|!v.is_empty()).collect::<Vec<_>>();
            let local=node.identity.public.awe_id.to_hex();
            if title.is_empty(){("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"title is required"}).to_string())}else{
                if !members.contains(&local){members.push(local.clone());} members.sort();members.dedup();
                let Some(id)=random_object_id("gid-",12) else { return write_json_error(&mut stream, head_request, "503 Service Unavailable", "entropy_unavailable").await; };
                let group=serde_json::json!({"id":id,"title":title,"owner":local,"members":members,"created_at":now_unix(),"messages":[]});
                if let Ok(mut s)=community.lock(){if let Some(a)=s.get_mut("groups").and_then(|v|v.as_array_mut()){a.push(group.clone());}}
                let mut wire_group=group.clone();wire_group["messages"]=serde_json::json!([]);
                let env=serde_json::json!({"kind":"awe.group.v1","event":"upsert","group":wire_group,"sender":local});
                let members=group.get("members").and_then(|v|v.as_array()).cloned().unwrap_or_default(); let mut delivered=0usize;
                if let Ok(payload)=serde_json::to_vec(&env){for peer in node.peers().await{let pid=hex::encode(peer.awe_id);if pid!=local&&members.iter().any(|v|v.as_str()==Some(pid.as_str()))&&node.send_to_peer(&peer.awe_id,100,payload.clone()).await.is_ok(){delivered+=1;}}}
                ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"created","group":group,"delivered_members":delivered}).to_string())
            }
        },
        "/api/groups/members" if method == "POST" => {
            // Owner-only membership change. Any add/remove rotates our
            // sender chain to a fresh epoch (removed members cannot
            // derive it; new members get it on the next send via the
            // sealed distribution) and broadcasts the updated group to
            // old and new members so removed nodes drop local state.
            let body=request.split("\r\n\r\n").nth(1).unwrap_or("");
            let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default();
            let gid=p.get("group_id").and_then(|v|v.as_str()).unwrap_or("").trim().to_string();
            let parse=|key:&str| p.get(key).and_then(|v|v.as_array()).cloned().unwrap_or_default().into_iter().filter_map(|v|v.as_str().map(|x|x.trim().to_string())).filter(|v|!v.is_empty()).collect::<Vec<_>>();
            let add=parse("add"); let remove=parse("remove");
            let local=node.identity.public.awe_id.to_hex();
            let group=community.lock().ok().and_then(|s|s.get("groups").and_then(|v|v.as_array()).and_then(|a|a.iter().find(|g|g.get("id").and_then(|v|v.as_str())==Some(gid.as_str())).cloned()));
            match group{
                None=>("404 Not Found","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"group not found"}).to_string()),
                Some(group) if group.get("owner").and_then(|v|v.as_str())!=Some(local.as_str())=>("403 Forbidden","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"only group owner may change members"}).to_string()),
                Some(_group) if add.is_empty()&&remove.is_empty()=>("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"add or remove is required"}).to_string()),
                Some(_group) if remove.contains(&local)=>("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"owner cannot remove itself"}).to_string()),
                Some(mut group)=>{
                    let old_members:Vec<String>=group.get("members").and_then(|v|v.as_array()).cloned().unwrap_or_default().into_iter().filter_map(|v|v.as_str().map(str::to_string)).collect();
                    let mut members=old_members.clone();
                    for m in &add{if !members.contains(m){members.push(m.clone());}}
                    members.retain(|m|!remove.contains(m));
                    members.sort();members.dedup();
                    if members==old_members{
                        ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"unchanged","group":group,"epoch_rotated":false}).to_string())
                    }else{
                        group["members"]=serde_json::json!(members);
                        if let Ok(mut st)=community.lock(){if let Some(g)=st.get_mut("groups").and_then(|v|v.as_array_mut()).and_then(|a|a.iter_mut().find(|g|g.get("id").and_then(|v|v.as_str())==Some(gid.as_str()))){g["members"]=serde_json::json!(members);}}
                        let epoch=match messenger_e2e.lock(){Ok(mut state)=>{let e=state.rotate_group_sender(&gid,*node.identity.public.awe_id.as_bytes());state.save(&messenger_e2e_path);Some(e)},Err(_)=>None};
                        let mut wire_group=group.clone();wire_group["messages"]=serde_json::json!([]);
                        let env=serde_json::json!({"kind":"awe.group.v1","event":"upsert","group":wire_group,"sender":local});
                        let mut notified=0usize;
                        if let Ok(payload)=serde_json::to_vec(&env){for peer in node.peers().await{let pid=hex::encode(peer.awe_id);if pid!=local&&(members.contains(&pid)||old_members.contains(&pid))&&node.send_to_peer(&peer.awe_id,100,payload.clone()).await.is_ok(){notified+=1;}}}
                        ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"updated","group":group,"epoch_rotated":epoch.is_some(),"epoch":epoch,"notified_members":notified}).to_string())
                    }
                }
            }
        },
        "/api/groups/send" if method == "POST" => {
            // Group messages are end-to-end encrypted with sender keys
            // (awe.group.e2e.v1). The chain key reaches each member only
            // inside an identity-sealed DM; the group envelope itself
            // carries ciphertext only. There is NO plaintext fallback:
            // members whose identity key is not known yet are reported
            // honestly in `key_undistributed_members` and cannot read
            // the message until distribution succeeds.
            let body=request.split("\r\n\r\n").nth(1).unwrap_or(""); let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default();
            let gid=p.get("group_id").and_then(|v|v.as_str()).unwrap_or("").trim().to_string(); let text=p.get("text").and_then(|v|v.as_str()).unwrap_or("").trim().to_string(); let local=node.identity.public.awe_id.to_hex();
            if p.get("e2e").and_then(|v|v.as_bool())==Some(false){
                // Explicit plaintext request: refused, never downgraded.
                // Group sends are always awe.group.e2e.v1 sealed; the
                // cycle lineage's non-e2e plaintext branch is dropped.
                ("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"plaintext group send is disabled; group messages are always end-to-end encrypted (awe.group.e2e.v1)","plaintext_fallback":false}).to_string())
            }else if gid.is_empty()||text.is_empty(){("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"group_id and text are required"}).to_string())}else{
                let group=community.lock().ok().and_then(|s|s.get("groups").and_then(|v|v.as_array()).and_then(|a|a.iter().find(|g|g.get("id").and_then(|v|v.as_str())==Some(gid.as_str())).cloned()));
                match group{
                    None=>("404 Not Found","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"group not found"}).to_string()),
                    Some(group) if !group.get("members").and_then(|v|v.as_array()).map(|a|a.iter().any(|v|v.as_str()==Some(local.as_str()))).unwrap_or(false)=>("403 Forbidden","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"not a group member"}).to_string()),
                    Some(group)=>{
                        let timestamp=now_unix();
                        let members:Vec<String>=group.get("members").and_then(|v|v.as_array()).cloned().unwrap_or_default().into_iter().filter_map(|v|v.as_str().map(str::to_string)).collect();
                        // Encrypt under our sender chain (created on
                        // first use, persisted so iteration never reuses
                        // a message key across restarts).
                        let sealed_result={
                            let mut guard=messenger_e2e.lock().map_err(|_|"messenger e2e state unavailable".to_string());
                            match guard{
                                Err(e)=>Err(e),
                                Ok(ref mut state)=>{
                                    if !state.group_senders.contains_key(&gid){
                                        if state.group_senders.len()>=messenger_e2e::MAX_GROUP_STATES{Err("group sender-key state limit reached".to_string())}else{
                                            state.group_senders.insert(gid.clone(),GroupSenderState::new(group_key_id(&gid),*node.identity.public.awe_id.as_bytes(),1));
                                            Ok(())
                                        }
                                    }else{Ok(())}.and_then(|()|{
                                        // Capture distribution BEFORE encrypting:
                                        // it must carry the chain at the
                                        // iteration this message will use, or
                                        // receivers could never decrypt it.
                                        let distribution=state.group_senders.get(&gid).expect("sender state").distribution(&node.identity);
                                        let sender=state.group_senders.get_mut(&gid).expect("sender state");
                                        sender.encrypt(&node.identity,text.as_bytes(),timestamp).map(|sealed|(sealed,distribution)).map_err(|e|e.to_string())
                                    }).inspect(|_| {
                                        state.save(&messenger_e2e_path);
                                    })
                                }
                            }
                        };
                        match sealed_result{
                            Err(error)=>("500 Internal Server Error","application/json; charset=utf-8",serde_json::json!({"status":"error","error":format!("group end-to-end seal failed: {error}")}).to_string()),
                            Ok((sealed,distribution))=>{
                                let message_id=hex::encode(&blake3::hash(&sealed.ciphertext).as_bytes()[..16]);
                                let message=serde_json::json!({"id":message_id,"sender":local,"text":text,"timestamp":timestamp,"e2e":true,"scheme":"awe.group.e2e.v1"});
                                if let Ok(mut st)=community.lock(){if let Some(g)=st.get_mut("groups").and_then(|v|v.as_array_mut()).and_then(|a|a.iter_mut().find(|g|g.get("id").and_then(|v|v.as_str())==Some(gid.as_str()))){if let Some(a)=g.get_mut("messages").and_then(|v|v.as_array_mut()){push_community_message_bounded(a,message.clone());}}}
                                let peers=node.peers().await;
                                // Distribute the sender chain (sealed per
                                // member) to members who do not have it yet.
                                let mut key_distributed=0usize; let mut key_undistributed:Vec<String>=Vec::new();
                                {
                                    if let Ok(dist_bytes)=serde_json::to_vec(&distribution){
                                        for member in &members{
                                            if member==&local{continue;}
                                            let already=messenger_e2e.lock().map(|s|s.distributed.get(&gid).map(|v|v.contains(member)).unwrap_or(false)).unwrap_or(false);
                                            if already{continue;}
                                            let peer=peers.iter().find(|peer|hex::encode(peer.awe_id)==*member);
                                            match peer{
                                                Some(peer)=>{
                                                    match seal_message(&node.identity,peer.awe_id,&peer.public_key,&dist_bytes,timestamp){
                                                        Ok(sealed_dist)=>{
                                                            let env=serde_json::json!({"kind":"awe.group.senderkey.v1","group_id":gid,"sender_id":local,"ephemeral_public":hex::encode(sealed_dist.ephemeral_public),"nonce":hex::encode(sealed_dist.nonce),"ciphertext":hex::encode(&sealed_dist.ciphertext)});
                                                            if let Ok(payload)=serde_json::to_vec(&env){
                                                                if node.send_to_peer_confirmed(&peer.awe_id,100,payload.clone()).await.is_ok()||node.send_to_peer(&peer.awe_id,100,payload).await.is_ok(){
                                                                    key_distributed+=1;
                                                                    if let Ok(mut state)=messenger_e2e.lock(){let entry=state.distributed.entry(gid.clone()).or_default();if !entry.contains(member){entry.push(member.clone());}state.save(&messenger_e2e_path);}
                                                                }else{key_undistributed.push(member.clone());}
                                                            }else{key_undistributed.push(member.clone());}
                                                        }
                                                        Err(_)=>key_undistributed.push(member.clone()),
                                                    }
                                                }
                                                None=>key_undistributed.push(member.clone()),
                                            }
                                        }
                                    }
                                }
                                let env=serde_json::json!({"kind":"awe.group.e2e.v1","event":"message","group_id":gid,"message_id":message_id,"sender":local,"epoch":sealed.epoch,"iteration":sealed.iteration,"nonce":hex::encode(sealed.nonce),"ciphertext":hex::encode(&sealed.ciphertext),"signature":hex::encode(&sealed.signature),"timestamp":timestamp});
                                let mut delivered=0usize;
                                if let Ok(payload)=serde_json::to_vec(&env){for peer in &peers{let pid=hex::encode(peer.awe_id);if pid!=local&&members.contains(&pid){let sent=node.send_to_peer_confirmed(&peer.awe_id,100,payload.clone()).await.is_ok()||node.send_to_peer(&peer.awe_id,100,payload.clone()).await.is_ok();if sent{delivered+=1;}}}}
                                ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"sent","e2e":true,"scheme":"awe.group.e2e.v1","plaintext_fallback":false,"epoch":sealed.epoch,"message":message,"delivered_members":delivered,"key_distributed_members":key_distributed,"key_undistributed_members":key_undistributed}).to_string())
                            }
                        }
                    }
                }
            }
        },
        "/api/channels" if method == "GET" => {
            let channels=community.lock().map(|s|s.get("channels").cloned().unwrap_or_else(||serde_json::json!([]))).unwrap_or_else(|_|serde_json::json!([]));
            ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"ok","channels":channels}).to_string())
        },
        "/api/channels/create" if method == "POST" => {
            let body=request.split("\r\n\r\n").nth(1).unwrap_or(""); let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default(); let title=p.get("title").and_then(|v|v.as_str()).unwrap_or("").trim().to_string(); let local=node.identity.public.awe_id.to_hex();
            if title.is_empty(){("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"title is required"}).to_string())}else{
                let Some(id)=random_object_id("cid-",12) else { return write_json_error(&mut stream, head_request, "503 Service Unavailable", "entropy_unavailable").await; }; let channel=serde_json::json!({"id":id,"title":title,"owner":local,"subscribers":[local],"created_at":now_unix(),"messages":[]});
                if let Ok(mut st)=community.lock(){if let Some(a)=st.get_mut("channels").and_then(|v|v.as_array_mut()){a.push(channel.clone());}}
                let env=serde_json::json!({"kind":"awe.channel.v1","event":"upsert","channel":channel,"sender":local}); let mut delivered=0usize;
                if let Ok(payload)=serde_json::to_vec(&env){for peer in node.peers().await{if node.send_to_peer(&peer.awe_id,100,payload.clone()).await.is_ok(){delivered+=1;}}}
                ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"created","channel":channel,"delivered_peers":delivered}).to_string())
            }
        },
        "/api/channels/subscribe" if method == "POST" => {
            let body=request.split("\r\n\r\n").nth(1).unwrap_or("");
            let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default();
            let cid=p.get("channel_id").and_then(|v|v.as_str()).unwrap_or("").trim();
            let local=node.identity.public.awe_id.to_hex();
            let channel=community.lock().ok().and_then(|s|s.get("channels").and_then(|v|v.as_array()).and_then(|a|a.iter().find(|c|c.get("id").and_then(|v|v.as_str())==Some(cid)).cloned()));
            match channel {
                None if cid.is_empty()=>("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"channel_id is required"}).to_string()),
                None=>("404 Not Found","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"channel not found"}).to_string()),
                Some(channel)=>{
                    let owner=channel.get("owner").and_then(|v|v.as_str()).unwrap_or("").to_string();
                    if let Ok(mut st)=community.lock(){if let Some(ch)=st.get_mut("channels").and_then(|v|v.as_array_mut()).and_then(|a|a.iter_mut().find(|c|c.get("id").and_then(|v|v.as_str())==Some(cid))){if let Some(a)=ch.get_mut("subscribers").and_then(|v|v.as_array_mut()){if !a.iter().any(|v|v.as_str()==Some(local.as_str())){a.push(serde_json::Value::String(local.clone()));}}}}
                    if owner==local {
                        ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"subscribed","channel_id":cid,"subscriber":local,"owner_notified":true}).to_string())
                    } else {
                        let owner_id=hex::decode(&owner).ok().and_then(|b|<[u8;32]>::try_from(b).ok());
                        let event=serde_json::json!({"kind":"awe.channel.v1","event":"subscribe","channel_id":cid,"subscriber":local});
                        let (sent, delivery_error) = match owner_id {
                            Some(id) => match serde_json::to_vec(&event) {
                                Ok(bytes) => match node.send_to_peer_confirmed(&id, 100, bytes.clone()).await {
                                    Ok(_) => (true, None),
                                    Err(confirmed_error) => match node.send_to_peer(&id, 100, bytes).await {
                                        Ok(_) => (true, None),
                                        Err(fallback_error) => (false, Some(format!(
                                            "confirmed send failed: {confirmed_error}; fallback send failed: {fallback_error}"
                                        ))),
                                    },
                                },
                                Err(error) => (false, Some(error.to_string())),
                            },
                            None => (false, Some("invalid channel owner AWEID".to_string())),
                        };
                        (if sent{"200 OK"}else{"202 Accepted"},"application/json; charset=utf-8",serde_json::json!({"status":"subscribed","channel_id":cid,"subscriber":local,"owner_notified":sent,"pending":!sent,"delivery_error":delivery_error}).to_string())
                    }
                }
            }
        },
        "/api/channels/publish" if method == "POST" => {
            let body=request.split("\r\n\r\n").nth(1).unwrap_or(""); let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default(); let cid=p.get("channel_id").and_then(|v|v.as_str()).unwrap_or("").trim(); let text=p.get("text").and_then(|v|v.as_str()).unwrap_or("").trim(); let local=node.identity.public.awe_id.to_hex();
            let channel=community.lock().ok().and_then(|s|s.get("channels").and_then(|v|v.as_array()).and_then(|a|a.iter().find(|c|c.get("id").and_then(|v|v.as_str())==Some(cid)).cloned()));
            match channel{
                None=>("404 Not Found","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"channel not found"}).to_string()),
                Some(channel) if channel.get("owner").and_then(|v|v.as_str())!=Some(local.as_str())=>("403 Forbidden","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"only channel owner may publish"}).to_string()),
                Some(_channel) if text.is_empty()=>("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"text is required"}).to_string()),
                Some(_channel)=>{
                    let Some(message_id)=random_object_id("",16) else { return write_json_error(&mut stream, head_request, "503 Service Unavailable", "entropy_unavailable").await; }; let message=serde_json::json!({"id":message_id,"sender":local,"text":text,"timestamp":now_unix()});
                    if let Ok(mut st)=community.lock(){if let Some(ch)=st.get_mut("channels").and_then(|v|v.as_array_mut()).and_then(|a|a.iter_mut().find(|c|c.get("id").and_then(|v|v.as_str())==Some(cid))){if let Some(a)=ch.get_mut("messages").and_then(|v|v.as_array_mut()){a.push(message.clone());}}}
                    let env=serde_json::json!({"kind":"awe.channel.v1","event":"message","channel_id":cid,"message":message,"sender":local}); let mut delivered=0usize;
                    let active=node.active_peers().await;
                    for peer_id in active{let pid=format_uid(&peer_id);if pid!=local{let send_node=node.clone();let Ok(bytes)=serde_json::to_vec(&env) else { continue; };let fallback=serde_json::json!({"kind":"awe.messenger.v1","id":message.get("id").cloned().unwrap_or_else(||serde_json::json!("")),"sender":local,"recipient":pid,"text":text,"timestamp":message.get("timestamp").cloned().unwrap_or_else(||serde_json::json!(now_unix())),"channel_id":cid,"channel_message":message.clone(),"silent":true});let Ok(fallback_bytes)=serde_json::to_vec(&fallback) else { continue; };tokio::spawn(async move{if send_node.send_to_peer(&peer_id,100,bytes).await.is_err(){let _=send_node.send_to_peer_confirmed(&peer_id,100,fallback_bytes.clone()).await;}else{let _=send_node.send_to_peer(&peer_id,100,fallback_bytes).await;}});delivered+=1;}}
                    ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"published","message":message,"delivered_subscribers":delivered}).to_string())
                }
            }
        },
        "/api/messenger" if method == "GET" => {
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "transport":"AWE encrypted TCP",
                "application_transport":"authenticated peer data stream",
                "e2e":{
                    "enabled":true,
                    "scheme":"awe.messenger.e2e.v1: ephemeral X25519 to recipient identity key + HKDF-SHA256 + ChaCha20-Poly1305, Ed25519 sender signature inside ciphertext",
                    "direct_message_plaintext_fallback":false,
                    "group_scheme":"awe.group.e2e.v1 sender-keys; group plaintext fallback is disabled",
                    "prekeys": messenger_e2e.lock().map(|state| state.status_json()).unwrap_or_else(|_| serde_json::json!(null)),
                    "note":"relays/intermediates see sender, recipient, timing and size, but not message text; legacy awe.messenger.v1 channel traffic is not end-to-end encrypted and is marked e2e:false"
                },
                "messages": messenger.lock().map(|x| x.clone()).unwrap_or_default()
            }).to_string())
        },
        "/api/store/catalog" if method == "GET" => {
            let root = PathBuf::from(data_dir_for_api()).join("store");
            match Store::open(&root) {
                Ok(_store) => {
                    let mut apps = Vec::new();
                    if let Ok(entries) = fs::read_dir(root.join("packages")) {
                        for entry in entries.flatten() {
                            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) { continue; }
                            let Ok(bytes) = fs::read(entry.path()) else { continue; };
                            let Ok(package) = awep2p_core::store::AWEPackage::from_bytes(&bytes) else { continue; };
                            let package_hash = hex::encode(blake3::hash(&bytes).as_bytes());
                            apps.push(serde_json::json!({
                                "package_hash": package_hash,
                                "manifest": package.manifest.manifest
                            }));
                        }
                    }
                    apps.sort_by(|a,b| a.get("package_hash").and_then(|v| v.as_str()).cmp(&b.get("package_hash").and_then(|v| v.as_str())));
                    let installed = fs::read_dir(root.join("installed")).ok().into_iter().flatten()
                        .filter_map(|e| e.ok()).filter_map(|e| fs::read(e.path()).ok())
                        .filter_map(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                        .collect::<Vec<_>>();
                    ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"ok","apps":apps,"installed":installed}).to_string())
                }
                Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error.to_string()}).to_string())
            }
        },
        "/api/store/install" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let hash = parsed.get("package_hash").and_then(|v| v.as_str()).unwrap_or("");
            let granted = parsed.get("granted_permissions").cloned().unwrap_or_else(|| serde_json::json!([]));
            let hash_bytes = hex::decode(hash).ok().and_then(|b| <[u8;32]>::try_from(b).ok());
            let permissions: Result<Vec<AppCapability>, _> = serde_json::from_value(granted);
            match (hash_bytes, permissions) {
                (Some(hash), Ok(permissions)) => {
                    let root = PathBuf::from(data_dir_for_api()).join("store");
                    match Store::open(&root).and_then(|store| store.install(&hash, &permissions)) {
                        Ok(app) => ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"installed","app":app}).to_string()),
                        Err(error) => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                    }
                }
                _ => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"invalid package hash or permissions"}).to_string())
            }
        },
        "/api/security" if method == "GET" => ("200 OK", "application/json; charset=utf-8", serde_json::json!({
            "identity":"ed25519","transport":"x25519 + chacha20-poly1305","replay_protection":"enabled","a2p2_fixed_packet":1280
        }).to_string()),
        "/api/messenger/prekeys" if method == "GET" => {
            // Own public bundle (safe to share; identity-signed) plus
            // honest counts. Secret prekey material never leaves here.
            let snapshot = messenger_e2e.lock().ok().map(|state| {
                (
                    state.own_bundle(&node.identity, now_unix()),
                    state.status_json(),
                    state.peer_bundles.keys().cloned().collect::<Vec<_>>(),
                )
            });
            match snapshot {
                Some((bundle, status, peers_known)) => ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"ok","bundle":bundle,"peer_bundles_known_for":peers_known,"e2e":status}).to_string()),
                None => ("503 Service Unavailable", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"messenger e2e state unavailable"}).to_string()),
            }
        },
        "/api/messenger/prekeys/rotate" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let target = parsed.get("one_time_count").and_then(|v| v.as_u64()).unwrap_or(messenger_e2e::DEFAULT_ONE_TIME_PREKEYS as u64) as usize;
            match messenger_e2e.lock() {
                Ok(mut state) => {
                    state.prekeys.rotate_signed_prekey();
                    let have = state.prekeys.one_time_count();
                    if target > have {
                        state.prekeys.replenish(target - have);
                    }
                    state.save(&messenger_e2e_path);
                    let bundle = state.own_bundle(&node.identity, now_unix());
                    ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"rotated","bundle":bundle,"note":"messages sealed to the previous signed prekey can no longer be opened (forward secrecy); publish the new bundle to peers"}).to_string())
                }
                Err(_) => ("503 Service Unavailable", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"messenger e2e state unavailable"}).to_string()),
            }
        },
        "/api/messenger/prekeys/replenish" if method == "POST" => {
            // Top up one-time prekeys WITHOUT rotating the signed
            // prekey: bundles peers already hold stay openable, and
            // the new one-time prekeys take effect once the fresh
            // bundle is published. Honest counts, no secret material.
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let target = parsed.get("one_time_count").and_then(|v| v.as_u64()).unwrap_or(messenger_e2e::DEFAULT_ONE_TIME_PREKEYS as u64) as usize;
            match messenger_e2e.lock() {
                Ok(mut state) => {
                    let added = state.replenish_one_time(target);
                    state.save(&messenger_e2e_path);
                    let bundle = state.own_bundle(&node.identity, now_unix());
                    ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"replenished","added":added,"one_time_prekeys_available":state.prekeys.one_time_count(),"bundle":bundle,"note":"signed prekey unchanged; publish the new bundle so peers can use the fresh one-time prekeys"}).to_string())
                }
                Err(_) => ("503 Service Unavailable", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"messenger e2e state unavailable"}).to_string()),
            }
        },
        "/api/messenger/prekeys/import" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let bundle: Option<PrekeyBundle> = parsed.get("bundle").cloned().and_then(|b| serde_json::from_value(b).ok());
            match bundle {
                None => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"a valid prekey bundle object is required"}).to_string()),
                Some(bundle) => {
                    let owner = hex::encode(bundle.owner);
                    let imported = messenger_e2e.lock().map(|mut state| {
                        let ok = state.import_peer_bundle(bundle);
                        if ok {
                            state.save(&messenger_e2e_path);
                        }
                        ok
                    }).unwrap_or(false);
                    if imported {
                        ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"imported","owner":owner}).to_string())
                    } else {
                        ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"bundle failed verification, is stale, or bundle store is full"}).to_string())
                    }
                }
            }
        },
        "/api/messenger/prekeys/publish" if method == "POST" => {
            // Push our signed bundle to one peer over the authenticated
            // transport. The peer verifies the identity signature and
            // that the bundle owner matches the transport sender.
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let recipient = parsed.get("recipient").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let peers = node.closest_peers(node.identity.public.awe_id.as_bytes(), 64).await;
            let recipient_id = hex::decode(recipient.strip_prefix("0x").unwrap_or(&recipient)).ok().and_then(|b| <[u8; 32]>::try_from(b).ok())
                .or_else(|| peers.iter().find(|peer| format_uid(&peer.awe_id) == recipient).map(|peer| peer.awe_id));
            match recipient_id {
                None => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"recipient must be a 64-hex AWE ID or a discovered UID"}).to_string()),
                Some(recipient_id) => {
                    let bundle = messenger_e2e.lock().ok().map(|state| state.own_bundle(&node.identity, now_unix()));
                    match bundle {
                        None => ("503 Service Unavailable", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"messenger e2e state unavailable"}).to_string()),
                        Some(bundle) => {
                            let envelope = serde_json::json!({"kind":"awe.messenger.prekeys.v1","bundle":bundle});
                            match serde_json::to_vec(&envelope) {
                                Ok(payload) => match node.send_to_peer(&recipient_id, 100, payload).await {
                                    Ok(_) => ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"published","recipient":hex::encode(recipient_id),"one_time_prekeys":bundle.one_time_prekeys.len()}).to_string()),
                                    Err(error) => ("502 Bad Gateway", "application/json; charset=utf-8", serde_json::json!({"status":"failed","error":error.to_string(),"note":"peer not reachable; bundle was not published"}).to_string()),
                                },
                                Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error.to_string()}).to_string()),
                            }
                        }
                    }
                }
            }
        },
        "/api/messenger/prekeys/request" if method == "POST" => {
            // Ask a peer for its bundle; the reply arrives as an
            // awe.messenger.prekeys.v1 envelope and is verified before
            // storage. Until then, sends honestly report no bundle.
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let recipient = parsed.get("recipient").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let peers = node.closest_peers(node.identity.public.awe_id.as_bytes(), 64).await;
            let recipient_id = hex::decode(recipient.strip_prefix("0x").unwrap_or(&recipient)).ok().and_then(|b| <[u8; 32]>::try_from(b).ok())
                .or_else(|| peers.iter().find(|peer| format_uid(&peer.awe_id) == recipient).map(|peer| peer.awe_id));
            match recipient_id {
                None => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"recipient must be a 64-hex AWE ID or a discovered UID"}).to_string()),
                Some(recipient_id) => {
                    let envelope = serde_json::json!({"kind":"awe.messenger.prekeys.request.v1","requester":hex::encode(node.identity.public.awe_id.as_bytes())});
                    match serde_json::to_vec(&envelope) {
                        Ok(payload) => match node.send_to_peer(&recipient_id, 100, payload).await {
                            Ok(_) => ("202 Accepted", "application/json; charset=utf-8", serde_json::json!({"status":"requested","recipient":hex::encode(recipient_id),"note":"bundle arrives asynchronously; check GET /api/messenger/prekeys"}).to_string()),
                            Err(error) => ("502 Bad Gateway", "application/json; charset=utf-8", serde_json::json!({"status":"failed","error":error.to_string()}).to_string()),
                        },
                        Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error.to_string()}).to_string()),
                    }
                }
            }
        },
        "/api/messenger/send" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let recipient = parsed.get("recipient").and_then(|v| v.as_str()).unwrap_or("").trim();
            let text = parsed.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
            if recipient.is_empty() || text.is_empty() {
                ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"recipient and text are required"}).to_string())
            } else {
                let runtime_policy = current_policy(&policy_state);
                if !runtime_policy.allows_message(text.len()) || !runtime_policy.allows_stream(policy::MESSENGER_STREAM) {
                    ("413 Payload Too Large", "application/json; charset=utf-8", serde_json::json!({"status":"rejected","error":"message rejected by local AWENET policy"}).to_string())
                } else {
                let peers = node.closest_peers(node.identity.public.awe_id.as_bytes(), 64).await;
                let recipient_id = if let Some(hex_id) = recipient.strip_prefix("0x").or_else(|| recipient.strip_prefix("0X")) {
                    hex::decode(hex_id).ok().and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                } else {
                    hex::decode(recipient).ok().and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                }.or_else(|| {
                    peers.iter().find(|peer| format_uid(&peer.awe_id) == recipient).map(|peer| peer.awe_id)
                });
                match recipient_id {
                    None => ("400 Bad Request", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":"recipient must be a 64-hex AWE ID or a discovered UID"}).to_string()),
                    Some(recipient_id) => {
                        // End-to-end seal to the recipient identity key.
                        // The public key comes from peer discovery (bound
                        // to the AWE-ID) or is our own for a self-send.
                        // Without a known recipient key there is NO
                        // plaintext fallback: the send fails honestly
                        // instead of downgrading to hop-only encryption.
                        let recipient_public_key = if recipient_id == *node.identity.public.awe_id.as_bytes() {
                            Some(node.identity.public.public_key)
                        } else {
                            peers.iter().find(|peer| peer.awe_id == recipient_id).map(|peer| peer.public_key)
                        };
                        let timestamp = now_unix();
                        // Forward secrecy when we hold a verified
                        // prekey bundle for the recipient: seal to a
                        // one-time prekey (consumed from our stored
                        // bundle copy so it is never reused). Without a
                        // bundle, identity-sealed E2E still applies and
                        // the response honestly reports
                        // forward_secrecy:false. Never plaintext.
                        let peer_bundle = if recipient_id == *node.identity.public.awe_id.as_bytes() {
                            None
                        } else {
                            messenger_e2e.lock().ok().and_then(|state| {
                                state.peer_bundles.get(&hex::encode(recipient_id)).cloned()
                            })
                        };
                        let seal_result: Result<(serde_json::Value, String, bool, &'static str), (&'static str, String)> =
                            if let Some(bundle) = peer_bundle {
                                match seal_message_prekey(&node.identity, &bundle, text.as_bytes(), timestamp, false) {
                                    Err(error) => Err(("500 Internal Server Error", serde_json::json!({"status":"error","error":format!("prekey end-to-end seal failed: {error}")}).to_string())),
                                    Ok(sealed) => {
                                        if let Some(used) = sealed.one_time_prekey_id {
                                            if let Ok(mut state) = messenger_e2e.lock() {
                                                if let Some(stored) = state.peer_bundles.get_mut(&hex::encode(recipient_id)) {
                                                    stored.one_time_prekeys.retain(|otp| otp.id != used);
                                                }
                                                state.save(&messenger_e2e_path);
                                            }
                                        }
                                        let message_id = hex::encode(&blake3::hash(&sealed.ciphertext).as_bytes()[..16]);
                                        let envelope = serde_json::json!({
                                            "kind": "awe.messenger.e2e.prekey.v1",
                                            "id": message_id,
                                            "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                                            "sender_id": hex::encode(node.identity.public.awe_id.as_bytes()),
                                            "sender_public_key": hex::encode(sealed.sender_public_key),
                                            "recipient": format_uid(&recipient_id),
                                            "ephemeral_public": hex::encode(sealed.ephemeral_public),
                                            "signed_prekey_id": sealed.signed_prekey_id,
                                            "one_time_prekey_id": sealed.one_time_prekey_id,
                                            "nonce": hex::encode(sealed.nonce),
                                            "ciphertext": hex::encode(&sealed.ciphertext),
                                            "timestamp": timestamp
                                        });
                                        Ok((envelope, message_id, sealed.one_time_prekey_id.is_some(), "awe.messenger.e2e.prekey.v1"))
                                    }
                                }
                            } else {
                                match recipient_public_key {
                                    None => Err(("409 Conflict", serde_json::json!({"status":"error","error":"recipient identity key is not known yet (peer not discovered); refusing to send without end-to-end encryption"}).to_string())),
                                    Some(recipient_public_key) => match seal_message(&node.identity, recipient_id, &recipient_public_key, text.as_bytes(), timestamp) {
                                        Err(error) => Err(("500 Internal Server Error", serde_json::json!({"status":"error","error":format!("end-to-end seal failed: {error}")}).to_string())),
                                        Ok(sealed) => {
                                            let message_id = hex::encode(&blake3::hash(&sealed.ciphertext).as_bytes()[..16]);
                                            let envelope = serde_json::json!({
                                                "kind": "awe.messenger.e2e.v1",
                                                "id": message_id,
                                                "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                                                "sender_id": hex::encode(node.identity.public.awe_id.as_bytes()),
                                                "recipient": format_uid(&recipient_id),
                                                "ephemeral_public": hex::encode(sealed.ephemeral_public),
                                                "nonce": hex::encode(sealed.nonce),
                                                "ciphertext": hex::encode(&sealed.ciphertext),
                                                "timestamp": timestamp
                                            });
                                            Ok((envelope, message_id, false, "awe.messenger.e2e.v1"))
                                        }
                                    },
                                }
                            };
                        match seal_result {
                            Err((status, body)) => (status, "application/json; charset=utf-8", body),
                            Ok((envelope, message_id, forward_secrecy, scheme)) => {
                                    match serde_json::to_vec(&envelope) {
                                        Ok(payload) => match node.send_to_peer(&recipient_id, 100, payload).await {
                                            Ok(rtt) => {
                                                let item = serde_json::json!({
                                                    "id": message_id,
                                                    "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                                                    "recipient": format_uid(&recipient_id),
                                                    "text": text,
                                                    "state": "sent",
                                                    "e2e": true,
                                                    "forward_secrecy": forward_secrecy,
                                                    "scheme": scheme,
                                                    "timestamp": timestamp,
                                                    "rtt_ms": rtt.as_millis()
                                                });
                                                if let Ok(mut log) = messenger.lock() {
                                                    push_json_bounded(&mut log, item.clone(), MAX_MESSENGER_LOG_ENTRIES);
                                                }
                                                ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"sent","e2e":true,"forward_secrecy":forward_secrecy,"scheme":scheme,"message":item}).to_string())
                                            }
                                            Err(error) => {
                                                let item = serde_json::json!({
                                                    "id": message_id,
                                                    "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                                                    "recipient": format_uid(&recipient_id),
                                                    "text": text,
                                                    "state": "failed",
                                                    "e2e": true,
                                                    "forward_secrecy": forward_secrecy,
                                                    "scheme": scheme,
                                                    "timestamp": timestamp,
                                                    "error": error.to_string()
                                                });
                                                if let Ok(mut log) = messenger.lock() {
                                                    push_json_bounded(&mut log, item.clone(), MAX_MESSENGER_LOG_ENTRIES);
                                                }
                                                ("502 Bad Gateway", "application/json; charset=utf-8", serde_json::json!({"status":"failed","e2e":true,"forward_secrecy":forward_secrecy,"scheme":scheme,"message":item}).to_string())
                                            }
                                        },
                                        Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                                    }
                            }
                        }
                    }
                }
            }
        }
        },
        "/api/storage/put" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let filename = parsed.get("filename").and_then(|v| v.as_str()).unwrap_or("object.bin").trim();
            let data_hex = parsed.get("data_hex").and_then(|v| v.as_str()).unwrap_or("").trim();

            if filename.is_empty() || data_hex.is_empty() {
                ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"filename and data_hex are required"}).to_string())
            } else {
                match hex::decode(data_hex) {
                    Err(_) => ("400 Bad Request", "application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":"data_hex is not valid hexadecimal"}).to_string()),
                    Ok(data) => {
                        let runtime_policy = current_policy(&policy_state);
                        if !runtime_policy.allows_upload(data.len()) || !runtime_policy.allows_stream(STORAGE_STREAM) {
                            ("403 Forbidden", "application/json; charset=utf-8", serde_json::json!({"status":"rejected","error":"upload rejected by local AWENET policy"}).to_string())
                        } else {
                        let policy = StoragePolicy::for_file_size(data.len());
                        let file_id = *blake3::hash(&data).as_bytes();
                        let peers = node.closest_peers(node.identity.public.awe_id.as_bytes(), 64).await;
                        let local_id = format_uid(node.identity.public.awe_id.as_bytes());
                        let mut node_ids = vec![local_id.clone()];
                        for peer in &peers {
                            let id = format_uid(&peer.awe_id);
                            if id != local_id && !node_ids.contains(&id) {
                                node_ids.push(id);
                            }
                        }

                        match awep2p_core::replication::build_plan_for_shards(file_id, &node_ids, policy.total_shards()) {
                            Err(error) => ("409 Conflict", "application/json; charset=utf-8",
                                serde_json::json!({"status":"error","error":error,"discovered_nodes":node_ids.len()}).to_string()),
                            Ok(plan) => match encode_shards(&data, &policy) {
                                Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8",
                                    serde_json::json!({"status":"error","error":error.to_string()}).to_string()),
                                Ok(shards) => {
                                    let shard_hashes: Vec<String> = shards.iter()
                                        .map(|shard| hex::encode(blake3::hash(shard).as_bytes()))
                                        .collect();
                                    let mut peer_ids = std::collections::BTreeMap::<String, [u8; 32]>::new();
                                    for peer in peers {
                                        peer_ids.insert(format_uid(&peer.awe_id), peer.awe_id);
                                    }
                                    let mut stored_local = 0usize;
                                    // Placement accounting distinguishes three outcomes per
                                    // remote placement: confirmed (peer-bound durable ACK
                                    // accepted by the tracker), unconfirmed (transport
                                    // accepted the shard but no durable ACK was validated),
                                    // and failed. `sent_remote` is kept for compatibility and
                                    // means transport-accepted = confirmed + unconfirmed;
                                    // it is NOT a verified-replica count.
                                    let mut confirmed_remote = 0usize;
                                    let mut unconfirmed_remote = 0usize;
                                    let mut placements_confirmed = Vec::new();
                                    let mut failed = Vec::new();
                                    let transfer_limit = Arc::new(tokio::sync::Semaphore::new(32));
                                    // (confirmed, unconfirmed, issue, confirmed_placement)
                                    let mut remote_jobs: RemotePlacementJobs = tokio::task::JoinSet::new();

                                    for (index, shard) in shards.into_iter().enumerate() {
                                        let placement = &plan.placements[index];
                                        let shard_hash = *blake3::hash(&shard).as_bytes();
                                        for target in &placement.nodes {
                                            if target == &local_id {
                                                match storage.put(&shard) {
                                                    Ok(_) => {
                                                        stored_local += 1;
                                                        // A durable local store is a
                                                        // confirmed placement, same as a
                                                        // validated remote ACK: record it
                                                        // per shard so health accounting
                                                        // never has to guess from the plan.
                                                        placements_confirmed.push(
                                                            serde_json::json!({
                                                                "shard": index,
                                                                "node": target
                                                            }),
                                                        );
                                                    }
                                                    Err(error) => failed.push(serde_json::json!({
                                                        "shard": index, "node": target, "error": error.to_string()
                                                    }))
                                                }
                                            } else if let Some(peer_id) = peer_ids.get(target).copied() {
                                                // The request ID is issued by the bounded
                                                // pending-storage tracker: CSPRNG, bound to the
                                                // expected placement peer and the shard content.
                                                // Fail closed when the tracker cannot track it.
                                                let tracked = storage_tracker.lock().ok().and_then(|mut tracker| {
                                                    tracker
                                                        .open(
                                                            now_unix(),
                                                            DEFAULT_REQUEST_TTL_TICKS,
                                                            &hex::encode(peer_id),
                                                            PendingOperation::Upload,
                                                            file_id,
                                                            index as u32,
                                                            shard_hash,
                                                        )
                                                        .ok()
                                                        .map(|request| request.request_id.0)
                                                });
                                                let request_id = match tracked {
                                                    Some(id) => id,
                                                    None => {
                                                        failed.push(serde_json::json!({
                                                            "shard": index, "node": target, "error": "pending-storage tracker refused the upload request"
                                                        }));
                                                        continue;
                                                    }
                                                };
                                                let transfer = StorageShardTransfer::new(
                                                    request_id,
                                                    *node.identity.public.awe_id.as_bytes(),
                                                    file_id,
                                                    index as u16,
                                                    policy.total_shards() as u16,
                                                    data.len() as u64,
                                                    shard.clone(),
                                                );
                                                let Ok(bytes) = serde_json::to_vec(&transfer) else {
                                                    // Never sent: withdraw the tracked
                                                    // request instead of leaving it
                                                    // dangling until its deadline.
                                                    cancel_tracked_request(
                                                        &storage_tracker,
                                                        &request_id,
                                                    );
                                                    failed.push(serde_json::json!({
                                                        "shard": index, "node": target, "error": "failed to serialize storage transfer"
                                                    }));
                                                    continue;
                                                };
                                                let task_node = node.clone();
                                                let task_pending_acks = pending_acks.clone();
                                                let task_tracker = storage_tracker.clone();
                                                let task_limit = transfer_limit.clone();
                                                let target_name = target.clone();
                                                remote_jobs.spawn(async move {
                                                    let _permit = match task_limit.acquire_owned().await {
                                                        Ok(permit) => permit,
                                                        Err(_) => {
                                                            // Never scheduled, never sent:
                                                            // withdraw the tracked request.
                                                            cancel_tracked_request(
                                                                &task_tracker,
                                                                &request_id,
                                                            );
                                                            return Err("storage transfer scheduler closed".to_string());
                                                        }
                                                    };
                                                    match task_node.send_to_peer(&peer_id, STORAGE_STREAM, bytes).await {
                                                        Ok(_) => {
                                                            let deadline = tokio::time::Instant::now()
                                                                + std::time::Duration::from_secs(5);
                                                            let mut confirmed = false;
                                                            while tokio::time::Instant::now() < deadline {
                                                                if let Ok(mut acks) = task_pending_acks.lock() {
                                                                    if let Some((_, (ack_sender, ack))) =
                                                                        acks.remove(&request_id)
                                                                    {
                                                                        // One-use tracker validation: the ACK
                                                                        // must come from the expected peer, match
                                                                        // the tracked content and assert a durable
                                                                        // write; duplicates and replays are rejected.
                                                                        confirmed = task_tracker
                                                                            .lock()
                                                                            .map(|mut tracker| {
                                                                                record_durable_ack(
                                                                                    &mut tracker,
                                                                                    &request_id,
                                                                                    &ack_sender,
                                                                                    &ack,
                                                                                )
                                                                            })
                                                                            .unwrap_or(false);
                                                                        break;
                                                                    }
                                                                }
                                                                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                                                            }
                                                            if confirmed {
                                                                Ok((
                                                                    1usize,
                                                                    0usize,
                                                                    None,
                                                                    Some(serde_json::json!({
                                                                        "shard": index,
                                                                        "node": target_name
                                                                    })),
                                                                ))
                                                            } else {
                                                                // The transport accepted the shard, but without a
                                                                // validated durable ACK this placement is unknown,
                                                                // not stored: count it as unconfirmed, never as a
                                                                // verified replica.
                                                                Ok((
                                                                    0usize,
                                                                    1usize,
                                                                    Some(serde_json::json!({
                                                                        "shard": index,
                                                                        "node": target_name,
                                                                        "warning": "remote storage ACK not confirmed"
                                                                    })),
                                                                    None,
                                                                ))
                                                            }
                                                        }
                                                        Err(error) => Ok((0usize, 0usize, Some(serde_json::json!({
                                                            "shard": index, "node": target_name, "error": error.to_string()
                                                        })), None))
                                                    }
                                                });
                                            } else {
                                                failed.push(serde_json::json!({
                                                    "shard": index, "node": target, "error": "peer is no longer known"
                                                }));
                                            }
                                        }
                                    }

                                    while let Some(result) = remote_jobs.join_next().await {
                                        match result {
                                            Ok(Ok((confirmed, unconfirmed, issue, placement))) => {
                                                confirmed_remote += confirmed;
                                                unconfirmed_remote += unconfirmed;
                                                if let Some(placement) = placement {
                                                    placements_confirmed.push(placement);
                                                }
                                                if let Some(issue) = issue {
                                                    failed.push(issue);
                                                }
                                            }
                                            Ok(Err(error)) => failed.push(serde_json::json!({
                                                "error": format!("storage transfer task failed: {error}")
                                            })),
                                            Err(error) => failed.push(serde_json::json!({
                                                "error": format!("storage transfer task panicked: {error}")
                                            })),
                                        }
                                    }

                                    let sent_remote = confirmed_remote + unconfirmed_remote;
                                    let manifest_path = PathBuf::from(data_dir_for_api())
                                        .join("storage")
                                        .join("manifests");
                                    // `placements`/`placements_planned` are the plan, not
                                    // evidence; only `placements_confirmed` entries are
                                    // backed by a validated peer-bound durable ACK or a
                                    // durable local store.
                                    let manifest = serde_json::json!({
                                        "version": 1,
                                        "file_id": hex::encode(file_id),
                                        "filename": filename,
                                        "original_size": data.len(),
                                        "shards": policy.total_shards(),
                                        "data_shards": policy.data_shards,
                                        "parity_shards": policy.parity_shards,
                                        "replicas": 3,
                                        "shard_hashes": shard_hashes,
                                        "placements": plan.placements,
                                        "placements_planned": plan.placements,
                                        "placements_confirmed": placements_confirmed,
                                        "stored_local": stored_local,
                                        "sent_remote": sent_remote,
                                        "confirmed_remote": confirmed_remote,
                                        "unconfirmed_remote": unconfirmed_remote
                                    });
                                    // Manifest persistence failure must not be silent:
                                    // without the manifest the upload is not recoverable
                                    // metadata, so it downgrades the status to partial.
                                    let manifest_result = fs::create_dir_all(&manifest_path).and_then(|_| {
                                        atomic_write_json_pretty(
                                            manifest_path.join(format!("{}.json", hex::encode(file_id))),
                                            &manifest,
                                        )
                                    });
                                    let manifest_persisted = manifest_result.is_ok();
                                    if let Err(error) = manifest_result {
                                        failed.push(serde_json::json!({
                                            "error": format!("failed to persist storage manifest: {error}")
                                        }));
                                    }

                                    // Auto-replicate the persisted manifest to every
                                    // distinct remote placement node, so shard
                                    // holders also hold the metadata needed to
                                    // recover the file. Each delivery is reported
                                    // per peer; confirmed only on its bound ACK.
                                    // Skipped entirely when local persistence
                                    // failed (already reported above).
                                    let mut manifest_replication = Vec::new();
                                    if manifest_persisted {
                                        if let Ok(manifest_json) =
                                            serde_json::to_string_pretty(&manifest)
                                        {
                                            let placement_nodes: Vec<String> = plan
                                                .placements
                                                .iter()
                                                .flat_map(|p| p.nodes.iter().cloned())
                                                .collect();
                                            let targets = manifest_replication_targets(
                                                &placement_nodes,
                                                &local_id,
                                                &peer_ids,
                                            );
                                            let mut jobs: tokio::task::JoinSet<serde_json::Value> =
                                                tokio::task::JoinSet::new();
                                            for (name, peer_id) in targets {
                                                let task_node = node.clone();
                                                let task_acks = pending_manifest_acks.clone();
                                                let task_json = manifest_json.clone();
                                                jobs.spawn(async move {
                                                    let mut result = replicate_manifest_to_peer(
                                                        &task_node,
                                                        &task_acks,
                                                        peer_id,
                                                        file_id,
                                                        task_json,
                                                    )
                                                    .await;
                                                    result["node"] = name.into();
                                                    result
                                                });
                                            }
                                            while let Some(result) = jobs.join_next().await {
                                                match result {
                                                    Ok(value) => manifest_replication.push(value),
                                                    Err(error) => manifest_replication.push(
                                                        serde_json::json!({
                                                            "status": "error", "confirmed": false,
                                                            "error": format!("manifest replication task failed: {error}")
                                                        }),
                                                    ),
                                                }
                                            }
                                            manifest_replication.sort_by(|a, b| {
                                                a["node"].as_str().cmp(&b["node"].as_str())
                                            });
                                        }
                                    }
                                    let manifest_replication_confirmed = manifest_replication
                                        .iter()
                                        .filter(|r| r["confirmed"] == true)
                                        .count();

                                    let has_errors = failed
                                        .iter()
                                        .any(|entry| entry.get("error").is_some());
                                    let status = storage_put_status(has_errors, unconfirmed_remote);
                                    ("200 OK", "application/json; charset=utf-8",
                                        serde_json::json!({
                                            "status": status,
                                            "file_id": hex::encode(file_id),
                                            "filename": filename,
                                            "original_size": data.len(),
                                            "shards": policy.total_shards(),
                                            "data_shards": policy.data_shards,
                                            "parity_shards": policy.parity_shards,
                                            "replicas": policy.replica_count,
                                            "stored_local": stored_local,
                                            "sent_remote": sent_remote,
                                            "confirmed_remote": confirmed_remote,
                                            "unconfirmed_remote": unconfirmed_remote,
                                            "manifest_replication": manifest_replication,
                                            "manifest_replication_confirmed": manifest_replication_confirmed,
                                            "failures": failed
                                        }).to_string())
                                }
                            }
                        }
                    }
                }
            }
        }
        },
        "/api/storage/push" if method == "POST" => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let recipient = parsed.get("recipient").and_then(|v| v.as_str()).unwrap_or("").trim();
            let file_id_hex = parsed.get("file_id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let shard_index = parsed.get("shard_index").and_then(|v| v.as_u64()).unwrap_or(u64::MAX);
            let original_size = parsed.get("original_size").and_then(|v| v.as_u64()).unwrap_or(0);
            let payload_hex = parsed.get("payload_hex").and_then(|v| v.as_str()).unwrap_or("").trim();

            let recipient_id = hex::decode(recipient)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .or(None);
            let file_id = hex::decode(file_id_hex)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            let payload = hex::decode(payload_hex).ok();

            // The shard count must match the policy the sender used for this object,
            // which is derived from the original file size. Hardcoding the 1000-shard
            // network ceiling here made every pushed shard fail `verify()` for small
            // files, because their real policy is 12 shards.
            let push_policy = StoragePolicy::for_file_size(original_size as usize);
            let push_total_shards = push_policy.total_shards();

            match (recipient_id, file_id, payload, usize::try_from(shard_index)) {
                (Some(peer_id), Some(file_id), Some(payload), Ok(index))
                    if index < push_total_shards =>
                {
                    // CSPRNG request ID issued by the pending-storage tracker
                    // (bound to recipient/file/shard/payload hash, one-use);
                    // fail closed instead of sending an untracked transfer.
                    match tracked_push_request_id(
                        &storage_tracker,
                        &peer_id,
                        file_id,
                        index as u32,
                        &payload,
                    ) {
                        None => ("503 Service Unavailable", "application/json; charset=utf-8",
                            serde_json::json!({"status":"error","error":"pending-storage tracker refused the push request"}).to_string()),
                        Some(request_id) => {
                            let transfer = StorageShardTransfer::new(
                                request_id,
                                *node.identity.public.awe_id.as_bytes(),
                                file_id,
                                shard_index as u16,
                                push_total_shards as u16,
                                original_size,
                                payload,
                            );
                            match serde_json::to_vec(&transfer) {
                                Ok(bytes) => match node.send_to_peer(&peer_id, STORAGE_STREAM, bytes).await {
                                    Ok(rtt) => ("200 OK", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"sent","stream":STORAGE_STREAM,"request_id":hex::encode(request_id),"shard_index":index,"total_shards":push_total_shards,"rtt_ms":rtt.as_millis()}).to_string()),
                                    Err(error) => ("502 Bad Gateway", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                                },
                                Err(error) => {
                                    // Never sent: withdraw the tracked request
                                    // instead of leaving it dangling.
                                    cancel_tracked_request(&storage_tracker, &request_id);
                                    ("500 Internal Server Error", "application/json; charset=utf-8",
                                    serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                                }
                            }
                        }
                    }
                }
                _ => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":format!("recipient, 32-byte file_id, shard_index 0..{} and payload_hex are required", push_total_shards.saturating_sub(1))}).to_string())
            }
        },
        "/api/storage/get" if method == "GET" => {
            let query = request.lines().next().unwrap_or("");
            let file_id_hex = query.split_whitespace().nth(1)
                .and_then(|path| path.split('?').nth(1))
                .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("file_id=")))
                .unwrap_or("");
            // file_id comes from the query string and must never reach the
            // filesystem unchecked: only a 64-char hex ID names a manifest.
            match storage_manifest_path(
                &PathBuf::from(data_dir_for_api()).join("storage").join("manifests"),
                file_id_hex,
            ) {
                None => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"file_id must be 64 hex characters"}).to_string()),
                Some(manifest_path) => match fs::read(&manifest_path) {
                Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(manifest) => {
                        // Older manifests may not carry an explicit shard count.
                        // Derive it from the recorded original size instead of
                        // assuming the 1000-shard ceiling, which would allocate
                        // (and then fail to recover) far more shards than the
                        // object was actually encoded with.
                        let total_shards = manifest
                            .get("shards")
                            .and_then(|v| v.as_u64())
                            .map(|v| v as usize)
                            .unwrap_or_else(|| {
                                let original_size = manifest
                                    .get("original_size")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0) as usize;
                                StoragePolicy::for_file_size(original_size).total_shards()
                            })
                            .clamp(12, 1000);
                        let policy = StoragePolicy::custom_scaled(total_shards);
                        let mut shards = vec![None; total_shards];
                        let mut present = 0usize;
                        let mut missing = Vec::new();
                        if let Some(placements) = manifest.get("placements").and_then(|v| v.as_array()) {
                            for (index, placement) in placements.iter().enumerate().take(total_shards) {
                                let local = format_uid(node.identity.public.awe_id.as_bytes());
                                let owns = placement.get("nodes").and_then(|v| v.as_array())
                                    .map(|nodes| nodes.iter().any(|n| n.as_str() == Some(&local))).unwrap_or(false);
                                if owns {
                                    if let Ok(hash_bytes) = hex::decode(
                                        manifest.get("shard_hashes").and_then(|v| v.get(index))
                                            .and_then(|v| v.as_str()).unwrap_or("")
                                    ) {
                                        if let Ok(hash) = <[u8;32]>::try_from(hash_bytes) {
                                            if let Ok(data) = storage.get(&hash) {
                                                shards[index] = Some(data);
                                                present += 1;
                                                continue;
                                            }
                                        }
                                    }
                                }
                                missing.push(index);
                            }
                        }
                        if present < policy.data_shards && !missing.is_empty() {
                            let peers = node.peers().await;
                            let peer_ids = peers.into_iter()
                                .map(|p| (format_uid(&p.awe_id), p.awe_id))
                                .collect::<std::collections::BTreeMap<_, _>>();
                            let local_id = format_uid(node.identity.public.awe_id.as_bytes());

                            for index in missing.clone() {
                                if present >= policy.data_shards {
                                    break;
                                }
                                let Some(placement) = manifest.get("placements").and_then(|v| v.get(index)).and_then(|v| v.get("nodes")).and_then(|v| v.as_array()) else {
                                    continue;
                                };
                                let Some(expected_hex) = manifest.get("shard_hashes").and_then(|v| v.get(index)).and_then(|v| v.as_str()) else {
                                    continue;
                                };
                                let Ok(expected_bytes) = hex::decode(expected_hex) else {
                                    continue;
                                };
                                let Ok(expected_hash) = <[u8; 32]>::try_from(expected_bytes) else {
                                    continue;
                                };
                                let original_size = manifest
            .get("original_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

                                for target in placement.iter().filter_map(|v| v.as_str()) {
                                    if target == local_id {
                                        continue;
                                    }
                                    let Some(peer_id) = peer_ids.get(target) else {
                                        continue;
                                    };
                                    let tracked = storage_tracker.lock().ok().and_then(|mut tracker| {
                                        tracker
                                            .open(
                                                now_unix(),
                                                DEFAULT_REQUEST_TTL_TICKS,
                                                &hex::encode(peer_id),
                                                PendingOperation::Download,
                                                <[u8;32]>::try_from(hex::decode(file_id_hex).unwrap_or_default()).unwrap_or([0;32]),
                                                index as u32,
                                                expected_hash,
                                            )
                                            .ok()
                                            .map(|request| request.request_id.0)
                                    });
                                    let request_id = match tracked {
                                        Some(id) => id,
                                        None => {
                                            continue;
                                        }
                                    };
                                    let request = StorageShardRequest::new(
                                        request_id,
                                        *node.identity.public.awe_id.as_bytes(),
                                        <[u8;32]>::try_from(hex::decode(file_id_hex).unwrap_or_default()).unwrap_or([0;32]),
                                        index as u16,
                                        policy.total_shards() as u16,
                                        expected_hash,
                                        original_size,
                                        4 * 1024 * 1024,
                                    );
                                    let Ok(bytes) = serde_json::to_vec(&request) else {
                                        // Never sent: withdraw the tracked request.
                                        cancel_tracked_request(&storage_tracker, &request_id);
                                        continue;
                                    };
                                    if node.send_to_peer(peer_id, STORAGE_STREAM, bytes).await.is_err() {
                                        continue;
                                    }
                                    let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                                    while tokio::time::Instant::now() < deadline {
                                        if let Ok(mut responses) = pending_shards.lock() {
                                            if let Some((_, response)) = responses.remove(&request_id) {
                                                if response.file_id == request.file_id
                                                    && response.shard_index == index as u16
                                                    && response.verify().is_ok()
                                                    && response.payload_hash == expected_hash
                                                {
                                                    if let Ok(object_id) = storage.put(&response.payload) {
                                                        if object_id == expected_hash {
                                                            shards[index] = Some(response.payload);
                                                            present += 1;
                                                        }
                                                    }
                                                }
                                                break;
                                            }
                                        }
                                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                                    }
                                    if shards[index].is_some() {
                                        break;
                                    }
                                }
                            }
                        }

                        if present < policy.data_shards {
                            ("409 Conflict","application/json; charset=utf-8",
                                serde_json::json!({"status":"insufficient_shards","present":present,"required":policy.data_shards,"missing":missing}).to_string())
                        } else {
                        match recover_shards(&mut shards, &policy) {
                            Ok(mut data) => {
                                let original_size = manifest.get("original_size").and_then(|v| v.as_u64()).unwrap_or(data.len() as u64) as usize;
                                data.truncate(original_size);
                                ("200 OK","application/json; charset=utf-8",
                                    serde_json::json!({
                                        "status":"reconstructed",
                                        "file_id":file_id_hex,
                                        "filename":manifest.get("filename").and_then(|v| v.as_str()).unwrap_or("object.bin"),
                                        "size":data.len(),
                                        "data_hex":hex::encode(data)
                                    }).to_string())
                            },
                            Err(error) => ("500 Internal Server Error","application/json; charset=utf-8",
                                serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                        }
                        }
                    },
                    Err(error) => ("500 Internal Server Error","application/json; charset=utf-8",
                        serde_json::json!({"status":"error","error":error.to_string()}).to_string())
                },
                Err(_) => ("404 Not Found","application/json; charset=utf-8",
                    serde_json::json!({"status":"not_found","file_id":file_id_hex}).to_string())
                },
            }
        },
        "/api/storage/manifests" if method == "GET" => {
            // Real export of locally persisted storage manifests (bounded,
            // honest empty/invalid/truncated reporting; no fabricated data).
            let dir = PathBuf::from(data_dir_for_api()).join("storage").join("manifests");
            ("200 OK", "application/json; charset=utf-8",
                storage_manifest_export(&dir).to_string())
        },
        "/api/storage/manifests/replicate" if method == "POST" => {
            // Push one locally persisted manifest to a known peer over the
            // real storage stream. The peer validates/sanitizes, never
            // overwrites its own copy, and ACKs the outcome bound to the
            // exact manifest bytes. `confirmed:true` is reported only
            // when that ACK arrives within the bounded wait and says the
            // peer stored (or already held) a manifest for the file; a
            // timeout (including older peers that never ACK) or a
            // rejection is reported honestly as unconfirmed.
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let recipient = parsed.get("recipient").and_then(|v| v.as_str()).unwrap_or("").trim();
            let file_id_hex = parsed.get("file_id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let recipient_id = hex::decode(recipient)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            let manifest_dir = PathBuf::from(data_dir_for_api()).join("storage").join("manifests");
            match (recipient_id, storage_manifest_path(&manifest_dir, file_id_hex)) {
                (Some(peer_id), Some(manifest_path)) => {
                    let known = node.peers().await.iter().any(|p| p.awe_id == peer_id);
                    if !known {
                        ("404 Not Found", "application/json; charset=utf-8",
                            serde_json::json!({"status":"error","error":"recipient is not a known peer"}).to_string())
                    } else {
                        match fs::read_to_string(&manifest_path) {
                            Err(_) => ("404 Not Found", "application/json; charset=utf-8",
                                serde_json::json!({"status":"not_found","file_id":file_id_hex}).to_string()),
                            Ok(manifest_json) => {
                                let file_id = <[u8; 32]>::try_from(
                                    hex::decode(file_id_hex).unwrap_or_default(),
                                )
                                .unwrap_or([0; 32]);
                                let transfer = StorageManifestTransfer::new(
                                    *node.identity.public.awe_id.as_bytes(),
                                    file_id,
                                    manifest_json,
                                );
                                match transfer.verify() {
                                    Err(error) => ("422 Unprocessable Entity", "application/json; charset=utf-8",
                                        serde_json::json!({"status":"error","error":error}).to_string()),
                                    Ok(()) => match serde_json::to_vec(&transfer) {
                                        Ok(bytes) => {
                                            // Register the ACK wait before sending so a
                                            // fast reply cannot be dropped as unmatched.
                                            let manifest_hash = *blake3::hash(
                                                transfer.manifest_json.as_bytes(),
                                            )
                                            .as_bytes();
                                            let ack_key = manifest_ack_key(
                                                &peer_id,
                                                &file_id,
                                                &manifest_hash,
                                            );
                                            let registered = pending_manifest_acks
                                                .lock()
                                                .map(|mut pending| {
                                                    register_manifest_ack_wait(
                                                        &mut pending,
                                                        ack_key.clone(),
                                                        now_unix(),
                                                    )
                                                })
                                                .unwrap_or(false);
                                            match node.send_to_peer(&peer_id, STORAGE_STREAM, bytes).await {
                                            Ok(rtt) => {
                                                let ack = if registered {
                                                    wait_for_manifest_ack(
                                                        &pending_manifest_acks,
                                                        &ack_key,
                                                        std::time::Duration::from_secs(
                                                            MANIFEST_ACK_TIMEOUT_SECS,
                                                        ),
                                                    )
                                                    .await
                                                } else {
                                                    None
                                                };
                                                let base = serde_json::json!({"file_id":file_id_hex.to_ascii_lowercase(),"recipient":recipient.to_ascii_lowercase(),"rtt_ms":rtt.as_millis()});
                                                let body = match ack {
                                                    Some(ack) if ack.is_confirmation() => {
                                                        let ack_status = match ack.status {
                                                            ManifestAckStatus::Accepted => "accepted",
                                                            ManifestAckStatus::AlreadyPresent => "already_present",
                                                            ManifestAckStatus::Rejected => "rejected",
                                                        };
                                                        let mut body = base;
                                                        body["status"] = "sent".into();
                                                        body["confirmed"] = true.into();
                                                        body["ack_status"] = ack_status.into();
                                                        body
                                                    }
                                                    Some(ack) => {
                                                        let mut body = base;
                                                        body["status"] = "rejected".into();
                                                        body["confirmed"] = false.into();
                                                        body["ack_status"] = "rejected".into();
                                                        body["ack_reason"] = ack.reason.into();
                                                        body
                                                    }
                                                    None => {
                                                        let mut body = base;
                                                        body["status"] = "sent".into();
                                                        body["confirmed"] = false.into();
                                                        body["ack_status"] = if registered {
                                                            "timeout".into()
                                                        } else {
                                                            "unavailable".into()
                                                        };
                                                        body
                                                    }
                                                };
                                                ("200 OK", "application/json; charset=utf-8", body.to_string())
                                            }
                                            Err(error) => ("502 Bad Gateway", "application/json; charset=utf-8",
                                                serde_json::json!({"status":"error","error":error.to_string()}).to_string()),
                                            }
                                        },
                                        Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8",
                                            serde_json::json!({"status":"error","error":error.to_string()}).to_string()),
                                    },
                                }
                            }
                        }
                    }
                }
                _ => ("400 Bad Request", "application/json; charset=utf-8",
                    serde_json::json!({"status":"error","error":"recipient (64 hex) and file_id (64 hex) are required"}).to_string()),
            }
        },
        "/api/storage/health" if method == "GET" => {
            // `closest_peers` is the known-peer set from the routing table,
            // not proof that a peer is online or holds any shard. A shard
            // counts as available only for a confirmed placement whose
            // holder is still known (see storage_manifest_is_healthy).
            let mut known: std::collections::BTreeSet<String> = node
                .closest_peers(node.identity.public.awe_id.as_bytes(), 4096)
                .await
                .into_iter()
                .map(|p| format_uid(&p.awe_id))
                .collect();
            known.insert(format_uid(node.identity.public.awe_id.as_bytes()));
            let manifest_dir = PathBuf::from(data_dir_for_api()).join("storage").join("manifests");
            let mut files = 0usize;
            let mut healthy = 0usize;
            let mut degraded = 0usize;
            if let Ok(entries) = fs::read_dir(&manifest_dir) {
                for entry in entries.flatten() {
                    if let Ok(bytes) = fs::read(entry.path()) {
                        if let Ok(m) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                            files += 1;
                            if storage_manifest_is_healthy(&m, &known) {
                                healthy += 1;
                            } else {
                                degraded += 1;
                            }
                        }
                    }
                }
            }
            // `online_nodes` is kept for API compatibility; it is the
            // known-node count (same value as `known_nodes`), not a
            // verified-online count.
            ("200 OK","application/json; charset=utf-8",
                serde_json::json!({"files":files,"healthy_files":healthy,"degraded_files":degraded,"known_nodes":known.len(),"online_nodes":known.len()}).to_string())
        },
        "/api/storage" if method == "GET" => {
            let stats = storage.stats().unwrap_or_default();
            let free = awep2p_core::node::get_available_disk_space(PathBuf::from(data_dir_for_api()).as_path()).unwrap_or(0);
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "root": data_dir_for_api(),
                "free_bytes": free,
                "capacity_bytes": stats.capacity,
                "used_bytes": stats.used,
                "objects": stats.objects,
                "healthy_replicas": stats.healthy_replicas,
                "repaired_chunks": stats.repaired_chunks,
                "replication_policy": {
                    "shards": StoragePolicy::default().total_shards(),
                    "max_shards": 1000,
                    "replicas": StoragePolicy::default().replica_count
                }
            }).to_string())
        },
        // The economy handler accepts trailing slashes on its
        // prefix routes (`/api/awenetwork/tasks/` runs), and its
        // allowed-methods table says so. The price route is gated
        // here by exact match, so it must accept the same
        // trailing-slash form: otherwise `GET /api/onecoin/price/`
        // fell through to a 405 whose Allow header named GET, the
        // very method being refused. The namespaces themselves
        // are claimed on a segment boundary only, so lookalike
        // siblings (`/api/awenetworkXYZ`) stay unknown paths.
        _ if is_economy_dispatch_path(path) => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let response = economy_api::handle(
                method,
                target,
                body,
                economy_api::ApiContext {
                    identity: &node.identity,
                    ledger: &onecoin_ledger,
                    economy_state: &economy,
                    economy_path: &economy_path,
                    ledger_path: &onecoin_path,
                    verifier_state: &verifier_net,
                    verifier_path: &verifier_net_path,
                    marketplace_state: &marketplace_catalog,
                },
            );
            // A freshly opened attestation window is announced right
            // away: a window shorter than the transport cycle would
            // otherwise close before the cycle ever announced it.
            if method == "POST" && is_founder_window_path(path) && response.0 == "200 OK" {
                announce_open_windows(&node, &verifier_net).await;
            }
            // A fresh listing or delisting is announced right away as
            // well: the periodic cycle would otherwise delay discovery
            // by up to its interval.
            if method == "POST"
                && is_storefront_product_mutation_path(path)
                && response.0 == "200 OK"
            {
                announce_storefront(&node, &economy, &ui_address).await;
            }
            response
        }
        // A known route with the wrong method is an honest 405
        // naming the allowed methods, not a 404 claiming the
        // endpoint does not exist. Unknown paths stay 404.
        _ => match allowed_methods_for_path(path) {
            Some(allow) => ("405 Method Not Allowed", "application/json; charset=utf-8",
                serde_json::json!({"status":"error","error":"method_not_allowed","allow":allow}).to_string()),
            None => ("404 Not Found", "text/plain; charset=utf-8", "Not Found".to_string()),
        },
    };
    // A 405 must carry the real Allow header, not only the JSON
    // field; derive it from the same static table the 405 arm used.
    let allow = (status == "405 Method Not Allowed")
        .then(|| allowed_methods_for_path(path))
        .flatten();
    let response = http_response_with_allow(status, mime, &body, allow);
    let response = if head_request {
        strip_http_body(response)
    } else {
        response
    };
    stream.write_all(&response).await?;
    stream.shutdown().await?;
    Ok(())
}

fn data_dir_for_api() -> String {
    if let Some(value) = env::var_os("AWE_DATA_DIR") {
        return PathBuf::from(value).display().to_string();
    }
    if let Some(home) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) {
        PathBuf::from(home).join(".awep2p").display().to_string()
    } else {
        PathBuf::from(".awep2p").display().to_string()
    }
}

/// A storage file_id is exactly 32 bytes hex-encoded. Anything else
/// (path separators, `..`, wrong length) must never name a manifest file.
fn valid_storage_file_id(file_id: &str) -> bool {
    file_id.len() == 64 && file_id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn storage_manifest_path(manifest_dir: &Path, file_id: &str) -> Option<PathBuf> {
    valid_storage_file_id(file_id)
        .then(|| manifest_dir.join(format!("{}.json", file_id.to_ascii_lowercase())))
}

const STORAGE_MANIFEST_EXPORT_LIMIT: usize = 256;
const STORAGE_MANIFEST_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Bounded export of the manifests actually persisted under `manifest_dir`.
/// Only `<64-hex>.json` regular files are considered; unreadable, oversized,
/// unparseable, or file_id-mismatched entries are counted in `invalid` and
/// never presented as stored objects. A missing directory is an honest
/// empty export, not an error and not invented data.
fn storage_manifest_export(manifest_dir: &Path) -> serde_json::Value {
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(manifest_dir) {
        for entry in entries.flatten() {
            let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_file {
                if let Some(stem) = name.strip_suffix(".json") {
                    if valid_storage_file_id(stem) {
                        names.push(name);
                    }
                }
            }
        }
    }
    names.sort();
    let truncated = names.len() > STORAGE_MANIFEST_EXPORT_LIMIT;
    names.truncate(STORAGE_MANIFEST_EXPORT_LIMIT);
    let mut manifests = Vec::new();
    let mut invalid = 0usize;
    for name in &names {
        let stem = name
            .strip_suffix(".json")
            .unwrap_or(name)
            .to_ascii_lowercase();
        let parsed = fs::metadata(manifest_dir.join(name))
            .ok()
            .filter(|meta| meta.len() <= STORAGE_MANIFEST_MAX_BYTES)
            .and_then(|_| fs::read(manifest_dir.join(name)).ok())
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .filter(|m| {
                m.get("file_id")
                    .and_then(|v| v.as_str())
                    .map(|id| id.eq_ignore_ascii_case(&stem))
                    .unwrap_or(true)
            });
        match parsed {
            Some(m) => manifests.push(serde_json::json!({
                "file_id": stem,
                "filename": m.get("filename").and_then(|v| v.as_str()),
                "original_size": m.get("original_size").and_then(|v| v.as_u64()),
                "shards": m.get("shards").and_then(|v| v.as_u64()),
                "data_shards": m.get("data_shards").and_then(|v| v.as_u64()),
                "parity_shards": m.get("parity_shards").and_then(|v| v.as_u64()),
                "stored_local": m.get("stored_local").and_then(|v| v.as_u64()),
                "confirmed_remote": m.get("confirmed_remote").and_then(|v| v.as_u64()),
                "unconfirmed_remote": m.get("unconfirmed_remote").and_then(|v| v.as_u64()),
                "placements_confirmed": m.get("placements_confirmed")
                    .and_then(|v| v.as_array()).map(|a| a.len()),
            })),
            None => invalid += 1,
        }
    }
    serde_json::json!({
        "status": "ok",
        "manifests": manifests,
        "count": manifests.len(),
        "invalid": invalid,
        "truncated": truncated,
        "limit": STORAGE_MANIFEST_EXPORT_LIMIT,
    })
}

/// Outcome of importing one replicated storage manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManifestImport {
    Stored,
    /// A manifest for this file already exists locally; it is never
    /// overwritten by a peer copy (first writer wins, local or remote).
    AlreadyPresent,
    /// Local manifest store is at its bound; refusing new peer manifests
    /// keeps a flooding peer from filling the disk.
    StoreFull,
}

const STORAGE_MANIFEST_STORE_LIMIT: usize = 1024;

fn valid_manifest_node_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validate a peer-supplied storage manifest and rebuild it from known
/// fields only. Anything malformed or out of bounds is rejected whole —
/// a partially trusted manifest would misdirect recovery. The sender's
/// `placements_confirmed` is its own ACK evidence, not ours, so it is kept
/// only as `placements_confirmed_reported` (never counted by health
/// accounting); provenance (`replicated_from`) is recorded instead.
fn sanitize_replicated_manifest(
    manifest: &serde_json::Value,
    file_id_hex: &str,
    sender_hex: &str,
) -> Result<serde_json::Value, String> {
    let get_u64 = |key: &str| manifest.get(key).and_then(|v| v.as_u64());
    if get_u64("version") != Some(1) {
        return Err("manifest version must be 1".into());
    }
    match manifest.get("file_id").and_then(|v| v.as_str()) {
        Some(id) if id.eq_ignore_ascii_case(file_id_hex) => {}
        _ => return Err("manifest file_id does not match envelope".into()),
    }
    let filename = manifest
        .get("filename")
        .and_then(|v| v.as_str())
        .filter(|name| {
            !name.is_empty()
                && name.chars().count() <= 255
                && !name
                    .chars()
                    .any(|c| c.is_control() || c == '/' || c == '\\')
        })
        .ok_or("manifest filename is missing or invalid")?;
    let original_size = get_u64("original_size").ok_or("manifest original_size missing")?;
    let shards = get_u64("shards").ok_or("manifest shards missing")?;
    let data_shards = get_u64("data_shards").ok_or("manifest data_shards missing")?;
    let parity_shards = get_u64("parity_shards").ok_or("manifest parity_shards missing")?;
    if !(12..=1000).contains(&shards)
        || data_shards == 0
        || data_shards.checked_add(parity_shards) != Some(shards)
    {
        return Err("manifest shard counts are inconsistent".into());
    }
    let replicas = get_u64("replicas").unwrap_or(3);
    if replicas == 0 || replicas > 16 {
        return Err("manifest replicas out of range".into());
    }
    let shard_hashes = manifest
        .get("shard_hashes")
        .and_then(|v| v.as_array())
        .ok_or("manifest shard_hashes missing")?;
    if shard_hashes.len() as u64 != shards
        || !shard_hashes
            .iter()
            .all(|h| h.as_str().map(valid_storage_file_id).unwrap_or(false))
    {
        return Err("manifest shard_hashes must be one 64-hex hash per shard".into());
    }
    // Placement plan: at most one entry per shard, bounded node names.
    let sanitize_plan = |key: &str| -> Result<Option<serde_json::Value>, String> {
        let Some(plan) = manifest.get(key) else {
            return Ok(None);
        };
        let entries = plan
            .as_array()
            .ok_or_else(|| format!("manifest {key} is not an array"))?;
        if entries.len() as u64 > shards {
            return Err(format!("manifest {key} has more entries than shards"));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let shard_index = entry
                .get("shard_index")
                .and_then(|v| v.as_u64())
                .filter(|index| *index < shards)
                .ok_or_else(|| format!("manifest {key} shard_index out of range"))?;
            if !seen.insert(shard_index) {
                return Err(format!("manifest {key} repeats a shard"));
            }
            let nodes = entry
                .get("nodes")
                .and_then(|v| v.as_array())
                .ok_or_else(|| format!("manifest {key} nodes missing"))?;
            if nodes.len() > 16
                || !nodes
                    .iter()
                    .all(|n| n.as_str().map(valid_manifest_node_name).unwrap_or(false))
            {
                return Err(format!("manifest {key} node names invalid"));
            }
            out.push(serde_json::json!({"shard_index": shard_index, "nodes": nodes}));
        }
        Ok(Some(serde_json::Value::Array(out)))
    };
    let placements = sanitize_plan("placements")?;
    let placements_planned = sanitize_plan("placements_planned")?;
    if placements.is_none() && placements_planned.is_none() {
        return Err("manifest has no placement plan".into());
    }
    // Sender-reported confirmations: bounded, kept for display only.
    let mut reported = Vec::new();
    if let Some(entries) = manifest.get("placements_confirmed") {
        let entries = entries
            .as_array()
            .ok_or("manifest placements_confirmed is not an array")?;
        if entries.len() as u64 > shards.saturating_mul(16) {
            return Err("manifest placements_confirmed too large".into());
        }
        for entry in entries {
            let shard = entry
                .get("shard")
                .and_then(|v| v.as_u64())
                .filter(|index| *index < shards)
                .ok_or("manifest placements_confirmed shard out of range")?;
            let node = entry
                .get("node")
                .and_then(|v| v.as_str())
                .filter(|name| valid_manifest_node_name(name))
                .ok_or("manifest placements_confirmed node invalid")?;
            reported.push(serde_json::json!({"shard": shard, "node": node}));
        }
    }
    let mut clean = serde_json::json!({
        "version": 1,
        "file_id": file_id_hex.to_ascii_lowercase(),
        "filename": filename,
        "original_size": original_size,
        "shards": shards,
        "data_shards": data_shards,
        "parity_shards": parity_shards,
        "replicas": replicas,
        "shard_hashes": shard_hashes,
        "placements_confirmed": [],
        "placements_confirmed_reported": reported,
        "replicated_from": sender_hex,
    });
    if let Some(plan) = placements {
        clean["placements"] = plan;
    }
    if let Some(plan) = placements_planned {
        clean["placements_planned"] = plan;
    }
    Ok(clean)
}

/// Persist one replicated manifest under `manifest_dir`. Never overwrites
/// an existing manifest and refuses new files once the store bound is hit.
fn import_replicated_manifest(
    manifest_dir: &Path,
    transfer: &StorageManifestTransfer,
) -> Result<ManifestImport, String> {
    transfer.verify()?;
    let file_id_hex = hex::encode(transfer.file_id);
    let Some(path) = storage_manifest_path(manifest_dir, &file_id_hex) else {
        return Err("invalid file_id".into());
    };
    if path.exists() {
        return Ok(ManifestImport::AlreadyPresent);
    }
    let existing = fs::read_dir(manifest_dir)
        .map(|entries| entries.flatten().count())
        .unwrap_or(0);
    if existing >= STORAGE_MANIFEST_STORE_LIMIT {
        return Ok(ManifestImport::StoreFull);
    }
    let manifest: serde_json::Value =
        serde_json::from_str(&transfer.manifest_json).map_err(|e| e.to_string())?;
    let clean =
        sanitize_replicated_manifest(&manifest, &file_id_hex, &hex::encode(transfer.sender))?;
    fs::create_dir_all(manifest_dir).map_err(|e| e.to_string())?;
    // Re-check after creating the directory: a manifest written meanwhile
    // (local put or another import) still wins over this peer copy.
    if path.exists() {
        return Ok(ManifestImport::AlreadyPresent);
    }
    atomic_write_json_pretty(&path, &clean).map_err(|e| e.to_string())?;
    Ok(ManifestImport::Stored)
}

/// Bound a rejection reason to the ACK wire limit, replacing control
/// characters so a peer-influenced error string cannot smuggle terminal
/// escapes or newlines into the sender's logs/UI.
fn bounded_ack_reason(reason: &str) -> String {
    let mut out = String::new();
    for ch in reason.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if out.len() + ch.len_utf8() > MAX_MANIFEST_ACK_REASON_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.trim().is_empty() {
        "manifest rejected".into()
    } else {
        out
    }
}

/// The ACK a receiving node sends for one manifest import outcome, bound
/// to the exact manifest bytes received. `AlreadyPresent` confirms the
/// receiver holds a manifest for the file (never-overwrite means it may
/// not be byte-identical to the copy sent); only `Stored` confirms this
/// copy was persisted.
fn manifest_ack_for_import(
    local_id: [u8; 32],
    transfer: &StorageManifestTransfer,
    outcome: Result<ManifestImport, String>,
) -> StorageManifestAck {
    let (status, reason) = match outcome {
        Ok(ManifestImport::Stored) => (ManifestAckStatus::Accepted, String::new()),
        Ok(ManifestImport::AlreadyPresent) => (ManifestAckStatus::AlreadyPresent, String::new()),
        Ok(ManifestImport::StoreFull) => (
            ManifestAckStatus::Rejected,
            "manifest store is full".to_string(),
        ),
        Err(error) => (ManifestAckStatus::Rejected, bounded_ack_reason(&error)),
    };
    StorageManifestAck::for_transfer(local_id, transfer, status, reason)
}

/// Honest status for `/api/storage/put`: "stored" only when nothing failed
/// and every remote placement is backed by a validated durable ACK. Any
/// unconfirmed (transport-only) placement downgrades to
/// "stored_unconfirmed"; any hard error downgrades to "partial".
fn storage_put_status(has_errors: bool, unconfirmed_remote: usize) -> &'static str {
    if has_errors {
        "partial"
    } else if unconfirmed_remote > 0 {
        "stored_unconfirmed"
    } else {
        "stored"
    }
}

/// Honest health for one storage manifest.
///
/// A file is healthy only when every planned shard has at least
/// `replicas` distinct holders that are both recorded in
/// `placements_confirmed` (validated durable ACK or durable local store)
/// and still in `known_nodes`. A merely known peer named in the placement
/// plan never counts as an available shard, a confirmed holder that is no
/// longer known does not count, and duplicate confirmations from one
/// holder count once. Missing or malformed placement evidence fails
/// closed (degraded), including manifests written before
/// `placements_confirmed` existed.
fn storage_manifest_is_healthy(
    manifest: &serde_json::Value,
    known_nodes: &std::collections::BTreeSet<String>,
) -> bool {
    use awep2p_core::replication::{
        assess_confirmed, PlacementPlan, ReplicaPlacement, REQUIRED_REPLICAS,
    };

    let replicas = match manifest.get("replicas").and_then(|v| v.as_u64()) {
        Some(0) => return false,
        Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
        None => REQUIRED_REPLICAS,
    };
    let planned = manifest
        .get("placements_planned")
        .or_else(|| manifest.get("placements"))
        .and_then(|v| v.as_array());
    let Some(planned) = planned.filter(|p| !p.is_empty()) else {
        return false;
    };
    let mut placements = Vec::with_capacity(planned.len());
    let mut seen_shards = std::collections::BTreeSet::new();
    for entry in planned {
        let Some(shard_index) = entry
            .get("shard_index")
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok())
        else {
            return false;
        };
        let Some(nodes) = entry.get("nodes").and_then(|v| v.as_array()) else {
            return false;
        };
        if !seen_shards.insert(shard_index) {
            return false;
        }
        placements.push(ReplicaPlacement {
            shard_index,
            nodes: nodes
                .iter()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect(),
        });
    }
    let Some(confirmed_entries) = manifest
        .get("placements_confirmed")
        .and_then(|v| v.as_array())
    else {
        return false;
    };
    let mut confirmed: std::collections::BTreeMap<u16, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for entry in confirmed_entries {
        // Malformed confirmations are ignored: they can only reduce the
        // available count, never inflate it.
        if let (Some(shard), Some(node)) = (
            entry
                .get("shard")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok()),
            entry.get("node").and_then(|v| v.as_str()),
        ) {
            confirmed.entry(shard).or_default().insert(node.to_owned());
        }
    }
    let plan = PlacementPlan {
        file_id: [0; 32],
        shards: placements.len(),
        replicas_per_shard: replicas,
        placements,
    };
    let health = assess_confirmed(&plan, &confirmed, known_nodes);
    !health.is_empty() && health.iter().all(|h| h.healthy)
}

/// Distinct holders of `shard_index` whose placement is confirmed
/// (`placements_confirmed`: validated durable ACK, durable local store, or
/// verified possession during repair) and who are still known nodes. A
/// merely planned placement on a known peer is not availability; repair
/// accounting must use this, exactly like health accounting, or it skips
/// shards that no peer ever confirmed holding. Malformed entries are
/// ignored: they can only reduce the count, never inflate it.
fn confirmed_holders(
    manifest: &serde_json::Value,
    shard_index: usize,
    known_nodes: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    let mut holders = std::collections::BTreeSet::new();
    if let Some(entries) = manifest
        .get("placements_confirmed")
        .and_then(|v| v.as_array())
    {
        for entry in entries {
            if entry.get("shard").and_then(|v| v.as_u64()) == Some(shard_index as u64) {
                if let Some(node) = entry.get("node").and_then(|v| v.as_str()) {
                    if known_nodes.contains(node) {
                        holders.insert(node.to_owned());
                    }
                }
            }
        }
    }
    holders
}

/// Record confirmed-placement evidence for one shard holder. Returns true
/// when a new entry was added. Creates the evidence array on legacy
/// manifests that predate it; a malformed non-array value carries no valid
/// confirmations and is replaced so a completed repair is never left
/// unrecorded (which would keep the file degraded and re-repaired forever).
fn record_confirmed_placement(
    manifest: &mut serde_json::Value,
    shard_index: usize,
    node: &str,
) -> bool {
    let Some(object) = manifest.as_object_mut() else {
        return false;
    };
    let entries = object
        .entry("placements_confirmed".to_string())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    if !entries.is_array() {
        *entries = serde_json::Value::Array(Vec::new());
    }
    let entries = entries.as_array_mut().expect("array ensured above");
    let already = entries.iter().any(|entry| {
        entry.get("shard").and_then(|v| v.as_u64()) == Some(shard_index as u64)
            && entry.get("node").and_then(|v| v.as_str()) == Some(node)
    });
    if already {
        return false;
    }
    entries.push(serde_json::json!({"shard": shard_index, "node": node}));
    true
}

/// One-use durable-ACK validation for a consumed pending ACK. Returns true
/// only when the tracker accepts the ACK: the request exists and is waiting,
/// the sender is the expected placement peer, the deadline has not passed, the
/// content matches and the remote peer asserted a durable write.
fn record_durable_ack(
    tracker: &mut PendingStorageTracker,
    request_id: &[u8; 16],
    sender_peer: &str,
    ack: &StorageShardAck,
) -> bool {
    tracker
        .record_ack(
            now_unix(),
            &RequestId(*request_id),
            sender_peer,
            &ack.evidence(),
        )
        .is_ok()
}

/// CSPRNG object ID with a type prefix (e.g. "gid-..."). Returns None if
/// the OS entropy source is unavailable: callers fail the request closed
/// (503) rather than panic the node or mint a predictable timestamp ID.
fn random_object_id(prefix: &str, bytes: usize) -> Option<String> {
    random_hex_id(bytes).ok().map(|id| format!("{prefix}{id}"))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Announces every still-open attestation window to all connected
/// peers. Shared by the periodic transport cycle and the immediate
/// announcement after the founder opens a window: a window shorter
/// than the cycle interval would otherwise close before the cycle
/// ever announced it, and verifiers can only report what they
/// observed while the window was open.
async fn announce_open_windows(node: &Node, verifier_net_state: &economy_api::VerifierNetState) {
    let now = now_unix();
    let announce_payloads: Vec<Vec<u8>> = verifier_net_state
        .lock()
        .map(|net| {
            verifier_transport::open_window_announces(&net, now)
                .into_iter()
                .filter_map(|announce| {
                    verifier_transport::encode(
                        &verifier_transport::VerifierTransportMessage::Announce(announce),
                    )
                    .ok()
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if announce_payloads.is_empty() {
        return;
    }
    for peer in node.peers().await {
        for payload in &announce_payloads {
            if let Err(error) = node
                .send_to_peer(&peer.awe_id, VERIFIER_TRANSPORT_STREAM, payload.clone())
                .await
            {
                eprintln!(
                    "verifier window announce to peer {} failed: {error}",
                    hex::encode(peer.awe_id).to_lowercase()
                );
            }
        }
    }
}

/// Announces this node's own storefront products to every connected
/// peer over the marketplace sync stream: active listings first, then
/// the delisting announcements that clear retired products from the
/// peers' catalogs. Shared by the periodic sync cycle and the
/// immediate announcement after the storefront changes, so a fresh
/// listing is discoverable without waiting for the cycle. The
/// announcements only restate storefront state this node already
/// holds; nothing here mints ONECOIN or executes orders.
async fn announce_storefront(
    node: &Node,
    economy_state: &economy_api::EconomyState,
    ui_address: &str,
) {
    let now = now_unix();
    let announce_payloads: Vec<Vec<u8>> = economy_state
        .lock()
        .map(|economy| {
            marketplace_sync::storefront_announces(
                &economy.storefront,
                &node.identity,
                ui_address,
                now,
            )
            .into_iter()
            .filter_map(|announce| {
                marketplace_sync::encode(&marketplace_sync::MarketplaceSyncMessage::Listing(
                    announce,
                ))
                .ok()
            })
            .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if announce_payloads.is_empty() {
        return;
    }
    for peer in node.peers().await {
        for payload in &announce_payloads {
            if let Err(error) = node
                .send_to_peer(&peer.awe_id, MARKETPLACE_SYNC_STREAM, payload.clone())
                .await
            {
                eprintln!(
                    "marketplace listing announce to peer {} failed: {error}",
                    hex::encode(peer.awe_id).to_lowercase()
                );
            }
        }
    }
}

/// Relay-loop state for peer-identity gossip: the shared per-peer
/// delta tracker (also settled by receiver acks in the inbound
/// dispatcher) plus this node's cached own announcement. The own
/// announcement is rebuilt at most every
/// `GOSSIP_OWN_ANNOUNCEMENT_REBUILD_SECS` (its TTL is 3600s):
/// rebuilding it every tick would mint a fresh nonce/signature
/// each time, making every delta non-empty and defeating delta
/// tracking. All state is in-memory; a restart forgets it and the
/// next send to each peer is a full refresh.
struct PeerGossipRelayState {
    tracker: PeerGossipTrackerState,
    own_announcement: Option<(serde_json::Value, i64)>,
}

/// Tick interval for the gossip relay loop. Short, because a tick
/// with nothing new sends nothing (delta plan is empty); a newly
/// connected peer or newly recorded announcement relays within
/// one tick instead of waiting out the old fixed 60s full-resend
/// cycle. Full refreshes and failure backoff are governed by
/// `peer_identity::GOSSIP_FULL_REFRESH_SECS` /
/// `GOSSIP_SEND_FAILURE_BACKOFF_SECS`, not by this tick.
const GOSSIP_RELAY_TICK_SECS: u64 = 5;

/// Rebuild this node's own gossip announcement at most this often
/// (TTL 3600s, so a cached copy always has ample validity left;
/// the rebuild itself then relays as an ordinary delta).
const GOSSIP_OWN_ANNOUNCEMENT_REBUILD_SECS: i64 = 600;

/// Chunk planned announcements into stream-206 payloads that fit
/// the policy's `max_message_bytes`, returning each payload with
/// the delta keys it carries, plus the keys deliberately skipped
/// because a single announcement exceeds `max_message_bytes`
/// (logged, never truncated). Skipped keys are recorded as
/// skipped (not delivered, not pending) by the caller so the
/// fast tick does not re-log them every few seconds; the
/// periodic full refresh retries them in case the policy was
/// raised meanwhile.
fn gossip_payloads(
    planned: &[serde_json::Value],
    runtime_policy: &NetworkPolicy,
) -> GossipPayloadPlan {
    let mut payloads: GossipPayloadBatch = Vec::new();
    let mut skipped_keys: Vec<String> = Vec::new();
    let mut chunk: Vec<serde_json::Value> = Vec::new();
    let flush = |chunk: &mut Vec<serde_json::Value>, payloads: &mut GossipPayloadBatch| {
        if chunk.is_empty() {
            return;
        }
        match peer_identity::encode_gossip_batch(chunk) {
            Ok(payload) => {
                let keys = chunk
                    .iter()
                    .map(peer_identity::gossip_announcement_key)
                    .collect();
                payloads.push((payload, keys));
            }
            Err(error) => eprintln!("AWENET peer gossip: encode failed: {error}"),
        }
        chunk.clear();
    };
    for announcement in planned {
        chunk.push(announcement.clone());
        let fits = peer_identity::encode_gossip_batch(&chunk)
            .is_ok_and(|payload| runtime_policy.allows_message(payload.len()));
        if fits {
            continue;
        }
        let overflow = chunk.pop().expect("chunk non-empty");
        flush(&mut chunk, &mut payloads);
        // The overflow alone in a fresh chunk: keep it if it fits
        // on its own, otherwise skip it (never truncate).
        let alone_fits = peer_identity::encode_gossip_batch(std::slice::from_ref(&overflow))
            .is_ok_and(|payload| runtime_policy.allows_message(payload.len()));
        if alone_fits {
            chunk.push(overflow);
        } else {
            eprintln!(
                "AWENET peer gossip: single announcement exceeds max_message_bytes {}; skipping it",
                runtime_policy.max_message_bytes
            );
            skipped_keys.push(peer_identity::gossip_announcement_key(&overflow));
        }
    }
    flush(&mut chunk, &mut payloads);
    (payloads, skipped_keys)
}

/// One tick of peer-identity gossip relay over stream 206: export
/// this node's re-verified announcements (own announcement first,
/// then recorded peers, paged by `export_batch`) and send each
/// connected peer its planned share in closed
/// `{"announcements":[...]}` batches that fit the local policy's
/// `max_message_bytes` — a full set on first contact and every
/// `GOSSIP_FULL_REFRESH_SECS`, otherwise only new/changed
/// announcements (delta). Gated on the runtime policy allowing
/// stream 206; a custom policy that does not allow it disables
/// relay in both directions (the dispatcher drops inbound 206
/// likewise). Announcements remain local-unapproved
/// key-possession proofs: the receiving node re-verifies every
/// entry on ingest, and relaying grants no admission, trust, or
/// account authentication. A transport-accepted send only marks
/// its keys pending: a key is recorded delivered solely when the
/// receiver acks it on stream 206 after verifying and recording
/// it (dispatcher), and an unacked key is re-planned after
/// `GOSSIP_ACK_TIMEOUT_SECS`. The periodic full refresh and the
/// disconnect prune are the honest backstops for what an ack
/// cannot prove. When there is nothing to export, or a peer's
/// delta is empty, nothing is sent to it: an empty announcements
/// batch is not a valid gossip message and never goes on the
/// wire.
async fn peer_gossip_cycle(
    node: &Node,
    peer_identities: &PeerIdentityState,
    policy_state: &PolicyState,
    relay_state: &mut PeerGossipRelayState,
) {
    let runtime_policy = current_policy(policy_state);
    if !runtime_policy.allows_stream(PEER_IDENTITY_GOSSIP_STREAM) {
        return;
    }
    let peers = node.peers().await;
    if peers.is_empty() {
        // Forget every tracked peer so a later (re)connect always
        // starts with a full send.
        if let Ok(mut tracker) = relay_state.tracker.lock() {
            tracker.retain_connected(&BTreeSet::new(), &[]);
        }
        return;
    }
    let now = now_unix() as i64;
    let own_fresh = relay_state
        .own_announcement
        .as_ref()
        .is_some_and(|(_, built_at)| {
            now >= *built_at && now - *built_at < GOSSIP_OWN_ANNOUNCEMENT_REBUILD_SECS
        });
    if !own_fresh {
        match peer_identity::build_announcement(
            &node.identity,
            &["storage", "messenger"],
            now,
            3600,
        ) {
            Ok(own) => relay_state.own_announcement = Some((own, now)),
            Err(error) => {
                eprintln!("AWENET peer gossip: own announcement failed: {error}");
                // Fall back to the cached copy only while it is
                // still unexpired; otherwise fail this tick closed
                // rather than relaying peers without ourselves.
                let cached_valid =
                    relay_state
                        .own_announcement
                        .as_ref()
                        .is_some_and(|(cached, _)| {
                            cached
                                .get("expiresAtEpoch")
                                .and_then(|v| v.as_i64())
                                .is_some_and(|expires| expires > now)
                        });
                if !cached_valid {
                    relay_state.own_announcement = None;
                    return;
                }
            }
        }
    }
    let own = relay_state
        .own_announcement
        .as_ref()
        .map(|(own, _)| own.clone())
        .expect("own announcement built or cached above");
    // Collect every export page; per-peer chunking to fit
    // max_message_bytes happens in gossip_payloads.
    let announcements: Vec<serde_json::Value> = {
        let Ok(mut registry) = peer_identities.lock() else {
            eprintln!("AWENET peer gossip: peer identity registry lock failed");
            return;
        };
        let mut all = Vec::new();
        let mut offset = 0;
        loop {
            match registry.export_batch(now, offset, Some(&own)) {
                Ok(batch) => {
                    let batch_len = batch.len();
                    all.extend(batch);
                    if batch_len < peer_identity::MAX_GOSSIP_BATCH {
                        break;
                    }
                    offset += batch_len;
                }
                Err(error) => {
                    eprintln!("AWENET peer gossip: export failed: {error}");
                    return;
                }
            }
        }
        all
    };
    // Nothing to export: skip sending entirely. Encoding an empty
    // batch fails closed in peer_identity, and no empty payload
    // may go on the wire as a keep-alive or no-op.
    if announcements.is_empty() {
        return;
    }
    let connected: BTreeSet<String> = peers
        .iter()
        .map(|peer| hex::encode(peer.awe_id).to_lowercase())
        .collect();
    match relay_state.tracker.lock() {
        Ok(mut tracker) => tracker.retain_connected(&connected, &announcements),
        Err(_) => {
            eprintln!("AWENET peer gossip: relay tracker lock failed");
            return;
        }
    }
    for peer in &peers {
        let peer_key = hex::encode(peer.awe_id).to_lowercase();
        let plan = match relay_state.tracker.lock() {
            Ok(tracker) => tracker.plan(&peer_key, &announcements, now),
            Err(_) => {
                eprintln!("AWENET peer gossip: relay tracker lock failed");
                return;
            }
        };
        if plan.announcements.is_empty() {
            continue;
        }
        let (payloads, skipped_keys) = gossip_payloads(&plan.announcements, &runtime_policy);
        if !skipped_keys.is_empty() {
            if let Ok(mut tracker) = relay_state.tracker.lock() {
                tracker.record_skipped(&peer_key, &skipped_keys);
            }
        }
        if payloads.is_empty() {
            // Every planned announcement was skipped as oversized;
            // that still completes a full refresh attempt (the
            // next one retries after the refresh interval).
            if plan.full {
                if let Ok(mut tracker) = relay_state.tracker.lock() {
                    tracker.record_sent(&peer_key, &[], true, now);
                }
            }
            continue;
        }
        let mut all_sent = true;
        for (payload, keys) in &payloads {
            match node
                .send_to_peer(&peer.awe_id, PEER_IDENTITY_GOSSIP_STREAM, payload.clone())
                .await
            {
                Ok(_) => {
                    // Pending an ack, not delivered: only the
                    // receiver's ack settles these keys.
                    if let Ok(mut tracker) = relay_state.tracker.lock() {
                        tracker.record_sent(&peer_key, keys, false, now);
                    }
                }
                Err(error) => {
                    all_sent = false;
                    eprintln!("peer gossip relay to peer {peer_key} failed: {error}");
                    if let Ok(mut tracker) = relay_state.tracker.lock() {
                        tracker.record_failure(&peer_key, now);
                    }
                    break;
                }
            }
        }
        if all_sent && plan.full {
            if let Ok(mut tracker) = relay_state.tracker.lock() {
                tracker.record_sent(&peer_key, &[], true, now);
            }
        }
    }
}

/// One tick of the live marketplace catalog sync. The seller side
/// announces this node's own storefront products to every connected
/// peer; the buyer side prunes remote listings whose seller went
/// silent past the retention horizon, so a disappeared seller leaves
/// the catalog instead of lingering forever. Nothing here mints
/// ONECOIN or executes orders: the network catalog is discovery data
/// and purchases still settle on the seller's own ledger.
async fn marketplace_sync_cycle(
    node: &Node,
    economy_state: &economy_api::EconomyState,
    ui_address: &str,
    remote_catalog_state: &Arc<Mutex<RemoteCatalog>>,
) {
    announce_storefront(node, economy_state, ui_address).await;
    let now = now_unix();
    if let Ok(mut catalog) = remote_catalog_state.lock() {
        let pruned = catalog.prune(now);
        if pruned > 0 {
            eprintln!("marketplace catalog pruned {pruned} stale remote listings");
        }
    }
}

/// One tick of the live verifier transport. The contributing side
/// announces its open attestation windows to every connected peer; the
/// verifier side delivers the reports that became due, retrying each
/// cycle until the transport accepts the send (a failed or unreachable
/// delivery is rebuilt, not lost, and the contributing node's duplicate
/// rule makes an over-delivery harmless); windows past their report
/// deadline are closed and pruned. Nothing here mints ONECOIN:
/// settlement stays with the resource economy and reads the collected
/// verifier consensus.
async fn verifier_transport_cycle(
    node: &Node,
    verifier_net_state: &economy_api::VerifierNetState,
    verifier_net_path: &std::path::Path,
    verifier_side_state: &Arc<Mutex<VerifierSide>>,
) {
    announce_open_windows(node, verifier_net_state).await;
    let now = now_unix();
    let due = verifier_side_state
        .lock()
        .map(|mut side| {
            let due = side.due_reports(&node.identity, now);
            let _ = side.prune(now);
            due
        })
        .unwrap_or_default();
    if !due.is_empty() {
        let peers = node.peers().await;
        for (observed_node, report) in due {
            eprintln!(
                "verifier report due: observed node {} period_start {}",
                observed_node.to_hex().to_lowercase(),
                report.period_start_unix
            );
            let Some(peer) = peers
                .iter()
                .find(|peer| peer.awe_id == *observed_node.as_bytes())
            else {
                // the observed node is not connected right now: the
                // report stays due and is retried on the next cycle
                eprintln!(
                    "verifier report deferred: observed node {} is not a connected peer",
                    observed_node.to_hex().to_lowercase()
                );
                continue;
            };
            let period_start = report.period_start_unix;
            eprintln!(
                "verifier report sending: observed node {} period_start {}",
                observed_node.to_hex().to_lowercase(),
                period_start
            );
            let encoded = verifier_transport::encode(
                &verifier_transport::VerifierTransportMessage::Report(report),
            );
            match encoded {
                Ok(payload) => {
                    // A confirmed roundtrip opens a fresh connection, waits
                    // for the peer's authenticated DataAck and bypasses the
                    // cached-connection pool, so a wedged cached socket or a
                    // peer that silently drops the connection becomes a
                    // retryable error instead of a silently lost report; the
                    // budget keeps the cycle ticking even if the transport
                    // wedges, and an undelivered report is rebuilt on every
                    // cycle until its send is confirmed.
                    let send = node.send_to_peer_confirmed(
                        &peer.awe_id,
                        VERIFIER_TRANSPORT_STREAM,
                        payload.clone(),
                    );
                    match tokio::time::timeout(std::time::Duration::from_secs(20), send).await {
                        Ok(Ok(_)) => {
                            if let Ok(mut side) = verifier_side_state.lock() {
                                side.record_traffic(&peer.awe_id, payload.len() as u64, now);
                                side.mark_reported(&observed_node, period_start);
                            }
                            eprintln!(
                                "verifier report delivered: observed node {} period_start {}",
                                observed_node.to_hex().to_lowercase(),
                                period_start
                            );
                        }
                        Ok(Err(error)) => {
                            // the report stays due and is retried on the
                            // next cycle; an over-delivery is rejected by
                            // the contributing node's duplicate rule
                            eprintln!(
                                "verifier report to node {} failed: {error}",
                                observed_node.to_hex().to_lowercase()
                            );
                        }
                        Err(_) => {
                            // the send wedged past its budget: the in-flight
                            // socket is dropped and the next cycle retries
                            // on a fresh connection
                            eprintln!(
                                "verifier report to node {} timed out after 20s: retrying next cycle",
                                observed_node.to_hex().to_lowercase()
                            );
                        }
                    }
                }
                Err(error) => {
                    eprintln!(
                        "verifier report to node {} encode failed: {error}",
                        observed_node.to_hex().to_lowercase()
                    );
                }
            }
        }
    }
    if let Ok(mut net) = verifier_net_state.lock() {
        if net.close_expired(now) > 0 {
            let _ = verifier_net_store::save(verifier_net_path, &net, &node.identity);
        }
    }
}

/// Bounded work per autonomous repair cycle. Each remote fetch or repair
/// transfer can block in `send_to_peer` (connect/handshake for an uncached
/// peer, the outbound limiter, the cached-connection lock, the socket
/// write) and then for the full 5s response deadline, and the cycle
/// walks every manifest and shard sequentially, so without a budget one
/// cycle with many unreachable peers monopolizes the repair task for
/// minutes and starves manifests later in directory order forever.
/// Local store reads/writes are not budgeted (no network wait).
const MAX_REPAIR_REMOTE_ATTEMPTS_PER_CYCLE: usize = 12;
/// Cap on budget refunds for attempts that fail before any send is
/// attempted (see `RepairBudget::refund_pre_send_failure`). Refunds keep
/// purely local failures from starving later manifests, but they must
/// stay bounded themselves: a full pending-request tracker sweeps its
/// whole table on every failed `open`, and candidate lists can be long,
/// so uncapped refunds would let local failures monopolize the cycle
/// instead of network waits.
const MAX_REPAIR_PRE_SEND_REFUNDS_PER_CYCLE: usize = MAX_REPAIR_REMOTE_ATTEMPTS_PER_CYCLE;
/// Manifests examined per cycle; the window rotates (see
/// `repair_manifest_window`) so every manifest is reached over time
/// instead of the same directory-order prefix being rescanned.
const MAX_REPAIR_MANIFESTS_PER_CYCLE: usize = 64;

#[derive(Debug)]
struct RepairBudget {
    remaining_remote_attempts: usize,
    remaining_pre_send_refunds: usize,
}

impl RepairBudget {
    fn new() -> Self {
        Self {
            remaining_remote_attempts: MAX_REPAIR_REMOTE_ATTEMPTS_PER_CYCLE,
            remaining_pre_send_refunds: MAX_REPAIR_PRE_SEND_REFUNDS_PER_CYCLE,
        }
    }

    /// Consume one remote fetch/transfer attempt. Returns false when the
    /// cycle budget is exhausted: the caller must skip the remote attempt
    /// (a later local source/target may still be usable) and leave the
    /// shard for a later cycle rather than blocking on another deadline.
    fn try_consume_remote_attempt(&mut self) -> bool {
        if self.remaining_remote_attempts == 0 {
            return false;
        }
        self.remaining_remote_attempts -= 1;
        true
    }

    /// Refund one consumed attempt that failed before `send_to_peer` was
    /// invoked: the pending-request tracker could not open a request
    /// (full/poisoned) or the request/transfer could not be serialized.
    /// No network wait was incurred, so charging the remote-attempt
    /// budget would let purely local failures — e.g. a tracker momentarily
    /// full of upload requests whose entries expire mid-cycle — burn the
    /// whole cycle budget and starve every later manifest without a
    /// single remote attempt being made.
    ///
    /// This must never be called once a send has been attempted, even if
    /// it failed: `send_to_peer` can block in connect/handshake (10s
    /// hello timeout), on the outbound limiter, on the cached-connection
    /// lock, or on the socket write, so a failed send may already have
    /// consumed the very time the budget exists to bound. Refunding it
    /// would let unreachable peers monopolize the cycle without limit.
    ///
    /// Refunds are capped per cycle and can never raise the budget above
    /// its initial size. Returns whether the refund was applied.
    fn refund_pre_send_failure(&mut self) -> bool {
        if self.remaining_pre_send_refunds == 0
            || self.remaining_remote_attempts >= MAX_REPAIR_REMOTE_ATTEMPTS_PER_CYCLE
        {
            return false;
        }
        self.remaining_pre_send_refunds -= 1;
        self.remaining_remote_attempts += 1;
        true
    }
}

/// Deterministic rotating window over manifest paths: sorted for a stable
/// order across cycles, rotated by the cycle counter, capped at
/// MAX_REPAIR_MANIFESTS_PER_CYCLE. Rotation by one window per cycle means
/// a manifest beyond the cap is reached within ceil(n / cap) cycles even
/// if earlier manifests keep needing repair.
///
/// When the whole set fits in one window, rotating by a full window is a
/// no-op whenever the count divides the cap (including exactly cap
/// manifests): the same prefix would consume the entire remote-attempt
/// budget every cycle and tail manifests could starve forever. Rotate by
/// one manifest per cycle instead, so every manifest takes a turn at the
/// head of the order while the whole set is still examined each cycle.
///
/// Only `.json` entries are manifests (they are written canonically as
/// `<file_id>.json` and read back by that name). Anything else in the
/// directory — crash-leftover atomic-write temp files
/// (`.<name>.<pid>.<nonce>.tmp`, which sort before hex manifest names),
/// backups, stray files or subdirectories — must not consume window
/// slots: enough of them would dilute every cycle's window and delay
/// repair of real manifests, and reading them can only fail or fail to
/// parse. Filtering before sorting/rotation also keeps the rotation
/// period a function of the real manifest count alone.
fn repair_manifest_window(
    mut paths: Vec<std::path::PathBuf>,
    cycle: u64,
) -> Vec<std::path::PathBuf> {
    paths.retain(|path| path.extension().is_some_and(|ext| ext == "json"));
    paths.sort();
    if paths.is_empty() {
        return paths;
    }
    let start = if paths.len() <= MAX_REPAIR_MANIFESTS_PER_CYCLE {
        (cycle % paths.len() as u64) as usize
    } else {
        ((cycle as usize).saturating_mul(MAX_REPAIR_MANIFESTS_PER_CYCLE)) % paths.len()
    };
    paths.rotate_left(start);
    paths.truncate(MAX_REPAIR_MANIFESTS_PER_CYCLE);
    paths
}

struct AutonomousRepairContext<'a> {
    node: &'a Node,
    storage: &'a LocalNodeStore,
    pending_shards: &'a PendingShards,
    pending_acks: &'a PendingAcks,
    storage_tracker: &'a PendingStorageTrackerState,
    data_dir: &'a std::path::Path,
    policy: &'a NetworkPolicy,
}

async fn autonomous_repair_cycle(context: AutonomousRepairContext<'_>, cycle: u64) {
    let AutonomousRepairContext {
        node,
        storage,
        pending_shards,
        pending_acks,
        storage_tracker,
        data_dir,
        policy,
    } = context;
    if !policy.enabled || !policy.allows_stream(STORAGE_STREAM) {
        return;
    }

    let manifest_dir = data_dir.join("storage").join("manifests");
    let Ok(entries) = fs::read_dir(&manifest_dir) else {
        return;
    };
    let manifest_paths =
        repair_manifest_window(entries.flatten().map(|entry| entry.path()).collect(), cycle);
    let mut budget = RepairBudget::new();

    let peers = node.peers().await;
    let local_id = format_uid(node.identity.public.awe_id.as_bytes());
    let mut peer_ids = std::collections::BTreeMap::<String, [u8; 32]>::new();
    for peer in peers {
        peer_ids.insert(format_uid(&peer.awe_id), peer.awe_id);
    }

    for path in manifest_paths {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(mut manifest) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let Some(shard_hashes) = manifest
            .get("shard_hashes")
            .and_then(|v| v.as_array())
            .cloned()
        else {
            continue;
        };
        let file_id_hex = manifest
            .get("file_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        let Ok(file_id_bytes) = hex::decode(&file_id_hex) else {
            continue;
        };
        let Ok(file_id) = <[u8; 32]>::try_from(file_id_bytes) else {
            continue;
        };
        let original_size = manifest
            .get("original_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total_shards = manifest.get("shards").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        // Replica target from the manifest (health accounting uses the same
        // field); a missing field keeps the historical default of 3, and 0
        // means no replica target to repair toward.
        let replicas = match manifest.get("replicas").and_then(|v| v.as_u64()) {
            Some(0) => continue,
            Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
            None => 3,
        };
        // Availability is confirmed holders still known, never planned
        // placements on known peers (see confirmed_holders). Snapshot before
        // the placements array is mutably borrowed below; evidence gathered
        // during this cycle is applied to the manifest after the loop.
        let mut known_nodes: std::collections::BTreeSet<String> =
            peer_ids.keys().cloned().collect();
        known_nodes.insert(local_id.clone());
        let confirmed_snapshot: Vec<std::collections::BTreeSet<String>> = (0..total_shards
            .min(1000))
            .map(|index| confirmed_holders(&manifest, index, &known_nodes))
            .collect();
        let mut confirmed_evidence: Vec<(usize, String)> = Vec::new();
        let mut manifest_changed = false;
        {
            let Some(placements) = manifest
                .get_mut("placements")
                .and_then(|v| v.as_array_mut())
            else {
                continue;
            };

            for index in 0..total_shards.min(1000) {
                let Some(nodes_value) = placements
                    .get_mut(index)
                    .and_then(|v| v.get_mut("nodes"))
                    .and_then(|v| v.as_array_mut())
                else {
                    continue;
                };
                let mut current_nodes = nodes_value
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect::<Vec<_>>();
                current_nodes.sort();
                current_nodes.dedup();

                let Some(expected_hex) = shard_hashes.get(index).and_then(|v| v.as_str()) else {
                    continue;
                };
                let Ok(expected_bytes) = hex::decode(expected_hex) else {
                    continue;
                };
                let Ok(expected_hash) = <[u8; 32]>::try_from(expected_bytes) else {
                    continue;
                };

                let mut available = confirmed_snapshot.get(index).cloned().unwrap_or_default();
                // One short with an unconfirmed local placement: verified
                // local possession (content-hash checked by storage.get) is
                // real evidence, so record it instead of repairing a shard
                // that is already fully replicated (legacy manifests).
                if available.len() + 1 == replicas
                    && current_nodes.contains(&local_id)
                    && !available.contains(&local_id)
                    && storage.get(&expected_hash).is_ok()
                {
                    available.insert(local_id.clone());
                    confirmed_evidence.push((index, local_id.clone()));
                }
                if available.len() >= replicas {
                    continue;
                }

                let mut source_data: Option<Vec<u8>> = None;
                let mut source_holder: Option<String> = None;
                for source in &current_nodes {
                    if source == &local_id {
                        if let Ok(data) = storage.get(&expected_hash) {
                            source_data = Some(data);
                            source_holder = Some(source.clone());
                            break;
                        }
                    } else if let Some(source_id) = peer_ids.get(source) {
                        if !budget.try_consume_remote_attempt() {
                            continue;
                        }
                        let tracked = storage_tracker.lock().ok().and_then(|mut tracker| {
                            tracker
                                .open(
                                    now_unix(),
                                    DEFAULT_REQUEST_TTL_TICKS,
                                    &hex::encode(source_id),
                                    PendingOperation::Download,
                                    file_id,
                                    index as u32,
                                    expected_hash,
                                )
                                .ok()
                                .map(|request| request.request_id.0)
                        });
                        let request_id = match tracked {
                            Some(id) => id,
                            None => {
                                // Failed before any send: no network
                                // wait was incurred (see RepairBudget).
                                budget.refund_pre_send_failure();
                                continue;
                            }
                        };
                        let request = StorageShardRequest::new(
                            request_id,
                            *node.identity.public.awe_id.as_bytes(),
                            file_id,
                            index as u16,
                            total_shards as u16,
                            expected_hash,
                            original_size,
                            4 * 1024 * 1024,
                        );
                        let Ok(request_bytes) = serde_json::to_vec(&request) else {
                            // Never sent: withdraw the tracked request
                            // (same pre-send failure the budget refunds).
                            cancel_tracked_request(storage_tracker, &request_id);
                            budget.refund_pre_send_failure();
                            continue;
                        };
                        if node
                            .send_to_peer(source_id, STORAGE_STREAM, request_bytes)
                            .await
                            .is_err()
                        {
                            // No refund: the failed send may have
                            // blocked in connect/handshake, which is
                            // exactly what the budget bounds.
                            continue;
                        }
                        let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                        while tokio::time::Instant::now() < deadline {
                            if let Ok(mut pending) = pending_shards.lock() {
                                if let Some((_, response)) = pending.remove(&request_id) {
                                    if response.file_id == file_id
                                        && response.shard_index == index as u16
                                        && response.payload_hash == expected_hash
                                        && response.verify().is_ok()
                                    {
                                        source_data = Some(response.payload);
                                        source_holder = Some(source.clone());
                                    }
                                    break;
                                }
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                        if source_data.is_some() {
                            break;
                        }
                    }
                }

                let Some(data) = source_data else {
                    continue;
                };
                if !policy.allows_shard(data.len())
                    || *blake3::hash(&data).as_bytes() != expected_hash
                {
                    continue;
                }
                // Verified possession is confirmed-placement evidence even
                // when the original placement was never ACK-recorded; this
                // heals legacy manifests instead of re-repairing forever.
                if let Some(holder) = source_holder {
                    if !available.contains(&holder) {
                        confirmed_evidence.push((index, holder));
                    }
                }

                let mut repaired = false;
                let mut candidates = peer_ids
                    .keys()
                    .filter(|id| !current_nodes.contains(id))
                    .cloned()
                    .collect::<Vec<_>>();
                if !current_nodes.contains(&local_id) {
                    candidates.insert(0, local_id.clone());
                }
                candidates.sort();
                candidates.dedup();

                for target in candidates {
                    if current_nodes.contains(&target) {
                        continue;
                    }

                    if target == local_id {
                        if storage.put(&data).is_ok() {
                            nodes_value.push(serde_json::Value::String(target.clone()));
                            confirmed_evidence.push((index, target.clone()));
                            repaired = true;
                        }
                    } else if let Some(target_id) = peer_ids.get(&target) {
                        if !budget.try_consume_remote_attempt() {
                            continue;
                        }
                        let tracked = storage_tracker.lock().ok().and_then(|mut tracker| {
                            tracker
                                .open(
                                    now_unix(),
                                    DEFAULT_REQUEST_TTL_TICKS,
                                    &hex::encode(target_id),
                                    PendingOperation::Repair,
                                    file_id,
                                    index as u32,
                                    expected_hash,
                                )
                                .ok()
                                .map(|request| request.request_id.0)
                        });
                        let request_id = match tracked {
                            Some(id) => id,
                            None => {
                                // Failed before any send: no network
                                // wait was incurred (see RepairBudget).
                                budget.refund_pre_send_failure();
                                continue;
                            }
                        };
                        let transfer = StorageShardTransfer::new(
                            request_id,
                            *node.identity.public.awe_id.as_bytes(),
                            file_id,
                            index as u16,
                            total_shards as u16,
                            original_size,
                            data.clone(),
                        );
                        let Ok(transfer_bytes) = serde_json::to_vec(&transfer) else {
                            // Never sent: withdraw the tracked request
                            // (same pre-send failure the budget refunds).
                            cancel_tracked_request(storage_tracker, &request_id);
                            budget.refund_pre_send_failure();
                            continue;
                        };
                        if node
                            .send_to_peer(target_id, STORAGE_STREAM, transfer_bytes)
                            .await
                            .is_err()
                        {
                            // No refund: the failed send may have
                            // blocked in connect/handshake, which is
                            // exactly what the budget bounds.
                            continue;
                        }
                        let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                        while tokio::time::Instant::now() < deadline {
                            if let Ok(mut acks) = pending_acks.lock() {
                                if let Some((_, (ack_sender, ack))) = acks.remove(&request_id) {
                                    // One-use tracker validation: the ACK must come from
                                    // the expected peer, match the tracked content and
                                    // assert a durable write.
                                    let accepted = storage_tracker
                                        .lock()
                                        .map(|mut tracker| {
                                            record_durable_ack(
                                                &mut tracker,
                                                &request_id,
                                                &ack_sender,
                                                &ack,
                                            )
                                        })
                                        .unwrap_or(false);
                                    if accepted {
                                        nodes_value.push(serde_json::Value::String(target.clone()));
                                        confirmed_evidence.push((index, target.clone()));
                                        repaired = true;
                                    }
                                    break;
                                }
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        }
                    }

                    if repaired {
                        break;
                    }
                }

                if repaired {
                    manifest_changed = true;
                }
            }
        }

        // Apply evidence gathered this cycle (verified source possession,
        // durable local repair store, validated durable repair ACK). Without
        // this a repaired placement never counted toward health and the
        // shard was re-repaired every cycle.
        for (index, holder) in confirmed_evidence {
            if record_confirmed_placement(&mut manifest, index, &holder) {
                manifest_changed = true;
            }
        }
        if manifest_changed {
            if let Err(error) = atomic_write_json_pretty(&path, &manifest) {
                eprintln!(
                    "AWENET repair: failed to persist repaired storage manifest {}: {error}",
                    path.display()
                );
            }
        }
    }
}

async fn run_product() -> Result<()> {
    let data_dir = if let Some(value) = env::var_os("AWE_DATA_DIR") {
        PathBuf::from(value)
    } else if let Some(home) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) {
        PathBuf::from(home).join(".awep2p")
    } else {
        PathBuf::from(".awep2p")
    };
    fs::create_dir_all(&data_dir)?;
    let secret_path = data_dir.join("node.awesecret");
    let identity = if secret_path.exists() {
        AweSecret::from_bytes(&fs::read(&secret_path)?)
            .map_err(anyhow::Error::msg)?
            .authenticate()
            .map_err(anyhow::Error::msg)?
    } else {
        let identity =
            Identity::generate(Username::new("awe-node".to_string()).map_err(anyhow::Error::msg)?);
        let secret = AweSecret::generate(&identity);
        atomic_write(&secret_path, &secret.to_bytes()?)?;
        identity
    };
    let node_id = format_uid(identity.public.awe_id.as_bytes());
    let user_registry_path = data_dir.join("users.json");
    let user_registry_checkpoint_path = data_dir.join("users.checkpoint.json");
    let network_control_path = data_dir.join("network-control.json");
    let network_control_checkpoint_path = data_dir.join("network-control.checkpoint.json");
    let enforce_peer_admission = peer_admission_enforcement_enabled();
    let (network_control, trusted_founder_public_key, network_control_is_ready) =
        if enforce_peer_admission {
            load_node_network_control_for_app(
                &network_control_path,
                &network_control_checkpoint_path,
                &identity,
            )?
        } else {
            let control =
                network_control::load_or_create(&network_control_path, &identity, now_unix())
                    .map_err(anyhow::Error::msg)?;
            (control, identity.public.public_key, true)
        };
    let network_control_state: NetworkControlState = Arc::new(Mutex::new(network_control));
    let network_control_ready_state: NetworkControlReadyState =
        Arc::new(AtomicBool::new(network_control_is_ready));

    let (user_registry, user_registry_replica, user_registry_is_ready) = if enforce_peer_admission
        && trusted_founder_public_key != identity.public.public_key
    {
        let snapshot_exists = match fs::symlink_metadata(&user_registry_path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if snapshot_exists {
            let allow_bootstrap = user_registry_checkpoint_bootstrap_enabled();
            if allow_bootstrap {
                eprintln!(
                    "WARNING: AWE_USER_REGISTRY_ALLOW_CHECKPOINT_BOOTSTRAP is enabled; unset it after this verified startup"
                );
            }
            let replica = UserRegistryReplica::load(
                &user_registry_path,
                &user_registry_checkpoint_path,
                &trusted_founder_public_key,
                &identity,
                allow_bootstrap,
            )
            .map_err(anyhow::Error::msg)?;
            (replica.registry().clone(), Some(replica), true)
        } else {
            // Registry-dependent APIs stay unavailable until the pinned,
            // admitted Founder sends and the follower durably applies stream 205.
            eprintln!(
                "AWENET follower waiting for its first Founder User Registry snapshot on stream 205; registry APIs return HTTP 503"
            );
            (UserRegistry::new(&identity, now_unix()), None, false)
        }
    } else {
        (
            user_registry::load_or_create(&user_registry_path, &identity, now_unix())
                .map_err(anyhow::Error::msg)?,
            None,
            true,
        )
    };
    let user_registry_state: UserRegistryState = Arc::new(Mutex::new(user_registry));
    let user_registry_replica_state: UserRegistryReplicaState =
        Arc::new(Mutex::new(user_registry_replica));
    let user_registry_ready_state: UserRegistryReadyState =
        Arc::new(AtomicBool::new(user_registry_is_ready));
    let user_login_state: UserLoginState = Arc::new(Mutex::new(UserLogin::default()));
    let founder_guard_path = data_dir.join("founder-passkeys.json");
    let founder_guard = Arc::new(Mutex::new(
        passkey_store::load_or_install(&founder_guard_path, &identity, now_unix())
            .map_err(anyhow::Error::msg)?,
    ));
    let listen: SocketAddr = env::var("AWE_LISTEN_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:41000".into())
        .parse()
        .context("invalid AWE_LISTEN_ADDR")?;
    let node = Node::new(identity, listen);
    configure_transport_hole_punch(&node);
    if enforce_peer_admission {
        install_network_peer_admission(&node, network_control_state.clone())?;
        // A local Founder applies its own signed mutations directly to this
        // control plane. The checkpointed refresh loop is only for followers
        // whose trust root is a different Node identity.
        if trusted_founder_public_key != node.identity.public.public_key {
            spawn_network_control_refresh_loop(
                network_control_path.clone(),
                network_control_checkpoint_path.clone(),
                trusted_founder_public_key,
                node.identity.clone(),
                network_control_state.clone(),
            );
        }
    }
    let storage_root = data_dir.join("storage");
    let host_root = data_dir.join("host");
    fs::create_dir_all(&storage_root)?;
    fs::create_dir_all(&host_root)?;
    let available_free = awep2p_core::node::get_available_disk_space(&storage_root)
        .context("failed to determine available node storage capacity")?;
    let existing_node_bytes = LocalNodeStore::open(&storage_root, u64::MAX)?.stats()?.used;
    let existing_site_bytes = LocalNodeStore::open(host_root.join("objects"), u64::MAX)?
        .stats()?
        .used;
    let (storage_quota, host_quota) =
        split_storage_quotas(available_free, existing_node_bytes, existing_site_bytes)
            .ok_or_else(|| anyhow::anyhow!("node and site storage have no allocatable capacity"))?;
    let storage: StorageState = Arc::new(LocalNodeStore::open(&storage_root, storage_quota)?);
    let mut host_policy = HostPolicy::default();
    host_policy.max_site_bytes = host_quota;
    host_policy.max_file_bytes = host_policy.max_file_bytes.min(host_quota);
    let host: HostState = Arc::new(Mutex::new(AweHost::open(
        &host_root,
        host_quota,
        host_policy,
    )?));
    let messenger: MessengerLog = Arc::new(Mutex::new(Vec::new()));
    let community_path = data_dir.join("community.json");
    let community: CommunityState = Arc::new(Mutex::new(
        fs::read(&community_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| serde_json::json!({"groups":[],"channels":[]})),
    ));
    let community_save = community.clone();
    let community_save_path = community_path.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if let Ok(state) = community_save.lock() {
                if let Ok(bytes) = serde_json::to_vec_pretty(&*state) {
                    let _ = atomic_write(&community_save_path, &bytes);
                }
            }
        }
    });
    let messenger_e2e_path = data_dir.join("messenger-e2e.json");
    let messenger_e2e: MessengerE2eState =
        Arc::new(Mutex::new(MessengerE2e::load(&messenger_e2e_path)));
    if let Ok(state) = messenger_e2e.lock() {
        state.save(&messenger_e2e_path);
    }
    let pending_acks: PendingAcks = Arc::new(Mutex::new(BTreeMap::new()));
    let pending_shards: PendingShards = Arc::new(Mutex::new(BTreeMap::new()));
    let pending_manifest_acks: PendingManifestAcks = Arc::new(Mutex::new(BTreeMap::new()));
    // Shared across every UI connection: creating this per connection
    // (as an earlier revision did) silently discarded every recorded
    // peer announcement between requests. Persisted under the data
    // directory (AWE_DATA_DIR, like users.json/community.json) and
    // re-verified on load; a corrupt file is quarantined and the
    // registry starts empty (see PeerIdentityRegistry::load).
    let peer_identities_path = data_dir.join("peer-identities.json");
    let (peer_registry, peer_registry_report) =
        awep2p_core::peer_identity::PeerIdentityRegistry::load(
            &peer_identities_path,
            now_unix() as i64,
        );
    eprintln!(
        "AWENET: peer identity registry loaded {} announcement(s) from {peer_identities_path:?} ({} dropped on re-verification, persistence {})",
        peer_registry_report.loaded,
        peer_registry_report.dropped,
        if peer_registry_report.persistence_enabled {
            "enabled"
        } else {
            "DISABLED"
        }
    );
    let peer_identities: PeerIdentityState = Arc::new(Mutex::new(peer_registry));
    let storage_tracker: PendingStorageTrackerState =
        Arc::new(Mutex::new(PendingStorageTracker::new()));
    let federation_path = data_dir.join("awenet.json");
    let policy_path = data_dir.join("policy.json");
    let initial_policy = policy::load_or_create(&policy_path).map_err(anyhow::Error::msg)?;
    let policy_state: PolicyState = Arc::new(Mutex::new(initial_policy));
    if enforce_peer_admission
        && !current_policy(&policy_state).allows_stream(USER_REGISTRY_SYNC_STREAM)
    {
        eprintln!(
            "AWENET User Registry P2P synchronization is disabled by the local policy; explicitly allow stream {USER_REGISTRY_SYNC_STREAM} to enable it"
        );
    }
    let network_control_sync_acks: NetworkControlSyncAcks = Arc::new(Mutex::new(
        network_control_sync::SnapshotAckTracker::default(),
    ));
    let user_registry_sync_acks: UserRegistrySyncAcks = Arc::new(Mutex::new(
        network_control_sync::SnapshotAckTracker::default(),
    ));
    if enforce_peer_admission && trusted_founder_public_key == node.identity.public.public_key {
        spawn_network_control_sync_loop(
            node.clone(),
            network_control_path.clone(),
            network_control_state.clone(),
            policy_state.clone(),
            network_control_sync_acks.clone(),
        );
        spawn_user_registry_sync_loop(
            node.clone(),
            user_registry_path.clone(),
            network_control_state.clone(),
            policy_state.clone(),
            user_registry_sync_acks.clone(),
        );
    }
    let federation_state: FederationState = if federation_path.exists() {
        fs::read(&federation_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<AweNetConfig>(&b).ok())
            .map(|mut s| {
                s.local_node_id = node_id.clone();
                Arc::new(Mutex::new(s))
            })
            .unwrap_or_else(|| {
                Arc::new(Mutex::new(AweNetConfig {
                    format: "awenet".into(),
                    version: federation::FORMAT_VERSION,
                    local_node_id: node_id.clone(),
                    ..Default::default()
                }))
            })
    } else {
        Arc::new(Mutex::new(AweNetConfig {
            format: "awenet".into(),
            version: federation::FORMAT_VERSION,
            local_node_id: node_id.clone(),
            ..Default::default()
        }))
    };
    if let Ok(state) = federation_state.lock() {
        let _ = federation::save_json(&*state, &federation_path);
    }
    let policy_refresh = policy_state.clone();
    let policy_refresh_path = policy_path.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            let current = current_policy(&policy_refresh);
            if let Ok(next) = policy::load_if_changed(&policy_refresh_path, &current) {
                if let Ok(mut p) = policy_refresh.lock() {
                    *p = next;
                }
            }
        }
    });
    let startup_bootstrap = federation_state
        .lock()
        .map(|s| s.bootstrap_endpoints.clone())
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x.parse::<SocketAddr>().ok())
        .collect::<Vec<_>>();
    if !startup_bootstrap.is_empty() {
        let _ = node.bootstrap(&startup_bootstrap).await;
        let supervisor = PeerSupervisor::new(
            node.clone(),
            startup_bootstrap.clone(),
            SupervisorConfig::default(),
        )
        .map_err(anyhow::Error::msg)?;
        let _supervisor_task = supervisor.spawn();
    }
    let repair_node = node.clone();
    let repair_storage = storage.clone();
    let repair_pending_shards = pending_shards.clone();
    let repair_pending_acks = pending_acks.clone();
    let repair_storage_tracker = storage_tracker.clone();
    let repair_policy = policy_state.clone();
    let repair_data_dir = data_dir.clone();
    tokio::spawn(async move {
        let mut repair_cycle: u64 = 0;
        loop {
            let policy = current_policy(&repair_policy);
            autonomous_repair_cycle(
                AutonomousRepairContext {
                    node: &repair_node,
                    storage: &repair_storage,
                    pending_shards: &repair_pending_shards,
                    pending_acks: &repair_pending_acks,
                    storage_tracker: &repair_storage_tracker,
                    data_dir: &repair_data_dir,
                    policy: &policy,
                },
                repair_cycle,
            )
            .await;
            repair_cycle = repair_cycle.wrapping_add(1);
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });

    let node_for_listener = node.clone();
    tokio::spawn(async move {
        if let Err(e) = node_for_listener.listen().await {
            eprintln!("AWE node stopped: {e}");
        }
    });

    let onecoin_path = data_dir.join("onecoin-ledger.json");
    let onecoin_ledger: OnecoinLedgerState = Arc::new(Mutex::new(
        fs::read(&onecoin_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<OnecoinLedger>(&b).ok())
            .unwrap_or_default(),
    ));
    {
        let mut ledger = onecoin_ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("ONECOIN ledger lock failed"))?;
        if ledger.members.is_empty() {
            ledger
                .initialize_genesis(std::slice::from_ref(&node.identity.public.awe_id))
                .map_err(anyhow::Error::msg)?;
            atomic_write(&onecoin_path, &serde_json::to_vec_pretty(&*ledger)?)?;
        }
    }
    let onecoin_offers_path = data_dir.join("onecoin-exchange-offers.json");
    let contribution_path = data_dir.join("resource-contribution.json");
    let contribution: ContributionState = Arc::new(Mutex::new(
        fs::read(&contribution_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<ResourceContribution>(&b).ok())
            .unwrap_or_default(),
    ));
    // Measured contribution accounting (testnet accrual ledger). The
    // opening stored-bytes gauge is a real disk scan; if it fails the
    // meter starts unmeasured and accrual fails closed until the
    // first successful scan restarts the period.
    let contribution_accounting_path = data_dir.join("contribution-accounting.json");
    let contribution_accounting: ContributionAccountingState = Arc::new(Mutex::new(
        fs::read(&contribution_accounting_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<ContributionLedger>(&b).ok())
            .unwrap_or_default(),
    ));
    // Signed settlement receipts for accrued entries; a corrupt
    // store fails closed at the endpoints, never silently emptied.
    let contribution_receipts_path = data_dir.join("contribution-receipts.json");
    let contribution_receipts: ContributionReceiptsState = Arc::new(Mutex::new(
        load_contribution_receipts(&contribution_receipts_path),
    ));
    if let Ok(guard) = contribution_receipts.lock() {
        if let Err(error) = &*guard {
            eprintln!("AWENET: contribution receipts unavailable: {error}");
        }
    }
    // Remote co-signing state (verifier replay memory + co-signed
    // receipt store); corrupt file fails closed, never emptied.
    let contribution_cosign_path = data_dir.join("contribution-cosign.json");
    let contribution_cosign: ContributionCoSignState = Arc::new(Mutex::new(
        load_contribution_cosign(&contribution_cosign_path),
    ));
    if let Ok(guard) = contribution_cosign.lock() {
        if let Err(error) = &*guard {
            eprintln!("AWENET: contribution co-signing unavailable: {error}");
        }
    }
    let cosign_pending: CoSignPendingState = Arc::new(Mutex::new(BTreeMap::new()));
    // Wallet-to-wallet testnet coin transfers; corrupt file fails
    // closed at the endpoints, never silently emptied.
    let coin_transfers_path = data_dir.join("coin-transfers.json");
    let coin_transfers: CoinTransferState =
        Arc::new(Mutex::new(load_coin_transfers(&coin_transfers_path)));
    if let Ok(guard) = coin_transfers.lock() {
        if let Err(error) = &*guard {
            eprintln!("AWENET: coin transfers unavailable: {error}");
        }
    }
    // Transfer delivery/attestation state (verifier cumulative
    // memory + stored attestations); corrupt file fails closed.
    let transfer_net_path = data_dir.join("coin-transfer-attestations.json");
    let transfer_net: TransferNetState =
        Arc::new(Mutex::new(load_transfer_net(&transfer_net_path)));
    if let Ok(guard) = transfer_net.lock() {
        if let Err(error) = &*guard {
            eprintln!("AWENET: transfer attestation unavailable: {error}");
        }
    }
    let transfer_net_pending: TransferNetPendingState = Arc::new(Mutex::new(BTreeMap::new()));
    let bytes_served: BytesServedCounter = Arc::new(AtomicU64::new(0));
    let contribution_meter: ContributionMeterState = Arc::new(Mutex::new(ContributionMeter {
        period_start_unix: now_unix(),
        bytes_served_baseline: 0,
        stored_bytes_at_period_start: storage.stats().ok().map(|stats| stats.used),
    }));
    // 33ID account root: stable across restarts; corrupt file fails
    // closed at the endpoint, never silently re-minted.
    let account_root_path = data_dir.join("account-root.json");
    let account_root: AccountRootState = Arc::new(load_or_create_account_root(&account_root_path));
    if let Err(error) = account_root.as_ref() {
        eprintln!("AWENET: account aggregation unavailable: {error}");
    }
    let nat_state: NatState = Arc::new(Mutex::new(NatTraversal::new()));
    // Owner resource-sharing limits: missing/corrupt/invalid file fails
    // closed to sharing-disabled, never to permissive defaults.
    let resource_limits_path = data_dir.join("resource-limits.json");
    let resource_limits: ResourceLimitsState = Arc::new(Mutex::new(
        fs::read(&resource_limits_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<OwnerResourceLimits>(&b).ok())
            .filter(|limits| limits.validate().is_ok())
            .unwrap_or_else(OwnerResourceLimits::disabled),
    ));

    // AWENET economy: AWENETwork tasks, ONECOIN price control, treasury,
    // storefront and store escrow. Created once; the local node identity is
    // the founder. This node also registers itself as a reward verifier so
    // founder-approved task rewards can mint through the audited path.
    let economy_path = data_dir.join("awenet-economy.json");
    let (economy_loaded, _economy_created) =
        economy_api::load_or_create(&node.identity, &economy_path);
    let economy_state: economy_api::EconomyState = Arc::new(Mutex::new(economy_loaded));
    {
        let mut ledger = onecoin_ledger
            .lock()
            .map_err(|_| anyhow::anyhow!("ONECOIN ledger lock failed"))?;
        let verifier_key = node.identity.public.awe_id.to_hex();
        if let std::collections::btree_map::Entry::Vacant(entry) =
            ledger.reward_verifiers.entry(verifier_key)
        {
            entry.insert(node.identity.public.public_key);
            if let Err(error) = atomic_write_json_pretty(&onecoin_path, &*ledger) {
                eprintln!(
                    "AWENET: failed to persist ONECOIN ledger after verifier registration: {error}"
                );
            }
        }
    }
    let sweep_economy = economy_state.clone();
    let sweep_ledger = onecoin_ledger.clone();
    let sweep_economy_path = economy_path.clone();
    let sweep_ledger_path = onecoin_path.clone();
    tokio::spawn(async move {
        loop {
            economy_api::sweep_expired_orders(
                &sweep_economy,
                &sweep_ledger,
                &sweep_economy_path,
                &sweep_ledger_path,
            );
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });

    // Multi-node usage verification: the founder-signed verifier
    // registry, attestation windows and collected verifier reports
    // persist in their own signed snapshot. A snapshot that fails
    // validation is a hard startup error: silently starting a fresh
    // verifier net would discard the report history the resource
    // economy settles against.
    let verifier_net_path = data_dir.join("awenet-verifier-net.json");
    let verifier_net = if verifier_net_path.exists() {
        verifier_net_store::load(&verifier_net_path, &node.identity).map_err(|error| {
            anyhow::anyhow!(
                "verifier network snapshot {verifier_net_path:?} failed validation: {error}"
            )
        })?
    } else {
        let fresh = VerifierNet::new(&node.identity, now_unix());
        verifier_net_store::save(&verifier_net_path, &fresh, &node.identity).map_err(|error| {
            anyhow::anyhow!("verifier network snapshot could not be written: {error}")
        })?;
        fresh
    };
    let verifier_net_state: economy_api::VerifierNetState = Arc::new(Mutex::new(verifier_net));
    // The verifier-side observations are deliberately in-memory: they
    // are rebuilt from the contributing nodes' live window
    // announcements, and nothing about them outlives this node's
    // uptime.
    let verifier_side_state: Arc<Mutex<VerifierSide>> = Arc::new(Mutex::new(VerifierSide::new()));
    {
        let loop_node = node.clone();
        let loop_net = verifier_net_state.clone();
        let loop_net_path = verifier_net_path.clone();
        let loop_side = verifier_side_state.clone();
        tokio::spawn(async move {
            loop {
                verifier_transport_cycle(&loop_node, &loop_net, &loop_net_path, &loop_side).await;
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            }
        });
    }

    // The UI address is parsed once, before the economy cycles and the
    // UI listener: it is the address remote buyers see as this node's
    // seller node address in the network-wide marketplace catalog.
    let ui_addr: SocketAddr = env::var("AWE_UI_ADDR")
        .unwrap_or_else(|_| DEFAULT_UI_ADDR.into())
        .parse()
        .context("invalid AWE_UI_ADDR")?;
    // The remote marketplace catalog is deliberately in-memory:
    // sellers re-announce their storefronts on every cycle, so a
    // restart simply starts collecting again.
    let remote_catalog_state: Arc<Mutex<RemoteCatalog>> =
        Arc::new(Mutex::new(RemoteCatalog::new()));
    {
        let loop_node = node.clone();
        let loop_economy = economy_state.clone();
        let loop_ui_address = ui_addr.to_string();
        let loop_catalog = remote_catalog_state.clone();
        tokio::spawn(async move {
            loop {
                marketplace_sync_cycle(&loop_node, &loop_economy, &loop_ui_address, &loop_catalog)
                    .await;
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
            }
        });
    }

    // Shared stream-206 gossip tracker: the relay loop below plans
    // sends against it and the inbound dispatcher settles receiver
    // acks into it, so delivery is recorded only on ack.
    let peer_gossip_tracker: PeerGossipTrackerState =
        Arc::new(Mutex::new(peer_identity::GossipRelayTracker::default()));
    {
        // Peer-identity gossip relay on stream 206 (policy-gated in
        // peer_gossip_cycle and in the inbound dispatcher).
        let loop_node = node.clone();
        let loop_peer_identities = peer_identities.clone();
        let loop_policy = policy_state.clone();
        let loop_tracker = peer_gossip_tracker.clone();
        tokio::spawn(async move {
            let mut relay_state = PeerGossipRelayState {
                tracker: loop_tracker,
                own_announcement: None,
            };
            loop {
                peer_gossip_cycle(
                    &loop_node,
                    &loop_peer_identities,
                    &loop_policy,
                    &mut relay_state,
                )
                .await;
                tokio::time::sleep(std::time::Duration::from_secs(GOSSIP_RELAY_TICK_SECS)).await;
            }
        });
    }

    let consensus_state: ConsensusState = {
        let configured = env::var("AWE_ONECOIN_VALIDATORS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if configured.is_empty() {
            Arc::new(Mutex::new(None))
        } else {
            let validators = build_onecoin_validators(&node, &configured).await;
            if validators.len()
                != configured
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
            {
                eprintln!(
                    "ONECOIN consensus waiting: not all configured validators are discovered"
                );
                Arc::new(Mutex::new(None))
            } else {
                let state_path = data_dir.join("onecoin-consensus.json");
                match OnecoinConsensusRuntime::open(&state_path, validators) {
                    Ok(mut runtime) => {
                        if runtime.state.state.ledger.members.is_empty() {
                            let members = runtime
                                .validators
                                .values()
                                .map(|key| AweId::from_public_key(key))
                                .collect::<Vec<_>>();
                            if !members.is_empty() {
                                if let Err(error) =
                                    runtime.state.state.ledger.initialize_genesis(&members)
                                {
                                    eprintln!("ONECOIN genesis initialization failed: {error}");
                                } else if let Err(error) = runtime.state.save() {
                                    eprintln!("ONECOIN genesis persistence failed: {error}");
                                }
                            }
                        }
                        Arc::new(Mutex::new(Some(runtime)))
                    }
                    Err(error) => {
                        eprintln!("ONECOIN consensus disabled: {error}");
                        Arc::new(Mutex::new(None))
                    }
                }
            }
        }
    };

    let dispatcher_node = node.clone();
    let dispatcher_storage = storage.clone();
    let dispatcher_bytes_served = bytes_served.clone();
    let dispatcher_messenger = messenger.clone();
    let dispatcher_messenger_e2e = messenger_e2e.clone();
    let dispatcher_messenger_e2e_path = messenger_e2e_path.clone();
    let dispatcher_acks = pending_acks.clone();
    let dispatcher_shards = pending_shards.clone();
    let dispatcher_manifest_acks = pending_manifest_acks.clone();
    let dispatcher_tracker = storage_tracker.clone();
    let dispatcher_policy = policy_state.clone();
    let dispatcher_community = community.clone();
    let dispatcher_consensus = consensus_state.clone();
    let dispatcher_onecoin_ledger = onecoin_ledger.clone();
    let dispatcher_onecoin_path = onecoin_path.clone();
    let dispatcher_verifier_net = verifier_net_state.clone();
    let dispatcher_verifier_net_path = verifier_net_path.clone();
    let dispatcher_verifier_side = verifier_side_state.clone();
    let dispatcher_marketplace_catalog = remote_catalog_state.clone();
    let dispatcher_network_control = network_control_state.clone();
    let dispatcher_network_control_ready = network_control_ready_state.clone();
    let dispatcher_network_control_path = network_control_path.clone();
    let dispatcher_network_control_checkpoint_path = network_control_checkpoint_path.clone();
    let dispatcher_user_registry = user_registry_state.clone();
    let dispatcher_user_registry_replica = user_registry_replica_state.clone();
    let dispatcher_user_registry_ready = user_registry_ready_state.clone();
    let dispatcher_user_registry_path = user_registry_path.clone();
    let dispatcher_user_registry_checkpoint_path = user_registry_checkpoint_path.clone();
    let dispatcher_user_registry_sync_acks = user_registry_sync_acks.clone();
    let dispatcher_trusted_founder_public_key = trusted_founder_public_key;
    let dispatcher_enforce_peer_admission = enforce_peer_admission;
    let dispatcher_network_control_sync_acks = network_control_sync_acks.clone();
    let dispatcher_peer_identities = peer_identities.clone();
    let dispatcher_peer_gossip_tracker = peer_gossip_tracker.clone();
    let dispatcher_economy = economy_state.clone();
    let dispatcher_cosign = contribution_cosign.clone();
    let dispatcher_cosign_path = contribution_cosign_path.clone();
    let dispatcher_cosign_pending = cosign_pending.clone();
    let dispatcher_coin_transfers = coin_transfers.clone();
    let dispatcher_coin_transfers_path = coin_transfers_path.clone();
    let dispatcher_transfer_net = transfer_net.clone();
    let dispatcher_transfer_net_path = transfer_net_path.clone();
    let dispatcher_transfer_net_pending = transfer_net_pending.clone();
    tokio::spawn(async move {
        let mut network_control_sync_assembler = SnapshotAssembler::default();
        let mut user_registry_sync_assembler = match user_registry_sync::new_assembler() {
            Ok(assembler) => assembler,
            Err(error) => {
                // Fixed size limit rejected: fail closed by stopping this
                // dispatcher instead of panicking the spawned task.
                eprintln!("AWENET user registry sync assembler unavailable: {error}");
                return;
            }
        };
        loop {
            if network_control_sync_assembler.expire_if_stale(std::time::Instant::now()) {
                eprintln!(
                    "AWENET discarded an incomplete Founder network snapshot assembly after 60 seconds of inactivity"
                );
            }
            if user_registry_sync_assembler.expire_if_stale(std::time::Instant::now()) {
                eprintln!(
                    "AWENET discarded an incomplete Founder User Registry assembly after 60 seconds of inactivity"
                );
            }
            for (sender, stream, payload) in dispatcher_node.take_inbox() {
                let runtime_policy = current_policy(&dispatcher_policy);
                if !runtime_policy.allows_stream(stream) {
                    continue;
                }
                // every allowed inbound message counts as traffic this
                // node exchanged with the sender, which feeds the honest
                // verifier-side observations of the sender's windows
                {
                    let now = now_unix();
                    if let Ok(mut side) = dispatcher_verifier_side.lock() {
                        side.record_traffic(&sender, payload.len() as u64, now);
                    }
                }
                if stream == PEER_IDENTITY_GOSSIP_STREAM {
                    // Peer-identity gossip relay (stream 206): the
                    // dispatcher top already enforced the policy
                    // stream allowlist; also enforce the local
                    // message-size gate, then decode the closed
                    // frame. A batch is ingested with full
                    // re-verification of every announcement and
                    // the recorded keys are acked back on the same
                    // stream; an ack settles pending keys for the
                    // transport-authenticated sender only. Relayed
                    // entries stay local-unapproved and grant no
                    // admission/trust.
                    if !runtime_policy.allows_message(payload.len()) {
                        continue;
                    }
                    match peer_identity::decode_gossip_message(&payload) {
                        Ok(peer_identity::GossipStreamMessage::Batch(batch)) => {
                            let ack_keys = match dispatcher_peer_identities.lock() {
                                Ok(mut registry) => {
                                    match registry.ingest_batch(&batch, now_unix() as i64) {
                                        Ok(report) => {
                                            if !report.rejected.is_empty() {
                                                eprintln!(
                                                    "AWENET peer gossip from {}: {} recorded, {} rejected",
                                                    hex::encode(sender),
                                                    report.recorded.len(),
                                                    report.rejected.len()
                                                );
                                            }
                                            // Ack exactly what was
                                            // verified and recorded;
                                            // rejected siblings stay
                                            // pending on the sender.
                                            peer_identity::gossip_ack_keys(&batch, &report)
                                        }
                                        Err(error) => {
                                            eprintln!("AWENET peer gossip ingest failed: {error}");
                                            Vec::new()
                                        }
                                    }
                                }
                                Err(_) => {
                                    eprintln!(
                                        "AWENET peer gossip: peer identity registry lock failed"
                                    );
                                    Vec::new()
                                }
                            };
                            // Registry lock is released before the
                            // ack send. A failed or policy-oversized
                            // ack settles nothing: the sender's keys
                            // stay pending, expire, and are re-sent
                            // (duplicate ingest is idempotent).
                            if !ack_keys.is_empty() {
                                let chunks = peer_identity::encode_gossip_ack_chunks(
                                    &ack_keys,
                                    runtime_policy.max_message_bytes,
                                );
                                if chunks.is_empty() {
                                    eprintln!(
                                        "AWENET peer gossip: ack for {} does not fit max_message_bytes {}; not acking",
                                        hex::encode(sender),
                                        runtime_policy.max_message_bytes
                                    );
                                }
                                for chunk in chunks {
                                    if let Err(error) = dispatcher_node
                                        .send_to_peer(&sender, PEER_IDENTITY_GOSSIP_STREAM, chunk)
                                        .await
                                    {
                                        eprintln!(
                                            "AWENET peer gossip ack to {} failed: {error}",
                                            hex::encode(sender)
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                        Ok(peer_identity::GossipStreamMessage::Ack(keys)) => {
                            // Bound to the transport sender: an ack
                            // settles only keys pending for that
                            // exact peer; anything else counts 0.
                            let peer_key = hex::encode(sender).to_lowercase();
                            match dispatcher_peer_gossip_tracker.lock() {
                                Ok(mut tracker) => {
                                    let settled = tracker.record_ack(&peer_key, &keys);
                                    let unmatched = keys.len() - settled;
                                    if settled > 0 || unmatched > 0 {
                                        let m = tracker.metrics(
                                            std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| d.as_secs() as i64)
                                                .unwrap_or(0),
                                        );
                                        eprintln!(
                                            "AWENET peer gossip ack from {peer_key}: {settled} delivered, {unmatched} unmatched (pending {}, delivered {}, ack unmatched total {})",
                                            m.keys_pending,
                                            m.keys_delivered,
                                            m.ack_keys_unmatched_total
                                        );
                                    }
                                }
                                Err(_) => {
                                    eprintln!("AWENET peer gossip: relay tracker lock failed");
                                }
                            }
                        }
                        Err(error) => {
                            eprintln!("AWENET peer gossip payload rejected: {error}");
                        }
                    }
                    continue;
                }
                if stream == USER_REGISTRY_SYNC_STREAM {
                    if !dispatcher_enforce_peer_admission
                        || !runtime_policy.allows_message(payload.len())
                    {
                        continue;
                    }
                    match user_registry_sync::decode(&payload) {
                        Ok(UserRegistrySyncMessage::SnapshotChunk(chunk)) => {
                            // Only a follower with a distinct, pinned Founder accepts
                            // User Registry snapshots. A local Founder never follows peers.
                            if dispatcher_trusted_founder_public_key
                                == dispatcher_node.identity.public.public_key
                            {
                                continue;
                            }
                            let expected_founder_id =
                                *AweId::from_public_key(&dispatcher_trusted_founder_public_key)
                                    .as_bytes();
                            match user_registry_sync_assembler.push_chunk(
                                &sender,
                                &expected_founder_id,
                                &chunk,
                                std::time::Instant::now(),
                            ) {
                                Ok(Some(completed)) => {
                                    let sequence = completed.sequence;
                                    let snapshot_digest = completed.snapshot_digest;
                                    let path = dispatcher_user_registry_path.clone();
                                    let checkpoint_path =
                                        dispatcher_user_registry_checkpoint_path.clone();
                                    let trusted_key = dispatcher_trusted_founder_public_key;
                                    let local_identity = dispatcher_node.identity.clone();
                                    let replica = dispatcher_user_registry_replica.clone();
                                    let registry = dispatcher_user_registry.clone();
                                    let ready = dispatcher_user_registry_ready.clone();
                                    let bytes = completed.bytes;
                                    let applied = tokio::task::spawn_blocking(move || {
                                        apply_user_registry_snapshot_bytes(
                                            UserRegistrySnapshotApplyContext {
                                                snapshot_path: &path,
                                                checkpoint_path: &checkpoint_path,
                                                trusted_founder_public_key: &trusted_key,
                                                local_node_identity: local_identity.as_ref(),
                                                replica: &replica,
                                                registry: &registry,
                                                ready: &ready,
                                            },
                                            sequence,
                                            snapshot_digest,
                                            &bytes,
                                        )
                                    })
                                    .await;

                                    let status = match applied {
                                        Ok(Ok(changed)) => {
                                            let status = if changed {
                                                SnapshotAckStatus::Applied
                                            } else {
                                                SnapshotAckStatus::AlreadyCurrent
                                            };
                                            eprintln!(
                                                "AWENET follower applied Founder User Registry sequence {sequence} (changed={changed})"
                                            );
                                            status
                                        }
                                        Ok(Err(error)) => {
                                            eprintln!(
                                                "AWENET received Founder User Registry sequence {sequence} but did not apply it: {error}"
                                            );
                                            SnapshotAckStatus::Rejected
                                        }
                                        Err(error) => {
                                            eprintln!(
                                                "AWENET Founder User Registry apply worker failed: {error}"
                                            );
                                            SnapshotAckStatus::Rejected
                                        }
                                    };
                                    send_user_registry_sync_ack(
                                        &dispatcher_node,
                                        &sender,
                                        sequence,
                                        snapshot_digest,
                                        status,
                                    )
                                    .await;
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    eprintln!(
                                        "AWENET User Registry snapshot chunk rejected: {error}"
                                    );
                                }
                            }
                        }
                        Ok(UserRegistrySyncMessage::SnapshotAck(acknowledgement)) => {
                            // Application acknowledgements are meaningful only on
                            // the Founder, and only from currently admitted Nodes.
                            if dispatcher_trusted_founder_public_key
                                != dispatcher_node.identity.public.public_key
                            {
                                continue;
                            }
                            let peers = dispatcher_node.peers().await;
                            let Some(peer) = peers.into_iter().find(|peer| peer.awe_id == sender)
                            else {
                                continue;
                            };
                            let admitted = dispatcher_network_control
                                .lock()
                                .map(|control| {
                                    control.is_node_admitted(&hex::encode(sender), &peer.public_key)
                                })
                                .unwrap_or(false);
                            if !admitted {
                                continue;
                            }
                            let accepted = dispatcher_user_registry_sync_acks
                                .lock()
                                .map(|mut tracker| tracker.accept_ack(sender, &acknowledgement))
                                .unwrap_or(false);
                            if !accepted {
                                eprintln!(
                                    "AWENET ignored unmatched or stale User Registry acknowledgement from {} for sequence {}",
                                    hex::encode(sender),
                                    acknowledgement.sequence
                                );
                                continue;
                            }
                            eprintln!(
                                "AWENET received User Registry acknowledgement from {} for sequence {} ({:?})",
                                hex::encode(sender),
                                acknowledgement.sequence,
                                acknowledgement.status
                            );
                        }
                        Err(error) => {
                            eprintln!("AWENET User Registry sync message rejected: {error}");
                        }
                    }
                    continue;
                }
                if stream == NETWORK_CONTROL_SYNC_STREAM {
                    if !dispatcher_enforce_peer_admission
                        || !runtime_policy.allows_message(payload.len())
                    {
                        continue;
                    }
                    match network_control_sync::decode(&payload) {
                        Ok(NetworkControlSyncMessage::SnapshotChunk(chunk)) => {
                            // Only a follower with a distinct, pinned Founder accepts
                            // control snapshots. A local Founder never follows peers.
                            if dispatcher_trusted_founder_public_key
                                == dispatcher_node.identity.public.public_key
                            {
                                continue;
                            }
                            let expected_founder_id =
                                *AweId::from_public_key(&dispatcher_trusted_founder_public_key)
                                    .as_bytes();
                            match network_control_sync_assembler.push_chunk(
                                &sender,
                                &expected_founder_id,
                                &chunk,
                                std::time::Instant::now(),
                            ) {
                                Ok(Some(completed)) => {
                                    let sequence = completed.sequence;
                                    let snapshot_digest = completed.snapshot_digest;
                                    let path = dispatcher_network_control_path.clone();
                                    let checkpoint_path =
                                        dispatcher_network_control_checkpoint_path.clone();
                                    let trusted_key = dispatcher_trusted_founder_public_key;
                                    let local_identity = dispatcher_node.identity.clone();
                                    let active_control = dispatcher_network_control.clone();
                                    let ready = dispatcher_network_control_ready.clone();
                                    let bytes = completed.bytes;
                                    let applied = tokio::task::spawn_blocking(move || {
                                        apply_network_control_snapshot_bytes(
                                            NetworkControlSnapshotApplyContext {
                                                path: &path,
                                                checkpoint_path: &checkpoint_path,
                                                trusted_founder_public_key: &trusted_key,
                                                local_node_identity: local_identity.as_ref(),
                                                control: &active_control,
                                                ready: &ready,
                                            },
                                            sequence,
                                            snapshot_digest,
                                            &bytes,
                                        )
                                    })
                                    .await;

                                    let status = match applied {
                                        Ok(Ok(changed)) => {
                                            let status = if changed {
                                                SnapshotAckStatus::Applied
                                            } else {
                                                SnapshotAckStatus::AlreadyCurrent
                                            };
                                            eprintln!(
                                                "AWENET follower applied Founder snapshot sequence {sequence} (changed={changed})"
                                            );
                                            status
                                        }
                                        Ok(Err(error)) => {
                                            eprintln!(
                                                "AWENET received Founder snapshot sequence {sequence} but did not apply it: {error}"
                                            );
                                            SnapshotAckStatus::Rejected
                                        }
                                        Err(error) => {
                                            eprintln!(
                                                "AWENET Founder snapshot apply worker failed: {error}"
                                            );
                                            SnapshotAckStatus::Rejected
                                        }
                                    };
                                    send_network_control_sync_ack(
                                        &dispatcher_node,
                                        &sender,
                                        sequence,
                                        snapshot_digest,
                                        status,
                                    )
                                    .await;
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    eprintln!("AWENET snapshot chunk rejected: {error}");
                                }
                            }
                        }
                        Ok(NetworkControlSyncMessage::SnapshotAck(acknowledgement)) => {
                            // Application acknowledgements are meaningful only on
                            // the Founder, and only from currently admitted Nodes.
                            if dispatcher_trusted_founder_public_key
                                != dispatcher_node.identity.public.public_key
                            {
                                continue;
                            }
                            let peers = dispatcher_node.peers().await;
                            let Some(peer) = peers.into_iter().find(|peer| peer.awe_id == sender)
                            else {
                                continue;
                            };
                            let admitted = dispatcher_network_control
                                .lock()
                                .map(|control| {
                                    control.is_node_admitted(&hex::encode(sender), &peer.public_key)
                                })
                                .unwrap_or(false);
                            if !admitted {
                                continue;
                            }
                            let accepted = dispatcher_network_control_sync_acks
                                .lock()
                                .map(|mut tracker| tracker.accept_ack(sender, &acknowledgement))
                                .unwrap_or(false);
                            if !accepted {
                                eprintln!(
                                    "AWENET ignored unmatched or stale network snapshot acknowledgement from {} for sequence {}",
                                    hex::encode(sender),
                                    acknowledgement.sequence
                                );
                                continue;
                            }
                            eprintln!(
                                "AWENET received network snapshot acknowledgement from {} for sequence {} ({:?})",
                                hex::encode(sender),
                                acknowledgement.sequence,
                                acknowledgement.status
                            );
                        }
                        Err(error) => {
                            eprintln!("AWENET network-control sync message rejected: {error}");
                        }
                    }
                    continue;
                }
                if stream == RECEIPT_COSIGN_STREAM {
                    // Remote receipt co-signing (stream 207): a
                    // contributor's signed request is checked by
                    // this node's verifier identity (enrollment,
                    // receipt, replay — see core receipt_cosign)
                    // and answered with a co-signature or a signed
                    // rejection on the same stream; an outcome for
                    // our own request settles the pending waiter.
                    // The authenticated transport sender must be
                    // the signed requester.
                    if !runtime_policy.allows_message(payload.len()) {
                        continue;
                    }
                    match decode_cosign_transport(&payload) {
                        Ok(CoSignTransportMessage::Request(cosign_request)) => {
                            let sender_hex = hex::encode(sender);
                            match handle_cosign_request(
                                &cosign_request,
                                &dispatcher_node.identity,
                                &dispatcher_economy,
                                &dispatcher_verifier_net,
                                &dispatcher_cosign,
                                &dispatcher_cosign_path,
                                Some(&sender_hex),
                            ) {
                                Ok(outcome) => {
                                    eprintln!(
                                        "receipt co-sign request {} from {}: {}",
                                        cosign_request.request_id,
                                        sender_hex,
                                        if outcome.is_co_signed() {
                                            "co-signed"
                                        } else {
                                            "rejected"
                                        }
                                    );
                                    match encode_cosign_transport(&CoSignTransportMessage::Outcome(
                                        outcome,
                                    )) {
                                        Ok(bytes) => {
                                            if let Err(error) = dispatcher_node
                                                .send_to_peer(&sender, RECEIPT_COSIGN_STREAM, bytes)
                                                .await
                                            {
                                                eprintln!(
                                                    "receipt co-sign outcome delivery failed: {error}"
                                                );
                                            }
                                        }
                                        Err(error) => {
                                            eprintln!(
                                                "receipt co-sign outcome encoding failed: {error}"
                                            );
                                        }
                                    }
                                }
                                Err((_, message)) => {
                                    eprintln!(
                                        "receipt co-sign request from {sender_hex} not handled: {message}"
                                    );
                                }
                            }
                        }
                        Ok(CoSignTransportMessage::Outcome(outcome)) => {
                            let request_id = match &outcome {
                                CoSignOutcome::CoSigned(cosigned) => cosigned.request_id.clone(),
                                CoSignOutcome::Rejected(rejection) => rejection.request_id.clone(),
                            };
                            if let Ok(mut pending) = dispatcher_cosign_pending.lock() {
                                let now = now_unix();
                                pending.retain(|_, (_, inserted, _)| {
                                    now.saturating_sub(*inserted) <= 120
                                });
                                if pending.len() < 64 {
                                    pending.insert(request_id, (hex::encode(sender), now, outcome));
                                }
                            }
                        }
                        Err(error) => {
                            eprintln!("receipt co-sign message rejected: {error}");
                        }
                    }
                    continue;
                }
                if stream == TRANSFER_DELIVERY_STREAM {
                    // Testnet coin transfer delivery + sender-honesty
                    // attestation (stream 209): a delivered receipt
                    // is validated and credited automatically (same
                    // checks as manual import) and answered with a
                    // signed ack; an attestation request is checked
                    // by this node's verifier identity (enrollment,
                    // evidence, cumulative honesty, replay — see
                    // core transfer_delivery) and answered with an
                    // attestation or a signed rejection. Acks and
                    // outcomes for our own sends settle the pending
                    // waiter. The authenticated transport sender
                    // must be the named sender/requester.
                    if !runtime_policy.allows_message(payload.len()) {
                        continue;
                    }
                    match decode_transfer_net(&payload) {
                        Ok(TransferNetMessage::Deliver(delivery)) => {
                            let sender_hex = hex::encode(sender);
                            let ack = handle_transfer_delivery(
                                &delivery,
                                &dispatcher_node.identity,
                                &dispatcher_coin_transfers,
                                &dispatcher_coin_transfers_path,
                                &dispatcher_transfer_net,
                                &dispatcher_transfer_net_path,
                                &dispatcher_verifier_net,
                                &sender_hex,
                            );
                            eprintln!(
                                "transfer delivery {} from {}: {} (network_verified={})",
                                delivery.receipt.transfer_id,
                                sender_hex,
                                ack.status.as_str(),
                                ack.network_verified
                            );
                            match encode_transfer_net(&TransferNetMessage::DeliveryAck(ack)) {
                                Ok(bytes) => {
                                    if let Err(error) = dispatcher_node
                                        .send_to_peer(&sender, TRANSFER_DELIVERY_STREAM, bytes)
                                        .await
                                    {
                                        eprintln!("transfer delivery ack delivery failed: {error}");
                                    }
                                }
                                Err(error) => {
                                    eprintln!("transfer delivery ack encoding failed: {error}");
                                }
                            }
                        }
                        Ok(TransferNetMessage::DeliveryAck(ack)) => {
                            if let Ok(mut pending) = dispatcher_transfer_net_pending.lock() {
                                let now = now_unix();
                                pending.retain(|_, (_, inserted, _)| {
                                    now.saturating_sub(*inserted) <= 120
                                });
                                if pending.len() < 64 {
                                    pending.insert(
                                        format!("ack:{}", ack.transfer_id),
                                        (
                                            hex::encode(sender),
                                            now,
                                            TransferNetPending::Ack(Box::new(ack)),
                                        ),
                                    );
                                }
                            }
                        }
                        Ok(TransferNetMessage::AttestRequest(attest_request)) => {
                            let sender_hex = hex::encode(sender);
                            match handle_attest_request(
                                &attest_request,
                                &dispatcher_node.identity,
                                &dispatcher_economy,
                                &dispatcher_verifier_net,
                                &dispatcher_transfer_net,
                                &dispatcher_transfer_net_path,
                                Some(&sender_hex),
                            ) {
                                Ok(outcome) => {
                                    eprintln!(
                                        "transfer attestation request {} from {}: {}",
                                        attest_request.request_id,
                                        sender_hex,
                                        if outcome.is_attested() {
                                            "attested"
                                        } else {
                                            "rejected"
                                        }
                                    );
                                    match encode_transfer_net(&TransferNetMessage::AttestOutcome(
                                        outcome,
                                    )) {
                                        Ok(bytes) => {
                                            if let Err(error) = dispatcher_node
                                                .send_to_peer(
                                                    &sender,
                                                    TRANSFER_DELIVERY_STREAM,
                                                    bytes,
                                                )
                                                .await
                                            {
                                                eprintln!(
                                                    "transfer attestation outcome delivery failed: {error}"
                                                );
                                            }
                                        }
                                        Err(error) => {
                                            eprintln!(
                                                "transfer attestation outcome encoding failed: {error}"
                                            );
                                        }
                                    }
                                }
                                Err((_, message)) => {
                                    eprintln!(
                                        "transfer attestation request from {sender_hex} not handled: {message}"
                                    );
                                }
                            }
                        }
                        Ok(TransferNetMessage::AttestOutcome(outcome)) => {
                            let request_id = match &outcome {
                                TransferAttestOutcome::Attested(attestation) => {
                                    attestation.request_id.clone()
                                }
                                TransferAttestOutcome::Rejected(rejection) => {
                                    rejection.request_id.clone()
                                }
                            };
                            if let Ok(mut pending) = dispatcher_transfer_net_pending.lock() {
                                let now = now_unix();
                                pending.retain(|_, (_, inserted, _)| {
                                    now.saturating_sub(*inserted) <= 120
                                });
                                if pending.len() < 64 {
                                    pending.insert(
                                        format!("attest:{request_id}"),
                                        (
                                            hex::encode(sender),
                                            now,
                                            TransferNetPending::Outcome(Box::new(outcome)),
                                        ),
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            eprintln!("transfer delivery message rejected: {error}");
                        }
                    }
                    continue;
                }
                if stream == VERIFIER_TRANSPORT_STREAM {
                    match verifier_transport::decode(&payload) {
                        Ok(verifier_transport::VerifierTransportMessage::Announce(announce)) => {
                            if let Ok(mut side) = dispatcher_verifier_side.lock() {
                                let before = side.len();
                                if let Err(message) =
                                    side.observe_announce(&sender, &announce, now_unix())
                                {
                                    eprintln!("verifier window announce rejected: {message}");
                                } else if side.len() > before {
                                    eprintln!(
                                        "verifier window observed: node {} period_start {}",
                                        announce.node.to_hex().to_lowercase(),
                                        announce.period_start_unix
                                    );
                                }
                            }
                        }
                        Ok(verifier_transport::VerifierTransportMessage::Report(report)) => {
                            eprintln!(
                                "verifier report received: observed node {} period_start {}",
                                report.node.to_hex().to_lowercase(),
                                report.period_start_unix
                            );
                            if let Ok(mut net) = dispatcher_verifier_net.lock() {
                                match net.submit_report(report, now_unix()) {
                                    Ok(()) => {
                                        if verifier_net_store::save(
                                            &dispatcher_verifier_net_path,
                                            &net,
                                            &dispatcher_node.identity,
                                        )
                                        .is_err()
                                        {
                                            eprintln!("verifier network persistence failed");
                                        }
                                    }
                                    Err(error) => {
                                        eprintln!("verifier report rejected: {error}");
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            eprintln!("verifier transport message rejected: {error}");
                        }
                    }
                    continue;
                }
                if stream == MARKETPLACE_SYNC_STREAM {
                    match marketplace_sync::decode(&payload) {
                        Ok(marketplace_sync::MarketplaceSyncMessage::Listing(announce)) => {
                            let now = now_unix();
                            if let Ok(mut catalog) = dispatcher_marketplace_catalog.lock() {
                                match catalog.merge(&sender, &announce, now) {
                                    Ok(true) => eprintln!(
                                        "marketplace listing synced: seller {} product {} listed {}",
                                        announce.core.seller.to_hex().to_lowercase(),
                                        announce.core.product_id,
                                        announce.core.listed
                                    ),
                                    Ok(false) => {}
                                    Err(message) => {
                                        eprintln!("marketplace listing rejected: {message}");
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            let limit = payload.len().min(240);
                            let head = String::from_utf8_lossy(&payload[..limit]);
                            eprintln!(
                                "marketplace sync message rejected: {error}; payload head: {head}"
                            );
                        }
                    }
                    continue;
                }
                if is_consensus_stream(stream) {
                    // Consensus owns stream 208; legacy peers still send
                    // on 200, shared with STORAGE_STREAM. A frame is
                    // consumed as consensus only when its payload actually
                    // decodes as a consensus message; otherwise (legacy
                    // stream only) the storage handler below handles it.
                    // Replies go back on the stream the peer used.
                    if let Some(awep2p_core::data_plane::Stream200Frame::Consensus(message)) =
                        awep2p_core::data_plane::demux_stream_200(&payload)
                    {
                        let mut consensus_handled = false;
                        let mut outbound = Vec::new();
                        if let Ok(mut guard) = dispatcher_consensus.lock() {
                            if let Some(runtime) = guard.as_mut() {
                                consensus_handled = true;
                                if let Ok(out) =
                                    runtime.handle(sender, &dispatcher_node.identity, message)
                                {
                                    outbound = out;
                                }
                            }
                        }
                        if consensus_handled {
                            for (peer, message) in outbound {
                                if let Ok(bytes) = message.encode() {
                                    let _ = dispatcher_node
                                        .send_to_peer(&peer, consensus_reply_stream(stream), bytes)
                                        .await;
                                }
                            }
                            continue;
                        }
                    }
                }
                if stream == policy::ONECOIN_TRANSFER_STREAM {
                    if let Ok(tx) = serde_json::from_slice::<OnecoinTransaction>(&payload) {
                        if tx.recipient == *dispatcher_node.identity.public.awe_id.as_bytes() {
                            if let Ok(mut ledger) = dispatcher_onecoin_ledger.lock() {
                                let sender_id = AweId::from_public_key(&tx.sender);
                                ledger.ensure_member(&sender_id);
                                ledger.ensure_member(&dispatcher_node.identity.public.awe_id);
                                if ledger
                                    .receive_transfer(
                                        &tx,
                                        &tx.sender,
                                        &dispatcher_node.identity.public.awe_id,
                                    )
                                    .is_ok()
                                {
                                    if let Err(error) =
                                        atomic_write_json_pretty(&dispatcher_onecoin_path, &*ledger)
                                    {
                                        eprintln!("AWENET: failed to persist ONECOIN ledger after received transfer: {error}");
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                if stream == 100 {
                    // Same local message-size policy the sync streams
                    // enforce; stream 100 previously accepted frames up to
                    // the 8 MiB transport ceiling into JSON state.
                    if !runtime_policy.allows_message(payload.len()) {
                        continue;
                    }
                    if let Ok(message) = serde_json::from_slice::<serde_json::Value>(&payload) {
                        if message.get("kind").and_then(|v| v.as_str()) == Some("awe.call.v1") {
                            let id = message.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            let recipient = message
                                .get("recipient")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let call_id = message
                                .get("call_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let signal_type = message
                                .get("signal_type")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let data = message.get("data").and_then(|v| v.as_str()).unwrap_or("");
                            if !id.is_empty()
                                && recipient_is_local(
                                    recipient,
                                    dispatcher_node.identity.public.awe_id.as_bytes(),
                                )
                                && !call_id.is_empty()
                                && !signal_type.is_empty()
                                && !data.is_empty()
                            {
                                if let Ok(mut log) = dispatcher_messenger.lock() {
                                    if !log.iter().any(|existing| {
                                        existing.get("id").and_then(|v| v.as_str()) == Some(id)
                                    }) {
                                        let mut item = message.clone();
                                        if let Some(obj) = item.as_object_mut() {
                                            obj.insert(
                                                "sender".into(),
                                                serde_json::json!(format_uid(&sender)),
                                            );
                                        }
                                        push_json_bounded(
                                            &mut log,
                                            item,
                                            MAX_MESSENGER_LOG_ENTRIES,
                                        );
                                    }
                                }
                            }
                            continue;
                        }
                        if message.get("kind").and_then(|v| v.as_str()) == Some("awe.group.v1") {
                            if let Ok(mut state) = dispatcher_community.lock() {
                                let event =
                                    message.get("event").and_then(|v| v.as_str()).unwrap_or("");
                                let sender_uid = hex::encode(sender);
                                if event == "upsert" {
                                    if let Some(group) = message.get("group").cloned() {
                                        let owner = group
                                            .get("owner")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("");
                                        // Group creation is only ever sent to
                                        // members; an upsert for a group this
                                        // node does not belong to is spam and
                                        // must not create local state.
                                        let local_hex =
                                            dispatcher_node.identity.public.awe_id.to_hex();
                                        let local_member = group
                                            .get("members")
                                            .and_then(|v| v.as_array())
                                            .map(|a| {
                                                a.iter()
                                                    .any(|v| v.as_str() == Some(local_hex.as_str()))
                                            })
                                            .unwrap_or(false);
                                        let gid = group
                                            .get("id")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string();
                                        if owner == sender_uid
                                            && community_object_within_bounds(&group, "members")
                                        {
                                            if let Some(groups) = state
                                                .get_mut("groups")
                                                .and_then(|v| v.as_array_mut())
                                            {
                                                if local_member {
                                                    if let Some(existing) =
                                                        groups.iter_mut().find(|g| {
                                                            g.get("id").and_then(|v| v.as_str())
                                                                == Some(gid.as_str())
                                                        })
                                                    {
                                                        // Membership/title update:
                                                        // keep local message history.
                                                        let history = existing
                                                            .get("messages")
                                                            .cloned()
                                                            .unwrap_or_else(|| {
                                                                serde_json::json!([])
                                                            });
                                                        let mut updated = group;
                                                        updated["messages"] = history;
                                                        *existing = updated;
                                                    } else {
                                                        // Never adopt sender-supplied
                                                        // history: a (re-)joining
                                                        // member starts empty.
                                                        let mut fresh = group;
                                                        fresh["messages"] = serde_json::json!([]);
                                                        push_json_bounded(
                                                            groups,
                                                            fresh,
                                                            MAX_COMMUNITY_GROUPS,
                                                        );
                                                    }
                                                } else if groups.iter().any(|g| {
                                                    g.get("id").and_then(|v| v.as_str())
                                                        == Some(gid.as_str())
                                                }) {
                                                    // Owner removed us: drop the
                                                    // group and its sender chains.
                                                    groups.retain(|g| {
                                                        g.get("id").and_then(|v| v.as_str())
                                                            != Some(gid.as_str())
                                                    });
                                                    if let Ok(mut e2e) =
                                                        dispatcher_messenger_e2e.lock()
                                                    {
                                                        e2e.forget_group_receivers(&gid);
                                                        e2e.save(&dispatcher_messenger_e2e_path);
                                                    }
                                                }
                                                // Unknown group we do not belong
                                                // to: spam, create no state.
                                            }
                                        }
                                    }
                                } else if event == "message" {
                                    let gid = message
                                        .get("group_id")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    if let Some(g) = state
                                        .get_mut("groups")
                                        .and_then(|v| v.as_array_mut())
                                        .and_then(|a| {
                                            a.iter_mut().find(|g| {
                                                g.get("id").and_then(|v| v.as_str()) == Some(gid)
                                            })
                                        })
                                    {
                                        let member = g
                                            .get("members")
                                            .and_then(|v| v.as_array())
                                            .map(|a| {
                                                a.iter().any(|v| {
                                                    v.as_str() == Some(sender_uid.as_str())
                                                })
                                            })
                                            .unwrap_or(false);
                                        if member {
                                            if let Some(mut m) = message.get("message").cloned() {
                                                // Legacy plaintext group
                                                // traffic from old peers is
                                                // kept readable but never
                                                // presented as E2E.
                                                if m.get("e2e").is_none() {
                                                    m["e2e"] = serde_json::json!(false);
                                                }
                                                if let Some(a) = g
                                                    .get_mut("messages")
                                                    .and_then(|v| v.as_array_mut())
                                                {
                                                    push_community_message_bounded(a, m);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        if message.get("kind").and_then(|v| v.as_str()) == Some("awe.channel.v1") {
                            let event = message.get("event").and_then(|v| v.as_str()).unwrap_or("");
                            let sender_uid = hex::encode(sender);
                            let mut sync: Option<(String, Vec<u8>)> = None;
                            if let Ok(mut state) = dispatcher_community.lock() {
                                if event == "upsert" {
                                    if let Some(channel) = message.get("channel").cloned() {
                                        let owner = channel
                                            .get("owner")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("");
                                        if owner == sender_uid
                                            && community_object_within_bounds(
                                                &channel,
                                                "subscribers",
                                            )
                                        {
                                            let cid = channel
                                                .get("id")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            if let Some(chs) = state
                                                .get_mut("channels")
                                                .and_then(|v| v.as_array_mut())
                                            {
                                                if let Some(existing) = chs.iter_mut().find(|c| {
                                                    c.get("id").and_then(|v| v.as_str())
                                                        == Some(cid)
                                                }) {
                                                    *existing = channel;
                                                } else {
                                                    push_json_bounded(
                                                        chs,
                                                        channel,
                                                        MAX_COMMUNITY_CHANNELS,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                } else if event == "subscribe" {
                                    let cid = message
                                        .get("channel_id")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    // The authenticated transport identity is authoritative; never trust a
                                    // payload-supplied subscriber ID for channel membership.
                                    let subscriber = sender_uid.as_str();
                                    if message
                                        .get("subscriber")
                                        .and_then(|v| v.as_str())
                                        .is_some_and(|claimed| claimed != subscriber)
                                    {
                                        continue;
                                    }
                                    let local_uid = hex::encode(
                                        dispatcher_node.identity.public.awe_id.as_bytes(),
                                    );
                                    if let Some(ch) = state
                                        .get_mut("channels")
                                        .and_then(|v| v.as_array_mut())
                                        .and_then(|a| {
                                            a.iter_mut().find(|c| {
                                                c.get("id").and_then(|v| v.as_str()) == Some(cid)
                                            })
                                        })
                                    {
                                        if ch.get("owner").and_then(|v| v.as_str())
                                            == Some(local_uid.as_str())
                                        {
                                            if !ch
                                                .get("subscribers")
                                                .and_then(|v| v.as_array())
                                                .map(|a| {
                                                    a.iter().any(|v| v.as_str() == Some(subscriber))
                                                })
                                                .unwrap_or(false)
                                            {
                                                if let Some(a) = ch
                                                    .get_mut("subscribers")
                                                    .and_then(|v| v.as_array_mut())
                                                {
                                                    push_json_bounded(
                                                        a,
                                                        serde_json::Value::String(
                                                            subscriber.to_string(),
                                                        ),
                                                        MAX_COMMUNITY_MEMBERS,
                                                    );
                                                }
                                            }
                                            let env = serde_json::json!({"kind":"awe.channel.v1","event":"upsert","channel":ch.clone(),"sender":local_uid});
                                            if let Ok(bytes) = serde_json::to_vec(&env) {
                                                sync = Some((subscriber.to_string(), bytes));
                                            }
                                        }
                                    }
                                } else if event == "message" {
                                    let cid = message
                                        .get("channel_id")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    if let Some(ch) = state
                                        .get_mut("channels")
                                        .and_then(|v| v.as_array_mut())
                                        .and_then(|a| {
                                            a.iter_mut().find(|c| {
                                                c.get("id").and_then(|v| v.as_str()) == Some(cid)
                                            })
                                        })
                                    {
                                        let subscriber = ch
                                            .get("subscribers")
                                            .and_then(|v| v.as_array())
                                            .map(|a| {
                                                a.iter().any(|v| {
                                                    v.as_str() == Some(sender_uid.as_str())
                                                })
                                            })
                                            .unwrap_or(false)
                                            || ch.get("owner").and_then(|v| v.as_str())
                                                == Some(sender_uid.as_str());
                                        if subscriber {
                                            if let Some(m) = message.get("message").cloned() {
                                                if let Some(a) = ch
                                                    .get_mut("messages")
                                                    .and_then(|v| v.as_array_mut())
                                                {
                                                    push_community_message_bounded(a, m);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some((target_uid, bytes)) = sync {
                                let sync_node = dispatcher_node.clone();
                                tokio::spawn(async move {
                                    let peers = sync_node.active_peers().await;
                                    if let Some(target) =
                                        peers.into_iter().find(|p| hex::encode(*p) == target_uid)
                                    {
                                        let _ = sync_node.send_to_peer(&target, 100, bytes).await;
                                    }
                                });
                            }
                            continue;
                        }
                        if message.get("kind").and_then(|v| v.as_str())
                            == Some("awe.messenger.prekeys.v1")
                        {
                            // Peer prekey bundle: stored only when the
                            // identity signature verifies AND the bundle
                            // owner is the transport-authenticated sender
                            // (a relay cannot substitute its own bundle
                            // for someone else's identity).
                            if let Some(bundle) = message
                                .get("bundle")
                                .cloned()
                                .and_then(|b| serde_json::from_value::<PrekeyBundle>(b).ok())
                            {
                                if bundle.owner == sender {
                                    if let Ok(mut state) = dispatcher_messenger_e2e.lock() {
                                        if state.import_peer_bundle(bundle) {
                                            state.save(&dispatcher_messenger_e2e_path);
                                        }
                                    }
                                }
                            }
                        }
                        if message.get("kind").and_then(|v| v.as_str())
                            == Some("awe.messenger.prekeys.request.v1")
                        {
                            // Reply with our own signed bundle to the
                            // transport-authenticated requester.
                            let bundle = dispatcher_messenger_e2e
                                .lock()
                                .map(|state| {
                                    state.own_bundle(&dispatcher_node.identity, now_unix())
                                })
                                .ok();
                            if let Some(bundle) = bundle {
                                let envelope = serde_json::json!({
                                    "kind": "awe.messenger.prekeys.v1",
                                    "bundle": bundle
                                });
                                if let Ok(payload) = serde_json::to_vec(&envelope) {
                                    let reply_node = dispatcher_node.clone();
                                    tokio::spawn(async move {
                                        let _ =
                                            reply_node.send_to_peer(&sender, 100, payload).await;
                                    });
                                }
                            }
                        }
                        if message.get("kind").and_then(|v| v.as_str())
                            == Some("awe.messenger.e2e.prekey.v1")
                        {
                            // Forward-secret DM sealed to our prekey
                            // bundle. Opening consumes the one-time
                            // prekey secret; anything that does not open
                            // and verify is dropped, never logged.
                            let id = message.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            let sealed = match (
                                hex32(message.get("sender_id")),
                                hex32(message.get("sender_public_key")),
                                hex32(message.get("ephemeral_public")),
                                message
                                    .get("nonce")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok())
                                    .and_then(|b| <[u8; 12]>::try_from(b).ok()),
                                message
                                    .get("ciphertext")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok()),
                                message
                                    .get("signed_prekey_id")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok()),
                            ) {
                                (
                                    Some(sender_id),
                                    Some(sender_public_key),
                                    Some(ephemeral_public),
                                    Some(nonce),
                                    Some(ciphertext),
                                    Some(signed_prekey_id),
                                ) if !id.is_empty()
                                    && ciphertext.len() <= MAX_ENVELOPE_CIPHERTEXT_BYTES =>
                                {
                                    Some(PrekeySealedMessage {
                                        sender: sender_id,
                                        sender_public_key,
                                        recipient: *dispatcher_node
                                            .identity
                                            .public
                                            .awe_id
                                            .as_bytes(),
                                        ephemeral_public,
                                        signed_prekey_id,
                                        one_time_prekey_id: message
                                            .get("one_time_prekey_id")
                                            .and_then(|v| v.as_u64())
                                            .and_then(|v| u32::try_from(v).ok()),
                                        nonce,
                                        ciphertext,
                                    })
                                }
                                _ => None,
                            };
                            if let Some(sealed) = sealed {
                                let forward_secrecy = sealed.one_time_prekey_id.is_some();
                                let opened =
                                    dispatcher_messenger_e2e.lock().ok().and_then(|mut state| {
                                        let result = open_message_prekey(
                                            &dispatcher_node.identity,
                                            &mut state.prekeys,
                                            &sealed,
                                        );
                                        // A consumed one-time prekey
                                        // shrinks the pool; top it back
                                        // up when low so forward secrecy
                                        // does not silently degrade.
                                        state.replenish_if_low();
                                        // Persist even on failure: a consumed
                                        // one-time secret must stay consumed.
                                        state.save(&dispatcher_messenger_e2e_path);
                                        result.ok()
                                    });
                                if let Some(opened) = opened {
                                    if let Ok(text_value) = String::from_utf8(opened.payload) {
                                        let item = serde_json::json!({
                                            "id": id,
                                            "sender": format_uid(&opened.sender),
                                            "recipient": format_uid(&opened.recipient),
                                            "text": text_value,
                                            "state": "delivered",
                                            "e2e": true,
                                            "forward_secrecy": forward_secrecy,
                                            "scheme": "awe.messenger.e2e.prekey.v1",
                                            "timestamp": opened.timestamp
                                        });
                                        if let Ok(mut log) = dispatcher_messenger.lock() {
                                            if !log.iter().any(|existing| {
                                                existing.get("id").and_then(|v| v.as_str())
                                                    == Some(id)
                                            }) {
                                                push_json_bounded(
                                                    &mut log,
                                                    item,
                                                    MAX_MESSENGER_LOG_ENTRIES,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if message.get("kind").and_then(|v| v.as_str())
                            == Some("awe.group.senderkey.v1")
                        {
                            // Sender-key distribution, sealed to this
                            // node's identity. Accepted only for a known
                            // group we belong to, from a member who is
                            // the transport sender, with a valid identity
                            // signature over the chain key. A newer epoch
                            // replaces; same-epoch state never rolls back.
                            let gid = message
                                .get("group_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let sealed = match (
                                hex32(message.get("ephemeral_public")),
                                message
                                    .get("nonce")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok())
                                    .and_then(|b| <[u8; 12]>::try_from(b).ok()),
                                message
                                    .get("ciphertext")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok()),
                            ) {
                                (Some(ephemeral_public), Some(nonce), Some(ciphertext))
                                    if ciphertext.len() <= MAX_ENVELOPE_CIPHERTEXT_BYTES =>
                                {
                                    Some(SealedMessage {
                                        sender,
                                        recipient: *dispatcher_node
                                            .identity
                                            .public
                                            .awe_id
                                            .as_bytes(),
                                        ephemeral_public,
                                        nonce,
                                        ciphertext,
                                    })
                                }
                                _ => None,
                            };
                            let group_ok = dispatcher_community
                                .lock()
                                .ok()
                                .and_then(|state| {
                                    state
                                        .get("groups")
                                        .and_then(|v| v.as_array())
                                        .and_then(|a| {
                                            a.iter()
                                                .find(|g| {
                                                    g.get("id").and_then(|v| v.as_str())
                                                        == Some(gid.as_str())
                                                })
                                                .cloned()
                                        })
                                })
                                .map(|group| {
                                    let members = group
                                        .get("members")
                                        .and_then(|v| v.as_array())
                                        .cloned()
                                        .unwrap_or_default();
                                    let local_hex = dispatcher_node.identity.public.awe_id.to_hex();
                                    members
                                        .iter()
                                        .any(|v| v.as_str() == Some(local_hex.as_str()))
                                        && members.iter().any(|v| {
                                            v.as_str() == Some(hex::encode(sender).as_str())
                                        })
                                })
                                .unwrap_or(false);
                            if group_ok {
                                if let Some(sealed) = sealed {
                                    if let Ok(opened) =
                                        open_message(&dispatcher_node.identity, &sealed)
                                    {
                                        if opened.sender == sender {
                                            if let Ok(dist) = serde_json::from_slice::<
                                                GroupSenderKeyDistribution,
                                            >(
                                                &opened.payload
                                            ) {
                                                if dist.sender == sender
                                                    && dist.group_id == group_key_id(&gid)
                                                {
                                                    if let Ok(receiver) =
                                                        GroupReceiverState::from_distribution(&dist)
                                                    {
                                                        if let Ok(mut state) =
                                                            dispatcher_messenger_e2e.lock()
                                                        {
                                                            let key = receiver_key(
                                                                &gid,
                                                                &hex::encode(sender),
                                                            );
                                                            let replace = state
                                                                .group_receivers
                                                                .get(&key)
                                                                .map(|existing| {
                                                                    receiver.epoch
                                                                        > existing.epoch
                                                                })
                                                                .unwrap_or(
                                                                    state.group_receivers.len()
                                                                        < messenger_e2e::MAX_GROUP_STATES,
                                                                );
                                                            if replace {
                                                                state
                                                                    .group_receivers
                                                                    .insert(key, receiver);
                                                                state.save(
                                                                    &dispatcher_messenger_e2e_path,
                                                                );
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if message.get("kind").and_then(|v| v.as_str()) == Some("awe.group.e2e.v1")
                        {
                            // Group ciphertext: decrypted only with a
                            // previously distributed sender chain, after
                            // signature verification in core. Without
                            // the chain key the message is dropped —
                            // there is no plaintext to fall back to.
                            let gid = message
                                .get("group_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let message_id = message
                                .get("message_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let sender_hex = hex::encode(sender);
                            let claimed_sender =
                                message.get("sender").and_then(|v| v.as_str()).unwrap_or("");
                            let sealed = match (
                                message.get("epoch").and_then(|v| v.as_u64()),
                                message.get("iteration").and_then(|v| v.as_u64()),
                                message
                                    .get("nonce")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok())
                                    .and_then(|b| <[u8; 12]>::try_from(b).ok()),
                                message
                                    .get("ciphertext")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok()),
                                message
                                    .get("signature")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok()),
                            ) {
                                (
                                    Some(epoch),
                                    Some(iteration),
                                    Some(nonce),
                                    Some(ciphertext),
                                    Some(signature),
                                ) if !message_id.is_empty()
                                    && claimed_sender == sender_hex
                                    && ciphertext.len() <= MAX_ENVELOPE_CIPHERTEXT_BYTES =>
                                {
                                    Some(GroupSealedMessage {
                                        group_id: group_key_id(&gid),
                                        sender,
                                        epoch,
                                        iteration,
                                        nonce,
                                        ciphertext,
                                        signature,
                                    })
                                }
                                _ => None,
                            };
                            if let Some(sealed) = sealed {
                                let opened =
                                    dispatcher_messenger_e2e.lock().ok().and_then(|mut state| {
                                        let key = receiver_key(&gid, &sender_hex);
                                        let result = state
                                            .group_receivers
                                            .get_mut(&key)
                                            .and_then(|receiver| receiver.decrypt(&sealed).ok());
                                        if result.is_some() {
                                            state.save(&dispatcher_messenger_e2e_path);
                                        }
                                        result
                                    });
                                if let Some(opened) = opened {
                                    if let Ok(text_value) = String::from_utf8(opened.payload) {
                                        let item = serde_json::json!({
                                            "id": message_id,
                                            "sender": sender_hex,
                                            "text": text_value,
                                            "timestamp": opened.timestamp,
                                            "e2e": true,
                                            "scheme": "awe.group.e2e.v1"
                                        });
                                        if let Ok(mut state) = dispatcher_community.lock() {
                                            if let Some(g) = state
                                                .get_mut("groups")
                                                .and_then(|v| v.as_array_mut())
                                                .and_then(|a| {
                                                    a.iter_mut().find(|g| {
                                                        g.get("id").and_then(|v| v.as_str())
                                                            == Some(gid.as_str())
                                                    })
                                                })
                                            {
                                                let member = g
                                                    .get("members")
                                                    .and_then(|v| v.as_array())
                                                    .map(|a| {
                                                        a.iter().any(|v| {
                                                            v.as_str() == Some(sender_hex.as_str())
                                                        })
                                                    })
                                                    .unwrap_or(false);
                                                if member {
                                                    if let Some(a) = g
                                                        .get_mut("messages")
                                                        .and_then(|v| v.as_array_mut())
                                                    {
                                                        push_community_message_bounded(a, item);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if message.get("kind").and_then(|v| v.as_str())
                            == Some("awe.messenger.e2e.v1")
                        {
                            // End-to-end sealed direct message: only this
                            // node's identity secret can open it, and the
                            // inner Ed25519 signature (not the transport
                            // peer, which may be a relay) authenticates
                            // the sender. Anything that does not open and
                            // verify is dropped, never logged as delivered.
                            let id = message.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            let hex32 = |key: &str| {
                                message
                                    .get(key)
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok())
                                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                            };
                            let sealed = match (
                                hex32("ephemeral_public"),
                                message
                                    .get("nonce")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok())
                                    .and_then(|b| <[u8; 12]>::try_from(b).ok()),
                                message
                                    .get("ciphertext")
                                    .and_then(|v| v.as_str())
                                    .and_then(|v| hex::decode(v).ok()),
                            ) {
                                (Some(ephemeral_public), Some(nonce), Some(ciphertext))
                                    if !id.is_empty()
                                        && ciphertext.len() <= MAX_ENVELOPE_CIPHERTEXT_BYTES =>
                                {
                                    // Sender id is authenticated inside the
                                    // seal; recover it from the claimed UID
                                    // only as the AAD/key-derivation input,
                                    // open_message verifies it against the
                                    // signing key before we trust it.
                                    let claimed_sender = hex32("sender_id");
                                    claimed_sender.map(|sender_id| SealedMessage {
                                        sender: sender_id,
                                        recipient: *dispatcher_node
                                            .identity
                                            .public
                                            .awe_id
                                            .as_bytes(),
                                        ephemeral_public,
                                        nonce,
                                        ciphertext,
                                    })
                                }
                                _ => None,
                            };
                            if let Some(sealed) = sealed {
                                if let Ok(opened) = open_message(&dispatcher_node.identity, &sealed)
                                {
                                    if let Ok(text_value) = String::from_utf8(opened.payload) {
                                        let item = serde_json::json!({
                                            "id": id,
                                            "sender": format_uid(&opened.sender),
                                            "recipient": format_uid(&opened.recipient),
                                            "text": text_value,
                                            "state": "delivered",
                                            "e2e": true,
                                            "timestamp": opened.timestamp
                                        });
                                        if let Ok(mut log) = dispatcher_messenger.lock() {
                                            if !log.iter().any(|existing| {
                                                existing.get("id").and_then(|v| v.as_str())
                                                    == Some(id)
                                            }) {
                                                push_json_bounded(
                                                    &mut log,
                                                    item,
                                                    MAX_MESSENGER_LOG_ENTRIES,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if message.get("kind").and_then(|v| v.as_str()) == Some("awe.messenger.v1")
                        {
                            let id = message.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            let text_value =
                                message.get("text").and_then(|v| v.as_str()).unwrap_or("");
                            let recipient = message
                                .get("recipient")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if !id.is_empty()
                                && !text_value.is_empty()
                                && recipient_is_local(
                                    recipient,
                                    dispatcher_node.identity.public.awe_id.as_bytes(),
                                )
                            {
                                if let (Some(cid), Some(channel_message)) = (
                                    message.get("channel_id").and_then(|v| v.as_str()),
                                    message.get("channel_message").cloned(),
                                ) {
                                    if let Ok(mut state) = dispatcher_community.lock() {
                                        if let Some(ch) = state
                                            .get_mut("channels")
                                            .and_then(|v| v.as_array_mut())
                                            .and_then(|a| {
                                                a.iter_mut().find(|c| {
                                                    c.get("id").and_then(|v| v.as_str())
                                                        == Some(cid)
                                                })
                                            })
                                        {
                                            let sender_uid = format_uid(&sender);
                                            let authorized = ch
                                                .get("owner")
                                                .and_then(|v| v.as_str())
                                                == Some(sender_uid.as_str())
                                                || ch
                                                    .get("subscribers")
                                                    .and_then(|v| v.as_array())
                                                    .map(|a| {
                                                        a.iter().any(|v| {
                                                            v.as_str() == Some(sender_uid.as_str())
                                                        })
                                                    })
                                                    .unwrap_or(false);
                                            if authorized {
                                                if let Some(a) = ch
                                                    .get_mut("messages")
                                                    .and_then(|v| v.as_array_mut())
                                                {
                                                    push_community_message_bounded(
                                                        a,
                                                        channel_message,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                if message.get("silent").and_then(|v| v.as_bool()) != Some(true) {
                                    let item = serde_json::json!({
                                        "id": id,
                                        "sender": format_uid(&sender),
                                        "recipient": recipient,
                                        "text": text_value,
                                        "state": "delivered",
                                        "e2e": false,
                                        "timestamp": message.get("timestamp").and_then(|v| v.as_u64()).unwrap_or_else(now_unix)
                                    });
                                    if let Ok(mut log) = dispatcher_messenger.lock() {
                                        if !log.iter().any(|existing| {
                                            existing.get("id").and_then(|v| v.as_str()) == Some(id)
                                        }) {
                                            push_json_bounded(
                                                &mut log,
                                                item,
                                                MAX_MESSENGER_LOG_ENTRIES,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                if stream != STORAGE_STREAM {
                    continue;
                }
                if let Ok(manifest_ack) = serde_json::from_slice::<StorageManifestAck>(&payload) {
                    // Manifest replication ACK: only recorded when it
                    // verifies, comes from the transport-authenticated
                    // sender it claims, and matches a replication this
                    // node is actually waiting on (see record_manifest_ack).
                    if let Ok(mut pending) = dispatcher_manifest_acks.lock() {
                        record_manifest_ack(&mut pending, manifest_ack, &sender, now_unix());
                    }
                    continue;
                }
                if let Ok(manifest_transfer) =
                    serde_json::from_slice::<StorageManifestTransfer>(&payload)
                {
                    // Manifest replication: only from the transport-
                    // authenticated sender, fully validated and sanitized
                    // before persisting, never overwriting a local copy.
                    // The outcome is ACKed back over the same stream,
                    // bound to the exact manifest bytes received, so the
                    // sender can distinguish confirmed storage from a
                    // transport-only send. When local policy disallows
                    // the stream nothing is imported and no ACK is sent,
                    // so the sender honestly reports unconfirmed.
                    if runtime_policy.allows_stream(STORAGE_STREAM) {
                        let ack = if manifest_transfer.sender != sender {
                            StorageManifestAck::for_transfer(
                                *dispatcher_node.identity.public.awe_id.as_bytes(),
                                &manifest_transfer,
                                ManifestAckStatus::Rejected,
                                "envelope sender does not match transport sender".into(),
                            )
                        } else {
                            let dir = PathBuf::from(data_dir_for_api())
                                .join("storage")
                                .join("manifests");
                            let outcome = import_replicated_manifest(&dir, &manifest_transfer);
                            manifest_ack_for_import(
                                *dispatcher_node.identity.public.awe_id.as_bytes(),
                                &manifest_transfer,
                                outcome,
                            )
                        };
                        if let Ok(bytes) = serde_json::to_vec(&ack) {
                            let _ = dispatcher_node
                                .send_to_peer(&sender, STORAGE_STREAM, bytes)
                                .await;
                        }
                    }
                    continue;
                }
                if let Ok(ack) = serde_json::from_slice::<StorageShardAck>(&payload) {
                    if ack.verify().is_ok() {
                        // The transport-authenticated sender is carried with the ACK
                        // so the consumer's one-use tracker validation can bind the
                        // response to the expected placement peer. A rejected ACK
                        // never becomes placement evidence.
                        let sender_peer = hex::encode(sender);
                        // Only an ACK that could still validate against a
                        // waiting tracker request may occupy correlation
                        // capacity; unknown/wrong-peer/terminal IDs are
                        // dropped here instead of leaking bounded slots
                        // no consumer will ever reclaim.
                        if ack_is_expected(&dispatcher_tracker, &ack.request_id, &sender_peer) {
                            if let Ok(mut pending) = dispatcher_acks.lock() {
                                // Bounded, first-response-wins: duplicate ACK
                                // IDs cannot grow or overwrite the map. The
                                // consumer still one-use-validates via the
                                // tracker; unconsumed entries expire via
                                // prune_expired_pending.
                                insert_pending_bounded(
                                    &mut pending,
                                    ack.request_id,
                                    (now_unix(), (sender_peer, ack)),
                                    MAX_PENDING_ACKS,
                                );
                            }
                        }
                    }
                    continue;
                }

                if let Ok(request) = serde_json::from_slice::<StorageShardRequest>(&payload) {
                    if request.requester != sender || request.verify().is_err() {
                        continue;
                    }
                    let Ok(data) = dispatcher_storage.get(&request.expected_hash) else {
                        continue;
                    };
                    if data.len() > request.max_bytes as usize
                        || !runtime_policy.allows_shard(data.len())
                    {
                        continue;
                    }
                    let served_payload_bytes = data.len() as u64;
                    let transfer = StorageShardTransfer::new(
                        request.request_id,
                        *dispatcher_node.identity.public.awe_id.as_bytes(),
                        request.file_id,
                        request.shard_index,
                        request.total_shards,
                        request.original_size,
                        data,
                    );
                    if transfer.payload_hash != request.expected_hash {
                        continue;
                    }
                    if let Ok(bytes) = serde_json::to_vec(&transfer) {
                        // Count only payload bytes actually sent to a
                        // peer; a failed send served nothing.
                        if dispatcher_node
                            .send_to_peer(&sender, STORAGE_STREAM, bytes)
                            .await
                            .is_ok()
                        {
                            dispatcher_bytes_served
                                .fetch_add(served_payload_bytes, Ordering::Relaxed);
                        }
                    }
                    continue;
                }

                let Ok(transfer) = serde_json::from_slice::<StorageShardTransfer>(&payload) else {
                    continue;
                };
                // Inbound uploads obey the same local shard-size policy as
                // shard requests we serve; without this a peer could fill
                // the store with shards larger than the owner configured
                // (verify() only enforces the protocol-wide 4 MiB ceiling).
                if transfer.sender != sender
                    || transfer.verify().is_err()
                    || !runtime_policy.allows_shard(transfer.payload.len())
                {
                    continue;
                }
                // Response correlation: if this transfer answers one of our
                // outstanding Download requests (download or repair-source
                // fetch), the tracker binds it to the expected peer, content
                // and deadline and consumes the request one-use, and the
                // shard is queued for the waiting consumer via
                // PendingShards. Anything not delivered (unknown ID =
                // ordinary inbound upload, wrong peer/content, expired,
                // replay, or no correlation capacity) is handed back and
                // falls through to the existing inbound-upload path
                // unchanged, so its bytes are persisted and ACKed rather
                // than dropped; a capacity refusal also leaves the
                // tracker request Waiting for a retransmit.
                let Some(transfer) = correlate_shard_transfer(
                    &dispatcher_shards,
                    &dispatcher_tracker,
                    transfer,
                    &hex::encode(sender),
                    now_unix(),
                ) else {
                    continue;
                };
                let Ok(object_id) = dispatcher_storage.put(&transfer.payload) else {
                    continue;
                };
                // The shard was durably persisted locally; the ACK asserts it.
                let ack = StorageShardAck::new_durable(
                    transfer.request_id,
                    transfer.file_id,
                    transfer.shard_index,
                    object_id,
                );
                if let Ok(bytes) = serde_json::to_vec(&ack) {
                    let _ = dispatcher_node
                        .send_to_peer(&sender, STORAGE_STREAM, bytes)
                        .await;
                }
            }
            // Reclaim satisfied/expired tracker entries so the bounded pending
            // storage tracker cannot grow without limit across cycles, and
            // expire correlated responses nobody consumed (late responses,
            // push ACKs) so they cannot leak bounded map capacity forever.
            if let Ok(mut tracker) = dispatcher_tracker.lock() {
                tracker.sweep(now_unix());
            }
            if let Ok(mut pending) = dispatcher_acks.lock() {
                prune_expired_pending(&mut pending, now_unix(), PENDING_RESPONSE_TTL_SECS);
            }
            if let Ok(mut pending) = dispatcher_shards.lock() {
                prune_expired_pending(&mut pending, now_unix(), PENDING_RESPONSE_TTL_SECS);
            }
            if let Ok(mut pending) = dispatcher_manifest_acks.lock() {
                let now = now_unix();
                pending.retain(|_, (inserted_at, _)| {
                    now.saturating_sub(*inserted_at) <= PENDING_RESPONSE_TTL_SECS
                });
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });

    let listener = tokio::net::TcpListener::bind(ui_addr)
        .await
        .with_context(|| format!("cannot bind AWEp2P UI to {ui_addr}"))?;
    println!("AWEp2P is running.");
    println!("Node: {node_id}");
    println!("Node transport: {listen}");
    println!("Native UI: AWENET desktop window");

    let native_ui_addr = ui_addr;
    tokio::spawn(async move {
        // Bound concurrent UI/API connections: each accepted socket spawns
        // a task that may buffer up to HTTP_BODY_LIMIT, so unbounded accepts
        // are an unbounded memory/task commitment even with read timeouts.
        let connection_permits =
            Arc::new(tokio::sync::Semaphore::new(HTTP_MAX_CONCURRENT_CONNECTIONS));
        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(value) => value,
                Err(error) => {
                    eprintln!("UI listener error: {error}");
                    continue;
                }
            };
            if !local_peer_allowed(peer_addr) {
                let mut stream = stream;
                // Bounded write: the accept loop must not stall on a peer
                // that never reads its rejection.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.write_all(&http_response(
                        "403 Forbidden",
                        "application/json; charset=utf-8",
                        r#"{"status":"error","error":"local_peer_not_allowed"}"#,
                    )),
                )
                .await;
                let _ = stream.shutdown().await;
                continue;
            }
            let Ok(permit) = connection_permits.clone().try_acquire_owned() else {
                let mut stream = stream;
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.write_all(&http_response(
                        "503 Service Unavailable",
                        "application/json; charset=utf-8",
                        r#"{"status":"error","error":"too_many_concurrent_connections"}"#,
                    )),
                )
                .await;
                let _ = stream.shutdown().await;
                continue;
            };
            let api_node = node.clone();
            let api_messenger = messenger.clone();
            let api_federation = federation_state.clone();
            let api_storage = storage.clone();
            let api_pending_acks = pending_acks.clone();
            let api_pending_shards = pending_shards.clone();
            let api_pending_manifest_acks = pending_manifest_acks.clone();
            let api_storage_tracker = storage_tracker.clone();
            let api_federation_path = federation_path.clone();
            let api_policy = policy_state.clone();
            let api_community = community.clone();
            let api_onecoin_ledger = onecoin_ledger.clone();
            let api_onecoin_path = onecoin_path.clone();
            let api_onecoin_offers_path = onecoin_offers_path.clone();
            let api_contribution = contribution.clone();
            let api_contribution_path = contribution_path.clone();
            let api_contribution_accounting = contribution_accounting.clone();
            let api_contribution_accounting_path = contribution_accounting_path.clone();
            let api_contribution_meter = contribution_meter.clone();
            let api_contribution_receipts = contribution_receipts.clone();
            let api_contribution_receipts_path = contribution_receipts_path.clone();
            let api_contribution_cosign = contribution_cosign.clone();
            let api_contribution_cosign_path = contribution_cosign_path.clone();
            let api_cosign_pending = cosign_pending.clone();
            let api_coin_transfers = coin_transfers.clone();
            let api_coin_transfers_path = coin_transfers_path.clone();
            let api_transfer_net = transfer_net.clone();
            let api_transfer_net_path = transfer_net_path.clone();
            let api_transfer_net_pending = transfer_net_pending.clone();
            let api_bytes_served = bytes_served.clone();
            let api_resource_limits = resource_limits.clone();
            let api_resource_limits_path = resource_limits_path.clone();
            let api_founder_guard = founder_guard.clone();
            let api_user_registry = user_registry_state.clone();
            let api_user_registry_ready = user_registry_ready_state.clone();
            let api_user_registry_path = user_registry_path.clone();
            let api_user_login = user_login_state.clone();
            let api_network_control = network_control_state.clone();
            let api_network_control_ready = network_control_ready_state.clone();
            let api_network_control_path = network_control_path.clone();
            let api_economy = economy_state.clone();
            let api_economy_path = economy_path.clone();
            let api_verifier_net = verifier_net_state.clone();
            let api_verifier_net_path = verifier_net_path.clone();
            let api_marketplace_catalog = remote_catalog_state.clone();
            let api_host = host.clone();
            let api_peer_identities = peer_identities.clone();
            let api_peer_gossip_tracker = peer_gossip_tracker.clone();
            let api_account_root = account_root.clone();
            let api_nat_state = nat_state.clone();
            let api_messenger_e2e = messenger_e2e.clone();
            let api_messenger_e2e_path = messenger_e2e_path.clone();
            let api_ui_address = ui_addr.to_string();
            tokio::spawn(async move {
                // Held for the life of the connection task; dropping it
                // returns the slot to the accept loop.
                let _connection_permit = permit;
                if let Err(e) = serve_ui(
                    stream,
                    UiState {
                        node: api_node,
                        messenger: api_messenger,
                        federation_state: api_federation,
                        federation_path: api_federation_path,
                        storage: api_storage,
                        pending_acks: api_pending_acks,
                        pending_shards: api_pending_shards,
                        pending_manifest_acks: api_pending_manifest_acks,
                        storage_tracker: api_storage_tracker,
                        policy_state: api_policy,
                        community: api_community,
                        onecoin_ledger: api_onecoin_ledger,
                        onecoin_path: api_onecoin_path,
                        onecoin_offers_path: api_onecoin_offers_path,
                        contribution: api_contribution,
                        contribution_path: api_contribution_path,
                        contribution_accounting: api_contribution_accounting,
                        contribution_accounting_path: api_contribution_accounting_path,
                        contribution_meter: api_contribution_meter,
                        contribution_receipts: api_contribution_receipts,
                        contribution_receipts_path: api_contribution_receipts_path,
                        contribution_cosign: api_contribution_cosign,
                        contribution_cosign_path: api_contribution_cosign_path,
                        cosign_pending: api_cosign_pending,
                        coin_transfers: api_coin_transfers,
                        coin_transfers_path: api_coin_transfers_path,
                        transfer_net: api_transfer_net,
                        transfer_net_path: api_transfer_net_path,
                        transfer_net_pending: api_transfer_net_pending,
                        bytes_served: api_bytes_served,
                        resource_limits: api_resource_limits,
                        resource_limits_path: api_resource_limits_path,
                        founder_guard: api_founder_guard,
                        user_registry: api_user_registry,
                        user_registry_ready: api_user_registry_ready,
                        user_registry_path: api_user_registry_path,
                        user_login: api_user_login,
                        network_control: api_network_control,
                        network_control_ready: api_network_control_ready,
                        network_control_path: api_network_control_path,
                        economy: api_economy,
                        economy_path: api_economy_path,
                        verifier_net: api_verifier_net,
                        verifier_net_path: api_verifier_net_path,
                        marketplace_catalog: api_marketplace_catalog,
                        host: api_host,
                        peer_identities: api_peer_identities,
                        peer_gossip_tracker: api_peer_gossip_tracker,
                        account_root: api_account_root,
                        nat_state: api_nat_state,
                        messenger_e2e: api_messenger_e2e,
                        messenger_e2e_path: api_messenger_e2e_path,
                        ui_address: api_ui_address,
                    },
                )
                .await
                {
                    eprintln!("UI request error: {e}");
                }
            });
        }
    });

    if env::var_os("AWE_NO_NATIVE_UI").is_some() {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    }

    native_ui::run(native_ui_addr).map_err(anyhow::Error::msg)?;
    Ok(())
}

async fn run_node(
    path: PathBuf,
    password: String,
    username: String,
    listen: SocketAddr,
    bootstrap: Vec<SocketAddr>,
) -> Result<()> {
    let identity = load_identity(&path, &password, &username)?;
    let node = Node::new(identity, listen);
    if peer_admission_enforcement_enabled() {
        let data_dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let control_path = data_dir.join("network-control.json");
        let checkpoint_path = data_dir.join("network-control.checkpoint.json");
        let (control, trusted_founder_public_key, network_control_is_ready) =
            load_node_network_control_for_app(
                &control_path,
                &checkpoint_path,
                node.identity.as_ref(),
            )?;
        let control_state: NetworkControlState = Arc::new(Mutex::new(control));
        let ready_state: NetworkControlReadyState =
            Arc::new(AtomicBool::new(network_control_is_ready));
        install_network_peer_admission(&node, Arc::clone(&control_state))?;

        let policy_path = data_dir.join("policy.json");
        let initial_policy = policy::load_or_create(&policy_path).map_err(anyhow::Error::msg)?;
        let policy_state: PolicyState = Arc::new(Mutex::new(initial_policy));
        let policy_refresh = policy_state.clone();
        let policy_refresh_path = policy_path.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                let current = current_policy(&policy_refresh);
                if let Ok(next) = policy::load_if_changed(&policy_refresh_path, &current) {
                    if let Ok(mut active) = policy_refresh.lock() {
                        *active = next;
                    }
                }
            }
        });

        let acknowledgements: NetworkControlSyncAcks = Arc::new(Mutex::new(
            network_control_sync::SnapshotAckTracker::default(),
        ));
        spawn_headless_network_control_dispatcher(HeadlessNetworkControlSync {
            node: node.clone(),
            snapshot_path: control_path.clone(),
            checkpoint_path: checkpoint_path.clone(),
            trusted_founder_public_key,
            control: control_state.clone(),
            ready: ready_state,
            policy: policy_state.clone(),
            acknowledgements: acknowledgements.clone(),
        });

        if trusted_founder_public_key == node.identity.public.public_key {
            spawn_network_control_sync_loop(
                node.clone(),
                control_path,
                control_state,
                policy_state.clone(),
                acknowledgements,
            );
        } else {
            spawn_network_control_refresh_loop(
                control_path,
                checkpoint_path,
                trusted_founder_public_key,
                node.identity.clone(),
                control_state,
            );
        }

        if !current_policy(&policy_state).allows_stream(NETWORK_CONTROL_SYNC_STREAM) {
            eprintln!(
                "AWENET headless Network Control synchronization is disabled by local policy; explicitly allow stream {NETWORK_CONTROL_SYNC_STREAM} to enable bootstrap and replication"
            );
        }
    }
    if !bootstrap.is_empty() {
        node.bootstrap(&bootstrap)
            .await
            .context("bootstrap failed")?;
        // Discovery is a continuous control-plane function, not a startup step.
        // Keep multiple seeds and learned peers alive so partitions can heal.
        node.spawn_discovery_loop(bootstrap.clone());
    }
    node.listen().await.map_err(anyhow::Error::msg)
}

fn print_id(path: PathBuf, password: String, username: String) -> Result<()> {
    println!(
        "{}",
        load_identity(&path, &password, &username)?
            .public
            .awe_id
            .to_hex()
    );
    Ok(())
}
fn print_status(path: PathBuf) -> Result<()> {
    println!(
        "{}",
        if path.exists() {
            format!("Vault exists at {}", path.display())
        } else {
            format!("Vault not found at {}", path.display())
        }
    );

    // The default desktop product uses node.awesecret, not the optional
    // password-protected identity.vault used by the explicit run command.
    // Report both so a healthy desktop identity is not mistaken for a
    // missing product identity.
    let data_dir = PathBuf::from(data_dir_for_api());
    let product_secret = data_dir.join("node.awesecret");
    if product_secret.exists() {
        let identity = AweSecret::from_bytes(&fs::read(&product_secret)?)
            .map_err(anyhow::Error::msg)?
            .authenticate()
            .map_err(anyhow::Error::msg)?;
        println!(
            "Product node secret: present at {}",
            product_secret.display()
        );
        println!("Product AWE ID: {}", identity.public.awe_id.to_hex());
    } else {
        println!(
            "Product node secret: not found at {}",
            product_secret.display()
        );
    }
    Ok(())
}

fn print_diagnostics() -> Result<()> {
    let address: SocketAddr = DEFAULT_UI_ADDR.parse().expect("valid default UI address");
    match std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(500)) {
        Ok(_) => println!("Status: Local AWENET UI/API listener reachable at {address}"),
        Err(error) => {
            println!("Status: Local AWENET UI/API listener unavailable at {address}: {error}")
        }
    }
    println!("Metrics: not collected by this CLI command; live metrics are available from the running node API.");
    Ok(())
}
fn run_mesh(port: u16) -> Result<()> {
    let addr: SocketAddr = format!("0.0.0.0:{port}").parse()?;
    let beacon = LanPeerBeacon::new([1u8; 32], addr, false);
    let bytes = beacon.encode().map_err(anyhow::Error::msg)?;
    println!("Broadcast beacon bytes: {}", bytes.len());
    println!(
        "Decoded: {:?}",
        LanPeerBeacon::decode(&bytes)
            .map_err(anyhow::Error::msg)?
            .node_id
    );
    Ok(())
}
fn print_health() -> Result<()> {
    println!(
        "Initial reputation score: {}",
        NodeReputation::new([1u8; 32]).score()
    );
    println!("Health: ONLINE");
    Ok(())
}
async fn probe(address: SocketAddr) -> Result<()> {
    let node = Node::new(
        Identity::generate(Username::new("probe-node").map_err(anyhow::Error::msg)?),
        "127.0.0.1:0".parse()?,
    );
    let mut c = node.connect(address).await.map_err(anyhow::Error::msg)?;
    println!("Authenticated peer: {:?}", c.remote_id);
    println!(
        "Heartbeat: {:?}",
        c.ping_roundtrip(1).await.map_err(anyhow::Error::msg)?
    );
    println!(
        "Encrypted data-plane: {:?}",
        c.send_data_roundtrip(7, b"AWEP2P-REAL-DATA-PROBE-v1".to_vec())
            .await
            .map_err(anyhow::Error::msg)?
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        None | Some("app") | Some("gui") => run_product().await,
        Some("secret") => {
            let username = args.next().unwrap_or_else(|| usage());
            generate_secret_file(&username, args.next().map(PathBuf::from))
        }
        Some("init") => {
            let username = args.next().unwrap_or_else(|| usage());
            init(
                &username,
                args.next().map(PathBuf::from).unwrap_or_else(default_vault),
            )
        }
        Some("run") => {
            let path = args.next().map(PathBuf::from).unwrap_or_else(|| usage());
            let password = args.next().unwrap_or_else(|| usage());
            let listen = args
                .next()
                .unwrap_or_else(|| usage())
                .parse()
                .context("invalid listen address")?;
            let username = env::var("AWE_USERNAME").unwrap_or_else(|_| "node".to_string());
            let bootstrap = args
                .map(|x| x.parse().context("invalid bootstrap address"))
                .collect::<Result<Vec<SocketAddr>>>()?;
            run_node(path, password, username, listen, bootstrap).await
        }
        Some("admission-proof") => {
            let secret_path = args.next().map(PathBuf::from).unwrap_or_else(|| usage());
            let founder_awe_id = args.next().unwrap_or_else(|| usage());
            let centre_id = args.next().unwrap_or_else(|| usage());
            let next_sequence = args
                .next()
                .unwrap_or_else(|| usage())
                .parse()
                .context("invalid next sequence")?;
            let at_unix = args
                .next()
                .unwrap_or_else(|| usage())
                .parse()
                .context("invalid admission timestamp")?;
            if args.next().is_some() {
                usage();
            }
            let proof = build_node_admission_proof(
                &secret_path,
                &founder_awe_id,
                &centre_id,
                next_sequence,
                at_unix,
            )?;
            println!("{}", serde_json::to_string_pretty(&proof)?);
            Ok(())
        }
        Some("id") => print_id(
            args.next().map(PathBuf::from).unwrap_or_else(|| usage()),
            args.next().unwrap_or_else(|| usage()),
            args.next().unwrap_or_else(|| usage()),
        ),
        Some("status") => {
            print_status(args.next().map(PathBuf::from).unwrap_or_else(default_vault))
        }
        Some("diagnostics") => print_diagnostics(),
        Some("mesh") => run_mesh(args.next().unwrap_or_else(|| "41000".into()).parse()?),
        Some("health") => print_health(),
        Some("probe") => {
            probe(
                args.next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .context("invalid peer address")?,
            )
            .await
        }
        _ => usage(),
    }
}

#[cfg(test)]
mod policy_lock_tests {
    use super::*;

    #[test]
    fn poisoned_policy_lock_fails_closed() {
        let state: PolicyState = Arc::new(Mutex::new(NetworkPolicy::default()));
        let poisoner = Arc::clone(&state);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock().unwrap();
            panic!("poison policy lock for regression test");
        })
        .join();

        assert!(!current_policy(&state).enabled);
    }

    #[test]
    fn peer_growable_json_lists_are_bounded_without_eviction() {
        let mut list = Vec::new();
        assert!(push_json_bounded(
            &mut list,
            serde_json::json!({"id": "a"}),
            2
        ));
        assert!(push_json_bounded(
            &mut list,
            serde_json::json!({"id": "b"}),
            2
        ));
        // Full: the newcomer is dropped, existing history is not evicted.
        assert!(!push_json_bounded(
            &mut list,
            serde_json::json!({"id": "c"}),
            2
        ));
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["id"], "a");
    }

    #[test]
    fn community_messages_deduplicate_by_id() {
        let mut list = Vec::new();
        let message = serde_json::json!({"id": "m1", "text": "hi"});
        assert!(push_community_message_bounded(&mut list, message.clone()));
        // Channel publish delivers the same message twice (channel event +
        // messenger fallback); the second copy must not duplicate history.
        assert!(!push_community_message_bounded(&mut list, message));
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn community_object_bounds_reject_oversized_arrays() {
        let oversized = serde_json::json!({
            "members": vec!["x"; MAX_COMMUNITY_MEMBERS + 1],
            "messages": []
        });
        assert!(!community_object_within_bounds(&oversized, "members"));
        let ok = serde_json::json!({"members": ["x"], "messages": []});
        assert!(community_object_within_bounds(&ok, "members"));
    }

    #[test]
    fn recipient_must_be_this_node() {
        let local = [7u8; 32];
        assert!(recipient_is_local(&format_uid(&local), &local));
        assert!(recipient_is_local(&hex::encode(local), &local));
        assert!(!recipient_is_local(&format_uid(&[8u8; 32]), &local));
        assert!(!recipient_is_local("", &local));
    }
}

#[cfg(test)]
mod tests {
    use super::build_node_admission_proof;
    use super::{
        account_aggregation_response, account_enrollment_assemble_response,
        account_enrollment_bundle_response, account_enrollment_invite_response,
        account_holder_consent_response, allowed_methods_for_path, compute_accrual,
        contribution_epochs, contribution_measurement, contribution_receipt_import,
        contribution_receipt_verify, contribution_receipts_list, contribution_response_json,
        contribution_settle, gossip_metrics_json, http_response, install_network_peer_admission,
        is_loopback_host, load_contribution_cosign, load_contribution_receipts,
        load_or_create_account_root, local_peer_allowed, local_request_allowed, now_unix,
        parse_http_content_length, parse_json_u16, parse_json_u32,
        parse_network_founder_public_key, read_http_request_bounded, refresh_network_control_once,
        site_path_matches, site_request_file_path, spawn_headless_network_control_dispatcher,
        split_storage_quotas, AccountRootState, AccrualRates, ContributionAccountingState,
        ContributionCoSignState, ContributionLedger, ContributionMeter, ContributionReceiptsState,
        HeadlessNetworkControlSync, HttpRequestError, NetworkControlState, NetworkControlSyncAcks,
        PolicyState, HTTP_BODY_LIMIT, HTTP_HEADER_LIMIT, HTTP_MAX_HEADER_LINES,
        NETWORK_CONTROL_SYNC_STREAM,
    };
    use awep2p_core::identity::{AweSecret, Identity, Username};
    use awep2p_core::network::Node;
    use awep2p_core::network_control::{self, NetworkAction, NetworkControlPlane};
    use awep2p_core::network_control_sync::{self, SnapshotAckStatus};
    use awep2p_core::policy::NetworkPolicy;
    use serde_json::json;
    use std::{
        fs,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };
    use tokio::net::TcpListener;

    #[test]
    fn gossip_metrics_json_reports_real_settled_and_unmatched_acks() {
        let now = 1_767_225_600;
        let mut tracker = awep2p_core::peer_identity::GossipRelayTracker::default();
        // Empty tracker reports honest zeroes, not invented activity.
        let empty = gossip_metrics_json(&tracker, now);
        assert_eq!(empty["ack_keys_settled_total"], 0);
        assert_eq!(empty["ack_keys_unmatched_total"], 0);
        assert_eq!(empty["scope"], "this_process_run");

        tracker.record_sent("peer-1", &["k1".to_string(), "k2".to_string()], true, now);
        assert_eq!(tracker.record_ack("peer-1", &["k1".to_string()]), 1);
        // Duplicate + never-sent + untracked-peer acks settle nothing.
        assert_eq!(
            tracker.record_ack("peer-1", &["k1".to_string(), "never-sent".to_string()]),
            0
        );
        assert_eq!(tracker.record_ack("ghost", &["k2".to_string()]), 0);
        tracker.record_skipped("peer-1", &["oversized".to_string()]);
        tracker.record_failure("peer-2", now);

        let value = gossip_metrics_json(&tracker, now);
        assert_eq!(value["status"], "ok");
        assert_eq!(value["peers_tracked"], 2);
        assert_eq!(value["keys_pending"], 1);
        assert_eq!(value["keys_delivered"], 1);
        assert_eq!(value["keys_skipped"], 1);
        assert_eq!(value["peers_in_backoff"], 1);
        assert_eq!(value["sent_keys_total"], 2);
        assert_eq!(value["ack_keys_settled_total"], 1);
        assert_eq!(value["ack_keys_unmatched_total"], 3);
        assert_eq!(value["skipped_keys_total"], 1);
        assert_eq!(value["send_failures_total"], 1);
    }

    #[test]
    fn admission_proof_cli_output_is_verifiable_by_the_joining_node_key() {
        let node_identity = Identity::generate(Username::new("admission-cli-node").unwrap());
        let founder_identity = Identity::generate(Username::new("admission-cli-founder").unwrap());
        let secret_path = std::env::temp_dir().join(format!(
            "awenet-admission-proof-{}.awesecret",
            std::process::id()
        ));
        fs::write(
            &secret_path,
            AweSecret::generate(&node_identity).to_bytes().unwrap(),
        )
        .unwrap();

        let founder_awe_id = founder_identity.public.awe_id.to_hex();
        let proof =
            build_node_admission_proof(&secret_path, &founder_awe_id, "dc-cli", 7, 1_795_520_000)
                .unwrap();
        let _ = fs::remove_file(&secret_path);

        assert_eq!(proof["node_awe_id"], node_identity.public.awe_id.to_hex());
        assert_eq!(
            proof["public_key"],
            hex::encode(node_identity.public.public_key)
        );
        let action: NetworkAction = serde_json::from_value(proof["action"].clone()).unwrap();
        let NetworkAction::AdmitNode {
            centre_id,
            public_key,
            proof_signature,
        } = action
        else {
            panic!("CLI must produce an AdmitNode action");
        };
        assert_eq!(centre_id, "dc-cli");
        let message = network_control::node_admission_message(
            &founder_awe_id,
            &centre_id,
            &public_key,
            7,
            1_795_520_000,
        )
        .unwrap();
        assert!(Identity::verify(&public_key, &message, &proof_signature));
    }

    #[test]
    fn admission_proof_cli_rejects_zero_sequence() {
        let founder = Identity::generate(Username::new("admission-cli-founder-zero").unwrap());
        let missing_path = std::env::temp_dir().join(format!(
            "awenet-admission-proof-missing-{}.awesecret",
            std::process::id()
        ));
        let error = build_node_admission_proof(
            &missing_path,
            &founder.public.awe_id.to_hex(),
            "dc-zero",
            0,
            1_795_520_000,
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("next_sequence must be greater than zero"));
    }

    #[test]
    fn network_founder_public_key_parser_requires_exactly_32_bytes() {
        let expected = [0x42; 32];
        assert_eq!(
            parse_network_founder_public_key(&hex::encode(expected)).unwrap(),
            expected
        );
        assert!(parse_network_founder_public_key("not-hex").is_err());
        assert!(parse_network_founder_public_key(&hex::encode([0u8; 31])).is_err());
        assert!(parse_network_founder_public_key(&hex::encode([0u8; 33])).is_err());
    }

    #[test]
    fn follower_snapshot_refresh_applies_verified_updates_and_keeps_last_good_state() {
        let founder = Identity::generate(Username::new("snapshot-refresh-runtime").unwrap());
        let path = std::env::temp_dir().join(format!(
            "awenet-network-refresh-{}.json",
            std::process::id()
        ));
        let checkpoint_path = path.with_file_name(format!(
            "awenet-network-refresh-checkpoint-{}.json",
            std::process::id()
        ));
        let initial = NetworkControlPlane::new(&founder, 100);
        network_control::save(&path, &initial, &founder).unwrap();
        let restored = network_control::load_verified_with_checkpoint(
            &path,
            &checkpoint_path,
            &founder.public.public_key,
            &founder,
            true,
        )
        .unwrap();
        let state: NetworkControlState = Arc::new(Mutex::new(restored.clone()));

        let mut updated = restored;
        let action = NetworkAction::CreateCentre {
            centre_id: "dc-runtime-refresh".into(),
        };
        let message = updated.signing_message(&action, 101).unwrap();
        updated
            .apply_signed(&founder, &action, 101, 101, &founder.sign(&message))
            .unwrap();
        network_control::save(&path, &updated, &founder).unwrap();

        assert!(refresh_network_control_once(
            &path,
            &checkpoint_path,
            &founder.public.public_key,
            &founder,
            &state,
        )
        .unwrap());
        assert_eq!(state.lock().unwrap().sequence(), 1);
        assert!(!refresh_network_control_once(
            &path,
            &checkpoint_path,
            &founder.public.public_key,
            &founder,
            &state,
        )
        .unwrap());

        // A stale but correctly signed snapshot must not roll the follower back.
        network_control::save(&path, &NetworkControlPlane::new(&founder, 100), &founder).unwrap();
        assert!(refresh_network_control_once(
            &path,
            &checkpoint_path,
            &founder.public.public_key,
            &founder,
            &state,
        )
        .is_err());
        assert_eq!(state.lock().unwrap().sequence(), 1);

        // A partial or corrupt file is ignored; the last verified state stays active.
        fs::write(&path, b"{invalid").unwrap();
        assert!(refresh_network_control_once(
            &path,
            &checkpoint_path,
            &founder.public.public_key,
            &founder,
            &state,
        )
        .is_err());
        assert_eq!(state.lock().unwrap().sequence(), 1);

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(checkpoint_path);
    }

    #[test]
    fn ui_listener_rejects_remote_peers_even_if_they_spoof_a_loopback_host() {
        assert!(local_peer_allowed("127.0.0.1:41800".parse().unwrap()));
        assert!(local_peer_allowed("[::1]:41800".parse().unwrap()));
        assert!(!local_peer_allowed("192.0.2.10:41800".parse().unwrap()));
        assert!(!local_peer_allowed(
            "[::ffff:192.0.2.10]:41800".parse().unwrap()
        ));
    }

    #[test]
    fn local_api_accepts_only_matching_loopback_origins() {
        assert!(local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:41800\r\nOrigin: http://127.0.0.1:41800\r\n\r\n"
        ));
        assert!(local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: localhost:41800\r\nOrigin: http://localhost:41800\r\n\r\n"
        ));
        assert!(local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: [::1]:41800\r\nOrigin: http://[::1]:41800\r\n\r\n"
        ));
    }

    #[test]
    fn local_api_rejects_cross_origin_and_dns_rebinding_hosts() {
        assert!(!local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:41800\r\nOrigin: https://evil.example\r\n\r\n"
        ));
        assert!(!local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: attacker.example\r\nOrigin: http://attacker.example\r\n\r\n"
        ));
        assert!(!local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:41800\r\nOrigin: https://127.0.0.1:41800\r\n\r\n"
        ));
    }

    #[test]
    fn local_api_rejects_duplicate_or_missing_host_headers() {
        assert!(!local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:41800\r\nHost: localhost:41800\r\n\r\n"
        ));
        assert!(!local_request_allowed(
            "GET /api/status HTTP/1.1\r\nOrigin: http://127.0.0.1:41800\r\n\r\n"
        ));
        assert!(!local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:41800\r\nOrigin: http://127.0.0.1:41800\r\nOrigin: http://evil.example\r\n\r\n"
        ));
    }

    #[test]
    fn native_desktop_alias_is_allowed_without_browser_origin() {
        assert!(local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: awenet\r\n\r\n"
        ));
        assert!(!local_request_allowed(
            "GET /api/status HTTP/1.1\r\nHost: awenet\r\nOrigin: http://localhost:41800\r\n\r\n"
        ));
        assert!(is_loopback_host("localhost:41800"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]:41800"));
        assert!(!is_loopback_host("127.0.0.2:41800"));
        assert!(!is_loopback_host("localhost:bad"));
    }

    #[test]
    fn hosted_site_origins_are_limited_to_their_own_static_paths() {
        let site = "a".repeat(64);
        let other = "b".repeat(64);
        assert!(local_request_allowed(&format!(
            "GET /site/{site}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(local_request_allowed(&format!(
            "GET /style.css HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(!local_request_allowed(&format!(
            "GET /api/status HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(!local_request_allowed(&format!(
            "GET /site/{other}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        // Wrong methods on the site's own path pass the origin
        // gate so dispatch can answer an honest 405 (OPTIONS gets
        // 204 + Allow, HEAD serves bodyless); they are never
        // served a file. The API, other sites, and foreign
        // origins stay forbidden for every method.
        assert!(local_request_allowed(&format!(
            "POST /site/{site}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(local_request_allowed(&format!(
            "HEAD /site/{site}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(local_request_allowed(&format!(
            "OPTIONS /app.js HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(!local_request_allowed(&format!(
            "POST /api/status HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(!local_request_allowed(&format!(
            "POST /site/{other}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(!local_request_allowed(&format!("GET /site/{site}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\nOrigin: https://evil.example\r\n\r\n")));
        assert!(!local_request_allowed(&format!("POST /site/{site}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\nOrigin: https://evil.example\r\n\r\n")));
    }

    #[test]
    fn site_origin_maps_root_relative_paths_without_cross_site_escape() {
        let site = "a".repeat(64);
        assert_eq!(
            site_request_file_path(&site, "/"),
            Some("/index.html".to_string())
        );
        assert_eq!(
            site_request_file_path(&site, "/app.js"),
            Some("/app.js".to_string())
        );
        assert_eq!(
            site_request_file_path(&site, &format!("/site/{site}/app.js")),
            Some("/app.js".to_string())
        );
        assert!(!site_path_matches(&site, "/api/status"));
        assert!(!site_path_matches(&site, "http://example.test/app.js"));
        assert!(!site_path_matches(
            &site,
            &format!("/site/{}/index.html", "b".repeat(64))
        ));
        assert_eq!(site_request_file_path(&site, "/%2e%2e/secret"), None);
    }

    #[test]
    fn site_origin_scoped_path_accepts_hex_id_case_forms() {
        // Every other consumer of the site id treats hex case as
        // insignificant: the host parser lowercases it, the
        // main-host redirect arm lowercases the path segment, and
        // the allowed-methods table accepts any hexdigit. The
        // site-origin prefix gate compared the raw segment, so
        // the same scoped path the main host redirects (and
        // OPTIONS advertises Allow: GET for) was a 403 on the
        // site's own origin, and the file mapping would have
        // looked up the whole scoped path as a root-relative
        // file. The namespace itself stays case-sensitive, as
        // on the main host.
        let site = "ab".repeat(32);
        let upper = site.to_ascii_uppercase();
        assert!(local_request_allowed(&format!(
            "GET /site/{upper}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(site_path_matches(&site, &format!("/site/{upper}")));
        assert_eq!(
            site_request_file_path(&site, &format!("/site/{upper}/app.js")),
            Some("/app.js".to_string())
        );
        assert_eq!(
            site_request_file_path(&site, &format!("/site/{upper}")),
            Some("/index.html".to_string())
        );
        // Another site's id stays forbidden in either case, a
        // suffix glued to the id is not the scoped prefix, and
        // the uppercase namespace is still not a site path.
        let other_upper = "CD".repeat(32);
        assert!(!site_path_matches(
            &site,
            &format!("/site/{other_upper}/index.html")
        ));
        assert!(!site_path_matches(
            &site,
            &format!("/site/{upper}XYZ/index.html")
        ));
        assert!(!site_path_matches(
            &site,
            &format!("/SITE/{site}/index.html")
        ));
    }

    #[test]
    fn storage_quota_split_preserves_existing_usage_after_restart() {
        const MIB: u64 = 1024 * 1024;
        let (node_quota, site_quota) = split_storage_quotas(80 * MIB, 0, 20 * MIB).unwrap();
        assert_eq!(site_quota, 40 * MIB);
        assert_eq!(node_quota, 60 * MIB);
        assert!(site_quota >= 20 * MIB);

        assert_eq!(split_storage_quotas(u64::MAX, 1, 1), None);
        assert_eq!(split_storage_quotas(0, u64::MAX, 1), None);
        assert_eq!(split_storage_quotas(0, 0, 0), None);
        assert_eq!(split_storage_quotas(0, 0, 20), Some((0, 20)));
    }

    #[test]
    fn local_api_responses_do_not_enable_cross_origin_access() {
        let response = String::from_utf8(http_response(
            "200 OK",
            "application/json; charset=utf-8",
            "{}",
        ))
        .unwrap();
        assert!(!response
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"));
        assert!(response.contains("X-Content-Type-Options: nosniff"));
    }

    #[test]
    fn http_content_length_parsing_is_strict() {
        let parse = |headers: &str| parse_http_content_length(headers);
        // Missing Content-Length is an empty body (plain GETs).
        assert_eq!(parse("GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap(), 0);
        assert_eq!(
            parse("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n").unwrap(),
            5
        );
        assert_eq!(
            parse("POST / HTTP/1.1\r\ncontent-length:  5 \r\n\r\n").unwrap(),
            5
        );
        // Whitespace before the colon is recognised and validated instead
        // of being silently ignored (which used to drop the body).
        assert_eq!(
            parse("POST / HTTP/1.1\r\nContent-Length : 5\r\n\r\n").unwrap(),
            5
        );
        assert_eq!(
            parse(&format!(
                "POST / HTTP/1.1\r\nContent-Length: {HTTP_BODY_LIMIT}\r\n\r\n"
            ))
            .unwrap(),
            HTTP_BODY_LIMIT
        );

        for invalid in ["abc", "-1", "+5", "1.5", "5, 5", "", "5 bytes", "0x10"] {
            let error = parse(&format!(
                "POST / HTTP/1.1\r\nContent-Length: {invalid}\r\n\r\n"
            ))
            .unwrap_err();
            assert!(
                matches!(error, HttpRequestError::BadRequest(_)),
                "Content-Length {invalid:?} must be rejected, got {error:?}"
            );
            assert_eq!(error.status(), "400 Bad Request");
        }

        // Duplicate Content-Length is ambiguous even when values agree.
        for duplicate in [
            "POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        ] {
            assert!(matches!(
                parse(duplicate).unwrap_err(),
                HttpRequestError::BadRequest(_)
            ));
        }

        // Transfer-Encoding is not implemented; accepting it would
        // silently drop the body, and TE+CL is a smuggling shape.
        for te in [
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: identity\r\nContent-Length: 5\r\n\r\n",
        ] {
            assert!(matches!(
                parse(te).unwrap_err(),
                HttpRequestError::BadRequest(_)
            ));
        }

        // Malformed and folded header lines are rejected, not skipped.
        for malformed in [
            "GET / HTTP/1.1\r\nnot-a-header\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n",
            "GET / HTTP/1.1\r\n: value\r\n\r\n",
            "GET / HTTP/1.1\r\nBad Name: value\r\n\r\n",
        ] {
            assert!(matches!(
                parse(malformed).unwrap_err(),
                HttpRequestError::BadRequest(_)
            ));
        }

        // Oversized bodies, including values that overflow usize.
        for too_large in [
            format!(
                "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                HTTP_BODY_LIMIT + 1
            ),
            "POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n\r\n".to_string(),
        ] {
            let error = parse(&too_large).unwrap_err();
            assert!(matches!(error, HttpRequestError::BodyTooLarge(_)));
            assert_eq!(error.status(), "413 Payload Too Large");
        }

        // Header-line count cap.
        let at_cap = format!(
            "GET / HTTP/1.1\r\n{}\r\n",
            "X-Filler: v\r\n".repeat(HTTP_MAX_HEADER_LINES)
        );
        assert_eq!(parse(&at_cap).unwrap(), 0);
        let over_cap = format!(
            "GET / HTTP/1.1\r\n{}\r\n",
            "X-Filler: v\r\n".repeat(HTTP_MAX_HEADER_LINES + 1)
        );
        let error = parse(&over_cap).unwrap_err();
        assert!(matches!(error, HttpRequestError::HeadersTooLarge(_)));
        assert_eq!(error.status(), "431 Request Header Fields Too Large");
    }

    async fn read_raw_http_request(
        raw: Vec<u8>,
        close_after_write: bool,
    ) -> Result<String, HttpRequestError> {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream.write_all(&raw).await.unwrap();
            if close_after_write {
                stream.shutdown().await.unwrap();
            }
            // Keep the socket open so only the server-side bound (not a
            // client close) can end the read in the timeout cases.
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let result = read_http_request_bounded(
            &mut stream,
            std::time::Duration::from_millis(300),
            std::time::Duration::from_millis(300),
        )
        .await;
        client.abort();
        result
    }

    #[tokio::test]
    async fn http_request_reader_accepts_well_formed_requests() {
        let get = read_raw_http_request(
            b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            false,
        )
        .await
        .unwrap();
        assert!(get.starts_with("GET /api/status"));

        let post = read_raw_http_request(
            b"POST /api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhelloEXTRA"
                .to_vec(),
            false,
        )
        .await
        .unwrap();
        assert!(
            post.ends_with("hello"),
            "bytes past Content-Length are dropped: {post:?}"
        );

        // Regression: headers within the limit plus body bytes in the same
        // segment must not trip the header-size limit.
        let pad = "a".repeat(60_000);
        let body = "x".repeat(10_000);
        let raw = format!(
            "POST /api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {pad}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        assert!(raw.len() > HTTP_HEADER_LIMIT);
        let request = read_raw_http_request(raw.into_bytes(), false)
            .await
            .unwrap();
        assert!(request.ends_with(&body));
    }

    #[tokio::test]
    async fn http_request_reader_rejects_oversized_headers_and_body() {
        let big_header = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(HTTP_HEADER_LIMIT)
        );
        let error = read_raw_http_request(big_header.into_bytes(), false)
            .await
            .unwrap_err();
        assert!(matches!(error, HttpRequestError::HeadersTooLarge(_)));
        assert_eq!(error.status(), "431 Request Header Fields Too Large");

        // Rejected from the header alone, without waiting for the body.
        let oversized_body = format!(
            "POST /api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
            HTTP_BODY_LIMIT + 1
        );
        let error = read_raw_http_request(oversized_body.into_bytes(), false)
            .await
            .unwrap_err();
        assert!(matches!(error, HttpRequestError::BodyTooLarge(_)));

        let invalid = read_raw_http_request(
            b"POST /api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: nope\r\n\r\nhello"
                .to_vec(),
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(invalid, HttpRequestError::BadRequest(_)));
    }

    #[tokio::test]
    async fn http_request_reader_times_out_slow_clients() {
        // Slowloris: partial headers, socket held open.
        let started = tokio::time::Instant::now();
        let error = read_raw_http_request(b"GET / HTTP/1.1\r\nHost: 127.0.0.1".to_vec(), false)
            .await
            .unwrap_err();
        assert!(matches!(error, HttpRequestError::Timeout(_)));
        assert_eq!(error.status(), "408 Request Timeout");
        assert!(started.elapsed() < std::time::Duration::from_secs(3));

        // Body stall: declared 10 bytes, sent 3, socket held open.
        let error = read_raw_http_request(
            b"POST /api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\nabc".to_vec(),
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, HttpRequestError::Timeout(_)));

        // Body cut short by a client close is a distinct failure.
        let error = read_raw_http_request(
            b"POST /api/x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\nabc".to_vec(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, HttpRequestError::Closed(_)));
    }

    #[test]
    fn contribution_response_is_measured_and_honestly_testnet() {
        let meter = ContributionMeter {
            period_start_unix: 1_000,
            bytes_served_baseline: 10,
            stored_bytes_at_period_start: Some(2_048),
        };
        // Stored gauge fell during the period: the minimum is used,
        // bytes served is the counter delta, uptime is the period.
        let measurement = contribution_measurement(&meter, 1_024, 10 + 512, 1_000 + 60);
        assert_eq!(measurement.stored_bytes_confirmed, Some(1_024));
        assert_eq!(measurement.bytes_served, Some(512));
        assert_eq!(measurement.uptime_seconds, Some(60));
        let preview = compute_accrual(&measurement, &AccrualRates::default());
        let body =
            contribution_response_json("aa", &measurement, &preview, &ContributionLedger::new());
        assert_eq!(body["network"], "testnet");
        assert_eq!(body["payout_status"], "accrued_testnet_only_not_paid");
        assert_eq!(body["is_spendable_balance"], false);
        assert!(body.get("balance_atoms").is_none());
        assert!(body.get("balance_coins").is_none());
        assert_eq!(body["measured"]["bytes_served"], 512);
        assert_eq!(body["accrued_total_testnet_atoms"], 0);
        // Unmeasured opening gauge fails closed: no preview atoms.
        let unmeasured = ContributionMeter {
            stored_bytes_at_period_start: None,
            ..meter
        };
        let measurement = contribution_measurement(&unmeasured, 1_024, 522, 1_060);
        assert_eq!(measurement.stored_bytes_confirmed, None);
        let preview = compute_accrual(&measurement, &AccrualRates::default());
        assert!(preview.is_err());
        let body =
            contribution_response_json("aa", &measurement, &preview, &ContributionLedger::new());
        assert!(body["accrual_preview"].is_null());
        assert!(body["accrual_preview_error"]
            .as_str()
            .unwrap()
            .contains("stored_bytes_confirmed"));
        // The routes are advertised with exactly their real methods.
        assert_eq!(allowed_methods_for_path("/api/contribution"), Some("GET"));
        assert_eq!(
            allowed_methods_for_path("/api/contribution/accrue"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/contribution/receipts"),
            Some("GET")
        );
        assert_eq!(
            allowed_methods_for_path("/api/contribution/settle"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/contribution/receipts/verify"),
            Some("POST")
        );
    }

    #[test]
    fn contribution_cosign_intake_status_and_import_are_honest() {
        use awep2p_core::contribution_accounting::{ContributionMeasurement, GIB};
        use awep2p_core::contribution_receipt::{ContributionReceipt, VerifierKind};
        use awep2p_core::receipt_cosign::CoSignRequest;
        let dir = std::env::temp_dir().join(format!(
            "awenet-contribution-cosign-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cosign_path = dir.join("contribution-cosign.json");
        let contributor = Identity::generate(Username::new("cosign-contributor").unwrap());
        let verifier = Identity::generate(Username::new("cosign-verifier").unwrap());
        // Contributor's real self-signed receipt for a measured period.
        let now = now_unix();
        let mut ledger = ContributionLedger::new();
        let entry = ledger
            .accrue(
                &contributor.public.awe_id,
                &ContributionMeasurement {
                    period_start_unix: now - 7200,
                    period_end_unix: now - 3600,
                    stored_bytes_confirmed: Some(GIB as u64),
                    bytes_served: Some(GIB as u64),
                    uptime_seconds: Some(3600),
                },
                &AccrualRates::default(),
                now - 60,
            )
            .unwrap();
        let receipt = ContributionReceipt::issue(
            &entry,
            &contributor.public.public_key,
            &contributor,
            VerifierKind::SelfLocalUnapproved,
            now - 30,
        )
        .unwrap();
        let request = CoSignRequest::create(
            &contributor,
            receipt,
            &verifier.public.public_key,
            &[7; 16],
            now,
        )
        .unwrap();
        let body = serde_json::json!({ "request": request }).to_string();
        // Verifier node state: economy (enrollment book) + registry
        // where the verifier is founder of its own registry.
        let (economy, _) = crate::economy_api::load_or_create(&verifier, &dir.join("economy.json"));
        let economy_state: crate::economy_api::EconomyState = Arc::new(Mutex::new(economy));
        let verifier_state: crate::economy_api::VerifierNetState = Arc::new(Mutex::new(
            awep2p_core::verifier_net::VerifierNet::new(&verifier, 0),
        ));
        let cosign_state: ContributionCoSignState =
            Arc::new(Mutex::new(load_contribution_cosign(&cosign_path)));

        // Not enrolled yet: signed rejection, nothing co-signed.
        let (status, response) = super::contribution_cosign_intake(
            &body,
            &verifier,
            &economy_state,
            &verifier_state,
            &cosign_state,
            &cosign_path,
        );
        assert_eq!(status, "403 Forbidden", "{response}");
        let rejected: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(rejected["status"], "rejected");
        assert_eq!(rejected["reason_code"], "verifier_not_approved");
        assert_eq!(rejected["network_verified"], false);
        assert_eq!(rejected["network"], "testnet");
        assert_eq!(rejected["is_spendable_balance"], false);

        // Founder (the verifier node itself) enrolls the verifier:
        // the same request now co-signs, still testnet/not paid.
        verifier_state
            .lock()
            .unwrap()
            .enroll_verifier(&verifier, &verifier, now)
            .unwrap();
        let (status, response) = super::contribution_cosign_intake(
            &body,
            &verifier,
            &economy_state,
            &verifier_state,
            &cosign_state,
            &cosign_path,
        );
        assert_eq!(status, "200 OK", "{response}");
        let co_signed: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(co_signed["status"], "co_signed");
        assert_eq!(co_signed["network_verified"], true);
        assert_eq!(co_signed["trust_level"], "remote_co_signed");
        assert_eq!(co_signed["payout_status"], "accrued_testnet_only_not_paid");
        assert_eq!(co_signed["is_spendable_balance"], false);
        assert!(cosign_path.exists(), "co-sign state must persist");

        // Replay of the identical request is refused.
        let (status, response) = super::contribution_cosign_intake(
            &body,
            &verifier,
            &economy_state,
            &verifier_state,
            &cosign_state,
            &cosign_path,
        );
        assert_eq!(status, "403 Forbidden", "{response}");
        let replay: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(replay["reason_code"], "replayed_request");

        // Contributor side: import into a fresh store whose registry
        // has not approved the verifier yet fails closed; after the
        // contributor-side founder approves, import succeeds once.
        let contributor_cosign: ContributionCoSignState =
            Arc::new(Mutex::new(Ok(Default::default())));
        let contributor_cosign_path = dir.join("contributor-cosign.json");
        let contributor_registry: crate::economy_api::VerifierNetState = Arc::new(Mutex::new(
            awep2p_core::verifier_net::VerifierNet::new(&contributor, 0),
        ));
        let import_body =
            serde_json::json!({ "cosigned_receipt": co_signed["cosigned_receipt"] }).to_string();
        let (status, response) = super::contribution_cosign_import(
            &import_body,
            &contributor_cosign,
            &contributor_cosign_path,
            &contributor_registry,
        );
        assert_eq!(status, "400 Bad Request", "{response}");
        let refused: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(refused["network_verified"], false);
        contributor_registry
            .lock()
            .unwrap()
            .enroll_verifier(&contributor, &verifier, now)
            .unwrap();
        let (status, response) = super::contribution_cosign_import(
            &import_body,
            &contributor_cosign,
            &contributor_cosign_path,
            &contributor_registry,
        );
        assert_eq!(status, "200 OK", "{response}");
        let imported: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(imported["network_verified"], true);
        assert_eq!(imported["trust_level"], "remote_co_signed");
        let (status, _) = super::contribution_cosign_import(
            &import_body,
            &contributor_cosign,
            &contributor_cosign_path,
            &contributor_registry,
        );
        assert_eq!(status, "400 Bad Request");

        // Status lists the co-signed receipt as network-verified
        // only while the registry approval stands.
        let (status, response) =
            super::contribution_cosign_status(&contributor_cosign, &contributor_registry);
        assert_eq!(status, "200 OK", "{response}");
        let listed: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(listed["cosigned_count"], 1);
        assert_eq!(listed["network_verified"], true);
        assert_eq!(
            listed["cosigned_receipts"][0]["trust_level"],
            "remote_co_signed"
        );
        assert_eq!(listed["is_spendable_balance"], false);

        // Routes advertised with exactly their real methods.
        assert_eq!(
            allowed_methods_for_path("/api/contribution/cosign"),
            Some("GET, POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/contribution/cosign/request"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/contribution/cosign/import"),
            Some("POST")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn contribution_epochs_endpoint_reports_monthly_cycle_simulation() {
        use awep2p_core::contribution_accounting::{ContributionMeasurement, GIB};
        // One real measured entry in 2023-11; "now" after the
        // simulated payout moment, which must still say not paid.
        let identity = Identity::generate(Username::new("epoch-node").unwrap());
        let mut ledger = ContributionLedger::new();
        ledger
            .accrue(
                &identity.public.awe_id,
                &ContributionMeasurement {
                    period_start_unix: 1_698_796_800,
                    period_end_unix: 1_698_796_800 + 3600,
                    stored_bytes_confirmed: Some(GIB as u64),
                    bytes_served: Some(2 * GIB as u64),
                    uptime_seconds: Some(3600),
                },
                &AccrualRates::default(),
                1_698_796_800 + 3600,
            )
            .unwrap();
        let state: ContributionAccountingState = Arc::new(Mutex::new(ledger));
        let simulated_at = 1_701_388_800 + 7 * 24 * 60 * 60;
        let (status, body) = contribution_epochs(&state, simulated_at + 1);
        assert_eq!(status, "200 OK");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["network"], "testnet");
        assert_eq!(body["payout_status"], "accrued_testnet_only_not_paid");
        assert_eq!(body["is_spendable_balance"], false);
        assert!(body.get("balance_atoms").is_none());
        assert!(body.get("balance_coins").is_none());
        assert_eq!(body["current_epoch"], "2023-12");
        assert_eq!(body["total_entries"], 1);
        let nov = body["epochs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["epoch"] == "2023-11")
            .unwrap();
        assert_eq!(nov["status"], "closed");
        assert_eq!(nov["epoch_start_unix"], 1_698_796_800u64);
        assert_eq!(nov["epoch_end_unix"], 1_701_388_800u64);
        assert_eq!(nov["total_testnet_atoms"], 11_100);
        assert_eq!(nov["measured_bytes_served_total"], 2 * GIB as u64);
        let row = body["payout_schedule_simulation"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["epoch"] == "2023-11")
            .unwrap();
        assert_eq!(row["simulated_payout_unix"], simulated_at);
        assert_eq!(row["stage"], "simulation_window_passed_not_paid");
        assert_eq!(row["is_simulation"], true);
        assert_eq!(row["is_paid"], false);
        assert_eq!(row["is_spendable_balance"], false);
        assert_eq!(row["payout_status"], "simulation_only_not_paid");
        assert_eq!(row["amount_testnet_atoms"], 11_100);
        assert_eq!(
            body["next_simulated_payout"]["stage"],
            "awaiting_epoch_close"
        );
        assert_eq!(
            allowed_methods_for_path("/api/contribution/epochs"),
            Some("GET")
        );
        assert_eq!(allowed_methods_for_path("/api/wallet"), Some("GET"));
        assert_eq!(
            allowed_methods_for_path("/api/wallet/transfers"),
            Some("GET")
        );
        assert_eq!(
            allowed_methods_for_path("/api/wallet/transfer"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/wallet/transfers/import"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/wallet/transfers/verify"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/wallet/transfers/deliver"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/wallet/transfers/attest"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/wallet/transfers/attest/intake"),
            Some("POST")
        );
        // Empty ledger: current epoch present as honest zero.
        let empty: ContributionAccountingState = Arc::new(Mutex::new(ContributionLedger::new()));
        let (status, body) = contribution_epochs(&empty, 1_700_000_000);
        assert_eq!(status, "200 OK");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["current_epoch"], "2023-11");
        assert_eq!(body["total_accrued_testnet_atoms"], 0);
        assert_eq!(body["epochs"][0]["entries"], 0);
    }

    #[test]
    fn contribution_settle_issues_self_signed_receipt_once() {
        use awep2p_core::contribution_accounting::ContributionMeasurement;
        let dir = std::env::temp_dir().join(format!(
            "awenet-contribution-receipts-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let receipts_path = dir.join("contribution-receipts.json");
        let identity = Identity::generate(Username::new("settler").unwrap());
        let ledger_state: ContributionAccountingState =
            Arc::new(Mutex::new(ContributionLedger::new()));
        let receipts_state: ContributionReceiptsState =
            Arc::new(Mutex::new(load_contribution_receipts(&receipts_path)));
        let cosign_state: ContributionCoSignState = Arc::new(Mutex::new(Ok(Default::default())));
        let verifier_state: crate::economy_api::VerifierNetState = Arc::new(Mutex::new(
            awep2p_core::verifier_net::VerifierNet::new(&identity, 0),
        ));

        // Nothing accrued: settle refuses honestly, issues nothing.
        let (status, body) = contribution_settle(
            &identity,
            None,
            &ledger_state,
            &receipts_state,
            &receipts_path,
            &verifier_state,
        );
        assert_eq!(status, "409 Conflict");
        assert!(body.contains("nothing to settle"));
        let (status, body) =
            contribution_receipts_list(&receipts_state, &cosign_state, &verifier_state);
        assert_eq!(status, "200 OK");
        let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(listed["receipts_count"], 0);
        assert_eq!(listed["network_verified"], false);

        // Accrue one real measured period, then settle it.
        {
            let mut ledger = ledger_state.lock().unwrap();
            ledger
                .accrue(
                    &identity.public.awe_id,
                    &ContributionMeasurement {
                        period_start_unix: 1_000,
                        period_end_unix: 1_000 + 3600,
                        stored_bytes_confirmed: Some(1024 * 1024 * 1024),
                        bytes_served: Some(0),
                        uptime_seconds: Some(3600),
                    },
                    &AccrualRates::default(),
                    5_000,
                )
                .unwrap();
        }
        let (status, body) = contribution_settle(
            &identity,
            None,
            &ledger_state,
            &receipts_state,
            &receipts_path,
            &verifier_state,
        );
        assert_eq!(status, "200 OK", "{body}");
        let issued: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(issued["status"], "receipt_issued");
        assert_eq!(issued["network"], "testnet");
        assert_eq!(issued["payout_status"], "accrued_testnet_only_not_paid");
        assert_eq!(issued["is_spendable_balance"], false);
        assert_eq!(issued["network_verified"], false);
        assert_eq!(issued["verifier_kind"], "self_local_unapproved");
        assert_eq!(issued["receipt"]["verifier_kind"], "self_local_unapproved");
        assert_eq!(
            issued["receipt"]["verification_status"],
            "signature_valid_self_consistent"
        );
        assert_eq!(issued["receipt"]["breakdown"]["total_atoms"], 1100);
        assert!(receipts_path.exists(), "receipt store must persist");

        // Second settle: the only entry is already receipted.
        let (status, body) = contribution_settle(
            &identity,
            None,
            &ledger_state,
            &receipts_state,
            &receipts_path,
            &verifier_state,
        );
        assert_eq!(status, "409 Conflict");
        assert!(body.contains("already has a receipt"));

        // Unknown explicit entry_id is a 404, not a silent settle.
        let (status, _) = contribution_settle(
            &identity,
            Some("deadbeef"),
            &ledger_state,
            &receipts_state,
            &receipts_path,
            &verifier_state,
        );
        assert_eq!(status, "404 Not Found");

        // Persisted store reloads with the receipt intact.
        let reloaded = load_contribution_receipts(&receipts_path).unwrap();
        assert_eq!(reloaded.receipts().len(), 1);
        assert_eq!(
            reloaded.receipts()[0].verify(&identity.public.public_key, now_unix()),
            Ok(())
        );

        // Verify endpoint: pinned key required, tamper/wrong key fail.
        let receipt_json = issued["receipt"].clone();
        let pinned = hex::encode(identity.public.public_key);
        let (status, body) = contribution_receipt_verify(
            &serde_json::json!({"receipt": receipt_json}).to_string(),
            now_unix(),
            Some(verifier_state.lock().unwrap().registry()),
        );
        assert_eq!(status, "400 Bad Request", "{body}");
        assert!(body.contains("trusted_verifier_public_key_hex is required"));
        let (status, body) = contribution_receipt_verify(
            &serde_json::json!({
                "receipt": receipt_json,
                "trusted_verifier_public_key_hex": pinned,
            })
            .to_string(),
            now_unix(),
            Some(verifier_state.lock().unwrap().registry()),
        );
        assert_eq!(status, "200 OK", "{body}");
        let verified: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(verified["valid"], true);
        assert_eq!(verified["network_verified"], false);
        assert_eq!(verified["enrollment_checked"], true);
        let mut tampered = receipt_json.clone();
        tampered["breakdown"]["total_atoms"] = serde_json::json!(999_999);
        let (_, body) = contribution_receipt_verify(
            &serde_json::json!({
                "receipt": tampered,
                "trusted_verifier_public_key_hex": pinned,
            })
            .to_string(),
            now_unix(),
            Some(verifier_state.lock().unwrap().registry()),
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["valid"],
            false
        );
        let other = Identity::generate(Username::new("other-verifier").unwrap());
        let (_, body) = contribution_receipt_verify(
            &serde_json::json!({
                "receipt": receipt_json,
                "trusted_verifier_public_key_hex": hex::encode(other.public.public_key),
            })
            .to_string(),
            now_unix(),
            Some(verifier_state.lock().unwrap().registry()),
        );
        let wrong: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(wrong["valid"], false);
        assert!(wrong["error"].as_str().unwrap().contains("pinned"));

        // Corrupt store fails closed instead of reporting zero.
        fs::write(&receipts_path, b"not json").unwrap();
        assert!(load_contribution_receipts(&receipts_path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn approved_verifier_receipt_imports_and_network_verifies() {
        use awep2p_core::contribution_accounting::ContributionMeasurement;
        use awep2p_core::contribution_receipt::{ContributionReceipt, VerifierKind};
        let dir = std::env::temp_dir().join(format!(
            "awenet-contribution-import-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let receipts_path = dir.join("contribution-receipts.json");
        // This node is contributor and registry founder; the verifier
        // is a distinct identity that must be approved first.
        let identity = Identity::generate(Username::new("importer").unwrap());
        let verifier = Identity::generate(Username::new("approved-verifier").unwrap());
        let ledger_state: ContributionAccountingState =
            Arc::new(Mutex::new(ContributionLedger::new()));
        let receipts_state: ContributionReceiptsState =
            Arc::new(Mutex::new(load_contribution_receipts(&receipts_path)));
        let cosign_state: ContributionCoSignState = Arc::new(Mutex::new(Ok(Default::default())));
        let verifier_state: crate::economy_api::VerifierNetState = Arc::new(Mutex::new(
            awep2p_core::verifier_net::VerifierNet::new(&identity, 0),
        ));
        let entry = {
            let mut ledger = ledger_state.lock().unwrap();
            ledger
                .accrue(
                    &identity.public.awe_id,
                    &ContributionMeasurement {
                        period_start_unix: 1_000,
                        period_end_unix: 1_000 + 3600,
                        stored_bytes_confirmed: Some(1024 * 1024 * 1024),
                        bytes_served: Some(0),
                        uptime_seconds: Some(3600),
                    },
                    &AccrualRates::default(),
                    5_000,
                )
                .unwrap()
        };
        // Self-settle first: honestly not network-verified.
        let (status, _body) = contribution_settle(
            &identity,
            None,
            &ledger_state,
            &receipts_state,
            &receipts_path,
            &verifier_state,
        );
        assert_eq!(status, "200 OK");

        let network_receipt = ContributionReceipt::issue(
            &entry,
            &identity.public.public_key,
            &verifier,
            VerifierKind::NetworkEnrolled,
            now_unix(),
        )
        .unwrap();

        // Unapproved verifier: import refused, self receipt untouched,
        // verify endpoint reports enrollment checked + not verified.
        let (status, body) = contribution_receipt_import(
            network_receipt.clone(),
            &receipts_state,
            &receipts_path,
            &verifier_state,
        );
        assert_eq!(status, "400 Bad Request", "{body}");
        let rejected: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(rejected["network_verified"], false);
        assert!(rejected["error"]
            .as_str()
            .unwrap()
            .contains("not an approved"));
        let verify_body = serde_json::json!({
            "receipt": serde_json::to_value(&network_receipt).unwrap(),
            "trusted_verifier_public_key_hex": hex::encode(verifier.public.public_key),
        })
        .to_string();
        let (status, body) = contribution_receipt_verify(
            &verify_body,
            now_unix(),
            Some(verifier_state.lock().unwrap().registry()),
        );
        assert_eq!(status, "200 OK", "{body}");
        let verified: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(verified["valid"], true);
        assert_eq!(verified["enrollment_checked"], true);
        assert_eq!(verified["network_verified"], false);

        // Founder approves (enrolls) the verifier: now import upgrades
        // the self receipt and everything reports network-verified,
        // still testnet / not paid / not spendable.
        verifier_state
            .lock()
            .unwrap()
            .enroll_verifier(&identity, &verifier, now_unix())
            .unwrap();
        let (status, body) = contribution_receipt_import(
            network_receipt,
            &receipts_state,
            &receipts_path,
            &verifier_state,
        );
        assert_eq!(status, "200 OK", "{body}");
        let imported: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(imported["network_verified"], true);
        assert_eq!(imported["replaced_self_receipt"], true);
        assert_eq!(imported["network"], "testnet");
        assert_eq!(imported["payout_status"], "accrued_testnet_only_not_paid");
        assert_eq!(imported["is_spendable_balance"], false);
        assert_eq!(
            imported["receipt"]["verification_status"],
            "network_verified_approved_verifier"
        );

        let (status, body) =
            contribution_receipts_list(&receipts_state, &cosign_state, &verifier_state);
        assert_eq!(status, "200 OK");
        let listed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(listed["network_verified"], true);
        assert_eq!(listed["verifier_kind"], "network_enrolled");
        assert_eq!(listed["receipts"][0]["network_verified"], true);
        assert_eq!(
            listed["receipts"][0]["network_verification_error"],
            serde_json::Value::Null
        );

        let (status, body) = contribution_receipt_verify(
            &verify_body,
            now_unix(),
            Some(verifier_state.lock().unwrap().registry()),
        );
        assert_eq!(status, "200 OK", "{body}");
        let verified: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(verified["valid"], true);
        assert_eq!(verified["network_verified"], true);
        assert_eq!(verified["network"], "testnet");
        assert_eq!(verified["is_spendable_balance"], false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn contribution_integer_parsers_reject_overflow_and_missing_values() {
        let valid = json!({"online_hours": 24, "node_count": 4});
        assert_eq!(parse_json_u16(&valid, "online_hours").unwrap(), 24);
        assert_eq!(parse_json_u32(&valid, "node_count").unwrap(), 4);

        let overflow = json!({"online_hours": u64::from(u16::MAX) + 1});
        assert!(parse_json_u16(&overflow, "online_hours").is_err());
        assert!(parse_json_u32(
            &json!({"node_count": u64::from(u32::MAX) + 1}),
            "node_count"
        )
        .is_err());
        assert!(parse_json_u16(&json!({}), "online_hours").is_err());
    }

    #[tokio::test]
    async fn headless_run_mode_bootstraps_network_control_from_pinned_founder() {
        async fn reserve_address() -> SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            address
        }

        async fn wait_for_listener(address: SocketAddr) {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
                    drop(stream);
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "headless test Node listener did not start at {address}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }

        let root = std::env::temp_dir().join(format!(
            "awenet-headless-network-bootstrap-{}-{}",
            std::process::id(),
            super::now_unix()
        ));
        let founder_dir = root.join("founder");
        let follower_dir = root.join("follower");
        fs::create_dir_all(&founder_dir).unwrap();
        fs::create_dir_all(&follower_dir).unwrap();

        let founder = Identity::generate(Username::new("headless-bootstrap-founder").unwrap());
        let follower = Identity::generate(Username::new("headless-bootstrap-follower").unwrap());
        let founder_awe_id = founder.public.awe_id.to_hex();
        let follower_awe_id = follower.public.awe_id.to_hex();
        let centre_id = "dc-headless-bootstrap";
        let at = super::now_unix();

        let mut founder_control = NetworkControlPlane::new(&founder, at);
        let create_centre = NetworkAction::CreateCentre {
            centre_id: centre_id.into(),
        };
        let create_message = founder_control.signing_message(&create_centre, at).unwrap();
        founder_control
            .apply_signed(
                &founder,
                &create_centre,
                at,
                at,
                &founder.sign(&create_message),
            )
            .unwrap();

        let admitted_at = at.saturating_add(1);
        let next_sequence = founder_control.sequence().saturating_add(1);
        let proof_message = network_control::node_admission_message(
            &founder_awe_id,
            centre_id,
            &follower.public.public_key,
            next_sequence,
            admitted_at,
        )
        .unwrap();
        let admit_node = NetworkAction::AdmitNode {
            centre_id: centre_id.into(),
            public_key: follower.public.public_key,
            proof_signature: follower.sign(&proof_message),
        };
        let admission_message = founder_control
            .signing_message(&admit_node, admitted_at)
            .unwrap();
        founder_control
            .apply_signed(
                &founder,
                &admit_node,
                admitted_at,
                admitted_at,
                &founder.sign(&admission_message),
            )
            .unwrap();

        let founder_snapshot_path = founder_dir.join("network-control.json");
        let founder_checkpoint_path = founder_dir.join("network-control.checkpoint.json");
        network_control::save(&founder_snapshot_path, &founder_control, &founder).unwrap();
        let snapshot_bytes = network_control::read_snapshot_bytes(&founder_snapshot_path).unwrap();
        let verified = network_control::load_verified_snapshot_bytes(
            &snapshot_bytes,
            &founder.public.public_key,
        )
        .unwrap();
        let messages = network_control_sync::chunk_snapshot(
            &snapshot_bytes,
            verified.sequence(),
            verified.digest(),
        )
        .unwrap();
        let payloads = messages
            .iter()
            .map(network_control_sync::encode)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        let follower_id = *follower.public.awe_id.as_bytes();
        let founder_public_key = founder.public.public_key;
        let follower_public_key = follower.public.public_key;
        let founder_address = reserve_address().await;
        let follower_address = reserve_address().await;
        let founder_node = Node::new(founder, founder_address);
        let follower_node = Node::new(follower, follower_address);

        let founder_state: NetworkControlState = Arc::new(Mutex::new(founder_control.clone()));
        let follower_state: NetworkControlState = Arc::new(Mutex::new(
            NetworkControlPlane::bootstrap_pending(&founder_public_key, at),
        ));
        install_network_peer_admission(&founder_node, founder_state.clone()).unwrap();
        install_network_peer_admission(&follower_node, follower_state.clone()).unwrap();

        let founder_ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let follower_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let policy: PolicyState = Arc::new(Mutex::new(NetworkPolicy::default()));
        let acknowledgements: NetworkControlSyncAcks = Arc::new(Mutex::new(
            network_control_sync::SnapshotAckTracker::default(),
        ));
        acknowledgements.lock().unwrap().begin_transfer(
            follower_id,
            verified.sequence(),
            verified.digest(),
        );

        let follower_snapshot_path = follower_dir.join("network-control.json");
        let follower_checkpoint_path = follower_dir.join("network-control.checkpoint.json");
        spawn_headless_network_control_dispatcher(HeadlessNetworkControlSync {
            node: founder_node.clone(),
            snapshot_path: founder_snapshot_path.clone(),
            checkpoint_path: founder_checkpoint_path,
            trusted_founder_public_key: founder_public_key,
            control: founder_state,
            ready: founder_ready,
            policy: policy.clone(),
            acknowledgements: acknowledgements.clone(),
        });
        spawn_headless_network_control_dispatcher(HeadlessNetworkControlSync {
            node: follower_node.clone(),
            snapshot_path: follower_snapshot_path.clone(),
            checkpoint_path: follower_checkpoint_path.clone(),
            trusted_founder_public_key: founder_public_key,
            control: follower_state.clone(),
            ready: follower_ready.clone(),
            policy,
            acknowledgements: acknowledgements.clone(),
        });

        let founder_listener_node = founder_node.clone();
        let founder_listener = tokio::spawn(async move {
            founder_listener_node.listen().await.unwrap();
        });
        let follower_listener_node = follower_node.clone();
        let follower_listener = tokio::spawn(async move {
            follower_listener_node.listen().await.unwrap();
        });
        wait_for_listener(founder_address).await;
        wait_for_listener(follower_address).await;

        let connected = founder_node.bootstrap(&[follower_address]).await.unwrap();
        assert!(
            connected > 0,
            "Founder could not connect to the admitted follower"
        );
        let receipts = founder_node
            .send_to_peer_confirmed_batch(&follower_id, NETWORK_CONTROL_SYNC_STREAM, payloads)
            .await
            .unwrap();
        assert_eq!(receipts.len(), messages.len());

        let bootstrap_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !follower_ready.load(std::sync::atomic::Ordering::Acquire) {
            assert!(
                tokio::time::Instant::now() < bootstrap_deadline,
                "headless follower did not durably bootstrap Network Control"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let acknowledgement_deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let acknowledgement_status = loop {
            if let Some(status) = acknowledgements.lock().unwrap().status_for(
                &follower_id,
                verified.sequence(),
                &verified.digest(),
            ) {
                break Some(status);
            }
            assert!(
                tokio::time::Instant::now() < acknowledgement_deadline,
                "Founder did not accept the follower's application ACK"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        assert!(matches!(
            acknowledgement_status,
            Some(SnapshotAckStatus::Applied)
        ));

        let follower_control = network_control::load_verified_with_checkpoint(
            &follower_snapshot_path,
            &follower_checkpoint_path,
            &founder_public_key,
            follower_node.identity.as_ref(),
            false,
        )
        .unwrap();
        assert_eq!(follower_control.sequence(), verified.sequence());
        assert!(follower_control.is_node_admitted(&follower_awe_id, &follower_public_key));
        assert_eq!(
            follower_state.lock().unwrap().sequence(),
            verified.sequence()
        );

        founder_listener.abort();
        follower_listener.abort();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn account_root_persists_and_corrupt_file_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("awenet-account-root-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("account-root.json");
        let first = load_or_create_account_root(&path).unwrap();
        let second = load_or_create_account_root(&path).unwrap();
        assert_eq!(first.public.public_key, second.public.public_key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        fs::write(&path, b"{not json").unwrap();
        let err = match load_or_create_account_root(&path) {
            Ok(_) => panic!("corrupt root must fail"),
            Err(e) => e,
        };
        assert!(err.contains("refusing to replace"), "{err}");
        // Corrupt file untouched: no silent re-mint.
        assert_eq!(fs::read(&path).unwrap(), b"{not json");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_aggregation_response_is_linked_local_only() {
        let root = Identity::generate(Username::new("account-root".to_string()).unwrap());
        let node = Identity::generate(Username::new("awenet-peer".to_string()).unwrap());
        let state: AccountRootState = Arc::new(Ok(root));
        let (status, body) = account_aggregation_response(&state, &node, 1_800_000_000);
        assert_eq!(status, "200 OK");
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["status"], "linked-local-only");
        assert_eq!(value["enrollments"].as_array().unwrap().len(), 1);
        assert!(value.get("authenticated").is_none());
        let bad: AccountRootState = Arc::new(Err("corrupt".to_string()));
        let (status, _) = account_aggregation_response(&bad, &node, 1_800_000_000);
        assert_eq!(status, "500 Internal Server Error");
        assert_eq!(
            allowed_methods_for_path("/api/account/aggregation"),
            Some("GET")
        );
    }

    #[test]
    fn account_enrollment_endpoints_round_trip_and_fail_closed() {
        use awep2p_core::account_aggregation::{
            create_enrollment_bundle, create_enrollment_invite,
        };
        use awep2p_core::peer_identity::{
            base64url_nopad, build_announcement, identity_id_for, iso8601_utc, ANNOUNCEMENT_NOTE,
        };
        let now = 1_800_000_000;
        let root = Identity::generate(Username::new("account-root".to_string()).unwrap());
        let node = Identity::generate(Username::new("awenet-peer".to_string()).unwrap());
        let aweos = Identity::generate(Username::new("aweos-device".to_string()).unwrap());
        let state: AccountRootState = Arc::new(Ok(root));
        // Holder: invite AWEOS.
        let (status, body) = account_enrollment_invite_response(
            &state,
            &node,
            &serde_json::json!({"project": "AWEOS"}),
            now,
        );
        assert_eq!(status, "200 OK", "{body}");
        let wrapper: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(wrapper["approval"], "not-approved");
        let invite = wrapper["invite"].clone();
        let holder = wrapper["holder_enrollment"].clone();
        assert_eq!(invite["project"], "AWEOS");
        assert_eq!(holder["project"], "AWENET");
        // Inviting AWENET itself / unknown fields fail closed.
        let (status, _) = account_enrollment_invite_response(
            &state,
            &node,
            &serde_json::json!({"project": "AWENET"}),
            now,
        );
        assert_eq!(status, "400 Bad Request");
        let (status, _) = account_enrollment_invite_response(
            &state,
            &node,
            &serde_json::json!({"project": "AWEOS", "approved": true}),
            now,
        );
        assert_eq!(status, "400 Bad Request");
        // Invited AWEOS bundles (core producer logic), holder assembles.
        let identity_id = identity_id_for(&aweos.public.public_key);
        let nonce = base64url_nopad(&[7u8; 32]);
        let payload = [
            "33id-peer-announcement-v1".to_string(),
            identity_id.clone(),
            "AWEOS".to_string(),
            "aweos-device".to_string(),
            "local-unapproved".to_string(),
            nonce.clone(),
            "aweos-device".to_string(),
            (now - 60).to_string(),
            (now + 3600).to_string(),
        ]
        .join("\n");
        let announcement = serde_json::json!({
            "version": 1, "kind": "33id-peer-identity-announcement",
            "algorithm": "Ed25519", "identityId": identity_id,
            "publicKey": base64url_nopad(&aweos.public.public_key),
            "project": "AWEOS", "subjectKind": "aweos-device",
            "status": "local-unapproved", "capabilities": ["aweos-device"],
            "nonce": nonce, "issuedAt": iso8601_utc(now - 60),
            "expiresAt": iso8601_utc(now + 3600),
            "issuedAtEpoch": now - 60, "expiresAtEpoch": now + 3600,
            "signature": base64url_nopad(&aweos.sign(payload.as_bytes())),
            "note": ANNOUNCEMENT_NOTE,
        });
        let bundle = create_enrollment_bundle(&aweos, &announcement, &invite, now).unwrap();
        let (status, body) = account_enrollment_assemble_response(
            &state,
            &serde_json::json!({
                "invite": invite, "bundle": bundle,
                "holder_enrollments": [holder],
            }),
            now,
        );
        assert_eq!(status, "200 OK", "{body}");
        let manifest: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(manifest["status"], "linked-local-only");
        let projects: Vec<&str> = manifest["enrollments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["project"].as_str().unwrap())
            .collect();
        assert_eq!(projects, vec!["AWENET", "AWEOS"]);
        // Invited side: an external root invites AWENET; this node
        // bundles with its covering announcement.
        let external = Identity::generate(Username::new("external-root".to_string()).unwrap());
        let ann = build_announcement(&node, &["storage"], now - 60, 3600).unwrap();
        let invite2 = create_enrollment_invite(&external, "AWENET", now, 1800).unwrap();
        let (status, body) = account_enrollment_bundle_response(
            &node,
            &serde_json::json!({"invite": invite2, "announcement": ann}),
            now,
        );
        assert_eq!(status, "200 OK", "{body}");
        let bundle2: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(bundle2["project"], "AWENET");
        assert_eq!(bundle2["status"], "linked-local-only");
        // Wrong-project invite and forged invite get no consent.
        let invite3 = create_enrollment_invite(&external, "AWEOS", now, 1800).unwrap();
        let (status, _) = account_enrollment_bundle_response(
            &node,
            &serde_json::json!({"invite": invite3, "announcement": ann}),
            now,
        );
        assert_eq!(status, "400 Bad Request");
        let mut forged = invite2.clone();
        forged["signature"] = serde_json::json!(base64url_nopad(&aweos.sign(b"forged")));
        let (status, _) = account_enrollment_bundle_response(
            &node,
            &serde_json::json!({"invite": forged, "announcement": ann}),
            now,
        );
        assert_eq!(status, "400 Bad Request");
        // Holder approval: this root approves exactly the assembled
        // manifest; consent is holder-approved-local-only and a
        // second approval / unknown field fails closed.
        let (status, body) = account_holder_consent_response(
            &state,
            &serde_json::json!({"manifest": manifest}),
            now,
        );
        assert_eq!(status, "200 OK", "{body}");
        let approved: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(approved["status"], "linked-local-only");
        assert_eq!(
            approved["holderConsent"]["status"],
            "holder-approved-local-only"
        );
        assert_eq!(
            approved["holderConsent"]["approvedProjects"],
            serde_json::json!(["AWENET", "AWEOS"])
        );
        let (status, _) = account_holder_consent_response(
            &state,
            &serde_json::json!({"manifest": approved}),
            now,
        );
        assert_eq!(status, "400 Bad Request");
        let (status, _) = account_holder_consent_response(
            &state,
            &serde_json::json!({"manifest": manifest, "approved": true}),
            now,
        );
        assert_eq!(status, "400 Bad Request");
        for path in [
            "/api/account/enrollment/invite",
            "/api/account/enrollment/bundle",
            "/api/account/enrollment/assemble",
            "/api/account/holder-consent",
        ] {
            assert_eq!(allowed_methods_for_path(path), Some("POST"), "{path}");
        }
    }
}

#[cfg(test)]
mod site_cleanup_pending_tests {
    use super::{site_api_list, AweHost, HostPolicy, HostState, Identity, UserRegistry, Username};
    use std::sync::{Arc, Mutex};

    #[test]
    fn site_list_reports_cleanup_pending_when_a_manifest_is_invalid() {
        let root =
            std::env::temp_dir().join(format!("awe-node-site-list-gc-{}", std::process::id()));
        let owner = Identity::generate(Username::new("site-list-owner").unwrap());
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let file = host
            .publish_file("/index.html", b"site list", "text/html")
            .unwrap();
        let manifest = host
            .publish_manifest("site-list.awe", 1, &owner, vec![file])
            .unwrap();
        host.save_manifest(&manifest).unwrap();
        std::fs::write(host.manifest_path("broken-site-list.awe"), b"{invalid").unwrap();
        drop(host);

        let reopened = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        assert!(reopened.cleanup_pending());
        let state: HostState = Arc::new(Mutex::new(reopened));
        let registry = UserRegistry::new(&owner, 1);
        let account = registry
            .get(&owner.public.awe_id.to_hex())
            .expect("founder account")
            .clone();
        let (status, _, body) = site_api_list(&state, &owner, &account);
        assert_eq!(status, "500 Internal Server Error");
        let response: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(response["cleanup_pending"], true);

        let _ = std::fs::remove_dir_all(root);
    }
    #[test]
    fn storage_manifest_path_rejects_traversal_and_bad_ids() {
        let dir = std::path::Path::new("/data/storage/manifests");
        let good = "a".repeat(64);
        assert_eq!(
            super::storage_manifest_path(dir, &good),
            Some(dir.join(format!("{good}.json")))
        );
        // Uppercase hex normalizes to the lowercase name put writes.
        assert_eq!(
            super::storage_manifest_path(dir, &"AB".repeat(32)),
            Some(dir.join(format!("{}.json", "ab".repeat(32))))
        );
        for bad in [
            "../secret",
            "..%2f..%2fsecret",
            "a/b",
            "",
            &"a".repeat(63),
            &"a".repeat(65),
            &"g".repeat(64),
            &format!("{}.json", "a".repeat(64)),
        ] {
            assert_eq!(super::storage_manifest_path(dir, bad), None, "{bad}");
        }
    }

    fn replicated_manifest_json(file_id: &[u8; 32]) -> String {
        let hashes: Vec<String> = (0..12).map(|i| format!("{:064x}", i + 1)).collect();
        let placements: Vec<serde_json::Value> = (0..12)
            .map(|i| {
                serde_json::json!({"shard_index": i, "nodes": ["uid-awe-msg-00000001-00000002"]})
            })
            .collect();
        serde_json::json!({
            "version": 1,
            "file_id": hex::encode(file_id),
            "filename": "a.bin",
            "original_size": 1024,
            "shards": 12,
            "data_shards": 8,
            "parity_shards": 4,
            "replicas": 3,
            "shard_hashes": hashes,
            "placements": placements,
            "placements_confirmed": [{"shard": 0, "node": "uid-awe-msg-00000001-00000002"}],
            "injected_field": {"nested": "must be stripped"},
        })
        .to_string()
    }

    #[test]
    fn replicated_manifest_import_is_validated_sanitized_and_never_overwrites() {
        use super::{import_replicated_manifest, ManifestImport, StorageManifestTransfer};
        let dir =
            std::env::temp_dir().join(format!("awenet-manifest-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file_id = [7u8; 32];
        let transfer =
            StorageManifestTransfer::new([9; 32], file_id, replicated_manifest_json(&file_id));
        assert_eq!(
            import_replicated_manifest(&dir, &transfer).unwrap(),
            ManifestImport::Stored
        );
        let stored: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join(format!("{}.json", hex::encode(file_id)))).unwrap(),
        )
        .unwrap();
        assert_eq!(stored["filename"], "a.bin");
        assert_eq!(stored["replicated_from"], hex::encode([9u8; 32]));
        // Sender's ACK evidence is reported-only, never local confirmation.
        assert_eq!(stored["placements_confirmed"].as_array().unwrap().len(), 0);
        assert_eq!(
            stored["placements_confirmed_reported"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(stored.get("injected_field").is_none());

        // Second import (even with different content) never overwrites.
        let mut other: serde_json::Value =
            serde_json::from_str(&replicated_manifest_json(&file_id)).unwrap();
        other["filename"] = serde_json::json!("evil.bin");
        let transfer2 = StorageManifestTransfer::new([8; 32], file_id, other.to_string());
        assert_eq!(
            import_replicated_manifest(&dir, &transfer2).unwrap(),
            ManifestImport::AlreadyPresent
        );
        let stored: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join(format!("{}.json", hex::encode(file_id)))).unwrap(),
        )
        .unwrap();
        assert_eq!(stored["filename"], "a.bin");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicated_manifest_import_rejects_malformed_manifests() {
        use super::{import_replicated_manifest, StorageManifestTransfer};
        let dir =
            std::env::temp_dir().join(format!("awenet-manifest-import-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file_id = [7u8; 32];
        let base: serde_json::Value =
            serde_json::from_str(&replicated_manifest_json(&file_id)).unwrap();
        let cases: Vec<serde_json::Value> = vec![
            // Shard counts inconsistent.
            {
                let mut m = base.clone();
                m["data_shards"] = serde_json::json!(9);
                m
            },
            // Wrong number of shard hashes.
            {
                let mut m = base.clone();
                m["shard_hashes"] = serde_json::json!(["a".repeat(64)]);
                m
            },
            // Non-hex shard hash.
            {
                let mut m = base.clone();
                m["shard_hashes"][0] = serde_json::json!("z".repeat(64));
                m
            },
            // Path-like filename.
            {
                let mut m = base.clone();
                m["filename"] = serde_json::json!("../evil");
                m
            },
            // No placement plan at all.
            {
                let mut m = base.clone();
                m.as_object_mut().unwrap().remove("placements");
                m
            },
            // Placement for a shard that does not exist.
            {
                let mut m = base.clone();
                m["placements"][0]["shard_index"] = serde_json::json!(12);
                m
            },
            // Wrong manifest version.
            {
                let mut m = base.clone();
                m["version"] = serde_json::json!(2);
                m
            },
        ];
        for (index, manifest) in cases.into_iter().enumerate() {
            let transfer = StorageManifestTransfer::new([9; 32], file_id, manifest.to_string());
            assert!(
                import_replicated_manifest(&dir, &transfer).is_err(),
                "case {index} must be rejected"
            );
            assert!(
                !dir.join(format!("{}.json", hex::encode(file_id))).exists(),
                "case {index} must not persist anything"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_ack_reports_import_outcome_bound_to_transfer() {
        use super::{
            manifest_ack_for_import, ManifestAckStatus, ManifestImport, StorageManifestTransfer,
        };
        let file_id = [7u8; 32];
        let transfer =
            StorageManifestTransfer::new([9; 32], file_id, replicated_manifest_json(&file_id));
        let accepted = manifest_ack_for_import([3; 32], &transfer, Ok(ManifestImport::Stored));
        assert_eq!(accepted.status, ManifestAckStatus::Accepted);
        assert!(accepted.is_confirmation());
        assert!(accepted.verify().is_ok());
        assert_eq!(accepted.sender, [3; 32]);
        assert_eq!(
            accepted.manifest_hash,
            *blake3::hash(transfer.manifest_json.as_bytes()).as_bytes()
        );
        let present =
            manifest_ack_for_import([3; 32], &transfer, Ok(ManifestImport::AlreadyPresent));
        assert_eq!(present.status, ManifestAckStatus::AlreadyPresent);
        assert!(present.is_confirmation());
        let full = manifest_ack_for_import([3; 32], &transfer, Ok(ManifestImport::StoreFull));
        assert_eq!(full.status, ManifestAckStatus::Rejected);
        assert!(!full.is_confirmation());
        assert!(full.verify().is_ok());
        // Import errors become bounded, control-free rejection reasons.
        let rejected = manifest_ack_for_import(
            [3; 32],
            &transfer,
            Err(format!("bad\nmanifest {}", "x".repeat(1000))),
        );
        assert_eq!(rejected.status, ManifestAckStatus::Rejected);
        assert!(rejected.verify().is_ok());
        assert!(!rejected.reason.contains('\n'));
        assert!(rejected.reason.len() <= super::MAX_MANIFEST_ACK_REASON_BYTES);
    }

    #[test]
    fn manifest_ack_wait_records_only_matching_peer_ack() {
        use super::{
            manifest_ack_answer, manifest_ack_key, record_manifest_ack, register_manifest_ack_wait,
            ManifestAckStatus, ManifestAckWait, StorageManifestAck,
        };
        use std::collections::BTreeMap;
        let peer = [3u8; 32];
        let file_id = [7u8; 32];
        let hash = [5u8; 32];
        let key = manifest_ack_key(&peer, &file_id, &hash);
        let mut pending: BTreeMap<super::ManifestAckKey, (u64, ManifestAckWait)> = BTreeMap::new();
        // An ACK with no registered wait is dropped, never stored.
        let ack = StorageManifestAck::new(
            peer,
            file_id,
            hash,
            ManifestAckStatus::Accepted,
            String::new(),
        );
        assert!(!record_manifest_ack(&mut pending, ack.clone(), &peer, 100));
        assert!(pending.is_empty());

        assert!(register_manifest_ack_wait(&mut pending, key.clone(), 100));
        // Wrong transport sender, wrong manifest hash, and a claimed sender
        // that is not the transport sender never answer the wait.
        assert!(!record_manifest_ack(
            &mut pending,
            ack.clone(),
            &[4; 32],
            101
        ));
        let wrong_hash = StorageManifestAck::new(
            peer,
            file_id,
            [6; 32],
            ManifestAckStatus::Accepted,
            String::new(),
        );
        assert!(!record_manifest_ack(&mut pending, wrong_hash, &peer, 101));
        let forged = StorageManifestAck::new(
            [4; 32],
            file_id,
            hash,
            ManifestAckStatus::Accepted,
            String::new(),
        );
        assert!(!record_manifest_ack(&mut pending, forged, &peer, 101));
        assert!(manifest_ack_answer(&pending, &key).is_none());

        // The matching ACK answers the wait; a duplicate cannot overwrite.
        assert!(record_manifest_ack(&mut pending, ack.clone(), &peer, 102));
        assert_eq!(manifest_ack_answer(&pending, &key), Some(ack.clone()));
        let duplicate = StorageManifestAck::new(
            peer,
            file_id,
            hash,
            ManifestAckStatus::Rejected,
            "late rejection".into(),
        );
        assert!(!record_manifest_ack(&mut pending, duplicate, &peer, 103));
        assert_eq!(manifest_ack_answer(&pending, &key), Some(ack));

        // Re-registering replaces the stale answer: a new send needs a
        // fresh ACK before it may be reported confirmed.
        assert!(register_manifest_ack_wait(&mut pending, key.clone(), 104));
        assert!(manifest_ack_answer(&pending, &key).is_none());
    }

    #[test]
    fn manifest_ack_wait_map_is_bounded() {
        use super::{manifest_ack_key, register_manifest_ack_wait, ManifestAckWait};
        use std::collections::BTreeMap;
        let mut pending: BTreeMap<super::ManifestAckKey, (u64, ManifestAckWait)> = BTreeMap::new();
        for i in 0..super::MAX_PENDING_MANIFEST_ACKS {
            let mut peer = [0u8; 32];
            peer[..2].copy_from_slice(&(i as u16).to_be_bytes());
            assert!(register_manifest_ack_wait(
                &mut pending,
                manifest_ack_key(&peer, &[7; 32], &[5; 32]),
                100,
            ));
        }
        assert_eq!(pending.len(), super::MAX_PENDING_MANIFEST_ACKS);
        // A new wait beyond the bound is refused (caller sends unconfirmed);
        // joining an existing wait still succeeds.
        assert!(!register_manifest_ack_wait(
            &mut pending,
            manifest_ack_key(&[9; 32], &[7; 32], &[5; 32]),
            100,
        ));
        let existing = manifest_ack_key(&[0; 32], &[7; 32], &[5; 32]);
        assert!(register_manifest_ack_wait(&mut pending, existing, 100));
    }

    #[tokio::test]
    async fn manifest_ack_wait_times_out_without_ack() {
        use super::{
            manifest_ack_key, record_manifest_ack, register_manifest_ack_wait,
            wait_for_manifest_ack, ManifestAckStatus, PendingManifestAcks, StorageManifestAck,
        };
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex};
        let peer = [3u8; 32];
        let key = manifest_ack_key(&peer, &[7; 32], &[5; 32]);
        let pending: PendingManifestAcks = Arc::new(Mutex::new(BTreeMap::new()));
        assert!(register_manifest_ack_wait(
            &mut pending.lock().unwrap(),
            key.clone(),
            super::now_unix(),
        ));
        // No ACK (e.g. an older peer): bounded wait expires unconfirmed.
        let timed_out =
            wait_for_manifest_ack(&pending, &key, std::time::Duration::from_millis(60)).await;
        assert!(timed_out.is_none());
        // Once the peer ACKs, the same wait resolves with that ACK.
        let ack = StorageManifestAck::new(
            peer,
            [7; 32],
            [5; 32],
            ManifestAckStatus::AlreadyPresent,
            String::new(),
        );
        assert!(record_manifest_ack(
            &mut pending.lock().unwrap(),
            ack.clone(),
            &peer,
            super::now_unix(),
        ));
        let answered =
            wait_for_manifest_ack(&pending, &key, std::time::Duration::from_millis(60)).await;
        assert_eq!(answered, Some(ack));
    }

    #[test]
    fn storage_manifest_export_is_real_bounded_and_honest() {
        use serde_json::json;
        use std::fs;
        let dir =
            std::env::temp_dir().join(format!("awenet-manifest-export-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        // Missing directory: honest empty export.
        let empty = super::storage_manifest_export(&dir);
        assert_eq!(empty["count"], 0);
        assert_eq!(empty["invalid"], 0);
        assert_eq!(empty["truncated"], false);

        fs::create_dir_all(&dir).unwrap();
        let id_a = "a".repeat(64);
        let id_b = "b".repeat(64);
        let id_c = "c".repeat(64);
        fs::write(
            dir.join(format!("{id_a}.json")),
            json!({"file_id": id_a, "filename": "a.bin", "original_size": 10,
                   "shards": 12, "confirmed_remote": 3,
                   "placements_confirmed": [{"shard": 0}]})
            .to_string(),
        )
        .unwrap();
        // Unparseable and file_id-mismatched entries count as invalid.
        fs::write(dir.join(format!("{id_b}.json")), "not json").unwrap();
        fs::write(
            dir.join(format!("{id_c}.json")),
            json!({"file_id": id_a}).to_string(),
        )
        .unwrap();
        // Non-manifest names are ignored entirely.
        fs::write(dir.join("notes.txt"), "x").unwrap();
        fs::write(dir.join("short.json"), "{}").unwrap();

        let export = super::storage_manifest_export(&dir);
        assert_eq!(export["count"], 1);
        assert_eq!(export["invalid"], 2);
        assert_eq!(export["manifests"][0]["file_id"], id_a);
        assert_eq!(export["manifests"][0]["filename"], "a.bin");
        assert_eq!(export["manifests"][0]["placements_confirmed"], 1);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod pending_bounds_tests {
    use super::{insert_pending_bounded, MAX_PENDING_ACKS, MAX_PENDING_SHARDS};
    use std::collections::BTreeMap;

    #[test]
    fn bounded_insert_stores_until_the_cap_then_rejects() {
        let mut pending: BTreeMap<[u8; 16], u32> = BTreeMap::new();
        assert!(insert_pending_bounded(&mut pending, [1u8; 16], 10, 2));
        assert!(insert_pending_bounded(&mut pending, [2u8; 16], 20, 2));
        // Full: a new request ID is dropped, waiting entries are not evicted.
        assert!(!insert_pending_bounded(&mut pending, [3u8; 16], 30, 2));
        assert_eq!(pending.len(), 2);
        assert_eq!(pending.get(&[1u8; 16]), Some(&10));
        assert_eq!(pending.get(&[2u8; 16]), Some(&20));
    }

    #[test]
    fn bounded_insert_keeps_first_response_for_duplicate_id() {
        let mut pending: BTreeMap<[u8; 16], u32> = BTreeMap::new();
        assert!(insert_pending_bounded(&mut pending, [7u8; 16], 1, 4));
        assert!(!insert_pending_bounded(&mut pending, [7u8; 16], 2, 4));
        assert_eq!(pending.get(&[7u8; 16]), Some(&1));
    }

    #[test]
    fn expired_pending_responses_are_pruned_fresh_ones_kept() {
        // Regression: the bounded correlation maps had no expiry at all.
        // A response arriving after its waiter timed out (or a push ACK,
        // which has no waiter) stayed forever, so 4096 stray ACKs / 256
        // late shard transfers permanently filled the maps and every
        // later legitimate response was dropped until restart.
        let mut pending: BTreeMap<[u8; 16], (u64, u32)> = BTreeMap::new();
        assert!(insert_pending_bounded(
            &mut pending,
            [1u8; 16],
            (100, 10),
            2
        ));
        assert!(insert_pending_bounded(
            &mut pending,
            [2u8; 16],
            (129, 20),
            2
        ));
        // Full of stale entries: a fresh response is refused...
        assert!(!insert_pending_bounded(
            &mut pending,
            [3u8; 16],
            (131, 30),
            2
        ));
        // ...until expiry pruning reclaims the entry older than the TTL.
        // Boundary: exactly TTL seconds old is still kept.
        assert_eq!(super::prune_expired_pending(&mut pending, 130, 30), 0);
        assert_eq!(super::prune_expired_pending(&mut pending, 131, 30), 1);
        assert_eq!(pending.get(&[2u8; 16]), Some(&(129, 20)));
        assert!(insert_pending_bounded(
            &mut pending,
            [3u8; 16],
            (131, 30),
            2
        ));
        // A clock step backwards must not prune fresh entries.
        assert_eq!(super::prune_expired_pending(&mut pending, 50, 30), 0);
        assert_eq!(pending.len(), 2);
    }

    #[test]
    fn ack_gate_requires_waiting_non_download_request_from_expected_peer() {
        // Regression: the dispatcher inserted every well-formed ACK into
        // PendingAcks, including arbitrary unknown request IDs, so any
        // peer could fill the bounded map with junk that no consumer
        // would ever remove. Only an ACK that could still validate
        // against the tracker may occupy correlation capacity.
        let tracker = push_tracker();
        let peer = [3u8; 32];
        let request_id = super::tracked_push_request_id(&tracker, &peer, [7u8; 32], 5, b"shard")
            .expect("tracker issues push id");
        let sender = hex::encode(peer);
        assert!(super::ack_is_expected(&tracker, &request_id, &sender));
        // Unknown ID, wrong peer: never inserted.
        assert!(!super::ack_is_expected(&tracker, &[9u8; 16], &sender));
        assert!(!super::ack_is_expected(
            &tracker,
            &request_id,
            &hex::encode([4u8; 32])
        ));
        // Once withdrawn/consumed it is no longer expected.
        assert!(super::cancel_tracked_request(&tracker, &request_id));
        assert!(!super::ack_is_expected(&tracker, &request_id, &sender));
        // A Download request expects shard bytes, never a durable ACK.
        let download_id = tracker
            .lock()
            .unwrap()
            .open(
                super::now_unix(),
                super::DEFAULT_REQUEST_TTL_TICKS,
                &sender,
                super::PendingOperation::Download,
                [7u8; 32],
                5,
                [1u8; 32],
            )
            .expect("open download")
            .request_id
            .0;
        assert!(!super::ack_is_expected(&tracker, &download_id, &sender));
    }

    fn download_tracker_and_transfer(
        now: u64,
    ) -> (
        super::PendingStorageTrackerState,
        String,
        super::StorageShardTransfer,
    ) {
        let tracker = push_tracker();
        let peer = [3u8; 32];
        let sender = hex::encode(peer);
        let payload = b"shard-bytes".to_vec();
        let hash = *blake3::hash(&payload).as_bytes();
        let request_id = tracker
            .lock()
            .unwrap()
            .open(
                now,
                600,
                &sender,
                super::PendingOperation::Download,
                [7u8; 32],
                5,
                hash,
            )
            .expect("open download")
            .request_id
            .0;
        let transfer =
            super::StorageShardTransfer::new(request_id, peer, [7u8; 32], 5, 12, 11, payload);
        (tracker, sender, transfer)
    }

    fn fill_pending_shards(pending: &super::PendingShards, inserted_at: u64, avoid: [u8; 16]) {
        let mut map = pending.lock().unwrap();
        for i in 0..MAX_PENDING_SHARDS {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&(i as u16).to_be_bytes());
            if id == avoid {
                id[15] ^= 0xff;
            }
            let dummy =
                super::StorageShardTransfer::new(id, [3u8; 32], [7u8; 32], 5, 12, 1, vec![1]);
            assert!(insert_pending_bounded(
                &mut map,
                id,
                (inserted_at, dummy),
                MAX_PENDING_SHARDS
            ));
        }
        assert_eq!(map.len(), MAX_PENDING_SHARDS);
    }

    #[test]
    fn full_pending_shards_neither_consumes_request_nor_drops_transfer() {
        // Regression: the dispatcher consumed the one-use Download
        // request via record_transfer before inserting into the bounded
        // PendingShards map. When the map was full the shard was dropped
        // undelivered and unstored, and no retransmit could ever match
        // the already-consumed request.
        let (tracker, sender, transfer) = download_tracker_and_transfer(1_000);
        let request_id = transfer.request_id;
        let pending: super::PendingShards =
            std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        fill_pending_shards(&pending, 1_000, request_id);

        let handed_back =
            super::correlate_shard_transfer(&pending, &tracker, transfer, &sender, 1_001)
                .expect("undeliverable transfer is handed back for the upload path");
        assert_eq!(handed_back.request_id, request_id);
        // Not consumed: a retransmit can still satisfy the waiter.
        assert_eq!(tracker.lock().unwrap().waiting_count(), 1);
        assert_eq!(pending.lock().unwrap().len(), MAX_PENDING_SHARDS);

        // Once a slot frees, the same transfer correlates and is queued.
        pending.lock().unwrap().pop_first();
        assert!(
            super::correlate_shard_transfer(&pending, &tracker, handed_back, &sender, 1_002)
                .is_none()
        );
        assert_eq!(tracker.lock().unwrap().waiting_count(), 0);
        let queued = pending.lock().unwrap();
        assert_eq!(
            queued.get(&request_id).map(|(_, t)| t.payload.clone()),
            Some(b"shard-bytes".to_vec())
        );
    }

    #[test]
    fn expired_pending_shards_do_not_block_correlation() {
        // A map full of entries past the response TTL must make room by
        // pruning, not refuse a fresh legitimate response.
        let (tracker, sender, transfer) = download_tracker_and_transfer(1_000);
        let request_id = transfer.request_id;
        let pending: super::PendingShards =
            std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        fill_pending_shards(&pending, 1_000, request_id);

        assert!(super::correlate_shard_transfer(
            &pending,
            &tracker,
            transfer,
            &sender,
            1_000 + super::PENDING_RESPONSE_TTL_SECS + 1
        )
        .is_none());
        assert_eq!(tracker.lock().unwrap().waiting_count(), 0);
        let queued = pending.lock().unwrap();
        assert_eq!(queued.len(), 1);
        assert!(queued.contains_key(&request_id));
    }

    #[test]
    fn uncorrelated_transfer_is_handed_back_untouched() {
        // Unknown ID (ordinary inbound upload) and wrong-peer responses
        // keep the existing fall-through semantics: handed back for the
        // upload path, tracker and pending map untouched.
        let (tracker, sender, transfer) = download_tracker_and_transfer(1_000);
        let pending: super::PendingShards =
            std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));

        let handed_back = super::correlate_shard_transfer(
            &pending,
            &tracker,
            transfer,
            &hex::encode([4u8; 32]),
            1_001,
        )
        .expect("wrong-peer transfer is handed back");
        assert_eq!(tracker.lock().unwrap().waiting_count(), 1);
        assert!(pending.lock().unwrap().is_empty());

        // The legitimate response from the expected peer still correlates.
        assert!(
            super::correlate_shard_transfer(&pending, &tracker, handed_back, &sender, 1_002)
                .is_none()
        );
        assert_eq!(tracker.lock().unwrap().waiting_count(), 0);
        assert_eq!(pending.lock().unwrap().len(), 1);
    }

    #[test]
    fn pending_caps_are_finite_and_shards_tighter_than_acks() {
        assert_eq!(MAX_PENDING_ACKS, 4096);
        assert_eq!(MAX_PENDING_SHARDS, 256);
        const {
            assert!(MAX_PENDING_SHARDS < MAX_PENDING_ACKS);
        }
    }

    fn push_tracker() -> super::PendingStorageTrackerState {
        std::sync::Arc::new(std::sync::Mutex::new(super::PendingStorageTracker::new()))
    }

    #[test]
    fn push_request_ids_are_unique_for_identical_pushes() {
        // Regression: the old ID was blake3(file:shard:now_unix), so two
        // pushes of the same shard in the same second collided and anyone
        // knowing the file and approximate time could predict the ID.
        let tracker = push_tracker();
        let peer = [3u8; 32];
        let file_id = [7u8; 32];
        let a = super::tracked_push_request_id(&tracker, &peer, file_id, 5, b"shard-bytes")
            .expect("tracker issues first push id");
        let b = super::tracked_push_request_id(&tracker, &peer, file_id, 5, b"shard-bytes")
            .expect("tracker issues second push id");
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 16]);
        // Neither ID equals the old timestamp derivation for nearby seconds.
        for delta in -2i64..=2 {
            let stamp = (super::now_unix() as i64 + delta).max(0) as u64;
            let legacy: [u8; 16] =
                blake3::hash(format!("{}:{}:{}", hex::encode(file_id), 5, stamp).as_bytes())
                    .as_bytes()[..16]
                    .try_into()
                    .unwrap();
            assert_ne!(a, legacy);
            assert_ne!(b, legacy);
        }
        assert_eq!(tracker.lock().unwrap().len(), 2);
    }

    #[test]
    fn push_request_id_correlates_durable_ack_one_use() {
        let tracker = push_tracker();
        let peer = [3u8; 32];
        let file_id = [7u8; 32];
        let payload = b"shard-bytes";
        let request_id = super::tracked_push_request_id(&tracker, &peer, file_id, 5, payload)
            .expect("tracker issues push id");
        let ack = super::StorageShardAck::new_durable(
            request_id,
            file_id,
            5,
            *blake3::hash(payload).as_bytes(),
        );
        let sender = hex::encode(peer);
        let mut guard = tracker.lock().unwrap();
        assert!(super::record_durable_ack(
            &mut guard,
            &request_id,
            &sender,
            &ack
        ));
        // One-use: replaying the same ACK is not fresh evidence.
        assert!(!super::record_durable_ack(
            &mut guard,
            &request_id,
            &sender,
            &ack
        ));
    }

    #[test]
    fn cancel_tracked_request_withdraws_unsent_push() {
        // Regression: serialization failure after the tracker issued a
        // request ID left the entry dangling until its deadline. The
        // pre-send failure paths now cancel it through this helper.
        let tracker = push_tracker();
        let peer = [3u8; 32];
        let file_id = [7u8; 32];
        let payload = b"shard-bytes";
        let request_id = super::tracked_push_request_id(&tracker, &peer, file_id, 5, payload)
            .expect("tracker issues push id");
        assert_eq!(tracker.lock().unwrap().waiting_count(), 1);

        assert!(super::cancel_tracked_request(&tracker, &request_id));
        assert_eq!(tracker.lock().unwrap().len(), 0);
        assert_eq!(tracker.lock().unwrap().waiting_count(), 0);
        // Idempotent, and an ACK for the withdrawn ID is not evidence.
        assert!(!super::cancel_tracked_request(&tracker, &request_id));
        let ack = super::StorageShardAck::new_durable(
            request_id,
            file_id,
            5,
            *blake3::hash(payload).as_bytes(),
        );
        let sender = hex::encode(peer);
        let mut guard = tracker.lock().unwrap();
        assert!(!super::record_durable_ack(
            &mut guard,
            &request_id,
            &sender,
            &ack
        ));
    }

    #[test]
    fn manifest_replication_targets_dedup_skip_local_and_unknown() {
        let mut peers = std::collections::BTreeMap::new();
        peers.insert("peer-a".to_string(), [1u8; 32]);
        peers.insert("peer-b".to_string(), [2u8; 32]);
        let nodes: Vec<String> = ["local", "peer-b", "peer-a", "peer-b", "ghost", "local"]
            .iter()
            .map(|n| n.to_string())
            .collect();
        let targets = super::manifest_replication_targets(&nodes, "local", &peers);
        assert_eq!(
            targets,
            vec![
                ("peer-b".to_string(), [2u8; 32]),
                ("peer-a".to_string(), [1u8; 32])
            ]
        );
        // Local-only plan: no targets, no invented replication.
        assert!(
            super::manifest_replication_targets(&["local".to_string()], "local", &peers).is_empty()
        );
    }

    #[test]
    fn storage_put_status_requires_confirmed_placements() {
        assert_eq!(super::storage_put_status(false, 0), "stored");
        // Transport-accepted but ACK-unconfirmed placements are unknown,
        // never plain "stored".
        assert_eq!(super::storage_put_status(false, 1), "stored_unconfirmed");
        assert_eq!(super::storage_put_status(false, 7), "stored_unconfirmed");
        // Hard errors dominate regardless of unconfirmed count.
        assert_eq!(super::storage_put_status(true, 0), "partial");
        assert_eq!(super::storage_put_status(true, 3), "partial");
    }

    #[test]
    fn storage_health_known_peer_is_not_an_available_shard() {
        let known: std::collections::BTreeSet<String> = ["node-a", "node-b", "node-c"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let planned = serde_json::json!([
            {"shard_index": 0, "nodes": ["node-a", "node-b", "node-c"]}
        ]);

        // All planned nodes are known peers, but no placement was ever
        // confirmed: not healthy. This was previously reported healthy.
        let unconfirmed = serde_json::json!({
            "replicas": 3,
            "placements_planned": planned,
            "placements_confirmed": []
        });
        assert!(!super::storage_manifest_is_healthy(&unconfirmed, &known));

        // No confirmation evidence at all (legacy manifest): fail closed.
        let legacy = serde_json::json!({"replicas": 3, "placements": planned});
        assert!(!super::storage_manifest_is_healthy(&legacy, &known));

        // Duplicate confirmations from one holder count once.
        let duplicated = serde_json::json!({
            "replicas": 3,
            "placements_planned": planned,
            "placements_confirmed": [
                {"shard": 0, "node": "node-a"},
                {"shard": 0, "node": "node-a"},
                {"shard": 0, "node": "node-a"}
            ]
        });
        assert!(!super::storage_manifest_is_healthy(&duplicated, &known));

        // Three distinct confirmed holders, all still known: healthy.
        let confirmed = serde_json::json!({
            "replicas": 3,
            "placements_planned": planned,
            "placements_confirmed": [
                {"shard": 0, "node": "node-a"},
                {"shard": 0, "node": "node-b"},
                {"shard": 0, "node": "node-c"}
            ]
        });
        assert!(super::storage_manifest_is_healthy(&confirmed, &known));

        // A confirmed holder that is no longer known does not count.
        let shrunk: std::collections::BTreeSet<String> =
            ["node-a", "node-b"].iter().map(|s| s.to_string()).collect();
        assert!(!super::storage_manifest_is_healthy(&confirmed, &shrunk));

        // An empty placement plan is not evidence of health.
        let empty = serde_json::json!({
            "replicas": 3,
            "placements_planned": [],
            "placements_confirmed": []
        });
        assert!(!super::storage_manifest_is_healthy(&empty, &known));
    }

    #[test]
    fn repair_availability_counts_only_confirmed_known_holders() {
        let known: std::collections::BTreeSet<String> = ["node-a", "node-b", "node-c"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // Planned + known is not availability: repair must not skip a shard
        // whose placements were never confirmed (the pre-fix repair cycle
        // counted exactly this as 3 available replicas).
        let unconfirmed = serde_json::json!({
            "placements": [{"shard_index": 0, "nodes": ["node-a", "node-b", "node-c"]}],
            "placements_confirmed": []
        });
        assert!(super::confirmed_holders(&unconfirmed, 0, &known).is_empty());

        // Duplicates count once, unknown holders and other shards' evidence
        // do not count, malformed entries are ignored.
        let mixed = serde_json::json!({
            "placements_confirmed": [
                {"shard": 0, "node": "node-a"},
                {"shard": 0, "node": "node-a"},
                {"shard": 0, "node": "node-gone"},
                {"shard": 1, "node": "node-b"},
                {"shard": "0", "node": "node-c"},
                {"node": "node-c"}
            ]
        });
        let holders = super::confirmed_holders(&mixed, 0, &known);
        assert_eq!(holders.len(), 1);
        assert!(holders.contains("node-a"));
    }

    #[test]
    fn record_confirmed_placement_dedups_and_creates_evidence() {
        // Legacy manifest without the evidence array: repair creates it.
        let mut legacy = serde_json::json!({"placements": []});
        assert!(super::record_confirmed_placement(&mut legacy, 2, "node-a"));
        assert!(!super::record_confirmed_placement(&mut legacy, 2, "node-a"));
        assert!(super::record_confirmed_placement(&mut legacy, 2, "node-b"));
        assert!(super::record_confirmed_placement(&mut legacy, 3, "node-a"));
        assert_eq!(
            legacy["placements_confirmed"].as_array().map(Vec::len),
            Some(3)
        );

        // Malformed (non-array) evidence carries no valid confirmations and
        // is replaced rather than silently keeping repair unrecorded.
        let mut malformed = serde_json::json!({"placements_confirmed": "yes"});
        assert!(super::record_confirmed_placement(
            &mut malformed,
            0,
            "node-a"
        ));
        assert_eq!(
            malformed["placements_confirmed"],
            serde_json::json!([{"shard": 0, "node": "node-a"}])
        );
    }

    #[test]
    fn repair_budget_bounds_remote_attempts_per_cycle() {
        let mut budget = super::RepairBudget::new();
        for _ in 0..super::MAX_REPAIR_REMOTE_ATTEMPTS_PER_CYCLE {
            assert!(budget.try_consume_remote_attempt());
        }
        // Exhausted budget stays exhausted; it never wraps or refills
        // inside a cycle.
        assert!(!budget.try_consume_remote_attempt());
        assert!(!budget.try_consume_remote_attempt());
    }

    #[test]
    fn repair_budget_refunds_pre_send_failures_within_cap() {
        // Regression: an attempt that failed before any send (tracker
        // full/poisoned, serialization error) consumed remote-attempt
        // budget even though no network wait was incurred, so purely
        // local failures could burn the whole cycle budget and starve
        // later manifests without one remote attempt being made.
        let mut budget = super::RepairBudget::new();
        for _ in 0..super::MAX_REPAIR_PRE_SEND_REFUNDS_PER_CYCLE {
            assert!(budget.try_consume_remote_attempt());
            assert!(budget.refund_pre_send_failure());
        }
        // Every refunded attempt is available again in full.
        for _ in 0..super::MAX_REPAIR_REMOTE_ATTEMPTS_PER_CYCLE {
            assert!(budget.try_consume_remote_attempt());
        }
        assert!(!budget.try_consume_remote_attempt());
    }

    #[test]
    fn repair_budget_pre_send_refunds_are_bounded() {
        // Refunds must not become an unbounded loop of their own: a full
        // tracker sweeps its whole table per failed open, so after the
        // per-cycle refund cap a pre-send failure consumes budget like
        // any other attempt. (A failed send is never refunded at all:
        // it may have blocked in connect/handshake.)
        let mut budget = super::RepairBudget::new();
        // A refund can never raise the budget above its initial size.
        assert!(!budget.refund_pre_send_failure());
        for _ in 0..super::MAX_REPAIR_PRE_SEND_REFUNDS_PER_CYCLE {
            assert!(budget.try_consume_remote_attempt());
            assert!(budget.refund_pre_send_failure());
        }
        assert!(budget.try_consume_remote_attempt());
        assert!(!budget.refund_pre_send_failure());
        // That last attempt stayed consumed: only MAX - 1 remain.
        for _ in 0..super::MAX_REPAIR_REMOTE_ATTEMPTS_PER_CYCLE - 1 {
            assert!(budget.try_consume_remote_attempt());
        }
        assert!(!budget.try_consume_remote_attempt());
        // Even an exhausted budget cannot be refilled past the cap.
        assert!(!budget.refund_pre_send_failure());
        assert!(!budget.try_consume_remote_attempt());
    }

    #[test]
    fn repair_manifest_window_rotates_and_caps() {
        let paths: Vec<std::path::PathBuf> = (0..200)
            .map(|i| std::path::PathBuf::from(format!("m{i:03}.json")))
            .collect();
        let first = super::repair_manifest_window(paths.clone(), 0);
        assert_eq!(first.len(), super::MAX_REPAIR_MANIFESTS_PER_CYCLE);
        assert_eq!(first[0], std::path::PathBuf::from("m000.json"));
        // Later cycles reach manifests beyond the first window, and the
        // rotation wraps instead of running off the end.
        let second = super::repair_manifest_window(paths.clone(), 1);
        assert_eq!(second[0], std::path::PathBuf::from("m064.json"));
        let wrapped = super::repair_manifest_window(paths, 4);
        assert_eq!(wrapped[0], std::path::PathBuf::from("m056.json"));
        // Small sets are returned whole (rotated), empty stays empty.
        let small = super::repair_manifest_window(
            vec![
                std::path::PathBuf::from("b.json"),
                std::path::PathBuf::from("a.json"),
            ],
            1,
        );
        assert_eq!(small.len(), 2);
        assert!(super::repair_manifest_window(Vec::new(), 7).is_empty());
    }

    #[test]
    fn repair_manifest_window_rotates_when_set_fits_in_one_window() {
        // Regression: with exactly cap manifests (or any count dividing
        // the cap), rotating by one window per cycle always landed on
        // start 0, so the same prefix consumed the whole remote-attempt
        // budget every cycle and tail manifests could starve forever.
        for count in [super::MAX_REPAIR_MANIFESTS_PER_CYCLE, 32] {
            let paths: Vec<std::path::PathBuf> = (0..count)
                .map(|i| std::path::PathBuf::from(format!("m{i:03}.json")))
                .collect();
            let mut heads = std::collections::BTreeSet::new();
            for cycle in 0..count as u64 {
                let window = super::repair_manifest_window(paths.clone(), cycle);
                // Whole set is examined each cycle; only the order moves.
                assert_eq!(window.len(), count);
                heads.insert(window[0].clone());
            }
            // Every manifest gets to be first (budget priority) once.
            assert_eq!(heads.len(), count);
            let second = super::repair_manifest_window(paths, 1);
            assert_eq!(second[0], std::path::PathBuf::from("m001.json"));
        }
    }

    #[test]
    fn repair_manifest_window_ignores_non_json_entries() {
        // Regression: every directory entry consumed a window slot, so
        // crash-leftover atomic-write temp files (".<name>.<pid>.<nonce>.tmp",
        // which sort before hex manifest names) and other stray entries
        // diluted the 64-manifest window and delayed real repair.
        // Manifests are canonically written as "<file_id>.json".
        let mut paths: Vec<std::path::PathBuf> = (0..192)
            .map(|i| std::path::PathBuf::from(format!(".m{i:03}.json.1234.abcd.tmp")))
            .collect();
        paths.extend(
            (0..super::MAX_REPAIR_MANIFESTS_PER_CYCLE)
                .map(|i| std::path::PathBuf::from(format!("m{i:03}.json"))),
        );
        paths.push(std::path::PathBuf::from("README"));
        paths.push(std::path::PathBuf::from("backup.json.bak"));
        let window = super::repair_manifest_window(paths, 0);
        assert_eq!(window.len(), super::MAX_REPAIR_MANIFESTS_PER_CYCLE);
        assert_eq!(window[0], std::path::PathBuf::from("m000.json"));
        assert!(window
            .iter()
            .all(|path| path.extension().is_some_and(|ext| ext == "json")));
        // A directory containing only non-manifest entries examines
        // nothing instead of wasting the whole cycle on unreadable paths.
        assert!(super::repair_manifest_window(
            vec![
                std::path::PathBuf::from(".a.json.1.2.tmp"),
                std::path::PathBuf::from("notes.txt"),
            ],
            3,
        )
        .is_empty());
    }

    #[test]
    fn resource_admission_fails_closed_by_default() {
        let limits = super::OwnerResourceLimits::disabled();
        let request = super::ResourceRequest::default();
        let (status, body) = super::resource_admission_response(&limits, &request);
        assert_eq!(status, "403 Forbidden");
        assert!(body.contains("sharing_disabled_by_owner"));
    }

    #[test]
    fn resource_admission_enforces_owner_caps() {
        let limits = super::OwnerResourceLimits {
            sharing_enabled: true,
            max_cpu_percent: 25,
            max_ram_mb: 512,
            max_storage_mb: 1024,
            max_bandwidth_kbps: 8000,
        };
        let inside = super::ResourceRequest {
            cpu_percent: 25,
            ram_mb: 512,
            storage_mb: 1024,
            bandwidth_kbps: 8000,
        };
        let (status, body) = super::resource_admission_response(&limits, &inside);
        assert_eq!(status, "200 OK");
        assert!(body.contains("\"admitted\":true"));
        let over = super::ResourceRequest {
            ram_mb: 513,
            ..inside
        };
        let (status, body) = super::resource_admission_response(&limits, &over);
        assert_eq!(status, "403 Forbidden");
        assert!(body.contains("exceeds_owner_cap"));
        assert!(body.contains("ram_mb"));
    }

    #[test]
    fn random_object_id_is_prefixed_hex_or_none() {
        // Entropy failure yields None (callers 503), never a panic or a
        // predictable fallback ID.
        if let Some(id) = super::random_object_id("gid-", 12) {
            assert!(id.starts_with("gid-"));
            assert_eq!(id.len(), 4 + 24);
            assert!(id[4..].bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }
}

#[cfg(test)]
mod allowed_methods_tests {
    use super::allowed_methods_for_path;

    #[test]
    fn known_routes_name_their_methods() {
        assert_eq!(allowed_methods_for_path("/api/connect"), Some("POST"));
        assert_eq!(
            allowed_methods_for_path("/api/security/passkeys"),
            Some("GET")
        );
        assert_eq!(
            allowed_methods_for_path("/api/identity/gossip/metrics"),
            Some("GET")
        );
        assert_eq!(
            allowed_methods_for_path("/api/resources/limits"),
            Some("GET, POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/network/topology"),
            Some("GET")
        );
        assert_eq!(
            allowed_methods_for_path("/api/network/control"),
            Some("GET, POST")
        );
        assert_eq!(allowed_methods_for_path("/api/network/nat"), Some("GET"));
        assert_eq!(
            allowed_methods_for_path("/api/network/nat/discover"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/network/nat/punch"),
            Some("POST")
        );
    }

    #[test]
    fn parameterized_routes_name_their_methods() {
        assert_eq!(allowed_methods_for_path("/api/users/abc"), Some("GET"));
        assert_eq!(
            allowed_methods_for_path("/api/sites/example.awe"),
            Some("GET, DELETE")
        );
        // Exact siblings win over the parameterized prefixes.
        assert_eq!(
            allowed_methods_for_path("/api/users/register"),
            Some("POST")
        );
        assert_eq!(allowed_methods_for_path("/api/sites/publish"), Some("POST"));
    }

    #[test]
    fn exact_register_sibling_is_not_a_user_lookup() {
        // Dispatch and the table share is_user_lookup_path, so
        // the POST-only exact sibling can never be claimed by
        // the parameterized GET lookup again: GET (and HEAD,
        // which routes as GET) on register must reach the honest
        // 405 Allow: POST that OPTIONS already advertised, not
        // the lookup handler's 400 invalid_awe_id.
        assert!(!super::is_user_lookup_path("/api/users/register"));
        assert_eq!(
            allowed_methods_for_path("/api/users/register"),
            Some("POST")
        );
        assert!(!super::known_route_accepts_method(
            "GET",
            "/api/users/register"
        ));
        assert!(super::known_route_accepts_method(
            "POST",
            "/api/users/register"
        ));
        // Real lookups keep their existing shape, empty suffix
        // and trailing-slash forms included, and prefix
        // lookalikes without the slash stay unknown routes.
        for path in ["/api/users/abc", "/api/users/", "/api/users/register/"] {
            assert!(super::is_user_lookup_path(path), "{path}");
            assert_eq!(allowed_methods_for_path(path), Some("GET"), "{path}");
        }
        for path in ["/api/users", "/api/usersXYZ", "/api/sitesXYZ"] {
            assert!(!super::is_user_lookup_path(path), "{path}");
        }
        assert_eq!(allowed_methods_for_path("/api/usersXYZ"), None);
        assert_eq!(allowed_methods_for_path("/api/sitesXYZ"), None);
        // The sites sibling was already excluded in dispatch;
        // lock its table answer to the same POST-only shape.
        assert_eq!(allowed_methods_for_path("/api/sites/publish"), Some("POST"));
        assert!(!super::known_route_accepts_method(
            "GET",
            "/api/sites/publish"
        ));
        assert!(!super::known_route_accepts_method(
            "DELETE",
            "/api/sites/publish"
        ));
    }

    #[test]
    fn allow_header_is_emitted_only_when_methods_are_known() {
        let with = String::from_utf8(super::http_response_with_allow(
            "405 Method Not Allowed",
            "application/json; charset=utf-8",
            "{}",
            Some("GET, DELETE"),
        ))
        .unwrap();
        assert!(with.contains("\r\nAllow: GET, DELETE\r\n"), "{with}");
        let without = String::from_utf8(super::http_response(
            "404 Not Found",
            "text/plain; charset=utf-8",
            "Not Found",
        ))
        .unwrap();
        assert!(!without.contains("Allow:"), "{without}");
    }

    #[test]
    fn options_on_known_routes_is_204_with_real_allow_and_no_body() {
        let response = String::from_utf8(super::options_response("/api/connect").unwrap()).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 204 No Content\r\n"),
            "{response}"
        );
        assert!(response.contains("\r\nAllow: POST\r\n"), "{response}");
        assert!(response.contains("\r\nContent-Length: 0\r\n"), "{response}");
        assert!(response.ends_with("\r\n\r\n"), "{response}");
        let response =
            String::from_utf8(super::options_response("/api/sites/example.awe").unwrap()).unwrap();
        assert!(
            response.contains("\r\nAllow: GET, DELETE\r\n"),
            "{response}"
        );
        // Exact siblings keep their own methods, not the prefix's.
        let response =
            String::from_utf8(super::options_response("/api/users/register").unwrap()).unwrap();
        assert!(response.contains("\r\nAllow: POST\r\n"), "{response}");
    }

    #[test]
    fn options_on_unknown_paths_falls_through_to_404_routing() {
        assert!(super::options_response("/api/does-not-exist").is_none());
        assert!(super::options_response("/no-such-asset.js").is_none());
        assert!(super::options_response("/api/awenetwork/nope").is_none());
    }

    #[test]
    fn static_and_unrestricted_routes_are_get_only() {
        for path in [
            "/",
            "/index.html",
            "/style.css",
            "/app.js",
            "/vendor/qrcode.js",
            "/api/node",
            "/api/policy",
            "/api/status",
            "/api/federation",
            "/api/health",
            "/api/call/signals",
            "/api/groups",
            "/api/channels",
            "/api/messenger",
            "/api/store/catalog",
            "/api/security",
            "/api/storage/get",
            "/api/storage/health",
            "/api/storage",
        ] {
            assert_eq!(allowed_methods_for_path(path), Some("GET"), "{path}");
        }
        let response = String::from_utf8(super::options_response("/").unwrap()).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 204 No Content\r\n"),
            "{response}"
        );
        assert!(response.contains("\r\nAllow: GET\r\n"), "{response}");
        assert!(response.ends_with("\r\n\r\n"), "{response}");
    }

    #[test]
    fn economy_prefix_routes_name_their_real_methods() {
        assert_eq!(allowed_methods_for_path("/api/onecoin/price"), Some("GET"));
        assert_eq!(allowed_methods_for_path("/api/i18n/messages"), Some("GET"));
        assert_eq!(
            allowed_methods_for_path("/api/awenetwork/tasks"),
            Some("GET, POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/awenetwork/task/7"),
            Some("GET")
        );
        assert_eq!(
            allowed_methods_for_path("/api/awenetwork/task/7/accept"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/founder/passkey/register/options"),
            Some("POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/storefront/orders"),
            Some("GET, POST")
        );
        assert_eq!(
            allowed_methods_for_path("/api/storefront/orders/3/confirm"),
            Some("POST")
        );
        assert_eq!(allowed_methods_for_path("/api/verifier/net"), Some("GET"));
        assert_eq!(
            allowed_methods_for_path("/api/verifier/reports"),
            Some("POST")
        );
        // Prefix lookalikes and unknown economy paths stay unknown.
        assert_eq!(allowed_methods_for_path("/api/awenetworkXYZ"), None);
        assert_eq!(allowed_methods_for_path("/api/founder/nope"), None);
        let response =
            String::from_utf8(super::options_response("/api/awenetwork/tasks").unwrap()).unwrap();
        assert!(response.contains("\r\nAllow: GET, POST\r\n"), "{response}");
    }

    #[test]
    fn economy_path_forms_match_what_dispatch_routes() {
        // Trailing slash: the economy handler runs these, so the
        // table names them and OPTIONS answers from it. The price
        // route reaches the handler through serve_ui's dispatch
        // gate, which accepts the same trailing-slash form.
        assert_eq!(allowed_methods_for_path("/api/onecoin/price/"), Some("GET"));
        assert_eq!(
            allowed_methods_for_path("/api/awenetwork/tasks/"),
            Some("GET, POST")
        );
        let response =
            String::from_utf8(super::options_response("/api/onecoin/price/").unwrap()).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 204 No Content\r\n"),
            "{response}"
        );
        assert!(response.contains("\r\nAllow: GET\r\n"), "{response}");
        // Non-canonical forms dispatch nowhere, so they earn no
        // Allow entry and OPTIONS falls through to the plain 404
        // every other method gets, instead of a 204 claiming a
        // route whose allowed method is then refused with 405.
        for path in [
            "//api/onecoin/price",
            "api/onecoin/price",
            "//api/awenetwork/tasks",
            "api/awenetwork/tasks",
        ] {
            assert_eq!(allowed_methods_for_path(path), None, "{path}");
            assert!(super::options_response(path).is_none(), "{path}");
            assert!(
                !super::known_route_accepts_method("GET", path),
                "GET {path} must not be treated as a known route"
            );
        }
    }

    #[test]
    fn economy_dispatch_claims_namespaces_on_segment_boundary_only() {
        // Real economy namespaces dispatch to the handler: the
        // exact prefix, its trailing-slash form, subpaths, and
        // the price route with its trailing-slash form.
        for path in [
            "/api/awenetwork",
            "/api/awenetwork/",
            "/api/awenetwork/tasks",
            "/api/founder/identity",
            "/api/storefront/orders",
            "/api/i18n/messages",
            "/api/verifier/net",
            "/api/onecoin/price",
            "/api/onecoin/price/",
        ] {
            assert!(super::is_economy_dispatch_path(path), "{path}");
        }
        // Lookalike siblings glued to a namespace are not
        // claimed by the prefix: the table already calls them
        // unknown, so dispatch must leave them to the plain
        // unknown-path 404 instead of the economy handler.
        for path in [
            "/api/awenetworkXYZ",
            "/api/awenetworkXYZ/tasks",
            "/api/founderXYZ",
            "/api/storefrontXYZ/orders",
            "/api/i18nXYZ/messages",
            "/api/verifierXYZ/net",
            "/api/onecoin/priceXYZ",
            "/api/onecoin/prices",
        ] {
            assert!(!super::is_economy_dispatch_path(path), "{path}");
            assert_eq!(allowed_methods_for_path(path), None, "{path}");
            assert!(super::options_response(path).is_none(), "{path}");
        }
    }

    #[test]
    fn site_domain_prefix_excludes_exact_publish_sibling() {
        // Dispatch and the table share is_site_domain_path, so
        // the POST-only exact sibling is never claimed by the
        // parameterized GET/DELETE domain route.
        assert!(!super::is_site_domain_path("/api/sites/publish"));
        assert_eq!(allowed_methods_for_path("/api/sites/publish"), Some("POST"));
        // Real domains keep their existing shape, empty suffix
        // and trailing-slash publish form included, and prefix
        // lookalikes without the slash stay unknown routes.
        for path in [
            "/api/sites/example.awe",
            "/api/sites/",
            "/api/sites/publish/",
        ] {
            assert!(super::is_site_domain_path(path), "{path}");
            assert_eq!(
                allowed_methods_for_path(path),
                Some("GET, DELETE"),
                "{path}"
            );
        }
        for path in ["/api/sites", "/api/sitesXYZ", "/api/sitesXYZ/example.awe"] {
            assert!(!super::is_site_domain_path(path), "{path}");
        }
        assert_eq!(allowed_methods_for_path("/api/sitesXYZ"), None);
    }

    #[test]
    fn announce_gates_match_the_forms_the_economy_handler_runs() {
        // The handler accepts trailing slashes, so a window or
        // listing opened through that form must still announce
        // immediately; the founder gate used to compare the raw
        // target exactly and silently skipped those forms (and
        // any query string, which callers strip before asking).
        for path in [
            "/api/founder/verifier/window",
            "/api/founder/verifier/window/",
            "/api/founder/verifier/window//",
        ] {
            assert!(super::is_founder_window_path(path), "{path}");
            assert_eq!(allowed_methods_for_path(path), Some("POST"), "{path}");
        }
        for path in [
            "/api/storefront/products",
            "/api/storefront/products/",
            "/api/storefront/products/3/update",
            "/api/storefront/products/3/update/",
            "/api/storefront/products/3/deactivate",
        ] {
            assert!(super::is_storefront_product_mutation_path(path), "{path}");
        }
        // Lookalike siblings glued to the prefix, read-only
        // shapes, and unknown subpaths announce nothing: the
        // bare starts_with prefix claimed the first two.
        for path in [
            "/api/founder/verifier/windowXYZ",
            "/api/founder/verifier/windows",
            "/api/founder/verifier/window/extra",
        ] {
            assert!(!super::is_founder_window_path(path), "{path}");
            assert_eq!(allowed_methods_for_path(path), None, "{path}");
        }
        for path in [
            "/api/storefront/productsXYZ",
            "/api/storefront/productsXYZ/3/update",
            "/api/storefront/products/3",
            "/api/storefront/products/3/delete",
            "/api/storefront/products//update",
            "/api/storefront/products/3/update/extra",
            "/api/storefront/orders",
        ] {
            assert!(!super::is_storefront_product_mutation_path(path), "{path}");
        }
    }

    #[test]
    fn head_strip_keeps_headers_and_content_length_drops_body() {
        let full = super::http_response_with_allow(
            "405 Method Not Allowed",
            "application/json; charset=utf-8",
            "{\"allow\":\"POST\"}",
            Some("POST"),
        );
        let stripped = String::from_utf8(super::strip_http_body(full)).unwrap();
        assert!(
            stripped.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{stripped}"
        );
        assert!(stripped.contains("\r\nAllow: POST\r\n"), "{stripped}");
        // Content-Length still names the GET body's length (16),
        // even though no body bytes follow the header terminator.
        assert!(
            stripped.contains("\r\nContent-Length: 16\r\n"),
            "{stripped}"
        );
        assert!(stripped.ends_with("\r\n\r\n"), "{stripped}");
        assert!(!stripped.contains("allow"), "{stripped}");
    }

    #[test]
    fn unknown_paths_have_no_allow_entry() {
        assert_eq!(allowed_methods_for_path("/api/does-not-exist"), None);
        assert_eq!(allowed_methods_for_path("/api/storage/nope"), None);
    }

    #[test]
    fn site_host_paths_are_get_only() {
        let site = "a".repeat(64);
        for path in [
            format!("/site/{site}"),
            format!("/site/{site}/"),
            format!("/site/{site}/index.html"),
            format!("/site/{site}/assets/app.js"),
            // Uppercase hex ids dispatch the same way (the id is
            // lowercased before lookup), so they are known too.
            format!("/site/{}/index.html", "A".repeat(64)),
        ] {
            assert_eq!(allowed_methods_for_path(&path), Some("GET"), "{path}");
        }
        let response = String::from_utf8(
            super::options_response(&format!("/site/{site}/index.html")).unwrap(),
        )
        .unwrap();
        assert!(
            response.starts_with("HTTP/1.1 204 No Content\r\n"),
            "{response}"
        );
        assert!(response.contains("\r\nAllow: GET\r\n"), "{response}");
        assert!(response.ends_with("\r\n\r\n"), "{response}");
        // The 405 for a wrong method names GET in both the header
        // and the JSON field, from the static table alone.
        let response = String::from_utf8(super::method_not_allowed_response(
            allowed_methods_for_path(&format!("/site/{site}/index.html")),
        ))
        .unwrap();
        assert!(
            response.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{response}"
        );
        assert!(response.contains("\r\nAllow: GET\r\n"), "{response}");
        assert!(response.contains(r#""allow":"GET""#), "{response}");
    }

    #[test]
    fn malformed_site_paths_have_no_allow_entry() {
        let site = "a".repeat(64);
        for path in [
            "/site".to_string(),
            "/site/".to_string(),
            "/site/abc/index.html".to_string(),
            format!("/site/{}/index.html", "a".repeat(63)),
            format!("/site/{}g/index.html", "a".repeat(63)),
            // Extra characters glued to a full id are not the id.
            format!("/site/{site}extra/index.html"),
            format!("/siteXYZ/{site}/index.html"),
        ] {
            assert_eq!(allowed_methods_for_path(&path), None, "{path}");
            assert!(super::options_response(&path).is_none(), "{path}");
        }
    }

    #[test]
    fn bootstrap_gates_only_block_methods_that_run_a_handler() {
        // Correct methods on gated routes stay gated (503 while
        // bootstrap is pending); HEAD routes as GET before this.
        for (method, path) in [
            ("GET", "/api/network/topology"),
            ("GET", "/api/network/control"),
            ("POST", "/api/network/control"),
            ("GET", "/api/users"),
            ("GET", "/api/users/abc"),
            ("POST", "/api/users/register"),
            ("POST", "/api/auth/login"),
            ("GET", "/api/admin/users"),
            ("POST", "/api/admin/users/role"),
            ("GET", "/api/sites"),
            ("GET", "/api/sites/example.awe"),
            ("DELETE", "/api/sites/example.awe"),
            ("POST", "/api/sites/publish"),
        ] {
            assert!(
                super::known_route_accepts_method(method, path),
                "{method} {path} must stay bootstrap-gated"
            );
        }
        // Wrong methods never run a handler, so the gates must not
        // mask the honest 405 with a bootstrap 503.
        for (method, path) in [
            ("DELETE", "/api/network/topology"),
            ("PUT", "/api/network/control"),
            ("DELETE", "/api/users"),
            ("PUT", "/api/users/abc"),
            ("GET", "/api/users/register"),
            ("GET", "/api/auth/login"),
            ("DELETE", "/api/admin/users"),
            ("GET", "/api/admin/users/role"),
            ("PUT", "/api/sites/example.awe"),
            ("DELETE", "/api/sites/publish"),
        ] {
            assert!(
                !super::known_route_accepts_method(method, path),
                "{method} {path} must fall through to 405, not 503"
            );
        }
        // Unknown paths under gated prefixes are 404 before and
        // after bootstrap, never a bootstrap 503.
        for path in ["/api/auth/nope", "/api/admin/nope"] {
            assert!(
                !super::known_route_accepts_method("GET", path),
                "GET {path} must fall through to 404, not 503"
            );
            assert_eq!(allowed_methods_for_path(path), None, "{path}");
        }
    }
}

#[cfg(test)]
mod nat_endpoint_tests {
    use super::*;

    fn fresh_state() -> NatState {
        Arc::new(Mutex::new(NatTraversal::new()))
    }

    #[test]
    fn nat_status_starts_honestly_unknown() {
        let body: serde_json::Value =
            serde_json::from_str(&nat_status_json(&fresh_state(), None)).unwrap();
        assert_eq!(body["nat"]["state"], "idle");
        assert_eq!(body["nat"]["nat_kind"], "unknown");
        assert!(body["nat"]["reflexive_address"].is_null());
        // Transport hole punch starts honestly not_attempted.
        assert_eq!(body["transport_punch"]["status"], "not_attempted");
        assert_eq!(body["transport_punch"]["attempts"], 0);
        assert_eq!(body["transport_punch"]["fallback"], "direct_tcp");
    }

    #[test]
    fn nat_status_surfaces_transport_punch_outcome() {
        let report = TransportPunchReport {
            status: "blocked_by_environment".to_string(),
            peer: Some("203.0.113.2:41000".to_string()),
            attempts: 1,
            reflexive_address: None,
            nat_kind: "unknown".to_string(),
            discovery_error: None,
            last_error: Some("hole punch failed: Operation not permitted".to_string()),
            fallback: "direct_tcp".to_string(),
            note: "test".to_string(),
        };
        let body: serde_json::Value =
            serde_json::from_str(&nat_status_json(&fresh_state(), Some(report))).unwrap();
        assert_eq!(body["transport_punch"]["status"], "blocked_by_environment");
        assert_eq!(body["transport_punch"]["attempts"], 1);
        assert_eq!(body["transport_punch"]["peer"], "203.0.113.2:41000");
    }

    #[tokio::test]
    async fn discover_without_server_is_unavailable_not_faked() {
        // Only meaningful when the operator has not configured one.
        if env::var("AWENET_STUN_SERVER").is_ok() {
            return;
        }
        let (status, body) = nat_discover_response(&fresh_state(), None, "{}").await;
        assert_eq!(status, "400 Bad Request");
        assert!(body.contains("no STUN server configured"));
    }

    #[tokio::test]
    async fn punch_requires_peer() {
        let (status, body) = nat_punch_response(&fresh_state(), None, "{}").await;
        assert_eq!(status, "400 Bad Request");
        assert!(body.contains("peer"));
    }
}
