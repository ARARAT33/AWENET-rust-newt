mod economy_api;
mod native_ui;
use anyhow::{Context, Result};
use awep2p_core::data_plane::{
    StorageManifestTransfer, StorageShardAck, StorageShardRequest, StorageShardTransfer,
    STORAGE_STREAM,
};
use awep2p_core::diagnostics::{NodeDiagnostics, NodeMetrics};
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
use awep2p_core::messenger::format_uid;
use awep2p_core::network::{format_node_descriptor, NetworkError, Node};
use awep2p_core::network_control::{self, NetworkAction, NetworkControlError, NetworkControlPlane};
use awep2p_core::network_control_sync::{
    self as network_control_sync, NetworkControlSyncMessage, SnapshotAck, SnapshotAckStatus,
    SnapshotAssembler, NETWORK_CONTROL_SYNC_STREAM, NETWORK_CONTROL_SYNC_VERSION,
};
use awep2p_core::onebank::{classify_tier, ResourceContribution};
use awep2p_core::onecoin::{OnecoinLedger, OnecoinTransaction, ATOMS_PER_COIN};
use awep2p_core::onecoin_consensus_runtime::{OnecoinConsensusRuntime, ONECOIN_CONSENSUS_STREAM};
use awep2p_core::passkey_store;
use awep2p_core::policy::{self, NetworkPolicy};
use awep2p_core::random_id::random_hex_id;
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
use awep2p_core::user_auth::{user_login_message, UserLogin, UserLoginError};
use awep2p_core::user_registry::{
    self, UserAccount, UserRegistry, UserRegistryError, UserRole, UserStatus,
};
use awep2p_core::user_registry_replica::UserRegistryReplica;
use awep2p_core::user_registry_sync::{
    self as user_registry_sync, UserRegistrySyncMessage, USER_REGISTRY_SYNC_STREAM,
};
use awep2p_core::verifier_net::{self as verifier_net_store, VerifierNet};
use awep2p_core::verifier_transport::{
    self as verifier_transport, VerifierSide, VERIFIER_TRANSPORT_STREAM,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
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
const DEFAULT_UI_ADDR: &str = "127.0.0.1:41800";

type MessengerLog = Arc<Mutex<Vec<serde_json::Value>>>;
type FederationState = Arc<Mutex<AweNetConfig>>;
type StorageState = Arc<LocalNodeStore>;
/// Correlated responses carry their insertion time (unix seconds) so
/// entries nobody consumes can expire instead of leaking bounded capacity.
type PendingAcks = Arc<Mutex<BTreeMap<[u8; 16], (u64, (String, StorageShardAck))>>>;
type PendingShards = Arc<Mutex<BTreeMap<[u8; 16], (u64, StorageShardTransfer)>>>;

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

/// Correlation state for one-to-one messenger delivery acknowledgements.
/// The sender registers the message ID before the transport send and the
/// receive dispatcher stores an ACK only when its claimed sender matches the
/// transport-authenticated peer, so a "delivered" state is always bound to a
/// real, authenticated recipient acknowledgement and never to a send result.
type PendingMessengerAcks = Arc<Mutex<BTreeMap<[u8; 16], (u64, String)>>>;

/// Hard bound for the messenger ACK correlation map. ACK frames are tiny,
/// so the same 4096 ceiling as the storage ACK map applies; pruning plus
/// one-use consumption keeps a flooding peer from occupying capacity.
const MAX_PENDING_MESSENGER_ACKS: usize = 4096;

/// Validate and correlate an inbound one-to-one messenger delivery ACK.
/// Returns true only when the frame carries the ACK kind, a well-formed
/// 32-hex message ID, a claimed sender equal to the transport-authenticated
/// peer, and the bounded map still has capacity for this one-use entry.
/// Duplicate and replayed ACKs are rejected because the entry stays until
/// the waiting sender consumes it.
fn accept_messenger_ack(
    pending: &mut BTreeMap<[u8; 16], (u64, String)>,
    message: &serde_json::Value,
    transport_sender_uid: &str,
    now_unix: u64,
) -> bool {
    if message.get("kind").and_then(|v| v.as_str()) != Some("awe.messenger.ack.v1") {
        return false;
    }
    let id = message.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let claimed_sender = message.get("sender").and_then(|v| v.as_str()).unwrap_or("");
    let Ok(id_bytes) = hex::decode(id) else {
        return false;
    };
    let Ok(id_bytes) = <[u8; 16]>::try_from(id_bytes) else {
        return false;
    };
    if claimed_sender != transport_sender_uid {
        return false;
    }
    prune_expired_pending(pending, now_unix, PENDING_RESPONSE_TTL_SECS);
    insert_pending_bounded(
        pending,
        id_bytes,
        (now_unix, claimed_sender.to_string()),
        MAX_PENDING_MESSENGER_ACKS,
    )
}

/// One-use consumption of a correlated messenger ACK by the waiting sender.
fn take_messenger_ack(
    pending: &mut BTreeMap<[u8; 16], (u64, String)>,
    message_id: &[u8; 16],
) -> bool {
    pending.remove(message_id).is_some()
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
    storage_tracker: PendingStorageTrackerState,
    policy_state: PolicyState,
    community: CommunityState,
    onecoin_ledger: OnecoinLedgerState,
    onecoin_path: PathBuf,
    onecoin_offers_path: PathBuf,
    contribution: ContributionState,
    contribution_path: PathBuf,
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
    format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}
fn http_response_bytes(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut response=format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    response.extend_from_slice(body);
    response
}

async fn write_json_error(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    message: &str,
) -> Result<()> {
    let body = serde_json::json!({"status":"error","error":message}).to_string();
    stream
        .write_all(&http_response(
            status,
            "application/json; charset=utf-8",
            &body,
        ))
        .await?;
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
fn site_path_matches(id: &str, path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let prefix = format!("/site/{id}");
    let site_scoped = path == prefix
        || path
            .strip_prefix(&prefix)
            .is_some_and(|rest| rest.starts_with('/'));
    if site_scoped {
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
/// Hosted sites receive a dedicated origin that can GET only that site's files.
fn local_request_allowed(request: &str) -> bool {
    let line = request.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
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
        if !method.eq_ignore_ascii_case("GET") || !site_path_matches(&id, path) {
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
    let prefix = format!("/site/{id}");
    let scoped_prefix = format!("{prefix}/");
    let tail = if path == prefix {
        ""
    } else if let Some(rest) = path.strip_prefix(&scoped_prefix) {
        rest
    } else {
        path.strip_prefix('/').unwrap_or(path)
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
        storage_tracker,
        policy_state,
        community,
        onecoin_ledger,
        onecoin_path,
        onecoin_offers_path,
        contribution,
        contribution_path,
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
            let _ = write_json_error(&mut stream, error.status(), error.message()).await;
            return Ok(());
        }
    };
    if !local_request_allowed(&request) {
        stream
            .write_all(&http_response(
                "403 Forbidden",
                "application/json; charset=utf-8",
                r#"{"status":"error","error":"local_origin_not_allowed"}"#,
            ))
            .await?;
        stream.shutdown().await?;
        return Ok(());
    }
    let request_line = request.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    if !network_control_ready.load(Ordering::Acquire)
        && (network_control_required_route(path) || user_registry_required_route(method, path))
    {
        return write_json_error(
            &mut stream,
            "503 Service Unavailable",
            "network_control_bootstrap_pending",
        )
        .await;
    }
    if !user_registry_ready.load(Ordering::Acquire) && user_registry_required_route(method, path) {
        return write_json_error(
            &mut stream,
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
        let requested = match site_request_file_path(&id, path) {
            Some(path) => path,
            None => {
                stream
                    .write_all(&http_response(
                        "400 Bad Request",
                        "text/plain; charset=utf-8",
                        "Invalid site path",
                    ))
                    .await?;
                stream.shutdown().await?;
                return Ok(());
            }
        };
        let response = site_file_response(&host, &id, &requested);
        stream.write_all(&response).await?;
        stream.shutdown().await?;
        return Ok(());
    }
    if let Some(route) = path.strip_prefix("/site/") {
        let mut parts = route.splitn(2, '/');
        let id = parts.next().unwrap_or("").to_ascii_lowercase();
        if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            stream
                .write_all(&http_response(
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    "Invalid site ID",
                ))
                .await?;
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
        "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", UI_HTML.to_string()),
        "/style.css" => ("200 OK", "text/css; charset=utf-8", UI_CSS.to_string()),
        "/app.js" => ("200 OK", "application/javascript; charset=utf-8", UI_JS.to_string()),
        "/onecoin.js" => ("200 OK", "application/javascript; charset=utf-8", ONECOIN_JS.to_string()),
        "/onecoin.css" => ("200 OK", "text/css; charset=utf-8", ONECOIN_CSS.to_string()),
        "/economy.css" => ("200 OK", "text/css; charset=utf-8", ECONOMY_CSS.to_string()),
        "/awenetwork.js" => ("200 OK", "application/javascript; charset=utf-8", AWENETWORK_JS.to_string()),
        "/storefront.js" => ("200 OK", "application/javascript; charset=utf-8", STOREFRONT_JS.to_string()),
        "/founder.js" => ("200 OK", "application/javascript; charset=utf-8", FOUNDER_JS.to_string()),
        "/vendor/qrcode.js" => ("200 OK", "application/javascript; charset=utf-8", QR_JS.to_string()),
        "/i18n.js" => ("200 OK", "application/javascript; charset=utf-8", I18N_JS.to_string()),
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
                    "403 Forbidden",
                    "network_control_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            if body.len() > network_control::MAX_NETWORK_ACTION_BYTES.saturating_add(4096) {
                return write_json_error(&mut stream, "413 Payload Too Large", "network_action_request_too_large").await;
            }
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let action_value = match parsed.get("action").cloned() {
                Some(value) => value,
                None => return write_json_error(&mut stream, "400 Bad Request", "action is required").await,
            };
            let action: NetworkAction = match serde_json::from_value(action_value) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &format!("invalid_network_action: {error}")).await,
            };
            let actor_awe_id = match parsed.get("actor_awe_id") {
                None => None,
                Some(value) => match value.as_str() {
                    Some(actor) if !actor.trim().is_empty() => Some(actor.to_string()),
                    _ => return write_json_error(&mut stream, "400 Bad Request", "actor_awe_id must be a non-empty string").await,
                },
            };
            let at_unix = match parse_json_u64(&parsed, "at_unix") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let signature = match parse_hex_array::<64>(
                parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""),
                "signature",
            ) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "401 Unauthorized", &error).await,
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
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let awe_id = match parsed.get("awe_id").and_then(|value| value.as_str()) {
                Some(value) if !value.trim().is_empty() => value,
                _ => return write_json_error(&mut stream, "400 Bad Request", "awe_id must be a non-empty string").await,
            };
            let ttl_secs = match parsed.get("ttl_secs") {
                None => 120,
                Some(value) => match value.as_u64() {
                    Some(value) => value,
                    None => return write_json_error(&mut stream, "400 Bad Request", "ttl_secs must be a non-negative integer").await,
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
                    return write_json_error(&mut stream, "500 Internal Server Error", error).await;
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
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let challenge_id = match parse_hex_array::<32>(
                parsed.get("challenge_id").and_then(|value| value.as_str()).unwrap_or(""),
                "challenge_id",
            ) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let signature = match parse_hex_array::<64>(
                parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""),
                "signature",
            ) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let session_ttl_secs = match parsed.get("session_ttl_secs") {
                None => 3600,
                Some(value) => match value.as_u64() {
                    Some(value) => value,
                    None => return write_json_error(&mut stream, "400 Bad Request", "session_ttl_secs must be a non-negative integer").await,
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
                    return write_json_error(&mut stream, "500 Internal Server Error", error).await;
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
                Err(error) => return write_json_error(&mut stream, "401 Unauthorized", &error).await,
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
                    return write_json_error(&mut stream, "500 Internal Server Error", error).await;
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
                Err(error) => return write_json_error(&mut stream, "401 Unauthorized", &error).await,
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
                    "403 Forbidden",
                    "user_registry_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed = match serde_json::from_str::<serde_json::Value>(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let username = parsed.get("username").and_then(|value| value.as_str()).unwrap_or("");
            let public_key = parsed.get("public_key").and_then(|value| value.as_str()).unwrap_or("");
            let signature = parsed.get("signature").and_then(|value| value.as_str()).unwrap_or("");
            let public_key = match parse_hex_array::<32>(public_key, "public_key") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let signature = match parse_hex_array::<64>(signature, "signature") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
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
                    "403 Forbidden",
                    "user_registry_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let target = parsed.get("awe_id").and_then(|value| value.as_str()).unwrap_or("");
            let at_unix = match parse_json_u64(&parsed, "at_unix") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let role = match parsed.get("role").and_then(|value| value.as_str()) {
                Some("founder") => UserRole::Founder,
                Some("admin") => UserRole::Admin,
                Some("user") => UserRole::User,
                _ => return write_json_error(&mut stream, "400 Bad Request", "role must be founder, admin or user").await,
            };
            let signature = match parse_hex_array::<64>(parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""), "signature") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "401 Unauthorized", &error).await,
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
                    "403 Forbidden",
                    "user_registry_is_founder_authoritative",
                )
                .await;
            }
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let parsed: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &format!("invalid_json: {error}")).await,
            };
            let target = parsed.get("awe_id").and_then(|value| value.as_str()).unwrap_or("");
            let actor_awe_id = match parsed.get("actor_awe_id") {
                None => None,
                Some(value) => match value.as_str() {
                    Some(actor) if !actor.trim().is_empty() => Some(actor),
                    _ => return write_json_error(&mut stream, "400 Bad Request", "actor_awe_id must be a non-empty string").await,
                },
            };
            let at_unix = match parse_json_u64(&parsed, "at_unix") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let status = match parsed.get("status").and_then(|value| value.as_str()) {
                Some("active") => UserStatus::Active,
                Some("suspended") => UserStatus::Suspended,
                _ => return write_json_error(&mut stream, "400 Bad Request", "status must be active or suspended").await,
            };
            let signature = match parse_hex_array::<64>(parsed.get("signature").and_then(|value| value.as_str()).unwrap_or(""), "signature") {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "400 Bad Request", &error).await,
            };
            let token = match parse_bearer_token(&request) {
                Ok(value) => value,
                Err(error) => return write_json_error(&mut stream, "401 Unauthorized", &error).await,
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
                    return write_json_error(&mut stream, "401 Unauthorized", &error).await;
                }
            };
            let (after, limit) = match parse_admin_user_page(&request) {
                Ok(value) => value,
                Err(error) => {
                    return write_json_error(&mut stream, "400 Bad Request", error).await;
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
        _ if path.starts_with("/api/users/") && method == "GET" => {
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
        _ if path.starts_with("/api/sites/") && method == "GET" && path != "/api/sites/publish" => {
            let domain = path.strip_prefix("/api/sites/").unwrap_or("").to_string();
            site_api_with_session(
                &request,
                &user_registry,
                &user_login,
                |account| site_api_get(&domain, &host, &node.identity, account),
            )
        },
        _ if path.starts_with("/api/sites/") && method == "DELETE" && path != "/api/sites/publish" => {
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
        "/api/node" => ("200 OK", "application/json; charset=utf-8", serde_json::json!({
            "id": format_uid(node.identity.public.awe_id.as_bytes()),
            "descriptor": node.node_descriptor(),
            "username": node.identity.public.username.as_str(),
            "address": node.listen_addr.to_string(),
            "protocol": 1
        }).to_string()),
        "/api/policy" => {
            let policy = current_policy(&policy_state);
            ("200 OK", "application/json; charset=utf-8", serde_json::to_string(&policy).unwrap_or_else(|_| "{}".into()))
        },
        "/api/status" => {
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
        "/api/federation" => {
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
        "/api/health" => ("200 OK", "application/json; charset=utf-8", serde_json::json!({
            "status":"healthy","core":"ready","network":"listening","ui":"ready","api":"ready"
        }).to_string()),
        "/api/call/signals" => {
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
        "/api/groups" => {
            let groups = community.lock().map(|s| s.get("groups").cloned().unwrap_or_else(|| serde_json::json!([]))).unwrap_or_else(|_| serde_json::json!([]));
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"ok","groups":groups}).to_string())
        },
        "/api/groups/create" if method == "POST" => {
            let body=request.split("\r\n\r\n").nth(1).unwrap_or("");
            let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default();
            let title=p.get("title").and_then(|v|v.as_str()).unwrap_or("").trim().to_string();
            let mut members=p.get("members").and_then(|v|v.as_array()).cloned().unwrap_or_default().into_iter().filter_map(|v|v.as_str().map(str::to_string)).filter(|v|!v.is_empty()).collect::<Vec<_>>();
            let local=node.identity.public.awe_id.to_hex();
            if title.is_empty(){("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"title is required"}).to_string())}else{
                if !members.contains(&local){members.push(local.clone());} members.sort();members.dedup();
                let Some(id)=random_object_id("gid-",12) else { return write_json_error(&mut stream, "503 Service Unavailable", "entropy_unavailable").await; };
                let group=serde_json::json!({"id":id,"title":title,"owner":local,"members":members,"created_at":now_unix(),"messages":[]});
                if let Ok(mut s)=community.lock(){if let Some(a)=s.get_mut("groups").and_then(|v|v.as_array_mut()){a.push(group.clone());}}
                let env=serde_json::json!({"kind":"awe.group.v1","event":"upsert","group":group,"sender":local});
                let members=group.get("members").and_then(|v|v.as_array()).cloned().unwrap_or_default(); let mut delivered=0usize;
                if let Ok(payload)=serde_json::to_vec(&env){for peer in node.peers().await{let pid=hex::encode(peer.awe_id);if pid!=local&&members.iter().any(|v|v.as_str()==Some(pid.as_str()))&&node.send_to_peer(&peer.awe_id,100,payload.clone()).await.is_ok(){delivered+=1;}}}
                ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"created","group":group,"delivered_members":delivered}).to_string())
            }
        },
        "/api/groups/send" if method == "POST" => {
            let body=request.split("\r\n\r\n").nth(1).unwrap_or(""); let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default();
            let gid=p.get("group_id").and_then(|v|v.as_str()).unwrap_or("").trim(); let text=p.get("text").and_then(|v|v.as_str()).unwrap_or("").trim(); let local=node.identity.public.awe_id.to_hex();
            if gid.is_empty()||text.is_empty(){("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"group_id and text are required"}).to_string())}else{
                let group=community.lock().ok().and_then(|s|s.get("groups").and_then(|v|v.as_array()).and_then(|a|a.iter().find(|g|g.get("id").and_then(|v|v.as_str())==Some(gid)).cloned()));
                match group{
                    None=>("404 Not Found","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"group not found"}).to_string()),
                    Some(group) if !group.get("members").and_then(|v|v.as_array()).map(|a|a.iter().any(|v|v.as_str()==Some(local.as_str()))).unwrap_or(false)=>("403 Forbidden","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"not a group member"}).to_string()),
                    Some(group)=>{
                        let timestamp=now_unix(); let Some(message_id)=random_object_id("",16) else { return write_json_error(&mut stream, "503 Service Unavailable", "entropy_unavailable").await; }; let message=serde_json::json!({"id":message_id,"sender":local,"text":text,"timestamp":timestamp});
                        if let Ok(mut st)=community.lock(){if let Some(g)=st.get_mut("groups").and_then(|v|v.as_array_mut()).and_then(|a|a.iter_mut().find(|g|g.get("id").and_then(|v|v.as_str())==Some(gid))){if let Some(a)=g.get_mut("messages").and_then(|v|v.as_array_mut()){a.push(message.clone());}}}
                        let env=serde_json::json!({"kind":"awe.group.v1","event":"message","group_id":gid,"message":message,"sender":local}); let members=group.get("members").and_then(|v|v.as_array()).cloned().unwrap_or_default(); let mut delivered=0usize;
                        if let Ok(payload)=serde_json::to_vec(&env){for peer in node.peers().await{let pid=hex::encode(peer.awe_id);if pid!=local&&members.iter().any(|v|v.as_str()==Some(pid.as_str())){let sent=node.send_to_peer_confirmed(&peer.awe_id,100,payload.clone()).await.is_ok()||node.send_to_peer(&peer.awe_id,100,payload.clone()).await.is_ok();if sent{delivered+=1;}}}}
                        ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"sent","message":message,"delivered_members":delivered}).to_string())
                    }
                }
            }
        },
        "/api/channels" => {
            let channels=community.lock().map(|s|s.get("channels").cloned().unwrap_or_else(||serde_json::json!([]))).unwrap_or_else(|_|serde_json::json!([]));
            ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"ok","channels":channels}).to_string())
        },
        "/api/channels/create" if method == "POST" => {
            let body=request.split("\r\n\r\n").nth(1).unwrap_or(""); let p:serde_json::Value=serde_json::from_str(body).unwrap_or_default(); let title=p.get("title").and_then(|v|v.as_str()).unwrap_or("").trim().to_string(); let local=node.identity.public.awe_id.to_hex();
            if title.is_empty(){("400 Bad Request","application/json; charset=utf-8",serde_json::json!({"status":"error","error":"title is required"}).to_string())}else{
                let Some(id)=random_object_id("cid-",12) else { return write_json_error(&mut stream, "503 Service Unavailable", "entropy_unavailable").await; }; let channel=serde_json::json!({"id":id,"title":title,"owner":local,"subscribers":[local],"created_at":now_unix(),"messages":[]});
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
                    let Some(message_id)=random_object_id("",16) else { return write_json_error(&mut stream, "503 Service Unavailable", "entropy_unavailable").await; }; let message=serde_json::json!({"id":message_id,"sender":local,"text":text,"timestamp":now_unix()});
                    if let Ok(mut st)=community.lock(){if let Some(ch)=st.get_mut("channels").and_then(|v|v.as_array_mut()).and_then(|a|a.iter_mut().find(|c|c.get("id").and_then(|v|v.as_str())==Some(cid))){if let Some(a)=ch.get_mut("messages").and_then(|v|v.as_array_mut()){a.push(message.clone());}}}
                    let env=serde_json::json!({"kind":"awe.channel.v1","event":"message","channel_id":cid,"message":message,"sender":local}); let mut delivered=0usize;
                    let active=node.active_peers().await;
                    for peer_id in active{let pid=format_uid(&peer_id);if pid!=local{let send_node=node.clone();let Ok(bytes)=serde_json::to_vec(&env) else { continue; };let fallback=serde_json::json!({"kind":"awe.messenger.v1","id":message.get("id").cloned().unwrap_or_else(||serde_json::json!("")),"sender":local,"recipient":pid,"text":text,"timestamp":message.get("timestamp").cloned().unwrap_or_else(||serde_json::json!(now_unix())),"channel_id":cid,"channel_message":message.clone(),"silent":true});let Ok(fallback_bytes)=serde_json::to_vec(&fallback) else { continue; };tokio::spawn(async move{if send_node.send_to_peer(&peer_id,100,bytes).await.is_err(){let _=send_node.send_to_peer_confirmed(&peer_id,100,fallback_bytes.clone()).await;}else{let _=send_node.send_to_peer(&peer_id,100,fallback_bytes).await;}});delivered+=1;}}
                    ("200 OK","application/json; charset=utf-8",serde_json::json!({"status":"published","message":message,"delivered_subscribers":delivered}).to_string())
                }
            }
        },
        "/api/messenger" => {
            ("200 OK", "application/json; charset=utf-8", serde_json::json!({
                "transport":"AWE encrypted TCP",
                "application_transport":"authenticated peer data stream",
                "messages": messenger.lock().map(|x| x.clone()).unwrap_or_default()
            }).to_string())
        },
        "/api/store/catalog" => {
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
        "/api/security" => ("200 OK", "application/json; charset=utf-8", serde_json::json!({
            "identity":"ed25519","transport":"x25519 + chacha20-poly1305","replay_protection":"enabled","a2p2_fixed_packet":1280
        }).to_string()),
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
                        let timestamp = now_unix();
                let digest = blake3::hash(format!("{}:{}:{}:{}", format_uid(node.identity.public.awe_id.as_bytes()), recipient, text, timestamp).as_bytes());
                let message_id = hex::encode(&digest.as_bytes()[..16]);
                let envelope = serde_json::json!({
                    "kind": "awe.messenger.v1",
                    "id": message_id,
                    "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                    "recipient": format_uid(&recipient_id),
                    "text": text,
                    "timestamp": timestamp
                });
                match serde_json::to_vec(&envelope) {
                    Ok(payload) => match node.send_to_peer(&recipient_id, 100, payload).await {
                        Ok(rtt) => {
                            let item = serde_json::json!({
                                "id": message_id,
                                "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                                "recipient": format_uid(&recipient_id),
                                "text": text,
                                "state": "sent",
                                "timestamp": timestamp,
                                "rtt_ms": rtt.as_millis()
                            });
                            // Register the correlation entry before the
                            // transport send result is reported, then wait
                            // for the recipient's authenticated ACK. The
                            // state is "delivered" only after that ACK;
                            // otherwise it stays an honest "sent".
                            let mut ack_id = [0u8; 16];
                            if let Ok(decoded) = hex::decode(&message_id) {
                                if let Ok(bytes) = <[u8; 16]>::try_from(decoded) {
                                    ack_id = bytes;
                                }
                            }
                            if let Ok(mut pending) = api_messenger_acks.lock() {
                                prune_expired_pending(
                                    &mut pending,
                                    now_unix(),
                                    PENDING_RESPONSE_TTL_SECS,
                                );
                                insert_pending_bounded(
                                    &mut pending,
                                    ack_id,
                                    (now_unix(), format_uid(&recipient_id)),
                                    MAX_PENDING_MESSENGER_ACKS,
                                );
                            }
                            let ack_deadline =
                                tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                            let mut acknowledged = false;
                            while tokio::time::Instant::now() < ack_deadline {
                                if let Ok(mut pending) = api_messenger_acks.lock() {
                                    if take_messenger_ack(&mut pending, &ack_id) {
                                        acknowledged = true;
                                        break;
                                    }
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            }
                            let item = serde_json::json!({
                                "id": message_id,
                                "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                                "recipient": format_uid(&recipient_id),
                                "text": text,
                                "state": if acknowledged { "delivered" } else { "sent" },
                                "delivery": if acknowledged {
                                    "acknowledged"
                                } else {
                                    "unacknowledged"
                                },
                                "timestamp": timestamp,
                                "rtt_ms": rtt.as_millis()
                            });
                            if let Ok(mut log) = messenger.lock() {
                                log.push(item.clone());
                            }
                            ("200 OK", "application/json; charset=utf-8", serde_json::json!({"status":"sent","message":item}).to_string())
                        }
                        Err(error) => {
                            let item = serde_json::json!({
                                "id": message_id,
                                "sender": format_uid(node.identity.public.awe_id.as_bytes()),
                                "recipient": format_uid(&recipient_id),
                                "text": text,
                                "state": "failed",
                                "timestamp": timestamp,
                                "error": error.to_string()
                            });
                            if let Ok(mut log) = messenger.lock() {
                                log.push(item.clone());
                            }
                            ("502 Bad Gateway", "application/json; charset=utf-8", serde_json::json!({"status":"failed","message":item}).to_string())
                        }
                    },
                    Err(error) => ("500 Internal Server Error", "application/json; charset=utf-8", serde_json::json!({"status":"error","error":error.to_string()}).to_string())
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
                                    let mut remote_jobs: tokio::task::JoinSet<Result<(usize, usize, Option<serde_json::Value>, Option<serde_json::Value>), String>> = tokio::task::JoinSet::new();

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
                                    if let Err(error) = manifest_result {
                                        failed.push(serde_json::json!({
                                            "error": format!("failed to persist storage manifest: {error}")
                                        }));
                                    }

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
        "/api/storage/get" => {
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
            // real storage stream. The peer validates/sanitizes and never
            // overwrites its own copy. There is no manifest ACK yet, so a
            // successful send is reported as "sent" (transport accepted),
            // never as confirmed stored on the peer.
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
                                        Ok(bytes) => match node.send_to_peer(&peer_id, STORAGE_STREAM, bytes).await {
                                            Ok(rtt) => ("200 OK", "application/json; charset=utf-8",
                                                serde_json::json!({"status":"sent","confirmed":false,"file_id":file_id_hex.to_ascii_lowercase(),"recipient":recipient.to_ascii_lowercase(),"rtt_ms":rtt.as_millis()}).to_string()),
                                            Err(error) => ("502 Bad Gateway", "application/json; charset=utf-8",
                                                serde_json::json!({"status":"error","error":error.to_string()}).to_string()),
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
        "/api/storage/health" => {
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
        "/api/storage" => {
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
        _ if path.starts_with("/api/awenetwork")
            || path.starts_with("/api/founder")
            || path.starts_with("/api/storefront")
            || path.starts_with("/api/i18n")
            || path.starts_with("/api/verifier")
            || path == "/api/onecoin/price" =>
        {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
            let response = economy_api::handle(
                method,
                target,
                body,
                &node.identity,
                &onecoin_ledger,
                &economy,
                &economy_path,
                &onecoin_path,
                &verifier_net,
                &verifier_net_path,
                &marketplace_catalog,
            );
            // A freshly opened attestation window is announced right
            // away: a window shorter than the transport cycle would
            // otherwise close before the cycle ever announced it.
            if method == "POST"
                && target == "/api/founder/verifier/window"
                && response.0 == "200 OK"
            {
                announce_open_windows(&node, &verifier_net).await;
            }
            // A fresh listing or delisting is announced right away as
            // well: the periodic cycle would otherwise delay discovery
            // by up to its interval.
            if method == "POST"
                && target.starts_with("/api/storefront/products")
                && response.0 == "200 OK"
            {
                announce_storefront(&node, &economy, &ui_address).await;
            }
            response
        }
        _ => ("404 Not Found", "text/plain; charset=utf-8", "Not Found".to_string()),
    };
    stream
        .write_all(&http_response(status, mime, &body))
        .await?;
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
        let stem = name.strip_suffix(".json").unwrap_or(name).to_ascii_lowercase();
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

async fn autonomous_repair_cycle(
    node: &Node,
    storage: &LocalNodeStore,
    pending_shards: &PendingShards,
    pending_acks: &PendingAcks,
    storage_tracker: &PendingStorageTrackerState,
    data_dir: &std::path::Path,
    policy: &NetworkPolicy,
    cycle: u64,
) {
    if !policy.enabled || !policy.allows_stream(STORAGE_STREAM) {
        return;
    }

    let manifest_dir = data_dir.join("storage").join("manifests");
    let Ok(entries) = fs::read_dir(&manifest_dir) else {
        return;
    };
    let manifest_paths = repair_manifest_window(
        entries.flatten().map(|entry| entry.path()).collect(),
        cycle,
    );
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
    let pending_acks: PendingAcks = Arc::new(Mutex::new(BTreeMap::new()));
    let pending_shards: PendingShards = Arc::new(Mutex::new(BTreeMap::new()));
    let messenger_acks: PendingMessengerAcks = Arc::new(Mutex::new(BTreeMap::new()));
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
                &repair_node,
                &repair_storage,
                &repair_pending_shards,
                &repair_pending_acks,
                &repair_storage_tracker,
                &repair_data_dir,
                &policy,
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
    let dispatcher_messenger = messenger.clone();
    let dispatcher_acks = pending_acks.clone();
    let dispatcher_shards = pending_shards.clone();
    let dispatcher_messenger_acks = messenger_acks.clone();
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
                if stream == ONECOIN_CONSENSUS_STREAM {
                    // Stream 200 is shared with STORAGE_STREAM. A frame is
                    // consumed as consensus only when its payload actually
                    // decodes as a consensus message; otherwise the storage
                    // handler below demultiplexes it. The wire stream ID is
                    // unchanged for backward compatibility.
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
                                        .send_to_peer(&peer, ONECOIN_CONSENSUS_STREAM, bytes)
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
                                        if owner == sender_uid
                                            && local_member
                                            && community_object_within_bounds(&group, "members")
                                        {
                                            let gid = group
                                                .get("id")
                                                .and_then(|v| v.as_str())
                                                .unwrap_or("");
                                            if let Some(groups) = state
                                                .get_mut("groups")
                                                .and_then(|v| v.as_array_mut())
                                            {
                                                if let Some(existing) =
                                                    groups.iter_mut().find(|g| {
                                                        g.get("id").and_then(|v| v.as_str())
                                                            == Some(gid)
                                                    })
                                                {
                                                    *existing = group;
                                                } else {
                                                    push_json_bounded(
                                                        groups,
                                                        group,
                                                        MAX_COMMUNITY_GROUPS,
                                                    );
                                                }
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
                                            if let Some(m) = message.get("message").cloned() {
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
                            == Some("awe.messenger.ack.v1")
                        {
                            // Correlate a one-to-one delivery ACK only when
                            // the claimed sender matches the transport-
                            // authenticated peer; bounded, one-use, and
                            // pruned by TTL like the storage response maps.
                            if let Ok(mut pending) = dispatcher_messenger_acks.lock() {
                                accept_messenger_ack(
                                    &mut pending,
                                    &message,
                                    &format_uid(&sender),
                                    now_unix(),
                                );
                            }
                            continue;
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
                                    // Acknowledge the delivery to the
                                    // transport-authenticated sender so its
                                    // API can move the message from "sent"
                                    // to a real "delivered" state.
                                    let ack = serde_json::json!({
                                        "kind": "awe.messenger.ack.v1",
                                        "id": id,
                                        "sender": format_uid(
                                            dispatcher_node.identity.public.awe_id.as_bytes(),
                                        ),
                                        "recipient": format_uid(&sender),
                                        "timestamp": now_unix()
                                    });
                                    if let Ok(ack_bytes) = serde_json::to_vec(&ack) {
                                        let ack_node = dispatcher_node.clone();
                                        let ack_target = sender;
                                        tokio::spawn(async move {
                                            let _ = ack_node
                                                .send_to_peer(&ack_target, 100, ack_bytes)
                                                .await;
                                        });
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
                if let Ok(manifest_transfer) =
                    serde_json::from_slice::<StorageManifestTransfer>(&payload)
                {
                    // Manifest replication: only from the transport-
                    // authenticated sender, fully validated and sanitized
                    // before persisting, never overwriting a local copy.
                    // No ACK is sent yet, so the sender must report this as
                    // transport-sent, not confirmed stored.
                    if manifest_transfer.sender == sender
                        && runtime_policy.allows_stream(STORAGE_STREAM)
                    {
                        let dir = PathBuf::from(data_dir_for_api())
                            .join("storage")
                            .join("manifests");
                        let _ = import_replicated_manifest(&dir, &manifest_transfer);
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
                        let _ = dispatcher_node
                            .send_to_peer(&sender, STORAGE_STREAM, bytes)
                            .await;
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
            let api_messenger_acks = messenger_acks.clone();
            let api_storage_tracker = storage_tracker.clone();
            let api_federation_path = federation_path.clone();
            let api_policy = policy_state.clone();
            let api_community = community.clone();
            let api_onecoin_ledger = onecoin_ledger.clone();
            let api_onecoin_path = onecoin_path.clone();
            let api_onecoin_offers_path = onecoin_offers_path.clone();
            let api_contribution = contribution.clone();
            let api_contribution_path = contribution_path.clone();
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
                        storage_tracker: api_storage_tracker,
                        policy_state: api_policy,
                        community: api_community,
                        onecoin_ledger: api_onecoin_ledger,
                        onecoin_path: api_onecoin_path,
                        onecoin_offers_path: api_onecoin_offers_path,
                        contribution: api_contribution,
                        contribution_path: api_contribution_path,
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
    Ok(())
}
fn print_diagnostics() -> Result<()> {
    let mut d = NodeDiagnostics::new();
    d.update_metrics(NodeMetrics::default());
    println!("Status: {:?}", d.status());
    println!("Metrics: {:?}", d.metrics());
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
        http_response, install_network_peer_admission, is_loopback_host, local_peer_allowed,
        local_request_allowed, parse_http_content_length, parse_json_u16, parse_json_u32,
        parse_network_founder_public_key, read_http_request_bounded, refresh_network_control_once,
        site_path_matches, site_request_file_path, spawn_headless_network_control_dispatcher,
        split_storage_quotas, HeadlessNetworkControlSync, HttpRequestError, NetworkControlState,
        NetworkControlSyncAcks, PolicyState, HTTP_BODY_LIMIT, HTTP_HEADER_LIMIT,
        HTTP_MAX_HEADER_LINES, NETWORK_CONTROL_SYNC_STREAM,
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
        assert!(!local_request_allowed(&format!(
            "POST /site/{site}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\n\r\n"
        )));
        assert!(!local_request_allowed(&format!("GET /site/{site}/index.html HTTP/1.1\r\nHost: {site}.localhost:41800\r\nOrigin: https://evil.example\r\n\r\n")));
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
    fn storage_manifest_export_is_real_bounded_and_honest() {
        use serde_json::json;
        use std::fs;
        let dir = std::env::temp_dir().join(format!(
            "awenet-manifest-export-{}",
            std::process::id()
        ));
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
mod messenger_ack_tests {
    use super::{
        accept_messenger_ack, prune_expired_pending, take_messenger_ack,
        MAX_PENDING_MESSENGER_ACKS, PENDING_RESPONSE_TTL_SECS,
    };
    use std::collections::BTreeMap;

    const SENDER_UID: &str = "uid-awe-msg-11223344-55667788";
    const OTHER_UID: &str = "uid-awe-msg-88776655-44332211";

    fn ack_json(id: &str, sender: &str) -> serde_json::Value {
        serde_json::json!({
            "kind": "awe.messenger.ack.v1",
            "id": id,
            "sender": sender,
            "recipient": OTHER_UID,
            "timestamp": 1u64
        })
    }

    #[test]
    fn messenger_ack_is_sender_bound_and_one_use() {
        let mut pending = BTreeMap::new();
        let id = hex::encode([9u8; 16]);
        assert!(accept_messenger_ack(
            &mut pending,
            &ack_json(&id, SENDER_UID),
            SENDER_UID,
            100
        ));
        // A claimed sender that does not match the transport-authenticated
        // peer must never correlate, even for a known message ID.
        assert!(!accept_messenger_ack(
            &mut pending,
            &ack_json(&id, SENDER_UID),
            OTHER_UID,
            100
        ));
        assert!(take_messenger_ack(&mut pending, &[9u8; 16]));
        // One-use: a replayed ACK for a consumed entry is rejected.
        assert!(!accept_messenger_ack(
            &mut pending,
            &ack_json(&id, SENDER_UID),
            SENDER_UID,
            100
        ));
        assert!(!take_messenger_ack(&mut pending, &[9u8; 16]));
    }

    #[test]
    fn messenger_ack_rejects_malformed_frames() {
        let mut pending = BTreeMap::new();
        let wrong_kind = serde_json::json!({
            "kind": "awe.messenger.v1",
            "id": hex::encode([1u8; 16]),
            "sender": SENDER_UID
        });
        assert!(!accept_messenger_ack(
            &mut pending,
            &wrong_kind,
            SENDER_UID,
            100
        ));
        let short_id = ack_json("abcd", SENDER_UID);
        assert!(!accept_messenger_ack(
            &mut pending,
            &short_id,
            SENDER_UID,
            100
        ));
        let non_hex_id = ack_json(&"z".repeat(32), SENDER_UID);
        assert!(!accept_messenger_ack(
            &mut pending,
            &non_hex_id,
            SENDER_UID,
            100
        ));
        assert!(pending.is_empty());
    }

    #[test]
    fn messenger_ack_map_is_bounded() {
        let mut pending = BTreeMap::new();
        for i in 0..=MAX_PENDING_MESSENGER_ACKS {
            let mut id_bytes = [0u8; 16];
            id_bytes[0] = (i % 256) as u8;
            id_bytes[1] = ((i / 256) % 256) as u8;
            id_bytes[2] = 1;
            let ack = ack_json(&hex::encode(id_bytes), SENDER_UID);
            assert_eq!(
                accept_messenger_ack(&mut pending, &ack, SENDER_UID, 100),
                i < MAX_PENDING_MESSENGER_ACKS
            );
        }
        assert_eq!(pending.len(), MAX_PENDING_MESSENGER_ACKS);
    }

    #[test]
    fn expired_messenger_acks_are_pruned_before_correlation() {
        let mut pending = BTreeMap::new();
        let id = hex::encode([5u8; 16]);
        assert!(accept_messenger_ack(
            &mut pending,
            &ack_json(&id, SENDER_UID),
            SENDER_UID,
            100
        ));
        // A much later ACK prunes the expired entry instead of leaking it.
        assert!(accept_messenger_ack(
            &mut pending,
            &ack_json(&hex::encode([6u8; 16]), SENDER_UID),
            SENDER_UID,
            100 + PENDING_RESPONSE_TTL_SECS + 1
        ));
        assert!(!take_messenger_ack(&mut pending, &[5u8; 16]));
        assert!(take_messenger_ack(&mut pending, &[6u8; 16]));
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
        assert!(MAX_PENDING_SHARDS < MAX_PENDING_ACKS);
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
