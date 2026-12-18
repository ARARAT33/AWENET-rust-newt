//! Bounded pending-storage request tracker.
//!
//! This module gives upload/download/repair a single honest place to track
//! outstanding remote shard requests. Every request carries a CSPRNG request
//! ID, the expected transport-authenticated peer, the file/shard identity it
//! refers to, the expected object hash, a deadline tick and a one-use state.
//!
//! An acknowledgement is only accepted when:
//! - the request exists and is still `Waiting`,
//! - the sender equals the expected peer,
//! - the deadline has not passed,
//! - the acked file ID, shard index and object hash match the request, and
//! - the ack claims a durable write.
//!
//! Accepting an ACK consumes the request (one-use), so replays, duplicates and
//! late responses are rejected instead of being counted as fresh evidence.
//! The mirror rule holds for shard transfers: only a `Download` request
//! (including a repair-source fetch, which also expects shard bytes back) may
//! be satisfied by an inbound transfer, via `record_transfer`. An
//! `Upload`/`Repair` request expects a durable ACK, never bytes.
//! This is the decision primitive the node dispatcher must route remote
//! storage responses through before treating an unmatched transfer as an
//! inbound upload. It deliberately performs no I/O and invents no peers.
//! A request whose frame definitively never left this node (serialization
//! or scheduling failure before any send) is withdrawn via `cancel` so it
//! does not dangle until its deadline consuming bounded capacity.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Maximum concurrent outstanding requests. Bounded by design so a faulty or
/// hostile peer cannot grow the tracker without limit.
pub const MAX_PENDING_REQUESTS: usize = 4096;

/// Bounded attempts to derive a fresh CSPRNG request ID that is not already
/// tracked. A 128-bit space makes collisions practically impossible; the bound
/// exists so the loop provably terminates.
const REQUEST_ID_ATTEMPTS: usize = 8;

/// How many default-tick ticks a request stays live when the caller does not
/// supply an explicit TTL.
pub const DEFAULT_REQUEST_TTL_TICKS: u64 = 600;

/// Cryptographically random, one-use request identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RequestId(#[serde(with = "hex_array_16")] pub [u8; 16]);

impl RequestId {
    /// Derive a fresh 128-bit request ID from the OS CSPRNG. Fails closed if
    /// the entropy source refuses to fill the buffer.
    pub fn generate() -> Result<Self, TrackerError> {
        let mut id = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| TrackerError::EntropyUnavailable)?;
        Ok(Self(id))
    }
}

mod hex_array_16 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 16], D::Error> {
        let s = String::deserialize(deserializer)?;
        let bytes =
            hex::decode(&s).map_err(|_| serde::de::Error::custom("invalid hex request id"))?;
        if bytes.len() != 16 {
            return Err(serde::de::Error::invalid_length(bytes.len(), &"16-byte id"));
        }
        let mut value = [0u8; 16];
        value.copy_from_slice(&bytes);
        Ok(value)
    }
}

/// Kind of remote storage operation the request belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingOperation {
    Upload,
    Download,
    Repair,
}

/// Lifecycle state of a tracked request. Terminal states are removed by
/// `PendingStorageTracker::sweep`, they are never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingState {
    Waiting,
    Satisfied,
    Expired,
}

/// A single outstanding remote shard request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingStorageRequest {
    pub request_id: RequestId,
    /// Transport-authenticated peer the response must come from.
    pub expected_peer: String,
    pub operation: PendingOperation,
    pub file_id: [u8; 32],
    pub shard_index: u32,
    /// Object hash the acked data must commit to.
    pub expected_hash: [u8; 32],
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub state: PendingState,
}

/// Durable-ack evidence carried by a remote shard ACK frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageAckEvidence {
    pub file_id: [u8; 32],
    pub shard_index: u32,
    pub object_hash: [u8; 32],
    /// Remote peer asserts the write reached durable storage. Without this the
    /// ACK is never treated as durable placement evidence.
    pub durable: bool,
}

/// Shard-transfer evidence carried by an inbound shard transfer frame. The
/// caller must already have verified the payload hashes to `object_hash`
/// (e.g. `StorageShardTransfer::verify`); this tracker only binds the frame
/// to the outstanding request it claims to answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageTransferEvidence {
    pub file_id: [u8; 32],
    pub shard_index: u32,
    pub object_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TrackerError {
    #[error("entropy source unavailable; refusing to derive a request id")]
    EntropyUnavailable,
    #[error("tracker is full and no expired request could be reclaimed")]
    Full,
    #[error("request not found")]
    NotFound,
    #[error("request was already consumed; duplicate or replayed ACK")]
    AlreadyConsumed,
    #[error("ACK arrived after the request deadline")]
    Expired,
    #[error("ACK sender is not the expected placement peer")]
    WrongPeer,
    #[error("ACK content does not match the tracked request")]
    Mismatch,
    #[error("remote peer did not assert a durable write")]
    NotDurable,
    #[error("response kind does not match the tracked operation")]
    WrongOperation,
}

/// Bounded tracker of outstanding remote shard requests.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PendingStorageTracker {
    pending: BTreeMap<[u8; 16], PendingStorageRequest>,
}

impl PendingStorageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn get(&self, request_id: &RequestId) -> Option<&PendingStorageRequest> {
        self.pending.get(&request_id.0)
    }

    /// Track a new outgoing request. When the tracker is full, expired
    /// entries are swept first; if it is still full the call fails closed.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &mut self,
        now_tick: u64,
        ttl_ticks: u64,
        expected_peer: &str,
        operation: PendingOperation,
        file_id: [u8; 32],
        shard_index: u32,
        expected_hash: [u8; 32],
    ) -> Result<PendingStorageRequest, TrackerError> {
        if expected_peer.is_empty() {
            return Err(TrackerError::WrongPeer);
        }
        if self.pending.len() >= MAX_PENDING_REQUESTS {
            self.sweep(now_tick);
            if self.pending.len() >= MAX_PENDING_REQUESTS {
                return Err(TrackerError::Full);
            }
        }
        for _ in 0..REQUEST_ID_ATTEMPTS {
            let id = RequestId::generate()?;
            if let std::collections::btree_map::Entry::Vacant(entry) =
                self.pending.entry(id.0)
            {
                let request = PendingStorageRequest {
                    request_id: id,
                    expected_peer: expected_peer.to_string(),
                    operation,
                    file_id,
                    shard_index,
                    expected_hash,
                    created_tick: now_tick,
                    deadline_tick: now_tick.saturating_add(ttl_ticks),
                    state: PendingState::Waiting,
                };
                entry.insert(request.clone());
                return Ok(request);
            }
        }
        Err(TrackerError::EntropyUnavailable)
    }

    /// Record a transport-authenticated remote ACK. On success the request is
    /// consumed (state -> `Satisfied`); the same ACK can never be accepted
    /// twice and the caller must count placement evidence only from `Ok`.
    pub fn record_ack(
        &mut self,
        now_tick: u64,
        request_id: &RequestId,
        sender_peer: &str,
        ack: &StorageAckEvidence,
    ) -> Result<PendingStorageRequest, TrackerError> {
        let request = self
            .pending
            .get(&request_id.0)
            .cloned()
            .ok_or(TrackerError::NotFound)?;

        if request.state != PendingState::Waiting {
            return Err(TrackerError::AlreadyConsumed);
        }
        // A durable-placement ACK is evidence only for requests that asked a
        // peer to store data. A Download request expects shard bytes back;
        // accepting an ACK for it would fabricate placement evidence and
        // consume the request so the real transfer can no longer match.
        if request.operation == PendingOperation::Download {
            return Err(TrackerError::WrongOperation);
        }
        if sender_peer != request.expected_peer || sender_peer.is_empty() {
            return Err(TrackerError::WrongPeer);
        }
        if now_tick > request.deadline_tick {
            let expired = Self::mark(request, PendingState::Expired);
            self.pending.insert(request_id.0, expired);
            return Err(TrackerError::Expired);
        }
        if ack.file_id != request.file_id
            || ack.shard_index != request.shard_index
            || ack.object_hash != request.expected_hash
        {
            return Err(TrackerError::Mismatch);
        }
        if !ack.durable {
            return Err(TrackerError::NotDurable);
        }

        let satisfied = Self::mark(request, PendingState::Satisfied);
        self.pending.insert(request_id.0, satisfied.clone());
        Ok(satisfied)
    }

    /// Record a transport-authenticated inbound shard transfer as the answer
    /// to an outstanding request. Only `Download` requests expect shard bytes
    /// back; a transfer naming an `Upload`/`Repair` request is rejected with
    /// `WrongOperation` and leaves that request waiting for its durable ACK.
    /// On success the request is consumed (one-use), so a replayed or
    /// duplicate transfer can never satisfy a second waiter. A rejected
    /// transfer leaves the request untouched (except expiry marking), so the
    /// dispatcher may still treat the frame as an unsolicited inbound upload.
    pub fn record_transfer(
        &mut self,
        now_tick: u64,
        request_id: &RequestId,
        sender_peer: &str,
        transfer: &StorageTransferEvidence,
    ) -> Result<PendingStorageRequest, TrackerError> {
        let request = self
            .pending
            .get(&request_id.0)
            .cloned()
            .ok_or(TrackerError::NotFound)?;

        if request.state != PendingState::Waiting {
            return Err(TrackerError::AlreadyConsumed);
        }
        if request.operation != PendingOperation::Download {
            return Err(TrackerError::WrongOperation);
        }
        if sender_peer != request.expected_peer || sender_peer.is_empty() {
            return Err(TrackerError::WrongPeer);
        }
        if now_tick > request.deadline_tick {
            let expired = Self::mark(request, PendingState::Expired);
            self.pending.insert(request_id.0, expired);
            return Err(TrackerError::Expired);
        }
        if transfer.file_id != request.file_id
            || transfer.shard_index != request.shard_index
            || transfer.object_hash != request.expected_hash
        {
            return Err(TrackerError::Mismatch);
        }

        let satisfied = Self::mark(request, PendingState::Satisfied);
        self.pending.insert(request_id.0, satisfied.clone());
        Ok(satisfied)
    }

    /// Withdraw a still-`Waiting` request that will never be sent, freeing
    /// its bounded capacity immediately instead of at its deadline. Callers
    /// must use this only when the frame definitively never left this node
    /// (e.g. serialization failed, or the send task was never scheduled):
    /// cancelling after a send attempt could reject a legitimate response
    /// that is already in flight. Terminal (`Satisfied`/`Expired`) entries
    /// are one-use bookkeeping and are never removed here — only `sweep`
    /// reclaims them, so a replayed ACK stays `AlreadyConsumed`. Returns
    /// `true` iff a waiting entry was removed; unknown or terminal IDs are
    /// a no-op returning `false`.
    pub fn cancel(&mut self, request_id: &RequestId) -> bool {
        match self.pending.get(&request_id.0) {
            Some(request) if request.state == PendingState::Waiting => {
                self.pending.remove(&request_id.0);
                true
            }
            _ => false,
        }
    }

    /// Remove terminal (satisfied/expired) entries whose bookkeeping is done.
    /// Waiting entries past their deadline are marked `Expired` and removed
    /// on the next sweep after that.
    pub fn sweep(&mut self, now_tick: u64) {
        let keys: Vec<[u8; 16]> = self
            .pending
            .iter()
            .filter(|(_, r)| match r.state {
                PendingState::Waiting => now_tick > r.deadline_tick,
                PendingState::Satisfied | PendingState::Expired => true,
            })
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            self.pending.remove(&key);
        }
    }

    /// Number of requests still awaiting a valid ACK.
    pub fn waiting_count(&self) -> usize {
        self.pending
            .values()
            .filter(|r| r.state == PendingState::Waiting)
            .count()
    }

    fn mark(mut request: PendingStorageRequest, state: PendingState) -> PendingStorageRequest {
        request.state = state;
        request
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER_A: &str = "node-alpha";
    const PEER_B: &str = "node-beta";

    fn ids() -> ([u8; 32], [u8; 32]) {
        ([7u8; 32], [9u8; 32])
    }

    fn open_one(
        tracker: &mut PendingStorageTracker,
        now: u64,
        peer: &str,
    ) -> PendingStorageRequest {
        let (file_id, hash) = ids();
        tracker
            .open(now, 100, peer, PendingOperation::Upload, file_id, 3, hash)
            .expect("open request")
    }

    fn ack_for(request: &PendingStorageRequest) -> StorageAckEvidence {
        StorageAckEvidence {
            file_id: request.file_id,
            shard_index: request.shard_index,
            object_hash: request.expected_hash,
            durable: true,
        }
    }

    #[test]
    fn open_generates_csprng_distinct_request_ids() {
        let mut tracker = PendingStorageTracker::new();
        let a = open_one(&mut tracker, 0, PEER_A);
        let b = open_one(&mut tracker, 0, PEER_A);
        assert_ne!(a.request_id, b.request_id);
        assert_eq!(tracker.len(), 2);
        assert_eq!(tracker.waiting_count(), 2);
    }

    #[test]
    fn valid_ack_from_expected_peer_is_accepted_and_consumed() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let id = request.request_id;
        let satisfied = tracker
            .record_ack(10, &id, PEER_A, &ack_for(&request))
            .expect("ack must be accepted");
        assert_eq!(satisfied.state, PendingState::Satisfied);
        assert_eq!(tracker.waiting_count(), 0);
        // One-use: a replay or duplicate is rejected, never re-counted.
        let replay = tracker.record_ack(11, &id, PEER_A, &ack_for(&request));
        assert_eq!(replay, Err(TrackerError::AlreadyConsumed));
        assert_eq!(tracker.waiting_count(), 0);
        // Sweep removes consumed entries.
        tracker.sweep(12);
        assert!(tracker.is_empty());
    }

    #[test]
    fn ack_from_wrong_peer_is_rejected() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let err = tracker.record_ack(5, &request.request_id, PEER_B, &ack_for(&request));
        assert_eq!(err, Err(TrackerError::WrongPeer));
        // The request is still waiting; the rejected ACK left no evidence.
        assert_eq!(tracker.waiting_count(), 1);
    }

    #[test]
    fn late_ack_is_rejected_and_marks_request_expired() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let err = tracker.record_ack(101, &request.request_id, PEER_A, &ack_for(&request));
        assert_eq!(err, Err(TrackerError::Expired));
        assert_eq!(
            tracker.get(&request.request_id).unwrap().state,
            PendingState::Expired
        );
        tracker.sweep(102);
        assert!(tracker.is_empty());
    }

    #[test]
    fn ack_with_mismatched_content_is_rejected() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let mut bad = ack_for(&request);
        bad.object_hash = [1u8; 32];
        assert_eq!(
            tracker.record_ack(5, &request.request_id, PEER_A, &bad),
            Err(TrackerError::Mismatch)
        );
        let mut bad = ack_for(&request);
        bad.shard_index = 4;
        assert_eq!(
            tracker.record_ack(5, &request.request_id, PEER_A, &bad),
            Err(TrackerError::Mismatch)
        );
        let mut bad = ack_for(&request);
        bad.file_id = [2u8; 32];
        assert_eq!(
            tracker.record_ack(5, &request.request_id, PEER_A, &bad),
            Err(TrackerError::Mismatch)
        );
        assert_eq!(tracker.waiting_count(), 1);
    }

    #[test]
    fn non_durable_ack_is_rejected() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let mut ack = ack_for(&request);
        ack.durable = false;
        assert_eq!(
            tracker.record_ack(5, &request.request_id, PEER_A, &ack),
            Err(TrackerError::NotDurable)
        );
        assert_eq!(tracker.waiting_count(), 1);
    }

    #[test]
    fn unknown_request_id_is_not_found() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let mut ghost = RequestId(request.request_id.0);
        ghost.0[0] ^= 0xff;
        let (file_id, hash) = ids();
        let ack = StorageAckEvidence {
            file_id,
            shard_index: 3,
            object_hash: hash,
            durable: true,
        };
        assert_eq!(
            tracker.record_ack(5, &ghost, PEER_A, &ack),
            Err(TrackerError::NotFound)
        );
    }

    #[test]
    fn tracker_is_bounded_and_fails_closed_when_full() {
        let mut tracker = PendingStorageTracker::new();
        let (file_id, hash) = ids();
        for i in 0..MAX_PENDING_REQUESTS {
            tracker
                .open(
                    0,
                    1_000_000,
                    PEER_A,
                    PendingOperation::Download,
                    file_id,
                    i as u32,
                    hash,
                )
                .expect("tracker must accept up to the bound");
        }
        let err = tracker.open(
            0,
            100,
            PEER_A,
            PendingOperation::Download,
            file_id,
            9999,
            hash,
        );
        assert_eq!(err, Err(TrackerError::Full));
        assert_eq!(tracker.len(), MAX_PENDING_REQUESTS);
    }

    #[test]
    fn open_reclaims_expired_entries_when_full() {
        let mut tracker = PendingStorageTracker::new();
        let (file_id, hash) = ids();
        for i in 0..MAX_PENDING_REQUESTS {
            tracker
                .open(
                    0,
                    10,
                    PEER_A,
                    PendingOperation::Repair,
                    file_id,
                    i as u32,
                    hash,
                )
                .expect("fill tracker");
        }
        // All previous requests expire at tick 11; a new one must fit.
        let fresh = tracker
            .open(
                11,
                10,
                PEER_A,
                PendingOperation::Repair,
                file_id,
                9999,
                hash,
            )
            .expect("expired entries must be reclaimed");
        assert_eq!(fresh.state, PendingState::Waiting);
        // Sweep removed every expired entry; only the fresh request remains.
        assert_eq!(tracker.len(), 1);
        assert_eq!(tracker.waiting_count(), 1);
    }

    #[test]
    fn open_rejects_empty_expected_peer() {
        let mut tracker = PendingStorageTracker::new();
        let (file_id, hash) = ids();
        assert_eq!(
            tracker.open(0, 10, "", PendingOperation::Upload, file_id, 0, hash),
            Err(TrackerError::WrongPeer)
        );
    }

    #[test]
    fn deadline_is_created_tick_plus_ttl() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 40, PEER_A);
        assert_eq!(request.created_tick, 40);
        assert_eq!(request.deadline_tick, 140);
        // Boundary: ack exactly at the deadline is still in time.
        assert!(tracker
            .record_ack(140, &request.request_id, PEER_A, &ack_for(&request))
            .is_ok());
    }

    #[test]
    fn durable_ack_for_download_request_is_rejected() {
        let mut tracker = PendingStorageTracker::new();
        let (file_id, hash) = ids();
        let request = tracker
            .open(0, 100, PEER_A, PendingOperation::Download, file_id, 3, hash)
            .expect("open download request");
        assert_eq!(
            tracker.record_ack(5, &request.request_id, PEER_A, &ack_for(&request)),
            Err(TrackerError::WrongOperation)
        );
        // Not consumed: the download is still waiting for its shard transfer.
        assert_eq!(tracker.waiting_count(), 1);
    }

    #[test]
    fn durable_ack_for_repair_request_is_accepted() {
        let mut tracker = PendingStorageTracker::new();
        let (file_id, hash) = ids();
        let request = tracker
            .open(0, 100, PEER_A, PendingOperation::Repair, file_id, 3, hash)
            .expect("open repair request");
        assert!(tracker
            .record_ack(5, &request.request_id, PEER_A, &ack_for(&request))
            .is_ok());
    }

    fn transfer_for(request: &PendingStorageRequest) -> StorageTransferEvidence {
        StorageTransferEvidence {
            file_id: request.file_id,
            shard_index: request.shard_index,
            object_hash: request.expected_hash,
        }
    }

    fn open_download(
        tracker: &mut PendingStorageTracker,
        now: u64,
        peer: &str,
    ) -> PendingStorageRequest {
        let (file_id, hash) = ids();
        tracker
            .open(now, 100, peer, PendingOperation::Download, file_id, 3, hash)
            .expect("open download request")
    }

    #[test]
    fn valid_transfer_satisfies_download_once() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_download(&mut tracker, 0, PEER_A);
        let satisfied = tracker
            .record_transfer(10, &request.request_id, PEER_A, &transfer_for(&request))
            .expect("transfer must satisfy the download");
        assert_eq!(satisfied.state, PendingState::Satisfied);
        assert_eq!(tracker.waiting_count(), 0);
        // One-use: a replayed transfer cannot satisfy a second waiter.
        assert_eq!(
            tracker.record_transfer(11, &request.request_id, PEER_A, &transfer_for(&request)),
            Err(TrackerError::AlreadyConsumed)
        );
    }

    #[test]
    fn transfer_for_upload_or_repair_request_is_rejected() {
        let mut tracker = PendingStorageTracker::new();
        let upload = open_one(&mut tracker, 0, PEER_A);
        assert_eq!(
            tracker.record_transfer(5, &upload.request_id, PEER_A, &transfer_for(&upload)),
            Err(TrackerError::WrongOperation)
        );
        let (file_id, hash) = ids();
        let repair = tracker
            .open(0, 100, PEER_A, PendingOperation::Repair, file_id, 3, hash)
            .expect("open repair request");
        assert_eq!(
            tracker.record_transfer(5, &repair.request_id, PEER_A, &transfer_for(&repair)),
            Err(TrackerError::WrongOperation)
        );
        // Neither request was consumed; both still await their durable ACK.
        assert_eq!(tracker.waiting_count(), 2);
    }

    #[test]
    fn transfer_from_wrong_peer_or_with_wrong_content_is_rejected() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_download(&mut tracker, 0, PEER_A);
        assert_eq!(
            tracker.record_transfer(5, &request.request_id, PEER_B, &transfer_for(&request)),
            Err(TrackerError::WrongPeer)
        );
        let mut bad = transfer_for(&request);
        bad.object_hash = [1u8; 32];
        assert_eq!(
            tracker.record_transfer(5, &request.request_id, PEER_A, &bad),
            Err(TrackerError::Mismatch)
        );
        let mut bad = transfer_for(&request);
        bad.shard_index = 4;
        assert_eq!(
            tracker.record_transfer(5, &request.request_id, PEER_A, &bad),
            Err(TrackerError::Mismatch)
        );
        // Still waiting: the real response can yet arrive.
        assert_eq!(tracker.waiting_count(), 1);
        assert!(tracker
            .record_transfer(6, &request.request_id, PEER_A, &transfer_for(&request))
            .is_ok());
    }

    #[test]
    fn late_or_unknown_transfer_is_rejected() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_download(&mut tracker, 0, PEER_A);
        assert_eq!(
            tracker.record_transfer(101, &request.request_id, PEER_A, &transfer_for(&request)),
            Err(TrackerError::Expired)
        );
        assert_eq!(
            tracker.get(&request.request_id).unwrap().state,
            PendingState::Expired
        );
        let mut ghost = RequestId(request.request_id.0);
        ghost.0[0] ^= 0xff;
        assert_eq!(
            tracker.record_transfer(5, &ghost, PEER_A, &transfer_for(&request)),
            Err(TrackerError::NotFound)
        );
    }

    #[test]
    fn cancel_waiting_request_removes_it_immediately() {
        // Regression: a caller that opened a request and then failed before
        // sending (e.g. frame serialization) had no way to withdraw it, so
        // the entry dangled in `Waiting` until its deadline and consumed
        // bounded tracker capacity for a frame that never left this node.
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let other = open_one(&mut tracker, 0, PEER_A);
        assert_eq!(tracker.waiting_count(), 2);

        assert!(tracker.cancel(&request.request_id));
        assert_eq!(tracker.len(), 1);
        assert_eq!(tracker.waiting_count(), 1);
        assert!(tracker.get(&request.request_id).is_none());
        // The unrelated request is untouched and still satisfiable.
        assert!(tracker
            .record_ack(5, &other.request_id, PEER_A, &ack_for(&other))
            .is_ok());
        // A late/forged ACK for the cancelled ID matches nothing.
        assert_eq!(
            tracker.record_ack(5, &request.request_id, PEER_A, &ack_for(&request)),
            Err(TrackerError::NotFound)
        );
        // Cancelling twice (or an unknown ID) is a harmless no-op.
        assert!(!tracker.cancel(&request.request_id));
        let mut ghost = RequestId(other.request_id.0);
        ghost.0[0] ^= 0xff;
        assert!(!tracker.cancel(&ghost));
    }

    #[test]
    fn cancel_never_removes_satisfied_or_expired_requests() {
        // Terminal entries are one-use bookkeeping: removing a satisfied
        // request would downgrade a replayed ACK from AlreadyConsumed to
        // NotFound and erase the evidence that it was consumed. Only
        // `sweep` reclaims them.
        let mut tracker = PendingStorageTracker::new();
        let satisfied = open_one(&mut tracker, 0, PEER_A);
        tracker
            .record_ack(5, &satisfied.request_id, PEER_A, &ack_for(&satisfied))
            .expect("ack accepted");
        assert!(!tracker.cancel(&satisfied.request_id));
        assert_eq!(
            tracker.record_ack(6, &satisfied.request_id, PEER_A, &ack_for(&satisfied)),
            Err(TrackerError::AlreadyConsumed)
        );

        let expired = open_one(&mut tracker, 0, PEER_A);
        assert_eq!(
            tracker.record_ack(101, &expired.request_id, PEER_A, &ack_for(&expired)),
            Err(TrackerError::Expired)
        );
        assert!(!tracker.cancel(&expired.request_id));
        assert_eq!(
            tracker.get(&expired.request_id).unwrap().state,
            PendingState::Expired
        );
        tracker.sweep(102);
        assert!(tracker.is_empty());
    }

    #[test]
    fn request_id_serializes_as_hex_round_trip() {
        let mut tracker = PendingStorageTracker::new();
        let request = open_one(&mut tracker, 0, PEER_A);
        let json = serde_json::to_string(&request.request_id).expect("serialize id");
        assert!(json.starts_with('"') && json.ends_with('"'));
        let back: RequestId = serde_json::from_str(&json).expect("deserialize id");
        assert_eq!(back, request.request_id);
    }
}
