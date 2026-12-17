//! Distributed data-plane message types.
//! These are protocol-level objects for authenticated transports. They do not
//! claim that a live network transfer exists until a transport consumes them.

use crate::storage_pending::StorageAckEvidence;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardRequest {
    pub request_id: [u8; 16],
    pub file_id: [u8; 32],
    pub shard_index: u16,
    pub total_shards: u16,
    pub expected_hash: [u8; 32],
    pub max_bytes: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShardResponse {
    pub request_id: [u8; 16],
    pub file_id: [u8; 32],
    pub shard_index: u16,
    pub payload: Vec<u8>,
    pub payload_hash: [u8; 32],
}

impl ShardResponse {
    pub fn new(
        request_id: [u8; 16],
        file_id: [u8; 32],
        shard_index: u16,
        payload: Vec<u8>,
    ) -> Self {
        let payload_hash = *blake3::hash(&payload).as_bytes();
        Self {
            request_id,
            file_id,
            shard_index,
            payload,
            payload_hash,
        }
    }

    pub fn verify(&self, expected_hash: &[u8; 32]) -> bool {
        self.payload_hash == *blake3::hash(&self.payload).as_bytes()
            && self.payload_hash == *expected_hash
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileManifest {
    pub file_id: [u8; 32],
    pub filename: String,
    pub original_size: u64,
    pub shard_count: u16,
    pub replica_count: u8,
    pub shard_hashes: Vec<[u8; 32]>,
}

impl FileManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.shard_count != 1000 {
            return Err("AWEP2P file manifests require exactly 1000 shards".into());
        }
        if self.replica_count != 3 {
            return Err("AWEP2P file manifests require exactly 3 replicas per shard".into());
        }
        if self.shard_hashes.len() != 1000 {
            return Err("manifest must contain 1000 shard hashes".into());
        }
        if self.filename.is_empty() {
            return Err("filename must not be empty".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteManifest {
    pub site_id: [u8; 32],
    pub hostname: String,
    pub files: Vec<FileManifest>,
    pub version: u64,
    #[serde(default = "default_site_access")]
    pub access: crate::access::AccessDescriptor,
}

fn default_site_access() -> crate::access::AccessDescriptor {
    crate::access::AccessDescriptor::open()
}

impl SiteManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.hostname.is_empty() || self.hostname.len() > 253 {
            return Err("invalid site hostname".into());
        }
        if self.files.is_empty() {
            return Err("site must contain at least one file".into());
        }
        for file in &self.files {
            file.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepairTask {
    pub file_id: [u8; 32],
    pub shard_index: u16,
    pub missing_replicas: u8,
    pub preferred_nodes: Vec<String>,
}

pub const STORAGE_STREAM: u32 = 200;
pub const STORAGE_PROTOCOL_VERSION: u16 = 1;
/// Hard ceiling for one shard payload on the wire. Matches the storage
/// policy's 4 MiB max chunk and the `max_bytes` every download/repair
/// requester in the node asks for; a transfer larger than this is never a
/// legitimate shard and must not be buffered, stored, or ACKed.
pub const MAX_STORAGE_SHARD_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageShardRequest {
    pub version: u16,
    pub request_id: [u8; 16],
    pub requester: [u8; 32],
    pub file_id: [u8; 32],
    pub shard_index: u16,
    pub total_shards: u16,
    pub expected_hash: [u8; 32],
    pub original_size: u64,
    pub max_bytes: u32,
}

impl StorageShardRequest {
    pub fn new(
        request_id: [u8; 16],
        requester: [u8; 32],
        file_id: [u8; 32],
        shard_index: u16,
        total_shards: u16,
        expected_hash: [u8; 32],
        original_size: u64,
        max_bytes: u32,
    ) -> Self {
        Self {
            version: STORAGE_PROTOCOL_VERSION,
            request_id,
            requester,
            file_id,
            shard_index,
            total_shards,
            expected_hash,
            original_size,
            max_bytes,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.version != STORAGE_PROTOCOL_VERSION {
            return Err("unsupported storage request version".into());
        }
        if self.total_shards < 12 || self.total_shards > 1000 {
            return Err("storage request shard count out of range".into());
        }
        if self.shard_index >= self.total_shards {
            return Err("storage shard index out of range".into());
        }
        if self.max_bytes == 0 || self.max_bytes as usize > MAX_STORAGE_SHARD_PAYLOAD_BYTES {
            return Err("storage request max_bytes out of range".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageShardTransfer {
    pub version: u16,
    pub request_id: [u8; 16],
    pub sender: [u8; 32],
    pub file_id: [u8; 32],
    pub shard_index: u16,
    pub total_shards: u16,
    pub original_size: u64,
    pub payload: Vec<u8>,
    pub payload_hash: [u8; 32],
}

impl StorageShardTransfer {
    pub fn new(
        request_id: [u8; 16],
        sender: [u8; 32],
        file_id: [u8; 32],
        shard_index: u16,
        total_shards: u16,
        original_size: u64,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            version: STORAGE_PROTOCOL_VERSION,
            request_id,
            sender,
            file_id,
            shard_index,
            total_shards,
            original_size,
            payload_hash: *blake3::hash(&payload).as_bytes(),
            payload,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.version != STORAGE_PROTOCOL_VERSION {
            return Err("unsupported storage transfer version".into());
        }
        if self.total_shards < 12 || self.total_shards > 1000 {
            return Err("storage transfer shard count out of range".into());
        }
        if self.shard_index as usize >= self.total_shards as usize {
            return Err("storage shard index out of range".into());
        }
        if self.payload.is_empty() || self.payload.len() > MAX_STORAGE_SHARD_PAYLOAD_BYTES {
            return Err("storage shard payload size out of range".into());
        }
        if self.payload_hash != *blake3::hash(&self.payload).as_bytes() {
            return Err("storage shard integrity check failed".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageShardAck {
    pub version: u16,
    pub request_id: [u8; 16],
    pub file_id: [u8; 32],
    pub shard_index: u16,
    pub stored_object_id: [u8; 32],
    /// Remote peer asserts the shard write reached durable storage. ACKs from
    /// peers that do not carry this assertion (legacy frames decode with
    /// `false` via the serde default) are never durable placement evidence.
    #[serde(default)]
    pub durable: bool,
}

impl StorageShardAck {
    pub fn new(
        request_id: [u8; 16],
        file_id: [u8; 32],
        shard_index: u16,
        stored_object_id: [u8; 32],
    ) -> Self {
        Self {
            version: STORAGE_PROTOCOL_VERSION,
            request_id,
            file_id,
            shard_index,
            stored_object_id,
            durable: false,
        }
    }

    /// Construct an ACK that asserts a durable write. Receivers must only use
    /// this after the shard payload was durably persisted locally.
    pub fn new_durable(
        request_id: [u8; 16],
        file_id: [u8; 32],
        shard_index: u16,
        stored_object_id: [u8; 32],
    ) -> Self {
        Self {
            durable: true,
            ..Self::new(request_id, file_id, shard_index, stored_object_id)
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.version != STORAGE_PROTOCOL_VERSION {
            return Err("unsupported storage ack version".into());
        }
        if self.shard_index >= 1000 {
            return Err("storage ack shard index out of range".into());
        }
        Ok(())
    }

    /// Convert the wire ACK into the pending-storage tracker's evidence type.
    pub fn evidence(&self) -> StorageAckEvidence {
        StorageAckEvidence {
            file_id: self.file_id,
            shard_index: self.shard_index as u32,
            object_hash: self.stored_object_id,
            durable: self.durable,
        }
    }
}

/// Hard ceiling for one replicated storage manifest on the wire. A real
/// manifest (<=1000 shard hashes + placement plan) is well under this;
/// anything larger is never a legitimate manifest and must not be buffered
/// or persisted. Matches the node's on-disk manifest size bound scale.
pub const MAX_STORAGE_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Replication of one storage manifest (the JSON document `/api/storage/put`
/// persists) to a peer over `STORAGE_STREAM`, so the receiving node can
/// recover the object without the origin node. The transport authenticates
/// `sender`; receivers must check it equals the transport sender, validate
/// the manifest body, and never overwrite an existing local manifest.
/// The manifest itself is unsigned: `file_id` is the blake3 hash of the
/// original data, but shard hashes inside are sender claims until a shard
/// payload is fetched and hash-verified.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageManifestTransfer {
    pub version: u16,
    pub sender: [u8; 32],
    pub file_id: [u8; 32],
    /// The manifest JSON document, exactly as persisted by the sender.
    pub manifest_json: String,
}

impl StorageManifestTransfer {
    pub fn new(sender: [u8; 32], file_id: [u8; 32], manifest_json: String) -> Self {
        Self {
            version: STORAGE_PROTOCOL_VERSION,
            sender,
            file_id,
            manifest_json,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.version != STORAGE_PROTOCOL_VERSION {
            return Err("unsupported storage manifest version".into());
        }
        if self.manifest_json.is_empty() || self.manifest_json.len() > MAX_STORAGE_MANIFEST_BYTES {
            return Err("storage manifest size out of range".into());
        }
        let manifest: serde_json::Value = serde_json::from_str(&self.manifest_json)
            .map_err(|_| "storage manifest is not valid JSON".to_string())?;
        if !manifest.is_object() {
            return Err("storage manifest is not a JSON object".into());
        }
        // The manifest must name the same file the envelope claims; a
        // mismatch would let one file's metadata be filed under another.
        let claimed = manifest
            .get("file_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "storage manifest has no file_id".to_string())?;
        if !claimed.eq_ignore_ascii_case(&hex::encode(self.file_id)) {
            return Err("storage manifest file_id does not match envelope".into());
        }
        Ok(())
    }
}

/// Outcome a receiving node reports for one replicated manifest.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManifestAckStatus {
    /// The manifest was validated, sanitized and persisted by the receiver.
    Accepted,
    /// The receiver already held a manifest for this `file_id`; the peer
    /// copy was not written (never-overwrite). This confirms the receiver
    /// holds *a* manifest for the file, not byte-identical content.
    AlreadyPresent,
    /// The receiver refused the manifest; `reason` says why.
    Rejected,
}

/// Hard ceiling for a manifest ACK rejection reason on the wire.
pub const MAX_MANIFEST_ACK_REASON_BYTES: usize = 256;

/// Acknowledgement for one `StorageManifestTransfer`, sent back over
/// `STORAGE_STREAM` by the receiving node. Bound to the exact transfer by
/// `manifest_hash` (blake3 of the `manifest_json` bytes as transmitted),
/// to the file by `file_id`, and to the acknowledging node by `sender`,
/// which receivers of the ACK must check against the transport-authenticated
/// sender. The transfer frame itself is unchanged, so older peers still
/// import replicated manifests; they simply never ACK, and senders must
/// report such deliveries as unconfirmed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageManifestAck {
    pub version: u16,
    /// The acknowledging node (the manifest receiver).
    pub sender: [u8; 32],
    pub file_id: [u8; 32],
    /// blake3 of the acknowledged transfer's `manifest_json` bytes.
    pub manifest_hash: [u8; 32],
    pub status: ManifestAckStatus,
    /// Bounded rejection reason; empty unless `status` is `Rejected`.
    #[serde(default)]
    pub reason: String,
}

impl StorageManifestAck {
    pub fn new(
        sender: [u8; 32],
        file_id: [u8; 32],
        manifest_hash: [u8; 32],
        status: ManifestAckStatus,
        reason: String,
    ) -> Self {
        Self {
            version: STORAGE_PROTOCOL_VERSION,
            sender,
            file_id,
            manifest_hash,
            status,
            reason,
        }
    }

    /// ACK for a received transfer, hashing its manifest bytes exactly as
    /// transmitted so the sender can correlate it with the copy it sent.
    pub fn for_transfer(
        sender: [u8; 32],
        transfer: &StorageManifestTransfer,
        status: ManifestAckStatus,
        reason: String,
    ) -> Self {
        Self::new(
            sender,
            transfer.file_id,
            *blake3::hash(transfer.manifest_json.as_bytes()).as_bytes(),
            status,
            reason,
        )
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.version != STORAGE_PROTOCOL_VERSION {
            return Err("unsupported storage manifest ack version".into());
        }
        if self.reason.len() > MAX_MANIFEST_ACK_REASON_BYTES
            || self.reason.chars().any(|c| c.is_control())
        {
            return Err("storage manifest ack reason out of bounds".into());
        }
        match self.status {
            ManifestAckStatus::Rejected if self.reason.is_empty() => {
                Err("rejected storage manifest ack must carry a reason".into())
            }
            ManifestAckStatus::Rejected => Ok(()),
            _ if !self.reason.is_empty() => {
                Err("non-rejected storage manifest ack must not carry a reason".into())
            }
            _ => Ok(()),
        }
    }

    /// Whether this ACK confirms the receiver holds a manifest for the file.
    pub fn is_confirmation(&self) -> bool {
        matches!(
            self.status,
            ManifestAckStatus::Accepted | ManifestAckStatus::AlreadyPresent
        )
    }
}

/// A decoded frame received on the shared stream 200.
///
/// Stream 200 is `STORAGE_STREAM` (this module) and was historically
/// also `ONECOIN_CONSENSUS_STREAM` (now 208; see
/// `ONECOIN_CONSENSUS_STREAM_LEGACY`). Receivers dual-accept legacy
/// consensus frames on 200 and must demultiplex by payload, not by
/// stream number alone: a frame is consensus only when it actually
/// decodes as a consensus message; everything else is offered to
/// the storage decoders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stream200Frame {
    Consensus(crate::onecoin_consensus_runtime::OnecoinConsensusMessage),
    StorageAck(StorageShardAck),
    StorageRequest(StorageShardRequest),
    StorageTransfer(StorageShardTransfer),
    StorageManifest(StorageManifestTransfer),
    StorageManifestAck(StorageManifestAck),
}

/// Payload-aware demultiplexer for the shared stream 200.
///
/// Consensus decoding is attempted first so an actual consensus envelope is
/// never consumed by the storage handler; a storage frame can never decode as
/// a consensus message because consensus messages are externally tagged
/// (`Proposal`/`Vote`/`Certificate`) while storage frames are versioned
/// structs. Unrecognized payloads return `None`.
pub fn demux_stream_200(bytes: &[u8]) -> Option<Stream200Frame> {
    if let Ok(message) = crate::onecoin_consensus_runtime::OnecoinConsensusMessage::decode(bytes) {
        return Some(Stream200Frame::Consensus(message));
    }
    // A frame is only routed once it also passes semantic validation:
    // decodability alone would let a wrong-version ACK, an out-of-range
    // request, or a hash-mismatched/oversized transfer reach handlers
    // that assume the demultiplexer already vetted it.
    if let Ok(ack) = serde_json::from_slice::<StorageShardAck>(bytes) {
        if ack.verify().is_ok() {
            return Some(Stream200Frame::StorageAck(ack));
        }
        return None;
    }
    if let Ok(request) = serde_json::from_slice::<StorageShardRequest>(bytes) {
        if request.verify().is_ok() {
            return Some(Stream200Frame::StorageRequest(request));
        }
        return None;
    }
    if let Ok(transfer) = serde_json::from_slice::<StorageShardTransfer>(bytes) {
        if transfer.verify().is_ok() {
            return Some(Stream200Frame::StorageTransfer(transfer));
        }
        return None;
    }
    if let Ok(manifest) = serde_json::from_slice::<StorageManifestTransfer>(bytes) {
        if manifest.verify().is_ok() {
            return Some(Stream200Frame::StorageManifest(manifest));
        }
        return None;
    }
    if let Ok(ack) = serde_json::from_slice::<StorageManifestAck>(bytes) {
        if ack.verify().is_ok() {
            return Some(Stream200Frame::StorageManifestAck(ack));
        }
        return None;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_response_integrity_is_verified() {
        let response = ShardResponse::new([1; 16], [2; 32], 4, b"hello".to_vec());
        let hash = *blake3::hash(b"hello").as_bytes();
        assert!(response.verify(&hash));
        assert!(!response.verify(&[0; 32]));
    }

    #[test]
    fn file_manifest_requires_1000_and_three() {
        let m = FileManifest {
            file_id: [3; 32],
            filename: "index.html".into(),
            original_size: 5,
            shard_count: 1000,
            replica_count: 3,
            shard_hashes: vec![[0; 32]; 1000],
        };
        assert!(m.validate().is_ok());
    }

    #[test]
    fn site_manifest_rejects_empty_sites() {
        let s = SiteManifest {
            site_id: [4; 32],
            hostname: "example.awe".into(),
            files: vec![],
            version: 1,
            access: crate::access::AccessDescriptor::open(),
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn small_file_transfer_verifies_with_scaled_policy() {
        // Regression guard for the node API bug: a shard belonging to a small
        // file must be sent with the 12-shard policy, not the 1000-shard
        // ceiling, otherwise `verify()` rejects it as out of range.
        let policy = crate::storage::StoragePolicy::for_file_size(1024);
        assert_eq!(policy.total_shards(), 12);
        let transfer = StorageShardTransfer::new(
            [7; 16],
            [1; 32],
            [2; 32],
            0,
            policy.total_shards() as u16,
            1024,
            b"shard-payload".to_vec(),
        );
        assert!(transfer.verify().is_ok());

        // The last valid index is accepted, the next one is rejected.
        let last = StorageShardTransfer::new(
            [7; 16],
            [1; 32],
            [2; 32],
            (policy.total_shards() - 1) as u16,
            policy.total_shards() as u16,
            1024,
            b"shard-payload".to_vec(),
        );
        assert!(last.verify().is_ok());

        let out_of_range = StorageShardTransfer::new(
            [7; 16],
            [1; 32],
            [2; 32],
            policy.total_shards() as u16,
            policy.total_shards() as u16,
            1024,
            b"shard-payload".to_vec(),
        );
        assert!(out_of_range.verify().is_err());
    }

    #[test]
    fn stream_200_demux_routes_storage_frames() {
        let ack = StorageShardAck::new([1; 16], [2; 32], 3, [4; 32]);
        let ack_bytes = serde_json::to_vec(&ack).unwrap();
        match demux_stream_200(&ack_bytes) {
            Some(Stream200Frame::StorageAck(decoded)) => assert_eq!(decoded, ack),
            other => panic!("ack misrouted: {other:?}"),
        }

        let request = StorageShardRequest::new([5; 16], [6; 32], [7; 32], 0, 12, [8; 32], 64, 4096);
        let request_bytes = serde_json::to_vec(&request).unwrap();
        match demux_stream_200(&request_bytes) {
            Some(Stream200Frame::StorageRequest(decoded)) => assert_eq!(decoded, request),
            other => panic!("request misrouted: {other:?}"),
        }

        let transfer = StorageShardTransfer::new(
            [9; 16],
            [1; 32],
            [2; 32],
            1,
            12,
            1024,
            b"shard-payload".to_vec(),
        );
        let transfer_bytes = serde_json::to_vec(&transfer).unwrap();
        match demux_stream_200(&transfer_bytes) {
            Some(Stream200Frame::StorageTransfer(decoded)) => assert_eq!(decoded, transfer),
            other => panic!("transfer misrouted: {other:?}"),
        }
    }

    #[test]
    fn stream_200_demux_routes_consensus_and_rejects_unknown() {
        // A signed vote is structurally constructible without an identity, so
        // this test exercises the tagged consensus encoding directly.
        let vote = crate::onecoin_consensus::SignedBlockVote {
            block_hash: [9; 32],
            height: 3,
            voter: crate::identity::AweId::from_public_key(&[7; 32]),
            approve: true,
            signature: [1; 64],
        };
        let bytes = crate::onecoin_consensus_runtime::OnecoinConsensusMessage::Vote(vote)
            .encode()
            .unwrap();
        match demux_stream_200(&bytes) {
            Some(Stream200Frame::Consensus(_)) => {}
            other => panic!("consensus message misrouted: {other:?}"),
        }

        // The consensus message must never be consumed as a storage frame.
        assert!(!matches!(
            demux_stream_200(&bytes),
            Some(Stream200Frame::StorageAck(_))
                | Some(Stream200Frame::StorageRequest(_))
                | Some(Stream200Frame::StorageTransfer(_))
        ));

        assert_eq!(demux_stream_200(b"not a frame"), None);
        assert_eq!(demux_stream_200(b""), None);
    }

    #[test]
    fn manifest_transfer_verifies_and_demuxes() {
        let file_id = [2u8; 32];
        let manifest = format!(
            r#"{{"version":1,"file_id":"{}","filename":"a.bin"}}"#,
            hex::encode(file_id)
        );
        let transfer = StorageManifestTransfer::new([1; 32], file_id, manifest);
        assert!(transfer.verify().is_ok());
        match demux_stream_200(&serde_json::to_vec(&transfer).unwrap()) {
            Some(Stream200Frame::StorageManifest(decoded)) => assert_eq!(decoded, transfer),
            other => panic!("manifest misrouted: {other:?}"),
        }
    }

    #[test]
    fn manifest_transfer_rejects_mismatch_oversize_and_garbage() {
        // Manifest naming a different file than the envelope.
        let mismatch = StorageManifestTransfer::new(
            [1; 32],
            [2; 32],
            format!(r#"{{"file_id":"{}"}}"#, hex::encode([3u8; 32])),
        );
        assert!(mismatch.verify().is_err());
        assert_eq!(
            demux_stream_200(&serde_json::to_vec(&mismatch).unwrap()),
            None
        );
        // Oversized body, non-object JSON, and unparseable JSON.
        let big = StorageManifestTransfer::new(
            [1; 32],
            [2; 32],
            "x".repeat(MAX_STORAGE_MANIFEST_BYTES + 1),
        );
        assert!(big.verify().is_err());
        assert!(
            StorageManifestTransfer::new([1; 32], [2; 32], "[1,2]".into())
                .verify()
                .is_err()
        );
        assert!(
            StorageManifestTransfer::new([1; 32], [2; 32], "nope".into())
                .verify()
                .is_err()
        );
        let mut wrong_version = StorageManifestTransfer::new(
            [1; 32],
            [2; 32],
            format!(r#"{{"file_id":"{}"}}"#, hex::encode([2u8; 32])),
        );
        wrong_version.version = STORAGE_PROTOCOL_VERSION + 1;
        assert!(wrong_version.verify().is_err());
    }

    #[test]
    fn manifest_ack_binds_transfer_and_demuxes() {
        let file_id = [2u8; 32];
        let manifest = format!(r#"{{"file_id":"{}"}}"#, hex::encode(file_id));
        let transfer = StorageManifestTransfer::new([1; 32], file_id, manifest);
        for status in [
            ManifestAckStatus::Accepted,
            ManifestAckStatus::AlreadyPresent,
        ] {
            let ack = StorageManifestAck::for_transfer([9; 32], &transfer, status, String::new());
            assert!(ack.verify().is_ok());
            assert!(ack.is_confirmation());
            assert_eq!(ack.sender, [9; 32]);
            assert_eq!(ack.file_id, file_id);
            assert_eq!(
                ack.manifest_hash,
                *blake3::hash(transfer.manifest_json.as_bytes()).as_bytes()
            );
            match demux_stream_200(&serde_json::to_vec(&ack).unwrap()) {
                Some(Stream200Frame::StorageManifestAck(decoded)) => assert_eq!(decoded, ack),
                other => panic!("manifest ack misrouted: {other:?}"),
            }
        }
        let rejected = StorageManifestAck::for_transfer(
            [9; 32],
            &transfer,
            ManifestAckStatus::Rejected,
            "manifest store full".into(),
        );
        assert!(rejected.verify().is_ok());
        assert!(!rejected.is_confirmation());
        match demux_stream_200(&serde_json::to_vec(&rejected).unwrap()) {
            Some(Stream200Frame::StorageManifestAck(decoded)) => assert_eq!(decoded, rejected),
            other => panic!("rejected manifest ack misrouted: {other:?}"),
        }
    }

    #[test]
    fn manifest_ack_rejects_unbounded_or_inconsistent_reasons() {
        let base = |status, reason: String| {
            StorageManifestAck::new([9; 32], [2; 32], [3; 32], status, reason)
        };
        // Rejected without a reason, accepted with one, oversized reason,
        // control characters, and wrong version are all refused and never
        // routed by the demultiplexer.
        for ack in [
            base(ManifestAckStatus::Rejected, String::new()),
            base(ManifestAckStatus::Accepted, "smuggled".into()),
            base(
                ManifestAckStatus::Rejected,
                "x".repeat(MAX_MANIFEST_ACK_REASON_BYTES + 1),
            ),
            base(ManifestAckStatus::Rejected, "bad\nreason".into()),
            {
                let mut ack = base(ManifestAckStatus::Accepted, String::new());
                ack.version = STORAGE_PROTOCOL_VERSION + 1;
                ack
            },
        ] {
            assert!(ack.verify().is_err(), "must reject: {ack:?}");
            assert_eq!(demux_stream_200(&serde_json::to_vec(&ack).unwrap()), None);
        }
        // A manifest ACK must never decode as a shard ACK or a transfer.
        let ack = base(ManifestAckStatus::Accepted, String::new());
        let bytes = serde_json::to_vec(&ack).unwrap();
        assert!(serde_json::from_slice::<StorageShardAck>(&bytes).is_err());
        assert!(serde_json::from_slice::<StorageManifestTransfer>(&bytes).is_err());
    }

    #[test]
    fn legacy_ack_without_durable_flag_decodes_as_non_durable() {
        // A pre-durable ACK frame from an older peer must still decode; it is
        // treated as non-durable placement evidence (never counted).
        let legacy = r#"{"version":1,"request_id":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"file_id":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"shard_index":3,"stored_object_id":[4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4]}"#;
        let ack: StorageShardAck = serde_json::from_str(legacy).unwrap();
        assert!(!ack.durable);
        assert!(!ack.evidence().durable);
    }

    #[test]
    fn demux_rejects_semantically_invalid_storage_frames() {
        // Wrong-version ACK decodes as JSON but must not be routed.
        let mut ack = StorageShardAck::new_durable([1; 16], [2; 32], 3, [4; 32]);
        ack.version = STORAGE_PROTOCOL_VERSION + 1;
        assert_eq!(demux_stream_200(&serde_json::to_vec(&ack).unwrap()), None);
        // Out-of-range shard index in an ACK.
        let ack = StorageShardAck::new_durable([1; 16], [2; 32], 1000, [4; 32]);
        assert!(ack.verify().is_err());
        assert_eq!(demux_stream_200(&serde_json::to_vec(&ack).unwrap()), None);
        // Hash-mismatched transfer.
        let mut transfer =
            StorageShardTransfer::new([9; 16], [1; 32], [2; 32], 1, 12, 1024, b"data".to_vec());
        transfer.payload_hash = [0; 32];
        assert_eq!(
            demux_stream_200(&serde_json::to_vec(&transfer).unwrap()),
            None
        );
        // A transfer frame smuggling an ACK-only field must not decode as
        // an ACK (serde ignores unknown fields unless denied).
        let transfer =
            StorageShardTransfer::new([9; 16], [1; 32], [2; 32], 1, 12, 1024, b"data".to_vec());
        let mut value = serde_json::to_value(&transfer).unwrap();
        value["stored_object_id"] = serde_json::json!(vec![4u8; 32]);
        assert_eq!(demux_stream_200(&serde_json::to_vec(&value).unwrap()), None);
    }

    #[test]
    fn storage_frame_size_bounds_are_enforced() {
        let empty = StorageShardTransfer::new([9; 16], [1; 32], [2; 32], 1, 12, 0, Vec::new());
        assert!(empty.verify().is_err());
        let oversized = StorageShardTransfer::new(
            [9; 16],
            [1; 32],
            [2; 32],
            1,
            12,
            1024,
            vec![0u8; MAX_STORAGE_SHARD_PAYLOAD_BYTES + 1],
        );
        assert!(oversized.verify().is_err());
        let greedy_request = StorageShardRequest::new(
            [5; 16],
            [6; 32],
            [7; 32],
            0,
            12,
            [8; 32],
            64,
            (MAX_STORAGE_SHARD_PAYLOAD_BYTES + 1) as u32,
        );
        assert!(greedy_request.verify().is_err());
    }

    #[test]
    fn durable_ack_round_trips_and_carries_evidence() {
        let ack = StorageShardAck::new_durable([1; 16], [2; 32], 3, [4; 32]);
        assert!(ack.durable);
        let bytes = serde_json::to_vec(&ack).unwrap();
        let decoded: StorageShardAck = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, ack);
        let evidence = decoded.evidence();
        assert!(evidence.durable);
        assert_eq!(evidence.file_id, [2; 32]);
        assert_eq!(evidence.shard_index, 3);
        assert_eq!(evidence.object_hash, [4; 32]);
    }
}
