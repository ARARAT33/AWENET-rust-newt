//! 33ID peer-identity announcement contract v1 (AWENET adoption).
//!
//! Builds the self-signed, expiring announcement defined by 33ID-
//! (`IDENTITY/PEER-IDENTITY-CONTRACT.md`, checked by
//! `tools/peer-identity-check.mjs`): identityId is
//! `"33id:ed25519:" + base64url(SHA-256(raw public key))`, status is
//! always `"local-unapproved"`, and the Ed25519 signature covers the
//! canonical newline payload. An announcement proves key possession
//! only: it is not approval and not account authentication, and this
//! module never emits any other status.

use crate::identity::Identity;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

pub const MAX_TTL_SEC: i64 = 7 * 24 * 3600;
pub const ANNOUNCEMENT_NOTE: &str = "Self-signed identity announcement. local-unapproved: no party has approved this peer/device; this is not authentication of any account.";

/// RFC 4648 base64url without padding (canonical: trailing padding
/// bits are zero by construction).
pub fn base64url_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

pub fn identity_id_for(public_key: &[u8; 32]) -> String {
    format!(
        "33id:ed25519:{}",
        base64url_nopad(&Sha256::digest(public_key))
    )
}

/// ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) for an epoch second, matching
/// the checker's `issuedAt`/`expiresAt` derivation exactly.
pub fn iso8601_utc(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm), proleptic Gregorian.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn valid_capability(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 64
        && c.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && c.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-')
        })
}

/// Build a signed AWENET peer announcement. Fails closed (Err) on a
/// non-positive or over-long TTL or invalid/duplicate capabilities;
/// never emits a status other than `local-unapproved`.
pub fn build_announcement(
    identity: &Identity,
    capabilities: &[&str],
    issued_at_epoch: i64,
    ttl_sec: i64,
) -> Result<serde_json::Value, String> {
    if ttl_sec <= 0 || ttl_sec > MAX_TTL_SEC {
        return Err(format!("ttl must be 1..={MAX_TTL_SEC} seconds"));
    }
    if capabilities.len() > 32 || !capabilities.iter().all(|c| valid_capability(c)) {
        return Err("capabilities must be at most 32 valid capability strings".into());
    }
    let mut sorted: Vec<&str> = capabilities.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err("capabilities must be unique".into());
    }
    let expires_at_epoch = issued_at_epoch
        .checked_add(ttl_sec)
        .ok_or("expiry overflow")?;
    let public_key = identity.public.public_key;
    let identity_id = identity_id_for(&public_key);
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let nonce = base64url_nopad(&nonce);
    // Canonical payload, byte-identical to the 33ID checker's
    // announcementPayload().
    let payload = [
        "33id-peer-announcement-v1".to_string(),
        identity_id.clone(),
        "AWENET".to_string(),
        "awenet-peer".to_string(),
        "local-unapproved".to_string(),
        nonce.clone(),
        capabilities.join(","),
        issued_at_epoch.to_string(),
        expires_at_epoch.to_string(),
    ]
    .join("\n");
    let signature = identity.sign(payload.as_bytes());
    Ok(serde_json::json!({
        "version": 1,
        "kind": "33id-peer-identity-announcement",
        "algorithm": "Ed25519",
        "identityId": identity_id,
        "publicKey": base64url_nopad(&public_key),
        "project": "AWENET",
        "subjectKind": "awenet-peer",
        "status": "local-unapproved",
        "capabilities": capabilities,
        "nonce": nonce,
        "issuedAt": iso8601_utc(issued_at_epoch),
        "expiresAt": iso8601_utc(expires_at_epoch),
        "issuedAtEpoch": issued_at_epoch,
        "expiresAtEpoch": expires_at_epoch,
        "signature": base64url_nopad(&signature),
        "note": ANNOUNCEMENT_NOTE,
    }))
}

/// Project -> subjectKind pairs of contract v1 (four-project scope),
/// mirroring the 33ID checker's PROJECT_SUBJECTS exactly.
pub const PROJECT_SUBJECTS: [(&str, &str); 4] = [
    ("AWENET", "awenet-peer"),
    ("AWEOS", "aweos-device"),
    ("AWE_OS_Cellkernel", "cellkernel-node"),
    ("33ID-", "33id-governance"),
];

const FIELDS: [&str; 16] = [
    "version",
    "kind",
    "algorithm",
    "identityId",
    "publicKey",
    "project",
    "subjectKind",
    "status",
    "capabilities",
    "nonce",
    "issuedAt",
    "expiresAt",
    "issuedAtEpoch",
    "expiresAtEpoch",
    "signature",
    "note",
];

/// Strict canonical base64url decode: exact length, alphabet only, and
/// re-encoding must reproduce the input (padding bits zero), so an
/// alias encoding cannot evade identity/nonce comparisons.
pub fn base64url_decode_canonical(text: &str, expected_len: usize) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let bytes = text.as_bytes();
    if bytes.len() != expected_len.div_ceil(3) * 4 - (3 - expected_len % 3) % 3 {
        return None;
    }
    let mut out = Vec::with_capacity(expected_len);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        for shift in [16, 8, 0] {
            if out.len() < expected_len {
                out.push((n >> shift) as u8);
            }
        }
    }
    if out.len() != expected_len || base64url_nopad(&out) != text {
        return None;
    }
    Some(out)
}

/// A peer announcement that passed full contract verification. Status
/// is always local-unapproved: key possession only, never approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAnnouncement {
    pub identity_id: String,
    pub public_key: [u8; 32],
    pub project: String,
    pub subject_kind: String,
    pub capabilities: Vec<String>,
    pub nonce: String,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
    /// The exact announcement object that was verified, retained so
    /// consumers (e.g. the 33ID peers adapter over
    /// GET /api/identity/peers) can re-verify the signature themselves
    /// instead of trusting this node's summary.
    pub announcement: serde_json::Value,
}

/// Verify an incoming announcement against contract v1, fail-closed,
/// mirroring 33ID `tools/peer-identity-check.mjs`: closed field set,
/// local-unapproved only, project/subjectKind pair, canonical
/// base64url, identityId = SHA-256 derivation of publicKey, TTL and
/// validity window at `now_epoch`, canonical note, Ed25519 signature
/// over the canonical payload.
pub fn verify_announcement(
    r: &serde_json::Value,
    now_epoch: i64,
) -> Result<VerifiedAnnouncement, String> {
    let obj = r.as_object().ok_or("announcement must be an object")?;
    for key in obj.keys() {
        if !FIELDS.contains(&key.as_str()) {
            return Err(format!("unknown field: {key}"));
        }
    }
    let get_str = |k: &str| obj.get(k).and_then(|v| v.as_str());
    if obj.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err("version must be 1".into());
    }
    if get_str("kind") != Some("33id-peer-identity-announcement") {
        return Err("kind must be 33id-peer-identity-announcement".into());
    }
    if get_str("algorithm") != Some("Ed25519") {
        return Err("algorithm must be Ed25519".into());
    }
    if get_str("status") != Some("local-unapproved") {
        return Err(
            "status must be local-unapproved; an announcement can never claim approval".into(),
        );
    }
    let project = get_str("project").ok_or("project missing")?;
    let subject = PROJECT_SUBJECTS
        .iter()
        .find(|(p, _)| *p == project)
        .map(|(_, s)| *s)
        .ok_or("project outside four-project scope")?;
    if get_str("subjectKind") != Some(subject) {
        return Err("subjectKind does not match project".into());
    }
    let public_key: [u8; 32] =
        base64url_decode_canonical(get_str("publicKey").ok_or("publicKey missing")?, 32)
            .and_then(|v| v.try_into().ok())
            .ok_or("publicKey must be canonical base64url (32 bytes)")?;
    let identity_id = get_str("identityId").ok_or("identityId missing")?;
    if identity_id != identity_id_for(&public_key) {
        return Err("identityId is not the SHA-256 derivation of publicKey".into());
    }
    let nonce = get_str("nonce").ok_or("nonce missing")?;
    if base64url_decode_canonical(nonce, 32).is_none() {
        return Err("nonce must be canonical base64url (32 bytes)".into());
    }
    let caps = obj
        .get("capabilities")
        .and_then(|v| v.as_array())
        .ok_or("capabilities must be an array")?;
    if caps.len() > 32 {
        return Err("capabilities must be at most 32".into());
    }
    let mut capabilities: Vec<String> = Vec::new();
    for c in caps {
        let c = c.as_str().ok_or("capability must be a string")?;
        if !valid_capability(c) || capabilities.iter().any(|x| x == c) {
            return Err("capabilities must be valid and unique".into());
        }
        capabilities.push(c.to_string());
    }
    let issued = obj
        .get("issuedAtEpoch")
        .and_then(|v| v.as_i64())
        .ok_or("issuedAtEpoch must be an integer")?;
    let expires = obj
        .get("expiresAtEpoch")
        .and_then(|v| v.as_i64())
        .ok_or("expiresAtEpoch must be an integer")?;
    if !(0..=253_402_300_799).contains(&issued) || !(0..=253_402_300_799).contains(&expires) {
        return Err("epoch out of range".into());
    }
    if expires <= issued || expires - issued > MAX_TTL_SEC {
        return Err("expiry must be after issue within max TTL".into());
    }
    if get_str("issuedAt") != Some(iso8601_utc(issued).as_str())
        || get_str("expiresAt") != Some(iso8601_utc(expires).as_str())
    {
        return Err("issuedAt/expiresAt do not match epoch fields".into());
    }
    if now_epoch >= expires {
        return Err("announcement has expired".into());
    }
    if now_epoch < issued {
        return Err("announcement is not yet valid".into());
    }
    if let Some(note) = obj.get("note") {
        if note.as_str() != Some(ANNOUNCEMENT_NOTE) {
            return Err("note must be the canonical local-unapproved disclaimer".into());
        }
    }
    let signature: [u8; 64] =
        base64url_decode_canonical(get_str("signature").ok_or("signature missing")?, 64)
            .and_then(|v| v.try_into().ok())
            .ok_or("signature must be canonical base64url (64 bytes)")?;
    let payload = [
        "33id-peer-announcement-v1".to_string(),
        identity_id.to_string(),
        project.to_string(),
        subject.to_string(),
        "local-unapproved".to_string(),
        nonce.to_string(),
        capabilities.join(","),
        issued.to_string(),
        expires.to_string(),
    ]
    .join("\n");
    if !Identity::verify_strict(&public_key, payload.as_bytes(), &signature) {
        return Err("signature verification failed".into());
    }
    Ok(VerifiedAnnouncement {
        identity_id: identity_id.to_string(),
        public_key,
        project: project.to_string(),
        subject_kind: subject.to_string(),
        capabilities,
        nonce: nonce.to_string(),
        issued_at_epoch: issued,
        expires_at_epoch: expires,
        announcement: r.clone(),
    })
}

/// Bounded table of verified peer announcements, keyed by
/// identityId. A newer announcement replaces an older one for the
/// same identity; expired entries are pruned on ingest and listing.
/// Entries prove key possession only (local-unapproved) and grant no
/// admission, trust, or account authentication.
///
/// A registry created with [`PeerIdentityRegistry::load`] is backed
/// by a JSON file (`{"version":1,"announcements":[...]}` holding the
/// exact verified announcement objects) and persists every mutation
/// (ingest, expiry prune) with an atomic tmp+rename write before the
/// mutation is committed in memory, so a failed write changes
/// neither memory nor disk. The default registry is in-memory only.
#[derive(Default)]
pub struct PeerIdentityRegistry {
    entries: std::collections::BTreeMap<String, VerifiedAnnouncement>,
    persist_path: Option<std::path::PathBuf>,
}

pub const MAX_PEER_IDENTITIES: usize = 1024;

/// Upper bound on announcements accepted in one gossip sync batch.
/// Bounds verification work per request; larger registries sync in
/// multiple batches. Excess is rejected whole, never truncated
/// silently (a truncated sync would look complete when it is not).
pub const MAX_GOSSIP_BATCH: usize = 64;

/// Peer-transport stream allocated to peer-identity gossip relay.
/// Two closed frame shapes share the stream: a batch
/// `{"announcements":[...]}` (the exact shape
/// [`PeerIdentityRegistry::export_batch`] produces and
/// [`PeerIdentityRegistry::ingest_batch`] consumes; unchanged from
/// the original allocation, so older receivers still ingest it)
/// and an acknowledgement `{"ack":{"keys":[...]}}` naming the
/// [`gossip_announcement_key`]s the receiver verified and
/// recorded from a batch. Streams 100 and 200-205 are allocated
/// to messenger, storage/consensus, ONECOIN transfer, verifier,
/// marketplace, network control, and user registry respectively;
/// 206 was free. Relay over this stream grants no trust: the
/// receiver re-verifies every announcement and entries stay
/// local-unapproved, and an ack only ever settles the sender's
/// delta bookkeeping toward the acking peer itself.
pub const PEER_IDENTITY_GOSSIP_STREAM: u32 = 206;

/// Hard cap on one gossip stream payload, independent of the local
/// policy's (usually smaller) `max_message_bytes` gate. A valid
/// announcement is well under 4 KiB (at most 32 capabilities of at
/// most 64 bytes plus fixed fields), so a full
/// [`MAX_GOSSIP_BATCH`] batch fits; anything larger was not produced
/// by `export_batch` and is rejected whole before parsing entries.
pub const MAX_GOSSIP_PAYLOAD_BYTES: usize = 256 * 1024;

/// Encode one gossip batch for [`PEER_IDENTITY_GOSSIP_STREAM`] in
/// the closed `{"announcements":[...]}` shape. Fails closed on an
/// empty batch (an empty `announcements` list is not a valid
/// gossip message; callers with nothing to export must not send),
/// a batch over [`MAX_GOSSIP_BATCH`], or an encoded payload over
/// [`MAX_GOSSIP_PAYLOAD_BYTES`]; never truncates silently.
pub fn encode_gossip_batch(announcements: &[serde_json::Value]) -> Result<Vec<u8>, String> {
    if announcements.is_empty() {
        return Err("gossip batch must not be empty".into());
    }
    if announcements.len() > MAX_GOSSIP_BATCH {
        return Err(format!(
            "gossip batch too large: {} > {MAX_GOSSIP_BATCH}",
            announcements.len()
        ));
    }
    let bytes = serde_json::to_vec(&serde_json::json!({ "announcements": announcements }))
        .map_err(|error| format!("gossip batch encode failed: {error}"))?;
    if bytes.len() > MAX_GOSSIP_PAYLOAD_BYTES {
        return Err(format!(
            "gossip payload too large: {} > {MAX_GOSSIP_PAYLOAD_BYTES}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Decode one [`PEER_IDENTITY_GOSSIP_STREAM`] payload. Fail-closed:
/// oversized payloads, invalid JSON, any shape other than the
/// closed `{"announcements":[...]}` object, empty batches, and
/// batches over [`MAX_GOSSIP_BATCH`] are rejected whole.
/// Decoding does not verify announcements; callers must pass
/// the result to [`PeerIdentityRegistry::ingest_batch`], which
/// re-verifies every entry (signature, derivation, expiry,
/// local-unapproved).
pub fn decode_gossip_batch(payload: &[u8]) -> Result<Vec<serde_json::Value>, String> {
    if payload.len() > MAX_GOSSIP_PAYLOAD_BYTES {
        return Err(format!(
            "gossip payload too large: {} > {MAX_GOSSIP_PAYLOAD_BYTES}",
            payload.len()
        ));
    }
    let value: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| "gossip payload is not valid JSON")?;
    let obj = value
        .as_object()
        .ok_or("gossip payload must be a closed {\"announcements\":[...]} object")?;
    if obj.len() != 1 || !obj.contains_key("announcements") {
        return Err("gossip payload must be a closed {\"announcements\":[...]} object".into());
    }
    let announcements = obj["announcements"]
        .as_array()
        .ok_or("gossip announcements must be an array")?;
    if announcements.is_empty() {
        return Err("gossip batch must not be empty".into());
    }
    if announcements.len() > MAX_GOSSIP_BATCH {
        return Err(format!(
            "gossip batch too large: {} > {MAX_GOSSIP_BATCH}",
            announcements.len()
        ));
    }
    Ok(announcements.clone())
}

/// Upper bound on one acked announcement key. A real key is
/// `identityId` (56 bytes) + `:` + signature (86 base64url bytes)
/// = 143 bytes; the unverified fallback key is shorter. Anything
/// longer was not produced by [`gossip_announcement_key`].
pub const MAX_GOSSIP_ACK_KEY_BYTES: usize = 256;

/// One decoded [`PEER_IDENTITY_GOSSIP_STREAM`] frame: either a
/// batch of announcements to ingest, or an acknowledgement of
/// announcement keys the sender of the ack verified and recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GossipStreamMessage {
    Batch(Vec<serde_json::Value>),
    Ack(Vec<String>),
}

fn validate_gossip_ack_keys(keys: &[String]) -> Result<(), String> {
    if keys.is_empty() {
        return Err("gossip ack must not be empty".into());
    }
    if keys.len() > MAX_GOSSIP_BATCH {
        return Err(format!(
            "gossip ack too large: {} > {MAX_GOSSIP_BATCH}",
            keys.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for key in keys {
        if key.is_empty() || key.len() > MAX_GOSSIP_ACK_KEY_BYTES {
            return Err("gossip ack key out of bounds".into());
        }
        if !seen.insert(key) {
            return Err("gossip ack keys must be unique".into());
        }
    }
    Ok(())
}

/// Encode one gossip acknowledgement for
/// [`PEER_IDENTITY_GOSSIP_STREAM`]: the closed
/// `{"ack":{"keys":[...]}}` shape. Only keys the receiver
/// actually verified and recorded may be acked; an empty ack is
/// not a valid frame (nothing recorded means nothing to ack, and
/// the sender's pending entries simply expire and retry). Fails
/// closed on empty/oversized/duplicate keys or an encoded
/// payload over [`MAX_GOSSIP_PAYLOAD_BYTES`].
pub fn encode_gossip_ack(keys: &[String]) -> Result<Vec<u8>, String> {
    validate_gossip_ack_keys(keys)?;
    let bytes = serde_json::to_vec(&serde_json::json!({ "ack": { "keys": keys } }))
        .map_err(|error| format!("gossip ack encode failed: {error}"))?;
    if bytes.len() > MAX_GOSSIP_PAYLOAD_BYTES {
        return Err(format!(
            "gossip ack payload too large: {} > {MAX_GOSSIP_PAYLOAD_BYTES}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Chunk ack keys into ack frames that each fit `max_payload_bytes`
/// (the local policy's `max_message_bytes`), so a large recorded
/// batch is acked in several frames the peer's size gate accepts
/// instead of one frame it drops. Keys are deduplicated; a single
/// key whose frame alone exceeds the bound is skipped (returned
/// in no chunk) rather than truncated — that key stays pending on
/// the sender and retries, it is never silently settled.
pub fn encode_gossip_ack_chunks(keys: &[String], max_payload_bytes: usize) -> Vec<Vec<u8>> {
    let unique: Vec<String> = keys
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .cloned()
        .collect();
    let mut chunks = Vec::new();
    let mut chunk: Vec<String> = Vec::new();
    for key in unique {
        chunk.push(key);
        let fits =
            encode_gossip_ack(&chunk).is_ok_and(|payload| payload.len() <= max_payload_bytes);
        if fits {
            continue;
        }
        let overflow = chunk.pop().expect("chunk non-empty");
        if !chunk.is_empty() {
            if let Ok(payload) = encode_gossip_ack(&chunk) {
                chunks.push(payload);
            }
            chunk.clear();
        }
        // The overflow alone in a fresh chunk: keep it only if a
        // one-key ack frame fits the bound at all.
        if encode_gossip_ack(std::slice::from_ref(&overflow))
            .is_ok_and(|payload| payload.len() <= max_payload_bytes)
        {
            chunk.push(overflow);
        }
    }
    if !chunk.is_empty() {
        if let Ok(payload) = encode_gossip_ack(&chunk) {
            chunks.push(payload);
        }
    }
    chunks
}

/// Decode one [`PEER_IDENTITY_GOSSIP_STREAM`] frame, dispatching
/// on its closed shape: exactly `{"announcements":[...]}` is a
/// batch, exactly `{"ack":{"keys":[...]}}` is an acknowledgement.
/// Anything else (extra fields, mixed shapes, empty batch/ack,
/// oversized payload) is rejected whole, fail-closed. Decoding a
/// batch does not verify announcements (see
/// [`decode_gossip_batch`]); decoding an ack does not settle
/// anything — the caller must pass the keys to
/// [`GossipRelayTracker::record_ack`] bound to the transport
/// sender, which only settles keys actually pending for that
/// peer.
pub fn decode_gossip_message(payload: &[u8]) -> Result<GossipStreamMessage, String> {
    if payload.len() > MAX_GOSSIP_PAYLOAD_BYTES {
        return Err(format!(
            "gossip payload too large: {} > {MAX_GOSSIP_PAYLOAD_BYTES}",
            payload.len()
        ));
    }
    let value: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| "gossip payload is not valid JSON")?;
    let obj = value
        .as_object()
        .ok_or("gossip payload must be a closed batch or ack object")?;
    if obj.len() == 1 && obj.contains_key("announcements") {
        return decode_gossip_batch(payload).map(GossipStreamMessage::Batch);
    }
    if obj.len() == 1 && obj.contains_key("ack") {
        let ack = obj["ack"]
            .as_object()
            .filter(|ack| ack.len() == 1 && ack.contains_key("keys"))
            .ok_or("gossip ack must be a closed {\"ack\":{\"keys\":[...]}} object")?;
        let raw_keys = ack["keys"]
            .as_array()
            .ok_or("gossip ack keys must be an array")?;
        let mut keys = Vec::with_capacity(raw_keys.len());
        for raw in raw_keys {
            keys.push(
                raw.as_str()
                    .ok_or("gossip ack keys must be strings")?
                    .to_string(),
            );
        }
        validate_gossip_ack_keys(&keys)?;
        return Ok(GossipStreamMessage::Ack(keys));
    }
    Err("gossip payload must be a closed batch or ack object".into())
}

/// The ack keys for one ingested batch: exactly the announcements
/// [`PeerIdentityRegistry::ingest_batch`] recorded (verified and
/// persisted), deduplicated. Rejected siblings are never acked —
/// they stay pending on the sender, expire, and retry — and a
/// persistence failure returns no report at all, so nothing from
/// such a batch is acked either.
pub fn gossip_ack_keys(
    announcements: &[serde_json::Value],
    report: &GossipSyncReport,
) -> Vec<String> {
    let rejected: std::collections::BTreeSet<usize> =
        report.rejected.iter().map(|(index, _)| *index).collect();
    let mut seen = std::collections::BTreeSet::new();
    announcements
        .iter()
        .enumerate()
        .filter(|(index, _)| !rejected.contains(index))
        .map(|(_, announcement)| gossip_announcement_key(announcement))
        .filter(|key| seen.insert(key.clone()))
        .collect()
}

/// How often a connected peer gets a full gossip re-send even when
/// every announcement was acked. Delta sends cover new/changed
/// announcements between full refreshes; the periodic full
/// refresh is the backstop for everything an ack cannot prove
/// (e.g. the receiver acked, then restarted with a wiped
/// registry while staying connected), so ack-based delta
/// tracking never becomes a correctness dependency.
pub const GOSSIP_FULL_REFRESH_SECS: i64 = 300;

/// How long a sent-but-unacked announcement stays pending before
/// it is planned again. An ack normally arrives within one relay
/// tick; a lost ack, a receiver that rejected the entry, or an
/// older peer that never acks all resolve the same honest way:
/// the key was never recorded delivered, so it is re-sent after
/// this window (the receiver re-ingests duplicates idempotently
/// and re-acks). Matches the previous fixed 60s resend cadence,
/// so a non-acking peer sees no more traffic than before acks
/// existed.
pub const GOSSIP_ACK_TIMEOUT_SECS: i64 = 60;

/// After a failed gossip send to a peer, wait this long before
/// planning another send to it, so a fast delta tick cannot hammer
/// a peer whose transport is failing. Matches the previous fixed
/// 60s full-resend cadence for the failure path only.
pub const GOSSIP_SEND_FAILURE_BACKOFF_SECS: i64 = 60;

/// Stable per-announcement key for delta tracking: the identity ID
/// plus the signature, which binds every signed field (nonce,
/// capabilities, issued/expiry), so a re-issued announcement for
/// the same identity is a different key and relays as a delta.
/// Announcements reaching the tracker were re-verified by
/// `export_batch`, so both fields are present; the fallback hashes
/// the whole object rather than trusting a partial key.
pub fn gossip_announcement_key(announcement: &serde_json::Value) -> String {
    match (
        announcement.get("identityId").and_then(|v| v.as_str()),
        announcement.get("signature").and_then(|v| v.as_str()),
    ) {
        (Some(identity_id), Some(signature)) => format!("{identity_id}:{signature}"),
        _ => format!(
            "unverified:{}",
            base64url_nopad(&Sha256::digest(announcement.to_string().as_bytes()))
        ),
    }
}

/// One planned gossip send to one peer: the announcements to put on
/// the wire now, and whether this is a full refresh (every current
/// announcement not already awaiting an ack) or a delta (only keys
/// neither acked as delivered nor awaiting an ack for this peer).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipRelayPlan {
    pub announcements: Vec<serde_json::Value>,
    pub full: bool,
}

#[derive(Clone, Debug, Default)]
struct GossipPeerRelayState {
    /// Keys the peer acked: it verified and recorded those
    /// announcements. Only [`GossipRelayTracker::record_ack`] adds
    /// here — a transport-accepted send never does. In-memory
    /// only: a restart forgets and the next send is a full
    /// refresh, never a false delta.
    delivered: std::collections::BTreeSet<String>,
    /// Keys sent and awaiting the peer's ack, with the send time.
    /// Pending keys are not re-planned until
    /// [`GOSSIP_ACK_TIMEOUT_SECS`] passes without an ack, then
    /// they are planned again (never having been recorded
    /// delivered). A full refresh re-sends delivered keys by
    /// moving them back here; if that ack is lost the key stays
    /// in `delivered` and the next full refresh is the backstop.
    pending: std::collections::BTreeMap<String, i64>,
    /// Keys deliberately skipped as oversized under the local
    /// message-size policy. Not delivered and not pending: delta
    /// plans exclude them (so the fast tick does not re-log them)
    /// and the next full refresh retries them in case the policy
    /// was raised meanwhile.
    skipped: std::collections::BTreeSet<String>,
    /// When the last full refresh was completely handed to the
    /// transport (every sendable payload accepted). The refresh
    /// interval runs from the attempt; delivery of its keys is
    /// settled individually by acks/pending expiry, not assumed.
    last_full_sent_at: Option<i64>,
    retry_after: Option<i64>,
}

impl GossipPeerRelayState {
    fn pending_unexpired(&self, key: &str, now_epoch: i64) -> bool {
        self.pending.get(key).is_some_and(|sent_at| {
            now_epoch >= *sent_at && now_epoch - *sent_at < GOSSIP_ACK_TIMEOUT_SECS
        })
    }
}

/// Per-peer delta tracker for stream-206 gossip relay. Without it
/// the relay re-sent the whole registry to every peer on every
/// cycle; with it a fast tick sends only new/changed announcements
/// and a full refresh every [`GOSSIP_FULL_REFRESH_SECS`].
///
/// Delivery is ack-based: [`Self::record_sent`] only marks keys
/// pending (the local transport accepted the payload, nothing
/// more), and only [`Self::record_ack`] — bound by the caller to
/// the transport-authenticated ack sender — records a key as
/// delivered. An unacked key is re-planned after
/// [`GOSSIP_ACK_TIMEOUT_SECS`], so a lost ack, a rejecting
/// receiver, or an older peer that never acks loses nothing; the
/// periodic full refresh and the disconnect prune (a
/// reconnecting peer always gets a full send) remain as
/// backstops for what an ack cannot prove. A peer can falsely
/// ack its own deliveries, but that only settles delta state
/// toward itself — it grants no trust and the full refresh
/// still re-sends everything.
/// Cumulative gossip relay counters plus current per-peer backlog,
/// for operator visibility (logs/API). Counters only ever increase
/// for the life of the tracker; a restart resets them together with
/// the delta state, so they never claim delivery across restarts.
/// `ack_keys_unmatched` counts acked keys that settled nothing
/// (never sent to that peer, already settled, or duplicate): a
/// rising value means a peer acks what it was not sent, which is
/// harmless to state but worth seeing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipRelayMetrics {
    pub peers_tracked: usize,
    pub keys_pending: usize,
    pub keys_delivered: usize,
    pub keys_skipped: usize,
    pub peers_in_backoff: usize,
    pub sent_keys_total: u64,
    pub ack_keys_settled_total: u64,
    pub ack_keys_unmatched_total: u64,
    pub skipped_keys_total: u64,
    pub send_failures_total: u64,
}

#[derive(Clone, Debug, Default)]
pub struct GossipRelayTracker {
    peers: std::collections::BTreeMap<String, GossipPeerRelayState>,
    sent_keys_total: u64,
    ack_keys_settled_total: u64,
    ack_keys_unmatched_total: u64,
    skipped_keys_total: u64,
    send_failures_total: u64,
}

impl GossipRelayTracker {
    /// Plan the next send to `peer_key` (the caller's stable peer
    /// identifier, e.g. hex awe_id). A peer never seen, a peer due
    /// a full refresh, and a peer whose last full refresh predates
    /// a clock step backwards get the full current set; other
    /// peers get only announcements neither acked-delivered nor
    /// skipped. Either way, keys already sent and still awaiting
    /// an ack inside [`GOSSIP_ACK_TIMEOUT_SECS`] are excluded (no
    /// duplicate in flight), and a peer in failure backoff gets
    /// an empty plan.
    pub fn plan(
        &self,
        peer_key: &str,
        announcements: &[serde_json::Value],
        now_epoch: i64,
    ) -> GossipRelayPlan {
        let Some(state) = self.peers.get(peer_key) else {
            return GossipRelayPlan {
                announcements: announcements.to_vec(),
                full: true,
            };
        };
        if state.retry_after.is_some_and(|until| now_epoch < until) {
            return GossipRelayPlan::default();
        }
        let full_due = state
            .last_full_sent_at
            .is_none_or(|last| now_epoch < last || now_epoch - last >= GOSSIP_FULL_REFRESH_SECS);
        let planned = announcements
            .iter()
            .filter(|a| {
                let key = gossip_announcement_key(a);
                if state.pending_unexpired(&key, now_epoch) {
                    return false;
                }
                full_due || (!state.delivered.contains(&key) && !state.skipped.contains(&key))
            })
            .cloned()
            .collect();
        GossipRelayPlan {
            announcements: planned,
            full: full_due,
        }
    }

    /// Record keys the transport accepted as pending an ack from
    /// `peer_key`. This is not delivery: the keys leave the
    /// pending set only via [`Self::record_ack`] or by expiring
    /// unacked and being planned again. Only call this after the
    /// send actually succeeded: an unrecorded key is simply
    /// planned again, so a failed send loses nothing.
    /// `full_complete` marks a full refresh whose every sendable
    /// payload was accepted, restarting the refresh interval.
    pub fn record_sent(
        &mut self,
        peer_key: &str,
        keys: &[String],
        full_complete: bool,
        now_epoch: i64,
    ) {
        self.sent_keys_total += keys.len() as u64;
        let state = self.peers.entry(peer_key.to_string()).or_default();
        for key in keys {
            state.pending.insert(key.clone(), now_epoch);
            state.skipped.remove(key);
        }
        if full_complete {
            state.last_full_sent_at = Some(now_epoch);
        }
        state.retry_after = None;
    }

    /// Record keys deliberately skipped as oversized under the
    /// current local policy. Skipped is neither delivered nor
    /// pending: delta plans exclude the keys until the next full
    /// refresh retries them.
    pub fn record_skipped(&mut self, peer_key: &str, keys: &[String]) {
        self.skipped_keys_total += keys.len() as u64;
        let state = self.peers.entry(peer_key.to_string()).or_default();
        state.skipped.extend(keys.iter().cloned());
    }

    /// Settle an ack from `peer_key`: keys that are actually
    /// pending for that peer move to delivered and are counted;
    /// keys never sent to it, already settled, or acked by a
    /// different peer settle nothing and are not counted. The
    /// caller must bind `peer_key` to the transport-authenticated
    /// sender of the ack frame — an ack is only ever evidence
    /// about the acking peer's own registry. Returns how many
    /// pending keys this ack settled.
    pub fn record_ack(&mut self, peer_key: &str, keys: &[String]) -> usize {
        let Some(state) = self.peers.get_mut(peer_key) else {
            self.ack_keys_unmatched_total += keys.len() as u64;
            return 0;
        };
        let mut settled = 0;
        for key in keys {
            if state.pending.remove(key).is_some() {
                state.delivered.insert(key.clone());
                settled += 1;
            }
        }
        self.ack_keys_settled_total += settled as u64;
        self.ack_keys_unmatched_total += (keys.len() - settled) as u64;
        settled
    }

    /// Record a failed send: planning for this peer pauses for
    /// [`GOSSIP_SEND_FAILURE_BACKOFF_SECS`], then the unsent keys
    /// are planned again (full if a refresh is due). Keys already
    /// pending from earlier payloads stay pending; their acks
    /// still settle normally.
    pub fn record_failure(&mut self, peer_key: &str, now_epoch: i64) {
        self.send_failures_total += 1;
        let state = self.peers.entry(peer_key.to_string()).or_default();
        state.retry_after = Some(now_epoch + GOSSIP_SEND_FAILURE_BACKOFF_SECS);
    }

    /// Snapshot of cumulative counters and current backlog at
    /// `now_epoch` (backoff is evaluated against it). Read-only:
    /// taking metrics never settles, expires, or prunes anything.
    pub fn metrics(&self, now_epoch: i64) -> GossipRelayMetrics {
        let mut m = GossipRelayMetrics {
            peers_tracked: self.peers.len(),
            sent_keys_total: self.sent_keys_total,
            ack_keys_settled_total: self.ack_keys_settled_total,
            ack_keys_unmatched_total: self.ack_keys_unmatched_total,
            skipped_keys_total: self.skipped_keys_total,
            send_failures_total: self.send_failures_total,
            ..Default::default()
        };
        for state in self.peers.values() {
            m.keys_pending += state.pending.len();
            m.keys_delivered += state.delivered.len();
            m.keys_skipped += state.skipped.len();
            if state.retry_after.is_some_and(|until| now_epoch < until) {
                m.peers_in_backoff += 1;
            }
        }
        m
    }

    /// Forget peers that are no longer connected, bounding memory
    /// and guaranteeing a reconnecting peer gets a full send (its
    /// registry may have been wiped while it was away); a late ack
    /// from a forgotten peer then settles nothing. Also drops
    /// delivered/pending/skipped keys that are no longer in the
    /// current announcement set, so expired/replaced
    /// announcements do not accumulate keys for the life of a
    /// connection.
    pub fn retain_connected(
        &mut self,
        connected: &std::collections::BTreeSet<String>,
        current: &[serde_json::Value],
    ) {
        self.peers
            .retain(|peer_key, _| connected.contains(peer_key));
        let current_keys: std::collections::BTreeSet<String> =
            current.iter().map(gossip_announcement_key).collect();
        for state in self.peers.values_mut() {
            state.delivered.retain(|key| current_keys.contains(key));
            state.pending.retain(|key, _| current_keys.contains(key));
            state.skipped.retain(|key| current_keys.contains(key));
        }
    }
}

/// Outcome of one gossip batch: identity IDs recorded (verified)
/// and per-index rejection reasons. Rejected announcements are
/// never echoed back or recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipSyncReport {
    pub recorded: Vec<String>,
    pub rejected: Vec<(usize, String)>,
}

/// On-disk format version for the persisted peer registry.
pub const PEER_REGISTRY_FILE_VERSION: i64 = 1;

/// Upper bound on the persisted file size accepted at load. A file
/// written by this code holds at most [`MAX_PEER_IDENTITIES`]
/// announcements of well under 1 KiB each; anything far larger was
/// not written by this code and is treated as corrupt rather than
/// read into memory unbounded.
const MAX_PEER_REGISTRY_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// What [`PeerIdentityRegistry::load`] observed, for honest startup
/// logging. `loaded`/`dropped` count announcements re-verified /
/// rejected at load; no entry is ever fabricated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerRegistryLoadReport {
    pub loaded: usize,
    pub dropped: usize,
    /// Set when a corrupt file was moved aside (preserved, never
    /// silently overwritten) and the registry started empty.
    pub corrupt_quarantined_to: Option<std::path::PathBuf>,
    /// False when the file could not be read or quarantined, in
    /// which case persistence is disabled for this session rather
    /// than risk overwriting state we could not inspect.
    pub persistence_enabled: bool,
}

impl PeerIdentityRegistry {
    /// Load the registry from `path`, re-verifying every stored
    /// announcement (signature, identity derivation, expiry at
    /// `now_epoch`) exactly as ingest does; entries that fail are
    /// dropped and counted, never trusted from disk.
    ///
    /// Fail-closed file handling, matching the node's other
    /// non-critical state files: a missing file starts empty; a
    /// corrupt file (unparseable, wrong version/shape, oversized)
    /// is logged, quarantined aside byte-for-byte, and the registry
    /// starts empty; an unreadable file is logged and persistence
    /// is disabled for the session. Announcements are expiring,
    /// local-unapproved key-possession proofs, so starting empty
    /// grants nothing and peers can simply re-announce.
    pub fn load(
        path: impl Into<std::path::PathBuf>,
        now_epoch: i64,
    ) -> (Self, PeerRegistryLoadReport) {
        let path = path.into();
        let mut report = PeerRegistryLoadReport {
            persistence_enabled: true,
            ..Default::default()
        };
        let empty = |report: PeerRegistryLoadReport, persist_path| {
            (
                Self {
                    entries: Default::default(),
                    persist_path,
                },
                report,
            )
        };
        let bytes = match std::fs::metadata(&path) {
            Ok(metadata) if metadata.len() > MAX_PEER_REGISTRY_FILE_BYTES => {
                eprintln!(
                    "AWENET: peer identity registry {path:?} is {} bytes (limit {MAX_PEER_REGISTRY_FILE_BYTES}); treating as corrupt",
                    metadata.len()
                );
                return Self::quarantine_corrupt(path, now_epoch, report);
            }
            Ok(_) => match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) => {
                    eprintln!(
                        "AWENET: peer identity registry {path:?} could not be read ({error}); starting empty with persistence disabled"
                    );
                    report.persistence_enabled = false;
                    return empty(report, None);
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return empty(report, Some(path));
            }
            Err(error) => {
                eprintln!(
                    "AWENET: peer identity registry {path:?} could not be inspected ({error}); starting empty with persistence disabled"
                );
                report.persistence_enabled = false;
                return empty(report, None);
            }
        };
        let announcements = match Self::parse_persisted(&bytes) {
            Ok(announcements) => announcements,
            Err(reason) => {
                eprintln!(
                    "AWENET: peer identity registry {path:?} is corrupt ({reason}); starting empty"
                );
                return Self::quarantine_corrupt(path, now_epoch, report);
            }
        };
        let mut registry = Self::default();
        for announcement in &announcements {
            // Full re-verification on load: disk contents are
            // untrusted input, exactly like a fresh POST.
            if registry.ingest(announcement, now_epoch).is_err() {
                report.dropped += 1;
            }
        }
        report.loaded = registry.entries.len();
        registry.persist_path = Some(path);
        if report.dropped > 0 {
            eprintln!(
                "AWENET: peer identity registry dropped {} stored announcement(s) that failed re-verification or had expired; {} loaded",
                report.dropped, report.loaded
            );
            // Rewrite the cleaned snapshot so rejected entries do
            // not linger on disk; failure only leaves them to be
            // re-dropped at the next load, and is logged.
            if let Err(error) = registry.persist(&registry.entries) {
                eprintln!("AWENET: {error}");
            }
        }
        (registry, report)
    }

    fn parse_persisted(bytes: &[u8]) -> Result<Vec<serde_json::Value>, String> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|error| format!("invalid JSON: {error}"))?;
        let obj = value.as_object().ok_or("top level must be an object")?;
        for key in obj.keys() {
            if key != "version" && key != "announcements" {
                return Err(format!("unknown field: {key}"));
            }
        }
        if obj.get("version").and_then(|v| v.as_i64()) != Some(PEER_REGISTRY_FILE_VERSION) {
            return Err(format!("version must be {PEER_REGISTRY_FILE_VERSION}"));
        }
        let announcements = obj
            .get("announcements")
            .and_then(|v| v.as_array())
            .ok_or("announcements must be an array")?;
        if announcements.len() > MAX_PEER_IDENTITIES {
            return Err(format!(
                "announcements exceeds the {MAX_PEER_IDENTITIES}-entry registry bound"
            ));
        }
        Ok(announcements.clone())
    }

    /// Move a corrupt registry file aside, preserving its bytes for
    /// inspection, and start empty. If the move fails, persistence
    /// is disabled instead of ever overwriting the corrupt file.
    fn quarantine_corrupt(
        path: std::path::PathBuf,
        now_epoch: i64,
        mut report: PeerRegistryLoadReport,
    ) -> (Self, PeerRegistryLoadReport) {
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "peer-identities.json".to_string());
        let parent = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let mut candidate = parent.join(format!("{file_name}.corrupt-{now_epoch}"));
        let mut suffix = 1;
        while candidate.exists() {
            candidate = parent.join(format!("{file_name}.corrupt-{now_epoch}-{suffix}"));
            suffix += 1;
        }
        match std::fs::rename(&path, &candidate) {
            Ok(()) => {
                eprintln!(
                    "AWENET: corrupt peer identity registry quarantined to {candidate:?}; starting empty"
                );
                report.corrupt_quarantined_to = Some(candidate);
                (
                    Self {
                        entries: Default::default(),
                        persist_path: Some(path),
                    },
                    report,
                )
            }
            Err(error) => {
                eprintln!(
                    "AWENET: corrupt peer identity registry {path:?} could not be quarantined ({error}); starting empty with persistence disabled"
                );
                report.persistence_enabled = false;
                (
                    Self {
                        entries: Default::default(),
                        persist_path: None,
                    },
                    report,
                )
            }
        }
    }

    /// Atomically persist `entries` (tmp+rename via
    /// [`crate::storage::atomic_write_json_pretty`]) when this
    /// registry is file-backed; a no-op for in-memory registries.
    fn persist(
        &self,
        entries: &std::collections::BTreeMap<String, VerifiedAnnouncement>,
    ) -> Result<(), String> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        let snapshot = serde_json::json!({
            "version": PEER_REGISTRY_FILE_VERSION,
            "announcements": entries
                .values()
                .map(|entry| entry.announcement.clone())
                .collect::<Vec<_>>(),
        });
        crate::storage::atomic_write_json_pretty(path, &snapshot)
            .map_err(|error| format!("peer registry persistence failed: {error}"))
    }

    pub fn ingest(
        &mut self,
        announcement: &serde_json::Value,
        now_epoch: i64,
    ) -> Result<VerifiedAnnouncement, String> {
        let verified = verify_announcement(announcement, now_epoch)?;
        // Apply the mutation to a candidate copy and persist it
        // before committing, so a failed write leaves both the
        // in-memory registry and the file exactly as they were.
        let mut entries = self.entries.clone();
        entries.retain(|_, e| e.expires_at_epoch > now_epoch);
        if let Some(existing) = entries.get(&verified.identity_id) {
            if existing.issued_at_epoch > verified.issued_at_epoch {
                return Err("stale announcement for identity".into());
            }
            if existing.nonce == verified.nonce
                && existing.issued_at_epoch == verified.issued_at_epoch
            {
                let existing = existing.clone();
                self.persist(&entries)?;
                self.entries = entries;
                return Ok(existing);
            }
        } else if entries.len() >= MAX_PEER_IDENTITIES {
            return Err("peer identity registry full".into());
        }
        entries.insert(verified.identity_id.clone(), verified.clone());
        self.persist(&entries)?;
        self.entries = entries;
        Ok(verified)
    }

    /// Gossip sync: ingest a batch of announcements relayed by a
    /// peer. Every entry is verified exactly as a direct ingest
    /// (signature, derivation, expiry, local-unapproved); relaying
    /// grants no trust and a forged entry cannot ride along with
    /// valid ones. Valid entries are recorded even when siblings
    /// are rejected. A persistence failure aborts with Err (the
    /// caller must not report partial success as durable).
    pub fn ingest_batch(
        &mut self,
        announcements: &[serde_json::Value],
        now_epoch: i64,
    ) -> Result<GossipSyncReport, String> {
        if announcements.len() > MAX_GOSSIP_BATCH {
            return Err(format!(
                "gossip batch too large: {} > {MAX_GOSSIP_BATCH}",
                announcements.len()
            ));
        }
        let mut report = GossipSyncReport::default();
        for (index, announcement) in announcements.iter().enumerate() {
            match self.ingest(announcement, now_epoch) {
                Ok(verified) => report.recorded.push(verified.identity_id),
                Err(error) if error.starts_with("peer registry persistence failed") => {
                    return Err(error);
                }
                Err(error) => report.rejected.push((index, error)),
            }
        }
        Ok(report)
    }

    /// Export one gossip batch in exactly the closed
    /// `{"announcements":[...]}` shape `ingest_batch` (POST
    /// /api/identity/peers/sync) accepts, so a peer can fetch this
    /// node's announcements and relay them to another node verbatim.
    ///
    /// Every exported announcement is re-verified at `now_epoch`
    /// (signature, identity derivation, expiry, local-unapproved)
    /// immediately before export: registry contents are never
    /// relayed on the strength of an earlier check. Entries that
    /// fail re-verification or have expired are pruned (and the
    /// prune persisted, as in [`Self::list`]) and never exported.
    ///
    /// `own_announcement`, when given, is this node's own fresh
    /// self-signed announcement: it is verified like any other
    /// entry, exported first, and de-duplicated against a recorded
    /// entry for the same identity, so two nodes can learn each
    /// other (not only third parties) from one export/sync round.
    /// An own announcement that fails verification fails the whole
    /// export closed rather than silently exporting peers only.
    ///
    /// Ordering is deterministic (own announcement first, then
    /// recorded peers by identityId) and each batch holds at most
    /// [`MAX_GOSSIP_BATCH`] announcements — the largest batch sync
    /// accepts — so callers page with `offset` += batch length
    /// until a short/empty batch. Exported entries remain
    /// local-unapproved key-possession proofs; relaying them
    /// grants no admission, trust, or account authentication, and
    /// the receiving node re-verifies every entry on ingest.
    pub fn export_batch(
        &mut self,
        now_epoch: i64,
        offset: usize,
        own_announcement: Option<&serde_json::Value>,
    ) -> Result<Vec<serde_json::Value>, String> {
        let own = match own_announcement {
            Some(announcement) => Some(verify_announcement(announcement, now_epoch)?),
            None => None,
        };
        let before = self.entries.len();
        self.entries.retain(|identity_id, entry| {
            entry.expires_at_epoch > now_epoch
                && verify_announcement(&entry.announcement, now_epoch)
                    .is_ok_and(|verified| &verified.identity_id == identity_id)
        });
        if self.entries.len() != before {
            if let Err(error) = self.persist(&self.entries) {
                eprintln!("AWENET: {error}");
            }
        }
        let mut announcements: Vec<serde_json::Value> = Vec::new();
        if let Some(own) = &own {
            announcements.push(own.announcement.clone());
        }
        announcements.extend(
            self.entries
                .values()
                .filter(|entry| {
                    own.as_ref()
                        .is_none_or(|own| own.identity_id != entry.identity_id)
                })
                .map(|entry| entry.announcement.clone()),
        );
        Ok(announcements
            .into_iter()
            .skip(offset)
            .take(MAX_GOSSIP_BATCH)
            .collect())
    }

    pub fn list(&mut self, now_epoch: i64) -> Vec<VerifiedAnnouncement> {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires_at_epoch > now_epoch);
        if self.entries.len() != before {
            // Expiry prune is a mutation: persist it. On failure
            // the pruned entries stay pruned in memory and are
            // re-dropped by re-verification at the next load, so
            // logging (not resurrecting them) is the honest path.
            if let Err(error) = self.persist(&self.entries) {
                eprintln!("AWENET: {error}");
            }
        }
        self.entries.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Username;

    fn identity() -> Identity {
        Identity::from_secret(Username::new("peer-test").unwrap(), [7u8; 32])
    }

    #[test]
    fn base64url_and_iso8601_are_canonical() {
        assert_eq!(base64url_nopad(&[]), "");
        assert_eq!(base64url_nopad(&[0xff]), "_w");
        assert_eq!(base64url_nopad(&[0xff, 0xff]), "__8");
        assert_eq!(base64url_nopad(&[0xff, 0xff, 0xff]), "____");
        assert_eq!(base64url_nopad(&[0u8; 32]).len(), 43);
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601_utc(253_402_300_799), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn announcement_is_self_signed_and_local_unapproved() {
        let id = identity();
        let a = build_announcement(&id, &["storage", "messenger"], 1_767_225_600, 3600).unwrap();
        assert_eq!(a["status"], "local-unapproved");
        assert_eq!(a["project"], "AWENET");
        assert_eq!(a["subjectKind"], "awenet-peer");
        assert_eq!(a["identityId"], identity_id_for(&id.public.public_key));
        assert_eq!(a["issuedAt"], "2026-01-01T00:00:00Z");
        assert_eq!(a["expiresAt"], "2026-01-01T01:00:00Z");
        assert_eq!(a["nonce"].as_str().unwrap().len(), 43);
        assert_eq!(a["signature"].as_str().unwrap().len(), 86);
        // Rebuild the canonical payload from the emitted fields and
        // verify the signature against the raw public key, exactly as
        // the 33ID checker does.
        let payload = format!(
            "33id-peer-announcement-v1\n{}\nAWENET\nawenet-peer\nlocal-unapproved\n{}\nstorage,messenger\n1767225600\n1767229200",
            a["identityId"].as_str().unwrap(),
            a["nonce"].as_str().unwrap()
        );
        let sig_b64 = a["signature"].as_str().unwrap();
        let mut sig = [0u8; 64];
        // Decode via the inverse mapping used only in this test.
        let val = |c: u8| -> u8 {
            match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'-' => 62,
                _ => 63,
            }
        };
        let bytes: Vec<u8> = sig_b64.bytes().map(val).collect();
        for (i, chunk) in bytes.chunks(4).enumerate() {
            let n = ((chunk[0] as u32) << 18)
                | ((chunk[1] as u32) << 12)
                | ((*chunk.get(2).unwrap_or(&0) as u32) << 6)
                | *chunk.get(3).unwrap_or(&0) as u32;
            for (j, shift) in [16, 8, 0].iter().enumerate() {
                if i * 3 + j < 64 {
                    sig[i * 3 + j] = (n >> shift) as u8;
                }
            }
        }
        assert!(Identity::verify(
            &id.public.public_key,
            payload.as_bytes(),
            &sig
        ));
    }

    #[test]
    fn announcement_fails_closed_on_bad_ttl_or_capabilities() {
        let id = identity();
        assert!(build_announcement(&id, &[], 0, 0).is_err());
        assert!(build_announcement(&id, &[], 0, MAX_TTL_SEC + 1).is_err());
        assert!(build_announcement(&id, &["Bad Cap"], 0, 60).is_err());
        assert!(build_announcement(&id, &["storage", "storage"], 0, 60).is_err());
        assert!(build_announcement(&id, &["storage"], 0, MAX_TTL_SEC).is_ok());
    }
    #[test]
    fn verify_round_trips_and_rejects_forgery() {
        let id = identity();
        let now = 1_767_225_600;
        let a = build_announcement(&id, &["storage"], now, 3600).unwrap();
        let v = verify_announcement(&a, now + 10).unwrap();
        assert_eq!(v.project, "AWENET");
        assert_eq!(v.capabilities, ["storage"]);
        // Forged approval status, tampered capability, wrong project
        // pairing, unknown field, and expiry all fail closed.
        let mut forged = a.clone();
        forged["status"] = "approved".into();
        assert!(verify_announcement(&forged, now).is_err());
        let mut tampered = a.clone();
        tampered["capabilities"] = serde_json::json!(["storage", "admin"]);
        assert!(verify_announcement(&tampered, now).is_err());
        let mut wrong_pair = a.clone();
        wrong_pair["project"] = "AWEOS".into();
        assert!(verify_announcement(&wrong_pair, now).is_err());
        let mut extra = a.clone();
        extra["approvedBy"] = "governance".into();
        assert!(verify_announcement(&extra, now).is_err());
        assert!(verify_announcement(&a, now + 3600).is_err());
        assert!(verify_announcement(&a, now - 1).is_err());
        let mut bad_note = a.clone();
        bad_note["note"] = "approved by governance".into();
        assert!(verify_announcement(&bad_note, now).is_err());
    }

    #[test]
    fn registry_replaces_stale_and_prunes_expired() {
        let id = identity();
        let now = 1_767_225_600;
        let mut reg = PeerIdentityRegistry::default();
        let a1 = build_announcement(&id, &["storage"], now, 3600).unwrap();
        reg.ingest(&a1, now).unwrap();
        // Idempotent re-ingest of the same announcement.
        reg.ingest(&a1, now + 5).unwrap();
        assert_eq!(reg.list(now + 5).len(), 1);
        let a2 = build_announcement(&id, &["messenger"], now + 60, 3600).unwrap();
        reg.ingest(&a2, now + 60).unwrap();
        let listed = reg.list(now + 60);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].capabilities, ["messenger"]);
        // Older announcement cannot roll the entry back.
        assert!(reg.ingest(&a1, now + 70).is_err());
        // After expiry the entry is pruned, not shown as current.
        assert!(reg.list(now + 60 + 3600).is_empty());
    }

    fn temp_registry_dir(label: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "awenet-peer-registry-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn other_identity() -> Identity {
        Identity::from_secret(Username::new("peer-test-two").unwrap(), [9u8; 32])
    }

    #[test]
    fn registry_persists_and_reloads_with_reverification() {
        let now = 1_767_225_600;
        let dir = temp_registry_dir("round-trip");
        let path = dir.join("peer-identities.json");
        // Missing file: empty registry, persistence enabled.
        let (mut reg, report) = PeerIdentityRegistry::load(&path, now);
        assert_eq!(report.loaded, 0);
        assert_eq!(report.dropped, 0);
        assert!(report.persistence_enabled);
        assert!(report.corrupt_quarantined_to.is_none());
        let a1 = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let a2 = build_announcement(&other_identity(), &["messenger"], now, 3600).unwrap();
        reg.ingest(&a1, now).unwrap();
        reg.ingest(&a2, now).unwrap();
        // Idempotent re-ingest does not duplicate the entry.
        reg.ingest(&a1, now + 5).unwrap();
        assert_eq!(reg.list(now + 5).len(), 2);
        // The file holds the exact verified announcements, and no
        // atomic-write temp file is left behind.
        let on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(on_disk["version"], PEER_REGISTRY_FILE_VERSION);
        assert_eq!(on_disk["announcements"].as_array().unwrap().len(), 2);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
        // Reload: both entries re-verify and come back identical.
        let (mut reloaded, report) = PeerIdentityRegistry::load(&path, now + 10);
        assert_eq!(report.loaded, 2);
        assert_eq!(report.dropped, 0);
        let listed = reloaded.list(now + 10);
        assert_eq!(listed.len(), 2);
        let mut announcements: Vec<_> = listed
            .iter()
            .map(|entry| entry.announcement.clone())
            .collect();
        announcements.sort_by_key(|a| a["identityId"].as_str().unwrap().to_string());
        let mut expected = vec![a1, a2];
        expected.sort_by_key(|a| a["identityId"].as_str().unwrap().to_string());
        assert_eq!(announcements, expected);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupt_registry_file_is_quarantined_and_starts_empty() {
        let now = 1_767_225_600;
        for (label, contents) in [
            ("invalid-json", "{not json".to_string()),
            (
                "wrong-version",
                serde_json::json!({"version": 99, "announcements": []}).to_string(),
            ),
            (
                "unknown-field",
                serde_json::json!({"version": 1, "announcements": [], "approved": true})
                    .to_string(),
            ),
        ] {
            let dir = temp_registry_dir(label);
            let path = dir.join("peer-identities.json");
            std::fs::write(&path, &contents).unwrap();
            let (mut reg, report) = PeerIdentityRegistry::load(&path, now);
            assert_eq!(report.loaded, 0, "{label}");
            assert!(report.persistence_enabled, "{label}");
            // Corrupt bytes are preserved aside, never overwritten,
            // and no peer is fabricated.
            let quarantined = report
                .corrupt_quarantined_to
                .clone()
                .unwrap_or_else(|| panic!("{label}: corrupt file not quarantined"));
            assert_eq!(std::fs::read_to_string(&quarantined).unwrap(), contents);
            assert!(!path.exists(), "{label}");
            assert!(reg.list(now).is_empty(), "{label}");
            // The registry recovers: a fresh ingest writes a new
            // valid file that reloads.
            let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
            reg.ingest(&a, now).unwrap();
            let (mut reloaded, report) = PeerIdentityRegistry::load(&path, now + 1);
            assert_eq!(report.loaded, 1, "{label}");
            assert_eq!(reloaded.list(now + 1).len(), 1, "{label}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn tampered_and_expired_stored_announcements_are_dropped_on_load() {
        let now = 1_767_225_600;
        let dir = temp_registry_dir("dropped");
        let path = dir.join("peer-identities.json");
        let valid = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let mut tampered = build_announcement(&other_identity(), &["storage"], now, 3600).unwrap();
        tampered["capabilities"] = serde_json::json!(["storage", "admin"]);
        let expired =
            build_announcement(&other_identity(), &["storage"], now - 7200, 3600).unwrap();
        std::fs::write(
            &path,
            serde_json::json!({
                "version": PEER_REGISTRY_FILE_VERSION,
                "announcements": [valid, tampered, expired],
            })
            .to_string(),
        )
        .unwrap();
        let (mut reg, report) = PeerIdentityRegistry::load(&path, now);
        assert_eq!(report.loaded, 1);
        assert_eq!(report.dropped, 2);
        assert!(report.corrupt_quarantined_to.is_none());
        let listed = reg.list(now);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].capabilities, ["storage"]);
        // The cleaned snapshot is rewritten so rejected entries do
        // not linger on disk.
        let on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(on_disk["announcements"].as_array().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn expiry_prune_is_persisted() {
        let now = 1_767_225_600;
        let dir = temp_registry_dir("prune");
        let path = dir.join("peer-identities.json");
        let (mut reg, _) = PeerIdentityRegistry::load(&path, now);
        let a = build_announcement(&identity(), &["storage"], now, 60).unwrap();
        reg.ingest(&a, now).unwrap();
        assert!(reg.list(now + 61).is_empty());
        let on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(on_disk["announcements"].as_array().unwrap().len(), 0);
        let (mut reloaded, report) = PeerIdentityRegistry::load(&path, now + 61);
        assert_eq!(report.loaded, 0);
        assert!(reloaded.list(now + 61).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn failed_persist_rolls_back_ingest() {
        let now = 1_767_225_600;
        let dir = temp_registry_dir("persist-failure");
        let path = dir.join("peer-identities.json");
        let (mut reg, report) = PeerIdentityRegistry::load(&path, now);
        assert!(report.persistence_enabled);
        // A directory where the file belongs makes the atomic
        // rename fail; the ingest must fail closed with neither
        // memory nor disk mutated.
        std::fs::create_dir_all(&path).unwrap();
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let error = reg.ingest(&a, now).unwrap_err();
        assert!(
            error.starts_with("peer registry persistence failed"),
            "{error}"
        );
        assert!(reg.list(now).is_empty());
        assert!(path.is_dir());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn gossip_batch_records_valid_and_rejects_forged_siblings() {
        let now = 1_767_225_600;
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let other = Identity::from_secret(Username::new("peer-two").unwrap(), [9u8; 32]);
        let b = build_announcement(&other, &["messenger"], now, 3600).unwrap();
        let mut forged = b.clone();
        forged["status"] = "approved".into();
        let mut reg = PeerIdentityRegistry::default();
        let report = reg
            .ingest_batch(&[a.clone(), forged, b.clone(), a.clone()], now)
            .unwrap();
        assert_eq!(report.recorded.len(), 3); // idempotent re-ingest counts
        assert_eq!(report.rejected.len(), 1);
        assert_eq!(report.rejected[0].0, 1);
        assert_eq!(reg.list(now).len(), 2);
        // Oversized batch rejected whole, nothing recorded.
        let big = vec![a; MAX_GOSSIP_BATCH + 1];
        let mut reg2 = PeerIdentityRegistry::default();
        assert!(reg2.ingest_batch(&big, now).is_err());
        assert!(reg2.list(now).is_empty());
        // Empty batch is a no-op success.
        assert_eq!(
            reg2.ingest_batch(&[], now).unwrap(),
            GossipSyncReport::default()
        );
    }

    #[test]
    fn export_batch_round_trips_into_a_fresh_registry() {
        let now = 1_767_225_600;
        let own = build_announcement(&identity(), &["storage", "messenger"], now, 3600).unwrap();
        let peer = build_announcement(&other_identity(), &["storage"], now, 3600).unwrap();
        let mut reg = PeerIdentityRegistry::default();
        reg.ingest(&peer, now).unwrap();
        // Own announcement is exported first so two nodes learn each
        // other, not only third parties; every entry stays
        // local-unapproved.
        let exported = reg.export_batch(now + 5, 0, Some(&own)).unwrap();
        assert_eq!(exported.len(), 2);
        assert_eq!(exported[0], own);
        assert_eq!(exported[1], peer);
        assert!(exported.iter().all(|a| a["status"] == "local-unapproved"));
        // The export is exactly what sync accepts: a fresh registry
        // records both entries with no rejections.
        let mut fresh = PeerIdentityRegistry::default();
        let report = fresh.ingest_batch(&exported, now + 5).unwrap();
        assert_eq!(report.recorded.len(), 2);
        assert!(report.rejected.is_empty());
        assert_eq!(fresh.list(now + 5).len(), 2);
        // Without an own announcement only recorded peers export,
        // and an offset past the end is an empty (final) batch.
        assert_eq!(reg.export_batch(now + 5, 0, None).unwrap(), vec![peer]);
        assert!(reg
            .export_batch(now + 5, 99, Some(&own))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn export_batch_dedupes_own_and_fails_closed() {
        let now = 1_767_225_600;
        let own = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let mut reg = PeerIdentityRegistry::default();
        // Own announcement also recorded as a peer: exported once,
        // as the fresh own copy.
        reg.ingest(&own, now).unwrap();
        let fresher = build_announcement(&identity(), &["storage"], now + 60, 3600).unwrap();
        let exported = reg.export_batch(now + 60, 0, Some(&fresher)).unwrap();
        assert_eq!(exported, vec![fresher]);
        // A forged own announcement fails the whole export closed
        // instead of silently exporting peers only.
        let mut forged = own.clone();
        forged["status"] = "approved".into();
        assert!(reg.export_batch(now, 0, Some(&forged)).is_err());
        // Expired entries are pruned, never exported.
        assert!(reg.export_batch(now + 3600, 0, None).unwrap().is_empty());
        assert!(reg.list(now + 3600).is_empty());
    }

    #[test]
    fn export_batch_pages_at_the_sync_batch_bound() {
        let now = 1_767_225_600;
        let mut reg = PeerIdentityRegistry::default();
        // MAX_GOSSIP_BATCH + 1 distinct peers, ingested in sync-sized
        // batches exactly as a relaying peer would deliver them.
        let announcements: Vec<serde_json::Value> = (0..=MAX_GOSSIP_BATCH)
            .map(|i| {
                let peer = Identity::from_secret(
                    Username::new(format!("export-peer-{i}")).unwrap(),
                    [(i + 1) as u8; 32],
                );
                build_announcement(&peer, &["storage"], now, 3600).unwrap()
            })
            .collect();
        for chunk in announcements.chunks(MAX_GOSSIP_BATCH) {
            let report = reg.ingest_batch(chunk, now).unwrap();
            assert!(report.rejected.is_empty());
        }
        let first = reg.export_batch(now, 0, None).unwrap();
        assert_eq!(first.len(), MAX_GOSSIP_BATCH);
        let second = reg.export_batch(now, MAX_GOSSIP_BATCH, None).unwrap();
        assert_eq!(second.len(), 1);
        // Pages are disjoint and together cover every recorded peer,
        // so paging until a short batch syncs the whole registry.
        let mut exported_ids: Vec<&str> = first
            .iter()
            .chain(&second)
            .map(|a| a["identityId"].as_str().unwrap())
            .collect();
        exported_ids.sort_unstable();
        exported_ids.dedup();
        assert_eq!(exported_ids.len(), MAX_GOSSIP_BATCH + 1);
        // Each page is acceptable to sync as-is.
        let mut fresh = PeerIdentityRegistry::default();
        assert_eq!(
            fresh.ingest_batch(&first, now).unwrap().recorded.len(),
            MAX_GOSSIP_BATCH
        );
        assert_eq!(fresh.ingest_batch(&second, now).unwrap().recorded.len(), 1);
    }

    #[test]
    fn gossip_stream_batch_round_trips_and_fails_closed() {
        // 206 is the allocation; 100 and 200-205 belong to other
        // protocols and must not be reused for gossip.
        assert_eq!(PEER_IDENTITY_GOSSIP_STREAM, 206);
        assert!(![100, 200, 201, 202, 203, 204, 205].contains(&PEER_IDENTITY_GOSSIP_STREAM));

        let now = 1_767_225_600;
        let own = build_announcement(&identity(), &["storage", "messenger"], now, 3600).unwrap();
        let peer = build_announcement(&other_identity(), &["storage"], now, 3600).unwrap();
        let mut reg = PeerIdentityRegistry::default();
        reg.ingest(&peer, now).unwrap();
        let exported = reg.export_batch(now, 0, Some(&own)).unwrap();
        let payload = encode_gossip_batch(&exported).unwrap();
        assert!(payload.len() <= MAX_GOSSIP_PAYLOAD_BYTES);
        let decoded = decode_gossip_batch(&payload).unwrap();
        assert_eq!(decoded, exported);
        // The decoded stream payload is exactly what ingest accepts:
        // a fresh registry records both, still local-unapproved.
        let mut fresh = PeerIdentityRegistry::default();
        let report = fresh.ingest_batch(&decoded, now).unwrap();
        assert_eq!(report.recorded.len(), 2);
        assert!(report.rejected.is_empty());
        assert!(fresh
            .list(now)
            .iter()
            .all(|e| e.announcement["status"] == "local-unapproved"));

        // Fail closed: unknown fields, wrong shapes, invalid JSON,
        // oversized batches, and oversized payloads are rejected
        // whole, never truncated into a partial sync.
        assert!(decode_gossip_batch(b"not json").is_err());
        assert!(decode_gossip_batch(br#"{"announcements":[],"extra":1}"#).is_err());
        assert!(decode_gossip_batch(br#"{"announcements":{}}"#).is_err());
        assert!(decode_gossip_batch(br#"[]"#).is_err());
        let big = vec![own.clone(); MAX_GOSSIP_BATCH + 1];
        assert!(encode_gossip_batch(&big).is_err());
        let big_payload = serde_json::to_vec(&serde_json::json!({ "announcements": big })).unwrap();
        assert!(decode_gossip_batch(&big_payload).is_err());
        assert!(decode_gossip_batch(&vec![b' '; MAX_GOSSIP_PAYLOAD_BYTES + 1]).is_err());
        // Empty batches are rejected, never sent or accepted as a
        // no-op: an empty announcements list is not a valid gossip
        // message.
        assert!(encode_gossip_batch(&[]).is_err());
        assert!(decode_gossip_batch(br#"{"announcements":[]}"#).is_err());
    }

    #[test]
    fn gossip_empty_batch_is_rejected_fail_closed() {
        // Encode side: nothing to export means no payload at all,
        // so the relay cycle has nothing empty to put on the wire.
        let encode_error = encode_gossip_batch(&[]).unwrap_err();
        assert_eq!(encode_error, "gossip batch must not be empty");
        // Decode side: a peer that sends an empty batch anyway
        // (with or without insignificant whitespace) is rejected
        // whole, exactly like any other malformed batch.
        for payload in [
            br#"{"announcements":[]}"#.as_slice(),
            br#"{"announcements": [ ]}"#.as_slice(),
        ] {
            let decode_error = decode_gossip_batch(payload).unwrap_err();
            assert_eq!(decode_error, "gossip batch must not be empty");
        }
        // A single-announcement batch still encodes and decodes, so
        // the empty rejection does not break real gossip.
        let now = 1_767_225_600;
        let own = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let payload = encode_gossip_batch(std::slice::from_ref(&own)).unwrap();
        assert_eq!(decode_gossip_batch(&payload).unwrap(), vec![own]);
    }

    #[test]
    fn gossip_relay_tracker_plans_full_then_delta_then_refresh() {
        let now = 1_767_225_600;
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let b = build_announcement(&other_identity(), &["storage"], now, 3600).unwrap();
        let mut tracker = GossipRelayTracker::default();

        // First contact: full send of everything current.
        let plan = tracker.plan("peer-1", std::slice::from_ref(&a), now);
        assert!(plan.full);
        assert_eq!(plan.announcements, vec![a.clone()]);
        tracker.record_sent("peer-1", &[gossip_announcement_key(&a)], true, now);
        assert_eq!(
            tracker.record_ack("peer-1", &[gossip_announcement_key(&a)]),
            1
        );

        // Nothing changed and the send was acked: empty delta,
        // nothing goes on the wire.
        let plan = tracker.plan("peer-1", std::slice::from_ref(&a), now + 5);
        assert!(!plan.full);
        assert!(plan.announcements.is_empty());

        // A newly recorded announcement is the whole delta; the
        // already-handed-off one is not re-sent.
        let plan = tracker.plan("peer-1", &[a.clone(), b.clone()], now + 10);
        assert!(!plan.full);
        assert_eq!(plan.announcements, vec![b.clone()]);

        // An unrecorded delta (send failed or never attempted) is
        // planned again verbatim: delta tracking loses nothing.
        let plan = tracker.plan("peer-1", &[a.clone(), b.clone()], now + 15);
        assert_eq!(plan.announcements, vec![b.clone()]);
        tracker.record_sent("peer-1", &[gossip_announcement_key(&b)], false, now + 15);
        assert_eq!(
            tracker.record_ack("peer-1", &[gossip_announcement_key(&b)]),
            1
        );
        assert!(tracker
            .plan("peer-1", &[a.clone(), b.clone()], now + 20)
            .announcements
            .is_empty());

        // A re-issued announcement for the same identity has a new
        // signature, hence a new key, hence relays as a delta.
        let a_fresher = build_announcement(&identity(), &["storage"], now + 30, 3600).unwrap();
        assert_ne!(
            gossip_announcement_key(&a),
            gossip_announcement_key(&a_fresher)
        );
        let plan = tracker.plan("peer-1", &[a_fresher.clone(), b.clone()], now + 30);
        assert!(!plan.full);
        assert_eq!(plan.announcements, vec![a_fresher.clone()]);

        // After the refresh interval the full current set is due
        // again even though every key was acked: the full refresh
        // is the backstop for what an ack cannot prove.
        let plan = tracker.plan(
            "peer-1",
            &[a_fresher.clone(), b.clone()],
            now + GOSSIP_FULL_REFRESH_SECS,
        );
        assert!(plan.full);
        assert_eq!(plan.announcements, vec![a_fresher, b.clone()]);

        // A different peer is independent: first contact is full.
        let plan = tracker.plan("peer-2", std::slice::from_ref(&b), now + 30);
        assert!(plan.full);
        assert_eq!(plan.announcements, vec![b]);
    }

    #[test]
    fn gossip_relay_tracker_backoff_and_disconnect_prune() {
        let now = 1_767_225_600;
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let mut tracker = GossipRelayTracker::default();
        tracker.record_sent("peer-1", &[gossip_announcement_key(&a)], true, now);
        assert_eq!(
            tracker.record_ack("peer-1", &[gossip_announcement_key(&a)]),
            1
        );

        // A failed send pauses planning for the backoff window,
        // then planning resumes (delta here: nothing new).
        tracker.record_failure("peer-1", now + 5);
        assert!(tracker
            .plan("peer-1", std::slice::from_ref(&a), now + 5)
            .announcements
            .is_empty());
        assert!(tracker
            .plan(
                "peer-1",
                std::slice::from_ref(&a),
                now + 5 + GOSSIP_SEND_FAILURE_BACKOFF_SECS - 1
            )
            .announcements
            .is_empty());
        let resumed = tracker.plan(
            "peer-1",
            std::slice::from_ref(&a),
            now + 5 + GOSSIP_SEND_FAILURE_BACKOFF_SECS,
        );
        assert!(!resumed.full);
        assert!(resumed.announcements.is_empty());

        // Disconnect forgets the peer: a reconnect gets a full
        // send, not a delta against a possibly wiped registry.
        tracker.retain_connected(&std::collections::BTreeSet::new(), std::slice::from_ref(&a));
        let plan = tracker.plan("peer-1", std::slice::from_ref(&a), now + 10);
        assert!(plan.full);
        assert_eq!(plan.announcements, vec![a.clone()]);

        // Delivered keys for announcements no longer current are
        // dropped, so a long-lived connection does not accumulate
        // keys for expired/replaced announcements; if the same
        // announcement becomes current again it relays as a delta.
        tracker.record_sent("peer-1", &[gossip_announcement_key(&a)], true, now);
        assert_eq!(
            tracker.record_ack("peer-1", &[gossip_announcement_key(&a)]),
            1
        );
        let connected: std::collections::BTreeSet<String> =
            ["peer-1".to_string()].into_iter().collect();
        tracker.retain_connected(&connected, &[]);
        let plan = tracker.plan("peer-1", std::slice::from_ref(&a), now + 10);
        assert!(!plan.full);
        assert_eq!(plan.announcements, vec![a]);
    }
    #[test]
    fn gossip_ack_frame_round_trips_and_fails_closed() {
        let now = 1_767_225_600;
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let b = build_announcement(&other_identity(), &["storage"], now, 3600).unwrap();
        let keys = vec![gossip_announcement_key(&a), gossip_announcement_key(&b)];

        // Ack frames round-trip through the stream decoder, and
        // batch frames still decode as batches (wire shape of the
        // batch is unchanged, so older receivers still ingest it).
        let ack_payload = encode_gossip_ack(&keys).unwrap();
        assert_eq!(
            decode_gossip_message(&ack_payload).unwrap(),
            GossipStreamMessage::Ack(keys.clone())
        );
        let batch_payload = encode_gossip_batch(std::slice::from_ref(&a)).unwrap();
        assert_eq!(
            decode_gossip_message(&batch_payload).unwrap(),
            GossipStreamMessage::Batch(vec![a.clone()])
        );
        // An ack frame is not a batch and vice versa.
        assert!(decode_gossip_batch(&ack_payload).is_err());

        // Fail closed: empty, duplicate, oversized, and non-string
        // ack keys; extra/mixed fields around the closed shapes.
        assert!(encode_gossip_ack(&[]).is_err());
        assert!(encode_gossip_ack(&[keys[0].clone(), keys[0].clone()]).is_err());
        assert!(encode_gossip_ack(&["x".repeat(MAX_GOSSIP_ACK_KEY_BYTES + 1)]).is_err());
        for payload in [
            br#"{"ack":{"keys":[]}}"#.as_slice(),
            br#"{"ack":{"keys":["k","k"]}}"#.as_slice(),
            br#"{"ack":{"keys":[1]}}"#.as_slice(),
            br#"{"ack":{"keys":"k"}}"#.as_slice(),
            br#"{"ack":{"keys":["k"],"extra":1}}"#.as_slice(),
            br#"{"ack":["k"]}"#.as_slice(),
            br#"{"ack":{"keys":["k"]},"announcements":[]}"#.as_slice(),
            br#"{"ack":{}}"#.as_slice(),
        ] {
            assert!(
                decode_gossip_message(payload).is_err(),
                "must reject {}",
                String::from_utf8_lossy(payload)
            );
        }
        let too_many: Vec<String> = (0..=MAX_GOSSIP_BATCH).map(|i| format!("k{i}")).collect();
        assert!(encode_gossip_ack(&too_many).is_err());

        // Chunking: every chunk fits the bound, keys are
        // deduplicated, and together the chunks cover every key.
        let mut with_dup = keys.clone();
        with_dup.push(keys[0].clone());
        let one_key_len = encode_gossip_ack(&keys[..1]).unwrap().len();
        let chunks = encode_gossip_ack_chunks(&with_dup, one_key_len);
        assert_eq!(chunks.len(), 2);
        let mut covered = Vec::new();
        for chunk in &chunks {
            assert!(chunk.len() <= one_key_len);
            match decode_gossip_message(chunk).unwrap() {
                GossipStreamMessage::Ack(chunk_keys) => covered.extend(chunk_keys),
                other => panic!("ack chunk decoded as {other:?}"),
            }
        }
        covered.sort();
        let mut expected = keys.clone();
        expected.sort();
        assert_eq!(covered, expected);
        // A bound too small for even a one-key ack yields no
        // chunks: those keys stay pending on the sender, they are
        // never truncated into a settleable frame.
        // More keys than one ack frame may carry chunk at the
        // batch bound even when the byte bound is generous.
        let many: Vec<String> = (0..130).map(|i| format!("k{i}")).collect();
        let chunks = encode_gossip_ack_chunks(&many, MAX_GOSSIP_PAYLOAD_BYTES);
        assert_eq!(chunks.len(), 3);
        assert!(encode_gossip_ack_chunks(&keys, one_key_len - 1).is_empty());
        assert!(encode_gossip_ack_chunks(&[], one_key_len).is_empty());
    }

    #[test]
    fn gossip_metrics_count_settled_unmatched_and_backlog() {
        let now = 1_767_225_600;
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let key = gossip_announcement_key(&a);
        let mut tracker = GossipRelayTracker::default();
        assert_eq!(tracker.metrics(now), GossipRelayMetrics::default());

        // Ack from an untracked peer: all unmatched, no state created.
        assert_eq!(tracker.record_ack("ghost", std::slice::from_ref(&key)), 0);
        tracker.record_sent("peer-1", std::slice::from_ref(&key), true, now);
        tracker.record_skipped("peer-1", &["oversized:key".to_string()]);
        tracker.record_failure("peer-2", now);
        // Mixed ack: one settles, one was never pending.
        assert_eq!(
            tracker.record_ack("peer-1", &[key.clone(), "unknown:key".to_string()]),
            1
        );
        // Duplicate ack settles nothing and counts unmatched.
        assert_eq!(tracker.record_ack("peer-1", std::slice::from_ref(&key)), 0);

        let m = tracker.metrics(now);
        assert_eq!(m.peers_tracked, 2);
        assert_eq!(m.keys_pending, 0);
        assert_eq!(m.keys_delivered, 1);
        assert_eq!(m.keys_skipped, 1);
        assert_eq!(m.peers_in_backoff, 1);
        assert_eq!(m.sent_keys_total, 1);
        assert_eq!(m.ack_keys_settled_total, 1);
        assert_eq!(m.ack_keys_unmatched_total, 3);
        assert_eq!(m.skipped_keys_total, 1);
        assert_eq!(m.send_failures_total, 1);
        // Backoff is time-evaluated; counters never decrease.
        let later = tracker.metrics(now + GOSSIP_SEND_FAILURE_BACKOFF_SECS);
        assert_eq!(later.peers_in_backoff, 0);
        assert_eq!(later.ack_keys_unmatched_total, 3);
    }

    #[test]
    fn gossip_delivery_requires_receiver_ack() {
        let now = 1_767_225_600;
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let key = gossip_announcement_key(&a);
        let mut tracker = GossipRelayTracker::default();

        // An ack for a key never sent to that peer settles
        // nothing and does not suppress the first (full) send:
        // announcements are public, so knowing a key is not
        // evidence of receipt.
        assert_eq!(tracker.record_ack("peer-1", std::slice::from_ref(&key)), 0);
        let plan = tracker.plan("peer-1", std::slice::from_ref(&a), now);
        assert!(plan.full);
        assert_eq!(plan.announcements, vec![a.clone()]);

        // Transport accepted the send: pending, not delivered.
        // While the ack window is open nothing is re-planned...
        tracker.record_sent("peer-1", std::slice::from_ref(&key), true, now);
        assert!(tracker
            .plan(
                "peer-1",
                std::slice::from_ref(&a),
                now + GOSSIP_ACK_TIMEOUT_SECS - 1
            )
            .announcements
            .is_empty());
        // ...but an ack from a different peer settles nothing,
        // and once the window passes unacked the key is planned
        // again: a lost ack (or a peer that never acks) loses
        // nothing and is never recorded as delivered.
        assert_eq!(tracker.record_ack("peer-2", std::slice::from_ref(&key)), 0);
        assert_eq!(
            tracker.record_ack("peer-1", &["unknown:key".to_string()]),
            0
        );
        let retry_at = now + GOSSIP_ACK_TIMEOUT_SECS;
        let plan = tracker.plan("peer-1", std::slice::from_ref(&a), retry_at);
        assert!(!plan.full);
        assert_eq!(plan.announcements, vec![a.clone()]);

        // Re-send, then the real ack settles exactly that key;
        // a duplicate ack afterwards settles nothing more.
        tracker.record_sent("peer-1", std::slice::from_ref(&key), false, retry_at);
        assert_eq!(tracker.record_ack("peer-1", std::slice::from_ref(&key)), 1);
        assert_eq!(tracker.record_ack("peer-1", std::slice::from_ref(&key)), 0);
        // Delivered: no delta re-send even long past the ack
        // timeout, until the full-refresh backstop comes due.
        assert!(tracker
            .plan(
                "peer-1",
                std::slice::from_ref(&a),
                retry_at + GOSSIP_ACK_TIMEOUT_SECS + 1
            )
            .announcements
            .is_empty());
        let plan = tracker.plan(
            "peer-1",
            std::slice::from_ref(&a),
            now + GOSSIP_FULL_REFRESH_SECS,
        );
        assert!(plan.full);
        assert_eq!(plan.announcements, vec![a.clone()]);

        // A late ack after disconnect-prune settles nothing, and
        // the reconnecting peer gets a full send again.
        tracker.record_sent(
            "peer-1",
            std::slice::from_ref(&key),
            true,
            now + GOSSIP_FULL_REFRESH_SECS,
        );
        tracker.retain_connected(&std::collections::BTreeSet::new(), std::slice::from_ref(&a));
        assert_eq!(tracker.record_ack("peer-1", &[key]), 0);
        let plan = tracker.plan(
            "peer-1",
            std::slice::from_ref(&a),
            now + GOSSIP_FULL_REFRESH_SECS + 5,
        );
        assert!(plan.full);
        assert_eq!(plan.announcements, vec![a]);
    }

    #[test]
    fn gossip_ack_keys_cover_only_recorded_siblings() {
        // The receiver acks exactly what ingest recorded: a forged
        // sibling in the same batch is not acked, so it stays
        // pending on the sender instead of being settled.
        let now = 1_767_225_600;
        let a = build_announcement(&identity(), &["storage"], now, 3600).unwrap();
        let mut forged = build_announcement(&other_identity(), &["storage"], now, 3600).unwrap();
        forged["capabilities"] = serde_json::json!(["storage", "admin"]);
        let batch = vec![a.clone(), forged.clone(), a.clone()];
        let mut registry = PeerIdentityRegistry::default();
        let report = registry.ingest_batch(&batch, now).unwrap();
        assert_eq!(report.recorded.len(), 2);
        assert_eq!(report.rejected.len(), 1);
        // Duplicate recorded announcement acks once.
        assert_eq!(
            gossip_ack_keys(&batch, &report),
            vec![gossip_announcement_key(&a)]
        );

        // End to end at tracker level: both keys pending, the ack
        // settles only the recorded one; the forged key expires
        // unacked and is planned again.
        let mut tracker = GossipRelayTracker::default();
        let sent_keys = vec![
            gossip_announcement_key(&a),
            gossip_announcement_key(&forged),
        ];
        tracker.record_sent("peer-1", &sent_keys, true, now);
        assert_eq!(
            tracker.record_ack("peer-1", &gossip_ack_keys(&batch, &report)),
            1
        );
        let plan = tracker.plan(
            "peer-1",
            &[a.clone(), forged.clone()],
            now + GOSSIP_ACK_TIMEOUT_SECS,
        );
        assert_eq!(plan.announcements, vec![forged]);
    }
}
