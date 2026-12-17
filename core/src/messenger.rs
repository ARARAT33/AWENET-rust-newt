//! Privacy-first AWEp2P messenger primitives.
//! Transport is intentionally separated from the UI so Windows/Linux/Android clients
//! can share the same wire format and cryptographic state machine.
use crate::identity::{AweId, Identity};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;
use std::collections::BTreeMap;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Contact {
    pub awe_id: [u8; 32],
    pub signing_key: Vec<u8>,
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MessageKind {
    Text,
    Voice,
    File,
    CallSignal,
    GroupEvent,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeliveryState {
    Queued,
    Sent,
    Delivered,
    Read,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageEnvelope {
    pub id: [u8; 32],
    pub sender: [u8; 32],
    pub recipient: [u8; 32],
    pub timestamp: u64,
    pub sequence: u64,
    pub kind: MessageKind,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedMessage {
    pub sender: [u8; 32],
    pub recipient: [u8; 32],
    pub ephemeral_public: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Session {
    key: [u8; 32],
    send_sequence: u64,
    receive_sequence: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum MessengerError {
    #[error("invalid encrypted message")]
    InvalidMessage,
    #[error("replayed message")]
    Replay,
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("invalid key material")]
    KeyMaterial,
}

impl Session {
    pub fn from_ephemeral(
        local: &StaticSecret,
        remote: &PublicKey,
        context: &[u8],
    ) -> Result<Self, MessengerError> {
        let shared = local.diffie_hellman(remote);
        // A low-order remote public key forces a known all-zero shared
        // secret; refuse to derive a session key an attacker already knows.
        if !shared.was_contributory() {
            return Err(MessengerError::KeyMaterial);
        }
        let hk = Hkdf::<Sha256>::new(Some(b"AWE-MSG-V1"), shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(context, &mut key)
            .map_err(|_| MessengerError::Crypto)?;
        Ok(Self {
            key,
            send_sequence: 0,
            receive_sequence: 0,
        })
    }
    pub fn encrypt(
        &mut self,
        envelope: &MessageEnvelope,
    ) -> Result<(u64, [u8; 12], Vec<u8>), MessengerError> {
        let seq = self.send_sequence;
        self.send_sequence = self
            .send_sequence
            .checked_add(1)
            .ok_or(MessengerError::Replay)?;
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&seq.to_be_bytes());
        OsRng.fill_bytes(&mut nonce[8..]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let aad = serde_json::to_vec(&(
            envelope.sender,
            envelope.recipient,
            seq,
            envelope.kind.clone(),
        ))
        .map_err(|_| MessengerError::Crypto)?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: &serde_json::to_vec(envelope).map_err(|_| MessengerError::Crypto)?,
                    aad: &aad,
                },
            )
            .map_err(|_| MessengerError::Crypto)?;
        Ok((seq, nonce, ct))
    }
    pub fn decrypt(
        &mut self,
        sender: [u8; 32],
        recipient: [u8; 32],
        seq: u64,
        nonce: [u8; 12],
        ciphertext: &[u8],
        kind: &MessageKind,
    ) -> Result<MessageEnvelope, MessengerError> {
        if seq < self.receive_sequence {
            return Err(MessengerError::Replay);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let aad = serde_json::to_vec(&(sender, recipient, seq, kind))
            .map_err(|_| MessengerError::Crypto)?;
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| MessengerError::InvalidMessage)?;
        let env: MessageEnvelope =
            serde_json::from_slice(&pt).map_err(|_| MessengerError::InvalidMessage)?;
        if env.sender != sender
            || env.recipient != recipient
            || env.kind != *kind
            || env.sequence != seq
        {
            return Err(MessengerError::InvalidMessage);
        }
        self.receive_sequence = seq.checked_add(1).ok_or(MessengerError::Replay)?;
        Ok(env)
    }
}

/// End-to-end sealed direct message (`awe.messenger.e2e.v1`).
///
/// The hop transport is already encrypted between adjacent peers, but a
/// relay/intermediate that terminates a hop could read plaintext inside
/// it. A sealed message is encrypted to the recipient identity itself,
/// so any intermediate only ever forwards ciphertext.
///
/// Key agreement: the recipient's long-term Ed25519 identity key is
/// converted to its X25519 (Montgomery) form — the standard
/// Edwards→Montgomery conversion (as in libsodium's
/// `crypto_sign_ed25519_pk_to_curve25519`) — because peer discovery
/// already publishes the Ed25519 public key bound to the AWE-ID, so no
/// extra key directory is needed. The sender uses a fresh ephemeral
/// X25519 key per message; the shared secret goes through
/// HKDF-SHA256 into ChaCha20-Poly1305. Inside the ciphertext the
/// sender's Ed25519 signature binds sender, recipient, ephemeral key,
/// nonce, timestamp and payload, so a relay cannot forge or re-address
/// a message. Honest limits: no forward secrecy against later
/// compromise of the recipient identity key (that needs rotating
/// prekeys), and sender/recipient ids, timing and size remain visible
/// to intermediates.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedMessage {
    pub sender: [u8; 32],
    pub recipient: [u8; 32],
    pub ephemeral_public: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// A sealed message after successful opening and signature verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedMessage {
    pub sender: [u8; 32],
    pub sender_public_key: [u8; 32],
    pub recipient: [u8; 32],
    pub timestamp: u64,
    pub payload: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct SealedInner {
    sender_public_key: [u8; 32],
    timestamp: u64,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

const E2E_DOMAIN: &[u8] = b"AWE-MSG-E2E/v1";

/// X25519 public key corresponding to an Ed25519 identity public key.
/// Rejects non-decompressible and small-order points fail-closed.
pub fn messenger_public_key(ed25519_public_key: &[u8; 32]) -> Result<[u8; 32], MessengerError> {
    let point = CompressedEdwardsY(*ed25519_public_key)
        .decompress()
        .ok_or(MessengerError::KeyMaterial)?;
    if point.is_small_order() {
        return Err(MessengerError::KeyMaterial);
    }
    Ok(point.to_montgomery().to_bytes())
}

/// X25519 secret corresponding to the local Ed25519 identity: the
/// defined Ed25519 seed expansion (SHA-512 of the seed, first half,
/// clamped), matching libsodium's `crypto_sign_ed25519_sk_to_curve25519`.
fn messenger_secret(identity: &Identity) -> StaticSecret {
    let seed = Zeroizing::new(identity.export_secret());
    let digest = Sha512::digest(seed.as_slice());
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&digest[..32]);
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    StaticSecret::from(*bytes)
}

fn e2e_key(
    shared: &[u8],
    sender: &[u8; 32],
    recipient: &[u8; 32],
    ephemeral_public: &[u8; 32],
) -> Result<[u8; 32], MessengerError> {
    let hk = Hkdf::<Sha256>::new(Some(E2E_DOMAIN), shared);
    let mut info = Vec::with_capacity(96);
    info.extend_from_slice(sender);
    info.extend_from_slice(recipient);
    info.extend_from_slice(ephemeral_public);
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .map_err(|_| MessengerError::Crypto)?;
    Ok(key)
}

fn e2e_aad(sender: &[u8; 32], recipient: &[u8; 32], ephemeral_public: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(E2E_DOMAIN.len() + 96);
    aad.extend_from_slice(E2E_DOMAIN);
    aad.extend_from_slice(sender);
    aad.extend_from_slice(recipient);
    aad.extend_from_slice(ephemeral_public);
    aad
}

fn e2e_signing_bytes(
    sender: &[u8; 32],
    recipient: &[u8; 32],
    ephemeral_public: &[u8; 32],
    nonce: &[u8; 12],
    timestamp: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(E2E_DOMAIN.len() + 116 + payload.len());
    bytes.extend_from_slice(E2E_DOMAIN);
    bytes.extend_from_slice(sender);
    bytes.extend_from_slice(recipient);
    bytes.extend_from_slice(ephemeral_public);
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// Seal `payload` so only the holder of the recipient identity secret
/// can read it. `recipient_public_key` must be the Ed25519 key whose
/// derived AWE-ID is `recipient`; a mismatch is refused so a message is
/// never encrypted to a key that does not own the addressed identity.
pub fn seal_message(
    sender: &Identity,
    recipient: [u8; 32],
    recipient_public_key: &[u8; 32],
    payload: &[u8],
    timestamp: u64,
) -> Result<SealedMessage, MessengerError> {
    if AweId::from_public_key(recipient_public_key).as_bytes() != &recipient {
        return Err(MessengerError::KeyMaterial);
    }
    let sender_id = *sender.public.awe_id.as_bytes();
    let recipient_montgomery = PublicKey::from(messenger_public_key(recipient_public_key)?);
    let (ephemeral_secret, ephemeral_public_key) = new_ephemeral();
    let ephemeral_public = ephemeral_public_key.to_bytes();
    let shared = ephemeral_secret.diffie_hellman(&recipient_montgomery);
    if !shared.was_contributory() {
        return Err(MessengerError::KeyMaterial);
    }
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let signature = sender.sign(&e2e_signing_bytes(
        &sender_id,
        &recipient,
        &ephemeral_public,
        &nonce,
        timestamp,
        payload,
    ));
    let inner = SealedInner {
        sender_public_key: sender.public.public_key,
        timestamp,
        payload: payload.to_vec(),
        signature: signature.to_vec(),
    };
    let key = Zeroizing::new(e2e_key(
        shared.as_bytes(),
        &sender_id,
        &recipient,
        &ephemeral_public,
    )?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            chacha20poly1305::aead::Payload {
                msg: &serde_json::to_vec(&inner).map_err(|_| MessengerError::Crypto)?,
                aad: &e2e_aad(&sender_id, &recipient, &ephemeral_public),
            },
        )
        .map_err(|_| MessengerError::Crypto)?;
    Ok(SealedMessage {
        sender: sender_id,
        recipient,
        ephemeral_public,
        nonce,
        ciphertext,
    })
}

/// Open a sealed message with the local identity. Fails closed when the
/// message is not addressed to this identity, the ciphertext was
/// tampered with, or the inner sender signature does not verify against
/// a public key that actually derives the claimed sender AWE-ID.
pub fn open_message(
    recipient: &Identity,
    sealed: &SealedMessage,
) -> Result<OpenedMessage, MessengerError> {
    let recipient_id = *recipient.public.awe_id.as_bytes();
    if sealed.recipient != recipient_id {
        return Err(MessengerError::InvalidMessage);
    }
    let secret = messenger_secret(recipient);
    let shared = secret.diffie_hellman(&PublicKey::from(sealed.ephemeral_public));
    if !shared.was_contributory() {
        return Err(MessengerError::KeyMaterial);
    }
    let key = Zeroizing::new(e2e_key(
        shared.as_bytes(),
        &sealed.sender,
        &sealed.recipient,
        &sealed.ephemeral_public,
    )?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&sealed.nonce),
            chacha20poly1305::aead::Payload {
                msg: &sealed.ciphertext,
                aad: &e2e_aad(&sealed.sender, &sealed.recipient, &sealed.ephemeral_public),
            },
        )
        .map_err(|_| MessengerError::InvalidMessage)?;
    let inner: SealedInner =
        serde_json::from_slice(&plaintext).map_err(|_| MessengerError::InvalidMessage)?;
    if AweId::from_public_key(&inner.sender_public_key).as_bytes() != &sealed.sender {
        return Err(MessengerError::InvalidMessage);
    }
    let signature: [u8; 64] = inner
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| MessengerError::InvalidMessage)?;
    if !Identity::verify_strict(
        &inner.sender_public_key,
        &e2e_signing_bytes(
            &sealed.sender,
            &sealed.recipient,
            &sealed.ephemeral_public,
            &sealed.nonce,
            inner.timestamp,
            &inner.payload,
        ),
        &signature,
    ) {
        return Err(MessengerError::InvalidMessage);
    }
    Ok(OpenedMessage {
        sender: sealed.sender,
        sender_public_key: inner.sender_public_key,
        recipient: sealed.recipient,
        timestamp: inner.timestamp,
        payload: inner.payload,
    })
}

pub fn format_messenger_id(awe_id: &[u8; 32]) -> String {
    let hex_str = hex::encode(awe_id).to_lowercase();
    format!("awe-msg-{}-{}", &hex_str[..8], &hex_str[8..16])
}

pub fn format_uid(awe_id: &[u8; 32]) -> String {
    let hex_str = hex::encode(awe_id).to_lowercase();
    format!("uid-awe-msg-{}-{}", &hex_str[..8], &hex_str[8..16])
}

pub fn format_chid(id: &[u8; 32]) -> String {
    format!("chid-{}", &hex::encode(id)[..16])
}

pub fn format_gid(id: &[u8; 32]) -> String {
    format!("gid-{}", &hex::encode(id)[..16])
}

pub fn format_fid(id: &[u8; 32]) -> String {
    format!("fid-{}", &hex::encode(id)[..16])
}

pub fn format_sfid(id: &[u8; 32]) -> String {
    format!("sfid-{}", &hex::encode(id)[..16])
}

pub fn format_aid(id: &[u8; 32]) -> String {
    format!("aid-{}", &hex::encode(id)[..16])
}

pub fn format_nid(id: &[u8; 32]) -> String {
    format!("nid-{}", &hex::encode(id)[..16])
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Channel {
    pub id: [u8; 32],
    pub chid: String,
    pub title: String,
    pub owner: [u8; 32],
    pub owner_public_key: [u8; 32],
    pub subscribers: Vec<[u8; 32]>,
}

impl Channel {
    /// Verify an actual Ed25519 signature over a channel-scoped message.
    /// The signature is bound to the channel ID so it cannot be replayed on
    /// another channel.
    pub fn verify_channel_broadcast(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = Signature::from_slice(signature) else {
            return false;
        };
        let Ok(key) = VerifyingKey::from_bytes(&self.owner_public_key) else {
            return false;
        };
        let mut signed = Vec::with_capacity(16 + self.id.len() + message.len());
        signed.extend_from_slice(b"AWE-CHANNEL/v1");
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(message);
        key.verify(&signed, &signature).is_ok()
    }

    pub fn broadcast_signing_bytes(&self, message: &[u8]) -> Vec<u8> {
        let mut signed = Vec::with_capacity(16 + self.id.len() + message.len());
        signed.extend_from_slice(b"AWE-CHANNEL/v1");
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(message);
        signed
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretFile {
    pub id: [u8; 32],
    pub sfid: String,
    pub encrypted_payload: Vec<u8>,
    pub awe_secret_signature: String,
}

pub fn new_ephemeral() -> (StaticSecret, PublicKey) {
    // x25519-dalek 3's random_from_rng needs rand_core 0.10; seed
    // StaticSecret from workspace OsRng bytes instead (same entropy).
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let secret = StaticSecret::from(bytes);
    bytes.fill(0);
    let public = PublicKey::from(&secret);
    (secret, public)
}

/// Hard caps for the offline queue: a peer (or a stuck recipient) must not
/// be able to grow node memory without bound by queueing ciphertexts that
/// are never collected.
pub const MAX_OFFLINE_MESSAGES: usize = 1_024;
pub const MAX_OFFLINE_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_OFFLINE_TOTAL_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct OfflineQueue {
    messages: BTreeMap<[u8; 32], Vec<u8>>,
}
impl OfflineQueue {
    /// Queue `ciphertext` under `id`. Returns `false` (honest backpressure,
    /// nothing stored or overwritten) when the id is already queued, the
    /// message exceeds the per-message cap, or the queue is at its count or
    /// total-bytes cap. Callers must surface the refusal, not retry blindly.
    pub fn enqueue(&mut self, id: [u8; 32], ciphertext: Vec<u8>) -> bool {
        if ciphertext.len() > MAX_OFFLINE_MESSAGE_BYTES
            || self.messages.contains_key(&id)
            || self.messages.len() >= MAX_OFFLINE_MESSAGES
            || self.total_bytes().saturating_add(ciphertext.len()) > MAX_OFFLINE_TOTAL_BYTES
        {
            return false;
        }
        self.messages.insert(id, ciphertext);
        true
    }
    pub fn take(&mut self, id: &[u8; 32]) -> Option<Vec<u8>> {
        self.messages.remove(id)
    }
    pub fn len(&self) -> usize {
        self.messages.len()
    }
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
    pub fn total_bytes(&self) -> usize {
        self.messages
            .values()
            .fold(0usize, |acc, v| acc.saturating_add(v.len()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Group {
    pub id: [u8; 32],
    pub members: Vec<[u8; 32]>,
    pub epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayRoute {
    pub hops: Vec<[u8; 32]>,
    pub encrypted_layers: Vec<Vec<u8>>,
}

impl RelayRoute {
    pub fn is_private_transport_hint(&self) -> bool {
        self.hops.len() >= 2 && self.hops.len() == self.encrypted_layers.len()
    }
}


/// Forward-secrecy prekeys (`awe.messenger.prekeys.v1`), X3DH-lite.
///
/// The identity-sealed DM above has no forward secrecy against later
/// compromise of the recipient identity key. A prekey bundle fixes that
/// for messages sent while a one-time prekey is available: the sender
/// mixes ephemeral DH with the recipient's signed prekey and one
/// one-time prekey, and the recipient deletes the one-time secret when
/// opening, so a later identity compromise cannot re-derive the
/// message key. Honest limits: this is not the full Signal protocol
/// (no double ratchet — a long-lived session does not heal), the
/// signed prekey is a single current key (rotating it makes in-flight
/// messages to the old signed prekey undecryptable, fail-closed), and
/// sender/recipient ids, timing and size remain visible to relays.
pub const MAX_ONE_TIME_PREKEYS: usize = 100;
const PREKEY_DOMAIN: &[u8] = b"AWE-MSG-PREKEY/v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OneTimePrekey {
    pub id: u32,
    pub public_key: [u8; 32],
}

/// Public, identity-signed prekey bundle. Safe to publish/fetch through
/// untrusted relays: `verify_prekey_bundle` binds every key to the
/// owner identity before any use.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrekeyBundle {
    pub owner: [u8; 32],
    pub owner_public_key: [u8; 32],
    pub signed_prekey_id: u32,
    pub signed_prekey_public: [u8; 32],
    pub one_time_prekeys: Vec<OneTimePrekey>,
    pub published_at: u64,
    pub signature: Vec<u8>,
}

/// Local secret side of the prekey bundle. Serialized only into the
/// node's local data directory, never sent to peers. No `Debug` impl:
/// secret bytes must not reach logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct PrekeyStore {
    signed_prekey_id: u32,
    signed_prekey_secret: [u8; 32],
    one_time_secrets: BTreeMap<u32, [u8; 32]>,
    next_one_time_id: u32,
}

fn prekey_bundle_signing_bytes(bundle: &PrekeyBundle) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(PREKEY_DOMAIN);
    bytes.extend_from_slice(&bundle.owner);
    bytes.extend_from_slice(&bundle.signed_prekey_id.to_be_bytes());
    bytes.extend_from_slice(&bundle.signed_prekey_public);
    bytes.extend_from_slice(&(bundle.one_time_prekeys.len() as u64).to_be_bytes());
    for otp in &bundle.one_time_prekeys {
        bytes.extend_from_slice(&otp.id.to_be_bytes());
        bytes.extend_from_slice(&otp.public_key);
    }
    bytes.extend_from_slice(&bundle.published_at.to_be_bytes());
    bytes
}

/// Verify a bundle fail-closed: owner id must derive from the signing
/// key, the identity signature must cover every prekey, ids must be
/// unique and within caps, and no key may be the all-zero point.
pub fn verify_prekey_bundle(bundle: &PrekeyBundle) -> Result<(), MessengerError> {
    if AweId::from_public_key(&bundle.owner_public_key).as_bytes() != &bundle.owner
        || bundle.signed_prekey_public == [0u8; 32]
        || bundle.one_time_prekeys.len() > MAX_ONE_TIME_PREKEYS
    {
        return Err(MessengerError::KeyMaterial);
    }
    let mut ids = std::collections::BTreeSet::new();
    for otp in &bundle.one_time_prekeys {
        if otp.public_key == [0u8; 32] || !ids.insert(otp.id) {
            return Err(MessengerError::KeyMaterial);
        }
    }
    let signature: [u8; 64] = bundle
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| MessengerError::KeyMaterial)?;
    if !Identity::verify_strict(
        &bundle.owner_public_key,
        &prekey_bundle_signing_bytes(bundle),
        &signature,
    ) {
        return Err(MessengerError::KeyMaterial);
    }
    Ok(())
}

impl PrekeyStore {
    pub fn generate(one_time_count: usize) -> Self {
        let (signed_secret, _) = new_ephemeral();
        let mut store = Self {
            signed_prekey_id: 1,
            signed_prekey_secret: signed_secret.to_bytes(),
            one_time_secrets: BTreeMap::new(),
            next_one_time_id: 1,
        };
        store.replenish(one_time_count);
        store
    }
    /// Top up one-time prekeys to at most `MAX_ONE_TIME_PREKEYS` total.
    /// Returns how many were actually added.
    pub fn replenish(&mut self, count: usize) -> usize {
        let room = MAX_ONE_TIME_PREKEYS.saturating_sub(self.one_time_secrets.len());
        let add = count.min(room);
        for _ in 0..add {
            let (secret, _) = new_ephemeral();
            let id = self.next_one_time_id;
            self.next_one_time_id = self.next_one_time_id.wrapping_add(1).max(1);
            self.one_time_secrets.insert(id, secret.to_bytes());
        }
        add
    }
    /// Rotate the signed prekey. The old secret is dropped, so messages
    /// sealed to it can no longer be opened (that is the forward
    /// secrecy), at the cost of in-flight messages failing closed.
    pub fn rotate_signed_prekey(&mut self) {
        let (secret, _) = new_ephemeral();
        self.signed_prekey_secret = secret.to_bytes();
        self.signed_prekey_id = self.signed_prekey_id.wrapping_add(1).max(1);
    }
    pub fn signed_prekey_id(&self) -> u32 {
        self.signed_prekey_id
    }
    pub fn one_time_count(&self) -> usize {
        self.one_time_secrets.len()
    }
    pub fn bundle(&self, identity: &Identity, published_at: u64) -> PrekeyBundle {
        let signed_public =
            PublicKey::from(&StaticSecret::from(self.signed_prekey_secret)).to_bytes();
        let mut bundle = PrekeyBundle {
            owner: *identity.public.awe_id.as_bytes(),
            owner_public_key: identity.public.public_key,
            signed_prekey_id: self.signed_prekey_id,
            signed_prekey_public: signed_public,
            one_time_prekeys: self
                .one_time_secrets
                .iter()
                .map(|(id, secret)| OneTimePrekey {
                    id: *id,
                    public_key: PublicKey::from(&StaticSecret::from(*secret)).to_bytes(),
                })
                .collect(),
            published_at,
            signature: Vec::new(),
        };
        bundle.signature = identity
            .sign(&prekey_bundle_signing_bytes(&bundle))
            .to_vec();
        bundle
    }
}

/// DM sealed to a prekey bundle (`awe.messenger.e2e.prekey.v1`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrekeySealedMessage {
    pub sender: [u8; 32],
    pub sender_public_key: [u8; 32],
    pub recipient: [u8; 32],
    pub ephemeral_public: [u8; 32],
    pub signed_prekey_id: u32,
    pub one_time_prekey_id: Option<u32>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

fn prekey_key(
    ikm: &[u8],
    sender: &[u8; 32],
    recipient: &[u8; 32],
    ephemeral_public: &[u8; 32],
    signed_prekey_id: u32,
    one_time_prekey_id: Option<u32>,
) -> Result<[u8; 32], MessengerError> {
    let hk = Hkdf::<Sha256>::new(Some(PREKEY_DOMAIN), ikm);
    let mut info = Vec::with_capacity(104);
    info.extend_from_slice(sender);
    info.extend_from_slice(recipient);
    info.extend_from_slice(ephemeral_public);
    info.extend_from_slice(&signed_prekey_id.to_be_bytes());
    info.extend_from_slice(&one_time_prekey_id.unwrap_or(u32::MAX).to_be_bytes());
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .map_err(|_| MessengerError::Crypto)?;
    Ok(key)
}

fn prekey_signing_bytes(sealed: &PrekeySealedMessage, timestamp: u64, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PREKEY_DOMAIN.len() + 140 + payload.len());
    bytes.extend_from_slice(PREKEY_DOMAIN);
    bytes.extend_from_slice(&sealed.sender);
    bytes.extend_from_slice(&sealed.recipient);
    bytes.extend_from_slice(&sealed.ephemeral_public);
    bytes.extend_from_slice(&sealed.signed_prekey_id.to_be_bytes());
    bytes.extend_from_slice(
        &sealed
            .one_time_prekey_id
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&sealed.nonce);
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// Seal to a verified prekey bundle. With `require_one_time`, refuses
/// (no silent downgrade) when the bundle has no one-time prekey left;
/// without it, the signed prekey alone still gives forward secrecy
/// once the recipient rotates it, but not before.
pub fn seal_message_prekey(
    sender: &Identity,
    bundle: &PrekeyBundle,
    payload: &[u8],
    timestamp: u64,
    require_one_time: bool,
) -> Result<PrekeySealedMessage, MessengerError> {
    verify_prekey_bundle(bundle)?;
    let one_time = bundle.one_time_prekeys.first();
    if require_one_time && one_time.is_none() {
        return Err(MessengerError::KeyMaterial);
    }
    let sender_id = *sender.public.awe_id.as_bytes();
    let (ephemeral_secret, ephemeral_public_key) = new_ephemeral();
    let ephemeral_public = ephemeral_public_key.to_bytes();
    let signed_public = PublicKey::from(bundle.signed_prekey_public);
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    // DH1: sender identity (Montgomery form) x signed prekey — binds
    // the session to the sender identity, X3DH-style.
    let dh1 = messenger_secret(sender).diffie_hellman(&signed_public);
    // DH2: ephemeral x signed prekey. DH3: ephemeral x one-time prekey.
    let dh2 = ephemeral_secret.diffie_hellman(&signed_public);
    if !dh1.was_contributory() || !dh2.was_contributory() {
        return Err(MessengerError::KeyMaterial);
    }
    ikm.extend_from_slice(dh1.as_bytes());
    ikm.extend_from_slice(dh2.as_bytes());
    if let Some(otp) = one_time {
        let dh3 = ephemeral_secret.diffie_hellman(&PublicKey::from(otp.public_key));
        if !dh3.was_contributory() {
            return Err(MessengerError::KeyMaterial);
        }
        ikm.extend_from_slice(dh3.as_bytes());
    }
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut sealed = PrekeySealedMessage {
        sender: sender_id,
        sender_public_key: sender.public.public_key,
        recipient: bundle.owner,
        ephemeral_public,
        signed_prekey_id: bundle.signed_prekey_id,
        one_time_prekey_id: one_time.map(|otp| otp.id),
        nonce,
        ciphertext: Vec::new(),
    };
    let signature = sender.sign(&prekey_signing_bytes(&sealed, timestamp, payload));
    let inner = SealedInner {
        sender_public_key: sender.public.public_key,
        timestamp,
        payload: payload.to_vec(),
        signature: signature.to_vec(),
    };
    let key = Zeroizing::new(prekey_key(
        &ikm,
        &sender_id,
        &bundle.owner,
        &ephemeral_public,
        bundle.signed_prekey_id,
        sealed.one_time_prekey_id,
    )?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
    sealed.ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            chacha20poly1305::aead::Payload {
                msg: &serde_json::to_vec(&inner).map_err(|_| MessengerError::Crypto)?,
                aad: &prekey_signing_bytes(&sealed, 0, &[]),
            },
        )
        .map_err(|_| MessengerError::Crypto)?;
    Ok(sealed)
}

/// Open a prekey-sealed DM. The one-time secret is consumed (deleted)
/// before decryption is attempted, so the same message can never be
/// opened twice and a later compromise cannot recover it. Fails closed
/// on a rotated-away signed prekey, unknown/consumed one-time id,
/// tampering, or a sender key that does not derive the claimed id.
pub fn open_message_prekey(
    recipient: &Identity,
    store: &mut PrekeyStore,
    sealed: &PrekeySealedMessage,
) -> Result<OpenedMessage, MessengerError> {
    let recipient_id = *recipient.public.awe_id.as_bytes();
    if sealed.recipient != recipient_id
        || sealed.signed_prekey_id != store.signed_prekey_id
        || AweId::from_public_key(&sealed.sender_public_key).as_bytes() != &sealed.sender
    {
        return Err(MessengerError::InvalidMessage);
    }
    let one_time_secret = match sealed.one_time_prekey_id {
        Some(id) => Some(
            store
                .one_time_secrets
                .remove(&id)
                .ok_or(MessengerError::InvalidMessage)?,
        ),
        None => None,
    };
    let signed_secret = StaticSecret::from(store.signed_prekey_secret);
    let ephemeral_public = PublicKey::from(sealed.ephemeral_public);
    let sender_montgomery = PublicKey::from(messenger_public_key(&sealed.sender_public_key)?);
    let dh1 = signed_secret.diffie_hellman(&sender_montgomery);
    let dh2 = signed_secret.diffie_hellman(&ephemeral_public);
    if !dh1.was_contributory() || !dh2.was_contributory() {
        return Err(MessengerError::KeyMaterial);
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(dh1.as_bytes());
    ikm.extend_from_slice(dh2.as_bytes());
    if let Some(secret) = one_time_secret {
        let dh3 = StaticSecret::from(secret).diffie_hellman(&ephemeral_public);
        if !dh3.was_contributory() {
            return Err(MessengerError::KeyMaterial);
        }
        ikm.extend_from_slice(dh3.as_bytes());
    }
    let key = Zeroizing::new(prekey_key(
        &ikm,
        &sealed.sender,
        &sealed.recipient,
        &sealed.ephemeral_public,
        sealed.signed_prekey_id,
        sealed.one_time_prekey_id,
    )?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&sealed.nonce),
            chacha20poly1305::aead::Payload {
                msg: &sealed.ciphertext,
                aad: &prekey_signing_bytes(sealed, 0, &[]),
            },
        )
        .map_err(|_| MessengerError::InvalidMessage)?;
    let inner: SealedInner =
        serde_json::from_slice(&plaintext).map_err(|_| MessengerError::InvalidMessage)?;
    if inner.sender_public_key != sealed.sender_public_key {
        return Err(MessengerError::InvalidMessage);
    }
    let signature: [u8; 64] = inner
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| MessengerError::InvalidMessage)?;
    if !Identity::verify_strict(
        &inner.sender_public_key,
        &prekey_signing_bytes(sealed, inner.timestamp, &inner.payload),
        &signature,
    ) {
        return Err(MessengerError::InvalidMessage);
    }
    Ok(OpenedMessage {
        sender: sealed.sender,
        sender_public_key: inner.sender_public_key,
        recipient: sealed.recipient,
        timestamp: inner.timestamp,
        payload: inner.payload,
    })
}

/// Group end-to-end encryption (`awe.group.e2e.v1`), sender-keys style.
///
/// Each sender holds a symmetric chain key per group; every message
/// uses a fresh message key derived from the chain, then the chain
/// ratchets forward and the old chain/message keys are dropped, so
/// compromising current state does not decrypt past messages. The
/// chain key reaches members only inside identity-sealed DMs
/// (`seal_message`), signed by the sender identity; relays and
/// non-members see ciphertext only. Every group message is also
/// Ed25519-signed by the sender, because any member holding the chain
/// key could otherwise forge another member's messages. Honest
/// limits: no post-compromise healing until the sender rotates to a
/// new epoch and redistributes; a member removed from the group keeps
/// keys for epochs they already received (rotation on membership
/// change is the caller's duty); group/sender ids, timing and size
/// remain visible to relays.
pub const MAX_GROUP_SKIPPED_KEYS: usize = 64;
pub const MAX_GROUP_SKIP_JUMP: u64 = 256;
const GROUP_DOMAIN: &[u8] = b"AWE-GROUP-E2E/v1";

fn group_chain_step(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut msg_hasher = Sha256::new();
    msg_hasher.update(b"AWE-GROUP-MSG/v1");
    msg_hasher.update(chain_key);
    let message_key: [u8; 32] = msg_hasher.finalize().into();
    let mut chain_hasher = Sha256::new();
    chain_hasher.update(b"AWE-GROUP-CHAIN/v1");
    chain_hasher.update(chain_key);
    let next_chain: [u8; 32] = chain_hasher.finalize().into();
    (message_key, next_chain)
}

/// Sender-side chain state. Local secret; no `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupSenderState {
    pub group_id: [u8; 32],
    pub sender: [u8; 32],
    pub epoch: u64,
    chain_key: [u8; 32],
    pub iteration: u64,
}

/// Signed chain-key distribution. Contains secret key material: it
/// must only ever travel inside a sealed DM to a group member, never
/// in a plaintext group envelope.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupSenderKeyDistribution {
    pub group_id: [u8; 32],
    pub sender: [u8; 32],
    pub sender_public_key: [u8; 32],
    pub epoch: u64,
    pub chain_key: [u8; 32],
    pub iteration: u64,
    pub signature: Vec<u8>,
}

fn group_distribution_signing_bytes(dist: &GroupSenderKeyDistribution) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(GROUP_DOMAIN.len() + 144);
    bytes.extend_from_slice(GROUP_DOMAIN);
    bytes.extend_from_slice(b"distribute");
    bytes.extend_from_slice(&dist.group_id);
    bytes.extend_from_slice(&dist.sender);
    bytes.extend_from_slice(&dist.epoch.to_be_bytes());
    bytes.extend_from_slice(&dist.chain_key);
    bytes.extend_from_slice(&dist.iteration.to_be_bytes());
    bytes
}

impl GroupSenderState {
    pub fn new(group_id: [u8; 32], sender: [u8; 32], epoch: u64) -> Self {
        let mut chain_key = [0u8; 32];
        OsRng.fill_bytes(&mut chain_key);
        Self {
            group_id,
            sender,
            epoch,
            chain_key,
            iteration: 0,
        }
    }
    pub fn distribution(&self, identity: &Identity) -> GroupSenderKeyDistribution {
        let mut dist = GroupSenderKeyDistribution {
            group_id: self.group_id,
            sender: self.sender,
            sender_public_key: identity.public.public_key,
            epoch: self.epoch,
            chain_key: self.chain_key,
            iteration: self.iteration,
            signature: Vec::new(),
        };
        dist.signature = identity
            .sign(&group_distribution_signing_bytes(&dist))
            .to_vec();
        dist
    }
    pub fn encrypt(
        &mut self,
        identity: &Identity,
        payload: &[u8],
        timestamp: u64,
    ) -> Result<GroupSealedMessage, MessengerError> {
        if *identity.public.awe_id.as_bytes() != self.sender {
            return Err(MessengerError::KeyMaterial);
        }
        let (message_key, next_chain) = group_chain_step(&self.chain_key);
        let iteration = self.iteration;
        self.iteration = self
            .iteration
            .checked_add(1)
            .ok_or(MessengerError::Replay)?;
        self.chain_key = next_chain;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let inner = GroupInner {
            timestamp,
            payload: payload.to_vec(),
        };
        let mut sealed = GroupSealedMessage {
            group_id: self.group_id,
            sender: self.sender,
            epoch: self.epoch,
            iteration,
            nonce,
            ciphertext: Vec::new(),
            signature: Vec::new(),
        };
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&message_key));
        sealed.ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: &serde_json::to_vec(&inner).map_err(|_| MessengerError::Crypto)?,
                    aad: &group_header_bytes(&sealed),
                },
            )
            .map_err(|_| MessengerError::Crypto)?;
        sealed.signature = identity.sign(&group_signing_bytes(&sealed)).to_vec();
        Ok(sealed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupSealedMessage {
    pub group_id: [u8; 32],
    pub sender: [u8; 32],
    pub epoch: u64,
    pub iteration: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct GroupInner {
    timestamp: u64,
    payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedGroupMessage {
    pub group_id: [u8; 32],
    pub sender: [u8; 32],
    pub epoch: u64,
    pub iteration: u64,
    pub timestamp: u64,
    pub payload: Vec<u8>,
}

fn group_header_bytes(sealed: &GroupSealedMessage) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(GROUP_DOMAIN.len() + 92);
    bytes.extend_from_slice(GROUP_DOMAIN);
    bytes.extend_from_slice(&sealed.group_id);
    bytes.extend_from_slice(&sealed.sender);
    bytes.extend_from_slice(&sealed.epoch.to_be_bytes());
    bytes.extend_from_slice(&sealed.iteration.to_be_bytes());
    bytes.extend_from_slice(&sealed.nonce);
    bytes
}

fn group_signing_bytes(sealed: &GroupSealedMessage) -> Vec<u8> {
    let mut bytes = group_header_bytes(sealed);
    bytes.extend_from_slice(&(sealed.ciphertext.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&sealed.ciphertext);
    bytes
}

/// Receiver-side chain state for one (group, sender). Local secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupReceiverState {
    pub group_id: [u8; 32],
    pub sender: [u8; 32],
    pub sender_public_key: [u8; 32],
    pub epoch: u64,
    chain_key: [u8; 32],
    next_iteration: u64,
    skipped: BTreeMap<u64, [u8; 32]>,
}

impl GroupReceiverState {
    /// Accept a distribution only if the sender key derives the claimed
    /// sender id and the identity signature covers the chain key.
    pub fn from_distribution(
        dist: &GroupSenderKeyDistribution,
    ) -> Result<Self, MessengerError> {
        if AweId::from_public_key(&dist.sender_public_key).as_bytes() != &dist.sender {
            return Err(MessengerError::KeyMaterial);
        }
        let signature: [u8; 64] = dist
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| MessengerError::KeyMaterial)?;
        if !Identity::verify_strict(
            &dist.sender_public_key,
            &group_distribution_signing_bytes(dist),
            &signature,
        ) {
            return Err(MessengerError::KeyMaterial);
        }
        Ok(Self {
            group_id: dist.group_id,
            sender: dist.sender,
            sender_public_key: dist.sender_public_key,
            epoch: dist.epoch,
            chain_key: dist.chain_key,
            next_iteration: dist.iteration,
            skipped: BTreeMap::new(),
        })
    }
    pub fn next_iteration(&self) -> u64 {
        self.next_iteration
    }
    pub fn decrypt(
        &mut self,
        sealed: &GroupSealedMessage,
    ) -> Result<OpenedGroupMessage, MessengerError> {
        if sealed.group_id != self.group_id
            || sealed.sender != self.sender
            || sealed.epoch != self.epoch
            || sealed.ciphertext.len() > MAX_OFFLINE_MESSAGE_BYTES
        {
            return Err(MessengerError::InvalidMessage);
        }
        // Authenticate before touching chain state: a forged far-future
        // iteration must not ratchet (and thereby destroy) real keys.
        let signature: [u8; 64] = sealed
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| MessengerError::InvalidMessage)?;
        if !Identity::verify_strict(
            &self.sender_public_key,
            &group_signing_bytes(sealed),
            &signature,
        ) {
            return Err(MessengerError::InvalidMessage);
        }
        let message_key = if let Some(key) = self.skipped.remove(&sealed.iteration) {
            key
        } else if sealed.iteration < self.next_iteration {
            return Err(MessengerError::Replay);
        } else {
            let jump = sealed.iteration - self.next_iteration;
            if jump > MAX_GROUP_SKIP_JUMP
                || self.skipped.len() + jump as usize > MAX_GROUP_SKIPPED_KEYS
            {
                return Err(MessengerError::InvalidMessage);
            }
            let mut key = [0u8; 32];
            for iteration in self.next_iteration..=sealed.iteration {
                let (message_key, next_chain) = group_chain_step(&self.chain_key);
                self.chain_key = next_chain;
                if iteration == sealed.iteration {
                    key = message_key;
                } else {
                    self.skipped.insert(iteration, message_key);
                }
            }
            self.next_iteration = sealed
                .iteration
                .checked_add(1)
                .ok_or(MessengerError::Replay)?;
            key
        };
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&message_key));
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&sealed.nonce),
                chacha20poly1305::aead::Payload {
                    msg: &sealed.ciphertext,
                    aad: &group_header_bytes(sealed),
                },
            )
            .map_err(|_| MessengerError::InvalidMessage)?;
        let inner: GroupInner =
            serde_json::from_slice(&plaintext).map_err(|_| MessengerError::InvalidMessage)?;
        Ok(OpenedGroupMessage {
            group_id: sealed.group_id,
            sender: sealed.sender,
            epoch: sealed.epoch,
            iteration: sealed.iteration,
            timestamp: inner.timestamp,
            payload: inner.payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn env() -> MessageEnvelope {
        MessageEnvelope {
            id: [9; 32],
            sender: [1; 32],
            recipient: [2; 32],
            timestamp: 1,
            sequence: 0,
            kind: MessageKind::Text,
            payload: b"hello".to_vec(),
        }
    }
    #[test]
    fn encrypted_roundtrip_and_replay() {
        let (a, ap) = new_ephemeral();
        let (b, bp) = new_ephemeral();
        let mut s1 = Session::from_ephemeral(&a, &bp, b"1").unwrap();
        let mut s2 = Session::from_ephemeral(&b, &ap, b"1").unwrap();
        let e = env();
        let (q, n, c) = s1.encrypt(&e).unwrap();
        let got = s2
            .decrypt(e.sender, e.recipient, q, n, &c, &e.kind)
            .unwrap();
        assert_eq!(got.payload, e.payload);
        assert!(matches!(
            s2.decrypt(e.sender, e.recipient, q, n, &c, &e.kind),
            Err(MessengerError::Replay)
        ));
    }
    #[test]
    fn sealed_message_relay_cannot_read_recipient_decrypts() {
        use crate::identity::Username;
        let alice = Identity::generate(Username::new("alice").unwrap());
        let bob = Identity::generate(Username::new("bob").unwrap());
        let relay = Identity::generate(Username::new("relay").unwrap());
        let bob_id = *bob.public.awe_id.as_bytes();
        let sealed = seal_message(
            &alice,
            bob_id,
            &bob.public.public_key,
            b"meet at the bridge",
            1_700_000_000,
        )
        .unwrap();
        // What an intermediate forwards: serialized sealed envelope only.
        let wire = serde_json::to_vec(&sealed).unwrap();
        assert!(!wire
            .windows(b"meet at the bridge".len())
            .any(|w| w == b"meet at the bridge"));
        let forwarded: SealedMessage = serde_json::from_slice(&wire).unwrap();
        // The relay (and any other non-recipient) cannot open it, even
        // re-addressing it to itself: AAD/signature bind the recipient.
        assert!(open_message(&relay, &forwarded).is_err());
        let mut readdressed = forwarded.clone();
        readdressed.recipient = *relay.public.awe_id.as_bytes();
        assert!(open_message(&relay, &readdressed).is_err());
        // Tampering with ciphertext or claimed sender fails closed.
        let mut tampered = forwarded.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(open_message(&bob, &tampered).is_err());
        let mut forged_sender = forwarded.clone();
        forged_sender.sender = *relay.public.awe_id.as_bytes();
        assert!(open_message(&bob, &forged_sender).is_err());
        // The recipient decrypts and the sender is authenticated.
        let opened = open_message(&bob, &forwarded).unwrap();
        assert_eq!(opened.payload, b"meet at the bridge");
        assert_eq!(opened.sender, *alice.public.awe_id.as_bytes());
        assert_eq!(opened.sender_public_key, alice.public.public_key);
        assert_eq!(opened.timestamp, 1_700_000_000);
        // Each seal uses a fresh ephemeral key: same plaintext, new wire.
        let sealed2 = seal_message(
            &alice,
            bob_id,
            &bob.public.public_key,
            b"meet at the bridge",
            1_700_000_000,
        )
        .unwrap();
        assert_ne!(sealed.ephemeral_public, sealed2.ephemeral_public);
        assert_ne!(sealed.ciphertext, sealed2.ciphertext);
    }

    #[test]
    fn seal_refuses_key_that_does_not_own_recipient_id() {
        use crate::identity::Username;
        let alice = Identity::generate(Username::new("alice").unwrap());
        let bob = Identity::generate(Username::new("bob").unwrap());
        let mallory = Identity::generate(Username::new("mallory").unwrap());
        // Mallory's key substituted for Bob's id must be refused.
        assert!(matches!(
            seal_message(
                &alice,
                *bob.public.awe_id.as_bytes(),
                &mallory.public.public_key,
                b"hi",
                1,
            ),
            Err(MessengerError::KeyMaterial)
        ));
        // Small-order / invalid identity keys are refused as recipients.
        assert!(messenger_public_key(&[0u8; 32]).is_err());
    }

    #[test]
    fn session_rejects_low_order_remote_public_key() {
        let (local, _local_public) = new_ephemeral();
        // The all-zero point is a low-order X25519 public key: DH with it
        // yields a known shared secret, so session setup must fail closed.
        let low_order = PublicKey::from([0u8; 32]);
        assert!(matches!(
            Session::from_ephemeral(&local, &low_order, b"ctx"),
            Err(MessengerError::KeyMaterial)
        ));
    }

    #[test]
    fn offline_queue() {
        let mut q = OfflineQueue::default();
        assert!(q.enqueue([3; 32], vec![1, 2]));
        assert_eq!(q.len(), 1);
        assert_eq!(q.take(&[3; 32]).unwrap(), vec![1, 2]);
        assert!(q.is_empty());
    }

    #[test]
    fn offline_queue_is_bounded_and_never_overwrites() {
        let mut q = OfflineQueue::default();
        assert!(q.enqueue([1; 32], vec![1]));
        // Duplicate id: refused, original ciphertext preserved.
        assert!(!q.enqueue([1; 32], vec![2]));
        assert_eq!(q.take(&[1; 32]).unwrap(), vec![1]);
        // Oversized single message: refused, nothing stored.
        assert!(!q.enqueue([2; 32], vec![0; MAX_OFFLINE_MESSAGE_BYTES + 1]));
        assert!(q.is_empty());
        // Count cap: fill to the limit, next distinct id is refused.
        for i in 0..MAX_OFFLINE_MESSAGES {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(q.enqueue(id, vec![7]));
        }
        assert_eq!(q.len(), MAX_OFFLINE_MESSAGES);
        assert!(!q.enqueue([0xee; 32], vec![7]));
        // Draining one slot admits exactly one more.
        let mut first = [0u8; 32];
        first[..8].copy_from_slice(&0u64.to_be_bytes());
        assert!(q.take(&first).is_some());
        assert!(q.enqueue([0xee; 32], vec![7]));
        assert!(!q.enqueue([0xef; 32], vec![7]));
    }

    #[test]
    fn offline_queue_total_bytes_cap() {
        let mut q = OfflineQueue::default();
        let chunk = vec![0u8; MAX_OFFLINE_MESSAGE_BYTES];
        let fits = MAX_OFFLINE_TOTAL_BYTES / MAX_OFFLINE_MESSAGE_BYTES;
        for i in 0..fits {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(q.enqueue(id, chunk.clone()));
        }
        assert_eq!(q.total_bytes(), MAX_OFFLINE_TOTAL_BYTES);
        assert!(!q.enqueue([0xaa; 32], vec![1]));
    }
    #[test]
    fn relay_requires_multiple_hops() {
        let r = RelayRoute {
            hops: vec![[1; 32], [2; 32], [3; 32]],
            encrypted_layers: vec![vec![1], vec![2], vec![3]],
        };
        assert!(r.is_private_transport_hint());
    }
    #[test]
    fn entity_id_formatting_and_structures() {
        let dummy = [0xab; 32];
        let uid = format_uid(&dummy);
        let chid = format_chid(&dummy);
        let gid = format_gid(&dummy);
        let fid = format_fid(&dummy);
        let sfid = format_sfid(&dummy);
        let aid = format_aid(&dummy);
        let nid = format_nid(&dummy);

        assert!(uid.starts_with("uid-awe-msg-abababab-abababab"));
        assert!(chid.starts_with("chid-abababababababab"));
        assert!(gid.starts_with("gid-abababababababab"));
        assert!(fid.starts_with("fid-abababababababab"));
        assert!(sfid.starts_with("sfid-abababababababab"));
        assert!(aid.starts_with("aid-abababababababab"));
        assert!(nid.starts_with("nid-abababababababab"));

        let ch = Channel {
            id: dummy,
            chid: chid.clone(),
            title: "Announcements Channel".into(),
            owner: dummy,
            owner_public_key: ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
            subscribers: vec![dummy],
        };
        assert_eq!(ch.chid, chid);
        let message = b"channel announcement";
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let signature = ed25519_dalek::Signer::sign(&signing, &ch.broadcast_signing_bytes(message));
        assert!(ch.verify_channel_broadcast(message, signature.to_bytes().as_ref()));
        assert!(!ch.verify_channel_broadcast(b"tampered", signature.to_bytes().as_ref()));

        let sf = SecretFile {
            id: dummy,
            sfid: sfid.clone(),
            encrypted_payload: vec![1, 2, 3, 4],
            awe_secret_signature: "valid_awesecret_sig".into(),
        };
        assert_eq!(sf.sfid, sfid);
    }

    #[test]
    fn prekey_dm_roundtrip_consumes_one_time_and_fails_closed() {
        use crate::identity::Username;
        let alice = Identity::generate(Username::new("alice").unwrap());
        let bob = Identity::generate(Username::new("bob").unwrap());
        let mallory = Identity::generate(Username::new("mallory").unwrap());
        let mut store = PrekeyStore::generate(2);
        let bundle = store.bundle(&bob, 1_700_000_000);
        verify_prekey_bundle(&bundle).unwrap();
        assert_eq!(bundle.one_time_prekeys.len(), 2);
        // Tampered bundle (swapped one-time key) fails verification and sealing.
        let mut tampered = bundle.clone();
        tampered.one_time_prekeys[0].public_key = [7u8; 32];
        assert!(verify_prekey_bundle(&tampered).is_err());
        assert!(seal_message_prekey(&alice, &tampered, b"hi", 1, true).is_err());
        // Mallory's identity signing Bob's keys cannot impersonate Bob.
        let forged = store.bundle(&mallory, 1);
        let mut forged = forged;
        forged.owner = *bob.public.awe_id.as_bytes();
        assert!(verify_prekey_bundle(&forged).is_err());

        let sealed =
            seal_message_prekey(&alice, &bundle, b"forward secret hello", 42, true).unwrap();
        assert!(sealed.one_time_prekey_id.is_some());
        let wire = serde_json::to_vec(&sealed).unwrap();
        assert!(!wire
            .windows(b"forward secret hello".len())
            .any(|w| w == b"forward secret hello"));
        // Non-recipient cannot open; tampering fails and still consumes
        // the one-time secret (no retry oracle, no second chance).
        let mut mallory_store = PrekeyStore::generate(0);
        assert!(open_message_prekey(&mallory, &mut mallory_store, &sealed).is_err());
        let before = store.one_time_count();
        let opened = open_message_prekey(&bob, &mut store, &sealed).unwrap();
        assert_eq!(opened.payload, b"forward secret hello");
        assert_eq!(opened.sender, *alice.public.awe_id.as_bytes());
        assert_eq!(store.one_time_count(), before - 1);
        // Forward secrecy: the consumed one-time secret is gone, so the
        // same ciphertext cannot be opened again even with Bob's full
        // identity + remaining store.
        assert!(open_message_prekey(&bob, &mut store, &sealed).is_err());
        // Exhausted one-time prekeys: require_one_time refuses instead
        // of silently downgrading.
        let mut empty_store = PrekeyStore::generate(0);
        let empty_bundle = empty_store.bundle(&bob, 2);
        assert!(seal_message_prekey(&alice, &empty_bundle, b"hi", 3, true).is_err());
        // Signed-prekey-only seal still works when explicitly allowed,
        // and dies after rotation (forward secrecy on rotation).
        let sealed2 =
            seal_message_prekey(&alice, &empty_bundle, b"signed only", 4, false).unwrap();
        assert!(sealed2.one_time_prekey_id.is_none());
        empty_store.rotate_signed_prekey();
        assert!(open_message_prekey(&bob, &mut empty_store, &sealed2).is_err());
        // Replenish is capped.
        let mut capped = PrekeyStore::generate(MAX_ONE_TIME_PREKEYS + 50);
        assert_eq!(capped.one_time_count(), MAX_ONE_TIME_PREKEYS);
        assert_eq!(capped.replenish(10), 0);
    }

    #[test]
    fn group_sender_keys_e2e_out_of_order_replay_and_forgery() {
        use crate::identity::Username;
        let alice = Identity::generate(Username::new("alice").unwrap());
        let bob = Identity::generate(Username::new("bob").unwrap());
        let carol = Identity::generate(Username::new("carol").unwrap());
        let group_id = [9u8; 32];
        let mut sender =
            GroupSenderState::new(group_id, *alice.public.awe_id.as_bytes(), 1);
        let dist = sender.distribution(&alice);
        // Distribution only travels sealed to members; relay sees the
        // sealed DM ciphertext, not the chain key.
        let sealed_dist = seal_message(
            &alice,
            *bob.public.awe_id.as_bytes(),
            &bob.public.public_key,
            &serde_json::to_vec(&dist).unwrap(),
            10,
        )
        .unwrap();
        let wire = serde_json::to_vec(&sealed_dist).unwrap();
        assert!(!wire
            .windows(32)
            .any(|w| w == dist.chain_key.as_slice()));
        let opened_dist = open_message(&bob, &sealed_dist).unwrap();
        let dist: GroupSenderKeyDistribution =
            serde_json::from_slice(&opened_dist.payload).unwrap();
        let mut bob_rx = GroupReceiverState::from_distribution(&dist).unwrap();
        let mut carol_rx = GroupReceiverState::from_distribution(&dist).unwrap();
        // Tampered distribution is refused.
        let mut bad = dist.clone();
        bad.chain_key[0] ^= 1;
        assert!(GroupReceiverState::from_distribution(&bad).is_err());

        let m0 = sender.encrypt(&alice, b"first", 11).unwrap();
        let m1 = sender.encrypt(&alice, b"second", 12).unwrap();
        let m2 = sender.encrypt(&alice, b"third", 13).unwrap();
        let wire = serde_json::to_vec(&m1).unwrap();
        assert!(!wire.windows(6).any(|w| w == b"second"));
        // Out-of-order delivery decrypts via skipped keys.
        assert_eq!(bob_rx.decrypt(&m1).unwrap().payload, b"second");
        assert_eq!(bob_rx.decrypt(&m0).unwrap().payload, b"first");
        assert_eq!(bob_rx.decrypt(&m2).unwrap().payload, b"third");
        // Replay of a consumed iteration is rejected.
        assert!(matches!(bob_rx.decrypt(&m1), Err(MessengerError::Replay)));
        // A member holding the chain key still cannot forge Alice:
        // Carol signs with her own identity over Alice's sender id.
        let mut forged = m2.clone();
        forged.iteration = 3;
        forged.signature = carol.sign(&group_signing_bytes(&forged)).to_vec();
        assert!(carol_rx.decrypt(&forged).is_err());
        // Forgery attempt did not ratchet Carol's state.
        assert_eq!(carol_rx.decrypt(&m0).unwrap().payload, b"first");
        // Wrong group / epoch fails closed.
        let mut wrong = m1.clone();
        wrong.group_id = [1u8; 32];
        assert!(carol_rx.decrypt(&wrong).is_err());
    }

    /// Adapted from the cycle lineage's group-E2E tests (cb1469f)
    /// during unification onto this chain-ratchet scheme: epoch
    /// rotation excludes a removed member, outsiders and the wrong
    /// member cannot open a sealed distribution, and a distribution
    /// or message signed by the wrong identity is refused.
    #[test]
    fn group_epoch_rotation_excludes_removed_member() {
        use crate::identity::Username;
        let alice = Identity::generate(Username::new("rotate-alice").unwrap());
        let bob = Identity::generate(Username::new("rotate-bob").unwrap());
        let carol = Identity::generate(Username::new("rotate-carol").unwrap());
        let outsider = Identity::generate(Username::new("rotate-outsider").unwrap());
        let group_id = [7u8; 32];
        let alice_id = *alice.public.awe_id.as_bytes();

        // Epoch 1: distribution sealed individually to Bob and Carol.
        let sender1 = GroupSenderState::new(group_id, alice_id, 1);
        let dist1 = sender1.distribution(&alice);
        let sealed_for_carol = seal_message(
            &alice,
            *carol.public.awe_id.as_bytes(),
            &carol.public.public_key,
            &serde_json::to_vec(&dist1).unwrap(),
            10,
        )
        .unwrap();
        // Neither an outsider nor another member can open Carol's copy.
        assert!(open_message(&outsider, &sealed_for_carol).is_err());
        assert!(open_message(&bob, &sealed_for_carol).is_err());
        let carol_dist: GroupSenderKeyDistribution =
            serde_json::from_slice(&open_message(&carol, &sealed_for_carol).unwrap().payload)
                .unwrap();
        let mut carol_rx = GroupReceiverState::from_distribution(&carol_dist).unwrap();

        // A distribution for Alice's sender id signed by Carol's
        // identity is refused (signer must own the claimed sender id),
        // and encrypting under another identity is refused.
        assert!(GroupReceiverState::from_distribution(&sender1.distribution(&carol)).is_err());
        let mut sender1_mut = sender1.clone();
        assert!(sender1_mut.encrypt(&bob, b"forged", 11).is_err());

        // Carol is removed: epoch 2 is a fresh chain distributed only
        // to Bob. Carol's epoch-1 receiver cannot open epoch-2 traffic.
        let mut sender2 = GroupSenderState::new(group_id, alice_id, 2);
        let mut bob_rx =
            GroupReceiverState::from_distribution(&sender2.distribution(&alice)).unwrap();
        let sealed = sender2.encrypt(&alice, b"after removal", 30).unwrap();
        assert_eq!(bob_rx.decrypt(&sealed).unwrap().payload, b"after removal");
        assert!(carol_rx.decrypt(&sealed).is_err());
    }

}
