//! Node-side state for group E2E (sender keys) and forward-secrecy
//! prekeys. Secret material (prekey secrets, group chain keys) lives
//! only in `messenger-e2e.json` under the node data directory and in
//! memory; it is never included in API responses or peer envelopes
//! except inside identity-sealed sender-key distributions.

use awep2p_core::identity::Identity;
use awep2p_core::messenger::{
    verify_prekey_bundle, GroupReceiverState, GroupSenderState, PrekeyBundle, PrekeyStore,
};
use awep2p_core::storage::atomic_write;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub const DEFAULT_ONE_TIME_PREKEYS: usize = 20;
/// At or below this many one-time prekeys the pool is topped back up
/// to `DEFAULT_ONE_TIME_PREKEYS` automatically after a consumption,
/// so forward secrecy does not silently degrade to signed-only.
pub const LOW_ONE_TIME_PREKEYS: usize = 5;
/// Cap on stored peer bundles so a peer cannot grow local state by
/// publishing bundles for invented identities.
pub const MAX_PEER_BUNDLES: usize = 512;
pub const MAX_GROUP_STATES: usize = 1024;

#[derive(Serialize, Deserialize)]
struct PersistedMessengerE2e {
    prekeys: PrekeyStore,
    peer_bundles: BTreeMap<String, PrekeyBundle>,
    group_senders: BTreeMap<String, GroupSenderState>,
    group_receivers: BTreeMap<String, GroupReceiverState>,
    distributed: BTreeMap<String, Vec<String>>,
}

pub struct MessengerE2e {
    pub prekeys: PrekeyStore,
    /// Verified peer bundles by owner hex AWE-ID. One-time prekeys are
    /// removed from the stored copy as they are used, so a consumed
    /// one-time prekey is never reused for a second message.
    pub peer_bundles: BTreeMap<String, PrekeyBundle>,
    /// Own sender chain per group id (gid string).
    pub group_senders: BTreeMap<String, GroupSenderState>,
    /// Receiver chain per `gid:sender_hex`.
    pub group_receivers: BTreeMap<String, GroupReceiverState>,
    /// Members (hex) that already received the current sender chain
    /// for a group id, so distribution is not resent every message.
    pub distributed: BTreeMap<String, Vec<String>>,
}

pub type MessengerE2eState = Arc<Mutex<MessengerE2e>>;

impl MessengerE2e {
    pub fn fresh() -> Self {
        Self {
            prekeys: PrekeyStore::generate(DEFAULT_ONE_TIME_PREKEYS),
            peer_bundles: BTreeMap::new(),
            group_senders: BTreeMap::new(),
            group_receivers: BTreeMap::new(),
            distributed: BTreeMap::new(),
        }
    }

    /// Load persisted state. A missing file starts fresh; a corrupt
    /// file also starts fresh (honestly logged) because refusing to
    /// start the node over messenger state would be worse — messages
    /// sealed to the lost keys will fail closed, never plaintext.
    pub fn load(path: &Path) -> Self {
        match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<PersistedMessengerE2e>(&bytes) {
                Ok(p) => Self {
                    prekeys: p.prekeys,
                    peer_bundles: p.peer_bundles,
                    group_senders: p.group_senders,
                    group_receivers: p.group_receivers,
                    distributed: p.distributed,
                },
                Err(error) => {
                    eprintln!(
                        "AWENET: messenger-e2e state at {path:?} is unreadable ({error}); starting with fresh prekeys/group keys, old sealed messages will fail closed"
                    );
                    Self::fresh()
                }
            },
            Err(_) => Self::fresh(),
        }
    }

    pub fn save(&self, path: &Path) {
        let persisted = PersistedMessengerE2e {
            prekeys: self.prekeys.clone(),
            peer_bundles: self.peer_bundles.clone(),
            group_senders: self.group_senders.clone(),
            group_receivers: self.group_receivers.clone(),
            distributed: self.distributed.clone(),
        };
        match serde_json::to_vec(&persisted) {
            Ok(bytes) => {
                if let Err(error) = atomic_write(path, &bytes) {
                    eprintln!("AWENET: failed to persist messenger-e2e state: {error}");
                }
            }
            Err(error) => {
                eprintln!("AWENET: failed to serialize messenger-e2e state: {error}");
            }
        }
    }

    /// Store a peer bundle only after core verification, and only for
    /// the owner it claims. A newer bundle from the same owner
    /// replaces the old one (rotation); an older/equal published_at
    /// does not roll state back. Returns false when refused.
    pub fn import_peer_bundle(&mut self, bundle: PrekeyBundle) -> bool {
        if verify_prekey_bundle(&bundle).is_err() {
            return false;
        }
        let owner = hex::encode(bundle.owner);
        if let Some(existing) = self.peer_bundles.get(&owner) {
            if bundle.published_at < existing.published_at {
                return false;
            }
        } else if self.peer_bundles.len() >= MAX_PEER_BUNDLES {
            return false;
        }
        self.peer_bundles.insert(owner, bundle);
        true
    }

    pub fn own_bundle(&self, identity: &Identity, now_unix: u64) -> PrekeyBundle {
        self.prekeys.bundle(identity, now_unix)
    }

    /// Rotate our sender chain to a fresh epoch after a membership
    /// change and forget who received the old chain, so the next send
    /// redistributes only to current members. Removed members keep
    /// keys for epochs they already received; they cannot derive the
    /// new random chain. Returns the new epoch.
    pub fn rotate_group_sender(&mut self, gid: &str, sender: [u8; 32]) -> u64 {
        let epoch = self
            .group_senders
            .get(gid)
            .map(|state| state.epoch.saturating_add(1))
            .unwrap_or(1);
        self.group_senders.insert(
            gid.to_string(),
            GroupSenderState::new(group_key_id(gid), sender, epoch),
        );
        self.distributed.remove(gid);
        epoch
    }

    /// Drop every received sender chain for a group (we were removed
    /// from it or it was deleted locally).
    pub fn forget_group_receivers(&mut self, gid: &str) {
        let prefix = format!("{gid}:");
        self.group_receivers
            .retain(|key, _| !key.starts_with(&prefix));
        self.group_senders.remove(gid);
        self.distributed.remove(gid);
    }

    /// Top the one-time pool up to `target` (core caps the total).
    /// Returns how many were actually added. Never rotates the
    /// signed prekey, so already-published bundles stay openable.
    pub fn replenish_one_time(&mut self, target: usize) -> usize {
        let have = self.prekeys.one_time_count();
        if target > have {
            self.prekeys.replenish(target - have)
        } else {
            0
        }
    }

    /// After a one-time prekey was consumed opening a DM, restore
    /// the pool once it runs low. Returns how many were added.
    pub fn replenish_if_low(&mut self) -> usize {
        if self.prekeys.one_time_count() <= LOW_ONE_TIME_PREKEYS {
            self.replenish_one_time(DEFAULT_ONE_TIME_PREKEYS)
        } else {
            0
        }
    }

    /// Per-group E2E status for GET /api/groups (ported from the cycle
    /// lineage's per-group key state, expressed in the unified
    /// awe.group.e2e.v1 epoch/chain terms). Counts and epochs only —
    /// never secret material. `known_sender_keys` counts receiver
    /// chains held for this group; `own_epoch` is our sender-chain
    /// epoch, or null before our first send/rotation in the group.
    pub fn group_status_json(&self, gid: &str) -> serde_json::Value {
        let core_gid = group_key_id(gid);
        serde_json::json!({
            "scheme": "awe.group.e2e.v1",
            "plaintext_fallback": false,
            "own_epoch": self.group_senders.get(gid).map(|state| state.epoch),
            "known_sender_keys": self
                .group_receivers
                .values()
                .filter(|receiver| receiver.group_id == core_gid)
                .count(),
            "distributed_to_members": self.distributed.get(gid).map(|v| v.len()).unwrap_or(0),
            "keys_persisted": true
        })
    }

    /// Public status for API/UI. Contains counts and ids only — never
    /// secret material.
    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "prekeys": {
                "scheme": "awe.messenger.prekeys.v1",
                "signed_prekey_id": self.prekeys.signed_prekey_id(),
                "one_time_prekeys_available": self.prekeys.one_time_count(),
                "one_time_prekeys_target": DEFAULT_ONE_TIME_PREKEYS,
                "one_time_prekeys_low": self.prekeys.one_time_count() <= LOW_ONE_TIME_PREKEYS,
                "peer_bundles_known": self.peer_bundles.len(),
                "note": "DMs to a peer with a known bundle use a one-time prekey when available (forward secrecy); without a bundle they use the identity-sealed scheme and report forward_secrecy:false"
            },
            "group_e2e": {
                "scheme": "awe.group.e2e.v1 sender-keys (chain ratchet + ChaCha20-Poly1305, Ed25519 sender signature, chain key distributed inside identity-sealed DMs)",
                "plaintext_fallback": false,
                "groups_with_sender_key": self.group_senders.len(),
                "sender_chains_received": self.group_receivers.len()
            }
        })
    }
}

/// Core group id for a node gid string.
pub fn group_key_id(gid: &str) -> [u8; 32] {
    *blake3::hash(gid.as_bytes()).as_bytes()
}

pub fn receiver_key(gid: &str, sender_hex: &str) -> String {
    format!("{gid}:{sender_hex}")
}

pub fn hex32(value: Option<&serde_json::Value>) -> Option<[u8; 32]> {
    value
        .and_then(|v| v.as_str())
        .and_then(|v| hex::decode(v).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use awep2p_core::identity::Username;

    #[test]
    fn peer_bundle_import_verifies_and_never_rolls_back() {
        let bob = Identity::generate(Username::new("bob").unwrap());
        let bob_state = MessengerE2e::fresh();
        let bundle = bob_state.own_bundle(&bob, 100);
        let mut alice_state = MessengerE2e::fresh();
        assert!(alice_state.import_peer_bundle(bundle.clone()));
        // Older bundle does not replace newer state.
        let older = bob_state.own_bundle(&bob, 50);
        assert!(!alice_state.import_peer_bundle(older));
        // Tampered bundle refused.
        let mut tampered = bob_state.own_bundle(&bob, 200);
        tampered.one_time_prekeys[0].public_key = [3u8; 32];
        assert!(!alice_state.import_peer_bundle(tampered));
        assert_eq!(alice_state.peer_bundles.len(), 1);
    }

    #[test]
    fn state_persists_and_reloads() {
        let dir =
            std::env::temp_dir().join(format!("awenet-messenger-e2e-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("messenger-e2e.json");
        let bob = Identity::generate(Username::new("bob").unwrap());
        let state = MessengerE2e::fresh();
        let before = state.own_bundle(&bob, 1);
        state.save(&path);
        let loaded = MessengerE2e::load(&path);
        let after = loaded.own_bundle(&bob, 1);
        assert_eq!(before.signed_prekey_public, after.signed_prekey_public);
        assert_eq!(before.one_time_prekeys, after.one_time_prekeys);
        // Status never carries secret fields.
        let status = loaded.status_json().to_string();
        assert!(!status.contains("secret"));
        assert!(!status.contains("chain_key"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replenish_tops_up_without_rotating_signed_prekey() {
        let mut state = MessengerE2e::fresh();
        let signed_before = state.prekeys.signed_prekey_id();
        assert_eq!(state.replenish_one_time(DEFAULT_ONE_TIME_PREKEYS), 0);
        // Drain below the low threshold via core consumption path:
        // generate a small pool instead.
        state.prekeys = PrekeyStore::generate(LOW_ONE_TIME_PREKEYS);
        let signed_small = state.prekeys.signed_prekey_id();
        let added = state.replenish_if_low();
        assert_eq!(added, DEFAULT_ONE_TIME_PREKEYS - LOW_ONE_TIME_PREKEYS);
        assert_eq!(state.prekeys.one_time_count(), DEFAULT_ONE_TIME_PREKEYS);
        assert_eq!(state.prekeys.signed_prekey_id(), signed_small);
        assert_eq!(state.replenish_if_low(), 0);
        let status = state.status_json();
        assert_eq!(status["prekeys"]["one_time_prekeys_low"], false);
        assert_eq!(
            status["prekeys"]["one_time_prekeys_target"],
            DEFAULT_ONE_TIME_PREKEYS
        );
        let _ = signed_before;
    }

    #[test]
    fn group_status_json_reports_epoch_and_known_sender_keys() {
        let alice = Identity::generate(Username::new("alice").unwrap());
        let bob = Identity::generate(Username::new("bob").unwrap());
        let mut state = MessengerE2e::fresh();
        // Before any send: no own epoch, no receiver chains.
        let status = state.group_status_json("gid-x");
        assert_eq!(status["scheme"], "awe.group.e2e.v1");
        assert_eq!(status["plaintext_fallback"], false);
        assert!(status["own_epoch"].is_null());
        assert_eq!(status["known_sender_keys"], 0);
        // Own sender chain at epoch 2 + Bob's receiver chain for the
        // same group; a receiver chain for another group must not count.
        state.group_senders.insert(
            "gid-x".into(),
            GroupSenderState::new(group_key_id("gid-x"), *alice.public.awe_id.as_bytes(), 2),
        );
        let bob_sender = GroupSenderState::new(
            group_key_id("gid-x"),
            *bob.public.awe_id.as_bytes(),
            1,
        );
        let receiver =
            GroupReceiverState::from_distribution(&bob_sender.distribution(&bob)).unwrap();
        state
            .group_receivers
            .insert(receiver_key("gid-x", "bob"), receiver);
        let other_sender = GroupSenderState::new(
            group_key_id("gid-other"),
            *bob.public.awe_id.as_bytes(),
            1,
        );
        let other =
            GroupReceiverState::from_distribution(&other_sender.distribution(&bob)).unwrap();
        state
            .group_receivers
            .insert(receiver_key("gid-other", "bob"), other);
        state
            .distributed
            .insert("gid-x".into(), vec!["bob".into()]);
        let status = state.group_status_json("gid-x");
        assert_eq!(status["own_epoch"], 2);
        assert_eq!(status["known_sender_keys"], 1);
        assert_eq!(status["distributed_to_members"], 1);
        assert_eq!(status["keys_persisted"], true);
        assert!(!status.to_string().contains("chain_key"));
    }

    #[test]
    fn group_sender_rotation_bumps_epoch_and_clears_distribution() {
        let alice = Identity::generate(Username::new("alice").unwrap());
        let mut state = MessengerE2e::fresh();
        let sender = *alice.public.awe_id.as_bytes();
        state.group_senders.insert(
            "gid-x".into(),
            GroupSenderState::new(group_key_id("gid-x"), sender, 1),
        );
        state.distributed.insert("gid-x".into(), vec!["bob".into()]);
        assert_eq!(state.rotate_group_sender("gid-x", sender), 2);
        assert_eq!(state.group_senders["gid-x"].epoch, 2);
        assert_eq!(state.group_senders["gid-x"].iteration, 0);
        assert!(!state.distributed.contains_key("gid-x"));
        state.forget_group_receivers("gid-x");
        assert!(!state.group_senders.contains_key("gid-x"));
    }
}
