//! Runtime policy enforcement for the autonomous AWENET product.
//!
//! The policy is deliberately local and fail-closed: authenticated transport is
//! necessary but not sufficient for application operations. A node evaluates
//! limits and allowed protocol surfaces before accepting work.

use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

pub const POLICY_VERSION: u16 = 1;
pub const MESSENGER_STREAM: u32 = 100;
pub const ONECOIN_TRANSFER_STREAM: u32 = 201;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub format: String,
    pub version: u16,
    pub enabled: bool,
    pub require_authenticated_peers: bool,
    pub max_upload_bytes: u64,
    pub max_message_bytes: usize,
    pub max_shard_bytes: usize,
    pub max_bootstrap_peers: usize,
    pub allowed_streams: Vec<u32>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            format: "awenet-policy".into(),
            version: POLICY_VERSION,
            enabled: true,
            require_authenticated_peers: true,
            max_upload_bytes: 4 * 1024 * 1024 * 1024,
            max_message_bytes: 64 * 1024,
            max_shard_bytes: 4 * 1024 * 1024,
            max_bootstrap_peers: 64,
            allowed_streams: vec![
                MESSENGER_STREAM,
                crate::data_plane::STORAGE_STREAM,
                ONECOIN_TRANSFER_STREAM,
                crate::verifier_transport::VERIFIER_TRANSPORT_STREAM,
                crate::marketplace_sync::MARKETPLACE_SYNC_STREAM,
                crate::network_control_sync::NETWORK_CONTROL_SYNC_STREAM,
                crate::user_registry_sync::USER_REGISTRY_SYNC_STREAM,
                crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM,
                crate::receipt_cosign::RECEIPT_COSIGN_STREAM,
                crate::onecoin_consensus_runtime::ONECOIN_CONSENSUS_STREAM,
                crate::transfer_delivery::TRANSFER_DELIVERY_STREAM,
            ],
        }
    }
}

impl NetworkPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.format != "awenet-policy" || self.version != POLICY_VERSION {
            return Err("unsupported AWENET policy format/version".into());
        }
        if self.max_upload_bytes == 0 || self.max_message_bytes == 0 || self.max_shard_bytes == 0 {
            return Err("policy limits must be non-zero".into());
        }
        if self.max_bootstrap_peers == 0 {
            return Err("max_bootstrap_peers must be non-zero".into());
        }
        if self.require_authenticated_peers && self.allowed_streams.is_empty() {
            return Err("authenticated policy must declare allowed streams".into());
        }
        Ok(())
    }

    pub fn allows_stream(&self, stream: u32) -> bool {
        self.enabled && self.allowed_streams.contains(&stream)
    }

    pub fn allows_upload(&self, bytes: usize) -> bool {
        self.enabled && (bytes as u64) <= self.max_upload_bytes
    }

    pub fn allows_message(&self, bytes: usize) -> bool {
        self.enabled && bytes <= self.max_message_bytes
    }

    pub fn allows_shard(&self, bytes: usize) -> bool {
        self.enabled && bytes <= self.max_shard_bytes
    }
}

pub fn load_or_create(path: &Path) -> Result<NetworkPolicy, String> {
    if path.exists() {
        let mut policy: NetworkPolicy =
            serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;

        // Migrate only exact historical default allowlists. Custom operator
        // allowlists remain untouched and must explicitly opt into new streams.
        // Historical defaults, oldest first: before network-control sync
        // (204), with 204 but before user-registry sync (205), with
        // 204+205 but before peer-identity gossip (206), and with
        // 204+205+206 but before receipt co-signing (207), and with
        // 207+208 but before transfer delivery/attestation (209).
        let historical_default = |excluded: &[u32]| {
            let mut historical = NetworkPolicy::default();
            historical
                .allowed_streams
                .retain(|stream| !excluded.contains(stream));
            historical
        };
        let gossip = crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM;
        let cosign = crate::receipt_cosign::RECEIPT_COSIGN_STREAM;
        let transfer_delivery = crate::transfer_delivery::TRANSFER_DELIVERY_STREAM;
        let network_control = crate::network_control_sync::NETWORK_CONTROL_SYNC_STREAM;
        let user_registry = crate::user_registry_sync::USER_REGISTRY_SYNC_STREAM;
        // Pre-renumber defaults listed stream 200 twice (storage +
        // ONECOIN consensus shared the id) and have no 208; exact
        // matches migrate so consensus keeps working after the
        // renumber. Custom allowlists are still untouched: an
        // operator with a custom list must add 208 explicitly,
        // while legacy consensus on 200 keeps being accepted.
        let legacy_shared_200_default = |extra: &[u32]| {
            let mut legacy = NetworkPolicy {
                allowed_streams: vec![
                    MESSENGER_STREAM,
                    crate::data_plane::STORAGE_STREAM,
                    crate::onecoin_consensus_runtime::ONECOIN_CONSENSUS_STREAM_LEGACY,
                    ONECOIN_TRANSFER_STREAM,
                    crate::verifier_transport::VERIFIER_TRANSPORT_STREAM,
                    crate::marketplace_sync::MARKETPLACE_SYNC_STREAM,
                ],
                ..NetworkPolicy::default()
            };
            legacy.allowed_streams.extend_from_slice(extra);
            legacy
        };
        // Stream order in the file is not meaningful, so historical
        // defaults match as multisets (duplicates still count: the
        // pre-renumber default really listed 200 twice).
        let is_historical = |candidate: &NetworkPolicy| {
            let mut sorted = policy.clone();
            sorted.allowed_streams.sort_unstable();
            let mut expected = candidate.clone();
            expected.allowed_streams.sort_unstable();
            sorted == expected
        };
        if is_historical(&historical_default(&[
            network_control,
            user_registry,
            gossip,
            cosign,
            transfer_delivery,
        ])) || is_historical(&historical_default(&[
            user_registry,
            gossip,
            cosign,
            transfer_delivery,
        ])) || is_historical(&historical_default(&[gossip, cosign, transfer_delivery]))
            || is_historical(&historical_default(&[cosign, transfer_delivery]))
            || is_historical(&historical_default(&[transfer_delivery]))
            || is_historical(&legacy_shared_200_default(&[]))
            || is_historical(&legacy_shared_200_default(&[network_control]))
            || is_historical(&legacy_shared_200_default(&[
                network_control,
                user_registry,
            ]))
            || is_historical(&legacy_shared_200_default(&[
                network_control,
                user_registry,
                gossip,
            ]))
            || is_historical(&legacy_shared_200_default(&[
                network_control,
                user_registry,
                gossip,
                cosign,
            ]))
        {
            policy = NetworkPolicy::default();
            save(&policy, path)?;
        }

        policy.validate()?;
        return Ok(policy);
    }

    let policy = NetworkPolicy::default();
    save(&policy, path)?;
    Ok(policy)
}

pub fn save(policy: &NetworkPolicy, path: &Path) -> Result<(), String> {
    policy.validate()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(policy).map_err(|e| e.to_string())?;
    crate::storage::atomic_write(path, &bytes).map_err(|e| e.to_string())
}

pub fn load_if_changed(path: &Path, previous: &NetworkPolicy) -> Result<NetworkPolicy, String> {
    if !path.exists() {
        return Ok(previous.clone());
    }
    let candidate: NetworkPolicy =
        serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    candidate.validate()?;
    Ok(candidate)
}

pub fn ensure_parent(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_valid() {
        let policy = NetworkPolicy::default();
        policy.validate().unwrap();
        assert!(policy.allows_stream(MESSENGER_STREAM));
        assert!(policy.allows_stream(crate::data_plane::STORAGE_STREAM));
        assert!(policy.allows_stream(crate::onecoin_consensus_runtime::ONECOIN_CONSENSUS_STREAM));
        assert!(policy.allows_stream(ONECOIN_TRANSFER_STREAM));
        assert!(policy.allows_stream(crate::verifier_transport::VERIFIER_TRANSPORT_STREAM));
        assert!(policy.allows_stream(crate::marketplace_sync::MARKETPLACE_SYNC_STREAM));
        assert!(policy.allows_stream(crate::network_control_sync::NETWORK_CONTROL_SYNC_STREAM));
        assert!(policy.allows_stream(crate::user_registry_sync::USER_REGISTRY_SYNC_STREAM));
        assert!(policy.allows_stream(crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM));
        assert!(policy.allows_stream(crate::receipt_cosign::RECEIPT_COSIGN_STREAM));
        assert!(policy.allows_stream(crate::transfer_delivery::TRANSFER_DELIVERY_STREAM));
        assert!(!policy.allows_stream(999_999));
    }

    #[test]
    fn limits_fail_closed() {
        let mut policy = NetworkPolicy::default();
        assert!(policy.allows_message(1024));
        policy.enabled = false;
        assert!(!policy.allows_message(1024));
    }

    #[test]
    fn load_or_create_migrates_only_the_legacy_default_allowlist() {
        let root = std::env::temp_dir().join(format!(
            "awenet-policy-sync-migration-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let legacy_path = root.join("legacy-policy.json");
        let mut legacy = NetworkPolicy::default();
        legacy.allowed_streams.retain(|stream| {
            *stream != crate::network_control_sync::NETWORK_CONTROL_SYNC_STREAM
                && *stream != crate::user_registry_sync::USER_REGISTRY_SYNC_STREAM
                && *stream != crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM
                && *stream != crate::receipt_cosign::RECEIPT_COSIGN_STREAM
                && *stream != crate::transfer_delivery::TRANSFER_DELIVERY_STREAM
        });
        save(&legacy, &legacy_path).unwrap();

        let migrated = load_or_create(&legacy_path).unwrap();
        assert!(migrated.allows_stream(crate::network_control_sync::NETWORK_CONTROL_SYNC_STREAM));
        assert!(migrated.allows_stream(crate::user_registry_sync::USER_REGISTRY_SYNC_STREAM));
        assert!(migrated.allows_stream(crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM));
        assert!(migrated.allows_stream(crate::receipt_cosign::RECEIPT_COSIGN_STREAM));
        assert!(migrated.allows_stream(crate::transfer_delivery::TRANSFER_DELIVERY_STREAM));

        let previous_network_sync_path = root.join("previous-network-sync-policy.json");
        let mut previous_network_sync = legacy.clone();
        previous_network_sync
            .allowed_streams
            .push(crate::network_control_sync::NETWORK_CONTROL_SYNC_STREAM);
        save(&previous_network_sync, &previous_network_sync_path).unwrap();
        let migrated_again = load_or_create(&previous_network_sync_path).unwrap();
        assert!(migrated_again.allows_stream(crate::user_registry_sync::USER_REGISTRY_SYNC_STREAM));
        assert!(migrated_again.allows_stream(crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM));

        // The immediately previous default (204+205+206, before
        // receipt co-signing stream 207 existed) also migrates.
        let previous_default_path = root.join("previous-default-policy.json");
        let mut previous_default = NetworkPolicy::default();
        previous_default.allowed_streams.retain(|stream| {
            *stream != crate::receipt_cosign::RECEIPT_COSIGN_STREAM
                && *stream != crate::transfer_delivery::TRANSFER_DELIVERY_STREAM
        });
        save(&previous_default, &previous_default_path).unwrap();
        let migrated_gossip = load_or_create(&previous_default_path).unwrap();
        assert!(migrated_gossip.allows_stream(crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM));
        assert!(migrated_gossip.allows_stream(crate::receipt_cosign::RECEIPT_COSIGN_STREAM));
        assert!(migrated_gossip.allows_stream(crate::transfer_delivery::TRANSFER_DELIVERY_STREAM));

        // The immediately previous default (through consensus 208,
        // before transfer delivery stream 209 existed) also migrates.
        let before_209_path = root.join("before-209-policy.json");
        let mut before_209 = NetworkPolicy::default();
        before_209
            .allowed_streams
            .retain(|stream| *stream != crate::transfer_delivery::TRANSFER_DELIVERY_STREAM);
        save(&before_209, &before_209_path).unwrap();
        let migrated_209 = load_or_create(&before_209_path).unwrap();
        assert!(migrated_209.allows_stream(crate::transfer_delivery::TRANSFER_DELIVERY_STREAM));

        let custom_path = root.join("custom-policy.json");
        let mut custom = legacy;
        custom.max_message_bytes /= 2;
        save(&custom, &custom_path).unwrap();
        let preserved = load_or_create(&custom_path).unwrap();
        assert!(!preserved.allows_stream(crate::network_control_sync::NETWORK_CONTROL_SYNC_STREAM));
        assert!(!preserved.allows_stream(crate::user_registry_sync::USER_REGISTRY_SYNC_STREAM));
        assert!(!preserved.allows_stream(crate::peer_identity::PEER_IDENTITY_GOSSIP_STREAM));
        assert!(!preserved.allows_stream(crate::receipt_cosign::RECEIPT_COSIGN_STREAM));
        assert!(!preserved.allows_stream(crate::transfer_delivery::TRANSFER_DELIVERY_STREAM));
        assert_eq!(preserved.max_message_bytes, custom.max_message_bytes);

        // Pre-renumber default: stream 200 listed twice (storage +
        // consensus), no 208. It migrates to the current default.
        let shared_200_path = root.join("shared-200-policy.json");
        let shared_200 = NetworkPolicy {
            allowed_streams: vec![100, 200, 200, 201, 202, 203, 204, 205, 206, 207],
            ..NetworkPolicy::default()
        };
        save(&shared_200, &shared_200_path).unwrap();
        let migrated_208 = load_or_create(&shared_200_path).unwrap();
        assert_eq!(migrated_208, NetworkPolicy::default());
        assert!(
            migrated_208.allows_stream(crate::onecoin_consensus_runtime::ONECOIN_CONSENSUS_STREAM)
        );
        // A custom policy that merely resembles it (different
        // limits) is preserved untouched, duplicate and all.
        let custom_shared_path = root.join("custom-shared-200-policy.json");
        let mut custom_shared = shared_200;
        custom_shared.max_message_bytes /= 2;
        save(&custom_shared, &custom_shared_path).unwrap();
        let preserved_shared = load_or_create(&custom_shared_path).unwrap();
        assert_eq!(preserved_shared, custom_shared);
        assert!(!preserved_shared
            .allows_stream(crate::onecoin_consensus_runtime::ONECOIN_CONSENSUS_STREAM));

        let _ = fs::remove_dir_all(root);
    }
}
