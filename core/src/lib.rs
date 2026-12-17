//! Shared protocol, cryptographic, and state-machine primitives for AWENET.

pub mod serde_bytes_64 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S>(value: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(value)
    }
    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != 64 {
            return Err(serde::de::Error::invalid_length(
                bytes.len(),
                &"64-byte signature",
            ));
        }
        let mut value = [0u8; 64];
        value.copy_from_slice(&bytes);
        Ok(value)
    }
}
pub mod access;
pub mod account_aggregation;
pub mod accounting;
pub mod alerts;
pub mod archiver;
pub mod automation;
pub mod awenet;
pub mod awenetwork;
pub mod backup;
pub mod billing;
pub mod cache;
pub mod calls;
pub mod canonical;
pub mod capacity;
pub mod chaos;
pub mod circuit;
pub mod coin_epoch;
pub mod coin_transfer;
pub mod consent;
pub mod contribution_accounting;
pub mod contribution_receipt;
pub mod crypto;
pub mod data_plane;
pub mod defense;
pub mod diagnostics;
pub mod discovery;
pub mod erasure;
pub mod escrow;
pub mod events;
pub mod features;
pub mod federation;
pub mod firewall;
pub mod founder;
pub mod founder_admin;
pub mod founder_auth;
pub mod founder_guard;
pub mod founder_identity;
pub mod founder_runtime;
pub mod fraud;
pub mod fuzz;
pub mod governance;
pub mod host;
pub mod host_directory;
pub mod i18n;
pub mod identity;
pub mod insights;
pub mod journal;
pub mod keys;
pub mod lan_mesh;
pub mod latency;
pub mod limits;
pub mod marketplace_sync;
pub mod messenger;
pub mod messenger_runtime;
pub mod metrics;
pub mod namespace;
pub mod nat_traversal;
pub mod network;
pub mod network_control;
pub mod network_control_sync;
pub mod network_topology;
pub mod node;
pub mod notifications;
pub mod onebank;
pub mod onecoin;
pub mod onecoin_consensus;
pub mod onecoin_consensus_runtime;
pub mod onecoin_governance;
pub mod onecoin_payment;
pub mod onecoin_store;
pub mod onecoin_wallet;
pub mod passkey_store;
pub mod peer_identity;
pub mod permissions;
pub mod policy;
pub mod price_control;
pub mod product;
pub mod product_health;
pub mod protocol;
pub mod quota;
pub mod random_id;
pub mod rankings;
pub mod ratelimit;
pub mod readiness;
pub mod receipt_cosign;
pub mod recovery;
pub mod registry;
pub mod repair;
pub mod replay;
pub mod replication;
pub mod reputation;
pub mod resource_economy;
pub mod resource_limits;
pub mod resource_meter;
pub mod routing;
pub mod runbooks;
pub mod sandbox;
pub mod scenarios;
pub mod scheduler;
pub mod search;
pub mod secure_state;
pub mod security;
pub mod sessions;
pub mod simulator;
pub mod storage;
pub mod storage_pending;
pub mod store;
pub mod store_escrow;
pub mod storefront;
pub mod subscriptions;
pub mod supervisor;
pub mod sync;
pub mod tasks;
pub mod transfer_delivery;
pub mod treasury;
pub mod trust;
pub mod update;
pub mod user_auth;
pub mod user_registry;
pub mod user_registry_replica;
pub mod user_registry_sync;
pub mod verifier_enrollment;
pub mod verifier_net;
pub mod verifier_transport;
pub mod webauthn;
pub mod webhooks;
