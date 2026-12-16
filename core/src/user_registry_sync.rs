//! Authenticated transport framing for Founder-signed User Registry snapshots.
//!
//! This stream reuses the bounded, chunked snapshot envelope and application
//! acknowledgement format from network_control_sync, but has its own stream
//! identifier and the User Registry's existing 64 MiB signed-file limit.

use crate::{
    network_control_sync::{self, NetworkControlSyncError},
    user_registry::MAX_USER_REGISTRY_FILE_BYTES,
};

pub const USER_REGISTRY_SYNC_STREAM: u32 = 205;
pub const MAX_USER_REGISTRY_SYNC_BYTES: usize = MAX_USER_REGISTRY_FILE_BYTES as usize;

pub use crate::network_control_sync::{
    CompletedSnapshot, NetworkControlSyncMessage as UserRegistrySyncMessage, SnapshotAck,
    SnapshotAckStatus, SnapshotAssembler, SnapshotChunk,
};

pub fn encode(message: &UserRegistrySyncMessage) -> Result<Vec<u8>, NetworkControlSyncError> {
    network_control_sync::encode(message)
}

pub fn decode(bytes: &[u8]) -> Result<UserRegistrySyncMessage, NetworkControlSyncError> {
    network_control_sync::decode(bytes)
}

pub fn chunk_snapshot(
    bytes: &[u8],
    sequence: u64,
    snapshot_digest: [u8; 32],
) -> Result<Vec<UserRegistrySyncMessage>, NetworkControlSyncError> {
    network_control_sync::chunk_snapshot_with_limit(
        bytes,
        sequence,
        snapshot_digest,
        MAX_USER_REGISTRY_SYNC_BYTES,
    )
}

pub fn new_assembler() -> Result<SnapshotAssembler, NetworkControlSyncError> {
    SnapshotAssembler::with_max_snapshot_bytes(MAX_USER_REGISTRY_SYNC_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        identity::{Identity, Username},
        network::Node,
        network_control_sync::{SnapshotAck, SnapshotAckTracker, NETWORK_CONTROL_SYNC_VERSION},
        user_registry::{self, UserRegistry},
        user_registry_replica::UserRegistryReplica,
    };
    use std::{
        fs,
        net::SocketAddr,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use tokio::net::TcpListener;

    #[test]
    fn user_registry_stream_uses_its_own_stream_id_and_registry_size_bound() {
        assert_eq!(USER_REGISTRY_SYNC_STREAM, 205);
        assert_eq!(MAX_USER_REGISTRY_SYNC_BYTES, 64 * 1024 * 1024);
        let assembler = new_assembler().unwrap();
        assert_eq!(assembler.pending_bytes(), 0);
    }

    #[test]
    fn user_registry_chunking_rejects_data_over_registry_bound() {
        let too_large = vec![0u8; MAX_USER_REGISTRY_SYNC_BYTES + 1];
        assert!(chunk_snapshot(&too_large, 1, [7; 32]).is_err());
    }

    #[test]
    fn chunked_user_registry_envelope_roundtrips_out_of_order() {
        let bytes = vec![0x5a; 24_001];
        let digest = *blake3::hash(&bytes).as_bytes();
        let messages = chunk_snapshot(&bytes, 19, digest).unwrap();
        assert!(messages.len() > 1);

        let sender = [3; 32];
        let mut assembler = new_assembler().unwrap();
        let mut completed = None;
        for message in messages.into_iter().rev() {
            let UserRegistrySyncMessage::SnapshotChunk(chunk) = message else {
                unreachable!()
            };
            if let Some(snapshot) = assembler
                .push_chunk(&sender, &sender, &chunk, std::time::Instant::now())
                .unwrap()
            {
                completed = Some(snapshot);
            }
        }
        let completed = completed.unwrap();
        assert_eq!(completed.sequence, 19);
        assert_eq!(completed.snapshot_digest, digest);
        assert_eq!(completed.bytes, bytes);
    }

    #[test]
    fn application_ack_tracker_rejects_unmatched_and_stale_registry_acks() {
        let peer = [11; 32];
        let sequence = 42;
        let digest = [12; 32];
        let mut tracker = SnapshotAckTracker::default();
        let acknowledgement = SnapshotAck {
            version: NETWORK_CONTROL_SYNC_VERSION,
            sequence,
            snapshot_digest: digest,
            status: SnapshotAckStatus::Applied,
        };

        assert!(!tracker.accept_ack(peer, &acknowledgement));
        tracker.begin_transfer(peer, sequence, digest);
        let stale = SnapshotAck {
            sequence: sequence - 1,
            ..acknowledgement.clone()
        };
        assert!(!tracker.accept_ack(peer, &stale));
        assert!(tracker.accept_ack(peer, &acknowledgement));
        assert_eq!(
            tracker.status_for(&peer, sequence, &digest),
            Some(SnapshotAckStatus::Applied)
        );
        assert!(!tracker.accept_ack(peer, &acknowledgement));
    }

    #[test]
    fn assembler_rejects_chunks_from_a_non_founder_sender() {
        let bytes = b"founder-signed-user-registry";
        let digest = *blake3::hash(bytes).as_bytes();
        let messages = chunk_snapshot(bytes, 7, digest).unwrap();
        let UserRegistrySyncMessage::SnapshotChunk(chunk) = &messages[0] else {
            unreachable!()
        };
        let expected_founder = [1; 32];
        let other_sender = [2; 32];
        let mut assembler = new_assembler().unwrap();
        assert!(assembler
            .push_chunk(
                &other_sender,
                &expected_founder,
                chunk,
                std::time::Instant::now()
            )
            .is_err());
    }

    async fn reserve_loopback_address() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        address
    }

    async fn bootstrap_until_connected(node: &Node, address: SocketAddr) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !node.peers().await.is_empty() {
                return;
            }
            let _ = node.bootstrap(&[address]).await;
            if !node.peers().await.is_empty() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "peer listener did not become ready at {address}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn founder_user_registry_replicates_over_authenticated_p2p_and_is_acked() {
        let founder = Identity::generate(Username::new("registry-founder").unwrap());
        let follower = Identity::generate(Username::new("registry-follower").unwrap());
        let founder_address = reserve_loopback_address().await;
        let follower_address = reserve_loopback_address().await;

        let founder_node = Node::new(founder, founder_address);
        let follower_node = Node::new(follower, follower_address);
        let founder_identity = founder_node.identity.clone();
        let follower_identity = follower_node.identity.clone();
        let founder_listener_node = founder_node.clone();
        let follower_listener_node = follower_node.clone();
        let founder_listener = tokio::spawn(async move {
            let _ = founder_listener_node.listen().await;
        });
        let follower_listener = tokio::spawn(async move {
            let _ = follower_listener_node.listen().await;
        });

        bootstrap_until_connected(&founder_node, follower_address).await;
        bootstrap_until_connected(&follower_node, founder_address).await;
        let founder_id = *founder_identity.public.awe_id.as_bytes();
        let follower_id = *follower_identity.public.awe_id.as_bytes();

        let root = std::env::temp_dir().join(format!(
            "awenet-user-registry-sync-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let founder_dir = root.join("founder");
        let follower_dir = root.join("follower");
        fs::create_dir_all(&founder_dir).unwrap();
        fs::create_dir_all(&follower_dir).unwrap();
        let founder_snapshot_path = founder_dir.join("users.json");
        let follower_snapshot_path = follower_dir.join("users.json");
        let checkpoint_path = follower_dir.join("users.checkpoint.json");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut initial = UserRegistry::new(founder_identity.as_ref(), now);
        user_registry::save(&founder_snapshot_path, &initial, founder_identity.as_ref()).unwrap();
        fs::copy(&founder_snapshot_path, &follower_snapshot_path).unwrap();
        let mut replica = UserRegistryReplica::load(
            &follower_snapshot_path,
            &checkpoint_path,
            &founder_identity.public.public_key,
            follower_identity.as_ref(),
            true,
        )
        .unwrap();

        let mut last_user_awe_id = String::new();
        for index in 0..100 {
            let username = format!("replica-user-{index}");
            let account_identity = Identity::generate(Username::new(username.clone()).unwrap());
            last_user_awe_id = account_identity.public.awe_id.to_hex();
            let message =
                UserRegistry::registration_message(&username, &account_identity.public.public_key);
            let signature = account_identity.sign(&message);
            initial
                .register(
                    &username,
                    &account_identity.public.public_key,
                    &signature,
                    now + 1 + index,
                )
                .unwrap();
        }
        user_registry::save(&founder_snapshot_path, &initial, founder_identity.as_ref()).unwrap();
        let snapshot_bytes = fs::read(&founder_snapshot_path).unwrap();
        let sequence = initial.sequence();
        let digest = *blake3::hash(&snapshot_bytes).as_bytes();
        let messages = chunk_snapshot(&snapshot_bytes, sequence, digest).unwrap();
        assert!(messages.len() > 1);
        let payloads = messages
            .iter()
            .map(encode)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        let receipts = founder_node
            .send_to_peer_confirmed_batch(&follower_id, USER_REGISTRY_SYNC_STREAM, payloads)
            .await
            .unwrap();
        assert_eq!(receipts.len(), messages.len());

        let mut assembler = new_assembler().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let completed = 'receive: loop {
            for (sender, stream, payload) in follower_node.take_inbox() {
                if stream != USER_REGISTRY_SYNC_STREAM {
                    continue;
                }
                assert_eq!(sender, founder_id);
                match decode(&payload).unwrap() {
                    UserRegistrySyncMessage::SnapshotChunk(chunk) => {
                        if let Some(snapshot) = assembler
                            .push_chunk(&sender, &founder_id, &chunk, std::time::Instant::now())
                            .unwrap()
                        {
                            break 'receive snapshot;
                        }
                    }
                    UserRegistrySyncMessage::SnapshotAck(_) => {
                        panic!(
                            "follower received an acknowledgement on the inbound snapshot stream"
                        )
                    }
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for Founder User Registry chunks"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        let verified = user_registry::load_verified_bytes(
            &completed.bytes,
            &founder_identity.public.public_key,
        )
        .unwrap();
        assert_eq!(verified.sequence(), sequence);
        assert_eq!(*blake3::hash(&completed.bytes).as_bytes(), digest);
        assert!(replica
            .apply_snapshot_bytes(
                &follower_snapshot_path,
                &completed.bytes,
                &checkpoint_path,
                &founder_identity.public.public_key,
                follower_identity.as_ref(),
            )
            .unwrap());
        assert_eq!(replica.sequence(), sequence);
        assert!(replica.registry().get(&last_user_awe_id).is_some());

        let acknowledgement = UserRegistrySyncMessage::SnapshotAck(SnapshotAck {
            version: NETWORK_CONTROL_SYNC_VERSION,
            sequence,
            snapshot_digest: digest,
            status: SnapshotAckStatus::Applied,
        });
        follower_node
            .send_to_peer_confirmed(
                &founder_id,
                USER_REGISTRY_SYNC_STREAM,
                encode(&acknowledgement).unwrap(),
            )
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut ack_received = false;
        while tokio::time::Instant::now() < deadline {
            for (sender, stream, payload) in founder_node.take_inbox() {
                if stream != USER_REGISTRY_SYNC_STREAM {
                    continue;
                }
                assert_eq!(sender, follower_id);
                match decode(&payload).unwrap() {
                    UserRegistrySyncMessage::SnapshotAck(ack) => {
                        assert_eq!(ack.sequence, sequence);
                        assert_eq!(ack.snapshot_digest, digest);
                        assert_eq!(ack.status, SnapshotAckStatus::Applied);
                        ack_received = true;
                    }
                    UserRegistrySyncMessage::SnapshotChunk(_) => {
                        panic!("Founder received a snapshot chunk on the acknowledgement stream")
                    }
                }
            }
            if ack_received {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            ack_received,
            "Founder did not receive the follower application ACK"
        );

        founder_listener.abort();
        follower_listener.abort();
        let _ = fs::remove_dir_all(root);
    }
}
