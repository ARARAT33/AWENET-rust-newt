//! AWEp2P messenger runtime contracts shared by Windows, Linux and Android clients.
//! The transport remains peer-to-peer; this module contains no account server.

use crate::replay::ReplayGuard;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ContactId(pub [u8; 32]);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeliveryState {
    Queued,
    Sent,
    Delivered,
    Read,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MediaKind {
    Text,
    EncryptedFile,
    VoiceMessage,
    CallOffer,
    CallAnswer,
    IceCandidate,
    Hangup,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Envelope {
    pub message_id: [u8; 16],
    pub sender: ContactId,
    pub recipient: ContactId,
    pub session_epoch: u64,
    pub sequence: u64,
    pub kind: MediaKind,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupEpoch {
    pub group_id: [u8; 32],
    pub epoch: u64,
    pub members: Vec<ContactId>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayHop {
    pub node_id: [u8; 32],
    pub expires_at_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyRoute {
    pub hops: Vec<RelayHop>,
}

/// Hard caps for queued-but-undelivered envelopes and delivery bookkeeping:
/// a stuck/offline recipient must not grow node memory without bound.
pub const MAX_OFFLINE_ENVELOPES: usize = 1_024;
pub const MAX_ENVELOPE_CIPHERTEXT_BYTES: usize = 1024 * 1024;
pub const MAX_OFFLINE_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DELIVERY_STATES: usize = 4_096;

#[derive(Default)]
pub struct OfflineQueue {
    queue: VecDeque<Envelope>,
}
impl OfflineQueue {
    /// Queue `e`, or return `false` (honest backpressure, nothing stored)
    /// when the envelope is oversized or the queue is at its count or
    /// total-ciphertext-bytes cap. Existing queued envelopes are never
    /// silently dropped to make room.
    pub fn push(&mut self, e: Envelope) -> bool {
        if e.ciphertext.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES
            || self.queue.len() >= MAX_OFFLINE_ENVELOPES
            || self.total_bytes().saturating_add(e.ciphertext.len()) > MAX_OFFLINE_TOTAL_BYTES
        {
            return false;
        }
        self.queue.push_back(e);
        true
    }
    pub fn pop(&mut self) -> Option<Envelope> {
        self.queue.pop_front()
    }
    pub fn len(&self) -> usize {
        self.queue.len()
    }
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    pub fn total_bytes(&self) -> usize {
        self.queue
            .iter()
            .fold(0usize, |acc, e| acc.saturating_add(e.ciphertext.len()))
    }
}

pub struct MessengerState {
    pub delivery: HashMap<[u8; 16], DeliveryState>,
    pub replay: ReplayGuard,
    pub offline: OfflineQueue,
}
impl Default for MessengerState {
    fn default() -> Self {
        Self {
            delivery: HashMap::new(),
            replay: ReplayGuard::default(),
            offline: OfflineQueue::default(),
        }
    }
}

impl MessengerState {
    /// Queue an envelope for delivery. Returns `false` and records no
    /// delivery state when the offline queue refuses it (backpressure) or
    /// the delivery table cannot track a new message id, so state never
    /// claims a message is queued when it is not.
    pub fn queue(&mut self, e: Envelope) -> bool {
        if !self.delivery.contains_key(&e.message_id) && self.delivery.len() >= MAX_DELIVERY_STATES
        {
            return false;
        }
        let id = e.message_id;
        if !self.offline.push(e) {
            return false;
        }
        self.delivery.insert(id, DeliveryState::Queued);
        true
    }
    /// Record a delivery state. Updating a tracked id always works; a new
    /// id is refused (`false`) once the delivery table is at capacity.
    pub fn mark(&mut self, id: [u8; 16], state: DeliveryState) -> bool {
        if !self.delivery.contains_key(&id) && self.delivery.len() >= MAX_DELIVERY_STATES {
            return false;
        }
        self.delivery.insert(id, state);
        true
    }
}

/// Privacy routing reduces direct peer metadata exposure but is not an anonymity guarantee.
pub fn validate_route(route: &PrivacyRoute, now_unix: u64) -> bool {
    !route.hops.is_empty()
        && route.hops.len() <= 8
        && route.hops.iter().all(|h| h.expires_at_unix > now_unix)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_queue_survives_disconnect_state() {
        let mut s = MessengerState::default();
        let e = Envelope {
            message_id: [1; 16],
            sender: ContactId([2; 32]),
            recipient: ContactId([3; 32]),
            session_epoch: 1,
            sequence: 1,
            kind: MediaKind::Text,
            ciphertext: vec![9, 8, 7],
        };
        assert!(s.queue(e.clone()));
        assert_eq!(s.offline.len(), 1);
        assert_eq!(s.offline.pop().unwrap(), e);
    }
    fn envelope(id: u64, bytes: usize) -> Envelope {
        let mut message_id = [0u8; 16];
        message_id[..8].copy_from_slice(&id.to_be_bytes());
        Envelope {
            message_id,
            sender: ContactId([2; 32]),
            recipient: ContactId([3; 32]),
            session_epoch: 1,
            sequence: id,
            kind: MediaKind::Text,
            ciphertext: vec![9; bytes],
        }
    }

    #[test]
    fn offline_queue_and_delivery_table_are_bounded() {
        let mut s = MessengerState::default();
        // Oversized envelope refused, no delivery state recorded.
        assert!(!s.queue(envelope(1, MAX_ENVELOPE_CIPHERTEXT_BYTES + 1)));
        assert!(s.offline.is_empty());
        assert!(s.delivery.is_empty());
        // Count cap: fill, then refusal keeps queued envelopes intact.
        for i in 0..MAX_OFFLINE_ENVELOPES as u64 {
            assert!(s.queue(envelope(i + 10, 4)));
        }
        assert_eq!(s.offline.len(), MAX_OFFLINE_ENVELOPES);
        assert!(!s.queue(envelope(999_999, 4)));
        assert_eq!(s.offline.len(), MAX_OFFLINE_ENVELOPES);
        assert_eq!(
            s.offline.pop().unwrap().message_id,
            envelope(10, 4).message_id
        );
        // Delivery table cap: new ids refused, tracked ids still update.
        let mut t = MessengerState::default();
        for i in 0..MAX_DELIVERY_STATES as u64 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&i.to_be_bytes());
            assert!(t.mark(id, DeliveryState::Sent));
        }
        assert!(!t.mark([0xee; 16], DeliveryState::Sent));
        let mut first = [0u8; 16];
        first[..8].copy_from_slice(&0u64.to_be_bytes());
        assert!(t.mark(first, DeliveryState::Delivered));
        assert!(!t.queue(envelope(424_242, 4)));
    }

    #[test]
    fn relay_expiry_is_checked() {
        let r = PrivacyRoute {
            hops: vec![RelayHop {
                node_id: [1; 32],
                expires_at_unix: 20,
            }],
        };
        assert!(validate_route(&r, 10));
        assert!(!validate_route(&r, 20));
    }
}
