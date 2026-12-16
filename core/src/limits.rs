use std::collections::BTreeMap;
use std::net::IpAddr;

/// Lightweight in-memory admission controls for hostile P2P traffic.

#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    capacity: u64,
    tokens: u64,
    refill_per_second: u64,
    last_second: u64,
}

impl TokenBucket {
    pub fn new(capacity: u64, refill_per_second: u64, now_second: u64) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            tokens: capacity,
            refill_per_second: refill_per_second.max(1),
            last_second: now_second,
        }
    }

    pub fn allow(&mut self, cost: u64, now_second: u64) -> bool {
        if cost == 0 {
            return true;
        }
        if cost > self.capacity {
            return false;
        }

        let elapsed = now_second.saturating_sub(self.last_second);
        if elapsed > 0 {
            let refill = elapsed.saturating_mul(self.refill_per_second);
            self.tokens = self.tokens.saturating_add(refill).min(self.capacity);
            self.last_second = now_second;
        }

        if self.tokens < cost {
            return false;
        }
        self.tokens -= cost;
        true
    }

    pub fn remaining(&self) -> u64 {
        self.tokens
    }

    /// Tokens available at `now_second`, including refill, without
    /// mutating the bucket. Idle-eviction checks must use this: the raw
    /// stored count goes stale between requests.
    pub fn remaining_at(&self, now_second: u64) -> u64 {
        let elapsed = now_second.saturating_sub(self.last_second);
        let refill = elapsed.saturating_mul(self.refill_per_second);
        self.tokens.saturating_add(refill).min(self.capacity)
    }
}

#[derive(Debug)]
pub struct PeerAdmission {
    buckets: BTreeMap<[u8; 32], TokenBucket>,
    max_peers: usize,
    capacity: u64,
    refill_per_second: u64,
}

impl PeerAdmission {
    pub fn new(max_peers: usize, capacity: u64, refill_per_second: u64) -> Self {
        Self {
            buckets: std::collections::BTreeMap::new(),
            max_peers: max_peers.max(1),
            capacity: capacity.max(1),
            refill_per_second: refill_per_second.max(1),
        }
    }

    pub fn allow(&mut self, peer: [u8; 32], cost: u64, now_second: u64) -> bool {
        if !self.buckets.contains_key(&peer) {
            if self.buckets.len() >= self.max_peers {
                // Evict only a fully-refilled (idle) bucket. Evicting the
                // most-throttled peer instead would let a flood reset that
                // peer's bucket to full on return, bypassing the limit.
                // When every tracked peer is active, fail closed and
                // reject the newcomer rather than freeing a throttled slot.
                let idle = self
                    .buckets
                    .iter()
                    .find(|(_, bucket)| bucket.remaining_at(now_second) >= self.capacity)
                    .map(|(peer, _)| *peer);
                match idle {
                    Some(idle) => {
                        self.buckets.remove(&idle);
                    }
                    None => return false,
                }
            }
            self.buckets.insert(
                peer,
                TokenBucket::new(self.capacity, self.refill_per_second, now_second),
            );
        }
        let allowed = self
            .buckets
            .get_mut(&peer)
            .expect("peer bucket inserted")
            .allow(cost, now_second);
        allowed
    }

    pub fn tracked_peers(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_and_caps() {
        let mut b = TokenBucket::new(10, 5, 0);
        assert!(b.allow(10, 0));
        assert!(!b.allow(1, 0));
        assert!(b.allow(5, 1));
        assert!(!b.allow(6, 1));
        assert!(b.allow(5, 2));
        assert_eq!(b.remaining(), 0);
    }

    #[test]
    fn expensive_request_is_rejected_without_underflow() {
        let mut b = TokenBucket::new(10, 10, 0);
        assert!(!b.allow(11, 0));
        assert_eq!(b.remaining(), 10);
    }

    #[test]
    fn admission_state_is_bounded() {
        let mut a = PeerAdmission::new(4, 10, 10);
        for i in 0..100u64 {
            let mut peer = [0u8; 32];
            peer[..8].copy_from_slice(&i.to_be_bytes());
            // First max_peers admitted; later newcomers fail closed while
            // every tracked bucket is active (none idle to evict).
            assert_eq!(a.allow(peer, 1, 0), i < 4);
        }
        assert!(a.tracked_peers() <= 4);
    }

    #[test]
    fn flood_cannot_reset_a_throttled_peer_bucket() {
        let mut a = PeerAdmission::new(2, 2, 1);
        let attacker = [7u8; 32];
        let other = [8u8; 32];
        assert!(a.allow(attacker, 2, 0)); // attacker exhausts bucket
        assert!(!a.allow(attacker, 1, 0));
        assert!(a.allow(other, 1, 0));
        // Table full, no idle bucket: newcomer rejected, attacker stays
        // throttled instead of being evicted and returning with a full
        // bucket.
        assert!(!a.allow([9u8; 32], 1, 0));
        assert!(!a.allow(attacker, 1, 0));
        // After refill both buckets are idle/full, so eviction resumes.
        assert!(a.allow([9u8; 32], 1, 10));
    }
}

/// Pre-authentication connection limiter. Unlike PeerAdmission, this is keyed
/// by source IP because a peer identity does not exist until the handshake is
/// authenticated. The table is strictly bounded to keep handshake floods from
/// turning into unbounded state growth.
#[derive(Debug)]
pub struct IpAdmission {
    buckets: BTreeMap<IpAddr, TokenBucket>,
    max_sources: usize,
    capacity: u64,
    refill_per_second: u64,
}

impl IpAdmission {
    pub fn new(max_sources: usize, capacity: u64, refill_per_second: u64) -> Self {
        Self {
            buckets: BTreeMap::new(),
            max_sources: max_sources.max(1),
            capacity: capacity.max(1),
            refill_per_second: refill_per_second.max(1),
        }
    }

    pub fn allow(&mut self, source: IpAddr, now_second: u64) -> bool {
        if !self.buckets.contains_key(&source) {
            if self.buckets.len() >= self.max_sources {
                // Same rule as PeerAdmission: only idle (full) buckets may
                // be evicted; otherwise reject the new source fail-closed
                // instead of resetting a throttled source's bucket.
                let idle = self
                    .buckets
                    .iter()
                    .find(|(_, bucket)| bucket.remaining_at(now_second) >= self.capacity)
                    .map(|(source, _)| *source);
                match idle {
                    Some(idle) => {
                        self.buckets.remove(&idle);
                    }
                    None => return false,
                }
            }
            self.buckets.insert(
                source,
                TokenBucket::new(self.capacity, self.refill_per_second, now_second),
            );
        }
        self.buckets
            .get_mut(&source)
            .expect("source bucket inserted")
            .allow(1, now_second)
    }

    pub fn tracked_sources(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod ip_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn ip_admission_is_bounded_and_rate_limited() {
        let mut admission = IpAdmission::new(2, 2, 1);
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(admission.allow(a, 10));
        assert!(admission.allow(a, 10));
        assert!(!admission.allow(a, 10));
        assert!(admission.allow(a, 11));
        assert!(admission.tracked_sources() <= 2);
    }

    #[test]
    fn ip_flood_cannot_reset_a_throttled_source() {
        let mut admission = IpAdmission::new(1, 1, 1);
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert!(admission.allow(a, 0));
        assert!(!admission.allow(a, 0));
        // New source must not evict the throttled one.
        assert!(!admission.allow(b, 0));
        assert!(!admission.allow(a, 0));
    }
}
