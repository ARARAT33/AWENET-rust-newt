//! Measured peer latency tracking for AWENET.
//!
//! This module stores only locally observed evidence: acknowledged round-trip
//! samples and timeouts that the node itself observed. No estimate is derived
//! from self-reported peer claims. All math is deterministic integer math
//! (no floating point), so results are reproducible and serializable.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Maximum number of tracked peers. Inserting beyond this bound evicts the
/// least-recently-updated peer, keeping memory bounded.
pub const MAX_PEERS: usize = 4096;
/// Maximum number of retained samples per peer.
pub const MAX_HISTORY: usize = 16;
/// EWMA shift: alpha = 1 / (1 << EWMA_SHIFT) = 1/8.
pub const EWMA_SHIFT: u32 = 3;
/// Peers without any update for more than this many ticks are stale.
pub const STALE_TICKS: u64 = 120;

/// The kind of a recorded sample: a locally observed acknowledgement or a
/// locally observed timeout.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SampleKind {
    Ack,
    Timeout,
}

/// One bounded, locally observed measurement event.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LatencySample {
    pub seq: u64,
    pub observed_ms: u64,
    pub kind: SampleKind,
}

/// Per-peer measured latency state. Fields are private; read the state
/// through PeerLatency::summary.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLatency {
    ewma_ms: Option<u64>,
    jitter_ms: u64,
    last_seq: u64,
    last_ack_ms: Option<u64>,
    acks: u64,
    timeouts: u64,
    history: VecDeque<LatencySample>,
    last_updated_tick: u64,
}

impl PeerLatency {
    /// Record a confirmed round-trip acknowledgement.
    pub fn record_ack(&mut self, seq: u64, observed_ms: u64, tick: u64) {
        match self.ewma_ms {
            None => self.ewma_ms = Some(observed_ms),
            Some(avg) => {
                let blended = (u128::from(avg) * ((1u128 << EWMA_SHIFT) - 1)
                    + u128::from(observed_ms))
                    >> EWMA_SHIFT;
                self.ewma_ms = Some(u64::try_from(blended).unwrap_or(u64::MAX));
            }
        }
        if let Some(prev) = self.last_ack_ms {
            let dev = prev.abs_diff(observed_ms);
            let blended = (u128::from(self.jitter_ms) * 15 + u128::from(dev)) >> 4;
            self.jitter_ms = u64::try_from(blended).unwrap_or(u64::MAX);
        }
        self.last_ack_ms = Some(observed_ms);
        self.acks = self.acks.saturating_add(1);
        self.last_seq = self.last_seq.max(seq);
        self.push_history(LatencySample {
            seq,
            observed_ms,
            kind: SampleKind::Ack,
        });
        self.last_updated_tick = tick;
    }

    /// Record a locally observed timeout (no acknowledgement arrived).
    pub fn record_timeout(&mut self, seq: u64, tick: u64) {
        self.timeouts = self.timeouts.saturating_add(1);
        self.last_seq = self.last_seq.max(seq);
        self.push_history(LatencySample {
            seq,
            observed_ms: 0,
            kind: SampleKind::Timeout,
        });
        self.last_updated_tick = tick;
    }

    fn push_history(&mut self, sample: LatencySample) {
        if self.history.len() >= MAX_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(sample);
    }

    /// Estimated round-trip time in milliseconds, if any sample exists.
    pub fn ewma_ms(&self) -> Option<u64> {
        self.ewma_ms
    }

    /// Mean deviation (jitter) of observed round-trip times in milliseconds.
    pub fn jitter_ms(&self) -> u64 {
        self.jitter_ms
    }

    /// Loss estimate in basis points (timeouts / all attempts, 0..=10_000),
    /// or None when nothing has been attempted yet.
    pub fn loss_bp(&self) -> Option<u32> {
        let total = u128::from(self.acks) + u128::from(self.timeouts);
        if total == 0 {
            return None;
        }
        let bp = (u128::from(self.timeouts) * 10_000) / total;
        Some(u32::try_from(bp).unwrap_or(u32::MAX))
    }

    /// True when no sample has been recorded for more than STALE_TICKS ticks.
    pub fn is_stale(&self, tick: u64) -> bool {
        tick.saturating_sub(self.last_updated_tick) > STALE_TICKS
    }

    /// Read-only snapshot of the measured state.
    pub fn summary(&self, tick: u64) -> PeerLatencySummary {
        PeerLatencySummary {
            ewma_ms: self.ewma_ms,
            jitter_ms: self.jitter_ms,
            loss_bp: self.loss_bp(),
            acks: self.acks,
            timeouts: self.timeouts,
            last_seq: self.last_seq,
            samples: self.history.len(),
            stale: self.is_stale(tick),
        }
    }
}

/// Read-only measured state for one peer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLatencySummary {
    pub ewma_ms: Option<u64>,
    pub jitter_ms: u64,
    pub loss_bp: Option<u32>,
    pub acks: u64,
    pub timeouts: u64,
    pub last_seq: u64,
    pub samples: usize,
    pub stale: bool,
}

/// Bounded table of measured per-peer latency state, keyed by node id.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LatencyTable {
    peers: BTreeMap<String, PeerLatency>,
}

impl LatencyTable {
    /// Record a locally observed acknowledgement for peer.
    pub fn record_ack(&mut self, peer: &str, seq: u64, observed_ms: u64, tick: u64) {
        self.entry(peer).record_ack(seq, observed_ms, tick);
    }

    /// Record a locally observed timeout for peer.
    pub fn record_timeout(&mut self, peer: &str, seq: u64, tick: u64) {
        self.entry(peer).record_timeout(seq, tick);
    }

    /// Latency estimate suitable for routing::PeerRoute::latency_ms, saturated
    /// to u32::MAX. Returns None for unknown peers.
    pub fn route_latency_ms(&self, peer: &str) -> Option<u32> {
        let ewma = self.peers.get(peer)?.ewma_ms()?;
        Some(u32::try_from(ewma).unwrap_or(u32::MAX))
    }

    /// Loss estimate in basis points for peer, if anything was attempted.
    pub fn loss_bp(&self, peer: &str) -> Option<u32> {
        self.peers.get(peer)?.loss_bp()
    }

    /// Read-only measured state for peer, if it is tracked.
    pub fn summary(&self, peer: &str, tick: u64) -> Option<PeerLatencySummary> {
        self.peers.get(peer).map(|p| p.summary(tick))
    }

    /// Number of currently tracked peers.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Snapshot of the currently tracked peer ids.
    pub fn peer_ids(&self) -> Vec<String> {
        self.peers.keys().cloned().collect()
    }

    /// Remove every peer that has not been updated within STALE_TICKS; returns
    /// the number of removed peers.
    pub fn evict_stale(&mut self, tick: u64) -> usize {
        let victims: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| p.is_stale(tick))
            .map(|(k, _)| k.clone())
            .collect();
        let removed = victims.len();
        for key in victims {
            self.peers.remove(&key);
        }
        removed
    }

    fn entry(&mut self, peer: &str) -> &mut PeerLatency {
        if !self.peers.contains_key(peer) && self.peers.len() >= MAX_PEERS {
            self.evict_oldest();
        }
        self.peers.entry(peer.to_string()).or_default()
    }

    fn evict_oldest(&mut self) {
        let victim = self
            .peers
            .iter()
            .min_by(|a, b| {
                (a.1.last_updated_tick, a.0.as_str())
                    .cmp(&(b.1.last_updated_tick, b.0.as_str()))
            })
            .map(|(k, _)| k.clone());
        if let Some(key) = victim {
            self.peers.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_ack_sets_ewma_to_the_sample() {
        let mut t = LatencyTable::default();
        t.record_ack("peer-a", 1, 42, 0);
        assert_eq!(t.route_latency_ms("peer-a"), Some(42));
    }

    #[test]
    fn ewma_converges_toward_recent_samples() {
        let mut t = LatencyTable::default();
        for tick in 0..64u64 {
            t.record_ack("peer-a", tick, 200, tick);
        }
        let est = t.route_latency_ms("peer-a").unwrap();
        assert!(est > 150 && est <= 200, "expected near 200, got {est}");
    }

    #[test]
    fn jitter_is_zero_for_constant_latency() {
        let mut t = LatencyTable::default();
        for tick in 0..16u64 {
            t.record_ack("peer-a", tick, 50, tick);
        }
        assert_eq!(t.summary("peer-a", 0).unwrap().jitter_ms, 0);
    }

    #[test]
    fn timeouts_raise_the_loss_estimate() {
        let mut t = LatencyTable::default();
        t.record_ack("peer-a", 1, 30, 0);
        t.record_timeout("peer-a", 2, 1);
        t.record_timeout("peer-a", 3, 2);
        t.record_timeout("peer-a", 4, 3);
        assert_eq!(t.loss_bp("peer-a"), Some(7_500));
    }

    #[test]
    fn loss_is_none_without_any_attempt() {
        let t = LatencyTable::default();
        assert_eq!(t.loss_bp("peer-a"), None);
    }

    #[test]
    fn route_latency_saturates_u32() {
        let mut t = LatencyTable::default();
        t.record_ack("peer-a", 1, u64::MAX, 0);
        assert_eq!(t.route_latency_ms("peer-a"), Some(u32::MAX));
    }

    #[test]
    fn table_is_bounded() {
        let mut t = LatencyTable::default();
        for i in 0..(MAX_PEERS + 16) {
            t.record_ack(&format!("peer-{i}"), 1, 10, i as u64);
        }
        assert_eq!(t.peer_count(), MAX_PEERS);
        // The very first, least-recently-updated peer was evicted.
        assert!(!t.peer_ids().contains(&"peer-0".to_string()));
    }

    #[test]
    fn evict_stale_keeps_active_peers() {
        let mut t = LatencyTable::default();
        t.record_ack("old", 1, 10, 0);
        t.record_ack("new", 1, 10, 1_000);
        assert_eq!(t.evict_stale(1_000), 1);
        assert_eq!(t.peer_ids(), vec!["new".to_string()]);
    }

    #[test]
    fn unknown_peer_returns_none() {
        let t = LatencyTable::default();
        assert_eq!(t.route_latency_ms("nope"), None);
        assert!(t.summary("nope", 0).is_none());
    }

    #[test]
    fn stale_peers_are_flagged() {
        let mut t = LatencyTable::default();
        t.record_ack("peer-a", 1, 10, 0);
        assert!(t.summary("peer-a", STALE_TICKS + 1).unwrap().stale);
        assert!(!t.summary("peer-a", 1).unwrap().stale);
    }

    #[test]
    fn history_is_bounded_per_peer() {
        let mut t = LatencyTable::default();
        for seq in 0..100u64 {
            t.record_ack("peer-a", seq, 10 + seq, seq);
        }
        let s = t.summary("peer-a", 99).unwrap();
        assert_eq!(s.samples, MAX_HISTORY);
        assert_eq!(s.acks, 100);
    }

    #[test]
    fn serde_roundtrip_preserves_state() {
        let mut t = LatencyTable::default();
        t.record_ack("peer-a", 7, 33, 5);
        t.record_timeout("peer-a", 8, 6);
        let json = serde_json::to_string(&t).unwrap();
        let back: LatencyTable = serde_json::from_str(&json).unwrap();
        assert_eq!(t, back);
    }
}
