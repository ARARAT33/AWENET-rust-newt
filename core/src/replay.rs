use std::collections::BTreeMap;

/// Maximum number of peer replay states kept in memory.
/// This prevents attacker-controlled peer IDs from growing memory without bound.
pub const MAX_PEERS: usize = 65_536;

/// Sliding replay window. Packets may arrive out of order inside the window,
/// while duplicates and packets that fall too far behind are rejected.
pub const REPLAY_WINDOW: u8 = 64;

#[derive(Debug, Clone, Copy, Default)]
struct ReplayState {
    highest: u64,
    bitmap: u64,
}

/// Bounded replay protection keyed by authenticated peer identifier.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    states: BTreeMap<[u8; 32], ReplayState>,
}

impl ReplayGuard {
    /// Accept `sequence` for `peer` unless it is a duplicate/too old.
    ///
    /// When the table is full, a *new* peer is refused (`false`) rather than
    /// evicting an existing peer's state: eviction would forget that peer's
    /// highest sequence and let its already-seen packets replay as fresh.
    /// Tracked peers are unaffected, so an identity flood cannot reset
    /// replay protection for anyone already tracked; it can only deny
    /// admission to further new peers (fail closed).
    pub fn accept(&mut self, peer: [u8; 32], sequence: u64) -> bool {
        if let Some(state) = self.states.get_mut(&peer) {
            if sequence > state.highest {
                let shift = sequence - state.highest;
                state.bitmap = if shift >= REPLAY_WINDOW as u64 {
                    1
                } else {
                    (state.bitmap << shift) | 1
                };
                state.highest = sequence;
                return true;
            }
            let delta = state.highest - sequence;
            if delta >= REPLAY_WINDOW as u64 {
                return false;
            }
            let bit = 1u64 << delta;
            if state.bitmap & bit != 0 {
                return false;
            }
            state.bitmap |= bit;
            return true;
        }

        if self.states.len() >= MAX_PEERS {
            return false;
        }
        self.states.insert(
            peer,
            ReplayState {
                highest: sequence,
                bitmap: 1,
            },
        );
        true
    }

    pub fn tracked_peers(&self) -> usize {
        self.states.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_reordering_inside_window_and_rejects_duplicates() {
        let mut guard = ReplayGuard::default();
        let peer = [7u8; 32];

        assert!(guard.accept(peer, 10));
        assert!(guard.accept(peer, 8));
        assert!(guard.accept(peer, 9));
        assert!(!guard.accept(peer, 8));
        assert!(!guard.accept(peer, 10));
    }

    #[test]
    fn rejects_packets_outside_window() {
        let mut guard = ReplayGuard::default();
        let peer = [8u8; 32];

        assert!(guard.accept(peer, 100));
        assert!(!guard.accept(peer, 100 - REPLAY_WINDOW as u64));
    }

    #[test]
    fn identity_flood_cannot_evict_tracked_peer_replay_state() {
        let mut guard = ReplayGuard::default();
        let victim = [1u8; 32];
        assert!(guard.accept(victim, 10));
        // Fill the table, then keep flooding fresh identities: every new
        // peer past capacity is refused and the victim's state survives,
        // so replaying the victim's seen sequence still fails.
        for i in 0..(MAX_PEERS as u64 + 128) {
            let mut peer = [0u8; 32];
            peer[..8].copy_from_slice(&(i + 2).to_be_bytes());
            let accepted = guard.accept(peer, 1);
            assert_eq!(
                accepted,
                guard.tracked_peers() <= MAX_PEERS && i < MAX_PEERS as u64 - 1
            );
        }
        assert_eq!(guard.tracked_peers(), MAX_PEERS);
        assert!(!guard.accept(victim, 10), "replay after flood must fail");
        assert!(guard.accept(victim, 11), "tracked peer still progresses");
        assert!(!guard.accept([9u8; 32], 1), "new peer refused when full");
    }
}
