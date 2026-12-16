use crate::identity::{AweId, Identity};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerAnnouncement {
    pub node_id: String,
    pub addresses: Vec<String>,
    pub public_key: [u8; 32],
    pub expires_at_unix: u64,
    pub sequence: u64,
    pub signature: Vec<u8>,
}

impl PeerAnnouncement {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"AWE/DISCOVERY/v1");
        out.extend_from_slice(self.node_id.as_bytes());
        out.extend_from_slice(&[0]);
        for a in &self.addresses {
            out.extend_from_slice(a.as_bytes());
            out.extend_from_slice(&[0]);
        }
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out
    }

    pub fn verify_signature(&self) -> bool {
        let Ok(signature) = self.signature.as_slice().try_into() else {
            return false;
        };
        Identity::verify(&self.public_key, &self.signing_bytes(), &signature)
    }

    pub fn validate(&self, now_unix: u64, max_lifetime: u64) -> Result<(), String> {
        // The node ID must be the AWE-ID derived from the signing key.
        // Without this binding anyone could announce a victim's node_id
        // under their own key with a higher sequence and hijack the
        // victim's directory entry (the signature only proves the
        // announcer owns *some* key, not the claimed identity).
        if self.node_id != AweId::from_public_key(&self.public_key).to_hex() {
            return Err("node id does not match announcement public key".into());
        }
        if self.signature.len() != 64 {
            return Err("invalid peer announcement signature length".into());
        }
        if !self.verify_signature() {
            return Err("invalid peer announcement signature".into());
        }
        if self.addresses.len() > 16 {
            return Err("too many addresses".into());
        }
        if self.expires_at_unix <= now_unix
            || self.expires_at_unix.saturating_sub(now_unix) > max_lifetime
        {
            return Err("peer announcement expired or lifetime too long".into());
        }
        if self.addresses.iter().any(|a| a.len() > 256 || a.is_empty()) {
            return Err("invalid peer address".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct PeerDirectory {
    records: HashMap<String, PeerAnnouncement>,
    max_records: usize,
}

impl Default for PeerDirectory {
    fn default() -> Self {
        Self::with_capacity(1024)
    }
}

impl PeerDirectory {
    pub fn with_capacity(max_records: usize) -> Self {
        Self {
            records: HashMap::new(),
            max_records: max_records.max(1),
        }
    }

    pub fn upsert(
        &mut self,
        record: PeerAnnouncement,
        now_unix: u64,
        max_lifetime: u64,
    ) -> Result<bool, String> {
        record.validate(now_unix, max_lifetime)?;
        let accept = self
            .records
            .get(&record.node_id)
            .map(|old| record.sequence > old.sequence)
            .unwrap_or(true);

        if accept && !self.records.contains_key(&record.node_id) {
            if self.records.len() >= self.max_records {
                // Reclaim expired entries first. If the directory is still
                // full of live records, reject the newcomer fail-closed:
                // evicting a live entry (the old behaviour evicted the
                // lowest-sequence record) lets a flood of fresh identities
                // flush legitimate peers out of the directory.
                self.expire(now_unix);
                if self.records.len() >= self.max_records {
                    return Ok(false);
                }
            }
        }
        if accept {
            self.records.insert(record.node_id.clone(), record);
        }
        Ok(accept)
    }

    pub fn expire(&mut self, now_unix: u64) {
        self.records.retain(|_, r| r.expires_at_unix > now_unix);
    }

    pub fn get(&self, node_id: &str, now_unix: u64) -> Option<&PeerAnnouncement> {
        self.records
            .get(node_id)
            .filter(|r| r.expires_at_unix > now_unix)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_sequence_wins() {
        let mut d = PeerDirectory::with_capacity(8);
        let id = Identity::generate(crate::identity::Username::new("test").unwrap());
        let mut base = PeerAnnouncement {
            node_id: id.public.awe_id.to_hex(),
            addresses: vec!["127.0.0.1:1".into()],
            public_key: id.public.public_key,
            expires_at_unix: 100,
            sequence: 2,
            signature: vec![0; 64],
        };
        base.signature = id.sign(&base.signing_bytes()).to_vec();
        assert!(d.upsert(base.clone(), 10, 1000).unwrap());

        let mut old = base;
        old.sequence = 1;
        old.signature = id.sign(&old.signing_bytes()).to_vec();
        assert!(!d.upsert(old, 10, 1000).unwrap());
    }

    fn announcement(identity: &Identity, sequence: u64, expires_at_unix: u64) -> PeerAnnouncement {
        let mut record = PeerAnnouncement {
            node_id: identity.public.awe_id.to_hex(),
            addresses: vec!["127.0.0.1:1".into()],
            public_key: identity.public.public_key,
            expires_at_unix,
            sequence,
            signature: vec![0; 64],
        };
        record.signature = identity.sign(&record.signing_bytes()).to_vec();
        record
    }

    #[test]
    fn announcement_cannot_claim_another_nodes_id() {
        let victim = Identity::generate(crate::identity::Username::new("victim").unwrap());
        let attacker = Identity::generate(crate::identity::Username::new("attacker").unwrap());
        // Attacker signs correctly with their own key but claims the
        // victim's node_id at a much higher sequence.
        let mut forged = announcement(&attacker, 999, 1000);
        forged.node_id = victim.public.awe_id.to_hex();
        forged.signature = attacker.sign(&forged.signing_bytes()).to_vec();
        assert!(forged.validate(10, 1000).is_err());
        let mut d = PeerDirectory::with_capacity(8);
        assert!(d.upsert(announcement(&victim, 1, 1000), 10, 1000).unwrap());
        assert!(d.upsert(forged, 10, 1000).is_err());
        assert_eq!(
            d.get(&victim.public.awe_id.to_hex(), 10)
                .unwrap()
                .public_key,
            victim.public.public_key
        );
    }

    #[test]
    fn full_directory_rejects_newcomer_instead_of_evicting_live_peer() {
        let mut d = PeerDirectory::with_capacity(1);
        let first = Identity::generate(crate::identity::Username::new("first").unwrap());
        let second = Identity::generate(crate::identity::Username::new("second").unwrap());
        assert!(d.upsert(announcement(&first, 1, 1000), 10, 1000).unwrap());
        // Directory full of live records: newcomer is rejected, the live
        // entry survives (no flood-driven eviction).
        assert!(!d.upsert(announcement(&second, 1, 1000), 10, 1000).unwrap());
        assert!(d.get(&first.public.awe_id.to_hex(), 10).is_some());
        assert_eq!(d.len(), 1);
        // Once the stored record expires, its slot is reclaimable.
        assert!(d
            .upsert(announcement(&second, 1, 2000), 1001, 1000)
            .unwrap());
        assert!(d.get(&second.public.awe_id.to_hex(), 1001).is_some());
    }
}
