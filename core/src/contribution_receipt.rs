//! Verifier-signed settlement receipts for measured contribution
//! accrual (see [`crate::contribution_accounting`]).
//!
//! A receipt turns one accrued period into a portable, Ed25519-signed
//! statement binding the node identity, the measured quantities, the
//! rates and the accrued testnet atoms, so the accrual can be checked
//! by anyone holding the verifier's public key — without trusting a
//! screenshot of a dashboard.
//!
//! Honesty contract:
//! - A receipt is *accounting evidence only*. It carries the same
//!   labels as the accrual ledger (`network: "testnet"`,
//!   `payout_status: "accrued_testnet_only_not_paid"`,
//!   `is_spendable_balance: false`) inside the signed bytes, so the
//!   labels cannot be stripped or upgraded after signing. Issuing a
//!   receipt mints nothing and pays nothing.
//! - Who signed matters and is signed too. Until a remote verifier
//!   actually attests a period, the local node may only sign as
//!   [`VerifierKind::SelfLocalUnapproved`]: self-signed, explicitly
//!   *not* network-verified and not approved by anyone. A receipt
//!   claiming [`VerifierKind::NetworkEnrolled`] must be signed by a
//!   key other than the contributing node's, and
//!   [`ContributionReceipt::verify`] still requires the caller to pin
//!   the exact trusted verifier key — a self-consistent signature by
//!   an unknown key proves nothing.
//! - `network_verified` has exactly one meaning:
//!   [`ContributionReceipt::verify_network`] succeeds — the receipt
//!   is `network_enrolled`, its signer holds an *active,
//!   founder-signed* certificate in the checker's
//!   [`crate::verifier_net::VerifierRegistry`] (enrolled through the
//!   approval contract in [`crate::verifier_enrollment`], not
//!   retired), and the signature verifies pinned to that certified
//!   key. Self-signed, pending, rejected, retired and unknown
//!   verifiers all fail closed. Even then the receipt stays testnet,
//!   not paid and not spendable, and "network" means "approved in a
//!   registry whose founder key the checker trusts" — distributing
//!   one canonical founder roster is not done yet.
//! - Verification fails closed: tampered fields, a forged or
//!   wrong-key signature, inconsistent labels, a breakdown that does
//!   not re-derive from the signed measurements and rates, a
//!   not-yet-valid or expired receipt are all rejected.

use crate::contribution_accounting::{
    compute_accrual, AccrualBreakdown, AccrualEntry, AccrualRates, ContributionMeasurement,
    NETWORK_LABEL, PAYOUT_STATUS,
};
use crate::identity::{AweId, Identity};
use crate::verifier_net::{CertificateStatus, VerifierRegistry};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard bound on persisted receipts; a full store refuses new
/// receipts instead of silently dropping signed history.
pub const MAX_RECEIPTS: usize = 10_000;
/// Receipts expire this long after issuance (90 days). An expired
/// receipt is stale evidence and verification rejects it; the
/// underlying accrual entry is unaffected.
pub const RECEIPT_TTL_SECS: u64 = 90 * 24 * 60 * 60;
pub const RECEIPT_VERSION: u16 = 1;
const SIGNING_DOMAIN: &[u8] = b"AWENET-CONTRIBUTION-RECEIPT/v1\0";

/// Who signed a receipt. Serialized into the signed bytes, so the
/// kind cannot be relabeled after the fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierKind {
    /// The contributing node signed its own accrual. Local evidence
    /// only: not network-verified, not approved, not settlement.
    SelfLocalUnapproved,
    /// A distinct verifier identity signed. Only meaningful when the
    /// verifier key is pinned by the checker (and, in the network
    /// path, enrolled via [`crate::verifier_net`]); this module
    /// enforces only that signer != contributor.
    NetworkEnrolled,
}

impl VerifierKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerifierKind::SelfLocalUnapproved => "self_local_unapproved",
            VerifierKind::NetworkEnrolled => "network_enrolled",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ReceiptError {
    #[error("accrual entry labels are not testnet/not-paid; refusing to receipt it")]
    EntryNotTestnet,
    #[error("node public key does not derive the accrual entry's node id")]
    NodeKeyMismatch,
    #[error("self-verifier receipt must be signed by the contributing node itself")]
    SelfVerifierMismatch,
    #[error("network verifier must be a different identity than the contributor")]
    NetworkVerifierIsContributor,
    #[error("this accrual entry already has a receipt")]
    AlreadyReceipted,
    #[error("receipt store is full (max {MAX_RECEIPTS} receipts)")]
    StoreFull,
    #[error("accrual entry does not re-derive from its measurements")]
    EntryInconsistent,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ReceiptVerifyError {
    #[error("unsupported receipt version")]
    UnsupportedVersion,
    #[error("receipt labels are not testnet/not-paid/not-spendable")]
    LabelMismatch,
    #[error("receipt is not yet valid")]
    NotYetValid,
    #[error("receipt has expired")]
    Expired,
    #[error("verifier id does not derive from the verifier public key")]
    VerifierIdMismatch,
    #[error("node id does not derive from the node public key")]
    NodeIdMismatch,
    #[error("verifier kind is inconsistent with signer/contributor identity")]
    VerifierKindMismatch,
    #[error("signer is not the pinned trusted verifier key")]
    UntrustedVerifierKey,
    #[error("accrued atoms do not re-derive from the signed measurements and rates")]
    BreakdownMismatch,
    #[error("signature is malformed or does not verify")]
    BadSignature,
}

/// Why a receipt is *not* network-verified. Every variant is a
/// fail-closed refusal; there is no partial credit.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum NetworkVerifyError {
    #[error("receipt is self-signed locally (self_local_unapproved), not network-verified")]
    SelfSigned,
    #[error("verifier is not an approved (enrolled) verifier in this registry")]
    VerifierNotApproved,
    #[error("verifier was approved but has been retired")]
    VerifierRetired,
    #[error("verifier certificate has expired (or predates certificate expiry); founder renewal required")]
    VerifierCertificateExpired,
    #[error("verifier certificate is not yet valid")]
    VerifierCertificateNotYetValid,
    #[error("receipt does not verify: {0}")]
    Receipt(#[from] ReceiptVerifyError),
    #[error("this accrual entry already has a network-verified receipt")]
    AlreadyNetworkReceipted,
    #[error("receipt store is full (max {MAX_RECEIPTS} receipts)")]
    StoreFull,
}

/// One signed settlement receipt for one accrual entry. All hex
/// fields are lowercase hex; `signature` is Ed25519 over
/// [`ContributionReceipt::signing_bytes`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContributionReceipt {
    pub version: u16,
    /// blake3 of the canonical unsigned bytes, hex. Content address:
    /// any field change changes the id.
    pub receipt_id: String,
    /// The accrual ledger entry this receipt settles.
    pub entry_id: String,
    /// Contributing node AWE id, hex.
    pub node: String,
    pub node_public_key: String,
    pub period_start_unix: u64,
    pub period_end_unix: u64,
    pub stored_bytes_confirmed: u64,
    pub bytes_served: u64,
    pub uptime_seconds: u64,
    pub breakdown: AccrualBreakdown,
    pub rates: AccrualRates,
    /// Always [`NETWORK_LABEL`], inside the signed bytes.
    pub network: String,
    /// Always [`PAYOUT_STATUS`], inside the signed bytes.
    pub payout_status: String,
    /// Always `false`, inside the signed bytes.
    pub is_spendable_balance: bool,
    pub verifier_kind: VerifierKind,
    /// Signing verifier AWE id, hex.
    pub verifier: String,
    pub verifier_public_key: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl ContributionReceipt {
    /// Canonical bytes that are signed: domain-separated, fixed-width
    /// big-endian integers, length-prefixed strings. Deterministic
    /// across implementations; every field except `receipt_id` and
    /// `signature` is bound (the id is the hash of these bytes).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(SIGNING_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.entry_id,
            &self.node,
            &self.node_public_key,
            &self.network,
            &self.payout_status,
            &self.verifier,
            &self.verifier_public_key,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        push_len_prefixed(&mut out, self.verifier_kind.as_str().as_bytes());
        for value in [
            self.period_start_unix,
            self.period_end_unix,
            self.stored_bytes_confirmed,
            self.bytes_served,
            self.uptime_seconds,
            self.issued_at_unix,
            self.expires_at_unix,
        ] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        for value in [
            self.breakdown.storage_atoms,
            self.breakdown.bandwidth_atoms,
            self.breakdown.uptime_atoms,
            self.breakdown.total_atoms,
            self.rates.atoms_per_storage_gib_hour,
            self.rates.atoms_per_bandwidth_gib,
            self.rates.atoms_per_uptime_hour,
        ] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    fn compute_receipt_id(&self) -> String {
        hex::encode(blake3::hash(&self.signing_bytes()).as_bytes())
    }

    /// Issue a receipt for one accrual entry. Refuses entries whose
    /// labels are not the honest testnet ones, a node key that does
    /// not derive the entry's node id, and verifier-kind/identity
    /// combinations that would misrepresent who signed.
    pub fn issue(
        entry: &AccrualEntry,
        node_public_key: &[u8; 32],
        verifier: &Identity,
        verifier_kind: VerifierKind,
        issued_at_unix: u64,
    ) -> Result<Self, ReceiptError> {
        if entry.network != NETWORK_LABEL || entry.payout_status != PAYOUT_STATUS {
            return Err(ReceiptError::EntryNotTestnet);
        }
        if AweId::from_public_key(node_public_key).to_hex() != entry.node {
            return Err(ReceiptError::NodeKeyMismatch);
        }
        let verifier_id = verifier.public.awe_id.to_hex();
        match verifier_kind {
            VerifierKind::SelfLocalUnapproved if verifier_id != entry.node => {
                return Err(ReceiptError::SelfVerifierMismatch)
            }
            VerifierKind::NetworkEnrolled if verifier_id == entry.node => {
                return Err(ReceiptError::NetworkVerifierIsContributor)
            }
            _ => {}
        }
        // The entry must re-derive from its own measurements/rates;
        // never sign atoms the measurements do not justify.
        let measurement = ContributionMeasurement {
            period_start_unix: entry.period_start_unix,
            period_end_unix: entry.period_end_unix,
            stored_bytes_confirmed: Some(entry.stored_bytes_confirmed),
            bytes_served: Some(entry.bytes_served),
            uptime_seconds: Some(entry.uptime_seconds),
        };
        if compute_accrual(&measurement, &entry.rates) != Ok(entry.breakdown) {
            return Err(ReceiptError::EntryInconsistent);
        }
        let mut receipt = Self {
            version: RECEIPT_VERSION,
            receipt_id: String::new(),
            entry_id: entry.entry_id.clone(),
            node: entry.node.clone(),
            node_public_key: hex::encode(node_public_key),
            period_start_unix: entry.period_start_unix,
            period_end_unix: entry.period_end_unix,
            stored_bytes_confirmed: entry.stored_bytes_confirmed,
            bytes_served: entry.bytes_served,
            uptime_seconds: entry.uptime_seconds,
            breakdown: entry.breakdown,
            rates: entry.rates,
            network: NETWORK_LABEL.to_string(),
            payout_status: PAYOUT_STATUS.to_string(),
            is_spendable_balance: false,
            verifier_kind,
            verifier: verifier_id,
            verifier_public_key: hex::encode(verifier.public.public_key),
            issued_at_unix,
            expires_at_unix: issued_at_unix.saturating_add(RECEIPT_TTL_SECS),
            signature: String::new(),
        };
        receipt.receipt_id = receipt.compute_receipt_id();
        receipt.signature = hex::encode(verifier.sign(&receipt.signing_bytes()));
        Ok(receipt)
    }

    /// Verify against a *pinned* trusted verifier key at time `now`.
    /// Fail-closed on every inconsistency; see module docs. Passing
    /// the receipt's own embedded key as `trusted` only proves
    /// self-consistency, never trust — callers must pin a key they
    /// obtained independently.
    pub fn verify(
        &self,
        trusted_verifier_public_key: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), ReceiptVerifyError> {
        if self.version != RECEIPT_VERSION {
            return Err(ReceiptVerifyError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != PAYOUT_STATUS
            || self.is_spendable_balance
        {
            return Err(ReceiptVerifyError::LabelMismatch);
        }
        if self.issued_at_unix > now_unix {
            return Err(ReceiptVerifyError::NotYetValid);
        }
        if now_unix > self.expires_at_unix || self.expires_at_unix <= self.issued_at_unix {
            return Err(ReceiptVerifyError::Expired);
        }
        let verifier_key =
            decode_key(&self.verifier_public_key).ok_or(ReceiptVerifyError::BadSignature)?;
        if AweId::from_public_key(&verifier_key).to_hex() != self.verifier {
            return Err(ReceiptVerifyError::VerifierIdMismatch);
        }
        let node_key = decode_key(&self.node_public_key).ok_or(ReceiptVerifyError::BadSignature)?;
        if AweId::from_public_key(&node_key).to_hex() != self.node {
            return Err(ReceiptVerifyError::NodeIdMismatch);
        }
        match self.verifier_kind {
            VerifierKind::SelfLocalUnapproved if self.verifier != self.node => {
                return Err(ReceiptVerifyError::VerifierKindMismatch)
            }
            VerifierKind::NetworkEnrolled if self.verifier == self.node => {
                return Err(ReceiptVerifyError::VerifierKindMismatch)
            }
            _ => {}
        }
        if &verifier_key != trusted_verifier_public_key {
            return Err(ReceiptVerifyError::UntrustedVerifierKey);
        }
        let measurement = ContributionMeasurement {
            period_start_unix: self.period_start_unix,
            period_end_unix: self.period_end_unix,
            stored_bytes_confirmed: Some(self.stored_bytes_confirmed),
            bytes_served: Some(self.bytes_served),
            uptime_seconds: Some(self.uptime_seconds),
        };
        if compute_accrual(&measurement, &self.rates) != Ok(self.breakdown) {
            return Err(ReceiptVerifyError::BreakdownMismatch);
        }
        if self.receipt_id != self.compute_receipt_id() {
            return Err(ReceiptVerifyError::BadSignature);
        }
        let signature = hex::decode(&self.signature)
            .ok()
            .and_then(|bytes| <[u8; 64]>::try_from(bytes.as_slice()).ok())
            .ok_or(ReceiptVerifyError::BadSignature)?;
        if !Identity::verify_strict(&verifier_key, &self.signing_bytes(), &signature) {
            return Err(ReceiptVerifyError::BadSignature);
        }
        Ok(())
    }
}

impl ContributionReceipt {
    /// The one and only `network_verified` check. Succeeds only when
    /// the receipt claims [`VerifierKind::NetworkEnrolled`], the
    /// signing key holds an active founder-signed certificate in
    /// `registry` (approved via
    /// [`crate::verifier_enrollment`], not retired), and the receipt
    /// verifies pinned to exactly that certified key at `now`.
    /// Self-signed receipts, pending/rejected/unknown verifiers,
    /// retired verifiers, forgeries and expired receipts all fail
    /// closed. Success still means testnet accounting evidence only:
    /// not paid, not spendable.
    pub fn verify_network(
        &self,
        registry: &VerifierRegistry,
        now_unix: u64,
    ) -> Result<(), NetworkVerifyError> {
        if self.verifier_kind != VerifierKind::NetworkEnrolled {
            return Err(NetworkVerifyError::SelfSigned);
        }
        let verifier_key =
            decode_key(&self.verifier_public_key).ok_or(ReceiptVerifyError::BadSignature)?;
        match registry.certificate(&verifier_key) {
            None => return Err(NetworkVerifyError::VerifierNotApproved),
            Some(certificate) => match certificate.status_at(now_unix) {
                CertificateStatus::Active => {}
                CertificateStatus::Retired => return Err(NetworkVerifyError::VerifierRetired),
                CertificateStatus::Expired | CertificateStatus::LegacyNoExpiry => {
                    return Err(NetworkVerifyError::VerifierCertificateExpired)
                }
                CertificateStatus::NotYetValid => {
                    return Err(NetworkVerifyError::VerifierCertificateNotYetValid)
                }
            },
        }
        // is_active_at re-validates the whole registry and the
        // founder signature on the certificate (expiry is inside
        // the signed payload), so a tampered registry, forged
        // certificate or extended expiry fails closed here.
        if !registry.is_active_at(&verifier_key, now_unix) {
            return Err(NetworkVerifyError::VerifierNotApproved);
        }
        self.verify(&verifier_key, now_unix)?;
        Ok(())
    }

    pub fn is_network_verified(&self, registry: &VerifierRegistry, now_unix: u64) -> bool {
        self.verify_network(registry, now_unix).is_ok()
    }
}

fn decode_key(text: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(text).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Bounded, persistent (serde) receipt store: one receipt per
/// accrual entry, never silently dropping signed history.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptStore {
    receipts: Vec<ContributionReceipt>,
}

impl ReceiptStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn receipts(&self) -> &[ContributionReceipt] {
        &self.receipts
    }

    pub fn for_entry(&self, entry_id: &str) -> Option<&ContributionReceipt> {
        self.receipts.iter().find(|r| r.entry_id == entry_id)
    }

    /// Issue and store a receipt; a second receipt for the same entry
    /// is refused so one period cannot be settled twice.
    pub fn issue(
        &mut self,
        entry: &AccrualEntry,
        node_public_key: &[u8; 32],
        verifier: &Identity,
        verifier_kind: VerifierKind,
        issued_at_unix: u64,
    ) -> Result<ContributionReceipt, ReceiptError> {
        if self.for_entry(&entry.entry_id).is_some() {
            return Err(ReceiptError::AlreadyReceipted);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(ReceiptError::StoreFull);
        }
        let receipt = ContributionReceipt::issue(
            entry,
            node_public_key,
            verifier,
            verifier_kind,
            issued_at_unix,
        )?;
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    /// Import a receipt signed by an approved network verifier (the
    /// verifier attested out-of-band; transport of the signed receipt
    /// itself is the caller's concern). The receipt is stored only
    /// if [`ContributionReceipt::verify_network`] succeeds against
    /// `registry` — unapproved, forged or expired receipts change
    /// nothing. A network-verified receipt *upgrades* a self-signed
    /// receipt for the same entry (returns `true` for "replaced");
    /// it never replaces another network receipt, so one period
    /// still settles exactly once at the highest trust level.
    pub fn import_network_verified(
        &mut self,
        receipt: ContributionReceipt,
        registry: &VerifierRegistry,
        now_unix: u64,
    ) -> Result<bool, NetworkVerifyError> {
        receipt.verify_network(registry, now_unix)?;
        if let Some(existing) = self
            .receipts
            .iter_mut()
            .find(|stored| stored.entry_id == receipt.entry_id)
        {
            if existing.verifier_kind == VerifierKind::NetworkEnrolled {
                return Err(NetworkVerifyError::AlreadyNetworkReceipted);
            }
            *existing = receipt;
            return Ok(true);
        }
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(NetworkVerifyError::StoreFull);
        }
        self.receipts.push(receipt);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contribution_accounting::{AccrualRates, ContributionLedger, GIB};
    use crate::identity::Username;

    fn identity(name: &str) -> Identity {
        Identity::generate(Username::new(name).unwrap())
    }

    fn entry(node: &Identity) -> AccrualEntry {
        let mut ledger = ContributionLedger::new();
        ledger
            .accrue(
                &node.public.awe_id,
                &ContributionMeasurement {
                    period_start_unix: 1_000,
                    period_end_unix: 1_000 + 3600,
                    stored_bytes_confirmed: Some(GIB as u64),
                    bytes_served: Some(2 * GIB as u64),
                    uptime_seconds: Some(3600),
                },
                &AccrualRates::default(),
                5_000,
            )
            .unwrap()
    }

    fn self_receipt(node: &Identity) -> ContributionReceipt {
        ContributionReceipt::issue(
            &entry(node),
            &node.public.public_key,
            node,
            VerifierKind::SelfLocalUnapproved,
            6_000,
        )
        .unwrap()
    }

    #[test]
    fn self_receipt_is_honestly_labeled_and_verifies() {
        let node = identity("contributor");
        let receipt = self_receipt(&node);
        assert_eq!(receipt.network, "testnet");
        assert_eq!(receipt.payout_status, "accrued_testnet_only_not_paid");
        assert!(!receipt.is_spendable_balance);
        assert_eq!(receipt.verifier_kind, VerifierKind::SelfLocalUnapproved);
        assert_eq!(receipt.verifier_kind.as_str(), "self_local_unapproved");
        assert_eq!(receipt.breakdown.total_atoms, 11_100);
        assert_eq!(receipt.expires_at_unix, 6_000 + RECEIPT_TTL_SECS);
        assert_eq!(receipt.verify(&node.public.public_key, 6_000), Ok(()));
        // Serde round-trip (the persisted form) still verifies.
        let restored: ContributionReceipt =
            serde_json::from_slice(&serde_json::to_vec(&receipt).unwrap()).unwrap();
        assert_eq!(restored, receipt);
        assert_eq!(restored.verify(&node.public.public_key, 6_001), Ok(()));
    }

    #[test]
    fn tampered_fields_are_rejected() {
        let node = identity("contributor");
        let key = node.public.public_key;
        for tamper in [
            |r: &mut ContributionReceipt| r.breakdown.total_atoms += 1,
            |r: &mut ContributionReceipt| r.bytes_served += 1,
            |r: &mut ContributionReceipt| r.period_end_unix += 3600,
            |r: &mut ContributionReceipt| r.network = "mainnet".to_string(),
            |r: &mut ContributionReceipt| r.payout_status = "paid".to_string(),
            |r: &mut ContributionReceipt| r.is_spendable_balance = true,
            |r: &mut ContributionReceipt| {
                r.verifier_kind = VerifierKind::NetworkEnrolled;
            },
            |r: &mut ContributionReceipt| r.expires_at_unix += RECEIPT_TTL_SECS,
            |r: &mut ContributionReceipt| r.receipt_id = "00".repeat(32),
        ] {
            let mut receipt = self_receipt(&node);
            tamper(&mut receipt);
            assert!(
                receipt.verify(&key, 6_000).is_err(),
                "tampered receipt must not verify: {receipt:?}"
            );
        }
    }

    #[test]
    fn forged_signature_and_wrong_trusted_key_are_rejected() {
        let node = identity("contributor");
        let other = identity("attacker");
        let mut receipt = self_receipt(&node);
        // Attacker re-signs the same bytes with their own key.
        receipt.signature = hex::encode(other.sign(&receipt.signing_bytes()));
        assert_eq!(
            receipt.verify(&node.public.public_key, 6_000),
            Err(ReceiptVerifyError::BadSignature)
        );
        // Genuine receipt, but the checker pins a different key.
        let receipt = self_receipt(&node);
        assert_eq!(
            receipt.verify(&other.public.public_key, 6_000),
            Err(ReceiptVerifyError::UntrustedVerifierKey)
        );
        // Malformed signature encoding fails closed.
        let mut receipt = self_receipt(&node);
        receipt.signature = "zz".to_string();
        assert_eq!(
            receipt.verify(&node.public.public_key, 6_000),
            Err(ReceiptVerifyError::BadSignature)
        );
    }

    #[test]
    fn expired_and_not_yet_valid_receipts_are_rejected() {
        let node = identity("contributor");
        let receipt = self_receipt(&node);
        assert_eq!(
            receipt.verify(&node.public.public_key, 5_999),
            Err(ReceiptVerifyError::NotYetValid)
        );
        assert_eq!(
            receipt.verify(&node.public.public_key, receipt.expires_at_unix),
            Ok(())
        );
        assert_eq!(
            receipt.verify(&node.public.public_key, receipt.expires_at_unix + 1),
            Err(ReceiptVerifyError::Expired)
        );
    }

    #[test]
    fn verifier_kind_must_match_who_actually_signed() {
        let node = identity("contributor");
        let verifier = identity("verifier");
        let e = entry(&node);
        // Another identity cannot mint a "self" receipt for the node.
        assert_eq!(
            ContributionReceipt::issue(
                &e,
                &node.public.public_key,
                &verifier,
                VerifierKind::SelfLocalUnapproved,
                6_000,
            ),
            Err(ReceiptError::SelfVerifierMismatch)
        );
        // The node cannot dress its own signature up as network.
        assert_eq!(
            ContributionReceipt::issue(
                &e,
                &node.public.public_key,
                &node,
                VerifierKind::NetworkEnrolled,
                6_000,
            ),
            Err(ReceiptError::NetworkVerifierIsContributor)
        );
        // A distinct verifier can sign, and verification pins its key.
        let receipt = ContributionReceipt::issue(
            &e,
            &node.public.public_key,
            &verifier,
            VerifierKind::NetworkEnrolled,
            6_000,
        )
        .unwrap();
        assert_eq!(receipt.verify(&verifier.public.public_key, 6_000), Ok(()));
        assert_eq!(
            receipt.verify(&node.public.public_key, 6_000),
            Err(ReceiptVerifyError::UntrustedVerifierKey)
        );
    }

    #[test]
    fn inconsistent_or_unlabeled_entries_are_never_signed() {
        let node = identity("contributor");
        let mut e = entry(&node);
        e.breakdown.total_atoms += 1;
        assert_eq!(
            ContributionReceipt::issue(
                &e,
                &node.public.public_key,
                &node,
                VerifierKind::SelfLocalUnapproved,
                6_000,
            ),
            Err(ReceiptError::EntryInconsistent)
        );
        let mut e = entry(&node);
        e.network = "mainnet".to_string();
        assert_eq!(
            ContributionReceipt::issue(
                &e,
                &node.public.public_key,
                &node,
                VerifierKind::SelfLocalUnapproved,
                6_000,
            ),
            Err(ReceiptError::EntryNotTestnet)
        );
        let other = identity("other-node");
        assert_eq!(
            ContributionReceipt::issue(
                &entry(&node),
                &other.public.public_key,
                &node,
                VerifierKind::SelfLocalUnapproved,
                6_000,
            ),
            Err(ReceiptError::NodeKeyMismatch)
        );
    }

    #[test]
    fn store_issues_once_per_entry_and_persists() {
        let node = identity("contributor");
        let e = entry(&node);
        let mut store = ReceiptStore::new();
        let receipt = store
            .issue(
                &e,
                &node.public.public_key,
                &node,
                VerifierKind::SelfLocalUnapproved,
                6_000,
            )
            .unwrap();
        assert_eq!(store.for_entry(&e.entry_id), Some(&receipt));
        assert_eq!(
            store.issue(
                &e,
                &node.public.public_key,
                &node,
                VerifierKind::SelfLocalUnapproved,
                6_100,
            ),
            Err(ReceiptError::AlreadyReceipted)
        );
        let restored: ReceiptStore =
            serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
        assert_eq!(restored, store);
    }

    fn network_receipt(node: &Identity, verifier: &Identity) -> ContributionReceipt {
        ContributionReceipt::issue(
            &entry(node),
            &node.public.public_key,
            verifier,
            VerifierKind::NetworkEnrolled,
            6_000,
        )
        .unwrap()
    }

    #[test]
    fn only_approved_verifier_receipts_are_network_verified() {
        use crate::verifier_enrollment::{EnrollmentBook, EnrollmentRequest};
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let mut registry = VerifierRegistry::install(&founder, 0);
        let receipt = network_receipt(&node, &verifier);
        // Unapproved (unknown to the registry): not network-verified,
        // even though the signature is perfectly self-consistent.
        assert_eq!(
            receipt.verify_network(&registry, 6_000),
            Err(NetworkVerifyError::VerifierNotApproved)
        );
        assert!(!receipt.is_network_verified(&registry, 6_000));
        // Pending enrollment confers nothing either.
        let mut book = EnrollmentBook::new();
        let request = EnrollmentRequest::create(&verifier, 5_000);
        let request_id = request.request_id.clone();
        book.submit(request, Some(&registry), 5_000).unwrap();
        assert_eq!(
            receipt.verify_network(&registry, 6_000),
            Err(NetworkVerifyError::VerifierNotApproved)
        );
        // Founder approval is what flips it — still testnet/not paid.
        book.approve(&request_id, &founder, &mut registry, 5_500)
            .unwrap();
        assert_eq!(receipt.verify_network(&registry, 6_000), Ok(()));
        assert!(receipt.is_network_verified(&registry, 6_000));
        assert_eq!(receipt.network, "testnet");
        assert_eq!(receipt.payout_status, "accrued_testnet_only_not_paid");
        assert!(!receipt.is_spendable_balance);
        // Retirement revokes network verification for new checks.
        registry
            .retire(&founder, &verifier.public.public_key, 6_500)
            .unwrap();
        assert_eq!(
            receipt.verify_network(&registry, 6_600),
            Err(NetworkVerifyError::VerifierRetired)
        );
    }

    #[test]
    fn self_forged_and_expired_receipts_never_network_verify() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let attacker = identity("attacker");
        let mut registry = VerifierRegistry::install(&founder, 0);
        registry.enroll(&founder, &verifier, 100).unwrap();
        // Self-signed stays self-signed even if the node itself is an
        // approved verifier for others.
        registry.enroll(&founder, &node, 200).unwrap();
        assert_eq!(
            self_receipt(&node).verify_network(&registry, 6_000),
            Err(NetworkVerifyError::SelfSigned)
        );
        // Forged signature by an attacker claiming the approved key.
        let mut forged = network_receipt(&node, &verifier);
        forged.signature = hex::encode(attacker.sign(&forged.signing_bytes()));
        assert_eq!(
            forged.verify_network(&registry, 6_000),
            Err(NetworkVerifyError::Receipt(
                ReceiptVerifyError::BadSignature
            ))
        );
        // Tampered atoms break verification even from an approved key.
        let mut tampered = network_receipt(&node, &verifier);
        tampered.breakdown.total_atoms += 1;
        assert!(tampered.verify_network(&registry, 6_000).is_err());
        // Expired approved receipt is stale evidence, rejected.
        // (The verifier certificate, issued at 100 with the same
        // 90-day lifetime, has also expired by then and is reported
        // first; after founder renewal the receipt expiry itself is
        // what rejects.)
        let receipt = network_receipt(&node, &verifier);
        assert_eq!(
            receipt.verify_network(&registry, receipt.expires_at_unix + 1),
            Err(NetworkVerifyError::VerifierCertificateExpired)
        );
        registry
            .renew(
                &founder,
                &verifier.public.public_key,
                receipt.expires_at_unix,
            )
            .unwrap();
        assert_eq!(
            receipt.verify_network(&registry, receipt.expires_at_unix + 1),
            Err(NetworkVerifyError::Receipt(ReceiptVerifyError::Expired))
        );
        // A different founder's registry does not approve this verifier.
        let other_registry = VerifierRegistry::install(&attacker, 0);
        assert_eq!(
            receipt.verify_network(&other_registry, 6_000),
            Err(NetworkVerifyError::VerifierNotApproved)
        );
    }

    #[test]
    fn import_upgrades_self_receipt_once_and_refuses_unapproved() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let mut registry = VerifierRegistry::install(&founder, 0);
        let e = entry(&node);
        let mut store = ReceiptStore::new();
        store
            .issue(
                &e,
                &node.public.public_key,
                &node,
                VerifierKind::SelfLocalUnapproved,
                6_000,
            )
            .unwrap();
        // Unapproved verifier receipt imports nothing.
        assert_eq!(
            store.import_network_verified(network_receipt(&node, &verifier), &registry, 6_100),
            Err(NetworkVerifyError::VerifierNotApproved)
        );
        assert_eq!(
            store.for_entry(&e.entry_id).unwrap().verifier_kind,
            VerifierKind::SelfLocalUnapproved
        );
        // After approval the import upgrades the self receipt.
        registry.enroll(&founder, &verifier, 100).unwrap();
        assert_eq!(
            store.import_network_verified(network_receipt(&node, &verifier), &registry, 6_100),
            Ok(true)
        );
        let stored = store.for_entry(&e.entry_id).unwrap();
        assert_eq!(stored.verifier_kind, VerifierKind::NetworkEnrolled);
        assert!(stored.is_network_verified(&registry, 6_100));
        // A second network receipt for the same entry is refused:
        // one period settles once at the highest trust level.
        assert_eq!(
            store.import_network_verified(network_receipt(&node, &verifier), &registry, 6_200),
            Err(NetworkVerifyError::AlreadyNetworkReceipted)
        );
        assert_eq!(store.receipts().len(), 1);
    }
}
