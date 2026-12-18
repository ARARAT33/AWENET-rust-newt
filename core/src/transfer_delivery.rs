//! Network delivery of testnet coin transfer receipts and
//! verifier-checked sender honesty.
//!
//! Until now a [`TransferReceipt`] reached the recipient by manual
//! copy/paste and import verified only the *sender's* signature —
//! not that the sender ever accrued the atoms. This module adds
//! both missing network paths over the authenticated peer
//! transport ([`TRANSFER_DELIVERY_STREAM`]):
//!
//! - **Delivery**: the sender node sends the signed receipt (plus a
//!   verifier attestation when it holds one) straight to the
//!   recipient peer; the recipient validates and credits
//!   automatically — exactly the checks manual import runs — and
//!   answers with a signed [`TransferDeliveryAck`] stating whether
//!   it credited, had already imported, or refused, and whether
//!   the transfer is network-verified *by its own registry check*.
//! - **Sender-honesty attestation**: the sender asks a remote
//!   enrolled verifier to check that its transfer is covered by
//!   *network-verified accrual evidence* (co-signed or
//!   network-enrolled contribution receipts naming the sender).
//!   The verifier re-verifies every evidence item against its own
//!   registry, sums the verified accrual, and attests only when
//!   that sum covers this transfer *plus every transfer it has
//!   previously attested for the same sender* (its per-sender
//!   attested total is persistent, so the same accrual cannot be
//!   attested twice through one verifier). The signed
//!   [`TransferAttestation`] carries the exact basis numbers.
//!
//! Honesty contract:
//! - Testnet labels (`network: "testnet"`,
//!   `payout_status: "testnet_transfer_only_not_paid"`,
//!   `is_spendable_balance: false`) are inside the signed bytes of
//!   the attestation request, the attestation, the rejection and
//!   the delivery ack. Delivery and attestation mint nothing, pay
//!   nothing, and create no spendable balance.
//! - `network_verified` for a transfer has exactly one meaning:
//!   [`TransferAttestation::verify_network`] succeeds against a
//!   [`VerifierRegistry`] whose founder key the checker trusts —
//!   the attester is a distinct identity from the sender, holds an
//!   active founder-signed certificate in *that* registry, and the
//!   attestation signature and basis arithmetic verify. A transfer
//!   without such an attestation is labeled
//!   `unverified_sender_signature_only`, never upgraded because a
//!   signature merely exists.
//! - Fail-closed everywhere: forged or tampered requests,
//!   receipts or evidence, a transport sender that is not the
//!   named sender/requester, self-attestation, expired requests,
//!   a verifier that is pending / rejected / retired / unknown /
//!   holding an invalid certificate, replayed requests, a second
//!   attestation for the same transfer, missing evidence, and
//!   verified accrual that does not cover the cumulative attested
//!   sends are all refused with a signed reason.
//! - Stated limits: attestation counts only network-verified
//!   *accrual* evidence. A balance funded by received transfers
//!   (whose own senders may be unverified) cannot be attested on
//!   that basis and stays unverified. One verifier's attested
//!   total does not bind other verifiers or unattested sends, so
//!   attestation is evidence about this transfer, not consensus
//!   and not a guarantee against double-spending elsewhere.

use crate::coin_transfer::{TransferReceipt, TRANSFER_STATUS};
use crate::contribution_accounting::NETWORK_LABEL;
use crate::contribution_receipt::ContributionReceipt;
use crate::identity::{AweId, Identity};
use crate::receipt_cosign::CoSignedReceipt;
use crate::verifier_enrollment::{EnrollmentBook, EnrollmentStatus};
use crate::verifier_net::{CertificateStatus, VerifierCertificate, VerifierRegistry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Stream 209 on the authenticated node transport: storage 200,
/// ONECOIN transfers 201, verifier reports 202, marketplace 203,
/// network-control sync 204, user-registry sync 205, peer-identity
/// gossip 206, receipt co-signing 207, ONECOIN consensus 208,
/// testnet coin transfer delivery/attestation here. Stream 201
/// stays the legacy ONECOIN ledger transaction stream; the
/// contribution-coin transfer receipt is a different instrument and
/// gets its own stream so the two can never be confused.
pub const TRANSFER_DELIVERY_STREAM: u32 = 209;
pub const TRANSFER_NET_VERSION: u16 = 1;
/// An attestation request is a live ask to a remote node, not a
/// bearer instrument. Ten minutes bounds replay memory.
pub const ATTEST_REQUEST_TTL_SECS: u64 = 600;
/// Tolerated clock skew for a request/ack timestamped slightly ahead.
pub const TRANSFER_NET_CLOCK_SKEW_SECS: u64 = 300;
/// Hard bound on transport messages, matching the node policy size.
pub const MAX_TRANSFER_NET_MESSAGE_BYTES: usize = 64 * 1024;
/// Most accrual-evidence items one attestation request may carry.
pub const MAX_ACCRUAL_EVIDENCE: usize = 32;
/// Bounds on verifier-side replay/attestation memory and on stored
/// attestations; full state refuses new work instead of silently
/// forgetting replay or cumulative-honesty history.
pub const MAX_ATTEST_TRACKED: usize = 4_096;
pub const MAX_ATTESTATIONS: usize = 10_000;

const REQUEST_DOMAIN: &[u8] = b"AWENET-TRANSFER-ATTEST-REQUEST/v1\0";
const ATTESTATION_DOMAIN: &[u8] = b"AWENET-TRANSFER-ATTESTATION/v1\0";
const REJECTION_DOMAIN: &[u8] = b"AWENET-TRANSFER-ATTEST-REJECTION/v1\0";
const ACK_DOMAIN: &[u8] = b"AWENET-TRANSFER-DELIVERY-ACK/v1\0";

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn decode_key(text: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(text).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

fn decode_signature(text: &str) -> Option<[u8; 64]> {
    let bytes = hex::decode(text).ok()?;
    <[u8; 64]>::try_from(bytes.as_slice()).ok()
}

/// Ids bound into a signed rejection/ack are always 64-char hex:
/// honest ids pass through, anything else is hashed so a hostile
/// message cannot bloat or smuggle content into a signature.
fn sanitize_id(text: &str) -> String {
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        text.to_ascii_lowercase()
    } else {
        hex::encode(blake3::hash(text.as_bytes()).as_bytes())
    }
}

/// One piece of network-verified accrual evidence: a contribution
/// receipt whose accrual a verifier already attested, either by
/// remote co-signing or by signing it as network-enrolled.
/// Self-signed receipts are not evidence and have no variant here.
// Externally tagged on purpose: serde_json's internally-tagged
// content buffer cannot carry the u128 atom amounts inside.
// Keep the public receipt values inline: the externally-tagged Serde wire
// shape is already bounded by the transfer codec, and boxing would change
// the Rust API while adding heap churn to every evidence record.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccrualEvidence {
    CoSigned(CoSignedReceipt),
    NetworkEnrolled(ContributionReceipt),
}

impl AccrualEvidence {
    pub fn entry_id(&self) -> &str {
        match self {
            AccrualEvidence::CoSigned(cosigned) => &cosigned.receipt.entry_id,
            AccrualEvidence::NetworkEnrolled(receipt) => &receipt.entry_id,
        }
    }

    /// Contributing node the evidence names, hex AWE id.
    pub fn node(&self) -> &str {
        match self {
            AccrualEvidence::CoSigned(cosigned) => &cosigned.receipt.node,
            AccrualEvidence::NetworkEnrolled(receipt) => &receipt.node,
        }
    }

    pub fn total_atoms(&self) -> u128 {
        match self {
            AccrualEvidence::CoSigned(cosigned) => cosigned.receipt.breakdown.total_atoms,
            AccrualEvidence::NetworkEnrolled(receipt) => receipt.breakdown.total_atoms,
        }
    }

    /// The full network check for this evidence against the
    /// checker's registry: co-signer / enrolled verifier approved
    /// and active there, signatures and amounts re-derived. A
    /// self-signed receipt presented as network-enrolled fails.
    pub fn verify_network(&self, registry: &VerifierRegistry, now_unix: u64) -> Result<(), String> {
        match self {
            AccrualEvidence::CoSigned(cosigned) => cosigned
                .verify_network(registry, now_unix)
                .map_err(|error| error.to_string()),
            AccrualEvidence::NetworkEnrolled(receipt) => receipt
                .verify_network(registry, now_unix)
                .map_err(|error| error.to_string()),
        }
    }

    fn bind_into(&self, out: &mut Vec<u8>) {
        match self {
            AccrualEvidence::CoSigned(cosigned) => {
                push_len_prefixed(out, b"co_signed");
                push_len_prefixed(out, cosigned.cosign_id.as_bytes());
                push_len_prefixed(out, &cosigned.signing_bytes());
                push_len_prefixed(out, cosigned.signature.as_bytes());
            }
            AccrualEvidence::NetworkEnrolled(receipt) => {
                push_len_prefixed(out, b"network_enrolled");
                push_len_prefixed(out, receipt.receipt_id.as_bytes());
                push_len_prefixed(out, &receipt.signing_bytes());
                push_len_prefixed(out, receipt.signature.as_bytes());
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AttestRequestError {
    #[error("attestation request version is unsupported")]
    UnsupportedVersion,
    #[error("attestation request labels are not testnet/not-paid/not-spendable")]
    LabelMismatch,
    #[error("attestation request is not yet valid")]
    NotYetValid,
    #[error("attestation request has expired")]
    RequestExpired,
    #[error("requester id does not derive from the requester public key")]
    RequesterIdMismatch,
    #[error("target verifier id does not derive from the target public key")]
    TargetIdMismatch,
    #[error("requester is not the sender named in the transfer receipt")]
    RequesterNotSender,
    #[error("transfer receipt does not verify: {0}")]
    ReceiptInvalid(String),
    #[error("a node cannot attest its own transfer")]
    SelfAttestation,
    #[error("attestation request id does not match its signed contents")]
    RequestIdMismatch,
    #[error("attestation request signature is malformed or does not verify")]
    BadSignature,
    #[error("attestation request nonce is malformed")]
    BadNonce,
    #[error("attestation request carries too much accrual evidence")]
    TooMuchEvidence,
    #[error("accrual evidence names a different node than the sender")]
    EvidenceNodeMismatch,
    #[error("accrual evidence repeats an accrual entry")]
    EvidenceDuplicateEntry,
}

/// The sender's signed ask for a remote verifier to check sender
/// honesty for one transfer. Bound to one target verifier, one
/// nonce and a ten-minute window; the transfer receipt and the
/// accrual evidence travel inside so the verifier re-derives
/// everything itself.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferAttestRequest {
    pub version: u16,
    /// blake3 of the canonical unsigned bytes, hex.
    pub request_id: String,
    /// 16 random bytes, hex; makes each ask unique for replay checks.
    pub nonce: String,
    pub receipt: TransferReceipt,
    pub evidence: Vec<AccrualEvidence>,
    /// Requesting sender AWE id, hex; equals `receipt.from_wallet`.
    pub requester: String,
    pub requester_public_key: String,
    /// The one verifier this ask is addressed to, hex AWE id + key.
    pub target_verifier: String,
    pub target_verifier_public_key: String,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub requested_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: String,
}

impl TransferAttestRequest {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(REQUEST_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.nonce,
            &self.receipt.transfer_id,
            &self.requester,
            &self.requester_public_key,
            &self.target_verifier,
            &self.target_verifier_public_key,
            &self.network,
            &self.payout_status,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        // The full receipt and every evidence item are bound, not
        // just ids, so nothing can be swapped under a valid request.
        push_len_prefixed(&mut out, &self.receipt.signing_bytes());
        push_len_prefixed(&mut out, self.receipt.signature.as_bytes());
        out.extend_from_slice(&(self.evidence.len() as u64).to_be_bytes());
        for evidence in &self.evidence {
            evidence.bind_into(&mut out);
        }
        out.extend_from_slice(&self.requested_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    fn compute_request_id(&self) -> String {
        hex::encode(blake3::hash(&self.signing_bytes()).as_bytes())
    }

    /// Build and sign a request. Refuses a receipt this node did
    /// not issue, an invalid receipt, evidence naming another
    /// node, duplicate evidence entries, and self-targeting.
    /// Empty evidence is allowed to be *asked* (the verifier
    /// refuses it with a signed reason) so the refusal is
    /// auditable rather than a local guess.
    pub fn create(
        sender: &Identity,
        receipt: TransferReceipt,
        evidence: Vec<AccrualEvidence>,
        target_verifier_public_key: &[u8; 32],
        nonce: &[u8; 16],
        now_unix: u64,
    ) -> Result<Self, AttestRequestError> {
        if receipt.from_wallet != sender.public.awe_id.to_hex()
            || receipt.from_public_key != hex::encode(sender.public.public_key)
        {
            return Err(AttestRequestError::RequesterNotSender);
        }
        if *target_verifier_public_key == sender.public.public_key {
            return Err(AttestRequestError::SelfAttestation);
        }
        receipt
            .verify(now_unix)
            .map_err(|error| AttestRequestError::ReceiptInvalid(error.to_string()))?;
        if evidence.len() > MAX_ACCRUAL_EVIDENCE {
            return Err(AttestRequestError::TooMuchEvidence);
        }
        let mut seen_entries = std::collections::BTreeSet::new();
        for item in &evidence {
            if item.node() != receipt.from_wallet {
                return Err(AttestRequestError::EvidenceNodeMismatch);
            }
            if !seen_entries.insert(item.entry_id().to_string()) {
                return Err(AttestRequestError::EvidenceDuplicateEntry);
            }
        }
        let mut request = Self {
            version: TRANSFER_NET_VERSION,
            request_id: String::new(),
            nonce: hex::encode(nonce),
            receipt,
            evidence,
            requester: sender.public.awe_id.to_hex(),
            requester_public_key: hex::encode(sender.public.public_key),
            target_verifier: AweId::from_public_key(target_verifier_public_key).to_hex(),
            target_verifier_public_key: hex::encode(target_verifier_public_key),
            network: NETWORK_LABEL.to_string(),
            payout_status: TRANSFER_STATUS.to_string(),
            is_spendable_balance: false,
            requested_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ATTEST_REQUEST_TTL_SECS),
            signature: String::new(),
        };
        request.request_id = request.compute_request_id();
        request.signature = hex::encode(sender.sign(&request.signing_bytes()));
        Ok(request)
    }

    /// Fail-closed validation at time `now`: labels, window, id
    /// derivation, requester/sender binding, the embedded receipt
    /// re-verified, evidence bounds/node/duplicates, the content
    /// id, and the requester signature. Evidence *network*
    /// verification needs a registry and happens in the service.
    pub fn verify(&self, now_unix: u64) -> Result<(), AttestRequestError> {
        if self.version != TRANSFER_NET_VERSION {
            return Err(AttestRequestError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != TRANSFER_STATUS
            || self.is_spendable_balance
        {
            return Err(AttestRequestError::LabelMismatch);
        }
        if self.requested_at_unix > now_unix.saturating_add(TRANSFER_NET_CLOCK_SKEW_SECS) {
            return Err(AttestRequestError::NotYetValid);
        }
        if now_unix > self.expires_at_unix || self.expires_at_unix <= self.requested_at_unix {
            return Err(AttestRequestError::RequestExpired);
        }
        if hex::decode(&self.nonce).map(|bytes| bytes.len()) != Ok(16) {
            return Err(AttestRequestError::BadNonce);
        }
        let requester_key =
            decode_key(&self.requester_public_key).ok_or(AttestRequestError::BadSignature)?;
        if AweId::from_public_key(&requester_key).to_hex() != self.requester {
            return Err(AttestRequestError::RequesterIdMismatch);
        }
        let target_key =
            decode_key(&self.target_verifier_public_key).ok_or(AttestRequestError::BadSignature)?;
        if AweId::from_public_key(&target_key).to_hex() != self.target_verifier {
            return Err(AttestRequestError::TargetIdMismatch);
        }
        if self.target_verifier == self.requester {
            return Err(AttestRequestError::SelfAttestation);
        }
        if self.requester != self.receipt.from_wallet
            || self.requester_public_key != self.receipt.from_public_key
        {
            return Err(AttestRequestError::RequesterNotSender);
        }
        self.receipt
            .verify(now_unix)
            .map_err(|error| AttestRequestError::ReceiptInvalid(error.to_string()))?;
        if self.evidence.len() > MAX_ACCRUAL_EVIDENCE {
            return Err(AttestRequestError::TooMuchEvidence);
        }
        let mut seen_entries = std::collections::BTreeSet::new();
        for item in &self.evidence {
            if item.node() != self.requester {
                return Err(AttestRequestError::EvidenceNodeMismatch);
            }
            if !seen_entries.insert(item.entry_id().to_string()) {
                return Err(AttestRequestError::EvidenceDuplicateEntry);
            }
        }
        if self.request_id != self.compute_request_id() {
            return Err(AttestRequestError::RequestIdMismatch);
        }
        let signature =
            decode_signature(&self.signature).ok_or(AttestRequestError::BadSignature)?;
        if !Identity::verify_strict(&requester_key, &self.signing_bytes(), &signature) {
            return Err(AttestRequestError::BadSignature);
        }
        Ok(())
    }
}

/// Why a transfer attestation is *not* network-verified. Every
/// variant is a fail-closed refusal; there is no partial credit.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AttestationVerifyError {
    #[error("transfer attestation version is unsupported")]
    UnsupportedVersion,
    #[error("transfer attestation labels are not testnet/not-paid/not-spendable")]
    LabelMismatch,
    #[error("transfer attestation is not yet valid")]
    NotYetValid,
    #[error("transfer attestation has expired")]
    Expired,
    #[error("attester id does not derive from the attester public key")]
    AttesterIdMismatch,
    #[error("attester is the sender; self-attestation is not network verification")]
    SelfAttestation,
    #[error("embedded transfer receipt does not verify: {0}")]
    ReceiptInvalid(String),
    #[error("attested amount or basis arithmetic does not match the receipt")]
    BasisMismatch,
    #[error("embedded certificate does not name the attester or is not active")]
    CertificateMismatch,
    #[error("embedded certificate is not founder-signed by the registry founder or the attester")]
    CertificateForged,
    #[error("attester is not an approved (enrolled) verifier in this registry")]
    AttesterNotApproved,
    #[error("attester was approved but has been retired")]
    AttesterRetired,
    #[error("attester certificate has expired (or predates certificate expiry); founder renewal required")]
    AttesterCertificateExpired,
    #[error("attester certificate is not yet valid")]
    AttesterCertificateNotYetValid,
    #[error("attestation id does not match its signed contents")]
    AttestationIdMismatch,
    #[error("attestation signature is malformed or does not verify")]
    BadSignature,
    #[error("this transfer already has a stored attestation")]
    AlreadyAttested,
    #[error("attestation store is full (max {MAX_ATTESTATIONS})")]
    StoreFull,
}

/// A verifier's signed sender-honesty attestation for one transfer
/// receipt, with the exact basis it checked: the network-verified
/// accrual total from the presented evidence, what it had already
/// attested for this sender, this transfer's amount, and the
/// remaining verified headroom. The receipt travels inside,
/// untouched.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferAttestation {
    pub version: u16,
    /// blake3 of the canonical unsigned bytes, hex.
    pub attestation_id: String,
    pub request_id: String,
    pub receipt: TransferReceipt,
    /// Attesting verifier AWE id, hex; never the sender.
    pub verifier: String,
    pub verifier_public_key: String,
    /// The verifier's enrollment certificate as presented by the
    /// verifier node. Evidence, not authority — see module docs.
    pub certificate: VerifierCertificate,
    /// Sum of the network-verified accrual evidence presented.
    pub verified_accrual_testnet_atoms: u128,
    /// Total this verifier had already attested for this sender
    /// before this transfer.
    pub previously_attested_sent_testnet_atoms: u128,
    /// This transfer's amount; equals `receipt.amount_testnet_atoms`.
    pub attested_amount_testnet_atoms: u128,
    /// verified_accrual - previously_attested - attested_amount.
    pub remaining_verified_testnet_atoms: u128,
    /// Accrual entry ids of the evidence that was checked.
    pub evidence_entry_ids: Vec<String>,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub attested_at_unix: u64,
    /// Never later than the receipt's own expiry.
    pub expires_at_unix: u64,
    pub signature: String,
}

impl TransferAttestation {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(ATTESTATION_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.request_id,
            &self.receipt.transfer_id,
            &self.receipt.from_wallet,
            &self.receipt.to_wallet,
            &self.verifier,
            &self.verifier_public_key,
            &self.network,
            &self.payout_status,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        push_len_prefixed(&mut out, &self.receipt.signing_bytes());
        push_len_prefixed(&mut out, self.receipt.signature.as_bytes());
        // The presented certificate is bound field-by-field so it
        // cannot be swapped for a different enrollment after signing.
        push_len_prefixed(&mut out, self.certificate.verifier.to_hex().as_bytes());
        out.extend_from_slice(&self.certificate.public_key);
        out.extend_from_slice(&self.certificate.enrolled_at_unix.to_be_bytes());
        out.extend_from_slice(
            &self
                .certificate
                .retired_at_unix
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.certificate.sequence.to_be_bytes());
        out.extend_from_slice(&self.certificate.issued_at_unix.to_be_bytes());
        out.extend_from_slice(
            &self
                .certificate
                .expires_at_unix
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.certificate.founder_signature);
        out.extend_from_slice(&self.verified_accrual_testnet_atoms.to_be_bytes());
        out.extend_from_slice(&self.previously_attested_sent_testnet_atoms.to_be_bytes());
        out.extend_from_slice(&self.attested_amount_testnet_atoms.to_be_bytes());
        out.extend_from_slice(&self.remaining_verified_testnet_atoms.to_be_bytes());
        out.extend_from_slice(&(self.evidence_entry_ids.len() as u64).to_be_bytes());
        for entry_id in &self.evidence_entry_ids {
            push_len_prefixed(&mut out, entry_id.as_bytes());
        }
        out.extend_from_slice(&self.attested_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    fn compute_attestation_id(&self) -> String {
        hex::encode(blake3::hash(&self.signing_bytes()).as_bytes())
    }

    /// Structural verification without a trust anchor: labels,
    /// window, distinct attester, the embedded receipt
    /// re-verified, basis arithmetic, certificate naming the
    /// attester and active at attestation time, content id, and
    /// the attestation signature pinned to the embedded verifier
    /// key. Passing this alone is *not* network verification —
    /// use [`Self::verify_network`].
    pub fn verify_attestation(&self, now_unix: u64) -> Result<(), AttestationVerifyError> {
        if self.version != TRANSFER_NET_VERSION {
            return Err(AttestationVerifyError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != TRANSFER_STATUS
            || self.is_spendable_balance
        {
            return Err(AttestationVerifyError::LabelMismatch);
        }
        if self.attested_at_unix > now_unix.saturating_add(TRANSFER_NET_CLOCK_SKEW_SECS) {
            return Err(AttestationVerifyError::NotYetValid);
        }
        if now_unix > self.expires_at_unix
            || self.expires_at_unix <= self.attested_at_unix
            || self.expires_at_unix > self.receipt.expires_at_unix
        {
            return Err(AttestationVerifyError::Expired);
        }
        let verifier_key =
            decode_key(&self.verifier_public_key).ok_or(AttestationVerifyError::BadSignature)?;
        if AweId::from_public_key(&verifier_key).to_hex() != self.verifier {
            return Err(AttestationVerifyError::AttesterIdMismatch);
        }
        if self.verifier == self.receipt.from_wallet {
            return Err(AttestationVerifyError::SelfAttestation);
        }
        self.receipt
            .verify(now_unix)
            .map_err(|error| AttestationVerifyError::ReceiptInvalid(error.to_string()))?;
        if self.attested_amount_testnet_atoms != self.receipt.amount_testnet_atoms
            || self.evidence_entry_ids.is_empty()
            || self.evidence_entry_ids.len() > MAX_ACCRUAL_EVIDENCE
            || self
                .previously_attested_sent_testnet_atoms
                .checked_add(self.attested_amount_testnet_atoms)
                .and_then(|sum| sum.checked_add(self.remaining_verified_testnet_atoms))
                != Some(self.verified_accrual_testnet_atoms)
        {
            return Err(AttestationVerifyError::BasisMismatch);
        }
        if self.certificate.public_key != verifier_key
            || self.certificate.verifier.to_hex() != self.verifier
            || !self.certificate.is_active_at(self.attested_at_unix)
            || self.certificate.enrolled_at_unix > self.attested_at_unix
        {
            return Err(AttestationVerifyError::CertificateMismatch);
        }
        if self.attestation_id != self.compute_attestation_id() {
            return Err(AttestationVerifyError::AttestationIdMismatch);
        }
        let signature =
            decode_signature(&self.signature).ok_or(AttestationVerifyError::BadSignature)?;
        if !Identity::verify_strict(&verifier_key, &self.signing_bytes(), &signature) {
            return Err(AttestationVerifyError::BadSignature);
        }
        Ok(())
    }

    /// The one and only `network_verified` check for a transfer:
    /// structural verification, the presented certificate
    /// founder-signed by the registry founder or by the attester
    /// itself (per-node-founder deployment; a third-party
    /// signature is forged), and — the actual authority — the
    /// attester holding an active founder-signed certificate in
    /// `registry`. Pending, rejected, retired, unknown and forged
    /// attesters all fail closed. Success is still testnet
    /// accounting evidence only: not paid, not spendable.
    pub fn verify_network(
        &self,
        registry: &VerifierRegistry,
        now_unix: u64,
    ) -> Result<(), AttestationVerifyError> {
        self.verify_attestation(now_unix)?;
        let verifier_key =
            decode_key(&self.verifier_public_key).ok_or(AttestationVerifyError::BadSignature)?;
        if !self.certificate.is_valid(registry.founder_public_key())
            && !self.certificate.is_valid(&verifier_key)
        {
            return Err(AttestationVerifyError::CertificateForged);
        }
        match registry.certificate(&verifier_key) {
            None => return Err(AttestationVerifyError::AttesterNotApproved),
            Some(certificate) => match certificate.status_at(now_unix) {
                CertificateStatus::Active => {}
                CertificateStatus::Retired => return Err(AttestationVerifyError::AttesterRetired),
                CertificateStatus::Expired | CertificateStatus::LegacyNoExpiry => {
                    return Err(AttestationVerifyError::AttesterCertificateExpired)
                }
                CertificateStatus::NotYetValid => {
                    return Err(AttestationVerifyError::AttesterCertificateNotYetValid)
                }
            },
        }
        if !registry.is_active_at(&verifier_key, now_unix) {
            return Err(AttestationVerifyError::AttesterNotApproved);
        }
        Ok(())
    }

    pub fn is_network_verified(&self, registry: &VerifierRegistry, now_unix: u64) -> bool {
        self.verify_network(registry, now_unix).is_ok()
    }
}

/// Machine-readable refusal reason, signed into every rejection so
/// the sender can distinguish replay from insufficient verified
/// accrual without trusting unsigned transport errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestRejectReason {
    RequestInvalid,
    RequestExpired,
    ReceiptInvalid,
    RequesterMismatch,
    WrongTargetVerifier,
    SelfAttestationForbidden,
    VerifierPending,
    VerifierRejected,
    VerifierNotApproved,
    VerifierRetired,
    VerifierCertificateExpired,
    VerifierCertificateInvalid,
    ReplayedRequest,
    AlreadyAttested,
    NoVerifiedAccrualEvidence,
    EvidenceInvalid,
    InsufficientVerifiedAccrual,
    ServiceFull,
}

impl AttestRejectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            AttestRejectReason::RequestInvalid => "request_invalid",
            AttestRejectReason::RequestExpired => "request_expired",
            AttestRejectReason::ReceiptInvalid => "receipt_invalid",
            AttestRejectReason::RequesterMismatch => "requester_mismatch",
            AttestRejectReason::WrongTargetVerifier => "wrong_target_verifier",
            AttestRejectReason::SelfAttestationForbidden => "self_attestation_forbidden",
            AttestRejectReason::VerifierPending => "verifier_pending",
            AttestRejectReason::VerifierRejected => "verifier_rejected",
            AttestRejectReason::VerifierNotApproved => "verifier_not_approved",
            AttestRejectReason::VerifierRetired => "verifier_retired",
            AttestRejectReason::VerifierCertificateExpired => "verifier_certificate_expired",
            AttestRejectReason::VerifierCertificateInvalid => "verifier_certificate_invalid",
            AttestRejectReason::ReplayedRequest => "replayed_request",
            AttestRejectReason::AlreadyAttested => "already_attested",
            AttestRejectReason::NoVerifiedAccrualEvidence => "no_verified_accrual_evidence",
            AttestRejectReason::EvidenceInvalid => "evidence_invalid",
            AttestRejectReason::InsufficientVerifiedAccrual => "insufficient_verified_accrual",
            AttestRejectReason::ServiceFull => "service_full",
        }
    }
}

/// A verifier's signed refusal to attest. The sender can verify
/// *who* refused and *why* instead of trusting an unsigned error.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferAttestRejection {
    pub version: u16,
    pub request_id: String,
    pub transfer_id: String,
    pub verifier: String,
    pub verifier_public_key: String,
    pub reason_code: AttestRejectReason,
    pub reason: String,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub rejected_at_unix: u64,
    pub signature: String,
}

impl TransferAttestRejection {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(384);
        out.extend_from_slice(REJECTION_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.request_id,
            &self.transfer_id,
            &self.verifier,
            &self.verifier_public_key,
            self.reason_code.as_str(),
            &self.reason,
            &self.network,
            &self.payout_status,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        out.extend_from_slice(&self.rejected_at_unix.to_be_bytes());
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    fn create(
        verifier: &Identity,
        request: &TransferAttestRequest,
        reason_code: AttestRejectReason,
        reason: String,
        now_unix: u64,
    ) -> Self {
        let mut rejection = Self {
            version: TRANSFER_NET_VERSION,
            request_id: sanitize_id(&request.request_id),
            transfer_id: sanitize_id(&request.receipt.transfer_id),
            verifier: verifier.public.awe_id.to_hex(),
            verifier_public_key: hex::encode(verifier.public.public_key),
            reason_code,
            reason: reason.chars().take(280).collect(),
            network: NETWORK_LABEL.to_string(),
            payout_status: TRANSFER_STATUS.to_string(),
            is_spendable_balance: false,
            rejected_at_unix: now_unix,
            signature: String::new(),
        };
        rejection.signature = hex::encode(verifier.sign(&rejection.signing_bytes()));
        rejection
    }

    /// Verify pinned to the verifier key the sender addressed. A
    /// rejection signed by anyone else proves nothing.
    pub fn verify(
        &self,
        trusted_verifier_public_key: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), AttestationVerifyError> {
        if self.version != TRANSFER_NET_VERSION {
            return Err(AttestationVerifyError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != TRANSFER_STATUS
            || self.is_spendable_balance
        {
            return Err(AttestationVerifyError::LabelMismatch);
        }
        if self.rejected_at_unix > now_unix.saturating_add(TRANSFER_NET_CLOCK_SKEW_SECS) {
            return Err(AttestationVerifyError::NotYetValid);
        }
        let verifier_key =
            decode_key(&self.verifier_public_key).ok_or(AttestationVerifyError::BadSignature)?;
        if AweId::from_public_key(&verifier_key).to_hex() != self.verifier {
            return Err(AttestationVerifyError::AttesterIdMismatch);
        }
        if &verifier_key != trusted_verifier_public_key {
            return Err(AttestationVerifyError::BadSignature);
        }
        let signature =
            decode_signature(&self.signature).ok_or(AttestationVerifyError::BadSignature)?;
        if !Identity::verify_strict(&verifier_key, &self.signing_bytes(), &signature) {
            return Err(AttestationVerifyError::BadSignature);
        }
        Ok(())
    }
}

/// What the verifier side answers: an attestation, or a signed
/// refusal. There is no silent drop for a well-formed ask.
// Preserve the public externally-tagged outcome API; the transfer codec
// bounds serialized frames, so boxing would add an allocation per outcome.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferAttestOutcome {
    Attested(TransferAttestation),
    Rejected(TransferAttestRejection),
}

impl TransferAttestOutcome {
    pub fn is_attested(&self) -> bool {
        matches!(self, TransferAttestOutcome::Attested { .. })
    }
}

/// One transfer receipt delivered sender -> recipient over the
/// peer transport, with the sender's stored attestation when it
/// holds one. The receipt is sender-signed; the node additionally
/// requires the authenticated transport sender to be the named
/// sender, so a relayed or spoofed delivery credits nothing.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferDelivery {
    pub version: u16,
    pub receipt: TransferReceipt,
    pub attestation: Option<TransferAttestation>,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub delivered_at_unix: u64,
}

impl TransferDelivery {
    pub fn new(
        receipt: TransferReceipt,
        attestation: Option<TransferAttestation>,
        now_unix: u64,
    ) -> Self {
        Self {
            version: TRANSFER_NET_VERSION,
            receipt,
            attestation,
            network: NETWORK_LABEL.to_string(),
            payout_status: TRANSFER_STATUS.to_string(),
            is_spendable_balance: false,
            delivered_at_unix: now_unix,
        }
    }

    /// Envelope labels/version only; the receipt and attestation
    /// carry their own full verification.
    pub fn verify_envelope(&self) -> Result<(), String> {
        if self.version != TRANSFER_NET_VERSION {
            return Err("transfer delivery version is unsupported".to_string());
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != TRANSFER_STATUS
            || self.is_spendable_balance
        {
            return Err(
                "transfer delivery labels are not testnet/not-paid/not-spendable".to_string(),
            );
        }
        Ok(())
    }
}

/// What the recipient did with a delivered receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryAckStatus {
    Credited,
    AlreadyImported,
    Rejected,
}

impl DeliveryAckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeliveryAckStatus::Credited => "credited",
            DeliveryAckStatus::AlreadyImported => "already_imported",
            DeliveryAckStatus::Rejected => "rejected",
        }
    }
}

/// The recipient's signed answer to a delivery: credited, already
/// imported (replay credits nothing twice), or refused with a
/// reason code — plus the recipient's own honest trust verdict
/// (`network_verified` only when its registry check passed).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferDeliveryAck {
    pub version: u16,
    pub transfer_id: String,
    /// Recipient wallet AWE id, hex; the ack signer.
    pub recipient: String,
    pub recipient_public_key: String,
    pub status: DeliveryAckStatus,
    /// Machine-readable detail, e.g. `credited`,
    /// `transfer_already_imported`, `sender_mismatch`.
    pub reason_code: String,
    /// `none`, `stored_network_verified`, `already_stored`,
    /// `rejected_not_network_verified`, `rejected_mismatched` or
    /// `store_unavailable`.
    pub attestation_status: String,
    pub trust_level: String,
    pub network_verified: bool,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub acked_at_unix: u64,
    pub signature: String,
}

impl TransferDeliveryAck {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        recipient: &Identity,
        transfer_id: &str,
        status: DeliveryAckStatus,
        reason_code: &str,
        attestation_status: &str,
        trust_level: &str,
        network_verified: bool,
        now_unix: u64,
    ) -> Self {
        let mut ack = Self {
            version: TRANSFER_NET_VERSION,
            transfer_id: sanitize_id(transfer_id),
            recipient: recipient.public.awe_id.to_hex(),
            recipient_public_key: hex::encode(recipient.public.public_key),
            status,
            reason_code: reason_code.chars().take(80).collect(),
            attestation_status: attestation_status.chars().take(80).collect(),
            trust_level: trust_level.chars().take(80).collect(),
            network_verified,
            network: NETWORK_LABEL.to_string(),
            payout_status: TRANSFER_STATUS.to_string(),
            is_spendable_balance: false,
            acked_at_unix: now_unix,
            signature: String::new(),
        };
        ack.signature = hex::encode(recipient.sign(&ack.signing_bytes()));
        ack
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(384);
        out.extend_from_slice(ACK_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.transfer_id,
            &self.recipient,
            &self.recipient_public_key,
            self.status.as_str(),
            &self.reason_code,
            &self.attestation_status,
            &self.trust_level,
            &self.network,
            &self.payout_status,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        out.push(u8::from(self.network_verified));
        out.extend_from_slice(&self.acked_at_unix.to_be_bytes());
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    /// Self-contained verification: labels, window, recipient id
    /// derivation from the embedded key, and the signature. The
    /// sender additionally requires `recipient` to be the wallet
    /// the receipt was addressed to.
    pub fn verify(&self, now_unix: u64) -> Result<(), AttestationVerifyError> {
        if self.version != TRANSFER_NET_VERSION {
            return Err(AttestationVerifyError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != TRANSFER_STATUS
            || self.is_spendable_balance
        {
            return Err(AttestationVerifyError::LabelMismatch);
        }
        if self.acked_at_unix > now_unix.saturating_add(TRANSFER_NET_CLOCK_SKEW_SECS) {
            return Err(AttestationVerifyError::NotYetValid);
        }
        let recipient_key =
            decode_key(&self.recipient_public_key).ok_or(AttestationVerifyError::BadSignature)?;
        if AweId::from_public_key(&recipient_key).to_hex() != self.recipient {
            return Err(AttestationVerifyError::AttesterIdMismatch);
        }
        let signature =
            decode_signature(&self.signature).ok_or(AttestationVerifyError::BadSignature)?;
        if !Identity::verify_strict(&recipient_key, &self.signing_bytes(), &signature) {
            return Err(AttestationVerifyError::BadSignature);
        }
        Ok(())
    }
}

/// One message on the transfer delivery/attestation stream.
// Preserve the public externally-tagged message API. The codec enforces
// a maximum frame size; boxing each variant would add heap allocations
// without changing the serialized contract.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferNetMessage {
    Deliver(TransferDelivery),
    DeliveryAck(TransferDeliveryAck),
    AttestRequest(TransferAttestRequest),
    AttestOutcome(TransferAttestOutcome),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TransferNetTransportError {
    #[error("the transfer network message exceeds the maximum size")]
    MessageTooLarge,
    #[error("transfer network message serialization failed: {0}")]
    Serialization(String),
    #[error("the transfer network message is malformed")]
    Malformed,
}

pub fn encode_transfer_net(
    message: &TransferNetMessage,
) -> Result<Vec<u8>, TransferNetTransportError> {
    let bytes = serde_json::to_vec(message)
        .map_err(|error| TransferNetTransportError::Serialization(error.to_string()))?;
    if bytes.len() > MAX_TRANSFER_NET_MESSAGE_BYTES {
        return Err(TransferNetTransportError::MessageTooLarge);
    }
    Ok(bytes)
}

pub fn decode_transfer_net(bytes: &[u8]) -> Result<TransferNetMessage, TransferNetTransportError> {
    if bytes.len() > MAX_TRANSFER_NET_MESSAGE_BYTES {
        return Err(TransferNetTransportError::MessageTooLarge);
    }
    serde_json::from_slice(bytes).map_err(|_| TransferNetTransportError::Malformed)
}

/// One transfer this verifier already attested.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct AttestedRecord {
    sender: String,
    amount_testnet_atoms: u128,
    attestation_id: String,
    expires_at_unix: u64,
}

/// Verifier-side attestation state: replay memory, the transfers
/// already attested, and the cumulative attested-sent total per
/// sender. Persistent (serde) so a restart does not reopen the
/// replay window or forget cumulative honesty; bounded and
/// fail-closed when full. Sender totals are never pruned — they
/// are the memory that stops the same accrual being attested
/// twice — so the bound is on distinct senders tracked.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferAttestService {
    /// request_id -> request expiry, for signature-valid requests.
    seen_requests: BTreeMap<String, u64>,
    /// transfer_id -> attested record.
    attested: BTreeMap<String, AttestedRecord>,
    /// sender wallet hex -> cumulative attested sent atoms.
    sender_totals: BTreeMap<String, u128>,
}

impl TransferAttestService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seen_requests(&self) -> usize {
        self.seen_requests.len()
    }

    pub fn attested_transfers(&self) -> usize {
        self.attested.len()
    }

    pub fn attested_total_for(&self, sender_wallet: &str) -> u128 {
        self.sender_totals.get(sender_wallet).copied().unwrap_or(0)
    }

    fn prune(&mut self, now_unix: u64) {
        self.seen_requests.retain(|_, expires| *expires >= now_unix);
        // Attested records may expire with their receipt: after
        // that the receipt itself no longer verifies, so the
        // transfer cannot be re-attested. Sender totals stay.
        self.attested
            .retain(|_, record| record.expires_at_unix >= now_unix);
    }

    /// Handle one remote attestation request as `verifier`.
    ///
    /// `registry` is this node's verifier registry (its founder
    /// key is the local trust anchor both for the verifier's own
    /// enrollment and for the accrual evidence);
    /// `enrollment_book`, when available, distinguishes a pending
    /// or rejected local enrollment from an unknown one.
    /// `authenticated_sender` is the transport-authenticated
    /// sender AWE id (hex) when the request arrived over the peer
    /// transport; it must equal the requester. Pass `None` only
    /// for the local HTTP twin.
    pub fn handle(
        &mut self,
        request: &TransferAttestRequest,
        verifier: &Identity,
        registry: &VerifierRegistry,
        enrollment_book: Option<&EnrollmentBook>,
        authenticated_sender: Option<&str>,
        now_unix: u64,
    ) -> TransferAttestOutcome {
        let reject = |code: AttestRejectReason, reason: String| {
            TransferAttestOutcome::Rejected(TransferAttestRejection::create(
                verifier, request, code, reason, now_unix,
            ))
        };
        // 1. The request and its embedded receipt must fully
        //    verify before any state is touched, so a forged ask
        //    cannot burn a genuine request id.
        if let Err(error) = request.verify(now_unix) {
            let code = match error {
                AttestRequestError::RequestExpired => AttestRejectReason::RequestExpired,
                AttestRequestError::ReceiptInvalid(_) => AttestRejectReason::ReceiptInvalid,
                AttestRequestError::RequesterNotSender => AttestRejectReason::RequesterMismatch,
                AttestRequestError::SelfAttestation => AttestRejectReason::SelfAttestationForbidden,
                _ => AttestRejectReason::RequestInvalid,
            };
            return reject(code, error.to_string());
        }
        // 2. Addressed to this verifier, from the sender itself.
        if request.target_verifier != verifier.public.awe_id.to_hex()
            || request.target_verifier_public_key != hex::encode(verifier.public.public_key)
        {
            return reject(
                AttestRejectReason::WrongTargetVerifier,
                "attestation request is addressed to a different verifier".to_string(),
            );
        }
        if request.requester == verifier.public.awe_id.to_hex() {
            return reject(
                AttestRejectReason::SelfAttestationForbidden,
                "a node cannot attest its own transfer".to_string(),
            );
        }
        if let Some(sender) = authenticated_sender {
            if !sender.eq_ignore_ascii_case(&request.requester) {
                return reject(
                    AttestRejectReason::RequesterMismatch,
                    "transport sender is not the requester named in the signed request".to_string(),
                );
            }
        }
        // 3. This verifier must itself be enrolled and approved:
        //    an active, founder-signed, unretired certificate in
        //    the local registry.
        let certificate = match registry.certificate(&verifier.public.public_key) {
            Some(certificate)
                if matches!(
                    certificate.status_at(now_unix),
                    CertificateStatus::Expired | CertificateStatus::LegacyNoExpiry
                ) =>
            {
                return reject(
                    AttestRejectReason::VerifierCertificateExpired,
                    "verifier certificate has expired; founder renewal required".to_string(),
                );
            }
            Some(certificate) if certificate.is_active_at(now_unix) => {
                if !certificate.is_valid(registry.founder_public_key())
                    || certificate.enrolled_at_unix > now_unix
                    || !registry.is_active_at(&verifier.public.public_key, now_unix)
                {
                    return reject(
                        AttestRejectReason::VerifierCertificateInvalid,
                        "verifier enrollment certificate is not valid/active in the local registry"
                            .to_string(),
                    );
                }
                certificate.clone()
            }
            Some(certificate)
                if certificate.status_at(now_unix) == CertificateStatus::NotYetValid =>
            {
                return reject(
                    AttestRejectReason::VerifierCertificateInvalid,
                    "verifier certificate is not yet valid".to_string(),
                );
            }
            Some(_) => {
                return reject(
                    AttestRejectReason::VerifierRetired,
                    "verifier enrollment has been retired".to_string(),
                );
            }
            None => {
                let (code, reason) = match enrollment_book
                    .and_then(|book| book.latest_for_key(&verifier.public.public_key))
                {
                    Some(record) if record.status == EnrollmentStatus::Pending => (
                        AttestRejectReason::VerifierPending,
                        "verifier enrollment is pending founder approval; pending confers nothing",
                    ),
                    Some(record) if record.status == EnrollmentStatus::Rejected => (
                        AttestRejectReason::VerifierRejected,
                        "verifier enrollment was rejected by the founder",
                    ),
                    _ => (
                        AttestRejectReason::VerifierNotApproved,
                        "verifier is not enrolled/approved in the local registry",
                    ),
                };
                return reject(code, reason.to_string());
            }
        };
        // 4. Replay and double attestation fail closed. The
        //    request id is recorded only now — after full
        //    verification — so replays of a genuine ask are
        //    refused while forgeries cannot burn ids.
        self.prune(now_unix);
        if self.seen_requests.contains_key(&request.request_id) {
            return reject(
                AttestRejectReason::ReplayedRequest,
                "attestation request was already handled; replay refused".to_string(),
            );
        }
        if self.attested.contains_key(&request.receipt.transfer_id) {
            self.seen_requests
                .insert(request.request_id.clone(), request.expires_at_unix);
            return reject(
                AttestRejectReason::AlreadyAttested,
                "this transfer was already attested by this verifier".to_string(),
            );
        }
        if self.seen_requests.len() >= MAX_ATTEST_TRACKED
            || self.attested.len() >= MAX_ATTEST_TRACKED
            || (!self.sender_totals.contains_key(&request.requester)
                && self.sender_totals.len() >= MAX_ATTEST_TRACKED)
        {
            return reject(
                AttestRejectReason::ServiceFull,
                "attestation service state is full; refusing new work".to_string(),
            );
        }
        // From here the ask is genuine and handled exactly once,
        // whatever the honesty verdict: record it before deciding
        // so evidence probing cannot replay the same request.
        self.seen_requests
            .insert(request.request_id.clone(), request.expires_at_unix);
        // 5. Sender honesty: every evidence item must
        //    network-verify against this registry and name the
        //    sender (node binding already checked in verify()).
        if request.evidence.is_empty() {
            return reject(
                AttestRejectReason::NoVerifiedAccrualEvidence,
                "no network-verified accrual evidence presented; sender honesty cannot be checked"
                    .to_string(),
            );
        }
        let mut verified_accrual: u128 = 0;
        for evidence in &request.evidence {
            if let Err(error) = evidence.verify_network(registry, now_unix) {
                return reject(
                    AttestRejectReason::EvidenceInvalid,
                    format!(
                        "accrual evidence for entry {} is not network-verified: {error}",
                        evidence.entry_id()
                    ),
                );
            }
            match verified_accrual.checked_add(evidence.total_atoms()) {
                Some(sum) => verified_accrual = sum,
                None => {
                    return reject(
                        AttestRejectReason::EvidenceInvalid,
                        "accrual evidence total overflows".to_string(),
                    )
                }
            }
        }
        let previously_attested = self.attested_total_for(&request.requester);
        let amount = request.receipt.amount_testnet_atoms;
        let Some(cumulative) = previously_attested.checked_add(amount) else {
            return reject(
                AttestRejectReason::InsufficientVerifiedAccrual,
                "cumulative attested sends overflow".to_string(),
            );
        };
        if cumulative > verified_accrual {
            return reject(
                AttestRejectReason::InsufficientVerifiedAccrual,
                format!(
                    "network-verified accrual {verified_accrual} does not cover previously attested {previously_attested} plus this transfer {amount} testnet atoms"
                ),
            );
        }
        // 6. Attest with the exact basis numbers signed in.
        let mut attestation = TransferAttestation {
            version: TRANSFER_NET_VERSION,
            attestation_id: String::new(),
            request_id: request.request_id.clone(),
            receipt: request.receipt.clone(),
            verifier: verifier.public.awe_id.to_hex(),
            verifier_public_key: hex::encode(verifier.public.public_key),
            certificate,
            verified_accrual_testnet_atoms: verified_accrual,
            previously_attested_sent_testnet_atoms: previously_attested,
            attested_amount_testnet_atoms: amount,
            remaining_verified_testnet_atoms: verified_accrual - cumulative,
            evidence_entry_ids: request
                .evidence
                .iter()
                .map(|evidence| evidence.entry_id().to_string())
                .collect(),
            network: NETWORK_LABEL.to_string(),
            payout_status: TRANSFER_STATUS.to_string(),
            is_spendable_balance: false,
            attested_at_unix: now_unix,
            expires_at_unix: request.receipt.expires_at_unix,
            signature: String::new(),
        };
        attestation.attestation_id = attestation.compute_attestation_id();
        attestation.signature = hex::encode(verifier.sign(&attestation.signing_bytes()));
        self.attested.insert(
            request.receipt.transfer_id.clone(),
            AttestedRecord {
                sender: request.requester.clone(),
                amount_testnet_atoms: amount,
                attestation_id: attestation.attestation_id.clone(),
                expires_at_unix: request.receipt.expires_at_unix,
            },
        );
        self.sender_totals
            .insert(request.requester.clone(), cumulative);
        TransferAttestOutcome::Attested(attestation)
    }
}

/// Bounded, persistent (serde) store of transfer attestations this
/// node holds (for transfers it sent or received). Import requires
/// full network verification against the holder's registry; one
/// transfer attests once.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferAttestationStore {
    attestations: Vec<TransferAttestation>,
}

impl TransferAttestationStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attestations(&self) -> &[TransferAttestation] {
        &self.attestations
    }

    pub fn for_transfer(&self, transfer_id: &str) -> Option<&TransferAttestation> {
        self.attestations
            .iter()
            .find(|item| item.receipt.transfer_id == transfer_id)
    }

    pub fn import_network_verified(
        &mut self,
        attestation: TransferAttestation,
        registry: &VerifierRegistry,
        now_unix: u64,
    ) -> Result<(), AttestationVerifyError> {
        attestation.verify_network(registry, now_unix)?;
        if self
            .for_transfer(&attestation.receipt.transfer_id)
            .is_some()
        {
            return Err(AttestationVerifyError::AlreadyAttested);
        }
        if self.attestations.len() >= MAX_ATTESTATIONS {
            return Err(AttestationVerifyError::StoreFull);
        }
        self.attestations.push(attestation);
        Ok(())
    }
}

/// Honest trust level of one transfer receipt, optionally with
/// its attestation. Only `VerifierAttested` can be
/// network-verified, and only when the registry check passes now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferTrustLevel {
    VerifierAttested,
    UnverifiedSenderSignatureOnly,
}

impl TransferTrustLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransferTrustLevel::VerifierAttested => "verifier_attested",
            TransferTrustLevel::UnverifiedSenderSignatureOnly => "unverified_sender_signature_only",
        }
    }
}

/// Classify a transfer for display/API annotation. Returns the
/// trust level, whether it is network-verified *right now*
/// against `registry`, and the refusal reason when it is not. An
/// attestation only counts when it attests this exact receipt.
pub fn classify_transfer_trust(
    receipt: &TransferReceipt,
    attestation: Option<&TransferAttestation>,
    registry: Option<&VerifierRegistry>,
    now_unix: u64,
) -> (TransferTrustLevel, bool, Option<String>) {
    let unverified = |reason: String| {
        (
            TransferTrustLevel::UnverifiedSenderSignatureOnly,
            false,
            Some(reason),
        )
    };
    let Some(attestation) = attestation else {
        return unverified(
            "no verifier attestation; sender signature only, sender accrual not network-checked"
                .to_string(),
        );
    };
    if attestation.receipt.transfer_id != receipt.transfer_id || attestation.receipt != *receipt {
        return unverified("attestation does not attest this exact transfer receipt".to_string());
    }
    let Some(registry) = registry else {
        return unverified("verifier registry unavailable; failing closed".to_string());
    };
    match attestation.verify_network(registry, now_unix) {
        Ok(()) => (TransferTrustLevel::VerifierAttested, true, None),
        Err(error) => unverified(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coin_transfer::TransferLedger;
    use crate::contribution_accounting::{
        AccrualRates, ContributionLedger, ContributionMeasurement, GIB,
    };
    use crate::contribution_receipt::{ContributionReceipt, VerifierKind};
    use crate::identity::Username;
    use crate::receipt_cosign::{CoSignRequest, CoSignService};

    fn identity(name: &str) -> Identity {
        Identity::generate(Username::new(name).unwrap())
    }

    /// Sender with one measured accrual entry (11_100 atoms)
    /// settled self-signed and co-signed by `verifier`, returned
    /// as network-verified accrual evidence.
    fn cosigned_evidence(
        sender: &Identity,
        verifier: &Identity,
        registry: &VerifierRegistry,
    ) -> AccrualEvidence {
        let mut ledger = ContributionLedger::new();
        let entry = ledger
            .accrue(
                &sender.public.awe_id,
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
            .unwrap();
        assert_eq!(entry.breakdown.total_atoms, 11_100);
        let receipt = ContributionReceipt::issue(
            &entry,
            &sender.public.public_key,
            sender,
            VerifierKind::SelfLocalUnapproved,
            6_000,
        )
        .unwrap();
        let request = CoSignRequest::create(
            sender,
            receipt,
            &verifier.public.public_key,
            &[7; 16],
            6_100,
        )
        .unwrap();
        let mut service = CoSignService::new();
        match service.handle(&request, verifier, registry, None, None, 6_110) {
            crate::receipt_cosign::CoSignOutcome::CoSigned(cosigned) => {
                AccrualEvidence::CoSigned(cosigned)
            }
            crate::receipt_cosign::CoSignOutcome::Rejected(rejection) => {
                panic!("evidence co-sign refused: {rejection:?}")
            }
        }
    }

    fn approved_registry(founder: &Identity, verifier: &Identity) -> VerifierRegistry {
        let mut registry = VerifierRegistry::install(founder, 0);
        registry.enroll(founder, verifier, 100).unwrap();
        registry
    }

    fn transfer(
        sender: &Identity,
        recipient: &Identity,
        amount: u128,
        key: &str,
        accrued: u128,
    ) -> TransferReceipt {
        let mut ledger = TransferLedger::new();
        ledger
            .send(
                sender,
                &recipient.public.awe_id.to_hex(),
                amount,
                key,
                "test",
                accrued,
                6_200,
            )
            .unwrap()
            .0
    }

    fn attested(outcome: TransferAttestOutcome) -> TransferAttestation {
        match outcome {
            TransferAttestOutcome::Attested(attestation) => attestation,
            TransferAttestOutcome::Rejected(rejection) => {
                panic!("expected attestation, got rejection: {rejection:?}")
            }
        }
    }

    fn rejected(outcome: TransferAttestOutcome) -> TransferAttestRejection {
        match outcome {
            TransferAttestOutcome::Rejected(rejection) => rejection,
            TransferAttestOutcome::Attested { .. } => {
                panic!("expected rejection, got attestation")
            }
        }
    }

    #[test]
    fn verifier_attests_honest_sender_and_network_verifies() {
        let founder = identity("founder");
        let sender = identity("sender");
        let recipient = identity("recipient");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let evidence = cosigned_evidence(&sender, &verifier, &registry);
        let receipt = transfer(&sender, &recipient, 4_000, "pay-1", 11_100);
        let request = TransferAttestRequest::create(
            &sender,
            receipt.clone(),
            vec![evidence],
            &verifier.public.public_key,
            &[1; 16],
            6_300,
        )
        .unwrap();
        assert_eq!(request.network, "testnet");
        assert_eq!(request.payout_status, "testnet_transfer_only_not_paid");
        assert!(!request.is_spendable_balance);
        let mut service = TransferAttestService::new();
        let attestation = attested(service.handle(
            &request,
            &verifier,
            &registry,
            None,
            Some(&sender.public.awe_id.to_hex()),
            6_310,
        ));
        assert_eq!(attestation.receipt, receipt);
        assert_eq!(attestation.verified_accrual_testnet_atoms, 11_100);
        assert_eq!(attestation.previously_attested_sent_testnet_atoms, 0);
        assert_eq!(attestation.attested_amount_testnet_atoms, 4_000);
        assert_eq!(attestation.remaining_verified_testnet_atoms, 7_100);
        assert_eq!(attestation.network, "testnet");
        assert_eq!(attestation.payout_status, "testnet_transfer_only_not_paid");
        assert!(!attestation.is_spendable_balance);
        assert_eq!(attestation.verify_network(&registry, 6_320), Ok(()));
        assert!(attestation.is_network_verified(&registry, 6_320));
        assert_eq!(
            service.attested_total_for(&sender.public.awe_id.to_hex()),
            4_000
        );
        // Trust classification: attested vs bare receipt.
        let (level, verified, reason) =
            classify_transfer_trust(&receipt, Some(&attestation), Some(&registry), 6_320);
        assert_eq!(level, TransferTrustLevel::VerifierAttested);
        assert!(verified);
        assert_eq!(reason, None);
        let (level, verified, _) = classify_transfer_trust(&receipt, None, Some(&registry), 6_320);
        assert_eq!(level, TransferTrustLevel::UnverifiedSenderSignatureOnly);
        assert!(!verified);
        // Store import requires network verification, once.
        let mut store = TransferAttestationStore::new();
        store
            .import_network_verified(attestation.clone(), &registry, 6_320)
            .unwrap();
        assert_eq!(
            store.import_network_verified(attestation, &registry, 6_320),
            Err(AttestationVerifyError::AlreadyAttested)
        );
        // Transport codec round-trips and bounds size.
        let bytes = encode_transfer_net(&TransferNetMessage::AttestRequest(request)).unwrap();
        assert!(matches!(
            decode_transfer_net(&bytes).expect("transport round-trip"),
            TransferNetMessage::AttestRequest(..)
        ));
        assert_eq!(
            decode_transfer_net(&vec![0u8; MAX_TRANSFER_NET_MESSAGE_BYTES + 1]),
            Err(TransferNetTransportError::MessageTooLarge)
        );
    }

    #[test]
    fn dishonest_or_uncovered_sender_is_refused() {
        let founder = identity("founder");
        let sender = identity("sender");
        let recipient = identity("recipient");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let evidence = cosigned_evidence(&sender, &verifier, &registry);
        let mut service = TransferAttestService::new();

        // Sender signs a receipt far beyond its verified accrual
        // (its local ledger was fed a fake accrued total). The
        // signature is genuine; the honesty check still refuses.
        let forged_balance = transfer(&sender, &recipient, 1_000_000, "greedy", 1_000_000);
        let request = TransferAttestRequest::create(
            &sender,
            forged_balance,
            vec![evidence.clone()],
            &verifier.public.public_key,
            &[2; 16],
            6_300,
        )
        .unwrap();
        let rejection = rejected(service.handle(&request, &verifier, &registry, None, None, 6_310));
        assert_eq!(
            rejection.reason_code,
            AttestRejectReason::InsufficientVerifiedAccrual
        );
        assert_eq!(rejection.verify(&verifier.public.public_key, 6_310), Ok(()));

        // No evidence at all: refused, never assumed honest.
        let receipt = transfer(&sender, &recipient, 100, "pay-1", 11_100);
        let request = TransferAttestRequest::create(
            &sender,
            receipt,
            vec![],
            &verifier.public.public_key,
            &[3; 16],
            6_300,
        )
        .unwrap();
        let rejection = rejected(service.handle(&request, &verifier, &registry, None, None, 6_310));
        assert_eq!(
            rejection.reason_code,
            AttestRejectReason::NoVerifiedAccrualEvidence
        );

        // Self-signed accrual dressed as network-enrolled evidence
        // is not network-verified and attests nothing.
        let mut ledger = ContributionLedger::new();
        let entry = ledger
            .accrue(
                &sender.public.awe_id,
                &ContributionMeasurement {
                    period_start_unix: 10_000,
                    period_end_unix: 10_000 + 3600,
                    stored_bytes_confirmed: Some(GIB as u64),
                    bytes_served: Some(2 * GIB as u64),
                    uptime_seconds: Some(3600),
                },
                &AccrualRates::default(),
                14_000,
            )
            .unwrap();
        let self_receipt = ContributionReceipt::issue(
            &entry,
            &sender.public.public_key,
            &sender,
            VerifierKind::SelfLocalUnapproved,
            14_100,
        )
        .unwrap();
        let receipt = transfer(&sender, &recipient, 100, "pay-2", 11_100);
        let request = TransferAttestRequest::create(
            &sender,
            receipt,
            vec![AccrualEvidence::NetworkEnrolled(self_receipt)],
            &verifier.public.public_key,
            &[4; 16],
            14_200,
        )
        .unwrap();
        let rejection =
            rejected(service.handle(&request, &verifier, &registry, None, None, 14_210));
        assert_eq!(rejection.reason_code, AttestRejectReason::EvidenceInvalid);
        assert_eq!(
            service.attested_total_for(&sender.public.awe_id.to_hex()),
            0,
            "refusals never move the cumulative attested total"
        );
    }

    #[test]
    fn cumulative_attested_sends_cannot_exceed_verified_accrual() {
        let founder = identity("founder");
        let sender = identity("sender");
        let recipient = identity("recipient");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let evidence = cosigned_evidence(&sender, &verifier, &registry);
        let mut service = TransferAttestService::new();
        // Two transfers that each fit the evidence alone; together
        // they overdraw it, so the second is refused.
        let first = transfer(&sender, &recipient, 8_000, "pay-1", 11_100);
        let request = TransferAttestRequest::create(
            &sender,
            first,
            vec![evidence.clone()],
            &verifier.public.public_key,
            &[1; 16],
            6_300,
        )
        .unwrap();
        attested(service.handle(&request, &verifier, &registry, None, None, 6_310));
        let second = transfer(&sender, &recipient, 8_000, "pay-2", 16_000);
        let request = TransferAttestRequest::create(
            &sender,
            second,
            vec![evidence],
            &verifier.public.public_key,
            &[2; 16],
            6_320,
        )
        .unwrap();
        let rejection = rejected(service.handle(&request, &verifier, &registry, None, None, 6_330));
        assert_eq!(
            rejection.reason_code,
            AttestRejectReason::InsufficientVerifiedAccrual
        );
        // Cumulative memory survives serialization (restart).
        let restored: TransferAttestService =
            serde_json::from_slice(&serde_json::to_vec(&service).unwrap()).unwrap();
        assert_eq!(
            restored.attested_total_for(&sender.public.awe_id.to_hex()),
            8_000
        );
        assert_eq!(restored.attested_transfers(), 1);
    }

    #[test]
    fn replay_double_attest_and_wrong_parties_are_refused() {
        let founder = identity("founder");
        let sender = identity("sender");
        let recipient = identity("recipient");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let evidence = cosigned_evidence(&sender, &verifier, &registry);
        let receipt = transfer(&sender, &recipient, 4_000, "pay-1", 11_100);
        let mut service = TransferAttestService::new();
        let request = TransferAttestRequest::create(
            &sender,
            receipt.clone(),
            vec![evidence.clone()],
            &verifier.public.public_key,
            &[1; 16],
            6_300,
        )
        .unwrap();
        attested(service.handle(&request, &verifier, &registry, None, None, 6_310));
        // Exact replay.
        let rejection = rejected(service.handle(&request, &verifier, &registry, None, None, 6_320));
        assert_eq!(rejection.reason_code, AttestRejectReason::ReplayedRequest);
        // Fresh request, same transfer: already attested.
        let fresh = TransferAttestRequest::create(
            &sender,
            receipt.clone(),
            vec![evidence.clone()],
            &verifier.public.public_key,
            &[2; 16],
            6_330,
        )
        .unwrap();
        let rejection = rejected(service.handle(&fresh, &verifier, &registry, None, None, 6_340));
        assert_eq!(rejection.reason_code, AttestRejectReason::AlreadyAttested);
        // Transport sender is not the requester.
        let other_receipt = transfer(&sender, &recipient, 100, "pay-2", 11_100);
        let relayed = TransferAttestRequest::create(
            &sender,
            other_receipt,
            vec![evidence.clone()],
            &verifier.public.public_key,
            &[3; 16],
            6_350,
        )
        .unwrap();
        let rejection = rejected(service.handle(
            &relayed,
            &verifier,
            &registry,
            None,
            Some(&recipient.public.awe_id.to_hex()),
            6_360,
        ));
        assert_eq!(rejection.reason_code, AttestRejectReason::RequesterMismatch);
        // Addressed to a different verifier.
        let stranger = identity("stranger");
        let misaddressed = TransferAttestRequest::create(
            &sender,
            transfer(&sender, &recipient, 100, "pay-3", 11_100),
            vec![evidence],
            &stranger.public.public_key,
            &[4; 16],
            6_370,
        )
        .unwrap();
        let rejection =
            rejected(service.handle(&misaddressed, &verifier, &registry, None, None, 6_380));
        assert_eq!(
            rejection.reason_code,
            AttestRejectReason::WrongTargetVerifier
        );
        // Self-attestation cannot even be constructed.
        assert_eq!(
            TransferAttestRequest::create(
                &sender,
                receipt,
                vec![],
                &sender.public.public_key,
                &[5; 16],
                6_390,
            ),
            Err(AttestRequestError::SelfAttestation)
        );
    }

    #[test]
    fn unenrolled_verifier_attests_nothing_and_forgery_never_verifies() {
        let founder = identity("founder");
        let sender = identity("sender");
        let recipient = identity("recipient");
        let verifier = identity("verifier");
        // Registry where the verifier was never enrolled.
        let registry = VerifierRegistry::install(&founder, 0);
        let receipt = transfer(&sender, &recipient, 4_000, "pay-1", 11_100);
        let request = TransferAttestRequest::create(
            &sender,
            receipt.clone(),
            vec![],
            &verifier.public.public_key,
            &[1; 16],
            6_300,
        )
        .unwrap();
        let mut service = TransferAttestService::new();
        let rejection = rejected(service.handle(&request, &verifier, &registry, None, None, 6_310));
        assert_eq!(
            rejection.reason_code,
            AttestRejectReason::VerifierNotApproved
        );

        // A structurally valid attestation from a verifier the
        // checker's registry never approved is not network-verified.
        let approved = approved_registry(&founder, &verifier);
        let evidence = cosigned_evidence(&sender, &verifier, &approved);
        let request = TransferAttestRequest::create(
            &sender,
            receipt.clone(),
            vec![evidence],
            &verifier.public.public_key,
            &[2; 16],
            6_320,
        )
        .unwrap();
        let attestation =
            attested(service.handle(&request, &verifier, &approved, None, None, 6_330));
        assert_eq!(
            attestation.verify_network(&registry, 6_340),
            Err(AttestationVerifyError::AttesterNotApproved)
        );
        let (level, verified, _) =
            classify_transfer_trust(&receipt, Some(&attestation), Some(&registry), 6_340);
        assert_eq!(level, TransferTrustLevel::UnverifiedSenderSignatureOnly);
        assert!(!verified);
        // Tampering with the basis or the amount breaks it even
        // against the approving registry.
        let mut tampered = attestation.clone();
        tampered.verified_accrual_testnet_atoms = 999_999;
        assert!(tampered.verify_network(&approved, 6_340).is_err());
        let mut relabeled = attestation;
        relabeled.network = "mainnet".to_string();
        relabeled.is_spendable_balance = true;
        assert_eq!(
            relabeled.verify_network(&approved, 6_340),
            Err(AttestationVerifyError::LabelMismatch)
        );
    }

    #[test]
    fn delivery_ack_is_signed_and_forgery_fails() {
        let sender = identity("sender");
        let recipient = identity("recipient");
        let receipt = transfer(&sender, &recipient, 4_000, "pay-1", 11_100);
        let delivery = TransferDelivery::new(receipt.clone(), None, 6_300);
        delivery.verify_envelope().unwrap();
        let bytes = encode_transfer_net(&TransferNetMessage::Deliver(delivery)).unwrap();
        assert!(matches!(
            decode_transfer_net(&bytes).expect("delivery round-trip"),
            TransferNetMessage::Deliver(..)
        ));
        let ack = TransferDeliveryAck::create(
            &recipient,
            &receipt.transfer_id,
            DeliveryAckStatus::Credited,
            "credited",
            "none",
            TransferTrustLevel::UnverifiedSenderSignatureOnly.as_str(),
            false,
            6_310,
        );
        assert_eq!(ack.network, "testnet");
        assert_eq!(ack.payout_status, "testnet_transfer_only_not_paid");
        assert!(!ack.is_spendable_balance);
        assert!(!ack.network_verified);
        ack.verify(6_320).unwrap();
        // Upgrading the verdict after signing breaks the ack.
        let mut forged = ack.clone();
        forged.network_verified = true;
        forged.trust_level = "verifier_attested".to_string();
        assert_eq!(
            forged.verify(6_320),
            Err(AttestationVerifyError::BadSignature)
        );
        // An ack signed by someone else does not name the recipient.
        let impostor_ack = TransferDeliveryAck::create(
            &sender,
            &receipt.transfer_id,
            DeliveryAckStatus::Credited,
            "credited",
            "none",
            "verifier_attested",
            true,
            6_310,
        );
        assert_ne!(impostor_ack.recipient, receipt.to_wallet);
    }

    #[test]
    fn expired_request_and_tampered_receipt_are_refused() {
        let founder = identity("founder");
        let sender = identity("sender");
        let recipient = identity("recipient");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let evidence = cosigned_evidence(&sender, &verifier, &registry);
        let receipt = transfer(&sender, &recipient, 4_000, "pay-1", 11_100);
        let request = TransferAttestRequest::create(
            &sender,
            receipt,
            vec![evidence.clone()],
            &verifier.public.public_key,
            &[1; 16],
            6_300,
        )
        .unwrap();
        let mut service = TransferAttestService::new();
        let rejection = rejected(service.handle(
            &request,
            &verifier,
            &registry,
            None,
            None,
            6_300 + ATTEST_REQUEST_TTL_SECS + 1,
        ));
        assert_eq!(rejection.reason_code, AttestRejectReason::RequestExpired);
        // Tampered receipt inside a request: refused before state.
        let mut tampered = request.clone();
        tampered.receipt.amount_testnet_atoms = 40_000;
        let rejection =
            rejected(service.handle(&tampered, &verifier, &registry, None, None, 6_310));
        assert_eq!(rejection.reason_code, AttestRejectReason::ReceiptInvalid);
        assert_eq!(service.seen_requests(), 0);
        assert_eq!(service.attested_transfers(), 0);
    }
}
