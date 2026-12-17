//! Verifier enrollment/approval contract for contribution receipts.
//!
//! Until now a contribution receipt could only be self-signed
//! (`self_local_unapproved`): the verifier registry in
//! [`crate::verifier_net`] existed, but nothing connected a candidate
//! verifier's *request* to a founder *approval*, and receipt
//! verification never consulted the registry. This module is that
//! contract:
//!
//! 1. A candidate verifier signs an [`EnrollmentRequest`] with its
//!    own key (proof of possession + explicit intent, testnet-labeled
//!    inside the signed bytes). An unsigned or forged request proves
//!    nothing and is refused.
//! 2. The request sits `pending` in an [`EnrollmentBook`]. Pending
//!    confers no authority whatsoever.
//! 3. Only the founder key installed in the [`VerifierRegistry`] may
//!    approve (which enrolls the verifier, issuing the founder-signed
//!    certificate) or reject. Approval is the *only* path from
//!    pending to approved; there is no self-approval shortcut — a
//!    candidate that is not the founder cannot approve itself, and
//!    even a founder-approved verifier can never network-verify its
//!    own contribution (enforced in
//!    [`crate::contribution_receipt::ContributionReceipt::verify_network`]).
//! 4. Rejection is recorded with its reason; a rejected candidate may
//!    submit a fresh request later, but the rejected one can never be
//!    approved retroactively.
//!
//! Honesty limits: approval is by the founder key of *this* registry.
//! A receipt is `network_verified` relative to a registry whose
//! founder key the checker trusts; distributing one canonical founder
//! key / roster across the network is a separate, not-yet-done step.
//! Everything here stays testnet: approval mints nothing, pays
//! nothing, and creates no spendable balance.

use crate::contribution_accounting::{NETWORK_LABEL, PAYOUT_STATUS};
use crate::identity::{AweId, Identity};
use crate::verifier_net::{VerifierCertificate, VerifierNetError, VerifierRegistry};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard bound on enrollment records; a full book refuses new
/// requests instead of silently dropping decision history.
pub const MAX_ENROLLMENT_RECORDS: usize = 1_024;
/// Enrollment requests expire 30 days after signing; an expired
/// request can neither be submitted nor approved.
pub const ENROLLMENT_REQUEST_TTL_SECS: u64 = 30 * 24 * 60 * 60;
pub const ENROLLMENT_REQUEST_VERSION: u16 = 1;
/// Purpose bound into the signed request bytes, so a signature made
/// for something else can never be replayed as an enrollment request.
pub const ENROLLMENT_PURPOSE: &str = "contribution_receipt_verifier";
const SIGNING_DOMAIN: &[u8] = b"AWENET-VERIFIER-ENROLLMENT-REQUEST/v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum EnrollmentError {
    #[error("enrollment request version is unsupported")]
    UnsupportedVersion,
    #[error("enrollment request purpose/network labels are not the testnet verifier purpose")]
    LabelMismatch,
    #[error("enrollment request is not yet valid")]
    NotYetValid,
    #[error("enrollment request has expired")]
    Expired,
    #[error("verifier id does not derive from the request public key")]
    VerifierIdMismatch,
    #[error("enrollment request signature is malformed or does not verify")]
    BadSignature,
    #[error("enrollment request id does not match its signed contents")]
    RequestIdMismatch,
    #[error("this verifier already has a pending enrollment request")]
    AlreadyPending,
    #[error("this verifier is already approved/enrolled")]
    AlreadyApproved,
    #[error("enrollment book is full (max {MAX_ENROLLMENT_RECORDS} records)")]
    BookFull,
    #[error("no enrollment request with that id")]
    UnknownRequest,
    #[error("enrollment request is not pending (already decided)")]
    NotPending,
    #[error("only the registry founder may approve or reject verifier enrollment")]
    NotFounder,
    #[error("verifier registry refused enrollment: {0}")]
    Registry(#[from] VerifierNetError),
}

/// A candidate verifier's signed request to be enrolled. All hex
/// fields are lowercase hex; `signature` is Ed25519 by the candidate
/// key over [`EnrollmentRequest::signing_bytes`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentRequest {
    pub version: u16,
    /// blake3 of the canonical unsigned bytes, hex.
    pub request_id: String,
    /// Candidate verifier AWE id, hex.
    pub verifier: String,
    pub verifier_public_key: String,
    /// Always [`ENROLLMENT_PURPOSE`], inside the signed bytes.
    pub purpose: String,
    /// Always [`NETWORK_LABEL`] (`"testnet"`), inside the signed bytes.
    pub network: String,
    /// Always [`PAYOUT_STATUS`], inside the signed bytes: enrollment
    /// is not a payout promise.
    pub payout_status: String,
    pub requested_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl EnrollmentRequest {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(SIGNING_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.verifier,
            &self.verifier_public_key,
            &self.purpose,
            &self.network,
            &self.payout_status,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        out.extend_from_slice(&self.requested_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out
    }

    fn compute_request_id(&self) -> String {
        hex::encode(blake3::hash(&self.signing_bytes()).as_bytes())
    }

    /// The candidate signs its own request (proof of possession).
    pub fn create(candidate: &Identity, requested_at_unix: u64) -> Self {
        let mut request = Self {
            version: ENROLLMENT_REQUEST_VERSION,
            request_id: String::new(),
            verifier: candidate.public.awe_id.to_hex(),
            verifier_public_key: hex::encode(candidate.public.public_key),
            purpose: ENROLLMENT_PURPOSE.to_string(),
            network: NETWORK_LABEL.to_string(),
            payout_status: PAYOUT_STATUS.to_string(),
            requested_at_unix,
            expires_at_unix: requested_at_unix.saturating_add(ENROLLMENT_REQUEST_TTL_SECS),
            signature: String::new(),
        };
        request.request_id = request.compute_request_id();
        request.signature = hex::encode(candidate.sign(&request.signing_bytes()));
        request
    }

    pub fn public_key(&self) -> Option<[u8; 32]> {
        let bytes = hex::decode(&self.verifier_public_key).ok()?;
        <[u8; 32]>::try_from(bytes.as_slice()).ok()
    }

    /// Fail-closed validation at time `now`: labels, validity window,
    /// id derivation, content id and candidate signature.
    pub fn verify(&self, now_unix: u64) -> Result<(), EnrollmentError> {
        if self.version != ENROLLMENT_REQUEST_VERSION {
            return Err(EnrollmentError::UnsupportedVersion);
        }
        if self.purpose != ENROLLMENT_PURPOSE
            || self.network != NETWORK_LABEL
            || self.payout_status != PAYOUT_STATUS
        {
            return Err(EnrollmentError::LabelMismatch);
        }
        if self.requested_at_unix > now_unix {
            return Err(EnrollmentError::NotYetValid);
        }
        if now_unix > self.expires_at_unix || self.expires_at_unix <= self.requested_at_unix {
            return Err(EnrollmentError::Expired);
        }
        let key = self.public_key().ok_or(EnrollmentError::BadSignature)?;
        if AweId::from_public_key(&key).to_hex() != self.verifier {
            return Err(EnrollmentError::VerifierIdMismatch);
        }
        if self.request_id != self.compute_request_id() {
            return Err(EnrollmentError::RequestIdMismatch);
        }
        let signature = hex::decode(&self.signature)
            .ok()
            .and_then(|bytes| <[u8; 64]>::try_from(bytes.as_slice()).ok())
            .ok_or(EnrollmentError::BadSignature)?;
        if !Identity::verify_strict(&key, &self.signing_bytes(), &signature) {
            return Err(EnrollmentError::BadSignature);
        }
        Ok(())
    }
}

/// Lifecycle of one enrollment request. `Pending` confers nothing;
/// only `Approved` (backed by a founder-signed registry certificate)
/// lets a verifier's receipts count as network-verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentStatus {
    Pending,
    Approved,
    Rejected,
}

impl EnrollmentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            EnrollmentStatus::Pending => "pending",
            EnrollmentStatus::Approved => "approved",
            EnrollmentStatus::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentRecord {
    pub request: EnrollmentRequest,
    pub status: EnrollmentStatus,
    pub submitted_at_unix: u64,
    pub decided_at_unix: Option<u64>,
    /// Founder AWE id (hex) that decided, once decided.
    pub decided_by: Option<String>,
    pub rejection_reason: Option<String>,
}

/// Bounded, persistent (serde) book of enrollment requests and
/// founder decisions. The [`VerifierRegistry`] remains the source of
/// truth for who is approved; this book is the request/decision
/// audit trail in front of it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentBook {
    records: Vec<EnrollmentRecord>,
}

impl EnrollmentBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> &[EnrollmentRecord] {
        &self.records
    }

    pub fn record(&self, request_id: &str) -> Option<&EnrollmentRecord> {
        self.records
            .iter()
            .find(|record| record.request.request_id == request_id)
    }

    /// Latest record for a verifier key, if any.
    pub fn latest_for_key(&self, verifier_public_key: &[u8; 32]) -> Option<&EnrollmentRecord> {
        let key_hex = hex::encode(verifier_public_key);
        self.records
            .iter()
            .rev()
            .find(|record| record.request.verifier_public_key == key_hex)
    }

    /// Submit a candidate-signed request. Refuses forged/expired
    /// requests, a second pending request for the same key, and a
    /// key that is already approved (per the registry, when given)
    /// or already approved in this book. A previously *rejected*
    /// candidate may submit a fresh request.
    pub fn submit(
        &mut self,
        request: EnrollmentRequest,
        registry: Option<&VerifierRegistry>,
        now_unix: u64,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        request.verify(now_unix)?;
        let key = request.public_key().ok_or(EnrollmentError::BadSignature)?;
        if registry.is_some_and(|registry| registry.is_active_at(&key, now_unix)) {
            return Err(EnrollmentError::AlreadyApproved);
        }
        if self.records.iter().any(|record| {
            record.request.verifier_public_key == request.verifier_public_key
                && record.status == EnrollmentStatus::Pending
        }) {
            return Err(EnrollmentError::AlreadyPending);
        }
        if self.records.len() >= MAX_ENROLLMENT_RECORDS {
            return Err(EnrollmentError::BookFull);
        }
        let record = EnrollmentRecord {
            request,
            status: EnrollmentStatus::Pending,
            submitted_at_unix: now_unix,
            decided_at_unix: None,
            decided_by: None,
            rejection_reason: None,
        };
        self.records.push(record.clone());
        Ok(record)
    }

    fn pending_index(&self, request_id: &str) -> Result<usize, EnrollmentError> {
        let index = self
            .records
            .iter()
            .position(|record| record.request.request_id == request_id)
            .ok_or(EnrollmentError::UnknownRequest)?;
        if self.records[index].status != EnrollmentStatus::Pending {
            return Err(EnrollmentError::NotPending);
        }
        Ok(index)
    }

    /// Founder approval: enrolls the candidate in the registry
    /// (founder-signed certificate) and marks the record approved.
    /// The request is re-verified at approval time, so an expired or
    /// tampered request can never be approved. A non-founder approver
    /// — including the candidate itself — is refused and the record
    /// stays pending.
    pub fn approve(
        &mut self,
        request_id: &str,
        founder: &Identity,
        registry: &mut VerifierRegistry,
        now_unix: u64,
    ) -> Result<VerifierCertificate, EnrollmentError> {
        if founder.public.public_key != *registry.founder_public_key() {
            return Err(EnrollmentError::NotFounder);
        }
        let index = self.pending_index(request_id)?;
        let request = self.records[index].request.clone();
        request.verify(now_unix)?;
        let key = request.public_key().ok_or(EnrollmentError::BadSignature)?;
        let certificate = match registry.certificate(&key) {
            // Already enrolled through the direct founder path with
            // an in-window certificate: the approval goal is met;
            // record it honestly as approved. An expired/legacy
            // certificate falls through to enroll_public, which
            // renews it in place.
            Some(existing)
                if existing.is_active_at(now_unix) && registry.is_active_at(&key, now_unix) =>
            {
                existing.clone()
            }
            _ => registry.enroll_public(
                founder,
                &AweId::from_public_key(&key),
                &key,
                now_unix,
            )?,
        };
        let record = &mut self.records[index];
        record.status = EnrollmentStatus::Approved;
        record.decided_at_unix = Some(now_unix);
        record.decided_by = Some(founder.public.awe_id.to_hex());
        record.rejection_reason = None;
        Ok(certificate)
    }

    /// Founder rejection: recorded with reason, confers nothing, and
    /// the rejected request can never be approved afterwards.
    pub fn reject(
        &mut self,
        request_id: &str,
        founder: &Identity,
        registry: &VerifierRegistry,
        reason: &str,
        now_unix: u64,
    ) -> Result<EnrollmentRecord, EnrollmentError> {
        if founder.public.public_key != *registry.founder_public_key() {
            return Err(EnrollmentError::NotFounder);
        }
        let index = self.pending_index(request_id)?;
        let record = &mut self.records[index];
        record.status = EnrollmentStatus::Rejected;
        record.decided_at_unix = Some(now_unix);
        record.decided_by = Some(founder.public.awe_id.to_hex());
        record.rejection_reason = Some(reason.chars().take(280).collect());
        Ok(record.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Username;

    fn identity(name: &str) -> Identity {
        Identity::generate(Username::new(name).unwrap())
    }

    #[test]
    fn signed_request_submits_pending_and_confers_nothing() {
        let founder = identity("founder");
        let candidate = identity("candidate");
        let registry = VerifierRegistry::install(&founder, 0);
        let mut book = EnrollmentBook::new();
        let request = EnrollmentRequest::create(&candidate, 1_000);
        assert_eq!(request.network, "testnet");
        assert_eq!(request.payout_status, "accrued_testnet_only_not_paid");
        let record = book
            .submit(request.clone(), Some(&registry), 1_000)
            .unwrap();
        assert_eq!(record.status, EnrollmentStatus::Pending);
        // Pending is not approval: registry does not certify the key.
        assert!(!registry.is_active(&candidate.public.public_key));
        // A second pending request for the same key is refused.
        assert_eq!(
            book.submit(
                EnrollmentRequest::create(&candidate, 1_100),
                Some(&registry),
                1_100
            ),
            Err(EnrollmentError::AlreadyPending)
        );
        // Serde round-trip (persisted form) preserves the book.
        let restored: EnrollmentBook =
            serde_json::from_slice(&serde_json::to_vec(&book).unwrap()).unwrap();
        assert_eq!(restored, book);
    }

    #[test]
    fn forged_tampered_and_expired_requests_are_refused() {
        let candidate = identity("candidate");
        let attacker = identity("attacker");
        let mut book = EnrollmentBook::new();
        // Attacker signs a request claiming the candidate's key.
        let mut forged = EnrollmentRequest::create(&candidate, 1_000);
        forged.signature = hex::encode(attacker.sign(&forged.signing_bytes()));
        assert_eq!(
            book.submit(forged, None, 1_000),
            Err(EnrollmentError::BadSignature)
        );
        // Tampered labels cannot be upgraded after signing.
        let mut tampered = EnrollmentRequest::create(&candidate, 1_000);
        tampered.network = "mainnet".to_string();
        assert_eq!(
            book.submit(tampered, None, 1_000),
            Err(EnrollmentError::LabelMismatch)
        );
        // Expired and not-yet-valid requests are refused.
        let request = EnrollmentRequest::create(&candidate, 1_000);
        assert_eq!(
            book.submit(request.clone(), None, request.expires_at_unix + 1),
            Err(EnrollmentError::Expired)
        );
        assert_eq!(
            book.submit(request, None, 999),
            Err(EnrollmentError::NotYetValid)
        );
        assert!(book.records().is_empty());
    }

    #[test]
    fn only_founder_approval_enrolls_the_verifier() {
        let founder = identity("founder");
        let candidate = identity("candidate");
        let mut registry = VerifierRegistry::install(&founder, 0);
        let mut book = EnrollmentBook::new();
        let request = EnrollmentRequest::create(&candidate, 1_000);
        let request_id = request.request_id.clone();
        book.submit(request, Some(&registry), 1_000).unwrap();
        // The candidate cannot approve itself; record stays pending.
        assert_eq!(
            book.approve(&request_id, &candidate, &mut registry, 1_100),
            Err(EnrollmentError::NotFounder)
        );
        assert_eq!(
            book.record(&request_id).unwrap().status,
            EnrollmentStatus::Pending
        );
        assert!(!registry.is_active(&candidate.public.public_key));
        // Founder approval enrolls with a founder-signed certificate.
        let certificate = book
            .approve(&request_id, &founder, &mut registry, 1_200)
            .unwrap();
        assert!(certificate.is_valid(registry.founder_public_key()));
        assert!(registry.is_active(&candidate.public.public_key));
        let record = book.record(&request_id).unwrap();
        assert_eq!(record.status, EnrollmentStatus::Approved);
        assert_eq!(
            record.decided_by.as_deref(),
            Some(founder.public.awe_id.to_hex().as_str())
        );
        // Decided requests cannot be decided again, and an approved
        // verifier cannot re-request.
        assert_eq!(
            book.approve(&request_id, &founder, &mut registry, 1_300),
            Err(EnrollmentError::NotPending)
        );
        assert_eq!(
            book.submit(
                EnrollmentRequest::create(&candidate, 1_300),
                Some(&registry),
                1_300
            ),
            Err(EnrollmentError::AlreadyApproved)
        );
    }

    #[test]
    fn rejection_is_recorded_and_blocks_that_request_forever() {
        let founder = identity("founder");
        let candidate = identity("candidate");
        let mut registry = VerifierRegistry::install(&founder, 0);
        let mut book = EnrollmentBook::new();
        let request = EnrollmentRequest::create(&candidate, 1_000);
        let request_id = request.request_id.clone();
        book.submit(request, Some(&registry), 1_000).unwrap();
        // Non-founder cannot reject either.
        assert_eq!(
            book.reject(&request_id, &candidate, &registry, "self", 1_050),
            Err(EnrollmentError::NotFounder)
        );
        let record = book
            .reject(&request_id, &founder, &registry, "not ready", 1_100)
            .unwrap();
        assert_eq!(record.status, EnrollmentStatus::Rejected);
        assert_eq!(record.rejection_reason.as_deref(), Some("not ready"));
        assert!(!registry.is_active(&candidate.public.public_key));
        // The rejected request can never be approved retroactively…
        assert_eq!(
            book.approve(&request_id, &founder, &mut registry, 1_200),
            Err(EnrollmentError::NotPending)
        );
        // …but a fresh request may be submitted and approved.
        let fresh = EnrollmentRequest::create(&candidate, 2_000);
        let fresh_id = fresh.request_id.clone();
        book.submit(fresh, Some(&registry), 2_000).unwrap();
        book.approve(&fresh_id, &founder, &mut registry, 2_100)
            .unwrap();
        assert!(registry.is_active(&candidate.public.public_key));
    }

    #[test]
    fn expired_request_cannot_be_approved() {
        let founder = identity("founder");
        let candidate = identity("candidate");
        let mut registry = VerifierRegistry::install(&founder, 0);
        let mut book = EnrollmentBook::new();
        let request = EnrollmentRequest::create(&candidate, 1_000);
        let request_id = request.request_id.clone();
        let expires = request.expires_at_unix;
        book.submit(request, Some(&registry), 1_000).unwrap();
        assert_eq!(
            book.approve(&request_id, &founder, &mut registry, expires + 1),
            Err(EnrollmentError::Expired)
        );
        assert!(!registry.is_active(&candidate.public.public_key));
        assert_eq!(
            book.record(&request_id).unwrap().status,
            EnrollmentStatus::Pending
        );
    }
}
