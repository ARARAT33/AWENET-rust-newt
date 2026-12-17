//! Remote verifier co-signing of contribution settlement receipts.
//!
//! Until now a contributor's receipt was either self-signed
//! (`self_local_unapproved`, never network-verified) or signed
//! outright by a network verifier and imported out-of-band. This
//! module is the missing remote path: the contributor node builds a
//! signed [`CoSignRequest`] around its self-signed receipt and sends
//! it to a *remote* enrolled verifier node over the authenticated
//! peer transport ([`RECEIPT_COSIGN_STREAM`]); the verifier checks
//! everything and either adds a second signature
//! ([`CoSignedReceipt`]) or returns a signed [`CoSignRejection`]
//! naming the reason. The original self signature is preserved —
//! co-signing attests it, never replaces or rewrites it.
//!
//! Honesty contract:
//! - Testnet labels (`network: "testnet"`,
//!   `payout_status: "accrued_testnet_only_not_paid"`,
//!   `is_spendable_balance: false`) are inside the signed bytes of
//!   the request, the co-signature and the rejection. Co-signing
//!   mints nothing, pays nothing, and creates no spendable balance.
//! - `network_verified` for a co-signed receipt has exactly one
//!   meaning: [`CoSignedReceipt::verify_network`] succeeds against a
//!   [`VerifierRegistry`] whose founder key the checker trusts —
//!   the co-signer is a distinct identity from the contributor,
//!   holds an active founder-signed certificate in *that* registry
//!   (approved through [`crate::verifier_enrollment`], not pending,
//!   rejected, retired or unknown), and both signatures verify.
//!   The certificate embedded in the artifact is evidence of the
//!   verifier's local enrollment, not authority: it must name the
//!   co-signer, be active, and be founder-signed either by the
//!   checker's registry founder (shared-founder deployment) or by
//!   the co-signer itself (today's per-node-founder deployment,
//!   where each node is founder of its own registry). A certificate
//!   signed by any third party, or a co-signer absent from the
//!   checker's registry, fails closed. Distributing one canonical
//!   founder roster remains a separate, not-yet-done step.
//! - The verifier side fails closed: forged or tampered requests,
//!   a requester that is not the receipt's contributor, a transport
//!   sender that is not the requester, self co-signing, an expired
//!   request or receipt, a verifier that is pending / rejected /
//!   retired / unknown / holding an invalid certificate, a replayed
//!   request, and a second co-signature for the same accrual entry
//!   are all refused with a signed reason. Certificates carry a
//!   founder-signed issued/expires window: an expired,
//!   not-yet-valid or legacy no-expiry certificate co-signs
//!   nothing and verifies nothing, and the co-signature itself
//!   also expires with the receipt it attests.

use crate::contribution_accounting::{NETWORK_LABEL, PAYOUT_STATUS};
use crate::contribution_receipt::{ContributionReceipt, VerifierKind};
use crate::identity::{AweId, Identity};
use crate::verifier_enrollment::{EnrollmentBook, EnrollmentStatus};
use crate::verifier_net::{CertificateStatus, VerifierCertificate, VerifierRegistry};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Stream 207 on the authenticated node transport: storage 200,
/// ONECOIN transfers 201, verifier reports 202, marketplace 203,
/// network-control sync 204, user-registry sync 205, peer-identity
/// gossip 206, receipt co-signing here.
pub const RECEIPT_COSIGN_STREAM: u32 = 207;
pub const COSIGN_VERSION: u16 = 1;
/// A co-sign request is short-lived: it is a live ask to a remote
/// node, not a bearer instrument. Ten minutes bounds replay memory.
pub const COSIGN_REQUEST_TTL_SECS: u64 = 600;
/// Tolerated clock skew for a request timestamped slightly ahead.
pub const COSIGN_CLOCK_SKEW_SECS: u64 = 300;
/// Hard bound on transport messages, matching the node policy size.
pub const MAX_COSIGN_MESSAGE_BYTES: usize = 64 * 1024;
/// Bounds on verifier-side replay/entry memory and on stored
/// co-signed receipts; full state refuses new work instead of
/// silently forgetting replay history.
pub const MAX_COSIGN_TRACKED: usize = 4_096;
pub const MAX_COSIGNED_RECEIPTS: usize = 10_000;

const REQUEST_DOMAIN: &[u8] = b"AWENET-RECEIPT-COSIGN-REQUEST/v1\0";
const COSIGN_DOMAIN: &[u8] = b"AWENET-RECEIPT-COSIGN/v1\0";
const REJECTION_DOMAIN: &[u8] = b"AWENET-RECEIPT-COSIGN-REJECTION/v1\0";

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

/// Ids bound into a signed rejection are always 64-char hex: honest
/// ids pass through, anything else is hashed so a hostile request
/// cannot bloat or smuggle content into the verifier's signature.
fn sanitize_id(text: &str) -> String {
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        text.to_ascii_lowercase()
    } else {
        hex::encode(blake3::hash(text.as_bytes()).as_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CoSignError {
    #[error("co-sign message version is unsupported")]
    UnsupportedVersion,
    #[error("co-sign labels are not testnet/not-paid/not-spendable")]
    LabelMismatch,
    #[error("co-sign request is not yet valid")]
    NotYetValid,
    #[error("co-sign request has expired")]
    RequestExpired,
    #[error("requester id does not derive from the requester public key")]
    RequesterIdMismatch,
    #[error("target verifier id does not derive from the target public key")]
    TargetIdMismatch,
    #[error("requester is not the contributor named in the receipt")]
    RequesterNotContributor,
    #[error("receipt is not a self-signed local receipt")]
    ReceiptNotSelfSigned,
    #[error("receipt does not verify: {0}")]
    ReceiptInvalid(String),
    #[error("a node cannot co-sign its own receipt")]
    SelfCoSign,
    #[error("co-sign request id does not match its signed contents")]
    RequestIdMismatch,
    #[error("co-sign request signature is malformed or does not verify")]
    BadSignature,
    #[error("co-sign request nonce is malformed")]
    BadNonce,
}

/// Why a co-signed receipt is *not* network-verified. Every variant
/// is a fail-closed refusal; there is no partial credit.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CoSignVerifyError {
    #[error("co-signed receipt version is unsupported")]
    UnsupportedVersion,
    #[error("co-signed receipt labels are not testnet/not-paid/not-spendable")]
    LabelMismatch,
    #[error("co-signature is not yet valid")]
    NotYetValid,
    #[error("co-signature has expired")]
    Expired,
    #[error("co-signer id does not derive from the co-signer public key")]
    CoSignerIdMismatch,
    #[error("co-signer is the contributor; self co-signing is not network verification")]
    SelfCoSign,
    #[error("embedded receipt is not a self-signed local receipt")]
    ReceiptNotSelfSigned,
    #[error("embedded receipt does not verify: {0}")]
    ReceiptInvalid(String),
    #[error("embedded certificate does not name the co-signer or is not active")]
    CertificateMismatch,
    #[error("embedded certificate is not founder-signed by the registry founder or the co-signer")]
    CertificateForged,
    #[error("co-signer is not an approved (enrolled) verifier in this registry")]
    CoSignerNotApproved,
    #[error("co-signer was approved but has been retired")]
    CoSignerRetired,
    #[error("co-signer certificate has expired (or predates certificate expiry); founder renewal required")]
    CoSignerCertificateExpired,
    #[error("co-signer certificate is not yet valid")]
    CoSignerCertificateNotYetValid,
    #[error("co-sign id does not match its signed contents")]
    CoSignIdMismatch,
    #[error("co-signature is malformed or does not verify")]
    BadSignature,
    #[error("this accrual entry already has a co-signed receipt")]
    AlreadyCoSigned,
    #[error("co-signed receipt store is full (max {MAX_COSIGNED_RECEIPTS})")]
    StoreFull,
}

/// Machine-readable refusal reason, signed into every rejection so
/// the contributor can distinguish replay from non-approval without
/// trusting unsigned transport errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoSignRejectReason {
    RequestInvalid,
    RequestExpired,
    ReceiptInvalid,
    RequesterMismatch,
    WrongTargetVerifier,
    SelfCoSignForbidden,
    VerifierPending,
    VerifierRejected,
    VerifierNotApproved,
    VerifierRetired,
    VerifierCertificateExpired,
    VerifierCertificateInvalid,
    ReplayedRequest,
    AlreadyCoSigned,
    ServiceFull,
}

impl CoSignRejectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            CoSignRejectReason::RequestInvalid => "request_invalid",
            CoSignRejectReason::RequestExpired => "request_expired",
            CoSignRejectReason::ReceiptInvalid => "receipt_invalid",
            CoSignRejectReason::RequesterMismatch => "requester_mismatch",
            CoSignRejectReason::WrongTargetVerifier => "wrong_target_verifier",
            CoSignRejectReason::SelfCoSignForbidden => "self_co_sign_forbidden",
            CoSignRejectReason::VerifierPending => "verifier_pending",
            CoSignRejectReason::VerifierRejected => "verifier_rejected",
            CoSignRejectReason::VerifierNotApproved => "verifier_not_approved",
            CoSignRejectReason::VerifierRetired => "verifier_retired",
            CoSignRejectReason::VerifierCertificateExpired => "verifier_certificate_expired",
            CoSignRejectReason::VerifierCertificateInvalid => "verifier_certificate_invalid",
            CoSignRejectReason::ReplayedRequest => "replayed_request",
            CoSignRejectReason::AlreadyCoSigned => "already_co_signed",
            CoSignRejectReason::ServiceFull => "service_full",
        }
    }
}

/// A contributor's signed ask for a remote verifier to co-sign its
/// self-signed receipt. Bound to one target verifier, one nonce and
/// a ten-minute window; the receipt travels inside so the verifier
/// re-derives every amount itself.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoSignRequest {
    pub version: u16,
    /// blake3 of the canonical unsigned bytes, hex.
    pub request_id: String,
    /// 16 random bytes, hex; makes each ask unique for replay checks.
    pub nonce: String,
    pub receipt: ContributionReceipt,
    /// Requesting contributor AWE id, hex; equals `receipt.node`.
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

impl CoSignRequest {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(640);
        out.extend_from_slice(REQUEST_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.nonce,
            &self.receipt.receipt_id,
            &self.receipt.entry_id,
            &self.requester,
            &self.requester_public_key,
            &self.target_verifier,
            &self.target_verifier_public_key,
            &self.network,
            &self.payout_status,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        // The full receipt signing bytes are bound, not just its id,
        // so no receipt field can be swapped under a valid request.
        push_len_prefixed(&mut out, &self.receipt.signing_bytes());
        push_len_prefixed(&mut out, self.receipt.signature.as_bytes());
        out.extend_from_slice(&self.requested_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    fn compute_request_id(&self) -> String {
        hex::encode(blake3::hash(&self.signing_bytes()).as_bytes())
    }

    /// Build and sign a request. Refuses anything that is not this
    /// node's own valid self-signed receipt, and self-targeting.
    pub fn create(
        contributor: &Identity,
        receipt: ContributionReceipt,
        target_verifier_public_key: &[u8; 32],
        nonce: &[u8; 16],
        now_unix: u64,
    ) -> Result<Self, CoSignError> {
        if receipt.verifier_kind != VerifierKind::SelfLocalUnapproved {
            return Err(CoSignError::ReceiptNotSelfSigned);
        }
        if receipt.node != contributor.public.awe_id.to_hex() {
            return Err(CoSignError::RequesterNotContributor);
        }
        if *target_verifier_public_key == contributor.public.public_key {
            return Err(CoSignError::SelfCoSign);
        }
        receipt
            .verify(&contributor.public.public_key, now_unix)
            .map_err(|error| CoSignError::ReceiptInvalid(error.to_string()))?;
        let mut request = Self {
            version: COSIGN_VERSION,
            request_id: String::new(),
            nonce: hex::encode(nonce),
            receipt,
            requester: contributor.public.awe_id.to_hex(),
            requester_public_key: hex::encode(contributor.public.public_key),
            target_verifier: AweId::from_public_key(target_verifier_public_key).to_hex(),
            target_verifier_public_key: hex::encode(target_verifier_public_key),
            network: NETWORK_LABEL.to_string(),
            payout_status: PAYOUT_STATUS.to_string(),
            is_spendable_balance: false,
            requested_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(COSIGN_REQUEST_TTL_SECS),
            signature: String::new(),
        };
        request.request_id = request.compute_request_id();
        request.signature = hex::encode(contributor.sign(&request.signing_bytes()));
        Ok(request)
    }

    /// Fail-closed validation at time `now`: labels, window, id
    /// derivation, requester/contributor binding, the embedded
    /// receipt re-verified pinned to the requester key (labels,
    /// breakdown re-derivation and self signature included), the
    /// content id, and the requester signature.
    pub fn verify(&self, now_unix: u64) -> Result<(), CoSignError> {
        if self.version != COSIGN_VERSION {
            return Err(CoSignError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != PAYOUT_STATUS
            || self.is_spendable_balance
        {
            return Err(CoSignError::LabelMismatch);
        }
        if self.requested_at_unix > now_unix.saturating_add(COSIGN_CLOCK_SKEW_SECS) {
            return Err(CoSignError::NotYetValid);
        }
        if now_unix > self.expires_at_unix || self.expires_at_unix <= self.requested_at_unix {
            return Err(CoSignError::RequestExpired);
        }
        if hex::decode(&self.nonce).map(|bytes| bytes.len()) != Ok(16) {
            return Err(CoSignError::BadNonce);
        }
        let requester_key =
            decode_key(&self.requester_public_key).ok_or(CoSignError::BadSignature)?;
        if AweId::from_public_key(&requester_key).to_hex() != self.requester {
            return Err(CoSignError::RequesterIdMismatch);
        }
        let target_key =
            decode_key(&self.target_verifier_public_key).ok_or(CoSignError::BadSignature)?;
        if AweId::from_public_key(&target_key).to_hex() != self.target_verifier {
            return Err(CoSignError::TargetIdMismatch);
        }
        if self.target_verifier == self.requester {
            return Err(CoSignError::SelfCoSign);
        }
        if self.receipt.verifier_kind != VerifierKind::SelfLocalUnapproved {
            return Err(CoSignError::ReceiptNotSelfSigned);
        }
        if self.requester != self.receipt.node
            || self.requester_public_key != self.receipt.node_public_key
        {
            return Err(CoSignError::RequesterNotContributor);
        }
        self.receipt
            .verify(&requester_key, now_unix)
            .map_err(|error| CoSignError::ReceiptInvalid(error.to_string()))?;
        if self.request_id != self.compute_request_id() {
            return Err(CoSignError::RequestIdMismatch);
        }
        let signature = decode_signature(&self.signature).ok_or(CoSignError::BadSignature)?;
        if !Identity::verify_strict(&requester_key, &self.signing_bytes(), &signature) {
            return Err(CoSignError::BadSignature);
        }
        Ok(())
    }
}

/// The contributor's self-signed receipt plus a remote verifier's
/// second signature over it, the verifier's enrollment certificate,
/// and the request that produced it. Both signatures and the
/// testnet labels are bound together; neither can be stripped.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoSignedReceipt {
    pub version: u16,
    /// blake3 of the canonical unsigned bytes, hex.
    pub cosign_id: String,
    pub request_id: String,
    pub receipt: ContributionReceipt,
    /// Co-signing verifier AWE id, hex; never the contributor.
    pub co_signer: String,
    pub co_signer_public_key: String,
    /// The co-signer's enrollment certificate as presented by the
    /// verifier node. Evidence, not authority — see module docs.
    pub certificate: VerifierCertificate,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub co_signed_at_unix: u64,
    /// Never later than the receipt's own expiry.
    pub expires_at_unix: u64,
    pub signature: String,
}

impl CoSignedReceipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(768);
        out.extend_from_slice(COSIGN_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.request_id,
            &self.receipt.receipt_id,
            &self.receipt.entry_id,
            &self.receipt.node,
            &self.co_signer,
            &self.co_signer_public_key,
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
        out.extend_from_slice(&self.certificate.founder_signature);
        out.extend_from_slice(&self.co_signed_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    fn compute_cosign_id(&self) -> String {
        hex::encode(blake3::hash(&self.signing_bytes()).as_bytes())
    }

    /// Structural verification without a trust anchor: labels,
    /// window, distinct co-signer, the embedded receipt re-verified
    /// as self-signed, certificate naming the co-signer and active,
    /// content id, and the co-signature pinned to the embedded
    /// co-signer key. Passing this alone is *not* network
    /// verification — use [`Self::verify_network`].
    pub fn verify_co_signature(&self, now_unix: u64) -> Result<(), CoSignVerifyError> {
        if self.version != COSIGN_VERSION {
            return Err(CoSignVerifyError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != PAYOUT_STATUS
            || self.is_spendable_balance
        {
            return Err(CoSignVerifyError::LabelMismatch);
        }
        if self.co_signed_at_unix > now_unix.saturating_add(COSIGN_CLOCK_SKEW_SECS) {
            return Err(CoSignVerifyError::NotYetValid);
        }
        if now_unix > self.expires_at_unix
            || self.expires_at_unix <= self.co_signed_at_unix
            || self.expires_at_unix > self.receipt.expires_at_unix
        {
            return Err(CoSignVerifyError::Expired);
        }
        let co_signer_key =
            decode_key(&self.co_signer_public_key).ok_or(CoSignVerifyError::BadSignature)?;
        if AweId::from_public_key(&co_signer_key).to_hex() != self.co_signer {
            return Err(CoSignVerifyError::CoSignerIdMismatch);
        }
        if self.co_signer == self.receipt.node {
            return Err(CoSignVerifyError::SelfCoSign);
        }
        if self.receipt.verifier_kind != VerifierKind::SelfLocalUnapproved {
            return Err(CoSignVerifyError::ReceiptNotSelfSigned);
        }
        let node_key =
            decode_key(&self.receipt.node_public_key).ok_or(CoSignVerifyError::BadSignature)?;
        self.receipt
            .verify(&node_key, now_unix)
            .map_err(|error| CoSignVerifyError::ReceiptInvalid(error.to_string()))?;
        if self.certificate.public_key != co_signer_key
            || self.certificate.verifier.to_hex() != self.co_signer
            || !self.certificate.is_active_at(self.co_signed_at_unix)
            || self.certificate.enrolled_at_unix > self.co_signed_at_unix
        {
            return Err(CoSignVerifyError::CertificateMismatch);
        }
        if self.cosign_id != self.compute_cosign_id() {
            return Err(CoSignVerifyError::CoSignIdMismatch);
        }
        let signature =
            decode_signature(&self.signature).ok_or(CoSignVerifyError::BadSignature)?;
        if !Identity::verify_strict(&co_signer_key, &self.signing_bytes(), &signature) {
            return Err(CoSignVerifyError::BadSignature);
        }
        Ok(())
    }

    /// The one and only `network_verified` check for a co-signed
    /// receipt: structural verification, the presented certificate
    /// founder-signed by the registry founder or by the co-signer
    /// itself (per-node-founder deployment; a third-party signature
    /// is forged), and — the actual authority — the co-signer
    /// holding an active founder-signed certificate in `registry`.
    /// Pending, rejected, retired, unknown and forged co-signers
    /// all fail closed. Success is still testnet accounting
    /// evidence only: not paid, not spendable.
    pub fn verify_network(
        &self,
        registry: &VerifierRegistry,
        now_unix: u64,
    ) -> Result<(), CoSignVerifyError> {
        self.verify_co_signature(now_unix)?;
        let co_signer_key =
            decode_key(&self.co_signer_public_key).ok_or(CoSignVerifyError::BadSignature)?;
        if !self.certificate.is_valid(registry.founder_public_key())
            && !self.certificate.is_valid(&co_signer_key)
        {
            return Err(CoSignVerifyError::CertificateForged);
        }
        match registry.certificate(&co_signer_key) {
            None => return Err(CoSignVerifyError::CoSignerNotApproved),
            Some(certificate) => match certificate.status_at(now_unix) {
                CertificateStatus::Active => {}
                CertificateStatus::Retired => {
                    return Err(CoSignVerifyError::CoSignerRetired)
                }
                CertificateStatus::Expired | CertificateStatus::LegacyNoExpiry => {
                    return Err(CoSignVerifyError::CoSignerCertificateExpired)
                }
                CertificateStatus::NotYetValid => {
                    return Err(CoSignVerifyError::CoSignerCertificateNotYetValid)
                }
            },
        }
        // is_active_at re-validates the whole registry and the
        // founder signature on its certificate (expiry inside the
        // signed payload), so a tampered registry or a forged
        // registry certificate fails closed here.
        if !registry.is_active_at(&co_signer_key, now_unix) {
            return Err(CoSignVerifyError::CoSignerNotApproved);
        }
        Ok(())
    }

    pub fn is_network_verified(&self, registry: &VerifierRegistry, now_unix: u64) -> bool {
        self.verify_network(registry, now_unix).is_ok()
    }
}

/// A verifier's signed refusal. The contributor can verify *who*
/// refused and *why* instead of trusting an unsigned error string.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoSignRejection {
    pub version: u16,
    pub request_id: String,
    pub receipt_id: String,
    pub verifier: String,
    pub verifier_public_key: String,
    pub reason_code: CoSignRejectReason,
    pub reason: String,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub rejected_at_unix: u64,
    pub signature: String,
}

impl CoSignRejection {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(384);
        out.extend_from_slice(REJECTION_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.request_id,
            &self.receipt_id,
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
        request: &CoSignRequest,
        reason_code: CoSignRejectReason,
        reason: String,
        now_unix: u64,
    ) -> Self {
        let mut rejection = Self {
            version: COSIGN_VERSION,
            request_id: sanitize_id(&request.request_id),
            receipt_id: sanitize_id(&request.receipt.receipt_id),
            verifier: verifier.public.awe_id.to_hex(),
            verifier_public_key: hex::encode(verifier.public.public_key),
            reason_code,
            reason: reason.chars().take(280).collect(),
            network: NETWORK_LABEL.to_string(),
            payout_status: PAYOUT_STATUS.to_string(),
            is_spendable_balance: false,
            rejected_at_unix: now_unix,
            signature: String::new(),
        };
        rejection.signature = hex::encode(verifier.sign(&rejection.signing_bytes()));
        rejection
    }

    /// Verify pinned to the verifier key the contributor addressed.
    /// A rejection signed by anyone else proves nothing.
    pub fn verify(
        &self,
        trusted_verifier_public_key: &[u8; 32],
        now_unix: u64,
    ) -> Result<(), CoSignVerifyError> {
        if self.version != COSIGN_VERSION {
            return Err(CoSignVerifyError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != PAYOUT_STATUS
            || self.is_spendable_balance
        {
            return Err(CoSignVerifyError::LabelMismatch);
        }
        if self.rejected_at_unix > now_unix.saturating_add(COSIGN_CLOCK_SKEW_SECS) {
            return Err(CoSignVerifyError::NotYetValid);
        }
        let verifier_key =
            decode_key(&self.verifier_public_key).ok_or(CoSignVerifyError::BadSignature)?;
        if AweId::from_public_key(&verifier_key).to_hex() != self.verifier {
            return Err(CoSignVerifyError::CoSignerIdMismatch);
        }
        if &verifier_key != trusted_verifier_public_key {
            return Err(CoSignVerifyError::BadSignature);
        }
        let signature =
            decode_signature(&self.signature).ok_or(CoSignVerifyError::BadSignature)?;
        if !Identity::verify_strict(&verifier_key, &self.signing_bytes(), &signature) {
            return Err(CoSignVerifyError::BadSignature);
        }
        Ok(())
    }
}

/// What the verifier side answers: a co-signature, or a signed
/// refusal. There is no silent drop for a well-formed ask.
// Externally tagged on purpose: internally tagged enums buffer
// their content, and serde_json's content buffer cannot carry the
// u128 atom amounts inside a receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoSignOutcome {
    CoSigned(CoSignedReceipt),
    Rejected(CoSignRejection),
}

impl CoSignOutcome {
    pub fn is_co_signed(&self) -> bool {
        matches!(self, CoSignOutcome::CoSigned { .. })
    }
}

/// One message on the receipt co-signing transport stream.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoSignTransportMessage {
    Request(CoSignRequest),
    Outcome(CoSignOutcome),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CoSignTransportError {
    #[error("the co-sign transport message exceeds the maximum size")]
    MessageTooLarge,
    #[error("co-sign transport serialization failed: {0}")]
    Serialization(String),
    #[error("the co-sign transport message is malformed")]
    Malformed,
}

pub fn encode_transport(
    message: &CoSignTransportMessage,
) -> Result<Vec<u8>, CoSignTransportError> {
    let bytes = serde_json::to_vec(message)
        .map_err(|error| CoSignTransportError::Serialization(error.to_string()))?;
    if bytes.len() > MAX_COSIGN_MESSAGE_BYTES {
        return Err(CoSignTransportError::MessageTooLarge);
    }
    Ok(bytes)
}

pub fn decode_transport(bytes: &[u8]) -> Result<CoSignTransportMessage, CoSignTransportError> {
    if bytes.len() > MAX_COSIGN_MESSAGE_BYTES {
        return Err(CoSignTransportError::MessageTooLarge);
    }
    serde_json::from_slice(bytes).map_err(|_| CoSignTransportError::Malformed)
}

/// Verifier-side co-signing state: replay memory and the set of
/// accrual entries this verifier already co-signed. Persistent
/// (serde) so a restart does not reopen the replay window; bounded
/// and fail-closed when full.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoSignService {
    /// request_id -> request expiry, for signature-valid requests.
    seen_requests: BTreeMap<String, u64>,
    /// entry_id -> (request_id, receipt expiry) already co-signed.
    co_signed_entries: BTreeMap<String, (String, u64)>,
}

impl CoSignService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seen_requests(&self) -> usize {
        self.seen_requests.len()
    }

    pub fn co_signed_entries(&self) -> usize {
        self.co_signed_entries.len()
    }

    fn prune(&mut self, now_unix: u64) {
        self.seen_requests
            .retain(|_, expires| *expires >= now_unix);
        self.co_signed_entries
            .retain(|_, (_, expires)| *expires >= now_unix);
    }

    /// Handle one remote co-sign request as `verifier`.
    ///
    /// `registry` is this node's verifier registry (its founder key
    /// is the local trust anchor for the verifier's own enrollment);
    /// `enrollment_book`, when available, distinguishes a pending or
    /// rejected local enrollment from an unknown one. The registry
    /// is the source of truth: an active certificate approves even
    /// if an older book record says otherwise.
    /// `authenticated_sender` is the transport-authenticated sender
    /// AWE id (hex) when the request arrived over the peer
    /// transport; it must equal the requester, so a relayed or
    /// spoofed ask is refused. Pass `None` only for the local HTTP
    /// twin, where the request signature is the binding.
    pub fn handle(
        &mut self,
        request: &CoSignRequest,
        verifier: &Identity,
        registry: &VerifierRegistry,
        enrollment_book: Option<&EnrollmentBook>,
        authenticated_sender: Option<&str>,
        now_unix: u64,
    ) -> CoSignOutcome {
        let reject = |code: CoSignRejectReason, reason: String| {
            CoSignOutcome::Rejected(CoSignRejection::create(
                verifier, request, code, reason, now_unix,
            ))
        };
        // 1. The request and its embedded receipt must fully verify
        //    (labels, amounts re-derived, requester binding, both
        //    signatures) before any state is touched, so a forged
        //    ask cannot burn a genuine request id.
        if let Err(error) = request.verify(now_unix) {
            let code = match error {
                CoSignError::RequestExpired => CoSignRejectReason::RequestExpired,
                CoSignError::ReceiptInvalid(_) | CoSignError::ReceiptNotSelfSigned => {
                    CoSignRejectReason::ReceiptInvalid
                }
                CoSignError::RequesterNotContributor => CoSignRejectReason::RequesterMismatch,
                CoSignError::SelfCoSign => CoSignRejectReason::SelfCoSignForbidden,
                _ => CoSignRejectReason::RequestInvalid,
            };
            return reject(code, error.to_string());
        }
        // 2. Addressed to this verifier, from the contributor itself.
        if request.target_verifier != verifier.public.awe_id.to_hex()
            || request.target_verifier_public_key != hex::encode(verifier.public.public_key)
        {
            return reject(
                CoSignRejectReason::WrongTargetVerifier,
                "co-sign request is addressed to a different verifier".to_string(),
            );
        }
        if request.requester == verifier.public.awe_id.to_hex() {
            return reject(
                CoSignRejectReason::SelfCoSignForbidden,
                "a node cannot co-sign its own receipt".to_string(),
            );
        }
        if let Some(sender) = authenticated_sender {
            if !sender.eq_ignore_ascii_case(&request.requester) {
                return reject(
                    CoSignRejectReason::RequesterMismatch,
                    "transport sender is not the requester named in the signed request"
                        .to_string(),
                );
            }
        }
        // 3. This verifier must itself be enrolled and approved:
        //    an active, founder-signed, unretired certificate in
        //    the local registry. Pending, rejected, retired,
        //    unknown and forged-certificate verifiers co-sign
        //    nothing.
        let certificate = match registry.certificate(&verifier.public.public_key) {
            Some(certificate)
                if matches!(
                    certificate.status_at(now_unix),
                    CertificateStatus::Expired | CertificateStatus::LegacyNoExpiry
                ) =>
            {
                return reject(
                    CoSignRejectReason::VerifierCertificateExpired,
                    "verifier certificate has expired; founder renewal required".to_string(),
                );
            }
            Some(certificate) if certificate.is_active_at(now_unix) => {
                if !certificate.is_valid(registry.founder_public_key())
                    || certificate.enrolled_at_unix > now_unix
                    || !registry.is_active_at(&verifier.public.public_key, now_unix)
                {
                    return reject(
                        CoSignRejectReason::VerifierCertificateInvalid,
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
                    CoSignRejectReason::VerifierCertificateInvalid,
                    "verifier certificate is not yet valid".to_string(),
                );
            }
            Some(_) => {
                return reject(
                    CoSignRejectReason::VerifierRetired,
                    "verifier enrollment has been retired".to_string(),
                );
            }
            None => {
                let (code, reason) = match enrollment_book
                    .and_then(|book| book.latest_for_key(&verifier.public.public_key))
                {
                    Some(record) if record.status == EnrollmentStatus::Pending => (
                        CoSignRejectReason::VerifierPending,
                        "verifier enrollment is pending founder approval; pending confers nothing",
                    ),
                    Some(record) if record.status == EnrollmentStatus::Rejected => (
                        CoSignRejectReason::VerifierRejected,
                        "verifier enrollment was rejected by the founder",
                    ),
                    _ => (
                        CoSignRejectReason::VerifierNotApproved,
                        "verifier is not enrolled/approved in the local registry",
                    ),
                };
                return reject(code, reason.to_string());
            }
        };
        // 4. Replay and double co-signing fail closed. The request
        //    id is recorded only now — after full verification — so
        //    replays of a genuine ask are refused while forgeries
        //    cannot burn ids.
        self.prune(now_unix);
        if self.seen_requests.contains_key(&request.request_id) {
            return reject(
                CoSignRejectReason::ReplayedRequest,
                "co-sign request was already handled; replay refused".to_string(),
            );
        }
        if self
            .co_signed_entries
            .contains_key(&request.receipt.entry_id)
        {
            self.seen_requests
                .insert(request.request_id.clone(), request.expires_at_unix);
            return reject(
                CoSignRejectReason::AlreadyCoSigned,
                "this accrual entry was already co-signed by this verifier".to_string(),
            );
        }
        if self.seen_requests.len() >= MAX_COSIGN_TRACKED
            || self.co_signed_entries.len() >= MAX_COSIGN_TRACKED
        {
            return reject(
                CoSignRejectReason::ServiceFull,
                "co-sign service state is full; refusing new work".to_string(),
            );
        }
        // 5. Co-sign: second signature over the untouched receipt.
        let mut cosigned = CoSignedReceipt {
            version: COSIGN_VERSION,
            cosign_id: String::new(),
            request_id: request.request_id.clone(),
            receipt: request.receipt.clone(),
            co_signer: verifier.public.awe_id.to_hex(),
            co_signer_public_key: hex::encode(verifier.public.public_key),
            certificate,
            network: NETWORK_LABEL.to_string(),
            payout_status: PAYOUT_STATUS.to_string(),
            is_spendable_balance: false,
            co_signed_at_unix: now_unix,
            expires_at_unix: request.receipt.expires_at_unix,
            signature: String::new(),
        };
        cosigned.cosign_id = cosigned.compute_cosign_id();
        cosigned.signature = hex::encode(verifier.sign(&cosigned.signing_bytes()));
        self.seen_requests
            .insert(request.request_id.clone(), request.expires_at_unix);
        self.co_signed_entries.insert(
            request.receipt.entry_id.clone(),
            (request.request_id.clone(), request.receipt.expires_at_unix),
        );
        CoSignOutcome::CoSigned(cosigned)
    }
}

/// Bounded, persistent (serde) store of co-signed receipts held by
/// the contributor. Import requires full network verification
/// against the contributor's registry; one entry co-signs once.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoSignedReceiptStore {
    cosigned: Vec<CoSignedReceipt>,
}

impl CoSignedReceiptStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cosigned(&self) -> &[CoSignedReceipt] {
        &self.cosigned
    }

    pub fn for_entry(&self, entry_id: &str) -> Option<&CoSignedReceipt> {
        self.cosigned
            .iter()
            .find(|item| item.receipt.entry_id == entry_id)
    }

    pub fn import_network_verified(
        &mut self,
        cosigned: CoSignedReceipt,
        registry: &VerifierRegistry,
        now_unix: u64,
    ) -> Result<(), CoSignVerifyError> {
        cosigned.verify_network(registry, now_unix)?;
        if self.for_entry(&cosigned.receipt.entry_id).is_some() {
            return Err(CoSignVerifyError::AlreadyCoSigned);
        }
        if self.cosigned.len() >= MAX_COSIGNED_RECEIPTS {
            return Err(CoSignVerifyError::StoreFull);
        }
        self.cosigned.push(cosigned);
        Ok(())
    }
}

/// Honest trust level of one receipt, optionally with its co-signed
/// counterpart. Only `NetworkEnrolled` and `RemoteCoSigned` can be
/// network-verified, and only when the registry check passes now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptTrustLevel {
    SelfSignedLocal,
    NetworkEnrolled,
    RemoteCoSigned,
    Unverified,
}

impl ReceiptTrustLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReceiptTrustLevel::SelfSignedLocal => "self_signed_local",
            ReceiptTrustLevel::NetworkEnrolled => "network_enrolled",
            ReceiptTrustLevel::RemoteCoSigned => "remote_co_signed",
            ReceiptTrustLevel::Unverified => "unverified",
        }
    }
}

/// Classify a receipt for display/API annotation. Returns the trust
/// level, whether it is network-verified *right now* against
/// `registry`, and the refusal reason when it is not. A co-signed
/// artifact only counts when it attests this exact receipt.
pub fn classify_receipt_trust(
    receipt: &ContributionReceipt,
    cosigned: Option<&CoSignedReceipt>,
    registry: Option<&VerifierRegistry>,
    now_unix: u64,
) -> (ReceiptTrustLevel, bool, Option<String>) {
    let Some(registry) = registry else {
        let level = if receipt.verifier_kind == VerifierKind::SelfLocalUnapproved {
            ReceiptTrustLevel::SelfSignedLocal
        } else {
            ReceiptTrustLevel::Unverified
        };
        return (
            level,
            false,
            Some("verifier registry unavailable; failing closed".to_string()),
        );
    };
    if receipt.verifier_kind == VerifierKind::NetworkEnrolled {
        return match receipt.verify_network(registry, now_unix) {
            Ok(()) => (ReceiptTrustLevel::NetworkEnrolled, true, None),
            Err(error) => (
                ReceiptTrustLevel::Unverified,
                false,
                Some(error.to_string()),
            ),
        };
    }
    if let Some(cosigned) = cosigned {
        if cosigned.receipt.receipt_id == receipt.receipt_id
            && cosigned.receipt.entry_id == receipt.entry_id
        {
            return match cosigned.verify_network(registry, now_unix) {
                Ok(()) => (ReceiptTrustLevel::RemoteCoSigned, true, None),
                Err(error) => (
                    ReceiptTrustLevel::SelfSignedLocal,
                    false,
                    Some(error.to_string()),
                ),
            };
        }
    }
    (
        ReceiptTrustLevel::SelfSignedLocal,
        false,
        Some(
            "receipt is self-signed locally (self_local_unapproved), not network-verified"
                .to_string(),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contribution_accounting::{
        AccrualRates, ContributionLedger, ContributionMeasurement, GIB,
    };
    use crate::contribution_receipt::ContributionReceipt;
    use crate::identity::Username;
    use crate::verifier_enrollment::EnrollmentRequest;

    fn identity(name: &str) -> Identity {
        Identity::generate(Username::new(name).unwrap())
    }

    fn self_receipt(node: &Identity) -> ContributionReceipt {
        let mut ledger = ContributionLedger::new();
        let entry = ledger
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
            .unwrap();
        ContributionReceipt::issue(
            &entry,
            &node.public.public_key,
            node,
            VerifierKind::SelfLocalUnapproved,
            6_000,
        )
        .unwrap()
    }

    fn request(
        node: &Identity,
        verifier: &Identity,
        nonce: u8,
        now: u64,
    ) -> CoSignRequest {
        CoSignRequest::create(
            node,
            self_receipt(node),
            &verifier.public.public_key,
            &[nonce; 16],
            now,
        )
        .unwrap()
    }

    /// Founder approves `verifier` in a fresh registry (the shared
    /// trust anchor both sides check against in these tests).
    fn approved_registry(founder: &Identity, verifier: &Identity) -> VerifierRegistry {
        let mut registry = VerifierRegistry::install(founder, 0);
        registry.enroll(founder, verifier, 100).unwrap();
        registry
    }

    fn co_signed(outcome: CoSignOutcome) -> CoSignedReceipt {
        match outcome {
            CoSignOutcome::CoSigned(cosigned_receipt) => cosigned_receipt,
            CoSignOutcome::Rejected(rejection) => {
                panic!("expected co-signature, got rejection: {rejection:?}")
            }
        }
    }

    fn rejected(outcome: CoSignOutcome) -> CoSignRejection {
        match outcome {
            CoSignOutcome::Rejected(rejection) => rejection,
            CoSignOutcome::CoSigned { .. } => panic!("expected rejection, got co-signature"),
        }
    }

    #[test]
    fn approved_remote_verifier_co_signs_and_network_verifies() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let req = request(&node, &verifier, 1, 6_100);
        assert_eq!(req.network, "testnet");
        assert_eq!(req.payout_status, "accrued_testnet_only_not_paid");
        assert!(!req.is_spendable_balance);
        let mut service = CoSignService::new();
        let cosigned = co_signed(service.handle(
            &req,
            &verifier,
            &registry,
            None,
            Some(&node.public.awe_id.to_hex()),
            6_110,
        ));
        // Original self signature preserved, second signature added,
        // labels still testnet/not-paid/not-spendable.
        assert_eq!(cosigned.receipt, req.receipt);
        assert_eq!(cosigned.receipt.verifier_kind, VerifierKind::SelfLocalUnapproved);
        assert_eq!(cosigned.co_signer, verifier.public.awe_id.to_hex());
        assert_eq!(cosigned.network, "testnet");
        assert_eq!(cosigned.payout_status, "accrued_testnet_only_not_paid");
        assert!(!cosigned.is_spendable_balance);
        assert_eq!(cosigned.verify_network(&registry, 6_120), Ok(()));
        assert!(cosigned.is_network_verified(&registry, 6_120));
        // Trust classification distinguishes self vs remote co-signed.
        let (level, verified, _) =
            classify_receipt_trust(&req.receipt, None, Some(&registry), 6_120);
        assert_eq!(level, ReceiptTrustLevel::SelfSignedLocal);
        assert!(!verified);
        let (level, verified, reason) =
            classify_receipt_trust(&req.receipt, Some(&cosigned), Some(&registry), 6_120);
        assert_eq!(level, ReceiptTrustLevel::RemoteCoSigned);
        assert!(verified);
        assert_eq!(reason, None);
        // Serde round-trip (persisted/transport form) still verifies.
        let restored: CoSignedReceipt =
            serde_json::from_slice(&serde_json::to_vec(&cosigned).unwrap()).unwrap();
        assert_eq!(restored.verify_network(&registry, 6_120), Ok(()));
        // Transport codec round-trips and bounds size.
        let bytes = encode_transport(&CoSignTransportMessage::Request(req)).unwrap();
        assert!(matches!(
            decode_transport(&bytes).expect("transport round-trip"),
            CoSignTransportMessage::Request(..)
        ));
        assert_eq!(
            decode_transport(&vec![0u8; MAX_COSIGN_MESSAGE_BYTES + 1]),
            Err(CoSignTransportError::MessageTooLarge)
        );
    }

    #[test]
    fn replay_and_second_co_sign_for_same_entry_are_refused() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let mut service = CoSignService::new();
        let req = request(&node, &verifier, 1, 6_100);
        assert!(service
            .handle(&req, &verifier, &registry, None, None, 6_110)
            .is_co_signed());
        // Exact replay of the same signed request.
        let rejection = rejected(service.handle(&req, &verifier, &registry, None, None, 6_120));
        assert_eq!(rejection.reason_code, CoSignRejectReason::ReplayedRequest);
        assert_eq!(
            rejection.verify(&verifier.public.public_key, 6_120),
            Ok(())
        );
        // A fresh request for the same entry is also refused: one
        // period gets one co-signature from this verifier.
        let fresh = request(&node, &verifier, 2, 6_130);
        let rejection =
            rejected(service.handle(&fresh, &verifier, &registry, None, None, 6_140));
        assert_eq!(rejection.reason_code, CoSignRejectReason::AlreadyCoSigned);
        // Replay memory survives serialization (restart).
        let restored: CoSignService =
            serde_json::from_slice(&serde_json::to_vec(&service).unwrap()).unwrap();
        assert_eq!(restored.seen_requests(), service.seen_requests());
        assert_eq!(restored.co_signed_entries(), 1);
    }

    #[test]
    fn pending_rejected_unknown_and_retired_verifiers_co_sign_nothing() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let req = request(&node, &verifier, 1, 6_100);
        // Unknown: empty registry, no book.
        let registry = VerifierRegistry::install(&founder, 0);
        let mut service = CoSignService::new();
        let rejection =
            rejected(service.handle(&req, &verifier, &registry, None, None, 6_110));
        assert_eq!(rejection.reason_code, CoSignRejectReason::VerifierNotApproved);
        // Pending: candidate-signed request submitted, not approved.
        let mut book = EnrollmentBook::new();
        book.submit(
            EnrollmentRequest::create(&verifier, 6_000),
            Some(&registry),
            6_000,
        )
        .unwrap();
        let rejection = rejected(service.handle(
            &req,
            &verifier,
            &registry,
            Some(&book),
            None,
            6_110,
        ));
        assert_eq!(rejection.reason_code, CoSignRejectReason::VerifierPending);
        // Rejected by the founder.
        let request_id = book.records()[0].request.request_id.clone();
        book.reject(&request_id, &founder, &registry, "not ready", 6_050)
            .unwrap();
        let rejection = rejected(service.handle(
            &req,
            &verifier,
            &registry,
            Some(&book),
            None,
            6_110,
        ));
        assert_eq!(rejection.reason_code, CoSignRejectReason::VerifierRejected);
        // Approved then retired.
        let mut registry = approved_registry(&founder, &verifier);
        registry
            .retire(&founder, &verifier.public.public_key, 6_080)
            .unwrap();
        let rejection =
            rejected(service.handle(&req, &verifier, &registry, None, None, 6_110));
        assert_eq!(rejection.reason_code, CoSignRejectReason::VerifierRetired);
        // None of the refusals recorded replay/entry state.
        assert_eq!(service.seen_requests(), 0);
        assert_eq!(service.co_signed_entries(), 0);
    }

    #[test]
    fn self_wrong_target_and_sender_mismatch_are_refused() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let other = identity("other-verifier");
        let registry = approved_registry(&founder, &verifier);
        let mut service = CoSignService::new();
        // Self co-signing cannot even be constructed…
        assert_eq!(
            CoSignRequest::create(
                &node,
                self_receipt(&node),
                &node.public.public_key,
                &[1; 16],
                6_100,
            ),
            Err(CoSignError::SelfCoSign)
        );
        // …and a request addressed to another verifier is refused
        // by this one, signed.
        let req = request(&node, &other, 1, 6_100);
        let rejection =
            rejected(service.handle(&req, &verifier, &registry, None, None, 6_110));
        assert_eq!(
            rejection.reason_code,
            CoSignRejectReason::WrongTargetVerifier
        );
        // Transport sender must be the signed requester.
        let req = request(&node, &verifier, 2, 6_100);
        let rejection = rejected(service.handle(
            &req,
            &verifier,
            &registry,
            None,
            Some(&other.public.awe_id.to_hex()),
            6_110,
        ));
        assert_eq!(rejection.reason_code, CoSignRejectReason::RequesterMismatch);
    }

    #[test]
    fn forged_tampered_and_expired_requests_are_refused() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let attacker = identity("attacker");
        let registry = approved_registry(&founder, &verifier);
        let mut service = CoSignService::new();
        // Attacker re-signs the request with their own key.
        let mut forged = request(&node, &verifier, 1, 6_100);
        forged.signature = hex::encode(attacker.sign(&forged.signing_bytes()));
        let rejection =
            rejected(service.handle(&forged, &verifier, &registry, None, None, 6_110));
        assert_eq!(rejection.reason_code, CoSignRejectReason::RequestInvalid);
        // Tampered receipt amounts inside a genuine request.
        let mut tampered = request(&node, &verifier, 2, 6_100);
        tampered.receipt.breakdown.total_atoms += 1;
        let rejection =
            rejected(service.handle(&tampered, &verifier, &registry, None, None, 6_110));
        assert_eq!(rejection.reason_code, CoSignRejectReason::ReceiptInvalid);
        // Upgraded labels are refused.
        let mut relabeled = request(&node, &verifier, 3, 6_100);
        relabeled.network = "mainnet".to_string();
        relabeled.is_spendable_balance = true;
        let rejection =
            rejected(service.handle(&relabeled, &verifier, &registry, None, None, 6_110));
        assert_eq!(rejection.reason_code, CoSignRejectReason::RequestInvalid);
        // Expired request window.
        let req = request(&node, &verifier, 4, 6_100);
        let rejection = rejected(service.handle(
            &req,
            &verifier,
            &registry,
            None,
            None,
            req.expires_at_unix + 1,
        ));
        assert_eq!(rejection.reason_code, CoSignRejectReason::RequestExpired);
        // A forged ask never burns the genuine request id: the real
        // request with the same nonce still co-signs afterwards.
        let genuine = request(&node, &verifier, 1, 6_100);
        assert!(service
            .handle(&genuine, &verifier, &registry, None, None, 6_110)
            .is_co_signed());
    }

    #[test]
    fn unapproved_or_forged_co_signer_never_network_verifies() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let attacker = identity("attacker");
        // Verifier co-signs under its own per-node-founder registry
        // (self-enrolled), but the checker's registry never approved
        // it: co-signature is self-consistent, never network-verified.
        let own_registry = approved_registry(&verifier, &verifier);
        let checker_registry = VerifierRegistry::install(&founder, 0);
        let req = request(&node, &verifier, 1, 6_100);
        let mut service = CoSignService::new();
        let cosigned = co_signed(service.handle(
            &req,
            &verifier,
            &own_registry,
            None,
            None,
            6_110,
        ));
        assert_eq!(cosigned.verify_co_signature(6_120), Ok(()));
        assert_eq!(
            cosigned.verify_network(&checker_registry, 6_120),
            Err(CoSignVerifyError::CoSignerNotApproved)
        );
        // Once the checker's founder approves the verifier, the same
        // artifact network-verifies (authority = checker registry).
        let checker_registry = approved_registry(&founder, &verifier);
        assert_eq!(cosigned.verify_network(&checker_registry, 6_120), Ok(()));
        // A certificate signed by a third-party attacker is forged,
        // even with the co-signer approved in the checker registry.
        let mut forged_cert = cosigned.clone();
        forged_cert.certificate.founder_signature =
            attacker.sign(&forged_cert.certificate.signing_bytes());
        // Re-signing the artifact with the verifier key cannot rescue
        // a forged certificate.
        forged_cert.cosign_id = forged_cert.compute_cosign_id();
        forged_cert.signature = hex::encode(verifier.sign(&forged_cert.signing_bytes()));
        assert_eq!(
            forged_cert.verify_network(&checker_registry, 6_120),
            Err(CoSignVerifyError::CertificateForged)
        );
        // Tampering with the co-signed artifact breaks it.
        let mut tampered = cosigned.clone();
        tampered.receipt.bytes_served += 1;
        assert!(tampered.verify_network(&checker_registry, 6_120).is_err());
        let mut relabeled = cosigned.clone();
        relabeled.payout_status = "paid".to_string();
        assert_eq!(
            relabeled.verify_network(&checker_registry, 6_120),
            Err(CoSignVerifyError::LabelMismatch)
        );
        // Expired co-signature (with the receipt) is stale evidence.
        assert_eq!(
            cosigned.verify_network(&checker_registry, cosigned.expires_at_unix + 1),
            Err(CoSignVerifyError::Expired)
        );
        // Retirement in the checker registry revokes verification.
        let mut retired_registry = approved_registry(&founder, &verifier);
        retired_registry
            .retire(&founder, &verifier.public.public_key, 6_150)
            .unwrap();
        assert_eq!(
            cosigned.verify_network(&retired_registry, 6_160),
            Err(CoSignVerifyError::CoSignerRetired)
        );
    }

    #[test]
    fn store_imports_only_network_verified_once_per_entry() {
        let founder = identity("founder");
        let node = identity("contributor");
        let verifier = identity("verifier");
        let registry = approved_registry(&founder, &verifier);
        let req = request(&node, &verifier, 1, 6_100);
        let mut service = CoSignService::new();
        let cosigned = co_signed(service.handle(
            &req,
            &verifier,
            &registry,
            None,
            None,
            6_110,
        ));
        let mut store = CoSignedReceiptStore::new();
        // Unapproved checker registry imports nothing.
        let empty = VerifierRegistry::install(&founder, 0);
        assert_eq!(
            store.import_network_verified(cosigned.clone(), &empty, 6_120),
            Err(CoSignVerifyError::CoSignerNotApproved)
        );
        assert!(store.cosigned().is_empty());
        store
            .import_network_verified(cosigned.clone(), &registry, 6_120)
            .unwrap();
        assert_eq!(
            store.for_entry(&req.receipt.entry_id),
            Some(&cosigned)
        );
        assert_eq!(
            store.import_network_verified(cosigned, &registry, 6_130),
            Err(CoSignVerifyError::AlreadyCoSigned)
        );
        let restored: CoSignedReceiptStore =
            serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
        assert_eq!(restored, store);
    }
}
