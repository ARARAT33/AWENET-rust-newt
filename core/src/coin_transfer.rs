//! Wallet-to-wallet transfer of accrued *testnet* coin atoms: the
//! payment-means slice on top of measured contribution accrual
//! (see [`crate::contribution_accounting`]).
//!
//! Model: a wallet's available testnet atoms are exactly
//! `accrued (measured contribution) + received (imported signed
//! transfer receipts) - sent (signed transfer receipts issued)`.
//! Sending debits the sender immediately and produces an
//! Ed25519-signed [`TransferReceipt`]; the receiving wallet credits
//! itself only by importing that receipt, which re-verifies the
//! sender signature and labels before anything is recorded. There
//! is no other source of atoms: a transfer can never mint, never
//! overdraw, and never make a balance negative.
//!
//! Honesty contract:
//! - Every receipt carries `network: "testnet"`,
//!   `payout_status: "testnet_transfer_only_not_paid"` and
//!   `is_spendable_balance: false` *inside the signed bytes*, so the
//!   labels cannot be stripped or upgraded after signing. A testnet
//!   transfer is accounting between local ledgers — it is not a
//!   payout, not ONECOIN, and not spendable anywhere.
//! - Balance checks fail closed: insufficient available atoms, a
//!   zero amount, a self-transfer, a malformed recipient wallet id,
//!   or a ledger whose sent total exceeds accrued+received (corrupt
//!   or hand-edited state) all refuse and record nothing.
//! - Idempotency / replay protection: the sender supplies an
//!   idempotency key; repeating the same key with the same
//!   parameters returns the original receipt without a second
//!   debit, and reusing the key with different parameters is
//!   refused. On the receiving side a receipt can be imported at
//!   most once per `transfer_id`, so replaying it never credits
//!   twice. Receipts expire ([`TRANSFER_TTL_SECS`]) so a stale
//!   receipt cannot be imported long after issuance.
//! - The store is bounded ([`MAX_TRANSFERS`]); a full store refuses
//!   new transfers instead of silently dropping signed history
//!   (dropping a sent receipt would resurrect spent atoms).
//! - Trust limit, stated plainly: import verifies the *sender's*
//!   signature, not that the sender really accrued the atoms. A
//!   sender can sign a receipt for atoms it never earned; the
//!   receiving wallet credits testnet accounting only, and network
//!   settlement still requires the verifier path. Nothing here
//!   claims otherwise.

use crate::contribution_accounting::NETWORK_LABEL;
use crate::identity::{AweId, Identity};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard bound on persisted transfer receipts (sent + received).
pub const MAX_TRANSFERS: usize = 10_000;
/// A transfer receipt can be imported for this long after issuance
/// (90 days, same horizon as contribution receipts). After that it
/// is stale evidence; the sender's debit is unaffected.
pub const TRANSFER_TTL_SECS: u64 = 90 * 24 * 60 * 60;
pub const TRANSFER_VERSION: u16 = 1;
/// Payout label carried by every transfer receipt and API response:
/// a testnet ledger movement, not money.
pub const TRANSFER_STATUS: &str = "testnet_transfer_only_not_paid";
/// Longest idempotency key accepted (bytes).
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
/// Longest memo accepted (bytes). The memo is inside the signed
/// bytes, so it is bounded like every other signed field.
pub const MAX_MEMO_LEN: usize = 256;
const SIGNING_DOMAIN: &[u8] = b"AWENET-COIN-TRANSFER/v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TransferError {
    #[error("transfer amount must be greater than zero")]
    ZeroAmount,
    #[error("recipient wallet id is not a 32-byte hex AWE id")]
    InvalidRecipient,
    #[error("cannot transfer to your own wallet")]
    SelfTransfer,
    #[error("idempotency key is empty or longer than {MAX_IDEMPOTENCY_KEY_LEN} bytes")]
    InvalidIdempotencyKey,
    #[error("memo is longer than {MAX_MEMO_LEN} bytes")]
    MemoTooLong,
    #[error(
        "insufficient testnet atoms: available {available}, requested {requested} \
         (transfers never mint and never overdraw)"
    )]
    InsufficientBalance { available: u128, requested: u128 },
    #[error("idempotency key was already used with different transfer parameters")]
    IdempotencyConflict,
    #[error("transfer ledger is inconsistent: sent exceeds accrued plus received")]
    LedgerInconsistent,
    #[error("transfer store is full (max {MAX_TRANSFERS} receipts)")]
    StoreFull,
    #[error("this transfer receipt was already imported")]
    AlreadyImported,
    #[error("transfer receipt is addressed to a different wallet")]
    WrongRecipient,
    #[error("transfer receipt does not verify: {0}")]
    InvalidReceipt(#[from] TransferVerifyError),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TransferVerifyError {
    #[error("unsupported transfer version")]
    UnsupportedVersion,
    #[error("transfer labels are not testnet/not-paid/not-spendable")]
    LabelMismatch,
    #[error("transfer amount is zero")]
    ZeroAmount,
    #[error("sender and recipient wallet are the same")]
    SelfTransfer,
    #[error("recipient wallet id is not a 32-byte hex AWE id")]
    InvalidRecipient,
    #[error("idempotency key or memo exceeds its bound")]
    FieldTooLong,
    #[error("transfer is not yet valid")]
    NotYetValid,
    #[error("transfer receipt has expired")]
    Expired,
    #[error("sender wallet id does not derive from the sender public key")]
    SenderIdMismatch,
    #[error("signature is malformed or does not verify")]
    BadSignature,
}

/// One signed wallet-to-wallet testnet transfer. All hex fields are
/// lowercase hex; `signature` is Ed25519 by the sender over
/// [`TransferReceipt::signing_bytes`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferReceipt {
    pub version: u16,
    /// blake3 of the canonical unsigned bytes, hex. Content address:
    /// any field change changes the id; import replay keys on it.
    pub transfer_id: String,
    /// Sender-supplied idempotency key, inside the signed bytes.
    pub idempotency_key: String,
    /// Sending wallet AWE id, hex.
    pub from_wallet: String,
    pub from_public_key: String,
    /// Receiving wallet AWE id, hex.
    pub to_wallet: String,
    pub amount_testnet_atoms: u128,
    pub memo: String,
    /// Always [`NETWORK_LABEL`], inside the signed bytes.
    pub network: String,
    /// Always [`TRANSFER_STATUS`], inside the signed bytes.
    pub payout_status: String,
    /// Always `false`, inside the signed bytes.
    pub is_spendable_balance: bool,
    /// Sender's available testnet atoms immediately after this
    /// debit, as computed by the sender's ledger at issuance and
    /// bound into the signature as audit evidence. Receivers do not
    /// trust it for their own balance.
    pub sender_available_after_atoms: u128,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A wallet id is exactly a 32-byte AWE id in lowercase hex.
pub fn is_wallet_id(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl TransferReceipt {
    /// Canonical bytes that are signed: domain-separated, fixed-width
    /// big-endian integers, length-prefixed strings. Every field
    /// except `transfer_id` and `signature` is bound (the id is the
    /// hash of these bytes).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(SIGNING_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        for text in [
            &self.idempotency_key,
            &self.from_wallet,
            &self.from_public_key,
            &self.to_wallet,
            &self.memo,
            &self.network,
            &self.payout_status,
        ] {
            push_len_prefixed(&mut out, text.as_bytes());
        }
        out.extend_from_slice(&self.amount_testnet_atoms.to_be_bytes());
        out.extend_from_slice(&self.sender_available_after_atoms.to_be_bytes());
        out.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.push(u8::from(self.is_spendable_balance));
        out
    }

    fn compute_transfer_id(&self) -> String {
        hex::encode(blake3::hash(&self.signing_bytes()).as_bytes())
    }

    /// Verify a receipt standalone at time `now`: labels, bounds,
    /// sender-id derivation from the embedded key, content-address
    /// id, and the Ed25519 signature. This proves the named sender
    /// signed exactly these terms — it does not prove the sender
    /// accrued the atoms (see module docs).
    pub fn verify(&self, now_unix: u64) -> Result<(), TransferVerifyError> {
        if self.version != TRANSFER_VERSION {
            return Err(TransferVerifyError::UnsupportedVersion);
        }
        if self.network != NETWORK_LABEL
            || self.payout_status != TRANSFER_STATUS
            || self.is_spendable_balance
        {
            return Err(TransferVerifyError::LabelMismatch);
        }
        if self.amount_testnet_atoms == 0 {
            return Err(TransferVerifyError::ZeroAmount);
        }
        if !is_wallet_id(&self.to_wallet) {
            return Err(TransferVerifyError::InvalidRecipient);
        }
        if self.from_wallet == self.to_wallet {
            return Err(TransferVerifyError::SelfTransfer);
        }
        if self.idempotency_key.is_empty()
            || self.idempotency_key.len() > MAX_IDEMPOTENCY_KEY_LEN
            || self.memo.len() > MAX_MEMO_LEN
        {
            return Err(TransferVerifyError::FieldTooLong);
        }
        if self.issued_at_unix > now_unix {
            return Err(TransferVerifyError::NotYetValid);
        }
        if now_unix > self.expires_at_unix || self.expires_at_unix <= self.issued_at_unix {
            return Err(TransferVerifyError::Expired);
        }
        let sender_key =
            decode_key(&self.from_public_key).ok_or(TransferVerifyError::BadSignature)?;
        if AweId::from_public_key(&sender_key).to_hex() != self.from_wallet {
            return Err(TransferVerifyError::SenderIdMismatch);
        }
        if self.transfer_id != self.compute_transfer_id() {
            return Err(TransferVerifyError::BadSignature);
        }
        let signature = hex::decode(&self.signature)
            .ok()
            .and_then(|bytes| <[u8; 64]>::try_from(bytes.as_slice()).ok())
            .ok_or(TransferVerifyError::BadSignature)?;
        if !Identity::verify_strict(&sender_key, &self.signing_bytes(), &signature) {
            return Err(TransferVerifyError::BadSignature);
        }
        Ok(())
    }
}

fn decode_key(text: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(text).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Wallet balance derived from accrual + transfer receipts. All
/// values are testnet atoms; `available` is what a new transfer may
/// draw on. Never negative: an inconsistent ledger is an error,
/// not a clamped zero.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletBalance {
    pub accrued_testnet_atoms: u128,
    pub received_testnet_atoms: u128,
    pub sent_testnet_atoms: u128,
    pub available_testnet_atoms: u128,
}

/// Bounded, persistent (serde) store of transfer receipts this
/// wallet issued (debits) and imported (credits). Balances are
/// always re-derived from the receipts plus the accrual total, so
/// there is no separate balance number that could drift or be
/// edited into existence.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferLedger {
    receipts: Vec<TransferReceipt>,
}

impl TransferLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn receipts(&self) -> &[TransferReceipt] {
        &self.receipts
    }

    pub fn sent_atoms(&self, wallet: &str) -> u128 {
        self.receipts
            .iter()
            .filter(|r| r.from_wallet == wallet)
            .fold(0u128, |sum, r| sum.saturating_add(r.amount_testnet_atoms))
    }

    pub fn received_atoms(&self, wallet: &str) -> u128 {
        self.receipts
            .iter()
            .filter(|r| r.to_wallet == wallet)
            .fold(0u128, |sum, r| sum.saturating_add(r.amount_testnet_atoms))
    }

    /// Derive the wallet balance. Fails closed when sent exceeds
    /// accrued+received: that state cannot arise from [`Self::send`]
    /// and means the persisted ledger was tampered with or the
    /// accrual total shrank; either way no transfer may draw on it.
    pub fn balance(
        &self,
        wallet: &str,
        accrued_testnet_atoms: u128,
    ) -> Result<WalletBalance, TransferError> {
        let received = self.received_atoms(wallet);
        let sent = self.sent_atoms(wallet);
        let available = accrued_testnet_atoms
            .checked_add(received)
            .and_then(|total| total.checked_sub(sent))
            .ok_or(TransferError::LedgerInconsistent)?;
        Ok(WalletBalance {
            accrued_testnet_atoms,
            received_testnet_atoms: received,
            sent_testnet_atoms: sent,
            available_testnet_atoms: available,
        })
    }

    /// Send `amount` testnet atoms from `sender`'s wallet to
    /// `to_wallet`, debiting against `accrued_testnet_atoms` (the
    /// sender's measured-accrual total) plus prior receipts.
    /// Returns the signed receipt and whether this call was an
    /// idempotent replay of an earlier identical send (no second
    /// debit). Refuses — recording nothing — on any invalid input
    /// or insufficient available atoms.
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &mut self,
        sender: &Identity,
        to_wallet: &str,
        amount_testnet_atoms: u128,
        idempotency_key: &str,
        memo: &str,
        accrued_testnet_atoms: u128,
        issued_at_unix: u64,
    ) -> Result<(TransferReceipt, bool), TransferError> {
        let from_wallet = sender.public.awe_id.to_hex();
        let to_wallet = to_wallet.trim().to_lowercase();
        if amount_testnet_atoms == 0 {
            return Err(TransferError::ZeroAmount);
        }
        if !is_wallet_id(&to_wallet) {
            return Err(TransferError::InvalidRecipient);
        }
        if to_wallet == from_wallet {
            return Err(TransferError::SelfTransfer);
        }
        if idempotency_key.is_empty() || idempotency_key.len() > MAX_IDEMPOTENCY_KEY_LEN {
            return Err(TransferError::InvalidIdempotencyKey);
        }
        if memo.len() > MAX_MEMO_LEN {
            return Err(TransferError::MemoTooLong);
        }
        // Idempotency before the balance check: a retry of an
        // already-debited send must return the original receipt
        // even if the balance has since dropped below the amount.
        if let Some(existing) = self
            .receipts
            .iter()
            .find(|r| r.from_wallet == from_wallet && r.idempotency_key == idempotency_key)
        {
            if existing.to_wallet == to_wallet
                && existing.amount_testnet_atoms == amount_testnet_atoms
                && existing.memo == memo
            {
                return Ok((existing.clone(), true));
            }
            return Err(TransferError::IdempotencyConflict);
        }
        if self.receipts.len() >= MAX_TRANSFERS {
            return Err(TransferError::StoreFull);
        }
        let balance = self.balance(&from_wallet, accrued_testnet_atoms)?;
        if amount_testnet_atoms > balance.available_testnet_atoms {
            return Err(TransferError::InsufficientBalance {
                available: balance.available_testnet_atoms,
                requested: amount_testnet_atoms,
            });
        }
        let mut receipt = TransferReceipt {
            version: TRANSFER_VERSION,
            transfer_id: String::new(),
            idempotency_key: idempotency_key.to_string(),
            from_wallet,
            from_public_key: hex::encode(sender.public.public_key),
            to_wallet,
            amount_testnet_atoms,
            memo: memo.to_string(),
            network: NETWORK_LABEL.to_string(),
            payout_status: TRANSFER_STATUS.to_string(),
            is_spendable_balance: false,
            sender_available_after_atoms: balance.available_testnet_atoms - amount_testnet_atoms,
            issued_at_unix,
            expires_at_unix: issued_at_unix.saturating_add(TRANSFER_TTL_SECS),
            signature: String::new(),
        };
        receipt.transfer_id = receipt.compute_transfer_id();
        receipt.signature = hex::encode(sender.sign(&receipt.signing_bytes()));
        self.receipts.push(receipt.clone());
        Ok((receipt, false))
    }

    /// Credit this wallet from a receipt another wallet issued.
    /// The receipt must verify, be addressed to `local_wallet`, and
    /// not have been imported before (replay credits nothing).
    /// Returns the stored receipt.
    pub fn import(
        &mut self,
        receipt: TransferReceipt,
        local_wallet: &str,
        now_unix: u64,
    ) -> Result<TransferReceipt, TransferError> {
        receipt.verify(now_unix)?;
        if receipt.to_wallet != local_wallet {
            return Err(TransferError::WrongRecipient);
        }
        if self
            .receipts
            .iter()
            .any(|r| r.transfer_id == receipt.transfer_id)
        {
            return Err(TransferError::AlreadyImported);
        }
        if self.receipts.len() >= MAX_TRANSFERS {
            return Err(TransferError::StoreFull);
        }
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Username;

    fn wallet(name: &str) -> Identity {
        Identity::generate(Username::new(name).unwrap())
    }

    fn send_ok(
        ledger: &mut TransferLedger,
        sender: &Identity,
        to: &Identity,
        amount: u128,
        key: &str,
        accrued: u128,
    ) -> TransferReceipt {
        ledger
            .send(
                sender,
                &to.public.awe_id.to_hex(),
                amount,
                key,
                "test",
                accrued,
                1_000,
            )
            .unwrap()
            .0
    }

    #[test]
    fn send_debits_import_credits_and_receipt_verifies() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut alice_ledger = TransferLedger::new();
        let receipt = send_ok(&mut alice_ledger, &alice, &bob, 400, "k1", 1_000);
        assert_eq!(receipt.network, "testnet");
        assert_eq!(receipt.payout_status, "testnet_transfer_only_not_paid");
        assert!(!receipt.is_spendable_balance);
        assert_eq!(receipt.sender_available_after_atoms, 600);
        receipt.verify(1_000).unwrap();
        let alice_balance = alice_ledger
            .balance(&alice.public.awe_id.to_hex(), 1_000)
            .unwrap();
        assert_eq!(alice_balance.sent_testnet_atoms, 400);
        assert_eq!(alice_balance.available_testnet_atoms, 600);

        let mut bob_ledger = TransferLedger::new();
        bob_ledger
            .import(receipt.clone(), &bob.public.awe_id.to_hex(), 1_000)
            .unwrap();
        let bob_balance = bob_ledger.balance(&bob.public.awe_id.to_hex(), 0).unwrap();
        assert_eq!(bob_balance.received_testnet_atoms, 400);
        assert_eq!(bob_balance.available_testnet_atoms, 400);
        // Bob can forward what he received; no accrual needed and
        // nothing is minted along the way.
        let carol = wallet("carol");
        send_ok(&mut bob_ledger, &bob, &carol, 400, "k2", 0);
        assert_eq!(
            bob_ledger
                .balance(&bob.public.awe_id.to_hex(), 0)
                .unwrap()
                .available_testnet_atoms,
            0
        );
    }

    #[test]
    fn insufficient_balance_refuses_and_records_nothing() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut ledger = TransferLedger::new();
        // Zero accrual: any positive send is refused, never minted.
        assert_eq!(
            ledger.send(&alice, &bob.public.awe_id.to_hex(), 1, "k1", "", 0, 1_000),
            Err(TransferError::InsufficientBalance {
                available: 0,
                requested: 1
            })
        );
        send_ok(&mut ledger, &alice, &bob, 900, "k2", 1_000);
        assert_eq!(
            ledger.send(
                &alice,
                &bob.public.awe_id.to_hex(),
                101,
                "k3",
                "",
                1_000,
                1_000
            ),
            Err(TransferError::InsufficientBalance {
                available: 100,
                requested: 101
            })
        );
        assert_eq!(ledger.receipts().len(), 1);
        assert_eq!(
            ledger
                .balance(&alice.public.awe_id.to_hex(), 1_000)
                .unwrap()
                .available_testnet_atoms,
            100
        );
    }

    #[test]
    fn invalid_sends_are_refused() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut ledger = TransferLedger::new();
        let bob_id = bob.public.awe_id.to_hex();
        assert_eq!(
            ledger.send(&alice, &bob_id, 0, "k", "", 1_000, 1_000),
            Err(TransferError::ZeroAmount)
        );
        assert_eq!(
            ledger.send(&alice, "not-a-wallet", 1, "k", "", 1_000, 1_000),
            Err(TransferError::InvalidRecipient)
        );
        assert_eq!(
            ledger.send(
                &alice,
                &alice.public.awe_id.to_hex(),
                1,
                "k",
                "",
                1_000,
                1_000
            ),
            Err(TransferError::SelfTransfer)
        );
        assert_eq!(
            ledger.send(&alice, &bob_id, 1, "", "", 1_000, 1_000),
            Err(TransferError::InvalidIdempotencyKey)
        );
        assert_eq!(
            ledger.send(&alice, &bob_id, 1, "k", &"x".repeat(257), 1_000, 1_000),
            Err(TransferError::MemoTooLong)
        );
        assert!(ledger.receipts().is_empty());
    }

    #[test]
    fn idempotent_replay_returns_original_without_second_debit() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut ledger = TransferLedger::new();
        let first = send_ok(&mut ledger, &alice, &bob, 1_000, "pay-1", 1_000);
        // Balance is now zero; the identical retry still returns the
        // original receipt instead of an insufficient-balance error.
        let (replay, replayed) = ledger
            .send(
                &alice,
                &bob.public.awe_id.to_hex(),
                1_000,
                "pay-1",
                "test",
                1_000,
                2_000,
            )
            .unwrap();
        assert!(replayed);
        assert_eq!(replay, first);
        assert_eq!(ledger.receipts().len(), 1);
        // Same key, different terms: conflict, nothing recorded.
        assert_eq!(
            ledger.send(
                &alice,
                &bob.public.awe_id.to_hex(),
                999,
                "pay-1",
                "test",
                1_000,
                2_000
            ),
            Err(TransferError::IdempotencyConflict)
        );
        assert_eq!(ledger.receipts().len(), 1);
    }

    #[test]
    fn import_replay_wrong_recipient_and_tamper_are_refused() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let carol = wallet("carol");
        let mut alice_ledger = TransferLedger::new();
        let receipt = send_ok(&mut alice_ledger, &alice, &bob, 400, "k1", 1_000);

        let mut bob_ledger = TransferLedger::new();
        bob_ledger
            .import(receipt.clone(), &bob.public.awe_id.to_hex(), 1_000)
            .unwrap();
        assert_eq!(
            bob_ledger.import(receipt.clone(), &bob.public.awe_id.to_hex(), 1_000),
            Err(TransferError::AlreadyImported)
        );
        assert_eq!(
            bob_ledger
                .balance(&bob.public.awe_id.to_hex(), 0)
                .unwrap()
                .available_testnet_atoms,
            400
        );
        // Addressed to Bob: Carol cannot credit herself with it.
        let mut carol_ledger = TransferLedger::new();
        assert_eq!(
            carol_ledger.import(receipt.clone(), &carol.public.awe_id.to_hex(), 1_000),
            Err(TransferError::WrongRecipient)
        );
        // Tampered amount / upgraded labels break verification.
        let mut tampered = receipt.clone();
        tampered.amount_testnet_atoms = 4_000;
        assert!(matches!(
            bob_ledger.import(tampered, &bob.public.awe_id.to_hex(), 1_000),
            Err(TransferError::InvalidReceipt(_))
        ));
        let mut relabeled = receipt.clone();
        relabeled.network = "mainnet".to_string();
        relabeled.is_spendable_balance = true;
        assert_eq!(
            relabeled.verify(1_000),
            Err(TransferVerifyError::LabelMismatch)
        );
        // Expired receipts cannot be imported late.
        let mut late_ledger = TransferLedger::new();
        assert_eq!(
            late_ledger.import(
                receipt,
                &bob.public.awe_id.to_hex(),
                1_000 + TRANSFER_TTL_SECS + 1
            ),
            Err(TransferError::InvalidReceipt(TransferVerifyError::Expired))
        );
    }

    #[test]
    fn inconsistent_ledger_fails_closed() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut ledger = TransferLedger::new();
        send_ok(&mut ledger, &alice, &bob, 400, "k1", 1_000);
        // Accrual total shrank below what was already sent (tampered
        // or restored state): balance and further sends refuse.
        assert_eq!(
            ledger.balance(&alice.public.awe_id.to_hex(), 100),
            Err(TransferError::LedgerInconsistent)
        );
        assert_eq!(
            ledger.send(&alice, &bob.public.awe_id.to_hex(), 1, "k2", "", 100, 1_000),
            Err(TransferError::LedgerInconsistent)
        );
    }

    #[test]
    fn ledger_persistence_round_trip_keeps_receipts_and_labels() {
        let alice = wallet("alice");
        let bob = wallet("bob");
        let mut ledger = TransferLedger::new();
        send_ok(&mut ledger, &alice, &bob, 400, "k1", 1_000);
        let bytes = serde_json::to_vec(&ledger).unwrap();
        let restored: TransferLedger = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored, ledger);
        restored.receipts()[0].verify(1_000).unwrap();
    }
}
