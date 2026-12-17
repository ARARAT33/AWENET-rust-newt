//! Standalone verifier for exported AWENET contribution receipts.
//!
//! Usage: awe-receipt-verify <receipts.json> <pinned-verifier-key-hex>
//!        [--now-unix <seconds>]
//!
//! The file may be one receipt object, the GET
//! /api/contribution/receipts response, or a UI export bundle —
//! anything carrying a `receipts` array or a bare receipt. The
//! pinned key is required and must come from a channel independent
//! of the receipt file: verifying against the key embedded in the
//! receipt would prove only self-consistency, never trust. A valid
//! result means signature, testnet/not-paid labels and the accrual
//! breakdown check out against that exact key; it does not prove
//! the key is enrolled in a verifier network and it pays nothing.
//!
//! Exit: 0 every receipt valid, 1 at least one invalid,
//! 2 usage / IO / parse error (nothing was verified).

use awep2p_core::contribution_receipt::ContributionReceipt;
use std::process::ExitCode;

fn receipts_from(value: &serde_json::Value) -> Result<Vec<ContributionReceipt>, String> {
    if let Some(array) = value.get("receipts").and_then(|v| v.as_array()) {
        if array.is_empty() {
            return Err("receipts array is empty: nothing to verify".to_string());
        }
        return array
            .iter()
            .map(|item| {
                serde_json::from_value(item.clone())
                    .map_err(|error| format!("receipt does not parse: {error}"))
            })
            .collect();
    }
    serde_json::from_value(value.clone())
        .map(|receipt| vec![receipt])
        .map_err(|error| format!("file is neither a receipt nor a receipts bundle: {error}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut positional: Vec<&str> = Vec::new();
    let mut now: Option<u64> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--now-unix" => {
                let Some(value) = args.get(index + 1).and_then(|v| v.parse::<u64>().ok()) else {
                    eprintln!("--now-unix requires a unix-seconds value");
                    return ExitCode::from(2);
                };
                now = Some(value);
                index += 2;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: awe-receipt-verify <receipts.json> <pinned-verifier-key-hex> [--now-unix <seconds>]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                positional.push(other);
                index += 1;
            }
        }
    }
    if positional.len() != 2 {
        eprintln!(
            "Usage: awe-receipt-verify <receipts.json> <pinned-verifier-key-hex> [--now-unix <seconds>]"
        );
        return ExitCode::from(2);
    }
    let pinned = hex::decode(positional[1])
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok());
    let Some(pinned) = pinned else {
        eprintln!("pinned verifier key must be 64 hex chars (32 bytes)");
        return ExitCode::from(2);
    };
    let text = match std::fs::read_to_string(positional[0]) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("cannot read {}: {error}", positional[0]);
            return ExitCode::from(2);
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{} is not JSON: {error}", positional[0]);
            return ExitCode::from(2);
        }
    };
    let receipts = match receipts_from(&value) {
        Ok(receipts) => receipts,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let now = now.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let mut all_valid = true;
    for receipt in &receipts {
        match receipt.verify(&pinned, now) {
            Ok(()) => println!(
                "VALID {} verifier_kind={} network={} payout_status={} is_spendable_balance={} network_verified=false enrollment_checked=false",
                receipt.receipt_id,
                receipt.verifier_kind.as_str(),
                receipt.network,
                receipt.payout_status,
                receipt.is_spendable_balance
            ),
            Err(error) => {
                all_valid = false;
                println!("INVALID {}: {error}", receipt.receipt_id);
            }
        }
    }
    if all_valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
