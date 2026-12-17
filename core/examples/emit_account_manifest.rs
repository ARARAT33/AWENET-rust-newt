//! Emit a real signed 33ID account-aggregation manifest v1 to stdout.
//!
//! Generates a fresh account root key and AWENET peer key (real
//! Ed25519, discarded after printing — this is a conformance/demo
//! producer, not a persisted account), enrolls the peer under the
//! root, and prints exactly one manifest object, the body shape of
//! `GET /api/account/aggregation`. Status is `linked-local-only`;
//! AWEOS / AWE_OS_Cellkernel / 33ID- are honestly missing. Validate:
//! `cargo run -p awep2p-core --example emit_account_manifest |
//!   node <33ID->/tools/account-aggregation-check.mjs /dev/stdin`
//! (or redirect to a file first). Approved: 0; not authentication.

use awep2p_core::account_aggregation::build_awenet_account_manifest;
use awep2p_core::identity::{Identity, Username};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64;
    let account_root = Identity::generate(Username::new("account-root".to_string()).unwrap());
    let peer = Identity::generate(Username::new("awenet-peer".to_string()).unwrap());
    let manifest =
        build_awenet_account_manifest(&account_root, &peer, &["relay"], now, 3600)
            .expect("manifest build must succeed with fresh keys");
    println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
}
