//! Emit a real cross-program enrollment exchange result to stdout:
//! AWENET holder invite -> AWEOS bundle consent -> account-root
//! countersigned manifest with AWENET + AWEOS enrolled in ONE
//! manifest (AWE_OS_Cellkernel / 33ID- honestly missing).
//!
//! Fresh Ed25519 keys are generated and discarded after printing —
//! a conformance/demo producer, not a persisted account. The AWEOS
//! announcement is signed here with the device key exactly as the
//! AWEOS producer emits it; in production the bundle comes from
//! AWEOS `enrollment-bundle` and the invite/holder enrollment from
//! this node's account root. Status is `linked-local-only`;
//! approved: 0; not authentication. Validate:
//! `cargo run -p awep2p-core --example emit_enrollment_exchange |
//!   node <33ID->/tools/account-aggregation-check.mjs /dev/stdin`

use awep2p_core::account_aggregation::{
    assemble_account_manifest, create_awenet_invite_with_holder, create_enrollment_bundle,
};
use awep2p_core::identity::{Identity, Username};
use awep2p_core::peer_identity::{
    base64url_nopad, identity_id_for, iso8601_utc, ANNOUNCEMENT_NOTE,
};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64;
    let account_root =
        Identity::generate(Username::new("account-root".to_string()).unwrap());
    let peer = Identity::generate(Username::new("awenet-peer".to_string()).unwrap());
    let aweos = Identity::generate(Username::new("aweos-device".to_string()).unwrap());

    // AWEOS announcement covering the invite window (announced first).
    let identity_id = identity_id_for(&aweos.public.public_key);
    let mut raw_nonce = [0u8; 32];
    // Deterministic demo nonce is fine here: keys are fresh per run.
    raw_nonce[..8].copy_from_slice(&(now as u64).to_be_bytes());
    let nonce = base64url_nopad(&raw_nonce);
    let payload = [
        "33id-peer-announcement-v1".to_string(),
        identity_id.clone(),
        "AWEOS".to_string(),
        "aweos-device".to_string(),
        "local-unapproved".to_string(),
        nonce.clone(),
        "aweos-device".to_string(),
        (now - 60).to_string(),
        (now + 3600).to_string(),
    ]
    .join("\n");
    let announcement = serde_json::json!({
        "version": 1,
        "kind": "33id-peer-identity-announcement",
        "algorithm": "Ed25519",
        "identityId": identity_id,
        "publicKey": base64url_nopad(&aweos.public.public_key),
        "project": "AWEOS",
        "subjectKind": "aweos-device",
        "status": "local-unapproved",
        "capabilities": ["aweos-device"],
        "nonce": nonce,
        "issuedAt": iso8601_utc(now - 60),
        "expiresAt": iso8601_utc(now + 3600),
        "issuedAtEpoch": now - 60,
        "expiresAtEpoch": now + 3600,
        "signature": base64url_nopad(&aweos.sign(payload.as_bytes())),
        "note": ANNOUNCEMENT_NOTE,
    });

    let (invite, holder) =
        create_awenet_invite_with_holder(&account_root, &peer, "AWEOS", &["storage"], now, 1800)
            .expect("invite must succeed with fresh keys");
    let bundle = create_enrollment_bundle(&aweos, &announcement, &invite, now)
        .expect("bundle must succeed for a covering announcement");
    let manifest = assemble_account_manifest(&account_root, &invite, &bundle, &[holder], now)
        .expect("assemble must succeed for a valid bundle");
    println!("{}", serde_json::to_string_pretty(&manifest).unwrap());
}
