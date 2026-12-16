//! 33ID peer-identity announcement contract v1 (AWENET adoption).
//!
//! Builds the self-signed, expiring announcement defined by 33ID-
//! (`IDENTITY/PEER-IDENTITY-CONTRACT.md`, checked by
//! `tools/peer-identity-check.mjs`): identityId is
//! `"33id:ed25519:" + base64url(SHA-256(raw public key))`, status is
//! always `"local-unapproved"`, and the Ed25519 signature covers the
//! canonical newline payload. An announcement proves key possession
//! only: it is not approval and not account authentication, and this
//! module never emits any other status.

use crate::identity::Identity;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

pub const MAX_TTL_SEC: i64 = 7 * 24 * 3600;
pub const ANNOUNCEMENT_NOTE: &str = "Self-signed identity announcement. local-unapproved: no party has approved this peer/device; this is not authentication of any account.";

/// RFC 4648 base64url without padding (canonical: trailing padding
/// bits are zero by construction).
pub fn base64url_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

pub fn identity_id_for(public_key: &[u8; 32]) -> String {
    format!(
        "33id:ed25519:{}",
        base64url_nopad(&Sha256::digest(public_key))
    )
}

/// ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) for an epoch second, matching
/// the checker's `issuedAt`/`expiresAt` derivation exactly.
pub fn iso8601_utc(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm), proleptic Gregorian.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn valid_capability(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 64
        && c.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && c.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-')
        })
}

/// Build a signed AWENET peer announcement. Fails closed (Err) on a
/// non-positive or over-long TTL or invalid/duplicate capabilities;
/// never emits a status other than `local-unapproved`.
pub fn build_announcement(
    identity: &Identity,
    capabilities: &[&str],
    issued_at_epoch: i64,
    ttl_sec: i64,
) -> Result<serde_json::Value, String> {
    if ttl_sec <= 0 || ttl_sec > MAX_TTL_SEC {
        return Err(format!("ttl must be 1..={MAX_TTL_SEC} seconds"));
    }
    if capabilities.len() > 32 || !capabilities.iter().all(|c| valid_capability(c)) {
        return Err("capabilities must be at most 32 valid capability strings".into());
    }
    let mut sorted: Vec<&str> = capabilities.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err("capabilities must be unique".into());
    }
    let expires_at_epoch = issued_at_epoch
        .checked_add(ttl_sec)
        .ok_or("expiry overflow")?;
    let public_key = identity.public.public_key;
    let identity_id = identity_id_for(&public_key);
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let nonce = base64url_nopad(&nonce);
    // Canonical payload, byte-identical to the 33ID checker's
    // announcementPayload().
    let payload = [
        "33id-peer-announcement-v1".to_string(),
        identity_id.clone(),
        "AWENET".to_string(),
        "awenet-peer".to_string(),
        "local-unapproved".to_string(),
        nonce.clone(),
        capabilities.join(","),
        issued_at_epoch.to_string(),
        expires_at_epoch.to_string(),
    ]
    .join("\n");
    let signature = identity.sign(payload.as_bytes());
    Ok(serde_json::json!({
        "version": 1,
        "kind": "33id-peer-identity-announcement",
        "algorithm": "Ed25519",
        "identityId": identity_id,
        "publicKey": base64url_nopad(&public_key),
        "project": "AWENET",
        "subjectKind": "awenet-peer",
        "status": "local-unapproved",
        "capabilities": capabilities,
        "nonce": nonce,
        "issuedAt": iso8601_utc(issued_at_epoch),
        "expiresAt": iso8601_utc(expires_at_epoch),
        "issuedAtEpoch": issued_at_epoch,
        "expiresAtEpoch": expires_at_epoch,
        "signature": base64url_nopad(&signature),
        "note": ANNOUNCEMENT_NOTE,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Username;

    fn identity() -> Identity {
        Identity::from_secret(
            Username::new("peer-test").unwrap(),
            [7u8; 32],
        )
    }

    #[test]
    fn base64url_and_iso8601_are_canonical() {
        assert_eq!(base64url_nopad(&[]), "");
        assert_eq!(base64url_nopad(&[0xff]), "_w");
        assert_eq!(base64url_nopad(&[0xff, 0xff]), "__8");
        assert_eq!(base64url_nopad(&[0xff, 0xff, 0xff]), "____");
        assert_eq!(base64url_nopad(&[0u8; 32]).len(), 43);
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_767_225_600), "2026-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601_utc(253_402_300_799), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn announcement_is_self_signed_and_local_unapproved() {
        let id = identity();
        let a = build_announcement(&id, &["storage", "messenger"], 1_767_225_600, 3600).unwrap();
        assert_eq!(a["status"], "local-unapproved");
        assert_eq!(a["project"], "AWENET");
        assert_eq!(a["subjectKind"], "awenet-peer");
        assert_eq!(a["identityId"], identity_id_for(&id.public.public_key));
        assert_eq!(a["issuedAt"], "2026-01-01T00:00:00Z");
        assert_eq!(a["expiresAt"], "2026-01-01T01:00:00Z");
        assert_eq!(a["nonce"].as_str().unwrap().len(), 43);
        assert_eq!(a["signature"].as_str().unwrap().len(), 86);
        // Rebuild the canonical payload from the emitted fields and
        // verify the signature against the raw public key, exactly as
        // the 33ID checker does.
        let payload = format!(
            "33id-peer-announcement-v1\n{}\nAWENET\nawenet-peer\nlocal-unapproved\n{}\nstorage,messenger\n1767225600\n1767229200",
            a["identityId"].as_str().unwrap(),
            a["nonce"].as_str().unwrap()
        );
        let sig_b64 = a["signature"].as_str().unwrap();
        let mut sig = [0u8; 64];
        // Decode via the inverse mapping used only in this test.
        let val = |c: u8| -> u8 {
            match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'-' => 62,
                _ => 63,
            }
        };
        let bytes: Vec<u8> = sig_b64.bytes().map(val).collect();
        for (i, chunk) in bytes.chunks(4).enumerate() {
            let n = ((chunk[0] as u32) << 18)
                | ((chunk[1] as u32) << 12)
                | ((*chunk.get(2).unwrap_or(&0) as u32) << 6)
                | *chunk.get(3).unwrap_or(&0) as u32;
            for (j, shift) in [16, 8, 0].iter().enumerate() {
                if i * 3 + j < 64 {
                    sig[i * 3 + j] = (n >> shift) as u8;
                }
            }
        }
        assert!(Identity::verify(
            &id.public.public_key,
            payload.as_bytes(),
            &sig
        ));
    }

    #[test]
    fn announcement_fails_closed_on_bad_ttl_or_capabilities() {
        let id = identity();
        assert!(build_announcement(&id, &[], 0, 0).is_err());
        assert!(build_announcement(&id, &[], 0, MAX_TTL_SEC + 1).is_err());
        assert!(build_announcement(&id, &["Bad Cap"], 0, 60).is_err());
        assert!(build_announcement(&id, &["storage", "storage"], 0, 60).is_err());
        assert!(build_announcement(&id, &["storage"], 0, MAX_TTL_SEC).is_ok());
    }
}
