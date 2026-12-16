//! CSPRNG identifiers for user-visible objects (groups, channels, messages).
//!
//! These IDs were previously derived from `blake3(owner:title:now_unix)`,
//! which is predictable to anyone who knows the owner and title, and
//! collides when the same owner creates two same-titled objects (or sends
//! two messages) within one second. IDs must instead come from the OS
//! CSPRNG and generation must fail closed when entropy is unavailable:
//! callers surface an error rather than minting a guessable ID.

use rand_core::{OsRng, RngCore};
use thiserror::Error;

/// Accepted ID sizes. Below 8 bytes brute force is practical; above 32
/// bytes there is no security benefit for these identifiers.
pub const MIN_RANDOM_ID_BYTES: usize = 8;
pub const MAX_RANDOM_ID_BYTES: usize = 32;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RandomIdError {
    #[error("random id size {0} outside {MIN_RANDOM_ID_BYTES}..={MAX_RANDOM_ID_BYTES} bytes")]
    InvalidSize(usize),
    #[error("OS entropy source unavailable; refusing to mint a predictable id")]
    EntropyUnavailable,
}

/// Fresh hex-encoded CSPRNG identifier of `bytes` random bytes
/// (output is `2 * bytes` lowercase hex characters).
pub fn random_hex_id(bytes: usize) -> Result<String, RandomIdError> {
    if !(MIN_RANDOM_ID_BYTES..=MAX_RANDOM_ID_BYTES).contains(&bytes) {
        return Err(RandomIdError::InvalidSize(bytes));
    }
    let mut buf = vec![0u8; bytes];
    OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|_| RandomIdError::EntropyUnavailable)?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_have_requested_length_and_hex_alphabet() {
        let id = random_hex_id(12).unwrap();
        assert_eq!(id.len(), 24);
        assert!(id
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(random_hex_id(16).unwrap().len(), 32);
    }

    #[test]
    fn repeated_ids_do_not_collide() {
        // The old timestamp derivation collided for same-second duplicates;
        // 256 CSPRNG draws at 96 bits must all be distinct.
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..256 {
            assert!(seen.insert(random_hex_id(12).unwrap()));
        }
    }

    #[test]
    fn out_of_range_sizes_are_rejected() {
        assert_eq!(random_hex_id(0), Err(RandomIdError::InvalidSize(0)));
        assert_eq!(random_hex_id(7), Err(RandomIdError::InvalidSize(7)));
        assert_eq!(random_hex_id(33), Err(RandomIdError::InvalidSize(33)));
    }
}
