//! In-tree Reed-Solomon erasure coding for AWENET storage shards.
//!
//! This replaces the external `reed-solomon-erasure` crate, whose
//! transitive dependencies (`lru` 0.7.8, RUSTSEC-2026-0253 unsound;
//! `parking_lot` 0.11 -> `instant` 0.1.13, RUSTSEC-2024-0384
//! unmaintained) could not be fixed by lockfile bumps. See
//! `docs/security/cargo-audit-2026-12-17.md`.
//!
//! Compatibility contract (shards already stored / on the wire):
//!
//! * For `data_shards + parity_shards <= 256` this is byte-for-byte
//!   identical to the previous `reed_solomon_erasure::galois_8`
//!   encoding: same GF(2^8) field (primitive polynomial
//!   x^8+x^4+x^3+x^2+1, i.e. 0x11d, generator 2), same Vandermonde
//!   matrix `V[r][c] = r^c`, systematized as `V * inverse(V_top)`.
//!   Golden-vector tests below pin parity bytes captured from the old
//!   crate before its removal, so existing shards stay readable and
//!   newly written parity is indistinguishable from old parity.
//! * For totals in `257..=MAX_TOTAL_SHARDS` the old crate always
//!   errored (`TooManyShards`), so no stored shards can exist for such
//!   policies. Those policies (including the 450+550=1000
//!   `hyper_sovereign` policy, which previously could not encode at
//!   all) now use GF(2^16) (primitive polynomial
//!   x^16+x^12+x^3+x+1, i.e. 0x1100b, generator 2) with the same
//!   Vandermonde construction over 2-byte little-endian symbols.
//!   Shard lengths must be even on this path; `storage::encode_shards`
//!   rounds the shard length up to even. Nodes running the old code
//!   cannot decode >256-shard policies, but they could never create
//!   or decode them before either, so nothing regresses.
//! * Totals above `MAX_TOTAL_SHARDS` fail closed with an error before
//!   allocating the coding matrix, so a crafted policy/manifest cannot
//!   force unbounded matrix memory or inversion time. The product
//!   policies cap at 1000 shards, well below the limit.

/// Largest total shard count accepted by [`ReedSolomon::new`].
pub const MAX_TOTAL_SHARDS: usize = 4096;

/// Errors returned by erasure coding operations. Callers map these to
/// their own error surface; the variants mirror the failure modes of
/// the previous external crate that storage code relied on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErasureError {
    /// `data_shards == 0`.
    TooFewDataShards,
    /// `parity_shards == 0`.
    TooFewParityShards,
    /// Total shards exceed the field order or [`MAX_TOTAL_SHARDS`].
    TooManyShards,
    /// Fewer than `data_shards` shards are present.
    TooFewShardsPresent,
    /// Shard slice length does not equal the total shard count.
    IncorrectShardCount,
    /// Present shards have inconsistent lengths (or odd length on the
    /// GF(2^16) path, where symbols are 2 bytes).
    IncorrectShardSize,
    /// A present shard is empty.
    EmptyShard,
    /// The coding submatrix could not be inverted. Unreachable for
    /// distinct Vandermonde rows; kept fail-closed instead of panicking.
    SingularMatrix,
}

/// A finite field GF(2^k) usable for Reed-Solomon coding over byte
/// shards. Addition is XOR in both implementations.
pub trait Field {
    /// Field element type (`u8` for GF(2^8), `u16` for GF(2^16)).
    type Elem: Copy + PartialEq + core::fmt::Debug;
    /// Number of field elements; total shards must not exceed this.
    const ORDER: usize;
    /// The `n`-th field element used as a Vandermonde row base.
    /// Callers guarantee `n < ORDER`.
    fn nth(n: usize) -> Self::Elem;
    fn zero() -> Self::Elem;
    fn one() -> Self::Elem;
    fn is_zero(elem: Self::Elem) -> bool;
    fn add(a: Self::Elem, b: Self::Elem) -> Self::Elem;
    fn mul(a: Self::Elem, b: Self::Elem) -> Self::Elem;
    /// `a / b`; callers guarantee `b != 0`.
    fn div(a: Self::Elem, b: Self::Elem) -> Self::Elem;
    /// `elem^n` in the field (with `0^0 == 1`, matching Vandermonde
    /// row 0 of the previous implementation).
    fn exp(elem: Self::Elem, n: usize) -> Self::Elem;
    /// `out[i] ^= coef * input[i]` symbol-wise over byte shards.
    /// `input` and `out` have equal length; on the GF(2^16) path the
    /// length is even and symbols are little-endian `u16`s.
    fn mul_add_bytes(coef: Self::Elem, input: &[u8], out: &mut [u8]);
    /// Whether a shard byte length is valid for this field.
    fn valid_shard_len(len: usize) -> bool;
    /// `dst[i] = add(dst[i], coef * src[i])` over matrix rows. This
    /// is the hot loop of matrix inversion/construction (hundreds of
    /// millions of operations at the 1000-shard policy in debug
    /// builds), so implementations override it with direct table
    /// loops instead of per-element trait calls.
    fn add_mul_row(coef: Self::Elem, src: &[Self::Elem], dst: &mut [Self::Elem]) {
        for (slot, elem) in dst.iter_mut().zip(src) {
            *slot = Self::add(*slot, Self::mul(coef, *elem));
        }
    }
    /// `row[i] *= coef` in place (pivot normalization).
    fn scale_row(coef: Self::Elem, row: &mut [Self::Elem]) {
        for slot in row.iter_mut() {
            *slot = Self::mul(coef, *slot);
        }
    }
}

// ---------------------------------------------------------------------
// GF(2^8): polynomial 0x11d, generator 2 (identical to the field the
// removed `reed-solomon-erasure` crate used, for shard compatibility).
// ---------------------------------------------------------------------

const fn gf8_tables() -> ([u8; 256], [u8; 255]) {
    let mut log = [0u8; 256];
    let mut exp = [0u8; 255];
    let mut value: usize = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = value as u8;
        log[value] = i as u8;
        value <<= 1;
        if value & 0x100 != 0 {
            value ^= 0x11d;
        }
        i += 1;
    }
    (log, exp)
}

static GF8_LOG: [u8; 256] = gf8_tables().0;
static GF8_EXP: [u8; 255] = gf8_tables().1;

/// GF(2^8), byte symbols. Used for total shard counts up to 256.
pub struct Gf8;

impl Field for Gf8 {
    type Elem = u8;
    const ORDER: usize = 256;

    fn nth(n: usize) -> u8 {
        n as u8
    }
    fn zero() -> u8 {
        0
    }
    fn one() -> u8 {
        1
    }
    fn is_zero(elem: u8) -> bool {
        elem == 0
    }
    fn add(a: u8, b: u8) -> u8 {
        a ^ b
    }
    fn mul(a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            let sum = GF8_LOG[a as usize] as usize + GF8_LOG[b as usize] as usize;
            GF8_EXP[if sum >= 255 { sum - 255 } else { sum }]
        }
    }
    fn div(a: u8, b: u8) -> u8 {
        if a == 0 {
            0
        } else {
            debug_assert!(b != 0);
            let diff = GF8_LOG[a as usize] as usize + 255 - GF8_LOG[b as usize] as usize;
            GF8_EXP[if diff >= 255 { diff - 255 } else { diff }]
        }
    }
    fn exp(elem: u8, n: usize) -> u8 {
        if n == 0 {
            1
        } else if elem == 0 {
            0
        } else {
            GF8_EXP[(GF8_LOG[elem as usize] as usize * n) % 255]
        }
    }
    fn mul_add_bytes(coef: u8, input: &[u8], out: &mut [u8]) {
        if coef == 0 {
            return;
        }
        if coef == 1 {
            for (o, i) in out.iter_mut().zip(input) {
                *o ^= i;
            }
            return;
        }
        // Per-coefficient multiplication table: 256 lookups to build,
        // then one lookup per byte regardless of shard length.
        let log_coef = GF8_LOG[coef as usize] as usize;
        let mut table = [0u8; 256];
        for (value, slot) in table.iter_mut().enumerate().skip(1) {
            let sum = log_coef + GF8_LOG[value] as usize;
            *slot = GF8_EXP[if sum >= 255 { sum - 255 } else { sum }];
        }
        for (o, i) in out.iter_mut().zip(input) {
            *o ^= table[*i as usize];
        }
    }
    fn valid_shard_len(_len: usize) -> bool {
        true
    }
    fn add_mul_row(coef: u8, src: &[u8], dst: &mut [u8]) {
        if coef == 0 {
            return;
        }
        if coef == 1 {
            for (slot, elem) in dst.iter_mut().zip(src) {
                *slot ^= elem;
            }
            return;
        }
        let log_coef = GF8_LOG[coef as usize] as usize;
        for (slot, elem) in dst.iter_mut().zip(src) {
            if *elem != 0 {
                let sum = log_coef + GF8_LOG[*elem as usize] as usize;
                *slot ^= GF8_EXP[if sum >= 255 { sum - 255 } else { sum }];
            }
        }
    }
    fn scale_row(coef: u8, row: &mut [u8]) {
        if coef == 1 {
            return;
        }
        if coef == 0 {
            row.iter_mut().for_each(|slot| *slot = 0);
            return;
        }
        let log_coef = GF8_LOG[coef as usize] as usize;
        for slot in row.iter_mut() {
            if *slot != 0 {
                let sum = log_coef + GF8_LOG[*slot as usize] as usize;
                *slot = GF8_EXP[if sum >= 255 { sum - 255 } else { sum }];
            }
        }
    }
}

// ---------------------------------------------------------------------
// GF(2^16): polynomial 0x1100b, generator 2 (order 65535, verified by
// test). Only used for totals above 256, which the previous crate
// rejected, so there is no legacy shard format to match here.
// ---------------------------------------------------------------------

const fn gf16_tables() -> ([u16; 65536], [u16; 65535]) {
    let mut log = [0u16; 65536];
    let mut exp = [0u16; 65535];
    let mut value: usize = 1;
    let mut i = 0;
    while i < 65535 {
        exp[i] = value as u16;
        log[value] = i as u16;
        value <<= 1;
        if value & 0x1_0000 != 0 {
            value ^= 0x1_100b;
        }
        i += 1;
    }
    (log, exp)
}

static GF16_LOG: [u16; 65536] = gf16_tables().0;
static GF16_EXP: [u16; 65535] = gf16_tables().1;

/// GF(2^16), 2-byte little-endian symbols. Used for total shard
/// counts above 256 (up to [`MAX_TOTAL_SHARDS`]).
pub struct Gf16;

impl Field for Gf16 {
    type Elem = u16;
    const ORDER: usize = 65536;

    fn nth(n: usize) -> u16 {
        n as u16
    }
    fn zero() -> u16 {
        0
    }
    fn one() -> u16 {
        1
    }
    fn is_zero(elem: u16) -> bool {
        elem == 0
    }
    fn add(a: u16, b: u16) -> u16 {
        a ^ b
    }
    fn mul(a: u16, b: u16) -> u16 {
        if a == 0 || b == 0 {
            0
        } else {
            let sum = GF16_LOG[a as usize] as usize + GF16_LOG[b as usize] as usize;
            GF16_EXP[if sum >= 65535 { sum - 65535 } else { sum }]
        }
    }
    fn div(a: u16, b: u16) -> u16 {
        if a == 0 {
            0
        } else {
            debug_assert!(b != 0);
            let diff = GF16_LOG[a as usize] as usize + 65535 - GF16_LOG[b as usize] as usize;
            GF16_EXP[if diff >= 65535 { diff - 65535 } else { diff }]
        }
    }
    fn exp(elem: u16, n: usize) -> u16 {
        if n == 0 {
            1
        } else if elem == 0 {
            0
        } else {
            GF16_EXP[(GF16_LOG[elem as usize] as usize * n) % 65535]
        }
    }
    fn mul_add_bytes(coef: u16, input: &[u8], out: &mut [u8]) {
        debug_assert_eq!(input.len(), out.len());
        debug_assert_eq!(input.len() % 2, 0);
        if coef == 0 {
            return;
        }
        if coef == 1 {
            for (o, i) in out.iter_mut().zip(input) {
                *o ^= i;
            }
            return;
        }
        let log_coef = GF16_LOG[coef as usize] as usize;
        for (o, i) in out
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(input.as_chunks::<2>().0)
        {
            let symbol = u16::from_le_bytes([i[0], i[1]]);
            if symbol != 0 {
                let sum = log_coef + GF16_LOG[symbol as usize] as usize;
                let product = GF16_EXP[if sum >= 65535 { sum - 65535 } else { sum }];
                let current = u16::from_le_bytes([o[0], o[1]]) ^ product;
                o.copy_from_slice(&current.to_le_bytes());
            }
        }
    }
    fn valid_shard_len(len: usize) -> bool {
        len.is_multiple_of(2)
    }
    fn add_mul_row(coef: u16, src: &[u16], dst: &mut [u16]) {
        if coef == 0 {
            return;
        }
        if coef == 1 {
            for (slot, elem) in dst.iter_mut().zip(src) {
                *slot ^= elem;
            }
            return;
        }
        let log_coef = GF16_LOG[coef as usize] as usize;
        for (slot, elem) in dst.iter_mut().zip(src) {
            if *elem != 0 {
                let sum = log_coef + GF16_LOG[*elem as usize] as usize;
                *slot ^= GF16_EXP[if sum >= 65535 { sum - 65535 } else { sum }];
            }
        }
    }
    fn scale_row(coef: u16, row: &mut [u16]) {
        if coef == 1 {
            return;
        }
        if coef == 0 {
            row.iter_mut().for_each(|slot| *slot = 0);
            return;
        }
        let log_coef = GF16_LOG[coef as usize] as usize;
        for slot in row.iter_mut() {
            if *slot != 0 {
                let sum = log_coef + GF16_LOG[*slot as usize] as usize;
                *slot = GF16_EXP[if sum >= 65535 { sum - 65535 } else { sum }];
            }
        }
    }
}

// ---------------------------------------------------------------------
// Reed-Solomon codec over a field.
// ---------------------------------------------------------------------

/// Systematic Reed-Solomon codec: data shards pass through unchanged,
/// parity shards are linear combinations of the data shards given by
/// the parity rows of `V * inverse(V_top)` (Vandermonde `V[r][c] =
/// r^c`), exactly as the previous external crate constructed them.
pub struct ReedSolomon<F: Field> {
    data_shards: usize,
    parity_shards: usize,
    /// Coding matrix rows for parity shards only (data rows are the
    /// identity by construction): `parity_rows[p][k]` is the
    /// coefficient of data shard `k` in parity shard `p`.
    parity_rows: Vec<Vec<F::Elem>>,
}

impl<F: Field> ReedSolomon<F> {
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self, ErasureError> {
        if data_shards == 0 {
            return Err(ErasureError::TooFewDataShards);
        }
        if parity_shards == 0 {
            return Err(ErasureError::TooFewParityShards);
        }
        let total = data_shards
            .checked_add(parity_shards)
            .ok_or(ErasureError::TooManyShards)?;
        if total > F::ORDER || total > MAX_TOTAL_SHARDS {
            return Err(ErasureError::TooManyShards);
        }

        // Vandermonde matrix V (total x data), V[r][c] = nth(r)^c.
        let vandermonde: Vec<Vec<F::Elem>> = (0..total)
            .map(|r| {
                let base = F::nth(r);
                (0..data_shards).map(|c| F::exp(base, c)).collect()
            })
            .collect();
        let top: Vec<Vec<F::Elem>> = vandermonde[..data_shards].to_vec();
        let top_inv = invert::<F>(&top)?;
        // Parity rows of V * top_inv. The top `data_shards` rows of
        // that product are the identity, so they are not materialized.
        let parity_rows = vandermonde[data_shards..]
            .iter()
            .map(|row| multiply_row::<F>(row, &top_inv))
            .collect();

        Ok(Self {
            data_shards,
            parity_shards,
            parity_rows,
        })
    }

    pub fn data_shard_count(&self) -> usize {
        self.data_shards
    }

    pub fn parity_shard_count(&self) -> usize {
        self.parity_shards
    }

    pub fn total_shard_count(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Coding-matrix row for shard `index` (identity row for data
    /// shards, parity row otherwise).
    fn matrix_row(&self, index: usize) -> Vec<F::Elem> {
        if index < self.data_shards {
            let mut row = vec![F::zero(); self.data_shards];
            row[index] = F::one();
            row
        } else {
            self.parity_rows[index - self.data_shards].clone()
        }
    }

    /// Fill the parity shards (indices `data_shards..`) from the data
    /// shards. All shards must have equal, non-zero length.
    pub fn encode(&self, shards: &mut [Vec<u8>]) -> Result<(), ErasureError> {
        if shards.len() != self.total_shard_count() {
            return Err(ErasureError::IncorrectShardCount);
        }
        let shard_len = shards[0].len();
        if shard_len == 0 {
            return Err(ErasureError::EmptyShard);
        }
        if !F::valid_shard_len(shard_len) || shards.iter().any(|s| s.len() != shard_len) {
            return Err(ErasureError::IncorrectShardSize);
        }
        let (data, parity) = shards.split_at_mut(self.data_shards);
        for (parity_shard, row) in parity.iter_mut().zip(&self.parity_rows) {
            parity_shard.iter_mut().for_each(|b| *b = 0);
            for (coef, data_shard) in row.iter().zip(data.iter()) {
                F::mul_add_bytes(*coef, data_shard, parity_shard);
            }
        }
        Ok(())
    }

    /// Reconstruct every missing shard in place from any
    /// `data_shards` present shards. Semantics match the previous
    /// crate: if all shards are present this is a no-op (parity is
    /// not verified); present shards must have equal non-zero length.
    pub fn reconstruct(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), ErasureError> {
        if shards.len() != self.total_shard_count() {
            return Err(ErasureError::IncorrectShardCount);
        }
        let mut shard_len: Option<usize> = None;
        let mut present: Vec<usize> = Vec::new();
        for (index, shard) in shards.iter().enumerate() {
            if let Some(shard) = shard {
                if shard.is_empty() {
                    return Err(ErasureError::EmptyShard);
                }
                match shard_len {
                    None => shard_len = Some(shard.len()),
                    Some(len) if len != shard.len() => {
                        return Err(ErasureError::IncorrectShardSize);
                    }
                    _ => {}
                }
                present.push(index);
            }
        }
        if present.len() == self.total_shard_count() {
            return Ok(());
        }
        if present.len() < self.data_shards {
            return Err(ErasureError::TooFewShardsPresent);
        }
        let shard_len = shard_len.expect("at least data_shards >= 1 present");
        if !F::valid_shard_len(shard_len) {
            return Err(ErasureError::IncorrectShardSize);
        }

        // Decode from the first `data_shards` present shards: their
        // coding rows form an invertible submatrix A with
        // present = A * data, so a missing shard m equals
        // (row_m * A^-1) * present.
        let chosen = &present[..self.data_shards];
        let submatrix: Vec<Vec<F::Elem>> = chosen.iter().map(|&i| self.matrix_row(i)).collect();
        let submatrix_inv = invert::<F>(&submatrix)?;

        let missing: Vec<usize> = (0..self.total_shard_count())
            .filter(|i| shards[*i].is_none())
            .collect();
        for index in missing {
            let coef_row = multiply_row::<F>(&self.matrix_row(index), &submatrix_inv);
            let mut rebuilt = vec![0u8; shard_len];
            for (coef, &present_index) in coef_row.iter().zip(chosen) {
                let input = shards[present_index]
                    .as_ref()
                    .expect("chosen shards are present");
                F::mul_add_bytes(*coef, input, &mut rebuilt);
            }
            shards[index] = Some(rebuilt);
        }
        Ok(())
    }
}

/// Row vector times matrix: `out[j] = sum_k row[k] * matrix[k][j]`.
fn multiply_row<F: Field>(row: &[F::Elem], matrix: &[Vec<F::Elem>]) -> Vec<F::Elem> {
    let cols = matrix.first().map_or(0, |r| r.len());
    let mut out = vec![F::zero(); cols];
    for (k, coef) in row.iter().enumerate() {
        F::add_mul_row(*coef, &matrix[k], &mut out);
    }
    out
}

/// Invert a square matrix by Gauss-Jordan elimination with row
/// pivoting. Fail-closed on a singular matrix instead of panicking.
fn invert<F: Field>(matrix: &[Vec<F::Elem>]) -> Result<Vec<Vec<F::Elem>>, ErasureError> {
    let n = matrix.len();
    debug_assert!(matrix.iter().all(|row| row.len() == n));
    // Augmented matrix [A | I], flattened rows of width 2n.
    let mut work: Vec<Vec<F::Elem>> = matrix
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let mut augmented = row.clone();
            augmented.resize(2 * n, F::zero());
            augmented[n + i] = F::one();
            augmented
        })
        .collect();

    for col in 0..n {
        // Pivot: first row at or below `col` with a non-zero entry.
        let pivot = (col..n)
            .find(|&r| !F::is_zero(work[r][col]))
            .ok_or(ErasureError::SingularMatrix)?;
        work.swap(col, pivot);
        let pivot_value = work[col][col];
        if pivot_value != F::one() {
            let inverse = F::div(F::one(), pivot_value);
            F::scale_row(inverse, &mut work[col][col..]);
        }
        // Eliminate this column from every other row. The pivot row is
        // cloned so rows can be mutated while reading it. Entries
        // before `col` are already final and skipped.
        let pivot_row = work[col].clone();
        for (r, row) in work.iter_mut().enumerate() {
            if r == col {
                continue;
            }
            let factor = row[col];
            if F::is_zero(factor) {
                continue;
            }
            F::add_mul_row(factor, &pivot_row[col..], &mut row[col..]);
        }
    }

    Ok(work.into_iter().map(|row| row[n..].to_vec()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deterministic_bytes(len: usize, seed: u32) -> Vec<u8> {
        (0..len as u32)
            .map(|i| (i.wrapping_mul(37).wrapping_add(seed)) as u8)
            .collect()
    }

    fn encode_data<F: Field>(
        data_shards: usize,
        parity_shards: usize,
        shard_len: usize,
        seed: u32,
    ) -> Vec<Vec<u8>> {
        let rs = ReedSolomon::<F>::new(data_shards, parity_shards).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..data_shards)
            .map(|i| deterministic_bytes(shard_len, seed + i as u32 * 101))
            .collect();
        shards.resize(data_shards + parity_shards, vec![0u8; shard_len]);
        rs.encode(&mut shards).unwrap();
        shards
    }

    fn assert_reconstructs<F: Field>(
        data_shards: usize,
        parity_shards: usize,
        encoded: &[Vec<u8>],
        missing: &[usize],
    ) {
        let rs = ReedSolomon::<F>::new(data_shards, parity_shards).unwrap();
        let mut shards: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
        for &index in missing {
            shards[index] = None;
        }
        rs.reconstruct(&mut shards).unwrap();
        let rebuilt: Vec<Vec<u8>> = shards.into_iter().map(Option::unwrap).collect();
        assert_eq!(rebuilt, encoded, "missing={missing:?}");
    }

    #[test]
    fn gf8_field_axioms_and_generator_order() {
        // Generator 2 must cycle through all 255 non-zero elements.
        let mut seen = [false; 256];
        for value in GF8_EXP {
            assert!(!seen[value as usize]);
            seen[value as usize] = true;
        }
        for a in 1..=255u8 {
            assert_eq!(Gf8::mul(a, Gf8::div(1, a)), 1);
            assert_eq!(Gf8::div(Gf8::mul(a, 0x53), 0x53), a);
        }
        assert_eq!(Gf8::exp(0, 0), 1);
        assert_eq!(Gf8::exp(0, 3), 0);
        assert_eq!(Gf8::exp(2, 255), 1);
    }

    #[test]
    fn gf16_field_axioms_and_generator_order() {
        // Generator 2 must cycle through all 65535 non-zero elements;
        // if the polynomial were not primitive the log/exp tables
        // would collide and coding would silently corrupt data.
        let mut seen = vec![false; 65536];
        for value in GF16_EXP {
            assert!(!seen[value as usize]);
            seen[value as usize] = true;
        }
        for a in [1u16, 2, 3, 0x53, 0x1234, 0x8000, 0xffff] {
            assert_eq!(Gf16::mul(a, Gf16::div(1, a)), 1);
            assert_eq!(Gf16::div(Gf16::mul(a, 0x9e37), 0x9e37), a);
        }
        assert_eq!(Gf16::exp(0, 0), 1);
        assert_eq!(Gf16::exp(2, 65535), 1);
    }

    /// Golden vectors captured from `reed-solomon-erasure` 6.0.0
    /// (`galois_8::ReedSolomon`) via `storage::encode_shards` before
    /// the dependency was removed. Parity bytes must stay identical
    /// so shards stored by older nodes remain readable.
    #[test]
    fn gf8_parity_matches_removed_crate_golden_vectors() {
        // Default policy shape (5 data + 7 parity), data = 0..=255,
        // shard_len = 52, last data shard zero-padded.
        let data: Vec<u8> = (0u8..=255).collect();
        let mut shards = vec![vec![0u8; 52]; 12];
        for (i, byte) in data.iter().enumerate() {
            shards[i / 52][i % 52] = *byte;
        }
        ReedSolomon::<Gf8>::new(5, 7)
            .unwrap()
            .encode(&mut shards)
            .unwrap();
        let expected_parity = [
            "5e5f5c5df2f3f0f196979495d7d6d5d493929190fffefdfce1e0e3e29d9c9f9e19181b1a28292a2b4c4d4e4fd0d1d2d354545454",
            "f6f7f4f56f6e6d6cf3f2f1f050515253fcfdfeff78797a7b57565554d3d2d1d062636061c1c0c3c25d5c5f5ec4c5c6c7a8a8a8a8",
            "b8b9babbb9b8bbba5d5c5f5ecbcac9c80f0e0d0cf3f2f1f03e3f3c3dd2d3d0d1cbcac9c82d2c2f2ec9c8cbcaf8f9fafbfcfcfcfc",
            "73727170bebfbcbd63626160bdbcbfbe6263606179787b7a1c1d1e1fefeeedec8a8b8889f6f7f4f52b2a2928c3c2c1c03a2d1403",
            "b2b3b0b10d0c0f0e050407068a8b8889909192935e5f5c5dbcbdbebf8a8b8889adacafaef0f1f2f3f8f9fafb525350516e794057",
            "a2a3a0a106070405ecedeeefc7c6c5c42f2e2d2c131211105657545582838081bebfbcbd37363534dddcdfde5c5d5e5f9285bcab",
            "a3a2a1a0454447466a6b6869606162635d5c5f5ea4a5a6a79697949597969594d9d8dbda010003022e2f2c2ddddcdfdec6d1e8ff",
        ];
        for (shard, expected) in shards[5..].iter().zip(expected_parity) {
            assert_eq!(hex::encode(shard), expected);
        }

        // 10 data + 4 parity, data[i] = (i*37+11) as u8 for i in
        // 0..1000, shard_len = 100.
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 37 + 11) as u8).collect();
        let mut shards = vec![vec![0u8; 100]; 14];
        for (i, byte) in data.iter().enumerate() {
            shards[i / 100][i % 100] = *byte;
        }
        ReedSolomon::<Gf8>::new(10, 4)
            .unwrap()
            .encode(&mut shards)
            .unwrap();
        let expected_parity = [
            "9eceb87d49b3ed37cd00e160b06b0eed035cf3e168b6dfca5f3196edb5ef7cad32adcf00ecaf1ca9aeffcbc2acb54f3bfce2326eb66f8162e163ea8d6c48dd70606f375c4b2fb0156c826eff2c2b2c4c81402e9f28b97e4843ec34ccbae063b1ef0fee02",
            "057cce20e96cb9b87f1da7726f0d73bd1e0ec5fa0ec04d250de5d690c3a9a13de61f5052aa1987cf1ca26bdf1a3afd4da1f0ed3a393f9c24f3788cf03ca78f467b1241cea4bf645511d02822bc4d9ed3d35d98044ecf23e85eb8bb7ecca6716ebb72be1f",
            "d998e44adfe943649b8ff15eea21a4e28c34c86c221b2ef73738887d180ece703b4a06240d335b6349c85d2d30e61967cbdc68c0e5600e72dfeea0276375b54bedff9aad76f2b90bfca68f4df1e1cb85a5afb2d8e2e549deac42679ae6f05deb41a5e18d",
            "b3cdd9a1f3ab1776ce24fcaba82c0f3e274195862f267be542eca4962503858cefdf64b100ee316edc2371e6edf44c5a20292a94f7bca57f2a04ad8cbf67c0160714a7f8640e6d27173382060dec5ee730646fb2efd8a2f2671675cfdbfda8a9150e3d26",
        ];
        for (shard, expected) in shards[10..].iter().zip(expected_parity) {
            assert_eq!(hex::encode(shard), expected);
        }

        // 1 data + 1 parity: parity equals data (old crate golden).
        let mut shards = vec![b"hello awenet".to_vec(), vec![0u8; 12]];
        ReedSolomon::<Gf8>::new(1, 1)
            .unwrap()
            .encode(&mut shards)
            .unwrap();
        assert_eq!(shards[1], b"hello awenet");
    }

    #[test]
    fn gf8_reconstructs_from_any_sufficient_subset() {
        for (data, parity, shard_len) in [
            (1usize, 1usize, 13usize),
            (5, 7, 52),
            (10, 4, 100),
            (3, 3, 33),
        ] {
            let encoded = encode_data::<Gf8>(data, parity, shard_len, 11);
            // Drop each single shard in turn.
            for missing in 0..data + parity {
                assert_reconstructs::<Gf8>(data, parity, &encoded, &[missing]);
            }
            // Drop all parity, drop all data (parity-only recovery),
            // and drop a maximal mixed set.
            assert_reconstructs::<Gf8>(
                data,
                parity,
                &encoded,
                &(data..data + parity).collect::<Vec<_>>(),
            );
            if parity >= data {
                assert_reconstructs::<Gf8>(data, parity, &encoded, &(0..data).collect::<Vec<_>>());
            }
            let mixed: Vec<usize> = (0..data + parity).step_by(2).take(parity).collect();
            assert_reconstructs::<Gf8>(data, parity, &encoded, &mixed);
        }
    }

    #[test]
    fn gf8_boundary_total_256_roundtrips() {
        // Largest policy the old crate accepted (128 + 128).
        let encoded = encode_data::<Gf8>(128, 128, 10, 7);
        assert_reconstructs::<Gf8>(128, 128, &encoded, &(0..128).collect::<Vec<_>>());
        assert_reconstructs::<Gf8>(128, 128, &encoded, &(64..192).collect::<Vec<_>>());
    }

    #[test]
    fn gf16_policies_above_256_roundtrip() {
        // 129 + 128 = 257: smallest total the old crate rejected.
        let encoded = encode_data::<Gf16>(129, 128, 10, 3);
        assert_reconstructs::<Gf16>(129, 128, &encoded, &(0..128).collect::<Vec<_>>());
        // Mixed loss across the data/parity boundary.
        let mixed: Vec<usize> = (0..257).step_by(2).take(128).collect();
        assert_reconstructs::<Gf16>(129, 128, &encoded, &mixed);
    }

    #[test]
    fn gf16_hyper_sovereign_shape_roundtrips() {
        // 450 data + 550 parity (StoragePolicy::hyper_sovereign):
        // previously unencodable. Maximal mixed loss (550 shards,
        // the full parity budget) must reconstruct exactly; the
        // parity-only recovery shape is covered at storage level by
        // storage::tests::hyper_sovereign_policy_encodes_and_recovers.
        let encoded = encode_data::<Gf16>(450, 550, 10, 5);
        let mixed: Vec<usize> = (0..1000).step_by(2).take(550).collect();
        assert_reconstructs::<Gf16>(450, 550, &encoded, &mixed);
    }

    #[test]
    fn invalid_policies_fail_closed() {
        assert_eq!(
            ReedSolomon::<Gf8>::new(0, 1).err(),
            Some(ErasureError::TooFewDataShards)
        );
        assert_eq!(
            ReedSolomon::<Gf8>::new(1, 0).err(),
            Some(ErasureError::TooFewParityShards)
        );
        // GF(2^8) field order bound, as before.
        assert_eq!(
            ReedSolomon::<Gf8>::new(129, 128).err(),
            Some(ErasureError::TooManyShards)
        );
        // Matrix-size cap: crafted policies fail before allocation.
        assert_eq!(
            ReedSolomon::<Gf16>::new(MAX_TOTAL_SHARDS, 1).err(),
            Some(ErasureError::TooManyShards)
        );
        assert_eq!(
            ReedSolomon::<Gf16>::new(usize::MAX, usize::MAX).err(),
            Some(ErasureError::TooManyShards)
        );
    }

    #[test]
    fn reconstruct_error_semantics_match_previous_crate() {
        let encoded = encode_data::<Gf8>(5, 7, 16, 9);
        let rs = ReedSolomon::<Gf8>::new(5, 7).unwrap();

        // Too few present.
        let mut shards: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
        for shard in shards.iter_mut().take(8) {
            *shard = None;
        }
        assert_eq!(
            rs.reconstruct(&mut shards).err(),
            Some(ErasureError::TooFewShardsPresent)
        );

        // Wrong shard count.
        let mut shards: Vec<Option<Vec<u8>>> = encoded[..11].iter().cloned().map(Some).collect();
        assert_eq!(
            rs.reconstruct(&mut shards).err(),
            Some(ErasureError::IncorrectShardCount)
        );

        // Empty present shard and mismatched lengths.
        let mut shards: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
        shards[0] = Some(Vec::new());
        shards[1] = None;
        assert_eq!(
            rs.reconstruct(&mut shards).err(),
            Some(ErasureError::EmptyShard)
        );
        let mut shards: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
        shards[0] = Some(vec![1u8; 15]);
        shards[1] = None;
        assert_eq!(
            rs.reconstruct(&mut shards).err(),
            Some(ErasureError::IncorrectShardSize)
        );

        // All present: no-op even if parity is inconsistent, matching
        // the previous crate (integrity is checked via shard hashes
        // by callers, not here).
        let mut shards: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
        shards[11] = Some(vec![0xaa; 16]);
        rs.reconstruct(&mut shards).unwrap();
        assert_eq!(shards[11], Some(vec![0xaa; 16]));
    }

    #[test]
    fn gf16_rejects_odd_shard_length() {
        let rs = ReedSolomon::<Gf16>::new(200, 100).unwrap();
        let mut shards = vec![vec![1u8; 9]; 300];
        assert_eq!(
            rs.encode(&mut shards).err(),
            Some(ErasureError::IncorrectShardSize)
        );
        let mut optional: Vec<Option<Vec<u8>>> =
            (0..300).map(|i| (i != 0).then(|| vec![1u8; 9])).collect();
        assert_eq!(
            rs.reconstruct(&mut optional).err(),
            Some(ErasureError::IncorrectShardSize)
        );
    }
}
