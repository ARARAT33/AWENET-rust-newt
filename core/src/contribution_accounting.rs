//! Measured contribution accounting: testnet coin accrual from real
//! storage / bandwidth / uptime measurements only.
//!
//! Honesty contract:
//! - Accrual is derived *only* from measured values supplied by the
//!   caller (confirmed stored bytes, bytes actually served to peers,
//!   observed uptime seconds). Self-reported claims are not an input.
//! - Missing measurement data fails closed: no partial accrual is
//!   computed from a subset of signals.
//! - Entries are a local *testnet accrual ledger*. Accruing here never
//!   mints ONECOIN, never creates a spendable balance and is never a
//!   payout. Real settlement stays with the multi-signal verifier path
//!   in [`crate::resource_economy::ResourceEconomy::settle`], which
//!   requires independent usage signals and a founder-approved mint.
//! - The ledger is bounded and idempotent: one entry per
//!   (node, period), at most [`MAX_ACCRUAL_ENTRIES`] entries; a full
//!   ledger refuses new accrual instead of silently dropping history.

use crate::identity::AweId;
use crate::resource_economy::ResourceRates;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard bound on persisted accrual entries.
pub const MAX_ACCRUAL_ENTRIES: usize = 10_000;
/// Longest accrual period accepted (31 days). Longer spans must be
/// accrued in slices so a single entry cannot claim unbounded time.
pub const MAX_PERIOD_SECS: u64 = 31 * 24 * 60 * 60;
pub const GIB: u128 = 1024 * 1024 * 1024;
/// Network label carried by every entry and API response.
pub const NETWORK_LABEL: &str = "testnet";
/// Payout label carried by every entry and API response: accrual is
/// accounting only, not money.
pub const PAYOUT_STATUS: &str = "accrued_testnet_only_not_paid";

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ContributionAccountingError {
    #[error("missing measured contribution data: {0}")]
    MissingMeasurement(&'static str),
    #[error("accrual period is invalid")]
    InvalidPeriod,
    #[error("accrual period exceeds the {MAX_PERIOD_SECS}s bound")]
    PeriodTooLong,
    #[error("measured uptime exceeds the accrual period")]
    UptimeExceedsPeriod,
    #[error("accrual arithmetic overflowed")]
    Overflow,
    #[error("this contribution period was already accrued")]
    AlreadyAccrued,
    #[error("accrual ledger is full (max {MAX_ACCRUAL_ENTRIES} entries)")]
    LedgerFull,
}

/// One period of *measured* contribution. Each signal is optional in
/// the type so that "not measured" is representable — and refused —
/// instead of being silently treated as a measured zero.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContributionMeasurement {
    pub period_start_unix: u64,
    pub period_end_unix: u64,
    /// Bytes confirmed present in the local store (disk scan), used
    /// conservatively as the storage gauge for the whole period.
    pub stored_bytes_confirmed: Option<u64>,
    /// Payload bytes actually sent to peers in answer to shard
    /// requests during the period (counted only on successful send).
    pub bytes_served: Option<u64>,
    /// Seconds the node process was observed running in the period.
    pub uptime_seconds: Option<u64>,
}

impl ContributionMeasurement {
    pub fn period_secs(&self) -> Option<u64> {
        self.period_end_unix.checked_sub(self.period_start_unix)
    }

    fn require(&self) -> Result<(u64, u64, u64, u64), ContributionAccountingError> {
        let period_secs = match self.period_secs() {
            Some(0) | None => return Err(ContributionAccountingError::InvalidPeriod),
            Some(secs) => secs,
        };
        if period_secs > MAX_PERIOD_SECS {
            return Err(ContributionAccountingError::PeriodTooLong);
        }
        let stored = self
            .stored_bytes_confirmed
            .ok_or(ContributionAccountingError::MissingMeasurement(
                "stored_bytes_confirmed",
            ))?;
        let served = self
            .bytes_served
            .ok_or(ContributionAccountingError::MissingMeasurement(
                "bytes_served",
            ))?;
        let uptime = self
            .uptime_seconds
            .ok_or(ContributionAccountingError::MissingMeasurement(
                "uptime_seconds",
            ))?;
        if uptime > period_secs {
            return Err(ContributionAccountingError::UptimeExceedsPeriod);
        }
        Ok((period_secs, stored, served, uptime))
    }
}

/// Testnet accrual rates, taken from the existing resource-economy
/// rate table so there is one source of truth for what a unit of
/// contribution is worth.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccrualRates {
    pub atoms_per_storage_gib_hour: u128,
    pub atoms_per_bandwidth_gib: u128,
    pub atoms_per_uptime_hour: u128,
}

impl From<&ResourceRates> for AccrualRates {
    fn from(rates: &ResourceRates) -> Self {
        Self {
            atoms_per_storage_gib_hour: rates.atoms_per_storage_gb_hour,
            atoms_per_bandwidth_gib: rates.atoms_per_bandwidth_gb,
            atoms_per_uptime_hour: rates.atoms_per_uptime_hour,
        }
    }
}

impl Default for AccrualRates {
    fn default() -> Self {
        Self::from(&ResourceRates::default())
    }
}

/// Per-component accrual for one measured period. Integer division
/// truncates toward zero at every step: fractional atoms are never
/// rounded up in the contributor's favour.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccrualBreakdown {
    pub storage_atoms: u128,
    pub bandwidth_atoms: u128,
    pub uptime_atoms: u128,
    pub total_atoms: u128,
}

fn checked(value: Option<u128>) -> Result<u128, ContributionAccountingError> {
    value.ok_or(ContributionAccountingError::Overflow)
}

/// Pure accrual rule: measured contribution in, testnet atoms out.
/// Fails closed on any missing signal, an invalid/oversized period,
/// uptime longer than the period, or arithmetic overflow.
pub fn compute_accrual(
    measurement: &ContributionMeasurement,
    rates: &AccrualRates,
) -> Result<AccrualBreakdown, ContributionAccountingError> {
    let (period_secs, stored, served, uptime) = measurement.require()?;
    // storage: bytes * secs * rate / (GiB * hour), multiply first with
    // checked arithmetic so small contributions are not truncated to
    // zero by an early division, and overflow refuses instead of wraps.
    let storage_atoms = checked(
        (stored as u128)
            .checked_mul(period_secs as u128)
            .and_then(|v| v.checked_mul(rates.atoms_per_storage_gib_hour)),
    )? / (GIB * 3600);
    let bandwidth_atoms = checked(
        (served as u128).checked_mul(rates.atoms_per_bandwidth_gib),
    )? / GIB;
    let uptime_atoms = checked(
        (uptime as u128).checked_mul(rates.atoms_per_uptime_hour),
    )? / 3600;
    let total_atoms = checked(
        storage_atoms
            .checked_add(bandwidth_atoms)
            .and_then(|v| v.checked_add(uptime_atoms)),
    )?;
    Ok(AccrualBreakdown {
        storage_atoms,
        bandwidth_atoms,
        uptime_atoms,
        total_atoms,
    })
}

/// One persisted accrual. Carries the exact measurements it was
/// derived from so any entry can be re-derived and audited.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccrualEntry {
    /// blake3(node || period_start || period_end), hex.
    pub entry_id: String,
    pub node: String,
    pub period_start_unix: u64,
    pub period_end_unix: u64,
    pub stored_bytes_confirmed: u64,
    pub bytes_served: u64,
    pub uptime_seconds: u64,
    pub breakdown: AccrualBreakdown,
    pub rates: AccrualRates,
    pub recorded_at_unix: u64,
    /// Always [`NETWORK_LABEL`]; stored per entry so an exported
    /// ledger can never be mistaken for mainnet accounting.
    pub network: String,
    /// Always [`PAYOUT_STATUS`].
    pub payout_status: String,
}

/// Bounded, persistent (serde) testnet accrual ledger.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContributionLedger {
    entries: Vec<AccrualEntry>,
}

impl ContributionLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> &[AccrualEntry] {
        &self.entries
    }

    pub fn total_accrued_atoms(&self) -> u128 {
        self.entries
            .iter()
            .fold(0u128, |sum, e| sum.saturating_add(e.breakdown.total_atoms))
    }

    fn entry_id(node: &AweId, measurement: &ContributionMeasurement) -> String {
        let mut input = Vec::new();
        input.extend_from_slice(node.as_bytes());
        input.extend_from_slice(&measurement.period_start_unix.to_be_bytes());
        input.extend_from_slice(&measurement.period_end_unix.to_be_bytes());
        hex::encode(blake3::hash(&input).as_bytes())
    }

    /// Accrue one measured period for one node. Idempotent per
    /// (node, period): a repeat is refused, never double-counted.
    /// This records accounting only — it mints nothing.
    pub fn accrue(
        &mut self,
        node: &AweId,
        measurement: &ContributionMeasurement,
        rates: &AccrualRates,
        recorded_at_unix: u64,
    ) -> Result<AccrualEntry, ContributionAccountingError> {
        let breakdown = compute_accrual(measurement, rates)?;
        let entry_id = Self::entry_id(node, measurement);
        if self.entries.iter().any(|e| e.entry_id == entry_id) {
            return Err(ContributionAccountingError::AlreadyAccrued);
        }
        if self.entries.len() >= MAX_ACCRUAL_ENTRIES {
            return Err(ContributionAccountingError::LedgerFull);
        }
        // require() already proved all three signals are present.
        let entry = AccrualEntry {
            entry_id,
            node: node.to_hex(),
            period_start_unix: measurement.period_start_unix,
            period_end_unix: measurement.period_end_unix,
            stored_bytes_confirmed: measurement.stored_bytes_confirmed.unwrap_or(0),
            bytes_served: measurement.bytes_served.unwrap_or(0),
            uptime_seconds: measurement.uptime_seconds.unwrap_or(0),
            breakdown,
            rates: *rates,
            recorded_at_unix,
            network: NETWORK_LABEL.to_string(),
            payout_status: PAYOUT_STATUS.to_string(),
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Username;
    use crate::identity::Identity;

    fn node() -> Identity {
        Identity::generate(Username::new("contributor").unwrap())
    }

    fn measured() -> ContributionMeasurement {
        ContributionMeasurement {
            period_start_unix: 1_000,
            period_end_unix: 1_000 + 3600,
            stored_bytes_confirmed: Some(GIB as u64), // 1 GiB for 1 hour
            bytes_served: Some(2 * GIB as u64),       // 2 GiB served
            uptime_seconds: Some(3600),               // 1 hour up
        }
    }

    #[test]
    fn accrual_is_exactly_the_measured_components() {
        let rates = AccrualRates::default();
        // Defaults come from ResourceRates: 1000/GiB-hour storage,
        // 5000/GiB bandwidth, 100/uptime-hour.
        assert_eq!(rates.atoms_per_storage_gib_hour, 1_000);
        assert_eq!(rates.atoms_per_bandwidth_gib, 5_000);
        assert_eq!(rates.atoms_per_uptime_hour, 100);
        let breakdown = compute_accrual(&measured(), &rates).unwrap();
        assert_eq!(breakdown.storage_atoms, 1_000);
        assert_eq!(breakdown.bandwidth_atoms, 10_000);
        assert_eq!(breakdown.uptime_atoms, 100);
        assert_eq!(breakdown.total_atoms, 11_100);
    }

    #[test]
    fn zero_measurement_accrues_zero_not_a_bonus() {
        let mut m = measured();
        m.stored_bytes_confirmed = Some(0);
        m.bytes_served = Some(0);
        m.uptime_seconds = Some(0);
        let breakdown = compute_accrual(&m, &AccrualRates::default()).unwrap();
        assert_eq!(breakdown, AccrualBreakdown::default());
    }

    #[test]
    fn missing_measurement_fails_closed() {
        for clear in [
            |m: &mut ContributionMeasurement| m.stored_bytes_confirmed = None,
            |m: &mut ContributionMeasurement| m.bytes_served = None,
            |m: &mut ContributionMeasurement| m.uptime_seconds = None,
        ] {
            let mut m = measured();
            clear(&mut m);
            assert!(matches!(
                compute_accrual(&m, &AccrualRates::default()),
                Err(ContributionAccountingError::MissingMeasurement(_))
            ));
        }
    }

    #[test]
    fn invalid_periods_and_impossible_uptime_are_refused() {
        let rates = AccrualRates::default();
        let mut m = measured();
        m.period_end_unix = m.period_start_unix;
        assert_eq!(
            compute_accrual(&m, &rates),
            Err(ContributionAccountingError::InvalidPeriod)
        );
        let mut m = measured();
        m.period_end_unix = m.period_start_unix + MAX_PERIOD_SECS + 1;
        m.uptime_seconds = Some(0);
        assert_eq!(
            compute_accrual(&m, &rates),
            Err(ContributionAccountingError::PeriodTooLong)
        );
        let mut m = measured();
        m.uptime_seconds = Some(3601);
        assert_eq!(
            compute_accrual(&m, &rates),
            Err(ContributionAccountingError::UptimeExceedsPeriod)
        );
    }

    #[test]
    fn accrual_scales_with_measurement_and_truncates_down() {
        let rates = AccrualRates::default();
        let mut half = measured();
        half.stored_bytes_confirmed = Some((GIB / 2) as u64);
        half.bytes_served = Some((GIB / 2) as u64);
        half.uptime_seconds = Some(1800);
        let breakdown = compute_accrual(&half, &rates).unwrap();
        assert_eq!(breakdown.storage_atoms, 500);
        assert_eq!(breakdown.bandwidth_atoms, 2_500);
        assert_eq!(breakdown.uptime_atoms, 50);
        // One byte served is real but worth less than one atom: it
        // truncates to zero, never rounds up to a invented atom.
        let mut tiny = measured();
        tiny.stored_bytes_confirmed = Some(0);
        tiny.bytes_served = Some(1);
        tiny.uptime_seconds = Some(0);
        assert_eq!(compute_accrual(&tiny, &rates).unwrap().total_atoms, 0);
    }

    #[test]
    fn ledger_accrues_once_per_period_and_labels_testnet() {
        let identity = node();
        let mut ledger = ContributionLedger::new();
        let entry = ledger
            .accrue(
                &identity.public.awe_id,
                &measured(),
                &AccrualRates::default(),
                5_000,
            )
            .unwrap();
        assert_eq!(entry.network, "testnet");
        assert_eq!(entry.payout_status, "accrued_testnet_only_not_paid");
        assert_eq!(entry.breakdown.total_atoms, 11_100);
        assert_eq!(ledger.total_accrued_atoms(), 11_100);
        assert_eq!(
            ledger.accrue(
                &identity.public.awe_id,
                &measured(),
                &AccrualRates::default(),
                5_001,
            ),
            Err(ContributionAccountingError::AlreadyAccrued)
        );
        assert_eq!(ledger.entries().len(), 1);
        assert_eq!(ledger.total_accrued_atoms(), 11_100);
        // Persistence round-trip keeps entries and labels intact.
        let bytes = serde_json::to_vec(&ledger).unwrap();
        let restored: ContributionLedger = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored, ledger);
    }

    #[test]
    fn full_ledger_refuses_instead_of_dropping_history() {
        let identity = node();
        let mut ledger = ContributionLedger::new();
        // Fill via direct construction: accruing 10k real periods in a
        // unit test would only re-test the same code path slowly.
        let template = ledger
            .accrue(
                &identity.public.awe_id,
                &measured(),
                &AccrualRates::default(),
                5_000,
            )
            .unwrap();
        while ledger.entries.len() < MAX_ACCRUAL_ENTRIES {
            let mut filler = template.clone();
            filler.entry_id = format!("filler-{}", ledger.entries.len());
            ledger.entries.push(filler);
        }
        let mut next = measured();
        next.period_start_unix += 7200;
        next.period_end_unix += 7200;
        assert_eq!(
            ledger.accrue(
                &identity.public.awe_id,
                &next,
                &AccrualRates::default(),
                9_999,
            ),
            Err(ContributionAccountingError::LedgerFull)
        );
    }
}
