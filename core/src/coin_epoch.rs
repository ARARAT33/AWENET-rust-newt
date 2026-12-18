//! Monthly coin cycle: calendar-month epoch accounting over the
//! measured contribution accrual ledger, plus a payout *schedule
//! simulation*.
//!
//! Honesty contract:
//! - An epoch is one UTC calendar month. Per-epoch totals are sums
//!   over real [`AccrualEntry`] records only — entries that were
//!   themselves derived from measured storage / bandwidth / uptime.
//!   Nothing here invents contribution, and an epoch with no entries
//!   reports an honest zero derived from an empty ledger slice.
//! - Attribution rule, disclosed in every report: an entry belongs
//!   to the epoch containing its `period_end_unix`. An entry whose
//!   period straddles a month boundary is counted in
//!   `straddling_entries` and is *not* split pro-rata, because the
//!   underlying measurements are period aggregates, not a time
//!   series — splitting would fabricate precision that was never
//!   measured.
//! - The payout schedule is a simulation of *when* a monthly payout
//!   would be scheduled (epoch close + [`SIMULATED_PAYOUT_DELAY_SECS`])
//!   and *how much* testnet accrual it would cover. It pays nothing:
//!   every schedule row carries `is_simulation: true`,
//!   `is_paid: false`, `is_spendable_balance: false` and
//!   [`SIMULATION_PAYOUT_STATUS`]. There is no code path here that
//!   mints, transfers or marks anything paid; real settlement stays
//!   with the verifier path in `contribution_receipt` /
//!   `resource_economy`.

use crate::contribution_accounting::{AccrualEntry, NETWORK_LABEL, PAYOUT_STATUS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Simulated delay between epoch close and the simulated payout
/// moment (7 days). A scheduling convention for the simulation
/// only; no payout exists at that moment or any other.
pub const SIMULATED_PAYOUT_DELAY_SECS: u64 = 7 * 24 * 60 * 60;
/// Payout label carried by every simulated schedule row.
pub const SIMULATION_PAYOUT_STATUS: &str = "simulation_only_not_paid";
/// Attribution rule disclosed verbatim in API responses.
pub const EPOCH_ATTRIBUTION: &str = "entry_attributed_to_epoch_containing_period_end; \
    straddling_entries_counted_not_split_because_measurements_are_period_aggregates";

const SECS_PER_DAY: i64 = 86_400;

/// Days from civil date (Howard Hinnant's algorithm), proleptic
/// Gregorian calendar, days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64; // Mar=0..Feb=11
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date from days since 1970-01-01 (inverse of
/// [`days_from_civil`]).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0..Feb=11
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// One monthly epoch: a UTC calendar month.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Epoch {
    pub year: i64,
    /// 1..=12
    pub month: u32,
}

impl Epoch {
    /// `YYYY-MM` label, e.g. `2026-12`.
    pub fn label(&self) -> String {
        format!("{:04}-{:02}", self.year, self.month)
    }

    /// Inclusive epoch start (00:00:00 UTC on the 1st).
    pub fn start_unix(&self) -> u64 {
        (days_from_civil(self.year, self.month, 1) * SECS_PER_DAY).max(0) as u64
    }

    /// Exclusive epoch end: the start of the next epoch.
    pub fn end_unix(&self) -> u64 {
        self.next().start_unix()
    }

    pub fn next(&self) -> Epoch {
        if self.month == 12 {
            Epoch {
                year: self.year + 1,
                month: 1,
            }
        } else {
            Epoch {
                year: self.year,
                month: self.month + 1,
            }
        }
    }

    /// Whether the epoch has fully closed at `now_unix`.
    pub fn is_closed_at(&self, now_unix: u64) -> bool {
        now_unix >= self.end_unix()
    }
}

/// The epoch containing a unix timestamp (UTC).
pub fn epoch_of_unix(unix: u64) -> Epoch {
    let days = (unix as i64).div_euclid(SECS_PER_DAY);
    let (year, month, _day) = civil_from_days(days);
    Epoch { year, month }
}

/// Measured contribution totals for one epoch, summed from real
/// accrual entries attributed to it (see module docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochTotals {
    pub epoch: String,
    pub epoch_start_unix: u64,
    /// Exclusive.
    pub epoch_end_unix: u64,
    /// `open` while the month is still running, then `closed`.
    pub status: String,
    pub entries: usize,
    /// Entries whose measured period started in an earlier epoch.
    /// Counted here in full, never split (see [`EPOCH_ATTRIBUTION`]).
    pub straddling_entries: usize,
    pub storage_atoms: u128,
    pub bandwidth_atoms: u128,
    pub uptime_atoms: u128,
    pub total_testnet_atoms: u128,
    /// Sum of measured payload bytes served across the epoch's
    /// entries (a real sum: bytes served is a period flow).
    pub measured_bytes_served_total: u64,
    /// Sum of measured uptime seconds across the epoch's entries.
    pub measured_uptime_seconds_total: u64,
    /// Largest confirmed stored-bytes gauge among the epoch's
    /// entries. A gauge is not a flow, so it is reported as a max,
    /// never summed into a fictitious byte count.
    pub stored_bytes_confirmed_max: u64,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
}

impl EpochTotals {
    fn empty(epoch: Epoch, now_unix: u64) -> Self {
        Self {
            epoch: epoch.label(),
            epoch_start_unix: epoch.start_unix(),
            epoch_end_unix: epoch.end_unix(),
            status: if epoch.is_closed_at(now_unix) {
                "closed".to_string()
            } else {
                "open".to_string()
            },
            entries: 0,
            straddling_entries: 0,
            storage_atoms: 0,
            bandwidth_atoms: 0,
            uptime_atoms: 0,
            total_testnet_atoms: 0,
            measured_bytes_served_total: 0,
            measured_uptime_seconds_total: 0,
            stored_bytes_confirmed_max: 0,
            network: NETWORK_LABEL.to_string(),
            payout_status: PAYOUT_STATUS.to_string(),
            is_spendable_balance: false,
        }
    }
}

/// Per-epoch totals for every epoch present in `entries`, plus the
/// current epoch even when it has no entries yet (so the UI can show
/// the running month honestly instead of omitting it). Sorted
/// oldest-first.
pub fn epoch_totals(entries: &[AccrualEntry], now_unix: u64) -> Vec<EpochTotals> {
    let mut by_epoch: BTreeMap<Epoch, EpochTotals> = BTreeMap::new();
    let current = epoch_of_unix(now_unix);
    by_epoch.insert(current, EpochTotals::empty(current, now_unix));
    for entry in entries {
        let epoch = epoch_of_unix(entry.period_end_unix);
        let totals = by_epoch
            .entry(epoch)
            .or_insert_with(|| EpochTotals::empty(epoch, now_unix));
        totals.entries += 1;
        if epoch_of_unix(entry.period_start_unix) != epoch {
            totals.straddling_entries += 1;
        }
        totals.storage_atoms = totals
            .storage_atoms
            .saturating_add(entry.breakdown.storage_atoms);
        totals.bandwidth_atoms = totals
            .bandwidth_atoms
            .saturating_add(entry.breakdown.bandwidth_atoms);
        totals.uptime_atoms = totals
            .uptime_atoms
            .saturating_add(entry.breakdown.uptime_atoms);
        totals.total_testnet_atoms = totals
            .total_testnet_atoms
            .saturating_add(entry.breakdown.total_atoms);
        totals.measured_bytes_served_total = totals
            .measured_bytes_served_total
            .saturating_add(entry.bytes_served);
        totals.measured_uptime_seconds_total = totals
            .measured_uptime_seconds_total
            .saturating_add(entry.uptime_seconds);
        totals.stored_bytes_confirmed_max = totals
            .stored_bytes_confirmed_max
            .max(entry.stored_bytes_confirmed);
    }
    by_epoch.into_values().collect()
}

/// One row of the payout schedule *simulation*. This is a statement
/// of when a payout would be scheduled and what testnet accrual it
/// would cover — it is not a payment, a promise of payment, or a
/// spendable balance, and every field that could be misread says so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutSimulation {
    pub epoch: String,
    pub epoch_start_unix: u64,
    pub epoch_end_unix: u64,
    /// `epoch_end + SIMULATED_PAYOUT_DELAY_SECS`.
    pub simulated_payout_unix: u64,
    /// `awaiting_epoch_close` (month still running),
    /// `scheduled_simulation` (closed, simulated moment ahead), or
    /// `simulation_window_passed_not_paid` (simulated moment passed
    /// and still nothing was paid — because this is a simulation).
    pub stage: String,
    pub entries: usize,
    /// Testnet accrual the simulated payout would cover.
    pub amount_testnet_atoms: u128,
    pub is_simulation: bool,
    pub is_paid: bool,
    pub is_spendable_balance: bool,
    pub network: String,
    pub payout_status: String,
}

/// Simulate the monthly payout schedule for the epochs in `totals`.
/// Pure: reads totals, returns schedule rows, moves nothing.
pub fn simulate_payout_schedule(totals: &[EpochTotals], now_unix: u64) -> Vec<PayoutSimulation> {
    totals
        .iter()
        .map(|epoch| {
            let simulated_payout_unix = epoch
                .epoch_end_unix
                .saturating_add(SIMULATED_PAYOUT_DELAY_SECS);
            let stage = if now_unix < epoch.epoch_end_unix {
                "awaiting_epoch_close"
            } else if now_unix < simulated_payout_unix {
                "scheduled_simulation"
            } else {
                "simulation_window_passed_not_paid"
            };
            PayoutSimulation {
                epoch: epoch.epoch.clone(),
                epoch_start_unix: epoch.epoch_start_unix,
                epoch_end_unix: epoch.epoch_end_unix,
                simulated_payout_unix,
                stage: stage.to_string(),
                entries: epoch.entries,
                amount_testnet_atoms: epoch.total_testnet_atoms,
                is_simulation: true,
                is_paid: false,
                is_spendable_balance: false,
                network: NETWORK_LABEL.to_string(),
                payout_status: SIMULATION_PAYOUT_STATUS.to_string(),
            }
        })
        .collect()
}

/// The full monthly-cycle report served to the wallet UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonthlyCycleReport {
    pub generated_at_unix: u64,
    pub network: String,
    pub payout_status: String,
    pub is_spendable_balance: bool,
    pub attribution: String,
    pub simulated_payout_delay_secs: u64,
    pub current_epoch: String,
    pub current_epoch_start_unix: u64,
    pub current_epoch_end_unix: u64,
    pub current_epoch_closes_in_secs: u64,
    pub epochs: Vec<EpochTotals>,
    pub payout_schedule_simulation: Vec<PayoutSimulation>,
    /// The current epoch's simulation row: when this month's
    /// (simulated, unpaid) payout would be scheduled.
    pub next_simulated_payout: Option<PayoutSimulation>,
    pub total_accrued_testnet_atoms: u128,
    pub total_entries: usize,
}

/// Build the monthly-cycle report from real accrual entries.
pub fn monthly_cycle_report(entries: &[AccrualEntry], now_unix: u64) -> MonthlyCycleReport {
    let current = epoch_of_unix(now_unix);
    let epochs = epoch_totals(entries, now_unix);
    let schedule = simulate_payout_schedule(&epochs, now_unix);
    let next_simulated_payout = schedule
        .iter()
        .find(|row| row.epoch == current.label())
        .cloned();
    MonthlyCycleReport {
        generated_at_unix: now_unix,
        network: NETWORK_LABEL.to_string(),
        payout_status: PAYOUT_STATUS.to_string(),
        is_spendable_balance: false,
        attribution: EPOCH_ATTRIBUTION.to_string(),
        simulated_payout_delay_secs: SIMULATED_PAYOUT_DELAY_SECS,
        current_epoch: current.label(),
        current_epoch_start_unix: current.start_unix(),
        current_epoch_end_unix: current.end_unix(),
        current_epoch_closes_in_secs: current.end_unix().saturating_sub(now_unix),
        total_accrued_testnet_atoms: epochs
            .iter()
            .fold(0u128, |sum, e| sum.saturating_add(e.total_testnet_atoms)),
        total_entries: entries.len(),
        epochs,
        payout_schedule_simulation: schedule,
        next_simulated_payout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contribution_accounting::{
        AccrualBreakdown, AccrualRates, ContributionLedger, ContributionMeasurement, GIB,
    };
    use crate::identity::{Identity, Username};

    fn entry(start: u64, end: u64, served_gib: u64) -> AccrualEntry {
        let identity = Identity::generate(Username::new("contributor").unwrap());
        let mut ledger = ContributionLedger::new();
        ledger
            .accrue(
                &identity.public.awe_id,
                &ContributionMeasurement {
                    period_start_unix: start,
                    period_end_unix: end,
                    stored_bytes_confirmed: Some(GIB as u64),
                    bytes_served: Some(served_gib * GIB as u64),
                    uptime_seconds: Some(end - start),
                },
                &AccrualRates::default(),
                end,
            )
            .unwrap()
    }

    #[test]
    fn epoch_boundaries_are_utc_calendar_months() {
        // 2023-11-14T22:13:20Z is in epoch 2023-11,
        // [2023-11-01, 2023-12-01).
        let epoch = epoch_of_unix(1_700_000_000);
        assert_eq!(epoch.label(), "2023-11");
        assert_eq!(epoch.start_unix(), 1_698_796_800);
        assert_eq!(epoch.end_unix(), 1_701_388_800);
        // The boundary instant itself belongs to the next epoch.
        assert_eq!(epoch_of_unix(1_701_388_800).label(), "2023-12");
        assert_eq!(epoch_of_unix(1_701_388_799).label(), "2023-11");
        // Leap-year February 2024 has 29 days.
        let feb = epoch_of_unix(1_706_745_600);
        assert_eq!(feb.label(), "2024-02");
        assert_eq!(feb.end_unix() - feb.start_unix(), 29 * 86_400);
        assert_eq!(feb.end_unix(), 1_709_251_200);
        // December rolls into January of the next year.
        let dec = epoch_of_unix(1_796_083_200); // 2026-12-01
        assert_eq!(dec.label(), "2026-12");
        assert_eq!(dec.next().label(), "2027-01");
        assert_eq!(dec.end_unix(), 1_798_761_600);
        // Round-trip every month of a leap and a common year.
        for year in [2023, 2024, 2026] {
            for month in 1..=12 {
                let e = Epoch { year, month };
                assert_eq!(epoch_of_unix(e.start_unix()), e);
                assert_eq!(epoch_of_unix(e.end_unix() - 1), e);
            }
        }
    }

    #[test]
    fn epoch_totals_sum_real_entries_and_disclose_straddling() {
        // One entry fully inside 2023-11, one straddling into
        // 2023-12 (attributed to December, counted as straddling,
        // not split), "now" inside December.
        let nov = entry(1_698_796_800, 1_698_796_800 + 3600, 2);
        let straddle = entry(1_701_388_800 - 1800, 1_701_388_800 + 1800, 1);
        let now = 1_701_388_800 + 86_400;
        let totals = epoch_totals(&[nov.clone(), straddle.clone()], now);
        assert_eq!(totals.len(), 2);
        let (nov_t, dec_t) = (&totals[0], &totals[1]);
        assert_eq!(nov_t.epoch, "2023-11");
        assert_eq!(nov_t.status, "closed");
        assert_eq!(nov_t.entries, 1);
        assert_eq!(nov_t.straddling_entries, 0);
        assert_eq!(nov_t.total_testnet_atoms, nov.breakdown.total_atoms);
        assert_eq!(nov_t.measured_bytes_served_total, 2 * GIB as u64);
        assert_eq!(nov_t.measured_uptime_seconds_total, 3600);
        assert_eq!(nov_t.stored_bytes_confirmed_max, GIB as u64);
        assert_eq!(dec_t.epoch, "2023-12");
        assert_eq!(dec_t.status, "open");
        assert_eq!(dec_t.entries, 1);
        assert_eq!(dec_t.straddling_entries, 1);
        assert_eq!(dec_t.total_testnet_atoms, straddle.breakdown.total_atoms);
        for t in &totals {
            assert_eq!(t.network, "testnet");
            assert_eq!(t.payout_status, "accrued_testnet_only_not_paid");
            assert!(!t.is_spendable_balance);
            assert_eq!(
                t.total_testnet_atoms,
                t.storage_atoms + t.bandwidth_atoms + t.uptime_atoms
            );
        }
    }

    #[test]
    fn empty_ledger_reports_current_epoch_as_honest_zero() {
        let now = 1_700_000_000;
        let report = monthly_cycle_report(&[], now);
        assert_eq!(report.current_epoch, "2023-11");
        assert_eq!(report.epochs.len(), 1);
        assert_eq!(report.epochs[0].entries, 0);
        assert_eq!(report.epochs[0].total_testnet_atoms, 0);
        assert_eq!(report.total_entries, 0);
        assert_eq!(report.total_accrued_testnet_atoms, 0);
        assert!(!report.is_spendable_balance);
        let next = report.next_simulated_payout.unwrap();
        assert_eq!(next.stage, "awaiting_epoch_close");
        assert_eq!(next.amount_testnet_atoms, 0);
        assert!(next.is_simulation && !next.is_paid && !next.is_spendable_balance);
    }

    #[test]
    fn payout_schedule_simulation_stages_and_labels() {
        let nov = entry(1_698_796_800, 1_698_796_800 + 3600, 2);
        let nov_end = 1_701_388_800;
        let simulated_at = nov_end + SIMULATED_PAYOUT_DELAY_SECS;

        // During November: awaiting close.
        let report = monthly_cycle_report(std::slice::from_ref(&nov), 1_700_000_000);
        let row = &report.payout_schedule_simulation[0];
        assert_eq!(row.epoch, "2023-11");
        assert_eq!(row.stage, "awaiting_epoch_close");
        assert_eq!(row.simulated_payout_unix, simulated_at);
        assert_eq!(row.amount_testnet_atoms, nov.breakdown.total_atoms);

        // After close, before the simulated moment: scheduled
        // simulation (December's own row is also present).
        let report = monthly_cycle_report(std::slice::from_ref(&nov), nov_end + 86_400);
        let row = report
            .payout_schedule_simulation
            .iter()
            .find(|r| r.epoch == "2023-11")
            .unwrap();
        assert_eq!(row.stage, "scheduled_simulation");

        // After the simulated moment: still explicitly not paid.
        let report = monthly_cycle_report(&[nov], simulated_at + 1);
        let row = report
            .payout_schedule_simulation
            .iter()
            .find(|r| r.epoch == "2023-11")
            .unwrap();
        assert_eq!(row.stage, "simulation_window_passed_not_paid");

        for row in &report.payout_schedule_simulation {
            assert!(row.is_simulation);
            assert!(!row.is_paid);
            assert!(!row.is_spendable_balance);
            assert_eq!(row.network, "testnet");
            assert_eq!(row.payout_status, "simulation_only_not_paid");
        }
        assert_eq!(report.payout_status, "accrued_testnet_only_not_paid");
        assert!(report.attribution.contains("period_end"));
    }

    #[test]
    fn report_totals_match_ledger_totals() {
        let entries = vec![
            entry(1_698_796_800, 1_698_796_800 + 3600, 2),
            entry(1_701_388_800, 1_701_388_800 + 7200, 3),
        ];
        let expected: u128 = entries.iter().map(|e| e.breakdown.total_atoms).sum();
        let report = monthly_cycle_report(&entries, 1_701_388_800 + 7200);
        assert_eq!(report.total_accrued_testnet_atoms, expected);
        assert_eq!(report.total_entries, 2);
        assert_eq!(report.current_epoch, "2023-12");
        assert_eq!(
            report.current_epoch_closes_in_secs,
            report.current_epoch_end_unix - (1_701_388_800 + 7200)
        );
        // Breakdown plumbing: component sums survive aggregation.
        let dec = report.epochs.iter().find(|e| e.epoch == "2023-12").unwrap();
        assert_eq!(dec.bandwidth_atoms, entries[1].breakdown.bandwidth_atoms);
        let _ = AccrualBreakdown::default();
    }
}
