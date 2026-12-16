//! User-controlled resource-sharing limits.
//!
//! The node owner, not the network, decides how much of this device may be
//! used. Limits are fail-closed: sharing is disabled by default and every
//! cap defaults to zero, so a fresh node admits no remote work until the
//! owner explicitly opts in with concrete caps. A request is admitted only
//! when sharing is enabled and every dimension fits inside its cap; there
//! is no partial admission and no dimension is treated as unlimited.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Master opt-in. False (the default) admits nothing.
    pub sharing_enabled: bool,
    /// Maximum CPU share, percent of one core (0..=100 per core offered).
    pub max_cpu_percent: u32,
    /// Maximum RAM a remote task may reserve, MiB.
    pub max_ram_mb: u64,
    /// Maximum storage offered to the network, MiB.
    pub max_storage_mb: u64,
    /// Maximum sustained bandwidth offered, kbit/s.
    pub max_bandwidth_kbps: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRequest {
    pub cpu_percent: u32,
    pub ram_mb: u64,
    pub storage_mb: u64,
    pub bandwidth_kbps: u64,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ResourceLimitError {
    #[error("cpu percent cap {0} exceeds 100")]
    CpuPercentTooLarge(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    /// Sharing is disabled by the owner (the default state).
    SharingDisabled,
    /// A dimension exceeded its cap; names the first exceeded dimension.
    ExceedsCap(&'static str),
}

impl ResourceLimits {
    /// Fail-closed default: sharing off, all caps zero.
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn validate(&self) -> Result<(), ResourceLimitError> {
        if self.max_cpu_percent > 100 {
            return Err(ResourceLimitError::CpuPercentTooLarge(self.max_cpu_percent));
        }
        Ok(())
    }

    /// Decide whether a remote resource request fits the owner's caps.
    /// Zero-sized requests still require sharing to be enabled: opting in
    /// is an explicit owner action, never inferred.
    pub fn admit(&self, request: &ResourceRequest) -> Admission {
        if !self.sharing_enabled {
            return Admission::SharingDisabled;
        }
        if request.cpu_percent > self.max_cpu_percent {
            return Admission::ExceedsCap("cpu_percent");
        }
        if request.ram_mb > self.max_ram_mb {
            return Admission::ExceedsCap("ram_mb");
        }
        if request.storage_mb > self.max_storage_mb {
            return Admission::ExceedsCap("storage_mb");
        }
        if request.bandwidth_kbps > self.max_bandwidth_kbps {
            return Admission::ExceedsCap("bandwidth_kbps");
        }
        Admission::Admitted
    }

    /// Cap a self-report so the node never advertises more than the owner
    /// allows, even if the host physically has more available.
    pub fn clamp_report(&self, available: &ResourceRequest) -> ResourceRequest {
        if !self.sharing_enabled {
            return ResourceRequest::default();
        }
        ResourceRequest {
            cpu_percent: available.cpu_percent.min(self.max_cpu_percent),
            ram_mb: available.ram_mb.min(self.max_ram_mb),
            storage_mb: available.storage_mb.min(self.max_storage_mb),
            bandwidth_kbps: available.bandwidth_kbps.min(self.max_bandwidth_kbps),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opted_in() -> ResourceLimits {
        ResourceLimits {
            sharing_enabled: true,
            max_cpu_percent: 25,
            max_ram_mb: 512,
            max_storage_mb: 1024,
            max_bandwidth_kbps: 8000,
        }
    }

    #[test]
    fn default_limits_admit_nothing() {
        let limits = ResourceLimits::disabled();
        assert_eq!(
            limits.admit(&ResourceRequest::default()),
            Admission::SharingDisabled
        );
        let small = ResourceRequest {
            cpu_percent: 1,
            ram_mb: 1,
            storage_mb: 1,
            bandwidth_kbps: 1,
        };
        assert_eq!(limits.admit(&small), Admission::SharingDisabled);
        assert_eq!(limits.clamp_report(&small), ResourceRequest::default());
    }

    #[test]
    fn request_inside_caps_is_admitted() {
        let req = ResourceRequest {
            cpu_percent: 25,
            ram_mb: 512,
            storage_mb: 1024,
            bandwidth_kbps: 8000,
        };
        assert_eq!(opted_in().admit(&req), Admission::Admitted);
    }

    #[test]
    fn each_dimension_is_capped() {
        let limits = opted_in();
        let base = ResourceRequest {
            cpu_percent: 10,
            ram_mb: 10,
            storage_mb: 10,
            bandwidth_kbps: 10,
        };
        for (req, dim) in [
            (
                ResourceRequest {
                    cpu_percent: 26,
                    ..base
                },
                "cpu_percent",
            ),
            (
                ResourceRequest {
                    ram_mb: 513,
                    ..base
                },
                "ram_mb",
            ),
            (
                ResourceRequest {
                    storage_mb: 1025,
                    ..base
                },
                "storage_mb",
            ),
            (
                ResourceRequest {
                    bandwidth_kbps: 8001,
                    ..base
                },
                "bandwidth_kbps",
            ),
        ] {
            assert_eq!(limits.admit(&req), Admission::ExceedsCap(dim));
        }
    }

    #[test]
    fn report_is_clamped_to_owner_caps() {
        let available = ResourceRequest {
            cpu_percent: 100,
            ram_mb: 8192,
            storage_mb: 99999,
            bandwidth_kbps: 100000,
        };
        assert_eq!(
            opted_in().clamp_report(&available),
            ResourceRequest {
                cpu_percent: 25,
                ram_mb: 512,
                storage_mb: 1024,
                bandwidth_kbps: 8000
            }
        );
    }

    #[test]
    fn cpu_cap_over_100_is_invalid() {
        let mut limits = opted_in();
        limits.max_cpu_percent = 101;
        assert_eq!(
            limits.validate(),
            Err(ResourceLimitError::CpuPercentTooLarge(101))
        );
        assert_eq!(opted_in().validate(), Ok(()));
    }
}
