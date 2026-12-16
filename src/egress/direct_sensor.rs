//! Independent direct-attempt egress observation sensor (Linux / Kubernetes).
//!
//! Reads kernel network-namespace `OutNoRoutes` counters (`/proc/<pid>/net/snmp`
//! & `snmp6`) or Cilium/Hubble Prometheus egress-drop counters and converts
//! monotonic deltas into `EgressObservationV1::DirectAttempts`.
//!
//! Platform honesty invariant (`AGENTS.md` / `EGRESS_CONTROL.md`):
//! - On Linux/K8s, reports observed direct blocked attempts only when a real
//!   kernel or CNI counter source is readable.
//! - On macOS (non-Linux), `linux_direct_sensor_available()` is strictly
//!   `false` and `egress/coverage` always reports `direct_attempts_unobserved`.

use crate::control::egress_decision::{EgressBindingV1, EgressObservationV1};
use std::path::Path;

/// Raw monotonic direct-attempt drop counters read from a kernel netns or CNI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectAttemptCounters {
    pub ipv4_no_route: u64,
    pub ipv6_no_route: u64,
}

/// Returns `true` only on Linux when `/proc/net/snmp` or an explicit Cilium
/// metrics source is readable. Always `false` on macOS and other non-Linux OSes.
pub fn linux_direct_sensor_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/proc/net/snmp").is_file()
            || std::env::var_os("AI_GUARD_CILIUM_METRICS_URL").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Parses Linux `/proc/<pid>/net/snmp` and extracts `Ip: OutNoRoutes`.
pub fn parse_snmp_out_no_routes(content: &str) -> Option<u64> {
    let mut lines = content.lines();
    while let Some(header) = lines.next() {
        let Some(header_fields) = header.strip_prefix("Ip:") else {
            continue;
        };
        let values_line = lines.next()?;
        let Some(value_fields) = values_line.strip_prefix("Ip:") else {
            continue;
        };
        let idx = header_fields
            .split_whitespace()
            .position(|col| col == "OutNoRoutes")?;
        let raw = value_fields.split_whitespace().nth(idx)?;
        return raw.parse::<u64>().ok();
    }
    None
}

/// Parses Linux `/proc/<pid>/net/snmp6` and extracts `Ip6OutNoRoutes`.
pub fn parse_snmp6_out_no_routes(content: &str) -> Option<u64> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("Ip6OutNoRoutes") {
            return parts.next().and_then(|raw| raw.parse::<u64>().ok());
        }
    }
    None
}

/// Parses Cilium/Hubble Prometheus drop metrics (`cilium_drop_count_total` or
/// `hubble_drop_total`) with `direction="EGRESS"` (case-insensitive) and sums
/// observed egress drops.
pub fn parse_cilium_egress_drops(metrics_text: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut matched_any = false;
    for line in metrics_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !(trimmed.starts_with("cilium_drop_count_total")
            || trimmed.starts_with("hubble_drop_total"))
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !lower.contains("direction=\"egress\"") {
            continue;
        }
        let Some(value_str) = trimmed.split_whitespace().last() else {
            continue;
        };
        if let Ok(parsed) = value_str.parse::<f64>()
            && parsed.is_finite()
            && parsed >= 0.0
        {
            matched_any = true;
            total = total.saturating_add(parsed.trunc() as u64);
        }
    }
    matched_any.then_some(total)
}

/// Reads `/proc/<pid>/net/{snmp,snmp6}` from the given directory.
pub fn read_proc_net_counters(proc_net_dir: &Path) -> Option<DirectAttemptCounters> {
    let snmp = std::fs::read_to_string(proc_net_dir.join("snmp")).ok()?;
    let ipv4_no_route = parse_snmp_out_no_routes(&snmp)?;
    let ipv6_no_route = std::fs::read_to_string(proc_net_dir.join("snmp6"))
        .ok()
        .and_then(|s| parse_snmp6_out_no_routes(&s))
        .unwrap_or(0);
    Some(DirectAttemptCounters {
        ipv4_no_route,
        ipv6_no_route,
    })
}

/// Stateful sampler that tracks baseline counters per worker netns and emits
/// `EgressObservationV1::DirectAttempts` only when new blocked direct attempts
/// are observed.
#[derive(Debug, Default)]
pub struct DirectAttemptSampler {
    baseline: Option<DirectAttemptCounters>,
}

impl DirectAttemptSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates baseline with `current` counters and returns a
    /// `DirectAttempts` observation when at least one new drop occurred.
    pub fn observe_counters(
        &mut self,
        binding: EgressBindingV1,
        current: DirectAttemptCounters,
    ) -> Option<EgressObservationV1> {
        let Some(prev) = self.baseline else {
            self.baseline = Some(current);
            if current.ipv4_no_route > 0 || current.ipv6_no_route > 0 {
                return Some(EgressObservationV1::DirectAttempts {
                    binding,
                    ipv4_no_route: current.ipv4_no_route,
                    ipv6_no_route: current.ipv6_no_route,
                });
            }
            return None;
        };
        let dv4 = current.ipv4_no_route.saturating_sub(prev.ipv4_no_route);
        let dv6 = current.ipv6_no_route.saturating_sub(prev.ipv6_no_route);
        self.baseline = Some(current);
        if dv4 == 0 && dv6 == 0 {
            return None;
        }
        Some(EgressObservationV1::DirectAttempts {
            binding,
            ipv4_no_route: dv4,
            ipv6_no_route: dv6,
        })
    }

    /// Samples a Linux `/proc/<pid>/net` directory directly.
    pub fn sample_proc_net(
        &mut self,
        binding: EgressBindingV1,
        proc_net_dir: &Path,
    ) -> Option<EgressObservationV1> {
        let counters = read_proc_net_counters(proc_net_dir)?;
        self.observe_counters(binding, counters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::ids::{DigestV1, IdV1};

    fn test_binding() -> EgressBindingV1 {
        EgressBindingV1 {
            session_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            worker_id: "00000000-0000-4000-8000-000000000002".to_owned(),
            attempt_id: "00000000-0000-4000-8000-000000000003".to_owned(),
            channel_id: IdV1::parse("00000000-0000-4000-8000-000000000004").unwrap(),
            epoch: 1,
            context_digest: DigestV1::of(b"ctx"),
        }
    }

    #[test]
    fn parses_linux_proc_net_snmp_and_snmp6_no_route_counters() {
        let snmp = "\
Ip: Forwarding DefaultTTL InReceives OutRequests OutDiscards OutNoRoutes
Ip: 2 64 12 34 0 7
Icmp: InMsgs
Icmp: 0
";
        let snmp6 = "Ip6InReceives 10\nIp6OutNoRoutes 3\n";
        assert_eq!(parse_snmp_out_no_routes(snmp), Some(7));
        assert_eq!(parse_snmp6_out_no_routes(snmp6), Some(3));
    }

    #[test]
    fn parses_cilium_egress_drop_metrics_and_ignores_ingress() {
        let metrics = "\
# TYPE cilium_drop_count_total counter
cilium_drop_count_total{direction=\"INGRESS\",reason=\"Policy denied\"} 99
cilium_drop_count_total{direction=\"EGRESS\",reason=\"Policy denied\"} 4
hubble_drop_total{direction=\"EGRESS\",reason=\"POLICY_DENIED\"} 2
";
        assert_eq!(parse_cilium_egress_drops(metrics), Some(6));
    }

    #[test]
    fn sampler_emits_monotonic_deltas_as_direct_attempts_observations() {
        let mut sampler = DirectAttemptSampler::new();
        assert!(
            sampler
                .observe_counters(test_binding(), DirectAttemptCounters::default())
                .is_none()
        );
        let obs = sampler
            .observe_counters(
                test_binding(),
                DirectAttemptCounters {
                    ipv4_no_route: 2,
                    ipv6_no_route: 1,
                },
            )
            .expect("delta emitted");
        assert_eq!(
            obs,
            EgressObservationV1::DirectAttempts {
                binding: test_binding(),
                ipv4_no_route: 2,
                ipv6_no_route: 1,
            }
        );
        assert!(
            sampler
                .observe_counters(
                    test_binding(),
                    DirectAttemptCounters {
                        ipv4_no_route: 2,
                        ipv6_no_route: 1,
                    }
                )
                .is_none(),
            "zero delta emits no duplicate event"
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn macos_never_falsifies_linux_direct_sensor_availability() {
        assert!(!linux_direct_sensor_available());
    }
}
