//! Tintin-safe unmultiplexed scaling calorimeter (`loki/quadratic-scaling`, pre-PR).
//!
//! Per Tintin (OSDI 2025), Linux `perf_event` multiplexing suffers up to 53.27% count error.
//! This module enforces strict unmultiplexed sampling (`time_running == time_enabled`) and
//! computes two consecutive doubling exponents across `(n, 2n, 4n)` so interpreter startup
//! cancels cleanly. Alerts only when **both** slopes exceed `1.85` (catching accidental
//! `O(n²)` loops and N+1 I/O storms deterministically).

/// Threshold exponent for flagging quadratic scaling across two consecutive doublings.
pub const QUADRATIC_SLOPE_THRESHOLD: f64 = 1.85;

/// One hardware PMU or kernel I/O sample with Tintin multiplexing validity fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterSample {
    pub value: u64,
    pub time_enabled_ns: u64,
    pub time_running_ns: u64,
}

impl CounterSample {
    /// True only when the counter ran unmultiplexed (`time_running == time_enabled > 0`).
    pub fn is_unmultiplexed(&self) -> bool {
        self.time_enabled_ns > 0 && self.time_running_ns == self.time_enabled_ns
    }

    /// Creates a deterministic software/IO counter sample (always unmultiplexed).
    pub fn exact(value: u64) -> Self {
        Self {
            value,
            time_enabled_ns: 1,
            time_running_ns: 1,
        }
    }
}

/// Parsed `/proc/<pid>/io` byte and syscall totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcIoStats {
    pub rchar: u64,
    pub wchar: u64,
    pub syscr: u64,
    pub syscw: u64,
}

/// Parses Linux `/proc/<pid>/io` content into [`ProcIoStats`].
pub fn parse_proc_io(raw: &str) -> ProcIoStats {
    let mut stats = ProcIoStats::default();
    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let Ok(num) = val.trim().parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "rchar" => stats.rchar = num,
            "wchar" => stats.wchar = num,
            "syscr" => stats.syscr = num,
            "syscw" => stats.syscw = num,
            _ => {}
        }
    }
    stats
}

/// Result of evaluating scaling across four input sizes `(0, n, 2n, 4n)`.
#[derive(Debug, Clone, Copy)]
pub struct ScalingVerdict {
    pub slope_first: f64,
    pub slope_second: f64,
    pub is_quadratic: bool,
}

/// Computes consecutive doubling slopes `(p(2n), p(4n))` from unmultiplexed samples at `(n, 2n, 4n, 8n)`.
///
/// Using differences `d(m) = c(2m) - c(m)` cancels constant startup cost so `O(n^k)` yields
/// `log2(d(2m) / d(m)) == k` cleanly on both consecutive doublings. Returns `None` if any
/// sample was multiplexed (`time_running != time_enabled`) or non-monotonic.
pub fn evaluate_doubling_slopes(
    c1: CounterSample,
    c2: CounterSample,
    c4: CounterSample,
    c8: CounterSample,
) -> Option<ScalingVerdict> {
    if !c1.is_unmultiplexed()
        || !c2.is_unmultiplexed()
        || !c4.is_unmultiplexed()
        || !c8.is_unmultiplexed()
    {
        return None;
    }
    let d1 = c2.value.checked_sub(c1.value)?;
    let d2 = c4.value.checked_sub(c2.value)?;
    let d4 = c8.value.checked_sub(c4.value)?;
    if d1 == 0 || d2 == 0 || d4 == 0 {
        return None;
    }

    let slope_first = (d2 as f64 / d1 as f64).log2();
    let slope_second = (d4 as f64 / d2 as f64).log2();
    let min_slope = slope_first.min(slope_second);
    let is_quadratic = min_slope >= QUADRATIC_SLOPE_THRESHOLD;
    Some(ScalingVerdict {
        slope_first,
        slope_second,
        is_quadratic,
    })
}

/// Formats a `loki/quadratic-scaling` diagnostic when both doubling slopes exceed `1.85`.
pub fn check_scaling_samples(
    target: &str,
    metric_name: &str,
    samples: [CounterSample; 4],
) -> Option<String> {
    let verdict = evaluate_doubling_slopes(samples[0], samples[1], samples[2], samples[3])?;
    verdict.is_quadratic.then(|| {
        format!(
            concat!(
                "{}:1: loki/quadratic-scaling: {} scales quadratically across 1x/2x/4x ",
                "(exponents {:.2}, {:.2} >= {:.2}) | Fix: eliminate nested O(n^2) scan or N+1 I/O.",
            ),
            target,
            metric_name,
            verdict.slope_first,
            verdict.slope_second,
            QUADRATIC_SLOPE_THRESHOLD,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quadratic_vs_linear_and_multiplexed() {
        let base = 50_000u64;
        let quad = [
            CounterSample::exact(base + 64),
            CounterSample::exact(base + 256),
            CounterSample::exact(base + 1024),
            CounterSample::exact(base + 4096),
        ];
        let hit = check_scaling_samples("store.py", "wchar", quad);
        assert!(hit.is_some(), "expected quadratic scaling hit");

        let linear = [
            CounterSample::exact(base + 100),
            CounterSample::exact(base + 200),
            CounterSample::exact(base + 400),
            CounterSample::exact(base + 800),
        ];
        assert!(check_scaling_samples("store.py", "wchar", linear).is_none());

        let multiplexed = [
            CounterSample::exact(base + 64),
            CounterSample {
                value: base + 256,
                time_enabled_ns: 1000,
                time_running_ns: 500,
            },
            CounterSample::exact(base + 1024),
            CounterSample::exact(base + 4096),
        ];
        assert!(
            check_scaling_samples("store.py", "instructions", multiplexed).is_none(),
            "Tintin rule: multiplexed sample must abstain"
        );
    }

    #[test]
    fn parses_linux_proc_io() {
        let raw = "rchar: 4096\nwchar: 8192\nsyscr: 12\nsyscw: 24\n";
        let stats = parse_proc_io(raw);
        assert_eq!(stats.rchar, 4096);
        assert_eq!(stats.wchar, 8192);
        assert_eq!(stats.syscr, 12);
        assert_eq!(stats.syscw, 24);
    }
}
