//! Timing summaries written into the benchmark JSON.

use serde::Serialize;

/// `min`, `max` and `avg` — what the revocation sweep reports per scale.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Summary {
    pub min: f64,
    pub max: f64,
    pub avg: f64,
}

/// Which sample is reported as p95. Each stack keeps its own rule so its numbers
/// stay comparable with its recorded results.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum P95 {
    /// `sorted[floor(n * 0.95)]` (zk-friendly).
    FloorN,
    /// `sorted[floor((n - 1) * 0.95)]` (standard).
    FloorNMinus1,
}

/// The five-number summary the prove/verify benches report, with the JSON
/// field names the plot scripts expect.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SummaryMs {
    pub min_ms: f64,
    pub max_ms: f64,
    pub avg_ms: f64,
    pub median_ms: f64,
    pub p95_ms: f64,
}

pub fn mean(values: &[f64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

fn sorted(values: &[f64]) -> Vec<f64> {
    let mut out = values.to_vec();
    out.sort_by(f64::total_cmp);
    out
}

pub fn summary(values: &[f64]) -> Option<Summary> {
    let (&first, rest) = values.split_first()?;
    let (min, max, sum) = rest.iter().fold((first, first, first), |(lo, hi, acc), &v| {
        (lo.min(v), hi.max(v), acc + v)
    });
    Some(Summary {
        min,
        max,
        avg: sum / values.len() as f64,
    })
}

pub fn summary_ms(values: &[f64], p95: P95) -> Option<SummaryMs> {
    if values.is_empty() {
        return None;
    }
    let sorted = sorted(values);
    let n = sorted.len();
    let median = if n.is_multiple_of(2) {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    } else {
        sorted[n / 2]
    };
    Some(SummaryMs {
        min_ms: sorted[0],
        max_ms: sorted[n - 1],
        avg_ms: sorted.iter().sum::<f64>() / n as f64,
        median_ms: median,
        p95_ms: sorted[(match p95 {
            P95::FloorN => (n as f64 * 0.95) as usize,
            P95::FloorNMinus1 => ((n - 1) as f64 * 0.95) as usize,
        })
        .min(n - 1)],
    })
}

/// Revocation status bits packed per Merkle leaf (253 fits in a BN254 scalar).
pub const BITS_PER_LEAF: u32 = 253;

/// Packed depth for a population of `2^29` at [`BITS_PER_LEAF`] bits per leaf.
pub const DEPTH_AT_2_29: f64 = 22.0;

/// Packed status-list Merkle depth for a population of `2^revoc_log2`.
pub const fn packed_merkle_depth(revoc_log2: u32) -> u32 {
    (1u64 << revoc_log2)
        .div_ceil(BITS_PER_LEAF as u64)
        .next_power_of_two()
        .trailing_zeros()
}

/// Linear fit `|pi| ≈ a*d + b` of proof wire size against packed Merkle depth `d`.
#[derive(Clone, Debug, Serialize)]
pub struct DepthFit {
    pub formula: String,
    pub r2: f64,
    #[serde(rename = "maxAbsRelErrorPct")]
    pub max_abs_rel_error_pct: f64,
    #[serde(rename = "extrapolated_2_29_d22_bytes")]
    pub extrapolated_2_29_d22_bytes: i64,
}

/// Rounds `value` to `decimals` decimal places.
pub fn round_to(value: f64, decimals: i32) -> f64 {
    let scale = 10f64.powi(decimals);
    (value * scale).round() / scale
}

/// Fits `|pi| ≈ a*d + b` over `(merkle_depth, serialized_proof_bytes)` samples.
pub fn fit_depth(points: &[(f64, f64)]) -> Option<DepthFit> {
    let n = points.len();
    if n < 2 {
        return None;
    }

    let (sum_x, sum_y, sum_xx, sum_xy) = points.iter().fold(
        (0.0, 0.0, 0.0, 0.0),
        |(sx, sy, sxx, sxy), &(x, y)| (sx + x, sy + y, sxx + x * x, sxy + x * y),
    );
    let n_f = n as f64;
    let denom = n_f * sum_xx - sum_x * sum_x;
    if denom == 0.0 {
        return None;
    }
    let a = (n_f * sum_xy - sum_x * sum_y) / denom;
    let b = (sum_y - a * sum_x) / n_f;

    let mean_y = sum_y / n_f;
    let mut ss_res = 0.0;
    let mut ss_tot = 0.0;
    let mut max_abs_rel = 0.0f64;
    for &(x, y) in points {
        let err = y - (a * x + b);
        ss_res += err * err;
        ss_tot += (y - mean_y).powi(2);
        if y > 0.0 {
            max_abs_rel = max_abs_rel.max(err.abs() / y);
        }
    }

    Some(DepthFit {
        formula: format!(
            "|pi| ≈ {}*d + {} bytes  (~{:.1} KB*d + {:.0} KB)",
            a.round(),
            b.round(),
            a / 1024.0,
            b / 1024.0
        ),
        r2: round_to(if ss_tot == 0.0 { 1.0 } else { 1.0 - ss_res / ss_tot }, 4),
        max_abs_rel_error_pct: round_to(max_abs_rel * 100.0, 2),
        extrapolated_2_29_d22_bytes: (a * DEPTH_AT_2_29 + b).round() as i64,
    })
}

/// Element-wise sum of two equal-length series, for the derived
/// `proverTotal` and `fullCycle` rows.
pub fn add_series(a: &[f64], b: &[f64]) -> Vec<f64> {
    a.iter().zip(b).map(|(x, y)| x + y).collect()
}

/// `label  min=… avg=… median=… p95=… max=…`.
pub fn print_stats(label: &str, values: &[f64], p95: P95) {
    let Some(s) = summary_ms(values, p95) else {
        return;
    };
    println!(
        "{label:<18} min={:>9.2}ms  avg={:>9.2}ms  median={:>9.2}ms  p95={:>9.2}ms  max={:>9.2}ms",
        s.min_ms, s.avg_ms, s.median_ms, s.p95_ms, s.max_ms
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_series_have_no_summary() {
        assert!(summary(&[]).is_none());
        assert!(summary_ms(&[], P95::FloorN).is_none());
        assert!(mean(&[]).is_none());
    }

    #[test]
    fn median_averages_the_middle_pair_for_even_counts() {
        let s = summary_ms(&[4.0, 1.0, 3.0, 2.0], P95::FloorN).unwrap();
        assert_eq!(s.min_ms, 1.0);
        assert_eq!(s.max_ms, 4.0);
        assert_eq!(s.median_ms, 2.5);
        assert_eq!(s.avg_ms, 2.5);
        // floor(4 * 0.95) == 3
        assert_eq!(s.p95_ms, 4.0);
        // floor((4 - 1) * 0.95) == 2
        let s = summary_ms(&[4.0, 1.0, 3.0, 2.0], P95::FloorNMinus1).unwrap();
        assert_eq!(s.p95_ms, 3.0);
    }

    #[test]
    fn median_takes_the_middle_for_odd_counts() {
        let s = summary_ms(&[5.0, 1.0, 3.0], P95::FloorN).unwrap();
        assert_eq!(s.median_ms, 3.0);
    }

    #[test]
    fn series_add_element_wise() {
        assert_eq!(add_series(&[1.0, 2.0], &[10.0, 20.0]), [11.0, 22.0]);
    }

    #[test]
    fn summary_computes_min_max_avg() {
        let s = summary(&[4.0, 1.0, 3.0, 2.0]).unwrap();
        assert_eq!((s.min, s.max, s.avg), (1.0, 4.0, 2.5));
    }

    #[test]
    fn depth_matches_the_recorded_scales() {
        assert_eq!(packed_merkle_depth(12), 5);
        assert_eq!(packed_merkle_depth(16), 9);
        assert_eq!(packed_merkle_depth(20), 13);
        assert_eq!(packed_merkle_depth(24), 17);
    }

    #[test]
    fn fit_depth_recovers_exact_line() {
        assert!(fit_depth(&[]).is_none());
        assert!(fit_depth(&[(5.0, 1000.0)]).is_none());
        let fit = fit_depth(&[(5.0, 7000.0), (9.0, 11_000.0), (13.0, 15_000.0)]).unwrap();
        assert_eq!(fit.r2, 1.0);
        assert_eq!(fit.max_abs_rel_error_pct, 0.0);
        assert_eq!(fit.extrapolated_2_29_d22_bytes, 24_000);
        assert!(fit.formula.starts_with("|pi| ≈ 1000*d + 2000 bytes"));
    }
}
