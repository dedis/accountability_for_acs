//! The summary JSON both prove/verify benchmarks write; see
//! [`bench_core::report::write`].

use bench_core::stats::{self, SummaryMs, P95};
use bench_core::time;
use serde::Serialize;

#[derive(Serialize)]
pub struct Meta {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub variant: &'static str,
    #[serde(rename = "N")]
    pub n: usize,
    #[serde(rename = "credentialMode")]
    pub credential_mode: &'static str,
    #[serde(rename = "timestampIso")]
    pub timestamp_iso: String,
}

#[derive(Serialize)]
pub struct Results {
    #[serde(rename = "successfulIters")]
    pub successful_iters: usize,
}

#[derive(Serialize)]
pub struct AvgMs {
    pub witness: Option<f64>,
    pub prove: Option<f64>,
    pub verify: Option<f64>,
}

#[derive(Serialize)]
pub struct StatsMs {
    pub witness: Option<SummaryMs>,
    pub prove: Option<SummaryMs>,
    pub verify: Option<SummaryMs>,
    #[serde(rename = "proverTotal")]
    pub prover_total: Option<SummaryMs>,
    #[serde(rename = "fullCycle")]
    pub full_cycle: Option<SummaryMs>,
}

#[derive(Serialize)]
pub struct TimingSummary {
    pub meta: Meta,
    pub results: Results,
    #[serde(rename = "avgMs")]
    pub avg_ms: AvgMs,
    #[serde(rename = "statsMs")]
    pub stats_ms: StatsMs,
}

impl TimingSummary {
    /// Builds the summary report from the three per-iteration timing series.
    pub fn from_series(
        variant: &'static str,
        n: usize,
        witness_ms: &[f64],
        prove_ms: &[f64],
        verify_ms: &[f64],
    ) -> Self {
        let prover_total = stats::add_series(witness_ms, prove_ms);
        let full_cycle = stats::add_series(&prover_total, verify_ms);
        let witness = stats::summary_ms(witness_ms, P95::FloorN);
        let prove = stats::summary_ms(prove_ms, P95::FloorN);
        let verify = stats::summary_ms(verify_ms, P95::FloorN);
        Self {
            meta: Meta {
                kind: "zk-friendly",
                variant,
                n,
                credential_mode: "init_once_per_show_refresh",
                timestamp_iso: time::iso8601_now(),
            },
            results: Results {
                successful_iters: witness_ms.len(),
            },
            avg_ms: AvgMs {
                witness: witness.map(|s| s.avg_ms),
                prove: prove.map(|s| s.avg_ms),
                verify: verify.map(|s| s.avg_ms),
            },
            stats_ms: StatsMs {
                witness,
                prove,
                verify,
                prover_total: stats::summary_ms(&prover_total, P95::FloorN),
                full_cycle: stats::summary_ms(&full_cycle, P95::FloorN),
            },
        }
    }
}
