//! Rebuilds `*_summary.csv` and `*_fit.csv` from an existing `*_runs.csv`.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{bail, Context as _, Result};
use clap::Parser;
use revocation::csv::{self, Table};
use revocation::experiment::{FIT_HEADERS, RUN_HEADERS, SUMMARY_HEADERS};
use revocation::paths::{self, with_suffix};
use revocation::stats::{self, Sample};

const MPC_SUMMARY_HEADERS: [&str; 9] = [
    "benchmark",
    "set_size",
    "runs",
    "n_after_filter_mean",
    "t_total_mean_ms",
    "t_total_std_ms",
    "t_link_mean_ms",
    "t_decrypt_mean_ms",
    "t_per_input_cft_mean_ms",
];

const MPC_FIT_HEADERS: [&str; 5] = ["benchmark", "k_ms_per_pair", "formula", "r2", "n_samples"];

const VALID: [&str; 5] = [
    "direct-decrypt",
    "link-decrypt",
    "mpc-decrypt",
    "lwe-decrypt",
    "lwe-link-decrypt",
];

const LWE_SUMMARY_HEADERS: [&str; 10] = [
    "benchmark",
    "set_size",
    "runs",
    "shares_mean_ms",
    "mpc_wall_mean_ms",
    "mpc_wall_std_ms",
    "mpc_online_mean_ms",
    "mpc_offline_mean_ms",
    "integrity_mean_ms",
    "t_per_input_cft_mean_ms",
];

/// One row of a `*_runs.csv`, with the columns every regeneration path needs.
struct Run {
    set_size: u64,
    /// Empty for the MPC sweep, which does not vary the recurring rate.
    recurring_pct: Option<i64>,
    run: u64,
    /// Passed through verbatim; empty for the MPC sweep.
    pid_threshold: String,
    n_after_filter: f64,
    t_total_ms: f64,
    t_link_ms: f64,
    t_decrypt_ms: f64,
    t_per_input_cft_ms: f64,
}

fn load(path: &Path) -> Result<Vec<Run>> {
    let table = Table::read(path)?;
    let col = |name: &str| table.column(name);
    let (set_size, recurring_pct, run, pid_threshold) = (
        col("set_size")?,
        col("recurring_pct")?,
        col("run")?,
        col("pid_threshold")?,
    );
    let (n_after_filter, t_total_ms, t_link_ms, t_decrypt_ms, t_per_input_cft_ms) = (
        col("n_after_filter")?,
        col("t_total_ms")?,
        col("t_link_ms")?,
        col("t_decrypt_ms")?,
        col("t_per_input_cft_ms")?,
    );

    table
        .rows()
        .enumerate()
        .map(|(i, row)| {
            (|| -> Result<Run> {
                Ok(Run {
                    set_size: row.parse(set_size, "set_size")?,
                    recurring_pct: row
                        .parse_opt::<f64>(recurring_pct, "recurring_pct")?
                        .map(|p| p.round() as i64),
                    run: row.parse(run, "run")?,
                    pid_threshold: row.text(pid_threshold).to_string(),
                    n_after_filter: row.parse(n_after_filter, "n_after_filter")?,
                    t_total_ms: row.parse(t_total_ms, "t_total_ms")?,
                    t_link_ms: row.parse(t_link_ms, "t_link_ms")?,
                    t_decrypt_ms: row.parse(t_decrypt_ms, "t_decrypt_ms")?,
                    t_per_input_cft_ms: row.parse(t_per_input_cft_ms, "t_per_input_cft_ms")?,
                })
            })()
            .with_context(|| format!("row {}", i + 2))
        })
        .collect()
}

/// What the tool reports once it has rewritten the CSVs.
struct Report {
    sizes: Vec<u64>,
    summary_rows: usize,
    formula: String,
    n_samples: usize,
}

fn regenerate_grid(benchmark: &str, runs: &[Run], prefix: &Path) -> Result<Report> {
    let sizes: Vec<u64> = runs
        .iter()
        .map(|r| r.set_size)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let pcts: Vec<i64> = runs
        .iter()
        .filter_map(|r| r.recurring_pct)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut summary_rows = Vec::new();
    for &set_size in &sizes {
        for &pct in &pcts {
            let subset: Vec<&Run> = runs
                .iter()
                .filter(|r| r.set_size == set_size && r.recurring_pct == Some(pct))
                .collect();
            if subset.is_empty() {
                continue;
            }

            let total = stats::mean_std(&subset.iter().map(|r| r.t_total_ms).collect::<Vec<_>>());
            let link = stats::mean_std(&subset.iter().map(|r| r.t_link_ms).collect::<Vec<_>>());
            let decrypt =
                stats::mean_std(&subset.iter().map(|r| r.t_decrypt_ms).collect::<Vec<_>>());
            let per_cft = stats::mean_std(
                &subset
                    .iter()
                    .map(|r| r.t_per_input_cft_ms)
                    .collect::<Vec<_>>(),
            );
            let n_after =
                stats::mean_std(&subset.iter().map(|r| r.n_after_filter).collect::<Vec<_>>());

            summary_rows.push(vec![
                benchmark.to_string(),
                set_size.to_string(),
                pct.to_string(),
                subset.len().to_string(),
                subset[0].pid_threshold.clone(),
                n_after.mean.to_string(),
                format!("{:.3}", total.mean),
                format!("{:.3}", total.std),
                format!("{:.3}", link.mean),
                format!("{:.3}", decrypt.mean),
                format!("{:.4}", per_cft.mean),
            ]);
        }
    }

    csv::write(
        &with_suffix(prefix, "_summary.csv"),
        &SUMMARY_HEADERS,
        &summary_rows,
    )?;

    let samples: Vec<Sample> = runs
        .iter()
        .map(|r| Sample {
            x: r.set_size as f64,
            z: r.n_after_filter,
            y: r.t_total_ms,
        })
        .collect();
    let model = stats::fit_time_model(&samples);
    let formula = model.formula();

    csv::write(
        &with_suffix(prefix, "_fit.csv"),
        &FIT_HEADERS,
        &[vec![
            benchmark.to_string(),
            model.t1.map_or_else(String::new, |v| format!("{v:.6}")),
            model.t2.map_or_else(String::new, |v| format!("{v:.6}")),
            formula.clone(),
            samples.len().to_string(),
        ]],
    )?;

    Ok(Report {
        sizes,
        summary_rows: summary_rows.len(),
        formula,
        n_samples: samples.len(),
    })
}

fn regenerate_mpc(runs: &[Run], prefix: &Path) -> Result<Report> {
    const BENCHMARK: &str = "mpc-decrypt";

    let mut sorted: Vec<&Run> = runs.iter().collect();
    sorted.sort_by_key(|r| (r.set_size, r.run));

    // The MPC sweep measures a single undivided phase, so the grid columns that
    // do not apply are written empty, as the JS did.
    let run_rows: Vec<Vec<String>> = sorted
        .iter()
        .map(|r| {
            vec![
                BENCHMARK.to_string(),
                r.set_size.to_string(),
                String::new(),
                r.run.to_string(),
                String::new(),
                String::new(),
                r.set_size.to_string(),
                r.t_total_ms.to_string(),
                "0".to_string(),
                r.t_total_ms.to_string(),
                round_to(r.t_total_ms / r.set_size as f64, 7),
                String::new(),
                String::new(),
                String::new(),
            ]
        })
        .collect();
    csv::write(&with_suffix(prefix, "_runs.csv"), &RUN_HEADERS, &run_rows)?;

    let sizes: Vec<u64> = sorted
        .iter()
        .map(|r| r.set_size)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let summary_rows: Vec<Vec<String>> = sizes
        .iter()
        .map(|&set_size| {
            let subset: Vec<&&Run> = sorted.iter().filter(|r| r.set_size == set_size).collect();
            let total = stats::mean_std(&subset.iter().map(|r| r.t_total_ms).collect::<Vec<_>>());
            let per_cft = stats::mean_std(
                &subset
                    .iter()
                    .map(|r| r.t_per_input_cft_ms)
                    .collect::<Vec<_>>(),
            );
            vec![
                BENCHMARK.to_string(),
                set_size.to_string(),
                subset.len().to_string(),
                set_size.to_string(),
                format!("{:.3}", total.mean),
                format!("{:.3}", total.std),
                "0.000".to_string(),
                format!("{:.3}", total.mean),
                format!("{:.4}", per_cft.mean),
            ]
        })
        .collect();
    csv::write(
        &with_suffix(prefix, "_summary.csv"),
        &MPC_SUMMARY_HEADERS,
        &summary_rows,
    )?;

    let model = stats::fit_pairwise_model(
        &sorted.iter().map(|r| r.set_size).collect::<Vec<_>>(),
        &sorted.iter().map(|r| r.t_total_ms).collect::<Vec<_>>(),
    );
    let formula = format!(
        "t_total_ms ≈ {}·set_size·(set_size - 1)/2",
        model
            .k
            .map_or_else(|| "?".to_string(), |k| format!("{k:.4}"))
    );
    csv::write(
        &with_suffix(prefix, "_fit.csv"),
        &MPC_FIT_HEADERS,
        &[vec![
            BENCHMARK.to_string(),
            model.k.map_or_else(String::new, |k| format!("{k:.6}")),
            formula.clone(),
            format!("{:.6}", model.r2),
            sorted.len().to_string(),
        ]],
    )?;

    Ok(Report {
        sizes,
        summary_rows: summary_rows.len(),
        formula,
        n_samples: sorted.len(),
    })
}

/// Rounds to `decimals` places and drops the trailing zeros, which is what
/// `Number(x.toFixed(7))` produced in the JS.
fn round_to(value: f64, decimals: usize) -> String {
    format!("{value:.decimals$}")
        .parse::<f64>()
        .unwrap_or(value)
        .to_string()
}

fn load_raw_pet_sweep(path: &Path) -> Result<Vec<Run>> {
    let table = Table::read(path)?;
    let iter_col = table.column("iter")?;
    let n_col = table.column("n_cfts")?;
    let pet_col = table.column("pet_phase_ms").ok();
    let wall_col = table.column("mpc_wall_ms").ok();
    let total_col = table.column("mpc_total_ms").ok();
    let integ_col = table.column("integrity_phase_ms").ok();
    let tau_col = table.column("tau").ok();

    table
        .rows()
        .enumerate()
        .map(|(i, row)| {
            (|| -> Result<Run> {
                let set_size: u64 = row.parse(n_col, "n_cfts")?;
                let run: u64 = row.parse(iter_col, "iter")?;
                let pet = pet_col
                    .and_then(|c| row.parse_opt::<f64>(c, "pet_phase_ms").ok().flatten())
                    .unwrap_or(0.0);
                let mpc = wall_col
                    .and_then(|c| row.parse_opt::<f64>(c, "mpc_wall_ms").ok().flatten())
                    .or_else(|| {
                        total_col.and_then(|c| {
                            row.parse_opt::<f64>(c, "mpc_total_ms").ok().flatten()
                        })
                    })
                    .unwrap_or(0.0);
                let integ = integ_col
                    .and_then(|c| row.parse_opt::<f64>(c, "integrity_phase_ms").ok().flatten())
                    .unwrap_or(0.0);
                let t_total_ms = pet + mpc + integ;
                Ok(Run {
                    set_size,
                    recurring_pct: None,
                    run,
                    pid_threshold: tau_col.map_or_else(String::new, |c| row.text(c).to_string()),
                    n_after_filter: set_size as f64,
                    t_total_ms,
                    t_link_ms: 0.0,
                    t_decrypt_ms: t_total_ms,
                    t_per_input_cft_ms: t_total_ms / set_size as f64,
                })
            })()
            .with_context(|| format!("row {}", i + 2))
        })
        .collect()
}

struct LweRun {
    set_size: u64,
    shares_ms: f64,
    mpc_wall_ms: f64,
    mpc_online_ms: f64,
    mpc_offline_ms: f64,
    integrity_ms: f64,
}

impl LweRun {
    fn total_ms(&self) -> f64 {
        self.shares_ms + self.mpc_wall_ms + self.integrity_ms
    }
}

fn load_lwe_mpc(path: &Path) -> Result<Vec<LweRun>> {
    let table = Table::read(path)?;
    let n_col = table.column("n_cfts")?;
    let p_col = table.column("police_shares_ms")?;
    let j_col = table.column("judge_shares_ms")?;
    let n_s_col = table.column("ngo_shares_ms")?;
    let wall_col = table.column("mpc_wall_ms")?;
    let on_col = table.column("mpc_online_ms").ok();
    let off_col = table.column("mpc_offline_ms").ok();
    let int_col = table.column("integrity_ms")?;

    table
        .rows()
        .enumerate()
        .map(|(i, row)| {
            (|| -> Result<LweRun> {
                let p: f64 = row.parse(p_col, "police_shares_ms")?;
                let j: f64 = row.parse(j_col, "judge_shares_ms")?;
                let n_s: f64 = row.parse(n_s_col, "ngo_shares_ms")?;
                Ok(LweRun {
                    set_size: row.parse(n_col, "n_cfts")?,
                    shares_ms: p + j + n_s,
                    mpc_wall_ms: row.parse(wall_col, "mpc_wall_ms")?,
                    mpc_online_ms: on_col
                        .and_then(|c| row.parse_opt::<f64>(c, "mpc_online_ms").ok().flatten())
                        .unwrap_or(0.0),
                    mpc_offline_ms: off_col
                        .and_then(|c| row.parse_opt::<f64>(c, "mpc_offline_ms").ok().flatten())
                        .unwrap_or(0.0),
                    integrity_ms: row.parse(int_col, "integrity_ms")?,
                })
            })()
            .with_context(|| format!("row {}", i + 2))
        })
        .collect()
}

fn regenerate_lwe_mpc(benchmark: &str, runs: &[LweRun], prefix: &Path) -> Result<Report> {
    let sizes: Vec<u64> = runs
        .iter()
        .map(|r| r.set_size)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut summary_rows = Vec::with_capacity(sizes.len());
    for &set_size in &sizes {
        let subset: Vec<&LweRun> = runs.iter().filter(|r| r.set_size == set_size).collect();
        let shares = stats::mean_std(&subset.iter().map(|r| r.shares_ms).collect::<Vec<_>>());
        let wall = stats::mean_std(&subset.iter().map(|r| r.mpc_wall_ms).collect::<Vec<_>>());
        let online = stats::mean_std(&subset.iter().map(|r| r.mpc_online_ms).collect::<Vec<_>>());
        let offline = stats::mean_std(&subset.iter().map(|r| r.mpc_offline_ms).collect::<Vec<_>>());
        let integ = stats::mean_std(&subset.iter().map(|r| r.integrity_ms).collect::<Vec<_>>());
        let per_cft = stats::mean_std(
            &subset
                .iter()
                .map(|r| r.total_ms() / r.set_size as f64)
                .collect::<Vec<_>>(),
        );
        summary_rows.push(vec![
            benchmark.to_string(),
            set_size.to_string(),
            subset.len().to_string(),
            format!("{:.3}", shares.mean),
            format!("{:.3}", wall.mean),
            format!("{:.3}", wall.std),
            format!("{:.3}", online.mean),
            format!("{:.3}", offline.mean),
            format!("{:.3}", integ.mean),
            format!("{:.4}", per_cft.mean),
        ]);
    }

    csv::write(
        &with_suffix(prefix, "_summary.csv"),
        &LWE_SUMMARY_HEADERS,
        &summary_rows,
    )?;

    let (formula, fit_row) = if benchmark == "lwe-link-decrypt" {
        let model = stats::fit_pairwise_model(
            &runs.iter().map(|r| r.set_size).collect::<Vec<_>>(),
            &runs.iter().map(LweRun::total_ms).collect::<Vec<_>>(),
        );
        let formula = format!(
            "t_total_ms ≈ {}·set_size·(set_size - 1)/2",
            model
                .k
                .map_or_else(|| "?".to_string(), |k| format!("{k:.4}"))
        );
        let row = vec![
            benchmark.to_string(),
            model.k.map_or_else(String::new, |k| format!("{k:.6}")),
            formula.clone(),
            format!("{:.6}", model.r2),
            runs.len().to_string(),
        ];
        csv::write(&with_suffix(prefix, "_fit.csv"), &MPC_FIT_HEADERS, &[row])?;
        (formula, true)
    } else {
        let samples: Vec<Sample> = runs
            .iter()
            .map(|r| Sample {
                x: r.set_size as f64,
                z: r.set_size as f64,
                y: r.total_ms(),
            })
            .collect();
        let model = stats::fit_time_model(&samples);
        let formula = model.formula();
        csv::write(
            &with_suffix(prefix, "_fit.csv"),
            &FIT_HEADERS,
            &[vec![
                benchmark.to_string(),
                model.t1.map_or_else(String::new, |v| format!("{v:.6}")),
                model.t2.map_or_else(String::new, |v| format!("{v:.6}")),
                formula.clone(),
                samples.len().to_string(),
            ]],
        )?;
        (formula, true)
    };
    let _ = fit_row;

    Ok(Report {
        sizes,
        summary_rows: summary_rows.len(),
        formula,
        n_samples: runs.len(),
    })
}

#[derive(Parser)]
#[command(about = "Rebuild *_summary.csv and *_fit.csv from an existing run CSV")]
struct Args {
    /// direct-decrypt, link-decrypt, mpc-decrypt, lwe-decrypt, or lwe-link-decrypt.
    benchmark: String,
    /// Folder holding the CSVs (default `.work/revocation/out/experiments`, or `out/mpc` for lwe-*).
    #[arg(long)]
    dir: Option<std::path::PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let benchmark = args.benchmark;
    if !VALID.contains(&benchmark.as_str()) {
        bail!("benchmark must be one of {}", VALID.join(", "));
    }

    let dir = args.dir.unwrap_or_else(|| {
        if benchmark.starts_with("lwe-") {
            bench_core::paths::work(paths::STACK).join("out/mpc")
        } else {
            paths::experiments()
        }
    });
    let prefix = dir.join(&benchmark);

    let report = match benchmark.as_str() {
        "lwe-decrypt" | "lwe-link-decrypt" => {
            let stem = benchmark.replace('-', "_");
            let candidates = [
                dir.join(format!("{stem}.csv")),
                dir.join(format!("mpc_{stem}.csv")),
            ];
            let csv_path = candidates
                .iter()
                .find(|p| p.is_file())
                .with_context(|| {
                    format!(
                        "could not find {} or {}",
                        candidates[0].display(),
                        candidates[1].display()
                    )
                })?;
            let runs = load_lwe_mpc(csv_path)
                .with_context(|| format!("load {}", csv_path.display()))?;
            regenerate_lwe_mpc(&benchmark, &runs, &prefix)?
        }
        "mpc-decrypt" => {
            let runs_path = with_suffix(&prefix, "_runs.csv");
            let raw_path = dir.join("results.csv");
            let runs = if runs_path.is_file() {
                load(&runs_path).with_context(|| format!("load {}", runs_path.display()))?
            } else if raw_path.is_file() {
                load_raw_pet_sweep(&raw_path)
                    .with_context(|| format!("load {}", raw_path.display()))?
            } else {
                bail!(
                    "could not find {} or {}",
                    runs_path.display(),
                    raw_path.display()
                );
            };
            regenerate_mpc(&runs, &prefix)?
        }
        _ => {
            let runs_path = with_suffix(&prefix, "_runs.csv");
            let runs =
                load(&runs_path).with_context(|| format!("load {}", runs_path.display()))?;
            regenerate_grid(&benchmark, &runs, &prefix)?
        }
    };

    println!(
        "sizes: {}",
        report
            .sizes
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    println!("summary rows: {}", report.summary_rows);
    println!("{}", report.formula);
    println!("n_samples: {}", report.n_samples);
    if benchmark == "mpc-decrypt" {
        println!(
            "Wrote {} (sorted)",
            with_suffix(&prefix, "_runs.csv").display()
        );
    }
    println!("Wrote {}", with_suffix(&prefix, "_summary.csv").display());
    println!("Wrote {}", with_suffix(&prefix, "_fit.csv").display());
    Ok(())
}
