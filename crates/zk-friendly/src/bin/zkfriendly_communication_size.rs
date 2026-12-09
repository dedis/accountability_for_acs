//! Wire-size report for the zk-friendly stack.
//!
//! A Groth16 proof is circuit-independent (128 B compressed) and the public IO
//! is fixed across revocation scales, because the Merkle path and the leaf are
//! private witnesses. The benchmark still runs both provers once so the report
//! is measured rather than asserted.

use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Serialize;

use bench_core::cli::Out;
use bench_core::report;
use bench_core::stats::{fit_depth, packed_merkle_depth, DepthFit};
use zk_friendly::paths;

/// Compressed BN254 Groth16 proof: `G1 || G2 || G1`.
const GROTH16_COMPRESSED: usize = 32 + 64 + 32;
/// A CFT is nine field elements on the wire.
const CFT_FIELD_ELEMENTS: usize = 9;
const CFT_BYTES: usize = CFT_FIELD_ELEMENTS * 32;
const FIELD_BYTES: usize = 32;

#[derive(Parser)]
#[command(about = "Communication-cost report for the Circom / Groth16 stack")]
struct Args {
    #[arg(long, env = if std::env::var_os("REVOC_LOG2_LIST").is_some() { "REVOC_LOG2_LIST" } else { "REVOC_LOG2" }, value_delimiter = ',', default_values_t = [12u32, 16, 20, 24])]
    revoc_log2: Vec<u32>,
    #[command(flatten)]
    out: Out,
}

#[derive(Serialize)]
struct ProofSize {
    #[serde(rename = "serializedProofBytes")]
    serialized_proof_bytes: usize,
    note: &'static str,
}

#[derive(Serialize)]
struct PublicInputs {
    count: usize,
    #[serde(rename = "binaryBytes")]
    binary_bytes: usize,
    #[serde(rename = "cftBytes")]
    cft_bytes: usize,
}

#[derive(Serialize)]
struct CftOnly {
    circuit: &'static str,
    proof: ProofSize,
    #[serde(rename = "publicInputs")]
    public_inputs: PublicInputs,
    #[serde(rename = "showMessageIfProofPlusAllPublic")]
    show_message_if_proof_plus_all_public: usize,
    #[serde(rename = "showMessageIfProofPlusCftOnlyCachedKeys")]
    show_message_if_proof_plus_cft_only_cached_keys: usize,
}

#[derive(Serialize, Clone, Copy)]
struct ScaleRow {
    #[serde(rename = "revocLog2")]
    revoc_log2: u32,
    #[serde(rename = "merkleDepth")]
    merkle_depth: u32,
    #[serde(rename = "serializedProofBytes")]
    serialized_proof_bytes: usize,
}

#[derive(Serialize)]
struct Revocation {
    circuit: &'static str,
    #[serde(rename = "cftBytes")]
    cft_bytes: usize,
    #[serde(rename = "publicInputsBytes")]
    public_inputs_bytes: Option<usize>,
    #[serde(rename = "byScale")]
    by_scale: Vec<ScaleRow>,
}

#[derive(Serialize)]
struct WithRevocation {
    #[serde(flatten)]
    revocation: Revocation,
    #[serde(rename = "fitVsDepth")]
    fit_vs_depth: Option<DepthFit>,
}

#[derive(Serialize)]
struct Meta {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct Report {
    meta: Meta,
    #[serde(rename = "cftOnly")]
    cft_only: CftOnly,
    #[serde(rename = "withRevocation")]
    with_revocation: WithRevocation,
}

fn fit_vs_depth(rows: &[ScaleRow]) -> Option<DepthFit> {
    let points: Vec<(f64, f64)> = rows
        .iter()
        .map(|r| (f64::from(r.merkle_depth), r.serialized_proof_bytes as f64))
        .collect();
    fit_depth(&points)
}

/// Runs a sibling benchmark binary from the same build directory.
fn run_sibling(name: &str, envs: &[(&str, String)]) -> Result<()> {
    let exe = std::env::current_exe()
        .context("locate the running benchmark binary")?
        .with_file_name(name);
    if !exe.is_file() {
        bail!(
            "sibling binary not found at {}. Build the crate first: cargo build --release",
            exe.display()
        );
    }

    println!("\n$ {}", exe.display());
    let mut command = Command::new(&exe);
    for (key, value) in envs {
        command.env(key, value);
    }
    let status = command.status().with_context(|| format!("run {name}"))?;
    if !status.success() {
        bail!("{name} failed ({status})");
    }
    Ok(())
}

fn public_signal_count(path: &Path) -> Result<usize> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let signals: Vec<String> =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    Ok(signals.len())
}

/// One proving run of `prove_verify`; its summary goes under `out_dir`.
fn measure_cft_only(out_dir: &Path) -> Result<CftOnly> {
    println!("=== CFT-only prove_verify ===");
    run_sibling(
        "zkfriendly_prove_verify",
        &[
            ("BENCH_N", "1".into()),
            ("BENCH_WARMUP", "0".into()),
            ("KEEP_ARTIFACTS", "1".into()),
            (
                "BENCH_OUT",
                out_dir.join("prove_verify").display().to_string(),
            ),
        ],
    )?;

    let public_json = paths::artifacts("prove_verify")
        .join("iter_0000")
        .join("public.json");
    let count = public_signal_count(&public_json)?;
    let binary_bytes = count * FIELD_BYTES;

    Ok(CftOnly {
        circuit: "prove_verify (age-check + CFT)",
        proof: ProofSize {
            serialized_proof_bytes: GROTH16_COMPRESSED,
            note: "canonical BN254 Groth16 compressed (32+64+32)",
        },
        public_inputs: PublicInputs {
            count,
            binary_bytes,
            cft_bytes: CFT_BYTES,
        },
        show_message_if_proof_plus_all_public: GROTH16_COMPRESSED + binary_bytes,
        show_message_if_proof_plus_cft_only_cached_keys: GROTH16_COMPRESSED + CFT_BYTES,
    })
}

/// One proving run per scale; its summary goes under `out_dir`.
fn measure_revocation(scales: &[u32], out_dir: &Path) -> Result<Revocation> {
    println!("=== prove_verify + packed revocation ===");
    run_sibling(
        "zkfriendly_prove_verify_revocation",
        &[
            ("BENCH_N", "1".into()),
            ("BENCH_WARMUP", "0".into()),
            ("KEEP_ARTIFACTS", "1".into()),
            (
                "BENCH_OUT",
                out_dir
                    .join("prove_verify_revocation")
                    .display()
                    .to_string(),
            ),
            (
                "REVOC_LOG2_LIST",
                scales
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        ],
    )?;

    let artifacts = paths::artifacts("prove_verify_revocation");

    let mut by_scale = Vec::with_capacity(scales.len());
    let mut public_inputs_bytes = None;
    for &revoc_log2 in scales {
        if public_inputs_bytes.is_none() {
            let public_json = artifacts
                .join(format!("l{revoc_log2}"))
                .join("iter_0000")
                .join("public.json");
            public_inputs_bytes = Some(public_signal_count(&public_json)? * FIELD_BYTES);
        }
        by_scale.push(ScaleRow {
            revoc_log2,
            merkle_depth: packed_merkle_depth(revoc_log2),
            serialized_proof_bytes: GROTH16_COMPRESSED,
        });
    }

    Ok(Revocation {
        circuit: "prove_verify + CFT + packed status-list",
        cft_bytes: CFT_BYTES,
        public_inputs_bytes,
        by_scale,
    })
}

fn main() -> Result<()> {
    zk_friendly::require_classical()?;
    let args = Args::parse();
    let out_dir = args.out.dir(paths::STACK, "communication_size");
    std::fs::create_dir_all(&out_dir)?;

    let cft_only = measure_cft_only(&out_dir)?;
    let revocation = measure_revocation(&args.revoc_log2, &out_dir)?;
    let fit = fit_vs_depth(&revocation.by_scale);

    report::write_file(&out_dir.join("cft_only.json"), &cft_only)?;
    report::write_file(&out_dir.join("revocation.json"), &revocation)?;

    let report = Report {
        meta: Meta {
            kind: "zk-friendly",
        },
        cft_only,
        with_revocation: WithRevocation {
            revocation,
            fit_vs_depth: fit,
        },
    };
    let pretty = serde_json::to_string_pretty(&report)?;
    let written = out_dir.join("summary.json");
    std::fs::write(&written, format!("{pretty}\n"))?;

    println!("\n=== communication-size summary ===");
    println!("{pretty}");
    println!("\nWrote {}", written.display());
    Ok(())
}
