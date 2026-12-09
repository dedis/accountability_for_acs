//! Wire-size report for the Longfellow stack.
//!
//! Under `pq`, runs the post-quantum credential (`pq_credential*_test`) and
//! revocation (`pq_revocation*_test`) benchmarks for the selected signature
//! scheme, reads their `proof_bytes` counters directly, and fits proof size
//! against the packed SHAKE256 Merkle depth.
//!
//! Without `pq`, runs the classical `build_measure_longfellow_*.sh` C++
//! measurement programs.

#[cfg(not(feature = "pq"))]
use std::path::Path;
#[cfg(not(feature = "pq"))]
use std::process::Command;

#[cfg(not(feature = "pq"))]
use anyhow::Context;
use anyhow::{bail, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use bench_core::cli::Out;
use bench_core::report;
use standard::paths;

/// Which measure targets the classical scripts build (`LONGFELLOW_HASH`).
#[cfg(not(feature = "pq"))]
const LONGFELLOW_HASH: &str = "sha256";

/// Packed depth for a population of 2^29 at 253 bits per leaf.
const DEPTH_AT_2_29: f64 = 22.0;

#[cfg(feature = "pq")]
const BITS_PER_LEAF: u32 = 253;

#[derive(Parser)]
#[command(about = "Communication-cost report for the Longfellow stack")]
struct Args {
    /// Revocation population scales as log2.
    #[arg(long, env = if std::env::var_os("REVOC_LOG2_LIST").is_some() { "REVOC_LOG2_LIST" } else { "REVOC_LOG2" }, value_delimiter = ',', default_values_t = [12u32, 16, 20, 24])]
    revoc_log2: Vec<u32>,
    #[command(flatten)]
    out: Out,
}

/// Base CFT-only credential proof wire size report.
#[derive(Deserialize, Serialize)]
struct CftOnly {
    circuit: Value,
    proof: Value,
    #[serde(rename = "publicInputs")]
    public_inputs: Value,
    #[serde(rename = "showMessageIfProofPlusAllPublic")]
    show_message_if_proof_plus_all_public: Value,
    #[serde(rename = "showMessageIfProofPlusCftOnlyCachedKeys")]
    show_message_if_proof_plus_cft_only_cached_keys: Value,
}

#[derive(Deserialize, Serialize, Clone)]
struct ScaleRow {
    #[serde(rename = "merkleDepth")]
    merkle_depth: f64,
    #[serde(rename = "serializedProofBytes")]
    serialized_proof_bytes: f64,
    #[serde(flatten)]
    rest: Value,
}

/// CFT + packed status-list revocation proof wire size report.
#[derive(Deserialize, Serialize)]
struct Revocation {
    circuit: Value,
    #[serde(rename = "cftBytes")]
    cft_bytes: Value,
    #[serde(rename = "publicInputsBytes")]
    public_inputs_bytes: Value,
    #[serde(rename = "byScale")]
    by_scale: Vec<ScaleRow>,
}

#[derive(Serialize)]
struct DepthFit {
    formula: String,
    r2: f64,
    #[serde(rename = "maxAbsRelErrorPct")]
    max_abs_rel_error_pct: f64,
    #[serde(rename = "extrapolated_2_29_d22_bytes")]
    extrapolated_2_29_d22_bytes: i64,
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

/// Linear fit `|π| ≈ a·d + b` over packed Merkle depth `d`.
fn fit_vs_depth(rows: &[ScaleRow]) -> Option<DepthFit> {
    let n = rows.len();
    if n < 2 {
        return None;
    }

    let sum_x: f64 = rows.iter().map(|r| r.merkle_depth).sum();
    let sum_y: f64 = rows.iter().map(|r| r.serialized_proof_bytes).sum();
    let sum_xx: f64 = rows.iter().map(|r| r.merkle_depth * r.merkle_depth).sum();
    let sum_xy: f64 = rows
        .iter()
        .map(|r| r.merkle_depth * r.serialized_proof_bytes)
        .sum();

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
    for row in rows {
        let err = row.serialized_proof_bytes - (a * row.merkle_depth + b);
        ss_res += err * err;
        ss_tot += (row.serialized_proof_bytes - mean_y).powi(2);
        if row.serialized_proof_bytes > 0.0 {
            max_abs_rel = max_abs_rel.max(err.abs() / row.serialized_proof_bytes);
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
        r2: round_to(
            if ss_tot == 0.0 {
                1.0
            } else {
                1.0 - ss_res / ss_tot
            },
            4,
        ),
        max_abs_rel_error_pct: round_to(max_abs_rel * 100.0, 2),
        extrapolated_2_29_d22_bytes: (a * DEPTH_AT_2_29 + b).round() as i64,
    })
}

fn round_to(value: f64, decimals: i32) -> f64 {
    let scale = 10f64.powi(decimals);
    (value * scale).round() / scale
}

#[cfg(not(feature = "pq"))]
/// Runs one classical measure script and reads the JSON it writes.
fn run_measure<T: for<'de> Deserialize<'de>>(
    script: &str,
    json_out: &Path,
    scales: &str,
) -> Result<T> {
    let script_path = paths::measure().join(script);
    println!("\n=== {script} ===");

    // The scripts take every Longfellow path from here, so it is set once.
    let status = Command::new("bash")
        .arg(&script_path)
        .env("LONGFELLOW_LIB", paths::longfellow().join("lib"))
        .env("LONGFELLOW_BUILD_DIR", paths::build_dir())
        .env("LONGFELLOW_HASH", LONGFELLOW_HASH)
        .env("MEASURE_JSON_OUT", json_out)
        .env("REVOC_LOG2_LIST", scales)
        .status()
        .with_context(|| format!("run {}", script_path.display()))?;
    if !status.success() {
        bail!("{script} failed ({status})");
    }

    let text = std::fs::read_to_string(json_out)
        .with_context(|| format!("missing {}", json_out.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parse {}", json_out.display()))
}

#[cfg(feature = "pq")]
fn packed_merkle_depth(revoc_log2: u32) -> u32 {
    (1u64 << revoc_log2)
        .div_ceil(u64::from(BITS_PER_LEAF))
        .next_power_of_two()
        .trailing_zeros()
}

#[cfg(feature = "pq")]
fn measure_pq(revoc_log2: &[u32]) -> Result<(CftOnly, Revocation)> {
    use pqc::lwe::Ciphertext;
    use pqc::shake::DIGEST_BYTES;
    use pqc::sig::{PqSig, Selected};
    use serde_json::json;
    use standard::gbench;
    use standard::pq_credential;
    use standard::runner::{self, Gbench};

    let cft_bin = runner::resolve_bin(
        None,
        pq_credential::CFT.bin_env,
        pq_credential::CFT.test_name,
    )?;
    let gb_cft = Gbench::new(cft_bin, pq_credential::CFT.default_filter, 1, "0.01s", Some(1))?;
    let (cft_rows, _) = gb_cft.measured()?;
    let cft_proof_bytes = cft_rows
        .iter()
        .find(|r| !r.is_aggregate())
        .and_then(|r| r.number("proof_bytes"))
        .filter(|v| v.is_finite())
        .map(|v| v.round() as u64);
    let Some(cft_proof_bytes) = cft_proof_bytes else {
        bail!("missing proof_bytes counter from {}", pq_credential::CFT.test_name);
    };

    // Public wire sizes per presentation:
    //   CFT tag = Module-LWE ciphertext + binding H (SHAKE256 digest)
    //   Request/context = now (8) + max_birth (8) + rid (32) + verifier (32)
    //   Issuer PK = Selected::PK_LEN
    let cft_bytes = (Ciphertext::BYTES + DIGEST_BYTES) as u64;
    let request_bytes = 8u64 + 8 + 32 + 32;
    let issuer_pk_bytes = Selected::PK_LEN as u64;
    let public_inputs_bytes = cft_bytes + request_bytes + issuer_pk_bytes;

    let cft_only = CftOnly {
        circuit: json!({
            "signature": pq_credential::SCHEME_NAME,
            "hash": standard::HASH,
            "digestBytes": DIGEST_BYTES,
            "cftEncryption": "Module-LWE",
        }),
        proof: json!({
            "serializedProofBytes": cft_proof_bytes,
            "serializedProofKB": round_to(cft_proof_bytes as f64 / 1024.0, 2),
        }),
        public_inputs: json!({
            "totalBytes": public_inputs_bytes,
            "cftCiphertextBytes": Ciphertext::BYTES,
            "cftBindingBytes": DIGEST_BYTES,
            "cftTotalBytes": cft_bytes,
            "issuerPublicKeyBytes": issuer_pk_bytes,
            "requestContextBytes": request_bytes,
        }),
        show_message_if_proof_plus_all_public: json!({
            "bytes": cft_proof_bytes + public_inputs_bytes,
            "KB": round_to((cft_proof_bytes + public_inputs_bytes) as f64 / 1024.0, 2),
        }),
        show_message_if_proof_plus_cft_only_cached_keys: json!({
            "bytes": cft_proof_bytes + cft_bytes,
            "KB": round_to((cft_proof_bytes + cft_bytes) as f64 / 1024.0, 2),
        }),
    };

    let revoc_bin = runner::resolve_bin(
        None,
        &["LONGFELLOW_REVOC_BENCH_BIN"],
        pq_credential::REVOC_TEST_NAME,
    )?;
    let filter = format!(
        "{}/({})$",
        pq_credential::REVOC_FILTER_PREFIX,
        revoc_log2
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join("|")
    );
    let gb_revoc = Gbench::new(revoc_bin, &filter, 1, "0.01s", Some(1))?;
    let (revoc_rows, _) = gb_revoc.measured()?;

    let revoc_public_inputs_bytes = public_inputs_bytes + DIGEST_BYTES as u64;
    let mut by_scale = Vec::new();
    for row in &revoc_rows {
        if row.is_aggregate() {
            continue;
        }
        let name = gbench::base_name(row.name());
        let Some(log2) = name.rsplit_once('/').and_then(|(_, s)| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(proof_bytes) = row.number("proof_bytes").filter(|v| v.is_finite()) else {
            continue;
        };
        let proof_u64 = proof_bytes.round() as u64;
        let depth = packed_merkle_depth(log2);
        by_scale.push(ScaleRow {
            merkle_depth: f64::from(depth),
            serialized_proof_bytes: proof_u64 as f64,
            rest: json!({
                "revocLog2": log2,
                "population": 1u64 << log2,
                "serializedProofKB": round_to(proof_u64 as f64 / 1024.0, 2),
                "showMessageIfProofPlusAllPublicBytes": proof_u64 + revoc_public_inputs_bytes,
                "showMessageIfProofPlusCftOnlyCachedKeysBytes": proof_u64 + cft_bytes,
            }),
        });
    }
    if by_scale.is_empty() {
        bail!("missing proof_bytes rows from {}", pq_credential::REVOC_TEST_NAME);
    }

    let revocation = Revocation {
        circuit: json!({
            "signature": pq_credential::SCHEME_NAME,
            "hash": standard::HASH,
            "digestBytes": DIGEST_BYTES,
            "bitsPerLeaf": BITS_PER_LEAF,
            "cftEncryption": "Module-LWE",
        }),
        cft_bytes: json!(cft_bytes),
        public_inputs_bytes: json!(revoc_public_inputs_bytes),
        by_scale,
    };

    Ok((cft_only, revocation))
}

fn main() -> Result<()> {
    let args = Args::parse();
    let out_dir = args.out.dir(paths::STACK, "communication_size");
    std::fs::create_dir_all(&out_dir)?;

    #[cfg(feature = "pq")]
    let (cft_only, revocation) = measure_pq(&args.revoc_log2)?;

    #[cfg(not(feature = "pq"))]
    let (cft_only, revocation) = {
        let scales = args
            .revoc_log2
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let cft_json = out_dir.join("cft_only.json");
        let revoc_json = out_dir.join("revocation.json");
        let cft_only: CftOnly = run_measure(
            "build_measure_longfellow_prove_verify_proof_size.sh",
            &cft_json,
            &scales,
        )?;
        let revocation: Revocation = run_measure(
            "build_measure_longfellow_prove_verify_revocation_proof_size.sh",
            &revoc_json,
            &scales,
        )?;
        (cft_only, revocation)
    };

    let report = Report {
        meta: Meta { kind: "longfellow" },
        cft_only,
        with_revocation: WithRevocation {
            fit_vs_depth: fit_vs_depth(&revocation.by_scale),
            revocation,
        },
    };
    let written = report::write(&out_dir, &report)?;

    println!("\n=== communication-size summary ===");
    println!("{}", serde_json::to_string_pretty(&report)?);
    println!("\nWrote {}", written.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(depth: f64, bytes: f64) -> ScaleRow {
        ScaleRow {
            merkle_depth: depth,
            serialized_proof_bytes: bytes,
            rest: Value::Null,
        }
    }

    #[test]
    fn fit_needs_at_least_two_points() {
        assert!(fit_vs_depth(&[]).is_none());
        assert!(fit_vs_depth(&[row(5.0, 1000.0)]).is_none());
    }

    #[test]
    fn fit_recovers_an_exact_line() {
        let rows = [
            row(5.0, 1000.0 * 5.0 + 2000.0),
            row(9.0, 1000.0 * 9.0 + 2000.0),
            row(13.0, 1000.0 * 13.0 + 2000.0),
        ];
        let fit = fit_vs_depth(&rows).unwrap();
        assert_eq!(fit.r2, 1.0);
        assert_eq!(fit.max_abs_rel_error_pct, 0.0);
        assert_eq!(fit.extrapolated_2_29_d22_bytes, 24_000);
        assert!(fit.formula.starts_with("|pi| ≈ 1000*d + 2000 bytes"));
    }
}
