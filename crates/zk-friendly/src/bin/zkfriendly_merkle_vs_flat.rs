//! Attribute-commitment sweep: a Merkle root over per-claim leaves versus a
//! flat Poseidon accumulator over every claim.
//!
//! For each `(total attributes n, disclosed attributes k)` the benchmark
//! generates both circuits, proves and verifies them, and reports average
//! prover and verifier time.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

use anyhow::{bail, Result};
use ark_ff::UniformRand;
use clap::Parser;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;
use serde_json::{json, Map, Value};

use babyjub::curve::Fq;
use babyjub::poseidon::Poseidon;
use bench_core::cli::Out;
use bench_core::report;
use bench_core::stats::{self, P95};
use bench_core::time::{self, elapsed_ms};
use zk_friendly::credential::{claim_name, flat_commitment, write_json};
use zk_friendly::groth16::{ProofBundle, VerifyingKey};
use zk_friendly::paths;
use zk_friendly::poseidon_merkle::{build_leaf, MerkleTree};
use zk_friendly::zk_common::{self, Groth16Spec, Toolchain};

const BENCH: &str = "merkle_vs_flat";

#[derive(Parser)]
#[command(about = "Merkle versus flat attribute commitment sweep")]
struct Args {
    /// Credential sizes n.
    #[arg(long, env = "TOTAL_ATTRS", value_delimiter = ',', default_values_t = [8usize, 16, 32, 64])]
    totals: Vec<usize>,
    /// Disclosed counts k; points with k > n are skipped.
    #[arg(long, env = "USED_ATTRS", value_delimiter = ',', default_values_t = [1usize, 2, 4, 8, 16])]
    used: Vec<usize>,
    #[arg(long, env = "BENCH_N", default_value_t = 10)]
    n: usize,
    #[arg(long)]
    verbose: bool,
    /// Compatibility flag; quiet output is already the default.
    #[arg(long)]
    quiet: bool,
    /// Hide per-point sample statistics.
    #[arg(long)]
    compact: bool,
    /// Remove this sweep's generated circuits and artifacts before running.
    #[arg(long, env = "CLEAN", value_parser = clap::builder::BoolishValueParser::new())]
    clean: bool,
    /// Keep the per-iteration inputs, witnesses and proofs.
    #[arg(long, env = "KEEP_ARTIFACTS", value_parser = clap::builder::BoolishValueParser::new())]
    keep_artifacts: bool,
    #[command(flatten)]
    out: Out,
}

/// Which commitment scheme a point measures.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Merkle,
    Flat,
}

impl Mode {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Merkle => "merkle",
            Self::Flat => "flat",
        }
    }
}

#[derive(Serialize, Clone, Copy)]
struct Cell {
    #[serde(rename = "avgWitnessMs")]
    avg_witness_ms: Option<f64>,
    #[serde(rename = "avgProveMs")]
    avg_prove_ms: Option<f64>,
    #[serde(rename = "avgProverMs")]
    avg_prover_ms: Option<f64>,
    #[serde(rename = "avgVerifyMs")]
    avg_verify_ms: Option<f64>,
    #[serde(rename = "successfulIters")]
    successful_iters: usize,
}

type Grid = BTreeMap<usize, BTreeMap<usize, Cell>>;

#[derive(Serialize)]
struct Meta {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "N")]
    n: usize,
    totals: Vec<usize>,
    used: Vec<usize>,
    #[serde(rename = "timestampIso")]
    timestamp_iso: String,
}

#[derive(Serialize)]
struct SweepSummary {
    meta: Meta,
    merkle: Grid,
    flat: Grid,
}

fn merkle_circuit(total_attrs: usize, used_attrs: usize) -> String {
    let depth = total_attrs.trailing_zeros();
    let mut out = String::from(
        "pragma circom 2.0.0;\n\n\
         include \"circomlib/circuits/poseidon.circom\";\n\
         include \"circomlib/circuits/switcher.circom\";\n\n\
         template MerkleClaimProof(depth) {\n\
         \x20   signal input claimName;\n\
         \x20   signal input claimValue;\n\
         \x20   signal input pathElements[depth];\n\
         \x20   signal input pathIndices[depth];\n\
         \x20   signal output root;\n\n\
         \x20   component nameHash = Poseidon(1);\n\
         \x20   nameHash.inputs[0] <== claimName;\n\n\
         \x20   component leafHash = Poseidon(2);\n\
         \x20   leafHash.inputs[0] <== nameHash.out;\n\
         \x20   leafHash.inputs[1] <== claimValue;\n\n\
         \x20   component hashers[depth];\n\
         \x20   component switchers[depth];\n\
         \x20   signal currentHash[depth + 1];\n\
         \x20   currentHash[0] <== leafHash.out;\n\n\
         \x20   for (var i = 0; i < depth; i++) {\n\
         \x20       switchers[i] = Switcher();\n\
         \x20       switchers[i].sel <== pathIndices[i];\n\
         \x20       switchers[i].L   <== currentHash[i];\n\
         \x20       switchers[i].R   <== pathElements[i];\n\n\
         \x20       hashers[i] = Poseidon(2);\n\
         \x20       hashers[i].inputs[0] <== switchers[i].outL;\n\
         \x20       hashers[i].inputs[1] <== switchers[i].outR;\n\n\
         \x20       currentHash[i + 1] <== hashers[i].out;\n\
         \x20   }\n\n\
         \x20   root <== currentHash[depth];\n\
         }\n\n\
         template CredentialMerkleBench() {\n\
         \x20   signal input root;\n\n",
    );

    for i in 0..used_attrs {
        let _ = writeln!(
            out,
            "    signal input claimName_{i};\n\
             \x20   signal input claimValue_{i};\n\
             \x20   signal input pathElements_{i}[{depth}];\n\
             \x20   signal input pathIndices_{i}[{depth}];\n"
        );
    }

    let _ = writeln!(out, "    signal output ok;\n\n    component proofs[{used_attrs}];");
    for i in 0..used_attrs {
        let _ = writeln!(
            out,
            "    proofs[{i}] = MerkleClaimProof({depth});\n\
             \x20   proofs[{i}].claimName <== claimName_{i};\n\
             \x20   proofs[{i}].claimValue <== claimValue_{i};\n\
             \x20   for (var d = 0; d < {depth}; d++) {{\n\
             \x20       proofs[{i}].pathElements[d] <== pathElements_{i}[d];\n\
             \x20       proofs[{i}].pathIndices[d]  <== pathIndices_{i}[d];\n\
             \x20   }}\n\
             \x20   proofs[{i}].root === root;\n"
        );
    }

    out.push_str("    ok <== 1;\n}\n\ncomponent main {public [root");
    for i in 0..used_attrs {
        let _ = write!(out, ", claimName_{i}");
    }
    out.push_str("]} = CredentialMerkleBench();\n");
    out
}

fn flat_circuit(total_attrs: usize, used_attrs: usize) -> String {
    let mut out = format!(
        "pragma circom 2.0.0;\n\n\
         include \"circomlib/circuits/poseidon.circom\";\n\n\
         template CredentialFlatBench() {{\n\
         \x20   signal input flatHash;\n\n\
         \x20   signal input claimNames[{total_attrs}];\n\
         \x20   signal input claimValues[{total_attrs}];\n\n"
    );

    for i in 0..used_attrs {
        let _ = writeln!(
            out,
            "    signal input revealName_{i};\n\
             \x20   signal input revealValue_{i};"
        );
    }
    out.push_str("\n    signal output ok;\n\n");
    for i in 0..used_attrs {
        let _ = writeln!(
            out,
            "    revealName_{i} === claimNames[{i}];\n\
             \x20   revealValue_{i} === claimValues[{i}];"
        );
    }
    let _ = writeln!(
        out,
        "\n    signal acc[{total_attrs} + 1];\n\
         \x20   acc[0] <== 0;\n\
         \x20   component mix[{total_attrs}];\n\
         \x20   for (var i = 0; i < {total_attrs}; i++) {{\n\
         \x20       mix[i] = Poseidon(3);\n\
         \x20       mix[i].inputs[0] <== acc[i];\n\
         \x20       mix[i].inputs[1] <== claimNames[i];\n\
         \x20       mix[i].inputs[2] <== claimValues[i];\n\
         \x20       acc[i + 1] <== mix[i].out;\n\
         \x20   }}\n\n\
         \x20   flatHash === acc[{total_attrs}];\n\n\
         \x20   ok <== 1;\n\
         }}\n"
    );

    out.push_str("component main {public [flatHash");
    for i in 0..used_attrs {
        let _ = write!(out, ", revealName_{i}, revealValue_{i}");
    }
    out.push_str("]} = CredentialFlatBench();\n");
    out
}

fn claim_names_for(poseidon: &Poseidon, total_attrs: usize) -> Vec<Fq> {
    (0..total_attrs)
        .map(|i| claim_name(poseidon, &format!("attr_{i}")))
        .collect()
}

fn merkle_input<R: Rng + ?Sized>(
    poseidon: &Poseidon,
    names: &[Fq],
    used_attrs: usize,
    rng: &mut R,
) -> Result<Value> {
    let values: Vec<Fq> = (0..names.len()).map(|_| Fq::rand(rng)).collect();
    let depth = names.len().trailing_zeros() as usize;

    let leaves: Vec<Fq> = names
        .iter()
        .zip(&values)
        .map(|(&name, &value)| build_leaf(poseidon, name, value))
        .collect();
    let tree = MerkleTree::build(poseidon, &leaves)?;

    let mut input = Map::new();
    input.insert("root".into(), json!(tree.root().to_string()));
    for i in 0..used_attrs {
        let proof = tree.proof(i, depth)?;
        input.insert(format!("claimName_{i}"), json!(names[i].to_string()));
        input.insert(format!("claimValue_{i}"), json!(values[i].to_string()));
        input.insert(
            format!("pathElements_{i}"),
            json!(proof
                .path_elements
                .iter()
                .map(Fq::to_string)
                .collect::<Vec<_>>()),
        );
        input.insert(format!("pathIndices_{i}"), json!(proof.path_indices));
    }
    Ok(Value::Object(input))
}

fn flat_input<R: Rng + ?Sized>(
    poseidon: &Poseidon,
    names: &[Fq],
    used_attrs: usize,
    rng: &mut R,
) -> Value {
    let values: Vec<Fq> = (0..names.len()).map(|_| Fq::rand(rng)).collect();
    let acc = flat_commitment(poseidon, names, &values);

    let mut input = Map::new();
    input.insert("flatHash".into(), json!(acc.to_string()));
    input.insert(
        "claimNames".into(),
        json!(names.iter().map(Fq::to_string).collect::<Vec<_>>()),
    );
    input.insert(
        "claimValues".into(),
        json!(values.iter().map(Fq::to_string).collect::<Vec<_>>()),
    );
    for i in 0..used_attrs {
        input.insert(format!("revealName_{i}"), json!(names[i].to_string()));
        input.insert(format!("revealValue_{i}"), json!(values[i].to_string()));
    }
    Value::Object(input)
}

struct Point {
    mode: Mode,
    total_attrs: usize,
    used_attrs: usize,
}

impl Point {
    fn label(&self) -> String {
        format!(
            "{}_t{}_u{}",
            self.mode.prefix(),
            self.total_attrs,
            self.used_attrs
        )
    }
}

fn bench_point(
    point: &Point,
    claim_names: &[Fq],
    args: &Args,
    zk: &Toolchain,
    poseidon: &Poseidon,
    artifacts_dir: &Path,
    rng: &mut StdRng,
) -> Result<Cell> {
    let label = point.label();
    let source = match point.mode {
        Mode::Merkle => merkle_circuit(point.total_attrs, point.used_attrs),
        Mode::Flat => flat_circuit(point.total_attrs, point.used_attrs),
    };
    let dir = paths::generated(&label);
    std::fs::create_dir_all(&dir)?;
    let circom_path = dir.join(format!("{label}.circom"));
    zk_common::write_if_changed(&circom_path, &source)?;

    let spec = Groth16Spec::new(circom_path);
    let artifacts = zk.prepare_groth16(&spec)?;
    let vkey = VerifyingKey::read(&artifacts.vkey)?;

    let mut witness_ms = Vec::with_capacity(args.n);
    let mut prove_ms = Vec::with_capacity(args.n);
    let mut verify_ms = Vec::with_capacity(args.n);

    const WARMUP: usize = 1;
    for i in 0..(args.n + WARMUP) {
        let case_dir = artifacts_dir.join(&label).join(format!("iter_{i:04}"));
        std::fs::create_dir_all(&case_dir)?;
        let input_path = case_dir.join("input.json");
        let witness_path = case_dir.join("witness.wtns");
        let proof_path = case_dir.join("proof.json");
        let public_path = case_dir.join("public.json");

        // Input preparation sits outside the prover timer for this sweep.
        let input = match point.mode {
            Mode::Merkle => merkle_input(poseidon, claim_names, point.used_attrs, rng)?,
            Mode::Flat => flat_input(poseidon, claim_names, point.used_attrs, rng),
        };
        write_json(&input_path, &input)?;

        let started = Instant::now();
        let witness = zk.run_witness(&artifacts.witness_bin, &input_path, &witness_path)?;
        let w_ms = elapsed_ms(started);
        if !witness.ok {
            bail!("{label}: witness failed: {}", witness.message());
        }

        let started = Instant::now();
        let proved = zk.run_prover(&artifacts.zkey, &witness_path, &proof_path, &public_path)?;
        let p_ms = elapsed_ms(started);
        if !proved.ok {
            bail!("{label}: prove failed: {}", proved.message());
        }

        let bundle = ProofBundle::read(&proof_path, &public_path)?;
        let started = Instant::now();
        let ok = bundle.verify(&vkey)?;
        let v_ms = elapsed_ms(started);
        if !ok {
            bail!("{label}: verify failed");
        }

        if i >= WARMUP {
            witness_ms.push(w_ms);
            prove_ms.push(p_ms);
            verify_ms.push(v_ms);
        }
    }

    if args.verbose && !args.compact {
        stats::print_stats(&format!("{label} witness"), &witness_ms, P95::FloorN);
        stats::print_stats(&format!("{label} prove"), &prove_ms, P95::FloorN);
        stats::print_stats(&format!("{label} verify"), &verify_ms, P95::FloorN);
    }

    let avg_witness = stats::mean(&witness_ms);
    let avg_prove = stats::mean(&prove_ms);
    Ok(Cell {
        avg_witness_ms: avg_witness,
        avg_prove_ms: avg_prove,
        avg_prover_ms: avg_witness.zip(avg_prove).map(|(w, p)| w + p),
        avg_verify_ms: stats::mean(&verify_ms),
        successful_iters: witness_ms.len(),
    })
}

fn print_recap(title: &str, grid: &Grid, totals: &[usize], used: &[usize]) {
    println!("\n{}", "━".repeat(51));
    println!("  {title}");
    println!("  cell = avgProverMs/avgVerifyMs (prover = witness+prove)");
    println!("{}", "━".repeat(51));

    const COL: usize = 12;
    let header = std::iter::once(format!("{:<COL$}", "total\\used"))
        .chain(used.iter().map(|u| format!("{u:>COL$}")))
        .collect::<String>();
    println!("{header}");
    println!("{}", "-".repeat(header.len()));

    for total in totals {
        let mut row = format!("{total:<COL$}");
        for u in used {
            let text = grid
                .get(total)
                .and_then(|r| r.get(u))
                .and_then(|cell| {
                    cell.avg_prover_ms
                        .zip(cell.avg_verify_ms)
                        .map(|(p, v)| format!("{p:.0}/{v:.0}"))
                })
                .unwrap_or_default();
            let _ = write!(row, "{text:>COL$}");
        }
        println!("{row}");
    }
}

/// Removes the circuits (and their compiled outputs) this sweep generates.
fn remove_generated_circuits() {
    let Ok(entries) = std::fs::read_dir(paths::work().join("generated")) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("merkle_t") || name.starts_with("flat_t") {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn main() -> Result<()> {
    zk_friendly::require_classical()?;
    let args = Args::parse();
    // A Merkle inclusion proof needs a power-of-two leaf count and depth >= 1.
    if let Some(n) = args.totals.iter().find(|n| **n < 2 || !n.is_power_of_two()) {
        bail!("TOTAL_ATTRS entries must be powers of two >= 2, got {n}");
    }
    if args.used.contains(&0) {
        bail!("USED_ATTRS entries must be >= 1");
    }
    let artifacts_dir = paths::artifacts(BENCH);
    if args.clean {
        let _ = std::fs::remove_dir_all(&artifacts_dir);
        remove_generated_circuits();
    }
    std::fs::create_dir_all(&artifacts_dir)?;

    let totals = sorted_unique(&args.totals);
    let used = sorted_unique(&args.used);

    println!("Iterations per point: {}", args.n);
    println!("Totals: {}", join(&totals));
    println!("Used:   {}", join(&used));
    println!(
        "Cleanup after run: {}\n",
        if args.keep_artifacts {
            "disabled (--keep-artifacts)"
        } else {
            "enabled (default)"
        }
    );

    let zk = Toolchain::from_env(args.verbose);
    let poseidon = Poseidon::new();
    let mut rng = StdRng::from_entropy();

    let mut merkle: Grid = Grid::new();
    let mut flat: Grid = Grid::new();

    for &total_attrs in &totals {
        let claim_names = claim_names_for(&poseidon, total_attrs);
        for &used_attrs in &used {
            if used_attrs > total_attrs {
                continue;
            }
            for mode in [Mode::Merkle, Mode::Flat] {
                println!(
                    "total={total_attrs} used={used_attrs} mode={}",
                    mode.prefix()
                );
                let point = Point {
                    mode,
                    total_attrs,
                    used_attrs,
                };
                let cell = bench_point(
                    &point,
                    &claim_names,
                    &args,
                    &zk,
                    &poseidon,
                    &artifacts_dir,
                    &mut rng,
                )?;
                let grid = if mode == Mode::Merkle {
                    &mut merkle
                } else {
                    &mut flat
                };
                grid.entry(total_attrs)
                    .or_default()
                    .insert(used_attrs, cell);
            }
        }
    }

    print_recap("Recap — Flat hash", &flat, &totals, &used);
    print_recap("Recap — Merkle", &merkle, &totals, &used);

    let report = SweepSummary {
        meta: Meta {
            kind: "zk-friendly",
            n: args.n,
            totals,
            used,
            timestamp_iso: time::iso8601_now(),
        },
        merkle,
        flat,
    };
    let written = report::write(&args.out.dir(paths::STACK, BENCH), &report)?;
    println!("\nSummary: {}", written.display());
    zk_common::clean_artifacts(&artifacts_dir, args.keep_artifacts);

    Ok(())
}

fn sorted_unique(values: &[usize]) -> Vec<usize> {
    let mut out = values.to_vec();
    out.sort_unstable();
    out.dedup();
    out
}

fn join(values: &[usize]) -> String {
    values
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}
