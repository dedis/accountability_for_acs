//! Post-quantum link-then-decrypt in MP-SPDZ (`pq` feature): the police, the
//! judge and the NGO compute their Module-LWE decryption shares of every CFT
//! and feed them to `mpc/lwe_link_decrypt.mpc` over stdin pipes. The MPC
//! combines shares in secret-shared binary arithmetic, counts pairwise ID
//! matches, and reveals only the `ID || r2` messages of CFTs occurring at
//! least `tau` times. Non-recurring CFTs output zero words and remain hidden.
//!
//! Every party must agree on the revealed predicates and messages. Every
//! opened recurring CFT is admitted in `lwe_cft::OpeningLog`, checked against
//! its public binding `h = SHAKE256(ID || r2)` and registry membership, and
//! verified against native `lwe::combine`.
//!
//! Needs `MP_SPDZ_PATH` (an MP-SPDZ install with `mascot-party.x` or
//! `shamir-party.x` and the party certificates of `Scripts/setup-ssl.sh 3`).
//! Protocol: `--protocol mascot|shamir` (or `MP_SPDZ_PROTOCOL`, default
//! `mascot`).

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{ensure, Context as _, Result};
use clap::Parser;
use rand::rngs::StdRng;
use rand::SeedableRng;

use bench_core::time;
use pqc::lwe;
use revocation::csv;
use revocation::env;
use revocation::lwe_cft::{
    self, Authorities, Batch, Id, Selected, ID_BYTES, JUDGE, MSG_WORDS, NGO, POLICE,
};
use revocation::mpc_runner::{self, opt_str, Protocol};
use revocation::paths;

const MPC_PROGRAM: &str = "lwe_link_decrypt";
const COMPILE_FLAGS: &[&str] = &["-B", "25"];

const CSV_HEADERS: [&str; 20] = [
    "ts",
    "iter",
    "n_cfts",
    "tau",
    "n_recurring_expected",
    "c4_signature",
    "police_shares_ms",
    "judge_shares_ms",
    "ngo_shares_ms",
    "mpc_wall_ms",
    "mpc_total_ms",
    "mpc_online_ms",
    "mpc_offline_ms",
    "mpc_online_bytes",
    "mpc_online_rounds",
    "mpc_data_sent_bytes",
    "mpc_global_data_sent_bytes",
    "integrity_ms",
    "n_flagged_by_mpc",
    "n_unique_ids_revealed",
];

// Party p of the MPC is authority p.
const _: () = assert!(POLICE == 0 && JUDGE == 1 && NGO == 2);

#[derive(Parser)]
struct Args {
    /// MP-SPDZ protocol: mascot (dishonest majority, malicious with abort) or
    /// shamir (honest majority, semi-honest).
    #[arg(long, value_enum, env = "MP_SPDZ_PROTOCOL", default_value_t = Protocol::Mascot)]
    protocol: Protocol,
}

struct Scenario {
    iter: usize,
    num_cfts: usize,
    recurring_pct: f64,
    tau_override: Option<usize>,
    protocol: Protocol,
    spdz_path: PathBuf,
    mpc_src: PathBuf,
    csv_path: PathBuf,
}

fn run_once(s: &Scenario, rng: &mut StdRng) -> Result<()> {
    let mut authorities = Authorities::generate(rng)?;
    let batch: Batch<Selected> =
        lwe_cft::build_batch(&authorities.pk, s.num_cfts, s.recurring_pct, rng)?;
    let tau = s.tau_override.unwrap_or(batch.pid_threshold);

    let timed = |who: usize| {
        let t0 = Instant::now();
        let shares = lwe_cft::shares_of(&authorities, &batch.cfts, who);
        (shares, time::elapsed_ms(t0))
    };
    let (police, police_ms) = timed(POLICE);
    let (judge, judge_ms) = timed(JUDGE);
    let (ngo, ngo_ms) = timed(NGO);

    let full_name = mpc_runner::compile(
        &s.spdz_path,
        &s.mpc_src,
        MPC_PROGRAM,
        &[s.num_cfts.to_string(), tau.to_string()],
        COMPILE_FLAGS,
    )?;

    let inputs = vec![
        lwe_cft::format_shares(&police),
        lwe_cft::format_shares(&judge),
        lwe_cft::format_shares(&ngo),
    ];
    let mpc_start = Instant::now();
    let output = mpc_runner::run_with(&s.spdz_path, s.protocol, &full_name, inputs, None)?;
    let mpc_wall_ms = time::elapsed_ms(mpc_start);

    let stats =
        mpc_runner::parse_spdz_stats(&format!("{}\n{}", output.stdout[0], output.stderr[0]));

    let predicates = mpc_runner::parse_predicates(&output.stdout[0], s.num_cfts)?;
    let rows = mpc_runner::parse_rows(&output.stdout[0], "cft", s.num_cfts, MSG_WORDS)?;
    for (party, out) in output.stdout.iter().enumerate().skip(1) {
        ensure!(
            mpc_runner::parse_predicates(out, s.num_cfts)? == predicates,
            "party {party} printed different predicates than party 0"
        );
        ensure!(
            mpc_runner::parse_rows(out, "cft", s.num_cfts, MSG_WORDS)? == rows,
            "party {party} printed different messages than party 0"
        );
    }

    let flagged = predicates.iter().filter(|&&keep| keep).count();
    let log = &mut authorities.log;
    let integrity_start = Instant::now();
    let mut revealed: HashSet<Id> = HashSet::new();
    for (i, ((((cft, &keep), words), p), (j, n))) in batch
        .cfts
        .iter()
        .zip(&predicates)
        .zip(&rows)
        .zip(police)
        .zip(judge.into_iter().zip(ngo))
        .enumerate()
    {
        if !keep {
            ensure!(
                words.iter().all(|&w| w == 0),
                "non-recurring CFT {i} revealed non-zero words"
            );
            continue;
        }
        if !log.admit(cft)? {
            continue;
        }
        let m = lwe_cft::decode_words(words)?;
        let shares = [p, j, n];
        let check = (|| -> Result<()> {
            ensure!(
                m == lwe::combine(&shares),
                "MPC output differs from native decryption"
            );
            log.check(cft, &m)?;
            ensure!(
                lwe_cft::identify::<Selected>(&batch.registry, &m).is_some(),
                "opened ID is not registered"
            );
            Ok(())
        })();
        if let Err(e) = check {
            log.halt();
            return Err(e.context(format!("CFT {i}; openings halted")));
        }
        let id: Id = m[..ID_BYTES].try_into().expect("ID_BYTES");
        revealed.insert(id);
    }
    let integrity_ms = time::elapsed_ms(integrity_start);

    if tau == batch.pid_threshold {
        ensure!(
            flagged == batch.n_recurring,
            "expected {} recurring CFTs, MPC flagged {flagged}",
            batch.n_recurring
        );
    }

    println!(
        "n={} tau={} ({}): MPC {mpc_wall_ms:.0} ms; flagged {flagged}/{}, {} unique IDs",
        s.num_cfts,
        tau,
        s.protocol.name(),
        s.num_cfts,
        revealed.len()
    );

    csv::append(
        &s.csv_path,
        &CSV_HEADERS,
        &[
            time::iso8601_now(),
            s.iter.to_string(),
            s.num_cfts.to_string(),
            tau.to_string(),
            batch.n_recurring.to_string(),
            lwe_cft::C4_NAME.to_string(),
            police_ms.to_string(),
            judge_ms.to_string(),
            ngo_ms.to_string(),
            mpc_wall_ms.to_string(),
            opt_str(stats.total_ms),
            opt_str(stats.online_ms),
            opt_str(stats.offline_ms),
            opt_str(stats.online_bytes),
            opt_str(stats.online_rounds),
            opt_str(stats.data_sent_bytes),
            opt_str(stats.global_data_sent_bytes),
            integrity_ms.to_string(),
            flagged.to_string(),
            revealed.len().to_string(),
        ],
    )?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let sizes = mpc_runner::parse_sizes(2)?;
    let iterations = env::usize_or("CFT_BENCH_ITERS", 1)?;
    let recurring_pct = env::var("CFT_RECURRING_PCT")
        .map(|v| {
            v.parse::<f64>()
                .with_context(|| format!("CFT_RECURRING_PCT={v:?} is not a number"))
                .map(|p| if p > 1.0 { p / 100.0 } else { p })
        })
        .transpose()?
        .unwrap_or(0.2);
    let tau_override = env::var("CFT_MIN_PID_COUNT")
        .map(|v| {
            v.parse::<usize>()
                .with_context(|| format!("CFT_MIN_PID_COUNT={v:?} is not an integer"))
        })
        .transpose()?;
    let spdz_path = PathBuf::from(
        env::var("MP_SPDZ_PATH").context("MP_SPDZ_PATH must point at an MP-SPDZ install")?,
    );
    let csv_path = env::var("RESULTS_CSV").map_or_else(
        || bench_core::paths::work(paths::STACK).join("out/mpc/lwe_link_decrypt.csv"),
        PathBuf::from,
    );
    println!(
        "C4 signature: {}, protocol: {}",
        lwe_cft::C4_NAME,
        args.protocol.name()
    );

    let mut rng = StdRng::from_entropy();
    for iter in 1..=iterations {
        for &num_cfts in &sizes {
            run_once(
                &Scenario {
                    iter,
                    num_cfts,
                    recurring_pct,
                    tau_override,
                    protocol: args.protocol,
                    spdz_path: spdz_path.clone(),
                    mpc_src: paths::mpc().join(format!("{MPC_PROGRAM}.mpc")),
                    csv_path: csv_path.clone(),
                },
                &mut rng,
            )?;
        }
    }
    println!("rows appended to {}", csv_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spdz_with(protocol: Protocol) -> Option<PathBuf> {
        let spdz = env::var("MP_SPDZ_PATH").map(PathBuf::from)?;
        spdz.join(protocol.binary()).exists().then_some(spdz)
    }

    #[test]
    fn mpc_links_and_decrypts_under_mascot_and_shamir() {
        let mpc_src = paths::mpc().join(format!("{MPC_PROGRAM}.mpc"));
        let tmp_dir = std::env::temp_dir().join("revocation_lwe_link_mpc_test");
        let _ = std::fs::create_dir_all(&tmp_dir);

        for protocol in [Protocol::Mascot, Protocol::Shamir] {
            let Some(spdz) = spdz_with(protocol) else {
                eprintln!(
                    "skipping {} test (MP_SPDZ_PATH unset or binary missing)",
                    protocol.name()
                );
                continue;
            };
            let mut rng = StdRng::seed_from_u64(202);
            let csv_path = tmp_dir.join(format!("{}.csv", protocol.name()));
            let _ = std::fs::remove_file(&csv_path);
            run_once(
                &Scenario {
                    iter: 1,
                    num_cfts: 5,
                    recurring_pct: 0.4,
                    tau_override: Some(2),
                    protocol,
                    spdz_path: spdz,
                    mpc_src: mpc_src.clone(),
                    csv_path: csv_path.clone(),
                },
                &mut rng,
            )
            .unwrap();
            let _ = std::fs::remove_file(&csv_path);
        }
    }
}
