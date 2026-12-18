//! Post-quantum CFT decryption in the MPC (`pq` feature): the police, the
//! judge and the NGO compute their Module-LWE decryption shares of every CFT,
//! give them to MP-SPDZ as private inputs (`mpc/lwe_decrypt.mpc`), and the MPC
//! reveals only `ID || r2`. One MPC run opens one CFT. Every party prints the
//! revealed message, which must agree, hash to the CFT's binding `h` and name
//! a registered ID before the next CFT opens; a failed check halts all
//! openings under the key (`lwe_cft::OpeningLog`). The benchmark also
//! compares it with the native combination of the shares, which only a
//! process holding all three can compute. The shares reach the parties
//! through pipes, never the disk. Times and counters in the CSV are the sums
//! over the runs.
//!
//! Needs `MP_SPDZ_PATH` (an MP-SPDZ install with `mascot-party.x` or
//! `shamir-party.x` and the party certificates of `Scripts/setup-ssl.sh 3`).
//! Protocol: `--protocol mascot|shamir` (or `MP_SPDZ_PROTOCOL`, default
//! `mascot`). Sizes: `CFT_BENCH_NUMS` (or `CFT_BENCH_NUM`, default 10); runs
//! per size: `CFT_BENCH_ITERS` (default 1); output: `RESULTS_CSV` (default
//! `.work/revocation/out/mpc/lwe_decrypt.csv`), one row per run.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{ensure, Context as _, Result};
use clap::Parser;
use rand::rngs::StdRng;
use rand::SeedableRng;

use bench_core::time;
use pqc::lwe::{self, DecryptionShare, MSG_BYTES, PARTIES};
use revocation::csv;
use revocation::env;
use revocation::lwe_cft::{
    self, Authorities, Batch, Id, Selected, ID_BYTES, JUDGE, MSG_WORDS, NGO, POLICE,
};
use revocation::mpc_runner::{self, opt_str, Protocol, SpdzStats};
use revocation::paths;

const MPC_PROGRAM: &str = "lwe_decrypt";
const COMPILE_FLAGS: &[&str] = &["-B", "25"];

const CSV_HEADERS: [&str; 18] = [
    "ts",
    "iter",
    "n_cfts",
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
    "n_ids_registered",
    "n_unique_ids_revealed",
];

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
    protocol: Protocol,
    spdz_path: PathBuf,
    mpc_src: PathBuf,
    csv_path: PathBuf,
}

// Party p of the MPC is authority p.
const _: () = assert!(POLICE == 0 && JUDGE == 1 && NGO == 2);

/// Opens one CFT in the MPC: every party must print the same message.
fn open_one(
    spdz_path: &std::path::Path,
    protocol: Protocol,
    full_name: &str,
    shares: &[DecryptionShare; PARTIES],
    stats: &mut SpdzStats,
    wall_ms: &mut f64,
) -> Result<[u8; MSG_BYTES]> {
    // The decryption shares give the key shares (pqc::lwe): they reach the
    // parties through pipes, never the disk, and are cleared after the run.
    let inputs = shares
        .iter()
        .map(|s| lwe_cft::format_shares(std::slice::from_ref(s)))
        .collect();
    let start = Instant::now();
    let output = mpc_runner::run_with(spdz_path, protocol, full_name, inputs, None)?;
    *wall_ms += time::elapsed_ms(start);
    stats.add(&mpc_runner::parse_spdz_stats(&format!(
        "{}\n{}",
        output.stdout[0], output.stderr[0]
    )));
    let rows = mpc_runner::parse_rows(&output.stdout[0], "cft", 1, MSG_WORDS)?;
    for (party, out) in output.stdout.iter().enumerate().skip(1) {
        ensure!(
            mpc_runner::parse_rows(out, "cft", 1, MSG_WORDS)? == rows,
            "party {party} printed another message than party 0"
        );
    }
    lwe_cft::decode_words(&rows[0])
}

fn run_once(s: &Scenario, rng: &mut StdRng) -> Result<()> {
    let mut authorities = Authorities::generate(rng)?;
    let batch: Batch<Selected> = lwe_cft::build_batch(&authorities.pk, s.num_cfts, 0.1, rng)?;

    let timed = |who: usize| {
        let t0 = Instant::now();
        let shares = lwe_cft::shares_of(&authorities, &batch.cfts, who);
        (shares, time::elapsed_ms(t0))
    };
    let (police, police_ms) = timed(POLICE);
    let (judge, judge_ms) = timed(JUDGE);
    let (ngo, ngo_ms) = timed(NGO);

    // One CFT per MPC run, checked against its binding before the next
    // opens; any failed check halts all openings under this key
    // (lwe_cft::OpeningLog).
    let full_name = mpc_runner::compile(
        &s.spdz_path,
        &s.mpc_src,
        MPC_PROGRAM,
        &["1".to_string()],
        COMPILE_FLAGS,
    )?;
    let log = &mut authorities.log;
    let mut opened = 0usize;
    let mut stats = SpdzStats::default();
    let (mut mpc_wall_ms, mut integrity_ms) = (0.0, 0.0);
    let mut revealed: HashSet<Id> = HashSet::new();
    for (i, ((cft, p), (j, n))) in batch
        .cfts
        .iter()
        .zip(police)
        .zip(judge.into_iter().zip(ngo))
        .enumerate()
    {
        if !log.admit(cft)? {
            println!("CFT {i}: its ciphertext was opened before; skipped");
            continue;
        }
        opened += 1;
        let shares = [p, j, n];
        let opened = open_one(
            &s.spdz_path,
            s.protocol,
            &full_name,
            &shares,
            &mut stats,
            &mut mpc_wall_ms,
        )
        .and_then(|m| {
            let t0 = Instant::now();
            ensure!(
                m == lwe::combine(&shares),
                "the MPC output differs from the native decryption"
            );
            log.check(cft, &m)?;
            ensure!(
                lwe_cft::identify::<Selected>(&batch.registry, &m).is_some(),
                "the opened ID is not registered"
            );
            integrity_ms += time::elapsed_ms(t0);
            Ok(m)
        });
        match opened {
            Ok(m) => {
                let id: Id = m[..ID_BYTES].try_into().expect("ID_BYTES");
                revealed.insert(id);
            }
            Err(e) => {
                log.halt();
                return Err(e.context(format!("CFT {i}; openings halted")));
            }
        }
    }
    println!(
        "n={} ({}): MPC {mpc_wall_ms:.0} ms in {opened} runs; IDs registered, {} unique IDs",
        s.num_cfts,
        s.protocol.name(),
        revealed.len()
    );

    csv::append(
        &s.csv_path,
        &CSV_HEADERS,
        &[
            time::iso8601_now(),
            s.iter.to_string(),
            s.num_cfts.to_string(),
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
            opened.to_string(),
            revealed.len().to_string(),
        ],
    )?;
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let sizes = mpc_runner::parse_sizes(2)?;
    let iterations = env::usize_or("CFT_BENCH_ITERS", 1)?;
    let spdz_path = PathBuf::from(
        env::var("MP_SPDZ_PATH").context("MP_SPDZ_PATH must point at an MP-SPDZ install")?,
    );
    let csv_path = env::var("RESULTS_CSV").map_or_else(
        || bench_core::paths::work(paths::STACK).join("out/mpc/lwe_decrypt.csv"),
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
    fn mpc_opens_lwe_cft_under_mascot_and_shamir() {
        let mut rng = StdRng::seed_from_u64(101);
        let authorities = Authorities::generate(&mut rng).unwrap();
        let batch: Batch<Selected> = lwe_cft::build_batch(&authorities.pk, 2, 0.5, &mut rng).unwrap();
        let cft = &batch.cfts[0];
        let shares = [
            authorities.decryption_share(POLICE, &cft.ct),
            authorities.decryption_share(JUDGE, &cft.ct),
            authorities.decryption_share(NGO, &cft.ct),
        ];
        let expected = lwe::combine(&shares);
        let mpc_src = paths::mpc().join(format!("{MPC_PROGRAM}.mpc"));

        for protocol in [Protocol::Mascot, Protocol::Shamir] {
            let Some(spdz) = spdz_with(protocol) else {
                eprintln!("skipping {} test (MP_SPDZ_PATH unset or binary missing)", protocol.name());
                continue;
            };
            let full_name =
                mpc_runner::compile(&spdz, &mpc_src, MPC_PROGRAM, &["1".to_string()], COMPILE_FLAGS)
                    .unwrap();
            let mut stats = SpdzStats::default();
            let mut wall_ms = 0.0;
            let opened = open_one(&spdz, protocol, &full_name, &shares, &mut stats, &mut wall_ms)
                .unwrap();
            assert_eq!(opened, expected, "{}: opened message mismatch", protocol.name());
            assert!(
                lwe_cft::identify::<Selected>(&batch.registry, &opened).is_some(),
                "{}: opened ID not registered",
                protocol.name()
            );
            assert!(stats.total_ms.is_some(), "{}: missing total_ms", protocol.name());
        }
    }
}
