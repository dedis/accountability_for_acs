//! Post-quantum link-then-decrypt in MP-SPDZ (`pq` feature): the police, the
//! judge and the NGO compute their Module-LWE decryption shares of every CFT
//! and feed them to `mpc/lwe_link_decrypt.mpc` over stdin pipes. The MPC
//! combines shares in secret-shared arithmetic, counts pairwise ID matches,
//! and reveals only the `ID || r2` messages of CFTs occurring at least `tau`
//! times. Non-recurring CFTs output zero words and remain hidden.
//!
//! Every party must agree on the revealed predicates and messages. Every
//! opened recurring CFT is admitted in `lwe_cft::OpeningLog`, checked against
//! its public binding `h = SHAKE256(ID || r2)` and registry membership, and
//! verified against native `lwe::combine`.
//!
//! Needs `MP_SPDZ_PATH` (an MP-SPDZ install with `shamir-party.x` and the
//! party certificates of `Scripts/setup-ssl.sh 3`).

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{ensure, Context as _, Result};
use rand::rngs::StdRng;
use rand::SeedableRng;

use bench_core::time;
use pqc::lwe::{self, DecryptionShare, MSG_BYTES, N, SLOTS};
use revocation::csv;
use revocation::env;
use revocation::lwe_cft::{self, Authorities, Batch, Selected, JUDGE, NGO, POLICE};
use revocation::mpc_runner;
use revocation::paths;

const MPC_PROGRAM: &str = "lwe_link_decrypt";
const WORDS: usize = MSG_BYTES / 4;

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

/// Formats one authority's shares for the entire batch into a pre-sized string.
/// `mpc_runner::run_for` zeroizes it after the MPC finishes.
fn party_batch_input(shares: &[DecryptionShare]) -> String {
    let mut body = String::with_capacity(shares.len() * SLOTS * N * 8);
    for share in shares {
        for x in share.coefficients().iter().flatten() {
            write!(body, "{x} ").expect("writing to a String");
        }
    }
    body
}

/// Decodes 24 little-endian 32-bit words into the 96-byte message `ID || r2`.
fn message_of(words: &[u64]) -> Result<[u8; MSG_BYTES]> {
    let mut m = [0u8; MSG_BYTES];
    for (chunk, &w) in m.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        let w = u32::try_from(w).context("revealed word above 32 bits")?;
        chunk.copy_from_slice(&w.to_le_bytes());
    }
    Ok(m)
}

struct Scenario {
    iter: usize,
    num_cfts: usize,
    recurring_pct: f64,
    tau_override: Option<usize>,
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
        let shares: Vec<DecryptionShare> = batch
            .cfts
            .iter()
            .map(|c| authorities.decryption_share(who, &c.ct))
            .collect();
        (shares, t0.elapsed().as_secs_f64() * 1e3)
    };
    let (police, police_ms) = timed(POLICE);
    let (judge, judge_ms) = timed(JUDGE);
    let (ngo, ngo_ms) = timed(NGO);

    let full_name = mpc_runner::compile(
        &s.spdz_path,
        &s.mpc_src,
        MPC_PROGRAM,
        &[s.num_cfts.to_string(), tau.to_string()],
    )?;

    let inputs = vec![
        party_batch_input(&police),
        party_batch_input(&judge),
        party_batch_input(&ngo),
    ];
    let mpc_start = Instant::now();
    let output = mpc_runner::run(&s.spdz_path, &full_name, inputs)?;
    let mpc_wall_ms = mpc_start.elapsed().as_secs_f64() * 1e3;

    let stats =
        mpc_runner::parse_spdz_stats(&format!("{}\n{}", output.stdout[0], output.stderr[0]));

    let predicates = mpc_runner::parse_predicates(&output.stdout[0], s.num_cfts)?;
    let rows = mpc_runner::parse_rows(&output.stdout[0], "cft", s.num_cfts, WORDS)?;
    for (party, out) in output.stdout.iter().enumerate().skip(1) {
        ensure!(
            mpc_runner::parse_predicates(out, s.num_cfts)? == predicates,
            "party {party} printed different predicates than party 0"
        );
        ensure!(
            mpc_runner::parse_rows(out, "cft", s.num_cfts, WORDS)? == rows,
            "party {party} printed different messages than party 0"
        );
    }

    let flagged = predicates.iter().filter(|&&keep| keep).count();
    let log = &mut authorities.log;
    let integrity_start = Instant::now();
    let mut revealed = HashSet::new();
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
        let m = message_of(words)?;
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
        revealed.insert(m[..lwe_cft::ID_BYTES].to_vec());
    }
    let integrity_ms = integrity_start.elapsed().as_secs_f64() * 1e3;

    if tau == batch.pid_threshold {
        ensure!(
            flagged == batch.n_recurring,
            "expected {} recurring CFTs, MPC flagged {flagged}",
            batch.n_recurring
        );
    }

    println!(
        "n={} tau={}: MPC {mpc_wall_ms:.0} ms; flagged {flagged}/{}, {} unique IDs",
        s.num_cfts,
        tau,
        s.num_cfts,
        revealed.len()
    );

    let opt_f64 = |v: Option<f64>| v.map_or_else(String::new, |x| x.to_string());
    let opt_u64 = |v: Option<u64>| v.map_or_else(String::new, |x| x.to_string());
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
            opt_f64(stats.total_ms),
            opt_f64(stats.online_ms),
            opt_f64(stats.offline_ms),
            opt_u64(stats.online_bytes),
            opt_u64(stats.online_rounds),
            opt_u64(stats.data_sent_bytes),
            opt_u64(stats.global_data_sent_bytes),
            integrity_ms.to_string(),
            flagged.to_string(),
            revealed.len().to_string(),
        ],
    )?;
    Ok(())
}

/// `CFT_BENCH_NUMS` (comma- or space-separated) wins over `CFT_BENCH_NUM`.
fn parse_sizes() -> Result<Vec<usize>> {
    let raw = env::var("CFT_BENCH_NUMS")
        .or_else(|| env::var("CFT_BENCH_NUM"))
        .unwrap_or_else(|| "10".to_string());
    let sizes = raw
        .split([',', ' ', '\t', '\n'])
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<usize>()
                .ok()
                .filter(|n| *n >= 2)
                .with_context(|| format!("CFT size {v:?} is not an integer >= 2"))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!sizes.is_empty(), "CFT_BENCH_NUMS / CFT_BENCH_NUM is empty");
    Ok(sizes)
}

fn main() -> Result<()> {
    let sizes = parse_sizes()?;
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
    println!("C4 signature: {}", lwe_cft::C4_NAME);

    let mut rng = StdRng::from_entropy();
    for iter in 1..=iterations {
        for &num_cfts in &sizes {
            run_once(
                &Scenario {
                    iter,
                    num_cfts,
                    recurring_pct,
                    tau_override,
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
