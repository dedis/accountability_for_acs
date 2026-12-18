//! CFTCondOpen-style benchmark: a plaintext-equivalence test over every CFT
//! pair, a MP-SPDZ predicate matrix, then a conditional reveal.
//!
//! Supports three modes (`--mode`):
//! - `verified` (default): no partials. Each authority inputs its copy of the
//!   public CFTs and public keys, plus the bits of its key share `s_l`.
//!   `mpc/pet_predicate_verified.mpc` checks public agreement, bitness, and
//!   `s_l·G = pk_l` before decrypting `P_i = C3_i − (Σ s_l)·C1_i` inside the
//!   MPC and comparing every pair. With MASCOT (`--protocol mascot`, default),
//!   a cheating party can at most make the run abort.
//! - `blinded`: each authority blinds every pair difference `Δ = (C1_i − C1_j,
//!   C3_i − C3_j)` with its own `α` (commitment + Chaum–Pedersen DLEQ proof),
//!   then feeds its partial decryption `D_l = s_l·c'_1` and its copy of `c'_3`
//!   to `mpc/pet_predicate_shared.mpc`, which forms `M' = c'_3 − Σ D_l` inside
//!   the MPC without ever opening `M'`.
//! - `unblinded`: partials of `Δ` directly (cost baseline only; use MASCOT).
//!
//! Classical build only (`--no-default-features --features classical`).

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{ensure, Context as _, Result};
use ark_ec::CurveGroup;
use ark_ff::{BigInteger, PrimeField, Zero};
use clap::Parser;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use babyjub::curve::{base8, fq_to_fr, fr_to_fq, rand_scalar, Fq, Fr, Point, PointAffine};
use babyjub::poseidon::Poseidon;
use bench_core::time;
use revocation::csv;
use revocation::env;
use revocation::mpc_runner::{self, opt_str, Protocol};
use revocation::paths;
use revocation::stats::n_pairs;

const PARTIES: usize = 3;
/// The MPC program for partial modes (`blinded`, `unblinded`).
const MPC_PROGRAM_SHARED: &str = "pet_predicate_shared";
/// The MPC program for `--mode verified` (key-share bits checked in MPC).
const MPC_PROGRAM_VERIFIED: &str = "pet_predicate_verified";
/// Baby Jubjub base field (= BN254 scalar field), passed as `-P` to MP-SPDZ.
const BJJ_PRIME: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";
const MPC_CURVE: &str = "babyjubjub";
/// Subgroup order has 251 bits; rounded up to a multiple of 4 for 4-bit windows.
const KEY_BITS: usize = 252;

const CSV_HEADERS: [&str; 25] = [
    "ts",
    "iter",
    "n_cfts",
    "tau",
    "n_recurring_expected",
    "n_pairs",
    "pet_phase_ms",
    "mpc_wall_ms",
    "mpc_total_ms",
    "mpc_online_ms",
    "mpc_offline_ms",
    "mpc_online_bytes",
    "mpc_online_rounds",
    "mpc_offline_bytes",
    "mpc_offline_rounds",
    "mpc_data_sent_bytes",
    "mpc_global_data_sent_bytes",
    "integrity_phase_ms",
    "n_flagged_by_mpc",
    "n_integrity_checked",
    "n_integrity_failed",
    "n_unique_ids_revealed",
    "pet_blind_ms",
    "pet_partials_ms",
    "pet_phase_total_ms",
];

/// What the parties give the MPC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
enum Mode {
    /// Key-share bits checked inside MPC against public keys; MPC decrypts
    /// every CFT itself (`pet_predicate_verified.mpc`). With MASCOT, a
    /// cheating party can at most make the run abort.
    #[default]
    Verified,
    /// Partials of blinded differences (commitment + DLEQ per pair), combined
    /// inside MPC (`pet_predicate_shared.mpc`).
    Blinded,
    /// Partials of `Δ` itself (cost baseline only; requires MASCOT).
    Unblinded,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Blinded => "blinded",
            Self::Unblinded => "unblinded",
        }
    }

    fn program(self) -> &'static str {
        match self {
            Self::Verified => MPC_PROGRAM_VERIFIED,
            Self::Blinded | Self::Unblinded => MPC_PROGRAM_SHARED,
        }
    }
}

/// An additive 3-of-3 sharing of the aggregate decryption key.
struct Keys {
    police: Fr,
    judge: Fr,
    ngo: Fr,
    pk_ag: Point,
}

impl Keys {
    fn generate<R: Rng + ?Sized>(rng: &mut R) -> Self {
        let police = rand_scalar(rng);
        let judge = rand_scalar(rng);
        let ngo = rand_scalar(rng);
        Self {
            police,
            judge,
            ngo,
            pk_ag: base8() * (police + judge + ngo),
        }
    }

    fn shares(&self) -> [Fr; PARTIES] {
        [self.police, self.judge, self.ngo]
    }
}

/// One CFT; `C4` is a Poseidon binding here rather than a signature.
struct Entry {
    c1: Point,
    c2: Point,
    c3: Point,
    c4: Fq,
    t: Fr,
}

struct Batch {
    entries: Vec<Entry>,
    ids: Vec<PointAffine>,
    n_recurring: usize,
}

/// `C4 = Poseidon(ID.x, ID.y, t, D2.x, D2.y)`.
fn c4_hash(poseidon: &Poseidon, id: PointAffine, t: Fr, d2: PointAffine) -> Fq {
    poseidon.hash(&[id.x, id.y, fr_to_fq(t), d2.x, d2.y])
}

/// 20% of slots share one identity, 5% another, the rest are unique.
fn build_batch<R: Rng + ?Sized>(poseidon: &Poseidon, pk_ag: Point, n: usize, rng: &mut R) -> Batch {
    let n_a = (n as f64 * 0.2).round() as usize;
    let n_b = (n as f64 * 0.05).round() as usize;
    let n_unique = n - n_a - n_b;

    let id_a = base8() * rand_scalar(rng);
    let id_b = base8() * rand_scalar(rng);

    let mut slots: Vec<Point> = Vec::with_capacity(n);
    slots.extend(std::iter::repeat_n(id_a, n_a));
    slots.extend(std::iter::repeat_n(id_b, n_b));
    slots.extend((0..n_unique).map(|_| base8() * rand_scalar(rng)));
    slots.shuffle(rng);

    let ids = Point::normalize_batch(&slots);
    let entries = slots
        .into_iter()
        .zip(&ids)
        .map(|(id_u, &id_aff)| {
            let r1 = rand_scalar(rng);
            let r2 = rand_scalar(rng);
            let t = rand_scalar(rng);
            let d2 = (pk_ag * r2).into_affine();
            Entry {
                c1: base8() * r1,
                c2: base8() * r2,
                c3: id_u + pk_ag * r1,
                c4: c4_hash(poseidon, id_aff, t, d2),
                t,
            }
        })
        .collect();

    Batch {
        entries,
        ids,
        n_recurring: n_a + n_b,
    }
}

/// Whether `p` is a non-identity point in Baby Jubjub's prime-order subgroup.
fn in_subgroup(p: &PointAffine) -> bool {
    !p.is_zero() && p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()
}

/// Chaum–Pedersen DLEQ proof for `log_G(pk) = log_{C1}(D1) = log_{C2}(D2)`.
#[derive(Clone, Copy, Debug)]
struct DleqProof {
    c: Fr,
    s: Fr,
}

#[derive(Clone, Copy)]
struct DleqStatement {
    pk: PointAffine,
    c1: PointAffine,
    d1: PointAffine,
    c2: PointAffine,
    d2: PointAffine,
}

fn dleq_challenge(h: &Poseidon, st: &DleqStatement, a: [PointAffine; 3], ctx: Fq) -> Fr {
    let h_st = h.hash(&[
        st.pk.x, st.pk.y, st.c1.x, st.c1.y, st.d1.x, st.d1.y, st.c2.x, st.c2.y, st.d2.x, st.d2.y,
    ]);
    fq_to_fr(h.hash(&[h_st, a[0].x, a[0].y, a[1].x, a[1].y, a[2].x, a[2].y, ctx]))
}

fn dleq_prove<R: Rng + ?Sized>(
    h: &Poseidon,
    sk: Fr,
    st: &DleqStatement,
    ctx: Fq,
    rng: &mut R,
) -> DleqProof {
    let k = rand_scalar(rng);
    let a = Point::normalize_batch(&[base8() * k, Point::from(st.c1) * k, Point::from(st.c2) * k]);
    let c = dleq_challenge(h, st, [a[0], a[1], a[2]], ctx);
    DleqProof { c, s: k + c * sk }
}

fn dleq_verify(h: &Poseidon, st: &DleqStatement, ctx: Fq, proof: &DleqProof) -> bool {
    if ![st.pk, st.c1, st.d1, st.c2, st.d2].iter().all(in_subgroup) {
        return false;
    }
    let a = Point::normalize_batch(&[
        base8() * proof.s - Point::from(st.pk) * proof.c,
        Point::from(st.c1) * proof.s - Point::from(st.d1) * proof.c,
        Point::from(st.c2) * proof.s - Point::from(st.d2) * proof.c,
    ]);
    dleq_challenge(h, st, [a[0], a[1], a[2]], ctx) == proof.c
}

/// One party's blinding work on every pair, in row-major order of `i < j`.
struct PartyPet {
    blinded: Vec<(Point, Point)>,
    alpha_g: Vec<PointAffine>,
    commitments: Vec<Fq>,
    proofs: Vec<DleqProof>,
}

fn differences(entries: &[Entry]) -> Vec<(Point, Point)> {
    let n = entries.len();
    let mut out = Vec::with_capacity(n_pairs(n as u64) as usize);
    for i in 0..n {
        for j in (i + 1)..n {
            out.push((entries[i].c1 - entries[j].c1, entries[i].c3 - entries[j].c3));
        }
    }
    out
}

fn pet_context(h: &Poseidon, k: usize, party: usize) -> Fq {
    h.hash(&[Fq::from(k as u64), Fq::from(party as u64)])
}

fn commitment(h: &Poseidon, context: Fq, a: &[PointAffine]) -> Fq {
    h.hash(&[context, a[0].x, a[0].y, a[1].x, a[1].y, a[2].x, a[2].y])
}

fn pet_statement(a: &[PointAffine], delta: &[PointAffine]) -> DleqStatement {
    DleqStatement {
        pk: a[0],
        c1: delta[0],
        d1: a[1],
        c2: delta[1],
        d2: a[2],
    }
}

fn blind<R: Rng + ?Sized>(
    h: &Poseidon,
    deltas: &[(Point, Point)],
    party: usize,
    rng: &mut R,
) -> PartyPet {
    let mut pet = PartyPet {
        blinded: Vec::with_capacity(deltas.len()),
        alpha_g: Vec::with_capacity(deltas.len()),
        commitments: Vec::with_capacity(deltas.len()),
        proofs: Vec::with_capacity(deltas.len()),
    };
    for (k, &(d1, d3)) in deltas.iter().enumerate() {
        let alpha = rand_scalar(rng);
        let a = Point::normalize_batch(&[base8() * alpha, d1 * alpha, d3 * alpha]);
        let context = pet_context(h, k, party);
        pet.commitments.push(commitment(h, context, &a));
        let delta_aff = Point::normalize_batch(&[d1, d3]);
        let st = pet_statement(&a, &delta_aff);
        pet.proofs.push(dleq_prove(h, alpha, &st, context, rng));
        pet.alpha_g.push(a[0]);
        pet.blinded.push((Point::from(a[1]), Point::from(a[2])));
    }
    pet
}

fn check_blinding(
    h: &Poseidon,
    deltas: &[(Point, Point)],
    pet: &PartyPet,
    party: usize,
) -> Result<()> {
    for (k, &(d1, d3)) in deltas.iter().enumerate() {
        let a = Point::normalize_batch(&[
            Point::from(pet.alpha_g[k]),
            pet.blinded[k].0,
            pet.blinded[k].1,
        ]);
        let context = pet_context(h, k, party);
        ensure!(
            commitment(h, context, &a) == pet.commitments[k],
            "party {party}: pair {k} does not open its commitment"
        );
        let delta_aff = Point::normalize_batch(&[d1, d3]);
        let st = pet_statement(&a, &delta_aff);
        ensure!(
            dleq_verify(h, &st, context, &pet.proofs[k]),
            "party {party}: pair {k} has a DLEQ proof that does not verify"
        );
    }
    Ok(())
}

fn sum_points(points: impl IntoIterator<Item = Point>) -> Point {
    points.into_iter().fold(Point::zero(), |acc, p| acc + p)
}

fn blinded_ciphertexts<R: Rng + ?Sized>(
    h: &Poseidon,
    deltas: &[(Point, Point)],
    ms: &mut [f64; PARTIES],
    rng: &mut R,
) -> Result<(Vec<Point>, Vec<Point>)> {
    let mut pets = Vec::with_capacity(PARTIES);
    for (party, ms) in ms.iter_mut().enumerate() {
        let t0 = Instant::now();
        pets.push(blind(h, deltas, party, rng));
        *ms += time::elapsed_ms(t0);
    }
    for (party, ms) in ms.iter_mut().enumerate() {
        let t0 = Instant::now();
        for (other, pet) in pets.iter().enumerate() {
            if other != party {
                check_blinding(h, deltas, pet, other)?;
            }
        }
        *ms += time::elapsed_ms(t0);
    }
    let c1 = (0..deltas.len())
        .map(|k| sum_points(pets.iter().map(|p| p.blinded[k].0)))
        .collect();
    let c3 = (0..deltas.len())
        .map(|k| sum_points(pets.iter().map(|p| p.blinded[k].1)))
        .collect();
    Ok((c1, c3))
}

fn coords(points: &[Point]) -> Vec<String> {
    let (xs, ys): (Vec<String>, Vec<String>) = Point::normalize_batch(points)
        .iter()
        .map(|p| (p.x.to_string(), p.y.to_string()))
        .unzip();
    xs.into_iter().chain(ys).collect()
}

/// Inputs for `pet_predicate_shared.mpc`: every party gives its copy of `c'_3`
/// (`x` then `y`), then its partial `D_l = s_l·c'_1` (`x` then `y`).
fn shared_mpc_inputs(c3: &[Point], partials: &[Vec<Point>]) -> Vec<String> {
    let public = coords(c3);
    partials
        .iter()
        .map(|d| {
            let mut lines = public.clone();
            lines.extend(coords(d));
            lines.join("\n")
        })
        .collect()
}

fn key_bits(s: &Fr) -> Vec<bool> {
    let mut bits = s.into_bigint().to_bits_le();
    bits.resize(KEY_BITS, false);
    bits
}

fn verified_public(entries: &[Entry], pks: &[Point]) -> Vec<String> {
    let c1: Vec<Point> = entries.iter().map(|e| e.c1).collect();
    let c3: Vec<Point> = entries.iter().map(|e| e.c3).collect();
    [coords(&c1), coords(&c3), coords(pks)].concat()
}

fn verified_party_input(public: &[String], bits: &[bool]) -> String {
    public
        .iter()
        .map(String::as_str)
        .chain(bits.iter().map(|b| if *b { "1" } else { "0" }))
        .collect::<Vec<_>>()
        .join("\n")
}

fn verified_inputs(entries: &[Entry], keys: &Keys) -> Vec<String> {
    let pks = keys.shares().map(|s| base8() * s);
    let public = verified_public(entries, &pks);
    keys.shares()
        .iter()
        .map(|s| verified_party_input(&public, &key_bits(s)))
        .collect()
}

/// Every party checks that all public CFT points lie in the prime-order
/// subgroup before entering them into `pet_predicate_verified.mpc`.
fn validate_public(entries: &[Entry]) -> Result<()> {
    let points: Vec<Point> = entries.iter().flat_map(|e| [e.c1, e.c3]).collect();
    ensure!(
        Point::normalize_batch(&points).iter().all(in_subgroup),
        "a CFT has a point outside the prime-order subgroup"
    );
    Ok(())
}

fn compile_program(spdz: &std::path::Path, mode: Mode, n: usize, tau: usize) -> Result<String> {
    let program = mode.program();
    // Compile without `-P` (avoids MP-SPDZ v0.4.2's `gmpy2` bug); `-P BJJ_PRIME`
    // is passed to every party binary at runtime via `mpc_runner::run_with`.
    mpc_runner::compile(
        spdz,
        &paths::mpc().join(format!("{program}.mpc")),
        program,
        &[
            n.to_string(),
            tau.to_string(),
            PARTIES.to_string(),
            MPC_CURVE.to_string(),
        ],
        &[],
    )
}

fn expected_predicates(ids: &[PointAffine], tau: usize) -> Vec<bool> {
    let mut counts: HashMap<PointAffine, usize> = HashMap::new();
    for &id in ids {
        *counts.entry(id).or_default() += 1;
    }
    ids.iter().map(|id| counts[id] >= tau).collect()
}

/// Threshold-opens one CFT and re-checks its Poseidon binding.
fn check_integrity(poseidon: &Poseidon, entry: &Entry, keys: &Keys) -> (bool, PointAffine) {
    let d1 = entry.c1 * keys.police + entry.c1 * keys.judge + entry.c1 * keys.ngo;
    let d2 = entry.c2 * keys.police + entry.c2 * keys.judge + entry.c2 * keys.ngo;
    let id = (entry.c3 - d1).into_affine();
    let expected = c4_hash(poseidon, id, entry.t, d2.into_affine());
    (expected == entry.c4, id)
}

#[derive(Clone, Copy)]
struct Scenario<'a> {
    iter: usize,
    num_cfts: usize,
    tau: usize,
    mode: Mode,
    protocol: Protocol,
    poseidon: &'a Poseidon,
    spdz_path: &'a std::path::Path,
    csv_path: &'a std::path::Path,
}

fn run_once(scenario: &Scenario<'_>, rng: &mut StdRng) -> Result<()> {
    let Scenario {
        iter,
        num_cfts,
        tau,
        mode,
        protocol,
        poseidon,
        spdz_path,
        csv_path,
    } = *scenario;

    let keys = Keys::generate(rng);
    let batch = build_batch(poseidon, keys.pk_ag, num_cfts, rng);

    let shares = keys.shares();
    let mut blind_ms = [0f64; PARTIES];
    let mut partial_ms = [0f64; PARTIES];
    let inputs = match mode {
        Mode::Blinded | Mode::Unblinded => {
            let deltas = differences(&batch.entries);
            let (c1, c3) = match mode {
                Mode::Blinded => blinded_ciphertexts(poseidon, &deltas, &mut blind_ms, rng)?,
                _ => deltas.iter().copied().unzip(),
            };
            let mut partials = Vec::with_capacity(PARTIES);
            for (party, ms) in partial_ms.iter_mut().enumerate() {
                let t0 = Instant::now();
                partials.push(c1.iter().map(|p| *p * shares[party]).collect::<Vec<Point>>());
                *ms = time::elapsed_ms(t0);
            }
            shared_mpc_inputs(&c3, &partials)
        }
        Mode::Verified => {
            let t0 = Instant::now();
            validate_public(&batch.entries)?;
            partial_ms = [time::elapsed_ms(t0); PARTIES];
            verified_inputs(&batch.entries, &keys)
        }
    };
    let per_party: Vec<f64> = (0..PARTIES).map(|x| blind_ms[x] + partial_ms[x]).collect();
    let pet_phase_ms = per_party.iter().copied().fold(0.0, f64::max);
    let pet_phase_total_ms: f64 = per_party.iter().sum();
    let pet_blind_ms = blind_ms.iter().copied().fold(0.0, f64::max);
    let pet_partials_ms = partial_ms.iter().copied().fold(0.0, f64::max);

    let full_name = compile_program(spdz_path, mode, num_cfts, tau)?;

    let mpc_start = Instant::now();
    let output = mpc_runner::run_with(spdz_path, protocol, &full_name, inputs, Some(BJJ_PRIME))?;
    let mpc_wall_ms = time::elapsed_ms(mpc_start);

    // Every party prints the predicates; all must agree and match the oracle.
    let predicates = mpc_runner::parse_predicates(&output.stdout[0], num_cfts)?;
    for (party, out) in output.stdout.iter().enumerate().skip(1) {
        ensure!(
            mpc_runner::parse_predicates(out, num_cfts)? == predicates,
            "party {party} printed other predicates than party 0"
        );
    }
    ensure!(
        predicates == expected_predicates(&batch.ids, tau),
        "the MPC revealed other predicate bits than the identities give"
    );
    let flagged = predicates.iter().filter(|p| **p).count();
    println!("# CFTs flagged: {flagged}");

    let stats =
        mpc_runner::parse_spdz_stats(&format!("{}\n{}", output.stdout[0], output.stderr[0]));

    if let Some(parent) = csv_path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let log_path = csv_path.with_extension("spdz.log");
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("open {}", log_path.display()))?;
    writeln!(
        log,
        "==== {} iter={iter} n={num_cfts} tau={tau} {MPC_CURVE} {} {}",
        time::iso8601_now(),
        protocol.name(),
        mode.name()
    )?;
    writeln!(log, "{}", output.stderr[0])?;

    let integrity_start = Instant::now();
    let mut checked = 0usize;
    let mut failed = 0usize;
    let mut revealed: HashSet<PointAffine> = HashSet::new();
    for (entry, flag) in batch.entries.iter().zip(&predicates) {
        if !flag {
            continue;
        }
        checked += 1;
        let (ok, id) = check_integrity(poseidon, entry, &keys);
        if ok {
            revealed.insert(id);
        } else {
            failed += 1;
        }
    }
    let integrity_ms = time::elapsed_ms(integrity_start);
    ensure!(failed == 0, "{failed} flagged CFT(s) failed C4 integrity check");

    println!("Integrity check: {integrity_ms:.2} ms ({checked} checked, {failed} failed)");
    println!("Revealed unique IDs: {}", revealed.len());

    csv::append(
        csv_path,
        &CSV_HEADERS,
        &[
            time::iso8601_now(),
            iter.to_string(),
            num_cfts.to_string(),
            tau.to_string(),
            batch.n_recurring.to_string(),
            n_pairs(num_cfts as u64).to_string(),
            pet_phase_ms.to_string(),
            mpc_wall_ms.to_string(),
            opt_str(stats.total_ms),
            opt_str(stats.online_ms),
            opt_str(stats.offline_ms),
            opt_str(stats.online_bytes),
            opt_str(stats.online_rounds),
            opt_str(stats.offline_bytes),
            opt_str(stats.offline_rounds),
            opt_str(stats.data_sent_bytes),
            opt_str(stats.global_data_sent_bytes),
            integrity_ms.to_string(),
            flagged.to_string(),
            checked.to_string(),
            failed.to_string(),
            revealed.len().to_string(),
            pet_blind_ms.to_string(),
            pet_partials_ms.to_string(),
            pet_phase_total_ms.to_string(),
        ],
    )?;
    println!("appended row to {}", csv_path.display());

    Ok(())
}

#[derive(Parser)]
struct Args {
    /// MP-SPDZ protocol: mascot (dishonest majority, malicious with abort) or
    /// shamir (honest majority, semi-honest).
    #[arg(long, value_enum, env = "MP_SPDZ_PROTOCOL", default_value_t = Protocol::Mascot)]
    protocol: Protocol,
    /// What the parties give the MPC: verified key-share bits (default),
    /// partials of blinded differences, or partials of unblinded differences.
    #[arg(long, value_enum, env = "MP_SPDZ_MODE", default_value_t = Mode::Verified)]
    mode: Mode,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.mode == Mode::Unblinded {
        eprintln!(
            "warning: without blinding, a party that adds a guess of ID_i − ID_j to its \
             partial learns whether the guess is right; a cost baseline only (use --mode verified)"
        );
    }
    if args.protocol == Protocol::Shamir {
        match args.mode {
            Mode::Unblinded => eprintln!(
                "warning: without blinding under Shamir, any two parties can rebuild the \
                 third's partials and learn ID_i − ID_j; use --protocol mascot"
            ),
            Mode::Verified => eprintln!(
                "warning: under Shamir, any two parties can rebuild the third's key share; \
                 the verified mode needs --protocol mascot"
            ),
            Mode::Blinded => {}
        }
    }

    let sizes = mpc_runner::parse_sizes(2)?;
    let iterations = env::usize_or("CFT_BENCH_ITERS", 1)?;
    let tau = env::usize_or("CFT_MIN_PID_COUNT", 2)?;

    let spdz_path = PathBuf::from(
        env::var("MP_SPDZ_PATH").context("MP_SPDZ_PATH must point at an MP-SPDZ install")?,
    );
    let csv_path = env::var("RESULTS_CSV").map_or_else(
        || {
            bench_core::paths::work(paths::STACK)
                .join("out/mpc")
                .join(format!("{}-{}", args.protocol.name(), args.mode.name()))
                .join("results.csv")
        },
        PathBuf::from,
    );

    let poseidon = Poseidon::new();
    let mut rng = StdRng::from_entropy();

    let total_runs = iterations * sizes.len();
    println!(
        "{MPC_CURVE}, {}, {}: running {iterations} iter(s) × {} size(s) = {total_runs} scenario(s) at tau={tau}",
        args.protocol.name(),
        args.mode.name(),
        sizes.len()
    );
    println!(
        "Sizes (N): [{}]",
        sizes
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );

    let mut done = 0usize;
    for iter in 1..=iterations {
        for &num_cfts in &sizes {
            done += 1;
            println!("\n──── [{done}/{total_runs}] iter {iter}/{iterations}  N={num_cfts} ────");
            run_once(
                &Scenario {
                    iter,
                    num_cfts,
                    tau,
                    mode: args.mode,
                    protocol: args.protocol,
                    poseidon: &poseidon,
                    spdz_path: &spdz_path,
                    csv_path: &csv_path,
                },
                &mut rng,
            )?;
        }
    }

    println!(
        "\n──── done. {total_runs} scenario(s) appended to {} ────",
        csv_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(n: usize) -> (Poseidon, Keys, Batch, StdRng) {
        let mut rng = StdRng::seed_from_u64(7);
        let h = Poseidon::new();
        let keys = Keys::generate(&mut rng);
        let batch = build_batch(&h, keys.pk_ag, n, &mut rng);
        (h, keys, batch, rng)
    }

    fn pet_inputs(
        h: &Poseidon,
        keys: &Keys,
        deltas: &[(Point, Point)],
        mode: Mode,
        rng: &mut StdRng,
    ) -> (Vec<Point>, Vec<Point>, Vec<Vec<Point>>) {
        let (c1, c3) = match mode {
            Mode::Blinded => blinded_ciphertexts(h, deltas, &mut [0.0; PARTIES], rng).unwrap(),
            _ => deltas.iter().copied().unzip(),
        };
        let partials = keys
            .shares()
            .iter()
            .map(|s| c1.iter().map(|p| *p * *s).collect())
            .collect();
        (c1, c3, partials)
    }

    #[test]
    fn partials_test_equality_blinded_and_unblinded() {
        for mode in [Mode::Blinded, Mode::Unblinded] {
            let (h, keys, batch, mut rng) = setup(12);
            let deltas = differences(&batch.entries);
            let (_, c3, partials) = pet_inputs(&h, &keys, &deltas, mode, &mut rng);
            let identity = Point::zero().into_affine();
            let n = batch.entries.len();
            let mut k = 0;
            for i in 0..n {
                for j in (i + 1)..n {
                    let m = c3[k] - sum_points(partials.iter().map(|d| d[k]));
                    assert_eq!(
                        m.into_affine() == identity,
                        batch.ids[i] == batch.ids[j],
                        "pair ({i}, {j})"
                    );
                    if mode == Mode::Unblinded {
                        let expected =
                            (Point::from(batch.ids[i]) - Point::from(batch.ids[j])).into_affine();
                        assert_eq!(m.into_affine(), expected, "pair ({i}, {j})");
                    }
                    k += 1;
                }
            }
        }
    }

    #[test]
    fn blinding_accepts_honest_and_rejects_cheating() {
        let (h, _, batch, mut rng) = setup(6);
        let deltas = differences(&batch.entries);
        for party in 0..PARTIES {
            let pet = blind(&h, &deltas, party, &mut rng);
            check_blinding(&h, &deltas, &pet, party).unwrap();
        }

        // Changed blinded point after committing.
        let mut pet = blind(&h, &deltas, 1, &mut rng);
        pet.blinded[0].1 += base8();
        assert!(check_blinding(&h, &deltas, &pet, 1).is_err());

        // Two different scalars, committed honestly: DLEQ fails.
        let mut pet = blind(&h, &deltas, 1, &mut rng);
        pet.blinded[2].1 = deltas[2].1 * rand_scalar(&mut rng);
        let a = Point::normalize_batch(&[
            Point::from(pet.alpha_g[2]),
            pet.blinded[2].0,
            pet.blinded[2].1,
        ]);
        pet.commitments[2] = commitment(&h, pet_context(&h, 2, 1), &a);
        assert!(check_blinding(&h, &deltas, &pet, 1).is_err());

        // Replayed under another party index.
        let pet = blind(&h, &deltas, 0, &mut rng);
        assert!(check_blinding(&h, &deltas, &pet, 2).is_err());
    }

    #[test]
    fn key_bits_rebuild_the_scalar() {
        let mut rng = StdRng::seed_from_u64(9);
        let s = rand_scalar(&mut rng);
        let bits = key_bits(&s);
        assert_eq!(bits.len(), KEY_BITS);
        let g = base8();
        let rebuilt = bits.iter().rev().fold(Point::zero(), |acc, b| {
            let twice = acc + acc;
            if *b { twice + g } else { twice }
        });
        assert_eq!(rebuilt.into_affine(), (g * s).into_affine());
    }

    #[test]
    fn subgroup_check_rejects_small_order_point() {
        use ark_ec::twisted_edwards::Affine;
        use ark_ff::One;
        let order_two: PointAffine = Affine::new_unchecked(Fq::zero(), -Fq::one());
        assert!(order_two.is_on_curve());
        assert!(!in_subgroup(&order_two));
        assert!(!in_subgroup(&Point::zero().into_affine()));
        assert!(in_subgroup(&base8().into_affine()));
    }

    fn spdz_with(protocol: Protocol) -> Option<PathBuf> {
        let spdz = env::var("MP_SPDZ_PATH").map(PathBuf::from)?;
        spdz.join(protocol.binary()).exists().then_some(spdz)
    }

    fn shared_mpc_checks(protocol: Protocol, mode: Mode) {
        let Some(spdz) = spdz_with(protocol) else {
            eprintln!("skipping {} shared test", protocol.name());
            return;
        };
        let (h, keys, batch, mut rng) = setup(8);
        let n = batch.entries.len();
        let deltas = differences(&batch.entries);
        let (c1, c3, partials) = pet_inputs(&h, &keys, &deltas, mode, &mut rng);
        let tau = 2;
        let name = compile_program(&spdz, mode, n, tau).unwrap();

        let honest = shared_mpc_inputs(&c3, &partials);
        let out = mpc_runner::run_with(&spdz, protocol, &name, honest.clone(), Some(BJJ_PRIME))
            .unwrap();
        for party in 0..PARTIES {
            let bits = mpc_runner::parse_predicates(&out.stdout[party], n).unwrap();
            assert_eq!(
                bits,
                expected_predicates(&batch.ids, tau),
                "{}: party {party}",
                protocol.name()
            );
        }

        // Wrong partial suppresses matches (gap closed by verified mode).
        let mut wrong = partials.clone();
        let rogue = rand_scalar(&mut rng);
        wrong[2] = c1.iter().map(|p| *p * rogue).collect();
        let out = mpc_runner::run_with(
            &spdz,
            protocol,
            &name,
            shared_mpc_inputs(&c3, &wrong),
            Some(BJJ_PRIME),
        )
        .unwrap();
        assert!(mpc_runner::parse_predicates(&out.stdout[0], n)
            .unwrap()
            .iter()
            .all(|b| !b));

        // Checked cheats must abort before revealing any row_.
        let pairs = c3.len();
        let with = |party: usize, change: &dyn Fn(&mut Vec<String>)| {
            let mut inputs = honest.clone();
            let mut lines: Vec<String> = inputs[party].lines().map(String::from).collect();
            change(&mut lines);
            inputs[party] = lines.join("\n");
            inputs
        };
        for (what, inputs) in [
            ("disagreement on c'_3", with(1, &|l| l.swap(0, pairs))),
            (
                "partial off the curve",
                with(2, &|l| {
                    l[2 * pairs] = "0".to_string();
                    l[3 * pairs] = "0".to_string();
                }),
            ),
        ] {
            let res = mpc_runner::run_with(&spdz, protocol, &name, inputs, Some(BJJ_PRIME));
            let revealed = res
                .as_ref()
                .is_ok_and(|o| o.stdout.iter().any(|s| s.contains("row_")));
            assert!(res.is_err() && !revealed, "{}: {what} not caught", protocol.name());
        }
    }

    fn verified_mpc_checks(protocol: Protocol, all_cheats: bool) {
        let Some(spdz) = spdz_with(protocol) else {
            eprintln!("skipping {} verified test", protocol.name());
            return;
        };
        let (_, keys, batch, mut rng) = setup(8);
        let n = batch.entries.len();
        let tau = 2;
        let name = compile_program(&spdz, Mode::Verified, n, tau).unwrap();
        let honest = verified_inputs(&batch.entries, &keys);

        let out = mpc_runner::run_with(&spdz, protocol, &name, honest.clone(), Some(BJJ_PRIME))
            .unwrap();
        for party in 0..PARTIES {
            assert!(out.stdout[party].contains("verified=1"));
            let bits = mpc_runner::parse_predicates(&out.stdout[party], n).unwrap();
            assert_eq!(
                bits,
                expected_predicates(&batch.ids, tau),
                "{}: party {party}",
                protocol.name()
            );
        }

        let pks = keys.shares().map(|s| base8() * s);
        let public = verified_public(&batch.entries, &pks);
        let rogue = key_bits(&rand_scalar(&mut rng));
        let mut non_bit: Vec<String> = honest[1].lines().map(String::from).collect();
        non_bit[public.len() + 3] = "2".to_string();
        let mut other_copy = public.clone();
        other_copy[0] = public[1].clone();

        let mut cases = vec![("wrong key share", 2, verified_party_input(&public, &rogue))];
        if all_cheats {
            cases.push(("non-bit input", 1, non_bit.join("\n")));
            cases.push((
                "public data disagreement",
                1,
                verified_party_input(&other_copy, &key_bits(&keys.shares()[1])),
            ));
        }
        for (what, party, input) in cases {
            let mut inputs = honest.clone();
            inputs[party] = input;
            let res = mpc_runner::run_with(&spdz, protocol, &name, inputs, Some(BJJ_PRIME));
            let revealed = res
                .as_ref()
                .is_ok_and(|o| o.stdout.iter().any(|s| s.contains("row_")));
            assert!(res.is_err() && !revealed, "{}: {what} not caught", protocol.name());
        }
    }

    /// Single sequential test so MP-SPDZ runs never contend on ports.
    #[test]
    fn mpc_all_configurations() {
        shared_mpc_checks(Protocol::Shamir, Mode::Blinded);
        shared_mpc_checks(Protocol::Mascot, Mode::Unblinded);
        verified_mpc_checks(Protocol::Shamir, true);
        verified_mpc_checks(Protocol::Mascot, false);
    }
}
