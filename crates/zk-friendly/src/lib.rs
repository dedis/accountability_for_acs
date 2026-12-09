//! Circom / Groth16 prove-verify benchmarks for the credential presentation
//! proof, and its post-quantum credential model.
//!
//! `circom`, `rapidsnark` and the `snarkjs` CLI are external tools driven by
//! [`zk_common`]; the classical credential model ([`credential`]: Poseidon,
//! EdDSA, ElGamal over Baby Jubjub), the witness inputs and the Groth16
//! verifier are native. Groth16 relies on pairings, which a quantum computer
//! breaks, and cannot prove the post-quantum statement, so the benchmarks
//! need the classical build ([`require_classical`]).
//!
//! With the `pq` feature, [`pq`] is the post-quantum credential model:
//! SHAKE256 only, the signature chosen at compile time and threshold
//! Module-LWE encryption, as the post-quantum credential proof of the
//! standard stack. It has no proof system yet.

#[cfg(not(any(feature = "pq", feature = "classical")))]
compile_error!("enable either the `pq` (default) or `classical` feature");

#[cfg(feature = "classical")]
pub mod circom_codegen;
#[cfg(feature = "classical")]
pub mod credential;
#[cfg(feature = "classical")]
pub mod groth16;
#[cfg(feature = "classical")]
pub mod hash;
pub mod merkle;
#[cfg(feature = "classical")]
pub mod paths;
#[cfg(feature = "classical")]
pub mod poseidon_merkle;
#[cfg(feature = "pq")]
pub mod pq;
pub mod revocation_tree;
#[cfg(feature = "classical")]
pub mod summary;
#[cfg(feature = "classical")]
pub mod zk_common;

pub const NUM_ATTRS: usize = 32;

/// Fixed reference instant the show inputs are built around.
pub const BASE_NOW_MS: u64 = 1_710_000_000_000;

const MS_PER_DAY: u64 = 24 * 60 * 60 * 1000;

/// 18 Julian years (365.25 days) in milliseconds.
pub const fn eighteen_years_ms() -> u64 {
    18 * 36525 * MS_PER_DAY / 100
}

pub const fn days_ms(days: u64) -> u64 {
    days * MS_PER_DAY
}

/// Fails in a post-quantum build: the Circom/Groth16 benchmarks prove the
/// classical statement only.
pub fn require_classical() -> anyhow::Result<()> {
    anyhow::ensure!(
        !cfg!(feature = "pq"),
        "the Circom/Groth16 benchmarks prove the classical credential (Poseidon, EdDSA, \
         ElGamal): Groth16 cannot prove the post-quantum one (ML-DSA or SLH-DSA, SHAKE256, \
         Module-LWE). Build with cargo build-classical"
    );
    Ok(())
}
