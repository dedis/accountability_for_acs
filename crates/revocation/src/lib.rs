//! CFT anonymity-revocation benchmarks: direct decryption, link-then-decrypt,
//! and MP-SPDZ benchmarks.
//!
//! With the `classical` feature (`--no-default-features --features classical`),
//! the CFT is ElGamal over Baby Jubjub ([`cft`]) with an EdDSA-Poseidon C4
//! ([`c4`]), matching `zk-friendly`'s `prove_verify.circom`. With `pq`
//! (default), the CFT is threshold Module-LWE encryption with a post-quantum
//! signature ([`lwe_cft`]), supporting direct decryption (`mpc/lwe_decrypt.mpc`)
//! and link-then-decrypt (`mpc/lwe_link_decrypt.mpc`) in MP-SPDZ.

#[cfg(not(any(feature = "pq", feature = "classical")))]
compile_error!("enable either the `pq` (default) or `classical` feature");

#[cfg(feature = "classical")]
pub mod c4;
#[cfg(feature = "classical")]
pub mod cft;
pub mod csv;
pub mod env;
pub mod experiment;
#[cfg(feature = "classical")]
pub mod hash;
#[cfg(feature = "pq")]
pub mod lwe_cft;
pub mod mpc_runner;
pub mod par;
pub mod paths;
pub mod stats;
