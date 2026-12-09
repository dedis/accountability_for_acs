//! Longfellow: verification of the signature scheme chosen at compile time,
//! on a private message under a public key. Built with the `pq` feature.
//!
//! | Features | Scheme | Benchmark |
//! |---|---|---|
//! | (none) | ML-DSA-65 | `ml_dsa_65_zk_test` |
//! | `level-5` | ML-DSA-87 | `ml_dsa_87_zk_test` |
//! | `slh-dsa` | SLH-DSA-SHAKE-192s | `slh_dsa_zk_test` |
//! | `slh-dsa`, `level-5` | SLH-DSA-SHAKE-256s | `slh_dsa_zk_5_test` |
//! | `slh-dsa-f` | SLH-DSA-SHAKE-192f | `slh_dsa_zk_test` |
//! | `slh-dsa-f`, `level-5` | SLH-DSA-SHAKE-256f | `slh_dsa_zk_5_test` |
//!
//! Every proof has the soundness of its NIST category: 192 bits at level 3
//! (GF(2^256) or Fq^12, 48-byte digests), 256 bits at level 5 (GF(2^384) or
//! Fq^12, 64-byte digests).
//!
//! The summary also has the native signing time (`statsMs.sign`) of the same
//! scheme, with the signer of `pqc` (fips204 / fips205).

use anyhow::Result;
use pqc::sig::Selected;
use standard::driver::{self, Bench};
use standard::sign::sign_ms;

macro_rules! sig_bench {
    ($backend:expr, $variant:literal, $filter:literal, $test:literal) => {
        const BENCH: Bench = Bench {
            backend: $backend,
            variant: $variant,
            default_filter: $filter,
            test_name: $test,
            bin_env: &["LONGFELLOW_SIGNATURE_BENCH_BIN"],
            sign: Some(sign_ms::<Selected>),
        };
    };
}

#[cfg(all(not(feature = "slh-dsa"), not(feature = "level-5")))]
sig_bench!(
    "Longfellow - ml_dsa_65_zk_test (ML-DSA-65 verify on mu; Fq^12, 192-bit soundness)",
    "ml_dsa65",
    "BM_MLDSA65ZK_Combined",
    "circuits/tests/pq/ml_dsa/ml_dsa_65_zk_test"
);

#[cfg(all(not(feature = "slh-dsa"), feature = "level-5"))]
sig_bench!(
    "Longfellow - ml_dsa_87_zk_test (ML-DSA-87 verify on mu; Fq^12, 256-bit soundness)",
    "ml_dsa87",
    "BM_MLDSA87ZK_Combined",
    "circuits/tests/pq/ml_dsa/ml_dsa_87_zk_test"
);

#[cfg(all(
    feature = "slh-dsa",
    not(feature = "slh-dsa-f"),
    not(feature = "level-5")
))]
sig_bench!(
    "Longfellow - slh_dsa_zk_test \
     (SLH-DSA-SHAKE-192s verify on a private message; GF(2^256), 5,748 copies)",
    "slh_dsa_shake_192s",
    "SLHDSA_SHAKE_192s$",
    "circuits/tests/pq/slh_dsa/slh_dsa_zk_test"
);

#[cfg(all(feature = "slh-dsa", not(feature = "slh-dsa-f"), feature = "level-5"))]
sig_bench!(
    "Longfellow - slh_dsa_zk_5_test \
     (SLH-DSA-SHAKE-256s verify on a private message; GF(2^384), 8,578 copies)",
    "slh_dsa_shake_256s",
    "SLHDSA_SHAKE_256s$",
    "circuits/tests/pq/slh_dsa/slh_dsa_zk_5_test"
);

#[cfg(all(feature = "slh-dsa-f", not(feature = "level-5")))]
sig_bench!(
    "Longfellow - slh_dsa_zk_test \
     (SLH-DSA-SHAKE-192f verify on a private message; GF(2^256), 17,421 copies)",
    "slh_dsa_shake_192f",
    "SLHDSA_SHAKE_192f$",
    "circuits/tests/pq/slh_dsa/slh_dsa_zk_test"
);

#[cfg(all(feature = "slh-dsa-f", feature = "level-5"))]
sig_bench!(
    "Longfellow - slh_dsa_zk_5_test \
     (SLH-DSA-SHAKE-256f verify on a private message; GF(2^384), 17,803 copies)",
    "slh_dsa_shake_256f",
    "SLHDSA_SHAKE_256f$",
    "circuits/tests/pq/slh_dsa/slh_dsa_zk_5_test"
);

fn main() -> Result<()> {
    driver::run_cli(
        &BENCH,
        "Longfellow prove/verify benchmark for the signature scheme chosen at build time",
    )
}
