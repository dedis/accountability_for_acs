//! Longfellow: age-check presentation without a CFT.
//! Under `pq`, uses ML-DSA or SLH-DSA and SHAKE256.
//! Without `pq`, uses classical P-256 ECDSA and SHA-256.

use anyhow::Result;
use clap::Parser;
use standard::cli::Common;
use standard::driver::{self, Bench};

#[cfg(feature = "pq")]
const BENCH: Bench = Bench {
    variant: "prove_verify_no_cft",
    ..standard::pq_credential::NO_CFT
};

#[cfg(not(feature = "pq"))]
const BENCH: Bench = Bench {
    backend: "Longfellow - prove_verify_no_cft (32 attrs, flat hash, 5 used; no CFT)",
    variant: "prove_verify_no_cft",
    default_filter: "BM_CredentialCommitmentProveVerifyNoCftCombined_P256",
    test_name: standard::ec_bench!("prove_verify_no_cft"),
    bin_env: &["LONGFELLOW_NO_CFT_BENCH_BIN", "LONGFELLOW_CRED_BENCH_BIN"],
    sign: None,
};

#[derive(Parser)]
#[command(about = "Longfellow prove/verify benchmark for the no-CFT age-check baseline")]
struct Args {
    /// Google Benchmark filter regex.
    #[arg(long)]
    filter: Option<String>,
    #[command(flatten)]
    common: Common,
}

fn main() -> Result<()> {
    let args = Args::parse();
    driver::run(&BENCH, args.common, args.filter)
}
