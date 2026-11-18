//! Native signing time of the six post-quantum signatures (`pqc::sig`),
//! independent of the signature features. Prints one JSON object to stdout:
//! scheme name to the timed signatures (ms). Built with the `pq` feature.

use anyhow::Result;
use clap::Parser;
use standard::sign::all_sign_ms;

#[derive(Parser)]
#[command(about = "Native signing time of ML-DSA-65/87 and SLH-DSA-SHAKE-192s/192f/256s/256f")]
struct Args {
    /// Timed signatures per scheme.
    #[arg(long, default_value_t = 10)]
    repetitions: usize,
}

fn main() -> Result<()> {
    println!("{}", all_sign_ms(Args::parse().repetitions)?);
    Ok(())
}
