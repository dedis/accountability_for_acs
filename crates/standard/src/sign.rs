//! Native signing time with the system's signer (`pqc::sig`, fips204 /
//! fips205). Built with the `pq` feature.

use std::time::Instant;

use anyhow::Result;
use bench_core::time::elapsed_ms;
use pqc::sig::{MlDsa65, MlDsa87, PqSig, SlhDsa192f, SlhDsa192s, SlhDsa256f, SlhDsa256s};
use serde_json::{Map, Value};

/// One key, a message of the size of a C4 message (`SHAKE256(t || r2)`: 48
/// bytes at category 3, 64 at category 5), one untimed warm-up, then `reps`
/// timed signatures (ms).
pub fn sign_ms<P: PqSig>(reps: usize) -> Result<Vec<f64>> {
    let (_, sk) = P::keygen()?;
    let msg = [0x5a; 64];
    let msg = &msg[..if P::CATEGORY == 5 { 64 } else { 48 }];
    P::sign(&sk, msg)?;
    (0..reps)
        .map(|_| {
            let t0 = Instant::now();
            P::sign(&sk, msg)?;
            Ok(elapsed_ms(t0))
        })
        .collect()
}

fn entry<P: PqSig>(out: &mut Map<String, Value>, reps: usize) -> Result<()> {
    out.insert(P::NAME.to_string(), sign_ms::<P>(reps)?.into());
    Ok(())
}

/// [`sign_ms`] of the six schemes, independent of the signature features: a
/// JSON object from the scheme name to the timed signatures (ms).
pub fn all_sign_ms(reps: usize) -> Result<Value> {
    let mut out = Map::new();
    entry::<MlDsa65>(&mut out, reps)?;
    entry::<MlDsa87>(&mut out, reps)?;
    entry::<SlhDsa192s>(&mut out, reps)?;
    entry::<SlhDsa192f>(&mut out, reps)?;
    entry::<SlhDsa256s>(&mut out, reps)?;
    entry::<SlhDsa256f>(&mut out, reps)?;
    Ok(Value::Object(out))
}

/// Entry point of the iOS signing app (`tools/ios/sign`): prints
/// [`all_sign_ms`] to stdout, which the app sends to a file. Returns 0 on
/// success.
#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn standard_sign_ios(reps: usize) -> i32 {
    use std::io::Write;
    let printed = all_sign_ms(reps).and_then(|v| {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{v}")?;
        Ok(out.flush()?)
    });
    match printed {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e:#}");
            1
        }
    }
}
