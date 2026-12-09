//! Parallel map and phase-timing breakdown shared by the classical and
//! post-quantum CFT implementations.

use std::num::NonZeroUsize;
use std::panic;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::Result;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Computes `f(i)` for `i` in `0..len` on all available cores and returns the
/// results in index order. Workers take the next index from a shared counter,
/// so slower cores take fewer items. Each worker has its own RNG, seeded from
/// `rng`, and its own per-worker state from `init`.
pub(crate) fn par_map<T, S, R, I, F>(len: usize, rng: &mut R, init: I, f: F) -> Result<Vec<T>>
where
    T: Send,
    R: Rng + ?Sized,
    I: Fn() -> S + Sync,
    F: Fn(usize, &mut StdRng, &S) -> Result<T> + Sync,
{
    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(len);
    let rngs = (0..workers)
        .map(|_| StdRng::from_rng(&mut *rng))
        .collect::<Result<Vec<_>, _>>()?;
    let next = AtomicUsize::new(0);
    let parts = thread::scope(|scope| {
        let handles: Vec<_> = rngs
            .into_iter()
            .map(|mut rng| {
                let (init, f, next) = (&init, &f, &next);
                scope.spawn(move || -> Result<Vec<(usize, T)>> {
                    let state = init();
                    let mut done = Vec::new();
                    for _ in 0..len {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= len {
                            break;
                        }
                        done.push((i, f(i, &mut rng, &state)?));
                    }
                    Ok(done)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|e| panic::resume_unwind(e)))
            .collect::<Result<Vec<_>>>()
    })?;
    let mut out: Vec<(usize, T)> = parts.into_iter().flatten().collect();
    out.sort_unstable_by_key(|&(i, _)| i);
    Ok(out.into_iter().map(|(_, x)| x).collect())
}

/// Wall-clock breakdown of one scenario, in the phases the paper reports.
#[derive(Clone, Copy, Debug, Default)]
pub struct Timing {
    pub n: usize,
    pub n_after_filter: usize,
    pub pid_threshold: Option<usize>,
    pub ngo: Duration,
    pub judge: Duration,
    pub police: Duration,
    pub link: Duration,
    pub decrypt: Duration,
}

impl Timing {
    pub fn total(&self) -> Duration {
        self.link + self.decrypt
    }
}
