//! Longfellow (Google Benchmark) prove-verify benchmarks.
//!
//! The C++ benchmark binaries come from `third_party/longfellow-zk`; this crate
//! drives them and turns their JSON report into summaries.

pub mod cli;
pub mod driver;
pub mod gbench;
pub mod paths;
#[cfg(feature = "pq")]
pub mod pq_credential;
pub mod runner;
#[cfg(feature = "pq")]
pub mod sign;

/// The hash in the credential circuits and in Longfellow's proof system:
/// SHA-256, or SHAKE256 (48-byte output) with the `pq` feature.
pub const HASH: &str = if cfg!(feature = "pq") {
    "SHAKE256"
} else {
    "SHA-256"
};

/// Path of a classical EC credential benchmark binary under the Longfellow build
/// tree (`circuits/tests/ec/<name>_test`). Used when built without `pq`.
#[cfg(not(feature = "pq"))]
#[macro_export]
macro_rules! ec_bench {
    ($name:literal) => {
        concat!("circuits/tests/ec/", $name, "_test")
    };
}
