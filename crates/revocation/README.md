# revocation (CFT anonymity revocation)

CFT revocation throughput: decrypt every CFT, or link CFTs to pseudonyms and
decrypt only the recurring ones, plus an MP-SPDZ plaintext-equivalence sweep.

- **Classical build** (`--no-default-features --features classical`): the CFT is ElGamal over
  Baby Jubjub and C4 is EdDSA-Poseidon (`src/cft.rs`, `src/c4.rs`, the
  shared `babyjub` crate), so its tags are the ones the zk-friendly
  `prove_verify.circom` accepts.
- **Post-quantum build** (`pq`, default; `src/lwe_cft.rs`, the shared `pqc`
  crate): the CFT is the Module-LWE encryption of `ID || r2` under a key the
  police, the judge and the NGO share additively (`pqc::lwe`), with
  `ID = SHAKE256(pk_user, 64 bytes)`, as the post-quantum credential proof of
  the standard stack. Each authority commits to its key contribution before
  any is revealed. `C4 = Sign_user(SHAKE256(t || r2))`, with `t` the event
  tag of the request, is a private input of the proof: ML-DSA and SLH-DSA
  signatures show their public key, so a public C4 would identify the user.
  The proof also binds the public `h = SHAKE256(ID || r2)` to the encrypted
  message. Every authority verifies the stored proof before an opening; after
  it, the opened `ID || r2` must hash to `h`, else an authority changed its
  decryption share, and the honest authorities stop all openings under the
  key. No ciphertext is opened twice (`OpeningLog`, kept with the key; in a
  deployment, on each authority's node, on disk). A ciphertext a user shows
  again is opened once; that opening names the ID. This crate has no proof:
  it checks `h` and that the opened ID is registered. The shares can be
  refreshed without changing the public key or any stored CFT
  (`Authorities::refresh`). Both direct decryption (`mpc/lwe_decrypt.mpc`) and
  link-then-decrypt (`mpc/lwe_link_decrypt.mpc`, counting pairwise ID matches
  inside MPC and revealing only recurring CFTs) run natively and in MP-SPDZ.

The signature is chosen at compile time (`pqc::sig`): ML-DSA-65 by default,
ML-DSA-87 with `level-5`, SLH-DSA-SHAKE-192s with `slh-dsa`,
SLH-DSA-SHAKE-256s with both, and the fast SLH-DSA variants (192f, 256f) with
`slh-dsa-f` in place of `slh-dsa` (`tools/build.py --algorithm
--nist-level` sets them); `level-5` also selects the category-5 Module-LWE
parameters and 64-byte digests. C4 is private inside the ZK presentation proof,
so batch building only generates user keys and Module-LWE ciphertexts.

## Setup

```bash
cargo build --release -p revocation
./target/release/revocation_verify_link      # optional: protocol sanity check
```

Direct and link decryption batches require at least two CFTs.

## Benchmarks

```bash
cargo run --release --bin revocation_direct_decrypt
cargo run --release --bin revocation_link_decrypt
cargo run --release --bin revocation_run_experiments   # direct-decrypt + link-decrypt
cargo run --release --bin revocation_regenerate -- direct-decrypt   # rebuild summary/fit
```

In the post-quantum build, direct decryption times each authority's
decryption shares; the police phase also combines the three shares natively,
with the arithmetic of the MPC, and finds the registered key
(`revocation_lwe_mpc` times the MPC itself). This is a timing reference only:
K decryption shares of one authority give its key share, so in the protocol
they go only into the MPC.

The experiments write `{direct,link}-decrypt_{runs,summary,fit}.csv` to
`--out DIR` (default `.work/revocation/out/experiments/`);
`revocation_regenerate` reads and rewrites the folder given by `--dir` (same
default).

| Env | Default | Meaning |
|-----|---------|---------|
| `BENCH_OUT` | `.work/revocation/out/experiments` | CSV folder (`--out`) |
| `EXPERIMENT_SIZES` | `10,20,50,100,500,1000,2000,4000,8000` | CFT set sizes |
| `EXPERIMENT_RUNS` | `10` | Runs per (size × recurring %) cell |
| `EXPERIMENT_RECURRING_PCTS` | per benchmark | Recurring rates, in percent |
| `BENCH_WORK_DIR` | `.work` | Scratch root |

Short run:

```bash
EXPERIMENT_SIZES=100,500 EXPERIMENT_RUNS=2 cargo run --release --bin revocation_direct_decrypt
```

## MPC

MP-SPDZ is an install, not a download: build `shamir-party.x` in an MP-SPDZ
checkout (the recorded runs used v0.4.2), create the party certificates with
`Scripts/setup-ssl.sh 3`, and point `MP_SPDZ_PATH` at it. To enforce post-quantum
TLS 1.3 (`X25519MLKEM768` + `ml-dsa-65` certificates, OpenSSL >= 3.5), patch the
MP-SPDZ checkout first:

```bash
python3 crates/revocation/mpc/patch_pq_tls.py /path/to/mp-spdz
```

On macOS:

- Homebrew's `gmpxx.h` (GMP 6.3.0) makes clang warn under MP-SPDZ's
  `-Werror`; `CONFIG.mine` with `MY_CFLAGS = -Wno-deprecated-literal-operator`
  builds it.
- The AirPlay receiver holds port 5000, MP-SPDZ's default base port: set
  `MP_SPDZ_PORT` (for example 15000), which the drivers pass as `-pn`.

A run that takes longer than `MP_SPDZ_TIMEOUT_S` seconds (default 3600) is
stopped. A compiled program is reused only with the source it was compiled
from. With Shamir among three parties, any two parties can rebuild the third's
inputs: in the post-quantum opening, its decryption shares, and from 5 of them
(7 at category 5) its key share. The key is then safe against one corrupt
authority, not two.

Post-quantum MPC benchmarks (`pq` build):
- `revocation_lwe_mpc` (`mpc/lwe_decrypt.mpc`): opens one CFT per MPC run,
  checking every opened message against `h` and registry membership before the
  next opens (`RESULTS_CSV` default `.work/revocation/out/mpc/lwe_decrypt.csv`).
- `revocation_lwe_link_mpc` (`mpc/lwe_link_decrypt.mpc`): combines all `N`
  Module-LWE shares inside MPC, counts pairwise ID matches, and reveals only
  CFTs occurring at least `tau` times (`RESULTS_CSV` default
  `.work/revocation/out/mpc/lwe_link_decrypt.csv`).

```bash
MP_SPDZ_PATH=/path/to/mp-spdz MP_SPDZ_PORT=15000 \
  CFT_BENCH_NUMS=10,100 cargo run --release --bin revocation_lwe_mpc
MP_SPDZ_PATH=/path/to/mp-spdz MP_SPDZ_PORT=15000 \
  CFT_BENCH_NUMS=10,20 cargo run --release --bin revocation_lwe_link_mpc
cargo run --release --bin revocation_regenerate -- lwe-decrypt
cargo run --release --bin revocation_regenerate -- lwe-link-decrypt
```

Plaintext-equivalence sweep (classical build):

```bash
MP_SPDZ_PATH=/path/to/mp-spdz bash crates/revocation/mpc/run_sweep.sh
cargo run --release --no-default-features --features classical \
  --bin revocation_regenerate -- mpc-decrypt --dir .work/revocation/mpc-sweep_*
```

| Env | Default | Meaning |
|-----|---------|---------|
| `MP_SPDZ_PATH` | — | MP-SPDZ install (**required**) |
| `MP_SPDZ_PORT` | MP-SPDZ's (5000) | Base port of the parties |
| `NUMS` | `10 20 50 100 200 500 1000` | CFT set sizes |
| `ITERATIONS` | `10` | Runs per size |
| `TAU` | `2` | Predicate threshold |
| `OUTDIR` | `.work/revocation/mpc-sweep_<timestamp>` | Raw sweep output |

| Path | Role |
|------|------|
| `src/` | CFTs (ElGamal under `classical`, Module-LWE under `pq`), C4 binding, the experiment grid, MP-SPDZ driver, statistics, CSV |
| `src/bin/` | The benchmarks and tools |
| `mpc/` | MP-SPDZ programs (`lwe_decrypt.mpc`, `lwe_link_decrypt.mpc`, `predicate_matrix_partials.mpc`), PQ TLS patch script, sweep script |

## Docker

```bash
docker build -t revocation-bench-rs -f crates/revocation/Dockerfile .
docker run --rm --cpus=8 --memory=16g --memory-swap=16g \
  -v "$(pwd)/results/revocation/local:/out" revocation-bench-rs \
  bash -c './target/release/revocation_run_experiments --out /out'
```

## License

Code in this folder is under the workspace **MIT** license (`../../LICENSE`).
