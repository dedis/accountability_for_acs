//! Compiling and running MP-SPDZ programs, and parsing what they print. Pure
//! orchestration: no protocol logic.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use regex::Regex;
use zeroize::Zeroize;

/// Compiles `<name>.mpc` with the given program arguments and `compile.py`
/// options (`flags`, e.g. `-B 25` or `-P <prime>`), reusing a cached schedule
/// compiled from the same source and options.
///
/// Returns the compiled program name, `<name>-<arg>-<arg>`.
pub fn compile(
    spdz_path: &Path,
    mpc_src: &Path,
    name: &str,
    args: &[String],
    flags: &[&str],
) -> Result<String> {
    let src_dir = spdz_path.join("Programs").join("Source");
    fs::create_dir_all(&src_dir).with_context(|| format!("create {}", src_dir.display()))?;
    let source = fs::read(mpc_src).with_context(|| format!("read {}", mpc_src.display()))?;
    fs::write(src_dir.join(format!("{name}.mpc")), &source)
        .with_context(|| format!("copy {} into {}", mpc_src.display(), src_dir.display()))?;

    let full_name = std::iter::once(name.to_string())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>()
        .join("-");

    // A schedule is reused only with the source and compile flags it was
    // compiled from, kept next to it.
    let schedules = spdz_path.join("Programs").join("Schedules");
    let schedule = schedules.join(format!("{full_name}.sch"));
    let compiled_from = schedules.join(format!("{full_name}.source.mpc"));
    let mut stamp = format!("# compile.py {}\n", flags.join(" ")).into_bytes();
    stamp.extend_from_slice(&source);
    if schedule.exists() && fs::read(&compiled_from).is_ok_and(|s| s == stamp) {
        println!("[mpc] cached compile for {full_name}");
        return Ok(full_name);
    }

    println!("[mpc] compiling {name} {} ...", args.join(" "));
    let started = Instant::now();
    let output = Command::new("./compile.py")
        .args(flags.iter().copied())
        .args(std::iter::once(name).chain(args.iter().map(String::as_str)))
        .current_dir(spdz_path)
        .output()
        .with_context(|| format!("run ./compile.py in {}", spdz_path.display()))?;
    if !output.status.success() {
        bail!(
            "./compile.py {} {name} {} failed ({})\nstderr:\n{}\nstdout:\n{}",
            flags.join(" "),
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout),
        );
    }
    fs::write(&compiled_from, &stamp)
        .with_context(|| format!("write {}", compiled_from.display()))?;
    println!(
        "[mpc] compile done ({} ms) -> {full_name}.sch",
        started.elapsed().as_millis()
    );
    Ok(full_name)
}

/// What each party wrote to its pipes.
pub struct PartyOutput {
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
}

/// The MP-SPDZ protocol the parties run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Protocol {
    /// MASCOT (`mascot-party.x`): malicious security with abort, dishonest
    /// majority. No coalition short of all parties learns another's inputs.
    #[default]
    Mascot,
    /// Shamir secret sharing (`shamir-party.x`): semi-honest, honest
    /// majority. Among three parties, any two can rebuild the third's inputs.
    Shamir,
}

impl Protocol {
    /// The party binary in the MP-SPDZ folder.
    pub fn binary(self) -> &'static str {
        match self {
            Self::Mascot => "mascot-party.x",
            Self::Shamir => "shamir-party.x",
        }
    }

    /// The name in result paths and reports.
    pub fn name(self) -> &'static str {
        match self {
            Self::Mascot => "mascot",
            Self::Shamir => "shamir",
        }
    }

    /// Extra protocol-specific CLI flags passed to the party binary.
    ///
    /// `shamir-party.x` encrypts channels by default; `mascot-party.x` requires
    /// `-e` to enable TLS (and PQ TLS 1.3 when patched). `-d` enables direct
    /// communication instead of star-shaped routing for dishonest-majority
    /// protocols.
    fn extra_args(self) -> &'static [&'static str] {
        match self {
            Self::Mascot => &["-e", "-d"],
            Self::Shamir => &[],
        }
    }
}

/// [`run_with`] under the default [`Protocol`] ([`Protocol::Mascot`]).
pub fn run(spdz_path: &Path, full_name: &str, inputs: Vec<String>) -> Result<PartyOutput> {
    run_with(spdz_path, Protocol::default(), full_name, inputs, None)
}

/// Launches one copy of `protocol`'s party binary per entry of `inputs` and
/// waits for all of them, at most `MP_SPDZ_TIMEOUT_S` seconds (default 3600);
/// parties still running then are killed. Party `p` reads its private inputs,
/// whitespace-separated integers, from `inputs[p]` on its standard input
/// (`-I`), so no input reaches the disk; `inputs` is set to zero afterwards.
/// Every party prints its output (`-OF .`). `MP_SPDZ_PORT`, when set, is the
/// parties' base port (`-pn`; MP-SPDZ's default is 5000, which the macOS
/// AirPlay receiver holds).
///
/// When `prime` is `Some(p)`, `-P <p>` is passed to every party binary so the
/// runtime prime field is set explicitly (avoiding MP-SPDZ v0.4.2's `compile.py
/// -P` `gmpy2` crash when `gmpy2` is absent).
///
/// With `MP_SPDZ_HOSTS` set, the parties run on several machines, see
/// [`Hosts`].
///
/// Each pipe is written or drained on its own thread: MP-SPDZ is verbose
/// under `-v` and a party blocks once a pipe buffer fills.
pub fn run_with(
    spdz_path: &Path,
    protocol: Protocol,
    full_name: &str,
    mut inputs: Vec<String>,
    prime: Option<&str>,
) -> Result<PartyOutput> {
    let output = run_parties(spdz_path, protocol, full_name, &inputs, prime);
    inputs.zeroize();
    output
}

/// Where the parties run, from `MP_SPDZ_HOSTS` and `MP_SPDZ_IPS`.
///
/// - `MP_SPDZ_HOSTS`: one entry per party, comma-separated: `local` runs the
///   party on this machine, anything else is an SSH destination (key-based,
///   `BatchMode`), where MP-SPDZ sits at the same path as `MP_SPDZ_PATH`
///   here, built the same way, with the same `Player-Data` certificates.
/// - `MP_SPDZ_IPS`: the address each party listens on and is reached at, in
///   the same order (default: the hosts, which then cannot be `local`). Party
///   `p` listens on port `MP_SPDZ_PORT + p` (default base 5000).
///
/// Before each run, the compiled program and the address list
/// (`Player-Data/hosts-<program>`, passed as `-ip`) are copied to every
/// remote host. A party stopped at the time limit is stopped locally only:
/// its remote process may outlive it.
pub struct Hosts {
    hosts: Vec<String>,
    ips: Vec<String>,
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

impl Hosts {
    /// `None` when `MP_SPDZ_HOSTS` is unset: every party runs here.
    pub fn from_env(parties: usize) -> Result<Option<Self>> {
        let Some(raw) = crate::env::var("MP_SPDZ_HOSTS") else {
            return Ok(None);
        };
        let split = |s: &str| {
            s.split(',')
                .map(|h| h.trim().to_string())
                .collect::<Vec<_>>()
        };
        let hosts = split(&raw);
        let ips = crate::env::var("MP_SPDZ_IPS").map_or_else(|| hosts.clone(), |s| split(&s));
        anyhow::ensure!(
            hosts.len() == parties && ips.len() == parties,
            "MP_SPDZ_HOSTS and MP_SPDZ_IPS need one entry per party ({parties})"
        );
        anyhow::ensure!(
            ips.iter().all(|ip| ip != "local" && !ip.is_empty()),
            "MP_SPDZ_IPS must give an address for every party, `local` ones included"
        );
        Ok(Some(Self { hosts, ips }))
    }

    fn is_local(&self, party: usize) -> bool {
        self.hosts[party] == "local"
    }

    /// Copies the compiled program and the address list to every remote host.
    fn distribute(&self, spdz_path: &Path, full_name: &str, base_port: u16) -> Result<String> {
        let ip_file = format!("Player-Data/hosts-{full_name}");
        let listing: String = self
            .ips
            .iter()
            .enumerate()
            .map(|(p, ip)| format!("{ip}:{}\n", base_port as usize + p))
            .collect();
        fs::write(spdz_path.join(&ip_file), listing)
            .with_context(|| format!("write {ip_file}"))?;

        let mut files = vec![ip_file.clone(), format!("Programs/Schedules/{full_name}.sch")];
        let bytecode = spdz_path.join("Programs").join("Bytecode");
        for entry in
            fs::read_dir(&bytecode).with_context(|| format!("list {}", bytecode.display()))?
        {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!("{full_name}-")) && name.ends_with(".bc") {
                files.push(format!("Programs/Bytecode/{name}"));
            }
        }
        let remote = spdz_path.display().to_string();
        let q_remote = shell_quote(&remote);
        let q_sched = shell_quote(&format!("{remote}/Programs/Schedules"));
        let q_bc = shell_quote(&format!("{remote}/Programs/Bytecode"));
        let q_pdata = shell_quote(&format!("{remote}/Player-Data"));
        for (party, host) in self.hosts.iter().enumerate() {
            if self.is_local(party) {
                continue;
            }
            let mut tar = Command::new("tar")
                .arg("-cf")
                .arg("-")
                .args(&files)
                .current_dir(spdz_path)
                .stdout(Stdio::piped())
                .spawn()
                .context("run tar")?;
            let tar_out = tar.stdout.take().context("tar stdout")?;
            let status = Command::new("ssh")
                .args(["-o", "BatchMode=yes", host])
                .arg(format!(
                    "mkdir -p {q_sched} {q_bc} {q_pdata} && tar -C {q_remote} -xf -"
                ))
                .stdin(tar_out)
                .status()
                .with_context(|| format!("ssh {host}"))?;
            let tar_status = tar.wait().context("wait for tar")?;
            anyhow::ensure!(
                tar_status.success() && status.success(),
                "copying {full_name} to {host} failed (tar: {tar_status}, ssh: {status})"
            );
        }
        Ok(ip_file)
    }
}

fn run_parties(
    spdz_path: &Path,
    protocol: Protocol,
    full_name: &str,
    inputs: &[String],
    prime: Option<&str>,
) -> Result<PartyOutput> {
    let binary = protocol.binary();
    let parties = inputs.len();
    anyhow::ensure!(
        spdz_path.join(binary).exists(),
        "{} has no {binary}: build it with `make {binary}` there",
        spdz_path.display()
    );
    let hosts = Hosts::from_env(parties)?;
    let port = crate::env::var("MP_SPDZ_PORT");
    let ip_file = match &hosts {
        Some(h) => {
            let base: u16 = port
                .as_deref()
                .unwrap_or("5000")
                .parse()
                .context("MP_SPDZ_PORT")?;
            Some(h.distribute(spdz_path, full_name, base)?)
        }
        None => None,
    };
    println!("[mpc] launching {parties} parties: {binary} {full_name}");
    let started = Instant::now();
    let limit = Duration::from_secs(crate::env::usize_or("MP_SPDZ_TIMEOUT_S", 3600)? as u64);

    let mut children = Vec::with_capacity(parties);
    for party in 0..parties {
        // No memory dump: MP-SPDZ would write every party's shares of its
        // secret memory to Player-Data after the run.
        let mut args: Vec<String> = Vec::new();
        match (&ip_file, &port) {
            (Some(file), _) => args.extend(["-ip".to_string(), file.clone()]),
            (None, Some(port)) => args.extend(["-pn".to_string(), port.clone()]),
            (None, None) => {}
        }
        if let Some(p) = prime {
            args.extend(["-P".to_string(), p.to_string()]);
        }
        args.extend(protocol.extra_args().iter().map(|s| (*s).to_string()));
        args.extend(
            [
                "-v",
                "-I",
                "-OF",
                ".",
                "-o",
                "no_memory_output",
                "-N",
                &parties.to_string(),
                "-p",
                &party.to_string(),
                full_name,
            ]
            .map(String::from),
        );
        let mut command = match &hosts {
            Some(h) if !h.is_local(party) => {
                let mut c = Command::new("ssh");
                let quoted_args: Vec<String> = args.iter().map(|a| shell_quote(a)).collect();
                c.args(["-o", "BatchMode=yes", &h.hosts[party]]).arg(format!(
                    "cd {} && exec ./{binary} {}",
                    shell_quote(&spdz_path.display().to_string()),
                    quoted_args.join(" ")
                ));
                c
            }
            _ => {
                let mut c = Command::new(format!("./{binary}"));
                c.args(&args).current_dir(spdz_path);
                c
            }
        };
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        match child {
            Ok(child) => children.push(child),
            Err(e) => {
                stop(&mut children);
                return Err(e).with_context(|| format!("spawn {binary} -p {party}"));
            }
        }
    }

    let mut codes: Vec<Option<i32>> = vec![None; parties];
    let mut written: Vec<std::io::Result<()>> = Vec::new();
    let mut read: Vec<Result<String>> = Vec::new();
    std::thread::scope(|scope| {
        let mut readers = Vec::with_capacity(parties * 2);
        let mut writers = Vec::with_capacity(parties);
        for (child, input) in children.iter_mut().zip(inputs) {
            let mut stdin = child.stdin.take().expect("piped stdin");
            let out = child.stdout.take().expect("piped stdout");
            let err = child.stderr.take().expect("piped stderr");
            // Dropping stdin at the end closes it.
            writers.push(scope.spawn(move || stdin.write_all(input.as_bytes())));
            readers.push(scope.spawn(move || drain(out)));
            readers.push(scope.spawn(move || drain(err)));
        }

        // Every party exits, or is stopped at the time limit, before any pipe
        // thread is joined: a stuck party cannot block the runner.
        let polls = limit.as_millis() / POLL.as_millis() + 1;
        for _ in 0..polls {
            for (child, code) in children.iter_mut().zip(codes.iter_mut()) {
                if code.is_none() {
                    *code = match child.try_wait() {
                        Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
                        Ok(None) => None,
                        Err(_) => {
                            stop(std::slice::from_mut(child));
                            Some(-1)
                        }
                    };
                }
            }
            if codes.iter().all(Option::is_some) || started.elapsed() >= limit {
                break;
            }
            std::thread::sleep(POLL);
        }
        if codes.iter().any(Option::is_none) {
            stop(&mut children);
        }

        written = writers
            .into_iter()
            .map(|w| w.join().expect("pipe writer thread"))
            .collect();
        read = readers
            .into_iter()
            .map(|r| r.join().expect("pipe reader thread"))
            .collect();
    });

    println!(
        "[mpc] done in {} ms (codes: [{}])",
        started.elapsed().as_millis(),
        codes
            .iter()
            .map(|c| c.map_or_else(|| "stopped".to_string(), |c| c.to_string()))
            .collect::<Vec<_>>()
            .join(",")
    );

    let mut stdout = Vec::with_capacity(parties);
    let mut stderr = Vec::with_capacity(parties);
    for (i, text) in read.into_iter().enumerate() {
        let text = text.with_context(|| format!("read the pipes of party {}", i / 2))?;
        if i % 2 == 0 {
            stdout.push(text);
        } else {
            stderr.push(text);
        }
    }
    // Only stderr: stdout holds the revealed output, which the caller has not
    // checked yet.
    if codes.iter().any(Option::is_none) {
        bail!(
            "MP-SPDZ did not finish within {} s (MP_SPDZ_TIMEOUT_S); stderr (p0):\n{}",
            limit.as_secs(),
            stderr.first().map_or("", String::as_str)
        );
    }
    if codes.iter().any(|c| *c != Some(0)) {
        let report: String = codes
            .iter()
            .zip(&stderr)
            .enumerate()
            .filter(|(_, (c, _))| **c != Some(0))
            .map(|(p, (c, e))| format!("stderr (p{p}, code {c:?}):\n{e}\n"))
            .collect();
        bail!("MP-SPDZ failed.\n{report}");
    }
    for (party, result) in written.into_iter().enumerate() {
        result.with_context(|| format!("write the inputs of party {party}"))?;
    }

    Ok(PartyOutput { stdout, stderr })
}

/// How often [`run_parties`] checks whether the parties have exited.
const POLL: Duration = Duration::from_millis(1);

/// Kills and waits for every child. Errors are ignored: a child that has
/// already exited cannot be killed, and the caller reports the failure that
/// led here.
fn stop(children: &mut [Child]) {
    for child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn drain<R: Read>(mut pipe: R) -> Result<String> {
    let mut buf = Vec::new();
    pipe.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Reads the `row_<i>=<0|1>` predicate lines a party prints.
pub fn parse_predicates(stdout: &str, n: usize) -> Result<Vec<bool>> {
    static ROW: OnceLock<Regex> = OnceLock::new();
    let row = ROW.get_or_init(|| Regex::new(r"^row_(\d+)=(\d)").expect("valid regex"));

    let mut out = vec![None; n];
    for line in stdout.lines() {
        if let Some(caps) = row.captures(line) {
            let index: usize = caps[1].parse().context("predicate row index")?;
            if index < n {
                out[index] = Some(&caps[2] == "1");
            }
        }
    }

    out.into_iter()
        .collect::<Option<Vec<bool>>>()
        .with_context(|| format!("failed to parse all {n} predicate rows from MP-SPDZ stdout"))
}

/// Timing and bandwidth counters MP-SPDZ reports under `-v`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SpdzStats {
    pub total_ms: Option<f64>,
    pub online_ms: Option<f64>,
    pub offline_ms: Option<f64>,
    pub online_bytes: Option<u64>,
    pub online_rounds: Option<u64>,
    pub offline_bytes: Option<u64>,
    pub offline_rounds: Option<u64>,
    pub data_sent_bytes: Option<u64>,
    pub data_sent_rounds: Option<u64>,
    pub global_data_sent_bytes: Option<u64>,
}

impl SpdzStats {
    /// Adds the counters of another run; a counter missing in one run keeps
    /// the other's value.
    pub fn add(&mut self, other: &SpdzStats) {
        fn sum<T: std::ops::Add<Output = T> + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
            match (a, b) {
                (Some(a), Some(b)) => Some(a + b),
                (a, b) => a.or(b),
            }
        }
        self.total_ms = sum(self.total_ms, other.total_ms);
        self.online_ms = sum(self.online_ms, other.online_ms);
        self.offline_ms = sum(self.offline_ms, other.offline_ms);
        self.online_bytes = sum(self.online_bytes, other.online_bytes);
        self.online_rounds = sum(self.online_rounds, other.online_rounds);
        self.offline_bytes = sum(self.offline_bytes, other.offline_bytes);
        self.offline_rounds = sum(self.offline_rounds, other.offline_rounds);
        self.data_sent_bytes = sum(self.data_sent_bytes, other.data_sent_bytes);
        self.data_sent_rounds = sum(self.data_sent_rounds, other.data_sent_rounds);
        self.global_data_sent_bytes =
            sum(self.global_data_sent_bytes, other.global_data_sent_bytes);
    }
}

fn seconds_to_ms(raw: &str) -> Option<f64> {
    raw.parse::<f64>().ok().map(|s| s * 1000.0)
}

/// MP-SPDZ's units are decimal: it prints `bytes * 1e-6` as MB.
fn to_bytes(value: &str, unit: &str) -> Option<u64> {
    let v: f64 = value.parse().ok()?;
    let scale = match unit.chars().next().map(|c| c.to_ascii_lowercase()) {
        Some('g') => 1e9,
        Some('m') => 1e6,
        Some('k') => 1e3,
        _ => 1.0,
    };
    Some((v * scale).round() as u64)
}

/// Parses party 0's combined stdout+stderr.
pub fn parse_spdz_stats(combined: &str) -> SpdzStats {
    static PATTERNS: OnceLock<[Regex; 6]> = OnceLock::new();
    let [total, online, phases, phases_no_off_comm, data_sent, global] = PATTERNS.get_or_init(|| {
        [
            Regex::new(r"\bTime\s*=\s*([\d.]+(?:[eE][+-]?\d+)?)(?:\s*seconds?)?\b")
                .expect("valid regex"),
            Regex::new(r"\bTime1\s*=\s*([\d.]+(?:[eE][+-]?\d+)?)(?:\s*seconds?)?\b")
                .expect("valid regex"),
            Regex::new(
                r"(?i)Spent\s+([\d.]+(?:[eE][+-]?\d+)?)\s*seconds?\s*\(([\d.]+(?:[eE][+-]?\d+)?)\s*([kKmMgG]?B),\s*(\d+)\s*rounds?[^)]*\)\s*on\s*the\s*online\s*phase\s*and\s*([\d.]+(?:[eE][+-]?\d+)?)\s*seconds?\s*\(([\d.]+(?:[eE][+-]?\d+)?)\s*([kKmMgG]?B),\s*(\d+)\s*rounds?[^)]*\)\s*on\s*the\s*preprocessing(?:/offline)?\s*phase",
            )
            .expect("valid regex"),
            Regex::new(
                r"(?i)Spent\s+([\d.]+(?:[eE][+-]?\d+)?)\s*seconds?\s*\(([\d.]+(?:[eE][+-]?\d+)?)\s*([kKmMgG]?B),\s*(\d+)\s*rounds?[^)]*\)\s*on\s*the\s*online\s*phase\s*and\s*([\d.]+(?:[eE][+-]?\d+)?)\s*seconds?\s*on\s*the\s*preprocessing(?:/offline)?\s*phase",
            )
            .expect("valid regex"),
            Regex::new(
                r"Data sent\s*=\s*([\d.]+(?:[eE][+-]?\d+)?)\s*([kKmMgG]?B)\s*in\s*~?(\d+)\s*rounds?",
            )
            .expect("valid regex"),
            Regex::new(r"Global data sent\s*=\s*([\d.]+(?:[eE][+-]?\d+)?)\s*([kKmMgG]?B)")
                .expect("valid regex"),
        ]
    });

    let mut stats = SpdzStats::default();

    if let Some(caps) = total.captures(combined) {
        stats.total_ms = seconds_to_ms(&caps[1]);
    }
    if let Some(caps) = online.captures(combined) {
        stats.online_ms = seconds_to_ms(&caps[1]);
    }
    if let Some(caps) = phases.captures(combined) {
        stats.online_ms = seconds_to_ms(&caps[1]);
        stats.online_bytes = to_bytes(&caps[2], &caps[3]);
        stats.online_rounds = caps[4].parse().ok();
        stats.offline_ms = seconds_to_ms(&caps[5]);
        stats.offline_bytes = to_bytes(&caps[6], &caps[7]);
        stats.offline_rounds = caps[8].parse().ok();
    } else if let Some(caps) = phases_no_off_comm.captures(combined) {
        stats.online_ms = seconds_to_ms(&caps[1]);
        stats.online_bytes = to_bytes(&caps[2], &caps[3]);
        stats.online_rounds = caps[4].parse().ok();
        stats.offline_ms = seconds_to_ms(&caps[5]);
    }
    if let Some(caps) = data_sent.captures(combined) {
        stats.data_sent_bytes = to_bytes(&caps[1], &caps[2]);
        stats.data_sent_rounds = caps[3].parse().ok();
    }
    if let Some(caps) = global.captures(combined) {
        stats.global_data_sent_bytes = to_bytes(&caps[1], &caps[2]);
    }

    stats
}

/// Reads the `<label>_<i>=<v>,<v>,...` lines a party prints, for `i` in
/// `0..n`, each with `width` values.
pub fn parse_rows(stdout: &str, label: &str, n: usize, width: usize) -> Result<Vec<Vec<u64>>> {
    let prefix = format!("{label}_");
    let mut out: Vec<Option<Vec<u64>>> = vec![None; n];
    for line in stdout.lines() {
        let Some((index, values)) = line
            .strip_prefix(&prefix)
            .and_then(|rest| rest.split_once('='))
        else {
            continue;
        };
        let index: usize = index
            .parse()
            .with_context(|| format!("{label} row index"))?;
        let values = values
            .split(',')
            .map(|v| v.trim().parse::<u64>())
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("{label} row {index}"))?;
        if index < n && values.len() == width {
            out[index] = Some(values);
        }
    }
    out.into_iter()
        .collect::<Option<Vec<_>>>()
        .with_context(|| format!("failed to parse all {n} {label} rows from MP-SPDZ stdout"))
}

/// Parses `CFT_BENCH_NUMS` (comma- or whitespace-separated) or `CFT_BENCH_NUM`
/// (default `10`), rejecting values below `min_size`.
pub fn parse_sizes(min_size: usize) -> Result<Vec<usize>> {
    let raw = crate::env::var("CFT_BENCH_NUMS")
        .or_else(|| crate::env::var("CFT_BENCH_NUM"))
        .unwrap_or_else(|| "10".to_string());
    let sizes = raw
        .split([',', ' ', '\t', '\n'])
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<usize>()
                .ok()
                .filter(|n| *n >= min_size)
                .with_context(|| format!("CFT size {v:?} is not an integer >= {min_size}"))
        })
        .collect::<Result<Vec<_>>>()?;
    anyhow::ensure!(!sizes.is_empty(), "CFT_BENCH_NUMS / CFT_BENCH_NUM is empty");
    Ok(sizes)
}

/// Formats an optional metric for CSV output (empty string when absent).
pub fn opt_str<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(String::new, |x| x.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_predicate_rows() {
        let stdout = "noise\nrow_0=1\nrow_2=0\nrow_1=1\nmore noise\n";
        assert_eq!(parse_predicates(stdout, 3).unwrap(), [true, true, false]);
        assert!(parse_predicates(stdout, 4).is_err());
    }

    #[test]
    fn reads_value_rows() {
        let stdout = "noise\ncft_1=4,5\ncft_0=1,2\ncft_2=7\n";
        assert_eq!(
            parse_rows(stdout, "cft", 2, 2).unwrap(),
            [vec![1, 2], vec![4, 5]]
        );
        // Row 2 has the wrong width.
        assert!(parse_rows(stdout, "cft", 3, 2).is_err());
    }

    #[test]
    fn reads_phase_timings_and_bandwidth() {
        let combined = concat!(
            "Time = 1.5 seconds\n",
            "Time1 = 0.25 seconds\n",
            "Spent 0.4 seconds (12.5 MB, 30 rounds) on the online phase ",
            "and 1.1 seconds (2 GB, 7 rounds) on the preprocessing phase\n",
            "Data sent = 512 kB in ~40 rounds\n",
            "Global data sent = 1.5 MB\n",
        );
        let stats = parse_spdz_stats(combined);
        assert_eq!(stats.total_ms, Some(1500.0));
        assert_eq!(stats.online_ms, Some(400.0));
        assert_eq!(stats.offline_ms, Some(1100.0));
        assert_eq!(stats.online_bytes, Some(12_500_000));
        assert_eq!(stats.online_rounds, Some(30));
        assert_eq!(stats.offline_bytes, Some(2_000_000_000));
        assert_eq!(stats.offline_rounds, Some(7));
        assert_eq!(stats.data_sent_bytes, Some(512_000));
        assert_eq!(stats.data_sent_rounds, Some(40));
        assert_eq!(stats.global_data_sent_bytes, Some(1_500_000));
    }

    /// MP-SPDZ 0.4.4 (MASCOT, `-v`) adds CPU and communication seconds inside
    /// the parentheses.
    #[test]
    fn reads_mp_spdz_0_4_4_statistics() {
        let combined = concat!(
            "Spent 0.0445699 seconds (2.41314 MB, 1096 rounds, 13.8353 CPU seconds, ",
            "0.0254515 communication seconds) on the online phase and 7.31328 seconds ",
            "(2728.4 MB, 687 rounds, 13.8355 CPU seconds, 3.93432 communication seconds) ",
            "on the preprocessing/offline phase.\n",
            "CPU time = 13.9068\n",
            "The following benchmarks are including preprocessing (offline phase).\n",
            "Time = 7.43295 seconds \n",
            "Data sent = 2730.81 MB in ~1783 rounds (party 0 only)\n",
            "Global data sent = 8185.85 MB (all parties)\n",
        );
        let stats = parse_spdz_stats(combined);
        let close = |v: Option<f64>, x: f64| v.is_some_and(|v| (v - x).abs() < 1e-6);
        assert!(close(stats.total_ms, 7432.95));
        assert!(close(stats.online_ms, 44.5699));
        assert!(close(stats.offline_ms, 7313.28));
        assert_eq!(stats.online_bytes, Some(2_413_140));
        assert_eq!(stats.online_rounds, Some(1096));
        assert_eq!(stats.offline_bytes, Some(2_728_400_000));
        assert_eq!(stats.offline_rounds, Some(687));
        assert_eq!(stats.data_sent_bytes, Some(2_730_810_000));
        assert_eq!(stats.data_sent_rounds, Some(1783));
        assert_eq!(stats.global_data_sent_bytes, Some(8_185_850_000));
    }

    /// Past 10^6 MB, MP-SPDZ prints scientific notation (N = 200, MASCOT).
    #[test]
    fn reads_scientific_notation() {
        let combined = concat!(
            "Spent 9.19404 seconds (1109.72 MB, 2972 rounds, 6526.49 CPU seconds, ",
            "2.12949 communication seconds) on the online phase and 3830.96 seconds ",
            "(1.2434e+06 MB, 294790 rounds, 6526.49 CPU seconds, 2612.46 communication ",
            "seconds) on the preprocessing/offline phase.\n",
            "Time = 3840.25 seconds \n",
            "Data sent = 1.24451e+06 MB in ~297762 rounds (party 0 only)\n",
            "Global data sent = 3.73188e+06 MB (all parties)\n",
        );
        let stats = parse_spdz_stats(combined);
        assert!(stats
            .offline_ms
            .is_some_and(|v| (v - 3_830_960.0).abs() < 1e-3));
        assert_eq!(stats.offline_bytes, Some(1_243_400_000_000));
        assert_eq!(stats.offline_rounds, Some(294_790));
        assert_eq!(stats.data_sent_bytes, Some(1_244_510_000_000));
        assert_eq!(stats.global_data_sent_bytes, Some(3_731_880_000_000));
    }

    /// Shamir with zero offline communication omits the parenthetical on the
    /// preprocessing phase.
    #[test]
    fn reads_zero_offline_comm_phase_line() {
        let combined = concat!(
            "Spent 0.013678 seconds (0.160544 MB, 77 rounds) on the online phase ",
            "and 5e-06 seconds on the preprocessing/offline phase.\n",
            "Time = 0.014294 seconds\n",
        );
        let stats = parse_spdz_stats(combined);
        assert!(stats.online_ms.is_some_and(|v| (v - 13.678).abs() < 1e-6));
        assert!(stats.offline_ms.is_some_and(|v| (v - 0.005).abs() < 1e-6));
        assert_eq!(stats.online_bytes, Some(160_544));
        assert_eq!(stats.online_rounds, Some(77));
    }

    #[test]
    fn missing_counters_stay_unset() {
        let stats = parse_spdz_stats("nothing useful here");
        assert!(stats.total_ms.is_none());
        assert!(stats.online_bytes.is_none());
    }
}
