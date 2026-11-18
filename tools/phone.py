"""Shared parts of tools/run_android.py and tools/run_ios.py.

The dependencies of the Longfellow benchmark programs are built for the phone
from sources pinned to a commit (the release of the version Homebrew installs
on macOS). The sources go to .work/phone/src, the builds to
.work/phone/<platform>/.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from benchmark_pq_table import ROOT, SCHEMES, TARGETS, check, proofs, summarize, table

WORK = ROOT / ".work" / "phone"
LONGFELLOW = ROOT / "third_party" / "longfellow-zk" / "lib"
# name: (repository, commit, release)
DEPS = {
    "googletest": ("https://github.com/google/googletest.git",
                   "063de7e9578f82b369302001269680b4b1553359", "v1.18.0"),
    "benchmark": ("https://github.com/google/benchmark.git",
                  "192ef10025eb2c4cdd392bc502f0c852196baa48", "v1.9.5"),
    "zstd": ("https://github.com/facebook/zstd.git",
             "f8745da6ff1ad1e7bab384bd1f9d742439278e99", "v1.5.7"),
    "openssl": ("https://github.com/openssl/openssl.git",
                "aae016bfd52fcad2bc9657c2c782cfdf73b1ed5f", "openssl-3.6.3"),
}
# CMake options of the CMake dependencies: (source subdirectory, options)
CMAKE_DEPS = {
    "googletest": ("", []),
    "benchmark": ("", ["-DBENCHMARK_ENABLE_TESTING=OFF", "-DBENCHMARK_ENABLE_GTEST_TESTS=OFF"]),
    "zstd": ("build/cmake", ["-DZSTD_BUILD_PROGRAMS=OFF", "-DZSTD_BUILD_SHARED=OFF",
                             "-DZSTD_BUILD_TESTS=OFF"]),
}
PROCESS_TIMEOUT_S = 4 * 3600  # one benchmark process on the phone


def parser(doc: str) -> argparse.ArgumentParser:
    """The options both phone scripts take."""
    p = argparse.ArgumentParser(description=doc.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=doc.split("\n", 2)[2])
    p.add_argument("--repetitions", type=int, default=10,
                   help="measured repetitions per proof and timed signatures (default 10)")
    p.add_argument("--skip-build", action="store_true", help="reuse the existing build")
    return p


def table_stdout():
    """stdout for the table only: all other output, also of child processes, goes to stderr."""
    out = os.fdopen(os.dup(1), "w")
    os.dup2(2, 1)
    return out


def fetch() -> dict[str, Path]:
    """The source directory of each dependency, checked out at its pinned commit."""
    sources = {}
    for name, (url, commit, _) in DEPS.items():
        src = WORK / "src" / name
        if not (src / ".git").is_dir():
            src.mkdir(parents=True, exist_ok=True)
            check(["git", "init", "-q", str(src)])
            check(["git", "-C", str(src), "fetch", "-q", "--depth", "1", url, commit])
            check(["git", "-C", str(src), "checkout", "-q", "--detach", "FETCH_HEAD"])
        head = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()
        if head != commit:
            sys.exit(f"{src} is at {head}, not the pinned {commit}; delete it and run again.")
        sources[name] = src
    return sources


def build_deps(platform: str, cmake_args: list[str], openssl_args: list[str],
               openssl_env: dict[str, str]) -> Path:
    """Builds the static dependencies for the phone; their install prefix.

    cmake_args select the target platform. openssl_args are the OpenSSL
    Configure target and its options.
    """
    sources = fetch()
    prefix = WORK / platform / "deps"
    # Built before with the same pins and options: nothing to do.
    stamp = prefix / "build.json"
    want = json.dumps({"deps": DEPS, "cmake": cmake_args, "openssl": openssl_args})
    if stamp.is_file() and stamp.read_text() == want:
        return prefix
    jobs = str(os.cpu_count())
    for name, (subdir, options) in CMAKE_DEPS.items():
        build = WORK / platform / "build" / name
        check(["cmake", "-S", str(sources[name] / subdir), "-B", str(build),
               "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={prefix}",
               "-DBUILD_SHARED_LIBS=OFF", *options, *cmake_args])
        check(["cmake", "--build", str(build), "-j", jobs])
        check(["cmake", "--install", str(build)])
    build = WORK / platform / "build" / "openssl"
    build.mkdir(parents=True, exist_ok=True)
    check(["perl", str(sources["openssl"] / "Configure"), *openssl_args, "no-shared", "no-apps",
           "no-docs", "no-tests", f"--prefix={prefix}", "--libdir=lib"], cwd=build, env=openssl_env)
    check(["make", "-j", jobs, "build_libs"], cwd=build, env=openssl_env)
    check(["make", "install_dev"], cwd=build, env=openssl_env)
    stamp.write_text(want)
    return prefix


def longfellow_args(prefix: Path) -> list[str]:
    """CMake options of the Longfellow build that use the dependencies in prefix."""
    return ["-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_FIND_ROOT_PATH={prefix}",
            f"-DCMAKE_PREFIX_PATH={prefix}", f"-DCMAKE_CXX_FLAGS=-I{prefix / 'include'}",
            f"-DCMAKE_EXE_LINKER_FLAGS=-L{prefix / 'lib'}"]


def program_name(program: str) -> str:
    """The target of a program path of SCHEMES ("ml_dsa/ml_dsa_65_zk_test")."""
    name = program.rsplit("/", 1)[-1]
    assert name in TARGETS, name
    return name


def bench_args(filter_: str, repetitions: int, out: str) -> list[str]:
    """Google Benchmark options of one process; the report goes to out."""
    return [f"--benchmark_filter={filter_}", "--benchmark_iterations=1",
            f"--benchmark_repetitions={repetitions}", f"--benchmark_out={out}",
            "--benchmark_out_format=json"]


Gbench = Callable[[str, str, int, str], "tuple[list[dict], int] | None"]


def run_proofs(gbench: Gbench, reps: int, measure: str, before: Callable[[], None],
               drop: Callable[[str], None]) -> dict:
    """{scheme: {variant: measurement, or None if the proof failed}}.

    For each proof, a warm-up process compiles its circuits into a new, empty
    cache, then a new process loads them and runs `reps` repetitions.
    gbench(program, filter, repetitions, cache) runs one process on the phone;
    it returns the rows and the peak memory (bytes), or None if the process
    failed. before() runs before each proof, drop(cache) after it.
    """
    results = {}
    count = 0
    for scheme in SCHEMES:
        results[scheme[0]] = {}
        for variant, (program, filter_) in proofs(*scheme).items():
            count += 1
            cache = f"cache-{count}"
            before()
            warm = gbench(program, filter_, 1, cache)
            done = gbench(program, filter_, reps, cache) if warm else None
            drop(cache)
            what = f"{scheme[0]} {variant}"
            if done is None:
                print(f"{what}: failed", file=sys.stderr, flush=True)
                results[scheme[0]][variant] = None
                continue
            results[scheme[0]][variant] = summarize(done[0], reps, done[1], warm[1], measure,
                                                    what)
    return results


def save(run: dict, name: str, out) -> None:
    """Saves the run as .work/pqtable/<name>.json and prints its table to out."""
    path = ROOT / ".work" / "pqtable" / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(run))
    print(f"Saved {path}", file=sys.stderr, flush=True)
    print(table({name: run}), file=out, flush=True)
