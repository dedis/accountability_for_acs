#!/usr/bin/env python3
"""Measures the post-quantum proofs on an Android phone and prints their table.

It measures what tools/benchmark_pq_table.py measures, on a phone connected
with adb (USB debugging on), and saves the run as .work/pqtable/<name>.json
(default android) for tools/benchmark_pq_table.py --from.

It builds with the Android NDK (API level 29, arm64-v8a): the pinned
dependencies (tools/phone.py), the six Longfellow benchmark programs, and
standard_sign (Rust target aarch64-linux-android). It copies them to
/data/local/tmp/pqbench and runs each proof as tools/benchmark_pq_table.py
does: a warm-up process compiles its circuits into a new, empty
PQ_CIRCUIT_CACHE, then a new process loads them and runs the measured
repetitions. Peak memory is the maximum resident set size, which the
benchmark process reports itself (PQ_PEAK_OUT). A proof that fails, for
example when Android stops it for lack of memory, shows "failed".

Before each proof it waits until the phone reports no thermal throttling
(thermal status 0; at most 20 min, then it stops). During the run the phone
stays awake while plugged in; the script then restores the setting.

Before the first run:
  - Install adb, the Android NDK (--ndk, else ANDROID_NDK_ROOT,
    ANDROID_NDK_HOME or the newest in ~/Library/Android/sdk/ndk), perl and
    make.
  - rustup target add aarch64-linux-android
  - The phone needs Android 10 (API level 29) or later. Turn on USB
    debugging: Settings > About phone, tap Build number 7 times, then
    Settings > System > Developer options > USB debugging. Connect the phone
    and accept the "Allow USB debugging" prompt.

adb must show exactly one device (adb devices), else pass --serial. Stop a
run with Ctrl-C, which restores the stay-awake setting; a kill does not.

  python3 tools/run_android.py
  python3 tools/benchmark_pq_table.py --from .work/pqtable/android.json
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

import phone
from benchmark_pq_table import ROOT, SCHEMES, TARGETS, check, proofs, report_rows

API = 29  # Android 10
DIR = "/data/local/tmp/pqbench"
BUILD = phone.WORK / "android"
SIGN_BIN = ROOT / "target" / "aarch64-linux-android" / "release" / "standard_sign"
THERMAL_WAIT_S = 20 * 60
MEASURE = "maximum resident set size"


def find_ndk(given: Path | None) -> Path:
    if given:
        return given
    for var in ("ANDROID_NDK_ROOT", "ANDROID_NDK_HOME"):
        if os.environ.get(var):
            return Path(os.environ[var])
    versions = sorted((Path.home() / "Library" / "Android" / "sdk" / "ndk").glob("*"),
                      key=lambda p: tuple(int(x) for x in p.name.split(".") if x.isdigit()))
    if not versions:
        sys.exit("No Android NDK: pass --ndk or set ANDROID_NDK_ROOT.")
    return versions[-1]


def build(ndk: Path) -> None:
    hosts = [p for p in (ndk / "toolchains" / "llvm" / "prebuilt").iterdir() if p.is_dir()]
    if len(hosts) != 1:
        sys.exit(f"Expected one prebuilt toolchain in {ndk}, found {hosts}")
    bin_dir = hosts[0] / "bin"
    cmake_args = [f"-DCMAKE_TOOLCHAIN_FILE={ndk / 'build' / 'cmake' / 'android.toolchain.cmake'}",
                  "-DANDROID_ABI=arm64-v8a", f"-DANDROID_PLATFORM=android-{API}"]
    openssl_env = {**os.environ, "ANDROID_NDK_ROOT": str(ndk),
                   "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    # Configure takes the API level only from -D__ANDROID_API__ and picks the
    # compiler aarch64-linux-android<API>-clang with it, which defines the same
    # macro as __ANDROID_MIN_SDK_VERSION__ (equal value, other tokens): hence
    # -Wno-macro-redefined.
    prefix = phone.build_deps("android", cmake_args,
                              ["android-arm64", f"-D__ANDROID_API__={API}",
                               "-Wno-macro-redefined"], openssl_env)
    check(["cmake", "-S", str(phone.LONGFELLOW), "-B", str(BUILD / "longfellow"), *cmake_args,
           *phone.longfellow_args(prefix)])
    check(["cmake", "--build", str(BUILD / "longfellow"), "-j", str(os.cpu_count()),
           "--target", *TARGETS])
    linker = bin_dir / f"aarch64-linux-android{API}-clang"
    check(["cargo", "build", "--release", "--locked", "-p", "standard", "--bin", "standard_sign",
           "--target", "aarch64-linux-android"], cwd=ROOT,
          env={**os.environ, "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER": str(linker)})


def find_serial(given: str | None) -> str:
    if given:
        return given
    out = check(["adb", "devices"], stdout=subprocess.PIPE, text=True).stdout
    serials = [line.split("\t")[0] for line in out.splitlines()[1:]
               if line.endswith("\tdevice")]
    if len(serials) != 1:
        sys.exit(f"Expected one Android phone in 'adb devices', found {serials}; pass --serial.")
    return serials[0]


class Phone:
    def __init__(self, serial: str):
        self.adb = ["adb", "-s", serial]

    def shell(self, command: str, **kwargs) -> subprocess.CompletedProcess:
        """Runs a shell command on the phone; its exit code is the command's."""
        print(f"$ adb shell {command}", file=sys.stderr, flush=True)
        return subprocess.run([*self.adb, "shell", command], check=False,
                              timeout=phone.PROCESS_TIMEOUT_S, **kwargs)

    def output(self, command: str) -> str:
        done = self.shell(command, stdout=subprocess.PIPE, text=True)
        if done.returncode != 0:
            sys.exit(f"Failed ({done.returncode}) on the phone: {command}")
        return done.stdout

    def push(self) -> None:
        programs = {BUILD / "longfellow" / "circuits" / "tests" / "pq" / program
                    for scheme in SCHEMES for program, _ in proofs(*scheme).values()}
        self.output(f"rm -rf {DIR} && mkdir -p {DIR}")
        check([*self.adb, "push", *map(str, sorted(programs)), str(SIGN_BIN), DIR])
        self.output(f"chmod 755 {DIR}/*")

    def wait_cool(self) -> None:
        deadline = time.monotonic() + THERMAL_WAIT_S
        while True:
            status = re.search(r"Thermal Status: (\d+)", self.output("dumpsys thermalservice"))
            if status is None:
                sys.exit("No 'Thermal Status' in 'dumpsys thermalservice'.")
            if status.group(1) == "0":
                return
            if time.monotonic() > deadline:
                sys.exit(f"Thermal status {status.group(1)} for {THERMAL_WAIT_S // 60} min; "
                         "let the phone cool and run again.")
            print(f"Thermal status {status.group(1)}; waiting", file=sys.stderr, flush=True)
            time.sleep(30)

    def gbench(self, program: str, filter_: str, repetitions: int,
               cache: str) -> tuple[list[dict], int] | None:
        args = phone.bench_args(filter_, repetitions, "report.json")
        command = (f"cd {DIR} && rm -f report.json peak && mkdir -p -m 700 {cache} && "
                   f"PQ_CIRCUIT_CACHE=$PWD/{cache} PQ_PEAK_OUT=peak "
                   f"./{phone.program_name(program)} {shlex.join(args)}")
        # Console output to stderr: stdout carries the table.
        code = self.shell(command, stdout=sys.stderr).returncode
        if code != 0:
            print(f"Failed ({code}) on the phone", file=sys.stderr, flush=True)
            return None
        return report_rows(self.output(f"cat {DIR}/report.json")), int(
            self.output(f"cat {DIR}/peak"))

    def drop(self, cache: str) -> None:
        self.output(f"rm -rf {DIR}/{cache}")


def main() -> None:
    p = phone.parser(__doc__)
    p.add_argument("--ndk", type=Path, help="Android NDK directory")
    p.add_argument("--serial", help="adb serial of the phone (default: the only one)")
    p.add_argument("--name", default="android", help="name of the run (default android)")
    args = p.parse_args()
    if args.repetitions < 1:
        sys.exit("--repetitions must be at least 1")
    out = phone.table_stdout()
    device = Phone(find_serial(args.serial))
    if not args.skip_build:
        build(find_ndk(args.ndk))
    device.push()
    stay_on = device.output("settings get global stay_on_while_plugged_in").strip()
    device.output("svc power stayon usb")
    try:
        results = phone.run_proofs(device.gbench, args.repetitions, MEASURE, device.wait_cool,
                                  device.drop)
        device.wait_cool()
        sign = device.output(f"{DIR}/standard_sign --repetitions {args.repetitions}")
    finally:
        device.output(f"settings put global stay_on_while_plugged_in {shlex.quote(stay_on)}")
    phone.save({"proofs": results, "sign_ms": json.loads(sign)}, args.name, out)


if __name__ == "__main__":
    main()
