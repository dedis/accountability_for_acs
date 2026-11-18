#!/usr/bin/env python3
"""Measures the post-quantum proofs on an iPhone and prints their table.

It measures what tools/benchmark_pq_table.py measures, on an iPhone connected
to this Mac, and saves the run as .work/pqtable/<name>.json (default ios) for
tools/benchmark_pq_table.py --from.

An iOS app cannot start other processes, so this Mac starts each one with
xcrun devicectl. The script builds with Xcode (iOS 17 or later, arm64): the
pinned dependencies (tools/phone.py), the six Longfellow benchmark programs as
apps, and an app that times native signing (tools/ios/sign, the Rust library
for aarch64-apple-ios). It installs the apps one at a time, as a free team
may have only 3 apps on a device: it installs the next app before it removes
the one before, since iOS drops the trust in a free developer certificate when
none of its apps remains. It runs each proof as tools/benchmark_pq_table.py
does: a warm-up process compiles its circuits into a new, empty
PQ_CIRCUIT_CACHE, then a new process loads them and runs the measured
repetitions. The files of a run carry its start time in their names. Peak
memory is the peak memory footprint, the measure of macOS, which the benchmark
process reports itself (PQ_PEAK_OUT). A proof that fails, for example when
iOS stops it for lack of memory, shows "failed".

The benchmark apps ask for the increased memory limit
(com.apple.developer.kernel.increased-memory-limit, tools/ios/memory.entitlements);
--no-increased-memory-limit leaves it out, for a team that cannot use it.

Before the first run:
  - Install Xcode, accept its license (sudo xcodebuild -license) and install
    its first-launch components (sudo xcodebuild -runFirstLaunch).
  - Sign in to the Apple account of the team in Xcode > Settings > Accounts.
    The team ID shows there; for a free (Personal) team it is also the OU
    field of the "Apple Development" certificate:
      security find-certificate -c "Apple Development" -p | openssl x509 -noout -subject
  - rustup target add aarch64-apple-ios
  - Turn on Developer Mode on the iPhone (Settings > Privacy & Security >
    Developer Mode).
  - After the first app is installed, trust the developer certificate on the
    iPhone (Settings > General > VPN & Device Management).

During the run, keep the iPhone unlocked and connected, with Auto-Lock off
(Settings > Display & Brightness > Auto-Lock > Never), and do not use it: iOS
pauses an app that is not in front (locked screen, another app, a
notification), which adds the pause to the measured times.

The profiles of a free team expire after 7 days: then run without
--skip-build, so that Xcode makes new ones.

  python3 tools/run_ios.py --team ABCDE12345
  python3 tools/benchmark_pq_table.py --from .work/pqtable/ios.json
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import phone
from benchmark_pq_table import ROOT, TARGETS, check, report_rows

BUILD = phone.WORK / "ios"
IOS_VERSION = "17.0"
IOS_ARGS = ["-DCMAKE_SYSTEM_NAME=iOS", "-DCMAKE_OSX_ARCHITECTURES=arm64",
            f"-DCMAKE_OSX_DEPLOYMENT_TARGET={IOS_VERSION}"]
SIGN_APP = "standard_sign"
SIGN_LIB = ROOT / "target" / "aarch64-apple-ios" / "release" / "libstandard.a"
ENTITLEMENTS = ROOT / "tools" / "ios" / "memory.entitlements"
MEASURE = "peak memory footprint"


def xcode_args(team: str, bundle_prefix: str) -> list[str]:
    # Xcode adds -Wshorten-64-to-32 by default; the other builds (macOS, Linux,
    # Android) do not: the same warnings everywhere.
    return ["-G", "Xcode", *IOS_ARGS, f"-DCMAKE_XCODE_ATTRIBUTE_DEVELOPMENT_TEAM={team}",
            "-DCMAKE_XCODE_ATTRIBUTE_CODE_SIGN_STYLE=Automatic",
            "-DCMAKE_XCODE_ATTRIBUTE_GCC_WARN_64_TO_32_BIT_CONVERSION=NO",
            f"-DPROOFS_IOS_BUNDLE_PREFIX={bundle_prefix}"]


def xcode_build(build: Path, targets: list[str]) -> None:
    # Automatic signing: create or update the profiles, register the iPhone.
    check(["cmake", "--build", str(build), "--config", "Release", "--target", *targets, "--",
           "-allowProvisioningUpdates", "-allowProvisioningDeviceRegistration"])


def build(team: str, bundle_prefix: str, memory: bool) -> None:
    prefix = phone.build_deps("ios", IOS_ARGS, ["ios64-xcrun", f"-mios-version-min={IOS_VERSION}"],
                              dict(os.environ))
    entitlements = [f"-DCMAKE_XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS={ENTITLEMENTS}"] if memory \
        else ["-DCMAKE_XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS="]
    check(["cmake", "-S", str(phone.LONGFELLOW), "-B", str(BUILD / "longfellow"),
           *xcode_args(team, bundle_prefix), *phone.longfellow_args(prefix), *entitlements])
    xcode_build(BUILD / "longfellow", list(TARGETS))
    check(["cargo", "rustc", "--release", "--locked", "-p", "standard", "--lib", "--target",
           "aarch64-apple-ios", "--crate-type", "staticlib"], cwd=ROOT,
          env={**os.environ, "IPHONEOS_DEPLOYMENT_TARGET": IOS_VERSION})
    check(["cmake", "-S", str(ROOT / "tools" / "ios" / "sign"), "-B", str(BUILD / "sign"),
           *xcode_args(team, bundle_prefix), f"-DSTANDARD_STATICLIB={SIGN_LIB}"])
    xcode_build(BUILD / "sign", [SIGN_APP])


def app_path(name: str) -> Path:
    apps = sorted(BUILD.glob(f"**/Release-iphoneos/{name}.app"))
    if len(apps) != 1:
        sys.exit(f"Expected one {name}.app under {BUILD}, found {apps}")
    return apps[0]


def bundle_id(bundle_prefix: str, name: str) -> str:
    """As proofs_add_executable (proofs.cmake) and tools/ios/sign name the bundle."""
    return f"{bundle_prefix}.{name.replace('_', '-')}"


def devicectl(*args: str, **kwargs) -> subprocess.CompletedProcess:
    print("$ xcrun devicectl " + " ".join(args), file=sys.stderr, flush=True)
    return subprocess.run(["xcrun", "devicectl", *args], check=False,
                          timeout=phone.PROCESS_TIMEOUT_S, **kwargs)


def find_device(given: str | None) -> str:
    if given:
        return given
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "devices.json"
        if devicectl("list", "devices", "--json-output", str(out),
                     stdout=sys.stderr).returncode != 0:
            sys.exit("xcrun devicectl list devices failed")
        devices = json.loads(out.read_text())["result"]["devices"]
    phones = [d["identifier"] for d in devices
              if d.get("hardwareProperties", {}).get("platform") == "iOS"
              and d.get("connectionProperties", {}).get("pairingState") == "paired"]
    if len(phones) != 1:
        sys.exit(f"Expected one paired iPhone in 'xcrun devicectl list devices', found {phones}; "
                 "pass --device.")
    return phones[0]


class IPhone:
    def __init__(self, device: str, bundle_prefix: str):
        self.device = device
        self.prefix = bundle_prefix
        self.run = time.strftime("%Y%m%d-%H%M%S")  # in the names of this run's files
        self.count = 0  # processes started: each writes its own files
        names = {bundle_id(bundle_prefix, n): n for n in [*TARGETS, SIGN_APP]}
        installed = [names[b] for b in self.apps() if b in names]
        # Keep one app of an earlier run: it keeps the developer trusted.
        for name in installed[1:]:
            self.uninstall(name)
        self.installed = installed[0] if installed else None

    def apps(self) -> list[str]:
        """Bundle IDs of the developer apps on the iPhone."""
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "apps.json"
            if devicectl("device", "info", "apps", "--device", self.device, "--json-output",
                         str(out), stdout=sys.stderr).returncode != 0:
                sys.exit("xcrun devicectl device info apps failed")
            return [a["bundleIdentifier"] for a in json.loads(out.read_text())["result"]["apps"]]

    def uninstall(self, name: str) -> None:
        """Removes the app with its container (its circuit caches)."""
        if devicectl("device", "uninstall", "app", "--device", self.device,
                     bundle_id(self.prefix, name), stdout=sys.stderr).returncode != 0:
            sys.exit(f"Cannot uninstall {name}.app")

    def use(self, name: str) -> None:
        """Installs the app of `name`, then removes the one installed before."""
        if self.installed == name:
            return
        if devicectl("device", "install", "app", "--device", self.device, str(app_path(name)),
                     stdout=sys.stderr).returncode != 0:
            sys.exit(f"Cannot install {name}.app")
        if self.installed is not None:
            self.uninstall(self.installed)
        self.installed = name

    def launch(self, name: str, env: dict[str, str], args: list[str]) -> int:
        """Starts the app and waits for it to exit (--console). Returns
        devicectl's exit code, which is not the app's."""
        # devicectl rejects an empty dictionary.
        env_args = ["--environment-variables", json.dumps(env)] if env else []
        return devicectl("device", "process", "launch", "--device", self.device,
                         "--terminate-existing", "--console", *env_args,
                         bundle_id(self.prefix, name), "--", *args,
                         stdout=sys.stderr).returncode

    def fetch(self, name: str, source: str) -> str | None:
        """The text of a file in the app's container, None if it is missing."""
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "file"
            done = devicectl("device", "copy", "from", "--device", self.device,
                             "--domain-type", "appDataContainer", "--domain-identifier",
                             bundle_id(self.prefix, name), "--source", source,
                             "--destination", str(dest), stdout=sys.stderr)
            return dest.read_text() if done.returncode == 0 and dest.is_file() else None

    def gbench(self, program: str, filter_: str, repetitions: int,
               cache: str) -> tuple[list[dict], int] | None:
        self.count += 1
        name = phone.program_name(program)
        self.use(name)
        stem = f"{self.run}-{self.count}"
        report, peak = f"Documents/report-{stem}.json", f"Documents/peak-{stem}"
        code = self.launch(name, {"PQ_CIRCUIT_CACHE": f"Library/Caches/{self.run}-{cache}",
                                  "PQ_PEAK_OUT": peak},
                           phone.bench_args(filter_, repetitions, report))
        # devicectl does not pass on the app's exit code. The program writes
        # the peak file only after all its benchmarks ran (test_main.cc): its
        # presence shows success, also against an app that iOS stopped.
        peak_text = self.fetch(name, peak) if code == 0 else None
        rows = self.fetch(name, report) if peak_text is not None else None
        if rows is None:
            print(f"Failed ({code}) on the iPhone", file=sys.stderr, flush=True)
            return None
        return report_rows(rows), int(peak_text)

    def sign(self, reps: int) -> dict:
        self.use(SIGN_APP)
        out = f"Documents/sign-{self.run}.json"
        code = self.launch(SIGN_APP, {}, [str(reps), out])
        text = self.fetch(SIGN_APP, out)
        if code != 0 or text is None:
            sys.exit(f"Signing failed ({code}) on the iPhone")
        return json.loads(text)


def main() -> None:
    p = phone.parser(__doc__)
    p.add_argument("--team", required=True, help="Apple developer team ID, for signing")
    p.add_argument("--bundle-prefix",
                   help="bundle ID prefix of the apps (default com.<team>.longfellow)")
    p.add_argument("--device", help="devicectl identifier of the iPhone (default: the only one)")
    p.add_argument("--name", default="ios", help="name of the run (default ios)")
    p.add_argument("--increased-memory-limit", action=argparse.BooleanOptionalAction,
                   default=True, help="ask for the increased memory limit (default on)")
    args = p.parse_args()
    if args.repetitions < 1:
        sys.exit("--repetitions must be at least 1")
    bundle_prefix = args.bundle_prefix or f"com.{args.team.lower()}.longfellow"
    out = phone.table_stdout()
    device = IPhone(find_device(args.device), bundle_prefix)
    if not args.skip_build:
        build(args.team, bundle_prefix, args.increased_memory_limit)
    results = phone.run_proofs(device.gbench, args.repetitions, MEASURE, lambda: None,
                               lambda cache: None)
    phone.save({"proofs": results, "sign_ms": device.sign(args.repetitions)}, args.name, out)


if __name__ == "__main__":
    main()
