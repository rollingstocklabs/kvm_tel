#!/usr/bin/env python3
"""Record a command and before/after KVM telemetry in a lab directory."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time


REPOSITORY = Path(__file__).resolve().parent.parent
LABEL_PATTERN = re.compile(r"^[A-Za-z0-9._-]*$")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def read_first_line(path: Path) -> str:
    try:
        with path.open() as source:
            return source.readline().rstrip("\n") or "unavailable"
    except OSError:
        return "unavailable"


def find_exporter() -> str | None:
    configured = os.environ.get("KVM_TEL_EXPORTER")
    if configured:
        return configured
    built = REPOSITORY / "exporter/kvm_tel-exporter"
    if os.access(built, os.X_OK):
        return str(built)
    return shutil.which("kvm_tel-exporter")


def record(output: Path, name: str, value: object) -> None:
    with (output / "run.env").open("a") as destination:
        destination.write(f"{name}={value}\n")


def record_identity(output: Path, label: str, command: list[str], exporter: str | None,
                    exporter_args: str) -> None:
    record(output, "label", label)
    record(output, "command", " ".join(command))
    record(output, "kernel_release", os.uname().release)
    sources = {
        "boot_id": "/proc/sys/kernel/random/boot_id",
        "kernel_tainted": "/proc/sys/kernel/tainted",
        "module_version": "/sys/module/kvm_tel/version",
        "module_srcversion": "/sys/module/kvm_tel/srcversion",
        "module_proc_mode": "/sys/module/kvm_tel/parameters/proc_mode",
        "kvm_intel_nested": "/sys/module/kvm_intel/parameters/nested",
        "kvm_amd_nested": "/sys/module/kvm_amd/parameters/nested",
    }
    for name, path in sources.items():
        record(output, name, read_first_line(Path(path)))
    manifest = REPOSITORY / "module/build-manifest.json"
    if manifest.is_file():
        content = manifest.read_bytes()
        (output / "build-manifest.json").write_bytes(content)
        record(output, "build_manifest_sha256", hashlib.sha256(content).hexdigest())
    record(output, "exporter", exporter or "unavailable")
    record(output, "exporter_args", exporter_args)


def snapshot(output: Path, name: str, exporter: str | None, flags: list[str]) -> None:
    if exporter:
        with (output / f"{name}.prom").open("wb") as metrics, \
                (output / f"{name}.exporter.err").open("wb") as errors:
            try:
                status = subprocess.run([exporter, "--snapshot", *flags],
                                        stdout=metrics, stderr=errors, check=False).returncode
            except OSError as error:
                errors.write(f"{error}\n".encode())
                status = 1
        if status != 0:
            record(output, f"{name}_snapshot", "failed")
    try:
        raw = Path("/proc/kvm_tel").read_bytes()
    except OSError:
        return
    (output / f"{name}.proc_kvm_tel").write_bytes(raw)


def run_workload(output: Path, command: list[str]) -> int:
    with (output / "command.out").open("wb") as stdout, \
            (output / "command.err").open("wb") as stderr:
        try:
            status = subprocess.run(command, stdout=stdout, stderr=stderr,
                                    check=False).returncode
            return 128 - status if status < 0 else status
        except OSError as error:
            stderr.write(f"{error}\n".encode())
            return 126 if isinstance(error, PermissionError) else 127


def capture_kernel_log(output: Path, start_epoch: int) -> None:
    destination = output / "kernel.log"
    commands = (
        (["journalctl", "-k", "--since", f"@{start_epoch}",
          "-o", "short-monotonic", "--no-pager"], "journalctl"),
        (["dmesg"], "dmesg (whole buffer, not limited to the run)"),
    )
    for command, source in commands:
        with destination.open("wb") as log:
            try:
                status = subprocess.run(command, stdout=log, stderr=subprocess.DEVNULL,
                                        check=False).returncode
            except OSError:
                status = 1
        if status == 0:
            record(output, "kernel_log", source)
            return
    destination.unlink(missing_ok=True)
    record(output, "kernel_log", "unavailable")


def uptime_seconds() -> str:
    value = read_first_line(Path("/proc/uptime"))
    return value.split()[0] if value != "unavailable" else value


def parse_metrics(text: str) -> tuple[dict[str, str], dict[str, Decimal]]:
    types = {}
    samples = {}
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            fields = line.split()
            if len(fields) == 4:
                types[fields[2]] = fields[3]
            continue
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 2:
            continue
        try:
            value = Decimal(fields[1])
        except InvalidOperation:
            continue
        if value.is_finite():
            samples[fields[0]] = value
    return types, samples


def counter_deltas(before: str, after: str) -> list[str]:
    before_types, before_samples = parse_metrics(before)
    after_types, after_samples = parse_metrics(after)
    lines = []
    for series, value in after_samples.items():
        family = series.split("{", 1)[0]
        if after_types.get(family, before_types.get(family)) != "counter":
            continue
        previous = before_samples.get(series)
        if previous is None:
            result = "new"
        elif value < previous:
            result = "reset"
        else:
            result = f"{value - previous:.0f}"
        lines.append(f"{series} {result}")
    return lines


def write_deltas(output: Path) -> None:
    before = output / "before.prom"
    after = output / "after.prom"
    if not before.is_file() or not after.is_file():
        return
    if not before.stat().st_size or not after.stat().st_size:
        return
    lines = counter_deltas(before.read_text(), after.read_text())
    (output / "counter-deltas.txt").write_text(
        "\n".join(lines) + ("\n" if lines else "")
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(usage="%(prog)s [-o DIR] [-l LABEL] -- COMMAND [ARGS...]")
    parser.add_argument("-o", dest="output", type=Path)
    parser.add_argument("-l", dest="label", default="run")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not command:
        parser.error("a command is required")
    if not LABEL_PATTERN.fullmatch(args.label):
        parser.error("label may contain only letters, digits, '.', '_' and '-'")

    exporter = find_exporter()
    exporter_args = os.environ.get("KVM_TEL_EXPORTER_ARGS", "")
    try:
        flags = shlex.split(exporter_args)
    except ValueError as error:
        parser.error(f"invalid KVM_TEL_EXPORTER_ARGS: {error}")
    start_utc = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = args.output or Path("lab-runs") / f"{start_utc}-{args.label}"
    output.mkdir(parents=True, exist_ok=True)
    (output / "run.env").write_text("")
    record_identity(output, args.label, command, exporter, exporter_args)
    snapshot(output, "before", exporter, flags)
    record(output, "start_realtime", utc_now())
    record(output, "start_uptime_seconds", uptime_seconds())
    start_epoch = int(time.time())
    status = run_workload(output, command)
    record(output, "end_uptime_seconds", uptime_seconds())
    record(output, "end_realtime", utc_now())
    record(output, "exit_status", status)
    snapshot(output, "after", exporter, flags)
    capture_kernel_log(output, start_epoch)
    write_deltas(output)
    print(f"lab run recorded in {output} (command exit status {status})")
    return status


if __name__ == "__main__":
    sys.exit(main())
