#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual HIA acquisition with unchanged original hardware reads.

Each fixture replaces /sys, /proc and /dev/accel only inside a private user and
mount namespace. The ordinary host and installed configuration are untouched.
The original Python block is a reference oracle only, never shipped execution.
"""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import types

ORIGINAL_RUST_SHA = "be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
ORIGINAL_BLOCK_SHA = "0ca7f23a1305d9dc5f186cdc2a170f4b3d35bfb2c9fc6cd7ec8c752b73551fc0"
BWRAP_SHA = "523da3e7399044be5163aee6f57a77a6bef7454376e28f0a0627920bae1b76b6"
READ_KINDS = set(range(10, 16)) | {101, 102, 290, 301} | set(range(201, 210)) | set(range(401, 405)) | set(range(501, 506)) | set(range(701, 707))

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def load_driver(path, expected_sha):
    raw = path.read_bytes()
    if identity(raw)["sha256"] != expected_sha:
        raise ValueError("native observer source identity differs")
    module = types.ModuleType("host_hardware_native_observer")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    if module.ordinary(path) != raw:
        raise ValueError("native observer changed while loading captured bytes")
    return module

def original_block(path):
    raw = path.read_bytes()
    if identity(raw)["sha256"] != ORIGINAL_RUST_SHA:
        raise ValueError("original frozen Rust reference source differs")
    start = b'const HARDWARE_CODE: &str = r#"\n'
    if raw.count(start) != 1:
        raise ValueError("original hardware source anchor differs")
    code = raw.split(start, 1)[1].split(b'\n"#;', 1)[0] + b"\n"
    if identity(code)["sha256"] != ORIGINAL_BLOCK_SHA:
        raise ValueError("unchanged original hardware block differs")
    return code

def oracle(code, output):
    reads = []
    prior = Path.read_text
    def observed(path, *args, **kwargs):
        row = {"path": os.fspath(path), "args": list(args), "kwargs": kwargs}
        try:
            result = prior(path, *args, **kwargs)
        except Exception as exc:
            row.update(success=False, error_type=type(exc).__name__)
            reads.append(row)
            raise
        row.update(success=True, text=result)
        reads.append(row)
        return result
    capture = io.StringIO()
    before_ns = time.time_ns()
    try:
        Path.read_text = observed
        with contextlib.redirect_stdout(capture):
            exec(compile(code, "original_inspect_rs_HARDWARE_CODE", "exec", dont_inherit=True), {"__name__": "__main__"})
    finally:
        Path.read_text = prior
    after_ns = time.time_ns()
    raw = capture.getvalue().encode()
    (output / "original-reference.stdout").write_bytes(raw)
    (output / "original-reference.reads.json").write_text(json.dumps(reads, indent=2, sort_keys=True) + "\n")
    value = json.loads(raw)
    if not before_ns // 1000000 - 1 <= value["sampled_at_unix_ms"] <= after_ns // 1000000 + 1:
        raise ValueError("original reference timestamp is outside its actual sampling interval")
    return value, reads, {"stdout": identity(raw), "block": identity(code),
                          "sample_interval_ns": [before_ns, after_ns]}

def compare_reads(records, reads):
    actual = [row for row in records if row["kind"] in READ_KINDS]
    errors = []
    if len(actual) != len(reads):
        errors.append({"count": {"native": len(actual), "original": len(reads)}})
    for index in range(max(len(actual), len(reads))):
        a = actual[index] if index < len(actual) else None
        b = reads[index] if index < len(reads) else None
        if a is None or b is None:
            errors.append({"index": index, "native_path": None if a is None else os.fsdecode(a["path"]),
                           "original_path": None if b is None else b["path"]})
            continue
        path = os.fsdecode(a["path"])
        if path != b["path"] or (a["status"] == 0) != b["success"]:
            errors.append({"index": index, "native_path": path, "native_status": a["status"],
                           "original_path": b["path"], "original_success": b["success"]})
        elif b["success"]:
            text = a["data"].decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
            if text != b["text"]:
                errors.append({"index": index, "path": path, "native_raw": identity(a["data"]),
                               "original_text": identity(b["text"].encode())})
    return errors, len(actual), len(reads)

def inside(info_path):
    info = json.loads(info_path.read_bytes())
    driver = load_driver(Path(info["native_driver"]), info["native_driver_sha256"])
    args = argparse.Namespace(build_receipt=Path(info["build_receipt"]), build_sha256=info["build_sha256"],
        source_root=Path(info["source_root"]), elf_sha256=info["elf_sha256"])
    binary, expected, inventory = driver.admit(args)
    output = Path(info["run"])
    code = original_block(Path(info["reference_source"]))
    reference, reads, reference_proof = oracle(code, output)
    before_ns = time.time_ns()
    raw, row = driver.invoke(binary, expected, b"HHSQ0001" + struct.pack("<3Q", 56, 0, 0), output,
                             "native-acquisition", Path(info["real_proc"]))
    after_ns = time.time_ns()
    header, records = driver.facts(raw)
    mismatches, native_count, original_count = compare_reads(records, reads)
    observed_time = header[3] * 1000000000 + header[4]
    if not before_ns <= observed_time <= after_ns:
        mismatches.append({"timestamp": "outside actual native sample interval"})
    uname = records[0]["data"]
    for name, index in (("hostname", 1), ("kernel", 2), ("machine", 4)):
        actual = uname[index * 65:(index + 1) * 65].split(b"\0", 1)[0].decode()
        if actual != reference[name]:
            mismatches.append({"uname": name, "native": actual, "original": reference[name]})
    for path, pin in inventory.items():
        if driver.pin(path) != pin:
            raise ValueError("original admitted input changed during fixture: " + path)
    row.update(case=info["case"], passed=not mismatches and row["returncode"] == 0 and row["stderr"]["bytes"] == 0,
        mismatches=mismatches, native_file_reads=native_count, original_file_reads=original_count,
        original_reference=reference_proof, native_sample_interval_ns=[before_ns, after_ns],
        source_terminal_readback=True, fixture_namespace_uid=os.geteuid(), fixture_namespace_gid=os.getegid(),
        public_json_renderer_qualified=False, public_route_qualified=False, whole_qualified=False)
    (output / "result.json").write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: row[k] for k in ("case", "passed", "native_file_reads", "original_file_reads")}, sort_keys=True))
    return 0 if row["passed"] else 1

def fixture(root, mapping, directories=(), links=()):
    for name in ("sys", "proc", "dev/accel", "run", "real-proc"):
        (root / name).mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in directories:
        (root / name).mkdir(parents=True, exist_ok=True)
    for name, raw in mapping.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    for name, target in links:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(target)

def cases():
    scalar = {
        "sys/class/dmi/id/board_name": b"  board \r\n", "sys/class/dmi/id/product_name": "\u2003product\u2003\n".encode(),
        "sys/class/dmi/id/bios_version": b"b\xffios\n", "sys/firmware/acpi/platform_profile": b"balanced\n",
        "proc/cpuinfo": b"ignored: first\r\nMODEL NAME   : Example CPU\r\nmodel name: second\n",
        "proc/meminfo": b"MemTotal: 1 kB\nMemAvailable: 2 kB\nSwapTotal: 3 kB\nSwapFree: 4 kB\nOther: ignored\n",
    }
    hwmon = {
        "sys/class/hwmon/hwmon10/name": "\u2003sensor \"ten\"\u2003\r\n".encode(),
        "sys/class/hwmon/hwmon10/temp2_input": b"42001\n", "sys/class/hwmon/hwmon10/temp10_input": b"-2000\n",
        "sys/class/hwmon/hwmon10/power1_input": b"2000000\n", "sys/class/hwmon/hwmon10/power2_average": b"1000001\n",
        "sys/class/hwmon/hwmon10/fan1_input": b"1234\n", "sys/class/hwmon/hwmon10/freq1_input": b"bad\xff\n",
        "sys/class/hwmon/hwmon2/temp_input": b"0\n", "sys/class/hwmon/hwmon2/name": b"two\n",
        "sys/class/hwmon/hwmon2/temp1_max": b"ignored\n", "sys/class/hwmon/hwmon-empty/name": b"empty\n",
        "sys/class/hwmon/.hidden/temp1_input": b"1\n",
    }
    gpu = {
        "sys/class/drm/card2/device/vendor": b"0x1002\n", "sys/class/drm/card2/device/device": b"0xabcd\n",
        "sys/class/drm/card2/device/gpu_busy_percent": b"11\n", "sys/class/drm/card2/device/mem_info_vram_total": b"4294967296\n",
        "sys/class/drm/card2/device/mem_info_vram_used": b"4096\n", "sys/class/drm/card2/device/pp_dpm_sclk": b"0: 100Mhz\n1: 500Mhz *\n",
        "sys/class/drm/card10/device/vendor": b"\xc2\xa0\n", "sys/class/drm/cardA/device/vendor": b"ignored\n",
    }
    power = {
        "sys/class/power_supply/BAT1/uevent": b"POWER_SUPPLY_NAME=BAT1\nPOWER_SUPPLY_CAPACITY=60\nPOWER_SUPPLY_CAPACITY=61\nSECRET_KEY=ignored\n",
        "sys/class/power_supply/AC/uevent": b"POWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE=1\n",
        "sys/class/firmware-attributes/asus-armoury/attributes/ppt_pl1_spl/current_value": b"40\n",
        "sys/class/firmware-attributes/asus-armoury/attributes/ppt_pl1_spl/default_value": b"30\n",
        "sys/class/firmware-attributes/asus-armoury/attributes/ppt_pl1_spl/min_value": b"5\n",
        "sys/class/firmware-attributes/asus-armoury/attributes/ppt_pl1_spl/max_value": b"80\n",
        "sys/class/firmware-attributes/asus-armoury/attributes/ppt_pl3_fppt": b"not a directory\n",
        "sys/devices/platform/asus-nb-wmi/ppt_pl1_spl": b"45\n", "sys/devices/platform/asus-nb-wmi/ppt_apu_sppt": b"\n",
    }
    peers = {
        "dev/accel/accel10": b"", "dev/accel/accel2": b"", "dev/accel/.hidden": b"",
        "sys/bus/thunderbolt/devices/0-1/device_name": "peer \"\u96ea\"\n".encode(),
        "sys/bus/thunderbolt/devices/0-1/generation": b"4\n", "sys/bus/thunderbolt/devices/0-1/rx_speed": b"40 Gb/s\n",
        "sys/bus/thunderbolt/devices/0-1/tx_speed": b"40 Gb/s\n", "sys/bus/thunderbolt/devices/0-1/security": b"user\n",
        "sys/bus/thunderbolt/devices/0-1/unique_id": b"owned-fixture\n", "sys/bus/thunderbolt/devices/.hidden/device_name": b"hidden\n",
    }
    all_fields = {**scalar, **hwmon, **gpu, **power, **peers}
    return [
        ("empty", {}, (), ()), ("scalars", scalar, (), ()), ("hwmon-order-and-errors", hwmon,
         ("sys/class/hwmon/hwmon2/fan1_input",), ()),
        ("gpu-glob-and-gate", gpu, ("sys/class/drm/card0-DP-1", "sys/class/drm/card3/device"), ()),
        ("power-and-firmware", power, ("sys/class/power_supply/empty",),
         (("sys/class/firmware-attributes/asus-armoury/attributes/ppt_pl2_sppt", "ppt_pl1_spl"),)),
        ("accel-and-thunderbolt", peers, ("sys/bus/thunderbolt/devices/domain0",), ()),
        ("complete", all_fields, ("sys/class/drm/card0-DP-1", "sys/class/power_supply/empty"), ()),
        ("multiple-read-chunks", {"proc/cpuinfo": b"ignored:" + b"x" * 70000 + b"\nmodel name: after chunk\n",
                                   "proc/meminfo": b"MemTotal: first\n" + b"Ignored: x\n" * 10000 + b"MemTotal: last\n"}, (), ()),
        ("multiple-directory-chunks", {"sys/class/hwmon/hwmon0/name": b"many\n", **{
            f"sys/class/hwmon/hwmon0/temp{i:04}_input": str(i).encode() + b"\n" for i in range(1000)}}, (), ()),
        ("symlink-file-and-broken", {"sys/shared/value": b"shared\n"}, (),
         (("sys/class/dmi/id/board_name", "../../../shared/value"),
          ("sys/class/hwmon/hwmon0/temp1_input", "missing"))),
    ]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inside", type=Path)
    parser.add_argument("--native-driver", type=Path)
    parser.add_argument("--native-driver-sha256")
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--build-sha256")
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--elf-sha256")
    parser.add_argument("--reference-source", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.inside:
        return inside(args.inside)
    if any(value is None for key, value in vars(args).items() if key != "inside"):
        parser.error("all outer artifact arguments are required")
    driver = load_driver(args.native_driver, args.native_driver_sha256)
    driver.admit(args)
    original_block(args.reference_source)
    bwrap = Path("/usr/bin/bwrap")
    if driver.pin(bwrap)["sha256"] != BWRAP_SHA:
        raise ValueError("private-namespace executable identity differs")
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    rows = []
    for name, mapping, directories, links in cases():
        root = args.output / name
        root.mkdir(mode=0o700)
        fixture(root, mapping, directories, links)
        info = {"case": name, "native_driver": str(args.native_driver.absolute()),
            "native_driver_sha256": args.native_driver_sha256, "build_receipt": str(args.build_receipt.absolute()),
            "build_sha256": args.build_sha256, "source_root": str(args.source_root.absolute()),
            "elf_sha256": args.elf_sha256, "reference_source": str(args.reference_source.absolute()),
            "run": str(root / "run"), "real_proc": str(root / "real-proc")}
        info_path = root / "case.json"
        info_path.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
        argv = [str(bwrap), "--die-with-parent", "--unshare-user", "--uid", str(os.geteuid()),
            "--gid", str(os.getegid()), "--cap-drop", "ALL", "--ro-bind", "/", "/",
            "--ro-bind", "/proc", str(root / "real-proc"), "--ro-bind", str(root / "proc"), "/proc",
            "--ro-bind", str(root / "sys"), "/sys", "--dev", "/dev", "--dir", "/dev/accel",
            "--ro-bind", str(root / "dev/accel"), "/dev/accel", "--bind", str(root / "run"), str(root / "run"),
            "--chdir", str(root), "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8", "--",
            sys.executable, "-I", "-S", "-B", str(Path(__file__).absolute()), "--inside", str(info_path)]
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}, timeout=45)
        (root / "namespace.stdout").write_bytes(result.stdout)
        (root / "namespace.stderr").write_bytes(result.stderr)
        row = {"case": name, "argv": argv, "namespace_returncode": result.returncode,
            "stdout": identity(result.stdout), "stderr": identity(result.stderr), "passed": False}
        if (root / "run/result.json").exists():
            report = json.loads((root / "run/result.json").read_bytes())
            row.update(passed=report["passed"] and result.returncode == 0,
                report=identity((root / "run/result.json").read_bytes()),
                native_file_reads=report["native_file_reads"], original_file_reads=report["original_file_reads"],
                mismatches=report["mismatches"], actual_executed_elf=report["actual_executed_elf"])
        rows.append(row)
        print(json.dumps({k: row[k] for k in ("case", "passed", "namespace_returncode")}, sort_keys=True), flush=True)
        (args.output / "progress.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
        if result.returncode not in (0, 1) or (not (root / "run/result.json").exists()):
            break
    report = {"schema": "hepta.runtime.host-hardware-linux.original-fixture-acquisition.v1",
        "driver": driver.pin(Path(__file__)), "native_driver": driver.pin(args.native_driver),
        "reference_source": driver.pin(args.reference_source), "reference_block_sha256": ORIGINAL_BLOCK_SHA,
        "bwrap": driver.pin(bwrap), "case_count_expected": len(cases()), "cases": rows,
        "passed": sum(row["passed"] for row in rows), "total": len(rows),
        "actual_native_execution": all("actual_executed_elf" in row for row in rows),
        "public_json_renderer_qualified": False, "public_route_qualified": False, "whole_qualified": False}
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report[k] for k in ("passed", "total", "case_count_expected", "actual_native_execution", "public_route_qualified")}, sort_keys=True))
    return 0 if report["passed"] == len(cases()) else 1

if __name__ == "__main__":
    raise SystemExit(main())
