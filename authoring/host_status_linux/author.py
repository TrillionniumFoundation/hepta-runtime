#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the separate Linux host observation component in HIA.

Python is an authoring dependency only. The emitted source imports the original
host process scalar helpers with a complete inverse AST equality proof.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import types

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SEED = "native/host_processes_linux.hepta"
SEED_SHA = "8d9d1f0497b62a7cfe4140153f3bf168394051d251156e15e1e3a26c0c9db5b7"
SUPPORT = "authoring/public_publication_v1/source_support.py"
SUPPORT_SHA = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"

PATHS = {
    0: "/sys/class/dmi/id/board_name", 1: "/sys/class/dmi/id/product_name",
    2: "/sys/class/dmi/id/bios_version", 3: "/sys/firmware/acpi/platform_profile",
    4: "/proc/cpuinfo", 5: "/proc/meminfo", 10: "/sys/class/hwmon",
    11: "/sys/class/drm", 12: "/sys/class/power_supply",
    13: "/sys/class/firmware-attributes/asus-armoury/attributes",
    14: "/sys/devices/platform/asus-nb-wmi", 15: "/dev/accel",
    16: "/sys/bus/thunderbolt/devices", 20: "name", 21: "vendor",
    22: "device", 23: "gpu_busy_percent", 24: "mem_info_vram_total",
    25: "mem_info_vram_used", 26: "mem_info_gtt_total", 27: "mem_info_gtt_used",
    28: "pp_dpm_sclk", 29: "pp_dpm_mclk", 30: "uevent", 31: "ppt_pl1_spl",
    32: "ppt_pl2_sppt", 33: "ppt_pl3_fppt", 34: "ppt_fppt", 35: "ppt_apu_sppt",
    36: "ppt_platform_sppt", 40: "current_value", 41: "default_value",
    42: "min_value", 43: "max_value", 50: "device_name", 51: "generation",
    52: "rx_speed", 53: "tx_speed", 54: "security", 55: "unique_id",
}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def literal_source(paths):
    lines = ["def literal(w:mutbuf,at:u64,key:u64) -> u64:"]
    for key, text in paths.items():
        raw = text.encode("utf-8") + b"\0"
        lines.append(f"    if key=={key}:")
        for at in range(0, len(raw), 8):
            value = int.from_bytes(raw[at:at + 8].ljust(8, b"\0"), "little")
            lines.append(f"        put(w,at+{at},{value})")
        lines.append(f"        return {len(raw) - 1}")
    lines.append("    return 0")
    return "\n".join(lines) + "\n"

def constants():
    slots = {
        "PHASE": 8, "SEQ": 16, "OP": 24, "RV": 32,
        "OUT_AT": 40, "RECORDS": 48, "PATH_SIZE": 56, "ROOT_SIZE": 64,
        "FILE_KIND": 72, "FILE_SIZE": 80, "FILE_STATUS": 88, "FILE_FD": 96,
        "STAGE": 104, "INDEX": 112, "FIELD": 120,
        "DIR_INNER": 128, "DIR_FILTER": 136, "DIR_COUNT": 144,
        "DIR_USED": 152, "DIR_FD": 160, "OUTER_COUNT": 168,
        "OUTER_POS": 176, "INNER_COUNT": 184, "INNER_POS": 192,
    }
    word = lambda text: int.from_bytes(text.encode(), "little")
    return {
        **slots, "REQUEST": word("HHSQ0001"), "STATE": word("HHSS0001"),
        "ACK": word("HHSA0001"), "EFFECT": word("HHSE0001"),
        "FACT_MAGIC": word("HHSF0001"), "FACT_BASE": 8192,
        "INVALID": 0xffffffff, "SHORT": 0xfffffffe, "WAIT": 0xffffffdf,
        "EINTR": (1 << 64) - 4, "ERRBASE": (1 << 64) - 4095,
        "AT_FDCWD": (1 << 64) - 100, "BAD_UTF8": (1 << 64) - 1,
        "PATH": 4096, "ROOT_PATH": 8192, "FILE": 16384,
        "FILE_BYTES": 8 * 1024 * 1024, "NAMES_BYTES": 4 * 1024 * 1024,
        "OUTER_INDEX": 9 * 1024 * 1024, "OUTER_NAMES": 10 * 1024 * 1024,
        "INNER_INDEX": 15 * 1024 * 1024, "INNER_NAMES": 16 * 1024 * 1024,
        "WORK_BYTES": 21 * 1024 * 1024,
        "OUTPUT_BYTES": 64 * 1024 * 1024,
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    seed = (ROOT / SEED).read_bytes()
    support_bytes = (ROOT / SUPPORT).read_bytes()
    if identity(seed)["sha256"] != SEED_SHA or identity(support_bytes)["sha256"] != SUPPORT_SHA:
        raise ValueError("original scalar source or source author changed")
    support = types.ModuleType("host_status_source_support")
    support.__file__ = str(ROOT / SUPPORT)
    exec(compile(support_bytes, support.__file__, "exec"), support.__dict__)
    pseudo_path = HERE / "collector.pseudo"
    pseudo = pseudo_path.read_bytes()
    sources = pseudo.decode() + "\n" + literal_source(PATHS)
    roots = {"read64": "f27", "get": "f28", "put": "f29", "read32": "f30",
             "decode": "f18", "unicode_space": "f19"}
    program, names, proof = support.compile_new(support.tools(args.hepta), seed, roots,
        sources, constants(), "runtime_host_hardware_linux_collect")
    inputs = [ROOT / SEED, ROOT / SUPPORT, pseudo_path, Path(__file__), HERE / "kernel.S"]
    report = {
        "schema": "hepta.runtime.host-hardware-linux.collector-author.v1",
        "names": names, **proof, "constants": constants(),
        "source_inputs": {str(path.relative_to(ROOT)): identity(path.read_bytes()) for path in inputs},
        "request": {"magic": "HHSQ0001", "bytes": 32, "selector": 56},
        "facts": {"magic": "HHSF0001", "header_bytes": 64, "record_header_bytes": 48},
        "effects": ["openat", "read", "close", "getdents64", "clock_gettime", "uname", "newfstatat"],
        "runtime_python_required": False, "runtime_rust_required": False,
        "runtime_libc_required": False, "darwin_implemented": False,
        "public_registered": False, "public_route_qualified": False,
        "native_executed": False, "whole_qualified": False,
    }
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    (args.output / "host_hardware_linux_collect.hepta").write_bytes(program)
    (args.output / "AUTHOR.json").write_bytes(support.ENCODE(report))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}, sort_keys=True))

if __name__ == "__main__":
    main()
