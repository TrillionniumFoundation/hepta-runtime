#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the complete Linux hardware helper JSON as an independent HIA module."""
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

LITERALS = {
    "L_NULL": "null", "L_TRUE": "true", "L_FALSE": "false", "L_UNKNOWN": '"unknown"',
    "L_COMMA": ", ", "L_COLON": ": ", "L_ARRAY": "[", "L_ARRAY_END": "]",
    "L_OBJECT": "{", "L_OBJECT_END": "}", "L_TWO_OBJECT_END": "}}",
    "L_START": '{"accel_devices": ', "L_BIOS": ', "bios": ', "L_BOARD": ', "board": ',
    "L_CPU": ', "cpu_model": ', "L_GPUS": ', "gpus": ', "L_HOSTNAME": ', "hostname": ',
    "L_HWMON": ', "hwmon": ', "L_KERNEL": ', "kernel": ', "L_MACHINE": ', "machine": ',
    "L_MEMORY": ', "memory": ', "L_PLATFORM": ', "platform": "linux"',
    "L_PROFILE": ', "platform_profile": ',
    "L_POWER_SEMANTICS": ', "power_limit_semantics": "Driver-reported requests/cached values; not measured sustained power."',
    "L_POWER_LIMITS": ', "power_limits": ', "L_POWER_SUPPLIES": ', "power_supplies": ',
    "L_PRODUCT": ', "product": ', "L_TIME": ', "sampled_at_unix_ms": ',
    "L_SCHEMA": ', "schema": "hepta-hardware-v1"', "L_SENSORS": ', "sensors": ',
    "L_THUNDERBOLT": ', "thunderbolt": ', "L_END": "}\n",
    "L_HWMON_NAME": '{"name": ', "L_HWMON_PATH": ', "path": ', "L_HWMON_VALUES": ', "values": {',
    "L_SUPPLY_PATH": '{"path": ', "L_SUPPLY_VALUES": ', "values": ',
    "L_SENSOR_AVAILABLE": '{"available": ', "L_SENSOR_NAME": ', "sensor": ',
    "L_SENSOR_SOURCE": ', "source": ', "L_SENSOR_UNIT": ', "unit": ', "L_SENSOR_VALUE": ', "value": ',
}

GROUPS = {
    "L_GPU_KEY_BASE": [json.dumps(k) + ": " for k in (
        "busy_percent", "card", "device", "gtt_total", "gtt_used", "mclk", "sclk", "vendor", "vram_total", "vram_used")],
    "L_MEMORY_KEY_BASE": [json.dumps(k) + ": " for k in ("MemAvailable", "MemTotal", "SwapFree", "SwapTotal")],
    "L_POWER_KEY_BASE": [json.dumps("POWER_SUPPLY_" + k) + ": " for k in ("CAPACITY", "NAME", "ONLINE", "POWER_NOW", "STATUS", "TYPE")],
    "L_LIMIT_KEY_BASE": [json.dumps(k) + ": " for k in (
        "legacy_ppt_apu_sppt", "legacy_ppt_fppt", "legacy_ppt_pl1_spl", "legacy_ppt_pl2_sppt", "legacy_ppt_platform_sppt",
        "ppt_pl1_spl", "ppt_pl2_sppt", "ppt_pl3_fppt")],
    "L_FIRMWARE_KEY_BASE": [json.dumps(k) + ": " for k in ("current_value", "default_value", "max_value", "min_value")],
    "L_UNIT_BASE": [json.dumps(k) for k in ("C", "W", "RPM", "Hz")],
    "L_THUNDERBOLT_KEY_BASE": [json.dumps(k) + ": " for k in ("device_name", "generation", "name", "rx_speed", "security", "tx_speed", "unique_id")],
}
KEYS = {
    "K_MEMORY_BASE": ("MemAvailable", "MemTotal", "SwapFree", "SwapTotal"),
    "K_POWER_BASE": tuple("POWER_SUPPLY_" + k for k in ("CAPACITY", "NAME", "ONLINE", "POWER_NOW", "STATUS", "TYPE")),
    "K_FIRMWARE_BASE": ("ppt_pl1_spl", "ppt_pl2_sppt", "ppt_pl3_fppt"),
}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def literal_source():
    constants, rows = {}, []
    for key, value in LITERALS.items():
        constants[key] = len(rows)
        rows.append(value)
    for key, values in GROUPS.items():
        constants[key] = len(rows)
        rows.extend(values)
    lines = []
    for key, value in enumerate(rows):
        if key % 24 == 0:
            if key:
                lines.append("    return 0")
            lines.append(f"def literal_bank_{key // 24}(o:mutbuf,at:u64,key:u64) -> u64:")
        raw = value.encode()
        lines += [f"    if key=={key}:", f"        if at>{24 * 1024 * 1024 - len(raw)}:", "            return 0"]
        for offset in range(0, len(raw), 8):
            word = int.from_bytes(raw[offset:offset + 8].ljust(8, b"\0"), "little")
            lines.append(f"        put(o,at+{offset},{word})")
        lines.append(f"        return at+{len(raw)}")
    lines.append("    return 0")
    lines.append("def literal(o:mutbuf,at:u64,key:u64) -> u64:")
    for bank in range((len(rows) + 23) // 24):
        lines += [f"    if key<{(bank + 1) * 24}:", f"        return literal_bank_{bank}(o,at,key)"]
    lines.append("    return 0")
    return "\n".join(lines) + "\n", constants

def key_source():
    constants, rows = {}, []
    for key, values in KEYS.items():
        constants[key] = len(rows)
        rows.extend(values)
    lines = ["def key_match(s:readbuf,at:u64,size:u64,key:u64) -> u64:"]
    for key, value in enumerate(rows):
        raw = value.encode()
        tests = [f"size=={len(raw)}"]
        if len(raw) >= 8:
            starts = list(range(0, len(raw) - 7, 8))
            if starts[-1] != len(raw) - 8:
                starts.append(len(raw) - 8)
            tests += [f"read64(s,at+{offset})=={int.from_bytes(raw[offset:offset + 8], 'little')}" for offset in starts]
        else:
            tests += [f"byte(s,at+{offset})=={value}" for offset, value in enumerate(raw)]
        lines += [f"    if key=={key}:", f"        if {' and '.join(tests)}:", "            return 1", "        return 0"]
    lines.append("    return 0")
    return "\n".join(lines) + "\n", constants

def table_source():
    rows = {
        "gpu_index": [2, 0, 1, 5, 6, 8, 7, 0, 3, 4],
        "legacy_kind": [504, 503, 501, 502, 505],
        "thunderbolt_index": [0, 1, 0, 2, 4, 3, 5],
        "cpu_prefix_byte": list(b"model name"),
    }
    lines = []
    for name, values in rows.items():
        lines.append(f"def {name}(index:u64) -> u64:")
        for index, value in enumerate(values):
            lines += [f"    if index=={index}:", f"        return {value}"]
        lines.append("    return 0")
    return "\n".join(lines) + "\n"

def constants():
    word = lambda value: int.from_bytes(value.encode(), "little")
    return {"REQUEST": word("HHRQ0001"), "STATE": word("HHRS0001"), "EFFECT": word("HHRE0001"),
        "FACT_MAGIC": word("HHSF0001"), "NUMBER_REQUEST": word("HNFQ0001"), "NUMBER_RESPONSE": word("HNFR0001"),
        "INVALID": 0xffffffff, "SHORT": 0xfffffffe, "WAIT": 0xffffffdf, "BAD_UTF8": (1 << 64) - 1,
        "FACT_START": 32, "FACT_END": 8, "OUT_AT": 16, "ERROR": 24, "PHASE": 32,
        "SEQUENCE": 40, "NUM_PENDING": 48, "NUM_READY": 56, "NUM_RECORD": 64, "NUM_SCALE": 72,
        "NUM_STATUS": 80, "NUM_TEXT": 88, "NUM_SIZE": 96, "TEXT_START": 104, "TEXT_END": 112,
        "LINE_END": 120, "LINE_NEXT": 128, "VALUE_START": 136, "VALUE_END": 144,
        "VALIDATION_GROUP": 152, "CURSOR": 160, "FIELD": 168, "INDEX": 176, "ACTIVE": 184,
        "ITEM_COUNT": 192, "MONITOR_NAME": 200, "GROUP_NEXT": 208, "TABLE_COUNT": 216,
        "GPU_FIELDS": 512, "DECIMAL_TMP": 768, "FIXED": 1024, "TABLE": 4096,
        "WORK_BYTES": 2 * 1024 * 1024, "JSON_BASE": 16 * 1024 * 1024,
        "JSON_BYTES": 8 * 1024 * 1024, "OUTPUT_BYTES": 24 * 1024 * 1024 + 8}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    seed = (ROOT / SEED).read_bytes()
    source_support = (ROOT / SUPPORT).read_bytes()
    if identity(seed)["sha256"] != SEED_SHA or identity(source_support)["sha256"] != SUPPORT_SHA:
        raise ValueError("original scalar source or author support differs")
    support = types.ModuleType("host_hardware_render_original_source_support")
    support.__file__ = str(ROOT / SUPPORT)
    exec(compile(source_support, support.__file__, "exec", dont_inherit=True), support.__dict__)
    literal, literal_constants = literal_source()
    key, key_constants = key_source()
    pseudo = (HERE / "render.pseudo").read_text() + "\n" + (HERE / "text.pseudo").read_text()
    pseudo += "\n" + (HERE / "time.pseudo").read_text()
    pseudo += "\n" + literal + "\n" + key + "\n" + table_source()
    values = {**constants(), **literal_constants, **key_constants}
    roots = {"read64": "f27", "get": "f28", "put": "f29", "decode": "f18", "unicode_space": "f19"}
    program, names, proof = support.compile_new(support.tools(args.hepta), seed, roots,
        pseudo, values, "runtime_host_hardware_linux_render")
    inputs = [ROOT / SEED, ROOT / SUPPORT, HERE / "render.pseudo", HERE / "text.pseudo", HERE / "time.pseudo", Path(__file__), HERE / "kernel.S"]
    report = {"schema": "hepta.runtime.host-hardware-linux.renderer-author.v1", "names": names,
        **proof, "constants": values,
        "source_inputs": {str(path.relative_to(ROOT)): identity(path.read_bytes()) for path in inputs},
        "effects": ["admitted_integer_HIA_binary64_module"], "native_executed": False,
        "runtime_python_required": False, "runtime_rust_required": False,
        "runtime_libc_required": False, "public_route_qualified": False, "whole_qualified": False}
    args.output.mkdir(parents=False, exist_ok=False, mode=0o700)
    (args.output / "host_hardware_linux_render.hepta").write_bytes(program)
    (args.output / "AUTHOR.json").write_bytes(support.ENCODE(report))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}, sort_keys=True))

if __name__ == "__main__":
    main()
