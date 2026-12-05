#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe profile capsules from the actual native configuration arena parser."""
import argparse
import json
from pathlib import Path
import sys
import types

from qualify_binding import Invocation, encode, pack, sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native", "carrier", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    raw = args.carrier.read_bytes()
    if sha(raw) != "5db613471326925e6936e766acb14b39efb10dde623c6012562b61947379798d":
        raise ValueError("reviewed F863 qualification-only carrier differs")
    carrier = types.ModuleType("process_observation_profile_qualification_carrier")
    exec(compile(raw, str(args.carrier), "exec"), carrier.__dict__)
    construction = json.loads((args.native / "CONSTRUCTION.json").read_bytes())
    assert construction["status"] == "PASS"
    modules = {}
    try:
        for name, row in construction["components"].items():
            modules[name] = Invocation(carrier, carrier.CurrentImage(
                args.native / row["manifest"], manifest_sha256=row["manifest_identity"]["sha256"],
                admission=args.native / "COMPILER_ADMISSION.json",
                admission_sha256=construction["compiler_admission"]["sha256"]))
        rows = compare(modules)
    finally:
        for module in modules.values():
            module.image.close()
    (args.output / "RESULT.json").write_text(json.dumps(
        {"status": "PASS", "source_bound": construction["components"], "cases": rows,
         "actual_native_config_parser": True, "installed_configuration_owner_qualified": False},
        indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(rows)} native config/profile controls")


def compare(modules):
    roles = {name: {"executable": "/private/native/" + name, "sha256": "a" * 64}
             for name in ("entry", "submit", "observation", "cancel", "launcher")}
    hosts = {
        "different-host": {"ssh_target": "alias-alpha", "remote_state_dir": "/different/jobs-root"},
        "alpha": {"ssh_target": "alias-alpha", "remote_state_dir": "/state/alpha///",
                  "execution_mode": "operator", "allow_execute": False},
        "beta": {"ssh_target": "beta", "remote_state_dir": "/state/beta",
                 "execution_mode": "operator", "allow_execute": True, "native_jobs": roles},
        "gamma": {"ssh_target": "gamma", "remote_state_dir": "/state/gamma", "native_jobs": None},
    }
    source = encode({"state_dir": "/controller", "hosts": hosts})
    wire = b"HRCFGJ01" + pack(2, 100, 6, len(source)) + b"/state" + source
    code, arena, _ = modules["config_json"].invoke_raw(wire, output_capacity=1 << 20,
                                                      workspace_capacity=1 << 20)
    assert code <= len(arena) and arena[:8] == b"HRCFGA01", (code, arena[:64].hex())
    arena = arena[:code]
    snapshot = b"HRCFGM01" + pack(0, 0, 24 + len(arena)) + b"HRCFGI01" + pack(3, len(arena)) + arena

    def request(name, selected, pool=0):
        return b"HPCFQ001" + pack(len(name), len(selected), pool) + name + selected

    def run(packet, output=4096, work=32768):
        return modules["profile"].invoke_raw(packet, output_capacity=output, workspace_capacity=work)[:2]

    rows = []
    for name in ("alpha", "beta", "gamma", "different-host", "alias-alpha", "missing", ""):
        for pool in (0, 1):
            host = hosts.get(name, {})
            label = name.encode()
            target = host.get("ssh_target", "").encode()
            state = host.get("remote_state_dir", "").encode()
            packet = request(label, snapshot, pool)
            expected = b"PJBOP001" + pack(host.get("execution_mode") == "operator",
                bool(host.get("native_jobs")), pool, len(label), len(target), len(state), name in hosts)
            expected += label + target + state
            code, value = run(packet)
            assert code == len(expected) and value[:code] == expected, (name, pool, code, value[:96])
            rows.append({"case": f"configured-name-{name}-{pool}", "packet_sha256": sha(packet),
                         "output_sha256": sha(value[:code])})

    error = b"runtime tools are disabled; start with --runtime-config <file>"
    for diagnostic in (0, 9, 12):
        disabled = b"HRCFGM01" + pack(1, diagnostic, len(error)) + error
        code, value = run(request(b"alpha", disabled))
        assert code == len(disabled) and value[:code] == disabled
        rows.append({"case": f"preserve-config-error-{diagnostic}", "output_sha256": sha(value[:code])})
    good = request(b"alpha", snapshot)
    malformed = {
        "short-header": good[:25],
        "crossed-pool-flag": request(b"alpha", snapshot, 2),
        "arena-truncated": request(b"alpha", snapshot[:-1]),
        "arena-outer-magic": request(b"alpha", b"BADFGA01" + snapshot[8:]),
        "bad-nested-arena-magic": request(b"alpha", snapshot[:56] + b"BADFGA01" + arena[8:]),
        "name-is-not-utf8": request(b"\xff", snapshot),
    }
    for label, packet in malformed.items():
        code, value = run(packet)
        assert code == 0xffffffff and value == bytes(len(value)), label
        rows.append({"case": label, "return": code, "output_untouched": True})

    for label, output, work, expected_code in (
        ("output-header-short", 31, 32768, 0xfffffffe),
        ("output-growth", 64, 32768, 0xffffffd0),
        ("workspace-growth", 4096, 32767, 0xffffffd0),
    ):
        code, value = run(good, output, work)
        assert code == expected_code, (label, code, value[:32])
        if code == 0xffffffd0:
            assert value[:8] == b"HGRWS002"
        rows.append({"case": label, "return": code})
    return rows


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
