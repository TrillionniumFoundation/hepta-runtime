#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe profile capsules from the actual native configuration arena parser."""
import argparse
import json
from pathlib import Path
import sys
import types

from qualify_binding import Invocation, encode, pack, sha, word


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native", "carrier", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    raw = args.carrier.read_bytes()
    accepted_carriers = {
        "5db613471326925e6936e766acb14b39efb10dde623c6012562b61947379798d": "retained-F863",
        "cc5ee3cae25c8d9f8bc29be7293d70a2ff3a8edaafece98b50ba528a656b81c1": "declared-6056",
    }
    compiler = accepted_carriers.get(sha(raw))
    if compiler is None:
        raise ValueError("reviewed observation qualification carrier differs")
    carrier = types.ModuleType("process_observation_profile_qualification_carrier")
    exec(compile(raw, str(args.carrier), "exec"), carrier.__dict__)
    construction = json.loads((args.native / "CONSTRUCTION.json").read_bytes())
    assert construction["status"] == "PASS"
    admission = (construction["compiler_admission"]["sha256"] if compiler == "declared-6056"
                 else construction["compiler_admission_sha256"])
    modules = {}
    try:
        for name, row in construction["components"].items():
            modules[name] = Invocation(carrier, carrier.CurrentImage(
                args.native / row["manifest"], manifest_sha256=row["manifest_identity"]["sha256"],
                admission=args.native / "COMPILER_ADMISSION.json",
                admission_sha256=construction["compiler_admission"]["sha256"]))
        rows = compare(modules)
        rows.extend(compare_native_roles(modules))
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



def compare_native_roles(modules):
    roles = {name: {"executable": "/private/d" + "é" * index + "/hia-job-" + binary,
                    "sha256": f"{index:02x}" * 32}
             for index, (name, binary) in enumerate(
                 (("entry", "entry"), ("submit", "submit"), ("observation", "observation"),
                  ("cancel", "cancel"), ("launcher", "launch")), 1)}
    hosts = {
        "bound": {"ssh_target": "shared-alias", "remote_state_dir": "/private/one", "native_jobs": roles},
        "other": {"ssh_target": "shared-alias", "remote_state_dir": "/private/two", "native_jobs": {
            name: {**fields, "sha256": "f" * 64} for name, fields in roles.items()}},
        "old": {"ssh_target": "shared-alias", "remote_state_dir": "/private/three", "platform": "macos"},
    }
    original = encode({"state_dir": "/controller", "hosts": hosts})
    wire = b"HRCFGJ01" + pack(2,100,6,len(original)) + b"/state" + original
    used, arena, _ = modules["config_json"].invoke_raw(wire, output_capacity=1 << 20,
                                                        workspace_capacity=1 << 20)
    assert 64 < used < len(arena) and arena[:8] == b"HRCFGA01"
    arena = arena[:used]

    def snapshot(image):
        return b"HRCFGM01" + pack(0,0,24+len(image)) + b"HRCFGI01" + pack(3,len(image)) + image

    def run(name, *, selected=None, reserved=0, capacity=32768, workspace=32768):
        selector = selected if selected is not None else snapshot(arena)
        request = b"HPCNQ001" + pack(len(name),len(selector),reserved) + name + selector
        count, result, _ = modules["profile"].invoke_raw(request,output_capacity=capacity,
                                                          workspace_capacity=workspace)
        return count,result

    rows = []
    for name, state, platform in (("bound",2,0),("other",2,0),("old",1,1),("shared-alias",0,0),("missing",0,0)):
        if state == 2:
            fields = hosts[name]["native_jobs"]
            spans = [fields[role][attribute].encode() for role in roles for attribute in ("executable","sha256")]
            target = b"PJBNP001" + pack(state,platform,sum(map(len,spans)),*map(len,spans)) + b"".join(spans)
        else:
            target = b"PJBNP001" + pack(state,platform,0)
        count, result = run(name.encode())
        assert count == len(target) and result[:count] == target, name
        rows.append({"case":"native-configured-name-"+name,"output_sha256":sha(result[:count])})
        if state == 2:
            count, value = run(name.encode(),capacity=len(target)-1)
            assert count == 0xffffffd0 and value[:8] == b"HGRWS002"
            rows.append({"case":"native-output-growth-"+name,"return":count})

    # Corrupt the admitted typed arena rather than lending an arbitrary role
    # pointer. The original whole-arena validator must reject before export.
    root = word(arena,16)
    fields = word(arena,root+16)
    host_node = word(arena,fields+144)
    while True:
        name, size = word(arena,host_node+48), word(arena,host_node+56)
        if arena[name:name+size] == b"bound":
            break
        host_node = word(arena,host_node+8)
        assert host_node
    host = word(arena,host_node+16)
    entries = word(arena,host+1216+16)
    for role in range(5):
        row = word(arena,entries+64*role+16)
        # The second NativeJobPin field is a descriptor for the digest.
        at = row+96
        bad = arena[:at] + pack(len(arena)+1) + arena[at+8:]
        count, value = run(b"bound",selected=snapshot(bad))
        assert count == 0xffffffff and value == bytes(len(value)), role
        rows.append({"case":f"native-invalid-role-span-{role}","return":count})

    for label, query in (("reserved",{"reserved":1}),("short-output",{"capacity":31}),
                         ("short-workspace",{"workspace":32767})):
        count, _ = run(b"bound",**query)
        assert count == {"reserved":0xffffffff,"short-output":0xfffffffe,"short-workspace":0xffffffd0}[label]
        rows.append({"case":"native-"+label,"return":count})
    disabled = b"HRCFGM01" + pack(1,12,8) + b"disabled"
    count, value = run(b"bound",selected=disabled)
    assert count == len(disabled) and value[:count] == disabled
    rows.append({"case":"native-preserves-config-refusal","output_sha256":sha(value[:count])})
    return rows


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
