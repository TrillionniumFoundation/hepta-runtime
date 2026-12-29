# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen-domain comparison of two private native HIA request parsers.

This test never changes the live service or runs the application twice.
It captures one private SDK loop and compares both projection images with
identical inputs, response schema checks and bytes on the return path.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from time import monotonic_ns


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, expected):
    need(path.is_file() and not path.is_symlink(), "missing " + path.name)
    raw = path.read_bytes()
    need(digest(raw) == expected, "changed " + path.name)
    return raw


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def compare_parser(root, direct, g3, sdk, names, images, frames):
    """Rebuild the measured edit and replay the frozen domain without effects."""
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    here = Path(__file__).resolve().parent

    def sibling(name, expected):
        path = here / name
        pinned(path, expected)
        return runpy.run_path(str(path))

    scan = sibling("check_hia_scan_workload.py",
                   "235239f1281628a0a697a0ce2b1a3bdc91a651c427c63445ffe0fffe072b9d6d")
    trial = sibling("check_hia_scan_horizon.py",
                    "07a26d42b10ac9b7577ae1592b7c797edc8516ab93a1c16b4376bfc3b64e3ea7")
    pinned(direct/"selector", scan["SELECTOR"])
    pinned(direct/"bounded3", scan["BOUNDED"])
    source = pinned(root / "examples/hia_bootstrap/mcp_sdk_request.hepta", scan["SOURCE"])
    fragment = pinned(here / "mcp_sdk_request_ascii.hepta.inc", scan["FRAGMENT"])
    edit = pinned(here / "request_scan_edit.hepta", trial["EDIT"])
    assembled = subprocess.run([g3 / "flat", "assemble"], input=edit, capture_output=True,
                               timeout=30, env={}, check=True)
    need(not assembled.stderr, "unexpected editor diagnostics")
    editor = NativeHiaJsonImage(assembled.stdout, trial["EDIT_IMAGE"])
    pair = source + fragment
    need(digest(pair) == trial["PAIR"], "edit source pair changed")
    packet = b"HIAEDIT1" + struct.pack("<Q", 1) + sha256(pair).digest() + pair
    rewritten = trial["run_image"](editor, packet, 322271)
    need(digest(rewritten) == scan["REWRITE"], "editor changed the candidate")
    code = scan["compile_image"](direct, rewritten, 1)
    alternate = dict(images)
    alternate[scan["ROLE"]] = NativeHiaJsonImage(code, scan["FLAT"][1])
    descriptors = []

    def replay_frozen(mapping, baseline):
        # Fresh zeroed buffers and handshakes on every replay. The Python
        # callback supplies the original checked domain responses verbatim.
        class Frozen(sdk["Local"]):
            def __init__(self):
                self.exchange = -1
                self.calls = 0
                super().__init__(names, mapping, self.observe)

            def observe(self, name, args):
                self.calls += 1
                frame = frames[self.exchange]
                expected = json.loads(frame[2])["params"]
                need(name == expected["name"] and encode(args) == frame[3], "changed domain request")
                return json.loads(frame[4])

            def run(self, name, raw, *args, **kwargs):
                if name == "mcp_sdk_request":
                    self.exchange += 1
                route, _, request, admitted, domain, wire = frames[self.exchange]
                n, result = super().run(name, raw, *args, **kwargs)
                if name == "mcp_sdk_request":
                    need(raw == request and n == 160, "changed request projection input")
                    if baseline:
                        descriptors.append(result)
                    else:
                        need(result == descriptors[self.exchange], "changed request descriptor")
                elif name == "mcp_service_session":
                    actual = self.output[:64] if n == 0xffffffeb else result
                    need(raw == request and actual == (route if admitted else wire), "changed session")
                elif name == "mcp_input_diagnostic":
                    need(raw == admitted and n == 0, "changed diagnostics")
                elif name == "mcp_service_admission":
                    need(result == admitted, "changed admission")
                elif name in ("agent_response_schema", "agent_verify_response_schema"):
                    need(raw == domain and n == 0, "changed schema boundary")
                elif name == "mcp_service_reply":
                    need(result == wire, "changed wire")
                else:
                    raise ValueError("unexpected owner")
                return n, result

        adapter = Frozen()
        for frame in frames[2:]:
            params = json.loads(frame[2])["params"]
            value = adapter.invoke(params["name"], params["arguments"])
            need(encode(value) == frame[4], "changed domain response")
        need(adapter.exchange + 1 == len(frames) and adapter.calls == len(frames) - 2,
             "incomplete frozen replay")
        adapter.call = None
        return adapter.native


    # One untimed preflight per mapping checks every downstream byte. The
    # enclosing child wall includes both preflights in its fixed overhead.
    initial = replay_frozen(images, True)
    repeated = replay_frozen(alternate, False)
    need(initial == repeated and len(descriptors) == len(frames), "different native call counts")
    records = []
    for block in range(12):
        order = "ABBA" if block % 2 == 0 else "BAAB"
        durations = []
        for label in order:
            start = monotonic_ns()
            counts = replay_frozen(images if label == "A" else alternate, False)
            durations.append(monotonic_ns() - start)
            need(counts == initial, "incomplete transport")
        records.append(dict(block=block + 1, order=order, arm_ns=durations))
    return dict(flat_sha256=scan["FLAT"], source_sha256=[scan["SOURCE"], scan["REWRITE"]],
                descriptors=len(descriptors), descriptor_sha256=digest(b"".join(descriptors)),
                native_calls_per_replay=initial, observations=records,
                identical_wire_bytes=sum(len(frame[5]) for frame in frames),
                frozen_domain=True, additional_domain_calls=0)


def main(root, direct, control, g3):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    start = monotonic_ns()
    here = Path(__file__).resolve().parent
    protocol = here / "check_hia_protocol.py"
    pinned(protocol, "baf949dac187c9b5ba9959409b4a7df5f5e50572a1bf518149ee16225b465021")
    base = runpy.run_path(str(protocol))
    adapter = here / "check_hia_native_sdk_loop.py"
    pinned(adapter, base["SDK"])
    sdk = runpy.run_path(str(adapter))
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    source = pinned(here/"protocol_transcript.hepta", base["SOURCE"])
    pinned(g3/"flat", base["G3"])
    built = subprocess.run([g3/"flat", "assemble"], input=source, capture_output=True,
                           check=True, timeout=90, env={})
    need(not built.stderr, "unexpected reader diagnostics")
    reader = NativeHiaJsonImage(built.stdout, base["IMAGE"])
    integrity = base["Integrity"](root, direct)
    frames, _, tools, native = base["capture"](sdk, names, images)
    packet = base["TAG"] + b"".join(base["record"](*f) for f in frames)
    base["replay"](reader, packet, len(frames))
    binding = integrity.verify(frames, reader)
    need(digest(packet) == binding["transcript_sha256"], "capture differs")
    ready = monotonic_ns()
    parity = compare_parser(root, direct, g3, sdk, names, images, tuple(frames))
    need(native == parity["native_calls_per_replay"], "missing owner")
    return dict(schema="hepta.audit.frozen_protocol.v1", tools=tools, live_domain_passes=1,
                transcript_sha256=digest(packet), exchange_count=len(frames),
                capture_and_checks_ns=ready-start, wall_ns=monotonic_ns()-start,
                scope="Frozen Python domain, new private transports and both native parser images.",
                server_started=False, worker_started=False, production_changed=False, projection_isolation=False, **parity)



def account(data):
    need(len(data["observations"]) == 12, "paired block count")
    arm_a = arm_b = ab = ba = 0
    gains = []
    for i, row in enumerate(data["observations"]):
        order = ("ABBA", "BAAB")[i % 2]
        need(row["block"] == i+1 and row["order"] == order
             and len(row["arm_ns"]) == 4
             and all(type(t) is int and t > 0 for t in row["arm_ns"]), "paired arm")
        a, b, c, d = row["arm_ns"]
        if order == "BAAB":
            a, b, c, d = c, d, a, b
        arm_a += a+d
        arm_b += b+c
        ab += a-b
        ba += d-c
        gains.append(a+d-b-c)
    fixed = data["child_wall_ns"] - arm_a - arm_b
    need(fixed >= data["capture_and_checks_ns"] and arm_a-arm_b == ab + ba,
         "incomplete charge")
    order_stats = sorted(gains)
    return dict(baseline_ns=arm_a, rewrite_ns=arm_b, gross_saving_ns=arm_a-arm_b,
                ab_direction_ns=ab, ba_direction_ns=ba, all_other_child_ns=fixed,
                after_charge_ns=arm_a-arm_b-fixed, positive_blocks=sum(n > 0 for n in gains),
                paired_gain_rank3_and_rank10_ns=[order_stats[2], order_stats[-3]],
                exchanges_per_image=data["exchange_count"]*24,
                paired_native_calls_per_image=sum(data["native_calls_per_replay"].values())*24)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--replay"]:
        need(len(args) == 2, "supply --replay REPORT")
        result = json.loads(Path(args[1]).read_bytes())
        need(result["accounting"] == account(result), "recorded accounting differs")
    elif args[:1] == ["--measure"]:
        need(len(args) == 5, "supply --measure ROOT DIRECT CONTROLLER_FLAT G3")
        result = main(*(Path(p).resolve(strict=True) for p in args[1:]))
    else:
        need(len(args) == 4 and sys.flags.isolated and sys.dont_write_bytecode,
             "supply ROOT DIRECT CONTROLLER_FLAT G3 with python3 -IB")
        started = monotonic_ns()
        child = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()),
                                "--measure", *args], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, check=True)
        elapsed = monotonic_ns() - started
        result = json.loads(child.stdout)
        result["child_wall_ns"] = elapsed
        result["accounting"] = account(result)
    print(json.dumps(result, sort_keys=True))
