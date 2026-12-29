# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay a measured MCP comparison, apply its HIA source edit and recheck.

The only subjects are the original private SDK projection and a pinned
rewrite of its two little-endian helpers. The SDK and images are local
objects. An experimental choice never changes installed software.
"""
from collections import defaultdict
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from time import monotonic_ns


EDITOR = "2aa4c068e8517328e04ffb552b2fef231a16f8359793c6416db1a65ba6baa4f8"
IMAGE = "c3a135ce5967b2116b4b74efded06d98587989f0881e1f6225ac89ffbe3617b9"
PAIR = "17784ce93d1f4328efb4d970eea92722c03ddaa2780b7b1fcec17e7858192c50"
HASH_SOURCE = "8ec4824c04a47fb1594bd202674c1b39714486d58b531beb830f9a84836472b6"
HASH_FLAT = "8d5827ea98ef546f19df2cd4c2a24ebcdd9a106a41e4ff24d40aafcb1f685ad0"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path, expected):
    value = path.read_bytes()
    need(sha256(value).hexdigest() == expected, "different " + path.name)
    return value


def invoke(image, data, size, work=None):
    if work is None:
        work = ctypes.create_string_buffer(8)
    raw = ctypes.create_string_buffer(data)
    out = ctypes.create_string_buffer(size+8)
    n = image._checked_default_entry(raw, len(data), out, size, work, len(work))
    need(raw.raw == data+b"\0" and out.raw[size:] == bytes(8) and n <= size, "boundary mismatch")
    return out.raw[:n]


def word(v):
    return struct.pack("<Q", v)


def traffic(rows, subjects, batch_type):
    # This fresh session supplies independent input data after the
    # experiment has fixed its treatment. Report every category.
    groups = defaultdict(list)
    for row in rows:
        request = json.loads(row[0])
        method = request["method"]
        name = request.get("params", {}).get("name") if method == "tools/call" else None
        if name == "hia_read":
            category = "read"
        elif name == "hia_artifact":
            category = "artifact"
        elif name in ("hia_context", "hia_candidate", "hia_inspect", "hia_verify", "hia_emit", "hia_evaluate"):
            category = "compiler"
        elif name in ("hia_adopt", "hia_rollback", "hia_slot_status"):
            category = "state"
        else:
            category = "discovery"
        groups[category].append(row)
    need(len(groups) == 5, "missing traffic category")
    measured = {}
    for name, selected in sorted(groups.items()):
        batch = batch_type(selected)
        for image in subjects:
            batch.check(image)
        times = []
        for i in range(12):
            order = "ABBA" if i % 2 == 0 else "BAAB"
            indices = range(i*64, (i+1)*64)
            samples = [batch.measure(subjects[int(letter == "B")], indices) for letter in order]
            a = sum(t for k, t in zip(order, samples) if k == "A")
            b = sum(t for k, t in zip(order, samples) if k == "B")
            times.append(a-b)
        for image in subjects:
            batch.check(image)
        low, high = sorted(times)[2], sorted(times)[9]
        measured[name] = {"observed_messages": len(selected), "observed_bytes": sum(len(r[0]) for r in selected),
                          "calls_per_image": 12*128, "pair_savings_ns": times,
                          "interval_per_message_ns": [low/128, high/128],
                          "direction": "rewrite" if low > 0 else "original" if high < 0 else "mixed"}
    return measured


def main(root, direct, control, g3, report_path):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    here = Path(__file__).parent

    def fixture(name, expected):
        path = here/name
        pinned(path, expected)
        return runpy.run_path(str(path))

    sdk = fixture("check_hia_native_sdk_loop.py",
                  "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7")
    ctx = fixture("check_hia_context_decision.py",
                  "abcd9680f746b62f88578496b9aa9acde44454012195a8be702c1a89d92726aa")
    test = fixture("check_hia_request_workload.py",
                   "e059b4a4eed7e4ffeda14d7fa0f4237078dd53c664494fec1b9fc6950c91dc00")
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    pinned(direct/"selector", test["SELECTOR"])
    pinned(direct/"bounded3", test["BOUNDED"])
    pinned(g3/"flat", ctx["AGENT"])

    def build(path, source_pin, flat_pin):
        source = pinned(path, source_pin)
        p = subprocess.run([g3/"flat", "assemble"], input=source, capture_output=True,
                           timeout=20, env={}, check=True)
        need(not p.stderr, "assembler diagnostics")
        return NativeHiaJsonImage(p.stdout, flat_pin)

    editor = build(here/"request_projection_edit.hepta", EDITOR, IMAGE)
    gate = build(here/"context_decision.hepta", ctx["SOURCE"], ctx["FLAT"])
    sha = build(root/"examples/hia_bootstrap/sha256_stream.hepta", HASH_SOURCE, HASH_FLAT)

    def digest(raw):
        state = ctypes.create_string_buffer(1184)
        need(not invoke(sha, b"\x00", 32, state)
             and not invoke(sha, b"\x01"+raw, 32, state), "stream")
        result = invoke(sha, b"\x02", 32, state)
        need(result == sha256(raw).digest(), "digest mismatch")
        return result

    raw = report_path.read_bytes()
    report = json.loads(raw)
    need(report["schema"] == "hepta.audit.native_mcp_projection.v1"
         and report["source_sha256"] == [test["SOURCE"], test["REWRITE"]]
         and report["flat_sha256"] == list(test["FLAT"]) and report["elf_sha256"] == list(test["OBJECT"])
         and report["projection_match"] is True and report["installation_changed"] is False,
         "different comparison")
    training, holdout = report["training_blocks"], report["holdout_blocks"]
    history, wall = report["adapter_history_ns"], report["wall_through_training_ns"]
    need(len(history) == 19 and len(training) == len(holdout) == 12, "measurements incomplete")
    for i in range(12):
        need(training[i]["order"] == holdout[i]["order"] == ("ABBA" if i % 2 == 0 else "BAAB"),
             "inconsistent order")
    # Rebuild the original decision for every measured comparison. The
    # report is data only. All executable inputs are independently pinned.
    for label, rows, forecast, reverse in (
        ("one_trace", training, report["training"]["messages"], False),
        ("sustained_forecast", training, 100_000_000, False),
        ("reverse_forecast", training, 100_000_000, True),
        ("holdout_projection", holdout, 100_000_000, False)):
        check = test["decide"](ctx, gate, history, rows, wall, forecast, reverse)
        need(report[label] == check, "different " + label)

    original = pinned(root/"examples/hia_bootstrap/mcp_sdk_request.hepta", test["SOURCE"])
    definitions = pinned(here/"mcp_sdk_request_words.hepta.inc", test["FRAGMENT"])
    payload = original + definitions
    binding = digest(payload)
    need(binding.hex() == PAIR, "unexpected editing inputs")

    def render(signal):
        return invoke(editor, b"HIAEDIT1"+signal+binding+payload, 319256)

    # Recheck both potential outcomes independently before selecting one.
    code = []
    for i, pin in enumerate((test["SOURCE"], test["REWRITE"])):
        emitted = render(word(i))
        need(digest(emitted).hex() == pin, "HIA edit mismatch")
        code.append(test["compile_image"](direct, emitted, i))
    rejected = 0
    for i in range(32):
        altered = bytearray(binding)
        altered[i] ^= 1
        need(not invoke(editor, b"HIAEDIT1"+word(1)+bytes(altered)+payload, 319256), "digest drift")
        rejected += 1
    for mode in (2, (1 << 64)-1):
        need(not render(word(mode)), "invalid policy")
        rejected += 1

    prepared = []
    for label, forecast in (("one_trace", report["training"]["messages"]),
                            ("sustained_forecast", 100_000_000)):
        words = [ctx["MAGIC"], wall, forecast, 1]
        for pair in history:
            words.extend(pair)
        for row in training:
            words.extend(row[key] for key in ("ab_a_ns", "ab_b_ns", "ba_a_ns", "ba_b_ns"))
        packet = struct.pack("<90Q", *words)
        need(digest(packet).hex() == report[label]["frame_sha256"], "timing identity")
        start = monotonic_ns()
        signal = invoke(gate, packet, 8)
        need(len(signal) == 8 and signal == word(ctx["reference"](words)), "policy signal")
        emitted = render(signal)
        index = int.from_bytes(signal, "little")
        need(digest(emitted).hex() == report["source_sha256"][index], "selected source mismatch")
        candidate = test["compile_image"](direct, emitted, index)
        need(candidate == code[index], "selected machine bytes differ")
        selected = NativeHiaJsonImage(candidate, test["FLAT"][index])
        prepared.append({"scenario": label, "gate_edit_build_and_map_ns": monotonic_ns()-start,
                         "source_sha256": report["source_sha256"][index], "flat_sha256": digest(candidate).hex(),
                         "signal": report[label]["signal"]})
    # The sustained scenario is always the final selection in this private
    # test process. No result can alter an installed profile.
    private = dict(images)
    private[test["ROLE"]] = selected
    rows, summary = test["capture"](sdk, names, private, "projection")
    subjects = [NativeHiaJsonImage(blob, pin) for blob, pin in zip(code, test["FLAT"])]
    observed = traffic(rows, subjects, test["Batch"])
    return {"schema": "hepta.audit.private_request_edit.v1",
            "comparison_sha256": digest(raw).hex(), "source_pair_sha256": PAIR, "editor_sha256": IMAGE,
            "editor_refusals": rejected, "scenarios": prepared, "new_sdk_capture": summary,
            "traffic": observed, "installation_changed": False, "worker_started": False,
            "scope": "New private workload after the sustained signal. Categories use independent "
                     "paired projection timings. This is not a public rollout decision."}


if __name__ == "__main__":
    need(len(sys.argv) == 6, "supply ROOT DIRECT CONTROLLER_FLAT G3_DIRECTORY WORKLOAD_REPORT")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
