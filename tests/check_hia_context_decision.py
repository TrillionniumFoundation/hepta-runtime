# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare a native HIA decision rule to independently sorted Python ranks.

Run with -IB ROOT G3_FLAT and optionally the SDK decision JSON report.
All native code is built from the pinned local fixture. The timing report
supplies numbers only. The script has no slot, Worker or rollout interface.
"""
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys


SOURCE = "90dba95a410c0002700f08863e4b105573d6a2a92fa5082a8992b7d392e127c4"
FLAT = "1b921b5ab73643c36c8850964ed811141b1c33197e3ade19f81174a243d780da"
AGENT = "c0741c1214d58e4af2bcb2dbb51027585c329ae61f0689162f8a89982cca20f0"
ADAPTER = "d5c3cefcaf95d90369bb77f1b96bf0cfde2579831ee9c1224e0d695768e50dff"
MAGIC = int.from_bytes(b"HIACTX01", "little")
INVALID = -1


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def pinned(path, expected):
    data = path.read_bytes()
    need(digest(data) == expected, "fixture drift " + path.name)
    return data


def reference(words):
    """Independent rank formulation, with unbounded Python integers."""
    if (len(words) != 90 or words[0] != MAGIC or words[3] != 1
            or min(words[1:]) <= 0 or words[2] > 10**9
            or max(words[1:42]) > 10**12 or max(words[42:]) > 4*10**9
            or words[1] <= sum(words[4:])):
        return INVALID
    cost = words[1] + 2 * (max(words[4:42:2]) + max(words[5:42:2]))
    ab, ba = [], []
    for offset in range(42, 90, 4):
        a, b, c, d = words[offset:offset+4]
        ab.append(a-b)
        ba.append(c-d)
    low = sorted(x+y for x, y in zip(ab, ba))[2]
    return int(low * words[2] > cost * 2048 and sorted(ab)[5] > 0 and sorted(ba)[5] > 0)


def frame(report):
    need(report["schema"] == "hepta.audit.native_sdk_decision.v1"
         and report["inputs"] == [0, 1, 2, 127, 128, 248, 249, 255]
         and report["repetitions"] == 128 and report["warmup"] == 16
         and report["trial_cost_scope_complete"] is True and report["trial_model_calls"] == 0
         and report["forecast_calls"] == 10**9 and report["restored_baseline"] is True
         and report["strict_refusal"] == "E_HIA_COST_INCOMPLETE"
         and report["decision"]["public_decision"] == "keep_baseline", "different SDK trial")
    need(len(report["history"]) == 19 and len(report["blocks"]) == 12, "incomplete timings")
    words = [MAGIC, report["wall_through_cleanup_ns"], report["forecast_calls"], 1]
    for row in report["history"]:
        words.extend([row["adopt_ns"], row["rollback_ns"]])
    for index, row in enumerate(report["blocks"]):
        need(row["order"] == ("ABBA" if index % 2 == 0 else "BAAB"), "unexpected order")
        words.extend(row[key] for key in ("ab_a_ns", "ab_b_ns", "ba_a_ns", "ba_b_ns"))
    need(all(type(x) is int and 0 <= x < 1 << 64 for x in words), "expected unsigned integers")
    return words


def controls(check):
    # The history maxima sum to 50. The per-call saving is exactly 1 ns.
    # Cost is 100000100 ns, so 100000101 is the first positive forecast.
    example = [MAGIC, 100000000, 100000101, 1] + [30, 20]*19 + [2048, 1024, 2048, 1024]*12
    need(check(example) == 1, "positive control")
    for index in range(90):
        for value in (0, 1, 100000100, 1000000001, 4000000000, 4000000001,
                      1000000000000, 1000000000001, (1 << 64)-1):
            row = example.copy()
            row[index] = value
            check(row)
    for left in range(13):
        for right in range(13):
            for rotation in range(13):
                row = example.copy()
                for i in range(left):
                    row[43+i*4] = 2048
                for i in range(right):
                    row[45+((i+rotation) % 12)*4] = 2048
                check(row)
    seed = 117

    def draw():
        nonlocal seed
        seed = (seed * 1664525 + 1013904223) & 0xffffffff
        return seed

    for _ in range(2048):
        row = example.copy()
        for index in range(4, 42):
            row[index] = 1 + draw() % 100000
        for index in range(42, 90):
            row[index] = 1 + draw() % 800000 + (0 if index % 2 else draw() % 500000)
        row[1] = 100000000 + draw() % 50000000
        row[2] = 1 + draw() % 4000000
        check(row)
    for size in range(8):
        check(example, capacity=size)
    for missing in range(1, 721):
        check(example, missing=missing)


def main(root, agent, report_path=None):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    source = pinned(Path(__file__).with_name("context_decision.hepta"), SOURCE)
    pinned(agent, AGENT)
    pinned(root/"hepta/hia_json_preflight_native.py", ADAPTER)
    sys.path.insert(0, str(root))
    from hepta.hia_json_preflight_native import NativeHiaJsonImage

    def build():
        run = subprocess.run([agent, "assemble"], input=source, capture_output=True, env={}, timeout=20)
        need(run.returncode == 0 and not run.stderr and digest(run.stdout) == FLAT, "different flat image")
        return run.stdout

    code = build()
    need(code == build(), "assembly drift")
    image = NativeHiaJsonImage(code, FLAT)
    counts = [0, 0, 0]

    def check(words, capacity=8, missing=0):
        raw = struct.pack("<90Q", *words)[:720-missing]
        expected = INVALID if capacity < 8 or missing else reference(words)
        request = ctypes.create_string_buffer(raw)
        output = ctypes.create_string_buffer(b"\xff" * 16, 16)
        work = ctypes.create_string_buffer(8)
        length = image._checked_default_entry(request, len(raw), output, capacity, work, 8)
        need(request.raw == raw + b"\x00" and work.raw == bytes(8), "changed input or scratch")
        if expected == INVALID:
            need(length == 0 and output.raw == b"\xff"*16, "invalid frame produced output")
        else:
            need(length == 8 and output.raw == struct.pack("<Q", expected) + b"\xff"*8,
                 "native decision differs from independently sorted ranks")
        counts[expected+1] += 1
        return expected

    controls(check)
    need(counts == [1444, 3457, 883], "control count")
    result = {"schema": "hepta.audit.hia_context_decision.v1", "agent_sha256": AGENT,
              "source_sha256": SOURCE, "flat_sha256": FLAT, "flat_bytes": len(code), "assemblies": 2,
              "controls": {"invalid": counts[0], "keep": counts[1], "consider": counts[2]},
              "control_cases": sum(counts), "trial": None, "slot_changed": False}
    if report_path:
        raw = report_path.read_bytes()
        report = json.loads(raw)
        words = frame(report)
        answer = check(words)
        need(answer != INVALID, "timing report exceeds HIA profile, keep baseline")
        signal = "consider_rewrite" if answer else "keep_baseline"
        need(signal == report["decision"]["forecast"]["signal"], "SDK forecast mismatch")
        words[2] = 1
        need(check(words) == 0 and report["decision"]["one_call"]["signal"] == "keep_baseline",
             "one-call horizon")
        words[3] = 0
        need(check(words) == INVALID, "incomplete economics")
        result["trial"] = {"report_sha256": digest(raw), "forecast": signal, "one_call": "keep_baseline",
                           "unknown_cost": "invalid", "public_decision": "keep_baseline"}
    return result


if __name__ == "__main__":
    need(len(sys.argv) in (3, 4), "supply ROOT G3_FLAT [SDK_DECISION_JSON]")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
