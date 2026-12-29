# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reconcile actual consumer timings through HIA, without a usage forecast."""
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path, expected):
    data = path.read_bytes()
    need(sha256(data).hexdigest() == expected, "different " + path.name)
    return data


def main(root, agent, consumers, forecast):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    before = json.loads(pinned(forecast, "3c12e9f5179ac9a517b0daa01d49c62aff11ce536a153a00760baaa22f4c9a23"))
    actual = json.loads(pinned(consumers, "d609830f4d3ae056a1e04499645c6bc5a2e50d7f49ba6f70c4704468f4f9f7cc"))
    need([actual["artifact_sha256"][key] for key in "AB"] == before["images_sha256"]
         and actual["baseline_restored"] and actual["reopens"] == 3 and len(actual["calls"]) == 16,
         "consumer subjects")
    pinned(root/"hepta/hia_json_preflight_native.py",
           "d5c3cefcaf95d90369bb77f1b96bf0cfde2579831ee9c1224e0d695768e50dff")
    pinned(agent, "c0741c1214d58e4af2bcb2dbb51027585c329ae61f0689162f8a89982cca20f0")
    source = pinned(Path(__file__).with_name("consumer_costs.hepta"),
                    "c896172d2a98bd4a645917418a1ab548e103b8df5256ea0758073036ab0d18bb")
    run = subprocess.run([agent, "assemble"], input=source, env={}, capture_output=True, timeout=20, check=True)
    need(not run.stderr, "unexpected assembler diagnostics")
    sys.path.insert(0, str(root))
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    image = NativeHiaJsonImage(run.stdout, "1ee93e93d3262cbcca712e75450b240b2f98e89dcf9efe723d3ef3702e3ae937")
    words = [int.from_bytes(b"HIAUSE01", "little"), actual["wall_through_cleanup_ns"],
             actual["update_ns"], actual["rollback_ns"]]
    savings = []
    for i, row in enumerate(actual["calls"]):
        need(row["order"] == ("ABBA" if i % 2 == 0 else "BAAB")
             and row["phase"] == ("rewrite_active" if i < 8 else "baseline_restored"),
             "different block order")
        a, b, c, d = row["wall_ns"]
        balanced = (a, b, d, c) if i % 2 == 0 else (b, a, c, d)
        words.extend(balanced)
        savings.append(sum(balanced[::2]) - sum(balanced[1::2]))

    def check(values):
        packet = struct.pack("<68Q", *values)
        data = ctypes.create_string_buffer(packet)
        out, work = ctypes.create_string_buffer(64), ctypes.create_string_buffer(8)
        n = image._checked_default_entry(data, len(packet), out, 64, work, 8)
        need(data.raw == packet+b"\0", "changed input")
        if (values[0] != words[0] or min(values[1:]) <= 0 or max(values[1:]) > 10**12
                or values[1] < sum(values[2:])):
            need(n == 0 and out.raw == bytes(64), "invalid accounting produced a result")
            return None
        a, b = sum(values[4::2]), sum(values[5::2])
        wins = sum(values[i]+values[i+2] > values[i+1]+values[i+3] for i in range(4, 68, 4))
        other = values[1]-a-b
        net = [a-b, a-b-values[2], a-b-sum(values[2:4]), a-b-other]
        expected = (a, b, other, wins, *(int(amount > 0) for amount in net))
        need(n == 64 and struct.unpack("<8Q", out.raw) == expected, "accounting discrepancy")
        return expected, net

    summary, net = check(words)
    record = actual["accounting"]
    need(list(summary[:3]) == [record[k] for k in
         ("original_call_ns", "rewrite_call_ns", "other_trial_wall_ns")]
         and net[3] == record["difference_after_other_trial_time_ns"], "different consumer accounting")
    invalid = 0
    for i in range(68):
        for value in (0, 1, 1000000, 10**12, 10**12+1):
            change = words.copy()
            change[i] = value
            invalid += int(check(change) is None)
    need(invalid == 207, "control inventory")
    return {"schema": "hepta.audit.consumer_cost_replay.v1",
            "paired_uses_per_image": 32, "blocks": 16, "gross_winning_blocks": summary[3],
            "gross_interval_per_use_ns": [sorted(savings)[3]/2, sorted(savings)[12]/2],
            "raw_saving_ns": net[0], "after_update_only_ns": net[1],
            "after_update_and_rollback_ns": net[2], "after_remaining_trial_time_ns": net[3],
            "positive_by_scope": list(summary[4:]), "controls": 340, "invalid_controls": invalid,
            "changes_allowed": False, "scope": "Alternative accounting scopes on one actual trial. "
                     "The update-only comparison excludes the real rollback and other overhead."}


if __name__ == "__main__":
    need(len(sys.argv) == 5, "supply ROOT G3_FLAT CONSUMERS_JSON DECISION_JSON")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
