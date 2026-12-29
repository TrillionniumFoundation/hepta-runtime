# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay two archived request projections through HIA integer accounting.

This reads the original recorded intervals. It does not rerun the benchmark,
apply an edit or issue an adoption request. The separate --counterfactual
mode adds explicitly hypothetical charges to the same two observations.
"""
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from time import monotonic_ns

SOURCE = "4dd555403a42431b09ab7046731fbbfc5b365d4e4301bb84e76b08494f805ab4"
IMAGE = "17da3e4131d765a9c37891c042cd2e426c677262dbd578054a7c1a129b8588cc"
G3 = "c0741c1214d58e4af2bcb2dbb51027585c329ae61f0689162f8a89982cca20f0"
SHA_SOURCE = "8ec4824c04a47fb1594bd202674c1b39714486d58b531beb830f9a84836472b6"
SHA_IMAGE = "8d5827ea98ef546f19df2cd4c2a24ebcdd9a106a41e4ff24d40aafcb1f685ad0"
REPORTS = (
    ("hia_scan_horizon.json", "50b58f4e91e23b5955a7a2aa3ec6cba79a12276fe92b0bf07fcf62edc41cefac"),
    ("hia_scan_repeat.json", "1d1fe08c37b61d4b2396fa20a25eeb23d00fd32c327a50b40ec0fbc60e5f4366"),
)
BLOCK = 32768
COUNT = 32 * BLOCK
COLD, KEEP, POSITIVE, WOULD_KEEP, WOULD_CLEAR, INCOMPLETE, UNOBSERVED = range(1, 8)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path, expected):
    need(path.is_file() and not path.is_symlink(), "missing " + path.name)
    raw = path.read_bytes()
    need(sha256(raw).hexdigest() == expected, "changed " + path.name)
    return raw


def checksum(image, raw):
    result = ctypes.create_string_buffer(32)
    work = ctypes.create_string_buffer(1184)
    for data, width in [(b"\x00", 0), (b"\x01"+raw, 0), (b"\x02", 32)]:
        source = ctypes.create_string_buffer(data)
        n = image._checked_default_entry(source, len(data), result, 32, work, len(work))
        need(n == width and source.raw == data+b"\0", "native SHA owner")
    need(result.raw == sha256(raw).digest(), "different report digest")
    return result.raw


def reference(raw):
    record = json.loads(raw)
    summary = record["accounting"]
    phases = record["phase_ns"]
    wall = record["wall_ns"]
    totals = {"A": 0, "B": 0}
    prefix = []
    ab = ba = 0
    for i, row in enumerate(record["observations"]):
        order = ("ABBA", "BAAB")[i % 2]
        need(row["order"] == order and row["block"] == i+1, "block order")
        values = row["arm_ns"]
        for label, value in zip(order, values, strict=True):
            totals[label] += value
        for j in (0, 2):
            if order[j] == "A":
                ab += values[j] - values[j+1]
            else:
                ba += values[j+1] - values[j]
        prefix.append((totals["A"], totals["B"]))
    need(len(prefix) == 32, "block count")
    a, b = prefix[-1]
    outer = wall - sum(phases.values())
    internal = phases["holdout_blocks"] - a - b
    fixed = outer + internal + sum(t for name, t in phases.items() if name != "holdout_blocks")
    gains = [before - after - fixed for before, after in prefix]
    crossing = BLOCK * next(i for i, gain in enumerate(gains, 1) if gain > 0)
    need(outer >= 0 and internal >= 0 and fixed == wall - a - b
         and ab + ba == a - b and summary["net_saving_ns"] == gains[-1]
         and summary["prefix_net_after_full_charge_ns"] == gains
         and summary["first_remaining_positive_through_end_calls"] == crossing,
         "published aggregate discrepancy")
    return dict(wall_ns=wall, baseline_ns=a, rewrite_ns=b, full_fixed_ns=fixed,
                outer_ns=outer, within_blocks_ns=internal, ab_saving_ns=ab, ba_saving_ns=ba,
                first_positive_calls=crossing, prefix=prefix, phases_ns=phases)


def packet(mode, count, extra, hashes, reports):
    need(len(hashes) == len(reports) and len(reports) in (0, 2), "trial pair required")
    header = b"HIANET01" + struct.pack("<4Q", mode, count, extra, len(reports))
    if not reports:
        return header
    return header + struct.pack("<2Q", *map(len, reports)) + b"".join(hashes) + b"".join(reports)


def execute(reader, raw, *, capacity=224, work_size=704):
    source = ctypes.create_string_buffer(raw)
    out = ctypes.create_string_buffer(b"\xa5" * 256, 256)
    work = ctypes.create_string_buffer(b"\xa5" * 736, 736)
    n = reader._checked_default_entry(source, len(raw), out, capacity, work, work_size)
    need(n in (0, 32, 224) and n <= capacity and source.raw == raw+b"\0"
         and out[n:] == b"\xa5"*(256-n) and work[work_size:] == b"\xa5"*(736-work_size),
         "reader ownership")
    return struct.unpack("<%dQ" % (n//8), out[:n])


def refusals(reader, raw, reports):
    controls = []

    def reject(name, trial=raw, **opts):
        need(not execute(reader, trial, **opts), "accepted " + name)
        controls.append(name)

    def word(name, offset, value):
        reject(name, raw[:offset]+struct.pack("<Q", value)+raw[offset+8:])

    for label, offset, value in (("mixed_scope_fee", 24, 1), ("empty_counterfactual", 8, 1),
                                 ("unknown_scope", 8, 3), ("missing_trial", 32, 1),
                                 ("forecast_beyond_window", 16, COUNT+1)):
        word(label, offset, value)
    reject("unmatched_digest", raw[:56]+bytes(32)+raw[88:])
    reject("missing_repeat", raw[:-len(reports[1])])
    reject("truncated", raw[:-1])
    reject("short_output", capacity=223)
    reject("short_scratch", work_size=703)
    reject("duplicate_trial", raw[:120]+reports[0]*2)

    # Also require the HIA arithmetic itself to reject inconsistent timing
    # bytes when given the old digest fields. These are test packets only.
    def alter(name, index, before, after):
        need(len(before) == len(after) and before != after, "mutation shape")
        original = reports[index]
        modified = original.replace(before, after, 1)
        need(original != modified, "missing test field")
        reject(name, raw[:120]+(reports[0]+modified if index else modified+reports[1]))

    for i, report in enumerate(reports):
        item = json.loads(report)
        for name, t in (("child_wall", item["wall_ns"]),
                        ("setup", item["phase_ns"]["setup_assembly_and_proof"]),
                        ("block_time", item["observations"][15]["arm_ns"][1]),
                        ("restore", item["phase_ns"]["private_restore"]),
                        ("fixed_bill", item["accounting"]["full_fixed_trial_ns"])):
            alter(name+"_"+str(i), i, str(t).encode(), str(t+1).encode())
        alter("order_"+str(i), i, b'"block": 1, "order": "ABBA"', b'"block": 1, "order": "BAAB"')
    return controls

def main(root, direct, g3, *, hypothetical):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    started = monotonic_ns()
    here = Path(__file__).resolve().parent
    pinned(root/"hepta/hia_json_preflight_native.py",
           "d5c3cefcaf95d90369bb77f1b96bf0cfde2579831ee9c1224e0d695768e50dff")
    sys.path.insert(0, str(root))
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    pinned(g3/"flat", G3)
    source = pinned(here/"net_evidence.hepta", SOURCE)
    built = subprocess.run([g3/"flat", "assemble"], input=source, capture_output=True,
                           timeout=90, check=True, env={})
    need(not built.stderr and sha256(built.stdout).hexdigest() == IMAGE, "assembly identity")
    reader = NativeHiaJsonImage(built.stdout, IMAGE)
    # No prior report has been read at this point. Forecast alone has no value.
    cold = execute(reader, packet(0, COUNT, 0, (), ()))
    need(cold == (COLD, 0, COUNT, 0), "missing cold-start retention")
    pinned(root/"examples/hia_bootstrap/sha256_stream.hepta", SHA_SOURCE)
    owner = NativeHiaJsonImage(pinned(direct/"sha256_stream.raw", SHA_IMAGE), SHA_IMAGE)
    reports = [pinned(here/name, expected) for name, expected in REPORTS]
    hashes = [checksum(owner, raw) for raw in reports]
    records = [reference(raw) for raw in reports]

    def decide(count, *, mode=0, fee=0):
        words = execute(reader, packet(mode, count, fee, hashes, reports))
        need(len(words) == 28 and words[1:4] == (mode, count, fee), "decision frame")
        valid = count > 0 and count % BLOCK == 0
        nets = []
        for i, row in enumerate(records):
            start = 4 + 12*i
            summary = tuple(row[name] for name in ("wall_ns", "baseline_ns", "rewrite_ns",
                "full_fixed_ns", "outer_ns", "within_blocks_ns", "ab_saving_ns", "ba_saving_ns",
                "first_positive_calls"))
            measured = row["prefix"][count//BLOCK-1] if valid else (0, 0)
            need(words[start:start+12] == summary + measured + (32,), "trial receipt")
            if valid:
                nets.append(words[start+9] - words[start+10] - words[start+3] - fee)
        if mode == 2:
            expected = INCOMPLETE
        elif not valid:
            expected = UNOBSERVED
        elif mode == 1:
            expected = WOULD_CLEAR if min(nets) > 0 else WOULD_KEEP
        else:
            expected = POSITIVE if min(nets) > 0 else KEEP
        need(words[0] == expected, "decision differs from both exact trial bills")
        return words[0], nets

    info = dict(source_sha256=SOURCE, image_sha256=IMAGE, image_bytes=len(built.stdout),
                sha_owner_sha256=SHA_IMAGE, original_sha256=[v.hex() for v in hashes],
                calls_per_image=COUNT, production_authority=False, installation_changed=False)
    if hypothetical:
        # Add exactly one hypothetical charge to each independent trial.
        # No altered reports are written or combined with the measured series.
        limit = min(row["baseline_ns"]-row["rewrite_ns"]-row["full_fixed_ns"] for row in records)
        contrasts = []
        for amount in (1, limit-1, limit, limit+1, 5000000000):
            signal, values = decide(COUNT, mode=1, fee=amount)
            contrasts.append(dict(hypothetical_charge_per_trial_ns=amount, code=signal,
                                  hypothetical_net_ns=values))
        return dict(info, schema="hepta.audit.net_evidence.counterfactual.v1",
                    empirical_cost_observation=False, contrasts=contrasts,
                    scope="Additional hypothetical time per archived child trial. No new measurements.")

    prefix = []
    for count in range(BLOCK, COUNT+1, BLOCK):
        signal, values = decide(count)
        prefix.append(dict(calls_per_image=count, code=signal, charged_net_ns=values))
    first_both = next(row["calls_per_image"] for row in prefix if row["code"] == POSITIVE)
    unsupported = {str(n): decide(n)[0] for n in (0, 1, 44, 553542, first_both-1, COUNT-1)}
    strict = decide(COUNT, mode=2)[0]
    negative = refusals(reader, packet(0, COUNT, 0, hashes, reports), reports)
    need(decide(COUNT)[1] == prefix[-1]["charged_net_ns"], "recheck after controls")
    bills = [{k: v for k, v in row.items() if k != "prefix"} for row in records]
    return dict(info, schema="hepta.audit.net_evidence.measured.v1", trial_bills=bills,
                observed_prefixes=prefix, cold_start_code=cold[0], unobserved_code=unsupported,
                first_positive_in_both=first_both, incomplete_external_cost_code=strict,
                refusals=negative, separate_reader_wall_ns=monotonic_ns()-started,
                scope="Archived child windows for request projection only. Prior work, human and model "
                      "development, the parent process and this replay are outside those windows.")


if __name__ == "__main__":
    args = sys.argv[1:]
    hypothetical = args[:1] == ["--counterfactual"]
    if hypothetical:
        args = args[1:]
    need(len(args) == 3, "supply [--counterfactual] ROOT DIRECT G3")
    result = main(*(Path(s).resolve(strict=True) for s in args), hypothetical=hypothetical)
    print(json.dumps(result, sort_keys=True))
