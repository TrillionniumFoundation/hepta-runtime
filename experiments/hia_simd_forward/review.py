# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent timing decoder, frozen policy reference and native receipt comparison."""
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import itertools
import json
import os
from pathlib import Path
import resource
from statistics import median
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
NAMES = ["mix", "exchange", "logic", "saturate", "z"]
MODES = ["batch", "batch_close"]
LAYOUTS = ["base", "offset", "small", "tail15"]
LENGTHS = [131072, 131072, 2051, 131087]
IDS = [1, 5, 6, 9]
METHODS = ["hia", "cpp", "rust", "u2", "u4"]
ORDER = list(itertools.product(NAMES, MODES, LAYOUTS))
TITLE = "name,mode,layout,group,rotation,position,method,seed,answers,taken,ops,count,ns"
LIMIT = (1 << 32)-1
PRIOR = "2ed42f9855c288b5473df7f4e3607f1f6939b12989e1021bb04d717c1e5f969f"


def check(ok):
    if not ok:
        raise ValueError("timing evidence mismatch")


def h(b):
    return sha256(b).hexdigest()


def xor(x):
    x ^= (x << 13) & LIMIT
    x ^= x >> 17
    return x ^ ((x << 5) & LIMIT)


def numerical(seed, index, close):
    result, signature, taken = {}, 0x21ad4b85, 0
    for n in range(1, 131088):
        a = xor(seed)
        b = xor(a)
        c = xor(b)
        d = xor(c)
        e = xor(d)
        seed = xor(e)
        if close:
            a, b, c, d, e = a % 1024, a % 1024 + 1, c % 32, c % 32 + 1, 0
        if index == 0:
            taken += (a < b)
            v = a*b if a < b else a ^ b
        elif index == 1:
            taken += c % 2
            v = (a, b)[c % 2]
        elif index == 2:
            mask = (d & ~c) | e
            alt = mask ^ seed
            product = (a+b)*alt
            normal = c < d and (e <= seed or seed < a)
            taken += normal
            v = (alt if b == c else product) if normal else (product-d if a == b else mask)
        elif index == 3:
            taken += a+b > LIMIT
            v = min(a+b, LIMIT)
        else:
            v = a*65537+b
        signature = (signature ^ v)*16777619 & LIMIT
        if n in (2051, 131072, 131087):
            result[n] = signature, taken
    return result


def decode(path, rec, seen, full, out):
    packed = b64decode(b"".join(path.read_bytes().splitlines()), validate=True)
    check(len(packed) == 30524 and h(packed) == rec["raw"] and h(packed[:284]) == rec["seeds"])
    values = struct.unpack("<71I", packed[:284])
    check(len(set(values)) == 71 and not set(values) & seen)
    seen.update(values)
    state = values[0]

    def shuffle(items):
        nonlocal state
        for stop in range(len(items), 1, -1):
            state = xor(state)
            at = state % stop
            items[stop-1], items[at] = items[at], items[stop-1]

    offset = 284
    sequence, csv = ORDER.copy(), [TITLE]
    groups = {k: [] for k in ORDER}
    fingerprints = {}
    for g in range(-1, 7):
        shuffle(sequence)
        for key in sequence:
            order = METHODS.copy()
            shuffle(order)
            if g == -1:
                continue
            name, mode, layout = key
            f, m = NAMES.index(name), MODES.index(mode)
            length = LENGTHS[LAYOUTS.index(layout)]
            seed = values[1+10*g+2*f+m]
            signature, taken, *ns = struct.unpack_from("<27I", packed, offset)
            offset += 108
            check(0 <= taken <= length and min(ns) > 0 and max(ns) <= 10**9)
            if full and seed not in fingerprints:
                fingerprints[seed] = numerical(seed, f, m)
            table = fingerprints.setdefault(seed, {})
            check(table.setdefault(length, (signature, taken)) == (signature, taken))
            for r in range(5):
                for p in range(5):
                    method = order[(p+r) % 5]
                    csv.append(f"{name},{mode},{layout},{g},{r},{p},{method},{seed:08x},{signature:08x},"
                               f"{taken},{length},64,{ns[5*r+p]}")
            groups[key].append([median(ns[5*r+((order.index(method)-r) % 5)] for r in range(5))
                                for method in METHODS])
    raw = ("\n".join(csv)+"\n").encode()
    check(len(csv) == 7001 and offset == len(packed) and h(raw) == rec["csv"] and len(raw) == rec["bytes"])
    write(out/(path.stem+".csv"), raw)
    return groups


def write(path, body):
    with path.open("xb") as f:
        f.write(body)


def interval(ratios):
    check(len(ratios) == 14)
    ordered = sorted(ratios)
    return dict(median=round(median(ratios), 7), lo=round(ordered[2], 7), hi=round(ordered[11], 7),
                first=round(median(ratios[:7]), 7), second=round(median(ratios[7:]), 7),
                under=sum(x < 1 for x in ratios), ties=ratios.count(1))


def selector(key, rows, chosen, plans):
    f, m, l = NAMES.index(key[0]), MODES.index(key[1]), LAYOUTS.index(key[2])
    profile = [5, 13, f+1, m+1, IDS[l], LENGTHS[l]]
    header = [*profile, 3, 512, 200, 31, 64, 2, 2, *profile, 0]
    frame = bytearray(struct.pack("<8s20Q8sQQ", b"HIAGAT02", *header, b"HIAVEC01", 0, 0))
    for i, row in enumerate(rows):
        frame.extend(struct.pack("<6Q", i, *row))
    frame.extend(plans[key[0]].encode())
    train = rows[:7] + rows[14:21]
    hold = rows[7:14] + rows[21:]
    sums = [sum(r[j] for r in train) for j in (3, 4)]
    check(chosen == (4 if sums[1] < sums[0] else 2))
    wins, ticks = [], []
    for section in (train, hold):
        for j in (3, 4):
            wins.append(sum((r[j]+84)*50 <= min(r[:3])*49 for r in section))
            ticks.append(sum(min(*r[:3], r[j]) >= 4200 for r in section))
    idx = int(chosen == 4)
    reason = 0
    for i in (idx, idx+2):
        if ticks[i] != 14 or wins[i] != 14:
            reason = 2+(i//2)*2+int(ticks[i] == 14)
            break
    endorsed = 1 if reason else chosen
    costs = [(64,108), (60,100), (176,332), (56,92), (56,92)][f]
    receipt = [chosen, endorsed, reason, 2, 14, 3, 512, *wins, *ticks, *costs, *sums,
               *profile, 64, 2, 31, 200, 0]
    plan = plans[key[0]]
    if endorsed != 1:
        plan = plan.replace("hia_batch_", f"u{endorsed}_batch_")
    result = struct.pack("<8s30Q8s", b"HIAGRC02", *receipt, b"HIAVEC01")+plan.encode()
    return frame, result, dict(frozen=chosen, returned=endorsed, reason=reason, passing=wins, floor=ticks,
                               trainingNs=sums, holdout=hold, frame=h(frame), receipt=h(result))


def native(program, stamp, frame, expected):
    def bound():
        for k, n in ((resource.RLIMIT_CPU, 5), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
            resource.setrlimit(k, (n, n))
    check(h(program.read_bytes()) == stamp and not program.is_symlink())
    p = subprocess.run([str(program)], input=frame, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env={}, timeout=8, preexec_fn=bound)
    check(p.returncode == 0 and not p.stderr and p.stdout == expected)


def analyze(src, out, full=False, program=None):
    frozen = (HERE/"freeze.json").read_bytes()
    check(h(frozen) == PRIOR)
    for name, meta in json.loads(frozen).items():
        check(h((HERE/name).read_bytes()) == meta["sha256"])
    signature = json.loads((HERE/"bindings.json").read_bytes())
    plans = (HERE.parent/"hia_arm64_neon"/"plans.json").read_bytes()
    check(h(plans) == "d01d4404b2832e44f3626133d3cead35016e455476f86cc30a3c3ac44fcdb340")
    plans = json.loads(plans)
    training = (src/"train.json").read_bytes()
    records = json.loads(training), json.loads((src/"hold.json").read_bytes())
    check(records[1]["frozen"] == h(training))
    seeds = {0, 0xd27a8b45}
    for f, m, g in itertools.product(range(5), range(2), range(-1, 14)):
        seeds.add((0x8b5ad4cf ^ (0x9e3779b9*(f+1)) ^ (0x614f19b3*(g+2)) ^ (0xa9e7cf43*m)) & LIMIT)
    data = {}
    out.mkdir(mode=0o700)
    for stage, record in zip(("train", "hold"), records):
        check(record["stage"] == stage and record["bindings"] == h((HERE/"bindings.json").read_bytes()))
        check(record["authority"] == h((HERE/"capture.py").read_bytes()))
        for i in range(2):
            phase = stage + str(i)
            obs = record["samples"][phase]
            check(obs["log"].endswith("boundary_cases=7020 boundary_calls=35100\n"))
            data[phase] = decode(src/(phase+".b64"), obs, seeds, full, out)
    cases = {}
    ids = sha256()
    reasons, widths = Counter(), Counter()
    groups = {k: [] for k in ["all", *LAYOUTS, *NAMES]}
    for key in ORDER:
        rows = sum((data[k][key] for k in ("train0", "hold0", "train1", "hold1")), [])
        choice = records[0]["widths"]["/".join(key)]
        frame, receipt, detail = selector(key, rows, choice, plans)
        if program:
            native(program, signature["selectorExecutable"], frame, receipt)
        ids.update(frame)
        ids.update(receipt)
        widths[choice] += 1
        reasons[detail["reason"]] += 1
        methods = dict(hia=0, u2=3, u4=4, frozen=3+int(choice==4),
                       returned={1:0,2:3,4:4}[detail["returned"]])
        ratios = {}
        for label, col in methods.items():
            for other, j in (("rust", 2), ("cpp", 1), ("hia", 0)):
                ratios[label+"/"+other] = [row[col]/row[j] for row in detail["holdout"]]
        for name in ("all", key[0], key[2]):
            groups[name].append(ratios)
        detail["intervals"] = {k: interval(v) for k, v in ratios.items()}
        cases["/".join(key)] = detail
    macro = {}
    for key, items in groups.items():
        macro[key] = {label: interval([median(v[label][i] for v in items) for i in range(14)])
                      for label in items[0]}
    summary = dict(cases=40, timedBlocks=28000, timedCalls=1792000, boundaryCalls=140400,
                   samples=280, frozen=h(training), widths=widths, reasons=reasons,
                   frameReceiptSHA256=ids.hexdigest(), macro=macro["all"])
    write(out/"details.json", (json.dumps(dict(cases=cases, macro=macro), sort_keys=True, indent=2)+"\n").encode())
    return summary


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--numbers", action="store_true")
    parser.add_argument("--gate", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.source, args.output, args.numbers, args.gate and args.gate.absolute()),
                     sort_keys=True, indent=2))
