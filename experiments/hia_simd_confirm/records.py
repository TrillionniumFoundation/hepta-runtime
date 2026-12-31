# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed evidence decoder, independent Z arithmetic and native HIA order decision."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import resource
import runpy
from statistics import median
import struct
import subprocess

HERE = Path(__file__).resolve().parent
PIN = "f4d4cb512509c166ed48f2e0a6157b5528becde040463aca9f00452f0139c38c"


def h(b):
    return sha256(b).hexdigest()


def need(ok):
    if not ok:
        raise ValueError("confirmation mismatch")


def save(path, body):
    with path.open("xb") as f:
        f.write(body)


def checked(path, expected):
    data = path.read_bytes()
    need(not path.is_symlink() and h(data) == expected)
    return data


def dump(rec):
    return (json.dumps(rec, sort_keys=True, indent=2)+"\n").encode("ascii")


POLICY = json.loads(checked(HERE/"protocol.json", PIN))
for file, key in POLICY["fixed"].items():
    checked(HERE/file, key)
MODEL = HERE.parent/"hia_simd_forward"/"review.py"
checked(MODEL, POLICY["forward"])
LIB = runpy.run_path(str(MODEL))
PLAN = json.loads(checked(HERE.parent/"hia_arm64_neon"/"plans.json", POLICY["plans"]))["z"]
ROLES = POLICY["heldRoles"]
LAYOUTS = POLICY["layouts"]
MODES = ["edges", "ramp"]
CELLS = [f"{m}/c{i+1}" for m in MODES for i in range(len(LAYOUTS))]
TAGS = {1: "hia", 2: "x4", 4: "y4"}
MASK = (1 << 32)-1


def history():
    used = {0, 0xd27a8b45}
    for f in range(5):
        for m in range(2):
            for g in range(-1, 14):
                used.add((0x8b5ad4cf ^ (0x9e3779b9*(f+1)) ^ (0x614f19b3*(g+2)) ^ (m*0xa9e7cf43)) & MASK)
    for file, (count, stamp) in POLICY["prior"].items():
        used.update(struct.unpack_from(f"<{count}I", b64decode(checked(HERE.parent/file, stamp))))
    return used


def limits():
    for k, n in ((resource.RLIMIT_CPU, 60), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(k, (n, n))


def run(program, key, payload, reject=False):
    checked(program, key)
    p = subprocess.run([str(program)], input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env={}, preexec_fn=limits, timeout=75 if key != POLICY["gate"] else 6)
    checked(program, key)
    need(p.returncode == (75 if reject else 0))
    return p


def profile(cell):
    m, k = divmod(CELLS.index(cell), 9)
    return [5, 13, 5, m+3, k+1, LAYOUTS[k][0]]


def numbers(seed, mode):
    xor, sig, state = LIB["xor"], 0x21ad4b85, seed
    starts = {v[0] for v in LAYOUTS}
    ans = {}
    for i in range(max(starts)):
        if mode == "edges":
            a = xor(state)
            b = xor(a)
            state = xor(xor(xor(xor(b))))
            if i % 8 == 0:
                a = MASK
            if i % 8 == 1:
                b = 0
        else:
            a = (seed+3*i) & MASK
            b = ((seed ^ 0xa5a5a5a5)-7*i) & MASK
        sig = (sig ^ ((65537*a+b) & MASK))*16777619 & MASK
        if i+1 in starts:
            ans[i+1] = sig
    return ans


def decode(blob, used):
    need(len(blob) == 24756)
    seeds = struct.unpack_from("<15I", blob)
    need(len(set(seeds)) == 15 and not used.intersection(seeds))
    used.update(seeds)
    state = seeds[0]

    def shuffle(items):
        nonlocal state
        for stop in range(len(items), 1, -1):
            state = LIB["xor"](state)
            j = state % stop
            items[j], items[stop-1] = items[stop-1], items[j]

    csv = [LIB["TITLE"]]
    times = struct.unpack_from("<6174I", blob, 60)
    need(min(times) >= 1 and max(times) <= 10**9)
    index, sequence, cache = 0, CELLS.copy(), {}
    data = {k: [] for k in CELLS}
    for g in range(-1, 7):
        shuffle(sequence)
        for cell in sequence:
            order = ROLES.copy()
            shuffle(order)
            if g < 0:
                continue
            m, k = cell.split("/")
            n = profile(cell)[-1]
            seed = seeds[1+2*g+MODES.index(m)]
            if seed not in cache:
                cache[seed] = numbers(seed, m)
            ans = cache[seed][n]
            samples = {key: [] for key in ROLES}
            for r in range(7):
                for p in range(7):
                    role = order[(r+p) % 7]
                    elapsed = times[index]
                    samples[role].append(elapsed)
                    index += 1
                    csv.append(f"z,{m},{k},{g},{r},{p},{role},{seed:08x},{ans:08x},0,{n},64,{elapsed}")
            data[cell].append({key: median(v) for key, v in samples.items()})
    need(index == len(times) and len(cache) == 14)
    raw = ("\n".join(csv)+"\n").encode("ascii")
    rec = dict(seeds=h(blob[:60]), raw=h(blob), csv=h(raw), size=len(raw), lo=min(times), hi=max(times))
    return raw, data, rec


def receipts(cell, phases, program=None):
    pre = len(phases) == 2
    train = phases[0][cell]+phases[1][cell]
    hold = [] if pre else phases[2][cell]+phases[3][cell]
    active = profile(cell)
    header = [*active, 3, 512, 200, 31, 64, 2, 2, *active, 0]
    frame = bytearray(struct.pack("<8s20Q8sQQ", b"HIAORP01" if pre else b"HIAORD01", *header,
                                  b"HIAVEC01", 0, 0))
    for phase in range(2):
        for rows in (train, hold):
            if not rows:
                frame += bytes(7*48)
            for row in rows[phase*7:phase*7+7]:
                frame += struct.pack("<6Q", (len(frame)-192)//48, *(row[k] for k in ("hia","cpp","rust","x4","y4")))
    frame += PLAN.encode()
    sums = [sum(r[k] for r in train) for k in ("x4", "y4")]
    choice = 2 if sums[0] <= sums[1] else 4
    wins, ticks = [], []
    for rows in (train, hold):
        for k in ("x4", "y4"):
            wins.append(sum(50*(r[k]+84) <= 49*min(r["hia"], r["cpp"], r["rust"]) for r in rows))
            ticks.append(sum(min(r[k], r["hia"], r["cpp"], r["rust"]) >= 4200 for r in rows))
    reason = 7 if pre else 0
    if not pre:
        for i in (choice//2-1, choice//2+1):
            if ticks[i] < 14 or wins[i] < 14:
                reason = 2+2*(i//2)+int(ticks[i] == 14)
                break
    returned = 1 if reason else choice
    fields = [choice, returned, reason, 2, 14, 3, 512, *wins, *ticks, 72, 72, *sums, *active, 64, 2, 31, 200, 0]
    expected = struct.pack("<8s30Q8s", b"HIAORC01", *fields, b"HIAVEC01")
    expected += PLAN.replace("hia_batch_z", TAGS[returned]+"_batch_z").encode()
    observed = expected
    if program:
        p = run(program, POLICY["gate"], frame)
        need(not p.stderr and p.stdout == expected)
        observed = p.stdout
    picked, returned, reason = struct.unpack_from("<3Q", observed, 8)
    return frame, observed, dict(selected=TAGS[picked], returned=TAGS[returned], reason=reason,
                                 wins=wins, floor=ticks, totals=sums, frame=h(frame), receipt=h(observed))
