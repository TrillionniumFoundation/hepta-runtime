# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Train and holdout are different invocations. No timed streams are replayed on restart."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
import json
import os
import resource
import statistics
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FUNCTIONS = ("mix", "exchange", "logic", "saturate", "z")
MODES = ("batch", "batch_close")
LENGTH = {"base": 131072, "offset": 131072, "small": 2051, "tail15": 131087}
METHODS = ("hia", "cpp", "rust", "u2", "u4")
STAMP = "e27e42e41132220773dc78862d93d18489b31952de10a2a4f4aa7ef019b662ba"


def need(test):
    if not test:
        raise ValueError("frozen protocol mismatch")


def h(data):
    return sha256(data).hexdigest()


def save(path, body):
    with path.open("xb") as out:
        out.write(body)


def json_bytes(data):
    return (json.dumps(data, sort_keys=True, indent=2)+"\n").encode()


def history():
    seen = {0, 0xd27a8b45}
    for j in range(5):
        for mode in range(2):
            for g in range(-1, 14):
                n = 0x8b5ad4cf ^ (0x9e3779b9*(j+1)) ^ (0x614f19b3*(g+2))
                seen.add((n ^ (mode*0xa9e7cf43)) & 0xffffffff)
    return seen


def fresh(seen):
    words = []
    while len(words) < 71:
        value = int.from_bytes(os.urandom(4), "little")
        if value not in seen:
            seen.add(value)
            words.append(value)
    return struct.pack("<71I", *words)


def pin(path, digest):
    need(path.is_file() and not path.is_symlink() and h(path.read_bytes()) == digest)


def limits():
    for key, value in ((resource.RLIMIT_CPU, 75), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(key, (value, value))


def compact(seeds, body):
    values = struct.unpack("<71I", seeds)
    header, *lines = body.decode("ascii").splitlines()
    need(header == "name,mode,layout,group,rotation,position,method,seed,answers,taken,ops,count,ns")
    need(len(lines) == 7000)
    blob = bytearray(seeds)
    totals = {}
    for start in range(0, len(lines), 25):
        rows = [line.split(",") for line in lines[start:start+25]]
        name, mode, layout, group = rows[0][:4]
        k, m, g = FUNCTIONS.index(name), MODES.index(mode), int(group)
        need(g == start//1000 and layout in LENGTH)
        key = "/".join([name, mode, layout])
        per = {v: [] for v in METHODS}
        signature, taken = rows[0][8:10]
        blob.extend(struct.pack("<II", int(signature, 16), int(taken)))
        perm = [row[6] for row in rows[:5]]
        need(set(perm) == set(METHODS))
        for index, row in enumerate(rows):
            r, p = divmod(index, 5)
            elapsed = int(row[12])
            need(row[:4] == rows[0][:4] and row[4:6] == [str(r), str(p)] and len(row) == 13)
            need(row[6] == perm[(r+p) % 5] and int(row[7], 16) == values[1+10*g+2*k+m])
            need(row[8:12] == [signature, taken, str(LENGTH[layout]), "64"])
            need(0 < elapsed <= 1000000000)
            per[row[6]].append(elapsed)
            blob.extend(struct.pack("<I", elapsed))
        pair = totals.setdefault(key, [0, 0])
        for i, method in enumerate(("u2", "u4")):
            pair[i] += statistics.median(per[method])
    need(len(blob) == 30524 and len(totals) == 40)
    return bytes(blob), totals


def run(stage, folder, out):
    b = HERE/"bindings.json"
    pin(b, STAMP)
    contract = json.loads(b.read_bytes())
    pin(HERE/"protocol.json", contract["protocol"])
    pin(HERE/"prepare.py", contract["preparation"])
    pin(HERE.parent/"hia_simd_blocks"/"run.py", contract["blockDriver"])
    for k, v in contract["linked"].items():
        pin(folder/k, v)
    for name, key in (("inputs.json", "staging"), ("compile.py", "compiler"), ("vector.rs", "strongRust"),
                      ("loops.cpp", "cpp"), ("repeat.inc", "repeat")):
        pin(folder/name, contract[key])
    binary = folder/"variant"
    cpu = subprocess.check_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"]).decode().strip()
    need(cpu == "Apple M5" and os.uname()[2] == "25.6.0" and os.uname().machine == "arm64")
    seen = history()
    record = dict(stage=stage, bindings=STAMP, authority=h(Path(__file__).read_bytes()), samples={})
    if stage == "train":
        out.mkdir(mode=0o700)
    else:
        lock = (out/"train.json").read_bytes()
        receipt = json.loads(lock)
        need(receipt["stage"] == "train" and receipt["bindings"] == STAMP and receipt["authority"] == record["authority"])
        for key in ("train0", "train1"):
            seeds = (out/(key+".seeds")).read_bytes()
            need(h(seeds) == receipt["samples"][key]["seeds"])
            seen.update(struct.unpack("<71I", seeds))
            pin(out/(key+".csv"), receipt["samples"][key]["csv"])
        need(len(receipt["widths"]) == 40)
        record.update(frozen=h(lock))
    aggregate = {}
    for i in (0, 1):
        key = stage+str(i)
        dest = lambda suffix: out/(key+"."+suffix)
        seeds = fresh(seen)
        save(dest("seeds"), seeds)
        pin(binary, contract["linked"]["variant"])
        proc = subprocess.run([str(binary)], input=seeds, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              cwd=folder, env={}, preexec_fn=limits, timeout=90)
        pin(binary, contract["linked"]["variant"])
        need(proc.args == [str(binary)] and proc.returncode == 0)
        need(proc.stderr.endswith(b"boundary_cases=7020 boundary_calls=35100\n"))
        save(dest("csv"), proc.stdout)
        compacted, totals = compact(seeds, proc.stdout)
        encoded = b64encode(compacted)
        save(dest("b64"), b"\n".join(encoded[j:j+100] for j in range(0, len(encoded), 100))+b"\n")
        record["samples"][key] = dict(csv=h(proc.stdout), seeds=h(seeds), raw=h(compacted),
                                      log=proc.stderr.decode("ascii"), bytes=len(proc.stdout))
        for case, pair in totals.items():
            x = aggregate.setdefault(case, [0, 0])
            x[0] += pair[0]
            x[1] += pair[1]
        print(key, h(proc.stdout), flush=True)
    if stage == "train":
        record["widths"] = {case: (2 if a <= b else 4) for case, (a, b) in aggregate.items()}
    saved = json_bytes(record)
    save(out/(stage+".json"), saved)
    print("seal", h(saved))


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("train", "hold"):
        raise SystemExit("capture.py train|hold BENCH_DIR RECORD_DIR")
    os.umask(0o077)
    run(sys.argv[1], Path(sys.argv[2]).resolve(), Path(sys.argv[3]))
