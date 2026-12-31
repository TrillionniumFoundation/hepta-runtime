# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Draw training and test starts in separate, non-overwriting sessions."""
from base64 import b64encode, b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MODEL = HERE/"records.py"
if sha256(MODEL.read_bytes()).hexdigest() != "555312b6b4fe78c917a4d67d26c91acdb3a36a98fbf6befc6a06e0b9a6302bd1":
    raise ValueError("decoder identity")
R = runpy.run_path(str(MODEL))
policy, need, checked, save, digest = (R[x] for x in ("POLICY", "need", "checked", "save", "h"))


def starts(used):
    values = []
    while len(values) < 15:
        candidate = int.from_bytes(os.urandom(4), "little")
        if candidate not in used and candidate not in values:
            values.append(candidate)
    return struct.pack("<15I", *values)


def main(stage, bench, gate, out, seal):
    os.umask(0o077)
    need(os.uname().machine == "arm64" and os.uname()[2] == "25.6.0")
    cpu = subprocess.check_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"]).strip()
    need(cpu == b"Apple M5")
    for key, stamp in policy["linked"].items():
        checked(bench/key, stamp)
    checked(gate, policy["gate"])
    used = R["history"]()
    record = dict(stage=stage, gate=policy["gate"], protocol=R["PIN"],
                  capture=digest(Path(__file__).read_bytes()), samples={})
    data = []
    if stage == "train":
        need(not seal)
        out.mkdir(mode=0o700)
    else:
        need(len(seal) == 1)
        stored = json.loads(checked(out/"train.json", seal[0]))
        need(stored["stage"] == "train" and stored["capture"] == record["capture"])
        for name in ("train0", "train1"):
            raw, group, meta = R["decode"](b64decode((out/(name+".b64")).read_bytes()), used)
            need(stored["samples"][name]["digests"] == meta)
            need((out/(name+".csv")).read_bytes() == raw)
            data.append(group)
        for cell in R["CELLS"]:
            need(R["receipts"](cell, data, gate)[2] == stored["choices"][cell])
        record["locked"] = seal[0]
    for i in range(2):
        name = stage+str(i)
        dest = lambda suffix: out/(name+"."+suffix)
        seeds = starts(used)
        save(dest("seeds"), seeds)
        p = R["run"](bench/"variant", policy["linked"]["variant"], seeds)
        save(dest("csv"), p.stdout)
        need(p.stderr.endswith(b"boundary_cases=1404 boundary_calls=9828\n"))
        lines = p.stdout.decode("ascii").splitlines()
        need(len(lines) == 6175)
        packed = seeds+b"".join(struct.pack("<I", int(row.rsplit(",", 1)[1])) for row in lines[1:])
        body, group, meta = R["decode"](packed, used)
        need(body == p.stdout)
        text = b64encode(packed)
        save(dest("b64"), b"\n".join(text[k:k+100] for k in range(0, len(text), 100))+b"\n")
        record["samples"][name] = dict(digests=meta, log=p.stderr.decode("ascii"))
        data.append(group)
        print(name, meta, flush=True)
    record["choices"] = {cell: R["receipts"](cell, data, gate)[2] for cell in R["CELLS"]}
    if stage == "hold":
        for k, v in record["choices"].items():
            need(v["selected"] == stored["choices"][k]["selected"] and v["totals"] == stored["choices"][k]["totals"])
    saved = R["dump"](record)
    save(out/(stage+".json"), saved)
    print("sealed", digest(saved))


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6) or sys.argv[1] not in ("train", "hold"):
        raise SystemExit("capture.py train|hold BENCH GATE OUTPUT [TRAIN_SHA256]")
    main(sys.argv[1], *(Path(x).resolve() for x in sys.argv[2:5]), sys.argv[5:])
