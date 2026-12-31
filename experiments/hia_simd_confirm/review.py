# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline replay. Gate is optional and only its pinned identity can be run."""
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
MODEL = HERE/"records.py"
if sha256(MODEL.read_bytes()).hexdigest() != "555312b6b4fe78c917a4d67d26c91acdb3a36a98fbf6befc6a06e0b9a6302bd1":
    raise ValueError("decoder identity")
R = runpy.run_path(str(MODEL))
need, checked, save, digest, cells = (R[x] for x in ("need", "checked", "save", "h", "CELLS"))
PAIRS = ["locked/hia", "locked/rust", "locked/cpp", "locked/x4", "locked/y4", "returned/hia",
         "returned/rust", "returned/cpp", "hia/rust", "hia/cpp", "x4/hia", "y4/hia", "x4/rust",
         "x4/cpp", "y4/rust", "y4/cpp", "x4/v4", "y4/w4", "w4/v4", "y4/x4"]


def controls(program):
    cell = cells[0]
    count = rejected = 0
    for x, y, result, reason in [(7000,12000,"x4",0), (12000,7000,"y4",0), (7000,7000,"x4",0),
                                 (9900,10000,"hia",3), (200,200,"hia",2)]:
        data = [{cell: [dict(hia=10000, cpp=12000, rust=11000, x4=x, y4=y)]*7}]*4
        _, _, pre = R["receipts"](cell, data[:2], program)
        frame, _, final = R["receipts"](cell, data, program)
        need(pre["reason"] == 7 and pre["returned"] == "hia" and pre["selected"] == final["selected"])
        need(final["reason"] == reason and final["returned"] == result)
        count += 2
    row = dict(hia=10000, cpp=12000, rust=11000, x4=7000, y4=8000)
    for ns, reason in ((9850, 5), (200, 4)):
        data = [{cell: [row]*7} for _ in range(4)]
        data[3][cell][-1] = dict(row, x4=ns)
        frame, _, final = R["receipts"](cell, data, program)
        need(final["selected"] == "x4" and final["reason"] == reason and final["returned"] == "hia")
        count += 1
    if program:
        for pos in [0, 8, 16, 24, 32, 40, 48, 88, 96, 104, 112, 120, 128, 136, 144, 152, 168, 176,
                    184, 192, 192+27*48, len(frame)-1]:
            altered = frame.copy()
            altered[pos] ^= 0x40
            p = R["run"](program, R["POLICY"]["gate"], altered, reject=True)
            need(not p.stdout)
            rejected += 1
        need(rejected == 22)
    return count


def review(src, out, program):
    os.umask(0o077)
    out.mkdir(mode=0o700)
    used, data, records, meta = R["history"](), [], [], []
    capture = "1c53a933e2ea9c5818517f7255ee1c8e3a5696dde3a6e5428d7c532e2f394feb"
    checked(HERE/"capture.py", capture)
    train = (src/"train.json").read_bytes()
    for stage in ("train", "hold"):
        record = json.loads((src/(stage+".json")).read_bytes())
        need(set(record["choices"]) == set(cells) and record["stage"] == stage)
        need(record["capture"] == capture and record["gate"] == R["POLICY"]["gate"] and record["protocol"] == R["PIN"])
        if stage == "hold":
            need(record["locked"] == digest(train))
        for i in range(2):
            name = stage+str(i)
            buf = b64decode(b"".join((src/(name+".b64")).read_bytes().splitlines()), validate=True)
            raw, rows, info = R["decode"](buf, used)
            need(record["samples"][name]["digests"] == info)
            need(record["samples"][name]["log"].endswith("boundary_cases=1404 boundary_calls=9828\n"))
            save(out/(name+".csv"), raw)
            meta.append(info)
            data.append(rows)
        for cell in cells:
            frame, returned, decision = R["receipts"](cell, data, program)
            need(record["choices"][cell] == decision)
            save(out/(stage+"-"+cell.replace("/", "-")+".in"), frame)
            save(out/(stage+"-"+cell.replace("/", "-")+".out"), returned)
        records.append(record)

    base, hold = [k["choices"] for k in records]
    by, reasons, selected, returned = {}, Counter(), Counter(), Counter()
    for key in cells:
        need(base[key]["selected"] == hold[key]["selected"] and base[key]["totals"] == hold[key]["totals"])
        frozen, choice = base[key]["selected"], hold[key]["returned"]
        selected[frozen] += 1
        returned[choice] += 1
        reasons[hold[key]["reason"]] += 1
        by[key] = [dict(row, locked=row[frozen], returned=row[choice]) for row in data[2][key]+data[3][key]]
    save(out/"positions.json", R["dump"](data))

    def ratios(key, pair):
        a, b = pair.split("/")
        return [r[a]/r[b] for r in by[key]]

    def report(subset):
        record = {}
        for pair in PAIRS:
            series = [ratios(k, pair) for k in subset]
            group = [median(row) for row in zip(*series)]
            record[pair] = dict(R["LIB"]["interval"](group), cellWins=sum(median(s) < 1 for s in series),
                                pairedUnder=sum(x < 1 for s in series for x in s))
        return record

    aligned, shifted = [], []
    for k in cells:
        idx = R["profile"](k)[4]
        (shifted if R["LAYOUTS"][idx-1][3] % 16 else aligned).append(k)
    detail = {k: report([k]) for k in cells}
    save(out/"cells.json", R["dump"](detail))
    return dict(train=digest(train), hold=digest((src/"hold.json").read_bytes()), diagnostics=controls(program),
                selected=dict(selected), returned=dict(returned), reasons=dict(reasons), metadata=meta,
                roles=PAIRS, cells_sha256=digest(R["dump"](detail)), positions_sha256=digest(R["dump"](data)),
                all=report(cells), shifted=report(shifted), aligned=report(aligned),
                perCell={k: [detail[k][pair]["median"] for pair in PAIRS] for k in cells})


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        raise SystemExit("review.py RECORDS NEW_DIRECTORY [GATE]")
    print(R["dump"](review(Path(sys.argv[1]), Path(sys.argv[2]),
                           Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else None)).decode(), end="")
