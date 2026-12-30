# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Hold-out test of the two fixed HIA saturation variants, never a general speed claim."""
import csv
import json
from pathlib import Path
from statistics import median
import subprocess
import sys

PC = (0,10,50,75,90,100)
HERE = Path(__file__).resolve().parent


def series(path):
    data = path.read_bytes()
    check = json.loads(subprocess.check_output([sys.executable,"-IB",HERE/"summary.py"],input=data))
    values = list(csv.DictReader(data.decode("ascii").splitlines()))
    result = {}
    for pc in PC:
        t = {(int(v["kind"]),int(v["round"])):int(v["cpu_ns"]) for v in values if int(v["percent"])==pc}
        result[pc] = [t[1,r]/t[0,r] for r in range(32)]
    return check["samples_sha256"], result


def before(sets):
    # Fixed before running a third, new input seed. Exploratory choice.
    return {pc:all(median(s[pc]) <= .95 and sum(v<1 for v in s[pc]) >= 24
                   for s in sets) for pc in PC}


def main():
    first,second = map(Path,sys.argv[1:3])
    k1,a = series(first)
    k2,b = series(second)
    selected = before([a,b])
    if k1 == k2:
        raise ValueError("repeated sample")
    doc = dict(train=[k1,k2], choose_select=selected)
    if len(sys.argv)==4:
        k3,c = series(Path(sys.argv[3]))
        if k3 in doc["train"]:
            raise ValueError("reused sample")
        doc.update(holdout=k3, test={pc:dict(select_over_branch=round(median(c[pc]),5),
                   faster=sum(v<1 for v in c[pc]),
                   decision_over_baseline=round(median(c[pc]),5) if chosen else 1.0,
                   passes_same_rule=before([c])[pc]) for pc,chosen in selected.items()})
    print(json.dumps(doc,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
