# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import csv
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

NAMES = ("work","unmask","credit","bias","cancel","sweep","polynomial")
ORDER = ("original","local","flat","context","flatreg","contextreg")


def require(value):
    if not value:
        raise ValueError("unbalanced or invalid samples")


def read(file):
    rows = defaultdict(list)
    with file.open() as f:
        for r in csv.DictReader(f):
            name = r["name"]
            require(name in NAMES and len(rows[name])==int(r["round"]))
            require(sorted(r["order"])==list("123456"))
            require(all(int(r[p+k])>0 for k in ORDER for p in ("","w_")))
            rows[name].append(r)
    require(len(rows)==len(NAMES))
    for sample in rows.values():
        require(len(sample)==36 and len({r["sum"] for r in sample})==1)
        for i in range(6):
            require(set(Counter(r["order"][i] for r in sample).values())=={6})
    return rows


def summarize(tables,denominator):
    vectors = [[int(row[clock+"contextreg"])/int(row[clock+denominator]) for row in table]
               for clock in ("","w_") for table in tables]
    fast = all(sum(ratio<0.95 for ratio in group)>=25 for group in vectors)
    slow = all(sum(ratio>1.05 for ratio in group)>=25 for group in vectors)
    return dict(cpu_ratio=round(median(vectors[0]+vectors[1]),4),
                layout_medians_cpu_wall=[round(median(v),4) for v in vectors],
                label="fast" if fast else "slow" if slow else "mixed")


def main():
    files = [Path(p) for p in sys.argv[1:]]
    require(len(files)==2)
    forward,reverse = map(read,files)
    result = {}
    for name in NAMES:
        tables = forward[name],reverse[name]
        require([r["sum"] for r in tables[0]]==[r["sum"] for r in tables[1]])
        result[name] = dict(cpu_ns_per_call={k:round(median([int(r[k])/(4096*128)
                                for t in tables for r in t]),4) for k in ORDER},
                            contextreg_over={k:summarize(tables,k) for k in ORDER[:-1]})
    print(json.dumps(dict(tasks=result,sample_digests=[sha256(f.read_bytes()).hexdigest() for f in files]),
                     sort_keys=True,indent=2))


if __name__=="__main__":
    main()
