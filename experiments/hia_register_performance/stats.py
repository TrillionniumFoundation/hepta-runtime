# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Do not mix calibration and holdout. Compare matched rounds with no outlier removal."""
from collections import Counter,defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from programs import BODIES

TASKS = [*BODIES,"blend"]

KINDS = ("base","reg","rust","gcc","clang")
CONTROLS = ("rust","gcc","clang")
CALLS = 4096*128


def require(ok):
    if not ok:
        raise ValueError("sample mismatch")


def load(path):
    groups = defaultdict(list)
    with Path(path).open() as stream:
        for r in csv.DictReader(stream):
            key = (r["task"],int(r["pct"]),int(r["chain"]),int(r["split"]))
            require(key[0] in TASKS and key[1] in (0,50,100) and key[2] in (0,1) and key[3] in (0,1))
            require(list(sorted(r["order"]))==list("12345") and int(r["round"])==len(groups[key]))
            require(all(int(r[p+k])>0 for p in ("","w_") for k in KINDS))
            groups[key].append(r)
    require(len(groups)==84)
    for key,rows in groups.items():
        n = 10 if key[3]==0 else 30
        require(len(rows)==n and len(set(r["sum"] for r in rows))==1)
        for pos in range(len(KINDS)):
            require(set(Counter(r["order"][pos] for r in rows).values())=={n//len(KINDS)})
    return groups


def ratio(rows, left, right, prefix=""):
    return [int(r[prefix+left])/int(r[prefix+right]) for r in rows]


def compare(samples,left,right):
    # A directional label requires 21/30 rounds in each layout beyond the 5%
    # band on BOTH clocks. This is descriptive, not a statistical confidence bound.
    ratios = [ratio(block,left,right,p) for p in ("","w_") for block in samples]
    fast = all(sum(t<0.95 for t in seq)>=21 for seq in ratios)
    slow = all(sum(t>1.05 for t in seq)>=21 for seq in ratios)
    return dict(label="fast" if fast else "slow" if slow else "mixed",
                cpu_ratio=round(median(ratios[0]+ratios[1]),4),
                median_by_layout=[round(median(seq),4) for seq in ratios])


def main():
    paths = [Path("first.csv"),Path("second.csv")]
    blocks = [load(p) for p in paths]
    report = {}
    totals = defaultdict(Counter)
    sensitivity = defaultdict(Counter)
    for n,task in enumerate(TASKS):
        summary = sensitivity if task=="blend" else totals
        for pct in ([50] if n<3 else [0,50,100]):
            for chain in (0,1):
                key = (task,pct,chain)
                train = [b[key+(0,)] for b in blocks]
                test = [b[key+(1,)] for b in blocks]
                if task=="blend":
                    for block in blocks:
                        for split in (0,1):
                            controls = block[("route",pct,chain,split)]
                            for row,original in zip(block[key+(split,)],controls,strict=True):
                                require(row["sum"]==original["sum"] and row["order"]==original["order"])
                for order in (train,test):
                    require([r["order"] for r in order[0]]==[r["order"] for r in order[1]])
                    require([r["sum"] for r in order[0]]==[r["sum"] for r in order[1]])
                # Freeze the choice on the first split, independently of every holdout value.
                calibration = [median(ratio(rows,"reg","base")) for rows in train]
                choice = "base" if min(calibration)>1.05 else "reg"
                label = f"{task}-{pct}-"+("chain" if chain else "independent")
                row = report[label] = dict(calibration=[round(t,4) for t in calibration],choice=choice,
                    ns={k:round(median([int(r[k])/CALLS for group in test for r in group]),4) for k in KINDS})
                summary["calibration"][choice]+=1
                for a,b in (("reg","base"),("chosen","reg"),("chosen","base"),
                            *(("reg",c) for c in CONTROLS),*(("chosen",c) for c in CONTROLS)):
                    title = a+"_vs_"+b
                    row[title] = compare(test,choice if a=="chosen" else a,b)
                    summary[title][row[title]["label"]]+=1
                for a in ("reg","chosen"):
                    outcomes = {row[a+"_vs_"+c]["label"] for c in CONTROLS}
                    tag = next(iter(outcomes)) if len(outcomes)==1 else "mixed"
                    summary[a+"_vs_all"][tag]+=1
    result = dict(holdout=report,summary=dict(totals),sensitivity=dict(sensitivity),calls_per_sample=CALLS,
                  hashes={p.name:sha256(p.read_bytes()).hexdigest() for p in paths})
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
