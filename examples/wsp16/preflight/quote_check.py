"""Independently check historical quote replay totals and frozen B/C/F path labels."""
from pathlib import Path
import argparse
import json
import numpy as np

from audit import require, sha, VIEW

BATCH = "143f38b662488acbf5131ee1b928905cfba6636f0fcf3f073f0b621fce03079b"
PINS = {
    "B":"d2572b235397c66229582cd2dbdcc9a21bd2872f2d2cce6938a3a639873b3b31",
    "C":"5634f82719d045c1be38f8c7b7d299022e416218ad1985b9e92bd7f673abc31a",
    "F":"032de8826a6b5c129b78a8051427ed44ad40566566b47547765d8b23e9ac1233",
}
LAGS = ["1","250","1000"]
REASONS = ["entry_wait","exit_wait","path_gap","timestamp_conflict","both"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("result",type=Path)
    parser.add_argument("--requests",type=Path)
    parser.add_argument("--device",type=Path)
    args = parser.parse_args()
    report = json.loads(args.result.read_text())
    require(report["batch"]==BATCH and report["issues"]=={},"archive input")
    require(report["checked_hours"]==332 and
            report["archive"]=="c95dbb1da40af95055d4134fb1387de4152f97d070ac856fd02f985b00ab1c7d","archive pin")
    checks = report["counts"]
    for name,value in (("focus",284),("control",203),("known_match",797),("hypothetical_anchor_fill",65)):
        require(checks[name]==value,"reference count "+name)
    allowed = {"focus","control","known_match","hypothetical_anchor_fill","hypothetical_early_entry",*REASONS}
    require(set(checks)<=allowed,"unexpected diagnostic")
    counts = report["missing"]
    rows = json.loads((Path(__file__).resolve().parent/"evidence/coverage.json").read_text())["panels"]
    require(set(counts)==set(rows),"panel coverage")
    totals = {k:0 for k in REASONS}
    for k,cell in counts.items():
        require(set(cell)==set(LAGS),"lag coverage")
        for lag,expected in zip(LAGS,rows[k]["coverage"]["union_by_lag"]):
            require(set(cell[lag])<=set(REASONS) and sum(cell[lag].values())==expected,"missing total")
            for name,value in cell[lag].items():
                require(type(value) is int and value>=0,"reason count")
                totals[name] += value
    require(sum(totals.values())==664 and all(checks.get(k,0)==v for k,v in totals.items()),"aggregate")
    require(totals==dict(entry_wait=290,exit_wait=331,path_gap=43,timestamp_conflict=0,both=0),
            "cause attribution")
    print("historical audit",totals)
    if args.device or args.requests:
        require(args.device and args.requests and sha(args.requests.read_bytes())==BATCH,"request pin")
        queries = json.loads(args.requests.read_text())
        require(sha((args.device/"new.npz").read_bytes())==VIEW,"view pin")
        views = np.load(args.device/"new.npz",allow_pickle=False)
        matched = 0
        for k,pin in PINS.items():
            archive = args.device/(k+".npz")
            require(sha(archive.read_bytes())==pin,"settlement pin")
            labels = np.load(archive,allow_pickle=False)[k+"_missing"]
            times = views[k+"_t"]
            positions = {int(q):i for i,q in enumerate(times)}
            selected = []
            for q,_,_,pay,clock in queries:
                if clock==k:
                    y = labels[positions[q]]
                    require(np.array_equal(y==0,[x is not None for x in pay]),"coverage mask")
                    selected.append(y)
            for lag,v in zip(LAGS,np.asarray(selected).T):
                c = counts[k][lag]
                expected = [c.get("entry_wait",0),c.get("exit_wait",0),
                            sum(c.get(name,0)for name in REASONS[2:])]
                require(np.bincount(v,minlength=4)[1:].tolist()==expected,"lag attribution")
                matched += sum(expected)
        require(matched==339,"new mask coverage")
        print("B/C/F missing records, compared by clock, lag and reason",matched)


if __name__=="__main__":
    main()
