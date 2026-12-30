# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Paired within-layout blocks. Keep selection strictly separate from unseen measurements."""
from collections import defaultdict
import csv
import json
import os
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build import KINDS,REPORT,digest,dump,require

LAYOUTS = ("first","second")
MODES = ("hot","full","cold")
SHAPES = {"hash":"bytesum","plain":"multi","refusal":"multi","ascii":"wire","escape":"wire"}


def pairs(work,split):
    data = defaultdict(dict)
    with (work/(split+".csv")).open() as src:
        for row in csv.DictReader(src):
            key = row["case"],row["mode"],row["layout"],int(row["round"])
            kind = row["kind"]
            require(kind in KINDS and kind not in data[key],"duplicate sample")
            data[key][kind] = int(row["ns"])/int(row["calls"])
    out = {}
    for shape in SHAPES:
        for band in range(3):
            case = shape+str(band)
            for mode in MODES:
                for layout in LAYOUTS:
                    rows = []
                    for r in range(9 if mode=="cold" else 17):
                        item = data.pop((case,mode,layout,r))
                        require(set(item)==set(KINDS) and min(item.values())>0,"incomplete block")
                        rows.append(item)
                    out[case,mode,layout] = rows
    require(not data,"unexpected cells")
    return out


def ratios(rows):
    return [r["base"]/r["context"] for r in rows]


def calibrate(work):
    require(not (work/"policy.json").exists() and not any((work/s).exists() for s in ("A","B")),
            "training must precede held-out observations")
    data = pairs(work,"train")
    build = json.loads((work/"build.json").read_text())
    require(build["mode"]=="bulk" and build["prior_report"]==REPORT,"candidate family")
    rules = {}
    for shape in SHAPES:
        rules[shape] = {}
        for mode in MODES:
            # Require repeatable improvement for all three sizes in both link orders.
            groups = [ratios(data[shape+str(i),mode,l]) for i in range(3) for l in LAYOUTS]
            worst = min(median(rs) for rs in groups)
            wins = min(sum(x>1 for x in rs) for rs in groups)
            enabled = mode!="cold" and worst>=1.04 and wins>=13
            rules[shape][mode] = dict(choice="context" if enabled else "base",
                                      minimum_median=worst,minimum_round_wins=wins)
    policy = dict(schema="hia.effect-bench.choice.v1",architecture="Linux x86_64",cpu=build["cpu"],
                  training_sha256=digest((work/"train.csv").read_bytes()),prior=REPORT,rules=rules)
    dump(work/"policy.json",policy)
    print({s:[v[m]["choice"] for m in MODES] for s,v in rules.items()})


def summarize(work):
    policy = json.loads((work/"policy.json").read_text())
    freeze = digest((work/"policy.json").read_bytes())
    report = {}
    all_rows = []
    for split in ("train","A","B"):
        meta = json.loads((work/(split+".json")).read_text())
        require(meta["freeze"]==(None if split=="train" else freeze),"stale selection")
        data = pairs(work,split)
        result = defaultdict(list)
        for case,row in sorted(meta["cases"].items()):
            shape = row["shape"]
            for mode in MODES:
                selected = policy["rules"][shape][mode]["choice"]
                chunks = [data[case,mode,l] for l in LAYOUTS]
                samples = chunks[0]+chunks[1]
                rel = ratios(samples)
                lo,hi = sorted(median(ratios(group)) for group in chunks)
                saved = median(r["base"]-r[selected] for r in samples)
                gain = median(rel) if selected=="context" else 1.0
                data_row = dict(split=split,case=case,n=row["payload"],mode=mode,
                    **{kind+"_ns":round(median(r[kind] for r in samples),4) for kind in KINDS},
                    base_over_context=round(median(rel),5),layout_low=round(lo,5),
                    layout_high=round(hi,5),choice=selected,base_over_chosen=round(gain,5),
                    saved_ns=round(saved,4),
                    chosen_over_rust=round(median(r[selected]/r["rust"] for r in samples),5),
                    chosen_over_cpp=round(median(r[selected]/r["cpp"] for r in samples),5))
                all_rows.append(data_row)
                result[mode].append(data_row)
        summary = {}
        for mode,rows in result.items():
            active = [r for r in rows if r["choice"]=="context"]
            summary[mode] = dict(total=len(rows),active=len(active),
                active_faster_in_both_layouts=sum(r["layout_low"]>1 for r in active),
                chosen_faster_rust=sum(r["chosen_over_rust"]<1 for r in rows),
                chosen_faster_cpp=sum(r["chosen_over_cpp"]<1 for r in rows),
                shape_median={shape:round(median(r["base_over_chosen"] for r in rows
                              if r["case"][:-1]==shape),4) for shape in SHAPES})
        report[split] = summary
    with (work/"summary.csv").open("w") as f:
        writer = csv.DictWriter(f,fieldnames=list(all_rows[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(all_rows)
    dump(work/"summary.json",report)
    print(json.dumps(report,sort_keys=True))


if __name__=="__main__":
    mode,folder = sys.argv[1:]
    {"train":calibrate,"summarize":summarize}[mode](Path(folder).resolve(strict=True))
