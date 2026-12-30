# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reproduce both recorded reports and count directions reproduced on both data sets."""
from collections import Counter
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CONTROLS = ("rust","gcc","clang")


def evaluate(source):
    with tempfile.TemporaryDirectory() as temp:
        for name in ("first.csv","second.csv","policy.json","trained.json","links.json","versions.txt"):
            shutil.copyfile(source/name,Path(temp)/name)
        def run(file):
            return subprocess.check_output([sys.executable,"-IB",str(HERE/file)],cwd=temp)
        data = run("stats.py")
        (Path(temp)/"stats.json").write_bytes(data)
        if run("report.py")!=(source/"overview.json").read_bytes():
            raise ValueError("recorded report differs")
        return json.loads(data)["holdout"]


def direction(outcomes):
    if set(outcomes)=={"fast"}:
        return "fast"
    if set(outcomes)=={"slow"}:
        return "slow"
    return "mixed"


def main():
    if len(sys.argv)!=3:
        raise ValueError("provide corpus A and B directories")
    first,second = (evaluate(Path(p)) for p in sys.argv[1:])
    if first.keys()!=second.keys():
        raise ValueError("tasks differ")
    data = {}
    for which in ("reg","chosen"):
        for control in ("base","reg",*CONTROLS,"all"):
            if which==control:
                continue
            title = which+"_vs_"+control
            refs = CONTROLS if control=="all" else (control,)
            count,blend = Counter(),Counter()
            fast,slow = [],[]
            for key,row in first.items():
                label = direction([corpus[key][which+"_vs_"+c]["label"] for corpus in
                                   (first,second) for c in refs])
                if key.startswith("blend-"):
                    blend[label]+=1
                else:
                    count[label]+=1
                    if label=="fast": fast.append(key)
                    if label=="slow": slow.append(key)
            data[title]=dict(main=dict(count),blend=dict(blend),fast=fast,slow=slow)
    rollback = {k:[x[k]["chosen_vs_reg"]["cpu_ratio"] for x in (first,second)]
                for k in first if first[k]["choice"]==second[k]["choice"]=="base" and not k.startswith("blend-")}
    print(json.dumps(dict(both=data,rollback=rollback),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
