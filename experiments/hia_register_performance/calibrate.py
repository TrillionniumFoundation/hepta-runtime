# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use calibration samples only. Re-confirm decisions with the live local MCP before holdout."""
import csv
from collections import defaultdict
from hashlib import sha256
from statistics import median
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
from programs import BODIES, source


def training(path):
    groups = defaultdict(list)
    with path.open() as stream:
        for row in csv.DictReader(stream):
            if row["split"]!="0":
                raise ValueError("unexpected evaluation sample")
            key = (row["task"],int(row["pct"]),int(row["chain"]))
            if row["task"] in BODIES:
                groups[key].append(int(row["reg"])/int(row["base"]))
    if len(groups)!=36 or any(len(v)!=10 for v in groups.values()):
        raise ValueError("incomplete calibration")
    return {key:median(ratios) for key,ratios in groups.items()}


def choose(work,call,confirm,env,target):
    layouts = [training(work/file) for file in ("first.train","second.train")]
    result = {}
    for k in sorted(layouts[0]):
        task,pct,chain = k
        restore = all(ratios[k]>1.05 for ratios in layouts)
        choice = "base" if restore else "reg"
        # a<b, or overflow for credit. Profile rows only describe the input context.
        yes = [0xffffffff,1,3] if task=="credit" else [1,2,3]
        profile = [[w,*row] for w,row in ((pct,yes),(100-pct,[2,1,3])) if w]
        job = dict(target=target,source=source(task),profile=profile,objective="text_bytes",rollback=restore)
        response = call("hia_register_plan",job)
        confirm(job,response,env)
        obj = (work/f"x_{choice}_{task}.o").read_bytes()
        if sha256(obj).hexdigest()!=response["active_sha256"]:
            raise ValueError("response differs from pinned benchmark object")
        label = task+"-"+str(pct)+("-chain" if chain else "-independent")
        result[label] = dict(choice=choice,sha256=response["active_sha256"],action=response["action"])
    return result
