# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offer the tested pair update for its measured context. Never run the output."""
import argparse
import json
import os
from pathlib import Path
import sys

os.environ["HIA_PAIR_FOLLOW"] = "1"
sys.path.insert(0,str(Path(__file__).resolve().parent))
from corpus import HERE,FIXED,TARGET,MODES,pin,need,digest
from review import RUNS
from measure import host
from score import DISPATCH,summary


def decide(work,source,target,mode,dispatch,cpu,strict=False,rollback=False):
    if target!=TARGET or rollback or digest(source)!=FIXED["pair"]["source"]:
        return None
    root = HERE/"pair"
    receipt = json.loads(pin(root/"runs.json",RUNS[1]))
    if cpu!=receipt["cpu"]:
        return None
    rows = [r for r in summary(root) if r["case"]=="pair" and r["phase"] in ("C","D")
            and r["mode"]==mode and r["dispatch"]==dispatch]
    if len(rows)!=2 or any(not r["vs_previous_pass"] or strict and not r["vs_best_pass"] for r in rows):
        return None
    pin(work/"pair_chosen.o",FIXED["pair"]["chosen"])
    return pin(work/"pair_balanced.o",FIXED["pair"]["balanced"])


def tests(work,gl):
    req = json.loads(pin(gl/"pair.json","ceed5105e83b9eaafe42adc35d3fabb806265f97b8152973596097e6e0e54885"))
    src = req["original"].encode()
    cpu = host()
    for mode in MODES:
        for dispatch in DISPATCH:
            offer = decide(work,src,TARGET,mode,dispatch,cpu)
            need(bool(offer)==(mode=="chain" and dispatch=="direct"),"threshold")
    for source,target,model,strict,rollback in (
        (src+b" ",TARGET,cpu,False,False),(src,"other",cpu,False,False),
        (src,TARGET,{},False,False),(src,TARGET,cpu,True,False),(src,TARGET,cpu,False,True)):
        need(not decide(work,source,target,"chain","direct",model,strict,rollback),"no update")
    print("pair eligibility 1/4, rejection controls 5/5")


if __name__=="__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work",type=Path)
    p.add_argument("--test",type=Path)
    p.add_argument("--mode",choices=MODES)
    p.add_argument("--dispatch",choices=DISPATCH)
    p.add_argument("--target")
    p.add_argument("--strict",action="store_true")
    p.add_argument("--rollback",action="store_true")
    p.add_argument("--emit",action="store_true")
    opt = p.parse_args()
    if opt.test:
        tests(opt.work,opt.test)
        sys.exit()
    try:
        data = decide(opt.work,sys.stdin.buffer.read(65537),opt.target,opt.mode,opt.dispatch,
                      host(),opt.strict,opt.rollback)
    except (ValueError,OSError):
        data = None
    if opt.emit:
        if not data:
            sys.exit("NoUpdate")
        sys.stdout.buffer.write(data)
    else:
        print(json.dumps(dict(state="Candidate",object_sha256=digest(data),text_bytes=14,
                              previous_sha256=FIXED["pair"]["chosen"]) if data else dict(state="NoUpdate")))
