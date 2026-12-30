# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Opt-in object selector for this single pinned wire source and the local CPU."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import ELF,TOOLS,pin,require,digest,cpu
from frozen import SHAPES,MODES
from stats import select

BASE = "d1c884b8d4158167101052eff24d8d4049a493f8f7f066d1376ddc2ef9166b2e"


def choose(work,shape,mode,plan,detect=cpu):
    require(sys.platform=="linux" and os.uname().machine=="x86_64","Linux x86_64 only")
    base = pin(work/"base.o",BASE)
    def fallback(reason):
        return base,dict(choice="base",reason=reason)
    if plan=="base" or (plan=="auto" and (shape not in SHAPES or mode not in MODES)):
        return fallback("base requested or unknown context")
    try:
        name = detect()
        if plan=="auto":
            raw = (work/"policy.json").read_bytes()
            rule = json.loads(raw)
            runs = json.loads((work/"runs.json").read_bytes())
            if rule!=select(work,name) or runs["I"]["freeze"]!=runs["J"]["freeze"] or (
                runs["I"]["freeze"]!=digest(raw) or runs["cpu"]!=name):
                return fallback("stale calibration")
            chosen,reason = rule["choices"][shape][mode],"lowest training geometric mean among HIA plans"
        else:
            chosen,reason = plan,"explicit HIA plan"
        root = work if chosen in TOOLS else work/"prior"
        return pin(root/(chosen+".o"),ELF[chosen]),dict(choice=chosen,reason=reason)
    except (KeyError,IndexError,TypeError,OSError,ValueError,ArithmeticError):
        return fallback("unsupported CPU profile, missing or mismatched data")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("work",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--plan",choices=("base","auto",*ELF),default="auto")
    p.add_argument("--mode",choices=("cold",*MODES),default="cold")
    p.add_argument("--shape",default="unknown")
    args = p.parse_args()
    data,status = choose(args.work,args.shape,args.mode,args.plan)
    with args.output.open("xb") as dst:
        dst.write(data)
    print(json.dumps(dict(**status,sha256=digest(data),requested=args.plan,bytes=len(data)),sort_keys=True))


if __name__=="__main__":
    main()
