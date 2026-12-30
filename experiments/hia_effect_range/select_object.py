# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Choose exactly one known f0 ELF. Never link, execute, deploy or alter the input."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from pins import ELFS,PRIOR,digest,pinned,require
from results import FIELDS,SHAPES,select


def choose(work,key,shape,mode,schedule):
    require(sys.platform=="linux" and os.uname().machine=="x86_64","Linux x86_64 only")
    original = pinned(work/key/"base.o",PRIOR[key]["base"])
    def fallback(reason):
        return original,dict(choice="base",reason=reason)
    try:
        if schedule=="auto":
            if mode=="cold" or SHAPES.get(shape)!=key:
                return fallback("cold or unrecognized workload")
            raw = (work/"selection.json").read_bytes()
            policy = json.loads(raw)
            metadata = json.loads((work/"measurements.json").read_bytes())
            cpu = next(line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                       if line.startswith("model name"))
            if not (cpu==metadata["cpu"] and select(work,cpu)==policy
                    and metadata["E"]["freeze"]==metadata["F"]["freeze"]==digest(raw)):
                return fallback("stale calibration")
            chosen,reason = policy["choices"][shape][mode]["choice"],"local calibration"
        else:
            chosen,reason = schedule,"explicit choice without speed guarantee"
        pin = {**ELFS[key],**PRIOR[key]}[chosen]
        return pinned(work/key/(chosen+".o"),pin),dict(choice=chosen,reason=reason)
    except (OSError,ValueError,TypeError,KeyError,IndexError,ArithmeticError,StopIteration):
        return fallback("missing or inconsistent candidate or measurements")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("work",type=Path)
    p.add_argument("kernel",choices=ELFS)
    p.add_argument("output",type=Path)
    p.add_argument("--mode",choices=FIELDS,default="cold")
    p.add_argument("--shape",default="unknown")
    p.add_argument("--schedule",choices=("auto","base","bulk","word","indexed","hybrid"),default="auto")
    a = p.parse_args()
    data,reply = choose(a.work,a.kernel,a.shape,a.mode,a.schedule)
    with a.output.open("xb") as dst:
        dst.write(data)
    print(json.dumps(dict(**reply,requested=a.schedule,kernel=a.kernel,mode=a.mode,shape=a.shape,
                          sha256=digest(data),bytes=len(data)),sort_keys=True))


if __name__=="__main__":
    main()
