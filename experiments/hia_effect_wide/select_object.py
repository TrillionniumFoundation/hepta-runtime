# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Select a pinned local object. No linking, execution, installation or remote target."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from shared import OBJECTS,TOOLS,digest,pin,cpu,require
from results import MODES,SHAPES,policy


def choose(prior,work,shape,mode,schedule,detect=cpu):
    require(sys.platform=="linux" and os.uname().machine=="x86_64","Linux x86_64 only")
    original = pin(prior/"wire"/"base.o",OBJECTS["base"])
    def fallback(reason):
        return original,dict(choice="base",reason=reason)
    try:
        if schedule=="auto":
            if mode=="cold" or shape not in SHAPES:
                return fallback("unknown context")
            name = detect()
            raw = (work/"policy.json").read_bytes()
            saved = json.loads(raw)
            report = json.loads((work/"runs.json").read_bytes())
            if not (name==report["cpu"] and policy(work,name)==saved
                    and report["G"]["policy"]==report["H"]["policy"]==digest(raw)):
                return fallback("stale local calibration")
            kind,reason = saved["rules"][shape][mode]["choice"],"calibrated on this CPU model"
        else:
            kind,reason = schedule,"explicit profile"
            if kind in TOOLS:
                detect()
        folder = work if kind in TOOLS else prior/"wire"
        return pin(folder/(kind+".o"),OBJECTS[kind]),dict(choice=kind,reason=reason)
    except (OSError,ValueError,TypeError,KeyError,IndexError,ArithmeticError):
        return fallback("incompatible host, missing candidate or invalid measurements")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("prior",type=Path)
    p.add_argument("work",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--shape",default="unknown")
    p.add_argument("--mode",choices=("cold",*MODES),default="cold")
    p.add_argument("--schedule",choices=("auto",*OBJECTS),default="auto")
    a = p.parse_args()
    raw,decision = choose(a.prior,a.work,a.shape,a.mode,a.schedule)
    with a.output.open("xb") as dst:
        dst.write(raw)
    print(json.dumps(dict(**decision,sha256=digest(raw),bytes=len(raw),requested=a.schedule),sort_keys=True))


if __name__=="__main__":
    main()
