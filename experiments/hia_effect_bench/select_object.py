# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Materialize one verified f0 relocatable, never link or execute it."""
from pathlib import Path
import argparse
import json
import os
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build import KEYS,REPORT,digest,require,read_report
from stats import SHAPES,MODES,pairs,ratios
from statistics import median

BULK = {
    "multi":"9eb30df4cc91aa6655720d8eee42d75c14cb2bf6e0abaa8c4010ada78e1898a8",
    "wire":"088f499b5d926c1e04e218cca8b03079d370fb47f594f387b0a1cf76a5ba61ec",
}


def choose(im,work,kernel,shape,mode):
    require(sys.platform=="linux" and os.uname().machine=="x86_64","unsupported object target")
    case = read_report(im)["cases"][kernel]
    folder = work/"verified"/kernel
    original = (folder/"base.o").read_bytes()
    require(digest(original)==case["artifacts"]["base"]["elf"],"missing trusted original")
    def fallback(reason):
        return original,dict(choice="base",reason=reason)
    if mode=="cold" or SHAPES.get(shape)!=kernel:
        return fallback("cold, unprofiled or incompatible workload")
    try:
        policy = json.loads((work/"policy.json").read_text())
        cpu = next(s.partition(":")[2].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                   if s.startswith("model name"))
        if (policy["schema"]!="hia.effect-bench.choice.v1" or policy["cpu"]!=cpu
                or policy["architecture"]!="Linux x86_64" or policy["prior"]!=REPORT
                or policy["training_sha256"]!=digest((work/"train.csv").read_bytes())):
            return fallback("stale measurements")
        if policy["rules"][shape][mode]["choice"]!="context":
            return fallback("training did not support this profile")
        # Check the underlying local training data, not just a requested choice string.
        data = pairs(work,"train")
        for band in range(3):
            for layout in ("first","second"):
                block = ratios(data[shape+str(band),mode,layout])
                if not (median(block)>=1.04 and sum(x>1 for x in block)>=13):
                    return fallback("training gate")
        stage = "inline" if kernel=="bytesum" else "bulk"
        pin = case["artifacts"]["inline"]["elf"] if stage=="inline" else BULK[kernel]
        raw = (folder/(stage+".o")).read_bytes()
        if digest(raw)!=pin:
            return fallback("candidate identity")
        return raw,dict(choice="context",reason="matching local calibration",stage=stage)
    except (ValueError,TypeError,KeyError,IndexError,ArithmeticError,StopIteration,OSError):
        return fallback("candidate or calibration unavailable")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("prior",type=Path,help="hia_effect_call_plans source directory")
    parser.add_argument("work",type=Path,help="local bulk benchmark directory")
    parser.add_argument("kernel",choices=KEYS)
    parser.add_argument("output",type=Path,help="new ELF object with symbol f0")
    parser.add_argument("--mode",choices=MODES,default="cold")
    parser.add_argument("--shape",default="unknown")
    args = parser.parse_args()
    data,decision = choose(args.prior,args.work,args.kernel,args.shape,args.mode)
    with args.output.open("xb") as out:
        out.write(data)
    print(json.dumps(dict(**decision,sha256=digest(data),kernel=args.kernel,
                          shape=args.shape,mode=args.mode,bytes=len(data)),sort_keys=True))


if __name__=="__main__":
    main()
