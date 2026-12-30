# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reproduce the saved policy and statistics from raw blocks, without compiling or running kernels."""
from pathlib import Path
import json
import shutil
from statistics import median
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build import HERE,digest,require
from stats import SHAPES,calibrate,pairs,ratios,summarize


def main():
    root = Path(sys.argv[1]) if len(sys.argv)>1 else HERE/"evidence"
    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        for name in ("train.csv","build.json"):
            shutil.copyfile(root/"bulk"/name,tmp/name)
        calibrate(tmp)
        require((tmp/"policy.json").read_bytes()==(root/"bulk/policy.json").read_bytes(),"policy drift")
        for name in ("train.json","A.json","B.json","A.csv","B.csv"):
            shutil.copyfile(root/"bulk"/name,tmp/name)
        summarize(tmp)
        for name in ("summary.csv","summary.json"):
            require((tmp/name).read_bytes()==(root/"bulk"/name).read_bytes(),"summary drift")
        train = json.loads((root/"size/train.json").read_text())["cases"]
        require(train==json.loads((tmp/"train.json").read_text())["cases"],"different training inputs")
        for label in ("size","bulk"):
            data = pairs(root/label,"train")
            print(label,"training medians by shape")
            for shape in SHAPES:
                print(shape,{mode:round(median(median(ratios(rows)) for (case,m,_),rows in data.items()
                             if m==mode and case[:-1]==shape),4) for mode in ("hot","full")})
        held = json.loads((root/"bulk/held_vm.json").read_text())
        require(len(held)==60 and all(row["steps"]>0 for row in held),"held-out VM evidence")
        print("recomputed policy SHA-256",digest((tmp/"policy.json").read_bytes()))


if __name__=="__main__":
    main()
