# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Spawn a fresh assembler and read a full pinned f0 object on each request."""
from pathlib import Path
from time import perf_counter_ns
from statistics import median
import json
import random
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from pins import SAMPLE,ELFS,TOOLS,digest,pinned,require


def main():
    hepta,folder = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    src = pinned(hepta/"examples/hia_bootstrap/bytesum.hepta",SAMPLE)
    src = src.replace(b" selfhost\n",b" selfhost_elf\n",1)
    data = {key:[] for key in TOOLS}
    names = list(data)
    rng = random.Random(407)
    for key,pin in TOOLS.items():
        pinned(folder/key,pin)
    for _ in range(31):
        rng.shuffle(names)
        for key in names:
            cmd = [folder/key]
            start = perf_counter_ns()
            result = subprocess.run(cmd,input=src,capture_output=True,check=True)
            duration = perf_counter_ns()-start
            require(not result.stderr and digest(result.stdout)==ELFS[key],"request drift")
            data[key].append(duration)
    print("fresh process assembler median ns",{k:median(v) for k,v in data.items()})
    (folder/"assembly_ns.json").write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")


if __name__=="__main__":
    main()
