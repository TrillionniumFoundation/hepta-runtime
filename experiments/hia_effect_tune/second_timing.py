# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Diagnostic, repeated input, only the two HIA implementations of the whole second f0."""
import ctypes as ct
import json
from pathlib import Path
import random
from statistics import median
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from support import cpu,pin,digest,require,dump,HERE
from frozen import WAVE,ALIGN
from second import cases,verify,invoke,load


def wrapper(work,name):
    lib = work/(name+".batch.so")
    subprocess.run(["gcc","-O3","-shared","-fPIC","-Wl,-z,noexecstack,-Bsymbolic",
                    HERE/"batch.c",work/(name+".o"),"-o",lib],timeout=20,check=True)
    f = ct.CDLL(str(lib)).sample
    f.argtypes = [ct.c_void_p,ct.c_size_t]*3+[ct.c_uint64]*2
    f.restype = ct.c_uint64
    return f


def sample(fn,inputs,start,row,count):
    def loop(*args):
        nonlocal ns
        ns = fn(*args,count,row["status"])
        require(ns>0,"timed calls")
        return row["status"]
    ns = 0
    require(invoke(loop,inputs,start)==(row["status"],row["post"]),"after timed calls")
    return ns


if __name__=="__main__":
    require(WAVE==1,"use the original predeclared profiles")
    rt,work = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    result = dict(cpu=cpu(),check=verify(work),cases={})
    vm = json.loads((work/"second.json").read_bytes())
    require(result["check"]["new"]==vm["new"],"image identity")
    objs = ("ordinary","private")
    plain = [load(work,obj) for obj in objs]
    loops = [wrapper(work,obj) for obj in objs]
    rng = random.Random(0xEC107)
    for key,inputs in cases(rt):
        if not key.startswith(("train_","K_","L_")):
            continue
        row = vm["rows"][key]
        require(list(map(digest,inputs))==row["inputs"],key)
        ratios = []
        records = []
        for start in ALIGN:
            for fn in plain:
                require(invoke(fn,inputs,start)==(row["status"],row["post"]),key)
            counts = []
            for fn in loops:
                count = 1
                while count<65536 and sample(fn,inputs,start,row,count)<500_000:
                    count*=2
                counts.append(count)
            times = []
            for _ in range(17):
                order = [0,1]
                rng.shuffle(order)
                ns = [0,0]
                for k in order:
                    ns[k] = sample(loops[k],inputs,start,row,counts[k])
                ratios.append(ns[0]*counts[1]/(ns[1]*counts[0]))
                times.append([order[0],*ns])
            records.append(dict(alignment=start,calls=counts,rounds=times))
        print(key,row["status"],round(median(ratios),4))
        result["cases"][key] = dict(status=row["status"],speedup=median(ratios),records=records)
    require(len(result["cases"])==5,"whole f0 diagnostic profiles")
    dump(work/"second_timing.json",result)
