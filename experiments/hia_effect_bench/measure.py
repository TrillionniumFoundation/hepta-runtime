# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Paired hot/full blocks and fresh-process single calls. Training precedes both held-out corpora."""
from pathlib import Path
from time import perf_counter_ns
import csv
import json
import os
import random
import struct
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build import KEYS,KINDS,dump,digest,require,read_report,validate

SPLITS = {
    "train":(0x9416ad7d,(17,319,4099)),
    "A":(0x5f39c123,(19,401,8191)),
    "B":(0xcfbb22a5,(31,511,12289)),
}
MODES = ("hot","full","cold")


def make_frame(path,key,data,cap,space):
    from cases import expected
    out = bytes((i*53+0xa5)&255 for i in range(cap))
    workspace = b"x"*space
    value,(readonly,after,finish) = expected(key,[data,out,workspace])
    require(readonly==data and len(after)==cap and len(finish)==space,"reference")
    trap = int(value=="bounds")
    header = struct.pack("<6Q",KEYS.index(key),len(data),cap,space,0 if trap else value,trap)
    raw = header+data+out+workspace+after+finish
    path.write_bytes(raw)
    return dict(kernel=key,input_bytes=len(data),capacity=cap,workspace=space,
                value=value,frame_sha256=digest(raw))


def corpus(folder,split):
    seed,sizes = SPLITS[split]
    rng = random.Random(seed)
    data = {}
    for band,n in enumerate(sizes):
        for label in ("hash","plain","refusal","ascii","escape"):
            path = folder/(label+str(band))
            if label=="hash":
                key,source,cap = "bytesum",rng.randbytes(n),9
            elif label in ("plain","refusal"):
                flag = int(label=="refusal")
                source = b"HMRFQ001"+struct.pack("<QQ",flag,n)+rng.randbytes(n)
                key,cap = "multi",n+72
            else:
                key = "wire"
                chars = b"abcdefghijklmnoPQRS0123456789."
                if label=="escape":
                    chars += b'"\\\x00\x01\x03\x0b\t\n\r\f\b\x1f'
                source = bytes(rng.choices(chars,k=n))
                cap = 6*n+90
            row = make_frame(path,key,source,cap,8)
            require(row["value"]<0xfffffffd,"timing a malformed request")
            data[path.name] = dict(**row,shape=label,band=band,payload=n)
    return data


def preflight(folder,executables):
    from cases import samples
    passed = traps = 0
    for key in KEYS:
        for name,data,cap,space in samples(key):
            path = folder/("edge-"+key+"-"+name)
            row = make_frame(path,key,data,cap,space)
            for exe in executables:
                subprocess.run([exe,"check",path,"0"],check=True,timeout=5)
                passed += len(KINDS)
                if row["value"]=="bounds":
                    traps += len(KINDS)
    return dict(invocations=passed,signal_prefix_checks=traps)


def main():
    hepta,im,work = [Path(x).resolve(strict=True) for x in sys.argv[1:4]]
    split = sys.argv[4]
    require(split in SPLITS and len(os.sched_getaffinity(0))==1,"split / CPU affinity")
    sys.path[:0]=[str(im),str(hepta)]
    build = json.loads((work/"build.json").read_text())
    reference = read_report(im)
    validate(work/"verified",reference)
    executables = [work/"first",work/"second"]
    for path in executables:
        require(digest(path.read_bytes())==build["links"][path.name]["sha256"],"executable changed")
    policy = None
    if split!="train":
        raw = (work/"policy.json").read_bytes()
        require(json.loads(raw)["training_sha256"]==digest((work/"train.csv").read_bytes()),"freeze")
        policy = digest(raw)
    folder = work/split
    folder.mkdir(mode=0o700)
    edges = preflight(folder,executables) if split=="train" else {}
    items = corpus(folder,split)
    schedule = list(items)
    rng = random.Random(SPLITS[split][0]^0x69e1fba2)
    rng.shuffle(schedule)
    start = perf_counter_ns()
    with (work/(split+".csv")).open("x") as f:
        writer = csv.writer(f,lineterminator="\n")
        writer.writerow(["case","layout","mode","round","kind","calls","ns"])
        for case in schedule:
            rng.shuffle(executables)
            for exe in executables:
                path = folder/case
                require(digest(path.read_bytes())==items[case]["frame_sha256"],"fixture changed")
                output = subprocess.check_output([exe,"run",path,str(rng.getrandbits(32))],timeout=30,text=True)
                for row in output.splitlines():
                    mode,index,k,count,ns = map(int,row.split(","))
                    writer.writerow([case,exe.name,MODES[mode],index,KINDS[k],count,ns])
                order = list(range(len(KINDS)))
                for index in range(9):
                    rng.shuffle(order)
                    for k in order:
                        command = [exe,"once",path,str(k)]
                        before = perf_counter_ns()
                        subprocess.run(command,check=True)
                        elapsed = perf_counter_ns()-before
                        writer.writerow([case,exe.name,"cold",index,KINDS[k],1,elapsed])
    dump(work/(split+".json"),dict(split=split,seed=SPLITS[split][0],order=schedule,
         elapsed_ns=perf_counter_ns()-start,cases=items,freeze=policy,preflight=edges))
    print(split,"complete",edges,flush=True)


if __name__=="__main__":
    main()
