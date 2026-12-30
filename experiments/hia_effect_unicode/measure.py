# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import os
import sys
import json
import time
import random
import struct
import subprocess

sys.path.insert(0,str(Path(__file__).resolve().parent))
from inputs import context,require,digest,dump,pin,profiles,SPLITS,PROFILES,LAYOUT,ALIGN
from inventory import cpu,frame,HERE,SELECT,VM,SECOND,FROZEN
from compact import encode
from score import train,report,SUITE


if SECOND:
    from follow import PHASE as SPLITS,NAMES as PROFILES,revised as profiles


def measure(root):
    from cases import split
    host = cpu()
    require(len(os.sched_getaffinity(0))==1,"one CPU")
    frozen = json.loads(pin(FROZEN,SELECT))
    vm = json.loads(pin(root/"vm.json",VM))
    build = json.loads((root/"build.json").read_bytes())
    atlas = json.loads((root/"frames.json").read_bytes())["frames"]
    require(host==build["cpu"],"host")
    for k,meta in vm.items():
        require(meta[:4]==atlas[k],"VM image")
    for l in LAYOUT:
        pin(root/l,build["links"][l]["sha"])
    groups = {}
    for tag,p,v in profiles():
        name,s,cap,space = v
        packet,meta = frame(v)
        require(frozen["samples"][name]==[digest(s),len(s)-64,cap,space] and
                name in vm and atlas[name]==meta,"frame")
        groups.setdefault((tag,p),[]).append(packet)
    for tag,p,v in split():
        if tag=="train" and p in SUITE:
            packet,meta = frame(v)
            require(atlas[v[0]]==meta,"reference frame")
            groups.setdefault(("historical",p),[]).append(packet)
    runs = dict(cpu=host,build=digest((root/"build.json").read_bytes()),
                atlas=digest((root/"frames.json").read_bytes()),vm=VM)
    sha = None
    for i,tag in enumerate((*SPLITS,"historical")):
        rng = random.Random(0xEE1134+i)
        ps = SUITE if tag=="historical" else PROFILES
        todo = [(p,l,a) for p in ps for l in LAYOUT for a in range(len(ALIGN))]
        rng.shuffle(todo)
        start = time.perf_counter_ns()
        path = root/(tag+".rows")
        with path.open("x") as f:
            for p,l,a in todo:
                samples = groups[tag,p]
                request = struct.pack("<3Q",rng.getrandbits(32),len(samples),a)+b"".join(samples)
                raw = subprocess.check_output([root/l,"measure"],input=request,timeout=120)
                print(p,l,a,encode(raw.decode("ascii")),file=f)
        runs[tag] = dict(rows=digest(path.read_bytes()),freeze=sha,ns=time.perf_counter_ns()-start)
        if tag==SPLITS[0]:
            policy = train(root,host)
            dump(root/"train_policy.json",policy)
            sha = digest((root/"train_policy.json").read_bytes())
        print(tag,runs[tag],flush=True)
    dump(root/"runs.json",runs)
    report(root,True)


if __name__=="__main__":
    context(Path(sys.argv[1]))
    measure(Path(sys.argv[2]).resolve())
