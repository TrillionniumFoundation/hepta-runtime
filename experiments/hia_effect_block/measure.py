# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed workload, two link orders and four pointer alignments per profile."""
from pathlib import Path
import json
import os
import random
import struct
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import LAYOUT,cpu,frame,HERE,SELECT
from cases import PROFILE,ALIGN,SPLITS,split,require,dump,digest,pin
from stats import choose,save


def main(work):
    host = cpu()
    require(len(os.sched_getaffinity(0))==1,"one CPU")
    atlas = json.loads((work/"frames.json").read_bytes())["frames"]
    vm = json.loads((work/"vm.json").read_bytes())
    for k,values in vm.items():
        require(values[:4]==atlas[k],k)
    fixed = json.loads(pin(HERE/"samples.json",SELECT))["samples"]
    build = json.loads((work/"build.json").read_bytes())
    require(build["cpu"]==host,"CPU changed")
    for layout in LAYOUT:
        pin(work/layout,build["links"][layout]["sha"])
    groups = {}
    for tag,p,v in split():
        key,s,cap,space = v
        packet,record = frame(v)
        require(fixed[key]==[tag,p,digest(s),cap,space] and record==atlas[key],"experiment frame")
        require(key in vm or p=="wire_budget","VM comparison")
        groups.setdefault((tag,p),[]).append(packet)
    manifest = dict(cpu=host,vm=digest((work/"vm.json").read_bytes()),
                    build=digest((work/"build.json").read_bytes()),frames=digest((work/"frames.json").read_bytes()))
    frozen = None
    for i,tag in enumerate(SPLITS):
        rng = random.Random(0x591158+i)
        schedule = [(p,l,a) for p in PROFILE for l in LAYOUT for a in range(len(ALIGN))]
        rng.shuffle(schedule)
        start = time.perf_counter_ns()
        path = work/(tag+".rows")
        with path.open("x") as out:
            for p,layout,align in schedule:
                requests = groups[tag,p]
                packet = struct.pack("<3Q",rng.getrandbits(32),len(requests),align)+b"".join(requests)
                result = subprocess.check_output([work/layout,"measure"],input=packet,timeout=80)
                for line in result.decode("ascii").splitlines():
                    print(p,layout,align,line,file=out)
        manifest[tag] = dict(frozen=frozen,ns=time.perf_counter_ns()-start,rows=digest(path.read_bytes()))
        print(tag,manifest[tag],flush=True)
        if tag=="train":
            rule = choose(work,host)
            dump(work/"train_policy.json",rule)
            frozen = digest((work/"train_policy.json").read_bytes())
            print("frozen",frozen,flush=True)
    dump(work/"runs.json",manifest)
    save(work)


if __name__=="__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
