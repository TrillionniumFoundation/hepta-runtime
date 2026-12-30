# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check every exact train and held-out frame in the original HIA Core VM."""
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from support import FILE,RAW,pin,digest,context,frame,frames,require,dump


@lru_cache(maxsize=1)
def load_source(path):
    from hepta.hia_agent_assembly import assemble_program
    return assemble_program(pin(path,RAW))


def observe(item):
    from hepta.hia_agent_buffers import reference_observation
    path,name,raw = item
    index,n,cap,space,value,trap = struct.unpack_from("<6Q",raw)
    require(index==0 and trap==0 and value<=65536,"timing frame protocol")
    pos,arrays = 48,[]
    for width in (n,cap,space,cap,space):
        arrays.append(raw[pos:pos+width])
        pos+=width
    require(pos==len(raw),"frame extent")
    q = dict(function="f0",arguments=[dict(bytes_hex=x.hex()) for x in arrays[:3]])
    state = reference_observation(load_source(path),q,(("f0",1048576),),steps=10_000_000,heap=0)
    require(state["status"]=="returned" and state["values"]==[value]
            and [b["sha256"] for b in state["buffers"]]==[digest(arrays[i]) for i in (0,3,4)],name)
    return name,dict(frame=digest(raw),steps=state["ledger"]["steps"],result=value)


if __name__=="__main__":
    hepta,rt,ew,work = (Path(v).resolve(strict=True) for v in sys.argv[1:])
    context(ew,rt)
    sys.path.insert(0,str(hepta))
    jobs = [(rt/FILE,name,frame(src,len(src)*6+90)) for name,src,meta in frames(rt)]
    with ProcessPoolExecutor(max_workers=2) as pool:
        rows = dict(pool.map(observe,jobs))
    require(len(rows)==216,"missing VM runs")
    dump(work/"vm.json",rows)
    print(len(rows),"exact Core VM checks",digest((work/"vm.json").read_bytes()))
