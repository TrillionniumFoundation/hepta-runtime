# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
from cases import FILE,SOURCE,expected,split,controls,require,pin,digest,dump


@lru_cache(maxsize=1)
def program(path):
    from hepta.hia_agent_assembly import assemble_program
    return assemble_program(pin(path,SOURCE))


def compare(item):
    from hepta.hia_agent_buffers import reference_observation
    path,(name,raw,cap,space) = item
    q = dict(function="f0",arguments=[dict(bytes_hex=buf.hex()) for buf in (raw,b"\xa5"*cap,b"\x6f"*space)])
    state = reference_observation(program(path),q,(("f0",1048576),),steps=10_000_000,heap=0)
    value,out,work = expected(raw,cap,space)
    require(state["status"]=="returned" and state["values"]==[value] and
            [b["sha256"] for b in state["buffers"]]==list(map(digest,(raw,out,work))),name)
    return name,[digest(raw),value,digest(out),digest(work),state["ledger"]["steps"]]


if __name__=="__main__":
    he,rt,dest = map(Path,sys.argv[1:])
    sys.path.insert(0,str(he))
    jobs = [(rt/FILE,v) for tag,p,v in split() if p!="wire_budget"]
    jobs.extend((rt/FILE,v) for v in controls() if v[0].startswith(("utf","bad","input","output")) or
                v[0].split("_")[1] in ("0","7","8","31","32","33","63","64","65","127","128","129"))
    with ProcessPoolExecutor(max_workers=3) as pool:
        results = dict(pool.map(compare,jobs))
    require(len(jobs)==len(results),"duplicate frames")
    dump(dest,results)
    print("VM",len(results),sum(v[-1] for v in results.values()),digest(dest.read_bytes()))
