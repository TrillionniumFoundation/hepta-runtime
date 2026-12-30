# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""After freezing the policy, check the exact two previously unseen workloads in the Core VM."""
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build import KEYS,digest,dump,require,read_report


def observe(item):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    folder,case,meta,source,core_sha = item
    raw = (folder/case).read_bytes()
    require(digest(raw)==meta["frame_sha256"],"held-out frame")
    index,n,cap,w,result,trap = struct.unpack_from("<6Q",raw)
    require(not trap and KEYS[index]==meta["kernel"] and result==meta["value"],"held-out request")
    rows = []
    start = 48
    for size in (n,cap,w,cap,w):
        rows.append(raw[start:start+size])
        start += size
    require(start==len(raw),"extent")
    core = assemble_program(source.read_bytes())
    require(core.sha256==core_sha,"held-out HIA program")
    desc = {"function":"f0","arguments":[{"bytes_hex":s.hex()} for s in rows[:3]]}
    actual = reference_observation(core,desc,(("f0",1<<20),),steps=5_000_000,heap=0)
    require(actual["status"]=="returned" and actual["values"]==[result]
            and [v["sha256"] for v in actual["buffers"]]==[digest(rows[i]) for i in (0,3,4)],
            "VM observation drift")
    return dict(split=folder.name,case=case,stage=source.stem,steps=actual["ledger"]["steps"])


def main():
    hepta,im,work = (Path(s).resolve(strict=True) for s in sys.argv[1:])
    sys.path.insert(0,str(hepta))
    before = read_report(im)
    build = json.loads((work/"build.json").read_text())
    frozen = digest((work/"policy.json").read_bytes())
    jobs = []
    for split in ("A","B"):
        manifest = json.loads((work/(split+".json")).read_text())
        require(manifest["freeze"]==frozen,"selection changed")
        for case,meta in manifest["cases"].items():
            key = meta["kernel"]
            base = before["cases"][key]["artifacts"]
            selected,artifact = ("inline",base["inline"]) if key=="bytesum" else ("bulk",build["extra"][key])
            for name,record in (("base",base["base"]),(selected,artifact)):
                source = work/"verified"/key/(name+".asm")
                jobs.append((work/split,case,meta,source,record["core"]))
    with ProcessPoolExecutor(max_workers=2) as pool:
        rows = list(pool.map(observe,jobs))
    dump(work/"held_vm.json",rows)
    print(len(rows),"held-out VM checks")


if __name__=="__main__":
    main()
