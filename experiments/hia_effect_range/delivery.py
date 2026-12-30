# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""After freezing the policy, check the exact two previously unseen workloads in the Core VM."""
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import shutil
import subprocess
import tempfile
from pins import ELFS,PRIOR,digest,require
from results import SHAPES,FIELDS,dump

HERE = Path(__file__).resolve().parent
KEYS = ("bytesum","multi","wire")


def observe(item):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    folder,case,meta,source,core_sha,split = item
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
    actual = reference_observation(core,desc,(("f0",1<<20),),steps=10_000_000,heap=0)
    require(actual["status"]=="returned" and actual["values"]==[result]
            and [v["sha256"] for v in actual["buffers"]]==[digest(rows[i]) for i in (0,3,4)],
            "VM observation drift")
    return dict(split=split,case=case,stage=source.stem,steps=actual["ledger"]["steps"])


def main():
    hepta,work = (Path(s).resolve(strict=True) for s in sys.argv[1:])
    sys.path.insert(0,str(hepta))
    build = json.loads((work/"checked.json").read_text())
    policy = json.loads((work/"selection.json").read_text())
    frozen = digest((work/"selection.json").read_bytes())
    timings = json.loads((work/"measurements.json").read_text())
    tests = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        def check(home,key,shape,mode,expected,schedule="auto"):
            out = root/("delivery"+str(len(tests))+".o")
            cmd = [sys.executable,"-IB",HERE/"select_object.py",home,key,out,
                   "--shape",shape,"--mode",mode,"--schedule",schedule]
            reply = json.loads(subprocess.check_output(cmd))
            pin = {**ELFS[key],**PRIOR[key]}[expected]
            require(reply["choice"]==expected and digest(out.read_bytes())==reply["sha256"]==pin,"delivery")
            tests.append(reply)
        for shape,key in SHAPES.items():
            for mode in FIELDS:
                check(work,key,shape,mode,policy["choices"][shape][mode]["choice"])
        for key in ELFS:
            for name in {**ELFS[key],**PRIOR[key]}:
                check(work,key,"unknown","hot",name,name)
        check(work,"multi","unknown","hot","base")
        check(work,"wire","refusal","full","base")
        for name in ("selection.json","measurements.json","train.csv"):
            shutil.copyfile(work/name,root/name)
        source,staged = work/"multi",root/"multi"
        staged.mkdir()
        shutil.copyfile(source/"base.o",staged/"base.o")
        check(root,"multi","plain","hot","base")
        (staged/"hybrid.o").write_bytes(b"wrong object")
        check(root,"multi","plain","hot","base","hybrid")
        for stage in ("bulk","word","indexed","hybrid"):
            name = stage+".o"
            shutil.copyfile(source/name,staged/name)
        (root/"train.csv").write_bytes(b"stale")
        check(root,"multi","plain","hot","base")
        (staged/"base.o").write_bytes(b"unrelated")
        absent = root/"absent.o"
        result = subprocess.run([sys.executable,"-IB",HERE/"select_object.py",root,"multi",absent],
                                capture_output=True)
        require(result.returncode!=0 and not absent.exists(),"unchecked original")
    dump(work/"delivery.json",dict(decisions=tests,missing_original="no output"))
    print(len(tests),"object deliveries, 1 unauthenticated original withheld",flush=True)
    jobs = []
    for split in ("E","F"):
        manifest = timings[split]
        require(manifest["freeze"]==frozen,"calibration drift")
        for case,meta in manifest["frames"].items():
            key = meta["kernel"]
            for stage in ("base","word"):
                pin = build["programs"][key]["artifacts"][stage]["core"]
                jobs.append((work,case,meta,work/key/(stage+".asm"),pin,split))
    with ProcessPoolExecutor(max_workers=2) as pool:
        rows = list(pool.map(observe,jobs))
    dump(work/"held_vm.json",rows)
    print(len(rows),"held-out Core VM checks")


if __name__=="__main__":
    main()
