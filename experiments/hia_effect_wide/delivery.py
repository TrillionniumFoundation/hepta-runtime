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
from author import SOURCE,PATH
from select_object import choose
from shared import OBJECTS,TOOLS,HERE,require,dump,pin,digest
from results import MODES,SHAPES


def observe(item):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    folder,case,meta,source,sha,split = item
    raw = (folder/case).read_bytes()
    require(digest(raw)==meta["frame"],"held-out frame")
    index,n,cap,w,result,trap = struct.unpack_from("<6Q",raw)
    require(not trap and index==0 and result==meta["value"],"held-out request")
    rows = []
    start = 48
    for size in (n,cap,w,cap,w):
        rows.append(raw[start:start+size])
        start += size
    require(start==len(raw),"extent")
    core = assemble_program(pin(source,sha))
    desc = {"function":"f0","arguments":[{"bytes_hex":s.hex()} for s in rows[:3]]}
    actual = reference_observation(core,desc,(("f0",1<<20),),steps=10_000_000,heap=0)
    require(actual["status"]=="returned" and actual["values"]==[result]
            and [v["sha256"] for v in actual["buffers"]]==[digest(rows[i]) for i in (0,3,4)],
            "VM observation drift")
    return dict(split=split,case=case,stage=source.stem,steps=actual["ledger"]["steps"])


def main():
    hepta,runtime,prior,work = (Path(p).resolve(strict=True) for p in sys.argv[1:])
    sys.path.insert(0,str(hepta))
    policy = json.loads((work/"policy.json").read_text())
    frozen = digest((work/"policy.json").read_bytes())
    runs = json.loads((work/"runs.json").read_text())
    tests = []
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        def deliver(root,shape,mode,expected,schedule="auto"):
            out = home/("result"+str(len(tests))+".o")
            cmd = [sys.executable,"-IB",HERE/"select_object.py",prior,root,out,"--shape",shape,
                   "--mode",mode,"--schedule",schedule]
            reply = json.loads(subprocess.check_output(cmd))
            require(reply["choice"]==expected and digest(out.read_bytes())==reply["sha256"]==OBJECTS[expected],
                    "delivery")
            tests.append(reply)
        for shape in SHAPES:
            for mode in MODES:
                deliver(work,shape,mode,policy["rules"][shape][mode]["choice"])
        for k in OBJECTS:
            deliver(work,"unknown","cold",k,k)
        deliver(work,"unknown","hot","base")
        deliver(work,"clean","cold","base")
        deliver(home,"clean","hot","base")
        for name in ("policy.json","train.csv","runs.json"):
            shutil.copyfile(work/name,home/name)
        (home/"wide.o").write_bytes(b"stale")
        deliver(home,"clean","hot","base","wide")
        for k in TOOLS:
            name = k+".o"
            shutil.copyfile(work/name,home/name)
        (home/"train.csv").write_bytes(b"unrelated")
        deliver(home,"clean","hot","base")
        def missing():
            raise ValueError("missing AVX-512BW")
        for k in ("auto","wide","move"):
            data,status = choose(prior,work,"clean","hot",k,detect=missing)
            require(digest(data)==OBJECTS["base"] and status["choice"]=="base","unsupported CPU")
        (home/"wire").mkdir()
        (home/"wire/base.o").write_bytes(b"unreviewed")
        out = home/"refuse.o"
        result = subprocess.run([sys.executable,"-IB",HERE/"select_object.py",home,work,out],
                                capture_output=True)
        require(result.returncode!=0 and not out.exists(),"missing original")
    jobs = []
    for tag in ("G","H"):
        require(runs[tag]["policy"]==frozen,"frozen set")
        for case,meta in runs[tag]["frames"].items():
            jobs.append((work,case,meta,runtime/PATH,SOURCE,tag))
    with ProcessPoolExecutor(max_workers=2) as pool:
        rows = list(pool.map(observe,jobs))
    dump(work/"delivery.json",dict(decisions=tests,no_original="withheld",
         unsupported_isa_fallback_checks=3,held_core_vm=rows))
    print(len(tests),"object choices, 3 missing ISA fallbacks, 1 refusal,",len(rows),"held-out VM checks")


if __name__=="__main__":
    main()
