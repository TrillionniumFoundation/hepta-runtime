# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""End-to-end CLI fallback and exact held-out request replay in the Core VM."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from pins import MODES,ELFS,SAMPLE,digest,pinned,require
from results import SPLITS,dump


def main():
    hepta,work = (Path(x).resolve(strict=True) for x in sys.argv[1:])
    sys.path.insert(0,str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    from tools.hia_selfhost_names import profile_source
    base = pinned(hepta/"examples/hia_bootstrap/bytesum.hepta",SAMPLE)
    checked = assemble_program(base)
    raw = profile_source(base,"selfhost_elf")
    choice = json.loads((work/"selection.json").read_bytes())["kind"]
    trials = []
    def invoke(home,schedule,repeat,data=raw,nominal="stock"):
        cmd = [sys.executable,"-IB",HERE/"assemble.py",home,"--schedule",schedule]
        if repeat:
            cmd.append("--repeat")
        result = subprocess.run(cmd,input=data,capture_output=True,timeout=20)
        if nominal=="invalid":
            require(result.returncode==2 and not result.stdout,"must preserve diagnostics")
        else:
            require(result.returncode==0 and digest(result.stdout)==ELFS[nominal],"object choice")
        trials.append(dict(request=schedule,repeat=repeat,expected=nominal))
    for name in MODES:
        invoke(work,name,False,nominal=name)
    invoke(work,"auto",True,nominal=choice)
    invoke(work,"auto",False)
    invoke(work,"auto",True,b"","invalid")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        for name in ("stock","selection.json","measurements.json","train.csv"):
            shutil.copyfile(work/name,folder/name)
        (folder/"stock").chmod(0o500)
        invoke(folder,"auto",True)
        (folder/"shift").write_bytes(b"wrong compiler version")
        invoke(folder,"shift",True)
        (folder/"selection.json").write_bytes(b"{}")
        invoke(folder,"auto",True)
    report = json.loads((work/"measurements.json").read_bytes())
    observations = []
    for split in ("C","D"):
        for n in SPLITS[split][1]:
            data = (work/(split+str(n))).read_bytes()
            require(digest(data)==report[split]["frames"][str(n)],"input identity")
            inp = data[48:48+n]
            args = [inp,b"L"*9,b"Y"*8]
            query = {"function":"f0","arguments":[{"bytes_hex":s.hex()} for s in args]}
            vm = reference_observation(checked,query,(("f0",1<<20),),steps=3000000,heap=0)
            require(vm["status"]=="returned" and vm["values"]==[int.from_bytes(data[32:40],"little")]
                    and [b["sha256"] for b in vm["buffers"]]==list(map(digest,(inp,data[-17:-8],data[-8:]))),
                    "held-out VM mismatch")
            observations.append(dict(split=split,n=n,vm_steps=vm["ledger"]["steps"]))
    dump(work/"delivery.json",dict(cli=trials,vm=observations))
    print(len(trials),"CLI cases,",len(observations),"held-out VM cases")


if __name__=="__main__":
    main()
