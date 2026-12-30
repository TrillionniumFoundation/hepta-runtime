# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the real CLI and fallback decisions on private fixture copies."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build import HERE,digest,dump,require
from stats import SHAPES,MODES


def main():
    prior,work = (Path(s).resolve(strict=True) for s in sys.argv[1:])
    policy = json.loads((work/"policy.json").read_text())
    tests = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        def check(home,key,shape,mode,expected):
            out = root/("delivery"+str(len(tests))+".o")
            cmd = [sys.executable,"-IB",HERE/"select_object.py",prior,home,key,out,
                   "--shape",shape,"--mode",mode]
            reply = json.loads(subprocess.check_output(cmd))
            require(reply["choice"]==expected and digest(out.read_bytes())==reply["sha256"],"choice")
            tests.append(reply)
            return out
        for shape,kernel in SHAPES.items():
            for mode in MODES:
                check(work,kernel,shape,mode,policy["rules"][shape][mode]["choice"])
        check(work,"wire","unknown","hot","base")
        check(work,"multi","hash","full","base")
        shutil.copyfile(work/"policy.json",root/"policy.json")
        shutil.copyfile(work/"train.csv",root/"train.csv")
        source = work/"verified"/"multi"
        staged = root/"verified"/"multi"
        staged.mkdir(parents=True)
        shutil.copyfile(source/"base.o",staged/"base.o")
        check(root,"multi","plain","hot","base")
        (staged/"bulk.o").write_bytes(b"wrong object version")
        check(root,"multi","plain","hot","base")
        shutil.copyfile(source/"bulk.o",staged/"bulk.o")
        (root/"train.csv").write_bytes(b"stale")
        check(root,"multi","plain","hot","base")
        # If even the original cannot be authenticated, emit nothing.
        (staged/"base.o").write_bytes(b"unrelated")
        absent = root/"no-output.o"
        result = subprocess.run([sys.executable,"-IB",HERE/"select_object.py",prior,root,
                                 "multi",absent],capture_output=True)
        require(result.returncode!=0 and not absent.exists(),"unchecked original")
    dump(work/"delivery.json",dict(decisions=tests,missing_original="no output"))
    print(len(tests),"object deliveries, 1 unauthenticated original withheld")


if __name__=="__main__":
    main()
