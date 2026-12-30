# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import json
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import HERE,ELF,require,pin,dump
from frozen import MODES,SHAPES
from select_object import choose,BASE


def test(work):
    decisions = []
    rule = json.loads((work/"policy.json").read_bytes())
    pins = {"base":BASE,**ELF}
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        def cli(folder,expected,shape="unknown",mode="cold",plan="auto"):
            out = root/(str(len(decisions))+".o")
            cmd = [sys.executable,"-IB",HERE/"select_object.py",folder,out,"--shape",shape,
                   "--mode",mode,"--plan",plan]
            reply = subprocess.run(cmd,capture_output=True)
            if expected is None:
                require(reply.returncode!=0 and not out.exists(),"unchecked baseline")
                return
            item = json.loads(reply.stdout)
            require(reply.returncode==0 and item["choice"]==expected
                    and item["sha256"]==pins[expected],"wrong choice")
            pin(out,pins[expected])
            decisions.append(item)
        for shape in SHAPES:
            for mode in MODES:
                cli(work,rule["choices"][shape][mode],shape,mode)
        for name in pins:
            cli(work,name,plan=name)
        cli(work,"base")
        cli(work,"base",shape="other",mode="rotating")
        (root/"base.o").write_bytes(pin(work/"base.o",BASE))
        cli(root,"base",shape="sparse",mode="rotating")
        (root/"tile.o").write_bytes(b"stale")
        cli(root,"base",plan="tile")
        (root/"base.o").write_bytes(b"mismatched")
        cli(root,None,plan="tile")
    def missing():
        raise ValueError("unsupported")
    for plan in ("auto",*ELF):
        data,status = choose(work,"dense","rotating",plan,detect=missing)
        require(status["choice"]=="base" and data==pin(work/"base.o",BASE),"CPU gating")
    dump(work/"delivery.json",dict(decisions=decisions,simulated_isa_fallback=5,refused_original=1))
    print("CLI deliveries",len(decisions))


if __name__=="__main__":
    test(Path(sys.argv[1]).resolve(strict=True))
