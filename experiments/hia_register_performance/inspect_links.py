# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Trusted ELF identity and link comparison before running the fixed x86-64 harness."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from programs import BODIES


def need(ok):
    if not ok:
        raise ValueError("static or link mismatch")


class Image:
    def __init__(self, path, machine, kind):
        self.raw = Path(path).read_bytes()
        need(self.raw[:6]==b"\x7fELF\2\1" and unpack_from("<HH",self.raw,16)==(kind,machine))
        at, = unpack_from("<Q",self.raw,40)
        stride,n = unpack_from("<HH",self.raw,58)
        need(stride==64 and n>0)
        self.sections = [unpack_from("<IIQQQQIIQQ",self.raw,at+stride*i) for i in range(n)]
        sym, = [s for s in self.sections if s[1]==2]
        base = self.sections[sym[6]][4]
        self.names = {}
        for i in range(sym[4],sym[4]+sym[5],24):
            name,attr,_,index,addr,size = unpack_from("<IBBHQQ",self.raw,i)
            if attr==18 and index:
                symbol = self.raw[base+name:self.raw.index(0,base+name)].decode("ascii")
                self.names[symbol]=(index,addr,size)

    def code(self, name, prefix=0):
        index,addr,size = self.names[name]
        _,_,flags,va,offset,n,*_ = self.sections[index]
        need(flags==6 and prefix<=addr-va and size>0 and addr-va+size<=n)
        start = offset+addr-va
        return self.raw[start-prefix:start+size]


def main():
    policy = json.loads(Path("policy.json").read_text())["items"]
    report = {}
    for arch,machine in (("x",62),("a",183)):
        links = [Image(name,machine,2) for name in
                 (("first","second") if arch=="x" else ("arm_base","arm_reg"))]
        for name in [*BODIES,'blend']:
            data = report[arch+"_"+name] = {}
            for kind in ("base","reg","rust","gcc","clang"):
                if arch=="a" and kind=="gcc":
                    continue
                hia = kind in ("base","reg")
                fn = "route" if hia and name=="blend" else name
                stem = kind+"_"+fn
                file = f"{arch}_{stem if hia else kind}.o"
                obj = Image(file,machine,1)
                export = fn if hia else stem
                # Include the x64 baseline's private function before its public ABI wrapper.
                prefix = obj.names[export][1] if hia else 0
                code = obj.code(export,prefix)
                if hia:
                    need(len(code)==policy[arch+"_"+fn][kind])
                offsets = []
                for order,link in enumerate(links):
                    if arch=="a" and hia and (order==0)!=(kind=="base"):
                        continue
                    public = fn if arch=="a" and hia else stem
                    need(code==link.code(public,prefix))
                    offsets.append(link.names[public][1]%64)
                data[kind] = dict(bytes=len(code),sha256=sha256(code).hexdigest(),offset_mod64=offsets)
    print(json.dumps(report,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
