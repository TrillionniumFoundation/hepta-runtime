# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Trusted ELF identity and link comparison before running the fixed x86-64 harness."""
from pathlib import Path
from struct import unpack_from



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
    binaries = [Image(k,62,2) for k in ("forward","reverse")]
    count = 0
    for name in ("work","unmask","credit","bias","cancel","sweep","polynomial"):
        for label in ("original","local","flat","context","flatreg","contextreg"):
            stem = label+"_"+name
            image = Image(stem+".o",62,1)
            # Include the inner implementation before the public wrapper.
            prefix = image.names[name][1]
            code = image.code(name,prefix)
            need(all(code==binary.code(stem,prefix) for binary in binaries))
            count += 1
    need(count==42)


if __name__=="__main__":
    main()
