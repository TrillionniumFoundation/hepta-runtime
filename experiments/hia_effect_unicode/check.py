# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite instruction inventory and local spelling/mask/extent obligations."""
import json
import re
import subprocess
import sys
from pathlib import Path
from struct import unpack_from
import z3 as z

sys.path.insert(0,str(Path(__file__).resolve().parent))
from inputs import digest,dump,require,pin
from grammar import cover
from inventory import HIA,IMAGES,TOOLS,FLAT

BRANCH = set("jmp je jne ja jb jae".split())
OPS = BRANCH | set("""
vpsubb kxorq kxnorq vpcmpnleub vpcmpnltub vmovq cmp movabs mov lea or sub add xor test shr and ret cld rep bzhi popcnt inc
vpbroadcastb vpbroadcastw vpbroadcastq vmovdqu8 vmovdqa64 vmovdqu64 vmovdqu vzeroupper
vpandd vpcmpeqb vpcmpltub korq kandnq kmovq kortestq vpmovb2m vpxord
vpshufb kshiftrq vextracti64x4 vpmovzxbw vpsllw vporq vmovdqu16 vptestmb
vpcompressb blsi blsr kmovb vmovd vpmovzxbq kxnorw vpgatherqq kmovw
""".split())
RESERVED = re.compile(r"\b([re]?(bx|bp|sp)|b[hl]|spl|bpl|r1[2-5][dbw]?)\b")


def inspect(root,n,name):
    key = str(n)
    file = root/(key+".o")
    obj = pin(file,IMAGES[name])
    ordinary = pin(root/"ordinary.flat",FLAT)
    require(obj[:7]==b"\x7fELF\2\1\1" and unpack_from("<HH",obj,16)==(1,62),"ET_REL")
    off, = unpack_from("<Q",obj,40)
    require(unpack_from("<HHH",obj,58)==(64,6,4) and off+6*64==len(obj),"section table")
    sections = [unpack_from("<IIQQQQIIQQ",obj,off+64*i) for i in range(6)]
    require([s[1] for s in sections]==[0,1,2,3,3,1],"without relocations")
    require(sections[5][2]==0 and sections[5][5]==0,"non-executable stack")
    require(sections[1][2:5]==(6,0,64),"read-execute .text")
    raw = obj[64:64+sections[1][5]]
    require(raw.endswith(ordinary) and raw==(root/(key+".expected")).read_bytes(),"whole image")
    old = len(raw)-len(ordinary)
    table = 744 if n==2 else 2048
    code = old-64-59-35-20-19-table
    require(unpack_from("<IBBHQQ",obj,sections[2][4]+48)==(1,18,0,1,0,code),"wrapper")
    listing = subprocess.check_output(["objdump","-D","-z","-b","binary","-m","i386:x86-64",
        "--stop-address="+str(code),"--insn-width=16","-M","intel",root/(key+".expected")],text=True)
    cursor = 0
    ops,edges,points = {},[],[]
    for line in listing.splitlines():
        if not re.match(r"^\s*[0-9a-f]+:\s",line):
            continue
        pos,words,asm = line.split("\t")
        pc = int(pos[:-1].strip(),16)
        encoded = bytes.fromhex(words)
        require(pc==cursor and encoded and raw[pc:pc+len(encoded)]==encoded,"instruction extent")
        cursor+=len(encoded)
        asm = asm.partition("#")[0].strip()
        op,*args = asm.split(None,1)
        require(op in OPS and not RESERVED.search(asm),asm)
        ops[pc] = op
        if op in BRANCH or "rip+" in asm:
            target = cursor+int.from_bytes(encoded[-4:],"little",signed=True)
            if op in BRANCH:
                require(target==int(args[0],16),"branch displacement")
                edges.append(target)
            else:
                require(op in ("lea","vmovdqu8"),"read-only anchors")
                points.append(target-code)
        if op not in ("jmp","ret"):
            edges.append(cursor)
    require(cursor==code and set(edges)-set(ops)=={old} and edges.count(old)==1,"entry edge")
    require(sorted(points)==[0]+([table] if n else [])+[
        table+64,table+64+59,table+64+94,table+64+114],"literal anchors")
    require(raw[:5]==bytes.fromhex("c441f96ef9") and
            raw[code-13:code-5]==bytes.fromhex("c441f97ef9c5f877") and raw[code-5]==233,
            "workspace length save and restore")
    # Independently inspect every constant for the three writing paths.
    brief = b"\0"*8+b"btn\0fr\0\0"
    require(raw[code+table:code+table+64]==brief*4,"short selector")
    for i in range(256):
        token = json.dumps(chr(i))[1:-1].encode() if i<32 or i in (34,92) else bytes([i])
        require(len(token) in (1,2,6) and 0 not in token,"nonzero")
        if n!=2:
            require(raw[code+i*8:code+i*8+8]==token.ljust(8,b"\0"),"gather")
        elif len(token)>1:
            require(raw[code+i*8:code+i*8+8]==token.ljust(6,b"\0")+bytes([(1<<len(token))-1,len(token)]),"lane")
        if len(token)<=2:
            translated = brief[i] if i<32 else i
            value = translated if len(token)==1 else 92|(translated<<8)
            require(bytes(c for c in value.to_bytes(2,"little") if c)==token,"two-byte lanes")
    tool = root/(key+".tool")
    pin(tool,TOOLS[n])
    for j in (0,1,95,96,1234,len(ordinary)-1,None):
        data = bytearray(ordinary)
        if j is None:
            data.append(1)
        else:
            data[j]^=1
        reply = subprocess.run([tool],input=data,capture_output=True,timeout=5)
        require(reply.returncode!=0 and not reply.stdout,"changed original rejected")
    return dict(sha=digest(obj),instructions=len(ops),code=code,fallback=old,literals=sorted(points),rejections=7)


def obligations():
    p,n,q,b,e,m,i,cap = z.Ints("prefix n error b esc long pos cap")
    head = z.And(z.Or(p==59,p==35),q>=0,q<=1,n>=0,n<=2**27-64)
    domain = z.And(head,b>=1,b<=64,b<=n,i>=0,i<=n-b,e>=0,e<=b,m>=0,m<=e)
    consumed = b+e+4*m
    final = 65+p+n*6+19-q
    past,rest = z.Ints("past rest")
    delta = z.Int("delta")
    result = {
        "window":z.Implies(z.And(domain,0<=delta,delta<=3),
                           z.And(0<=64+i-delta,64+i+b-delta<=64+n)),
        "suffix":z.Implies(z.And(head,n>0,1<=delta,delta<=3),
                           z.And(61<=64+n-delta,64+n-delta<64+n)),
        "unescaped":z.Implies(z.And(0<=e,0<=m,m<=e),(n+e+4*m==n)==(e==0)),
        "size":z.Implies(head,z.And(n+16384<2**32,final<2**32,final>64)),
        "offsets":z.Implies(domain,z.And(i+b<=n,b<=consumed,consumed<=384)),
        "long_free":z.Implies(z.And(domain,m==0),consumed<=2*b),
        "control":z.Implies(z.And(domain,m!=0),e>=1),
        "write":z.Implies(z.And(domain,past>=i,past<=6*i,rest>=n-i-b,rest<=6*(n-i-b),
                                65+p+past+consumed+rest+(19-q)<=cap),
                          z.And(64+p+past+consumed<cap,65+p+past+consumed+rest<=cap-19+q)),
    }
    x,y = z.BitVecs("active remaining",64)
    bit = y & -y
    before = x & (bit-1)
    next_mask = x ^ (bit|before)
    result["lane"] = z.Implies(z.And(y!=0,(y&~x)==0),
        z.And((y&before)==0,(y&next_mask)==(y&(y-1)),(before|bit|next_mask)==x,
              (next_mask&(before|bit))==0,z.ULT(y&(y-1),y)))
    statuses = {}
    for k,prop in result.items():
        s = z.Solver()
        s.set(timeout=10000)
        s.add(z.Not(prop))
        status = s.check()
        require(status==z.unsat,k)
        statuses[k] = str(status)
    return statuses


if __name__=="__main__":
    root = Path(sys.argv[1])
    data = {name:inspect(root,n,name) for n,name in enumerate(HIA[5:])}
    data["claims"] = obligations()
    data["utf8"] = cover()
    dump(root/"objects.json",data)
    print(data)
