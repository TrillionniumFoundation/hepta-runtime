# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline profile recommendation. Call once per workload, outside the timed loop."""
import argparse
import json
import os
from pathlib import Path
from struct import unpack_from
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
os.environ["HIA_UNICODE_FOLLOW"] = "1"
from inventory import HERE,IMAGES,HIA,FLAT,cpu
from inputs import MODES,PROFILES,digest,pin,require,context,profiles
from follow import NAMES,revised

SRC = "hia/native/text_result_constructor.hepta"
SOURCE = "785315acd60821313e4683df67e0b83c59c572d798ad3849efaa3108a9e36d58"
PIN = {
    "evidence":("3dd516df159033807c8987a1311cf50b7c59724cf483db7756606e474c074527",
                "3816aaf0807840fb616fbf87782654d65545615128acdaaf08f29bcafd1a95ca"),
    "held":("e1bf65071ef4b31cd6569393b8a4e9e1a3dca282a1985f5a2f919348381d8779",
            "9a238f85fc9caaff857fdc53268bf88b4bc1f61ee4922b2643a490314d73e09e"),
}


def matches(profile,s,cap,space):
    if not 64<=len(s)<=2112 or not (0<=cap<2**64 and 0<=space<2**64):
        return False
    magic,op,a,b,n,x,y,z = unpack_from("<8s7Q",s)
    if (magic,op)!=(b"HRTCRQ01",1) or a>1 or b>2 or n!=len(s)-64 or x or y or z:
        return False
    body = s[64:]
    try:
        value = body.decode("utf-8")
    except UnicodeError:
        return False
    esc = sum(c<32 or c in (34,92) for c in body)
    long = sum(c<32 and c not in (8,9,10,12,13) for c in body)
    needed = 65+(35 if b==1 else 59)+n+esc+4*long+19-a
    if space<16384+n or cap<needed:
        return False
    if body.isascii():
        # The earlier tiny proposal is inappropriate for dense controls.
        if profile=="tiny":
            return 2<=n<=47 and long==0 and esc<=1
        return profile=="small" and 3<=n<=49
    if profile=="brief":
        return 6<=n<=46 and esc<=3 and not long
    if profile=="mixed":
        return 221<=n<=664 and 9*n<=100*esc<=15*n and not long
    if profile=="long":
        return 238<=n<=676 and 20*n<=100*esc<=31*n and 8*n<=100*long<=13*n
    if esc:
        return False
    if profile=="han":
        return 456<=n<=1302 and 3*len(value)==n and all(0x4e00<=ord(c)<=0x9fff for c in value)
    if profile=="symbols":
        return 608<=n<=1736 and len(value)*4==n
    if profile=="east":
        return 704<=n<=1701 and all(ord(c)>2047 for c in value)
    return profile=="stream" and 353<=n<=973 and any(c.isascii() for c in value)


def pick(work,src,host,profile,mode,s,cap,space,strict=False):
    if digest(src)!=SOURCE or mode not in MODES or not matches(profile,s,cap,space):
        return None
    stage = "held" if profile in NAMES else "evidence"
    policy,run = PIN[stage]
    if json.loads(pin(HERE/stage/"runs.json",run))["cpu"]!=host:
        return None
    choice = json.loads(pin(HERE/stage/"policy.json",policy))[profile+"/"+mode]
    if not choice["update"] or strict and not choice["strict_cross"]:
        return None
    plan = choice["proposal"]
    pin(work/"ordinary.flat",FLAT)
    data = pin(work/(str(HIA[5:].index(plan))+".o"),IMAGES[plan])
    return plan,data


def verify(block,work,src,host):
    context(block)
    from cases import req
    counts = {"NoUpdate":0}
    for tag,p,(name,s,c,w) in [*profiles(),*revised()]:
        require(matches(p,s,c,w),name)
        for m in MODES:
            result = pick(work,src,host,p,m,s,c,w)
            expected = m=="rotating" or p in ("brief","mixed","long","han","symbols")
            require(bool(result)==expected,name)
            key = result[0] if result else "NoUpdate"
            counts[key] = counts.get(key,0)+1
            require(not pick(work,src,host,p,m,s,c,w,True),"strict")
    dense = req(bytes(range(32)))
    require(not matches("tiny",dense,900,17000) and matches("small",dense,900,17000),"controls")
    base = (src,host,"small","rotating",dense,900,17000)
    for i,v in ((0,src+b" "), (1,{}), (2,"unknown"), (3,"other"), (4,dense[:-1]),
                (4,req(b"\xc0\x80a")), (5,32), (6,16384)):
        require(not pick(work,*base[:i],v,*base[i+1:]),"rejection")
    print(json.dumps(counts,sort_keys=True))


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("runtime",type=Path)
    args.add_argument("work",type=Path)
    args.add_argument("--check",type=Path,metavar="HIA_EFFECT_BLOCK")
    args.add_argument("--profile",choices=PROFILES+NAMES)
    args.add_argument("--mode",choices=MODES)
    args.add_argument("--capacity",type=int,default=0)
    args.add_argument("--space",type=int,default=0)
    args.add_argument("--emit",action="store_true")
    args.add_argument("--strict",action="store_true")
    opt = args.parse_args()
    if opt.check:
        return verify(opt.check,opt.work,(opt.runtime/SRC).read_bytes(),cpu())
    try:
        result = pick(opt.work,(opt.runtime/SRC).read_bytes(),cpu(),opt.profile,opt.mode,
                      sys.stdin.buffer.read(2113),opt.capacity,opt.space,opt.strict)
    except (OSError,ValueError):
        result = None
    if opt.emit:
        if not result:
            sys.exit("NoUpdate")
        sys.stdout.buffer.write(result[1])
        return
    print(json.dumps(dict(state="Candidate",plan=result[0],bytes=len(result[1]),sha256=digest(result[1]))
                     if result else dict(state="NoUpdate")))


if __name__=="__main__":
    main()
