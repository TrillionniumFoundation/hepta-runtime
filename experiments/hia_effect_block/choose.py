# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Match bounded request context, verify local tool/image identities and retain the original on doubt."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from cases import FILE,SOURCE,U,MODES,split,controls,require,pin,dump,digest
from common import HIA,IMAGES,TOOLS,HERE,FLAT,cpu

REVIEW = "fa912dd1943e4e97d1923c79f4d048e0f83b066956f151daa07c7b0c4e983273"
PREVIOUS = "be808871927d2560aec2a7e79223189149ad30ee9e01cfff9afb0dc760e3b280"


def identify(raw,cap,space):
    if not 64<=len(raw)<=65600 or not (32<=cap<2**64 and 0<=space<2**64):
        return None
    magic,op,a,b,n,x,y,z = U.unpack_from(raw)
    if (magic,op)!=(b"HRTCRQ01",1) or a>1 or b>2 or n!=len(raw)-64 or x or y or z:
        return None
    if space<n+16384:
        return "grow"
    text = raw[64:]
    high = not text.isascii()
    if high:
        try:
            text.decode()
        except UnicodeDecodeError:
            return None
    escaped = sum(v<32 or v in (34,92) for v in text)
    long = sum(v<32 and v not in (8,9,10,12,13) for v in text)
    needed = 65+(35 if b==1 else 59)+n+escaped+4*long+19-a
    if cap<needed:
        return None
    if high:
        return "native_utf8" if n<=2048 else None
    if n<=64:
        return "native_ascii"
    if 65459<=n<=65461 and escaped==0:
        return "wire_budget"
    if 1024<=n<=2200:
        if escaped<=n//80 and escaped:
            return "sparse"
        if n//22<=escaped<=n//12 and long:
            return "mixed"
        if n//5<=escaped<=n//3:
            return "dense"
    return None


def pick(raw,cap,space,mode,host,source):
    policy = json.loads(pin(HERE/"evidence"/"policy.json",REVIEW))
    if host!=policy["cpu"] or digest(source)!=SOURCE or mode not in MODES:
        return None
    profile = identify(raw,cap,space)
    if profile is None:
        return None
    choice = policy["choices"][profile+"/"+mode]
    if choice["keep"] or choice["final"]=="ordinary":
        return None
    return choice["final"]


def candidate(work,name):
    baseline = pin(work/"ordinary.flat",FLAT)
    if name=="existing":
        tool = work/"existing.stage"
        pin(tool,PREVIOUS)
    else:
        idx = HIA[2:].index(name)
        tool = work/(str(idx)+".tool")
        pin(tool,TOOLS[idx])
    obj = subprocess.check_output([tool],input=baseline,timeout=10)
    require(digest(obj)==IMAGES[name],"candidate drift")
    return obj


def verify(work,src,host):
    policy = json.loads(pin(HERE/"evidence"/"policy.json",REVIEW))
    data = {"profiles_checked":0,"keep":0,"proposals":{}}
    require(policy["cpu"]==host and digest(src)==SOURCE,"reference host and program")
    for tag,profile,(_,raw,cap,space) in split():
        require(identify(raw,cap,space)==profile,profile)
        for m in MODES:
            chosen = pick(raw,cap,space,m,host,src)
            target = policy["choices"][profile+"/"+m]
            require((chosen is None)==target["keep"],"rollback")
            if chosen:
                require(chosen==target["final"],"wrong profile")
                if chosen not in data["proposals"]:
                    data["proposals"][chosen] = digest(candidate(work,chosen))
            else:
                data["keep"]+=1
            data["profiles_checked"]+=1
    require(data["keep"]>=12,"expected unchanged grow profiles")
    _,_,(_,raw,cap,space) = next(split())
    for request in (raw[:-1],raw+b" ",b"x"*80000):
        require(pick(request,cap,space,"full",host,src) is None,"outside frame")
    for mode,cpu_id,source in (("other",host,src),("full",{},src),("full",host,src+b" ")):
        require(pick(raw,cap,space,mode,cpu_id,source) is None,"no matching evidence")
    for key,raw,cap,space in controls():
        if key.startswith(("bad","utf","input")) and key!="utf8":
            require(pick(raw,cap,space,"rotating",host,src) is None,key)
    dump(work/"selector.json",data)
    print(data)


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("runtime",type=Path)
    ap.add_argument("work",type=Path)
    ap.add_argument("--check",action="store_true")
    ap.add_argument("--mode",choices=MODES)
    ap.add_argument("--capacity",type=int,default=0)
    ap.add_argument("--space",type=int,default=0)
    ap.add_argument("--emit",action="store_true")
    args = ap.parse_args()
    if args.check:
        verify(args.work.resolve(),(args.runtime/FILE).read_bytes(),cpu())
    else:
        try:
            data = sys.stdin.buffer.read(65601)
            selected = pick(data,args.capacity,args.space,args.mode,cpu(),(args.runtime/FILE).read_bytes())
            obj = candidate(args.work.resolve(),selected) if selected else None
        except (OSError,ValueError,subprocess.SubprocessError):
            obj = None
        if args.emit:
            if not obj:
                print("NoUpdate",file=sys.stderr)
                sys.exit(2)
            sys.stdout.buffer.write(obj)
        else:
            reply = {"state":"NoUpdate"} if not obj else {
                "state":"Candidate","plan":selected,"bytes":len(obj),"sha256":digest(obj)}
            print(json.dumps(reply))
