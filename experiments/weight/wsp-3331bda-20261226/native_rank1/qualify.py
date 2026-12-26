"""Rebuild the HIA kernel, exercise it and retain only aggregate receipts."""
import argparse,ctypes,hashlib,json,random,sys,tempfile,struct,base64
from collections import Counter
from fractions import Fraction
from pathlib import Path
from model import (H,Q,ROOT,wire,holdout,response,digest,sign,block,bits,check,view)
from rpc import LocalRPC,RUNTIME

SOURCE="32f5ff26edcba8496e13c64040382dc3eda9158d4badcef63af7e3631e39ac78"
ELF="8f76ea696d3f2987ec277997fa3ada68fbd72112431355b0a6a452c8722f5837"
CORE="8ed5cabde567c93b74119472c54bba6761c882a8d2a213c2dde79b7765a74487"
FIXTURE="06ce4ded68ec6a3dcab13a424c22c3ec92bd57aead13c0e267521561123bce58"
NAN=9221120237041090560


def reference_page(g,data):
    if not 0<=g<16 or any(abs(x)>768000 for x in data):
        return -1
    value=0
    for j in range(4):
        s=sum(sign(k,4*g+j)*v for k,v in enumerate(data))
        if s%64 or abs(s)>16000*64:
            return -1
        value+=(s//64+16000)<<(15*j)
    return value


def unpack(pages):
    return [[((p>>(15*j))&32767)-16000 for p in pages[r*16:r*16+16] for j in range(4)]
            for r in range(3)]


def reference_cert(pages):
    if any(not 0<=p<1<<60 for p in pages):
        return 0
    m=unpack(pages)
    total=sum(x*x for row in m for x in row)
    if not (0<total<=1<<34 and m[0][1]):
        return 0
    for row in m:
        for j,x in enumerate(row):
            if abs(x)>16000 or ((j>=48 or j%8==0) and x):
                return 0
            if x*m[0][1]!=row[1]*m[0][j]:
                return 0
    return total


def pack(m):
    return [sum((row[i+j]+16000)<<(15*j) for j in range(4))
            for row in m for i in range(0,64,4)]


class Driver:
    def __init__(self,root,tmp):
        sys.path.insert(0,str(root.resolve(strict=True)))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        src=(ROOT/"rank.hia").read_bytes()
        check(digest(src)==SOURCE,"assembly")
        p=assemble_program(src)
        check(p.sha256==CORE,"Core")
        image=tmp/"rank.so"
        compile_program_machine(emit_program_machine(p),program=p,output=image,linker="ld",timeout_seconds=30)
        check(digest(image.read_bytes())==ELF,"ELF")
        self.lib=ctypes.CDLL(str(image))
        self.calls=Counter()
        self.trace=hashlib.sha256()
        for name,n in {"walsh4":65,"certificate":48,"patch_word":52,"rejection":3}.items():
            fn=getattr(self.lib,name)
            fn.argtypes=[ctypes.c_int64]*n
            fn.restype=ctypes.c_int64

    def run(self,name,args,ref):
        fn=getattr(self.lib,name)
        check(len(args)==len(fn.argtypes) and all(type(x) is int and -(1<<63)<=x<1<<63 for x in args),"ABI")
        actual=int(fn(*args))
        self.calls[name]+=1
        self.trace.update(wire([name,args,actual])+b"\n")
        check(actual==ref,f"native/reference divergence in {name}")
        return actual

    def plan(self,obs):
        return [self.run("walsh4",[g,*row],reference_page(g,row)) for row in obs for g in range(16)]

    def cert(self,pages):
        return self.run("certificate",pages,reference_cert(pages))


def controls(d):
    rng=random.Random(201569362)
    for _ in range(100):
        lanes=[rng.randint(-1000,1000) for _ in range(64)]
        coded=[sum(v*sign(k,j) for j,v in enumerate(lanes)) for k in range(64)]
        pages=d.plan([coded])
        check(unpack(pages)[0]==lanes,"Walsh inversion")
        coded[0]+=1
        check(d.plan([coded])==[-1]*16,"fractional coefficient")
    for v in (-(1<<63),(1<<63)-1,-768001,768001):
        d.run("walsh4",[0,v]+[0]*63,-1)
    for g in (-1,16):
        d.run("walsh4",[g]+[0]*64,-1)
    b=[0 if j%8==0 or j>=48 else 500 for j in range(64)]
    shape=[[u*v for v in b] for u in [1,2,-3]]
    ok=pack(shape)
    check(d.cert(ok)>0,"correct rank one")
    bad={}
    for name,i,j in (("rank_two",2,2),("protected",0,0),("padding",0,49)):
        changed=[row[:] for row in shape]
        if name=="rank_two":
            changed[i][j]+=1
        else:
            for row in changed:
                row[j]=row[1]
        bad[name]=pack(changed)
    bad["norm"]=pack([[30*v for v in b]]*3)
    bad["missing_pivot"]=pack([[0]*64,*shape[1:]])
    bad["tampered_page"]=[1<<60,*ok[1:]]
    bad["negative_page"]=[-1,*ok[1:]]
    for name,pages in bad.items():
        check(d.cert(pages)==0,name)
        d.run("patch_word",[1,0,0,0,*pages],NAN)
    for index,anchor,mode in [(-1,0,0),(144,0,0),(0,-Q-1,0),(0,Q+1,0),(0,0,-1),(0,0,32)]:
        d.run("patch_word",[index,0,anchor,mode,*ok],NAN)
    for _ in range(64):
        v=[0 if j>=48 or j%8==0 else rng.randint(1,200) for j in range(64)]
        m=[[a*x for x in v] for a in (2,-1,3)]
        pages=pack(m)
        check(d.cert(pages)>0,"random rank-one")
        i=rng.randrange(144)
        q=rng.randint(-Q,Q)
        out=d.run("patch_word",[i,bits(q),q,0,*pages],bits(q+m[i//48][i%48]*H))
        d.run("patch_word",[i,out,q,1,*pages],bits(q))
        d.run("patch_word",[i,out^1,q,1,*pages],NAN)
    for mask in range(8):
        d.run("rejection",[mask&1,mask&2,3 if mask&4 else 7],mask)
    return sorted(bad)


def transaction(d,rpc,fixture,orientation):
    obs=[[orientation*x for x in row] for row in fixture["residuals"]]
    pages=d.plan(obs)
    norm=d.cert(pages)
    check(norm>0,"infeasible proposal")
    damaged=fixture["damaged"]
    base=block([bits(q) for q in damaged])
    m=unpack(pages)
    generated=[]
    for i,q in enumerate(damaged):
        ref=bits(q+m[i//48][i%48]*H)
        generated.append(d.run("patch_word",[i,bits(q),q,0,*pages],ref))
        d.run("patch_word",[i,bits(q)^1,q,0,*pages],NAN)
    edited=block(generated)
    staged=rpc.stage(base,edited)
    try:
        saved=[Fraction(v)*Q for v in struct.unpack("<144d",staged)]
        check(all(x.denominator==1 for x in saved),"inexact word")
        predictions=response(list(map(int,saved)),holdout())
        misses=sum(x!=y for a,b in zip(predictions,fixture["heldout_response"],strict=True)
                   for x,y in zip(a,b,strict=True))
        protected=sum(staged[i:i+8]!=base[i:i+8] for i in range(0,len(base),64))
        mask=d.run("rejection",[misses,protected,7],int(misses>0)+2*int(protected>0))
        inverse=block([d.run("patch_word",[i,generated[i],q,mask or 8,*pages],bits(q))
                       for i,q in enumerate(damaged)])
    finally:
        restored=rpc.restore(base)
    check(inverse==restored==base and bool(mask)==(orientation<0),"restore or decision")
    return dict(norm_squared=str(Fraction(norm,H*H)),heldout_mismatch=misses,protected_mismatch=protected,
                source_sha256=digest(view(base)),candidate_sha256=digest(view(edited)),
                restored_sha256=digest(view(restored)),patch_words=126,accept_local=mask==0,
                reject_mask=mask,restore_reason="reject" if mask else "research_close",
                inverse_byte_match=True),edited


def main():
    p=argparse.ArgumentParser()
    for k in ("hepta","runtime","input","output"):
        p.add_argument("--"+k,type=Path,required=True)
    args=p.parse_args()
    raw=args.input.read_bytes()
    check(digest(raw)==FIXTURE,"calibration digest")
    with tempfile.TemporaryDirectory(prefix="e6-rank-") as tmp:
        root=Path(tmp)
        d=Driver(args.hepta,root)
        neg=controls(d)
        with LocalRPC(args.runtime.resolve(strict=True),root) as rpc:
            outcomes={}
            bodies={}
            for label,signum in (("correct",1),("wrong",-1)):
                outcomes[label],body=transaction(d,rpc,json.loads(raw),signum)
                bodies[label]=base64.b64encode(body).decode()
        record=dict(outcomes=outcomes,negative_controls=neg,kernel_sha256=ELF,source_sha256=SOURCE,
                    core_sha256=CORE,calibration_sha256=FIXTURE,runtime_sha256=RUNTIME,tools=rpc.log,
                    native_calls=d.calls,trace_sha256=d.trace.hexdigest(),production_adopted=False,
                    scripts={f:digest((ROOT/f).read_bytes()) for f in ("model.py","rpc.py","qualify.py")})
        with args.output.open("xb") as dst:
            dst.write(wire(bodies)+b"\n")
        print(json.dumps(record,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
