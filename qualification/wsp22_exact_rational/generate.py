#!/usr/bin/env python3
"""Render explicit HIA Core-v8 assembly for bounded exact rational ordering.
Python encodes inputs and independent expected values; all ordered comparisons
are executed by the generated HIA kernel. No optimizer or C/LLVM source is used.
"""
from pathlib import Path
from fractions import Fraction
import argparse, hashlib, json, random, zipfile

BASE=1<<31
SMALL_LIMBS=31
MAX_LIMBS=128
EFFECTS="alloc,read,write,trap"

class Fn:
    def __init__(self,name,types,ret="i64"):
        self.name=name; self.ret=ret; self.blocks=[]; self.counter=0
        self.entry=self.block(types)
    def names(self,types):
        r=[]
        for t in types:
            r.append((f"v{self.counter}",t));self.counter+=1
        return r
    def block(self,types):
        b={"id":f"b{len(self.blocks)}","params":self.names(types),"ops":[],"term":None}
        self.blocks.append(b);return b
    def p(self,b):return [n for n,t in b["params"]]
    def op(self,b,typ,op,*args,attrs=None):
        ts=[] if typ is None else ([typ] if isinstance(typ,str) else typ)
        out=self.names(ts)
        left=",".join(f"{n}:{t}" for n,t in out) or "_"
        s=f"  {left} = {op}("+",".join(args)+")"
        if attrs is not None:s+=" "+json.dumps(attrs,separators=(",",":"))
        b["ops"].append(s)
        if len(out)==1:return out[0][0]
        return [n for n,t in out]
    def c(self,b,x,t="u64"):return self.op(b,t,"const",attrs={"value":x})
    def jump(self,b,d,args):b["term"]=f"  jump {d['id']}("+",".join(args)+")"
    def branch(self,b,c,a,aa,z,za):
        b["term"]=f"  branch {c} {a['id']}("+",".join(aa)+f") {z['id']}("+",".join(za)+")"
    def retv(self,b,x):b["term"]="  ret("+x+")"
    def call(self,b,t,name,*args):return self.op(b,t,"call",*args,attrs={"function":name})
    def render(self):
        params=",".join(f"{n}:{t}" for n,t in self.entry["params"])
        lines=[f"fn {self.name}({params}) -> ({self.ret}) effects({EFFECTS}) entry(b0)"]
        for b in self.blocks:
            assert b["term"] is not None,(self.name,b["id"])
            lines.append("block "+b["id"]+"("+",".join(f"{n}:{t}" for n,t in b["params"])+")")
            lines+=b["ops"]+[b["term"]]
        return "\n".join(lines+["end"])+"\n"

def boolean_all(f,b,values):
    a=f.c(b,True,"bool")
    for v in values:a=f.op(b,"bool","bool.and",a,v)
    return a

def accessors():
    get=Fn("limb_get",["mutbuf","u64"],"u64");b=get.entry;v,i=get.p(b)
    off=get.op(b,"u64","int.mul.checked",i,get.c(b,4));a=get.c(b,0)
    for j in range(4):
        ix=get.op(b,"u64","int.add.checked",off,get.c(b,j))
        ix=get.op(b,"usize","int.cast",ix,attrs={"mode":"checked"})
        byte=get.op(b,"u8","buffer.load",v,ix)
        wide=get.op(b,"u64","int.cast",byte,attrs={"mode":"wrap"})
        if j:wide=get.op(b,"u64","int.shl.checked",wide,get.c(b,8*j))
        a=get.op(b,"u64","bit.or",a,wide)
    get.retv(b,a)
    put=Fn("limb_put",["mutbuf","u64","u64"],"u64");b=put.entry;v,i,x=put.p(b)
    off=put.op(b,"u64","int.mul.checked",i,put.c(b,4))
    for j in range(4):
        val=x if j==0 else put.op(b,"u64","int.shr.checked",x,put.c(b,8*j))
        val=put.op(b,"u64","bit.and",val,put.c(b,255))
        val=put.op(b,"u8","int.cast",val,attrs={"mode":"checked"})
        ix=put.op(b,"u64","int.add.checked",off,put.c(b,j))
        ix=put.op(b,"usize","int.cast",ix,attrs={"mode":"checked"})
        put.op(b,None,"buffer.store",v,ix,val)
    put.retv(b,put.c(b,0))
    return [get,put]

def check_number():
    f=Fn("number_check",["mutbuf","u64","u64"],"u64");b=f.entry;v,off,n=f.p(b)
    loop=f.block(["mutbuf","u64","u64","u64","u64","bool"])
    body=f.block(["mutbuf","u64","u64","u64","u64","bool"])
    done=f.block(["mutbuf","u64","bool"])
    f.jump(b,loop,[v,off,n,f.c(b,0),f.c(b,0),f.c(b,True,"bool")])
    v,off,n,i,acc,ok=f.p(loop)
    cond=f.op(loop,"bool","compare.lt",i,n)
    f.branch(loop,cond,body,[v,off,n,i,acc,ok],done,[v,acc,ok])
    v,off,n,i,acc,ok=f.p(body)
    ix=f.op(body,"u64","int.add.checked",off,i)
    x=f.call(body,"u64","limb_get",v,ix)
    good=f.op(body,"bool","compare.lt",x,f.c(body,BASE))
    ok=f.op(body,"bool","bool.and",ok,good)
    acc=f.op(body,"u64","bit.or",acc,x)
    ni=f.op(body,"u64","int.add.checked",i,f.c(body,1))
    f.jump(body,loop,[v,off,n,ni,acc,ok])
    v,acc,ok=f.p(done)
    nz=f.op(done,"bool","compare.ne",acc,f.c(done,0))
    code=f.op(done,"u64","select",nz,f.c(done,2),f.c(done,1))
    result=f.op(done,"u64","select",ok,code,f.c(done,0))
    f.retv(done,result);return f

def multiply():
    f=Fn("unsigned_multiply",["mutbuf"]+["u64"]*4,"u64")
    b=f.entry;v,oa,ob,oc,n=f.p(b)
    outer=f.block(["mutbuf"]+["u64"]*5)
    obody=f.block(["mutbuf"]+["u64"]*5)
    inner=f.block(["mutbuf"]+["u64"]*7)
    ibody=f.block(["mutbuf"]+["u64"]*7)
    idone=f.block(["mutbuf"]+["u64"]*6)
    done=f.block(["mutbuf"])
    f.jump(b,outer,[v,oa,ob,oc,n,f.c(b,0)])
    v,oa,ob,oc,n,i=f.p(outer);cond=f.op(outer,"bool","compare.lt",i,n)
    f.branch(outer,cond,obody,[v,oa,ob,oc,n,i],done,[v])
    v,oa,ob,oc,n,i=f.p(obody)
    f.jump(obody,inner,[v,oa,ob,oc,n,i,f.c(obody,0),f.c(obody,0)])
    v,oa,ob,oc,n,i,j,carry=f.p(inner)
    cond=f.op(inner,"bool","compare.lt",j,n)
    f.branch(inner,cond,ibody,[v,oa,ob,oc,n,i,j,carry],idone,[v,oa,ob,oc,n,i,carry])
    v,oa,ob,oc,n,i,j,carry=f.p(ibody)
    ai=f.op(ibody,"u64","int.add.checked",oa,i)
    bi=f.op(ibody,"u64","int.add.checked",ob,j)
    ij=f.op(ibody,"u64","int.add.checked",i,j)
    ci=f.op(ibody,"u64","int.add.checked",oc,ij)
    av=f.call(ibody,"u64","limb_get",v,ai)
    bv=f.call(ibody,"u64","limb_get",v,bi)
    old=f.call(ibody,"u64","limb_get",v,ci)
    prod=f.op(ibody,"u64","int.mul.checked",av,bv)
    t=f.op(ibody,"u64","int.add.checked",prod,old)
    t=f.op(ibody,"u64","int.add.checked",t,carry)
    digit=f.op(ibody,"u64","int.rem.checked",t,f.c(ibody,BASE))
    nc=f.op(ibody,"u64","int.div.checked",t,f.c(ibody,BASE))
    f.call(ibody,"u64","limb_put",v,ci,digit)
    nj=f.op(ibody,"u64","int.add.checked",j,f.c(ibody,1))
    f.jump(ibody,inner,[v,oa,ob,oc,n,i,nj,nc])
    v,oa,ob,oc,n,i,carry=f.p(idone)
    ix=f.op(idone,"u64","int.add.checked",i,n)
    ix=f.op(idone,"u64","int.add.checked",oc,ix)
    f.call(idone,"u64","limb_put",v,ix,carry)
    ni=f.op(idone,"u64","int.add.checked",i,f.c(idone,1))
    f.jump(idone,outer,[v,oa,ob,oc,n,ni])
    f.retv(done,f.c(done,0));return f

def product_compare():
    f=Fn("unsigned_compare",["mutbuf"]+["u64"]*3);b=f.entry
    loop=f.block(["mutbuf"]+["u64"]*3)
    body=f.block(["mutbuf"]+["u64"]*3)
    unequal=f.block(["mutbuf","u64","u64"])
    equal=f.block(["mutbuf"])
    f.jump(b,loop,f.p(b))
    v,oa,ob,k=f.p(loop)
    cond=f.op(loop,"bool","compare.gt",k,f.c(loop,0))
    f.branch(loop,cond,body,[v,oa,ob,k],equal,[v])
    v,oa,ob,k=f.p(body);nk=f.op(body,"u64","int.sub.checked",k,f.c(body,1))
    ia=f.op(body,"u64","int.add.checked",oa,nk);ib=f.op(body,"u64","int.add.checked",ob,nk)
    a=f.call(body,"u64","limb_get",v,ia);bval=f.call(body,"u64","limb_get",v,ib)
    eq=f.op(body,"bool","compare.eq",a,bval)
    f.branch(body,eq,loop,[v,oa,ob,nk],unequal,[v,a,bval])
    v,a,bval=f.p(unequal);lt=f.op(unequal,"bool","compare.lt",a,bval)
    result=f.op(unequal,"i64","select",lt,f.c(unequal,-1,"i64"),f.c(unequal,1,"i64"))
    f.retv(unequal,result);f.retv(equal,f.c(equal,0,"i64"));return f

def rational_compare():
    f=Fn("rational_compare_buffer",["mutbuf","u64","u64","u64"]);b=f.entry
    v,n,sa,sb=f.p(b)
    invalid=f.block(["mutbuf"])
    check=f.block(["mutbuf","u64","u64","u64"])
    signs=f.block(["mutbuf","u64","u64","u64"])
    opposite=f.block(["mutbuf","u64"])
    products=f.block(["mutbuf","u64","u64"])
    length=f.op(b,"usize","buffer.len",v)
    length=f.op(b,"u64","int.cast",length,attrs={"mode":"wrap"})
    # Multiplication by 32 is checked only after the bounded n guard.
    n_ok=boolean_all(f,b,[f.op(b,"bool","compare.ge",n,f.c(b,1)),
                         f.op(b,"bool","compare.le",n,f.c(b,MAX_LIMBS))])
    sized=f.block(["mutbuf","u64","u64","u64","u64"])
    f.branch(b,n_ok,sized,[v,n,sa,sb,length],invalid,[v])
    v,n,sa,sb,length=f.p(sized)
    need=f.op(sized,"u64","int.mul.checked",n,f.c(sized,32))
    ok=boolean_all(f,sized,[f.op(sized,"bool","compare.ge",length,need),
        f.op(sized,"bool","compare.le",sa,f.c(sized,1)),
        f.op(sized,"bool","compare.le",sb,f.c(sized,1))])
    f.branch(sized,ok,check,[v,n,sa,sb],invalid,[v])
    v,n,sa,sb=f.p(check);codes=[]
    for k in range(4):
        off=f.op(check,"u64","int.mul.checked",n,f.c(check,k))
        codes.append(f.call(check,"u64","number_check",v,off,n))
    az=f.op(check,"bool","compare.eq",codes[0],f.c(check,1))
    bz=f.op(check,"bool","compare.eq",codes[2],f.c(check,1))
    sza=f.op(check,"bool","compare.eq",sa,f.c(check,0))
    szb=f.op(check,"bool","compare.eq",sb,f.c(check,0))
    aza=f.op(check,"bool","bool.or",f.op(check,"bool","bool.not",az),sza)
    bzb=f.op(check,"bool","bool.or",f.op(check,"bool","bool.not",bz),szb)
    checks=[f.op(check,"bool","compare.ne",codes[0],f.c(check,0)),
            f.op(check,"bool","compare.eq",codes[1],f.c(check,2)),
            f.op(check,"bool","compare.ne",codes[2],f.c(check,0)),
            f.op(check,"bool","compare.eq",codes[3],f.c(check,2)),aza,bzb]
    f.branch(check,boolean_all(f,check,checks),signs,[v,n,sa,sb],invalid,[v])
    v,n,sa,sb=f.p(signs)
    different=f.op(signs,"bool","compare.ne",sa,sb)
    f.branch(signs,different,opposite,[v,sa],products,[v,n,sa])
    v,sa=f.p(opposite);negative=f.op(opposite,"bool","compare.eq",sa,f.c(opposite,1))
    answer=f.op(opposite,"i64","select",negative,f.c(opposite,-1,"i64"),f.c(opposite,1,"i64"))
    f.retv(opposite,answer)
    v,n,sa=f.p(products)
    start=f.op(products,"u64","int.mul.checked",n,f.c(products,16))
    startu=f.op(products,"usize","int.cast",start,attrs={"mode":"checked"})
    f.op(products,None,"buffer.fill_range",v,startu,startu,f.c(products,0,"u8"))
    offsets=[f.op(products,"u64","int.mul.checked",n,f.c(products,k)) for k in [0,1,2,3,4,6]]
    f.call(products,"u64","unsigned_multiply",v,offsets[0],offsets[3],offsets[4],n)
    f.call(products,"u64","unsigned_multiply",v,offsets[2],offsets[1],offsets[5],n)
    twice=f.op(products,"u64","int.mul.checked",n,f.c(products,2))
    cmp=f.call(products,"i64","unsigned_compare",v,offsets[4],offsets[5],twice)
    neg=f.op(products,"i64","int.neg.checked",cmp)
    isneg=f.op(products,"bool","compare.eq",sa,f.c(products,1))
    f.retv(products,f.op(products,"i64","select",isneg,neg,cmp))
    f.retv(invalid,f.c(invalid,2,"i64"));return f

def scalar_entry():
    f=Fn("rational_compare_961",["u64"]*(4*SMALL_LIMBS+2));b=f.entry;args=f.p(b)
    invalid=f.block([]);allocate=f.block(["u64"]*len(args))
    checks=[f.op(b,"bool","compare.lt",v,f.c(b,BASE)) for v in args[2:]]
    f.branch(b,boolean_all(f,b,checks),allocate,args,invalid,[])
    f.retv(invalid,f.c(invalid,2,"i64"))
    args=f.p(allocate)
    owner,ok=f.op(allocate,["buffer","bool"],"buffer.try_new",f.c(allocate,SMALL_LIMBS*32,"usize"))
    fail=f.block(["buffer"]);run=f.block(["buffer"]+["u64"]*len(args))
    f.branch(allocate,ok,run,[owner]+args,fail,[owner])
    owner=f.p(fail)[0];f.op(fail,None,"owner.drop",owner);f.retv(fail,f.c(fail,3,"i64"))
    owner,*args=f.p(run);view=f.op(run,"mutbuf","borrow.mut",owner)
    for i,v in enumerate(args[2:]):f.call(run,"u64","limb_put",view,f.c(run,i),v)
    answer=f.call(run,"i64","rational_compare_buffer",view,f.c(run,SMALL_LIMBS),args[0],args[1])
    f.op(run,None,"loan.end",view);f.op(run,None,"owner.drop",owner);f.retv(run,answer);return f

def limbs(x,n):
    assert isinstance(x,int) and 0<=x<BASE**n
    return [(x>>(31*i))&(BASE-1) for i in range(n)]

def encode(a,b,n=SMALL_LIMBS):
    a=Fraction(a);b=Fraction(b)
    return [int(a<0),int(b<0)]+sum((limbs(x,n) for x in [abs(a.numerator),a.denominator,abs(b.numerator),b.denominator]),[])


def fill_limbs():
    f=Fn("fill_limbs",["mutbuf","u64","u64","u64"],"u64");b=f.entry;v,off,n,d=f.p(b)
    loop=f.block(["mutbuf","u64","u64","u64","u64"])
    body=f.block(["mutbuf","u64","u64","u64","u64"]);done=f.block(["mutbuf"])
    f.jump(b,loop,[v,off,n,d,f.c(b,0)])
    v,off,n,d,i=f.p(loop);ok=f.op(loop,"bool","compare.lt",i,n)
    f.branch(loop,ok,body,[v,off,n,d,i],done,[v])
    v,off,n,d,i=f.p(body);ix=f.op(body,"u64","int.add.checked",off,i)
    f.call(body,"u64","limb_put",v,ix,d)
    ni=f.op(body,"u64","int.add.checked",i,f.c(body,1))
    f.jump(body,loop,[v,off,n,d,ni]);f.retv(done,f.c(done,0));return f

def fixture_entry(name,values,n=MAX_LIMBS,signs=None,dirty_workspace=False):
    f=Fn(name,[]);b=f.entry
    owner,ok=f.op(b,["buffer","bool"],"buffer.try_new",f.c(b,32*n,"usize"))
    fail=f.block(["buffer"]);run=f.block(["buffer"])
    f.branch(b,ok,run,[owner],fail,[owner])
    own=f.p(fail)[0];f.op(fail,None,"owner.drop",own);f.retv(fail,f.c(fail,3,"i64"))
    own=f.p(run)[0];view=f.op(run,"mutbuf","borrow.mut",own)
    if dirty_workspace:
        f.op(run,None,"buffer.fill_range",view,f.c(run,16*n,"usize"),f.c(run,16*n,"usize"),f.c(run,255,"u8"))
    for i,x in enumerate(values):
        ds=limbs(x,n);j=0
        while j<n:
            k=j+1
            while k<n and ds[k]==ds[j]:k+=1
            if ds[j]:
                if k-j>=4:
                    f.call(run,"u64","fill_limbs",view,f.c(run,i*n+j),f.c(run,k-j),f.c(run,ds[j]))
                else:
                    for q in range(j,k):
                        f.call(run,"u64","limb_put",view,f.c(run,i*n+q),f.c(run,ds[q]))
            j=k
    sa,sb=signs or (0,0)
    ans=f.call(run,"i64","rational_compare_buffer",view,f.c(run,n),f.c(run,sa),f.c(run,sb))
    f.op(run,None,"loan.end",view);f.op(run,None,"owner.drop",own);f.retv(run,ans);return f

def main():
    p=argparse.ArgumentParser();p.add_argument("--out",required=True);p.add_argument("--evidence-zip");p.add_argument("--aggregate-fixtures")
    a=p.parse_args();out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    functions=accessors()+[check_number(),multiply(),product_compare(),rational_compare(),fill_limbs(),scalar_entry()]
    tests=[];metadata=[]
    def add_pair(label,x,y):
        fx,fy=Fraction(x),Fraction(y)
        args=encode(fx,fy)
        tests.append({"function":"rational_compare_961","arguments":args,"expected":{"status":"returned","values":[(fx>fy)-(fx<fy)]}})
        metadata.append({"label":label,"a":str(fx),"b":str(fy),"kind":"independent_Fraction_order"})
    maximum=(1<<(31*SMALL_LIMBS))-1
    for label,x,y in [
        ("zero",0,0),("positive",1,0),("negative",-1,0),("same_negative",-7,-7),
        ("near_961",Fraction(maximum-1,maximum),Fraction(maximum-2,maximum-1)),
        ("max_crosscarry",Fraction(maximum,maximum-1),Fraction(maximum-1,maximum)),
        ("minimum_negative",Fraction(-maximum,3),Fraction(-maximum+1,3)),
        ("third_vs_float",Fraction(1,3),Fraction.from_float(1/3))]:
        add_pair(label,x,y)
    rng=random.Random(2026121701)
    for i in range(48):
        def number():
            bits=rng.choice([1,31,32,62,63,127,435,597,960,961])
            z=rng.getrandbits(bits);return z or 1
        x=Fraction(number(),number());y=Fraction(number(),number())
        if rng.randrange(2):x=-x
        if rng.randrange(2):y=-y
        add_pair("constructed_"+str(i),x,y)
    if a.evidence_zip:
        raw=Path(a.evidence_zip).read_bytes()
        assert hashlib.sha256(raw).hexdigest()=="5c3c18cd0b6677ee3dbf203ddda2b968f7e31144c77fa02c2b697e8bb2fc7703"
        with zipfile.ZipFile(a.evidence_zip) as z:
            for arm in ["BCE_CLOSED","BCE_ADAM"]:
                doc=json.loads(z.read("arms/"+arm+".json"))
                for i,row in enumerate(doc["records"]):
                    r=row["result"]
                    for metric in ["negative_probability","lower_CVaR_5_percent"]:
                        add_pair(arm+"/"+str(i)+"/"+metric,r["candidate_risk"][metric],r["A_risk"][metric])
                deltas=[Fraction(r["result"]["delta_primary_exact"]) for r in doc["records"]]
                add_pair(arm+"/overall_delta",sum(deltas,Fraction(0))/len(deltas),0)
    # Rejection controls validate the full untrusted scalar domain before shortcuts.
    baseargs=encode(1,1)
    bad=[]
    q=baseargs.copy();q[0]=2;bad.append(("invalid_sign",q))
    q=baseargs.copy();q[2+SMALL_LIMBS:2+2*SMALL_LIMBS]=[0]*SMALL_LIMBS;bad.append(("zero_denominator",q))
    q=encode(0,1);q[0]=1;bad.append(("negative_zero",q))
    for value in [BASE,1<<32,(1<<64)-1]:
        q=baseargs.copy();q[-1]=value;bad.append(("invalid_limb_"+str(value),q))
    q=encode(-1,1);q[-1]=1<<63;bad.append(("invalid_after_opposite_sign",q))
    q=encode(0,0);q[-1]=BASE;bad.append(("invalid_after_zero",q))
    for label,args in bad:
        tests.append({"function":"rational_compare_961","arguments":args,"expected":{"status":"returned","values":[2]}})
        metadata.append({"label":label,"kind":"domain_refusal"})
    bigmax=BASE**MAX_LIMBS-1
    fixtures=[
        ("big_full_carry",[bigmax,bigmax-1,bigmax-1,bigmax],(0,0),1),
        ("big_equal_unreduced",[bigmax,3,bigmax,3],(1,1),0),
        ("big_adjacent_ratio",[bigmax-1,bigmax,bigmax-2,bigmax-1],(0,0),1),
        ("big_negative_ratio",[bigmax-1,bigmax,bigmax-2,bigmax-1],(1,1),-1)]
    if a.aggregate_fixtures:
        ag=json.loads(Path(a.aggregate_fixtures).read_text())
        for i,row in enumerate(ag["pairs"]):
            x,y=Fraction(row["a"]),Fraction(row["b"])
            vals=[abs(x.numerator),x.denominator,abs(y.numerator),y.denominator]
            fixtures.append(("actual_aggregate_"+str(i),vals,(int(x<0),int(y<0)),(x>y)-(x<y)))
    for name,values,signs,expected in fixtures:
        functions.append(fixture_entry(name,values,signs=signs,dirty_workspace=True))
        tests.append({"function":name,"arguments":[],"expected":{"status":"returned","values":[expected]}})
        metadata.append({"label":name,"kind":"immutable_exact_fixture","unsigned_integers":[str(x) for x in values],"signs":signs,"limbs":MAX_LIMBS})
    exports=["rational_compare_961"]+[x[0] for x in fixtures]
    source="hia-asm.v1 hepta.hia.program.v8 wsp22_exact_rational\nexports("+",".join(exports)+")\n"+"".join(f.render() for f in functions)
    nops=sum(len(b["ops"]) for f in functions for b in f.blocks)
    assert len(source.encode())<=1048576 and len(source.splitlines())<=16384 and nops<=16384
    assert len(tests)<=512
    workload={"schema":"hepta.hia.agent.workload.v1","cases":tests,"warmup_iterations":0,"repetitions":1}
    files={"rational.hepta":source,"WORKLOAD.json":json.dumps(workload,separators=(",",":"))+"\n",
        "CASE_PROVENANCE.json":json.dumps(metadata,separators=(",",":"))+"\n"}
    unique=[];lookup={};mapping=[]
    for case in tests:
        key=json.dumps(case,sort_keys=True,separators=(",",":"))
        if key not in lookup:lookup[key]=len(unique);unique.append(case)
        mapping.append(lookup[key])
    parts=[];part=[]
    for case in unique:
        trial={**workload,"cases":part+[case]}
        if len(json.dumps(trial,separators=(",",":")))>60000:
            assert part;parts.append(part);part=[]
        part.append(case)
    if part:parts.append(part)
    files["DEDUPLICATION.json"]=json.dumps({"original_count":len(tests),"unique_count":len(unique),
        "original_to_unique":mapping,"semantics":"Exact canonical input/function/expected equality; all original cases retained",
        "part_sizes":[len(p) for p in parts]},sort_keys=True,separators=(",",":"))+"\n"
    for i,part in enumerate(parts):
        files[f"WORKLOAD_part{i+1:02d}.json"]=json.dumps({**workload,"cases":part},separators=(",",":"))+"\n"
    for name,s in files.items():(out/name).write_text(s)
    report={"schema":"hepta.wsp.r22.exact-rational-source.v1","source_bytes":len(source.encode()),"source_lines":len(source.splitlines()),
        "operations":nops,"functions":len(functions),"exports":len(exports),"workload_cases":len(tests),"limb_bits":31,
        "scalar_entry_bits":961,"internal_integer_bits":3968,"product_bits":7936,
        "encoder_calls":0,"new_model_forwards":0,"new_risk_DP":0,
        "artifacts":[{"path":n,"bytes":len(s.encode()),"sha256":hashlib.sha256(s.encode()).hexdigest()} for n,s in files.items()]}
    (out/"SOURCE_MANIFEST.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
