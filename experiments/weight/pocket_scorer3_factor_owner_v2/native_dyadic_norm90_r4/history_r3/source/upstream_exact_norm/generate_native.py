"""Emit primitive HIA Core v9 and its compact assembly spelling.

Construction only: this is not the authoritative Hepta verifier, compiler, VM,
or a qualification receipt. Generated sources require pinned Core admission
and Root-owned native tests before any actual use.
"""
from __future__ import annotations
import json
from pathlib import Path

MASK64 = (1 << 64)-1
K = 5764607523034235
PM = int.from_bytes(b"DYNPAGE1", "little")
PO = int.from_bytes(b"DYNOUT01", "little")
MM = int.from_bytes(b"DYNMRG01", "little")
MO = int.from_bytes(b"DYNFIN01", "little")

class Fn:
    def __init__(self, name, returns, effects):
        self.name, self.returns, self.effects = name, returns, effects
        self.blocks, self.types, self.serial = [], {}, 0
        self.params = None
    def fresh(self, typ):
        self.serial += 1
        name = "v"+str(self.serial); self.types[name] = typ
        return {"name": name, "type": typ}
    def block(self, name, types):
        ps = [self.fresh(t) for t in types]
        self.current = {"id": name, "params": ps, "ops": []}
        self.blocks.append(self.current)
        if self.params is None:
            self.params = ps
        return [p["name"] for p in ps]
    def op(self, name, args, typ=None, attrs=None):
        out = [] if typ is None else [self.fresh(typ)]
        self.current["ops"].append({"op": name, "args": list(args), "out": out, "attrs": attrs or {}})
        return None if not out else out[0]["name"]
    def c(self, value, typ="u64"):
        return self.op("const", [], typ, {"value": value})
    def cast(self, value, typ):
        return self.op("int.cast", [value], typ, {"mode": "wrap"})
    def bin(self, op, a, b):
        return self.op(op, [a,b], self.types[a])
    def cmp(self, op, a,b):
        return self.op("compare."+op, [a,b], "bool")
    def both(self, a,b):
        return self.op("bool.and", [a,b], "bool")
    def either(self, a,b):
        return self.op("bool.or", [a,b], "bool")
    def select(self, c,a,b):
        return self.op("select", [c,a,b], self.types[a])
    def add(self,a,b):
        return self.bin("int.add.checked",a,b)
    def sub(self,a,b):
        return self.bin("int.sub.checked",a,b)
    def mul(self,a,b):
        return self.bin("int.mul.checked",a,b)
    def load(self,b,o):
        return self.op("buffer.load.u64.le", [b,o], "u64")
    def store(self,b,o,v):
        self.op("buffer.store.u64.le",[b,o,v])
    def call(self,name,args,typ):
        return self.op("call",args,typ,{"function":name})
    def jump(self,b,args):
        self.current["term"]={"op":"jump","target":b,"args":list(args)}
    def branch(self,c,left,la,right,ra):
        self.current["term"]={"op":"branch","cond":c,"then":{"target":left,"args":list(la)},
                              "else":{"target":right,"args":list(ra)}}
    def ret(self,v):
        self.current["term"]={"op":"ret","values":list(v)}
    def errors(self,values):
        for name,code in values:
            self.block(name,[]); self.ret([self.c(code,"u32")])
    def doc(self):
        return {"name":self.name,"params":self.params,"returns":self.returns,
                "effects":self.effects,"entry":"entry","blocks":self.blocks}

def at(f,index,base,stride=8):
    b = f.c(base,"usize") if type(base) is int else base
    return f.add(b, f.mul(index,f.c(stride,"usize")))

def combine(f,items):
    value=items[0]
    for x in items[1:]:value=f.both(value,x)
    return value

def zero_buffer(name,count):
    f=Fn(name,["u32"],["write","trap"])
    b,=f.block("entry",["mutbuf"])
    f.jump("loop",[b,f.c(0,"usize")])
    b,i=f.block("loop",["mutbuf","usize"])
    f.branch(f.cmp("lt",i,f.c(count,"usize")),"write",[b,i],"done",[])
    b,i=f.block("write",["mutbuf","usize"])
    f.store(b,at(f,i,0),f.c(0))
    f.jump("loop",[b,f.add(i,f.c(1,"usize"))])
    f.block("done",[]);f.ret([f.c(0,"u32")])
    return f.doc()

def shifted9():
    f=Fn("add_shifted9",["u32"],["read","write","trap"])
    b,base,value,shift,subtract=f.block("entry",["mutbuf","usize","u64","usize","bool"])
    lo_index=f.bin("int.shr.checked",shift,f.c(6,"usize"))
    rem=f.bin("bit.and",shift,f.c(63,"usize"))
    rem64=f.cast(rem,"u64")
    factor=f.bin("int.shl.checked",f.c(1),rem64)
    lo=f.bin("int.mul.wrap",value,factor)
    rshift=f.bin("bit.and",f.sub(f.c(64),rem64),f.c(63))
    raw_hi=f.bin("int.shr.checked",value,rshift)
    hi=f.select(f.cmp("eq",rem64,f.c(0)),f.c(0),raw_hi)
    f.jump("loop",[b,base,subtract,lo_index,lo,hi,f.c(0,"usize"),f.c(0)])
    types=["mutbuf","usize","bool","usize","u64","u64","usize","u64"]
    b,base,subtract,ix,lo,hi,j,carry=f.block("loop",types)
    f.branch(f.cmp("lt",j,f.c(9,"usize")),"step",[b,base,subtract,ix,lo,hi,j,carry],
             "done",[carry])
    b,base,subtract,ix,lo,hi,j,carry=f.block("step",types)
    low=f.select(f.cmp("eq",j,ix),lo,f.c(0))
    high=f.select(f.cmp("eq",j,f.add(ix,f.c(1,"usize"))),hi,f.c(0))
    term=f.bin("bit.or",low,high); offset=at(f,j,base);old=f.load(b,offset)
    plus=f.bin("int.add.wrap",old,term)
    plus2=f.bin("int.add.wrap",plus,carry)
    addcarry=f.either(f.cmp("lt",plus,old),f.cmp("lt",plus2,plus))
    minus=f.bin("int.sub.wrap",old,term)
    minus2=f.bin("int.sub.wrap",minus,carry)
    borrow=f.either(f.cmp("lt",old,term),f.cmp("lt",minus,carry))
    new=f.select(subtract,minus2,plus2)
    next_c=f.select(f.select(subtract,borrow,addcarry),f.c(1),f.c(0))
    f.store(b,offset,new)
    f.jump("loop",[b,base,subtract,ix,lo,hi,f.add(j,f.c(1,"usize")),next_c])
    carry,=f.block("done",["u64"])
    status=f.select(f.cmp("eq",carry,f.c(0)),f.c(0,"u32"),f.c(3,"u32"))
    f.ret([status]);return f.doc()

def decode(f,word):
    exponent=f.bin("bit.and",f.bin("int.shr.checked",word,f.c(23)),f.c(255))
    fraction=f.bin("bit.and",word,f.c((1<<23)-1))
    normal=f.cmp("ne",exponent,f.c(0))
    mantissa=f.select(normal,f.bin("bit.or",fraction,f.c(1<<23)),fraction)
    shift=f.select(normal,f.bin("int.sub.wrap",exponent,f.c(1)),f.c(0))
    sign=f.bin("int.shr.checked",word,f.c(31))
    return mantissa,f.cast(shift,"usize"),sign

def page():
    f=Fn("dyadic_norm_page_v1",["u32"],["read","write","trap"])
    inp,out=f.block("entry",["readbuf","mutbuf"])
    ilen=f.op("buffer.len",[inp],"usize");olen=f.op("buffer.len",[out],"usize")
    f.branch(combine(f,[f.cmp("ge",ilen,f.c(32,"usize")),f.cmp("eq",olen,f.c(160,"usize"))]),
             "header",[inp,out,ilen],"format",[])
    inp,out,ilen=f.block("header",["readbuf","mutbuf","usize"])
    magic=f.load(inp,f.c(0,"usize"));n64=f.load(inp,f.c(8,"usize"))
    r0=f.load(inp,f.c(16,"usize"));r1=f.load(inp,f.c(24,"usize"))
    ok=combine(f,[f.cmp("eq",magic,f.c(PM)),f.cmp("ge",n64,f.c(1)),
        f.cmp("le",n64,f.c(1024)),f.cmp("eq",r0,f.c(0)),f.cmp("eq",r1,f.c(0))])
    f.branch(ok,"shape",[inp,out,ilen,n64],"format",[])
    inp,out,ilen,n64=f.block("shape",["readbuf","mutbuf","usize","u64"])
    n=f.cast(n64,"usize");expected=at(f,n,32,8)
    f.branch(f.cmp("eq",ilen,expected),"finite_loop",[inp,out,n,f.c(0,"usize")],"format",[])
    inp,out,n,i=f.block("finite_loop",["readbuf","mutbuf","usize","usize"])
    f.branch(f.cmp("lt",i,n),"finite_step",[inp,out,n,i],"initialize",[inp,out,n])
    inp,out,n,i=f.block("finite_step",["readbuf","mutbuf","usize","usize"])
    packed=f.load(inp,at(f,i,32));p=f.bin("bit.and",packed,f.c(0xffffffff))
    e=f.bin("int.shr.checked",packed,f.c(32))
    pe=f.bin("bit.and",f.bin("int.shr.checked",p,f.c(23)),f.c(255))
    ee=f.bin("bit.and",f.bin("int.shr.checked",e,f.c(23)),f.c(255))
    f.branch(f.both(f.cmp("ne",pe,f.c(255)),f.cmp("ne",ee,f.c(255))),
        "finite_loop",[inp,out,n,f.add(i,f.c(1,"usize"))],"nonfinite",[])
    inp,out,n=f.block("initialize",["readbuf","mutbuf","usize"])
    f.call("zero20",[out],"u32")
    f.jump("sum_loop",[inp,out,n,f.c(0,"usize")])
    inp,out,n,i=f.block("sum_loop",["readbuf","mutbuf","usize","usize"])
    f.branch(f.cmp("lt",i,n),"sum_step",[inp,out,n,i],"success",[out,n])
    inp,out,n,i=f.block("sum_step",["readbuf","mutbuf","usize","usize"])
    packed=f.load(inp,at(f,i,32));p=f.bin("bit.and",packed,f.c(0xffffffff))
    e=f.bin("int.shr.checked",packed,f.c(32))
    mp,sp,signp=decode(f,p);me,se,signe=decode(f,e)
    p2=f.mul(mp,mp);e2=f.mul(me,me);cross=f.mul(f.mul(mp,me),f.c(2))
    same=f.cmp("eq",signp,signe);no=f.c(False,"bool")
    a=f.call("add_shifted9",[out,f.c(16,"usize"),e2,f.mul(se,f.c(2,"usize")),no],"u32")
    b=f.call("add_shifted9",[out,f.c(16,"usize"),p2,f.mul(sp,f.c(2,"usize")),no],"u32")
    c=f.call("add_shifted9",[out,f.c(88,"usize"),p2,f.mul(sp,f.c(2,"usize")),no],"u32")
    d=f.call("add_shifted9",[out,f.c(16,"usize"),cross,f.add(sp,se),same],"u32")
    ok=combine(f,[f.cmp("eq",x,f.c(0,"u32")) for x in (a,b,c,d)])
    f.branch(ok,"sum_loop",[inp,out,n,f.add(i,f.c(1,"usize"))],"overflow",[])
    out,n=f.block("success",["mutbuf","usize"])
    f.store(out,f.c(0,"usize"),f.c(PO));f.store(out,f.c(8,"usize"),f.cast(n,"u64"))
    f.ret([f.c(0,"u32")])
    f.errors([("format",1),("nonfinite",2),("overflow",3)])
    return f.doc()

def add_vector9():
    f=Fn("add_vector9",["u32"],["read","write","trap"])
    out,ob,inp,ib=f.block("entry",["mutbuf","usize","readbuf","usize"])
    f.jump("loop",[out,ob,inp,ib,f.c(0,"usize"),f.c(0)])
    types=["mutbuf","usize","readbuf","usize","usize","u64"]
    out,ob,inp,ib,i,carry=f.block("loop",types)
    f.branch(f.cmp("lt",i,f.c(9,"usize")),"step",[out,ob,inp,ib,i,carry],"done",[carry])
    out,ob,inp,ib,i,carry=f.block("step",types)
    old=f.load(out,at(f,i,ob));x=f.load(inp,at(f,i,ib))
    t=f.bin("int.add.wrap",old,x);u=f.bin("int.add.wrap",t,carry)
    c=f.select(f.either(f.cmp("lt",t,old),f.cmp("lt",u,t)),f.c(1),f.c(0))
    f.store(out,at(f,i,ob),u)
    f.jump("loop",[out,ob,inp,ib,f.add(i,f.c(1,"usize")),c])
    carry,=f.block("done",["u64"])
    f.ret([f.select(f.cmp("eq",carry,f.c(0)),f.c(0,"u32"),f.c(3,"u32"))])
    return f.doc()

def get32():
    f=Fn("get32",["u64"],["read","trap"])
    b,base,index=f.block("entry",["mutbuf","usize","usize"])
    wi=f.bin("int.shr.checked",index,f.c(1,"usize"))
    offset=at(f,wi,base)
    shift=f.cast(f.mul(f.bin("bit.and",index,f.c(1,"usize")),f.c(32,"usize")),"u64")
    value=f.bin("bit.and",f.bin("int.shr.checked",f.load(b,offset),shift),f.c(0xffffffff))
    f.ret([value]);return f.doc()

def put32():
    f=Fn("put32",["u32"],["read","write","trap"])
    b,base,index,value=f.block("entry",["mutbuf","usize","usize","u64"])
    wi=f.bin("int.shr.checked",index,f.c(1,"usize"));offset=at(f,wi,base)
    shift=f.cast(f.mul(f.bin("bit.and",index,f.c(1,"usize")),f.c(32,"usize")),"u64")
    power=f.bin("int.shl.checked",f.c(1),shift)
    mask=f.mul(f.c(0xffffffff),power)
    keep=f.bin("bit.and",f.load(b,offset),f.bin("bit.xor",mask,f.c(MASK64)))
    new=f.bin("bit.or",keep,f.mul(value,power));f.store(b,offset,new)
    f.ret([f.c(0,"u32")]);return f.doc()

def times_k_squared():
    f=Fn("times_k_squared",["u32"],["read","write","trap"])
    b,=f.block("entry",["mutbuf"])
    f.jump("loop",[b,f.c(0,"usize")])
    b,i=f.block("loop",["mutbuf","usize"])
    f.branch(f.cmp("lt",i,f.c(18,"usize")),"step",[b,i],"done",[])
    b,i=f.block("step",["mutbuf","usize"])
    a=f.call("get32",[b,f.c(104,"usize"),i],"u64")
    carry=f.c(0)
    for j in range(4):
        index=f.add(i,f.c(j,"usize"))
        current=f.call("get32",[b,f.c(272,"usize"),index],"u64")
        digit=(K*K >> (32*j)) & 0xffffffff
        total=f.add(f.add(f.mul(a,f.c(digit)),current),carry)
        low=f.bin("bit.and",total,f.c(0xffffffff))
        carry=f.bin("int.shr.checked",total,f.c(32))
        f.call("put32",[b,f.c(272,"usize"),index,low],"u32")
    f.call("put32",[b,f.c(272,"usize"),f.add(i,f.c(4,"usize")),carry],"u32")
    f.jump("loop",[b,f.add(i,f.c(1,"usize"))])
    f.block("done",[]);f.ret([f.c(0,"u32")]);return f.doc()

def shift_s():
    f=Fn("shift_s",["u32"],["read","write","trap"])
    b,mode=f.block("entry",["mutbuf","u64"])
    rem=f.select(f.cmp("eq",mode,f.c(1)),f.c(56),f.c(58))
    factor=f.bin("int.shl.checked",f.c(1),rem)
    f.jump("loop",[b,rem,factor,f.c(0,"usize")])
    b,rem,factor,i=f.block("loop",["mutbuf","u64","u64","usize"])
    f.branch(f.cmp("lt",i,f.c(9,"usize")),"step",[b,rem,factor,i],"done",[])
    b,rem,factor,i=f.block("step",["mutbuf","u64","u64","usize"])
    s=f.load(b,at(f,i,32))
    lo=f.bin("int.mul.wrap",s,factor)
    hi=f.bin("int.shr.checked",s,f.sub(f.c(64),rem))
    lo_at=at(f,f.add(i,f.c(1,"usize")),176)
    hi_at=at(f,f.add(i,f.c(2,"usize")),176)
    f.store(b,lo_at,f.bin("bit.or",f.load(b,lo_at),lo))
    f.store(b,hi_at,f.bin("bit.or",f.load(b,hi_at),hi))
    f.jump("loop",[b,rem,factor,f.add(i,f.c(1,"usize"))])
    f.block("done",[]);f.ret([f.c(0,"u32")]);return f.doc()

def compare12():
    f=Fn("compare12",["bool"],["read","trap"])
    b,=f.block("entry",["mutbuf"])
    f.jump("loop",[b,f.c(12,"usize")])
    b,i=f.block("loop",["mutbuf","usize"])
    f.branch(f.cmp("gt",i,f.c(0,"usize")),"step",[b,i],"equal",[])
    b,i=f.block("step",["mutbuf","usize"])
    j=f.sub(i,f.c(1,"usize"));a=f.load(b,at(f,j,176));z=f.load(b,at(f,j,272))
    f.branch(f.cmp("eq",a,z),"loop",[b,j],"different",[a,z])
    a,z=f.block("different",["u64","u64"]);f.ret([f.cmp("lt",a,z)])
    f.block("equal",[]);f.ret([f.c(True,"bool")]);return f.doc()

def merge():
    f=Fn("dyadic_norm_merge_v1",["u32"],["read","write","trap"])
    inp,out=f.block("entry",["readbuf","mutbuf"])
    ilen=f.op("buffer.len",[inp],"usize");olen=f.op("buffer.len",[out],"usize")
    f.branch(combine(f,[f.cmp("ge",ilen,f.c(32,"usize")),f.cmp("eq",olen,f.c(384,"usize"))]),
       "header",[inp,out,ilen],"format",[])
    inp,out,ilen=f.block("header",["readbuf","mutbuf","usize"])
    magic=f.load(inp,f.c(0,"usize"));n=f.load(inp,f.c(8,"usize"))
    pages=f.load(inp,f.c(16,"usize"));mode=f.load(inp,f.c(24,"usize"))
    ok=combine(f,[f.cmp("eq",magic,f.c(MM)),f.cmp("ge",n,f.c(1)),f.cmp("le",n,f.c(591104)),
       f.cmp("ge",pages,f.c(1)),f.cmp("le",pages,f.c(578)),
       f.either(f.cmp("eq",mode,f.c(1)),f.cmp("eq",mode,f.c(2)))])
    f.branch(ok,"shape",[inp,out,ilen,n,pages,mode],"format",[])
    inp,out,ilen,n,pages,mode=f.block("shape",["readbuf","mutbuf","usize","u64","u64","u64"])
    count=f.cast(pages,"usize")
    f.branch(f.cmp("eq",ilen,at(f,count,32,160)),"header_loop",
        [inp,out,n,count,mode,f.c(0,"usize"),f.c(0)],"format",[])
    typ=["readbuf","mutbuf","u64","usize","u64","usize","u64"]
    inp,out,n,count,mode,i,total=f.block("header_loop",typ)
    f.branch(f.cmp("lt",i,count),"header_step",[inp,out,n,count,mode,i,total],
       "count_check",[inp,out,n,count,mode,total])
    inp,out,n,count,mode,i,total=f.block("header_step",typ)
    base=at(f,i,32,160);magic=f.load(inp,base);pn=f.load(inp,f.add(base,f.c(8,"usize")))
    ok=combine(f,[f.cmp("eq",magic,f.c(PO)),f.cmp("ge",pn,f.c(1)),f.cmp("le",pn,f.c(1024))])
    f.branch(ok,"header_loop",[inp,out,n,count,mode,f.add(i,f.c(1,"usize")),f.add(total,pn)],"format",[])
    inp,out,n,count,mode,total=f.block("count_check",["readbuf","mutbuf","u64","usize","u64","u64"])
    f.branch(f.cmp("eq",n,total),"initialize",[inp,out,n,count,mode],"format",[])
    inp,out,n,count,mode=f.block("initialize",["readbuf","mutbuf","u64","usize","u64"])
    f.call("zero48",[out],"u32");f.jump("sum_loop",[inp,out,n,count,mode,f.c(0,"usize")])
    typ2=["readbuf","mutbuf","u64","usize","u64","usize"]
    inp,out,n,count,mode,i=f.block("sum_loop",typ2)
    f.branch(f.cmp("lt",i,count),"sum_step",[inp,out,n,count,mode,i],
        "denom_loop",[out,n,mode,f.c(0,"usize"),f.c(0)])
    inp,out,n,count,mode,i=f.block("sum_step",typ2)
    start=at(f,i,32,160)
    a=f.call("add_vector9",[out,f.c(32,"usize"),inp,f.add(start,f.c(16,"usize"))],"u32")
    d=f.call("add_vector9",[out,f.c(104,"usize"),inp,f.add(start,f.c(88,"usize"))],"u32")
    ok=f.both(f.cmp("eq",a,f.c(0,"u32")),f.cmp("eq",d,f.c(0,"u32")))
    f.branch(ok,"sum_loop",[inp,out,n,count,mode,f.add(i,f.c(1,"usize"))],"overflow",[])
    out,n,mode,i,combined=f.block("denom_loop",["mutbuf","u64","u64","usize","u64"])
    f.branch(f.cmp("lt",i,f.c(9,"usize")),"denom_step",[out,n,mode,i,combined],
       "denom_check",[out,n,mode,combined])
    out,n,mode,i,combined=f.block("denom_step",["mutbuf","u64","u64","usize","u64"])
    value=f.load(out,at(f,i,104))
    f.jump("denom_loop",[out,n,mode,f.add(i,f.c(1,"usize")),f.bin("bit.or",combined,value)])
    out,n,mode,combined=f.block("denom_check",["mutbuf","u64","u64","u64"])
    f.branch(f.cmp("ne",combined,f.c(0)),"width_check",[out,n,mode],"zero_parent",[])
    out,n,mode=f.block("width_check",["mutbuf","u64","u64"])
    highest=f.load(out,f.c(168,"usize"))
    f.branch(f.cmp("lt",highest,f.c(1<<62)),"calculate",[out,n,mode],"overflow",[])
    out,n,mode=f.block("calculate",["mutbuf","u64","u64"])
    f.call("shift_s",[out,mode],"u32");f.call("times_k_squared",[out],"u32")
    decision=f.call("compare12",[out],"bool")
    f.store(out,f.c(0,"usize"),f.c(MO));f.store(out,f.c(8,"usize"),n)
    f.store(out,f.c(16,"usize"),mode)
    f.store(out,f.c(24,"usize"),f.select(decision,f.c(1),f.c(2)))
    f.ret([f.c(0,"u32")])
    f.errors([("format",1),("zero_parent",2),("overflow",3)])
    return f.doc()

def make_programs():
    page_doc={"schema":"hepta.hia.program.v9","module":"future_exact_dyadic_norm_page_v1",
      "exports":["dyadic_norm_page_v1"],"functions":[zero_buffer("zero20",20),shifted9(),page()]}
    merge_doc={"schema":"hepta.hia.program.v9","module":"future_exact_dyadic_norm_merge_v1",
      "exports":["dyadic_norm_merge_v1"],"functions":[zero_buffer("zero48",48),add_vector9(),
         get32(),put32(),times_k_squared(),shift_s(),compare12(),merge()]}
    return {"dyadic_norm_page":page_doc,"dyadic_norm_merge":merge_doc}

def render(doc):
    """Construction spelling compatible with the read pinned assembly grammar."""
    def ps(items): return ",".join(x["name"]+":"+x["type"] for x in items)
    lines=["hia-asm.v1 "+doc["schema"]+" "+doc["module"],"exports("+",".join(doc["exports"])+")"]
    for f in doc["functions"]:
        lines.append("fn "+f["name"]+"("+ps(f["params"])+") -> ("+",".join(f["returns"])+
          ") effects("+",".join(f["effects"])+") entry("+f["entry"]+")")
        for b in f["blocks"]:
            lines.append("block "+b["id"]+"("+ps(b["params"])+")")
            for o in b["ops"]:
                line="  "+(ps(o["out"]) or "_")+" = "+o["op"]+"("+",".join(o["args"])+")"
                if o["attrs"]:line+=" "+json.dumps(o["attrs"],sort_keys=True,separators=(",",":"))
                lines.append(line)
            t=b["term"]
            if t["op"]=="ret":line="ret("+",".join(t["values"])+")"
            elif t["op"]=="jump":line="jump "+t["target"]+"("+",".join(t["args"])+")"
            else:
                a,z=t["then"],t["else"]
                line="branch "+t["cond"]+" "+a["target"]+"("+",".join(a["args"])+") "+z["target"]+"("+",".join(z["args"])+")"
            lines.append("  "+line)
        lines.append("end")
    return "\n".join(lines)+"\n"

def emit(root):
    root=Path(root);root.mkdir(exist_ok=False)
    index=[]
    for name,doc in make_programs().items():
        core=json.dumps(doc,indent=2)+"\n";asm=render(doc)
        (root/(name+".core.json")).write_text(core)
        (root/(name+".hepta")).write_text(asm)
        index.append({"name":name,"functions":len(doc["functions"]),
          "blocks":sum(len(f["blocks"]) for f in doc["functions"]),
          "operations":sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"]),
          "assembly_bytes":len(asm.encode()),"assembly_lines":len(asm.splitlines()),
          "official_Core_verification_performed":False,"native_execution_performed":False})
    (root/"GENERATION_INDEX.json").write_text(json.dumps(index,indent=2)+"\n")
    return index
if __name__=="__main__":
    import sys
    print(json.dumps(emit(sys.argv[1])))
