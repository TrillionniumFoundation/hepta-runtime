"""Recovery r2 HIA projector; r1 source bytes were not recovered."""
from hia_builder import Builder
TARGET="hia_brier_action_projection_r2"
MAGIC_IN=int.from_bytes(b"BAPIN001","little")
MAGIC_OUT=int.from_bytes(b"BAPOUT01","little")
SIGN,MAG,EXP,ONE=1<<63,(1<<63)-1,0x7ff0000000000000,0x3ff0000000000000

def source_text():
 b=Builder();b.lines[0]="hia-asm.v1 hepta.hia.program.v9 brier_action_projection_r2"
 spec=[("g","readbuf"),("out","mutbuf")];c=b.fn(TARGET,spec,["read","write","trap"])
 c["glen"]=b.op("buffer.len",[c["g"]],"usize");c["olen"]=b.op("buffer.len",[c["out"]],"usize")
 c=b.guard(b.cmp("ge",c["glen"],b.const(64)),10,c)
 for k,o in [("magic",0),("version",8),("nw",16),("expected",24),("istride",32),("ostride",40),("r0",48),("r1",56)]:c[k]=b.load(c["g"],b.const(o))
 c=b.guard(b.all(*[b.cmp("eq",c[k],b.const(v,"u64")) for k,v in [("magic",MAGIC_IN),("version",1),("istride",64),("ostride",64),("r0",0),("r1",0)]],b.cmp("ge",c["nw"],b.const(1,"u64")),b.cmp("le",c["nw"],b.const(10000,"u64")),b.cmp("eq",c["nw"],c["expected"])),11,c)
 c["n"]=b.cast(c["nw"],"usize");want=b.add(b.const(64),b.mul(c["n"],b.const(64)))
 c=b.guard(b.all(b.cmp("eq",c["glen"],want),b.cmp("eq",c["olen"],want)),12,c)
 common=spec+[("n","usize")];loop=common+[("i","usize")]
 def choose(t,a,z):return b.op("select",[t,a,z],a.typ)
 def norm(w):
  zero=b.const(0,"u64");return choose(b.cmp("eq",b.binary("bit.and",w,b.const(MAG,"u64")),zero),zero,w)
 def key(w):
  neg=b.cmp("ne",b.binary("bit.and",w,b.const(SIGN,"u64")),b.const(0,"u64"));return b.cast(choose(neg,b.binary("bit.xor",w,b.const(MAG,"u64")),w),"i64")
 b.jump("validate_loop",[c[k] for k,_ in common]+[b.const(0)])
 c=b.block("validate_loop",loop);b.branch(b.cmp("lt",c["i"],c["n"]),"validate_row",list(c.values()),"validated",[c[k] for k,_ in common])
 c=b.block("validate_row",loop);at=b.add(b.const(64),b.mul(c["i"],b.const(64)))
 raw=[b.load(c["g"],at,8*j) for j in range(8)];words=[norm(x) for x in raw[:6]];ks=[key(x) for x in words]
 valid=b.all(*[b.cmp("ne",b.binary("bit.and",w,b.const(EXP,"u64")),b.const(EXP,"u64")) for w in raw[:6]],b.cmp("ge",ks[0],b.const(0,"i64")),b.cmp("le",ks[0],b.const(ONE,"i64")),b.cmp("le",ks[2],ks[0]),b.cmp("ge",ks[3],ks[0]),b.cmp("le",raw[6],b.const(3,"u64")),b.cmp("eq",raw[7],b.const(0,"u64")))
 b.branch(valid,"validate_next",list(c.values()),"bad_row",[c["i"]]);c=b.block("validate_next",loop)
 b.jump("validate_loop",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1))])
 c=b.block("validated",common);apply=common+[("i","usize"),("accepted","u64"),("empty_real","u64"),("empty_f64","u64")]
 b.jump("apply_loop",[c[k] for k,_ in common]+[b.const(0),b.const(0,"u64"),b.const(0,"u64"),b.const(0,"u64")])
 c=b.block("apply_loop",apply);finish=[("out","mutbuf"),("n","usize"),("accepted","u64"),("empty_real","u64"),("empty_f64","u64")]
 b.branch(b.cmp("lt",c["i"],c["n"]),"apply_row",list(c.values()),"finish",[c[k] for k,_ in finish])
 c=b.block("apply_row",apply);at=b.add(b.const(64),b.mul(c["i"],b.const(64)))
 p,request,bl,bh,al,ah=[norm(b.load(c["g"],at,8*j)) for j in range(6)]
 flags=b.load(c["g"],at,48);zero=b.const(0,"u64");one=b.const(1,"u64");false=b.cmp("ne",zero,zero)
 lo,hi=b.const(0,"u64"),b.const(ONE,"u64");loopen,hiopen=false,false
 alo=b.cmp("ne",b.binary("bit.and",flags,one),zero);ahi=b.cmp("ne",b.binary("bit.and",flags,b.const(2,"u64")),zero)
 for x,opened in [(bl,false),(al,alo)]:
  tighter=b.cmp("gt",key(x),key(lo));equal=b.cmp("eq",key(x),key(lo));loopen=choose(tighter,opened,b.any(loopen,b.all(equal,opened)));lo=choose(tighter,x,lo)
 for x,opened in [(bh,false),(ah,ahi)]:
  tighter=b.cmp("lt",key(x),key(hi));equal=b.cmp("eq",key(x),key(hi));hiopen=choose(tighter,opened,b.any(hiopen,b.all(equal,opened)));hi=choose(tighter,x,hi)
 realempty=b.any(b.cmp("gt",key(lo),key(hi)),b.all(b.cmp("eq",key(lo),key(hi)),b.any(loopen,hiopen)))
 flo=b.add(lo,choose(loopen,one,zero));fhi=b.binary("int.sub.checked",hi,choose(b.all(hiopen,b.cmp("gt",hi,zero)),one,zero))
 fempty=b.all(b.op("bool.not",[realempty],"bool"),b.cmp("gt",flo,fhi));accepted=b.op("bool.not",[b.any(realempty,fempty)],"bool")
 candidate=choose(b.cmp("lt",key(request),key(flo)),flo,choose(b.cmp("gt",key(request),key(fhi)),fhi,request));candidate=choose(accepted,candidate,zero)
 status=choose(realempty,one,choose(fempty,b.const(2,"u64"),zero))
 outflags=b.add(choose(loopen,one,zero),choose(hiopen,b.const(2,"u64"),zero))
 changes=b.add(choose(b.all(accepted,b.cmp("ne",candidate,p)),one,zero),choose(b.all(accepted,b.cmp("ne",candidate,request)),b.const(2,"u64"),zero))
 dst=b.add(b.const(64),b.mul(c["i"],b.const(64)))
 for j,v in enumerate([status,candidate,lo,hi,outflags,choose(realempty,zero,flo),choose(realempty,zero,fhi),changes]):b.op("buffer.store.u64.le",[c["out"],b.add(dst,b.const(8*j)),v])
 b.jump("apply_loop",[c[k] for k,_ in common]+[b.add(c["i"],b.const(1)),b.add(c["accepted"],choose(accepted,one,zero)),b.add(c["empty_real"],choose(realempty,one,zero)),b.add(c["empty_f64"],choose(fempty,one,zero))])
 c=b.block("finish",finish)
 for j,v in enumerate([b.const(MAGIC_OUT,"u64"),b.const(1,"u64"),b.cast(c["n"],"u64"),c["accepted"],c["empty_real"],c["empty_f64"],b.const(64,"u64"),b.const(1,"u64")]):b.op("buffer.store.u64.le",[c["out"],b.const(j*8),v])
 b.ret(b.const(0,"u32"));c=b.block("bad_row",[("i","usize")]);b.ret(b.add(b.cast(c["i"],"u32"),b.const(1000,"u32")));b.end()
 return "\n".join(b.lines)+"\n"
if __name__=="__main__":
 import sys
 from pathlib import Path
 Path(sys.argv[1]).write_text(source_text())
