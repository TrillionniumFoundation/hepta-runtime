"""Recovery r2 qualification: independent reference + real HIA/x64 borrowed buffers."""
import argparse,ctypes,hashlib,json,math,mmap,os,random,resource,struct,sys,time
from fractions import Fraction as F
from pathlib import Path
from generate_hia import TARGET,MAGIC_IN,MAGIC_OUT,source_text

def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def save(p,v):
 raw=v if isinstance(v,bytes) else (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 with p.open("xb") as f:f.write(raw)
 return pin(raw)
def word(x):return struct.unpack("<Q",struct.pack("<d",0.0 if x==0 else x))[0]
def value(w):return struct.unpack("<d",struct.pack("<Q",w))[0]
def pack(rows):
 return struct.pack("<8Q",MAGIC_IN,1,len(rows),len(rows),64,64,0,0)+b"".join(struct.pack("<6d2Q",r["parent"],r["requested"],r["brier_lo"],r["brier_hi"],r["action_lo"],r["action_hi"],int(r.get("lower_open",False))+2*int(r.get("upper_open",False)),0) for r in rows)
def reference(raw,extent):
 unchanged=b"\xa5"*extent
 if len(raw)<64:return 10,unchanged
 magic,ver,n,expected,si,so,a,z=struct.unpack_from("<8Q",raw)
 if (magic,ver,si,so,a,z)!=(MAGIC_IN,1,64,64,0,0) or not 1<=n<=10000 or n!=expected:return 11,unchanged
 if len(raw)!=64+64*n or extent!=64+64*n:return 12,unchanged
 rows=[]
 for i in range(n):
  p,r,bl,bh,al,ah,flags,reserved=struct.unpack_from("<6d2Q",raw,64+64*i)
  if not all(math.isfinite(x) for x in (p,r,bl,bh,al,ah)) or not 0<=p<=1 or not bl<=p<=bh or flags>3 or reserved:return 1000+i,unchanged
  rows.append((p,r,bl,bh,al,ah,bool(flags&1),bool(flags&2)))
 out=[];counts=[0,0,0]
 for p,r,bl,bh,al,ah,alo,aho in rows:
  lo=max(0.,bl,al);hi=min(1.,bh,ah)
  lop=bool(alo and lo==al);hip=bool(aho and hi==ah)
  if lo>hi or (lo==hi and (lop or hip)):
   status,candidate,flo,fhi=1,0.,0.,0.
  else:
   flo=math.nextafter(lo,math.inf) if lop else lo;fhi=math.nextafter(hi,-math.inf) if hip else hi
   status=2 if flo>fhi else 0;candidate=0. if status else min(max(r,flo),fhi)
  counts[status]+=1
  changes=(int(candidate!=p)+2*int(candidate!=r)) if status==0 else 0
  out.append(struct.pack("<8Q",status,word(candidate),word(lo),word(hi),int(lop)+2*int(hip),word(flo),word(fhi),changes))
 return 0,struct.pack("<8Q",MAGIC_OUT,1,n,*counts,64,1)+b"".join(out)
def row(p=.5,r=.5,bl=0.,bh=1.,al=0.,ah=1.,lop=False,hip=False):
 return dict(parent=p,requested=r,brier_lo=bl,brier_hi=bh,action_lo=al,action_hi=ah,lower_open=lop,upper_open=hip)
def inward(x,lower):
 y=float(x)
 if (F(y)<x if lower else F(y)>x):y=math.nextafter(y,math.inf if lower else -math.inf)
 return y
def fixtures(actual):
 rng=random.Random(0x7b1202);rows=[]
 for i in range(2500):
  p=rng.random();l,u=sorted([F(rng.random()),F(rng.random())]);pf=F(p)
  if pf<l:a,b=pf,min(F(1),2*l-pf)
  elif pf>u:a,b=max(F(0),2*u-pf),pf
  else:a=b=pf
  rows.append(row(p,rng.uniform(-.25,1.25),inward(a,True),inward(b,False),rng.uniform(-.2,1.2),rng.uniform(-.2,1.2),bool(i&1),bool(i&2)))
 cases=[("robust_brier_random_2500",pack(rows),64+64*len(rows))]
 n=math.nextafter(.5,math.inf);tiny=math.nextafter(0.,math.inf)
 rows=[row(al=.5,ah=n,lop=True,hip=True),row(al=.5,ah=n,lop=True),row(p=0.,al=0.,ah=tiny,lop=True,hip=True),row(p=-0.,r=-0.,al=-0.,ah=0.),row(al=1.,ah=1.),row(p=0.,al=0.,ah=tiny,hip=True)]
 cases.append(("f64_boundaries",pack(rows),64+64*len(rows)))
 bound=inward(2*F(.48)-F(.4),False)
 rows=[row(.4,.55,.4,bound),row(.4,.55,.4,bound,ah=.5),row(.4,.55,.4,bound,ah=.5,hip=True)]
 cases.append(("brier_policy_counterexamples",pack(rows),256))
 base=pack([row(),row()]);bad=[]
 for name,offset,new in [("magic",0,0),("version",8,2),("zero_rows",16,0),("expected",24,3),("stride",32,48),("reserved_header",56,1),("nan",128+8,0x7ff8000000000000),("infinity",128+8,0x7ff0000000000000),("negative_parent",128,word(-.1)),("parent_gt1",128,word(1.1)),("brier_excludes",128+16,word(.6)),("flags",128+48,4),("reserved_row",128+56,1)]:
  data=bytearray(base);struct.pack_into("<Q",data,offset,new);bad.append((name,bytes(data),192))
 bad.extend([("short_header",base[:16],192),("input_length",base[:-1],192),("output_length",base,191)])
 cases.extend(("bad_"+n,r,e) for n,r,e in bad)
 cases.append(("actual_saved_rows",pack(actual["rows"]),64+64*len(actual["rows"])))
 return cases
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--compiler-identity",type=Path,required=True);p.add_argument("--actual",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 start,cpu=time.monotonic(),time.process_time();a.output.mkdir(parents=True,exist_ok=False)
 identity=json.loads(a.compiler_identity.read_bytes())
 def check():
  for rel,v in identity["files"].items():assert pin((a.compiler/rel).read_bytes())==v,rel
 check();actual_raw=a.actual.read_bytes();actual=json.loads(actual_raw)
 own=Path(__file__).parent;sources={f.name:pin(f.read_bytes()) for f in own.glob("*.py")}
 hia=source_text().encode();save(a.output/"projection.hia",hia);cases=fixtures(actual);assert len(cases)==20
 prepared=[]
 for i,(name,raw,extent) in enumerate(cases):
  code,expected=reference(raw,extent);save(a.output/f"{i:02d}.input.bin",raw);save(a.output/f"{i:02d}.expected.bin",expected)
  prepared.append({"name":name,"input":pin(raw),"output":pin(expected),"expected_code":code,"extent":extent})
 save(a.output/"PROTOCOL.json",{"revision":"r2","compiler_identity":pin(a.compiler_identity.read_bytes()),"sources":sources,"hia_source":pin(hia),"actual_cases":pin(actual_raw),"cases":prepared,"model_forward_calls":0,"gradient_steps":0,"old_r1_source_recovered":False})
 sys.path.insert(0,str(a.compiler))
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 program=assemble_program(hia);save(a.output/"CORE.json",program.canonical_bytes)
 image=emit_program_machine(program,foreign_buffer_exports=((TARGET,1<<20),));save(a.output/"MACHINE.o",image.object_bytes)
 commands=[];build=compile_program_machine(image,program=program,output=a.output/"projection.so",linker="/usr/bin/ld",timeout_seconds=30,parent_death_guard=True,command_log=commands)
 save(a.output/"BUILD.json",build);save(a.output/"COMMANDS.json",commands)
 elf=(a.output/"projection.so").read_bytes();fd=os.open(a.output/"projection.so",os.O_RDONLY|os.O_NOFOLLOW)
 lib=ctypes.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_NOW|os.RTLD_LOCAL);fn=getattr(lib,TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64
 libc=ctypes.CDLL(None);libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];libc.mprotect.restype=ctypes.c_int
 results=[]
 for i,((name,raw,extent),want) in enumerate(zip(cases,prepared)):
  code,expected=reference(raw,extent);maps=[];addresses=[];before=[]
  try:
   for body in (raw,b"\xa5"*extent):
    size=((len(body)+64+4095)//4096)*4096;mm=mmap.mmap(-1,size,prot=mmap.PROT_READ|mmap.PROT_WRITE);mm[:]=b"\xcc"*size;mm[32:32+len(body)]=body
    maps.append(mm);addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)));before.append(mm[:])
   assert libc.mprotect(addresses[0],len(maps[0]),mmap.PROT_READ)==0
   t,c=time.monotonic_ns(),time.process_time_ns();status=int(fn(addresses[0]+32,len(raw),addresses[1]+32,extent));wall,cp=time.monotonic_ns()-t,time.process_time_ns()-c
   output=maps[1][32:32+extent];save(a.output/f"{i:02d}.native.bin",output)
   assert status==code,(name,status,code);assert maps[0][:]==before[0];assert maps[1][:32]+maps[1][32+extent:]==before[1][:32]+before[1][32+extent:]
   assert output==expected,(name,"native/reference bytes differ")
   result={"name":name,"passed":True,"code":status,"native_wall_ns":wall,"native_cpu_ns":cp,"input_unchanged":True,"canaries_unchanged":True,"output":pin(output)}
   if status==0:result["counts"]=list(struct.unpack_from("<8Q",output)[3:6])
   if name=="brier_policy_counterexamples":
    probabilities=[value(struct.unpack_from("<Q",output,64+64*j+8)[0]) for j in range(3)]
    actions=[max(range(6),key=lambda k:([0.,-1.,-1.,-1.,-(2*p-1),2*p-1][k])) for p in probabilities]
    assert actions==[5,0,4] and probabilities[-1]==math.nextafter(.5,-math.inf)
    result["probabilities"]=probabilities;result["first_legal_actions"]=actions
   if name=="actual_saved_rows":
    matched=0
    for j,r in enumerate(actual["rows"]):
     state,pword=struct.unpack_from("<2Q",output,64+64*j);assert state==0
     pvalue=value(pword);pf=F(pvalue);proof=r["proof_inputs"];p0=F(proof["p0"])
     for q in [F(proof["q_lower"]),F(proof["q_upper"])]:assert (pf-p0)*(pf+p0-2*q)<=0
     al,ah=F(proof["action_lower"]),F(proof["action_upper"])
     assert pf>al if proof["action_lower_open"] else pf>=al
     assert pf<ah if proof["action_upper_open"] else pf<=ah
     assert pword==word(r["source"]["expected_guard_probability"]);matched+=1
    result["exact_proof_passes"]=matched;result["f64_host_matches"]=matched
   results.append(result)
  finally:
   for mm in maps:mm.close()
 os.close(fd);check()
 result={"schema":"hepta.wsp.native-joint-interval-recovery-r2.v1","passed":True,"native_calls":len(results),"cases":results,"compiler_identity":identity.get("provenance",{}),"compiler_manifest":pin(a.compiler_identity.read_bytes()),"compiler_implementation_sha256":image.implementation_sha256,"sources":sources,"hia_source":pin(hia),"native":pin(elf),"model_forward_calls":0,"gradient_steps":0,"production_adopted":False,"wall_seconds":time.monotonic()-start,"cpu_seconds":time.process_time()-cpu,"children_cpu_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,"max_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
 save(a.output/"RESULT.json",result);print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
