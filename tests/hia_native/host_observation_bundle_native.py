#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise actual HIA parents and all six fixed children, including retained command results."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,os,struct,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda text:int.from_bytes(text.encode(),"little")
U64=lambda base,off:ctypes.c_uint64.from_address(base+off).value
ROLES=("probe","system_io","command","text","fields","lexeme","value","canonical","sha","namespace","errno")
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","inputs","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--library-sha256",required=True);a=p.parse_args()
 a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"));sys.path.insert(0,str(a.runtime/"tests/hia_native"))
 from hia_native_loader import NativeModule
 from host_observation_command_driver import Command
 rows=json.loads(a.inputs.read_bytes());mods={r:NativeModule(rows[r]["manifest"],manifest_sha256=rows[r]["sha256"]) for r in ROLES}
 assert hashlib.sha256(a.library.read_bytes()).hexdigest()==a.library_sha256
 lib=ctypes.CDLL(str(a.library))
 for name,args,ret in (("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
  f=getattr(lib,"host_observation_bundle_"+name);f.argtypes=args;f.restype=ret
 create,invoke,output,release,destroy=[getattr(lib,"host_observation_bundle_"+x) for x in ("create","invoke","output","release","destroy")]
 descriptor=PACK([WORD("HOBLCF01"),1,*[mods[r]._address for r in ROLES],0,0,0])
 assert len(descriptor)==128
 def new_context():
  source=ctypes.create_string_buffer(descriptor,len(descriptor));value=create(source,len(descriptor));assert value>0
  assert source.raw==descriptor;return value
 pure={}
 for role in ("text","fields","lexeme","value"):pure[role]=mods[role].session(output_capacity=16*1024*1024,workspace_capacity=8192)
 def direct(role,wire):
  code,out,work=pure[role].invoke_raw(wire);assert code<0xffff0000,(role,code)
  return out[:code]
 def text_wire(raw,mode=1):return PACK([WORD("HOBTRQ01"),1,mode,1,len(raw),0,0,0])+raw
 def field_wire(raw,mode):return PACK([WORD("HOBFRQ01"),1,mode,len(raw),0,0,0,0])+raw
 def lex_wire(raw):return PACK([WORD("HOBNRQ01"),1,1,len(raw),0,0,0,0])+raw
 def probe(role,wire,capacity=0,mode=0):return PACK([WORD("HOBLPQ01"),1,role,len(wire),capacity,mode,0,0])+wire
 archive=gzip.open(a.output/"complete-native-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();records=[];positive=negative=descriptor_controls=0
 baseline_fd=len(os.listdir("/proc/self/fd"))
 def snapshot(ctx,wire,code):
  state=ctypes.string_at(ctx,16384);workptr=U64(ctx,104);workcap=U64(ctx,112);outptr=U64(ctx,120);outcap=U64(ctx,128)
  work=ctypes.string_at(workptr,workcap) if workptr else b"";out=ctypes.string_at(outptr,outcap) if outptr else b""
  body=PACK([len(wire),code,len(state),len(work),len(out)])+wire+state+work+out;archive.write(body);digest.update(body)
  return state,work,out
 def run(ctx,name,role,wire,wanted,capacity=0,mode=0,marker=None,stdout=None,stderr=None):
  nonlocal positive
  raw=probe(role,wire,capacity,mode);source=ctypes.create_string_buffer(raw,len(raw));before=time.monotonic_ns()
  code=invoke(ctx,source,len(raw));after=time.monotonic_ns();state,work,out=snapshot(ctx,raw,code)
  assert source.raw==raw and code<0xffff0000,(name,code,work[:384].hex())
  assert U64(ctx,136)==code and U64(ctx,64)==2 and U64(ctx,168)==0
  assert U64(ctx,12344)==0 and U64(ctx,12416)==0 and U64(ctx,160)==0
  result=ctypes.string_at(output(ctx),code);header=struct.unpack_from("<4Q",result)
  assert header==(WORD("HOBLRS01"),1,code-32,0)
  child=result[32:]
  if role==2:
   assert marker.read_bytes()==b"x",(name,"command executed more than once",marker.read_bytes())
   assert len(child)>=128;words=struct.unpack_from("<16Q",child)
   assert words[0]==WORD("HOBCRP01") and words[1]==1 and words[2]==0 and words[3]==0 and words[4]==0
   assert words[5]==128 and words[6]==len(stdout) and words[7]==128+len(stdout) and words[8]==len(stderr) and words[11:]==(0,)*5
   assert child[128:128+len(stdout)]==stdout and child[128+len(stdout):]==stderr
   assert before<=words[9]<=words[10]<=after
   original_ctx=U64(ctx,12304);assert original_ctx and U64(original_ctx,64)==0 and U64(original_ctx,160)==0 and U64(original_ctx,272)==0
   original=bytearray(ctypes.string_at(U64(original_ctx,120),128));ow=struct.unpack("<16Q",original)
   childwork=ctypes.string_at(U64(original_ctx,104),U64(original_ctx,112))
   assert ow[0]==WORD("HOBCRS01") and ow[6]==len(stdout) and ow[8]==len(stderr)
   original_payload=childwork[ow[5]:ow[5]+ow[6]]+childwork[ow[7]:ow[7]+ow[8]]
   struct.pack_into("<Q",original,0,WORD("HOBCRP01"));struct.pack_into("<Q",original,40,128);struct.pack_into("<Q",original,56,128+len(stdout))
   assert child==bytes(original)+original_payload
   extra=PACK([len(childwork),128])+childwork+ctypes.string_at(U64(original_ctx,120),128);archive.write(extra);digest.update(extra)
  else:assert child==wanted,(name,child[:200],wanted[:200])
  retries=struct.unpack_from("<Q",work,72)[0]
  assert retries==(3 if mode==6 and capacity<len(child) else int(capacity<len(child))),(name,retries)
  assert destroy(ctx)==-16
  assert invoke(ctx,source,len(raw))==0xfffffffc
  assert ctypes.string_at(output(ctx),code)==result and ctypes.string_at(U64(ctx,104),U64(ctx,112))==work and ctypes.string_at(U64(ctx,120),U64(ctx,128))==out
  assert release(ctx)==0 and not output(ctx) and release(ctx)==-22
  positive+=1;records.append({"name":name,"role":role,"mode":mode,"input_bytes":len(wire),"result_bytes":len(child),"growth_retries":retries})
  print(json.dumps(records[-1]),flush=True)
 try:
  ctx=new_context()
  cases=[]
  uid=PACK([WORD("HOBIRQ01"),1,7,0,0,0,0,0]);cases.append(("uid",1,uid,PACK([WORD("HOBIRS01"),7,0,0,8,0,0,0,os.getuid()])))
  for size in (0,1,65537,1048577):
   path=a.output/("raw-"+str(size));data=bytes((i*31+17)%256 for i in range(size));path.write_bytes(data);name=os.fsencode(path)
   wire=PACK([WORD("HOBIRQ01"),1,1,len(name),0,0,0,0])+name;cases.append(("file-"+str(size),1,wire,PACK([WORD("HOBIRS01"),1,0,0,size,0,0,0])+data))
  for i,raw in enumerate((b"",b" \r\nok\r\n ",b"\xff\xc3(\rX",(" \u2003\U0001f642\u001c ").encode(),b"\xff"*70000)):
   for mode in (1,2):
    wire=text_wire(raw,mode);cases.append(("text-%d-%d"%(i,mode),3,wire,direct("text",wire)))
  for i,(raw,mode) in enumerate(((b"model name : first\nModel Name : second\n",1),(b"MemTotal: 12 kB\nMemAvailable:\t4 kB\nMemTotal: 13 kB\n",2),(b" POWER_SUPPLY_NAME= raw  \nPOWER_SUPPLY_ONLINE=1\n",3),((b"POWER_SUPPLY_NAME="+b"x"*200000+b"\n"),3))):
   wire=field_wire(raw,mode);cases.append(("fields-"+str(i),4,wire,direct("fields",wire)))
  for i,raw in enumerate((b"1",b"not a number",b"-Infinity",b"+NaN"," \u0661_\u0662.\u0665\u2003".encode(),b"-0e-9000",b"1.25e308")):
   wire=lex_wire(raw);lex=direct("lexeme",wire);cases.append(("lexeme-"+str(i),5,wire,lex))
   for scale in (1,2,3):
    value=PACK([WORD("HOBVRQ01"),scale,len(lex),0])+lex
    cases.append(("value-%d-%d"%(i,scale),6,value,direct("value",value)))
  for name,role,wire,wanted in cases:
   for capacity,mode in ((0,0),(1,5),(0,6),(len(wanted),0)):
    run(ctx,name+"-%d-%d"%(capacity,mode),role,wire,wanted,capacity,mode)
  for size in (0,4097,131073,8388609):
   for capacity,mode in ((0,0),(1,5),(0,6)):
    marker=a.output/("command-%d-%d"%(size,mode))
    argv=[b"/bin/sh",b"-c",b'printf x >> "$1"; /usr/bin/head -c "$2" /dev/zero; printf ERR >&2',b"fixture",os.fsencode(marker),str(size).encode()]
    wire=Command.request(argv,{b"PATH":b"/usr/bin:/bin",b"LC_ALL":b"C"},10_000_000_000)
    run(ctx,"command-%d-%d"%(size,mode),2,wire,None,capacity,mode,marker,b"\0"*size,b"ERR")
  assert destroy(ctx)==0;ctx=0
  for mode in (1,2,3,4):
   for role in range(1,7):
    ctx=new_context();marker=None
    if role==2:
     marker=a.output/("negative-command-"+str(mode));wire=Command.request([b"/bin/sh",b"-c",b'printf x >> "$1"; printf data',b"fixture",os.fsencode(marker)],{b"PATH":b"/usr/bin:/bin"},10_000_000_000)
    else:wire=next(wire for name,r,wire,want in cases if r==role)
    raw=probe(role,wire,0,mode);source=ctypes.create_string_buffer(raw,len(raw));code=invoke(ctx,source,len(raw));snapshot(ctx,raw,code)
    assert code==(0xffffffff if mode==3 else 0xfffffff9),(mode,role,code)
    assert source.raw==raw and not output(ctx) and U64(ctx,168)==1 and U64(ctx,64)==0
    assert U64(ctx,12288)==0 and U64(ctx,12296)==0 and U64(ctx,12304)==0 and U64(ctx,12344)==0 and U64(ctx,12416)==0
    if marker is not None:assert marker.read_bytes()==b"x"
    assert invoke(ctx,source,len(raw))==0xfffffffc
    assert destroy(ctx)==0;ctx=0;negative+=1
  # Complete actual child refusal keeps the parent poisoned and destroys both owned children.
  for role in range(1,7):
   ctx=new_context();wire=probe(role,b"invalid",0,0);source=ctypes.create_string_buffer(wire,len(wire))
   code=invoke(ctx,source,len(wire));snapshot(ctx,wire,code)
   assert code==0xffffffff and not output(ctx) and U64(ctx,168)==1,(role,code)
   assert U64(ctx,12296)==0 and U64(ctx,12304)==0
   assert destroy(ctx)==0;ctx=0;negative+=1
  bad=[]
  for size in range(128):bad.append((descriptor[:size],size))
  bad.extend([(descriptor+b"\0",129)])
  for off,value in ((0,0),(8,0),(8,2),(104,2),(112,1),(120,1),*((i,0) for i in range(16,104,8))):
   b=bytearray(descriptor);struct.pack_into("<Q",b,off,value);bad.append((bytes(b),len(b)))
  for raw,size in bad:
   source=ctypes.create_string_buffer(raw,max(1,len(raw)));assert create(source,size)==-22;descriptor_controls+=1
  assert create(None,128)==-22;descriptor_controls+=1
  assert len(os.listdir("/proc/self/fd"))==baseline_fd
  try:child,status=os.waitpid(-1,os.WNOHANG)
  except ChildProcessError:pass
  else:raise AssertionError(("unreaped child",child,status))
  report={"status":"PASS","positive_native_parent_calls":positive,"negative_child_lifetime_calls":negative,"descriptor_controls":descriptor_controls,
   "full_buffers_recorded":True,"complete_buffers_sha256":digest.hexdigest(),"library_sha256":a.library_sha256,"inputs":rows,"records":records,
   "all_six_children_are_actual_hia":True,"command_marker_proves_one_execution_across_growth":True,
   "command_header_and_streams_equal_complete_retained_child_result":True,"fd_count_before":baseline_fd,"fd_count_after":len(os.listdir("/proc/self/fd")),
   "production_hardware_network_qualified":False,"pure_parent_is_explicit_qualification_hia":True}
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items() if k not in ("inputs","records")}),flush=True)
 finally:
  if "ctx" in locals() and ctx:destroy(ctx)
  archive.close()
  for session in pure.values():session.close()
  for module in mods.values():module.close()
if __name__=="__main__":main()
