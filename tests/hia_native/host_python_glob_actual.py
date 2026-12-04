#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual native glob and the complete original CPython glob on real filesystem names."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,inspect,json,os,random,shutil,struct,subprocess,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
U64=lambda p,o:ctypes.c_uint64.from_address(p+o).value
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
ROLES=("probe","system_io","command","text","fields","lexeme","value","canonical","sha","namespace","errno")
EXTRA=("locale_data","locale_paths","locale_alias","locale_charset","startup_policy","codec")
PATTERNS=("*","hwmon*","temp*_input","power*_average","power*_input","fan*_input","freq*_input","card[0-9]*/device")
ORIGINAL=r"""
import glob,os,json,sys,hashlib,inspect
from pathlib import Path
rows=json.loads(Path(sys.argv[1]).read_bytes())
assert sys.getfilesystemencoding()==sys.argv[3],sys.getfilesystemencoding()
out=[]
for row in rows:
 raw=bytes.fromhex(row["path_hex"]);dirname=os.fsdecode(raw);prefix=dirname if not dirname or dirname.endswith("/") else dirname+"/"
 found=sorted(glob.glob(os.path.join(dirname,row["pattern"])))
 values=[]
 for name in found:
  relative=(os.path.basename(os.path.dirname(name))+"/device" if row["mode"]==7 else os.path.basename(name))
  values.append([os.fsencode(relative).hex(),relative.encode("utf-8","surrogatepass").hex()])
 out.append({"case":row["case"],"names":values})
Path(sys.argv[2]).write_text(json.dumps({"python":sys.version,"filesystem_encoding":sys.getfilesystemencoding(),"glob_source_sha256":hashlib.sha256(inspect.getsource(glob).encode()).hexdigest(),"rows":out},sort_keys=True,indent=2)+"\n")
"""
def request(raw,mode,codec):
 return PACK([WORD("HPGLRQ01"),1,mode,codec,len(raw),0,0,0])+raw
def parse(raw,mode,codec):
 assert len(raw)>=96
 assert struct.unpack_from("<4Q",raw)==(WORD("HOBLRS01"),1,len(raw)-32,0)
 magic,version,m,c,count,size,z1,z2=struct.unpack_from("<8Q",raw,32)
 assert (magic,version,m,c,size,z1,z2)==(WORD("HPGLRS01"),1,mode,codec,len(raw)-96,0,0)
 out=[];at=96
 for _ in range(count):
  n,d=struct.unpack_from("<2Q",raw,at);at+=16;assert n<=len(raw)-at and d<=len(raw)-at-n
  out.append([raw[at:at+n].hex(),raw[at+n:at+n+d].hex()]);at+=n+d
 assert at==len(raw)
 return out
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","inputs","manifest","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);p.add_argument("--library-sha256",required=True);a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=False);began=time.monotonic()
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 rows=json.loads(a.inputs.read_bytes());rows["probe"]={"manifest":str(a.manifest),"sha256":a.manifest_sha256}
 before={k:Path(v["manifest"]).read_bytes()for k,v in rows.items()}
 mods={k:NativeModule(rows[k]["manifest"],manifest_sha256=rows[k]["sha256"])for k in (*ROLES,*EXTRA)}
 library=a.library.read_bytes();assert PIN(library)["sha256"]==a.library_sha256
 lib=ctypes.CDLL(str(a.library));funcs=[]
 for name,args,ret in (("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
  f=getattr(lib,"host_observation_locale_bundle_"+name);f.argtypes=args;f.restype=ret;funcs.append(f)
 create,invoke,output,release,destroy=funcs
 descriptor=PACK([WORD("HOBLCF02"),2,*[mods[k]._address for k in ROLES],0,0,0,*[mods[k]._address for k in EXTRA],0,0]);assert len(descriptor)==192
 def context():
  src=ctypes.create_string_buffer(descriptor);ctx=create(src,len(descriptor));assert ctx>0 and src.raw[:-1]==descriptor;return ctx
 fixture=out/"filesystem";fixture.mkdir();root=os.fsencode(fixture)
 names={b"hwmon",b"hwmon0",b"hwmonx",b"HWMon1",b"temp_input",b"temp0_input",b"temp12_input",b"temp0_input_more",b"power_average",b"power1_average",b"power_input",b"fan_input",b"fan0_input",b"freq_input",b".hidden",b".hwmon0",b"card0",b"card0notdir",b"card9x",b"card10",b"cardx",b"card",b"plain",b"space name",b"new\nline",b"\xff",b"\x80",b"\xed\xa0\x80",b"\xf0\x90\x80\x80",b"\xee\x80\x80","🙂".encode(),"é".encode(),"中".encode(),b"a"*255}
 names.update(bytes([b])for b in range(1,256)if b not in (46,47))
 rng=random.Random(570219)
 for i in range(1800):
  prefix=PATTERNS[i%7].split("*")[0].encode();suffix=PATTERNS[i%7].split("*")[-1].encode()
  names.add(prefix+str(i).encode()+bytes(rng.choice([65,66,127,128,255,195,169])for _ in range(i%31))+suffix)
 for name in sorted(names):
  fd=os.open(root+b"/"+name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC,0o600);os.close(fd)
 for name in (b"card0",b"card9x",b"card10",b"cardx",b".card3"):
  q=root+b"/"+name
  if os.path.exists(q):os.unlink(q)
  os.mkdir(q)
 for parent in (b"card0",b"card9x"):
  fd=os.open(root+b"/"+parent+b"/device",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC,0o600);os.close(fd)
 os.symlink(b"missing-device",root+b"/card10/device")
 os.symlink(b"card0",root+b"/card2link")
 os.symlink(b"plain",root+b"/card3file")
 os.symlink(b"missing",root+b"/card4dangling")
 os.symlink(b"loop",root+b"/loop")
 os.symlink(b"filesystem",os.fsencode(out/"alias"))
 empty=out/"empty";empty.mkdir();denied=out/"denied";denied.mkdir();denied.chmod(0)
 (out/"regular").write_bytes(b"")
 paths=[root,root+b"/",root+b"///",os.fsencode(out/"alias"),os.fsencode(empty),os.fsencode(denied),os.fsencode(out/"missing"),os.fsencode(out/"regular"),root+b"/loop"]
 cases=[{"case":f"path-{pi}-mode-{mode}","path_hex":path.hex(),"pattern":pattern,"mode":mode}for pi,path in enumerate(paths)for mode,pattern in enumerate(PATTERNS)]
 cases += [{"case":"wide-path-"+str(n),"path_hex":(b"x"*n).hex(),"pattern":"*","mode":0}for n in (8191,65537,8388607,8388608,8388609,16777217)]
 (out/"cases.json").write_text(json.dumps(cases,separators=(",",":"))+"\n")
 reference=out/"complete-original-glob-reference.py";reference.write_text(ORIGINAL)
 originals={}
 for profile,encoding in ((1,"utf-8"),(2,"ascii")):
  env=dict(os.environ);env.update(LC_ALL="C",PYTHONUTF8=str(profile==1 and 1 or 0),PYTHONCOERCECLOCALE="0",PYTHONIOENCODING="utf-8")
  target=out/("original-"+str(profile)+".json");cmd=[sys.executable,"-B",str(reference),str(out/"cases.json"),str(target),encoding]
  run=subprocess.run(cmd,capture_output=True,env=env,cwd=out,timeout=90)
  (out/("original-"+str(profile)+".stdout")).write_bytes(run.stdout);(out/("original-"+str(profile)+".stderr")).write_bytes(run.stderr)
  assert run.returncode==0,(profile,run.stderr.decode())
  originals[profile]=json.loads(target.read_bytes());assert len(originals[profile]["rows"])==len(cases)
 archive=gzip.open(out/"complete-native-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();records=[]
 baseline=len(os.listdir("/proc/self/fd"));ctx=0
 def snapshot(raw,code):
  state=ctypes.string_at(ctx,16384);wp=U64(ctx,104);wc=U64(ctx,112);op=U64(ctx,120);oc=U64(ctx,128)
  work=ctypes.string_at(wp,wc)if wp else b"";output_bytes=ctypes.string_at(op,oc)if op else b""
  body=PACK([len(raw),code,len(state),wc,oc])+raw+state+work+output_bytes;archive.write(body);digest.update(body)
  return work,output_bytes
 try:
  ctx=context()
  for profile in (1,2):
   for row,original in zip(cases,originals[profile]["rows"],strict=True):
    raw=request(bytes.fromhex(row["path_hex"]),row["mode"],profile);src=ctypes.create_string_buffer(raw,len(raw))
    code=invoke(ctx,src,len(raw));work,fullout=snapshot(raw,code)
    assert src.raw==raw and code<0xffff0000,(profile,row["case"],code,work[:256].hex())
    actual=ctypes.string_at(output(ctx),code);got=parse(actual,row["mode"],profile)
    assert got==original["names"],(profile,row["case"],len(got),len(original["names"]),got[:5],original["names"][:5])
    assert U64(ctx,160)==0 and U64(ctx,168)==0
    assert destroy(ctx)==-16 and invoke(ctx,src,len(raw))==0xfffffffc
    assert ctypes.string_at(output(ctx),code)==actual and ctypes.string_at(U64(ctx,104),U64(ctx,112))==work
    assert release(ctx)==0 and not output(ctx)
    records.append({"case":row["case"],"profile":profile,"input":PIN(raw),"output":PIN(actual),"matched_names":len(got),"full_work_bytes":len(work),"effects":struct.unpack_from("<Q",work,16)[0]})
  assert destroy(ctx)==0;ctx=0
  valid=request(root,0,1);bad=[valid[:n]for n in range(64)]+[valid+b"\0",request(root+b"\0",0,1)]
  for at,value in ((0,0),(8,0),(8,2),(16,8),(24,0),(24,3),(32,len(root)+1),(40,1),(48,1),(56,1)):
   raw=bytearray(valid);struct.pack_into("<Q",raw,at,value);bad.append(bytes(raw))
  for raw in bad:
   ctx=context();src=ctypes.create_string_buffer(raw,max(1,len(raw)));code=invoke(ctx,src,len(raw));snapshot(raw,code)
   assert code==0xffffffff and not output(ctx),(len(raw),code)
   assert src.raw[:len(raw)]==raw and U64(ctx,160)==0 and U64(ctx,168)==1
   assert invoke(ctx,src,len(raw))==0xfffffffc and destroy(ctx)==0;ctx=0
  assert len(os.listdir("/proc/self/fd"))==baseline
 finally:
  archive.close();denied.chmod(0o700)
  if ctx:destroy(ctx)
 for k,v in rows.items():assert Path(v["manifest"]).read_bytes()==before[k]
 assert a.library.read_bytes()==library
 trace_tool=shutil.which("strace")
 trace=None
 if trace_tool:
  script=out/"original-syscall-observation.py";script.write_text("import glob,sys,json\nprint(json.dumps(sorted(glob.glob(sys.argv[1])),ensure_ascii=True))\n")
  argv=[trace_tool,"-qq","-f","-v","-s","4096","-e","trace=openat,newfstatat,fstat,getdents64,close","-o",str(out/"actual-glob.syscalls"),sys.executable,"-B",str(script),os.fsdecode(root)+"/card[0-9]*/device"]
  run=subprocess.run(argv,capture_output=True,timeout=30);assert run.returncode==0,run.stderr
  (out/"actual-glob-syscalls.stdout").write_bytes(run.stdout);(out/"actual-glob-syscalls.stderr").write_bytes(run.stderr);trace=PIN((out/"actual-glob.syscalls").read_bytes())
 report={"schema":"hepta.runtime.host-python-glob.actual.v1","passed":True,"actual_native_parent_cases":len(records),"malformed_controls":len(bad),"actual_complete_original_glob":True,"raw_names_and_complete_Unicode_names_equal":True,"profiles":{k:{f:originals[k][f]for f in ("python","filesystem_encoding","glob_source_sha256")}for k in originals},"all_eight_original_patterns":True,"wide_paths_complete":True,"stable_sort_on_original_codepoints":True,"whole_buffers":PIN((out/"complete-native-buffers.bin.gz").read_bytes()),"whole_buffers_uncompressed_sha256":digest.hexdigest(),"fixed_native_inputs":rows,"library":PIN(library),"records":records,"fd_before":baseline,"fd_after":len(os.listdir("/proc/self/fd")),"actual_original_syscall_trace":trace,"elapsed_seconds":time.monotonic()-began,"prefix_error_and_synthetic_dtype_controls_qualified":False,"whole_public_host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print(json.dumps({k:report[k]for k in ("passed","actual_native_parent_cases","malformed_controls","elapsed_seconds","actual_original_syscall_trace")}),flush=True)
 for mod in mods.values():mod.close()
if __name__=="__main__":main()
