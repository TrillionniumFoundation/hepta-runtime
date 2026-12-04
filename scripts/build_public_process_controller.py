#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally derive, compile and HIA-pack the complete generic process controller.

The inherited v9 bridge uses its unchanged F3 four-root construction. The
independent v8 business projection retains its original strict D3 build.
Neither construction is complete cold or public Runtime qualification.
"""
from pathlib import Path
import argparse,ctypes,hashlib,importlib.util,json,os,re,stat,struct,subprocess,sys,time
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
F3="0a352be3d9c64eccb9ab7c27c99052bf7899556f"
TREE="19ee4a9f7e9766a0c6c44bf3350a14a4abdd40c3"
D3="d3e2c90173cf733e42b299d0c4274df4b593a12f"
COMPILER="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","bridge-source","bootstrap","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--native-build",type=Path)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.bridge_source.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 started=time.monotonic();author=r/"authoring/process_owner/bridge_author.py";derived=out/"derived"
 subprocess.run([sys.executable,str(author),"--runtime",str(r),"--hepta",str(h),"--output",str(derived)],check=True)
 git=lambda *args:subprocess.check_output(["git","--no-replace-objects","-C",str(h),*args])
 assert git("rev-parse","HEAD").strip().decode()==F3 and git("rev-parse","HEAD^{tree}").strip().decode()==TREE
 tree={}
 for row in git("ls-tree","-rz","HEAD").split(b"\0"):
  if row:
   info,path=row.split(b"\t",1);tree[path.decode()]=info.split()
 expected={};physical={}
 def capture(path,want=None):
  path=path.absolute();before=path.lstat()
  if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or path.is_symlink():raise ValueError("nonordinary source: "+str(path))
  raw=path.read_bytes();after=path.lstat()
  identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
  if identity(before)!=identity(after):raise ValueError("source changed while reading: "+str(path))
  if want is not None and PIN(raw)!=want:raise ValueError("source binding differs: "+str(path))
  if path.is_relative_to(h):
   rel=path.relative_to(h).as_posix();mode,kind,oid=tree[rel]
   sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
   if kind!=b"blob" or oid.decode()!=sha1 or bool(before.st_mode&0o111)!=(mode==b"100755"):raise ValueError("complete F3 tree input differs: "+rel)
  expected[str(path)]=PIN(raw);physical[str(path)]=identity(after)
  return raw
 capture(Path(__file__).resolve());capture(author)
 for q in derived.iterdir():
  actual=r/"scripts/runtime_process_controller.S" if q.suffix==".S" else r/"native"/q.name
  if capture(actual)!=q.read_bytes():raise ValueError("normal controller author differs: "+str(actual))
 composition=json.loads((derived/"process_bridge_composition.json").read_bytes())
 source_paths={}
 for role,row in composition["components"].items():
  if "derived" in row:path=r/"native"/row["derived"]
  elif "runtime" in row:path=r/row["runtime"]
  else:path=h/row["external"]
  capture(path,row["source"]);source_paths[role]=path
 for name,want in composition["author_inputs"].items():capture(h/name,want)
 for name in ["bridge_provider.pseudo","bridge_result.pseudo","bridge_status.pseudo"]:capture(r/"authoring/process_owner"/name)
 prefix=re.sub("[^A-Za-z0-9_-]","-",out.name)[:45];members={};images={}
 # Keep the v8 projection's original native compiler and declared buffer domain.
 build=a.native_build or out/"d3"
 command=[sys.executable,str(r/"scripts/hia_native_build.py"),"--hepta",str(a.hepta),"--build-root",str(build),
          "--source",str(source_paths["projection"]),"--name",prefix+"-projection","--transport","image","--buffer-profile","batch-plan.v1"]
 run=subprocess.run(command,capture_output=True,check=False)
 (out/"projection-build.stdout").write_bytes(run.stdout);(out/"projection-build.stderr").write_bytes(run.stderr)
 if run.returncode:raise RuntimeError("complete D3 projection build failed: "+run.stderr.decode(errors="replace"))
 manifest=build/"modules"/(prefix+"-projection")/"manifest.json";meta=json.loads(manifest.read_bytes())
 if meta["compiler_commit"]!=D3 or meta["compiler_sha256"]!=COMPILER or meta["source_sha256"]!=expected[str(source_paths["projection"])]["sha256"]:
  raise ValueError("original D3 projection source/compiler binding differs")
 image=manifest.parent/meta["image"];raw=image.read_bytes()
 if hashlib.sha256(raw).hexdigest()!=meta["image_sha256"]:raise ValueError("projection image differs")
 members["projection"]={"construction":"strict-d3","source":str(source_paths["projection"]),"source_pin":PIN(source_paths["projection"].read_bytes()),
 "manifest":str(manifest),"manifest_pin":PIN(manifest.read_bytes()),"image":str(image),"image_pin":PIN(raw)}
 images["projection"]=raw;print("NATIVE_COMPONENT_D3","projection",len(raw),flush=True)
 # Original v9 source and v9 successor components keep the original F3 roots.
 sys.dont_write_bytecode=True;sys.path.insert(0,str(h))
 from tools.qualify_hia_mcp_request_history_seed import HistorySeeds
 from tools.hia_native_seed_test_support import PINS
 from hepta.hia_json_preflight_native import NativeHiaJsonImage
 for name in ["seed_word_backend","seed_div_word_backend","seed_backend_filter_packer"]:capture(h/"examples/hia_bootstrap"/(name+".hepta"))
 seeds=HistorySeeds(h,a.bootstrap,out/"native")
 try:
  for role in [*composition["roles"],"packer"]:
   if role=="projection":continue
   path=source_paths[role];raw=seeds.compile(capture(path),"div-word")
   if not 0<len(raw)<=1<<20:raise ValueError("original component image capacity exceeded: "+role)
   image=out/"native"/(role+".flat");image.write_bytes(raw)
   members[role]={"construction":"original-f3-four-native-roots","source":str(path),"source_pin":expected[str(path)],"image":str(image),"image_pin":PIN(raw)}
   images[role]=raw;print("NATIVE_COMPONENT_F3",role,len(raw),flush=True)
 finally:seeds.save()
 roles=composition["roles"];parts=[images[role] for role in roles]
 wire=struct.pack("<8s"+"Q"*len(parts),b"HPRJBP01",*map(len,parts))+b"".join(parts)
 packer=NativeHiaJsonImage(images["packer"],hashlib.sha256(images["packer"]).hexdigest())
 guard=bytes(range(16))
 def invoke(raw,cap,expected_code=None,expected_bytes=None):
  s=ctypes.create_string_buffer(guard+raw+guard,len(raw)+32)
  o=ctypes.create_string_buffer(guard+b"\xc7"*cap+guard,cap+32)
  w=ctypes.create_string_buffer(guard+b"\xd1"*4096+guard,4128)
  old_source=s.raw;old_work=w.raw
  code=int(packer._entry(ctypes.byref(s,16),len(raw),ctypes.byref(o,16),cap,ctypes.byref(w,16),4096))
  if s.raw!=old_source or w.raw!=old_work:raise ValueError("packer input or complete workspace mutation")
  if o.raw[:16]!=guard or o.raw[-16:]!=guard:raise ValueError("packer outer guard mutation")
  if expected_code is not None and code!=expected_code:raise ValueError(("packer return",code,expected_code))
  if expected_bytes is not None and o.raw!=guard+expected_bytes+b"\xc7"*(cap-len(expected_bytes))+guard:raise ValueError("packer complete output differs")
  return code,o.raw[16:16+min(code,cap)]
 size,result=invoke(wire,16<<20)
 if not 176<size<=8<<20 or not result.startswith(b"\x7fELF"):raise ValueError("native packer did not construct complete ELF")
 spec=importlib.util.spec_from_file_location("process_controller_normal_author",author);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 prefix_bytes,holes=module.template(r/"scripts/runtime_process_controller.S",roles);expected_elf=bytearray(prefix_bytes)
 struct.pack_into("<2Q",expected_elf,96,len(result),len(result));at=len(expected_elf)
 for role,part in zip(roles,parts,strict=True):
  offset=holes[role];struct.pack_into("<i",expected_elf,offset,at-offset-4);at+=len(part)
 if result!=bytes(expected_elf)+b"".join(parts):raise ValueError("whole native ELF/template equality differs")
 invoke(wire,16<<20,size,result)
 controls=[];invalid=[("empty",b""),("truncated",wire[:-1]),("trailing",wire+b"\0"),("old-worker-bridge",b"HIAJBP01"+wire[8:])]
 for index,role in enumerate(roles):
  bad=bytearray(wire);struct.pack_into("<Q",bad,8+index*8,0);invalid.append(("empty-"+role,bytes(bad)))
 for label,raw in invalid:
  invoke(raw,16<<20,0xffffffff,b"");controls.append({"case":label,"whole_buffers_unchanged":True})
 invoke(wire,len(result)-1,0xfffffffe,b"");controls.append({"case":"exact-short-output","whole_buffers_unchanged":True})
 target=out/"hia-process-controller";target.write_bytes(result);target.chmod(0o500)
 for mod in tuple(sys.modules.values()):
  path=getattr(mod,"__file__",None)
  if path and Path(path).resolve().is_relative_to(h):capture(Path(path).resolve())
 for name,want in expected.items():
  path=Path(name);s=path.lstat()
  if PIN(path.read_bytes())!=want or (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)!=physical[name]:
   raise ValueError("controller physical source changed during build: "+name)
 for name,want in PINS.items():
  if hashlib.sha256((a.bootstrap/name).read_bytes()).hexdigest()!=want:raise ValueError("native root changed")
 construction=out/"native/construction.json"
 report={"schema":"hepta.runtime.process-durable-controller-build.v1","status":"CONSTRUCTED","source_commit":composition["source_commit"],"source_tree":composition["source_tree"],
 "projection_compiler":D3,"projection_compiler_sha256":COMPILER,"bridge_native_root_pins":PINS,"construction":{"path":str(construction),**PIN(construction.read_bytes())},
 "members":members,"whole_source_inputs":expected,"controls":controls,"executable":str(target),"executable_pin":PIN(result),
 "whole_native_packer_and_independent_complete_elf_equal":True,"all_members_freshly_compiled":True,"whole_cold_qualified":False,
 "production_python":False,"production_rust":False,"public_process_business_qualified":False,"unclosed_domains":composition["unclosed_domains"],"elapsed_seconds":time.monotonic()-started}
 (out/"build.receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print(json.dumps({k:report[k] for k in ["status","executable","executable_pin","elapsed_seconds"]}),flush=True)
if __name__=="__main__":main()
