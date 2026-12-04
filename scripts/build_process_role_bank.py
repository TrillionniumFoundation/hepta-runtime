#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally compile and HIA-pack the Process sealed-role loader."""
from pathlib import Path
import argparse,ctypes,hashlib,importlib.util,json,subprocess,sys,time,struct
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda b:dict(bytes=len(b),sha256=SHA(b))
JSON=lambda x:(json.dumps(x,sort_keys=True,indent=2)+"\n").encode()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["runtime","hepta","bootstrap","controller-build","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 sys.dont_write_bytecode=True;sys.path.insert(0,str(h))
 from tools.qualify_hia_mcp_request_history_seed import HistorySeeds
 from tools.hia_native_seed_test_support import PINS
 from hepta.hia_json_preflight_native import NativeHiaJsonImage
 actor_receipt=a.controller_build/"build.receipt.json";receipt=json.loads(actor_receipt.read_bytes())
 assert receipt["status"]=="CONSTRUCTED"and receipt["all_members_freshly_compiled"]and receipt["whole_native_packer_and_independent_complete_elf_equal"]
 actor=Path(receipt["executable"]);actor_raw=actor.read_bytes();assert actor.parent==a.controller_build.resolve()and PIN(actor_raw)==receipt["executable_pin"]
 inputs={}
 def capture(path):
  path=path.resolve(strict=True);raw=path.read_bytes();pin=PIN(raw)
  if str(path)in inputs:assert inputs[str(path)]==pin,str(path)
  inputs[str(path)]=pin;return raw
 for path,pin in receipt["whole_source_inputs"].items():assert PIN(capture(Path(path)))==pin,path
 capture(actor);capture(actor_receipt)
 author=r/"authoring/process_owner/author_role_bank.py";capture(author);capture(r/"authoring/process_owner/role_bank.pseudo");capture(Path(__file__))
 subprocess.run([sys.executable,str(author),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"source")],cwd=r,check=True)
 names=["process_role_bank_bootstrap.hepta","process_role_bank_bootstrap_composition.json","process_role_bank_packer.hepta","process_role_bank_packer_composition.json","process_role_bank_composition.json"]
 for name in names:assert (out/"source"/name).read_bytes()==capture(r/"native"/name),name
 assert (out/"source/process_role_bank.S").read_bytes()==capture(r/"scripts/runtime_process_role_bank.S")
 info=json.loads((out/"source/process_role_bank_composition.json").read_bytes())
 for name,pin in info["whole_original_source_inputs"].items():assert PIN(capture(h/name))==pin,name
 spec=importlib.util.spec_from_file_location("process_role_bank_author_build",author);author_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(author_module)
 prefix,holes=author_module.template(r/"scripts/runtime_process_role_bank.S");assert PIN(prefix)==info["template"]["source"]and holes==info["template"]["holes"]
 seeds=HistorySeeds(h,a.bootstrap.resolve(strict=True),out/"native");images={};members={};controls=[];status="FAILED"
 try:
  for role in ["bootstrap","files","controller_json","sha","packer"]:
   row=info["components"].get(role)
   path=(r/"native/process_role_bank_packer.hepta")if role=="packer"else(r/"native"/row["derived"]if "derived"in row else h/row["external"])
   raw=capture(path);image=seeds.compile(raw,"div-word");assert 0<len(image)<=1<<20
   images[role]=image;(out/(role+".flat")).write_bytes(image);members[role]=dict(source=str(path),source_pin=PIN(raw),image_pin=PIN(image))
   print("ROLE_BANK_COMPILED",role,len(image),SHA(image),flush=True)
  images["bridge"]=actor_raw;parts=[images[name]for name in info["roles"]]
  wire=struct.pack("<8s"+"Q"*len(parts),b"HPRBPK01",*map(len,parts))+hashlib.sha256(actor_raw).digest()+b"".join(parts)
  expected=bytearray(prefix);size=len(prefix)+sum(map(len,parts));struct.pack_into("<QQ",expected,96,size,size);at=len(prefix)
  for name,part in zip(info["roles"],parts,strict=True):struct.pack_into("<I",expected,holes[name],at-holes[name]-4);at+=len(part)
  struct.pack_into("<I",expected,holes["bridge_size"],len(actor_raw));expected[holes["bridge_pin"]:holes["bridge_pin"]+32]=hashlib.sha256(actor_raw).digest()
  expected=bytes(expected)+b"".join(parts);guard=bytes(range(16));packer=NativeHiaJsonImage(images["packer"],SHA(images["packer"]))
  def check(label,source,capacity,code,payload):
   ib=ctypes.create_string_buffer(guard+source+guard,len(source)+32);ob=ctypes.create_string_buffer(guard+b"\xc7"*capacity+guard,capacity+32);wb=ctypes.create_string_buffer(guard+b"\xd1"*4096+guard,4128)
   before_i,before_w=ib.raw,wb.raw
   result=int(packer._entry(ctypes.byref(ib,16),len(source),ctypes.byref(ob,16),capacity,ctypes.byref(wb,16),4096))
   assert result==code and ib.raw==before_i and wb.raw==before_w and ob.raw==guard+payload+b"\xc7"*(capacity-len(payload))+guard,(label,result,code)
   controls.append(dict(name=label,input=PIN(source),output_capacity=capacity,returncode=result,whole_output=PIN(ob.raw),whole_workspace=PIN(wb.raw),status="PASS"))
   return ob.raw[16:16+len(payload)]
  executable=check("complete-normal-native-pack",wire,size+37,size,expected)
  check("truncated",wire[:-1],size,0xffffffff,b"");check("trailing",wire+b"\0",size,0xffffffff,b"");check("wrong-magic",bytes(8)+wire[8:],size,0xffffffff,b"")
  check("one-byte-short-output",wire,size-1,0xfffffffe,b"")
  bad=bytearray(wire);struct.pack_into("<Q",bad,8,1048577);check("original-module-cap",bytes(bad),size,0xffffffff,b"")
  bad=bytearray(wire);struct.pack_into("<Q",bad,40,16777217);check("original-embedded-cap",bytes(bad),size,0xffffffff,b"")
  (out/"hia-process-role-bank").write_bytes(executable);(out/"hia-process-role-bank").chmod(0o500)
  for path,pin in list(inputs.items()):assert PIN(capture(Path(path)))==pin,path
  status="PASS"
 finally:
  seeds.save()
  report=dict(schema="hepta.runtime.process-role-bank.normal-build.v1",status=status,hepta_source_commit=info["hepta_source_commit"],hepta_source_tree=info["hepta_source_tree"],native_root_pins=PINS,all_role_loader_members_freshly_compiled=True,source_inputs=inputs,members=members,controller_receipt=dict(path=str(actor_receipt),**PIN(actor_receipt.read_bytes())),controller_executable=dict(path=str(actor),**PIN(actor_raw)),controls=controls,construction=dict(path=str(out/"native/construction.json"),**PIN((out/"native/construction.json").read_bytes())),runtime_python_required=False,runtime_rust_required=False,public_process_business=False,elapsed_seconds=time.monotonic()-start)
  if status=="PASS":report["executable"]=dict(path=str(out/"hia-process-role-bank"),**PIN(executable))
  (out/"build.receipt.json").write_bytes(JSON(report))
 print(json.dumps({k:v for k,v in report.items()if k not in ["source_inputs","members","controls"]}),flush=True)
if __name__=="__main__":main()
