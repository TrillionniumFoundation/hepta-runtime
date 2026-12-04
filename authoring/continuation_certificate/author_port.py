#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the complete owned certificate port with an actual HIA producer."""
import argparse,hashlib,importlib.util,json,os,pathlib,shutil,struct,subprocess,sys
sys.dont_write_bytecode=True
HERE=pathlib.Path(__file__).resolve().parent
PRIOR="runtime_support/bellman_port/source/scripts/runtime_mcp_bellman_port.S"
PIN="e889fb0d5a4470cad7a5a92e91fb5a3b3dd15c422da261210f653328bca7444e"
EXPORTS=("hub_create","hub_bind","hub_unbind","hub_service","hub_wake_fd","hub_close","hub_destroy","request_start","request_poll","request_drop","request_reset")
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def run(out,name,argv):
 p=subprocess.run(argv,capture_output=True,check=False,timeout=120,env=dict(os.environ,LC_ALL="C",LANG="C"))
 (out/(name+".stdout")).write_bytes(p.stdout);(out/(name+".stderr")).write_bytes(p.stderr)
 assert p.returncode==0,(name,p.stderr.decode()[-12000:])
 return p.stdout.decode()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","build","worker","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 p.add_argument("--source-output",type=pathlib.Path)
 a=p.parse_args();r=a.runtime.resolve();h=a.hepta.resolve();b=a.build.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 source_dir=(a.source_output or r/"native").absolute();source_dir.mkdir(parents=True,exist_ok=True)
 sys.path.insert(0,str(r/"scripts"))
 from hia_native_build import NativeBuild
 from hia_native_loader import NativeModule
 builder=NativeBuild(h,b)
 manifest=b/"modules/certificate-private-caller-v1/manifest.json";m=json.loads(manifest.read_bytes());caller=(manifest.parent/m["image"]).read_bytes()
 assert m["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f" and m["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert m["source_sha256"]==sha((r/"native/continuation_certificate_private_caller.hepta").read_bytes()) and m["image_sha256"]==sha(caller)
 wc=json.loads((a.worker/"component.json").read_bytes());worker=(a.worker/"certificate-worker.elf").read_bytes()
 assert wc["status"]=="ACTUAL_HIA_PACK_PASS" and wc["executable_sha256"]==sha(worker) and wc["executable_bytes"]==len(worker)
 members={"caller":{"path":manifest.parent/m["image"],"raw":caller,"image_bytes":len(caller),"image_sha256":sha(caller),"manifest_sha256":sha(manifest.read_bytes()),"source_sha256":m["source_sha256"]},"worker":{"path":a.worker/"certificate-worker.elf","raw":worker,"image_bytes":len(worker),"image_sha256":sha(worker),"component_sha256":sha((a.worker/"component.json").read_bytes())}}
 old=(r/PRIOR).read_text();assert sha(old.encode())==PIN
 start=old.index("/* Both fixed adapters are pure;")
 end=old.index("bp_action_deliver:",start)
 omitted=old[start:end]
 derived=old[:start]+old[end:]
 assert derived.count("    jmp bp_child_pure")==1
 derived=derived.replace("    jmp bp_child_pure","    jmp bp_fatal")
 derived=derived.replace("16777216","134217760").replace("268435456","1207959552")
 derived=derived.replace("runtime_bellman_","cp_runtime_").replace("bp_","cp_")
 inverse=derived.replace("cp_runtime_","runtime_bellman_").replace("cp_","bp_")
 inverse=inverse.replace("    jmp bp_fatal\nbp_action_redeliver:","    jmp bp_child_pure\nbp_action_redeliver:")
 inverse=inverse.replace("134217760","16777216").replace("1207959552","268435456")
 inverse=inverse.replace("bp_action_deliver:",omitted+"bp_action_deliver:")
 assert inverse==old
 private=out/"source";private.mkdir();(private/"certificate_port.S").write_text(derived)
 future=(HERE/"public_port.S").read_bytes();(private/"certificate_future.S").write_bytes(future)
 asm='.intel_syntax noprefix\n.section .text\n.global _start\n_start:\n mov edi,64\n mov eax,231\n syscall\n ud2\n'
 for name,row in wc["exports"].items():asm+=".equ BWX_"+name+", "+str(row["offset"])+"\n"
 asm+='.include "certificate_port.S"\n.include "certificate_future.S"\n'
 for role,row in members.items():asm+='\n.p2align 4,0\n.global cp_runtime_'+role+'_image\ncp_runtime_'+role+'_image:\n.incbin "'+str(row["path"])+'"\n'
 asm+='\n.section .note.GNU-stack,"",@progbits\n';(out/"assembled.S").write_text(asm)
 tools={n:str(pathlib.Path(shutil.which(n)).resolve()) for n in ("as","ld","objcopy","nm")}
 toolpins={n:{"path":v,"sha256":sha(pathlib.Path(v).read_bytes()),"version":run(out,n+"-version",[v,"--version"]).splitlines()[0]} for n,v in tools.items()}
 run(out,"assemble",[tools["as"],"--64","-I",str(private),str(out/"assembled.S"),"-o",str(out/"port.o")])
 run(out,"link",[tools["ld"],"--build-id=none","-e","_start","-Ttext=0x4000b0","-o",str(out/"linked.elf"),str(out/"port.o")])
 run(out,"flat",[tools["objcopy"],"-O","binary","--only-section=.text",str(out/"linked.elf"),str(out/"flat.bin")])
 symbols={row[0]:int(row[2],16) for line in run(out,"symbols",[tools["nm"],"-n","-P",str(out/"linked.elf")]).splitlines() if len(row:=line.split())>=3 and row[1].lower() in {"a","t"}}
 flat=(out/"flat.bin").read_bytes();extent=176+len(flat)
 header=b"\x7fELF\x02\x01\x01"+bytes(9)+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)
 header+=struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,extent,extent,4096)+struct.pack("<IIQQQQQQ",0x6474e551,6,0,0,0,0,0,16)
 assert len(header)==176
 expected=header+flat;cursor=symbols["cp_runtime_caller_image"]-0x400000;prefix=expected[:cursor];gaps=[]
 for role,row in members.items():
  offset=symbols["cp_runtime_"+role+"_image"]-0x400000;row["offset"]=offset
  if offset>cursor:assert expected[cursor:offset]==bytes(offset-cursor);gaps.append([cursor,offset])
  assert expected[offset:offset+row["image_bytes"]]==row["raw"];cursor=offset+row["image_bytes"]
 assert cursor==extent
 previous=r/"tests/hia_native/bellman_call_ci/worker-source/tests/hia_native/blocking_worker/author_worker_bridge.py"
 assert sha(previous.read_bytes())=="0e1af1bdb3d52e00d56fc517e9303c5ef313b5642113a0e18d761e262b5881d5"
 spec=importlib.util.spec_from_file_location("certificate_port_packer_author",previous);prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
 authored=out/"packer-author";(authored/"native").mkdir(parents=True)
 prior.make_packer(authored,h,prefix,members,gaps,extent)
 spec=importlib.util.spec_from_file_location("certificate_port_support",r/"authoring/public_publication_v1/source_support.py");s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(h)
 oldpacker=(authored/"native/bellman_worker_packer.hepta").read_bytes();doc=api[3](oldpacker).as_dict()
 pseudo="def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:\n    if length(s)<48 or read64(s,24)!=0 or read64(s,32)!=0 or read64(s,40)!=0:\n        return 4294967295\n    return qualified(s,o,w)\n"
 packer,aliases,proof=s.compile_new(api,oldpacker,{"qualified":"f0","read64":"f"+str(len(doc["functions"])-2)},pseudo,{},"runtime_continuation_certificate_port_packer")
 source=source_dir/"continuation_certificate_port_packer.hepta";source.write_bytes(packer)
 packed=builder.compile("certificate-port-packer-"+out.name,source,standalone=None)
 frame=b"HBPWPK01"+struct.pack("<5Q",*[row["image_bytes"] for row in members.values()],0,0,0)+b"".join(row["raw"] for row in members.values())
 with NativeModule(packed,manifest_sha256=sha(packed.read_bytes())) as module:
  code,output,work=module.invoke_raw(frame,output_capacity=extent+4096,workspace_capacity=64,output_fill=0xa5,workspace_fill=0x5a)
  assert code==extent and output[:code]==expected and output[code:]==b"\xa5"*4096 and work==b"\x5a"*64
  receipt={"status":"ACTUAL_HIA_PACK_PASS","input_sha256":sha(frame),"manifest_sha256":sha(packed.read_bytes()),"image_sha256":module.metadata["image_sha256"],"output_sha256":sha(output)}
 (out/"certificate-port.elf").write_bytes(output[:code]);(out/"certificate-port.elf").chmod(0o500)
 component={"schema":"hepta.runtime.continuation-certificate-public-port.component.v1","status":"ACTUAL_HIA_PACK_PASS","executable_bytes":extent,"executable_sha256":sha(expected),"exports":{n:{"offset":symbols["certificate_"+n]-0x400000} for n in EXPORTS},"members":{n:{k:v for k,v in row.items() if k not in ("path","raw")} for n,row in members.items()},
 "retained_port":{"path":PRIOR,"sha256":PIN,"inverse_whole_exact":True,"removed_unreachable_pure_dispatch_sha256":sha(omitted.encode()),"derived_sha256":sha(derived.encode()),"persistent_shared_pool":True},"future_source_sha256":sha(future),"bridge_source_sha256":sha((r/"scripts/runtime_mcp_certificate_bridge.S").read_bytes()),"prefix_bytes":len(prefix),"prefix_sha256":sha(prefix),"prefix_hex":prefix.hex(),"gaps":gaps,"packer":proof,"pack_receipt":receipt,"assembler_tools":toolpins,
 "public_slot":{"index":101,"raw_return":64,"result_magic":"HBLCLR01","header_bytes":64,"payload_bytes_offset":32,"extent":"64+payload_bytes","pending_return":0xffffffdf,"pending_extent":0,"drop_return":0xfffffff7,"drop_extent":0,"owned_state_bytes":32768,"shared_cell_symbol":"RG_CERT_HUB"},"runtime_python_required":False,"runtime_rust_required":False,"public_handler_qualified":False}
 (out/"component.json").write_bytes(enc(component));(source_dir/"continuation_certificate_port_component.json").write_bytes(enc(component))
 print(json.dumps({k:component[k] for k in ("status","executable_bytes","executable_sha256","exports")}),flush=True)
if __name__=="__main__":main()
