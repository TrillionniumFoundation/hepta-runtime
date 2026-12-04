#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the certificate's actual persistent two-worker native bridge."""
import argparse,hashlib,importlib.util,json,os,pathlib,shutil,struct,subprocess,sys
sys.dont_write_bytecode=True
HERE=pathlib.Path(__file__).resolve().parent
PRIOR="tests/hia_native/bellman_call_ci/worker-source"
PINS={
"scripts/bellman_worker_run.S":"43268447dd496968f88027b296b5395d2de6b8517ae9a379be71cd9a5dc10fca",
"scripts/bellman_worker_common.S":"46df040509028342d35771c2ff075cace1897792dfacd274210964d135246c03",
"scripts/bellman_worker_adapter.S":"9304798fd06056cd16ad95718e43fb74e9f37cdca324bd34986957ab6875db82",
"scripts/bellman_worker_callable_api.S":"d142abd857b3ba2542a13d1357411640f8fbae90a2645aa56db4cd06a5115167",
"tests/hia_native/blocking_worker/author_worker_bridge.py":"0e1af1bdb3d52e00d56fc517e9303c5ef313b5642113a0e18d761e262b5881d5"}
ROLES={
"pool":("continuation-certificate-pool-v1",PRIOR+"/native/blocking_worker_pool.hepta","standard"),
"core":("continuation-certificate-core-v5","native/continuation_certificate_core.hepta","batch-plan.v1"),
"params":("continuation-certificate-params-v4","native/continuation_certificate_params.hepta","batch-plan.v1"),
"arithmetic":("continuation-certificate-arithmetic-v2","native/continuation_certificate_arithmetic.hepta","standard"),
"elapsed":("continuation-certificate-elapsed-v1",PRIOR+"/native/bellman_elapsed.hepta","standard")}
def sha(data):return hashlib.sha256(data).hexdigest()
def encode(v):return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode()
def run(directory,label,argv):
 with (directory/(label+".stdout")).open("wb") as out,(directory/(label+".stderr")).open("wb") as err:
  result=subprocess.run(argv,cwd=directory,stdout=out,stderr=err,timeout=120,env=dict(os.environ,LC_ALL="C",LANG="C"))
 assert result.returncode==0,(label,(directory/(label+".stderr")).read_text()[-12000:])
 return (directory/(label+".stdout")).read_text()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","build","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 p.add_argument("--source-output",type=pathlib.Path)
 a=p.parse_args();root=a.runtime.resolve();hepta=a.hepta.resolve();build=a.build.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 source_dir=(a.source_output or root/"native").absolute();source_dir.mkdir(parents=True,exist_ok=True)
 sys.path.insert(0,str(root/"scripts"))
 from hia_native_build import NativeBuild
 from hia_native_loader import NativeModule
 builder=NativeBuild(hepta,build);members={}
 for role,(name,source,profile) in ROLES.items():
  manifest=build/"modules"/name/"manifest.json"
  if not manifest.exists():manifest=builder.compile(name,root/source,standalone=None,buffer_profile=profile)
  metadata=json.loads(manifest.read_bytes());raw=(manifest.parent/metadata["image"]).read_bytes();source_bytes=(root/source).read_bytes()
  assert metadata["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f" and metadata["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
  assert sha(source_bytes)==metadata["source_sha256"] and (manifest.parent/metadata["source"]).read_bytes()==source_bytes
  assert sha(raw)==metadata["image_sha256"] and metadata.get("buffer_profile","standard")==profile
  members[role]={"source":source,"source_sha256":sha(source_bytes),"manifest_sha256":sha(manifest.read_bytes()),"image_sha256":sha(raw),"image_bytes":len(raw),"path":manifest.parent/metadata["image"],"raw":raw,"metadata":metadata}
 originals={}
 for path,pin in PINS.items():
  raw=(root/PRIOR/path).read_bytes();assert sha(raw)==pin,(path,sha(raw));originals[path]=raw
 private=out/"source";private.mkdir()
 recipe={}
 for name in ("adapter","common","callable_api"):
  old=originals["scripts/bellman_worker_"+name+".S"].decode();new=old
  changes={}
  if name=="adapter":
   changes={".equ bwx_CORE_OUT_BYTES,295040":".equ bwx_CORE_OUT_BYTES,1048576",
    ".equ bwx_CORE_WORK_BYTES,295552":".equ bwx_CORE_WORK_BYTES,683671552",
    ".equ bwx_COMMIT_WORK_BYTES,8405504":".equ bwx_COMMIT_WORK_BYTES,1207959552",
    ".equ bwx_RENDER_BYTES,1069056":".equ bwx_RENDER_BYTES,968576"}
  if name in ("adapter","callable_api"):
   changes["16777280"]="134217760"
  for before,after in changes.items():assert new.count(before)>=1;new=new.replace(before,after)
  new=new.replace("bwx_","cwx_").replace("bellman_worker_","certificate_worker_")
  inverse=new.replace("certificate_worker_","bellman_worker_").replace("cwx_","bwx_")
  for before,after in changes.items():inverse=inverse.replace(after,before)
  assert inverse==old
  dest=private/("certificate_worker_"+name+".S");dest.write_text(new)
  recipe[name]={"prior_sha256":sha(old.encode()),"derived_sha256":sha(new.encode()),"constant_changes":changes,"whole_inverse_exact":True}
 old=originals["scripts/bellman_worker_run.S"].decode()
 begin=old.index("    mov rax,0x31304e494d544248 /* HBTMIN01 */")
 end=old.index("bwx_worker_result:")
 tail=old.index(".p2align 4,0\nbwx_implementation_digest:")
 body=(HERE/"worker_run.S").read_text()
 source=old[:begin]+body+old[end:tail]
 source+=".p2align 4,0\nbwx_implementation_digest:\n"
 trusted=bytes.fromhex(members["core"]["source_sha256"]+members["arithmetic"]["source_sha256"])
 for pos in range(0,len(trusted),16):source+="    .byte "+",".join("0x"+format(x,"02x") for x in trusted[pos:pos+16])+"\n"
 source=source.replace("bwx_","cwx_")
 (private/"certificate_worker_run.S").write_text(source)
 recipe["run"]={"prior_sha256":sha(old.encode()),"retained_prefix_sha256":sha(old[:begin].encode()),"retained_completion_and_helpers_sha256":sha(old[end:tail].encode()),"new_body_sha256":sha(body.encode()),"derived_sha256":sha(source.encode()),"trusted_source_identities":trusted.hex()}
 generated='.intel_syntax noprefix\n.include "certificate_worker_adapter.S"\n'
 for role,m in members.items():generated+='\n.p2align 4,0\n.global cwx_'+role+'_entry\ncwx_'+role+'_entry:\n.incbin "'+str(m["path"])+'"\n'
 generated+='\n.section .note.GNU-stack,"",@progbits\n';(out/"assembled.S").write_text(generated)
 tools={}
 for name in ("as","ld","objcopy","nm"):
  path=pathlib.Path(shutil.which(name)).resolve();tools[name]={"path":str(path),"sha256":sha(path.read_bytes()),"version":run(out,name+"-version",[str(path),"--version"]).splitlines()[0]}
 run(out,"assemble",[tools["as"]["path"],"--64","-I",str(private),str(out/"assembled.S"),"-o",str(out/"adapter.o")])
 run(out,"link",[tools["ld"]["path"],"--build-id=none","-e","_start","-Ttext=0x4000b0","-o",str(out/"linked.elf"),str(out/"adapter.o")])
 run(out,"flat",[tools["objcopy"]["path"],"-O","binary","--only-section=.text",str(out/"linked.elf"),str(out/"flat.bin")])
 symbols_text=run(out,"symbols",[tools["nm"]["path"],"-n","-P",str(out/"linked.elf")])
 symbols={r[0]:int(r[2],16) for line in symbols_text.splitlines() if len(r:=line.split())>=3 and r[1].lower() in {"t","a"}}
 assert symbols["_start"]==0x4000b0
 flat=(out/"flat.bin").read_bytes();extent=176+len(flat)
 header=b"\x7fELF\x02\x01\x01"+bytes(9)+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)
 header+=struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,extent,extent,4096)+struct.pack("<IIQQQQQQ",0x6474e551,6,0,0,0,0,0,16)
 assert len(header)==176
 expected=header+flat;cursor=symbols["cwx_pool_entry"]-0x400000;prefix=expected[:cursor];gaps=[]
 for role,m in members.items():
  offset=symbols["cwx_"+role+"_entry"]-0x400000;m["offset"]=offset
  if offset>cursor:assert expected[cursor:offset]==bytes(offset-cursor);gaps.append([cursor,offset])
  assert expected[offset:offset+m["image_bytes"]]==m["raw"]
  cursor=offset+m["image_bytes"]
 assert cursor==extent
 spec=importlib.util.spec_from_file_location("certificate_retained_packer_author",root/PRIOR/"tests/hia_native/blocking_worker/author_worker_bridge.py");prior=importlib.util.module_from_spec(spec);spec.loader.exec_module(prior)
 authored=out/"packer-author";(authored/"native").mkdir(parents=True)
 prior.make_packer(authored,hepta,prefix,members,gaps,extent)
 sys.path.insert(0,str(hepta))
 from hepta.hia_agent_assembly import assemble_program,render_assembly
 old_packer=(authored/"native/bellman_worker_packer.hepta").read_bytes();doc=assemble_program(old_packer).as_dict();doc["module"]="runtime_continuation_certificate_worker_packer"
 packer=render_assembly(doc).encode();assert assemble_program(packer).as_dict()==doc
 fs=doc["functions"];stats={"functions":len(fs),"blocks":sum(len(f["blocks"]) for f in fs),"operations":sum(len(b["ops"]) for f in fs for b in f["blocks"])}
 assert stats["functions"]<=128 and stats["blocks"]<=1536 and stats["operations"]<=8192
 assert all(len(f["blocks"])<=256 and all(len(b["params"])<=16 for b in f["blocks"]) for f in fs)
 (source_dir/"continuation_certificate_worker_packer.hepta").write_bytes(packer)
 manifest=builder.compile("continuation-certificate-worker-packer-"+out.name,source_dir/"continuation_certificate_worker_packer.hepta",standalone=None)
 frame=b"HBPWPK01"+struct.pack("<5Q",*[m["image_bytes"] for m in members.values()])+b"".join(m["raw"] for m in members.values())
 with NativeModule(manifest,manifest_sha256=sha(manifest.read_bytes())) as module:
  code,output,workspace=module.invoke_raw(frame,output_capacity=extent+4096,workspace_capacity=64,output_fill=0xa5,workspace_fill=0x5a)
  assert code==extent and output[:code]==expected and output[code:]==b"\xa5"*4096 and workspace==b"\x5a"*64
  pack_receipt={"manifest_sha256":sha(manifest.read_bytes()),"image_sha256":module.metadata["image_sha256"],"input_sha256":sha(frame),"output_sha256":sha(output),"workspace_sha256":sha(workspace),"status":"ACTUAL_HIA_PACK_PASS"}
 (out/"certificate-worker.elf").write_bytes(output[:code]);(out/"certificate-worker.elf").chmod(0o500)
 exports={name:{"offset":symbols["certificate_worker_"+name]-0x400000} for name in ("init","control","poll","receive","release","wake_fd","shutdown","destroy")}
 component={"schema":"hepta.runtime.continuation-certificate-worker.component.v1","status":"ACTUAL_HIA_PACK_PASS","compiler_commit":members["core"]["metadata"]["compiler_commit"],"compiler_dependency":builder.identity,"members":{r:{k:v for k,v in m.items() if k not in ("path","raw")} for r,m in members.items()},"retained_mechanical_derivation":recipe,
 "source_author_sha256":sha(pathlib.Path(__file__).read_bytes()),"prefix_bytes":len(prefix),"prefix_sha256":sha(prefix),"prefix_hex":prefix.hex(),"gaps":gaps,"exports":exports,"executable_bytes":extent,"executable_sha256":sha(expected),"packer":{"source_sha256":sha(packer),**stats},"pack_receipt":pack_receipt,"assembler_tools":tools,"runtime_python_required":False,"runtime_rust_required":False,"dynamic_loader":False,"physical_worker_qualified":False,"public_handler_qualified":False}
 (out/"component.json").write_bytes(encode(component));(source_dir/"continuation_certificate_worker_component.json").write_bytes(encode(component))
 print(json.dumps({k:component[k] for k in ("status","prefix_bytes","executable_bytes","executable_sha256","exports","packer")}),flush=True)
if __name__=="__main__":main()
