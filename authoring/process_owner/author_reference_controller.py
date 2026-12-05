#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add a record-first local lookup to the complete native Process controller."""
from pathlib import Path
import argparse,ast,copy,hashlib,json,subprocess,sys,tempfile
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda b:dict(bytes=len(b),sha256=SHA(b))
ENCODE=lambda x:(json.dumps(x,sort_keys=True,indent=2)+"\n").encode()
PRIOR_SHA="16b35a1597ff102e10c907711f88bd6903ca15a71d61f7a56a1352ed63a4b6ad"
RECORD_SHA="dfd8a24d2737a667c7606d13ef77a60ba403f29ee43336d72cd4e75746c1d4b7"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute()
 prior_author=r/"authoring/process_owner/author_public_transition.py";raw=prior_author.read_bytes();assert SHA(raw)==PRIOR_SHA
 original_jobs=(r/"src/mcp/runtime/jobs.rs").read_bytes();assert SHA(original_jobs)=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 record=(r/"native/process_record.hepta").read_bytes();assert SHA(record)==RECORD_SHA
 inputs={}
 def capture(path):
  b=path.read_bytes();inputs[path.relative_to(r).as_posix()]=PIN(b);return b
 for path in [prior_author,Path(__file__).resolve(),r/"src/mcp/runtime/jobs.rs",r/"src/mcp/runtime/config.rs"]:capture(path)
 pseudo=capture(HERE/"reference_controller.pseudo").decode();errors=json.loads(capture(HERE/"rust_io_errors.json"))
 assert errors["schema"]=="hepta.runtime.original-rust-kernel-errors.v1" and errors["kernel_values"]==4096
 error_source="def record_os_message(w:mutbuf,at:u64,code:u64) -> u64:\n"
 texts=dict(jobs_name="jobs",jobs_prefix="jobs/",json_suffix=".json",unknown="unknown or invalid durable job "+chr(96),invalid_id="invalid job id "+chr(96),backtick=chr(96),unknown_errno="Unknown error ",errno_open=" (os error ",errno_close=")")
 for key,value in sorted(errors["known"].items(),key=lambda kv:int(kv[0])):
  name="errno_"+key;texts[name]=value;error_source+="    if code=="+key+":\n        return text_"+name+"(w, at)\n"
 error_source+="    at=text_unknown_errno(w, at)\n    at=decimal(w,at,code)\n    at=text_errno_open(w, at)\n    at=decimal(w,at,code)\n    return text_errno_close(w, at)\n"
 pseudo=pseudo.replace("(w,REF_","(w, REF_").replace("(w,at)","(w, at)")+"\n"+error_source
 saved={}
 with tempfile.TemporaryDirectory(prefix="process-reference-author-")as tmp:
  temp=Path(tmp);before_dir=temp/"before";after_dir=temp/"after"
  subprocess.run([sys.executable,str(prior_author),"--runtime",str(r),"--hepta",str(h),"--output",str(before_dir)],check=True)
  prior=json.loads((before_dir/"process_public_transition_composition.json").read_bytes())
  for q in before_dir.iterdir():
   actual=r/"scripts/runtime_process_controller.S"if q.suffix==".S"else r/"native"/q.name
   assert capture(actual)==q.read_bytes(),str(actual)
  text=raw.decode();marker='  proof.update(schema="hepta.runtime.process-public-transition.author.v1"'
  insertion="  reference_hook(sources,modules,bridge,common,proof,ns)\n"
  assert text.count(marker)==1;text=text.replace(marker,insertion+marker,1);assert text.replace(insertion,"",1).encode()==raw
  def hook(sources,modules,bridge,common,proof,ns):
   for role,value in sources.items():saved[role]=value
   b=modules["bootstrap"]
   b.SOURCE=ns["one"](b.SOURCE,"(get(w, INITIAL + 64) != 1 and get(w, INITIAL + 64) != 2)","(get(w, INITIAL + 64) != 1 and get(w, INITIAL + 64) != 2 and get(w, INITIAL + 64) != 3)")
   b.SOURCE=ns["fn"](b.SOURCE,"next_image",lambda t:ns["one"](t,"        return enter(w, 1, 0)","        if get(w, INITIAL + 64) == 3:\n            return enter(w, 14, 0)\n        return enter(w, 1, 0)"))
   sources["bootstrap"]=ns["one"](b.source(),str(int.from_bytes(b"HIAMJB01","little")),str(int.from_bytes(b"HPRJB001","little")))
   reg=modules["registry"]
   reg.SOURCE=ns["fn"](reg.SOURCE,"lease_adoption",lambda t:ns["one"](t,"        put(w, 15168, 1)","        if get(w, INITIAL + 64) == 3:\n            if get(w, 272) == 0:\n                return 0\n            return call(o, w, 109, 72, get(w, 272), 1034, 0, 0, 0, 0, 0)\n        put(w, 15168, 1)"))
   reg.SOURCE=ns["fn"](reg.SOURCE,"lease_adoption",lambda t:ns["one"](t,"    if phase == 111:\n        if failed(result):\n            return 0\n        return enter(w, 2, 5)","    if phase == 111:\n        if failed(result):\n            return 0\n        if get(w, INITIAL + 64) == 3:\n            return enter(w, 14, 10)\n        return enter(w, 2, 5)"))
   sources["registry"]=reg.source()
   constants=dict(REFERENCE_REQUEST=int.from_bytes(b"HPRLQ001","little"),REFERENCE_RESULT=int.from_bytes(b"HPRRF001","little"),RECORD_REQUEST=int.from_bytes(b"HPRCRQ01","little"),RECORD_ARENA=int.from_bytes(b"HRCFGA01","little"),
    GROW=0xffffffd0,GROW_MAGIC=int.from_bytes(b"HGRWS002","little"),RECORD_MAX=4<<20,REF_FD=63040,REF_BYTES=63048,REF_ERROR=63056,REF_ERRNO=63064,REF_ARENA_BYTES=63072,REF_SCRATCH_CAP=63080,
    REF_STAT0=64000,REF_STAT1=64144,REF_STAT2=64288,REF_STAT3=64432,REF_NAME=64640,REF_JOBS=64832,REF_RAW=335544320,REF_OUTPUT=340787200)
   saved["reference_source"]=common.authored(pseudo,text=texts,extra=constants);saved["constants"]=constants;saved["bridge"]=bridge;saved["ns"]=ns
  namespace={"__name__":"process_reference_complete_transition_author","__file__":str(prior_author),"reference_hook":hook}
  oldargv=sys.argv;sys.argv=[str(prior_author),"--runtime",str(r),"--hepta",str(h),"--output",str(after_dir)]
  try:exec(compile(text,str(prior_author),"exec"),namespace);namespace["main"]()
  finally:sys.argv=oldargv
  from hepta.hia_agent_assembly import assemble_program,render_assembly
  bridge=saved["bridge"];ns=saved["ns"];current=json.loads((after_dir/"process_public_transition_composition.json").read_bytes());out.mkdir(parents=True,exist_ok=False)
  def source_path(directory,row):
   if "derived"in row:return directory/row["derived"]
   if "runtime"in row:return r/row["runtime"]
   return h/row["external"]
  components={};relations={}
  for role,row in current["components"].items():
   oldrow=prior["components"][role];old=source_path(before_dir,oldrow).read_bytes();new=source_path(after_dir,row).read_bytes()
   if new==old:
    components[role]=dict(runtime="native/"+oldrow["derived"],source=PIN(old),whole_predecessor_unchanged=True)if"derived"in oldrow else copy.deepcopy(oldrow)
    continue
   assert role in ["bootstrap","registry"]
   original=assemble_program(old).as_dict();derived=assemble_program(new).as_dict();before_names={n.name:"f"+str(i)for i,n in enumerate(ast.parse(saved[role]).body)}
   after_relation=json.loads((after_dir/(Path(row["derived"]).stem+"_composition.json")).read_bytes())
   inverse=ns["inverse"](original,derived,before_names,after_relation["aliases"],render_assembly);assert inverse["whole_prior_inverse_bytes"]==PIN(old)
   name="process_reference_"+role;rel=dict(schema="hepta.runtime.process-reference-component.v1",source=PIN(new),aliases=after_relation["aliases"],whole_transition_predecessor_inverse=inverse)
   (out/(name+".hepta")).write_bytes(new);(out/(name+"_composition.json")).write_bytes(ENCODE(rel));components[role]=dict(derived=name+".hepta",source=PIN(new),composition=PIN(ENCODE(rel)));relations[role]=inverse["whole_prior_inverse_bytes"]
  original_asm=capture(r/"scripts/runtime_process_controller.S").decode();asm=original_asm;changes=[]
  def change(before,after):
   nonlocal asm
   assert asm.count(before)==1,(before,asm.count(before));asm=asm.replace(before,after,1);changes.append(dict(before=before,after=after))
  change("    cmp QWORD PTR [r15+16],13\n    je module_transactions\n","    cmp QWORD PTR [r15+16],13\n    je module_transactions\n    cmp QWORD PTR [r15+16],14\n    je module_reference\n")
  change("module_transactions:\n","module_reference:\n    .byte 0xe8\nmcp_job_bridge_reference_hole: .long 0\n    jmp returned\nmodule_transactions:\n")
  change("    cmp eax,9\n    je scratch_resize_action\n","    cmp eax,9\n    je scratch_resize_action\n    cmp eax,10\n    je record_action\n")
  block=original_asm[original_asm.index("projection_action:"):original_asm.index("scratch_resize_action:")]
  append="\n.global mcp_job_bridge_reference_hole,mcp_job_bridge_record_hole\n"+block.replace("projection","record");asm+=append;inverse=asm.removesuffix(append)
  for c in reversed(changes):inverse=ns["one"](inverse,c["after"],c["before"])
  assert inverse==original_asm
  asm_path=out/"process_reference_syscalls.S";asm_path.write_text(asm);roles=[*prior["roles"],"reference","record"];prefix,holes=ns["template"](asm_path,roles)
  bridge.ROLES=tuple(roles);bridge.template=lambda:(prefix,holes);bridge.PACKER_MAGIC=b"HPRJBP01"
  packer_text=bridge.packer_source();packer=render_assembly(bridge.document(packer_text,"runtime_process_reference_packer")).encode()
  prior_packer=source_path(before_dir,prior["components"]["packer"]).read_bytes();before_doc=assemble_program(prior_packer).as_dict();after_doc=assemble_program(packer).as_dict()
  old_aliases={n.name:"f"+str(i)for i,n in enumerate(ast.parse(saved["packer"]).body)};new_aliases={n.name:"f"+str(i)for i,n in enumerate(ast.parse(packer_text).body)}
  packer_inverse=ns["inverse"](before_doc,after_doc,old_aliases,new_aliases,render_assembly);assert packer_inverse["whole_prior_inverse_bytes"]==PIN(prior_packer)
  (out/"process_reference_packer.hepta").write_bytes(packer);(out/"process_reference_packer_composition.json").write_bytes(ENCODE(dict(source=PIN(packer),aliases=new_aliases,whole_predecessor_inverse=packer_inverse)));components["packer"]=dict(derived="process_reference_packer.hepta",source=PIN(packer))
  reference_doc=bridge.document(saved["reference_source"],"runtime_process_reference");reference=render_assembly(reference_doc).encode();reference_aliases={n.name:"f"+str(i)for i,n in enumerate(ast.parse(saved["reference_source"]).body)}
  source_proof=dict(schema="hepta.runtime.process-reference-local-reader.v1",source=PIN(reference),aliases=reference_aliases,constants=saved["constants"],functions=len(reference_doc["functions"]),blocks=sum(len(f["blocks"])for f in reference_doc["functions"]),operations=sum(len(b["ops"])for f in reference_doc["functions"]for b in f["blocks"]),
   complete_original_reader_authority=PIN(original_jobs),original_permission_domain="No mode0600 restriction; original uid/nlink/dev/ino and exact10-field stamp",max_physical_record_bytes=4<<20,raw_record_parser="complete original direct serde typed domain in separate strictD3 leaf",role=14,
   request="HPRLQ001 + u64 decoded_id_length + decoded_id, inside mode3 profile slot",response="HPRBR001 kind2, payload HPRRF001/header64 + complete captured raw record + decoded record.host",observation_remote_effects=False,workspace_growth_policy="geometric minimum twice prior capacity, at least exact required; no new semantic cap")
  (out/"process_reference.hepta").write_bytes(reference);(out/"process_reference_composition.json").write_bytes(ENCODE(source_proof));components["reference"]=dict(derived="process_reference.hepta",source=PIN(reference))
  components["record"]=dict(runtime="native/process_record.hepta",source=PIN(capture(r/"native/process_record.hepta")));capture(r/"native/process_record_composition.json");inputs.update(prior["runtime_inputs"])
  proof=dict(prior,schema="hepta.runtime.process-reference-controller.author.v1",roles=roles,components=components,runtime_inputs=inputs,complete_transition_source_inverse=relations,
   normal_transition_author_inverse=dict(path=str(prior_author.relative_to(r)),source=PIN(raw),single_in_memory_insertion=insertion,whole_source_inverse_exact=True),
   mechanical=dict(source=PIN(asm.encode()),prior=PIN(original_asm.encode()),changes=changes,appended=append,whole_prior_inverse_exact=True,zero_relocations=True),reference=source_proof,public_status_wait_qualified=False,unclosed_domains=prior["unclosed_domains"]+["record-first public frame/gateway integration","status/wait observation and completion audit"])
  (out/"process_reference_controller_composition.json").write_bytes(ENCODE(proof))
  for q in out.iterdir():q.chmod(0o644)
  print(json.dumps(dict(status="AUTHORED_REFERENCE",roles=len(roles),reference=PIN(reference),functions=source_proof["functions"],blocks=source_proof["blocks"],operations=source_proof["operations"])),flush=True)
if __name__=="__main__":main()
