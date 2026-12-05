#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the complete checked controller with explicit public reuse semantics.

HPRJB001 mode 1 remains the whole prior checked domain. Mode 2 retains the
original public start_job recovery policy, using the existing sealed prepare
role's complete durable_transition owner. Original sources are never edited.
"""
from pathlib import Path
import argparse,ast,copy,hashlib,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda b:dict(bytes=len(b),sha256=SHA(b))
ENCODE=lambda o:(json.dumps(o,indent=2,sort_keys=True)+"\n").encode()
PRIOR_AUTHOR_SHA="761e2c2ce6cd73b0d4090a0a5be45124692f0ecaad9179d93cd1f364063f31d9"
PRIOR_DRIVER_SHA="0a58de64d571a703473b8b61b0918b4b99b0c46d50ac3052bd9fd794fd250606"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute()
 original_path=r/"authoring/process_owner/bridge_author.py";original=original_path.read_bytes()
 assert SHA(original)==PRIOR_AUTHOR_SHA
 prior=json.loads((r/"native/process_bridge_composition.json").read_bytes())
 original_jobs=(r/"src/mcp/runtime/jobs.rs").read_bytes()
 assert SHA(original_jobs)=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 assert b"Operation intent audit unavailable; no remote operation submitted" in original_jobs
 captured={};original_aliases={}
 runtime_inputs={}
 def capture(path):
  b=path.read_bytes();key=path.relative_to(r).as_posix()
  if key in runtime_inputs:assert runtime_inputs[key]==PIN(b),key
  runtime_inputs[key]=PIN(b);return b
 capture(original_path);capture(r/"native/process_bridge_composition.json");capture(r/"src/mcp/runtime/jobs.rs")
 capture(Path(__file__).resolve())
 fragments={}
 for role in ["process","result","compat"]:
  q=HERE/("public_transition_"+role+".pseudo");fragments[role]=ast.unparse(ast.parse(capture(q).decode()))+"\n"
 ns={"__name__":"process_transition_complete_prior_author","__file__":str(original_path)}
 marker=" for role,text in sources.items():"
 hookline=" successor_hook(sources,modules,bridge,common,proof)\n"
 text=original.decode();assert text.count(marker)==1
 patched=text.replace(marker,hookline+marker,1)
 assert patched.replace(hookline,"",1)==text
 def hook(sources,modules,bridge,common,proof):
  one,fn,append=ns["one"],ns["fn"],ns["append_functions"]
  from hepta.hia_agent_assembly import render_assembly
  for role,source in sources.items():
   row=prior["components"][role]
   path=(r/"native"/row["derived"])if "derived"in row else(r/row["runtime"]if "runtime"in row else h/row["external"])
   raw=path.read_bytes()
   if path.is_relative_to(r):capture(path)
   assert PIN(raw)==row["source"],role
   doc=bridge.document(source,"runtime_process_bridge_"+role)
   if "derived"in row:assert render_assembly(doc).encode()==raw,role
   captured[role]=raw
   original_aliases[role]={n.name:"f"+str(i)for i,n in enumerate(ast.parse(source).body)}
  common.C.update(PUBLIC_RETRIED=61984,PUBLIC_RELEASE=61992,PUBLIC_PREFIX=62000,
                  TRANSITION_REQUEST=int.from_bytes(b"HIAJTR01","little"),
                  TRANSITION_RESULT=int.from_bytes(b"HIAJTO01","little"),
                  NICE_KEY=int.from_bytes(b'\"nice\":',"little"),NULL_WORD=int.from_bytes(b"null","little"))
  b=modules["bootstrap"]
  b.SOURCE=one(b.SOURCE,"get(w, INITIAL + 64) != 1","(get(w, INITIAL + 64) != 1 and get(w, INITIAL + 64) != 2)")
  sources["bootstrap"]=one(b.source(),str(int.from_bytes(b"HIAMJB01","little")),str(int.from_bytes(b"HPRJB001","little")))
  q=modules["registry"]
  q.SOURCE=fn(q.SOURCE,"record_wire",lambda z:one(z,
    "    at = text_record_key_15(w, at)",
    "    if get(w, INITIAL + 64) == 2:\n        put(w, PUBLIC_PREFIX, at - CHILD_IN - 8)\n    at = text_record_key_15(w, at)"))
  q.SOURCE=fn(q.SOURCE,"record_ready",lambda z:one(z,
    "        bind(w, S_RECORD, RECORD, at - CHILD_IN - 8)",
    "        bind(w, S_RECORD, RECORD, at - CHILD_IN - 8)\n        if get(w, INITIAL + 64) == 2:\n            put(w, 1520, RECORD + get(w, PUBLIC_PREFIX))"))
  sources["registry"]=q.source()
  q=modules["process"]
  def process(z):
   z=one(z,"        put(w, 1912, 0)","        put(w, 1912, 0)\n        put(w, PUBLIC_RETRIED, 0)\n        put(w, PUBLIC_RELEASE, 0)")
   z=one(z,"        put(w, 1904, 0)\n        return enter(w, 3, 200)",
      "        if get(w, INITIAL + 64) == 2:\n            return public_transition(o, w)\n        put(w, 1904, 0)\n        return enter(w, 3, 200)")
   z=one(z,"    if phase >= 100 and phase <= 103:",
      "    if phase == 50:\n        return public_transition_reply(o, w)\n    if phase == 51:\n        return submit(o, w)\n    if phase == 52:\n        return public_intent_error(o, w)\n    if phase >= 100 and phase <= 103:")
   z=one(z,"        put(w, 1600, 3)\n        put(w, 1608, 16)",
      "        if get(w, PUBLIC_RETRIED) != 0:\n            return enter(w, 3, 16)\n        put(w, 1600, 3)\n        put(w, 1608, 16)")
   z=one(z,"    if phase == 16:\n        return enter(w, 5, 900)",
      "    if phase == 16:\n        if get(w, PUBLIC_RETRIED) != 0:\n            put(w, 1904, 0)\n            return enter(w, 3, 200)\n        return enter(w, 5, 900)")
   z=one(z,"get(w, S_LAUNCH_STATE + 8) == 8 and get(w, get(w, S_LAUNCH_STATE)) == 7234303152704807276",
      "((get(w, INITIAL + 64) == 1 and get(w, S_LAUNCH_STATE + 8) == 8 and get(w, get(w, S_LAUNCH_STATE)) == 7234303152704807276) or (get(w, INITIAL + 64) == 2 and get(w, PUBLIC_RELEASE) == 1))")
   # Public Rust status_record receives the already admitted in-memory record.
   # A failed local ACK publication must preserve its result and still observe;
   # the retained checked mode keeps its original physical record revalidation.
   z=one(z,"        put(w, 1536, 3)\n        put(w, 1544, 201)\n        return enter(w, 2, 90)",
      "        if get(w, INITIAL + 64) == 2:\n            put(w, 1552, 1)\n            return enter(w, 3, 201)\n        put(w, 1536, 3)\n        put(w, 1544, 201)\n        return enter(w, 2, 90)")
   return z
  q.SOURCE=fn(q.SOURCE,"advance",process);q.SOURCE=append(q.SOURCE,fragments["process"])
  q.TEXT["public_intent_error"]="Operation intent audit unavailable; no remote operation submitted"
  sources["process"]=q.source()
  q=modules["audit"]
  q.SOURCE=fn(q.SOURCE,"audit_error",lambda z:one(z,"    if get(w, 1616) == 0:",
      "    if get(w, 1616) == 6:\n        return enter(w, 3, 52)\n    if get(w, 1616) == 0:"))
  def audit_line(z):
   z=one(z,"    if kind == 0:\n        at = text_start_intent(w, at)",
      "    if kind == 6:\n        at = text_public_intent(w, at)\n    elif kind == 0:\n        at = text_start_intent(w, at)")
   z=one(z,"    if kind == 0:\n        at = text_intent(w, at)","    if kind == 0 or kind == 6:\n        at = text_intent(w, at)")
   z=one(z,"    elif kind == 2:\n        at = text_reused(w, at)",
      "    elif kind == 2:\n        if get(w, PUBLIC_RETRIED) != 0:\n            at = text_public_reused(w, at)\n        else:\n            at = text_reused(w, at)")
   return z
  q.SOURCE=fn(q.SOURCE,"line",audit_line)
  q.TEXT.update(public_intent='"process_start_reconcile_intent"',public_reused=',"outcome":{"phase":"result","retried_launch":true,"reused":true}')
  sources["audit"]=q.source()
  q=modules["result"]
  node=next(n for n in ast.parse(q.SOURCE).body if isinstance(n,ast.FunctionDef)and n.name=="reused_response")
  old_fn=ast.get_source_segment(q.SOURCE,node)
  q.SOURCE+="\n"+one(old_fn,"def reused_response(","def checked_reused_response(")+"\n"
  q.SOURCE=append(q.SOURCE,fragments["result"])
  q.TEXT["public_retry_status"]=',"retried_launch":true,"reused":true,"status":'
  sources["result"]=q.source()
  q=modules["compat"]
  q.SOURCE=fn(q.SOURCE,"advance",lambda z:one(z,"    if phase == 0:",
      "    if phase == 0 and get(w, INITIAL + 64) == 2:\n        return public_start(o, w)\n    if phase == 0:"))
  q.SOURCE=append(q.SOURCE,fragments["compat"])
  q.TEXT.update(public_nice=',"nice":',public_cpu=',"cpu_quota_percent":',public_memory=',"memory_max_bytes":')
  sources["compat"]=q.source()
  proof.update(schema="hepta.runtime.process-public-transition.author.v1",business_modes={"1":"unchanged complete checked predecessor","2":"public start including original reconcile permission"},public_transition_source="complete original sealed role1 HIAJTR01/HIAJTO01",public_retry_state_offsets={"retried":61984,"release_lane":61992,"record_state_prefix":62000},business_scope="public process_start controller successor; actual whole Runtime integration remains independent")
 ns["successor_hook"]=hook
 exec(compile(patched,str(original_path),"exec"),ns)
 ns["main"]()
 from hepta.hia_agent_assembly import assemble_program,render_assembly
 proof=json.loads((out/"process_bridge_composition.json").read_bytes())
 relationships={}
 for role,row in list(proof["components"].items()):
  if "derived" not in row:continue
  source=out/row["derived"];raw=source.read_bytes()
  old=captured[role]
  oldrow=prior["components"][role]
  if raw==old:
   source.unlink();(out/("process_bridge_"+role+"_composition.json")).unlink()
   proof["components"][role]={"runtime":"native/"+oldrow["derived"],"source":PIN(old),"unchanged_from_checked_controller":True}
   continue
  relpath=out/("process_bridge_"+role+"_composition.json");relation=json.loads(relpath.read_bytes())
  before=assemble_program(old).as_dict();after=assemble_program(raw).as_dict()
  inv=ns["inverse"](before,after,original_aliases[role],relation["aliases"],render_assembly)
  assert inv["whole_prior_inverse_bytes"]==PIN(old),role
  relation["complete_checked_predecessor_inverse"]=inv
  relation["complete_checked_predecessor_source"]=PIN(old)
  newname="process_public_transition_"+role
  newsource=out/(newname+".hepta");source.rename(newsource)
  newrelation=out/(newname+"_composition.json");relpath.unlink();newrelation.write_bytes(ENCODE(relation))
  row["derived"]=newsource.name;row["composition"]=PIN(newrelation.read_bytes());row["complete_checked_predecessor"]=PIN(old)
  relationships[role]=inv["whole_prior_inverse_bytes"]
 proof["complete_checked_predecessor_relationships"]=relationships
 proof["retained_author"]={"path":str(original_path.relative_to(r)),**PIN(original),"single_in_memory_insertion":hookline,"whole_author_inverse_bytes_exact":True}
 proof["runtime_inputs"]=runtime_inputs
 proof["original_jobs"]=PIN(original_jobs)
 proof["unclosed_domains"]=["public frontend/110 successor integration","native_jobs None operator target installation","actual privileged systemd_system target qualification","macOS detached target","full original key lane filename boundaries","other Process/Shell methods"]
 (out/"process_bridge_composition.json").unlink()
 (out/"process_public_transition_composition.json").write_bytes(ENCODE(proof))
 print(json.dumps({"status":"AUTHORED_PUBLIC_TRANSITION","changed":list(relationships),"mode1_whole_predecessor_inverse":True,"mode2_uses_original_native_transition":True}),flush=True)
if __name__=="__main__":main()
