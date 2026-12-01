# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed pure Failure factory inputs only; expected results must come from original Rust."""
from pathlib import Path
import argparse,copy,hashlib,json
def build_cases():
 rows=[]
 def add(label,payload):
  item={"id":str(len(rows)).zfill(4)+"-"+label,"payload":{"op":"failure_factory",**copy.deepcopy(payload)}}
  rows.append(item)
 texts=["","inspect_elf_notes","get_evidence_bundle","quote\" slash\\ nul\0 tab\t line\n","\u03a9\U0001d11e\u2028\u2029","a"*4097]
 reasons=["","ELF worker returned an unknown failure representation.","Evidence construction failed: record is not an array.",
 "Evidence construction failed: maximum Evidence depth exceeded.","\0\b\f\n\r\t\"\\","\u4e2d\u6587\U0001f600","x"*65536,"y"*65537]
 for op in texts:
  for reason in reasons:add("output",{"mode":"output","operation":op,"reason":reason})
 for op in texts:add("cancelled",{"mode":"cancelled","operation":op})
 input0={"path":"/qualified/elf","max_file_bytes":67108864,"max_entries":32}
 kinds=["format","unsupported","entry_budget","text_budget","section_names_budget","unknown",None,False,7,[],{}]
 messages=[None,False,8,[],"","ELF failure.","quote\" slash\\ nul\0 line\n","\U0001d11e"*4097]
 for kind in kinds:
  add("parser-missing-message",{"mode":"parser_failure","failure":{"kind":kind},"input":input0})
  for message in messages:add("parser-message",{"mode":"parser_failure","failure":{"kind":kind,"message":message},"input":input0})
 for raw in(None,False,0,"worker",[],[{"kind":"format"}],{}):
  add("nonobject-worker",{"mode":"parser_failure","failure":raw,"input":input0})
 for entries in(0,1,31,32,255,256,257,4294967295):
  for file_bytes in(0,1,64,67108864,536870912,536870913,18446744073709551615):
   inp={**input0,"max_file_bytes":file_bytes,"max_entries":entries}
   add("entry-budget-typed-limits",{"mode":"parser_failure","failure":{"kind":"entry_budget","message":"original capacity"},"input":inp})
 for path in("","relative","/","\0","//a/../b","quote\" slash\\ \u03a9","/"+"a"*65537):
  for kind in("format","unsupported","text_budget","unknown"):
   add("typed-path",{"mode":"parser_failure","failure":{"kind":kind,"message":"raw\0message"},"input":{**input0,"path":path}})
 minimums=["0","+0","1","+1","0536870912","536870912","+536870912","536870913","-0","-1","","+","++0"," 0","0 ","\t0",
 "\u0660","\uff11\uff12","340282366920938463463374607431768211455","340282366920938463463374607431768211456",
 "0"*10000+"1","+"+"0"*10000+"536870912","536870913"+"x"*65537,"0"*4096+"x",None,0,True,[],{}]
 for minimum in minimums:
  for file_bytes in(64,536870912,18446744073709551615):
   add("section-minimum-lexical",{"mode":"parser_failure","failure":{"kind":"section_names_budget","message":"decoded names","minimum_required_bytes":minimum},
    "input":{**input0,"max_file_bytes":file_bytes}})
 deep=None
 for unused in range(60):deep={"nested":[deep]}
 partials=[None,False,True,0,18446744073709551615,-9223372036854775808,1.5,"","\0\n\"\\\u03a9\U0001d11e",[],
 [1,None,"value"],{"kind":"evidence_reference","evidence_id":"a"*64},{"unknown":{"nested":[False,3]}},deep]
 bases=[{"mode":"output","operation":"inspect_elf_notes","reason":"Evidence construction failed: captured reason"},
 {"mode":"cancelled","operation":"inspect_elf_notes"}]
 bases += [{"mode":"parser_failure","failure":{"kind":kind,"message":"message","minimum_required_bytes":"+536870912"},"input":input0}
  for kind in("format","unsupported","entry_budget","text_budget","section_names_budget","unknown")]
 for base in bases:
  for partial in partials:add("partial-value",{**base,"partial":partial})
 return rows
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--output",type=Path,required=True);a=ap.parse_args()
 a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
 rows=build_cases();stdin=b"".join((json.dumps(r["payload"],ensure_ascii=False,separators=(",",":"))+"\n").encode()for r in rows)
 data=b"".join((json.dumps(r,ensure_ascii=False,separators=(",",":"))+"\n").encode()for r in rows)
 for name,raw in(("cases.jsonl",data),("original.stdin",stdin)):
  with(a.output/name).open("xb")as fp:fp.write(raw)
 controls={"mode_domain":[0,4,18446744073709551615],"sequence":[0,2,"repeat","skip","after_terminal","after_growth_repeat"],
  "reserved_words":list(range(112,256,8)),"minimum_buffers":[0,127,128,255,256,4095],
  "text_boundary_invalid_utf8_hex":["80","c0af","c280f0","eda080","f4908080","f5808080","e282","c2"],
  "parameter_guards":["complete_text_prefix_unchanged","canary","actual_arena_readonly","all_bound_header_words"],
  "output_capacities":[256,257,263,4096,65664],"workspaces":["exact_parameter_extent","plus_64","grow_one_frame","grow_all_required"],
  "partial_alias_lanes":[0,1,2],"absent_arena_lanes":["output_without_partial","cancelled_without_partial"],
  "expected_results":"Only actual complete original Rust Failure helpers; no Python expected semantics."}
 (a.output/"protocol-controls.json").write_text(json.dumps(controls,sort_keys=True,indent=2)+"\n")
 manifest={"schema":"hepta.runtime.rea-failure-factory-inputs.v1","cases":len(rows),"expected_results_generated":False,
  "original_observer_operation":"failure_factory","original_expected_required":True,
  "files":{p.name:{"bytes":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}for p in a.output.iterdir()},
  "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
 (a.output/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n");print(json.dumps(manifest))
if __name__=="__main__":main()
