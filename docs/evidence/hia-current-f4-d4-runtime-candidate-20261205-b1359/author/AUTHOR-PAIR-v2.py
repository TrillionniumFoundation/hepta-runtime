"""Bind actual F4/D4 and source controls to one new scoped Runtime candidate."""
from __future__ import annotations
import ast, hashlib, json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parent
F=("9aee93004823d66220334aa0157922eaa1ef8226","ed9a0bd801cce6457a94916478af751d33b2fd56")
PARENT="2094476ad5602b9e66b7238168db53120c7676fa"
OBSERVER_SHA="78db055219fd299c5cf55d6103db9270a447d7e288084df6c254a716f4014403"
BRANCH="evidence/hia-current-source-root-common-20261205-b1359-v3"
def pin(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(name,blob):
 raw=(ROOT/name).read_bytes();assert pin(raw)["blob"]==blob
 return raw
def write(name,raw):
 p=ROOT/name;p.parent.mkdir(parents=True,exist_ok=True)
 with p.open("xb") as f:f.write(raw)
 return {"path":name,"raw":raw.decode(),**pin(raw)}
def encoded(v):return (json.dumps(v,indent=2,ensure_ascii=False)+"\n").encode()
d=json.loads((ROOT/"ACTUAL-D4.json").read_bytes())
assert set(d)=={"commit","tree","parents","derivation","delivery_readback"}
assert all(type(d[k]) is str and re.fullmatch("[0-9a-f]{40}",d[k]) and d[k]!="0"*40 for k in ("commit","tree"))
assert d["parents"]==[F[0]] and d["commit"] not in (F[0],PARENT)
actual=json.loads((ROOT/"ACTUAL-D4-COMMIT.json").read_bytes())
assert actual["sha"]==d["commit"] and actual["tree"]["sha"]==d["tree"] and [x["sha"] for x in actual["parents"]]==[F[0]]
tuple_raw=read("original-tuple.json","d0d05a60ae05b6f8ed1333596e678feca628d200")
candidate_raw=read("original-candidate.json","cffd395e2c8a403e399e67cfc931f9d822c83a58")
workflow_raw=read("original-workflow.yml","2e617d9050ef91ee5996cddfff7d0d1de425ef55")
before=json.loads(tuple_raw);after=json.loads(tuple_raw)
after["current"]["hepta_source"].update(commit=F[0],tree=F[1])
after["current"]["bootstrap_distribution"].update(commit=d["commit"],tree=d["tree"],parent=F[0])
candidate=json.loads(candidate_raw);candidate["hepta"].update(commit=d["commit"],tree=d["tree"])
assert before["historical_references"]==after["historical_references"]
assert after["current"]["hepta_source"]["catalog_sha256"]==candidate["hepta"]["catalog_sha256"]=="bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"
edits=[
 ("evidence/hia-current-source-root-common-20261205-b1359-v2",BRANCH),
 ('"87a3cdc42a8dcefefa2f2ccfb1ed28b7126f5cb2", "44d1bb1819ee4655756edbfec3c11e6885897c8a"',json.dumps(F[0])+", "+json.dumps(F[1])),
 ('"c86e82fc60fc5d9676541b012d08cf9b8cfc761d", "260d666109eba89507c12b5a8b4a8eb923852a7e"',json.dumps(d["commit"])+", "+json.dumps(d["tree"])),
 ("811f1da2cca7cf5b723a9f2bfad8f51e4188476bc1aa6f8d372f3380b10fab63",OBSERVER_SHA)]
workflow=workflow_raw.decode()
for old,new in edits:
 assert workflow.count(old)==1;workflow=workflow.replace(old,new)
inverse=workflow
for old,new in reversed(edits):
 assert inverse.count(new)==1;inverse=inverse.replace(new,old)
assert inverse.encode()==workflow_raw
lines=workflow.splitlines();blocks=[]
i=0
while i<len(lines):
 match=re.fullmatch(r"( +)python3?(?: [^<]*)? <<'([A-Z]+)'",lines[i])
 if not match:i+=1;continue
 indent,delimiter=match.groups();start=i;i+=1;body=[]
 while i<len(lines) and lines[i]!=indent+delimiter:
  assert lines[i].startswith(indent) or not lines[i],(i,lines[i])
  body.append(lines[i][len(indent):]);i+=1
 assert i<len(lines)
 raw=("\n".join(body)+"\n").encode();compile(raw,"workflow:"+str(start+1),"exec")
 blocks.append({"start_line":start+1,"end_line":i+1,**pin(raw)});i+=1
assert len(blocks)==7,len(blocks)
# The full execution steps, original deadlines, and all source controls are
# unchanged. Only one push branch and exact source/data identities vary.
def steps(raw):
 result={};current=None
 for line in raw.splitlines(keepends=True):
  if line.startswith("      - name: "):
   current=str(len(result))+":"+line.strip()[8:];assert current not in result;result[current]=line
  elif current is not None:result[current]+=line
 return result
old_steps,new_steps=steps(workflow_raw.decode()),steps(workflow)
assert set(old_steps)==set(new_steps)
changed_steps=sorted(k for k in old_steps if old_steps[k]!=new_steps[k])
assert len(changed_steps)==1 and "workspace" in changed_steps[0].lower(),changed_steps
rows=[write("source/.github/hia-common-source-tuple.json",encoded(after)),write("source/.github/hia-current-native-candidate.json",encoded(candidate)),write("source/.github/workflows/hia-current-scoped-rust-native-campaign.yml",workflow.encode())]
proof={"schema":"hepta.runtime.actual-f4-d4-pair-binding.v1","runtime_parent":PARENT,"source":{"commit":F[0],"tree":F[1]},"distribution":d,"branch":BRANCH,"catalog_sha256":candidate["hepta"]["catalog_sha256"],"historical_references_unchanged":True,"workflow_before":pin(workflow_raw),"workflow_after":pin(workflow.encode()),"workflow_complete_forward_inverse_equal":True,"workflow_edits":[{"before":a,"after":b} for a,b in edits],"unchanged_complete_workflow_steps":sorted(k for k in old_steps if k not in changed_steps),"changed_preparation_step":changed_steps,"embedded_python_blocks_compiled":blocks,"budgets_unchanged":{"release_minutes":90,"installed_minutes":360,"common_step_minutes":330,"workspace_owner_seconds":1800,"workspace_cleanup_seconds":3},"original_failed_R3_preserved":True,"qualification_inherited":False,"native_execution":False,"mcp_execution":False,"business45_execution":False,"artifact26_execution":False,"outputs":[{k:v for k,v in r.items() if k!="raw"} for r in rows]}
rows.append(write("PAIR-SOURCE-RELATION.json",(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()))
write("PAIR-AUTHORED.json",(json.dumps(rows,sort_keys=True,indent=2)+"\n").encode())
print(json.dumps({"rows":[{k:v for k,v in r.items() if k!="raw"} for r in rows],"changed_steps":changed_steps,"compiled_blocks":len(blocks)}))
