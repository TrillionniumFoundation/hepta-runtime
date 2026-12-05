import ast,difflib,hashlib,json,os
from pathlib import Path
base=Path.cwd()
pairs=json.loads((base/"evidence/F3D3-EXACT-SOURCE-INPUTS.json").read_bytes())
def pin(x):
 if isinstance(x,str):x=x.encode()
 return {"bytes":len(x),"sha256":hashlib.sha256(x).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(x)).encode()+b"\0"+x).hexdigest()}
relations=[]
for row in pairs:
 old,new=row["before"],row["after"]
 assert old!=new
 a,b=old.splitlines(keepends=True),new.splitlines(keepends=True)
 for context in (3,12,10000):
  groups=list(difflib.SequenceMatcher(a=a,b=b,autojunk=False).get_grouped_opcodes(context))
  edits=[{"before":"".join(a[g[0][1]:g[-1][2]]),"after":"".join(b[g[0][3]:g[-1][4]]),"count":1} for g in groups]
  try:
   v=old
   for e in edits:
    assert e["before"] and v.count(e["before"])==1
    v=v.replace(e["before"],e["after"])
   assert v==new
   for e in reversed(edits):
    assert e["after"] and v.count(e["after"])==1
    v=v.replace(e["after"],e["before"])
   assert v==old
   break
  except AssertionError:
   if context==10000:raise
 data={"path":row["path"],"before":pin(old),"after":pin(new),"edits":edits,"full_forward_inverse":True}
 if row["path"].endswith(".py"):
  aa,bb=ast.parse(old),ast.parse(new)
  fa={n.name:ast.dump(n,include_attributes=False) for n in aa.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  fb={n.name:ast.dump(n,include_attributes=False) for n in bb.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
  data["unchanged_top_level_bodies"]=[n for n in fa if fa[n]==fb.get(n)]
  data["changed_top_level_bodies"]=[n for n in fa if n in fb and fa[n]!=fb[n]]
  data["removed_top_level_bodies"]=[n for n in fa if n not in fb]
  data["added_top_level_bodies"]=[n for n in fb if n not in fa]
  assert not data["removed_top_level_bodies"]
 relations.append(data)
report={"schema":"hepta.runtime.f3d3-workspace-artifact-source-relation.v1",
 "runtime_parent":"b8b232b6d1332d91ad6ff99eede464907c4c58bf",
 "scope":"Only nine existing explicitly named sources; complete forward and inverse byte relations. Five new source/control leaves are separately bound by the final Git tree absence proof.",
 "relations":relations,"all_whole_file_roundtrips":True,
 "original_selector_source_changed":False,
 "legacy_scope_reader_and_agent_gate_qualified":False,
 "actual_parent_or_native_qualification":False}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
p=base/"evidence/F3D3-COMPLETE-SOURCE-RELATIONS.json"
fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,"wb") as f:f.write(raw)
print(json.dumps({"pin":pin(raw),"modified":[{"path":r["path"],"after":r["after"],"edits":len(r["edits"])} for r in relations]}))
