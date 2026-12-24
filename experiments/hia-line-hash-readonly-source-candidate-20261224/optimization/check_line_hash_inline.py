"""Independent exact HIA source inlining relation for one known read-only loop."""
if not __debug__:raise SystemExit("active assertions required")
from pathlib import Path
from hashlib import sha256
import json,sys
ROOT=Path(sys.argv[1]);sys.path.insert(0,str(ROOT.resolve()))
from hepta.hia_agent_assembly import assemble_program
before=Path(sys.argv[2]).read_bytes();after=Path(sys.argv[3]).read_bytes()
p=assemble_program(before);q=assemble_program(after)
a={f["name"]:f for f in p.as_dict()["functions"]};b={f["name"]:f for f in q.as_dict()["functions"]}
assert set(a)==set(b)
for key in ("line_hash_init","line_hash_step","line_hash_fold"):assert a[key]==b[key]
original=a["line_hash_bytes"];inlined=b["line_hash_bytes"]
assert {k:v for k,v in original.items() if k!="blocks"}=={k:v for k,v in inlined.items() if k!="blocks"}
count=0
for old,new in zip(original["blocks"],inlined["blocks"],strict=True):
    assert {k:v for k,v in old.items() if k!="ops"}=={k:v for k,v in new.items() if k!="ops"}
    wanted=[]
    for op in old["ops"]:
        if op["op"]!="call":
            wanted.append(op);continue
        target=op["attrs"]["function"];helper=a[target];assert len(helper["blocks"])==1
        body=helper["blocks"][0];assert body["term"]["op"]=="ret" and len(body["term"]["values"])==1 and len(op["out"])==1
        names={p["name"]:v for p,v in zip(helper["params"],op["args"],strict=True)}
        names[body["term"]["values"][0]]=op["out"][0]["name"]
        for item in body["ops"]:
            wanted.append({"op":item["op"],"args":[names.get(k,k) for k in item["args"]],
                           "out":[{"name":names.get(v["name"],v["name"]),"type":v["type"]} for v in item["out"]],
                           "attrs":item["attrs"]})
        count+=1
    assert wanted==new["ops"],old["id"]
assert count==3
result={"schema":"hepta.audit.readonly-line-hash-inline-source-relation.v1",
        "before_source_sha256":sha256(before).hexdigest(),"after_source_sha256":sha256(after).hexdigest(),
        "before_core_sha256":p.sha256,"after_core_sha256":q.sha256,
        "exact_scalar_callees_unchanged":True,"exact_cfg_and_parameters_unchanged":True,
        "three_calls_replaced_by_exact_parameter_substituted_bodies":count,
        "effect_scope_unchanged":True,"foreign_extent_unchanged":True,"whole_machine_isa_proved":False}
Path(sys.argv[4]).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print(json.dumps(result,sort_keys=True))
