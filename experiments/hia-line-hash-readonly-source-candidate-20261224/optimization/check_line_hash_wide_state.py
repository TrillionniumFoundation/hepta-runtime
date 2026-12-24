"""Exact source low-32 projection proof for wide state HIA word loop."""
if not __debug__:raise SystemExit("active assertions required")
from pathlib import Path
from hashlib import sha256
import json,sys,z3
ROOT=Path(sys.argv[1]);sys.path.insert(0,str(ROOT.resolve()))
from hepta.hia_agent_assembly import assemble_program
old=assemble_program(Path(sys.argv[2]).read_bytes()).as_dict()
raw=Path(sys.argv[3]).read_bytes();p=assemble_program(raw);new=p.as_dict()
a={f["name"]:f for f in old["functions"]};b={f["name"]:f for f in new["functions"]}
assert all(a[n]==b[n] for n in ("line_hash_init","line_hash_step","line_hash_fold"))
f=b["line_hash_bytes"];assert f["params"]==a["line_hash_bytes"]["params"] and f["effects"]==a["line_hash_bytes"]["effects"]
oldblocks={v["id"]:v for v in a["line_hash_bytes"]["blocks"]};blocks={v["id"]:v for v in f["blocks"]}
assert set(blocks)==set(oldblocks)
for k in blocks:
    assert blocks[k]["term"]==oldblocks[k]["term"]
    # Only the carried hash state changes width, never input addresses/indices.
    assert [q["name"] for q in blocks[k]["params"]]==[q["name"] for q in oldblocks[k]["params"]]
    for x,y in zip(blocks[k]["params"],oldblocks[k]["params"],strict=True):
        if x!=y:assert x["type"]=="u64" and y["type"]=="u32"
def rows(n):
 return [(o["op"],o["args"],[(v["name"],v["type"]) for v in o["out"]],o["attrs"]) for o in blocks[n]["ops"]]
def op(k,args,name,t,attrs={}):return (k,args,[(name,t)],attrs)
assert rows("wide_check")==[op("int.sub.wrap",["n","i"],"remaining","usize"),op("const",[],"eight","usize",{"value":8}),op("compare.ge",["remaining","eight"],"full","bool")]
assert rows("tail_check")==[op("compare.lt",["ti","tn"],"more","bool")]
assert rows("entry")==[op("buffer.len",["content"],"length","usize"),op("const",[],"initial","u64",{"value":2166136261}),op("const",[],"zero","usize",{"value":0})]
expected=[op("buffer.load.u64.le",["wv","wi"],"load","u64"),op("const",[],"prime","u64",{"value":16777619}),op("const",[],"mask","u64",{"value":255})]
previous="wh"
w=z3.BitVec("word",64);h=z3.BitVec("wide_state",64);wide=h;narrow=z3.Extract(31,0,h)
for j in range(8):
    src="load"
    if j:
        expected += [op("const",[],f"sh{j}","u64",{"value":8*j}),op("int.shr.checked",["load",f"sh{j}"],f"chunk{j}","u64")]
        src=f"chunk{j}"
    expected += [op("bit.and",[src,"mask"],f"byte{j}","u64"),op("bit.xor",[previous,f"byte{j}"],f"mix{j}","u64"),op("int.mul.wrap",[f"mix{j}","prime"],f"h{j}","u64")]
    previous=f"h{j}"
    wide=(wide^(z3.LShR(w,8*j)&255))*16777619
    narrow=(narrow^z3.ZeroExt(24,z3.Extract(8*j+7,8*j,w)))*16777619
expected += [op("const",[],"stride","usize",{"value":8}),op("int.add.wrap",["wi","stride"],"next_w","usize")]
assert rows("wide_body")==expected
assert rows("tail_body")==[op("buffer.load",["bv","bi"],"b","u8"),op("int.cast",["b"],"bw","u64",{"mode":"wrap"}),
                           op("bit.xor",["bh","bw"],"bm","u64"),op("const",[],"bp","u64",{"value":16777619}),
                           op("int.mul.wrap",["bm","bp"],"bh_next","u64"),op("const",[],"one","usize",{"value":1}),
                           op("int.add.wrap",["bi","one"],"next_i","usize")]
assert rows("done")[0]==op("int.cast",["dhash"],"narrow","u32",{"mode":"wrap"})
old_done=oldblocks["done"]["ops"]
new_done=blocks["done"]["ops"][1:]
assert len(old_done)==len(new_done)
for x,y in zip(old_done,new_done,strict=True):
    assert {k:v for k,v in x.items() if k!="args"}=={k:v for k,v in y.items() if k!="args"}
    assert y["args"]==["narrow" if arg=="dhash" else arg for arg in x["args"]]
byte=z3.BitVec("byte",8);single_wide=(h^z3.ZeroExt(56,byte))*16777619
single_narrow=(z3.Extract(31,0,h)^z3.ZeroExt(24,byte))*16777619
queries=[("single_byte_low32_projection",z3.Extract(31,0,single_wide)!=single_narrow),
         ("eight_byte_low32_projection",z3.Extract(31,0,wide)!=narrow)]
proof=[];sha=lambda x:sha256(x).hexdigest()
for label,query in queries:
    solver=z3.Solver();solver.add(query);assert solver.check()==z3.unsat
    proof.append({"name":label,"result":"unsat","smt_sha256":sha(solver.to_smt2().encode())})
out={"schema":"hepta.audit.line-hash-wide-state-source-relation.v1","source_sha256":sha(raw),"core_sha256":p.sha256,
     "exact_loop_control_and_memory_accesses_unchanged":True,"low32_projection_induction":True,"proof":proof,
     "previous_bounds_and_valid_caller_assumptions_unchanged":True,"production_activated":False,"whole_machine_isa_proved":False}
Path(sys.argv[4]).write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
