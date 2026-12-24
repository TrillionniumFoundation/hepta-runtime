"""Exact source CFG/induction checks for the read-only bounded hash loop."""
if not __debug__:raise SystemExit("active assertions required")
from pathlib import Path
import hashlib,json,sys
ROOT=Path(sys.argv[1]);sys.path.insert(0,str(ROOT.resolve()))
import z3
from hepta.hia_agent_assembly import assemble_program
scalar=assemble_program(Path(sys.argv[2]).read_bytes()).as_dict()
raw=Path(sys.argv[3]).read_bytes();p=assemble_program(raw);doc=p.as_dict()
fs={f["name"]:f for f in doc["functions"]}
assert all(fs[f["name"]]==f for f in scalar["functions"])
f=fs["line_hash_bytes"];assert set(f["effects"])=={"read","trap"} and f["returns"]==["u32"]
blocks={b["id"]:b for b in f["blocks"]};assert set(blocks)=={"entry","loop","body","done"}
def expect(block,ops,term):
    actual=[(o["op"],o["args"],[(v["name"],v["type"]) for v in o["out"]],o["attrs"]) for o in blocks[block]["ops"]]
    assert actual==ops,(block,actual)
    assert blocks[block]["term"]==term
def call(n,args,out,t):return ("call",args,[(out,t)],{"function":n})
expect("entry",[("buffer.len",["content"],[("length","usize")],{}),call("line_hash_init",[],"initial","u32"),
                ("const",[],[("zero","usize")],{"value":0})],
       {"op":"jump","target":"loop","args":["content","length","zero","initial"]})
expect("loop",[("compare.lt",["i","n"],[("more","bool")],{})],
       {"op":"branch","cond":"more","then":{"target":"body","args":["view","n","i","hash"]},
        "else":{"target":"done","args":["view","hash"]}})
expect("body",[("buffer.load",["bview","bi"],[("byte","u8")],{}),
               call("line_hash_step",["bhash","byte"],"next_hash","u32"),
               ("const",[],[("one","usize")],{"value":1}),
               ("int.add.wrap",["bi","one"],[("next_i","usize")],{})],
       {"op":"jump","target":"loop","args":["bview","bn","next_i","next_hash"]})
expect("done",[call("line_hash_fold",["dhash"],"folded_byte","u8"),
               ("int.cast",["folded_byte"],[("result","u32")],{"mode":"wrap"})],
       {"op":"ret","values":["result"]})
n,i=z3.BitVecs("n i",64);size=z3.BitVecVal(1<<20,64);one=z3.BitVecVal(1,64)
pre=z3.And(z3.ULE(n,size),z3.ULE(i,n))
queries=[("initial_invariant",z3.And(z3.ULE(n,size),z3.Not(z3.ULE(z3.BitVecVal(0,64),n)))),
         ("body_no_wrap",z3.And(pre,z3.ULT(i,n),z3.ULE(i+one,i))),
         ("body_preserves_bound",z3.And(pre,z3.ULT(i,n),z3.UGT(i+one,n))),
         ("exit_at_length",z3.And(pre,z3.Not(z3.ULT(i,n)),i!=n))]
sha=lambda b:hashlib.sha256(b).hexdigest()
proof=[]
for label,q in queries:
    s=z3.Solver();s.add(q);assert s.check()==z3.unsat
    proof.append({"name":label,"result":"unsat","smt_sha256":sha(s.to_smt2().encode())})
report={"schema":"hepta.audit.line-hash-readonly-source-induction.v1","source_sha256":sha(raw),
        "core_sha256":p.sha256,"same_scalar_source_functions":True,"exact_cfg_and_read_call_order":True,
        "input_extent_upper_bound":1<<20,"proof":proof,
        "induction":"initial FNV offset; one byte per bounded iteration using identical scalar step, then identical fold at length",
        "caller_valid_live_buffer_required":True,"whole_machine_isa_proved":False}
Path(sys.argv[4]).write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
