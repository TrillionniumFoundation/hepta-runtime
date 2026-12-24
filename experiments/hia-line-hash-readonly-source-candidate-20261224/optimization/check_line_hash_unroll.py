"""Independent exact source checks for 8-byte read-only HIA hash unroll."""
if not __debug__:raise SystemExit("active assertions required")
from pathlib import Path
from hashlib import sha256
import json,sys
import z3
ROOT=Path(sys.argv[1]);sys.path.insert(0,str(ROOT.resolve()))
from hepta.hia_agent_assembly import assemble_program
before=assemble_program(Path(sys.argv[2]).read_bytes()).as_dict()
raw=Path(sys.argv[3]).read_bytes();p=assemble_program(raw);after=p.as_dict()
a={f["name"]:f for f in before["functions"]};b={f["name"]:f for f in after["functions"]}
assert set(a)==set(b) and after["schema"]=="hepta.hia.program.v9"
assert all(a[n]==b[n] for n in ("line_hash_init","line_hash_step","line_hash_fold"))
f=b["line_hash_bytes"];assert f["params"]==a["line_hash_bytes"]["params"] and set(f["effects"])=={"read","trap"}
blocks={q["id"]:q for q in f["blocks"]}
assert set(blocks)=={"entry","wide_check","wide_body","tail_check","tail_body","done"}
def rows(name):
 return [(o["op"],o["args"],[(v["name"],v["type"]) for v in o["out"]],o["attrs"]) for o in blocks[name]["ops"]]
def op(k,args,name,t,attrs={}):return (k,args,[(name,t)],attrs)
def term(name,t):assert blocks[name]["term"]==t
assert rows("entry")==[op("buffer.len",["content"],"length","usize"),op("const",[],"initial","u32",{"value":2166136261}),op("const",[],"zero","usize",{"value":0})]
term("entry",{"op":"jump","target":"wide_check","args":["content","length","zero","initial"]})
assert rows("wide_check")==[op("int.sub.wrap",["n","i"],"remaining","usize"),op("const",[],"eight","usize",{"value":8}),op("compare.ge",["remaining","eight"],"full","bool")]
term("wide_check",{"op":"branch","cond":"full","then":{"target":"wide_body","args":["v","n","i","h"]},"else":{"target":"tail_check","args":["v","n","i","h"]}})
actual=rows("wide_body")
assert actual[0]==op("buffer.load.u64.le",["wv","wi"],"load","u64")
assert actual[1]==op("const",[],"prime","u32",{"value":16777619})
expected=[actual[0],actual[1]];prev="wh";w=z3.BitVec("word",64);h=z3.BitVec("hash",32);reference=h
env={"load":w,"prime":z3.BitVecVal(16777619,32),"wh":h}
for j in range(8):
 src="load"
 if j:
    expected += [op("const",[],f"sh{j}","u64",{"value":j*8}),op("int.shr.checked",["load",f"sh{j}"],f"chunk{j}","u64")]
    env[f"chunk{j}"]=z3.LShR(w,j*8);src=f"chunk{j}"
 expected += [op("int.cast",[src],f"byte{j}","u8",{"mode":"wrap"}),op("int.cast",[f"byte{j}"],f"wide{j}","u32",{"mode":"wrap"}),
              op("bit.xor",[prev,f"wide{j}"],f"mix{j}","u32"),op("int.mul.wrap",[f"mix{j}","prime"],f"h{j}","u32")]
 byte=z3.Extract(7,0,env[src]);env[f"h{j}"]=(env[prev]^z3.ZeroExt(24,byte))*env["prime"]
 reference=(reference^z3.ZeroExt(24,z3.Extract(j*8+7,j*8,w)))*env["prime"];prev=f"h{j}"
expected += [op("const",[],"stride","usize",{"value":8}),op("int.add.wrap",["wi","stride"],"next_w","usize")]
assert actual==expected
term("wide_body",{"op":"jump","target":"wide_check","args":["wv","wn","next_w",prev]})
assert rows("tail_check")==[op("compare.lt",["ti","tn"],"more","bool")]
term("tail_check",{"op":"branch","cond":"more","then":{"target":"tail_body","args":["tv","tn","ti","th"]},"else":{"target":"done","args":["tv","th"]}})
assert rows("tail_body")==[op("buffer.load",["bv","bi"],"b","u8"),op("int.cast",["b"],"bw","u32",{"mode":"wrap"}),
                          op("bit.xor",["bh","bw"],"bm","u32"),op("const",[],"bp","u32",{"value":16777619}),
                          op("int.mul.wrap",["bm","bp"],"bh_next","u32"),op("const",[],"one","usize",{"value":1}),
                          op("int.add.wrap",["bi","one"],"next_i","usize")]
term("tail_body",{"op":"jump","target":"tail_check","args":["bv","bn","next_i","bh_next"]})
old_done=next(q for q in a["line_hash_bytes"]["blocks"] if q["id"]=="done");assert blocks["done"]==old_done
n,i=z3.BitVecs("n i",64);cap=z3.BitVecVal(1<<20,64);eight=z3.BitVecVal(8,64)
pre=z3.And(z3.ULE(n,cap),z3.ULE(i,n));wide=z3.UGE(n-i,eight)
queries=[("eight_byte_serial_word_step",env[prev]!=reference),
         ("wide_load_extent",z3.And(pre,wide,z3.UGT(i+eight,n))),
         ("wide_no_wrap",z3.And(pre,wide,z3.ULE(i+eight,i))),
         ("tail_remainder_is_lt8",z3.And(pre,z3.Not(wide),z3.UGE(n-i,eight))),
         ("tail_step_safe",z3.And(pre,z3.ULT(i,n),z3.UGT(i+1,n))),
         ("exit_at_length",z3.And(pre,z3.Not(z3.ULT(i,n)),i!=n))]
for j in range(1,8):queries.append((f"shift_{j}_no_trap",z3.UGE(z3.BitVecVal(8*j,64),z3.BitVecVal(64,64))))
sha=lambda data:sha256(data).hexdigest();proof=[]
for n,q in queries:
 s=z3.Solver();s.add(q);assert s.check()==z3.unsat,n
 proof.append({"name":n,"result":"unsat","smt_sha256":sha(s.to_smt2().encode())})
report={"schema":"hepta.audit.line-hash-readonly-word-unroll-source.v1","core_sha256":p.sha256,"source_sha256":sha(raw),
        "unchanged_scalar_and_fold":True,"exact_source_flow":True,"formal_source_obligations":proof,
        "scope":"valid caller byte buffers ≤1MiB, little-endian word semantics, no source proof of entire ISA",
        "whole_machine_isa_proved":False,"production_activated":False}
Path(sys.argv[4]).write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
