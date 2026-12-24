from pathlib import Path
import ctypes,hashlib,json,random,struct,sys
import z3
ROOT,BASE,SOURCE,OPT,ORIGINAL,DEC,REF,OUT=map(Path,sys.argv[1:9]);sys.path.insert(0,str(ROOT.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_json_decode_native import arena_sizes,materialize
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
p=assemble_program(SOURCE.read_bytes());q=assemble_program(BASE.read_bytes())
fs=lambda p:{f['name']:f for f in p.as_dict()['functions']}
nf,of=fs(p),fs(q);assert nf.keys()==of.keys() and all(nf[n]==of[n] for n in nf if n!='wire_integer_size')
nb={b['id']:b for b in nf['wire_integer_size']['blocks']};ob={b['id']:b for b in of['wire_integer_size']['blocks']}
assert all(nb[n]==ob[n] for n in ob if n!='add_digit')
assert nb['add_digit']['term']==ob['add_digit']['term']
a,d=z3.Ints('acc digit');proof=[]
for limit in (1<<63,(1<<64)-1):
 quot,rem=divmod(limit,10)
 old=a<=(limit-d)/10;new=z3.Or(a<quot,z3.And(a==quot,d<=rem))
 s=z3.Solver();s.add(a>=0,a<=limit,d>=0,d<=9,old!=new);assert s.check()==z3.unsat
 proof.append({'limit':limit,'quotient':quot,'remainder':rem,'result':'unsat','smt_sha256':hashlib.sha256(s.to_smt2().encode()).hexdigest()})
 assert any(o['attrs']=={'value':quot} for o in nb['add_digit']['ops']) and any(o['attrs']=={'value':rem} for o in nb['add_digit']['ops'])
im=emit_program_machine(p,foreign_buffer_exports=(('json_arena_size',1<<20),));assert sha(OPT.with_suffix('.o'))==hashlib.sha256(im.object_bytes).hexdigest()
def fn(path,name,args):
 lib=ctypes.CDLL(str(path.resolve()));f=getattr(lib,name);f.argtypes=args;f.restype=ctypes.c_uint64;return f
D=fn(DEC,'f0',[ctypes.c_void_p,ctypes.c_uint64]*3);S=fn(OPT,'json_arena_size',[ctypes.c_void_p,ctypes.c_uint64]*2);O=fn(ORIGINAL,'json_arena_size',[ctypes.c_void_p,ctypes.c_uint64]*2);R=fn(REF,'tree_reference',[ctypes.c_void_p,ctypes.c_size_t])
rng=random.Random(20261246)
wires=[b'-0',b'0']+[str(n).encode() for n in [*(range((1<<64)-20,(1<<64)+20)),*(range(-(1<<63)-20,-(1<<63)+20)),*(rng.randrange(-(1<<63)-10000,1<<64) for _ in range(10000))]]
wires += [str(rng.randrange(1<<64,1<<80)).encode() for _ in range(1000)]
rows=ok=refuse=0
for wire in wires:
 cap,ws=arena_sizes(len(wire),4096,32);assert cap<=1<<20 and ws<=1<<20
 b=ctypes.create_string_buffer(wire);a0=ctypes.create_string_buffer(cap);w=ctypes.create_string_buffer(ws);struct.pack_into('<QQ',w,48,4096,32)
 status=D(b,len(wire),a0,cap,w,ws);assert 64<=status<=cap;arena=a0.raw[:status];materialize(arena,wire)
 n=int(wire);want=R(b,len(wire)) if -(1<<63)<=n<(1<<64) else 0xffffffff
 a1=ctypes.create_string_buffer(arena);before=a1.raw, b.raw
 assert S(a1,len(arena),b,len(wire))==O(a1,len(arena),b,len(wire))==want and before==(a1.raw,b.raw)
 rows+=1;ok+=want!=0xffffffff;refuse+=want==0xffffffff
report={'core_sha256':p.sha256,'source_sha256':sha(SOURCE),'object_sha256':sha(OPT.with_suffix('.o')),'linked_sha256':sha(OPT),'proof':proof,'actual_decoder_arena_materializations':rows,'actual_original_and_candidate_calls_each':rows,'actual_rust_writer_comparisons':ok,'actual_range_refusals':refuse,'scope':'only replaces per-digit division with equivalent signed/unsigned quotient+remainder comparisons; original overflow, grammar, materialization, and fallback preserved'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
