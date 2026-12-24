"""Actual native raw full arena+wire to source-bound numeric sizing (no numeric sidecar)."""
from pathlib import Path
from dataclasses import dataclass
import ast,ctypes,hashlib,json,math,os,random,struct,sys
import z3
CORE,DIR,ARENA,OLD,FLOAT,REF,OUT=map(Path,sys.argv[1:8]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
spec=ast.parse((ARENA/'verify_arena.py').read_text());wanted={'Num','pairs','reference','observe','decode'}
nodes=[n for n in spec.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name in wanted];assert {n.name for n in nodes}==wanted
exec(compile(ast.Module(body=nodes,type_ignores=[]),'independent_test_observer','exec'),globals())
source=DIR/'json_full_arena_size_bound.hepta';p=assemble_program(source.read_bytes())
base=assemble_program(OLD.read_bytes());ff=assemble_program(FLOAT.read_bytes());cc=assemble_program((DIR/'json_number_kind_span.hepta').read_bytes());dd=assemble_program((DIR/'agent_binary64_span.hepta').read_bytes())
fs=lambda p:{f['name']:f for f in p.as_dict()['functions']}
nf,of=fs(p),fs(base);assert all(nf[n]==v for n,v in of.items() if n not in ('row_cost','json_arena_size'))
assert all(nf[n]==v for n,v in fs(ff).items()) and all(nf[n]==v for n,v in fs(cc).items())
def rename(f):
 f=json.loads(json.dumps(f));f['name']='span_decimal_'+f['name']
 for b in f['blocks']:
  for op in b['ops']:
   if op['op']=='call':op['attrs']['function']='span_decimal_'+op['attrs']['function']
 return f
assert all(nf['span_decimal_'+n]==rename(v) for n,v in fs(dd).items())
assert set(nf)==set(of)-{'json_arena_size'}|{'json_full_arena_size_bound'}|set(fs(ff))|set(fs(cc))|{'span_decimal_'+n for n in fs(dd)}
blocks={b['id']:b for b in nf['row_cost']['blocks']}
assert blocks['numeric_row']['ops'][0]['attrs']=={'function':'json_number_kind_span'}
assert blocks['integer_row']['ops'][0]['attrs']=={'function':'wire_integer_size'}
assert blocks['float_row']['ops'][0]['attrs']=={'function':'span_decimal_f0'}
assert blocks['float_size']['ops'][2]['attrs']=={'function':'json_finite_length'}
im=emit_program_machine(p,foreign_buffer_exports=(('json_full_arena_size_bound',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'bound.o')
loaded=[]
def load(path,name,args,ret=ctypes.c_uint64):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw
 lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
ptr=[ctypes.c_void_p,ctypes.c_uint64]
D=load(ARENA/'decoder.so','f0',ptr*3)
B=load(DIR/'bound.so','json_full_arena_size_bound',ptr*4,ctypes.c_uint32)
R=load(REF,'raw_json_size',[ctypes.c_void_p,ctypes.c_size_t])
counts={'actual_raw_decoder_calls':0,'actual_independent_fixture_arena_observations':0,'actual_native_bound_sizer_calls':0,'actual_exact_rust_writer_matches':0,'actual_rust_writer_refusal_matches':0}
def final(arena,wire,outcap=8,workcap=4096,no_write=False):
 a=ctypes.create_string_buffer(bytes(arena));w=ctypes.create_string_buffer(bytes(wire));o=ctypes.create_string_buffer(b'\xa5'*outcap,outcap);scratch=ctypes.create_string_buffer(b'\x93'*workcap,workcap)
 before=(a.raw,w.raw,o.raw,scratch.raw);result=B(a,len(arena),w,len(wire),o,outcap,scratch,workcap);counts['actual_native_bound_sizer_calls']+=1
 assert before[:2]==(a.raw,w.raw)
 if no_write:assert before[2:]==(o.raw,scratch.raw)
 return result
rng=random.Random(20261254)
def value(depth=0):
 k=rng.randrange(5 if depth>=4 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64) if rng.randrange(2) else rng.randrange(-(1<<90),1<<90)
 if k==3:
  while True:
   v=struct.unpack('<d',struct.pack('<Q',rng.getrandbits(64)))[0]
   if math.isfinite(v):return v
 if k==4:return ''.join(rng.choice(['灯','🧪','x','é','\0','\t','"','\\']) for _ in range(rng.randrange(30)))
 if k==5:return [value(depth+1) for _ in range(rng.randrange(5))]
 return {f'key{i}灯':value(depth+1) for i in range(rng.randrange(5))}
wires=[b'0',b'-0',b'1.5',b'1e4',b'1e+3',b'1E-3',b'-0.0',b'1e99999',b'1e-99999',b'{"a":[1.5,-0,1e-999],"b":"\\uD83E\\uDDEA"}',b'[18446744073709551616,-9223372036854775809,0.00001]',b' [ -0.0 , 1E+0, 0 ] ',b'["\\u0000",1.0]',b'{"nested":[1.0,1e309]}',b'[0,1.5]']
wires += [json.dumps({"integer":rng.randrange(-(1<<63),1<<64),"float":rng.choice([1.5,-0.0,5e-324,1.23456789e100]),"arr":[rng.randrange(1<<64),rng.randrange(-(1<<63),0),"灯"]},ensure_ascii=False).encode() for _ in range(500)]
wires += [json.dumps(value(),ensure_ascii=bool(i%2),indent=1 if i%3==0 else None,allow_nan=False).encode() for i in range(5000)]
control=None;lexemes=0
for wire in wires:
 status,arena=decode(D,wire);counts['actual_raw_decoder_calls']+=1;assert arena and status==len(arena)
 v,nums=observe(arena,wire);assert v==reference(wire);counts['actual_independent_fixture_arena_observations']+=1;lexemes+=len(nums)
 b=ctypes.create_string_buffer(wire);want=R(b,len(wire));actual=final(arena,wire)
 assert actual==want,(wire[:100],actual,want)
 if want==0xffffffff:counts['actual_rust_writer_refusal_matches']+=1
 else:counts['actual_exact_rust_writer_matches']+=1
 if wire==b'[0,1.5]':control=(arena,wire,want,nums)
assert control is not None
arena,wire,want,nums=control
negative=[]
def inv(name,a,w,o=8,ws=4096,no_write=False):
 got=final(a,w,o,ws,no_write);assert got==0xffffffff,(name,got);negative.append({'name':name,'actual_refusal':got,'scratch_no_write_checked':no_write})
inv('output_too_small',arena,wire,7,4096,True);inv('workspace_too_small',arena,wire,8,4095,True);inv('wire_length_changed',arena,wire+b' ',8,4096,True)
old=bytearray(arena);struct.pack_into('<Q',old,0,5208772604367785521);struct.pack_into('<Q',old,48,1);inv('old_arena_format',old,wire,8,4096,True)
bad=bytearray(arena);struct.pack_into('<Q',bad,64+56*nums[0][0]+24,len(wire)+1);inv('numeric_extent_out_of_wire',bad,wire)
# A valid but forged raw arena can point at the wrong existing lexeme.
# No numeric sidecar is accepted now, but arena provenance remains essential.
forge=bytearray(arena);i0=nums[0][0];i1=nums[1][0]
start1,length1=struct.unpack_from('<QQ',arena,64+56*i1+24);struct.pack_into('<QQ',forge,64+56*i0+24,start1,length1)
forged=final(forge,wire);assert forged==want+2 and forged!=want
for fd,lib,name,fn in loaded:verify_loaded_symbols(fd,{name:fn})
proof=[];start,ln,n,i=z3.Ints('start len n i');pre=z3.And(n>=0,n<=1<<20,start>=0,start<=n,ln>=0,ln<=n-start,i>=0,i<ln)
for name,bad in [('all_offset_reads_inside_source_span',start+i>=n),('all_offset_reads_no_u64_wrap',start+i>=1<<64),('span_end_no_u64_wrap',start+ln>=1<<64)]:
 s=z3.Solver();s.add(pre,bad);assert s.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(s.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.full-arena-source-bound-native-size.v1','source_sha256':sha(source),'core_sha256':p.sha256,'object_sha256':sha(DIR/'bound.o'),'linked_sha256':sha(DIR/'bound.so'),'reference_sha256':sha(REF),'exact_imported_float_functions':len(fs(ff)),'exact_imported_classifier_functions':len(fs(cc)),'exact_alpha_renamed_span_decimal_functions':len(fs(dd)),'counts':counts,'observed_number_lexemes':lexemes,'proof':proof,'negative_controls':negative,'forged_arena_provenance_control':{'correct_size':want,'actual_forged_size':forged,'still_requires_source_bound_arena':True},'scope':'native full-number decoder then exact native arena+wire only to final bound sizer; actual numeric classification, integer length, decimal conversion and complete finite length all execute inside same HIA machine image with original private scratch. No externally supplied numeric bits/kind/cost sidecar. Independent fixture-only observation; source-bound arena provenance still required, no production or installed route.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
