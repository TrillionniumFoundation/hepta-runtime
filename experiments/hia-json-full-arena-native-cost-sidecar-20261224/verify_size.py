"""Actual native raw number arena→native numeric costs→native complete size; host sidecar framing only."""
from pathlib import Path
from dataclasses import dataclass
import ast,ctypes,hashlib,json,math,os,random,struct,sys
import z3
CORE,DIR,NUM,FLOAT,OLD,REF,OUT=map(Path,sys.argv[1:8]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes,materialize
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
# Load exactly the independent test-only structural witness definitions from
# the immediately preceding stage; not a production arena admission.
spec=ast.parse((DIR/'verify_arena.py').read_text());wanted={'Num','pairs','reference','observe','decode'}
nodes=[n for n in spec.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name in wanted];assert {n.name for n in nodes}==wanted
exec(compile(ast.Module(body=nodes,type_ignores=[]),'independent_test_observer','exec'),globals())
source=DIR/'json_full_arena_size_sidecar.hepta';p=assemble_program(source.read_bytes())
base=assemble_program((OLD.parent/'json_arena_size.hepta').read_bytes())
nf={f['name']:f for f in p.as_dict()['functions']};of={f['name']:f for f in base.as_dict()['functions']}
assert all(nf[k]==v for k,v in of.items() if k not in ('row_cost','json_arena_size'))
assert set(nf)==set(of)-{'json_arena_size'}|{'json_full_arena_size'}
im=emit_program_machine(p,foreign_buffer_exports=(('json_full_arena_size',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'size.o')
loaded=[]
def load(path,name,args,ret=ctypes.c_uint64):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw
 lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
ptr=[ctypes.c_void_p,ctypes.c_uint64]
D=load(DIR/'decoder.so','f0',ptr*3)
C=load(NUM/'json_number_kind.so','json_number_kind',ptr,ctypes.c_uint32)
F=load(NUM/'parse.so','f0',ptr*3)
S=load(FLOAT,'json_finite_length',[ctypes.c_uint64],ctypes.c_uint32)
ID=load(OLD/'decoder.so','f0',ptr*3)
IS=load(OLD/'size.so','json_arena_size',ptr*2)
A=load(DIR/'size.so','json_full_arena_size',ptr*3,ctypes.c_uint32)
R=load(REF,'raw_json_size',[ctypes.c_void_p,ctypes.c_size_t])
counts={'actual_raw_decoder_calls':0,'actual_independent_test_arena_observations':0,'actual_number_kind_calls':0,'actual_float_decoder_calls':0,'actual_float_sizer_calls':0,'actual_integer_decoder_calls':0,'actual_old_integer_materializations':0,'actual_integer_sizer_calls':0,'actual_final_native_sizer_calls':0,'actual_rust_raw_writer_calls':0,'actual_final_size_matches':0,'nonfinite_before_final_refusals':0}
def get_num(wire):
 b=ctypes.create_string_buffer(wire);before=b.raw
 k=C(b,len(wire));counts['actual_number_kind_calls']+=1;assert k in (0,1,2)
 if k==2:
  out=ctypes.create_string_buffer(b'\xa5'*8,8);work=ctypes.create_string_buffer(4096)
  status=F(b,len(wire),out,8,work,4096);counts['actual_float_decoder_calls']+=1
  assert b.raw==before
  if status==0xfffffffc:assert out.raw==b'\xa5'*8;return None
  assert status==8
  bits=struct.unpack('<Q',out.raw)[0];length=S(bits);counts['actual_float_sizer_calls']+=1;assert 1<=length<=32
 else:
  status,arena=decode(ID,wire);counts['actual_integer_decoder_calls']+=1;assert arena and status==len(arena)
  materialize(arena,wire);counts['actual_old_integer_materializations']+=1
  aa=ctypes.create_string_buffer(arena);copy=aa.raw;length=IS(aa,len(arena),b,len(wire));counts['actual_integer_sizer_calls']+=1
  assert aa.raw==copy and b.raw==before and 1<=length<=32
 return length
def final(arena,wire,costs):
 a=ctypes.create_string_buffer(bytes(arena));w=ctypes.create_string_buffer(bytes(wire));c=ctypes.create_string_buffer(bytes(costs));before=(a.raw,w.raw,c.raw)
 result=A(a,len(arena),w,len(wire),c,len(costs));counts['actual_final_native_sizer_calls']+=1;assert before==(a.raw,w.raw,c.raw)
 return result
rng=random.Random(20261251)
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
control=None
for wire in wires:
 status,arena=decode(D,wire);counts['actual_raw_decoder_calls']+=1;assert arena and status==len(arena)
 v,nums=observe(arena,wire);assert v==reference(wire);counts['actual_independent_test_arena_observations']+=1
 count=struct.unpack_from('<Q',arena,8)[0];lengths=[0]*count;finite=True
 for i,token in nums:
  c=get_num(token)
  if c is None:finite=False;break
  lengths[i]=c
 b=ctypes.create_string_buffer(wire);want=R(b,len(wire));counts['actual_rust_raw_writer_calls']+=1
 if not finite:
  assert want==0xffffffff;counts['nonfinite_before_final_refusals']+=1;continue
 side=struct.pack('<'+'Q'*count,*lengths);actual=final(arena,wire,side);assert actual==want!=0xffffffff,(wire[:100],actual,want)
 counts['actual_final_size_matches']+=1
 if wire==b'[0,1.5]':control=(arena,wire,side,want,nums)
assert control is not None
arena,wire,side,want,nums=control
negative=[]
def invalid(name,a,w,c):
 got=final(a,w,c);assert got==0xffffffff,(name,got);negative.append({'name':name,'actual_refusal':got})
invalid('sidecar_truncated',arena,wire,side[:-1]);invalid('sidecar_extra',arena,wire,side+b'\0')
for label,idx,cost in [('zero_numeric',nums[0][0],0),('large_numeric',nums[0][0],33),('nonnumeric_nonzero',0,1)]:
 b=bytearray(side);struct.pack_into('<Q',b,idx*8,cost);invalid(label,arena,wire,b)
old_format=bytearray(arena);struct.pack_into('<Q',old_format,0,5208772604367785521);struct.pack_into('<Q',old_format,48,1);invalid('wrong_original_arena_version',old_format,wire,side)
# A structurally legal but forged cost is an explicit finding: this
# format cannot establish provenance on its own, and is NOT deployable.
forge=bytearray(side);struct.pack_into('<Q',forge,nums[0][0]*8,2)
forged=final(arena,wire,forge);assert forged==want+1 and forged!=want
for fd,lib,name,fun in loaded:verify_loaded_symbols(fd,{name:fun})
proof=[]
n,c,i,t,x=z3.Ints('n count row total cost');domain=z3.And(n>=64,n<=1<<20,c>=1,64+56*c<=n,i>=0,i<c)
for name,bad in [('complete_sidecar_row_inside_exact_extent',z3.And(domain,8*i+8>8*c)),('sidecar_length_no_u64_wrap',z3.And(domain,8*c>=1<<64)),('bounded_numeric_cost_no_u64_wrap',z3.And(t>=0,t<=0xfffffffe,x>=1,x<=32,t+x>=1<<64))]:
 solver=z3.Solver();solver.add(bad);assert solver.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(solver.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.full-number-native-arena-sidecar-size.v1','source_sha256':sha(source),'core_sha256':p.sha256,'original_core_sha256':base.sha256,'source_object_sha256':sha(DIR/'size.o'),'linked_sha256':sha(DIR/'size.so'),'reference_sha256':sha(REF),'counts':counts,'proof':proof,'sidecar_controls':negative,'forged_in_range_sidecar_control':{'actual_correct_size':want,'actual_forged_size':forged,'provenance_required':True,'safe_for_untrusted_sidecar':False},'scope':'native full-number raw arena + actual native classifier and decimal/integer size + exact numerical cost sidecar transported by host + actual native final structural/string sizing. Existing original integer materializer retained on integer path. Independent fixture-only arena observation, no production source admission, no trusted native sidecar provenance or installed path.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
