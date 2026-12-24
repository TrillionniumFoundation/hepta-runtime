"""Single existing-ABI native application, raw bytes through decoder and size."""
from pathlib import Path
from dataclasses import dataclass
import ast,ctypes,hashlib,json,math,os,random,struct,sys
import z3
CORE,DIR,STREAM,BASE,ARENA,REF,OUT=map(Path,sys.argv[1:8]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
source=DIR/'json_raw_stream_integer_length_context.hepta';p=assemble_program(source.read_bytes())
q=assemble_program((STREAM/'json_raw_stream_ascii_context.hepta').read_bytes())
fs=lambda p:{f['name']:f for f in p.as_dict()['functions']}
nf,of=fs(p),fs(q);assert nf.keys()==of.keys()
assert all(nf[k]==v for k,v in of.items() if k!='stream_number_size')
old={b['id']:b for b in of['stream_number_size']['blocks']};new={b['id']:b for b in nf['stream_number_size']['blocks']}
assert old.keys()==new.keys() and all(new[k]==v for k,v in old.items() if k!='number_integer')
assert not new['number_integer']['ops'] and new['number_integer']['term']=={'op':'ret','values':['nl']}
assert new['number_integer_check']['term']['then']['target']=='number_integer'
assert new['entry']['ops'][0]['attrs']=={'function':'json_number_kind_span'}
classifier={b['id']:b for b in nf['json_number_kind_span']['blocks']}
assert classifier['integer_done']['term']['then']['target']=='float_kind'
im=emit_program_machine(p,foreign_buffer_exports=(('json_raw_stream_size',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'stream-integer.o')
spec=ast.parse((ARENA/'verify_arena.py').read_text());wanted={'Num','pairs','reference','observe'};nodes=[n for n in spec.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name in wanted]
exec(compile(ast.Module(body=nodes,type_ignores=[]),'fixture_test_observer','exec'),globals())
loaded=[]
def load(path,name,args,ret=ctypes.c_uint64):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
ptr=[ctypes.c_void_p,ctypes.c_uint64]
S=load(DIR/'stream-integer.so','json_raw_stream_size',ptr*5,ctypes.c_uint32);T=load(STREAM/'stream-ascii.so','json_raw_stream_size',ptr*5,ctypes.c_uint32);B=load(BASE/'raw.so','json_raw_full_size',ptr*5,ctypes.c_uint32);R=load(REF,'raw_json_size',[ctypes.c_void_p,ctypes.c_size_t])
counts={'actual_single_native_calls':0,'actual_rust_writer_calls':0,'actual_exact_writer_matches':0,'actual_rust_refusal_matches':0,'actual_independent_fresh_arena_observations':0,'actual_original_native_calls':0,'actual_prior_stream_calls':0,'actual_original_grammar_or_capacity_refusals':0}
def run(wire,cap=None,ws=None,nout=8,nws=4096,initial=0xa5,no_write=False):
 cap0,ws0=arena_sizes(len(wire),4096,32);cap=cap0 if cap is None else cap;ws=ws0 if ws is None else ws
 assert max(cap,ws,nout,nws)<=1<<20
 w=ctypes.create_string_buffer(bytes(wire));a=ctypes.create_string_buffer(bytes([initial])*cap,cap);d=ctypes.create_string_buffer(b'\x93'*ws,ws);o=ctypes.create_string_buffer(b'\xb7'*nout,nout);n=ctypes.create_string_buffer(b'\x89'*nws,nws)
 before=(w.raw,a.raw,d.raw,o.raw,n.raw)
 got=S(w,len(wire),a,cap,d,ws,o,nout,n,nws);counts['actual_single_native_calls']+=1
 assert w.raw==before[0]
 if no_write:assert (a.raw,d.raw,o.raw,n.raw)==before[1:]
 original_a=ctypes.create_string_buffer(before[1],cap);original_d=ctypes.create_string_buffer(before[2],ws);original_o=ctypes.create_string_buffer(before[3],nout);original_n=ctypes.create_string_buffer(before[4],nws)
 prior=T(w,len(wire),original_a,cap,original_d,ws,original_o,nout,original_n,nws);counts['actual_prior_stream_calls']+=1;assert prior==got
 old=B(w,len(wire),original_a,cap,original_d,ws,original_o,nout,original_n,nws);counts['actual_original_native_calls']+=1
 assert old==got and w.raw==before[0],(wire[:100],old,got)
 return got,original_a.raw
rng=random.Random(20261255)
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
wires += [json.dumps({'a':[rng.randrange(-999999,999999)+rng.choice([0.0,0.25,0.5,0.75]) for _ in range(8)],'b':1.234e120}).encode() for _ in range(500)]
wires += [json.dumps('a'*j+chr(c)+'b'*(15-j),ensure_ascii=False).encode() for j in range(16) for c in range(128)]
wires += [json.dumps('a'*j+u+'z'*16,ensure_ascii=False).encode() for j in range(16) for u in ('灯','🧪','é','𝄞')]
wires += [json.dumps([rng.randrange(-(1<<63),1<<64) for _ in range(32)],ensure_ascii=False).encode() for _ in range(500)]
wires += [str(i).encode() for k in range(1,21) for i in (10**k-1,10**k,10**k+1,-10**k+1,-10**k,-10**k-1)]
wires += [str(i).encode() for i in (-(1<<63)-1,-(1<<63),-(1<<63)+1,(1<<64)-2,(1<<64)-1,1<<64)]
wires += [json.dumps(value(),ensure_ascii=bool(i%2),indent=1 if i%3==0 else None,allow_nan=False).encode() for i in range(5000)]
wires += [json.dumps('x'*100000).encode(),json.dumps('\0'*30000).encode(),json.dumps([0]*4095).encode()]
for i,wire in enumerate(wires):
 b=ctypes.create_string_buffer(wire);want=R(b,len(wire));counts['actual_rust_writer_calls']+=1
 got,arena=run(wire,initial=(0x11+17*i)%256)
 assert got==want,(wire[:100],got,want)
 if got==0xffffffff:counts['actual_rust_refusal_matches']+=1
 else:
  counts['actual_exact_writer_matches']+=1;end=struct.unpack_from('<Q',arena,24)[0];assert 64<=end<=len(arena)
  observed,_=observe(arena[:end],wire);assert observed==reference(wire);counts['actual_independent_fresh_arena_observations']+=1
invalid=[b'01',b'0.',b'1e',b'1e+',b'1.e3',b'.1',b'+1',b'--1',b'1E--2',b'[1.0,]',b'{"a":1.0,"a":2}',b'{"a":1,"\\u0061":2.1}',b'"\\ud800"',b'"\xff"',b'1.2x',b'falsex',b'1e02.1',b'',b' ',b'NaN',b'Infinity',b'[1.2 2.3]',b'['*34+b'1.0'+b']'*34,json.dumps([0]*4096).encode()]
negative=[]
for wire in invalid:
 got,_=run(wire);assert got==0xffffffff;counts['actual_original_grammar_or_capacity_refusals']+=1;negative.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'actual_refusal':got})
for label,kwargs in [('numeric_output_short',{'nout':7}),('numeric_workspace_short',{'nws':4095}),('decode_workspace_short',{'ws':1711})]:
 got,_=run(b'[1.0]',no_write=True,**kwargs);assert got==0xffffffff;negative.append({'name':label,'actual_refusal':got,'all_scratch_no_write':True})
got,_=run(b'[1.0]',cap=64);assert got==0xffffffff;negative.append({'name':'arena_capacity_short','actual_refusal':got})
for fd,lib,name,fn in loaded:verify_loaded_symbols(fd,{name:fn})
proof=[];m=z3.Int('magnitude');count=1+z3.Sum(*[z3.If(m>=10**k,1,0) for k in range(1,20)])
for d in range(1,21):
 lower=0 if d==1 else 10**(d-1);upper=min(10**d-1,(1<<64)-1)
 sol=z3.Solver();sol.add(m>=lower,m<=upper,count!=d);assert sol.check()==z3.unsat
 proof.append({'name':'decimal_digit_threshold_count','digits':d,'result':'unsat','smt_sha256':hashlib.sha256(sol.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.native-stream-integer-length-context.v1','source_sha256':sha(source),'core_sha256':p.sha256,'object_sha256':sha(DIR/'stream-integer.o'),'linked_sha256':sha(DIR/'stream-integer.so'),'reference_sha256':sha(REF),'exact_other_stream_functions':len(of)-1,'counts':counts,'proof':proof,'negative_controls':negative,'scope':'explicit native integer raw length after exact original numeric classifier proves complete canonical signed-compatible/u64-only spelling and negative zero routes to floating path. Exact other functions, actual whole raw comparisons to original native full, prior stream and pinned Rust writer, 20 digit-count obligations. Original preflight unchanged; no installed route.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='negative_controls'},sort_keys=True))
