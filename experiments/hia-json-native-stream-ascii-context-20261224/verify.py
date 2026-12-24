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
source=DIR/'json_raw_stream_ascii_context.hepta';p=assemble_program(source.read_bytes())
q=assemble_program((STREAM/'json_raw_stream_quarter_application.hepta').read_bytes())
fs=lambda p:{f['name']:f for f in p.as_dict()['functions']}
nf,of=fs(p),fs(q);assert nf.keys()==of.keys()
assert all(nf[k]==v for k,v in of.items() if k!='stream_string_cost')
old={b['id']:b for b in of['stream_string_cost']['blocks']};new={b['id']:b for b in nf['stream_string_cost']['blocks']}
assert set(new)-set(old)=={'wide_guard','word_check','wide_advance','scalar_decode'}
assert all(new[k]==v for k,v in old.items() if k!='string_loop')
def alpha(x):
 if isinstance(x,str):return {'lw':'sw','li':'si','lc':'sc'}.get(x,x)
 if isinstance(x,list):return [alpha(v) for v in x]
 if isinstance(x,dict):return {k:alpha(v) for k,v in x.items()}
 return x
o=alpha(old['string_loop']);o['id']='scalar_decode';assert o==new['scalar_decode']
im=emit_program_machine(p,foreign_buffer_exports=(('json_raw_stream_size',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'stream-ascii.o')
spec=ast.parse((ARENA/'verify_arena.py').read_text());wanted={'Num','pairs','reference','observe'};nodes=[n for n in spec.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name in wanted]
exec(compile(ast.Module(body=nodes,type_ignores=[]),'fixture_test_observer','exec'),globals())
loaded=[]
def load(path,name,args,ret=ctypes.c_uint64):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
ptr=[ctypes.c_void_p,ctypes.c_uint64]
S=load(DIR/'stream-ascii.so','json_raw_stream_size',ptr*5,ctypes.c_uint32);T=load(STREAM/'stream-quarter.so','json_raw_stream_size',ptr*5,ctypes.c_uint32);B=load(BASE/'raw.so','json_raw_full_size',ptr*5,ctypes.c_uint32);R=load(REF,'raw_json_size',[ctypes.c_void_p,ctypes.c_size_t])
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
proof=[];word=z3.BitVec('word',64);block=new['word_check'];env={}
for op in block['ops']:
 k=op['op'];out=op['out'][0];t=out['type'];name=out['name']
 if k=='int.cast':env[name]=z3.BitVec('offset',64);continue
 if k=='buffer.load.u64.le':env[name]=word;continue
 a=[env[x] for x in op['args']]
 if k=='const':v=z3.BitVecVal(op['attrs']['value'],64)
 elif k=='int.shl.checked':v=a[0]<<a[1].as_long()
 elif k=='int.sub.wrap':v=a[0]-a[1]
 elif k=='bit.and':v=a[0]&a[1]
 elif k=='bit.or':v=a[0]|a[1]
 elif k=='bit.not':v=~a[0]
 elif k=='bit.xor':v=a[0]^a[1]
 elif k=='compare.eq':v=a[0]==a[1]
 else:raise ValueError(k)
 env[name]=z3.simplify(v)
lanes=[z3.Extract(i*8+7,i*8,word) for i in range(8)]
valid=z3.And(*[z3.And(z3.UGE(x,32),z3.ULT(x,128),x!=34,x!=92) for x in lanes])
n,i,c=z3.Ints('source_size pos total')
for name,bad in [('exact_clean_word_predicate_all_u64',env[block['term']['cond']]!=valid),('eight_byte_guard_inside_raw_source',z3.And(n>=0,n<=1<<20,i>=0,i<=n,n-i>=8,i+8>n)),('plain_ascii_increment_no_u64_wrap',z3.And(c>=0,c<=6*(1<<20)+2,c+8>=1<<64))]:
 sol=z3.Solver();sol.add(bad);assert sol.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(sol.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.native-stream-ascii-context.v1','source_sha256':sha(source),'core_sha256':p.sha256,'object_sha256':sha(DIR/'stream-ascii.o'),'linked_sha256':sha(DIR/'stream-ascii.so'),'reference_sha256':sha(REF),'exact_other_stream_functions':len(of)-1,'counts':counts,'proof':proof,'negative_controls':negative,'scope':'explicit native clean ASCII word only inside previously validated raw string, exact original decoded-scalar fallback, exact other source functions including quarter. All-word SMT clean predicate and bounded load. Actual whole raw JSON comparisons to original native full, prior quarter stream and Rust writer, all original preflight unchanged; not installed.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='negative_controls'},sort_keys=True))
