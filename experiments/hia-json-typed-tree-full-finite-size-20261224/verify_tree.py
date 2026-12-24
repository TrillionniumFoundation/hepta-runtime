from pathlib import Path
import ctypes,hashlib,json,random,struct,sys,os
import z3
CORE,BASE,FLOAT,SOURCE,NATIVE,REF,OUT=map(Path,sys.argv[1:8]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(FLOAT)=='556a81bc787b1a48dfbca35e47fe400da156d906919039a04565dfd0d2aae344'
p=assemble_program(SOURCE.read_bytes());q=assemble_program(BASE.read_bytes());f=assemble_program(FLOAT.read_bytes())
funcs=lambda p:{x['name']:x for x in p.as_dict()['functions']}
nf,of,ff=funcs(p),funcs(q),funcs(f)
assert all(nf[n]==v for n,v in ff.items())
assert all(nf[n]==v for n,v in of.items() if n not in ('json_f64_integral_size','json_tree_size'))
nb={b['id']:b for b in nf['json_tree_size']['blocks']};ob={b['id']:b for b in of['json_tree_size']['blocks']}
assert nb.keys()==ob.keys()
assert all(nb[n]==ob[n] for n in nb if n not in ('header','handle8'))
expected=json.loads(json.dumps(ob['header']));old=int.from_bytes(b'HJSZ0004','little');new=int.from_bytes(b'HJSZ0005','little')
for o in expected['ops']:
 if o['attrs']=={'value':old}:o['attrs']['value']=new
assert nb['header']==expected
expected=json.loads(json.dumps(ob['handle8']));assert expected['ops'][0]['attrs']=={'function':'json_f64_integral_size'}
expected['ops'][0]['attrs']['function']='json_finite_length';assert nb['handle8']==expected
assert nf.keys()==(of.keys()-{'json_f64_integral_size'})|ff.keys()
proof=[];x,t=z3.Ints('x total')
# The separate finite helper proof and empirical writer conformance remain
# in their original evidence scope. Here only arithmetic accumulation is proved.
pos,n=z3.Ints('pos n')
domain=z3.And(x>=0,x<=32,pos>=8,n>=pos+9,n<=1<<20,t>=0,t<=6*pos)
for name,bad in [('local_finite_record_bound_preserved',t+x>6*(pos+9)),('local_finite_accumulation_no_u32_wrap',t+x>=1<<32)]:
 s=z3.Solver();s.add(domain,bad);assert s.check()==z3.unsat
 proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(s.to_smt2().encode()).hexdigest()})
im=emit_program_machine(p,foreign_buffer_exports=(('json_tree_size',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(NATIVE.with_suffix('.o'))
def load(path,name,args):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw
 lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ctypes.c_uint64
 verify_loaded_symbols(fd,{name:fn});return fd,lib,fn
sf,sl,S=load(NATIVE,'json_tree_size',[ctypes.c_void_p,ctypes.c_uint64])
rf,rl,R=load(REF,'typed_tree_reference',[ctypes.c_void_p,ctypes.c_size_t])
magic=b'HJSZ0005';rec=lambda tag,n=0,tail=b'':struct.pack('<BQ',tag,n)+tail
def call(packet,expected=None):
 b=ctypes.create_string_buffer(packet);before=b.raw;want=R(b,len(packet)) if expected is None else expected;got=S(b,len(packet));assert got==want and b.raw==before,(packet[:100],got,want)
 return got
rng=random.Random(20261247)
# Independent coverage, including all raw exponent classes, both signs,
# mantissa edge strata and arbitrary bit-patterns; does not parse decimals.
fraction=[0,1,2,3,0x7ffffffffffff,0x8000000000000,0xffffffffffffe,0xfffffffffffff]
bits=[(sgn<<63)|(exp<<52)|frac for sgn in (0,1) for exp in range(2048) for frac in fraction]
bits += [rng.getrandbits(64) for _ in range(100000)]
finite=nonfinite=0
for b in bits:
 want_nonfinite=(b>>52)&2047==2047
 got=call(magic+rec(8,b));assert (got==0xffffffff)==want_nonfinite
 if want_nonfinite:nonfinite+=1
 else:assert 3<=got<=32;finite+=1
alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028']
def pack(v):
 if v is None:return rec(0)
 if v is False:return rec(1)
 if v is True:return rec(2)
 if isinstance(v,tuple):return rec(8,v[0])
 if isinstance(v,int):return rec(3 if v>=0 else 4,v&((1<<64)-1))
 if isinstance(v,str):b=v.encode();return rec(5,len(b),b)
 if isinstance(v,list):return rec(6,len(v),b''.join(map(pack,v)))
 if isinstance(v,dict):return rec(7,len(v),b''.join(pack(k)+pack(v[k]) for k in sorted(v)))
 raise TypeError(v)
def fb():
 while True:
  b=rng.getrandbits(64)
  if (b>>52)&2047!=2047:return (b,)
def value(depth=0):
 k=rng.randrange(5 if depth>=4 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64)
 if k==3:return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,40)))
 if k==4:return fb()
 if k==5:return [value(depth+1) for _ in range(rng.randrange(5))]
 return {f'k{i} 灯\0':value(depth+1) for i in range(rng.randrange(5))}
values=[None,False,True,0,-(1<<63),(1<<64)-1,'',[],{},[fb() for _ in range(255)],{f'{i:03}':fb() for i in range(127)},[{'p':fb(),'n':fb()},['灯',fb(),'\n']], '\0'*100000]
values += [value() for _ in range(5000)]
for v in values:assert call(magic+pack(v))!=0xffffffff
controls={'old_magic':b'HJSZ0004'+rec(0),'infinity':magic+rec(8,0x7ff0000000000000),'negative_infinity':magic+rec(8,0xfff0000000000000),'nan':magic+rec(8,0x7ff8000000000000),'nested_nonfinite':magic+rec(6,2,rec(8,1)+rec(8,0x7ff0000000000000)),'float_key':magic+rec(7,1,rec(8,1)+rec(0)),'duplicate_key':magic+rec(7,2,pack('a')+pack((1,))+pack('a')+pack((2,))),'unordered_key':magic+rec(7,2,pack('z')+pack((1,))+pack('a')+pack((2,))),'invalid_utf8':magic+rec(5,1,b'\xff'),'trailing':magic+rec(8,1)+rec(0),'tag_truncated':magic+b'\x08','array_cap':magic+rec(6,256),'object_cap':magic+rec(7,128)}
for name,packet in controls.items():assert call(packet,0xffffffff)==0xffffffff,name
verify_loaded_symbols(sf,{'json_tree_size':S});verify_loaded_symbols(rf,{'typed_tree_reference':R})
report={'exact_loaded_native_symbol_verified_before_after':True,'schema':'hepta.runtime.audit.native-typed-json-full-finite-size.v1','source_sha256':sha(SOURCE),'core_sha256':p.sha256,'original_core_sha256':q.sha256,'float_core_sha256':f.sha256,'float_source_sha256':sha(FLOAT),'exact_float_functions_imported':len(ff),'object_sha256':sha(NATIVE.with_suffix('.o')),'linked_sha256':sha(NATIVE),'reference_sha256':sha(REF),'actual_scalar_bits_rows':len(bits),'actual_finite_scalar_rows':finite,'actual_nonfinite_scalar_refusals':nonfinite,'actual_typed_nested_or_other_rows':len(values),'actual_direct_native_calls':len(bits)+len(values)+len(controls),'actual_rust_Value_writer_comparisons':finite+len(values),'actual_Rust_nonfinite_constructor_refusals':nonfinite,'structural_refusals':list(controls),'proof':proof,'scope':'HJSZ0005 explicit typed tree source, exact 24-function full finite algorithm imported, JSON Value writer oracle constructed directly from raw IEEE binary64 bits; original tree profile unchanged; nonfinite refusal, no raw JSON decimal decode, no typed FP or installed route'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
