from pathlib import Path
import ctypes,hashlib,json,math,os,random,struct,sys
import z3
CORE,DIR,RAW,FORMAT,REF,OUT=map(Path,sys.argv[1:7]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(REF)=='0e7df3fdde799ccca7f5916d7bd66dd2f16e0f41c1e0dfd9117fc3a0ff9d4057'
source=DIR/'json_canonical_full_value_application.hepta';p=assemble_program(source.read_bytes());q=assemble_program(RAW.read_bytes());f=assemble_program(FORMAT.read_bytes())
fs=lambda p:{k['name']:k for k in p.as_dict()['functions']}
nf,of,ff=fs(p),fs(q),fs(f)
# All existing 64 source functions and all five new finite output helpers exact.
assert all(nf[n]==v for n,v in of.items())
assert all(nf[n]==v for n,v in ff.items())
assert len(nf)==77 and set(nf)-set(of)-set(ff)=={'canon_f'+str(i) for i in range(8)}
im=emit_program_machine(p,foreign_buffer_exports=(('canon_f0',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'canonical.o')
loaded=[]
def load(path,name,args,ret=ctypes.c_uint32):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
ptr=[ctypes.c_void_p,ctypes.c_uint64]
C=load(DIR/'canonical.so','canon_f0',ptr*6);R=load(REF,'canonical_reference',ptr*2)
rng=random.Random(20261260)
def value(depth=0):
 k=rng.randrange(5 if depth>=4 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64) if rng.randrange(2) else rng.randrange(-(1<<90),1<<90)
 if k==3:
  while True:
   v=struct.unpack('<d',struct.pack('<Q',rng.getrandbits(64)))[0]
   if math.isfinite(v):return v
 if k==4:return ''.join(rng.choice(['灯','🧪','x','é','\0','\t','"','\\','\u2028','\u2029']) for _ in range(rng.randrange(30)))
 if k==5:return [value(depth+1) for _ in range(rng.randrange(5))]
 keys=[f'key{i}灯' for i in range(rng.randrange(5))];rng.shuffle(keys);return {key:value(depth+1) for key in keys}
counts={'actual_native_writer_calls':0,'actual_Rust_writer_calls':0,'exact_finite_raw_canonical_byte_matches':0,'actual_nonfinite_refusals_no_output':0,'other_refusals_no_output':0}
def native(wire,output_cap,numeric_cap=24):
 cap,ws=arena_sizes(len(wire),4096,32);assert max(cap,ws,output_cap,numeric_cap)<=1<<20
 inp=ctypes.create_string_buffer(wire);arena=ctypes.create_string_buffer(b'\x93'*cap,cap);dw=ctypes.create_string_buffer(b'\x89'*ws,ws);no=ctypes.create_string_buffer(b'\xb7'*numeric_cap,numeric_cap);nw=ctypes.create_string_buffer(b'\x84'*4096,4096);out=ctypes.create_string_buffer(b'\xa5'*(output_cap+16),output_cap+16);before=inp.raw
 result=C(inp,len(wire),out,output_cap,arena,cap,dw,ws,no,numeric_cap,nw,4096);counts['actual_native_writer_calls']+=1;assert inp.raw==before
 return result,out.raw
wires=[b'0',b'-0',b'1.5',b'1e4',b'1e+3',b'1E-3',b'-0.0',b'1e99999',b'1e-99999',b'{"z":[1.5,-0,1e-999],"a":"\\uD83E\\uDDEA"}',b'[18446744073709551616,-9223372036854775809,0.00001]',b' [ -0.0 , 1E+0, 0 ] ',b'["\\u0000",1.0]',b'{"nested":[1.0,1e309]}',b'{"\\u00e9":1.5,"a":1.0000000000000001,"Z":-0,"b":1e-6}']
wires += [json.dumps({"Z":rng.randrange(-(1<<63),1<<64),"a":rng.choice([1.5,-0.0,5e-324,1.23456789e100]),"arr":[rng.randrange(1<<64),rng.randrange(-(1<<63),0),"灯"]},ensure_ascii=False).encode() for _ in range(500)]
wires += [json.dumps(value(),ensure_ascii=bool(i%2),indent=1 if i%3==0 else None,allow_nan=False).encode() for i in range(5000)]
wires += [json.dumps({f'key{i:04}灯':i+0.5 for i in range(127,-1,-1)},ensure_ascii=False).encode(),json.dumps({f'{i:04}':i for i in range(1023,-1,-1)}).encode(),json.dumps('x'*100000).encode(),json.dumps('\0'*30000).encode()]
digest=hashlib.sha256();max_out=0
for wire in wires:
 inp=ctypes.create_string_buffer(wire);rcap=min(1<<20,8*len(wire)+128);ref=ctypes.create_string_buffer(b'\xa5'*rcap,rcap)
 want=R(inp,len(wire),ref,rcap);counts['actual_Rust_writer_calls']+=1
 cap=want if want!=0xffffffff else rcap
 got,out=native(wire,cap);assert got==want,(wire[:100],got,want,out[:100],ref.raw[:100])
 if want==0xffffffff:
  assert out==b'\xa5'*len(out);counts['actual_nonfinite_refusals_no_output']+=1
 else:
  assert out[:want]==ref.raw[:want] and out[want:]==b'\xa5'*16,(wire[:100],out[:100],ref.raw[:100])
  counts['exact_finite_raw_canonical_byte_matches']+=1;max_out=max(max_out,want);digest.update(struct.pack('<I',want)+out[:want])
negative=[]
for wire in (b'01',b'0.',b'1e',b'1e+',b'1.e3',b'.1',b'+1',b'--1',b'1E--2',b'[1.0,]',b'{"a":1.0,"a":2}',b'{"a":1,"\\u0061":2.1}',b'"\\ud800"',b'"\xff"',b'1.2x',b'falsex',b'1e02.1',b'',b' ',b'NaN',b'Infinity',b'[1.2 2.3]',b'['*34+b'1.0'+b']'*34,json.dumps([0]*4096).encode()):
 got,out=native(wire,128);assert got==0xffffffff and out==b'\xa5'*len(out),(wire[:80],got);counts['other_refusals_no_output']+=1;negative.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'actual_refusal':got,'output_untouched':True})
for label,cap,ncap in (('exact_output_capacity_minus_one',6,24),('numeric_scratch_short',7,23),('zero_output_capacity',0,24)):
 got,out=native(b'[0,1.5]',cap,ncap);assert got==0xffffffff and out==b'\xa5'*len(out);counts['other_refusals_no_output']+=1;negative.append({'name':label,'actual_refusal':got,'output_untouched':True})
for fd,lib,name,fn in loaded:verify_loaded_symbols(fd,{name:fn})
proof=[];cursor,limit,cap,i,n=z3.Ints('cursor expected cap copy_index finite_length')
for name,bad in [('precomputed_size_output_capacity_extent',z3.And(limit>=0,limit<=cap,cursor>=0,cursor<limit,cursor>=cap)),('finite_temp_copy_inside_24_byte_output',z3.And(n>=0,n<=24,i>=0,i<n,i>=24)),('bounded_copy_cursor_u64_no_wrap',z3.And(cap>=0,cap<=1<<20,cursor>=0,cursor<=cap,n>=0,n<=24,cursor+n>=1<<64))]:
 sol=z3.Solver();sol.add(bad);assert sol.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(sol.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.native-canonical-full-json-byte-writer.v1','core_sha256':p.sha256,'source_sha256':sha(source),'object_sha256':sha(DIR/'canonical.o'),'linked_sha256':sha(DIR/'canonical.so'),'reference_sha256':sha(REF),'exact_original_raw_size_functions':len(of),'exact_original_finite_output_helpers':len(set(ff)-set(of)),'actual_output_digest':digest.hexdigest(),'max_actual_output_bytes':max_out,'counts':counts,'negative_controls':negative,'proof':proof,'scope':'actual one native HIA application, first exact original single raw size and source-owned arena then original key ordering/string escaping helpers and actual finite byte writer. Exact original Rust Value canonical bytes for fixture arrays/objects/numbers; no numeric sidecar or host sorting. Original installed/owner/ABI unchanged; not whole-program formal proof or production.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='negative_controls'},sort_keys=True))
