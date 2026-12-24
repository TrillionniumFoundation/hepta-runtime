from pathlib import Path
import ctypes,hashlib,json,math,os,random,struct,sys
import z3
CORE,DIR,BASE,REF,OUT=map(Path,sys.argv[1:6]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(REF)=='0e7df3fdde799ccca7f5916d7bd66dd2f16e0f41c1e0dfd9117fc3a0ff9d4057'
source=DIR/'json_canonical_staged_application.hepta';p=assemble_program(source.read_bytes());q=assemble_program((BASE/'json_canonical_full_value_application.hepta').read_bytes())
fs=lambda p:{k['name']:k for k in p.as_dict()['functions']}
nf,of=fs(p),fs(q);assert all(nf[n]==v for n,v in of.items()) and set(nf)-set(of)=={'canonical_stage','json_canonical_staged'}
blocks={b['id']:b for b in nf['json_canonical_staged']['blocks']}
assert blocks['entry']['ops'][0]['attrs']=={'function':'canonical_stage'} and blocks['entry']['term']['then']['target']=='copy_loop'
assert [o['op'] for o in blocks['copy_word']['ops']].count('buffer.store.u64.le')==1
im=emit_program_machine(p,foreign_buffer_exports=(('json_canonical_staged',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'staged.o')
loaded=[]
def load(path,name,args,ret=ctypes.c_uint32):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
ptr=[ctypes.c_void_p,ctypes.c_uint64]
C=load(DIR/'staged.so','json_canonical_staged',ptr*7);B=load(BASE/'canonical.so','canon_f0',ptr*6);R=load(REF,'canonical_reference',ptr*2)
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
counts={'actual_native_writer_calls':0,'actual_original_native_writer_calls':0,'profile_out_of_scope_refusals':0,'actual_Rust_writer_calls':0,'exact_finite_raw_canonical_byte_matches':0,'actual_nonfinite_refusals_no_output':0,'other_refusals_no_output':0}
def native(wire,output_cap,numeric_cap=24,stage_cap=None):
 cap,ws=arena_sizes(len(wire),4096,32);required=24*len(wire)+24
 sc=min(1<<20,required) if stage_cap is None else stage_cap
 assert max(cap,ws,output_cap,numeric_cap,sc)<=1<<20
 inp=ctypes.create_string_buffer(wire);arena=ctypes.create_string_buffer(b'\x93'*cap,cap);dw=ctypes.create_string_buffer(b'\x89'*ws,ws);no=ctypes.create_string_buffer(b'\xb7'*numeric_cap,numeric_cap);nw=ctypes.create_string_buffer(b'\x84'*4096,4096);out=ctypes.create_string_buffer(b'\xa5'*(output_cap+16),output_cap+16);stage=ctypes.create_string_buffer(b'\xd3'*sc,sc);before=inp.raw
 result=C(inp,len(wire),out,output_cap,stage,sc,arena,cap,dw,ws,no,numeric_cap,nw,4096);counts['actual_native_writer_calls']+=1;assert inp.raw==before
 if required<=1<<20 and stage_cap is None:
  original=ctypes.create_string_buffer(b'\xa5'*(output_cap+16),output_cap+16)
  old=B(inp,len(wire),original,output_cap,arena,cap,dw,ws,no,numeric_cap,nw,4096);counts['actual_original_native_writer_calls']+=1
  assert old==result and original.raw==out.raw,(wire[:80],old,result)
 if result!=0xffffffff:assert stage.raw[:result]==out.raw[:result] and stage.raw[result:]==b'\xd3'*(sc-result)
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
 got,out=native(wire,cap)
 if len(wire)>43689:
  assert got==0xffffffff and out==b'\xa5'*len(out);counts['profile_out_of_scope_refusals']+=1;continue
 assert got==want,(wire[:100],got,want,out[:100],ref.raw[:100])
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
got,out=native(b'[0,1.5]',7,stage_cap=24*len(b'[0,1.5]')+23);assert got==0xffffffff and out==b'\xa5'*len(out);counts['other_refusals_no_output']+=1;negative.append({'name':'staging_capacity_one_short','actual_refusal':got,'output_untouched':True})
for fd,lib,name,fn in loaded:verify_loaded_symbols(fd,{name:fn})
proof=[];n,i,length,cap=z3.Ints('raw_bytes copy_index written capacity')
for name,bad in [('bounded_private_stage_capacity_no_u64_wrap',z3.And(n>=0,n<=43689,z3.Or(24*n+24>1<<20,24*n+24>=1<<64))),('eight_byte_copy_stays_in_written_and_output_extent',z3.And(i>=0,i<=length,length<=cap,length-i>=8,i+8>cap)),('byte_copy_offset_in_extent',z3.And(i>=0,i<length,length<=cap,i>=cap))]:
 sol=z3.Solver();sol.add(bad);assert sol.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(sol.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.native-canonical-staged-writer.v1','core_sha256':p.sha256,'source_sha256':sha(source),'object_sha256':sha(DIR/'staged.o'),'linked_sha256':sha(DIR/'staged.so'),'reference_sha256':sha(REF),'exact_original_functions':len(of),'actual_output_digest':digest.hexdigest(),'max_actual_output_bytes':max_out,'counts':counts,'negative_controls':negative,'proof':proof,'scope':'separate native staged canonical writer (raw<=43689), exact original native decoder and key/string/number helpers, private conservative stage cap, final byte/word copy only after validated actual written length and output capacity. No host sorting or formatting. Prior normal canonical writer retained for unrelated scope; no installed owner/default. Conditional local capacity proof and actual exact independent Rust bytes.'
}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='negative_controls'},sort_keys=True))
