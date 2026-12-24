from pathlib import Path
import ctypes,hashlib,json,math,os,random,struct,sys
import z3
CORE,DIR,STAGED,BASE,REF,OUT=map(Path,sys.argv[1:7]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(REF)=='0e7df3fdde799ccca7f5916d7bd66dd2f16e0f41c1e0dfd9117fc3a0ff9d4057'
source=DIR/'json_canonical_staged_sort_application.hepta';p=assemble_program(source.read_bytes());q=assemble_program((STAGED/'json_canonical_staged_word_application.hepta').read_bytes())
fs=lambda x:{f['name']:f for f in x.as_dict()['functions']}
nf,of=fs(p),fs(q);assert set(nf)==set(of) and all(nf[k]==v for k,v in of.items() if k!='canon_f5')
new={b['id']:b for b in nf['canon_f5']['blocks']};old={b['id']:b for b in of['canon_f5']['blocks']}
assert set(new)-set(old)=={'sort_guard','sort_word','sort_advance','sort_result'}
assert all(new[k]==v for k,v in old.items() if k!='b1')
assert dict(new['b1'],term=old['b1']['term'])==old['b1']
im=emit_program_machine(p,foreign_buffer_exports=(('json_canonical_staged',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'staged-sort.o')
loaded=[]
def load(path,name,args,ret=ctypes.c_uint32):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
ptr=[ctypes.c_void_p,ctypes.c_uint64]
C=load(DIR/'staged-sort.so','json_canonical_staged',ptr*7);T=load(STAGED/'staged-word.so','json_canonical_staged',ptr*7);B=load(BASE/'canonical.so','canon_f0',ptr*6);R=load(REF,'canonical_reference',ptr*2)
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
counts={'actual_all_private_scratch_matches':0,'actual_native_writer_calls':0,'actual_original_native_writer_calls':0,'actual_prior_staged_writer_calls':0,'profile_out_of_scope_refusals':0,'actual_Rust_writer_calls':0,'exact_finite_raw_canonical_byte_matches':0,'actual_nonfinite_refusals_no_output':0,'other_refusals_no_output':0}
def native(wire,output_cap,numeric_cap=24,stage_cap=None):
 cap,ws=arena_sizes(len(wire),4096,32);required=24*len(wire)+24
 sc=min(1<<20,required) if stage_cap is None else stage_cap
 assert max(cap,ws,output_cap,numeric_cap,sc)<=1<<20
 inp=ctypes.create_string_buffer(wire);arena=ctypes.create_string_buffer(b'\x93'*cap,cap);dw=ctypes.create_string_buffer(b'\x89'*ws,ws);no=ctypes.create_string_buffer(b'\xb7'*numeric_cap,numeric_cap);nw=ctypes.create_string_buffer(b'\x84'*4096,4096);out=ctypes.create_string_buffer(b'\xa5'*(output_cap+16),output_cap+16);stage=ctypes.create_string_buffer(b'\xd3'*sc,sc);before=inp.raw
 result=C(inp,len(wire),out,output_cap,stage,sc,arena,cap,dw,ws,no,numeric_cap,nw,4096);counts['actual_native_writer_calls']+=1;assert inp.raw==before
 prior=ctypes.create_string_buffer(b'\xa5'*(output_cap+16),output_cap+16);prior_stage=ctypes.create_string_buffer(b'\xd3'*sc,sc)
 pa=ctypes.create_string_buffer(b'\x93'*cap,cap);pdw=ctypes.create_string_buffer(b'\x89'*ws,ws);pno=ctypes.create_string_buffer(b'\xb7'*numeric_cap,numeric_cap);pnw=ctypes.create_string_buffer(b'\x84'*4096,4096)
 status=T(inp,len(wire),prior,output_cap,prior_stage,sc,pa,cap,pdw,ws,pno,numeric_cap,pnw,4096);counts['actual_prior_staged_writer_calls']+=1
 assert status==result and prior.raw==out.raw,(wire[:80],status,result)
 assert all(a.raw==b.raw for a,b in ((arena,pa),(dw,pdw),(no,pno),(nw,pnw),(stage,prior_stage))),wire[:80]
 counts['actual_all_private_scratch_matches']+=1
 if required<=1<<20 and stage_cap is None:
  original=ctypes.create_string_buffer(b'\xa5'*(output_cap+16),output_cap+16)
  old=B(inp,len(wire),original,output_cap,arena,cap,dw,ws,no,numeric_cap,nw,4096);counts['actual_original_native_writer_calls']+=1
  assert old==result and original.raw==out.raw,(wire[:80],old,result)
 if result!=0xffffffff:assert stage.raw[:result]==out.raw[:result] and stage.raw[result:]==b'\xd3'*(sc-result)
 return result,out.raw
wires=[b'0',b'-0',b'1.5',b'1e4',b'1e+3',b'1E-3',b'-0.0',b'1e99999',b'1e-99999',b'{"z":[1.5,-0,1e-999],"a":"\\uD83E\\uDDEA"}',b'[18446744073709551616,-9223372036854775809,0.00001]',b' [ -0.0 , 1E+0, 0 ] ',b'["\\u0000",1.0]',b'{"nested":[1.0,1e309]}',b'{"\\u00e9":1.5,"a":1.0000000000000001,"Z":-0,"b":1e-6}']
wires += [json.dumps({"Z":rng.randrange(-(1<<63),1<<64),"a":rng.choice([1.5,-0.0,5e-324,1.23456789e100]),"arr":[rng.randrange(1<<64),rng.randrange(-(1<<63),0),"灯"]},ensure_ascii=False).encode() for _ in range(500)]
wires += [json.dumps({'z':[rng.randrange(-999999,999999)+rng.choice([0.0,0.25,0.5,0.75]) for _ in range(8)],'a':1.234e120}).encode() for _ in range(500)]
wires += [b'{"z":1.50,"a":-0.00,"b":999999.75}',b'[1.00,1.5,1.25,1.75,-1.50,0.00,-0.0]']
wires += [json.dumps(value(),ensure_ascii=bool(i%2),indent=1 if i%3==0 else None,allow_nan=False).encode() for i in range(5000)]
wires += [json.dumps({f'key{i:04}灯':i+0.5 for i in range(127,-1,-1)},ensure_ascii=False).encode(),json.dumps({f'{i:04}':i for i in range(1023,-1,-1)}).encode(),json.dumps('x'*100000).encode(),json.dumps('\0'*30000).encode()]
for length in range(65):
 wires.append(json.dumps("a"*length).encode())
for lane in range(8):
 for byte in range(128):
  wires.append(json.dumps("a"*lane+chr(byte)+"b"*(15-lane),ensure_ascii=False).encode())
 for char in ("é","灯","🧪","\u2028","\u2029"):
  wires.append(json.dumps("a"*lane+char+"b"*(15-lane),ensure_ascii=False).encode())
wires += [json.dumps("a"*4096).encode(),json.dumps({"a"*1024:"b"*8192}).encode(),json.dumps("abc\n"*1024).encode()]
for prefix in ('abcdefgh','ABCDEFGHabcdefgh','灯🧪éabcdefgh','a"b\\c\x00ghi','0123456789'*4):
 for variant in range(35):
  keys=[prefix+''.join(rng.choice('AaBbCc123你🧪é\x00') for _ in range(i%13))+f'{i:04}' for i in range(30+variant%20)]
  rng.shuffle(keys);wires.append(json.dumps({k:i for i,k in enumerate(keys)},ensure_ascii=bool(variant%2)).encode())
wires += [json.dumps({('x'*n)+chr(c):c for c in range(32,128)},ensure_ascii=False).encode() for n in range(12,20)]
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
proof=[]
wa,wb=z3.BitVecs('key_be_a key_be_b',64)
eq=z3.BoolVal(True);lex=z3.BoolVal(False)
for j in range(8):
 a=z3.Extract(63-8*j,56-8*j,wa);b=z3.Extract(63-8*j,56-8*j,wb)
 lex=z3.Or(lex,z3.And(eq,z3.ULT(a,b)));eq=z3.And(eq,a==b)
n,m,i,sa,sb,arena=z3.Ints('a_len b_len pos a_start b_start arena_length')
for name,bad in [('all_word_unsigned_order_equals_lexicographic',z3.ULT(wa,wb)!=lex),('equal_words_all_eight_bytes_equal',(wa==wb)!=eq),('both_eight_byte_key_extents',z3.And(sa>=0,sb>=0,n>=0,m>=0,i>=0,i<n,i<m,n-i>=8,m-i>=8,sa+n<=arena,sb+m<=arena,z3.Or(sa+i+8>arena,sb+i+8>arena))),('equal_eight_byte_advance_no_overflow',z3.And(i>=0,i<=1<<20,i+8>=1<<64))]:
 sol=z3.Solver();sol.add(bad);assert sol.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(sol.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.native-canonical-staged-sort-context.v1','core_sha256':p.sha256,'source_sha256':sha(source),'object_sha256':sha(DIR/'staged-sort.o'),'linked_sha256':sha(DIR/'staged-sort.so'),'reference_sha256':sha(REF),'exact_other_original_functions':len(of)-1,'modified_canonical_functions':['canon_f5'],'actual_output_digest':digest.hexdigest(),'max_actual_output_bytes':max_out,'counts':counts,'negative_controls':negative,'proof':proof,'scope':'explicit big-endian word comparison on decoded key pairs with >=8 remaining bytes; original scalar fallback, raw decoder, numeric and stage untouched. Exact all private scratch bytes compared. Actual original and previous staged comparisons and Rust canonical bytes. Original raw stage cap and no-write external output guards retained. No production.'
}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='negative_controls'},sort_keys=True))
