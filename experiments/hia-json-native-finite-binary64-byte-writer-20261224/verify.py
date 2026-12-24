from pathlib import Path
import ctypes,hashlib,json,os,random,struct,sys
import z3
CORE,DIR,BASE,REF,OUT=map(Path,sys.argv[1:6]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(REF)=='11f5305d77812d8163fb8bfbf2d59a50e6c468d6232fb919b522bd79826b022b'
assert sha(DIR/'format.so')=='b3291f65ddc3a0c99ba6eaa1b2376817fa815b6234a1868cd706a9e7b1abf262'
p=assemble_program((DIR/'binary64_json_finite_format.hepta').read_bytes());q=assemble_program(BASE.read_bytes())
fs=lambda p:{f['name']:f for f in p.as_dict()['functions']}
nf,of=fs(p),fs(q);assert all(nf[n]==v for n,v in of.items()) and set(nf)-set(of)=={'decimal_trim','decimal_digits_actual','decimal_zeros','decimal_emit_digits','json_finite_format'}
im=emit_program_machine(p,foreign_buffer_exports=(('json_finite_format',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'format.o')
loaded=[]
def load(path,name,args,ret=ctypes.c_uint32):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});loaded.append((fd,lib,name,fn));return fn
F=load(DIR/'format.so','json_finite_format',[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64])
L=load(DIR/'format.so','json_finite_length',[ctypes.c_uint64])
R=load(REF,'finite_reference',[ctypes.c_uint64,ctypes.c_void_p,ctypes.c_size_t])
rng=random.Random(20261258)
fractions=[0,1,2,3,0x7ffffffffffff,0x8000000000000,0xffffffffffffe,0xfffffffffffff]
bits=[(sign<<63)|(exp<<52)|frac for sign in (0,1) for exp in range(2048) for frac in fractions]+[rng.getrandbits(64) for _ in range(100000)]
# Decimal powers/exponent format boundaries and their adjacent binary64 bits.
for e in range(-323,309):
 x=float('1e'+str(e));b=struct.unpack('<Q',struct.pack('<d',x))[0]
 for sign in (0,1):
  for delta in (-1,0,1):
   if 0<=b+delta<1<<63:bits.append((sign<<63)|(b+delta))
counts={'actual_native_format_calls':0,'actual_native_length_calls':0,'actual_Rust_writer_calls':0,'actual_exact_finite_byte_matches':0,'actual_nonfinite_no_write_refusals':0,'actual_short_capacity_no_write_refusals':0}
digest=hashlib.sha256();max_len=0
for b in bits:
 a=ctypes.create_string_buffer(b'\xa5'*32,32);r=ctypes.create_string_buffer(b'\xa5'*32,32)
 actual=F(b,a,24);want=R(b,r,24);length=L(b)
 counts['actual_native_format_calls']+=1;counts['actual_Rust_writer_calls']+=1;counts['actual_native_length_calls']+=1
 assert actual==want==length and a.raw==r.raw,(hex(b),actual,want,a.raw,r.raw)
 if want==0xffffffff:
  assert a.raw==b'\xa5'*32;counts['actual_nonfinite_no_write_refusals']+=1
 else:
  assert 3<=actual<=24 and a.raw[actual:]==b'\xa5'*(32-actual)
  max_len=max(max_len,actual);counts['actual_exact_finite_byte_matches']+=1;digest.update(struct.pack('<QI',b,actual)+a.raw[:actual])
for b in (0,1,0x3ff0000000000000,0x8000000000000000,0x7fefffffffffffff,0x7ff0000000000000):
 for cap in (0,1,7,23):
  a=ctypes.create_string_buffer(b'\x93'*32,32);got=F(b,a,cap);counts['actual_native_format_calls']+=1
  assert got==0xffffffff and a.raw==b'\x93'*32;counts['actual_short_capacity_no_write_refusals']+=1
for fd,lib,name,fn in loaded:verify_loaded_symbols(fd,{name:fn})
proof=[];s,d,e,i,pnt,sgn=z3.Ints('sign digits exponent idx point significand')
domain=z3.And(s>=0,s<=1,d>=1,d<=17,e>=-324,e<=308)
cases=[
('fixed_integral_output_at_most24',z3.And(domain,e>=-5,e<=15,e>=d-1,s+e+3>24)),
('fixed_internal_decimal_at_most24',z3.And(domain,e>=0,e<=15,e<d-1,s+d+1>24)),
('fixed_leading_zeros_at_most24',z3.And(domain,e>=-5,e<0,s+1-e+d>24)),
('scientific_output_at_most24',z3.And(domain,s+d+z3.If(d>1,1,0)+5>24)),
('digit_index_with_optional_point_inside_output',z3.And(d>=1,d<=17,i>=0,i<d,pnt>=1,pnt<=d,i+z3.If(z3.And(pnt<d,i>=pnt),1,0)>=d+z3.If(pnt<d,1,0))),
('append_last_integer_no_wrap',z3.And(sgn>=1,sgn<10**16,i>=0,i<=9,10*sgn+i>=1<<64))]
for name,bad in cases:
 sol=z3.Solver();sol.add(bad);assert sol.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(sol.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.native-binary64-json-finite-byte-format.v1','core_sha256':p.sha256,'source_sha256':sha(DIR/'binary64_json_finite_format.hepta'),'exact_prior_functions':len(of),'object_sha256':sha(DIR/'format.o'),'linked_sha256':sha(DIR/'format.so'),'reference_sha256':sha(REF),'exact_finite_output_digest':digest.hexdigest(),'max_actual_output_bytes':max_len,'counts':counts,'proof':proof,'scope':'pure source application of exact finite decimal tuple to actual JSON writer bytes in bounded 24-byte output. Original Rust Value::Number exact raw IEEE bits, nonfinite and small capacity fail without writes. All finite algorithm scope but finite empirical differential and local extent proof only; prior Agent formatter and production paths unchanged'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
