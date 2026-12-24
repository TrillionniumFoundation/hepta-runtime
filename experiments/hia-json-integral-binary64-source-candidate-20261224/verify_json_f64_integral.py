"""Bounded integer-valued binary64 JSON size against exact original writer."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,math,os,random,struct,subprocess,sys,tarfile
CORE,RUNTIME,SOURCE,DIGITS,RUSTC,DEPS,ZMIJ,OUT=map(Path,sys.argv[1:9]);CORE=CORE.resolve();RUNTIME=RUNTIME.resolve();RUSTC=RUSTC.resolve();DEPS=DEPS.resolve();OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());f={x['name']:x for x in p.as_dict()['functions']}
prior={x['name']:x for x in assemble_program(DIGITS.read_bytes()).as_dict()['functions']}
assert f['decimal_digits']==prior['decimal_digits']
locked='29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b'
assert sha(ZMIJ.read_bytes())==locked and ('name = "zmij"\nversion = "1.0.23"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "'+locked+'"') in (RUNTIME/'Cargo.lock').read_text()
with tarfile.open(ZMIJ) as tf:zm_source=tf.extractfile('zmij-1.0.23/src/lib.rs').read()
assert b'FIXED_DEC_EXP: RangeInclusive<i32> = -5..=15' in zm_source
assert b'buffer.add(dec_exp as usize + 3)' in zm_source
blocks={b['id']:b for b in f['json_f64_integral_size']['blocks']}
assert blocks['normal_check']['term']['else']['target']=='invalid'
assert blocks['exact_integer']['ops'][3]['op']=='int.sub.wrap'
assert blocks['exact_integer']['ops'][4]['op']=='int.shr.checked'
assert blocks['exact_integer']['ops'][5]['op']=='int.shl.checked'
assert blocks['exact_integer']['term']['else']['target']=='invalid'
B=lambda v:z3.BitVecVal(v,64)
bits=z3.BitVec('bits',64);rawexp=z3.LShR(bits,52)&B(2047);frac=bits&B((1<<52)-1)
mantissa=frac|B(1<<52);shift=B(1075)-rawexp;mag=z3.LShR(mantissa,shift)
domain=z3.And(z3.UGE(rawexp,B(1023)),z3.ULE(rawexp,B(1075)))
proof=[]
def prove(name,c):
 s=z3.Solver();s.set(timeout=30000);s.add(c);assert s.check()==z3.unsat,name;proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
prove('admitted_shift_0_to_52',z3.And(domain,z3.UGT(shift,B(52))))
prove('admitted_magnitude_1_to_2pow53_minus1',z3.And(domain,z3.Or(z3.ULT(mag,B(1)),z3.UGT(mag,B((1<<53)-1)))))
prove('exact_integer_iff_no_fractional_mantissa_bits',z3.And(domain,((mag<<shift)==mantissa)!=((mantissa&((B(1)<<shift)-B(1)))==B(0))))
prove('admitted_decimal_exponent_within_fixed_upper_15',z3.And(domain,z3.UGE(mag,B(10**16))))
commit='85b924cbff58002735a45a6c1c91338e5e89731f'
raw=subprocess.check_output(['git','-C',str(RUNTIME),'show',commit+':src/utils/json_size.rs']);assert raw==(RUNTIME/'src/utils/json_size.rs').read_bytes()
serde=DEPS/'libserde-118c52b665721634.rlib';serde_json=DEPS/'libserde_json-8849f628d43092a6.rlib'
assert sha(serde_json.read_bytes())=='7ca749603d0c4b13be281380ccabd789dc1f16771b40e0422c81bfb822bdf9a4'
rs=OUT/'reference.rs';rs.write_bytes(raw+b'''
#[no_mangle]
pub extern "C" fn f64_value_reference(bits:u64)->u64 {
 let f=f64::from_bits(bits);
 match serde_json::Number::from_f64(f) {
  Some(n)=>serialized_json_size(&serde_json::Value::Number(n)).unwrap() as u64,
  None=>0xffffffff,
 }
}
''')
rust_so=OUT/'ref.so';subprocess.run([str(RUSTC),'--crate-type','cdylib','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(DEPS),'--extern','serde='+str(serde),'--extern','serde_json='+str(serde_json),str(rs),'-o',str(rust_so)],check=True)
im=emit_program_machine(p);obj=OUT/'f64.o';obj.write_bytes(im.object_bytes);so=OUT/'f64.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
rng=random.Random(20261241)
to_bits=lambda x:struct.unpack('<Q',struct.pack('<d',float(x)))[0]
from_bits=lambda x:struct.unpack('<d',struct.pack('<Q',x))[0]
cases=[0,1,1<<63,(1<<63)|1,0x7ff0000000000000,0xfff0000000000000,0x7ff8000000000000,0xfff0000000000001]
for i in range(54):
 for v in (max(0,(1<<i)-1),1<<i,(1<<i)+1):
  cases.extend([to_bits(v),to_bits(-v)])
for i in range(17):
 for v in (max(0,10**i-1),10**i,10**i+1):
  cases.extend([to_bits(v),to_bits(-v)])
cases += [to_bits(rng.randrange(-(1<<53)+1,1<<53)) for _ in range(100000)]
cases += [rng.getrandbits(64) for _ in range(100000)]
counts={'actual_native_calls':0,'actual_original_writer_calls':0,'exact_admitted_results':0,'unsupported_explicit_refusals':0}
with ExitStack() as stack:
 def load(data):
  fd,_=_sealed_executable(data);stack.callback(os.close,fd);assert os.pread(fd,len(data)+1,0)==data
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle);return fd,lib
 fd,h=load(so.read_bytes());rf,r=load(rust_so.read_bytes())
 native=h.json_f64_integral_size;native.argtypes=[ctypes.c_uint64];native.restype=ctypes.c_uint32
 ref=r.f64_value_reference;ref.argtypes=[ctypes.c_uint64];ref.restype=ctypes.c_uint64
 verify_loaded_symbols(fd,{'json_f64_integral_size':native});verify_loaded_symbols(rf,{'f64_value_reference':ref})
 for bits0 in cases:
  v=from_bits(bits0);supported=math.isfinite(v) and v.is_integer() and abs(v)<1<<53
  actual=native(bits0);counts['actual_native_calls']+=1
  if supported:
   want=len(str(abs(int(v))))+2+(bits0>>63)
   original=ref(bits0);counts['actual_original_writer_calls']+=1
   assert actual==want==original,(hex(bits0),v,actual,want,original)
   counts['exact_admitted_results']+=1
  else:
   assert actual==0xffffffff,(hex(bits0),v,actual);counts['unsupported_explicit_refusals']+=1
 verify_loaded_symbols(fd,{'json_f64_integral_size':native})
report={'schema':'hepta.runtime.audit.binary64-integral-json-size-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
'exact_prior_decimal_helper':True,'proof':proof,'counts':counts,'original_runtime_source_commit':commit,'original_runtime_source_sha256':sha(raw),'zmij_crate_sha256':locked,'zmij_source_sha256':sha(zm_source),
'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'rust_reference_sha256':sha(rust_so.read_bytes()),
'scope':'binary64 u64 bits, ±0 and exactly integral finite magnitude <2^53 only; fixed decimal length with .0, no typed FP, shortest non-integral/exponential formatting unsupported',
'production_activated':False,'whole_machine_isa_proved':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
