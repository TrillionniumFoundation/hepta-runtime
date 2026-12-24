from pathlib import Path
import ctypes,hashlib,json,math,os,random,re,struct,sys
import z3
CORE,DIR,PARSER,SIZER,REF,OUT=map(Path,sys.argv[1:7]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
p=assemble_program((DIR/'quarter_size.hepta').read_bytes());im=emit_program_machine(p,foreign_buffer_exports=(('fast_quarter_size',1<<20),));assert sha(DIR/'quarter.o')==hashlib.sha256(im.object_bytes).hexdigest()
loaded=[]
def load(path,name,args,ret=ctypes.c_uint64):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);f=getattr(lib,name);f.argtypes=args;f.restype=ret;verify_loaded_symbols(fd,{name:f});loaded.append((fd,lib,name,f));return f
ptr=[ctypes.c_void_p,ctypes.c_uint64];Q=load(DIR/'quarter.so','fast_quarter_size',ptr+[ctypes.c_uint64]*2,ctypes.c_uint32)
D=load(PARSER,'f0',ptr*3);S=load(SIZER,'json_finite_length',[ctypes.c_uint64],ctypes.c_uint32);R=load(REF,'number_reference',[ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_uint64)],ctypes.c_uint32)
rng=random.Random(20261257);edges=[0,1,2,9,10,11,99,100,101,999,1000,9999,10000,99999,100000,999998,999999];suffixes=['0','5','00','25','50','75']
tokens=[(('-' if neg else '')+str(n)+'.'+f).encode() for n in edges for f in suffixes for neg in (False,True)]
tokens += [(('-' if rng.randrange(2) else '')+str(rng.randrange(1000000))+'.'+rng.choice(suffixes)).encode() for _ in range(100000)]
tokens += [b'1',b'-0',b'1.2',b'1.05',b'1000000.5',b'01.5',b'1.500',b'1.5e0',b'.5',b'1.',b'1.25e-1',b'--1.5',b'+1.5',b'',b'99.95']
tokens += [bytes(rng.getrandbits(8) for _ in range(rng.randrange(11))) for _ in range(10000)]
counts={'native_fast_calls':0,'native_supported_results':0,'actual_original_Rust_writer_comparisons':0,'actual_original_native_parser_and_sizer_comparisons':0,'actual_unsupported_results':0,'span_invalid_controls':0}
pattern=re.compile(rb'(-?)(0|[1-9][0-9]{0,5})\.(0|5|00|25|50|75)')
for i,t in enumerate(tokens):
 pre=bytes(rng.getrandbits(8) for _ in range(rng.randrange(8)));post=bytes(rng.getrandbits(8) for _ in range(rng.randrange(8)));wire=pre+t+post;b=ctypes.create_string_buffer(wire);before=b.raw
 got=Q(b,len(wire),len(pre),len(t));counts['native_fast_calls']+=1;assert b.raw==before
 m=pattern.fullmatch(t)
 if not m:assert got==0,(t,got);counts['actual_unsupported_results']+=1;continue
 sign,digits,frac=m.groups();expected=len(sign)+len(digits)+1+(2 if frac in (b'25',b'75') else 1)
 assert got==expected,(t,got,expected);counts['native_supported_results']+=1
 raw=ctypes.create_string_buffer(t);ref=(ctypes.c_uint64*2)();kind=R(raw,len(t),ref);assert kind==2 and got==ref[1],(t,got,kind,list(ref));counts['actual_original_Rust_writer_comparisons']+=1
 if i<10204:
  out=ctypes.create_string_buffer(8);ws=ctypes.create_string_buffer(4096);status=D(raw,len(t),out,8,ws,4096);assert status==8 and struct.unpack('<Q',out.raw)[0]==ref[0]
  assert S(ref[0])==got;counts['actual_original_native_parser_and_sizer_comparisons']+=1
for start,length in ((4,3),(0,4),((1<<64)-1,3),(1,(1<<64)-1)):
 raw=ctypes.create_string_buffer(b'1.5');assert Q(raw,3,start,length)==0;counts['span_invalid_controls']+=1
for fd,lib,name,fn in loaded:verify_loaded_symbols(fd,{name:fn})
n,q,m=z3.Ints('integer quarter grid')
domain=z3.And(n>=0,n<=999999,q>=0,q<=3)
proof=[]
conditions=[('quarter_integer_numerator_fits_binary64_exact_significand',z3.And(domain,4*n+q>=1<<53)),('nonzero_magnitude_fits_fixed_decimal_range',z3.And(domain,4*n+q>0,z3.Or(4*n+q<1,4*n+q>=4000000))),('quarter_nonzero_odd_distance_to_shorter_tenths_grid',z3.And(domain,z3.Or(q==1,q==3),5*(4*n+q)==2*m)),('half_distance_to_shorter_integer_grid',z3.And(domain,q==2,4*n+q==4*m))]
for name,cond in conditions:
 s=z3.Solver();s.add(cond);assert s.check()==z3.unsat
 proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(s.to_smt2().encode()).hexdigest()})
report={'source_sha256':sha(DIR/'quarter_size.hepta'),'core_sha256':p.sha256,'object_sha256':sha(DIR/'quarter.o'),'linked_sha256':sha(DIR/'quarter.so'),'counts':counts,'proof':proof,'scope':'exact representable signed fixed quarters below one million, explicit spelling class only. Zero sentinel for unsupported, original full converter unchanged. Rational representation/grid obligations plus original writer and native parser actual differential; not universal decimal shortest proof.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
