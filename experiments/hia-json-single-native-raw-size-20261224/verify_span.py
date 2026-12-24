from pathlib import Path
import ctypes,hashlib,math,os,random,struct,sys,json
import z3
CORE,DIR,ORIGINAL,OUT=map(Path,sys.argv[1:5]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(ORIGINAL)=='8e4140a2aae8dcd1ac66831c69c78544795fe312c556427e905a61909528da5c'
source=DIR/'agent_binary64_span.hepta';p=assemble_program(source.read_bytes());q=assemble_program((CORE/'examples/hia_bootstrap/agent_binary64.hepta').read_bytes())
a=q.as_dict()['functions'];b=p.as_dict()['functions'];assert len(a)==len(b)==12 and [x['name'] for x,y in zip(a,b) if x!=y]==['f0']
im=emit_program_machine(p,foreign_buffer_exports=(('f0',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DIR/'parse.o')
def load(path,span):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw
 lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);f=lib.f0;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3+([ctypes.c_uint64]*2 if span else []);f.restype=ctypes.c_uint64;verify_loaded_symbols(fd,{'f0':f});return fd,lib,f
sf,sl,S=load(DIR/'parse.so',True);of,ol,O=load(ORIGINAL,False)
rng=random.Random(20261252);tokens=[b'0',b'-0',b'1.5',b'1e99999',b'1e-99999',b'1e-5',b'01',b'.5',b'1e+',b'NaN',b'']
for _ in range(10000):
 v=struct.unpack('<d',struct.pack('<Q',rng.getrandbits(64)))[0]
 if math.isfinite(v):tokens.append(repr(v).encode())
tokens += [str(rng.randrange(-(1<<80),1<<80)).encode() for _ in range(2000)]
counts={'actual_original_calls':0,'actual_span_calls':0,'actual_exact_status_and_output_matches':0,'actual_successes':0,'actual_refusals':0,'actual_out_of_extent_refusals_no_write':0}
for token in tokens:
 prefix=bytes(rng.getrandbits(8) for _ in range(rng.randrange(20)));suffix=bytes(rng.getrandbits(8) for _ in range(rng.randrange(20)))
 wire=prefix+token+suffix;b0=ctypes.create_string_buffer(token);b1=ctypes.create_string_buffer(wire);before=(b0.raw,b1.raw)
 a0=ctypes.create_string_buffer(b'\xa5'*8,8);a1=ctypes.create_string_buffer(b'\xa5'*8,8);w0=ctypes.create_string_buffer(b'\x93'*4096,4096);w1=ctypes.create_string_buffer(b'\x93'*4096,4096)
 old=O(b0,len(token),a0,8,w0,4096);new=S(b1,len(wire),a1,8,w1,4096,len(prefix),len(token));counts['actual_original_calls']+=1;counts['actual_span_calls']+=1
 assert old==new and a0.raw==a1.raw and w0.raw==w1.raw and before==(b0.raw,b1.raw),(token[:100],old,new)
 counts['actual_exact_status_and_output_matches']+=1;counts['actual_successes']+=new==8;counts['actual_refusals']+=new!=8
wire=b'prefix1.5suffix';b=ctypes.create_string_buffer(wire)
for start,n in ((len(wire)+1,1),(len(wire),1),(1,len(wire)),(2**64-1,1),(1,2**64-1)):
 a=ctypes.create_string_buffer(b'\xa5'*8,8);work=ctypes.create_string_buffer(b'\x93'*4096,4096);before=(a.raw,work.raw,b.raw)
 status=S(b,len(wire),a,8,work,4096,start,n);counts['actual_span_calls']+=1
 assert status==0xffffffff and before==(a.raw,work.raw,b.raw);counts['actual_out_of_extent_refusals_no_write']+=1
verify_loaded_symbols(sf,{'f0':S});verify_loaded_symbols(of,{'f0':O})
proof=[];a,n,i,L=z3.Ints('start n i total');domain=z3.And(L>=0,L<=1<<20,a>=0,a<=L,n>=0,n<=L-a,i>=0,i<n)
for name,bad in [('offset_read_inside_original_buffer',a+i>=L),('offset_read_no_u64_wrap',a+i>=1<<64)]:
 solver=z3.Solver();solver.add(domain,bad);assert solver.check()==z3.unsat;proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(solver.to_smt2().encode()).hexdigest()})
report={'schema':'hepta.runtime.audit.native-decimal-span-application.v1','source_sha256':sha(source),'core_sha256':p.sha256,'original_core_sha256':q.sha256,'object_sha256':sha(DIR/'parse.o'),'linked_sha256':sha(DIR/'parse.so'),'exact_other_core_functions':11,'counts':counts,'proof':proof,'scope':'separate bounds-checked byte span application of unchanged decimal algorithm; original 11 helpers exact; identical actual parser status, output and scratch against independent original calls. Original ABI/owner unchanged. No installed route.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
