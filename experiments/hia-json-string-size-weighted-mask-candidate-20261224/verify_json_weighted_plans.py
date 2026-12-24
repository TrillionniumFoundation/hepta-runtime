"""Exact admitted plan binaries against original serde writer and inline source."""
from contextlib import ExitStack
from pathlib import Path
import ctypes,_ctypes,hashlib,json,os,random,sys
CORE,SOURCE,PLAN_DIR,INLINE,REFERENCE,OUT=map(Path,sys.argv[1:7]);CORE=CORE.resolve();sys.path.insert(0,str(CORE))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_machine_plan import validate_plan,register_assignment_witness
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());admission=json.loads((PLAN_DIR/'admission.json').read_bytes())
assert sha(INLINE.read_bytes())=='5b065adae31f4a1fcadf67ceef35ca6e062823c2ef4a0b13133f9a50ce24722c'
assert sha(REFERENCE.read_bytes())=='3f1eccdf39b2122261e3e90eca330773d29189957c50920a6089b44dde2d3725'
for name,row in admission.items():
 path=PLAN_DIR/(name+'.json');plan=json.loads(path.read_bytes());assert sha(path.read_bytes())==row['plan_sha256'];validate_plan(p,plan)
 assert register_assignment_witness(p,plan['value_registers'],allow_leaf_registers=True)==json.loads((PLAN_DIR/(name+'.witness.json')).read_bytes())
 assert sha((PLAN_DIR/(name+'.so')).read_bytes())==row['linked_sha256']
rng=random.Random(20261236);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028','\u2029','𐐷','\uffff']
cases=[b'',b'\0'*(1<<20),b'x'*(1<<20),('灯🧪'*149796).encode(),b'"\\\t\n'*128]
cases += [b'a'*pos+bytes([c])+b'z'*(15-pos) for pos in range(16) for c in range(128)]
cases += [''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,256))).encode() for _ in range(5000)]
with ExitStack() as stack:
 def load(raw,symbol):
  fd,_=_sealed_executable(raw);stack.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
  f=getattr(lib,symbol);f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64
  verify_loaded_symbols(fd,{symbol:f});return fd,f
 refs={'inline':load(INLINE.read_bytes(),'json_string_size'),'rust':load(REFERENCE.read_bytes(),'json_string_reference')}
 native={name:load((PLAN_DIR/(name+'.so')).read_bytes(),'json_string_size') for name in admission}
 for data in cases:
  src=ctypes.create_string_buffer(data);orig=src.raw
  want=refs['rust'][1](src,len(data));assert refs['inline'][1](src,len(data))==want
  for _,f in native.values():assert f(src,len(data))==want
  assert src.raw==orig
 for fd,f in native.values():verify_loaded_symbols(fd,{'json_string_size':f})
report={'schema':'hepta.runtime.audit.json-inline-selected-plan-actual.v1','core_sha256':p.sha256,'actual_cases':len(cases),
'actual_native_calls_per_plan':len(cases),'actual_original_writer_calls':len(cases),'exact_admission':admission,'scope':'stock checked explicit v5 plan; not general machine-refinement proof, not installed',
'production_activated':False}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
