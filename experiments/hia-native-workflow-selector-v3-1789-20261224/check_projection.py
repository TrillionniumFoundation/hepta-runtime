"""Replay the original corpus through the new actual native selection projection."""
from pathlib import Path
import sys,hashlib,ctypes,os,json,importlib.util
CORE,D=map(Path,sys.argv[1:3]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from native_projection import Projection
sha=lambda x:hashlib.sha256(x).hexdigest()
proto=json.loads((D/'PROTOCOL.json').read_bytes());p=assemble_program((D/'profile_mask.hepta').read_bytes())
assert p.sha256==proto['core_sha256'] and emit_program_machine(p).object_bytes==(D/'selector.o').read_bytes()
raw=(D/'selector.so').read_bytes();fd,_=_sealed_executable(raw);lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);f=lib.profile_mask;f.argtypes=[ctypes.c_uint64]*4;f.restype=ctypes.c_uint64;verify_loaded_symbols(fd,{'profile_mask':f});assert os.pread(fd,len(raw)+1,0)==raw
calls=0
def query(*args):
 global calls
 calls+=1
 return f(*args)
project=Projection(D/'MANIFEST.json',D/'PROTOCOL.json',query)
spec=importlib.util.spec_from_file_location('previous',D/'catalogue.py');prev=importlib.util.module_from_spec(spec);spec.loader.exec_module(prev);manifest=json.loads((D/'MANIFEST.json').read_bytes())
for n,shift,w in proto['packed_limits']:assert all(row['limits'].get(n,0)<(1<<w)-1 for row in manifest['profiles'])
results=[]
def check(a):
 before=calls;got=project.query(*a);want=prev.query(manifest,*a);assert got==want,a
 results.append({'args':a,'native_calls':calls-before,'result_profile_ids':None if got is None else [p['profile'] for p in got['profiles']]})
for r in json.loads((D/'ACTUAL.json').read_bytes())['actual_queries']:
 if 'invalid' not in r:check([r[k] for k in ['purpose','target','scope','requires','limits']])
first=manifest['profiles'][0];base=[first['purpose'],first['target'],first['scope']]
for n,shift,w in proto['packed_limits']:
 for value in [(1<<w)-1,1<<w,1<<128]:check(base+[[],{n:value}])
for req,lim in [('bad',{}),(['unknown-token'],{}),([1],{}),(['x','x'],{}),([],{'operations':True}),([],{'operations':0}),([],{'operations':-1}),([],{'unknown':1}),([],{'operations':1.0}),([],[])]:
 check(base+[req,lim])
# Explicit target/scope cross-check: Windows diagnostic cannot become native OS support.
for target in proto['targets']:
 for scope in ['physical','production','installed','source_local_observed','source_emulated_observed','source_linux_ms_abi_observed']:
  for purpose in proto['purposes']:check([purpose,target,scope,[],{}])
verify_loaded_symbols(fd,{'profile_mask':f});assert os.pread(fd,len(raw)+1,0)==raw
report={'schema':'hepta.detached.native-profile-projection-replay.v2','calls':calls,'cases':len(results),'source_core_sha256':p.sha256,'native_object_sha256':sha((D/'selector.o').read_bytes()),'results':results,'registered_or_installed':False}
(D/'PROJECTION.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print({k:v for k,v in report.items() if k!='results'})
