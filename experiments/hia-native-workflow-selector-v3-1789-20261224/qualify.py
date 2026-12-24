"""Actual detached HIA-native profile selection, prior offline query only as oracle."""
from pathlib import Path
import ctypes,hashlib,importlib.util,json,os,random,sys
import z3
CORE,D=map(Path,sys.argv[1:3]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_runtime import execute_program
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest();MASK=(1<<64)-1
raw=(D/'MANIFEST.json').read_bytes();m=json.loads(raw);protocol=json.loads((D/'PROTOCOL.json').read_bytes());assert protocol['manifest_sha256']==sha(raw)
spec=importlib.util.spec_from_file_location('previous',D/'catalogue.py');prev=importlib.util.module_from_spec(spec);spec.loader.exec_module(prev)
p=assemble_program((D/'profile_mask.hepta').read_bytes());assert p.sha256==protocol['core_sha256'] and emit_program_machine(p).object_bytes==(D/'selector.o').read_bytes()
binary=(D/'selector.so').read_bytes();fd,_=_sealed_executable(binary);assert os.pread(fd,len(binary)+1,0)==binary;lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);f=lib.profile_mask;f.argtypes=[ctypes.c_uint64]*4;f.restype=ctypes.c_uint64;verify_loaded_symbols(fd,{'profile_mask':f})
profiles=m['profiles'];targets=protocol['targets'];purposes=protocol['purposes'];scopes=protocol['scopes'];tokens=protocol['tokens'];fields=protocol['packed_limits'];native=vm=0;results=[]
def meta(target,purpose,scope):return targets.index(target)+1|((purposes.index(purpose)+1)<<8)|((scopes.index(scope)+1)<<16)
def lim(v):return sum(v.get(name,0)<<shift for name,shift,width in fields)
def check(target,purpose,scope,requires,limits,checkvm=False):
 global native,vm
 caps=sum(1<<tokens.index(k) for k in requires);inputs=(meta(target,purpose,scope),caps&MASK,caps>>64,lim(limits));got=f(*inputs);native+=1
 oracle=prev.query(m,purpose,target,scope,requires,limits)
 expected=MASK if oracle is None else sum(1<<i for i,p in enumerate(profiles) if p in oracle['profiles']);assert got==expected,(target,purpose,scope,requires,limits,got,expected)
 if checkvm:
  result=execute_program(p,'profile_mask',inputs);assert result['status']=='returned' and result['result']==got;vm+=1
 results.append({'inputs':inputs,'actual_mask':got,'expected':expected,'purpose':purpose,'target':target,'scope':scope,'requires':requires,'limits':limits})
 return got
for target in targets:
 for purpose in purposes:
  for scope in scopes:check(target,purpose,scope,[],{},True)
for prof in profiles:
 t,pu,sc=prof['target'],prof['purpose'],prof['scope'];req=prof['capabilities'];limits=prof['limits'];check(t,pu,sc,req,limits,True)
 for name,shift,width in fields:
  if name in limits:
   for val in (1,limits[name],limits[name]+1):
    if val<1<<width:check(t,pu,sc,req,{name:val},True)
 for tok in tokens:check(t,pu,sc,[tok],{},False)
rng=random.Random(202612242100)
for i in range(1024):
 t=rng.choice(targets);pu=rng.choice(purposes);sc=rng.choice(scopes);req=rng.sample(tokens,rng.randrange(0,min(8,len(tokens))+1));limits={}
 for name,shift,width in fields:
  if rng.randrange(4)==0:limits[name]=rng.randrange(1,1<<width)
 check(t,pu,sc,req,limits,i<48)
invalid=[(0,0,0,0),(1<<24,0,0,0),(1|(1<<8)|(1<<16),0,1<<(len(tokens)-64),0),(1|(1<<8)|(1<<16),0,0,1<<47),(255,0,0,0)]
for a,b,c,d in invalid:assert f(a,b,c,d)==MASK;native+=1;results.append({'inputs':[a,b,c,d],'actual_mask':MASK,'invalid':True})
# Independent mathematical pack/extract isolation, all values in exact field bounds.
v=[z3.BitVec('v'+str(i),64) for i in range(len(fields))];packed=z3.BitVecVal(0,64);bounds=[]
for x,(_,shift,width) in zip(v,fields):packed=packed|(x<<shift);bounds.append(z3.ULE(x,(1<<width)-1))
proofs=[]
for x,(name,shift,width) in zip(v,fields):
 s=z3.Solver();s.add(*bounds,(z3.LShR(packed,shift)&((1<<width)-1))!=x);assert s.check()==z3.unsat;proofs.append({'field':name,'query_sha256':sha(s.to_smt2().encode())})
# Independent all-input two-word split and recombine lemma.
w=z3.BitVec('capability_bitmask',128); low=z3.Extract(63,0,w); high=z3.Extract(127,64,w)
solver=z3.Solver();solver.add(z3.Concat(high,low)!=w);assert solver.check()==z3.unsat
proofs.append({'field':'capability_words','query_sha256':sha(solver.to_smt2().encode())})
verify_loaded_symbols(fd,{'profile_mask':f});assert os.pread(fd,len(binary)+1,0)==binary
out={'schema':'hepta.runtime.audit.native-workflow-selector-check.v2','exact_manifest_sha256':sha(raw),'actual_profile_count':len(profiles),'actual_native_queries':native,'actual_stock_vm_queries':vm,'actual_empty_profiles':sum(r['actual_mask']==0 for r in results),'actual_refusals':sum(r['actual_mask']==MASK for r in results),'actual_pack_proofs':proofs,'exact_source_core_sha256':p.sha256,'exact_native_object_sha256':sha((D/'selector.o').read_bytes()),'actual_queries':results,'actual_capability_tokens':len(tokens),'actual_high_word_queries':sum(r['inputs'][2]!=0 for r in results),'actual_registered_or_installed':False,'scope':'exact detached finite manifest native profile-mask selection; actual native and stock VM, independent prior query oracle. Packed-field arithmetic proofs only, no general native machine refinement, default, authorization or installed MCP.'}
(D/'ACTUAL.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in out.items() if k!='actual_queries'},sort_keys=True))
