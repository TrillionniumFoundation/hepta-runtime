"""Independent block symbolic equivalence of an explicitly inlined HIA source."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,sys
CORE,SOURCE,PREVIOUS,BASE_SO,REFERENCE,OUT=map(Path,sys.argv[1:7]);CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());prior=assemble_program(PREVIOUS.read_bytes())
nfs={f['name']:f for f in p.as_dict()['functions']};ofs={f['name']:f for f in prior.as_dict()['functions']}
assert set(nfs)=={'json_string_size'}
new=nfs['json_string_size'];old=ofs['json_string_size'];assert new['params']==old['params'] and new['returns']==old['returns'] and new['effects']==old['effects']
width={'u8':8,'u32':32,'u64':64,'usize':64,'readbuf':64}
def symbol(name,t):return z3.Bool(name) if t=='bool' else z3.BitVec(name,width[t])
def evalops(block,env,functions,buf_length,word,byte):
 env=dict(env)
 for o in block['ops']:
  k=o['op'];out=o['out'][0];a=[env[x] for x in o['args']];t=out['type']
  if k=='const':v=z3.BitVecVal(o['attrs']['value'],width[t])
  elif k=='compare.eq':v=a[0]==a[1]
  elif k=='compare.ne':v=a[0]!=a[1]
  elif k=='compare.lt':v=z3.ULT(*a)
  elif k=='compare.ge':v=z3.UGE(*a)
  elif k=='bool.or':v=z3.Or(*a)
  elif k=='select':v=z3.If(*a)
  elif k=='int.sub.wrap':v=a[0]-a[1]
  elif k=='int.add.wrap':v=a[0]+a[1]
  elif k=='int.mul.wrap':v=a[0]*a[1]
  elif k=='bit.not':v=~a[0]
  elif k=='bit.and':v=a[0]&a[1]
  elif k=='bit.or':v=a[0]|a[1]
  elif k=='bit.xor':v=a[0]^a[1]
  elif k=='int.shr.checked':assert z3.is_bv_value(z3.simplify(a[1])) and z3.simplify(a[1]).as_long()<a[0].size();v=z3.LShR(*a)
  elif k=='int.shl.checked':assert z3.is_bv_value(z3.simplify(a[1])) and z3.simplify(a[1]).as_long()<a[0].size();v=a[0]<<a[1]
  elif k=='int.cast':assert o['attrs']=={'mode':'wrap'};w=width[t];v=z3.Extract(w-1,0,a[0]) if w<a[0].size() else z3.ZeroExt(w-a[0].size(),a[0])
  elif k=='buffer.len':v=buf_length
  elif k=='buffer.load.u64.le':v=word
  elif k=='buffer.load':v=byte
  elif k=='call':
   f=functions[o['attrs']['function']];assert len(f['blocks'])==1 and set(f['effects'])<= {'trap'}
   b=f['blocks'][0];values=evalops(b,{q['name']:v for q,v in zip(f['params'],a,strict=True)},functions,buf_length,word,byte)
   v=values[b['term']['values'][0]]
  else:raise ValueError(k)
  env[out['name']]=z3.simplify(v)
 return env
def term_values(term,env):
 if term['op']=='branch':return ('branch',term['then']['target'],term['else']['target']),[env[term['cond']]]+[env[v] for x in ('then','else') for v in term[x]['args']]
 if term['op']=='jump':return ('jump',term['target']),[env[v] for v in term['args']]
 return ('ret',),[env[v] for v in term['values']]
proof=[]
for nb,ob in zip(new['blocks'],old['blocks'],strict=True):
 assert nb['id']==ob['id'] and nb['params']==ob['params']
 env={q['name']:symbol(nb['id']+'_'+q['name'],q['type']) for q in nb['params']}
 n=z3.BitVec(nb['id']+'_buf_len',64);word=z3.BitVec(nb['id']+'_word',64);byte=z3.BitVec(nb['id']+'_byte',8)
 # Each actual memory read/load operation must be the same in both blocks.
 mem=lambda b:[(x['op'],x['args']) for x in b['ops'] if x['op'].startswith('buffer.')]
 assert mem(nb)==mem(ob)
 ov=evalops(ob,env,ofs,n,word,byte);nv=evalops(nb,env,nfs,n,word,byte)
 ot,oa=term_values(ob['term'],ov);nt,na=term_values(nb['term'],nv)
 assert nt==ot and len(na)==len(oa)
 s=z3.Solver();s.set(timeout=30000);s.add(z3.Or(*[a!=b for a,b in zip(oa,na)]));assert s.check()==z3.unsat,nb['id']
 proof.append({'block':nb['id'],'result':'unsat','exit_values':len(na),'smt_sha256':sha(s.to_smt2().encode())})
assert not any(op['op']=='call' for b in new['blocks'] for op in b['ops'])
assert sha(BASE_SO.read_bytes())=='2f2637d4fa3fcd3e26add05e548d7aa24671c516052087937e9e823ee0bacdf2'
assert sha(REFERENCE.read_bytes())=='3f1eccdf39b2122261e3e90eca330773d29189957c50920a6089b44dde2d3725'
im=emit_program_machine(p,foreign_buffer_exports=(('json_string_size',1<<20),))
obj=OUT/'inline.o';obj.write_bytes(im.object_bytes);so=OUT/'inline.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
rng=random.Random(20261236);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028','\u2029','𐐷','\uffff']
cases=[b'',b'\0'*(1<<20),b'x'*(1<<20),('灯🧪'*149796).encode(),b'"\\\t\n'*128]
cases += [b'a'*pos+bytes([c])+b'z'*(15-pos) for pos in range(16) for c in range(128)]
cases += [''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,256))).encode() for _ in range(5000)]
with ExitStack() as stack:
 def load(raw):
  fd,_=_sealed_executable(raw);stack.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle);return fd,lib
 fd,nat=load(so.read_bytes());bd,base_lib=load(BASE_SO.read_bytes());rd,rust=load(REFERENCE.read_bytes())
 native=nat.json_string_size;base_fn=base_lib.json_string_size;ref=rust.json_string_reference
 for f in (native,base_fn,ref):f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64
 verify_loaded_symbols(fd,{'json_string_size':native});verify_loaded_symbols(bd,{'json_string_size':base_fn});verify_loaded_symbols(rd,{'json_string_reference':ref})
 for data in cases:
  buf=ctypes.create_string_buffer(data);original=buf.raw
  assert native(buf,len(data))==base_fn(buf,len(data))==ref(buf,len(data)) and buf.raw==original
 verify_loaded_symbols(fd,{'json_string_size':native})
report={'schema':'hepta.runtime.audit.json-word-inline-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,'prior_source_sha256':sha(PREVIOUS.read_bytes()),'prior_core_sha256':prior.sha256,
'proof':proof,'exact_memory_operations_per_block':True,'source_call_count':0,'actual_inline_native_calls':len(cases),'actual_prior_native_calls':len(cases),'actual_original_serde_writer_calls':len(cases),
'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'scope':'same checked shift and memory load operations, local pure helper expansion/SAT exact block transition comparison and finite differential; no whole-machine proof or installed route',
'production_activated':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
