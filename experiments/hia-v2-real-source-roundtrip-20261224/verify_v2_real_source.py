""""Actual nontrivial v2 authoring compression and canonical machine identity."""
from pathlib import Path
from contextlib import ExitStack
from collections import Counter
import base64,ctypes,_ctypes,hashlib,json,os,random,re,sys
CORE,V1,V2,CRLF,OUT=map(Path,sys.argv[1:6]);CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
from hepta.hia_agent_assembly import assemble_program,canonicalize_assembly,HIAAssemblyRejected
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
raw1=V1.read_bytes();raw2=V2.read_bytes();raw3=base64.b64decode(CRLF.read_bytes()) if CRLF.suffix==".b64" else CRLF.read_bytes()
p1=assemble_program(raw1);assert p1.sha256=='ad97b8edcd7b5d4032f148b7c416e0e51d19b8bef9f026d4e9a4c0c8bc49882a'
def check_span(raw,span):
 a,b=span['byte_start'],span['byte_end'];assert 0<=a<b<=len(raw)
 raw[a:b].decode('utf-8')
 for off,k1,k2 in ((a,'line','column'),(b,'end_line','end_column')):
  prefix=raw[:off].decode('utf-8')
  assert prefix.count('\n')+1==span[k1]
  assert len(prefix.rsplit('\n',1)[-1])+1==span[k2]
variants={}
manifest=(('json_string_size',1<<20),)
x1=emit_program_machine(p1,foreign_buffer_exports=manifest);a1=emit_program_aarch64_direct(p1,foreign_buffer_exports=manifest)
assert sha(x1.object_bytes)=='5c5179f0deb8da84cdbd685c253f3a5c39f0a8cd920c73507a40fe5a7977f0a2'
for name,raw in [('v2',raw2),('v2_utf8_crlf',raw3)]:
 m=canonicalize_assembly(raw,source_name=name+'.hepta',include_provenance=True)
 canonical=m['source'].encode();assert canonical==raw1 and m['core_sha256']==p1.sha256 and m['canonical_core_bytes_equal']
 map_=m['normalization_provenance'];assert map_['complete'] and not map_['mapping_grants_admission']
 assert map_['source_sha256']==sha(raw) and map_['canonical_source_sha256']==sha(raw1)
 paths=set();counts=Counter()
 for node in map_['nodes']:
  path=node['path'];assert path not in paths;paths.add(path)
  check_span(raw,node['source']);check_span(canonical,node['canonical'])
  counts[node['source']['kind']]+=1
  if 'source_origin' in node:check_span(raw,node['source_origin'])
 assert len(paths)==map_['node_count']
 p=assemble_program(raw);assert p.canonical_bytes==p1.canonical_bytes
 x=emit_program_machine(p,foreign_buffer_exports=manifest);a=emit_program_aarch64_direct(p,foreign_buffer_exports=manifest)
 assert x.object_bytes==x1.object_bytes and a.object_bytes==a1.object_bytes
 variants[name]={'source_sha256':sha(raw),'source_bytes':len(raw),'canonical_source_sha256':sha(canonical),'actual_source_map_nodes':len(paths),
 'actual_source_map_sha256':map_['source_map_sha256'],'actual_canonical_map_sha256':map_['canonical_source_map_sha256'],
 'source_map_kinds':dict(sorted(counts.items())),'raw_spans_verified':True,'x64_object_sha256':sha(x.object_bytes),'aarch64_object_sha256':sha(a.object_bytes),'canonical_core_identical':True}
# Actual strict grammar refusals without new features or modes.
bad={'v1_with_v2_shorthand':raw2.replace(b'hia-asm.v2',b'hia-asm.v1',1),
     'nonentry_copy':re.sub(rb'block wide_body\([^)]*\)',b'block wide_body(*)',raw2,count=1)}
refusals=[]
for name,raw in bad.items():
 try:assemble_program(raw)
 except HIAAssemblyRejected as e:refusals.append({'name':name,'type':type(e).__name__,'detail':str(e)})
 else:raise AssertionError(name)
# Fresh actual native ELF from v2 admitted Core. Same bytes do not substitute
# for execution in this receipt.
p2=assemble_program(raw2);x2=emit_program_machine(p2,foreign_buffer_exports=manifest)
so=OUT/'v2.so';compile_program_machine(x2,program=p2,output=so,kind='shared',linker='ld')
rng=random.Random(20261237);bset=[chr(i) for i in range(128)]+['灯','🧪','é']
with ExitStack() as stack:
 raw=so.read_bytes();fd,_=_sealed_executable(raw);stack.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
 lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
 f=lib.json_string_size;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64
 verify_loaded_symbols(fd,{'json_string_size':f})
 for _ in range(512):
  data=''.join(rng.choice(bset) for _ in range(rng.randrange(0,100))).encode();s=ctypes.create_string_buffer(data);before=s.raw
  want=2+sum(2 if b in (8,9,10,12,13,34,92) else 6 if b<32 else 1 for b in data)
  assert f(s,len(data))==want and s.raw==before
 verify_loaded_symbols(fd,{'json_string_size':f})
report={'schema':'hepta.audit.hia-v2-real-source-roundtrip.v1','core_sha256':p1.sha256,'canonical_v1_source_sha256':sha(raw1),
'canonical_v1_bytes':len(raw1),'variants':variants,'refusals':refusals,'actual_native_x64_calls_from_v2_core':512,'actual_native_x64_linked_sha256':sha(so.read_bytes()),
'front_end_scope':'current hosted v2 parser and exact canonical v1 core. B3 input remains canonical v1. No change to grammar or backend.',
'aarch64_executed':False,'production_activated':False,'installed_runtime_route':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
