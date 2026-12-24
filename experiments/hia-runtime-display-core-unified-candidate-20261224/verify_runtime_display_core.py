"""Coherent direct HIA display computation; no Runtime route is activated."""
from contextlib import ExitStack
from pathlib import Path
import ctypes,_ctypes,hashlib,json,os,random,subprocess,sys
CORE,SOURCE,DISPLAY_SOURCE,INDEX_SOURCE,WINDOW_SOURCE,DISPLAY_REF,INDEX_REF,WINDOW_SO,OUT=map(Path,sys.argv[1:10])
CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());doc=p.as_dict()
deps=[assemble_program(x.read_bytes()).as_dict() for x in (DISPLAY_SOURCE,INDEX_SOURCE,WINDOW_SOURCE)]
expected={f['name']:f for d in deps for f in d['functions']}
assert len(expected)==sum(len(d['functions']) for d in deps)==23
assert {f['name']:f for f in doc['functions']}==expected
manifest=tuple((n,1<<20) for n in ('line_hash_bytes','line_id_render','display_render_line'))
a=emit_program_aarch64_direct(p,foreign_buffer_exports=manifest)
x=emit_program_machine(p,foreign_buffer_exports=manifest)
(OUT/'unified.aarch64.o').write_bytes(a.object_bytes);(OUT/'unified.x64.o').write_bytes(x.object_bytes)
so=OUT/'unified.so';compile_program_machine(x,program=p,output=so,kind='shared',linker='ld')
assert int.from_bytes(a.object_bytes[18:20],'little')==183 and int.from_bytes(x.object_bytes[18:20],'little')==62
# Observe existing stock explicit nominal+foreign selection refusal, never
# change the checker or treat incidental helper symbols as public tools.
intended=set(['line_hash_bytes','line_id_render','display_render_line','line_id_byte_length','line_id_char']+[f['name'] for d in deps[1:] for f in d['functions']])
lines=SOURCE.read_text().splitlines();nominal='\n'.join([lines[0],'exports('+','.join(sorted(intended))+')']+lines[1:])+'\n'
try:
 q=assemble_program(nominal.encode())
 try:emit_program_machine(q,foreign_buffer_exports=manifest)
 except Exception as e:refusal={'stage':'emit','type':type(e).__name__,'detail':str(e)}
 else:raise AssertionError('unexpectedly admitted nominal plus foreign manifest')
except AssertionError:raise
except Exception as e:refusal={'stage':'assembly','type':type(e).__name__,'detail':str(e)}
exports={l.split()[-1] for l in subprocess.check_output(['nm','-D','--defined-only',str(so)],text=True).splitlines() if l.split()}
assert exports==set(expected)
assert intended<exports
assert sha(DISPLAY_REF.read_bytes())=='bbb2330f6b63d0327634665187c0557fd3f46d93ecee100c5f4de0c074908b76'
assert sha(INDEX_REF.read_bytes())=='d570ee7d9bc46226881369c583641d88a0e9f07f809243291d6747eecb23434d'
assert sha(WINDOW_SO.read_bytes())=='2c4d9dd3dc5fed66eed368b95abb6693126aabf00cf77e340ff4e181f3d415d0'
U=ctypes.c_uint64;I=ctypes.c_int64;P=ctypes.c_void_p;U32=ctypes.c_uint32
rng=random.Random(20261232)
counts={'display_original_rust_calls':0,'display_native_calls':0,'line_id_native_calls':0,'hash_native_calls':0,'index_native_calls':0,'index_original_rust_calls':0,'window_native_calls':0,'window_prior_native_calls':0,'insufficient_no_writes':0}
with ExitStack() as stack:
 def load(blob):
  fd,_=_sealed_executable(blob);stack.callback(os.close,fd);assert os.pread(fd,len(blob)+1,0)==blob
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
  return fd,lib
 fd,core=load(so.read_bytes());df,dispref=load(DISPLAY_REF.read_bytes());rf,idxref=load(INDEX_REF.read_bytes());wf,prior=load(WINDOW_SO.read_bytes())
 render=core.display_render_line;line_id=core.line_id_render;hash_fn=core.line_hash_bytes
 for f in (render,line_id):f.argtypes=[U,P,U,P,U];f.restype=U
 hash_fn.argtypes=[P,U];hash_fn.restype=U
 reference=dispref.display_reference;reference.argtypes=[U,P,ctypes.c_size_t,P,ctypes.c_size_t];reference.restype=ctypes.c_size_t
 verify_loaded_symbols(df,{'display_reference':reference})
 selected={'display_render_line':render,'line_id_render':line_id,'line_hash_bytes':hash_fn}
 for k in ('strict','clamped'):
  for s in ('status','value'):
   n=k+'_'+s;f=getattr(core,n);f.argtypes=[I,U];f.restype=U32 if s=='status' else U;selected[n]=f
  ref=getattr(idxref,k+'_reference');ref.argtypes=[I,U,ctypes.POINTER(U)];ref.restype=U32
 verify_loaded_symbols(rf,{k+'_reference':getattr(idxref,k+'_reference') for k in ('strict','clamped')})
 names=[f['name'] for f in deps[-1]['functions']]
 for n in names:
  f=getattr(core,n);old=getattr(prior,n);types=[U,U,I] if n.startswith('range_') else [U,U]
  for g in (f,old):g.argtypes=types;g.restype=U
  selected[n]=f
 verify_loaded_symbols(wf,{n:getattr(prior,n) for n in names});verify_loaded_symbols(fd,selected)
 alphabet=['a','灯','🧪','\r','\n','\0','|','é']
 for _ in range(2048):
  i=rng.getrandbits(64);content=''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,59))).encode()
  src=ctypes.create_string_buffer(content);original=src.raw;refout=ctypes.create_string_buffer(len(content)+24)
  n=reference(i,src,len(content),refout,len(refout));counts['display_original_rust_calls']+=1;want=refout.raw[:n];prefix=want.split(b'|',1)[0]
  h=hash_fn(src,len(content));assert h==int(prefix.rsplit(b':',1)[1],16);counts['hash_native_calls']+=1
  for f,expected_bytes,key in ((render,want,'display_native_calls'),(line_id,prefix,'line_id_native_calls')):
   for cap in (len(expected_bytes)-1,len(expected_bytes),len(expected_bytes)+5):
    marker=b'\xaa'*(cap+6);out=ctypes.create_string_buffer(marker,len(marker));ret=f(i,src,len(content),ctypes.addressof(out)+3,cap);counts[key]+=1
    if cap<len(expected_bytes):assert ret==0 and out.raw==marker;counts['insufficient_no_writes']+=1
    else:assert ret==len(expected_bytes) and out.raw[:3]==marker[:3] and out.raw[3:3+ret]==expected_bytes and out.raw[3+ret:]==marker[3+ret:]
   assert src.raw==original
  index=rng.randrange(-(1<<63),1<<63);total=rng.getrandbits(64)
  for k in ('strict','clamped'):
   value=U();status=getattr(idxref,k+'_reference')(index,total,ctypes.byref(value));counts['index_original_rust_calls']+=1
   assert selected[k+'_status'](index,total)==status and selected[k+'_value'](index,total)==value.value;counts['index_native_calls']+=2
  start=rng.getrandbits(64);end=rng.randrange(-(1<<63),1<<63);max_lines=rng.getrandbits(64)
  for n in names:
   args=(total,start,end) if n.startswith('range_') else (total,max_lines)
   assert selected[n](*args)==getattr(prior,n)(*args);counts['window_native_calls']+=1;counts['window_prior_native_calls']+=1
 verify_loaded_symbols(fd,selected)
report={'schema':'hepta.runtime.audit.unified-display-core-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
'exact_prior_core_function_bodies':len(expected),'counts':counts,'x64_object_sha256':sha(x.object_bytes),'x64_linked_sha256':sha(so.read_bytes()),'aarch64_object_sha256':sha(a.object_bytes),
'aarch64_executed':False,'actual_x64_exports':sorted(exports),'intended_candidate_exports':sorted(intended),'incidental_helper_exports':sorted(exports-intended),'nominal_plus_foreign_rejected':refusal,
'public_export_contract_complete':False,'installed_runtime_route':False,'production_activated':False,'actual_file_edits':False,'whole_machine_isa_proved':False}
(OUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
