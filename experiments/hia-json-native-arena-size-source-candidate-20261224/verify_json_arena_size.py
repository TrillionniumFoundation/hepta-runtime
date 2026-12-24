"""Actual stock HIA JSON decoder arena → native HIA compact size."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,struct,sys
CORE,SOURCE,REFERENCE,OUT=map(Path,sys.argv[1:5]);CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes,materialize
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());funcs={f['name']:f for f in p.as_dict()['functions']}
blocks={b['id']:b for b in funcs['json_arena_size']['blocks']}
assert blocks['header']['term']['else']['target']=='invalid' and blocks['base_check']['term']['else']['target']=='invalid'
assert blocks['body']['ops'][0]['attrs']=={'function':'row_cost'} and blocks['body']['term']['else']['target']=='invalid'
n,c,i,start,length,limit,acc,digit=z3.Ints('n c i start length limit acc digit')
proof=[]
def prove(name,cond):
 s=z3.Solver();s.add(cond);assert s.check()==z3.unsat,name;proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
domain=z3.And(n>=64,n<=1<<20,c>=1,64+56*c<=n,i>=0,i<c)
prove('complete_row_within_arena_extent',z3.And(domain,64+56*i+56>n))
prove('earlier_parent_row_within_arena_extent',z3.And(domain,start>=0,start<i,64+56*start+8>n))
prove('bounded_string_range_no_wrap',z3.And(n>=0,n<=1<<20,start>=0,start<=n,length>=0,length<=n-start,start+length>n))
for l in (1<<63,(1<<64)-1):
 prove('decimal_accumulator_stays_in_limit_'+str(l),z3.And(limit==l,acc>=0,digit>=0,digit<=9,acc<=(limit-digit)/10,acc*10+digit>limit))
prove('total_u64_no_wrap_before_guard',z3.And(acc>=0,acc<=(1<<32)-2,digit>=0,digit<=6*(1<<20)+2,acc+digit>=1<<64))
source_decoder=(CORE/'examples/hia_bootstrap/json_decode.hepta').read_bytes()
decoder=assemble_program(source_decoder)
dec_im=emit_program_machine(decoder,foreign_buffer_exports=(('f0',1<<20),))
dec_so=OUT/'decoder.so';compile_program_machine(dec_im,program=decoder,output=dec_so,kind='shared',linker='ld')
(OUT/'decoder.o').write_bytes(dec_im.object_bytes)
im=emit_program_machine(p,foreign_buffer_exports=(('json_arena_size',1<<20),));obj=OUT/'size.o';obj.write_bytes(im.object_bytes)
so=OUT/'size.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
assert sha(REFERENCE.read_bytes())=='111f346d0c61661fac942ff8c11a47beb7b837a3295976ca72c3325d191de681'
rng=random.Random(20261243);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028']
def rand(depth=0):
 k=rng.randrange(0,4 if depth>=4 else 6)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64)
 if k==3:return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,25)))
 if k==4:return [rand(depth+1) for _ in range(rng.randrange(0,4))]
 return {f'k{i} 灯\0':rand(depth+1) for i in range(rng.randrange(0,4))}
cases=[b'-0',b'0',b'18446744073709551615',b'-9223372036854775808',b' [ -0, 0, 1, null, false, true ] ',b'{"a":"\\u0000","b":"\\ud83e\\uddea"}']
values=[None,False,True,0,1,-1,-(1<<63),(1<<64)-1,'',{},[],{'x':['灯','é','\n',None]},[0]*255,'\0'*30000]
values += [rand() for _ in range(2000)]
for i,v in enumerate(values):cases.append(json.dumps(v,ensure_ascii=bool(i%2),indent=1 if i%3==0 else None).encode())
counts={'actual_hia_decoder_calls':0,'actual_independent_arena_validations':0,'actual_hia_arena_size_calls':0,'actual_original_rust_value_writer_calls':0,'actual_invalid_source_decoder_refusals':0,'actual_sizing_numeric_range_refusals':0}
with ExitStack() as stack:
 def load(blob):
  fd,_=_sealed_executable(blob);stack.callback(os.close,fd);assert os.pread(fd,len(blob)+1,0)==blob
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle);return fd,lib
 df,d=load(dec_so.read_bytes());sf,s=load(so.read_bytes());rf,r=load(REFERENCE.read_bytes())
 D=d.f0;D.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;D.restype=ctypes.c_uint64
 S=s.json_arena_size;S.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;S.restype=ctypes.c_uint64
 R=r.tree_reference;R.argtypes=[ctypes.c_void_p,ctypes.c_size_t];R.restype=ctypes.c_uint64
 verify_loaded_symbols(df,{'f0':D});verify_loaded_symbols(sf,{'json_arena_size':S});verify_loaded_symbols(rf,{'tree_reference':R})
 def decode(wire):
  size,workspace_size=arena_sizes(len(wire),4096,32)
  assert size<=1<<20 and workspace_size<=1<<20,(size,workspace_size)
  inp=ctypes.create_string_buffer(wire);original=inp.raw;out=ctypes.create_string_buffer(size);work=ctypes.create_string_buffer(workspace_size)
  struct.pack_into('<QQ',work,48,4096,32)
  status=D(inp,len(wire),out,size,work,workspace_size);counts['actual_hia_decoder_calls']+=1
  assert inp.raw==original and status>>32==0,status
  return status,out.raw[:status] if status<=size else b''
 def get_size(arena,wire):
  a=ctypes.create_string_buffer(arena);w=ctypes.create_string_buffer(wire);aa=a.raw;ww=w.raw
  got=S(a,len(arena),w,len(wire));counts['actual_hia_arena_size_calls']+=1
  assert a.raw==aa and w.raw==ww and got>>32==0
  return got
 maximum=0
 for wire in cases:
  status,arena=decode(wire);assert status==len(arena) and len(arena)>=64,(status,wire[:100])
  # Original independent arena validation is retained; actual size uses
  # the exact decoder bytes directly, not the materialized foreign object.
  materialize(arena,wire);counts['actual_independent_arena_validations']+=1
  expected_buf=ctypes.create_string_buffer(wire);want=R(expected_buf,len(wire));counts['actual_original_rust_value_writer_calls']+=1
  got=get_size(arena,wire);assert got==want,(wire[:100],got,want)
  maximum=max(maximum,len(arena))
 numeric_controls=[]
 for wire in (b'18446744073709551616',b'-9223372036854775809',b'[0, 999999999999999999999999999999]'):
  status,arena=decode(wire);assert status==len(arena) and len(arena)>=64;materialize(arena,wire);counts['actual_independent_arena_validations']+=1
  got=get_size(arena,wire);assert got==0xffffffff;counts['actual_sizing_numeric_range_refusals']+=1
  numeric_controls.append({'wire_sha256':sha(wire),'sizing_result':got,'original_decoder_accepted':True})
 source_controls=[]
 for wire in (b'{"a":1,"a":2}',b'{"a":1,"\\u0061":2}',b'1.5',b'1e4',b'[1,]',b'"\\ud800"',b'"\xff"',b'01'):
  status,arena=decode(wire);assert status in (0xffffffff,0xfffffffc) and not arena,(wire,status)
  counts['actual_invalid_source_decoder_refusals']+=1;source_controls.append({'wire_sha256':sha(wire),'actual_decoder_refusal':status,'downstream_invoked':False})
 verify_loaded_symbols(df,{'f0':D});verify_loaded_symbols(sf,{'json_arena_size':S})
report={'schema':'hepta.runtime.audit.actual-native-json-arena-size.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
'original_decoder_source_sha256':sha(source_decoder),'original_decoder_core_sha256':decoder.sha256,'decoder_object_sha256':sha(dec_im.object_bytes),'decoder_linked_sha256':sha(dec_so.read_bytes()),
'size_object_sha256':sha(im.object_bytes),'size_linked_sha256':sha(so.read_bytes()),'rust_ref_sha256':sha(REFERENCE.read_bytes()),
'counts':counts,'proof':proof,'max_actual_arena_bytes':maximum,'numeric_controls':numeric_controls,'original_decoder_refusals':source_controls,
'scope':'stock direct native HIA decoder emits arena; independent existing materialize range/tree validation retained before actual native HIA read-only sizer consumes exact arena+wire; integer-only original decoder, u64/i64 numeric range and -0.0 canonical size. No replacement of materializer admission, no owner/install.',
'production_activated':False,'installed_runtime_route':False,'whole_machine_isa_proved':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
