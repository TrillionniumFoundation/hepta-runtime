"""Exact Runtime serde Value compact size vs bounded typed HIA tree packet."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,struct,subprocess,sys
CORE,RUNTIME,SOURCE,DISPLAY_SOURCE,BYTE_SOURCE,RUSTC,DEPS,OUT=map(Path,sys.argv[1:9]);CORE=CORE.resolve();RUNTIME=RUNTIME.resolve();RUSTC=RUSTC.resolve();DEPS=DEPS.resolve();OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());f={x['name']:x for x in p.as_dict()['functions']}
for path,name in ((DISPLAY_SOURCE,'decimal_digits'),(BYTE_SOURCE,'encoded_byte_size')):
 old={x['name']:x for x in assemble_program(path.read_bytes()).as_dict()['functions']}
 assert f[name]==old[name]
width={'u64':64,'u32':32,'u8':8,'usize':64}
def ev(name,a):
 q=f[name];assert len(q['blocks'])==1;env={x['name']:v for x,v in zip(q['params'],a,strict=True)}
 for op in q['blocks'][0]['ops']:
  k=op['op'];out=op['out'][0];x=[env[v] for v in op['args']]
  if k=='const':v=z3.BitVecVal(op['attrs']['value'],width[out['type']])
  elif k=='bit.and':v=x[0]&x[1]
  elif k=='int.sub.wrap':v=x[0]-x[1]
  elif k=='int.add.wrap':v=x[0]+x[1]
  elif k=='int.shr.checked':assert x[1].as_long()<x[0].size();v=z3.LShR(*x)
  elif k=='compare.eq':v=x[0]==x[1]
  elif k=='compare.ge':v=z3.UGE(*x)
  elif k=='compare.lt':v=z3.ULT(*x)
  elif k=='select':v=z3.If(*x)
  elif k=='bool.and':v=z3.And(*x)
  elif k=='call':v=ev(op['attrs']['function'],x)
  else:raise ValueError(k)
  env[out['name']]=v
 return env[q['blocks'][0]['term']['values'][0]]
B=lambda v:z3.BitVecVal(v,64)
stack,flags,depth=z3.BitVecs('stack flags depth',64);low=stack&B(255);last=low==B(1)
proof=[]
def prove(name,c):
 s=z3.Solver();s.set(timeout=30000);s.add(c);assert s.check()==z3.unsat,name
 proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
prove('stack_consume_exact',ev('stack_consume',[stack])!=z3.If(last,z3.LShR(stack,8),stack-B(1)))
prove('flags_consume_exact',ev('flags_consume',[stack,flags])!=z3.If(last,z3.LShR(flags,1),flags))
prove('depth_consume_exact',ev('depth_consume',[stack,depth])!=z3.If(last,depth-B(1),depth))
prove('expects_key_object_and_even_remaining',ev('expects_key',[stack,flags])!=z3.And((flags&B(1))==B(1),(stack&B(1))==B(0)))
bits=z3.BitVec('bits',64);neg=z3.UGE(bits,B(1<<63))
m=z3.If(neg,B(0)-bits,bits)
prove('signed_size_exact_including_i64_min',ev('signed_size',[bits])!=ev('decimal_digits',[m])+z3.If(neg,B(1),B(0)))
# Stack push exact one additional byte and flag without loss at depth <8.
# Each fixed-depth obligation assumes the source's explicit bounded stack
# domain; active-frame structure is separately exercised by raw fixtures.
children,flag=z3.BitVecs('children flag',64)
for d in range(8):
 domain=z3.And(z3.ULT(stack,B(1<<(8*d))),z3.ULT(flags,B(1<<d)),z3.UGE(children,B(1)),z3.ULE(children,B(255)),z3.ULE(flag,B(1)))
 pushed=(stack<<8)|children;pf=(flags<<1)|flag
 prove('push_retains_previous_and_new_frame_d'+str(d),z3.And(domain,z3.Or(z3.LShR(pushed,8)!=stack,(pushed&B(255))!=children,z3.LShR(pf,1)!=flags,(pf&B(1))!=flag)))
n,i,length,total,cost=z3.Ints('n i length total cost')
prove('record_header_in_extent',z3.And(n>=0,n<=1<<20,i>=0,i<=n,n-i>=9,i+9>n))
prove('string_extent_advance',z3.And(n>=0,n<=1<<20,i>=0,i<=n,length>=0,length<=n-i,i+length>n))
prove('total_u64_no_wrap_before_u32_guard',z3.And(total>=0,total<=((1<<32)-2),cost>=0,cost<=6*(1<<20)+2,total+cost>=1<<64))
blocks={b['id']:b for b in f['json_tree_size']['blocks']}
assert blocks['read_record']['ops'][0]['op']=='buffer.load'
assert blocks['read_record']['ops'][3]['op']=='buffer.load.u64.le'
assert blocks['record_check']['term']['then']['target']=='read_record'
assert blocks['advance']['term']['else']['target']=='invalid'
assert blocks['array_value']['term']['else']['target']=='array_value_pushcheck'
assert blocks['object_value']['term']['else']['target']=='object_value_pushcheck'
# Actual independent reference is exact original Rust writer of parsed Value.
commit='85b924cbff58002735a45a6c1c91338e5e89731f';path='src/utils/json_size.rs'
raw=subprocess.check_output(['git','-C',str(RUNTIME),'show',commit+':'+path]);assert raw==(RUNTIME/path).read_bytes()
serde=DEPS/'libserde-118c52b665721634.rlib';serde_json=DEPS/'libserde_json-8849f628d43092a6.rlib'
assert sha(serde_json.read_bytes())=='7ca749603d0c4b13be281380ccabd789dc1f16771b40e0422c81bfb822bdf9a4'
assert sha(serde.read_bytes())=='d536a503f11129ba186aaf8ed93720e0f504a10586241b80ab2f9018d98ff301'
rs=OUT/'reference.rs';rs.write_bytes(raw+b'''
#[no_mangle]
pub unsafe extern "C" fn tree_reference(data:*const u8,n:usize)->usize {
 let v:serde_json::Value=serde_json::from_slice(std::slice::from_raw_parts(data,n)).unwrap();
 serialized_json_size(&v).unwrap()
}
''')
rust_so=OUT/'ref.so'
subprocess.run([str(RUSTC),'--crate-type','cdylib','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(DEPS),'--extern','serde='+str(serde),'--extern','serde_json='+str(serde_json),str(rs),'-o',str(rust_so)],check=True)
im=emit_program_machine(p,foreign_buffer_exports=(('json_tree_size',1<<20),));obj=OUT/'tree.o';obj.write_bytes(im.object_bytes)
so=OUT/'tree.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
def rec(tag,payload=0,tail=b''):return struct.pack('<BQ',tag,payload)+tail
def pack(v):
 if v is None:return rec(0)
 if v is False:return rec(1)
 if v is True:return rec(2)
 if isinstance(v,int):return rec(3 if v>=0 else 4,v&((1<<64)-1))
 if isinstance(v,str):
  b=v.encode();return rec(5,len(b),b)
 if isinstance(v,list):return rec(6,len(v),b''.join(map(pack,v)))
 if isinstance(v,dict):return rec(7,len(v),b''.join(pack(k)+pack(x) for k,x in v.items()))
 raise ValueError(type(v))
magic=b'HJSZ0002';rng=random.Random(20261238);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028']
def rand(depth=0):
 k=rng.randrange(0,5 if depth>=5 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64)
 if k==3:return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,30)))
 if k==4:return rng.choice([-1,0,1,9,10,99,100,-(1<<63),(1<<64)-1])
 if k==5:return [rand(depth+1) for _ in range(rng.randrange(0,5))]
 return {f'k{i} 灯\0':rand(depth+1) for i in range(rng.randrange(0,5))}
def pending_depth(d):
 v=0
 for _ in range(d):v=[v,1]
 return v
def last_depth(d):
 v=0
 for _ in range(d):v=[v]
 return v
cases=[None,False,True,0,1,-1,-(1<<63),(1<<64)-1,'',{'灯':'\0','a':[False,True,None,-1]},[],{},
       [0]*255,{str(i):i for i in range(127)},pending_depth(8),last_depth(100),'\0'*((1<<20)-17)]
cases += [rand() for _ in range(2000)]
# All cases obey valid UTF-8 and bounded active stack/per-container cardinality.
negatives={
 'short_magic':b'HJSZ', 'bad_magic':b'NOPE0002'+rec(0), 'unknown_float_tag':magic+rec(8),
 'null_payload_nonzero':magic+rec(0,1),'false_payload_nonzero':magic+rec(1,1),
 'truncated_record':magic+b'\0', 'truncated_string':magic+rec(5,4,b'x'),
 'array_over255':magic+rec(6,256),'object_over127':magic+rec(7,128),
 'missing_child':magic+rec(6,2,rec(0)), 'trailing_record':magic+rec(0)+rec(0),
 'wrong_key_type':magic+rec(7,1,rec(3,1)+rec(0)),
 'missing_object_value':magic+rec(7,1,pack('k')),
 'active_stack_over8':magic+pack(pending_depth(9)),
}
counts={'actual_original_rust_value_calls':0,'actual_hia_native_calls':0,'negative_refusals':0}
with ExitStack() as ex:
 def load(blob):
  fd,_=_sealed_executable(blob);ex.callback(os.close,fd);assert os.pread(fd,len(blob)+1,0)==blob
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);ex.callback(_ctypes.dlclose,lib._handle)
  return fd,lib
 fd,hia=load(so.read_bytes());rf,rust=load(rust_so.read_bytes())
 native=hia.json_tree_size;native.argtypes=[ctypes.c_void_p,ctypes.c_uint64];native.restype=ctypes.c_uint64
 ref=rust.tree_reference;ref.argtypes=[ctypes.c_void_p,ctypes.c_size_t];ref.restype=ctypes.c_size_t
 verify_loaded_symbols(fd,{'json_tree_size':native});verify_loaded_symbols(rf,{'tree_reference':ref})
 max_n=0
 for v in cases:
  packet=magic+pack(v);text=json.dumps(v,ensure_ascii=False,separators=(',',':')).encode()
  assert len(packet)<=1<<20;max_n=max(max_n,len(packet))
  inp=ctypes.create_string_buffer(packet);orig=inp.raw;jsonbuf=ctypes.create_string_buffer(text)
  expected=ref(jsonbuf,len(text));got=native(inp,len(packet))
  assert got==expected==len(text) and inp.raw==orig,(str(v)[:120],got,expected,len(text))
  counts['actual_original_rust_value_calls']+=1;counts['actual_hia_native_calls']+=1
 controls=[]
 for name,packet in negatives.items():
  inp=ctypes.create_string_buffer(packet);orig=inp.raw;got=native(inp,len(packet))
  assert got==0xffffffff and inp.raw==orig,(name,got)
  controls.append({'case':name,'packet_sha256':sha(packet),'actual_result':got,'input_unchanged':True});counts['negative_refusals']+=1
 # Explicitly distinguish the already-valid UTF-8 precondition from validation.
 invalid_utf8=magic+rec(5,1,b'\xff');raw_buf=ctypes.create_string_buffer(invalid_utf8)
 invalid_result=native(raw_buf,len(invalid_utf8));assert invalid_result==3
 verify_loaded_symbols(fd,{'json_tree_size':native})
report={'schema':'hepta.runtime.audit.typed-json-tree-size-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
'original_source_commit':commit,'original_writer_source_sha256':sha(raw),'serde_json_rlib_sha256':sha(serde_json.read_bytes()),
'exact_prior_helpers':['decimal_digits','encoded_byte_size'],'proof':proof,'counts':counts,'max_packet_bytes':max_n,
'negative_controls':controls,'invalid_utf8_actual_under_invalid_caller_precondition':invalid_result,
'actual_input_unchanged':True,'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'rust_reference_sha256':sha(rust_so.read_bytes()),
'scope':'typed preorder packet HJSZ0002, compact JSON Value sizing except floating point, valid UTF8 strings, max255 array children/127 object pairs/8 pending stack frames, no actual raw JSON parser',
'not_utf8_validation':True,'whole_machine_isa_proved':False,'installed_runtime_route':False,'production_activated':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
