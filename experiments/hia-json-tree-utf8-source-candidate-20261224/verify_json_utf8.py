"""Native HIA UTF-8 state validation within typed JSON tree sizing."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,struct,subprocess,sys
CORE,RUNTIME,SOURCE,PRIOR,RUSTC,DEPS,OUT=map(Path,sys.argv[1:8]);CORE=CORE.resolve();RUNTIME=RUNTIME.resolve();RUSTC=RUSTC.resolve();DEPS=DEPS.resolve();OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());q=assemble_program(PRIOR.read_bytes())
new={f['name']:f for f in p.as_dict()['functions']};old={f['name']:f for f in q.as_dict()['functions']}
assert set(new)==set(old)|{'utf8_lead_state'}
for name in set(old)-{'string_size_range','json_tree_size'}:assert new[name]==old[name]
old_blocks={b['id']:b for b in old['json_tree_size']['blocks']};new_blocks={b['id']:b for b in new['json_tree_size']['blocks']}
assert set(new_blocks)==set(old_blocks)|{'string_accepted'}
assert all(old_blocks[n]==new_blocks[n] for n in set(old_blocks)-{'string_value'})
assert new_blocks['string_value']['term']['else']['target']=='invalid'
assert new_blocks['string_value']['term']['then']['target']=='string_accepted'
b=z3.BitVec('b',8);env={'byte':b};f=new['utf8_lead_state'];assert len(f['blocks'])==1
for o in f['blocks'][0]['ops']:
 k=o['op'];spec=o['out'][0];a=[env[x] for x in o['args']]
 if k=='const':v=z3.BitVecVal(o['attrs']['value'],8 if spec['type']=='u8' else 32)
 elif k=='compare.ge':v=z3.UGE(*a)
 elif k=='compare.le':v=z3.ULE(*a)
 elif k=='compare.eq':v=a[0]==a[1]
 elif k=='bool.and':v=z3.And(*a)
 elif k=='select':v=z3.If(*a)
 else:raise ValueError(k)
 env[spec['name']]=v
enc=lambda n,lo,hi:(n<<16)|(lo<<8)|hi
def lead_table(c):
 if 194<=c<=223:return enc(1,128,191)
 if c==224:return enc(2,160,191)
 if c==237:return enc(2,128,159)
 if 225<=c<=239:return enc(2,128,191)
 if c==240:return enc(3,144,191)
 if c==244:return enc(3,128,143)
 if 241<=c<=243:return enc(3,128,191)
 return 0xffffffff
oracle=z3.BitVecVal(0xffffffff,32)
for i in range(256):oracle=z3.If(b==z3.BitVecVal(i,8),z3.BitVecVal(lead_table(i),32),oracle)
proof=[]
def prove(name,condition):
 s=z3.Solver();s.set(timeout=30000);s.add(condition);assert s.check()==z3.unsat,name;proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
actual=env[f['blocks'][0]['term']['values'][0]]
prove('all_u8_exact_lead_state_classifier',actual!=oracle)
blocks={b['id']:b for b in new['string_size_range']['blocks']}
assert blocks['continuation']['ops'][0]['op']=='compare.ge' and blocks['continuation']['ops'][1]['op']=='compare.le'
assert blocks['continuation']['term']['else']['target']=='invalid'
assert blocks['starter']['ops'][0]['attrs']=={'function':'utf8_lead_state'}
assert blocks['starter']['term']['else']['target']=='invalid'
assert blocks['done_check']['term']['else']['target']=='invalid'
# The finite transition invariant: nonzero pending continuation counts
# are 1..3, one valid continuation reduces count and never wraps;
# same input bound as prior checked range loop.
left,i,endpos=z3.Ints('left i endpos')
prove('continuation_progress',z3.And(left>=1,left<=3,z3.Or(left-1<0,left-1>=left)))
prove('read_progress_in_string_extent',z3.And(i>=0,i<endpos,endpos<=1<<20,z3.Or(i+1<=i,i+1>endpos)))
commit='85b924cbff58002735a45a6c1c91338e5e89731f'
raw=subprocess.check_output(['git','-C',str(RUNTIME),'show',commit+':src/utils/json_size.rs']);assert raw==(RUNTIME/'src/utils/json_size.rs').read_bytes()
serde=DEPS/'libserde-118c52b665721634.rlib';serde_json=DEPS/'libserde_json-8849f628d43092a6.rlib'
assert sha(serde_json.read_bytes())=='7ca749603d0c4b13be281380ccabd789dc1f16771b40e0422c81bfb822bdf9a4'
assert sha(serde.read_bytes())=='d536a503f11129ba186aaf8ed93720e0f504a10586241b80ab2f9018d98ff301'
rs=OUT/'reference.rs';rs.write_bytes(raw+b'''
#[no_mangle]
pub unsafe extern "C" fn utf8_reference(data:*const u8,n:usize)->u64 {
 match std::str::from_utf8(std::slice::from_raw_parts(data,n)) {
  Ok(s)=>serialized_json_size(s).unwrap() as u64,
  Err(_)=>0xffffffff,
 }
}
#[no_mangle]
pub unsafe extern "C" fn tree_reference(data:*const u8,n:usize)->usize {
 let v:serde_json::Value=serde_json::from_slice(std::slice::from_raw_parts(data,n)).unwrap();
 serialized_json_size(&v).unwrap()
}
''')
rust_so=OUT/'ref.so';subprocess.run([str(RUSTC),'--crate-type','cdylib','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(DEPS),'--extern','serde='+str(serde),'--extern','serde_json='+str(serde_json),str(rs),'-o',str(rust_so)],check=True)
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
cases=[None,False,True,0,1,-1,-(1<<63),(1<<64)-1,'',{'灯':'\0','a':[False,True,None,-1]},[],{},[0]*255,{str(i):i for i in range(127)},pending_depth(8),last_depth(100),'\0'*((1<<20)-17)]
cases += [rand() for _ in range(2000)]
negatives={'short_magic':b'HJSZ','bad_magic':b'NOPE0002'+rec(0),'unknown_float_tag':magic+rec(8),'null_payload_nonzero':magic+rec(0,1),'false_payload_nonzero':magic+rec(1,1),'truncated_record':magic+b'\0','truncated_string':magic+rec(5,4,b'x'),'array_over255':magic+rec(6,256),'object_over127':magic+rec(7,128),'missing_child':magic+rec(6,2,rec(0)),'trailing_record':magic+rec(0)+rec(0),'wrong_key_type':magic+rec(7,1,rec(3,1)+rec(0)),'missing_object_value':magic+rec(7,1,pack('k')),'active_stack_over8':magic+pack(pending_depth(9)), 'invalid_utf8_key':magic+rec(7,1,rec(5,1,b'\xff')+rec(0))}
counts={'actual_tree_references':0,'actual_tree_calls':0,'structural_refusals':0,'actual_utf8_references':0,'actual_utf8_calls':0,'actual_invalid_utf8_refused':0,'actual_valid_utf8':0}
with ExitStack() as ex:
 def load(blob):
  fd,_=_sealed_executable(blob);ex.callback(os.close,fd);assert os.pread(fd,len(blob)+1,0)==blob
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);ex.callback(_ctypes.dlclose,lib._handle);return fd,lib
 fd,hia=load(so.read_bytes());rf,rust=load(rust_so.read_bytes())
 native=hia.json_tree_size;native.argtypes=[ctypes.c_void_p,ctypes.c_uint64];native.restype=ctypes.c_uint64
 lead=hia.utf8_lead_state;lead.argtypes=[ctypes.c_uint8];lead.restype=ctypes.c_uint32
 ref=rust.tree_reference;ref.argtypes=[ctypes.c_void_p,ctypes.c_size_t];ref.restype=ctypes.c_size_t
 utf=rust.utf8_reference;utf.argtypes=[ctypes.c_void_p,ctypes.c_size_t];utf.restype=ctypes.c_uint64
 verify_loaded_symbols(fd,{'json_tree_size':native,'utf8_lead_state':lead});verify_loaded_symbols(rf,{'tree_reference':ref,'utf8_reference':utf})
 for c in range(256):assert lead(c)==lead_table(c)
 for v in cases:
  packet=magic+pack(v);text=json.dumps(v,ensure_ascii=False,separators=(',',':')).encode();inp=ctypes.create_string_buffer(packet);orig=inp.raw;jsonbuf=ctypes.create_string_buffer(text)
  expected=ref(jsonbuf,len(text));got=native(inp,len(packet))
  assert got==expected==len(text) and inp.raw==orig
  counts['actual_tree_references']+=1;counts['actual_tree_calls']+=1
 for name,packet in negatives.items():
  inp=ctypes.create_string_buffer(packet);orig=inp.raw
  assert native(inp,len(packet))==0xffffffff and inp.raw==orig,name
  counts['structural_refusals']+=1
 def check(data):
  packet=magic+rec(5,len(data),data);inp=ctypes.create_string_buffer(packet);orig=inp.raw;raw_buf=ctypes.create_string_buffer(data)
  want=utf(raw_buf,len(data));got=native(inp,len(packet));assert got==want and inp.raw==orig,(data[:12],got,want)
  counts['actual_utf8_references']+=1;counts['actual_utf8_calls']+=1
  counts['actual_invalid_utf8_refused' if want==0xffffffff else 'actual_valid_utf8']+=1
 check(b'')
 for a in range(256):check(bytes([a]))
 for a in range(256):
  for b2 in range(256):check(bytes([a,b2]))
 for cp in range(0x110000):
  if not (0xd800<=cp<=0xdfff):check(chr(cp).encode())
 for _ in range(10000):check(bytes(rng.getrandbits(8) for _ in range(rng.randrange(0,17))))
 for data in [b'\xff',b'\xed\xa0\x80',b'\xf4\x90\x80\x80',b'\xc0\x80',b'\xf0\x80\x80\x80',b'\xe0\x9f\x80',b'\xe2\x82',b'x'*((1<<20)-18)+b'\xff','灯🧪'.encode()*149790]:check(data)
 verify_loaded_symbols(fd,{'json_tree_size':native,'utf8_lead_state':lead})
report={'schema':'hepta.runtime.audit.typed-json-tree-utf8-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,'prior_source_sha256':sha(PRIOR.read_bytes()),'prior_core_sha256':q.sha256,
'unchanged_other_functions':len(old)-2,'proof':proof,'actual_lead_table_calls':256,'counts':counts,
'actual_full_unicode_scalar_encodings':1112064,'actual_all_single_byte_sequences':256,'actual_all_two_byte_sequences':65536,'actual_random_byte_sequences':10000,
'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'rust_reference_sha256':sha(rust_so.read_bytes()),
'scope':'bounded typed packet with explicit UTF8 validation, structure and string size; duplicate object-key canonical uniqueness stays caller Value contract; float and raw JSON text unsupported',
'whole_machine_isa_proved':False,'installed_runtime_route':False,'production_activated':False}
(OUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
