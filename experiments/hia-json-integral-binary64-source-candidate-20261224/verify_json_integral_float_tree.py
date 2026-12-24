"""One explicit typed packet extension for exactly integral finite binary64."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,struct,sys
CORE,SOURCE,PRIOR,FLOAT_SOURCE,REFERENCE,OUT=map(Path,sys.argv[1:7]);CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());q=assemble_program(PRIOR.read_bytes());new={f['name']:f for f in p.as_dict()['functions']};old={f['name']:f for f in q.as_dict()['functions']}
ff={f['name']:f for f in assemble_program(FLOAT_SOURCE.read_bytes()).as_dict()['functions']}
assert set(new)==set(old)|{'json_f64_integral_size'}
assert all(new[k]==old[k] for k in set(old)-{'json_tree_size'})
assert new['json_f64_integral_size']==ff['json_f64_integral_size'] and new['decimal_digits']==ff['decimal_digits']
a={b['id']:b for b in old['json_tree_size']['blocks']};b={x['id']:x for x in new['json_tree_size']['blocks']}
assert set(b)==set(a)|{'tag8','handle8'}
assert all(a[k]==b[k] for k in set(a)-{'header','tag7'})
assert b['handle8']['term']['else']['target']=='invalid'
assert sha(REFERENCE.read_bytes())=='111f346d0c61661fac942ff8c11a47beb7b837a3295976ca72c3325d191de681'
im=emit_program_machine(p,foreign_buffer_exports=(('json_tree_size',1<<20),));obj=OUT/'tree.o';obj.write_bytes(im.object_bytes)
so=OUT/'tree.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
magic=b'HJSZ0004';rng=random.Random(20261242);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','e\u0301','𝄞']
bits=lambda f:struct.unpack('<Q',struct.pack('<d',f))[0]
def rec(tag,payload=0,tail=b''):return struct.pack('<BQ',tag,payload)+tail
def pack(v):
 if v is None:return rec(0)
 if v is False:return rec(1)
 if v is True:return rec(2)
 if isinstance(v,int):return rec(3 if v>=0 else 4,v&((1<<64)-1))
 if isinstance(v,float):return rec(8,bits(v))
 if isinstance(v,str):
  data=v.encode();return rec(5,len(data),data)
 if isinstance(v,list):return rec(6,len(v),b''.join(map(pack,v)))
 if isinstance(v,dict):return rec(7,len(v),b''.join(pack(k)+pack(v[k]) for k in sorted(v,key=lambda x:x.encode())))
 raise ValueError(v)
def rand(depth=0):
 k=rng.randrange(0,6 if depth>=5 else 8)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64)
 if k==3:return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,24)))
 if k==4:return float(rng.randrange(-(1<<53)+1,1<<53))
 if k==5:return rng.choice([0.0,-0.0,1.0,-1.0,1e15,-1e15,float((1<<53)-1)])
 if k==6:return [rand(depth+1) for _ in range(rng.randrange(0,5))]
 return {''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,8)))+str(i):rand(depth+1) for i in range(rng.randrange(0,5))}
def deep(d):
 v=0.0
 for _ in range(d):v={'z':-1.0,'a':v}
 return v
def count_floats(v):
 if isinstance(v,float):return 1
 if isinstance(v,list):return sum(map(count_floats,v))
 if isinstance(v,dict):return sum(map(count_floats,v.values()))
 return 0
cases=[None,False,True,0,-(1<<63),(1<<64)-1,0.0,-0.0,1.0,-1.0,float((1<<53)-1),float(-((1<<53)-1)),{},[],{'z':{'b':1.0,'a':-2.0},'a':['灯',None,0.0]},deep(8),[float(i) for i in range(255)],{str(i):float(i) for i in range(127)},'\0'*((1<<20)-17)]
cases += [rand() for _ in range(4000)]
negatives={'old_magic':b'HJSZ0003'+rec(0),'nonintegral':magic+rec(8,bits(0.5)),'too_large_exact':magic+rec(8,bits(float(1<<53))),'infinity':magic+rec(8,bits(float('inf'))),'nan':magic+rec(8,0x7ff8000000000000),'subnormal':magic+rec(8,1),
 'nested_unsupported_float':magic+rec(6,2,rec(8,bits(1.0))+rec(8,bits(1.5))),
 'float_object_key':magic+rec(7,1,rec(8,bits(1.0))+rec(0)),
 'duplicate_key':magic+rec(7,2,pack('a')+pack(1.0)+pack('a')+pack(2.0)),
 'invalid_utf8':magic+rec(5,1,b'\xff'),'trailing':magic+rec(8,bits(1.0))+rec(0),'float_tag_truncated':magic+b'\x08'}
with ExitStack() as ex:
 def load(raw):
  fd,_=_sealed_executable(raw);ex.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);ex.callback(_ctypes.dlclose,lib._handle);return fd,lib
 fd,hia=load(so.read_bytes());rf,rust=load(REFERENCE.read_bytes())
 native=hia.json_tree_size;native.argtypes=[ctypes.c_void_p,ctypes.c_uint64];native.restype=ctypes.c_uint64
 ref=rust.tree_reference;ref.argtypes=[ctypes.c_void_p,ctypes.c_size_t];ref.restype=ctypes.c_uint64
 verify_loaded_symbols(fd,{'json_tree_size':native});verify_loaded_symbols(rf,{'tree_reference':ref})
 floats=0
 for v in cases:
  packet=magic+pack(v);text=json.dumps(v,ensure_ascii=False,separators=(',',':')).encode();inp=ctypes.create_string_buffer(packet);before=inp.raw;buf=ctypes.create_string_buffer(text)
  assert native(inp,len(packet))==ref(buf,len(text)) and inp.raw==before,str(v)[:120];floats+=count_floats(v)
 controls=[]
 for name,packet in negatives.items():
  inp=ctypes.create_string_buffer(packet);before=inp.raw;got=native(inp,len(packet))
  assert got==0xffffffff and inp.raw==before,(name,got);controls.append({'case':name,'packet_sha256':sha(packet),'actual_result':got})
 verify_loaded_symbols(fd,{'json_tree_size':native})
report={'schema':'hepta.runtime.audit.json-tree-integral-binary64-size-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
 'prior_source_sha256':sha(PRIOR.read_bytes()),'exact_other_previous_function_bodies':len(old)-1,'exact_float_helper_body':True,'exact_other_previous_main_blocks':len(a)-2,
 'actual_original_rust_value_calls':len(cases),'actual_hia_tree_calls':len(cases),'actual_supported_float_records':floats,'actual_refusal_controls':controls,
 'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'scope':'HJSZ0004 canonical bounded typed tree, finite binary64 exact integral magnitude <2^53 and signed zero only; all other floats explicit refusal, no raw JSON or typed FP',
 'production_activated':False,'installed_runtime_route':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='actual_refusal_controls'},sort_keys=True))
