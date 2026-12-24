"""Canonical key history for bounded read-only typed JSON packets."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,struct,sys
CORE,SOURCE,PRIOR,REFERENCE,OUT=map(Path,sys.argv[1:6]);CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());q=assemble_program(PRIOR.read_bytes());new={f['name']:f for f in p.as_dict()['functions']};old={f['name']:f for f in q.as_dict()['functions']}
assert set(new)==set(old)|{'key_lex_lt','key_consume_lo','key_consume_mid','key_consume_hi'}
assert all(new[k]==old[k] for k in set(old)-{'json_tree_size'})
B=lambda x:z3.BitVecVal(x,64)
def eval_helper(name,args):
 f=new[name];b=f['blocks'][0];assert len(f['blocks'])==1;env={k['name']:v for k,v in zip(f['params'],args,strict=True)}
 for op in b['ops']:
  k=op['op'];o=op['out'][0];a=[env[n] for n in op['args']]
  if k=='const':v=B(op['attrs']['value'])
  elif k=='bit.and':v=a[0]&a[1]
  elif k=='bit.or':v=a[0]|a[1]
  elif k=='compare.eq':v=a[0]==a[1]
  elif k=='int.shl.checked':v=a[0]<<a[1]
  elif k=='int.shr.checked':v=z3.LShR(*a)
  elif k=='select':v=z3.If(*a)
  else:raise ValueError(k)
  env[o['name']]=v
 return env[b['term']['values'][0]]
stack,lo,mid,hi=z3.BitVecs('stack lo mid hi',64);packed=z3.Concat(hi,mid,lo);last=(stack&B(255))==B(1)
popped=z3.If(last,z3.LShR(packed,20),packed)
source_popped=z3.Concat(eval_helper('key_consume_hi',[stack,hi]),eval_helper('key_consume_mid',[stack,mid,hi]),eval_helper('key_consume_lo',[stack,lo,mid]))
proof=[]
def prove(name,c):
 s=z3.Solver();s.set(timeout=30000);s.add(c);assert s.check()==z3.unsat,name;proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
prove('exact_three_limb_pop_on_completed_parent',source_popped!=popped)
blocks={b['id']:b for b in new['json_tree_size']['blocks']};push=blocks['push']['ops']
assert [o['op'] for o in push][-7:]==['int.shl.checked','int.shl.checked','int.shl.checked','int.shr.checked','int.shr.checked','bit.or','bit.or']
source_push=z3.Concat((hi<<20)|z3.LShR(mid,44),(mid<<20)|z3.LShR(lo,44),lo<<20)
prove('exact_three_limb_push_with_zero_top',source_push!=(packed<<20))
for d in range(8):
 domain=z3.ULT(packed,z3.BitVecVal(1<<(20*d),192))
 prove('push_no_loss_under_active_depth_'+str(d),z3.And(domain,z3.LShR(source_push,20)!=packed))
off=z3.BitVec('offset',64);mask=B((1<<20)-1);updated=(lo&~mask)|(off+B(1))
prove('key_offset_fits_and_preserves_other_keys',z3.And(z3.ULE(off,B((1<<20)-9)),
 z3.Or((updated&mask)!=off+B(1),(updated&~mask)!=(lo&~mask))))
assert blocks['key_compare']['term']['else']['target']=='invalid' and blocks['key_compare_valid']['term']['else']['target']=='invalid'
assert blocks['key_length']['term']['else']['target']=='invalid'
lex={x['id']:x for x in new['key_lex_lt']['blocks']}
assert lex['mismatch']['ops'][0]['op']=='compare.lt' and lex['finish']['ops'][0]['op']=='compare.lt'
assert lex['pair']['term']['then']['target']=='next' and lex['pair']['term']['else']['target']=='mismatch'
assert sha(REFERENCE.read_bytes())=='111f346d0c61661fac942ff8c11a47beb7b837a3295976ca72c3325d191de681'
im=emit_program_machine(p,foreign_buffer_exports=(('json_tree_size',1<<20),));obj=OUT/'sorted.o';obj.write_bytes(im.object_bytes)
so=OUT/'sorted.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
magic=b'HJSZ0003';rng=random.Random(20261240);alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','e\u0301','𝄞','\u2028']
def rec(tag,payload=0,tail=b''):return struct.pack('<BQ',tag,payload)+tail
def pack(v):
 if v is None:return rec(0)
 if v is False:return rec(1)
 if v is True:return rec(2)
 if isinstance(v,int):return rec(3 if v>=0 else 4,v&((1<<64)-1))
 if isinstance(v,str):
  data=v.encode();return rec(5,len(data),data)
 if isinstance(v,list):return rec(6,len(v),b''.join(map(pack,v)))
 if isinstance(v,dict):return rec(7,len(v),b''.join(pack(k)+pack(v[k]) for k in sorted(v,key=lambda x:x.encode())))
 raise ValueError(v)
def rand(depth=0):
 k=rng.randrange(0,5 if depth>=5 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<63),1<<64)
 if k==3:return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,30)))
 if k==4:return rng.choice([-1,0,1,9,10,99,100,-(1<<63),(1<<64)-1])
 if k==5:return [rand(depth+1) for _ in range(rng.randrange(0,5))]
 return {''.join(rng.choice(alphabet) for _ in range(rng.randrange(0,8)))+str(i):rand(depth+1) for i in range(rng.randrange(0,5))}
def obj_depth(d):
 v=0
 for _ in range(d):v={'z':1,'a':v}
 return v
def last_depth(d):
 v=0
 for _ in range(d):v={'only':v}
 return v
cases=[None,False,True,0,1,-1,-(1<<63),(1<<64)-1,'',{},[],{'z':{'b':1,'a':2},'a':['🧪',None], 'é':3,'e\u0301':4},
 {'aa':1,'a':2,'':3},[0]*255,{str(i):i for i in range(127)},obj_depth(8),last_depth(100),
 {'a'*130000+'x':1,'a'*130000+'y':2},'\0'*((1<<20)-17)]
cases += [rand() for _ in range(4000)]
def obj_pairs(rows):return rec(7,len(rows),b''.join(pack(k)+pack(v) for k,v in rows))
negatives={
 'old_magic':b'HJSZ0002'+rec(0),
 'wrong_key_type':magic+rec(7,1,rec(3,1)+rec(0)),
 'duplicate_ascii':magic+obj_pairs([('a',1),('a',2)]),
 'duplicate_empty':magic+obj_pairs([('',1),('',2)]),
 'duplicate_unicode':magic+obj_pairs([('灯',1),('灯',2)]),
 'wrong_prefix_order':magic+obj_pairs([('aa',1),('a',2)]),
 'wrong_utf8_byte_order':magic+obj_pairs([('灯',1),('a',2)]),
 'outer_duplicate_after_inner':magic+obj_pairs([('a',{'inner':1}),('a',2)]),
 'outer_unsorted_after_inner':magic+obj_pairs([('z',{'b':2,'a':1}),('a',3)]),
 'inner_duplicate':magic+rec(7,1,pack('x')+obj_pairs([('a',1),('a',2)])),
 'invalid_key_utf8':magic+rec(7,1,rec(5,1,b'\xff')+rec(0)),
 'truncated_key_payload':magic+rec(7,1,rec(5,10,b'a')),
 'active_stack_over8':magic+pack(obj_depth(9)),
 'trailing':magic+rec(0)+rec(0),
}
with ExitStack() as ex:
 def load(raw):
  fd,_=_sealed_executable(raw);ex.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
  lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);ex.callback(_ctypes.dlclose,lib._handle);return fd,lib
 fd,hia=load(so.read_bytes());rf,rust=load(REFERENCE.read_bytes())
 native=hia.json_tree_size;native.argtypes=[ctypes.c_void_p,ctypes.c_uint64];native.restype=ctypes.c_uint64
 ref=rust.tree_reference;ref.argtypes=[ctypes.c_void_p,ctypes.c_size_t];ref.restype=ctypes.c_uint64
 verify_loaded_symbols(fd,{'json_tree_size':native});verify_loaded_symbols(rf,{'tree_reference':ref})
 maxpacket=0
 for v in cases:
  packet=magic+pack(v);text=json.dumps(v,ensure_ascii=False,separators=(',',':')).encode()
  inp=ctypes.create_string_buffer(packet);before=inp.raw;buf=ctypes.create_string_buffer(text)
  assert len(packet)<=1<<20;maxpacket=max(maxpacket,len(packet))
  assert native(inp,len(packet))==ref(buf,len(text))==len(text) and inp.raw==before,str(v)[:100]
 controls=[]
 for name,packet in negatives.items():
  inp=ctypes.create_string_buffer(packet);before=inp.raw;got=native(inp,len(packet))
  assert got==0xffffffff and inp.raw==before,(name,got)
  controls.append({'case':name,'actual_refusal':got,'packet_sha256':sha(packet),'input_unchanged':True})
 verify_loaded_symbols(fd,{'json_tree_size':native})
report={'schema':'hepta.runtime.audit.json-tree-canonical-key-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,'prior_source_sha256':sha(PRIOR.read_bytes()),'prior_core_sha256':q.sha256,
'exact_prior_functions':len(old)-1,'proof':proof,'actual_native_tree_calls':len(cases),'actual_original_rust_value_calls':len(cases),'max_packet_bytes':maxpacket,
'actual_malformed_refusals':controls,'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'rust_reference_sha256':sha(REFERENCE.read_bytes()),
'scope':'explicit HJSZ0003 canonical strictly increasing UTF8 byte-ordered object keys; active frame 8, array max255/object max127, no raw JSON parser, floats or universal machine refinement',
'production_activated':False,'installed_runtime_route':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in report.items() if k not in ('proof','actual_malformed_refusals')},sort_keys=True))
