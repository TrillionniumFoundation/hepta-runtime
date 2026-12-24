"""Branchless exact byte-lane counts and read-only native differential."""
from pathlib import Path
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,sys
CORE,SOURCE,BASE_SOURCE,BASE_SO,REFERENCE,OUT=map(Path,sys.argv[1:7]);CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());base=assemble_program(BASE_SOURCE.read_bytes())
fs={f['name']:f for f in p.as_dict()['functions']};prior={f['name']:f for f in base.as_dict()['functions']}
assert fs['encoded_byte_size']==prior['encoded_byte_size']
width={'u8':8,'u32':32,'u64':64};word=z3.BitVec('word',64)
def evaluate(name,args):
 f=fs[name];assert len(f['blocks'])==1
 env={k['name']:v for k,v in zip(f['params'],args,strict=True)}
 for o in f['blocks'][0]['ops']:
  k=o['op'];out=o['out'][0];a=[env[v] for v in o['args']]
  if k=='const':v=z3.BitVecVal(o['attrs']['value'],width[out['type']])
  elif k=='compare.eq':v=a[0]==a[1]
  elif k=='compare.ne':v=a[0]!=a[1]
  elif k=='compare.lt':v=z3.ULT(*a)
  elif k=='bool.or':v=z3.Or(*a)
  elif k=='select':v=z3.If(*a)
  elif k=='int.sub.wrap':v=a[0]-a[1]
  elif k=='int.add.wrap':v=a[0]+a[1]
  elif k=='int.mul.wrap':v=a[0]*a[1]
  elif k=='int.shl.checked':assert a[1].as_long()<a[0].size();v=a[0]<<a[1].as_long()
  elif k=='bit.not':v=~a[0]
  elif k=='bit.and':v=a[0]&a[1]
  elif k=='bit.or':v=a[0]|a[1]
  elif k=='bit.xor':v=a[0]^a[1]
  elif k=='int.shr.checked':assert a[1].as_long()<a[0].size();v=z3.LShR(*a)
  elif k=='int.cast':
   assert o['attrs']=={'mode':'wrap'};v=z3.Extract(width[out['type']]-1,0,a[0])
  elif k=='call':v=evaluate(o['attrs']['function'],a)
  else:raise ValueError(k)
  env[out['name']]=v
 return env[f['blocks'][0]['term']['values'][0]]
proof=[]
def prove(name,cond):
 s=z3.Solver();s.set(timeout=30000);s.add(cond);assert s.check()==z3.unsat,name;proof.append({'name':name,'result':'unsat','smt_sha256':sha(s.to_smt2().encode())})
lanes=[z3.Extract(i*8+7,i*8,word) for i in range(8)]
B=lambda x:z3.BitVecVal(x,8)
U=z3.BitVecVal
highmask=U(0x8080808080808080,64)
def masks(predicates):
 result=U(0,64)
 for i,q in enumerate(predicates):result|=z3.If(q,U(0x80<<(8*i),64),U(0,64))
 return result
ctrl=[z3.ULT(b,B(32)) for b in lanes]
sc=[z3.Or(*[b==B(v) for v in (8,9,10,12,13)]) for b in lanes]
short=[z3.Or(s,b==B(34),b==B(92)) for b,s in zip(lanes,sc)]
prove('zero_lane_mask_all_u64',evaluate('zero_lane_mask',[word])!=masks([b==B(0) for b in lanes]))
prove('control_lane_mask_all_u64',evaluate('word_control_flags',[word])!=masks(ctrl))
prove('short_control_lane_mask_all_u64',evaluate('word_short_control_flags',[word])!=masks(sc))
prove('short_escape_lane_mask_all_u64',evaluate('word_short_flags',[word])!=masks(short))
short_word,long_word=z3.BitVecs('short_word long_word',64)
weighted=U(8,32)
for i in range(8):
 weighted+=z3.ZeroExt(31,z3.Extract(i*8+7,i*8+7,short_word))
 weighted+=U(5,32)*z3.ZeroExt(31,z3.Extract(i*8+7,i*8+7,long_word))
prove('weighted_high_flag_counts_all_u64_pairs',evaluate('weighted_flags_cost',[short_word,long_word])!=weighted)
# The exact composition uses the proven masks and masked-lane count.
# Prove the per-byte arithmetic identity for every u8; summing eight
# identical lane identities gives the full word cost.
b=z3.BitVec('single_byte',8)
ctrl_b=z3.ULT(b,B(32));sc_b=z3.Or(*[b==B(v) for v in (8,9,10,12,13)])
short_b=z3.Or(sc_b,b==B(34),b==B(92))
cost=U(1,32)+z3.If(short_b,U(1,32),U(0,32))+z3.If(z3.And(ctrl_b,z3.Not(sc_b)),U(5,32),U(0,32))
prove('all_u8_cost_from_short_long_masks',evaluate('encoded_byte_size',[b])!=cost)
word_ops=fs['word_count_cost']['blocks'][0]['ops']
assert [o['attrs']['function'] for o in word_ops if o['op']=='call']==['word_control_flags','word_short_control_flags','word_short_flags','weighted_flags_cost']
assert word_ops[-2]['op']=='bit.and' and word_ops[-1]['op']=='call'
blocks={b['id']:b for b in fs['json_string_size']['blocks']}
assert blocks['wide_check']['ops'][0]['op']=='int.sub.wrap' and blocks['wide_check']['ops'][0]['args']==['n','i']
assert blocks['wide_check']['ops'][-1]['op']=='compare.ge'
assert blocks['wide_body']['ops'][0]['op']=='buffer.load.u64.le' and blocks['wide_body']['ops'][0]['args']==['wv','wi']
assert blocks['wide_body']['ops'][2]['attrs']=={'function':'word_count_cost'}
assert blocks['wide_body']['term']['target']=='wide_check'
n,i,acc,cost=z3.Ints('n i acc cost')
domain=z3.And(n>=0,n<=1<<20,i>=0,i<=n,acc>=2+i,acc<=2+6*i)
wide=z3.And(domain,n-i>=8,cost>=8,cost<=48)
prove('wide_load_stays_within_input',z3.And(wide,i+8>n))
prove('wide_accumulator_no_u32_wrap',z3.And(wide,acc+cost>=1<<32))
prove('wide_progress_preserves_invariant',z3.And(wide,z3.Or(i+8<=i,i+8>n,acc+cost<2+i+8,acc+cost>2+6*(i+8))))
prove('tail_accumulator_no_u32_wrap',z3.And(domain,i<n,cost>=1,cost<=6,acc+cost>=1<<32))
assert sha(BASE_SO.read_bytes())=='d130bfba5f137c1a6ea50326c78df2882306d63096678393b272c7857ff00647'
assert sha(REFERENCE.read_bytes())=='3f1eccdf39b2122261e3e90eca330773d29189957c50920a6089b44dde2d3725'
im=emit_program_machine(p,foreign_buffer_exports=(('json_string_size',1<<20),))
obj=OUT/'word.o';obj.write_bytes(im.object_bytes);so=OUT/'word.so';compile_program_machine(im,program=p,output=so,kind='shared',linker='ld')
rng=random.Random(20261236)
alphabet=[chr(i) for i in range(128)]+['灯','🧪','é','𝄞','\u2028','\u2029','𐐷','\uffff']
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
report={'schema':'hepta.runtime.audit.json-string-size-weighted-source.v1','source_sha256':sha(SOURCE.read_bytes()),'core_sha256':p.sha256,
'base_source_sha256':sha(BASE_SOURCE.read_bytes()),'exact_same_encoded_byte_helper_body':True,'proof':proof,
'actual_word_native_calls':len(cases),'actual_baseline_native_calls':len(cases),'actual_original_serde_writer_calls':len(cases),'actual_ascii_position_cases':2048,'max_input_bytes':max(map(len,cases)),
'object_sha256':sha(im.object_bytes),'linked_sha256':sha(so.read_bytes()),'base_linked_sha256':sha(BASE_SO.read_bytes()),'reference_sha256':sha(REFERENCE.read_bytes()),
'scope':'valid UTF-8 bounded read-only JSON string length; source bitvector and loop ranges only, no general JSON serializer, no whole machine refinement',
'installed_runtime_route':False,'production_activated':False}
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
