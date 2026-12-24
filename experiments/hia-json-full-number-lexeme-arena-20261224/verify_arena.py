"""Independent test-only observation of new full-number lexeme arena."""
from dataclasses import dataclass
from pathlib import Path
import ctypes,hashlib,json,os,random,struct,sys,math
CORE,DEC,OLD,OUT=map(Path,sys.argv[1:5]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_json_decode_native import arena_sizes,materialize
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(OLD)=='cdc327248b809b709ef4be709f42ef9feeefef6ae59255620b136932543aa276'
source=DEC.parent/'json_full_number_lexeme_decode.hepta';p=assemble_program(source.read_bytes());q=assemble_program((CORE/'examples/hia_bootstrap/json_decode.hepta').read_bytes())
oa=q.as_dict()['functions'];na=p.as_dict()['functions'];assert len(oa)==len(na)==15
assert [a['name'] for a,b in zip(oa,na) if a!=b]==['f0','f7']
im=emit_program_machine(p,foreign_buffer_exports=(('f0',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(DEC.with_suffix('.o'))
def load(path):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw
 lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);d=lib.f0;d.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;d.restype=ctypes.c_uint64;verify_loaded_symbols(fd,{'f0':d});return fd,lib,d
df,dl,D=load(DEC);of,ol,O=load(OLD)
@dataclass(frozen=True)
class Num: lexeme:str
def pairs(ps):
 assert len({k for k,v in ps})==len(ps)
 return dict(ps)
def reference(wire):
 return json.loads(wire,parse_int=Num,parse_float=Num,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))
def observe(arena,wire):
 # Structural witness/checker for generated fixtures only; not admission.
 magic,count,base,end,used,size,version,reserved=struct.unpack_from('<8Q',arena)
 assert magic==5208772604367785522 and version==2 and reserved==0
 assert 1<=count<=4096 and base==64+count*56<=end==used==len(arena) and size==len(wire)
 rows=[struct.unpack_from('<7Q',arena,64+i*56) for i in range(count)]
 none=(1<<64)-1;seen=set();numeric=[]
 def string(start,n):
  assert base<=start<=end and n<=end-start;return arena[start:start+n].decode('utf-8')
 def tree(i,owner):
  assert i<count and i not in seen;seen.add(i)
  k,p,s,start,n,key,ks=rows[i];assert p==owner and k<=6 and (s==none or i<s<count)
  if owner==none or rows[owner][0]!=6:assert key==ks==0
  if k<3:return (None,False,True)[k]
  if k==3:
   assert 0<=start<len(wire) and 1<=n<=len(wire)-start
   lexeme=wire[start:start+n];numeric.append((i,lexeme));return Num(lexeme.decode('ascii'))
  if k==4:return string(start,n)
  assert n<=count
  children=[];c=start
  for _ in range(n):
   assert i<c<count
   value=tree(c,i)
   if k==6:children.append((string(rows[c][5],rows[c][6]),value))
   else:children.append(value)
   c=rows[c][2]
  assert c==none
  if k==5:return children
  assert len({k for k,v in children})==len(children)
  return dict(children)
 assert rows[0][1:3]==(none,none)
 v=tree(0,none);assert len(seen)==count
 return v,numeric
def decode(fn,wire,max_nodes=4096,max_depth=32):
 cap,ws=arena_sizes(len(wire),max_nodes,max_depth);assert cap<=1<<20 and ws<=1<<20
 b=ctypes.create_string_buffer(wire);a=ctypes.create_string_buffer(cap);w=ctypes.create_string_buffer(ws);struct.pack_into('<QQ',w,48,max_nodes,max_depth)
 before=b.raw;status=fn(b,len(wire),a,cap,w,ws);assert b.raw==before
 return status,a.raw[:status] if 64<=status<=cap else b''
rng=random.Random(20261250)
def value(depth=0):
 k=rng.randrange(5 if depth>=4 else 7)
 if k==0:return None
 if k==1:return bool(rng.randrange(2))
 if k==2:return rng.randrange(-(1<<90),1<<90)
 if k==3:
  while True:
   v=struct.unpack('<d',struct.pack('<Q',rng.getrandbits(64)))[0]
   if math.isfinite(v):return v
 if k==4:return ''.join(rng.choice(['灯','🧪','x','é','\0','\t','"','\\']) for _ in range(rng.randrange(20)))
 if k==5:return [value(depth+1) for _ in range(rng.randrange(5))]
 return {f'key{i}灯':value(depth+1) for i in range(rng.randrange(5))}
wires=[b'0',b'-0',b'1.5',b'1e4',b'1e+3',b'1E-3',b'-0.0',b'1e99999',b'1e-99999',b'{"a":[1.5,-0,1e-999],"b":"\\uD83E\\uDDEA"}',b'[18446744073709551616,-9223372036854775809,0.00001]',b' [ -0.0 , 1E+0, 0 ] ',b'["\\u0000",1.0]']
wires += [json.dumps(value(),ensure_ascii=bool(i%2),indent=1 if i%3==0 else None,allow_nan=False).encode() for i in range(5000)]
counts={'actual_native_full_arena_calls':0,'actual_reference_tree_and_exact_lexeme_rows':0,'actual_number_lexemes':0,'original_materializer_new_format_refusals':0,'original_decoder_old_integer_compatibility_calls':0,'original_decoder_old_integer_refusals_float':0,'new_decoder_refusals':0}
maxarena=0
for wire in wires:
 ref=reference(wire);status,arena=decode(D,wire);counts['actual_native_full_arena_calls']+=1;assert arena and status==len(arena)
 v,nums=observe(arena,wire);assert v==ref,(wire[:100],v,ref)
 counts['actual_reference_tree_and_exact_lexeme_rows']+=1;counts['actual_number_lexemes']+=len(nums);maxarena=max(maxarena,len(arena))
 try:materialize(arena,wire);raise AssertionError('old materializer admitted separate new format')
 except ValueError:counts['original_materializer_new_format_refusals']+=1
 orig_status,orig_arena=decode(O,wire);counts['original_decoder_old_integer_compatibility_calls']+=1
 if any(b'.' in x or b'e' in x.lower() for _,x in nums):assert orig_status==0xffffffff;counts['original_decoder_old_integer_refusals_float']+=1
 else:assert orig_arena and len(orig_arena)==len(arena) and orig_arena[8:48]==arena[8:48] and orig_arena[56:]==arena[56:]
negatives=[b'01',b'0.',b'1e',b'1e+',b'1.e3',b'.1',b'+1',b'--1',b'1E--2',b'[1.0,]',b'{"a":1.0,"a":2}',b'{"a":1,"\\u0061":2.1}',b'"\\ud800"',b'"\xff"',b'1.2x',b'falsex',b'1e02.1',b'',b' ',b'NaN',b'Infinity',b'[1.2 2.3]']
controls=[]
for wire in negatives:
 status,arena=decode(D,wire);assert not arena and status in (0xffffffff,0xfffffffc),(wire,status)
 counts['actual_native_full_arena_calls']+=1;counts['new_decoder_refusals']+=1;controls.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'status':status})
for wire,n,d in [(b'[1.0,2.0]',2,32),(b'[[1.2]]',4096,0)]:
 status,arena=decode(D,wire,n,d);assert not arena and status==0xfffffffe,(wire,status);counts['actual_native_full_arena_calls']+=1;counts['new_decoder_refusals']+=1
 controls.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'status':status,'max_nodes':n,'max_depth':d})
verify_loaded_symbols(df,{'f0':D});verify_loaded_symbols(of,{'f0':O})
report={'schema':'hepta.runtime.audit.full-number-lexeme-arena.v1','source_sha256':sha(source),'core_sha256':p.sha256,'original_core_sha256':q.sha256,'object_sha256':sha(DEC.with_suffix('.o')),'linked_sha256':sha(DEC),'exact_other_core_functions':13,'counts':counts,'max_arena_bytes':maxarena,'controls':controls,'scope':'distinct version2 raw JSON full-number lexeme arena. Original integer-only decoder and original materializer untouched and explicitly refuse new format. Independent test-only structure and exact raw lexeme observation, no production admission/storage owner or numeric conversion.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
