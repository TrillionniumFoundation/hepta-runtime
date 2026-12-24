from pathlib import Path
import ctypes,hashlib,json,random,struct,sys
import z3
ROOT,BASE,SOURCE,WEIGHTED,OPT,ORIGINAL,DEC,REF,FIXTURE,OUT=map(Path,sys.argv[1:11]);sys.path.insert(0,str(ROOT.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_json_decode_native import arena_sizes,materialize
from hepta.hia_program_native import emit_program_machine
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(DEC)=='cdc327248b809b709ef4be709f42ef9feeefef6ae59255620b136932543aa276'
assert sha(REF)=='111f346d0c61661fac942ff8c11a47beb7b837a3295976ca72c3325d191de681'
p=assemble_program(SOURCE.read_bytes());q=assemble_program(BASE.read_bytes());prior=assemble_program(WEIGHTED.read_bytes())
fs=lambda p:{f['name']:f for f in p.as_dict()['functions']}
nf,of=fs(p),fs(q);assert nf.keys()==of.keys()
allowed={'string_size_range'}
if SOURCE.name.endswith('_integer.hepta'):
 allowed.add('wire_integer_size'); evidence=json.loads((SOURCE.parent/'integer-actual.json').read_text()); assert evidence['source_sha256']==sha(SOURCE) and evidence['core_sha256']==p.sha256 and len(evidence['proof'])==2 and all(x['result']=='unsat' for x in evidence['proof'])
assert all(nf[n]==of[n] for n in nf if n not in allowed)
nb={b['id']:b for b in nf['string_size_range']['blocks']};ob={b['id']:b for b in of['string_size_range']['blocks']}
changed='fresh' if nb['loop']==ob['loop'] else 'loop'
assert all(nb[n]==ob[n] for n in ob if n!=changed)
assert nb[changed]['ops']==ob[changed]['ops'] and nb[changed]['term']['else']==ob[changed]['term']['else']
assert nb[changed]['term']['then']['target']=='wide_check'
if changed=='fresh':
 assert nb['read_byte']['term']['else']['target']=='fresh' and nb['read_byte']['term']['then']['target']=='continuation'
 assert nb['fresh']['term']['else']['target']=='starter'

# Exact already verified weighted inline block is imported with only SSA renaming.
wblock=next(b for b in fs(prior)['json_string_size']['blocks'] if b['id']=='wide_body')
old_ops=wblock['ops'][2:-2]
new_ops=nb['weighted_word']['ops'][:len(old_ops)]
def unprefix(o):
 o=json.loads(json.dumps(o))
 for x in o['out']:x['name']=x['name'].removeprefix('fast4_')
 o['args']=[x.removeprefix('fast4_') for x in o['args']]
 return o
assert [unprefix(o) for o in new_ops]==old_ops
word=z3.BitVec('word',64)
width={'u64':64,'u32':32,'u8':8,'usize':64}
def evaluate(block,env):
 env=dict(env)
 for o in block['ops']:
  k=o['op'];out=o['out'][0];a=[env[x] for x in o['args']];t=out['type']
  if k=='const':v=z3.BitVecVal(o['attrs']['value'],width[t])
  elif k=='int.shl.checked':v=a[0]<<a[1].as_long()
  elif k=='int.sub.wrap':v=a[0]-a[1]
  elif k=='bit.and':v=a[0]&a[1]
  elif k=='bit.or':v=a[0]|a[1]
  elif k=='bit.not':v=~a[0]
  elif k=='bit.xor':v=a[0]^a[1]
  elif k=='compare.eq':v=a[0]==a[1]
  else:raise ValueError(k)
  env[out['name']]=z3.simplify(v)
 return env
proof=[]
def prove(name,condition):
 s=z3.Solver();s.set(timeout=30000);s.add(condition);assert s.check()==z3.unsat,name
 proof.append({'name':name,'result':'unsat','smt_sha256':hashlib.sha256(s.to_smt2().encode()).hexdigest()})
b=nb['clean_check'];e=evaluate(b,{b['params'][-1]['name']:word});clean=e[b['term']['cond']]
lanes=[z3.Extract(i*8+7,i*8,word) for i in range(8)]
valid=z3.And(*[z3.And(z3.UGE(x,32),z3.ULT(x,128),x!=34,x!=92) for x in lanes])
ascii=z3.And(*[z3.ULT(x,128) for x in lanes])
prove('clean_ascii_mask_exact_all_words',z3.And(ascii,clean!=valid))
i,n,t=z3.Ints('i n t');pre=z3.And(i>=0,n>=i,n<=1<<20,t>=2,t<=2+6*i,n-i>=8)
prove('eight_byte_load_stays_inside_range',z3.And(pre,i+8>n))
prove('plain_word_increment_no_overflow',z3.And(pre,t+8>=1<<64))
cost=z3.Int('cost');prove('weighted_increment_no_overflow',z3.And(pre,cost>=8,cost<=48,t+cost>=1<<64))
assert nb['wide_check']['term']['then']['target']=='wide_word' and nb['wide_word']['term']['else']['target']==('ascii_byte' if changed=='fresh' else 'read_byte')
assert nb['wide_word']['ops'][0]['op']=='buffer.load.u64.le'
assert nb['plain_word']['term']['target']==nb['weighted_word']['term']['target']=='loop'
im=emit_program_machine(p,foreign_buffer_exports=(('json_arena_size',1<<20),))
assert sha(OPT.with_suffix('.o'))==hashlib.sha256(im.object_bytes).hexdigest()
def fn(path,name,args):
 lib=ctypes.CDLL(str(path.resolve()),mode=ctypes.RTLD_LOCAL);f=getattr(lib,name);f.argtypes=args;f.restype=ctypes.c_uint64;return f
D=fn(DEC,'f0',[ctypes.c_void_p,ctypes.c_uint64]*3);S=fn(OPT,'json_arena_size',[ctypes.c_void_p,ctypes.c_uint64]*2);O=fn(ORIGINAL,'json_arena_size',[ctypes.c_void_p,ctypes.c_uint64]*2);R=fn(REF,'tree_reference',[ctypes.c_void_p,ctypes.c_size_t])
counts={'original_fixture_sizes':0,'additional_decoder_materialize':0,'native_optimized_calls':0,'native_original_calls':0,'rust_writer_calls':0}
fixture=FIXTURE.read_bytes();assert fixture[:8]==b'HIA64ARN';pos=16
def compare(wire,arena,want):
 b=ctypes.create_string_buffer(wire);a=ctypes.create_string_buffer(arena);bb=b.raw;aa=a.raw
 assert S(a,len(arena),b,len(wire))==O(a,len(arena),b,len(wire))==want and b.raw==bb and a.raw==aa
 counts['native_optimized_calls']+=1;counts['native_original_calls']+=1
for _ in range(struct.unpack_from('<Q',fixture,8)[0]):
 n,cap,ws,status,actual,want=struct.unpack_from('<6Q',fixture,pos);pos+=48
 wire=fixture[pos:pos+n];pos+=n;arena=fixture[pos:pos+actual];pos+=actual
 if actual:materialize(arena,wire);compare(wire,arena,want);counts['original_fixture_sizes']+=1
assert pos==len(fixture)
rng=random.Random(20261245)
values=[chr(c)*8 for c in range(128)]+['x'*j+chr(c)+'y'*(15-j) for j in range(16) for c in range(128)]
values+=[''.join(rng.choice(['x','灯','🧪','é','\0','"','\\','\t','\r','Y']) for _ in range(rng.randrange(0,200))) for _ in range(2000)]
values+=['x'*30000,'灯'*10000,'x'*7+'灯'+'y'*8,'\0'*30000,'"\\\t'*10000]
for v in values:
 wire=json.dumps(v,ensure_ascii=False).encode();cap,ws=arena_sizes(len(wire),4096,32);assert cap<=1<<20 and ws<=1<<20
 b=ctypes.create_string_buffer(wire);a=ctypes.create_string_buffer(cap);w=ctypes.create_string_buffer(ws);struct.pack_into('<QQ',w,48,4096,32)
 status=D(b,len(wire),a,cap,w,ws);assert status>=64 and status<=cap
 arena=a.raw[:status];materialize(arena,wire);counts['additional_decoder_materialize']+=1
 want=R(b,len(wire));counts['rust_writer_calls']+=1;compare(wire,arena,want)
report={'source_sha256':sha(SOURCE),'core_sha256':p.sha256,'object_sha256':sha(OPT.with_suffix('.o')),'linked_sha256':sha(OPT),'original_linked_sha256':sha(ORIGINAL),'exact_prior_weighted_fragment_ops':len(new_ops),'proof':proof,'counts':counts,'scope':'exact stock direct x64 HIA source arithmetic size, existing decoder and independent materialization retained; bounded source proof for new clean branch, exact prior weighted block, unchanged original fallback; no production route'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
