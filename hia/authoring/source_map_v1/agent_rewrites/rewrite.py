# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-to-source HIA choices for two pinned programs. Does not modify the v9 compiler."""
from pathlib import Path
import json,sys,hashlib,re,collections
def sha(b):return hashlib.sha256(b).hexdigest()
def require(x,y):
 if not x:raise ValueError(y)
def uses(t,sub):
 if isinstance(t,list):return [uses(i,sub)for i in t]
 if isinstance(t,dict):return {k:uses(v,sub)for k,v in t.items()}
 if isinstance(t,str):return sub.get(t,t)
 return t
def pure(ins):
 o=ins['op']
 return len(ins['out'])==1 and ins['out'][0]['type'] in ('usize','u64','bool','u8','u32') and (
  o in ('const','int.cast','int.add.wrap','int.sub.wrap','int.mul.wrap','bit.and','bit.or','bit.xor',
        'int.shr.checked','int.shl.checked','compare.eq','compare.ne','compare.lt','compare.gt','compare.le','compare.ge'))
def simplify(fn,log):
 for blk in fn['blocks']:
  ops=[];known={};values={};alias={}
  for ins in blk['ops']:
   ins['args']=uses(ins['args'],alias)
   if not pure(ins):
    ops.append(ins)
    continue
   name=ins['out'][0]['name'];typ=ins['out'][0]['type']
   if ins['op']=='int.cast' and ins['args'][0] in values and ins['attrs']=={'mode':'wrap'}:
    val=values[ins['args'][0]]
    width={'u8':8,'u32':32,'u64':64,'usize':64}.get(typ,0)
    if width and type(val)==int and 0<=val<min(1<<width,1<<63):
     ins.update(op='const',args=[],attrs=dict(value=val));log['fold_exact']+=1
   if ins['op']=='const':values[name]=ins['attrs']['value']
   key=(typ,ins['op'],tuple(ins['args']),json.dumps(ins['attrs'],sort_keys=True))
   if key in known:
    alias[name]=known[key];log['reuse_'+ins['op']]+=1
   else:
    known[key]=name;ops.append(ins)
  blk['term']=uses(blk['term'],alias)
  active=set(x for ins in ops for x in ins['args'])
  active.update(re.findall(r'\bv[0-9]+\b',json.dumps(blk['term'])))
  blk['ops']=[ins for ins in ops if ins['op']!='const' or ins['out'][0]['name'] in active]
  log['unused_const']+=len(ops)-len(blk['ops'])
 # Renumber variable declarations and all their uses together, in prior numeric order.
 ids=sorted(set(re.findall(r'\bv[0-9]+\b',json.dumps(fn))),key=lambda x:int(x[1:]))
 return uses(fn,{old:'v'+str(i)for i,old in enumerate(ids)})
def fastread(raw,n):
 start=raw.index('fn f'+str(n)+'(');end=raw.index('\nend\n',start)
 head,block,body=raw[start:end].split('\n',2)
 require(sha(body.encode())=='d08c389f696acddf0bcbbac2832144379f9b241ad078fd4e7772e23b6341b215','original word read')
 typ='mutbuf' if 'mutbuf' in head else 'readbuf'
 fast="""  v2:usize = buffer.len(v0)
  v3:u64 = int.cast(v2) {"mode":"wrap"}
  v4:bool = compare.lt(v3,v1)
  branch v4 b3(v0,v1) b1(v0,v1,v3)
block b1(v5:readbuf,v6:u64,v7:u64)
  v8:u64 = int.sub.wrap(v7,v6)
  v9:u64 = const() {"value":8}
  v10:bool = compare.lt(v8,v9)
  branch v10 b3(v5,v6) b2(v5,v6)
block b2(v11:readbuf,v12:u64)
  v13:usize = int.cast(v12) {"mode":"wrap"}
  v14:u64 = buffer.load.u64.le(v11,v13)
  ret(v14)
block b3(v15:readbuf,v16:u64)
""".replace('readbuf',typ)
 old=re.sub(r'\bv([0-9]+)\b',lambda m:'v'+str(int(m[1])+15),body)
 return raw[:start]+head+'\n'+block+'\n'+fast+old+raw[end:]
def fastword(raw,number):
 p=raw.index('fn f'+str(number)+'(')
 q=raw.index('\nend\n',p)
 head,block,body=raw[p:q].split('\n',2)
 require(sha(body.encode()) in ('4437ed6b105f700350d9840929c0614b418f2ac826da4aede376ef3f8f2f5d6f','744e38efd8e8a89a24c01374daf693b58a817652a5647ab67d16a168cdaac970','975427af542c82d44075361ff20d84ed6cdd73882a2ab40a99d1adb5b7ceaa80'),'original little-endian word helper')
 guarded="""  v3:usize = buffer.len(v0)
  v4:u64 = int.cast(v3) {"mode":"wrap"}
  v5:bool = compare.lt(v4,v1)
  branch v5 b3(v0,v1,v2) b1(v0,v1,v2,v4)
block b1(v6:mutbuf,v7:u64,v8:u64,v9:u64)
  v10:u64 = int.sub.wrap(v9,v7)
  v11:u64 = const() {"value":8}
  v12:bool = compare.lt(v10,v11)
  branch v12 b3(v6,v7,v8) b2(v6,v7,v8)
block b2(v13:mutbuf,v14:u64,v15:u64)
  v16:usize = int.cast(v14) {"mode":"wrap"}
  _ = buffer.store.u64.le(v13,v16,v15)
  v17:u64 = const() {"value":0}
  ret(v17)
block b3(v18:mutbuf,v19:u64,v20:u64)
"""
 old=re.sub(r'\bv([0-9]+)\b',lambda m:'v'+str(int(m[1])+18),body)
 return raw[:p]+head+'\n'+block+'\n'+guarded+old+raw[q:]
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate guarded HIA word paths with the original scalar loops as fallbacks."""
def accelerate(raw):
 # The old decoder packs next offsets in the high half of its u64. Prevent
 # wrap when advancing by eight. b2 still handles non-ASCII and the tail.
 start=raw.index('fn f86(');end=raw.index('\nend\n',start)
 x=raw[start:end]
 assert x.count('branch v6 b2(v2,v3)')==1
 x=x.replace('branch v6 b2(v2,v3)','branch v6 b6(v2,v3,v5)')
 x+="""
block b6(v24:readbuf,v25:u64,v26:u64)
  v27:u64 = const() {"value":8}
  v28:u64 = int.add.wrap(v25,v27)
  v29:u64 = const() {"value":4294967295}
  v30:bool = compare.le(v28,v29)
  v31:bool = compare.le(v28,v26)
  v32:bool = bool.and(v30,v31)
  branch v32 b7(v24,v25,v28) b2(v24,v25)
block b7(v33:readbuf,v34:u64,v35:u64)
  v36:usize = int.cast(v34) {"mode":"wrap"}
  v37:u64 = buffer.load.u64.le(v33,v36)
  v38:u64 = const() {"value":9259542123273814144}
  v39:u64 = bit.and(v37,v38)
  v40:u64 = const() {"value":0}
  v41:bool = compare.eq(v39,v40)
  branch v41 b1(v33,v35) b2(v33,v34)"""
 raw=raw[:start]+x+raw[end:]
 start=raw.index('fn f91(');end=raw.index('\nend\n',start)
 x=raw[start:end]
 assert x.count('branch v40 b5(')==1
 x=x.replace('branch v40 b5(','branch v40 b20(')
 args=[]
 nextid=236
 def emit(line):
  nonlocal x
  x+='\n'+line
 def alloc():
  nonlocal nextid
  n='v'+str(nextid);nextid+=1
  return n
 def op(code,*args,typ='u64',value=None):
  dest=alloc()
  attr=(' {"value":'+str(value)+'}') if value is not None else (' {"mode":"wrap"}' if code=='int.cast' else '')
  emit('  '+dest+':'+typ+' = '+code+'('+','.join(args)+')'+attr)
  return dest
 def c(v,t='u64'):return op('const',value=v,typ=t)
 def cast(v):return op('int.cast',v,typ='usize')
 def test(code,a,b):return op(code,a,b,typ='bool')
 def block(n,k):
  nonlocal args
  types=['readbuf','mutbuf']+['u64']*(6+k)
  args=[alloc()for typ in types]
  emit('block b%d('%n+','.join(v+':'+t for v,t in zip(args,types))+')')
  return args
 def edge(n,*more):return 'b%d('%n+','.join(args[:8]+list(more))+')'
 def guard(cond,good,bad):emit('  branch '+cond+' '+good+' '+bad)
 def advance():
  # Each accepted byte contributes one UTF-16 unit and one output byte.
  # None of them is CR, LF, U+2028 or U+2029. Preserve the line count.
  z=c(0);k=c(8)
  dest=op('int.add.wrap',args[4],k)
  units=op('int.add.wrap',args[6],k)
  emit('  _ = buffer.store.u64.le('+args[1]+','+c(0,'usize')+','+args[8]+')')
  emit('  jump b4('+','.join(args[:4]+[dest,args[5],units,z])+')')
 src,w,mode,base,pos,line,units,cr=block(20,0)
 at=op('buffer.load.u64.le',w,c(0,'usize'))
 ce=op('int.add.wrap',at,c(8))
 length=op('int.cast',op('buffer.len',src,typ='usize'))
 valid=test('bool.and',test('compare.le',at,c(4294967287)),test('compare.le',ce,length))
 guard(valid,edge(21,ce,at),edge(5))
 src,w,mode,base,pos,line,units,cr,ce,at=block(21,2)
 word=op('buffer.load.u64.le',src,cast(at))
 high=c(0x8080808080808080);ones=c(0x0101010101010101)
 # For each byte (x | 128) - k cannot borrow from its neighbour. Its
 # high bit indicates x >= k on ASCII. Also exclude quote and backslash.
 tagged=op('bit.or',word,high)
 mask=op('bit.and',op('bit.xor',word,high),op('int.sub.wrap',tagged,c(0x2020202020202020)))
 for ch in (34,92):
  diff=op('bit.xor',tagged,c(0x0101010101010101*ch))
  mask=op('bit.and',mask,op('int.sub.wrap',diff,ones))
 valid=test('compare.eq',op('bit.and',mask,high),high)
 guard(valid,edge(22,ce,word),edge(5))
 src,w,mode,base,pos,line,units,cr,ce,word=block(22,2)
 guard(test('compare.eq',mode,c(0)),edge(23,ce,word),edge(24,ce))
 src,w,mode,base,pos,line,units,cr,ce,word=block(23,2)
 dst=op('int.add.wrap',base,pos)
 bound=op('int.add.wrap',dst,c(8))
 # Do not coalesce stores across source cursor writes or across a trap.
 limit=c(4294967295)
 a=test('bool.and',test('compare.le',base,limit),test('compare.le',pos,limit))
 b=test('bool.and',test('compare.ge',dst,c(8)),test('compare.le',bound,op('int.cast',op('buffer.len',w,typ='usize'))))
 guard(test('bool.and',a,b),edge(25,ce,word,dst),edge(5))
 src,w,mode,base,pos,line,units,cr,ce=block(24,1)
 guard(test('bool.and',test('compare.ge',pos,c(24)),test('compare.le',pos,c(4294967295))),edge(26,ce),edge(5))
 src,w,mode,base,pos,line,units,cr,ce,word,dst=block(25,3)
 emit('  _ = buffer.store.u64.le('+w+','+cast(dst)+','+word+')')
 emit('  jump '+edge(26,ce))
 block(26,1)
 advance()
 return raw[:start]+x+raw[end:]

def main(h,s,d,mode):
 sys.path.insert(0,str(h.resolve()))
 from hepta.hia_agent_assembly import assemble_program,render_assembly,_render_assembly_document
 d.mkdir()
 for i,src,expected,fn in [(2,s/'stage2_indexed/source_map_stage2_indexed_v1.hepta','ec5d59a69f122d19bd74c8067d0b707a82502db72d56c3f0fcb3a8f6a2564e34',53),
  (1,s/'stage1/source_map_stage1_v1.hepta','9d662cd3c4783cf2a3a252b24c831453c87e535df1a761875a7e00c4ab2b3886',104)]:
  raw=src.read_bytes()
  require(sha(raw)==expected,'input')
  source=raw.decode()
  initial=assemble_program(raw).as_dict()
  count=lambda v:sum(len(block['ops'])for f in v['functions'] for block in f['blocks'])
  before=count(initial)
  log=collections.Counter()
  doc=initial
  if 'w' in mode:
   source=fastword(source,fn)
   if i==1 and 'a' in mode:source=accelerate(source)
   if i==1 and 'r' in mode:
    source=fastread(fastread(source,42),43)
    source=fastword(fastword(source,44),56)
   doc=assemble_program(source.encode()).as_dict()
  if 'c' in mode:
   doc['functions']=[simplify(f,log)for f in doc['functions']]
  text=_render_assembly_document(doc)
  (d/src.name).write_bytes(text.encode())
  program=assemble_program(text.encode())
  require(program.as_dict()==doc and render_assembly(doc)==text,'text roundtrip')
  report=dict(phase=i,mode=mode,input=expected,output=sha(text.encode()),before=before,after=count(doc),changes=log,guarded_word='w' in mode)
  print(json.dumps(report),flush=True)
  (d/('source%d.json'%i)).write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main(*[Path(x)for x in sys.argv[1:4]],sys.argv[4])
