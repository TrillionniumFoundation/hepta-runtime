"""Explicit contextual HIA source candidate: inline pure straight-line callees."""
from pathlib import Path
import copy,json,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_agent_assembly import assemble_program,render_assembly
from hepta.hia_program import verify_program
p=assemble_program(SOURCE.read_bytes());d=p.as_dict()
fmap={f['name']:f for f in d['functions']};main=copy.deepcopy(fmap['json_string_size'])
counter=0;counts={'inlined_calls':0,'emitted_ops':0,'deduplicated_exact_pure_ops':0}
def fresh():
 global counter
 counter+=1;return 'inline_'+str(counter)
def expand(name,actual,output,seen,caller_stack):
 assert name not in caller_stack
 f=fmap[name];assert len(f['blocks'])==1 and set(f['effects'])<= {'trap'}
 b=f['blocks'][0];assert b['term']['op']=='ret' and len(b['term']['values'])==1
 env={q['name']:arg for q,arg in zip(f['params'],actual,strict=True)}
 assert len(env)==len(b['params']) and all(x['name']==y['name'] for x,y in zip(f['params'],b['params'],strict=True))
 for op0 in b['ops']:
  op=copy.deepcopy(op0);op['args']=[env[x] for x in op['args']];assert len(op['out'])==1
  spec=op['out'][0];old=spec['name']
  if op['op']=='call':
   counts['inlined_calls']+=1
   env[old]=expand(op['attrs']['function'],op['args'],output,seen,caller_stack+[name]);continue
  assert not op['op'].startswith(('buffer.','owner.','borrow.','loan.','chain.'))
  key=json.dumps([op['op'],op['args'],op['attrs'],spec['type']],sort_keys=True)
  if key in seen:
   env[old]=seen[key];counts['deduplicated_exact_pure_ops']+=1;continue
  new=fresh();spec['name']=new;env[old]=seen[key]=new;output.append(op);counts['emitted_ops']+=1
 return env[b['term']['values'][0]]
for block in main['blocks']:
 orig=block['ops'];result=[];alias={};seen={}
 def resolve(n):return alias.get(n,n)
 for op0 in orig:
  op=copy.deepcopy(op0);op['args']=[resolve(v) for v in op['args']]
  if op['op']=='call':
   assert len(op['out'])==1;counts['inlined_calls']+=1
   alias[op['out'][0]['name']]=expand(op['attrs']['function'],op['args'],result,seen,[])
  else:result.append(op)
 term=block['term']
 for k in ('args','values'):
  if k in term:term[k]=[resolve(v) for v in term[k]]
 if term['op']=='branch':
  term['cond']=resolve(term['cond'])
  for k in ('then','else'):term[k]['args']=[resolve(v) for v in term[k]['args']]
 block['ops']=result
assert not any(op['op']=='call' for b in main['blocks'] for op in b['ops'])
doc={'schema':d['schema'],'module':'json_word_count_inline','functions':[main]}
q=verify_program(doc);raw=render_assembly(q.as_dict())
if isinstance(raw,str):raw=raw.encode()
assert assemble_program(raw).sha256==q.sha256
OUT.write_bytes(raw)
print(json.dumps({'core_sha256':q.sha256,'counts':counts,'operations':sum(len(b['ops']) for b in main['blocks']),'source_bytes':len(raw)},sort_keys=True))
