"""Agent-supplied finite register-plan variants, checked by the existing witness."""
from pathlib import Path
from collections import Counter
from copy import deepcopy
import hashlib,json,sys
CORE,SOURCE,OUT=map(Path,sys.argv[1:4]);CORE=CORE.resolve();OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_machine_plan import validate_plan,register_assignment_witness,MachinePlanRejected
from hepta.hia_program_native import emit_program_machine,compile_program_machine
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());fn=p.as_dict()['functions'][0];assert fn['name']=='json_string_size'
regs=('r12','r13','r14','r15','rbx');eligible={'u8','u32','u64','usize','bool'}
def terminals(t):
 if t['op']=='branch':return [t['cond']]+t['then']['args']+t['else']['args']
 return t.get('args',t.get('values',[]))
def plan_mapping(strategy):
 ans={}
 for b in fn['blocks']:
  starts={q['name']:0 for q in b['params']};types={q['name']:q['type'] for q in b['params']}
  for at,o in enumerate(b['ops'],1):
   for q in o['out']:starts[q['name']]=at;types[q['name']]=q['type']
  ends=dict(starts);uses=Counter()
  for at,o in enumerate(b['ops'],1):
   for v in o['args']:ends[v]=at;uses[v]+=1
  for v in terminals(b['term']):ends[v]=len(b['ops'])+1;uses[v]+=1
  spans={r:[] for r in regs}
  def place(v,r):
   a,z=starts[v],ends[v]
   if any(not (z<lo or hi<a) for lo,hi in spans[r]):return False
   spans[r].append((a,z));ans[v]=r;return True
  if strategy=='loop_pinned':
   for names,reg in [(('length','n','wn','tn','bn'),'r12'),(('zero','i','wi','ti','bi'),'r13'),(('initial_size','size','ws','ts','bs','ds'),'r14')]:
    for v in names:
     if v in starts:assert place(v,reg)
  pool=[v for v in starts if types[v] in eligible and v not in ans and uses[v]]
  if strategy=='use_weighted':
   pool.sort(key=lambda v:(-uses[v]/(ends[v]-starts[v]+1),-uses[v],starts[v],v))
  else:pool.sort(key=lambda v:(-uses[v],ends[v]-starts[v],starts[v],v))
  for v in pool:
   for r in regs:
    if place(v,r):break
 return ans
results={}
for strategy in ('loop_pinned','use_weighted'):
 mapping=plan_mapping(strategy)
 plan={'schema':'hepta.hia.agent.machine-plan.v5','core_sha256':p.sha256,'block_order':{},'function_order':['json_string_size'],
       'scratch_registers':{'r10':'r10','r11':'r11'},'instruction_selection':{'move_immediate':'mov32_if_exact','alu_immediate':'imm8_if_exact','scalar_select':'cmov_scalar'},'function_alignment':1,'value_registers':{'json_string_size':mapping}}
 plan=validate_plan(p,plan)
 witness=register_assignment_witness(p,plan['value_registers'],allow_leaf_registers=True)
 # Explicit bad live parameters of same block cannot share a register.
 bad=deepcopy(plan);bad['value_registers']['json_string_size']['wn']='r12';bad['value_registers']['json_string_size']['wi']='r12'
 try:validate_plan(p,bad)
 except MachinePlanRejected as e:reason=str(e)
 else:raise AssertionError('interfering plan was admitted')
 plan_path=OUT/(strategy+'.json');plan_path.write_text(json.dumps(plan,sort_keys=True,separators=(',',':'))+'\n')
 (OUT/(strategy+'.witness.json')).write_text(json.dumps(witness,indent=2,sort_keys=True)+'\n')
 image=emit_program_machine(p,foreign_buffer_exports=(('json_string_size',1<<20),),machine_plan=plan)
 obj=OUT/(strategy+'.o');obj.write_bytes(image.object_bytes)
 so=OUT/(strategy+'.so');compile_program_machine(image,program=p,output=so,kind='shared',linker='ld',machine_plan=plan)
 results[strategy]={'register_assignments':len(mapping),'plan_sha256':sha(plan_path.read_bytes()),'object_sha256':sha(image.object_bytes),'linked_sha256':sha(so.read_bytes()),'interference_control_refused':reason}
print(json.dumps(results,sort_keys=True))
(OUT/'admission.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
