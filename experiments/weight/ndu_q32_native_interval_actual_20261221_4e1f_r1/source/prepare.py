"""Prepare exact Q32 interval-bound HIA and an independent finite workload.

No compiler, VM, native code, model, optimizer, or provider is invoked here.
"""
from pathlib import Path
from itertools import product
import copy, hashlib, json

ROOT=Path(__file__).resolve().parents[1]
S=1<<32; SIGN=1<<63; MASK=(1<<64)-1

def encoded(value):return value & MASK
def param(name):return {'name':name,'type':'u64'}
def op(kind,args,out,ty='u64',attrs=None):
    return {'op':kind,'args':args,'out':[{'name':out,'type':ty}],'attrs':attrs or {}}
def saved(name,value,compact=False):
    p=ROOT/name;p.parent.mkdir(parents=True,exist_ok=True)
    b=(json.dumps(value,ensure_ascii=False,sort_keys=True,**({'separators':(',',':')} if compact else {'indent':2}))+'\n').encode()
    with p.open('xb') as f:f.write(b)
    return {'path':name,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}

def bound_function(which):
    names=['instant_low','instant_high','discount_low','discount_high','future_low','future_high','lower','upper']
    inputs=[param(n) for n in names]
    entry=[op('const',[],'sign',attrs={'value':SIGN}),op('const',[],'scale',attrs={'value':S})]
    signed=['instant_low','instant_high','future_low','future_high','lower','upper']
    for n in signed:entry.append(op('bit.xor',[n,'sign'],n+'_biased'))
    predicates=[
        ('compare.lt',['lower_biased','upper_biased'],'bounds_valid'),
        ('compare.le',['instant_low_biased','instant_high_biased'],'instant_order'),
        ('compare.le',['future_low_biased','future_high_biased'],'future_order'),
        ('compare.ge',['instant_low_biased','lower_biased'],'instant_lower_valid'),
        ('compare.le',['instant_high_biased','upper_biased'],'instant_upper_valid'),
        ('compare.ge',['future_low_biased','lower_biased'],'future_lower_valid'),
        ('compare.le',['future_high_biased','upper_biased'],'future_upper_valid'),
        ('compare.le',['discount_low','discount_high'],'discount_order'),
        ('compare.le',['discount_high','scale'],'discount_upper_valid'),
    ]
    for kind,args,out in predicates:entry.append(op(kind,args,out,'bool'))
    valid=predicates[0][2]
    for i,(_,_,test) in enumerate(predicates[1:],1):
        nxt='valid_'+str(i);entry.append(op('bool.and',[valid,test],nxt,'bool'));valid=nxt
    side='low' if which=='lower' else 'high'
    carried=['instant_'+side,'discount_low','discount_high','future_'+side,'lower','upper','sign']
    rename={n:'bound_'+n for n in carried}
    neg='future_negative'
    compute=[op('compare.ge',[rename['future_'+side],rename['sign']],neg,'bool')]
    d_then='discount_high' if which=='lower' else 'discount_low'
    d_else='discount_low' if which=='lower' else 'discount_high'
    compute.append(op('select',[neg,rename[d_then],rename[d_else]],'endpoint_discount'))
    compute.append(op('call',[rename['instant_'+side],'endpoint_discount',rename['future_'+side],rename['lower'],rename['upper']],'bound_value',attrs={'function':'ndu_q32_step'}))
    return {'name':'ndu_q32_'+which,'params':inputs,'returns':['u64'],'effects':['trap'],'entry':'entry','blocks':[
        {'id':'entry','params':inputs,'ops':entry,'term':{'op':'branch','cond':valid,'then':{'target':'bound','args':carried},'else':{'target':'invalid','args':[]}}},
        {'id':'bound','params':[param(rename[n]) for n in carried],'ops':compute,'term':{'op':'ret','values':['bound_value']}},
        {'id':'invalid','params':[],'ops':[],'term':{'op':'trap','code':'bounds'}},
    ]}

def integer_point(i,d,u,l,h):
    """Independent arbitrary-precision signed product and ties-to-even division."""
    n=d*u;q,r=divmod(abs(n),S)
    if 2*r>S or (2*r==S and q%2):q+=1
    if n<0:q=-q
    return min(h,max(l,i+q))

def valid_box(a):
    il,ih,dl,dh,ul,uh,l,h=a
    return (-SIGN<=l<h<SIGN and l<=il<=ih<=h and l<=ul<=uh<=h and 0<=dl<=dh<=S)

def independent_bounds(a):
    if not valid_box(a):return None
    il,ih,dl,dh,ul,uh,l,h=a
    values=[integer_point(i,d,u,l,h) for i,d,u in product((il,ih),(dl,dh),(ul,uh))]
    return [min(values),max(values)]

def main():
    step_path=ROOT/'source_snapshot/ndu_q32_step.hia.json'
    step_raw=step_path.read_bytes()
    assert hashlib.sha256(step_raw).hexdigest()=='cf52f28121c2a37ea6ddbb54ee5e0074a1cd3c9d2f8f93321225fc3c710354b5'
    old=json.loads(step_raw);step=copy.deepcopy(old['functions'][0])
    program={'schema':'hepta.hia.program.v1','module':'ndu_q32_exact_interval','exports':['ndu_q32_lower','ndu_q32_upper'],'functions':[step,bound_function('lower'),bound_function('upper')]}
    assert program['functions'][0]==old['functions'][0]
    intervals_i=[(-2,-2),(-2,2),(0,0),(2,2)]
    intervals_u=[(-3,-3),(-3,3),(0,0),(3,3)]
    intervals_d=[(0,0),(0,2),(1,3),(S//2-1,S//2+1),(S-2,S)]
    boxes=[]
    for (il,ih),(ul,uh),(dl,dh) in product(intervals_i,intervals_u,intervals_d):
        boxes.append(('small_rectangle',(il,ih,dl,dh,ul,uh,-8,8)))
    for l,h in [(-SIGN,SIGN-1),(-SIGN,-SIGN+10),(SIGN-11,SIGN-1),(-10,-1),(1,10),(-S,S)]:
        for (il,ih),(dl,dh) in product([(l,l),(l,h),(h,h)],[(0,S),(S//2,S//2),(S,S)]):
            boxes.append(('edge_rectangle',(il,ih,dl,dh,l,h,l,h)))
    invalid=[
        (1,0,0,S,-1,1,-2,2),(-1,1,0,S,1,0,-2,2),
        (-1,1,2,1,-1,1,-2,2),(-1,1,0,S+1,-1,1,-2,2),
        (0,0,0,S,0,0,0,0),(0,0,0,S,0,0,1,-1),
        (-3,1,0,S,-1,1,-2,2),(-1,3,0,S,-1,1,-2,2),
        (-1,1,0,S,-3,1,-2,2),(-1,1,0,S,-1,3,-2,2),
    ]
    boxes.extend(('invalid_rectangle',a) for a in invalid)
    cases=[];descriptions=[];brute=[];oracle_calls=0;brute_calls=0
    for bidx,(group,a) in enumerate(boxes):
        expected=independent_bounds(a)
        if expected is not None:oracle_calls+=8
        if group=='small_rectangle':
            il,ih,dl,dh,ul,uh,l,h=a
            all_values=[integer_point(i,d,u,l,h) for i in range(il,ih+1) for d in range(dl,dh+1) for u in range(ul,uh+1)]
            brute_calls+=len(all_values)
            assert [min(all_values),max(all_values)]==expected
            brute.append({'box_index':bidx,'integer_points':len(all_values),'minmax':expected})
        for side,function in enumerate(('ndu_q32_lower','ndu_q32_upper')):
            outcome={'status':'trapped'} if expected is None else {'status':'returned','values':[encoded(expected[side])]}
            cases.append({'function':function,'arguments':[encoded(v) for v in a],'expected':outcome})
            descriptions.append({'case_index':len(cases)-1,'box_index':bidx,'group':group,'signed_box':list(a),'side':function})
    assert len(boxes)==144 and len(cases)==288
    wire=copy.deepcopy(cases)
    for c in wire:
        if c['expected']['status']=='returned':del c['expected']
    workload={'schema':'hepta.hia.agent.workload.v1','cases':cases,'warmup_iterations':0,'repetitions':1}
    workload_wire={**workload,'cases':wire}
    files=[saved('ndu_q32_interval.hia.json',program),saved('WORKLOAD.json',workload),saved('WORKLOAD_WIRE.json',workload_wire,True),saved('CASE_DESCRIPTIONS.json',descriptions),saved('ORACLE_EXPECTED.json',{'cases':[c['expected'] for c in cases]}),saved('PREPARATION_BRUTE_FORCE.json',{'small_boxes':len(brute),'point_oracle_calls':brute_calls,'records':brute})]
    assert files[0]['bytes']<=65536 and files[2]['bytes']<=65536
    files.append(saved('OBJECTIVE.json',{'schema':'hepta.hia.agent.objective.v1','metric':'artifact_bytes','required_claims':['core_admission','encoding_check'],'allow_unchanged':True,'min_improvement_ratio':0,'require_net_benefit':False}))
    files.append(saved('COST_POLICY.json',{'schema':'hepta.hia.agent.cost-policy.v1','expected_invocations':'288','external_costs_complete':False,'external_costs':{'model_tokens':None,'model_wall_ns':None,'discovery_wall_ns':None}}))
    saved('PREPARATION_SUMMARY.json',{'status':'PREPARED_ONLY','event_key':'wsp4e1f-ndu-q32-native-interval-20261221-r1','files':files,'box_count':len(boxes),'case_count':len(cases),'normal_cases':268,'expected_traps':20,'source_function_count':3,'source_export_count':2,'source_operation_count':sum(len(b['ops']) for f in program['functions'] for b in f['blocks']),'unchanged_private_step':{'bytes':len(step_raw),'sha256':hashlib.sha256(step_raw).hexdigest()},'endpoint_oracle_calls':oracle_calls,'preparation_brute_force_points':brute_calls,'preparation_model_calls':0,'preparation_compiler_calls':0,'preparation_VM_calls':0,'preparation_native_calls':0,'production_changes':0})
    print(json.dumps({'files':files,'boxes':len(boxes),'cases':len(cases),'endpoint_oracle_calls':oracle_calls,'brute_force_points':brute_calls}))

if __name__=='__main__':main()
