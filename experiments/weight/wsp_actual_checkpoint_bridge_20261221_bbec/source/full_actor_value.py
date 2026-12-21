"""Unmodified full Actor definitions and exact fixed-law policy differences."""
import ast,gzip,json,math,struct,time
from fractions import Fraction as F
from bridge_common import need,sha,load_module

def evaluate(inputs,out,parent_raw,candidate_raw,reference_raw,native_states):
    import numpy as np
    base=inputs/'original/preparation/inputs59'
    export=json.loads((inputs/'actor_definitions_export.json').read_bytes())['export']
    definitions=export['definitions']
    for n in ('legacy_task.py','joint_task.py'):
        need(sha(definitions[n]['definition'].encode())==definitions[n]['definition_sha256'],'bound original public-feature definition')
    ns={'np':np}; exec(compile(definitions['legacy_task.py']['definition'],'original_legacy_public_features.py','exec'),ns)
    old=ns['public_features']; ns={'np':np,'legacy_public_features':old}
    exec(compile(definitions['joint_task.py']['definition'],'original_joint_public_features.py','exec'),ns)
    public=ns['public_features']
    class ObservedNumpy:
        def __init__(self): self.hidden=[]
        def __getattr__(self,name): return getattr(np,name)
        def tanh(self,value):
            result=np.tanh(value); self.hidden.append(result.copy()); return result
    observed=ObservedNumpy()
    source=(base/'original_actor_core__original_actor_core.py').read_bytes()
    tree=ast.parse(source); nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef,ast.Assign))]
    ns={'np':observed,'public_features':public}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'original_joint_deploy.py','exec'),ns)
    Actor=ns['NumpyPolicy']; core=load_module('bridge_original_value_core',base/'original_value_core__original_value_core.py')
    world=json.loads(gzip.decompress((base/'world_gzip__world_gzip.json.gz').read_bytes()))
    n=len(world['states']); need(n==319,'complete retained world')
    raws=dict(parent=parent_raw,candidate=candidate_raw,reference_r3=reference_raw)
    predictions,actions,hidden,times={},{},{},{}
    for name,raw in raws.items():
        actor=Actor(json.loads(gzip.decompress(raw)))
        predictions[name],actions[name],hidden[name],times[name]=[],[],[],[]
        for i,state in enumerate(world['states']):
            count=len(observed.hidden); start=time.process_time_ns()
            p=actor.predict(world['public'],state); times[name].append(time.process_time_ns()-start)
            need(len(observed.hidden)==count+1,'one original body tanh call per full Actor')
            v=list(p['q'])+[p['belief'],p['logit']]+list(p['mass'])+list(p['bank'])
            need(len(v)==50 and all(math.isfinite(x) for x in v),'complete finite original Actor output')
            action=max((a for a,m in enumerate(world['masks'][i]) if m),key=lambda a:p['q'][a])
            predictions[name].append(v); actions[name].append(action); hidden[name].append(observed.hidden[-1])
        predictions[name]=np.asarray(predictions[name],dtype='<f8'); hidden[name]=np.asarray(hidden[name],dtype='<f8')
        out.put(name+'_FORWARD.f64le',predictions[name].tobytes())
        out.put(name+'_H48.f64le',hidden[name].tobytes()); out.put(name+'_ACTIONS.u8',bytes(actions[name]))
    fixed=[0,4,5]+list(range(6,50))
    fixed_equal=all(np.array_equal(predictions['parent'][:,fixed].view('<u8'),predictions[a][:,fixed].view('<u8')) for a in ('candidate','reference_r3'))
    need(fixed_equal,'actual STOP Call Put Belief mass bank words unchanged')
    cached_h=np.frombuffer((base/'H48__H48.f64le').read_bytes(),dtype='<f8').reshape(319,48)
    cached_f=np.frombuffer((base/'forward50__forward50.f64le').read_bytes(),dtype='<f8').reshape(319,50)
    native_actions=[max((a for a in range(6) if s.legal_mask&(1<<a)),key=lambda a:struct.unpack('<d',struct.pack('<Q',s.scores[a]))[0]) for s in native_states]
    native_diff=[i for i,(a,b) in enumerate(zip(native_actions,actions['candidate'])) if a!=b]
    result=dict(Actor_calls=957,full_original_body_executed=True,fixed_channels_bit_equal=fixed_equal,
        captured_H48_different_words=int(np.count_nonzero(hidden['candidate'].view('<u8')!=cached_h.view('<u8'))),
        captured_forward50_different_words=int(np.count_nonzero(predictions['candidate'].view('<u8')!=cached_f.view('<u8'))),
        native_vs_actual_Actor_candidate_different_actions=native_diff,
        candidate_changed_actions_vs_parent=[i for i,(a,b) in enumerate(zip(actions['candidate'],actions['parent'])) if a!=b],
        cpu_ns_by_arm_and_state=times,laws={})
    counter={}
    for lawname,lawraw in world['raw_laws'].items():
        law=core.prepare_law(lawraw,world['states'],world['masks'],counter)
        values={a:core.evaluate(law,actions[a],counter,6,1914) for a in raws}
        saved=json.loads(gzip.decompress((base/('catalog_reference_values_'+lawname+'__catalog_reference_values_'+lawname+'.json.gz')).read_bytes()))
        saved_values=[F(x) for x in saved['values_exact']]
        saved_actions=list((base/'catalog_reference_actions__catalog_reference_actions.u8').read_bytes())
        core.verify_baseline(law,saved_actions,saved_values,counter)
        occupancy=[F(0)]*n; occupancy[world['root']]=F(1); visits=[F(1)]*n
        for i in range(n):
            edges=law['edges'][i][actions['candidate'][i]]
            if edges is not None:
                for probability,child,fee in edges: occupancy[child]+=occupancy[i]*probability
        for i in range(n-1,-1,-1):
            edges=law['edges'][i][actions['candidate'][i]]
            if edges is not None: visits[i]+=sum(p*visits[ch] for p,ch,f in edges)
        comparisons={}
        full=dict(values={k:[str(x) for x in v] for k,v in values.items()},
            candidate_root_occupancy=[str(x) for x in occupancy],
            candidate_expected_model_calls_from_each_state=[str(x) for x in visits],comparisons={})
        for baseline,bv in (('parent',values['parent']),('reference_r3',values['reference_r3']),('saved_reference_r3',saved_values)):
            delta=[a-b for a,b in zip(values['candidate'],bv)]
            advantage=[core._row(law,actions['candidate'],i,bv)-bv[i] for i in range(n)]
            reconstructed=[F(0)]*n
            for i in range(n-1,-1,-1):
                edges=law['edges'][i][actions['candidate'][i]]
                reconstructed[i]=advantage[i]+(sum(p*reconstructed[ch] for p,ch,f in edges) if edges else F(0))
            need(delta==reconstructed and delta[0]==sum(o*a for o,a in zip(occupancy,advantage)),'exact policy-difference resolvent and root occupancy identity')
            limits=[d/t for d,t in zip(delta,visits)]
            comparisons[baseline]=dict(negative=sum(d<0 for d in delta),positive=sum(d>0 for d in delta),zero=sum(d==0 for d in delta),
                negative_states=[i for i,d in enumerate(delta) if d<0],root_delta_exact=str(delta[0]),minimum_delta_exact=str(min(delta)),
                root_expected_model_calls_exact=str(visits[0]),
                maximum_uniform_extra_cost_for_all_state_nondecrease_exact=str(min(limits)),
                maximum_uniform_extra_cost_for_root_nondecrease_exact=str(delta[0]/visits[0]),
                cost_affine_formula='DeltaV_i(c)=DeltaV_i(0)-c*expected_candidate_model_calls_i, c>=0',
                policy_difference_identity_exact=True,root_occupancy_weighted_advantage_exact=str(sum(o*a for o,a in zip(occupancy,advantage))))
            full['comparisons'][baseline]=dict(delta=[str(x) for x in delta],advantage=[str(x) for x in advantage],uniform_cost_limits=[str(x) for x in limits])
        result['laws'][lawname]=comparisons; out.json('EXACT_VALUE_AND_OCCUPANCY_'+lawname+'.json',full)
    result['counts']=counter; out.json('FULL_ACTOR_AND_VALUE_RESULT.json',result)
    return result
