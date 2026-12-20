"""Post-hoc exact occupancy on saved Fresh5 DAGs: no Actor, fit, or new task.
The forward occupancy recurrence is new DP work and is counted explicitly.
"""
from pathlib import Path
from fractions import Fraction as F
import gzip, hashlib, importlib.util, io, json, os, resource, signal, sys, time

ROOT=Path(__file__).resolve().parent
TERMINAL=(0,4,5)
COUNTS={'Actor_calls':0,'model_calls':0,'value_DP_passes':0,'RNG_calls':0,'optimizer_calls':0,
        'occupancy_DP_passes':0,'occupancy_state_visits':0,'occupancy_edge_visits':0,
        'one_step_advantage_rows':0,'changed_action_state_law_rows':0}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def packed(v):return {'numerator_hex':hex(v.numerator),'denominator_hex':hex(v.denominator),'display_float':float(v)}
def exact(items):
    out=[]
    for pair in items:
        need(type(pair)is list and len(pair)==2 and all(type(x)is str for x in pair),'saved rational encoding')
        n,d=[int(x,16) for x in pair];need(d>0,'positive denominator');out.append(F(n,d))
    return out
def occupancy(law,actions,root,counter):
    n=law['n'];need(len(actions)==n and type(root)is int and 0<=root<n,'occupancy extent')
    d=[F(0)]*n;d[root]=F(1);counter['occupancy_DP_passes']+=1
    for i,a in enumerate(actions):
        need(type(a)is int and 0<=a<6 and law['masks'][i][a],'legal stored action')
        counter['occupancy_state_visits']+=1
        if a in TERMINAL:continue
        row=law['edges'][i][a];need(row and sum((p for p,_,_ in row),F(0))==1,'normalized law')
        for p,ch,_fee in row:
            need(i<ch<n,'strict DAG');counter['occupancy_edge_visits']+=1;d[ch]+=d[i]*p
    need(all(F(0)<=p<=1 for p in d),'finite DAG probability')
    return d
def fixtures():
    # Branching cancellation guards against incorrectly inferring zero reachability from zero root change.
    m=[(True,True,False,False,True,True),(True,False,False,False,True,True),(True,False,False,False,True,True)]
    e=[(None,((F(1,2),1,F(0)),(F(1,2),2,F(0))),None,None,None,None),(None,)*6,(None,)*6]
    law={'n':3,'masks':m,'edges':e};c=dict(COUNTS)
    d=occupancy(law,[1,4,4],0,c);need(d==[F(1),F(1,2),F(1,2)],'branch occupancy')
    need(sum((p*a for p,a in zip(d,[F(0),F(1),F(-1)])),F(0))==0,'reachable cancellation')
    need(sum((p*a for p,a in zip(d,[F(0),F(1),F(0)])),F(0))==F(1,2),'positive root')
    need(occupancy(law,[0,4,4],0,c)==[F(1),F(0),F(0)],'unreachable branch')
    return {'synthetic_cases':3,'passed':3,'Hepta_worlds':0,'synthetic_occupancy_passes':2}
def main():
    start=time.monotonic();os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU,(45,46));resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    def alarm(*_):raise TimeoutError('frozen 60-second wall cap')
    signal.signal(signal.SIGALRM,alarm);signal.alarm(60)
    raw=(ROOT/'PROTOCOL_FROZEN.json').read_bytes();need(len(sys.argv)==2 and sha(raw)==sys.argv[1],'root protocol hash')
    p=json.loads(raw);need(sha(Path(__file__).read_bytes())==p['source_sha256'],'frozen source')
    out=ROOT/'run';out.mkdir(mode=0o700)
    def save(name,b):
        need(type(b)is bytes and len(b)<=32*1024**2,'output cap')
        dst=out/name
        with dst.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
        need(dst.read_bytes()==b,'output readback')
        return {'name':name,'bytes':len(b),'sha256':sha(b)}
    save('STARTED.json',canonical({'protocol_sha256':sha(raw),'pid':os.getpid(),'counts':COUNTS,'automatic_retry':False}))
    try:
        blobs={}
        for name,pin in p['inputs'].items():
            b=Path(pin['path']).read_bytes();need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'input pin '+name);blobs[name]=b
        for name in ('outer','supervisor'):
            z=json.loads(blobs[name]);need(z['status']=='COMPLETE' and z['exit_code']==0,'original completed event')
        manifest=json.loads(blobs['manifest'])
        for name,b in blobs.items():
            if name.startswith('private/'):need(manifest['files'][name]=={'bytes':len(b),'sha256':sha(b)},'original output manifest')
        spec=importlib.util.spec_from_file_location('pinned_value_core',p['inputs']['value_core']['path'])
        core=importlib.util.module_from_spec(spec);spec.loader.exec_module(core)
        qualification=fixtures()
        import numpy as np
        worlds=[];vectors=[];states_total=changed_total=0
        for wi in range(16):
            prefix=f'private/world_{wi:02d}/'
            data=json.loads(gzip.decompress(blobs[prefix+'INPUTS.json.gz']))
            saved=json.loads(gzip.decompress(blobs[prefix+'ALL_EXACT_VALUES.json.gz']))
            rec=json.loads(blobs[prefix+'WORLD_COMPLETE.json'])
            states,masks,root=data['states'],data['masks'],data['root'];n=len(states)
            need(n==rec['states'] and root==rec['root'] and rec['global_index']==wi and rec['index']==wi%8
                 and rec['split']==('iid' if wi<8 else 'ood'),'same complete world and local/global index')
            actions={}
            for arm in ('r3','f32_q147'):
                with np.load(io.BytesIO(blobs[prefix+arm+'_ORIGINAL_FORWARD.npz']),allow_pickle=False) as z:
                    need(z['actions'].dtype==np.int64 and z['actions'].shape==(n,) and z['legal_masks'].dtype==np.bool_
                         and z['legal_masks'].shape==(n,6) and np.array_equal(z['legal_masks'],np.asarray(masks,dtype=bool)),'saved action interface')
                    actions[arm]=[int(a) for a in z['actions']]
            changed=[i for i in range(n) if actions['r3'][i]!=actions['f32_q147'][i]]
            states_total+=n;changed_total+=len(changed)
            report={'world':wi,'split':rec['split'],'states':n,'root':root,'changed_states':changed,'laws':{}}
            for name in ('learned','independent'):
                law=core.prepare_law(data['raw_laws'][name],states,masks,COUNTS)
                va=exact(saved['values'][name]['r3']);vb=exact(saved['values'][name]['f32_q147'])
                core.verify_baseline(law,actions['r3'],va,COUNTS);core.verify_baseline(law,actions['f32_q147'],vb,COUNTS)
                adv=[core._row(law,actions['f32_q147'],i,va)-va[i] for i in range(n)]
                COUNTS['one_step_advantage_rows']+=n
                need(all(adv[i]==0 for i in range(n) if i not in changed),'same-action zero advantage')
                d=occupancy(law,actions['f32_q147'],root,COUNTS);terms=[a*b for a,b in zip(d,adv)]
                need(sum(terms,F(0))==vb[root]-va[root],'exact performance difference identity')
                rows=[{'state':i,'tick':states[i]['tick'],'r3_action':actions['r3'][i],'candidate_action':actions['f32_q147'][i],
                       'occupancy':packed(d[i]),'advantage':packed(adv[i]),'root_contribution':packed(terms[i]),
                       'value_delta':packed(vb[i]-va[i])} for i in changed]
                COUNTS['changed_action_state_law_rows']+=len(rows)
                report['laws'][name]={'root_delta':packed(vb[root]-va[root]),'exact_PDI':True,'changed_rows':rows,
                    'changed_reachable':sum(d[i]>0 for i in changed),'changed_unreachable':sum(d[i]==0 for i in changed),
                    'positive_advantage':sum(adv[i]>0 for i in changed),'zero_advantage':sum(adv[i]==0 for i in changed),
                    'negative_advantage':sum(adv[i]<0 for i in changed),'all_state_value_nonnegative':all(b>=a for a,b in zip(va,vb))}
                encode=lambda xs:[[hex(v.numerator),hex(v.denominator)] for v in xs]
                vectors.append({'world':wi,'law':name,'occupancy':encode(d),'advantage':encode(adv),'root_contribution':encode(terms)})
            worlds.append(report)
        need(states_total==7140 and changed_total==5,'same batch totals')
        need(COUNTS['occupancy_DP_passes']==32 and COUNTS['occupancy_state_visits']==14280,'frozen new DP count')
        for name,pin in p['inputs'].items():need(sha(Path(pin['path']).read_bytes())==pin['sha256'],'terminal input '+name)
        vp=save('ALL_EXACT_OCCUPANCIES_AND_ADVANTAGES.private.json.gz',gzip.compress(canonical(vectors),mtime=0))
        result={'schema':'wsp.fresh5.saved-occupancy-advantage.v1','status':'COMPLETE','protocol_sha256':sha(raw),
            'scope':'Post-hoc on exposed Fresh5. Original two endpoint laws only; no continuous-law claim.',
            'worlds':worlds,'counts':COUNTS,'synthetic_checks':qualification,'full_vectors':vp,
            'states':states_total,'changed_actions':changed_total,'quality_admission':False,
            'worker_wall_seconds':time.monotonic()-start,'worker_CPU_seconds':time.process_time(),
            'max_RSS_bytes':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
        rp=save('RESULT.json',canonical(result));save('COMPLETE.json',canonical({'status':'COMPLETE','result':rp,'automatic_retry':False}))
        print(json.dumps({'status':'COMPLETE','result':rp,'counts':COUNTS,
                         'changed_worlds':[w for w in worlds if w['changed_states']]},sort_keys=True),flush=True)
    except BaseException as error:
        save('FAILURE.json',canonical({'status':'INCOMPLETE_NO_RETRY','error':repr(error),'counts':COUNTS,
              'wall_seconds':time.monotonic()-start,'CPU_seconds':time.process_time()}));raise
    finally:signal.alarm(0)
if __name__=='__main__':main()
