"""Post-hoc target analysis on saved DAGs, exact values and occupancies.

No new model, candidate, fit, value recurrence or occupancy recurrence.
All-action Bellman substitutions and path graph traversals are counted.
"""
from pathlib import Path
from fractions import Fraction as F
import gzip, hashlib, importlib.util, io, json, os, resource, signal, sys, time

ROOT=Path(__file__).resolve().parent
TERMINAL=(0,4,5)
COUNTS={'Actor_calls':0,'model_calls':0,'candidate_constructions':0,
        'value_DP_passes':0,'occupancy_DP_passes':0,'optimizer_calls':0,'RNG_calls':0,
        'all_action_Bellman_substitutions':0,'occupancy_flow_checks':0,
        'occupancy_flow_rows':0,'occupancy_flow_edges':0,'path_graph_passes':0,
        'path_graph_state_visits':0,'path_graph_edge_visits':0}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def packed(v):return {'numerator_hex':hex(v.numerator),'denominator_hex':hex(v.denominator),'display_float':float(v)}
def exact(items):
    out=[]
    for pair in items:
        need(type(pair)is list and len(pair)==2 and all(type(x)is str for x in pair),'rational encoding')
        n,d=[int(x,16) for x in pair];need(d>0,'positive denominator');out.append(F(n,d))
    return out
def read_pinned(pin):
    fd=os.open(pin['path'],os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(s.st_size==pin['bytes'],'pinned byte count')
        with os.fdopen(fd,'rb',closefd=False) as f:b=f.read(pin['bytes']+1)
        t=os.fstat(fd)
        need((s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),'stable read')
    finally:os.close(fd)
    need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'whole-file input SHA');return b
def flow_and_paths(law,actions,d,root):
    n=law['n'];need(len(d)==len(actions)==n,'occupancy dimensions')
    incoming=[F(0)]*n;incoming[root]=F(1)
    parents=[None]*n;paths=[None]*n;paths[root]=[];products=[F(0)]*n;products[root]=F(1)
    COUNTS['occupancy_flow_checks']+=1;COUNTS['path_graph_passes']+=1
    for i,a in enumerate(actions):
        need(law['masks'][i][a] and 0<=d[i]<=1,'legal saved policy and probability')
        COUNTS['occupancy_flow_rows']+=1;COUNTS['path_graph_state_visits']+=1
        if a in TERMINAL:continue
        for probability,ch,fee in law['edges'][i][a]:
            # Use only saved d[i], never the accumulated incoming[i].
            incoming[ch]+=d[i]*probability;COUNTS['occupancy_flow_edges']+=1
            COUNTS['path_graph_edge_visits']+=1
            if paths[i] is not None and probability>0 and paths[ch] is None:
                parents[ch]=(i,a,probability)
                paths[ch]=paths[i]+[(i,a,ch,probability)]
                products[ch]=products[i]*probability
    need(incoming==d,'direct occupancy flow identity for R3')
    need(all((paths[i] is not None)==(d[i]>0) and 0<=products[i]<=d[i] for i in range(n)), 'positive paths cover exact support')
    return paths,products
def synthetic_checks(core):
    # Positive local advantage needs both preserved reachability and global safety.
    law={'n':3,'masks':((True,True,False,False,True,True),(True,False,False,False,True,True),(True,False,False,False,True,True)),
         'rewards':((F(0),)*6,(F(0),F(0),F(0),F(0),F(1,5),F(0)),(F(0),F(0),F(0),F(0),F(0),F(-3,10))),
         'edges':((None,((F(1,2),1,F(0)),(F(1,2),2,F(0))),None,None,None,None),(None,)*6,(None,)*6)}
    c={};v=core.evaluate(law,[1,4,0],c,3,9)
    need(v[0]==F(1,10),'preserved path and safe other actions')
    need(core.evaluate(law,[0,4,0],c,3,9)[0]==0,'breaking the path removes root gain')
    need(core.evaluate(law,[1,4,5],c,3,9)[0]==F(-1,20),'unsafe other action can offset gain')
    return {'synthetic_cases':3,'passed':3,'synthetic_value_DP_passes':c['fresh_value_passes'],
            'synthetic_value_updates':c['fresh_value_updates'],'Hepta_worlds':0}
def main():
    start=time.monotonic();os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU,(60,61));resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    def alarm(*_):raise TimeoutError('frozen 90 second wall cap')
    signal.signal(signal.SIGALRM,alarm);signal.alarm(90)
    raw=(ROOT/'PROTOCOL_FROZEN.json').read_bytes();need(len(sys.argv)==2 and sha(raw)==sys.argv[1],'root protocol SHA')
    p=json.loads(raw);need(sha(Path(__file__).read_bytes())==p['source_sha256'],'frozen source')
    out=ROOT/'run';out.mkdir(mode=0o700)
    def save(name,b):
        need(len(b)<=32*1024**2,'output cap')
        with (out/name).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
        need((out/name).read_bytes()==b,'output readback')
        return {'name':name,'bytes':len(b),'sha256':sha(b)}
    save('STARTED.json',canonical({'protocol_sha256':sha(raw),'counts':COUNTS,'automatic_retry':False}))
    try:
        blobs={k:read_pinned(v) for k,v in p['inputs'].items()}
        for name in ('outer','supervisor'):
            z=json.loads(blobs[name]);need(z['status']=='COMPLETE' and z['exit_code']==0,'original successful terminal')
        prior=json.loads(blobs['occupancy_result']);need(prior['status']=='COMPLETE' and prior['states']==7140,'original occupancy result')
        vector=prior['full_vectors'];need(vector['sha256']==sha(blobs['occupancy_vectors']) and vector['bytes']==len(blobs['occupancy_vectors']),'original vector commitment')
        vectors=json.loads(gzip.decompress(blobs['occupancy_vectors']))
        dmap={(z['world'],z['law']):exact(z['occupancy']) for z in vectors};need(len(dmap)==32,'complete original occupancies')
        manifest=json.loads(blobs['manifest'])
        for name,b in blobs.items():
            if name.startswith('private/'):need(manifest['files'][name]=={'bytes':len(b),'sha256':sha(b)},'original output manifest')
        spec=importlib.util.spec_from_file_location('pinned_value_core',p['inputs']['value_core']['path'])
        core=importlib.util.module_from_spec(spec);spec.loader.exec_module(core)
        synthetic=synthetic_checks(core)
        import numpy as np
        worlds=[];all_targets=[];total_states=0
        for wi in range(16):
            prefix=f'private/world_{wi:02d}/'
            data=json.loads(gzip.decompress(blobs[prefix+'INPUTS.json.gz']))
            saved=json.loads(gzip.decompress(blobs[prefix+'ALL_EXACT_VALUES.json.gz']))
            rec=json.loads(blobs[prefix+'WORLD_COMPLETE.json']);n=len(data['states']);root=data['root'];total_states+=n
            need(n==rec['states'] and root==rec['root'] and rec['global_index']==wi,'world identity')
            with np.load(io.BytesIO(blobs[prefix+'r3_ORIGINAL_FORWARD.npz']),allow_pickle=False) as z:
                need(z['actions'].dtype==np.int64 and z['actions'].shape==(n,) and z['q'].dtype==np.float64 and z['q'].shape==(n,6),'original action and score shape')
                need(np.isfinite(z['q']).all() and np.array_equal(z['legal_masks'],np.asarray(data['masks'],dtype=bool)),'finite scores and original mask')
                actions=[int(a) for a in z['actions']];q=z['q'].copy()
            fixed=[[a]*n for a in range(6)];laws={};adv={};paths={};products={}
            for name in ('learned','independent'):
                law=core.prepare_law(data['raw_laws'][name],data['states'],data['masks'],COUNTS)
                value=exact(saved['values'][name]['r3']);core.verify_baseline(law,actions,value,COUNTS)
                paths[name],products[name]=flow_and_paths(law,actions,dmap[(wi,name)],root)
                adv[name]=[[None]*6 for _ in range(n)]
                for i in range(n):
                    for a in range(6):
                        if law['masks'][i][a]:
                            adv[name][i][a]=core._row(law,fixed[a],i,value)-value[i]
                            COUNTS['all_action_Bellman_substitutions']+=1
                laws[name]=law
            targets=[];positive_unreachable=0;common_safe=0
            for i in range(n):
                legal=[a for a in range(6) if data['masks'][i][a]]
                need(actions[i]==max(legal,key=lambda a:(q[i,a],-a)),'first legal maximum preserved')
                safe=[a for a in legal if all(adv[name][i][a]>=0 for name in ('learned','independent'))]
                need(actions[i] in safe,'baseline action jointly safe');common_safe+=len(safe)
                for a in safe:
                    if not all(adv[name][i][a]>0 for name in ('learned','independent')):continue
                    if not all(dmap[(wi,name)][i]>0 for name in ('learned','independent')):
                        positive_unreachable+=1;continue
                    terminal_legal=[t for t in TERMINAL if t in legal]
                    terminal_best=max(terminal_legal,key=lambda t:(q[i,t],-t)) if terminal_legal else None
                    score=min(dmap[(wi,name)][i]*adv[name][i][a] for name in ('learned','independent'))
                    row={'world':wi,'split':rec['split'],'state':i,'tick':data['states'][i]['tick'],
                         'R3_action':actions[i],'target_action':a,'common_safe_actions':safe,
                         'joint_occupancy_advantage_ranking_score':packed(score),
                         'fixed_B_unlimited_Q_cannot_choose_target':a in TERMINAL and a!=terminal_best,
                         'saved_score_deficit_to_R3':float(q[i,actions[i]]-q[i,a]),'laws':{}}
                    for name in ('learned','independent'):
                        row['laws'][name]={'advantage':packed(adv[name][i][a]),'original_occupancy':packed(dmap[(wi,name)][i]),
                            'one_path_probability':packed(products[name][i]),
                            'conditional_root_gain_lower_bound':packed(products[name][i]*adv[name][i][a]),
                            'path_to_preserve':[{'state':u,'action':ac,'child':v,'probability':packed(pr)} for u,ac,v,pr in paths[name][i]]}
                    targets.append((score,row))
            targets.sort(key=lambda x:(-x[0],x[1]['state'],x[1]['target_action']))
            rows=[x[1] for x in targets];all_targets.extend(rows)
            worlds.append({'world':wi,'split':rec['split'],'states':n,'common_safe_state_actions':common_safe,
                           'strict_positive_both_but_unreachable_state_actions':positive_unreachable,
                           'reachable_strict_positive_both_targets':len(rows),
                           'targets_blocked_by_fixed_B_terminal_order':sum(x['fixed_B_unlimited_Q_cannot_choose_target'] for x in rows),
                           'highest_occupancy_advantage_target':rows[0] if rows else None})
        need(total_states==7140 and COUNTS['path_graph_passes']==32 and COUNTS['occupancy_flow_rows']==14280,'same complete 16-world domain')
        for k,pin in p['inputs'].items():need(sha(read_pinned(pin))==pin['sha256'],'terminal source closure')
        tp=save('ALL_REACHABLE_TARGETS.private.json.gz',gzip.compress(canonical(all_targets),mtime=0))
        result={'schema':'wsp.fresh5.reachable-strict-target-scan.v1','status':'COMPLETE','protocol_sha256':sha(raw),
                'worlds':worlds,'counts':COUNTS,'synthetic_checks':synthetic,'states':total_states,'targets':len(all_targets),'complete_targets':tp,
                'actual_weight_candidate_generated':False,'quality_gain_observed':False,
                'conditional_theorem':'If the new policy chooses a listed target, preserves the listed R3 path actions, and chooses common-safe actions at every other state, its root improvement in each fixed law is at least the listed positive path probability times advantage.',
                'scope':'Post-hoc on exposed Fresh5, two original fixed laws. Original d reused then independently checked by exact local flow equations. No new scientific sampling.',
                'wall_seconds':time.monotonic()-start,'CPU_seconds':time.process_time(),'max_RSS_bytes':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
        rp=save('RESULT.json',canonical(result));save('COMPLETE.json',canonical({'status':'COMPLETE','result':rp,'automatic_retry':False}))
        print(json.dumps({'status':'COMPLETE','result':rp,'targets':len(all_targets),'world_counts':[(w['world'],w['reachable_strict_positive_both_targets']) for w in worlds],
                         'counts':COUNTS,'wall_seconds':result['wall_seconds'],'CPU_seconds':result['CPU_seconds']},sort_keys=True),flush=True)
    except BaseException as error:
        save('FAILURE.json',canonical({'status':'INCOMPLETE_NO_RETRY','error':repr(error),'counts':COUNTS,
                                     'wall_seconds':time.monotonic()-start,'CPU_seconds':time.process_time()}));raise
    finally:signal.alarm(0)
if __name__=='__main__':main()
