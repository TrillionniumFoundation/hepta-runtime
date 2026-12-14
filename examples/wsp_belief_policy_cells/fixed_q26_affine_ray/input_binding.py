"""Bind the exposed ray to retained machine endpoints; never call a model."""
import gzip,io,json,struct,zipfile
from fractions import Fraction as F
from bounded_io import archive,bound,canonical,digest,npy,packed_rows,sha
from input_archives import check_snapshot,checkpoints,parse
from input_graphs import LAWS,ARMS,action_hash,cached_values,point_graph

WORLD_ARRAY_NAMES={'H','scores','target','baseline_actions','checked_actions','masks',
    'learned__posterior','learned__terminal_rewards','independent__posterior','independent__terminal_rewards'}

def read_arrays(raw,expected,wanted,cost):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if len(names)!=len(set(names)) or set(names)!={x+'.npy' for x in expected}:
            raise ValueError('exact retained NPZ member set')
        answer={}
        for name,shape,dtype in wanted:
            if z.getinfo(name+'.npy').file_size>1000000:raise ValueError('cached array extent')
            if cost['cached_arrays_materialized']>=5:raise ValueError('cached array budget')
            answer[name]=npy(z.read(name+'.npy'),shape,dtype)
            cost['cached_arrays_materialized']+=1
    return answer

def completion_chain(archives,p,prior):
    c30,c32,c4=(archives[k] for k in ('snapshot','Q26_cache','four_arm'))
    check_snapshot(c30,prior)
    r32=parse(c32['run/RESULTS.json']);f32=parse(c32['run/COMPLETE_FORWARD.json'])
    t32=parse(c32['HOST_TRANSPORT_RECEIPT.json'])
    if (r32['protocol_sha256']!=prior['Q26']['protocol_sha256'] or not r32['all_declared_gates_pass']
            or r32['snapshot_archive_sha256']!=prior['snapshot']['archive_sha256']
            or not f32['all_execution_gates_pass'] or t32['scientific_process_return_code']!=0
            or not t32['all_declared_scientific_gates_pass']):raise ValueError('Q26 completion binding')
    r4=parse(c4['evidence/RESULTS.json']);t4=parse(c4['HOST_TRANSPORT_RECEIPT.json'])
    f4=parse(c4['evidence/COMPLETE_FORWARD.json'])
    if (r4['protocol_sha256']!=p['retained_four_arm_protocol']['sha256']
            or r4['status']!='measurement_complete' or not r4['structural_execution_gates_pass']
            or not r4['source_checkpoint_unchanged'] or not r4['frozen_archives_unchanged']
            or t4['child_returncode']!=0 or not t4['completed_measurement']
            or t4['protocol_sha256']!=r4['protocol_sha256']):raise ValueError('four-arm completion binding')
    if (not r4['numeric_profile_before']['all_declared_profile_gates_pass']
            or r4['numeric_profile_before']!=r4['numeric_profile_after']):raise ValueError('retained profile gates')
    if (c4['private/RUNTIME_BEFORE.json']!=c4['private/RUNTIME_AFTER.json']
            or c4['private/RUNTIME_BEFORE.json']!=c32['private/RUNTIME_BEFORE.json']
            or c32['private/RUNTIME_BEFORE.json']!=c32['private/RUNTIME_AFTER.json']):
        raise ValueError('same retained machine runtime profile')
    return f32,f4,dict(four_arm_protocol_sha256=r4['protocol_sha256'],
        retained_profile=r4['numeric_profile_before'],
        current_operation='stdlib exact rational analysis of retained data; no model runtime')

def load(p,source,cost):
    prior=parse(bound(source/p['retained_four_arm_protocol']['file'],p['retained_four_arm_protocol']))
    archives={key:archive(p['inputs'][key]['path'],p['inputs'][key])
        for key in ('snapshot','Q26_cache','four_arm')}
    f32,f4,chain=completion_chain(archives,p,prior)
    old,new,words=checkpoints(p['inputs'],archives,prior);delta=[y-x for x,y in zip(old,new,strict=True)]
    arrays=read_arrays(archives['Q26_cache']['private/CANDIDATE_FORWARD.npz'],
        {'world_state','scores','hidden_audit'},
        [('world_state',(1004,2),'<i8'),('scores',(1004,6),'<f8'),('hidden_audit',(1004,49),'<f8')],cost)
    coords=arrays['world_state'][0];qs,qbytes=arrays['scores'];hh,hbytes=arrays['hidden_audit']
    expected_coords=[(wi,si) for wi,w in enumerate(prior['world_identity']) for si in range(w['states'])]
    if coords!=expected_coords:raise ValueError('retained coordinate order')
    worlds=[];rows=[];offset=0
    for wi,expected in enumerate(prior['world_identity']):
        n=expected['states'];c30=archives['snapshot'];obs=parse(c30['run/WORLD_'+str(wi)+'.json'])
        if (obs['world_id']!=expected['world_id'] or obs['states']!=n
                or obs['H']['native_bytes_sha256']!=expected['snapshot_H_sha256']
                or any(not v for k,v in obs['matches'].items() if k!='H')):
            raise ValueError('current snapshot identity and historical non-H matches')
        H,Hbytes=read_arrays(c30['private/WORLD_'+str(wi)+'.npz'],WORLD_ARRAY_NAMES,
            [('H',(n,49),'<f8')],cost)['H']
        if sha(Hbytes)!=expected['snapshot_H_sha256'] or Hbytes!=hbytes[offset*49*8:(offset+n)*49*8]:
            raise ValueError('snapshot and Q26 retained H exact words')
        if any(abs(x)>1 for row in H for x in row) or any(struct.pack('<d',r[-1])!=struct.pack('<d',1.0) for r in H):
            raise ValueError('H clipping proof domain and bias')
        graph=parse(gzip.decompress(c30['private/GRAPH_'+str(wi)+'.json.gz']))
        states,legal=graph['states'],graph['action_map']
        if (graph['schema']!='wsp30-private-world-graph-observations-v1' or graph['world_id']!=expected['world_id']
                or graph['public']['id']!=expected['world_id'] or len(states)!=n or len(legal)!=n
                or digest([canonical(s) for s in states])!=obs['state_order_observed_sha256']
                or digest(legal)!=obs['action_map_observed_sha256'] or set(graph['graphs'])!=set(LAWS)):
            raise ValueError('frozen public/state/law/action map')
        if any(ids!=sorted(set(ids)) or not {0,4,5}<=set(ids) or any(type(x) is not int or not 0<=x<6 for x in ids) for ids in legal):
            raise ValueError('fixed legal action IDs and first-index order')
        mask_words=bytes(int(a in ids) for ids in legal for a in range(6))
        if sha(mask_words)!=obs['masks']['native_bytes_sha256']:raise ValueError('retained masks')
        scores=qs[offset:offset+n];old_actions=[max(ids,key=lambda a:r[a]) for ids,r in zip(legal,scores,strict=True)]
        cf=f32['worlds'][wi];nf=f4['worlds'][wi]
        if (cf['world_id']!=expected['world_id'] or nf['world_id']!=expected['world_id']
                or sha(qbytes[offset*6*8:(offset+n)*6*8])!=cf['actual_score_sha256']
                or sha(Hbytes)!=cf['hidden_audit_sha256'] or action_hash(old_actions)!=cf['actual_action_sha256']):
            raise ValueError('Q26 machine score/action/H identity')
        groups={};new_actions=None
        for law in LAWS:
            vals,acts=cached_values(archives['four_arm'],wi,law,expected)
            if acts['Q26']!=old_actions or (new_actions is not None and acts['Q26_B35']!=new_actions):
                raise ValueError('law-independent cached endpoint actions')
            new_actions=acts['Q26_B35']
            if action_hash(new_actions)!=nf['arms']['Q26_B35']['actual_action_sha256']:
                raise ValueError('complete-forward candidate action binding')
            if any(a not in ids for a,ids in zip(new_actions,legal,strict=True)):
                raise ValueError('retained candidate legality')
            groups[law]=dict(graph=point_graph(graph['graphs'][law],legal,states),baseline=vals['Q26'],endpoint=vals['Q26_B35'])
        for si,(hidden,scores_i,ids,oa,na) in enumerate(zip(H,scores,legal,old_actions,new_actions,strict=True)):
            if scores_i[0]!=0:raise ValueError('STOP score is zero')
            nt=max([a for a in ids if a<4],key=lambda a:scores_i[a]);c=F(scores_i[nt])
            if c<0:raise ValueError('nonnegative best nonterminal')
            if cost['affine_scalar_products']+98>p['limits']['affine_scalar_products']:
                raise ValueError('fixed affine arithmetic budget')
            h=list(map(F,hidden));a=sum((x*y for x,y in zip(h,old,strict=True)),F(0))
            b=sum((x*y for x,y in zip(h,delta,strict=True)),F(0));cost['affine_scalar_products']+=98
            if abs(a)>=147 or abs(a+b)>=147:raise ValueError('strict unclipped ray endpoint bound')
            rows.append(dict(index=offset+si,world=wi,state=si,a=a,b=b,c=c,nonterminal=nt,old=oa,new=na))
        worlds.append(dict(world_id=expected['world_id'],states=n,offset=offset,legal=legal,groups=groups,
            state_order_sha256=obs['state_order_observed_sha256'],action_map_sha256=obs['action_map_observed_sha256'],
            H_sha256=sha(Hbytes),old_action_sha256=action_hash(old_actions),new_action_sha256=action_hash(new_actions)))
        offset+=n
    if offset!=1004 or cost['cached_arrays_materialized']!=5 or cost['affine_scalar_products']!=98392:
        raise ValueError('fixed exposed population and input cost')
    return worlds,rows,dict(words=words,completion_chain=chain,states=offset,
        idealization='exact affine B ray on fixed stored H and fixed measured Q26 continuation scores',
        machine_ray_equivalence_or_new_forward_claim=False,historical_H_mismatch_preserved=True,
        worlds=[{k:v for k,v in w.items() if k not in ('legal','groups')} for w in worlds])
