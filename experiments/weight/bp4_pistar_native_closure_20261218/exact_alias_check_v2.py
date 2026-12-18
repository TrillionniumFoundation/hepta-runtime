"""Necessary frozen-H alias check only; no optimizer, Actor, DP or weight edit."""
from pathlib import Path
import ast,hashlib,io,json,math,os,resource,struct,sys,time,zipfile
EXPECTED='e175023ff8c0e68077f7dc2409a9430cd4af0951c67bedaf09b516aeab7362c8'
def need(v,s):
    if not v:raise ValueError(s)
def sha(b):return hashlib.sha256(b).hexdigest()
def decode(b,shape,dtype):
    need(b[:6]==b'\x93NUMPY' and b[6:8] in (b'\x01\x00',b'\x02\x00'),'NPY version')
    p=10 if b[6]==1 else 12;n=struct.unpack('<H' if p==10 else '<I',b[8:p])[0]
    need(0<n<=4096,'NPY header bound');header=ast.literal_eval(b[p:p+n].decode('ascii'))
    need(header=={'descr':dtype,'fortran_order':False,'shape':shape},'fixed shape/dtype/order')
    raw=b[p+n:];fmt={'<f8':'d','<i8':'q','|u1':'B','|b1':'?'}[dtype];count=math.prod(shape)
    need(len(raw)==struct.calcsize('<'+fmt)*count,'complete payload')
    if dtype=='|b1':need(set(raw)<={0,1},'canonical bool words')
    values=struct.unpack('<'+fmt*count,raw)
    if dtype=='<f8':need(all(math.isfinite(x) for x in values),'finite binary64')
    return values,raw
def main(path):
    raw=Path(path).read_bytes();need(len(raw)==576308 and sha(raw)==EXPECTED,'frozen complete protected NPZ')
    names={'hidden49','BP4_q','masks','desired_actions','global_ids','world_indices','local_states','comparison_rows','reference_head','target_position'}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(len(z.namelist())==len(names) and set(z.namelist())=={x+'.npy' for x in names},'exact NPZ members')
        need(all(z.getinfo(x+'.npy').file_size<=1048576 for x in names),'array bound')
        H,hr=decode(z.read('hidden49.npy'),(1387,49),'<f8')
        Q,qr=decode(z.read('BP4_q.npy'),(1387,6),'<f8')
        masks,mr=decode(z.read('masks.npy'),(1387,6),'|b1')
        labels,_=decode(z.read('desired_actions.npy'),(1387,),'|u1')
        ids,_=decode(z.read('global_ids.npy'),(1387,),'<i8')
        target,_=decode(z.read('target_position.npy'),(),'<i8')
    need(len(set(ids))==1387 and all(0<=i<71433 for i in ids),'unique original global identities')
    need(0<=target[0]<1387 and ids[target[0]]==23824 and labels[target[0]]==1,'target global identity')
    groups={}
    for i in range(1387):
        need(all(abs(v)<=1 for v in H[i*49:(i+1)*49]) and H[i*49+48]==1,'bounded H49 with bias')
        need(labels[i]<6 and masks[i*6+labels[i]],'desired action legal')
        fixed=b''.join(qr[(i*6+a)*8:(i*6+a+1)*8] for a in (0,4,5))
        key=hr[i*49*8:(i+1)*49*8]+mr[i*6:(i+1)*6]+fixed
        groups.setdefault(key,[]).append(i)
    conflicts=[];duplicates=[];target_group=None
    for key,positions in groups.items():
        winners=sorted({labels[i] for i in positions})
        row={'key_sha256':sha(key),'positions':positions,'global_ids':[ids[i] for i in positions],
             'desired_actions':[labels[i] for i in positions],'distinct_winners':winners}
        if len(positions)>1:duplicates.append(row)
        if target[0] in positions:target_group=row
        if len(winners)>1:
            low,high=winners[:2]
            row=dict(row,contradiction={'earlier_action':low,'later_action':high,
                'required_at_earlier_winner':'score_earlier >= score_later',
                'required_at_later_winner':'score_later > score_earlier'})
            conflicts.append(row)
    return {'schema':'hepta.bp4.pistar.exact-alias-necessity.v1','input_sha256':EXPECTED,'input_bytes':len(raw),
        'protected_rows':1387,'exact_key_definition':'raw little-endian hidden49 bytes + canonical legal-mask bytes + saved fixed score words at action0,4,5',
        'unique_keys':len(groups),'duplicate_groups':len(duplicates),'duplicate_rows_beyond_first':sum(len(x['positions'])-1 for x in duplicates),
        'largest_group':max(map(len,groups.values())),'conflict_groups':len(conflicts),'conflicts':conflicts,
        'duplicate_group_details':duplicates,'target_group':target_group,
        'Q147_only_exact_alias_obstruction_found':bool(conflicts),
        'outcome':'EXACT_ALIAS_CONTRADICTION' if conflicts else 'NO_EXACT_ALIAS_CONTRADICTION_FOUND',
        'scope':'Necessary condition for a shared frozen-H deterministic affine Q head and fixed terminal scores. Absence of an exact alias conflict does not establish linear, box, rounded-F32 or Actor feasibility. No optimization or broad model-impossibility claim.',
        'actor_calls':0,'solver_calls':0,'value_dp_calls':0,'weight_writes':0,'new_candidates':0}
if __name__=='__main__':
    need(len(sys.argv)==3,'input NPZ and new report path required')
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456));resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
    start=time.monotonic();result=main(sys.argv[1])
    result.update(checker_sha256=sha(Path(__file__).read_bytes()),wall_seconds=time.monotonic()-start,
        maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),
        rlimit_as=resource.getrlimit(resource.RLIMIT_AS),cpu_affinity=sorted(os.sched_getaffinity(0)))
    with Path(sys.argv[2]).open('xb') as f:f.write((json.dumps(result,sort_keys=True,indent=2)+'\n').encode())
    print(json.dumps({k:result[k] for k in ('outcome','protected_rows','unique_keys','duplicate_groups','conflict_groups','largest_group','wall_seconds')},sort_keys=True))
