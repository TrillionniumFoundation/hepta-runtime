"""Read frozen normalized point laws and verify literal-word normalization."""
import gzip,json,struct
from fractions import Fraction as F
from bounded_io import canonical,digest,sha

LAWS=('learned','independent')
ARMS=('Q26','Q26_B35')

def action_hash(values):return sha(struct.pack('<'+'q'*len(values),*values))

def point_graph(record,legal,states):
    n=len(states);point=record['normalized_point_graph'];raw=record['raw_edges']
    if len(point)!=n or len(raw)!=n:raise ValueError('point graph extent')
    answer=[]
    for i,(row,ids) in enumerate(zip(point,legal,strict=True)):
        if len(row)!=len(ids) or len(raw[i])!=3:raise ValueError('action map graph extent')
        parsed=[]
        for a,item in zip(ids,row,strict=True):
            reward=F(item['reward_lower'])
            if reward!=F(item['reward_upper']):raise ValueError('point reward equality')
            edges=[]
            for edge in item['edges']:
                p,child,fee=F(edge['lower']),edge['child'],F(edge['fee'])
                if p!=F(edge['upper']) or p<0 or fee<0 or type(child) is not int or not i<child<n:
                    raise ValueError('finite forward point edge')
                if states[child]['tick']!=states[i]['tick']+1:raise ValueError('one-tick graph')
                edges.append((p,child,fee))
            if a in (0,4,5):
                if edges:raise ValueError('terminal has outgoing edges')
            else:
                literal=[(F(float.fromhex(p)),int(ch),F(float.fromhex(f))) for p,ch,f in raw[i][a-1]]
                total=sum((p for p,_,_ in literal),F(0))
                if reward or not 1<=len(edges)<=3 or total<=0 or sum((p for p,_,_ in edges),F(0))!=1:
                    raise ValueError('bounded normalized continuation')
                if edges!=[(p/total,ch,f) for p,ch,f in literal]:raise ValueError('raw word normalization differs')
            parsed.append(dict(reward=reward,edges=edges))
        if any(raw[i][a-1] for a in (1,2,3) if a not in ids):raise ValueError('illegal continuation edge')
        answer.append(parsed)
    return answer

def cached_values(data,wi,law,expected):
    name='private/VALUES_'+str(wi)+'_'+law+'.json.gz'
    private=json.loads(gzip.decompress(data[name]));public=json.loads(data['evidence/WORLD_'+str(wi)+'_'+law+'.json'])
    if (private['world_id']!=expected['world_id'] or public['world_id']!=expected['world_id']
            or private['law']!=law or public['law']!=law or public['states']!=expected['states']):
        raise ValueError('cached exact value world/law binding')
    vals={arm:list(map(F,private['values']['normalized'][arm])) for arm in ARMS}
    acts={arm:private['actions'][arm] for arm in ARMS}
    for arm in ARMS:
        if len(vals[arm])!=expected['states'] or len(acts[arm])!=expected['states']:
            raise ValueError('cached value/action population')
        if any(type(x) is not int or not 0<=x<6 for x in acts[arm]):raise ValueError('action integer domain')
        if digest(list(map(str,vals[arm])))!=public['arms'][arm]['normalized_value']['exact_vector_sha256']:
            raise ValueError('cached all-state exact value linkage')
    return vals,acts
