"""Counterfactual menu over the complete 16-card execution table."""
from plan import plans,OPS,DECISIONS,observations,sha256,ROOT,json
from collections import Counter,defaultdict
from functools import lru_cache
from math import factorial,prod,fsum
DATA=ROOT.parent/'plan_runtime'
def read(key):return json.loads((DATA/(key+'.json')).read_bytes())
def digest(rows):return sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def materialize():
    data={k:read(k) for k in (*OPS,'gpt')}
    obs=observations()
    batch=plans()
    assert (ROOT/'proposal.json').read_bytes()==json.dumps(batch['gpt'],sort_keys=True,separators=(',',':')).encode()
    for tag,rec in data.items():
        assert rec['proposals']==digest(batch[tag])
        for o,row in zip(obs,rec['rows'],strict=True):
            assert row['parent']==o['parent'] and row['id']==o['id']
            assert row['restored'] or not row['words']
    matrix=[[data[k]['rows'][j] for k in OPS] for j in range(len(obs))]
    actual=[matrix[i][k] for i,k in enumerate(DECISIONS)]
    assert actual==data['gpt']['rows']
    assert all(all(r['op']==name for name,r in zip(OPS,v,strict=True)) for v in matrix)
    return batch,matrix
def null(matrix,counts=None):
    # Number of labeled assignments, conditional on operation counts or unrestricted.
    @lru_cache(None)
    def span(i,budget):
        if i==len(matrix):return Counter({(0,0):1})
        dist=Counter()
        for a,row in enumerate(matrix[i]):
            if budget is not None:
                if not budget[a]:continue
                rem=tuple(n-int(j==a) for j,n in enumerate(budget))
            else:rem=None
            for (accepted,wrote),ways in span(i+1,rem).items():
                dist[accepted+int(row['admitted']),wrote+int(row['words']>0)]+=ways
        return dist
    total=Counter();writes=Counter();joint=span(0,counts)
    for (a,w),n in joint.items():total[a]+=n;writes[w]+=n
    n=sum(total.values())
    assert n==(4**len(matrix) if counts is None else factorial(len(matrix))//prod(map(factorial,counts)))
    return dict(total=n,accepted=dict(total),writes=dict(writes),attains_both=joint[max(total),max(writes)],
                expected=sum(i*t for i,t in total.items())/n)
def summary(rows,transfer):
    yes=[x for x in rows if x['admitted']]
    wrote=[x for x in rows if x['words']]
    assert all(x['after']['wrong']==0 and x['after']['flips']==0 for x in wrote)
    def mean(i):
        return fsum(x['after']['laws'][i]['J']-x['before']['laws'][i]['J'] for x in yes)/len(rows)
    return dict(attempt=sum(x['op']!='keep' for x in rows),wrote=len(wrote),
                passed=len(yes),words=sum(x['words'] for x in wrote),after_gate=[mean(0),mean(1)],
                new_pass_among_pass=sum(transfer[x['id']]['pooled_pass'] for x in yes),
                new_pass_among_failed=sum(transfer[x['id']]['pooled_pass'] for x in wrote if not x['admitted']))
def run():
    batch,table=materialize()
    transfer=read('transfer')['table']
    response={}
    for k,plan in batch.items():
        values=[row[OPS.index(s['steps'][0]['op'])] for row,s in zip(table,plan,strict=True)]
        response[k]=summary(values,transfer)
    counts=tuple(DECISIONS.count(i) for i in range(len(OPS)))
    cap=sum(any(v['admitted'] for v in row) for row in table)
    writes=sum(any(v['words'] for v in row) for row in table)
    cost=sum(min((v['words'] for v in row if v['admitted']),default=0) for row in table)
    return dict(cohort=len(table),profile=counts,upper=dict(passed=cap,wrote=writes,
           minimum_words_for_all_passes=cost),rows=response,uniform=null(table),
           permuted=null(table,counts),plan_sha=digest(batch['gpt']),active=False)
if __name__=='__main__':
    assert __debug__
    print(json.dumps(run(),sort_keys=True,indent=2))
