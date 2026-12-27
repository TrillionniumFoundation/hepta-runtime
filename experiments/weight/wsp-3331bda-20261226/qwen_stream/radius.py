"""Confirm a finite candidate-set radius using only equality patterns, no weights."""
import json,os,sys
from pathlib import Path
from release import HERE,encode,sha


def propose(item):
    for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','HIGHS_THREADS'):
        os.environ[key]='1'
    import numpy as np
    from scipy.optimize import milp,LinearConstraint
    parts=item['partitions']
    choices=[(k,g) for k in parts for g in map(int,k.split(','))]
    equal=[[int(k==u) for u,g in choices] for k in parts]
    misses=[[int(not g&(1<<i)) for u,g in choices] for i in range(4)]
    limit=item['minimum_worst_errors']
    M=np.array(equal+misses)
    b=list(parts.values())
    result=milp(np.zeros(len(choices)),integrality=np.ones(len(choices)),
                constraints=LinearConstraint(M,b+[0]*4,b+[limit]*4))
    assert result.success
    allocation={k:[] for k in parts}
    for (k,g),v in zip(choices,result.x,strict=True):
        allocation[k].append(int(round(v)))
    return allocation


def check(item,allocation):
    assert set(item['partitions'])==set(allocation)
    costs=[0]*4
    for k,vals in allocation.items():
        assert all(type(v) is int and v>=0 for v in vals)
        assert sum(vals)==item['partitions'][k]
        for g,v in zip(map(int,k.split(',')),vals,strict=True):
            for i in range(4):
                if not g&(1<<i):
                    costs[i]+=v
    assert max(costs)==item['minimum_worst_errors']
    return costs


def audit(data,solutions):
    assert solutions['input']==sha(encode(data['independent']))
    cases={}
    for layer,records in data['independent']['layers'].items():
        for n,case in records.items():
            for mode,proof in case['limits'].items():
                key=layer+'/'+n+'/'+mode
                cases[key]=check(proof,solutions['allocation'][key])
    assert set(cases)==set(solutions['allocation'])
    return cases


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    data=json.loads((HERE/'certificates.json').read_bytes())
    path=HERE/'radius.json'
    if '--generate' in sys.argv:
        allocations={}
        for layer,records in data['independent']['layers'].items():
            for n,case in records.items():
                for mode,proof in case['limits'].items():
                    key=layer+'/'+n+'/'+mode
                    allocations[key]=propose(proof)
                    check(proof,allocations[key])
        path.write_text(json.dumps(dict(input=sha(encode(data['independent'])),
                                         allocation=allocations),indent=2,sort_keys=True)+'\n')
    print(json.dumps(audit(data,json.loads(path.read_bytes()))))


if __name__=='__main__':
    main()
