"""Additional off-grid rational tests. Does not create Runtime artifacts."""
from adapter import adapt,encode_inputs
from common import D,Q,G,S,N,C,HERE,sha,encode
from oracle import exact
from fractions import Fraction as F
from pathlib import Path
import json,sys,random
FAMILIES=('smooth','constant','pair','peaked','imbalanced','single')
TOTAL=10**6


def examples(name,seed):
    rng=random.Random(seed+1000*FAMILIES.index(name))
    def parts():
        values=[0]+sorted(rng.randrange(TOTAL+1) for _ in range(6))+[TOTAL]
        return [b-a for a,b in zip(values,values[1:])]
    anchor=[parts(),parts()]
    data=[]
    for i in range(N):
        y=rng.randrange(C)
        if name=='constant':
            row=anchor[0]
        elif name=='pair':
            row=anchor[i%2]
            y=i%2
        elif name=='peaked':
            row=[rng.randrange(19) for _ in range(C)]
            row[y]+=TOTAL-sum(row)
        else:
            row=parts()
            if name=='single' or name=='imbalanced' and i<29:
                y=0
        data.append((row,y))
    return data


def evaluate(ops,name,seed):
    source=examples(name,seed)
    plan=adapt(ops,source)
    true=[([F(D*v,sum(p)) for v in p],y) for p,y in source]
    _,_,_,direction,s,result,pi,_=exact(true)
    assert F(plan['s'][0],S)<=s<=F(plan['s'][1],S)
    err=0;difference=0
    missing=0
    for i,row in enumerate(result):
        for j,target in enumerate(row):
            d=abs(plan['d'][i][j]-Q*direction[i][j])
            assert d<=plan['err']
            v=F(plan['q'][i][j],G)
            assert v>=pi[j]/8
            e=abs(v-target)
            assert Q*e<=plan['bound'][i][j]
            missing+=int(Q*abs(F(plan['grid_q'][i][j],G)-target)>plan['grid_bound'][i][j])
            err=max(err,e)
            difference=max(difference,d/Q)
    return dict(seed=seed,maximum=float(err),upper=plan['limit']/Q,direction_error=float(difference),
                direction_upper=plan['err']/Q,scale_width=(plan['s'][1]-plan['s'][0])/S,
                grid_only_violations=missing,extra=plan['input_extra'])


def run(ops):
    values={k:[evaluate(ops,k,s) for s in range(4)] for k in FAMILIES}
    return dict(inputs={k:sha((HERE/k).read_bytes()) for k in ('adapter.py','stress.py','engine.py',
        'common.py','oracle.py','channel.hia')},families=values)


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    if '--native' in sys.argv:
        from execute import compile_kernel
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            ops,proof=compile_kernel(Path(tmp))
            result=run(ops)
            result['compiler']=proof
    else:
        from audit import parse,emit
        result=run(parse(emit.generate()))
    dest=Path(sys.argv[1])
    dest.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    stats=[r for rows in result['families'].values() for r in rows]
    print(json.dumps(dict(semantic=sha(encode(result['families'])),n=len(stats),
                          maximum=max(r['maximum'] for r in stats),upper=max(r['upper'] for r in stats),
                          grid_only=sum(r['grid_only_violations'] for r in stats))))


if __name__=='__main__':
    main()
