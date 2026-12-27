"""Preregistered secondary CPU checks on paired reward conventions."""
from pathlib import Path
from audit import HERE,REV,np,json,sys,pack,sha,encode,assess,aggregate,sources


def balanced(p,r):
    diff=r[:,1]-r[:,0]
    z=diff.copy()
    for _ in range(3):
        z=p@z
    m=np.median(z)
    wobble=(diff-m)/4
    out=np.column_stack((.5-wobble,.5+wobble))
    assert out.min()>=0 and out.max()<=1
    return out


def run(root):
    _,env=sources(root)
    arms={'official':[],'balanced':[]}
    detail=[]
    for s in range(204,236):
        g=env.generate(s)
        p,r=g['P'],g['R']
        source=pack(*env.init_network(s,8,2,4))
        for key,rew in [('official',r),('balanced',balanced(p,r))]:
            meta,observed,_=assess(env,p,rew,source)
            arms[key].append(observed)
            digest=sha(source+p.astype('<f8').tobytes()+rew.astype('<f8').tobytes())
            detail.append(dict(seed=s,panel=key,input=digest,output=sha(encode(observed)),**meta))
    pins={f:sha((HERE/f).read_bytes()) for f in ('BALANCE.md','balance.py','audit.py','control.py')}
    return dict(revision=REV,source=pins,records=detail,
                summary={k:aggregate(v) for k,v in arms.items()})


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    result=run(Path(sys.argv[1]))
    if '--check' in sys.argv:
        assert result==json.loads((HERE/'balance.json').read_bytes())
        print('paired worlds OK')
    else:
        print(json.dumps(result,sort_keys=True,separators=(',',':'),allow_nan=False))
