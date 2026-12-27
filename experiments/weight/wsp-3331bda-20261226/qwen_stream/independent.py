"""Verify proposed integer directions using an independent path to IEEE significands."""
from pathlib import Path
from release import BEFORE,AFTER,LAYERS,HERE,encode,digest,sha
from collections import Counter
from functools import lru_cache
from fractions import Fraction
import json,sys,zlib,itertools
MODES=('real','sum32','product32')


def exact(w):
    e=(w>>7)&255
    assert e!=255
    v=((w&127)+(128 if e else 0))<<(16+max(e,1))
    return -v if w>>15 else v


def parts(x,d,m):
    # integer x/d in units of 2**-150; m is the number of explicit fraction bits
    assert x>=0 and d>0
    if x<d<<24:
        shift=24-m
    else:
        exponent=x.bit_length()-d.bit_length()
        if x<d<<exponent:
            exponent-=1
        shift=exponent-m
    scale=d<<shift
    q,r=divmod(x,scale)
    if r*2>scale or r*2==scale and q%2:
        q+=1
    return q,shift


def fp32(n,d):
    q,s=parts(abs(n),d,23)
    return (-q if n<0 else q)<<s


def bf16(n,d):
    q,s=parts(abs(n),d,7)
    code=q+128*(s-17)
    assert 0<=code<32640
    return code+(32768 if n<0 else 0)


def simulate(A,observation):
    denominator=sum(a*a for a in A)
    m=len(observation[0])
    inner=[sum(exact(row[j][0])*a for a,row in zip(A,observation,strict=True)) for j in range(m)]
    missed=checked=0
    preds={key:[] for key in MODES}
    for i,row in enumerate(observation):
        for j,(old,target) in enumerate(row):
            delta=-6*A[i]*inner[j]
            x=exact(old)
            total=x*denominator+delta
            y=(bf16(total,denominator),bf16(fp32(total,denominator),1),
               bf16(fp32(x+fp32(delta,denominator),1),1))
            if target is None:
                for key,v in zip(MODES,y,strict=True):
                    preds[key].append(v)
            else:
                missed+=int(y!=(target,target,target))
                checked+=1
    return checked,missed,preds


def partition(labels):
    groups={}
    for j,x in enumerate(labels):
        groups[x]=groups.get(x,0)|(1<<j)
    return tuple(sorted(groups.values()))


def limits(predictions):
    n=len(predictions)
    occurrences=Counter(partition(c) for c in zip(*predictions,strict=True))
    target=(1<<n)-1
    @lru_cache(None)
    def depth(s):
        candidates=[]
        for p in occurrences:
            children=[g&s for g in p if g&s]
            if len(children)>1:
                candidates.append(1+max(depth(c) for c in children))
        return min(candidates,default=0)
    best=-1;weights=None
    for prefix in itertools.product(range(17),repeat=n-1):
        if sum(prefix)>16:
            continue
        w=prefix+(16-sum(prefix),)
        mass=[sum(v for j,v in enumerate(w) if s>>j&1) for s in range(1<<n)]
        loss=sum(c*(16-max(mass[i] for i in p)) for p,c in occurrences.items())
        if loss>best:
            best=loss;weights=w
    return dict(weight_sixteenths=list(weights),lower_numerator=best,minimum_worst_errors=(best+15)//16,
                query_depth=depth(target),classes=len(set(map(tuple,predictions))),
                partitions={','.join(map(str,k)):v for k,v in sorted(occurrences.items())})


def run(root,receipt,reply):
    # Only the proposal and the input iterator are shared with calibrate.py.
    import calibrate as c
    payload=zlib.decompress(receipt.read_bytes())
    expected=json.loads(payload)
    assert expected['bases']==list(BEFORE) and expected['targets']==list(AFTER)
    assert all(digest(HERE/k)==v for k,v in expected['files'].items())
    cols=c.metadata(root)
    answers={}
    total=0
    for i,k in enumerate(LAYERS):
        data=list(c.rows(root,i,cols[i]))
        results={}
        for n in (0,1,8):
            old=expected['layers'][str(k)][str(n)]
            hide=[(64//n)*q-1 for q in range(1,n+1)]
            obs=c.preprocess(data,hide)
            params=c.region(obs)[-1]
            preds=[]
            checks=[]
            for trace in old['trials']:
                assert trace['verified']
                witness=trace['witness']
                for A,stat in c.propose(params,trace['side']):
                    if stat['step']==trace['trace'][-1]['step']:
                        break
                assert A is not None and sha(encode(A))==witness['direction_sha']
                count,failed,labels=simulate(A,obs)
                assert count==witness['checked'] and failed==0
                total+=count*3
                if n:
                    assert sha(encode(labels))==witness['prediction_sha']
                    preds.append(labels)
                else:
                    info=trace['encoding']
                    peak=max(map(abs,A))
                    q=(1<<(info['bits']-1))-1
                    packed=[round(Fraction(x*q,peak)) for x in A]
                    assert sha(encode(packed))==info['reproved']['direction_sha']
                    assert simulate(packed,obs)[1]==0
                    total+=count*3
                checks.append(witness['direction_sha'])
            if n:
                labels=[line[h][1] for line in data for h in hide]
                # Full labels are a possible fourth result because the full projection was verified.
                stats={mode:limits([p[mode] for p in preds]+[labels]) for mode in MODES}
            else:
                stats={}
            results[str(n)]=dict(verified=checks,limits=stats)
            print(k,n,stats.get('real',{}).get('minimum_worst_errors'),flush=True)
        answers[str(k)]=results
    out=encode(dict(proposals_sha=sha(payload),source=digest(HERE/'independent.py'),layers=answers,checks=total))
    reply.write_bytes(zlib.compress(out,9))
    print(json.dumps(dict(result=sha(out),checks=total)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    import calibrate
    with calibrate.assets(Path(sys.argv[1])) as root:
        run(root,Path(sys.argv[2]),Path(sys.argv[3]))
