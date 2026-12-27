"""Synthetic validation of complete brackets, one-sided checks and rejection cases."""
from kernel import ROOT,engine,sha,source,propose,values,raw,I,need
from emit import D
from pathlib import Path
import random,json,argparse,time,statistics
import oracle

SEED=153682041
FILES=['PROTOCOL.zh.md','emit.py','bounds.hia','build.py','translate.py','traverse.c',
       'kernel.py','oracle.py','study.py']


def fixtures():
    sparse=[0,0,0,1,1,1,2,2,3,3,5,8,13,13,13,21,21,23,25,26,28]
    dense=[1,2,4,8,16,32,64,128,199,200,256,257,320,334,420,452,488,509,510,511,512]
    return [[0]*21,[512]*21,sparse,dense]


def faults(g,k,p):
    src=source(k)
    pin=sha(src)
    candidate=propose(pin,p)
    failed=0
    def refuse(x=src,y=candidate,h=pin):
        nonlocal failed
        try:
            g.verify(x,y,expected=h)
        except ValueError:
            failed+=1
        else:
            raise AssertionError('accepted fault')
    for r in range(4):
        for j in range(22):
            for delta in (-1,1):
                if p[r][j]+delta<0:
                    continue
                q=[v.copy() for v in p]
                q[r][j]+=delta
                refuse(y=propose(pin,q))
    edges=failed
    for item in (p[:-1],p[::-1],[w[:-1] for w in p],[w+[0] for w in p],p+[p[0]]):
        refuse(y=propose(pin,item))
    for x in (True,1.0,-1,None,'1',1<<65,D):
        q=[v.copy() for v in p]
        q[0][0]=x
        refuse(y=propose(pin,q))
    for x in (src[:-1],source(k[::-1]),source(k[:3]),src.replace(b'512',b'511')):
        refuse(x=x)
    for x in (candidate+b'\n',candidate[:-1],candidate[:-1]+b',"points":[]}',
              candidate[:-1]+b',"pass":true}',propose('0'*64,p)):
        refuse(y=x)
    for row in ([513]*21,[2,1]+[2]*19,[False]*21,[1.]*21):
        x=source([row]+k[1:])
        refuse(x,propose(sha(x),p),sha(x))
    c,v=values(k,21),values(p,22)
    need(g._check(c,v,2)[0]==-5,'insufficient precision should be inconclusive')
    for a,b in [(c,(I*87)(*v[:-1])),((I*83)(*c[:-1]),v)]:
        need(g._check(a,b)[0]==-1,'length')
    return dict(adjacent_mutations=edges,other=failed-edges,short_buffers=2,low_precision=1)


def scattered(g):
    rng=random.Random(SEED)
    info=[]
    unknown=0
    weak=0
    for idx in range(256):
        row=sorted(rng.randrange(513) for _ in range(21))
        j=21 if idx%4==0 else rng.randrange(21)
        size=(6 if j==21 else 1)*D
        m=(1,size,rng.randrange(1,size+1),1<<rng.randrange(41))[idx//4%4]
        yes=oracle.compare(row,j,m)
        result=g.point(row,j,m)
        if result==2:
            unknown+=1
        else:
            need(result==yes,'independent exact mismatch')
        low=g.point(row,j,m,2)
        if low==2:
            weak+=1
        else:
            need(low==yes,'low precision error')
        info.append([row,j,m,int(yes),result,low])
    return dict(cases=len(info),digest=sha(raw(info)),uncertain=unknown,uncertain_short=weak)


def timed(g,k,p,repeat=7):
    src=source(k)
    pin=sha(src)
    cert=propose(pin,p)
    v,w=values(k,21),values(p,22)
    methods=[lambda:oracle.audit(k,p),lambda:g.verify(src,cert,expected=pin),
             lambda:g._check(v,w)[0]==1]
    results=[[] for f in methods]
    for i in range(repeat+1):
        for j in range(len(methods)):
            pos=(j+i)%len(methods)
            t=time.process_time_ns()
            passed=methods[pos]()
            cost=time.process_time_ns()-t
            need(passed,'timed audit')
            if i:
                results[pos].append(cost)
    return {name:dict(median_ns=int(statistics.median(x)),samples=x)
        for name,x in zip(['exact','complete','kernel'],results)}


def run(g,replay=None):
    k=fixtures()
    p=oracle.solve(k) if replay is None else replay['facts']['proposal']
    need(oracle.audit(k,p),'reference')
    src=source(k)
    pin=sha(src)
    receipt=g.verify(src,propose(pin,p),expected=pin)
    facts=dict(proposal=p,verification=receipt,scatter=scattered(g),faults=faults(g,k,p))
    return dict(facts=facts,digest=sha(raw(facts)),program=g.meta['program'],
                kernel=g.meta['binary'],loop=g.receipt['binary'],
                files={x:sha((ROOT/x).read_bytes()) for x in FILES},timings=timed(g,k,p))


if __name__=='__main__':
    q=argparse.ArgumentParser()
    q.add_argument('--lib',type=Path,default=ROOT)
    q.add_argument('--translated',action='store_true')
    q.add_argument('--out',type=Path)
    q.add_argument('--compare',type=Path)
    args=q.parse_args()
    old=json.loads(args.compare.read_bytes()) if args.compare else None
    with engine(args.lib,args.translated) as g:
        result=run(g,old)
    if old is not None:
        need(result['digest']==old['digest']==sha(raw(old['facts'])) and result['files']==old['files'],
             'replay')
    if args.out:
        with args.out.open('x') as fp:
            fp.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    result['facts'].pop('proposal')
    print(json.dumps(result))
