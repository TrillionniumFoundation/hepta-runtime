"""Synthetic qualification only. No external inputs, services or corpora."""
from pathlib import Path
from collections import Counter
from fractions import Fraction as F
from math import isqrt,ceil,floor
from time import perf_counter_ns
import json,struct,random,argparse
from mixture import HERE,D,U,Planner,Direction,direct,flags,limits,require,sha
from account import Account


def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def roots(z,b,r):
    """An independent host endpoint algorithm on the same polynomial coefficients."""
    a,v,m,x,y=z._polynomial
    b,r=limits(b,r)
    k=D
    if b is not None and a:
        k=min(k,(isqrt(v*v+4*a*b*m)-v)//(2*a))
    if x:
        k=min(k,(U-r)*y//x)
    return k


def bisect(z,b,r):
    b,r=limits(b,r)
    start,end=0,D+1
    while end-start>1:
        k=(start+end)//2
        cost,ratio=z.quote(k)
        if flags(cost,ratio,b,r):
            end=k
        else:
            start=k
    return start


def directions(n=512):
    rng=random.Random(7373281)
    result=[]
    for i in range(n):
        if i%4==0:
            groups=[[rng.randrange(1,10000) for _ in range(7)] for _ in range(2)]
        elif i%4==1:
            groups=[[F(rng.randrange(1,10**5),rng.randrange(3,10**5)) for _ in range(7)] for _ in range(2)]
        elif i%4==2:
            groups=[[rng.uniform(0.01,1) for _ in range(7)] for _ in range(2)]
        else:
            groups=[[F(1,1<<rng.randrange(1,141)) for _ in range(7)] for _ in range(2)]
        result.append(Direction(*groups))
    return result


def budgets(values):
    rng=random.Random(63895123)
    cases=[]
    for i,z in enumerate(values):
        k=rng.randrange(D)
        b,r=z.quote(k)
        a,c=z.quote(k+1)
        cases.append((z,*[(None,None),(0,U),(b,None),(None,r),(b,r),
                   (a,max(c,1)),(rng.randrange(U),rng.randrange(1,U)),(2*U,None)][i%8]))
    return cases


def rejected(fn,*args):
    try:
        fn(*args)
    except (ValueError,TypeError,OverflowError,ZeroDivisionError):
        return 1
    raise AssertionError('invalid input was accepted')


def faults(p):
    unit=[1]*7
    z=Direction(unit,[2,3,4,5,6,7,8])
    count=0
    for v in (0,-1,False,float('nan'),float('inf'),'1'):
        count+=rejected(Direction,[v]+unit[1:],unit)
    count+=rejected(Direction,unit,unit[:-1])
    count+=rejected(Direction,unit,unit+[2])
    for b,r in [(-1,None),(None,-1),(None,U+1),(0.1,None),(False,None)]:
        count+=rejected(p.choose,z,b,r)
    for c in [[],[(None,1,1)],[(z,None,1),(z,None,-1)]]:
        count+=rejected(p.batch,c)
    b,r=z.quote(D//3)
    req=[(z,b,r)]
    k=p.choose(*req[0])
    require(k==D//3,'known cutoff')
    for v in [-1,D+1,k+1,k-1,True]:
        count+=rejected(p.verify,req,[v])
    count+=rejected(p.verify,req,[])
    rows,raw=p._pack(req)
    for bad in [b'',raw[:-1],raw+b'!',b'\0'*4+raw[4:],b'\xff'*4+raw[4:]]:
        count+=rejected(p._run,bad,1)
    # A well-formed row with its allowances enlarged can pass the low-level ABI.
    # Bind verification back to the original request before accepting the result.
    alt=p._pack([(z,None,None)])[1]
    modified=p._run(alt,1)[0][0]
    require(modified!=k,'allowance substitution')
    count+=rejected(p.verify,req,[modified])
    count+=rejected(z.quote,k,-1)
    count+=rejected(z.quote,k,7)
    book=Account(p,F(3,8),F(7,8))
    book.issue(1,3,z)
    before=(book.spent,book.product)
    count+=rejected(book.issue,1,4,z)
    count+=rejected(book.settle,1,5,5,1)
    count+=rejected(book.settle,1,4,5,1)
    count+=rejected(book.settle,1,6,5,7)
    count+=rejected(book.settle,2,6,5,1)
    require(before==(book.spent,book.product),'non-atomic failure')
    book.settle(1,6,5,1)
    count+=rejected(book.settle,1,7,5,1)
    count+=rejected(book.issue,2,2,z)
    return count


def boundaries(p):
    unit=[1]*7
    a=Direction(unit,unit)
    b=Direction(unit,[1,1,2,2,3,4,9])
    u=Direction(unit,[F(1,2**1450)]+unit[1:])
    wide=Direction([F(1,2**i+1) for i in range(12,19)],
                   [F(1,2**i+3) for i in range(410,417)])
    k=87362
    fee,ratio=b.quote(k)
    examples=[(a,0,U),(b,0,U),(b,fee,None),(b,None,ratio),(b,fee,ratio),
              (u,None,None),(wide,U//17,3*U//4),(b,None,None)]
    out=p.inspect(examples,deep=True)
    goals=[(D,-1),(0,3),(k,1),(k,2),(k,3),(D-1,2),(roots(*examples[6]),None),(D,-1)]
    require(all(v[0]==x and (y is None or v[1]==y) for v,(x,y) in zip(out,goals)),'boundaries')
    return out


def stream(p,settle):
    accounts=[Account(p,F(3,8),F(7,8)) for _ in range(3)]
    queue=[]
    truth=[[] for _ in accounts]
    result=[]
    seen=Counter()
    for t,z in enumerate(directions(96)):
        if settle:
            for due,key,j in list(queue):
                if due>=t:
                    continue
                queue.remove((due,key,j))
                label=(5*key+4)%7
                accounts[j].settle(key,t,due,label)
                seen['settled']+=1
        j=t%3
        v=accounts[j].issue(t,t,z)
        if t%9:
            queue.append((t+2+(t%4),t,j))
        seen['issued']+=1
        seen['positive']+=int(v.k>0)
        truth[j].append((t,v))
        result.append(v.k)
        for acc,items in zip(accounts,truth):
            # Audit every prefix independently. Do not feed realized labels into planning.
            fee,ratio=0,F(1)
            for key,entry in items:
                if key in acc.open:
                    cost,gain=entry.debit,entry.factor
                else:
                    cost,gain=entry.direction.quote(entry.k,(5*key+4)%7)
                fee+=cost
                ratio*=F(gain,U)
            require(fee==acc.spent and ratio==acc.product,'ledger mismatch')
            require(fee<=U*acc.brier and ratio>=acc.minimum,'invariant')
    return dict(counts=dict(seen),pending=sum(len(a.open) for a in accounts),
                sum_dose=sum(result),trace=sha(encoded(result)))


def benchmark(p):
    start=perf_counter_ns()
    qs=budgets(directions())
    made=perf_counter_ns()
    rows,raw=p._pack(qs)
    packed=perf_counter_ns()
    core=p._run(raw,len(rows))
    ran=perf_counter_ns()
    answers=p.batch(qs)
    batch=perf_counter_ns()
    singles=[p.choose(*r) for r in qs]
    single=perf_counter_ns()
    exact=[roots(*r) for r in qs]
    root=perf_counter_ns()
    binary=[bisect(*r) for r in qs]
    bisected=perf_counter_ns()
    flags=p.verify(qs,answers)
    verified=perf_counter_ns()
    require(exact==binary==answers==singles==[v[0] for v in core],'search disagreement')
    require(flags==[v[1] for v in core],'endpoint mismatch')
    ns=dict(prepare=made-start,pack=packed-made,core=ran-packed,batch=batch-ran,
            single=single-batch,roots=root-single,bisect=bisected-root,verify=verified-bisected)
    work=sum(2*w*(t+1+(k<D)) for k,_,t,w in core)
    return dict(rows=len(qs),limb_calls=work,packet=sha(raw),bytes=len(raw),answers=sha(encoded(core)),
                steps=sum(x[2] for x in core),max_limbs=max(x[3] for x in core),
                reasons=dict(Counter(str(x) for x in flags)),ns=ns)


def run(p):
    return dict(origin=p.origin,exercise=sha(Path(__file__).read_bytes()),
        account=sha((HERE/'account.py').read_bytes()),faults=faults(p),boundaries=boundaries(p),
        benchmark=benchmark(p),delayed=stream(p,True),unresolved=stream(p,False))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--folder',type=Path,default=HERE)
    parser.add_argument('--translated',action='store_true')
    parser.add_argument('--out',type=Path)
    ns=parser.parse_args()
    if ns.translated:
        from portable import fixture
        with fixture() as planner:
            record=run(planner)
    else:
        record=run(Planner(ns.folder))
    if ns.out:
        with ns.out.open('x') as f:
            json.dump(record,f,sort_keys=True,indent=2)
            f.write('\n')
    print(json.dumps(record))


if __name__=='__main__':
    main()
