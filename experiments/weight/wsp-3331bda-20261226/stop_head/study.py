"""Synthetic integer, Fraction, safety, boundary and timing experiments."""
from collections import Counter
from fractions import Fraction as Fr
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
from statistics import median
from struct import pack,unpack_from
from time import process_time_ns
import argparse
import ctypes as C
import json

from stop_head import (Engine, F, S, UNIT, TERMINAL, ROOT, R, MAX, CAP, OUTPUT,
                       encode, scale, ZERO)
from headbuild import require,sha
from reference import absolute,solve,real
from envelope import relative,protected

SEED=22397612
FILES=('PROTOCOL.zh.md','heademit.py','headbuild.py','head.hia','sources.json',
       'stop_head.py','envelope.py','reference.py','study.py')


def digest(data):
    return sha(json.dumps(data,sort_keys=True,separators=(',',':')).encode())


def fixed(e):
    cases={
        'stop':(0,S//2,0,ZERO,49),
        'submit0':(3*S,0,0,ZERO,49),
        'submit1':(3*S,S,0,ZERO,49),
        'neutral_tie':(2*S,S//2,0,ZERO,49),
        'positive_cost_difference':(-S,0,2*S,ZERO,49),
        'continue_first':(0,S//2,0,(2,1,0),63),
        'continue_second':(0,S//2,0,(1,2,0),63),
        'direction_tie':(3*S,S,0,(UNIT,0,0),63),
        'masked':(0,S//2,0,(F,-F,1),57),
        'continuation_tie':(0,S//2,0,(F,-F,F),63),
        'nonzero_offset':(0,scale(Fr(3,5)),0,ZERO,49),
        'edge':(0,S//2,2*S,(0,0,-F),63)}
    rows={}
    for k,z in cases.items():
        rows[k]=e.decide(*z)
        require(rows[k]==solve(*z),'fixed '+k)
    require(rows['stop']['action']==0 and rows['stop']['robust'],'stop')
    require(rows['submit0']['action']==4 and rows['submit1']['action']==5,'direction')
    require(rows['neutral_tie']['action']==0 and not rows['neutral_tie']['robust'],'neutral')
    require(rows['direction_tie']['action']==1 and rows['direction_tie']['runner_up']==5,'tie')
    for k in ('continue_first','continue_second'):
        item=rows[k]
        require(item['worst_gap4']==0 and item['robust']==(k=='continue_first'),'closed endpoint')
    require(rows['masked']['action']==3 and rows['nonzero_offset']['action']==0,'mask and offset')
    qabs=Fr(-101,200)
    cost=eta=Fr(1,2)
    bases=(relative(qabs,cost,eta),scale(qabs,UNIT),relative(qabs,cost,eta,0))
    demo=[e.decide(S//2,S//2,S//2,(q,0,0),51) for q in bases]
    require([item['action'] for item in demo]==[1,0,0],'baseline')
    raw=e.decide(0,S//2,0,(1,0,0),51)
    require(raw['robust'] and not protected(raw,51,(2,0,0)),'extra uncertainty')
    require(e.decide(0,S//2,0,(-1,0,0),51)['action']==0,'perturbed q')
    return dict(directed=rows,baseline=demo,extra_uncertainty=raw)


def exact(e):
    rng=Random(SEED)
    counts=Counter()
    proof=[]
    for eta in (-S,0,1,S-1,S,2*S,3*S):
        rows=[]
        for p,c,bits in product((0,1,S//2-1,S//2,S//2+1,S-1,S),
                                (0,1,S-1,S,S+1,2*S-1,2*S),range(8)):
            stop,a,b=absolute(Fr(p,S),Fr(c,S),Fr(eta,S))
            t=scale(max(a,b,stop)-stop,UNIT)
            pool=(-F,F,0,t-1,t,t+1)
            rows.append((p,c,tuple(rng.choice(pool) for _ in range(3)),49+bits*2))
        result=e.batch(eta,rows)
        for row,item in zip(rows,result):
            require(item==solve(eta,*row),('exact',eta,row))
            counts['checked']+=1
            counts['robust']+=item['robust']
            counts['tie']+=item['gap']==0
            counts['tight']+=item['worst_gap4']==0
            counts['changed_rival']+=item['runner_up']!=item['worst_rival']
            counts['action'+str(item['action'])]+=1
        proof.append(digest(result))
    return dict(counts=counts,digest=digest(proof))


def discretize(e):
    # Each batch is generated at a single unrounded global threshold.
    rng=Random(SEED+1)
    hist={}
    for problem in ('uniform','stop_edge','continued_edge'):
        counts=Counter()
        summaries=[]
        for tick in (-S,0,1,S,2*S,3*S):
            real_eta=Fr(tick,S)+Fr(1 if tick<3*S else -1,4*S)
            eta=scale(real_eta)
            rows=[]
            actual=[]
            for _ in range(128):
                c=Fr(rng.randrange(8*S+1),4*S)
                p=Fr(rng.randrange(4*S+1),4*S)
                qs=tuple(Fr(rng.randint(-4*UNIT,4*UNIT),2*UNIT) for _ in range(3))
                mask=49+2*rng.randrange(8)
                if problem=='stop_edge':
                    x=c-real_eta
                    a,b,k=max(0,x+1),max(0,x-1),max(0,x)
                    cut=Fr(1+5*(a-k),2+5*(a-b))
                    p=cut+Fr(rng.choice((-3,-1,1,3)),8*S)
                    p=p if rng.randrange(2) else 1-p
                    mask=49
                if problem=='continued_edge':
                    stop,low,high=absolute(p,c,real_eta)
                    best=max(stop,low,high)-stop
                    qs=(best+Fr(rng.choice((-3,-1,1,3)),8*UNIT),Fr(0),Fr(0))
                    mask=51
                q=tuple(scale(v,UNIT) for v in qs)
                row=(scale(p),scale(c),q,mask)
                rows.append(row)
                actual.append(real(p,c,real_eta,qs,mask))
            out=e.batch(eta,rows)
            for row,(values,rank),result in zip(rows,actual,out):
                require(result==solve(eta,*row),'real box optimality')
                a=result['action']
                wrong=rank[0]!=a
                bound=Fr(result['worst_gap4'],4*UNIT)
                minimum=min(values[a]-values[j] for j in rank if j!=a)
                require(minimum>=bound and not (wrong and result['robust']),'real action')
                require(all(abs(Fr(result['scores'][i],UNIT)-values[i])<=Fr(11,S)
                            for i in (4,5)),'grid error')
                counts['tested']+=1
                counts['certified']+=result['robust']
                counts['global_gap_only']+=result['gap']>22*S
                counts['changed']+=wrong
                counts['certified_change']+=wrong and result['robust']
                counts['stable_uncertified']+=not wrong and not result['robust']
                counts['worse_value']+=minimum<0
            summaries.append(digest([x[1][0] for x in actual]+out))
        hist[problem]=dict(counts=counts,digest=digest(summaries))
    return hist



def refuse(e):
    q=(0,1,-1)
    frame=encode(0,[(S//2,0,q,63)])
    failed={}
    def check(name,expected,data=frame,size=48):
        out=C.create_string_buffer(size)
        rc=e._call(data,len(data),out,size)
        require(rc==expected,(name,rc,expected))
        failed[name]=rc
    def inject(start,fmt,value):
        part=pack(fmt,value)
        return frame[:start]+part+frame[start+len(part):]
    check('header',1,frame[:4])
    check('truncation',1,frame[:-1])
    check('suffix',1,frame+b'x')
    check('output_length',1,size=49)
    check('input_limit',1<<32,bytes(MAX+1))
    check('output_limit',1<<32,size=MAX+1)
    check('eta',2,inject(0,'<I',4*S+1))
    check('probability',3,inject(4,'<I',S+1))
    check('cost',3,inject(8,'<I',2*S+1))
    for m in (0,1,48,17,33,64,127,2**32-1):
        check('mask'+str(m),4,inject(12,'<I',m))
    for i in range(3):
        for value in (2*F+1,2**64-1):
            check('q'+str(i)+'_'+str(value),5,inject(16+8*i,'<Q',value))
    check('late',5,frame+inject(16,'<Q',2*F+1)[4:],96)
    buf=C.create_string_buffer(48)
    buf[:len(frame)]=frame
    require(e._call(buf,len(frame),buf,48)==4<<32,'alias')
    failed['alias']=4<<32

    errors=0
    def bad(fn):
        nonlocal errors
        try:
            fn()
        except (TypeError,ValueError):
            errors+=1
            return
        raise ValueError('accepted bad input')
    for z in (-1,S+1,True,1.,Fr(1)):
        bad(lambda:e.decide(0,z,0))
    for z in (-1,2*S+1):
        bad(lambda:e.decide(0,1,z))
    for z in (-S-1,3*S+1):
        bad(lambda:e.decide(z,0,0))
    for m in (-1,128,3,0,False):
        bad(lambda:e.decide(0,0,1,q,m))
    for z in ((-F-1,0,0),(F+1,0,0),(0,0),(0,0,0,0)):
        bad(lambda:e.decide(0,0,0,z,49))
    for z in (True,float('inf'),float('nan')):
        bad(lambda:scale(z))
    bad(lambda:e.batch(0,[]))
    bad(lambda:e.batch(0,[(0,0,q)]))
    bad(lambda:e.batch(0,[(0,0),(1,0),(S+1,0)]))
    bad(lambda:encode(0,[(0,0)]*(CAP+1)))
    raw=list(OUTPUT.unpack(e.raw(frame)))
    for j in range(len(raw)):
        mutated=list(raw)
        mutated[j]^=1
        bad(lambda:e._read(0,(S//2,0,q,63),mutated))
    return dict(native=failed,host=errors)


def prepare(count):
    r=Random(SEED+2)
    for j in range(count):
        p=r.randint(0,S)
        c=r.randint(0,2*S)
        q=tuple(r.randint(-3*UNIT,3*UNIT) for _ in range(3))
        yield p,c,q,49+2*(j%8)


def speed(e,folder):
    panel=list(prepare(CAP+1))
    eta=S//2
    check=e.batch(eta,panel)
    require(len(check)==len(panel) and check[-1]==solve(eta,*panel[-1]),'block split')
    fast=Engine(folder,check_cells=False)
    short=panel[:8192]
    frame=encode(eta,short)
    raw=e.raw(frame)
    slow=check[:len(short)]
    methods={'native':lambda:e.raw(frame), 'complete':lambda:e.batch(eta,short),
             'python_cells':lambda:[e._read(eta,row,v) for row,v in zip(short,OUTPUT.iter_unpack(raw))]}
    methods['rank_only']=lambda:fast.batch(eta,short)
    runs={name:[] for name in methods}
    for k in range(4):
        order=list(methods)
        if k%2:
            order.reverse()
        for name in order:
            t=process_time_ns()
            out=methods[name]()
            elapsed=process_time_ns()-t
            require(out==(raw if name=='native' else slow),'timed readback')
            if k:
                runs[name].append(elapsed)
    return dict(chunk=len(panel),digest=digest(check),timed=len(short),wire=sha(raw)),{
        method:dict(median_ns=median(samples),ns=samples) for method,samples in runs.items()}


def run(folder):
    e=Engine(folder)
    facts=dict(fixed=fixed(e),exact=exact(e),quantization=discretize(e),refusals=refuse(e))
    facts['large'],timing=speed(e,folder)
    return dict(binary=e.receipt['binary'],program=e.receipt['program'],facts=facts,
                semantic=digest(facts),timing=timing,
                pins={p:sha((ROOT/p).read_bytes()) for p in FILES})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    a=p.parse_args()
    result=run(a.lib)
    if a.compare:
        old=json.loads(a.compare.read_bytes())
        require(old['semantic']==result['semantic']==digest(old['facts'])
                and old['program']==result['program'] and old['pins']==result['pins'],'repeat')
    if a.out:
        with a.out.open('x') as f:
            f.write(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(result['semantic'],{k:v for k,v in result['facts'].items() if k!='fixed'}, result['timing'])
