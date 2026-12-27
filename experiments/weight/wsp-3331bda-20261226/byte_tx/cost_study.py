"""Independent partition enumeration and new measurements on the same HIA binary."""
from pathlib import Path
from statistics import median
import time,json,argparse
from edit import Engine,ROOT,layout,sha,diff,PAGE,require
from pack_sparse import minimal
from fixtures import small,large,assemble,materialize
from study import roundtrip,digest


def exhaustive(e):
    src,h=assemble([('a','U8',[PAGE],bytes(PAGE)),('b','U8',[128],bytes(128))])
    cut=h+PAGE
    options=(PAGE-5,PAGE-4,PAGE-2,PAGE,PAGE+1,PAGE+5,cut-6,cut-1,cut,cut+2)
    trials=valid=0
    rows=[]
    for choice in range(1<<len(options)):
        changes=[pos for i,pos in enumerate(options) if choice>>i&1]
        dst=bytearray(src)
        for i in changes:
            dst[i]=1
        target=bytes(dst)
        best=None
        for flags in range(1<<max(0,len(changes)-1)):
            trials+=1
            spans=[]
            for i,offset in enumerate(changes):
                if not i or (flags>>(i-1))&1:
                    spans.append([offset,offset+1])
                else:
                    spans[-1][1]=offset+1
            if any(a<cut<b for a,b in spans):
                continue
            valid+=1
            pages=set()
            cost=24
            touched=0
            for a,b in spans:
                touched+=b-a
                while a<b:
                    end=min((a//PAGE+1)*PAGE,b)
                    pages.add(a//PAGE)
                    cost+=8+2*(end-a)
                    a=end
            trial=cost+28*len(pages),touched,len(spans)
            best=trial if best is None else min(best,trial)
        plan=minimal(src,target)
        actual=e.stage(src,plan,expected=sha(src),target=sha(target))
        require(actual.data==target,'target')
        require((len(actual.journal),actual.declared_bytes,actual.segments)==best,'not minimum')
        require(e.undo(target,actual.journal,expected=sha(target),target=sha(src),
                    log_sha256=sha(actual.journal))==src,'wrong inverse')
        rows.append([best,sha(actual.journal)])
    return dict(choices=len(rows),trials=trials,valid=valid,digest=digest(rows))


def measure(engine,case):
    x,y,initial=case()
    a,b=sha(x),sha(y)
    runs=[initial,diff(x,y),minimal(x,y)]
    facts=[]
    for s in runs:
        require(materialize(x,s)==y,'reference')
        facts.append(roundtrip(engine,x,y,s))
    costs=[[[],[]] for _ in runs]
    for turn in range(6):
        for i in range(3):
            j=(i+turn)%3
            t=time.process_time_ns()
            r=engine.stage(x,runs[j],expected=a,target=b)
            elapsed=time.process_time_ns()-t
            lh=sha(r.journal)
            t=time.process_time_ns()
            out=engine.undo(y,r.journal,expected=b,target=a,log_sha256=lh)
            delay=time.process_time_ns()-t
            require(out==x and r.data==y,'timed readback')
            if turn:
                costs[j][0].append(elapsed)
                costs[j][1].append(delay)
    return facts,[[median(v) for v in row] for row in costs]


def run(e):
    allcases=exhaustive(e)
    a,ta=measure(e,small)
    b,tb=measure(e,large)
    facts=dict(exhaustive=allcases,small=a,large=b)
    return dict(facts=facts,digest=digest(facts),timings=dict(small=ta,large=tb),
                program=e.record['program'],files={n:sha((ROOT/n).read_bytes()) for n in
                    ('answer.json','COST.zh.md','cost_study.py','pack_sparse.py','edit.py','study.py')})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    a=p.parse_args()
    result=run(Engine(a.lib))
    if a.compare:
        old=json.loads(a.compare.read_bytes())
        require(old['digest']==result['digest']==digest(old['facts']) and
                result['files']==old['files'] and result['program']==old['program'],'repeat')
    if a.out:
        with a.out.open('x') as f:
            f.write(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['digest'],result['facts']['exhaustive'])
    for key in ('small','large'):
        print(key,[(x['segments'],x['declared'],x['log_bytes']) for x in result['facts'][key]],
              result['timings'][key])
