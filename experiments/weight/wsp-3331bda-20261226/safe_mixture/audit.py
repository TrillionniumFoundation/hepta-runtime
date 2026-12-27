"""Replay integer receipts without shared libraries, a compiler or dependencies."""
from pathlib import Path
from collections import Counter
import argparse,json
from exercise import encoded,roots,directions,budgets,stream,boundaries
from compare import heldout,summary
from mixture import HERE,D,Planner,certify,sha,require
from rapid import propose


class Reference:
    def choose(self,z,b,r):
        return roots(z,b,r)

    def inspect(self,requests,deep=True):
        rows,payload=Planner._pack(requests)
        records=[]
        for z,b,r in rows:
            k=roots(z,b,r)
            require(k==propose(z,b,r),'simplified proposal')
            mask=certify(z,b,r,k)
            lo,hi,steps=0,D+1,0
            while hi-lo>1:
                point=(lo+hi)//2
                if point<=k:
                    lo=point
                else:
                    hi=point
                steps+=1
            n=(len(z._row(b,r))-4)//10
            records.append((k,mask,steps,n))
        return records


def digest(name):
    return sha((HERE/name).read_bytes())


def replay(requests):
    rows,payload=Planner._pack(requests)
    full=Reference().inspect(requests)
    fast=[(k,after,0,width) for k,after,_,width in full]
    def count(records):
        return sum(2*w*(steps+1+(k<D)) for k,after,steps,w in records)
    controls=2+sum((k>0)+(k<D) for k,*_ in full[:24])
    return dict(rows=len(rows),packet=sha(payload),bytes=len(payload),baseline=sha(encoded(full)),
                endpoints=sha(encoded(fast)),faults=controls,binary_calls=count(full),
                endpoint_calls=count(fast),steps=sum(r[2] for r in full),endpoint_steps=0,
                max_limbs=max(r[3] for r in full),reasons=dict(Counter(str(r[1]) for r in full)))


def audit(first,second,hia):
    source=first['origin']
    require(source==second['origin'] and source['mode']=='native','execution mode')
    require(source['hia']==hia and hia['architecture']=='x86_64' and hia['checks']==7320,'HIA')
    require(source['driver']['build']==hia['build']==digest('build.py'),'build')
    require(source['driver']['source']==digest('loop.c') and hia['source']==digest('mixture.hia'),'kernel')
    require(source['python']==digest('mixture.py') and first['exercise']==digest('exercise.py')
            and first['account']==digest('account.py'),'host')
    require(second['sources']=={name:digest(name) for name in ['rapid.py','exercise.py','account.py','compare.py']},
            'second host')
    require(first['faults']==37 and encoded(first['boundaries'])==encoded(boundaries(Reference())),'controls')
    require(first['delayed']==stream(Reference(),True) and first['unresolved']==stream(Reference(),False),'accounts')
    for key,requests in [('original',budgets(directions())),('fresh',heldout())]:
        checks=replay(requests)
        row=second[key]
        require(all(row[k]==v for k,v in checks.items() if k!='max_limbs'),'replayed '+key)
        require(set(row['ns'])=={'root_only','bisect_only','batch','root_batch','single',
                                'root_single','packed','packed_proposals'},'timings')
        require(all(len(values)==8 and min(values)>0 for values in row['ns'].values()),'timing rows')
        require(row['direct_ns']>0 and row['pack_ns']>0,'timing extras')
        if key=='original':
            prev=first['benchmark']
            for t in ('rows','bytes','steps','max_limbs','packet','reasons'):
                require(prev[t]==checks[t],'first '+t)
            require(prev['limb_calls']==checks['binary_calls'] and prev['answers']==checks['baseline'],'first answers')
    return {tag:summary(second[tag]) for tag in ['original','fresh']}


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--directory',type=Path,default=HERE)
    root=p.parse_args().directory
    result=audit(*(json.loads((root/(name+'.json')).read_bytes()) for name in ['answer','compare','hia']))
    print(json.dumps(result))
