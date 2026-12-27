"""Bound payload to full result timing. No model inference included in measured regions."""
from pathlib import Path
from hashlib import sha256
from statistics import median
from collections import defaultdict
from time import process_time_ns as clock
import json,argparse,platform,subprocess,os
from core import R,P,PIN,HERE,pack,sha,require,native
from bound import issue,validate
from data import inputs,scene
from batch import build,guards,parse,dual


def data():
    packets=[]
    for p in inputs():
        nodes=scene.first(p)
        a,b,edges,reach=scene.integrate(p,nodes,scene.OWN)
        world=scene.digest(p)
        for k in nodes:
            if k in edges:
                tag=sha(pack([PIN,world,k]))
                packets.append(issue(tag,a[k],b[k],int(reach[k]>0)))
    return packets


def oracle(seal,raw):
    ok,x,y=parse(seal,raw)
    for side,size in ((x,seal.count_a),(y,seal.count_b)):
        require(len(side)==size and 1<=size<=54 and sum(p for r,n,p in side)==P,'support')
        require(all(-2*R<=r<=2*R and 1<=n<=7 and 0<=p<=P for r,n,p in side),'range')
    return dual(x,y,ok)


def check(outputs,pin):
    state=sha256()
    for result in outputs:
        state.update(pack(result))
    require(state.hexdigest()==pin,'same output')


def run():
    proof=json.loads((HERE/'full.json').read_bytes())
    ops=native(HERE,proof['image'])
    packets=data()
    stream=sha256()
    for seal,raw in packets:
        stream.update(bytes.fromhex(seal.digest))
    require(len(packets)==proof['totals']['prefixes'] and stream.hexdigest()==proof['inputs'],'frozen batch')
    with build(ops) as (batch,lib):
        validated=guards(batch)
        buf=batch.prepare(packets)
        names=['hia_scalar','hia_c11','integer_dual']
        fn=dict(hia_scalar=lambda:[validate(ops,s,d) for s,d in packets],hia_c11=lambda:batch.run(packets),
                integer_dual=lambda:[oracle(s,d) for s,d in packets])
        costs=defaultdict(list)
        for j in range(3):
            for k in names[j:]+names[:j]:
                start=clock()
                out=fn[k]()
                elapsed=clock()-start
                check(out,proof['outputs'])
                costs[k].append(elapsed)
                del out
            start=clock()
            binary=batch.kernel(buf,len(packets))
            elapsed=clock()-start
            check(batch.decode(binary),proof['outputs'])
            costs['kernel_only'].append(elapsed)
        return dict(inputs=proof['inputs'],outputs=proof['outputs'],library=proof['image']['binary'],
                  n=len(packets),bytes=len(buf)*8,sources={k:sha((HERE/k).read_bytes())
                                  for k in ('batch.c','batch.py','measure.py')},
                  checks=validated,shim=lib,cc=subprocess.check_output(
                    [os.environ.get('CC','cc'),'--version']).decode().splitlines()[0],
                  cpu_ns=dict(costs),median_ns={k:median(v) for k,v in costs.items()},
                  python=platform.python_version())


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--check',action='store_true')
    args=p.parse_args()
    result=run()
    path=HERE/'batch.json'
    if args.check:
        record=json.loads(path.read_bytes())
        for k in ('inputs','outputs','library','n','bytes','sources','checks'):
            require(result[k]==record[k],k)
    else:
        with path.open('x') as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write('\n')
    print(result)
