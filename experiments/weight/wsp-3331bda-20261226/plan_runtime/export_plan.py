"""Export the approved E6 experiment only. NumPy and simulator run on the preparation host."""
from shared import (HERE,ROOT,SEEDS,damage,wire,sha,require,labels,forward,struct,zlib,sys,F)
from pathlib import Path
import os
sys.path.insert(0,str(Path(os.environ.get('STUDY',ROOT)).resolve()/'circuit_e6'))
from study import data,BASE,KEYS,np
from experiment import CTX,OWN,ENUM,worlds,MODEL,E6,codec,context
from collections import Counter


def graph(public,independent,models):
    states,law,post,_=worlds.graph(CTX,BASE,OWN,ENUM,public,MODEL)
    other,law2,post2,_=worlds.graph(CTX,BASE,independent,ENUM,public,MODEL,existing_states=states)
    require(states==other and law['masks']==law2['masks'],'independent layout')
    cache={}
    def row(i):
        if i not in cache:
            mass,bank,pub=BASE.represent(public,states[i])
            x=list(map(float,np.r_[pub,mass,bank]))
            mask=list(map(int,law['masks'][i]))
            expected=int(np.argmax(np.where(mask,BASE.predict(public,states[i])['q'],-np.inf)))
            require(expected==forward(models[0],x,mask),'base floating action mismatch')
            cache[i]=[x,mask,[str(post[i]),str(post2[i])],{}]
        return cache[i]
    for weights in models:
        pending=[0]
        seen=set()
        while pending:
            i=pending.pop()
            if i in seen:
                continue
            seen.add(i)
            x,mask,_,edges=row(i)
            choice=forward(weights,x,mask)
            if choice in (0,4,5):
                continue
            edge=[]
            for ((p,j,fee),(v,h,cost)) in zip(law['edges'][i][choice],law2['edges'][i][choice],strict=True):
                require(j==h and cost==fee,'incompatible laws')
                edge.append([j,str(fee),str(p),str(v)])
                pending.append(j)
            edges[str(choice)]=edge
    return dict(rows={str(i):value for i,value in sorted(cache.items())},
                size=len(states),world=sha(wire(public)))


def build():
    train,root,rest,_=data(SEEDS[0])
    x,mask=[np.vstack([a,b[:16],c[:16],b[16:48],c[16:48]])
            for a,b,c in list(zip(train,root,rest,strict=True))[:2]]
    require(x.shape==(128,85) and len(set(map(tuple,x)))==128,'sample overlap')
    w=[float(a) for k in KEYS for a in BASE.network[k].ravel()]
    require(len(w)==4324 and all(np.isfinite(w)),'weights')
    rows=[[list(map(float,t)),list(map(int,m))] for t,m in zip(x,mask,strict=True)]
    goals=labels(w,rows)
    independent=context.load_independent(codec.decode(E6)['nominal_raw'],31)
    models=[damage(w,i) for i in range(16)]
    graphs=[]
    for i,public in enumerate(worlds.sample(SEEDS[1],16,'typed-plan')):
        graphs.append(graph(public,independent,models))
    held=set(map(tuple,x))
    allx=[tuple(r[0]) for g in graphs for r in g['rows'].values()]
    require(not held.intersection(allx),'policy overlap')
    return dict(seeds=SEEDS,w=w,cal=rows[:64],teacher=goals[:64],guard=rows[64:],labels=goals[64:],
                graphs=graphs,origin=sha(E6))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    item=build()
    body=wire(item)
    binary=zlib.compress(body,9)
    with Path(sys.argv[1]).open('xb') as stream:
        stream.write(binary)
    print(sha(body),len(binary),sum(g['size'] for g in item['graphs']),sum(len(g['rows']) for g in item['graphs']))
