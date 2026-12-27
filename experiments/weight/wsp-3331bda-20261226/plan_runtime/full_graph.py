"""Verify the compressed evaluator using the public full graph and reloaded NumPy policies."""
from collections import Counter
from pathlib import Path
from shared import (HERE,ROOT,SEEDS,TOOLS,sha,digest,wire,decode,load,require,trial,sys,F,zlib)
from cards import instances
from operations import Engine,resolve
from grading import measure,exact
from export_plan import CTX,BASE,OWN,ENUM,MODEL,E6,codec,context,worlds,np,KEYS
import argparse,json


def records(root):
    if root.is_dir():
        return {k:decode((root/(k+'.json')).read_bytes()) for k in TOOLS}
    return decode(zlib.decompress(root.read_bytes()))['records']


def snapshots(data,rows):
    expected={}
    repaired=0
    recovered=0
    engine=Engine()
    for i,e in enumerate(instances(data)):
        expected[e.before]=rows['keep']['rows'][i]['before']
        for j,name in enumerate(TOOLS):
            rec=rows[name]['rows'][i]
            require(rec['before']==expected[e.before],'unexpected initial measurement')
            if not rec['words']:
                continue
            tag=engine.ask('type',1,j,int(e.reference is not None),1,1,126)
            c,refusal=resolve(engine,tag,e,e.before,e.reference)
            require(c and refusal is None and sha(c.raw)==rec['candidate']==rec['after']['bound'],'postimage')
            require(c.raw not in expected or rec['after']==expected[c.raw],'same snapshot')
            expected[c.raw]=rec['after']
            repaired+=1
            recovered+=int(c.raw==trial.serialize(data['w']))
    return expected,repaired,recovered


def actor(blob):
    source=codec.decode(E6)
    del source['nominal_raw']
    w=trial.parse(blob)
    start=0
    for key,shape in zip(KEYS,trial.SHAPES,strict=True):
        stop=start+int(np.prod(shape))
        source['network'][key]=np.asarray(w[start:stop]).reshape(shape).tolist()
        start=stop
    model=CTX.deploy['NumpyPolicy'](source)
    require(b''.join(model.network[k].astype('<f8').tobytes() for k in KEYS)==blob[len(trial.PREFIX):],
            'reloaded parameter bytes')
    return model


def verify(tape,output):
    data=load(tape)
    candidates,n,restored=snapshots(data,records(output))
    models={blob:actor(blob) for blob in candidates}
    laws=[OWN,context.load_independent(codec.decode(E6)['nominal_raw'],31)]
    distribution={blob:[[],[]] for blob in candidates}
    counts=Counter()
    for spec,world in zip(data['graphs'],worlds.sample(SEEDS[1],16,'typed-plan'),strict=True):
        require(spec['world']==sha(wire(world)),'world binding')
        states,law,post,err=worlds.graph(CTX,BASE,OWN,ENUM,world,MODEL)
        _,other,q,_=worlds.graph(CTX,BASE,laws[1],ENUM,world,MODEL,existing_states=states)
        require(len(states)==spec['size'],'states')
        counts['physical']+=len(states)
        counts['compressed']+=len(spec['rows'])
        augmented=worlds.risk.augment(law,states,Counter())
        counts['augmented']+=len(augmented['keys'])
        encoded=[]
        for s in states:
            mass,bank,public=BASE.represent(world,s)
            encoded.append(np.r_[public,mass,bank])
        x=np.asarray(encoded)
        masks=np.asarray(law['masks'])
        for blob,m in models.items():
            W,b,V,d=[m.network[k] for k in KEYS]
            z=np.tanh(x@W.T+b)@V.T+d
            a=m.sigmoid(z[:,3])
            scores=np.column_stack((np.zeros(len(a)),z[:,:3],1-2*a,2*a-1))
            chosen=np.argmax(np.where(masks,scores,-np.inf),axis=1)
            counts['all_action_rows']+=len(chosen)
            for k,item in spec['rows'].items():
                index=int(k)
                require(np.array_equal(x[index],np.array(item[0])),'compressed features')
                official=m.predict(world,states[index])['q']
                require(int(chosen[index])==int(np.argmax(np.where(masks[index],official,-np.inf))),
                        'reloaded policy')
                counts['policy_predict']+=1
            actions=bytes(int(chosen[i]) for i,fee in augmented['keys'])
            for h,(table,p) in enumerate(((law,post),(other,q))):
                pmf=worlds.risk.policy_pmf(table,p,augmented,actions,Counter())
                distribution[blob][h].append(pmf)
                counts['world_pmfs']+=1
    receipts=[]
    for blob,cached in candidates.items():
        result=measure(blob,data)
        require(result.report()==cached,'stored measurement')
        for i,batch in enumerate(distribution[blob]):
            pooled=worlds.pool(batch,F(1))
            full=dict(mean=pooled['mean'],cvar=pooled['pooled_CVaR95'],calls=pooled['calls'],J=pooled['J'],
                      fee=sum(item['fees'] for item in batch)/16,
                      submit=sum(item['completion'] for item in batch)/16)
            require(full==result.laws[i],'exact full graph')
            receipts.append([sha(blob),i,digest(exact(full))])
    return dict(snapshots=len(models),measurements=len(receipts),sums=dict(counts),
                exact_recoveries=restored,nonempty_tool_cases=n,full_scores=digest(receipts),
                actor=data['origin'],script=sha(Path(__file__).read_bytes()),numpy=np.__version__)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('tape',type=Path)
    parser.add_argument('results',type=Path,nargs='?',default=HERE)
    parser.add_argument('--check',action='store_true')
    options=parser.parse_args()
    report=verify(options.tape,options.results)
    if options.check:
        require(report==decode((HERE/'full_graph.json').read_bytes()),'regression')
    print(json.dumps(report,sort_keys=True,indent=2))
