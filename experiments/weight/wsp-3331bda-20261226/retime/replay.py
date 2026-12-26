"""Build pre-event decisions, then re-run full E6 with actual native answers."""
import os,sys,math,struct,zlib,time
from pathlib import Path
sys.path.insert(0,str(Path(os.environ['STUDY']).resolve()/'innovation_e6'))
import confirm as cf
from edits import (BASE,CTX,MODEL,action,tree,next_state,NONE,FAIL,Counter,F,np,worlds,codec,json,sha256)
from plans import replay,comparable
import evaluate as ev
from concurrent.futures import ProcessPoolExecutor

SEED,N=77498263150,1024
Q=1<<40
ARMS=('suffix','decode','scalar','price50','price120')

def q40(z):
    v=round(z*Q)
    assert z==v/Q
    return int(v)

def encode_price(p):
    k=round(p*1000)
    assert p==k/1000 and k in (10,50,120)
    return int(k)

def record(p,s,block):
    if tuple(block[-2:]) not in ((1,2),(2,1)):
        return
    start,_=replay(p,s,[(a,NONE) for a in block[:-2]])
    i=start['tick']
    l,r=p['read_delay'][i:i+2]
    price0,price1=map(encode_price,p['read_price'][i:i+2])
    a,b=block[-2:]
    valid=CTX.legal(p,start)[1] and CTX.legal(p,start)[2]
    flags=0
    neutral=0
    if valid and (l,r)==(2,1):
        assert CTX.due_request(p,start,b) is None and CTX.due_request(p,start,a) is None
        second=next_state(p,start,b,NONE)
        if CTX.legal(p,second)[a] and CTX.due_request(p,second,a)==i+2:
            for bit,event in enumerate((FAIL,0,1)):
                old,paid=replay(p,start,[(a,NONE),(b,event)])
                new,fee=replay(p,start,[(b,NONE),(a,event)])
                if (comparable(old)==comparable(new) and CTX.legal(p,old)==CTX.legal(p,new)
                    and BASE.predict(p,old)==BASE.predict(p,new) and fee<paid):
                    flags|=1<<bit
            neutral=int(action(p,second,BASE.predict(p,second))==a)
    pred=BASE.predict(p,start)
    assert action(p,start,pred)==a
    z=pred['q']
    return ([a,b,l,r,price0,price1,flags,neutral,math.ceil(z[a]*Q),math.floor(z[b]*Q)],start)

def blocks(p):
    result=[]
    def visit(s,obs):
        actions=cf.next_block(p,s,'suffix',[],Counter())
        if actions[0] in cf.LABELS:
            return
        result.append((obs,actions,record(p,s,actions)))
        pre,_=replay(p,s,[(a,NONE) for a in actions[:-1]])
        due=CTX.due_request(p,pre,actions[-1])
        assert due is not None
        for e in (FAIL,0,1):
            visit(next_state(p,pre,actions[-1],e),obs+((due,e),))
    visit(CTX.initial(p),())
    return result

def collect(p):
    return [r[0] for _,_,r in blocks(p) if r is not None]

def writefile(name,obj):
    data=json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
    Path(name).write_bytes(zlib.compress(data,9))
    return sha256(data).hexdigest()

def readfile(name):
    return json.loads(zlib.decompress(Path(name).read_bytes()))

def panel():
    p=worlds.sample(SEED,N,'confirm')
    old=worlds.sample(cf.SEED,2048,'confirm')+worlds.sample(ev.TEST,2048,'confirm')
    assert len(set(map(ev.signature,p+old)))==len(p)+len(old)
    return p

def export(target):
    ps=panel()
    with ProcessPoolExecutor(3) as pool:
        rows=list(pool.map(collect,ps,chunksize=8))
    inputs=dict(rows=rows,bias=[q40(x) for x in BASE.network['b2'][:3]])
    print(writefile(target,inputs),sum(map(len,rows)))

def reexecute(p,start,b,new):
    repair=np.zeros((3,49))
    wanted=struct.unpack('<d',bytes.fromhex(new))[0]
    repair[b-1,-1]=wanted-BASE.network['b2'][b-1]
    candidate,rec=codec.apply(cf.PUBLIC,repair,F(5,8))
    try:
        assert rec['changed_saved_coordinates']==1
        loaded=CTX.deploy['NumpyPolicy'](codec.decode(candidate))
        assert loaded.network['b2'][b-1]==wanted
        pred=loaded.predict(p,start)
        cur=BASE.predict(p,start)
        assert action(p,start,pred)==b
        others=[j for j,ok in enumerate(CTX.legal(p,start)) if ok and j!=b]
        assert all(pred['q'][j]==cur['q'][j] for j in range(6) if j!=b)
        margin=pred['q'][b]-max(pred['q'][j] for j in others)
        assert margin>=2**-16-2**-46
        return margin
    finally:
        assert codec.restore(candidate,cf.PUBLIC,rec)==cf.PUBLIC

def validate(task):
    p,inputs,answers=task
    info=blocks(p)
    tally=Counter()
    plan={}
    ii=0
    min_margin=1.
    for obs,actions,row in info:
        decision=None
        if row is not None:
            fields,start=row
            assert inputs[ii]==fields
            a,b=fields[:2]
            decision=answers[ii]
            ii+=1
            if decision:
                dec,word,low,high=decision
                assert high==0
                if dec:
                    tally['decode']+=1
                if word:
                    min_margin=min(min_margin,reexecute(p,start,b,word))
                    tally['scalar']+=1
                if low:
                    assert word
                    tally['price50']+=1
        assert obs not in plan
        plan[obs]=(actions,decision)
    assert ii==len(inputs)==len(answers)
    rows=[]
    for path,terminal,label,_ in tree(p):
        _,e6fee=replay(p,CTX.initial(p),path)
        fields=[(label,len(path)+1,e6fee)]
        obs=tuple((i+1,e) for i,(_,e) in enumerate(path) if e!=NONE)
        extent=obs[-1][0] if obs else 0
        for arm in range(5):
            s=CTX.initial(p)
            j=0
            fee=F(0)
            for k,(due,event) in enumerate(obs):
                actions,decision=plan[obs[:k]]
                assert tuple(a for a,e in path[j:due])==actions
                alt=bool(arm and decision and decision[arm-1])
                if alt:
                    assert actions[-2:] in ((1,2),(2,1))
                    actions=actions[:-2]+actions[-2:][::-1]
                amended=[(a,NONE) for a in actions[:-1]]+[(actions[-1],event)]
                nxt,paid=replay(p,s,amended)
                ref,old=replay(p,CTX.initial(p),path[:due])
                assert comparable(nxt)==comparable(ref)
                assert BASE.predict(p,nxt)==BASE.predict(p,ref)
                assert nxt['tick']==due
                if alt and arm>=3:
                    paid+=F(50 if arm==3 else 120,1000)
                fee+=paid
                s=nxt
                j=due
            rest=cf.next_block(p,s,'suffix',[],Counter())
            assert rest==(label,)
            fields.append((label,extent+1,fee))
            assert fee<=fields[1][2]<=e6fee
        rows.append((path,tuple(fields)))
    tally['paths']=len(rows)
    return p,rows,ev.digest([[path,[[a,k,str(f)] for a,k,f in fields]] for path,fields in rows]),tally,min_margin

def execute(tape,reply):
    inputs=readfile(tape)
    responses=readfile(reply)
    assert responses['tape']==sha256(zlib.decompress(Path(tape).read_bytes())).hexdigest()
    ps=panel()
    with ProcessPoolExecutor(3) as pool:
        plans=list(pool.map(validate,zip(ps,inputs['rows'],responses['answers'],strict=True),chunksize=4))
    seal=ev.digest([p[2] for p in plans])
    with ProcessPoolExecutor(3,initializer=ev.load_law) as pool:
        scored=list(pool.map(ev.score,plans,chunksize=8))
    metrics={}
    for law in ev.LAWS:
        scores={}
        for j,name in enumerate(('e6',*ARMS)):
            dists=[ev.distribution(case[law],j) for case in scored]
            if j==1:
                ref=dists
            if j>1:
                assert all(all(ev.compare(x,y)) for x,y in zip(ref,dists,strict=True))
            scores[name]=ev.aggregate(dists)
        metrics[law]={k:dict(values={q:float(y) for q,y in v.items()},
                    vs_suffix=ev.verdict(v,scores['suffix'])) for k,v in scores.items()}
    print(json.dumps(dict(seed=SEED,n=N,public_model=codec.pin(cf.PUBLIC),plans=seal,
        min_margin=min(x[4] for x in plans),counts=sum((x[3] for x in plans),Counter()),
        native={k:v for k,v in responses.items() if k!='answers'},metrics=metrics,activated=False),
        sort_keys=True,indent=2))
if __name__=='__main__':
    assert __debug__
    if sys.argv[1]=='export':
        export(sys.argv[2])
    else:
        execute(*sys.argv[1:3])
