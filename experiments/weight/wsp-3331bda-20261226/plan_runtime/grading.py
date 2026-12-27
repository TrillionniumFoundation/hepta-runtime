"""Trusted-only held-out behavior and exact risk evaluator for an isolated artifact."""
from dataclasses import dataclass
from collections import defaultdict
from shared import (F,labels,trial,digest,sha,require,math,forward,Q,wire)


def statistic(payoff,calls,submit,fee):
    require(sum(payoff.values())==1 and 1<=calls<=7 and 0<=submit<=1,'pmf')
    mean=sum(w*v for v,w in payoff.items())
    take=F(1,20)
    cvar=F(0)
    for value,mass in sorted(payoff.items()):
        n=min(mass,take)
        cvar-=20*n*value
        take-=n
        if not take:
            break
    require(take==0,'tail')
    return dict(mean=mean,cvar=cvar,calls=calls,fee=fee,submit=submit,J=mean-cvar/4-calls/100)


def policy(w,graphs):
    require(len(graphs)==len({g['world'] for g in graphs})==16,'world_count')
    pmfs=[defaultdict(F),defaultdict(F)]
    calls=[F(0)]*2
    submit=[F(0)]*2
    charges=[F(0)]*2
    visited=[]
    for g in graphs:
        choices={}
        queue=[(0,F(0),(F(1,16),F(1,16)),1)]
        while queue:
            i,cost,mass,depth=queue.pop()
            require(depth<=7 and str(i) in g['rows'],'missing_state')
            x,mask,post,edges=g['rows'][str(i)]
            require(len(x)==85 and len(mask)==6 and any(mask) and len(post)==2,'state')
            if i not in choices:
                choices[i]=forward(w,x,mask)
            a=choices[i]
            for j in range(2):
                calls[j]+=mass[j]
            if a in (0,4,5):
                for j in range(2):
                    charges[j]+=mass[j]*cost
                    if not a:
                        pmfs[j][-cost]+=mass[j]
                        continue
                    p=F(post[j])
                    require(0<=p<=1,'posterior')
                    win=p if a==5 else 1-p
                    pmfs[j][1-cost]+=mass[j]*win
                    pmfs[j][-1-cost]+=mass[j]*(1-win)
                    submit[j]+=mass[j]
                continue
            require(str(a) in edges,'missing_edge')
            check=[F(0)]*2
            for child,price,l,r in edges[str(a)]:
                probs=(F(l),F(r))
                require(min(probs)>=0 and child>i and F(price)>=0,'invalid_transition')
                for j in (0,1):
                    check[j]+=probs[j]
                queue.append((child,cost+F(price),(mass[0]*probs[0],mass[1]*probs[1]),depth+1))
            require(check==[1,1],'incomplete_mass')
        visited.append(sorted(choices.items()))
    return [statistic(pmfs[i],calls[i],submit[i],charges[i]) for i in range(2)],digest(visited)


def exact(metric):
    return {k:[hex(v.numerator),hex(v.denominator)] for k,v in metric.items()}


@dataclass(frozen=True)
class Observation:
    bound:str
    score:str
    wrong:int
    flips:int
    laws:list
    path:str
    proof:str

    def report(self):
        return dict(bound=self.bound,score=self.score,wrong=self.wrong,flips=self.flips,
                    laws=[{k:float(v) for k,v in law.items()} for law in self.laws],
                    path=self.path,proof=self.proof)


def measure(raw,data):
    w=trial.parse(raw)
    require(all(math.isfinite(x) for x in w),'nonfinite')
    guard=data['guard']
    truth=data['labels']
    require(len(guard)==len(truth)==64,'guard_count')
    predicted=labels(w,guard)
    wrong=sum(a!=b for (a,x),(b,y) in zip(predicted,truth))
    flips=sum(x!=y for (a,x),(b,y) in zip(predicted,truth))
    stats,path=policy(w,data['graphs'])
    proof=digest([sha(raw),predicted,[exact(item) for item in stats],path,digest(truth)])
    return Observation(sha(raw),digest(predicted),wrong,flips,stats,path,proof)


def gate(engine,source,actual,before,after,paired):
    links=engine.pin(sha(source),before.bound)*engine.pin(sha(actual),after.bound)
    gains=[math.floor(Q*(right['J']-left['J'])) for left,right in zip(before.laws,after.laws,strict=True)]
    complete=all(v['submit']==1 for v in after.laws)
    code=engine.ask('gate',links,64,16,before.wrong,after.wrong,after.flips,
                    int(complete),*gains,int(paired))
    return code,gains
