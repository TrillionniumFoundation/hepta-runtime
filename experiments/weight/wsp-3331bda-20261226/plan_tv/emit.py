"""Generate pure scalar HIA operations for bounded TV transport and certification."""
from pathlib import Path
from functools import reduce
import json

P=3_000_000_000
R=100_000_000
S=P*R
RADII=(0,P//100,P//20)
MAX=54
BAD=-8_300_000_000_000_000_000
BASE=1<<32
ABI={'feed':5,'cover':4,'knot':6,'score':4,'move':7,'finish':7,'merge':3,'bound':4,'verdict':8}


class Function:
    def __init__(self,name,fields):
        assert len(fields.split())==ABI[name]
        args=','.join(k+':i64' for k in fields.split())
        self.code=[f'fn tv_{name}({args}) -> (i64) effects() entry(entry)',f'block entry({args})']
        self.const={}

    def expr(self,op,*args,extra=''):
        def var(x):
            if type(x) is str:
                return x
            if x not in self.const:
                self.const[x]=self.expr('const',extra=' '+json.dumps({'value':x},separators=(',',':')))
            return self.const[x]
        inputs=','.join(map(var,args))
        key='x'+str(len(self.code))
        kind='bool' if op.startswith(('bool.','compare.')) else 'i64'
        self.code.append(f'  {key}:{kind} = {op}({inputs}){extra}')
        return key

    def eq(self,a,b):return self.expr('compare.eq',a,b)
    def lt(self,a,b):return self.expr('compare.lt',a,b)
    def le(self,a,b):return self.expr('compare.le',a,b)
    def add(self,a,b):return self.expr('int.add.wrap',a,b)
    def sub(self,a,b):return self.expr('int.sub.wrap',a,b)
    def mul(self,a,b):return self.expr('int.mul.wrap',a,b)
    def choose(self,c,a,b):return self.expr('select',c,a,b)
    def both(self,*args):return reduce(lambda a,b:self.expr('bool.and',a,b),args)
    def either(self,*args):return reduce(lambda a,b:self.expr('bool.or',a,b),args)
    def range(self,x,a,b):return self.both(self.le(a,x),self.le(x,b))
    def amp(self,x,b):return self.range(x,-b,b)
    def counts(self):return self.both(self.range('a',1,MAX),self.range('b',1,MAX))
    def expected(self,n):return self.add(self.mul(n,BASE),P)
    def error(self):return self.add(6*P,self.mul(25*R//4,self.add('a','b')))
    def done(self,ok,value):
        k=self.choose(ok,value,BAD)
        return self.code+[f'  ret({k})','end']


def generate():
    src=['hia-asm.v1 hepta.hia.program.v8 plan_tv','exports('+','.join('tv_'+k for k in ABI)+')']
    f=Function('feed','state index reward steps mass')
    low=f.mul('index',BASE)
    valid=f.both(f.range('index',0,MAX-1),f.range('state',low,f.add(low,P)),f.amp('reward',2*R),
                 f.range('steps',1,7),f.range('mass',0,P),f.le(f.add('state','mass'),f.add(low,P)))
    src+=f.done(valid,f.add(f.add('state','mass'),BASE))

    f=Function('cover','a b sa sb')
    ok=f.both(f.counts(),f.eq('sa',f.expected('a')),f.eq('sb',f.expected('b')))
    src+=f.done(ok,f.add('a','b'))

    f=Function('knot','a b seen side index reward')
    side=f.eq('side',0)
    offset=f.choose(side,0,'a')
    length=f.choose(side,'a','b')
    ok=f.both(f.counts(),f.range('side',0,1),f.range('index',0,MAX-1),
              f.lt('index',length),f.eq('seen',f.add(offset,'index')),f.amp('reward',2*R))
    src+=f.done(ok,'reward')

    f=Function('score','side reward steps cut')
    valid=f.both(f.range('side',0,1),f.amp('reward',2*R),f.amp('cut',2*R),f.range('steps',1,7))
    excess=f.choose(f.lt('reward','cut'),f.sub('cut','reward'),0)
    val=f.sub(f.sub('reward',f.mul('steps',R//100)),f.mul(5,excess))
    src+=f.done(valid,f.choose(f.eq('side',0),f.sub(0,val),val))

    f=Function('move','acc used mass value prior bottom rho')
    spread=f.sub('value','bottom')
    ok=f.both(f.range('used',0,P),f.range('mass',0,P),f.le(f.add('used','mass'),P),
              f.range('acc',0,f.mul('used',25*R)),f.amp('prior',23*R),f.amp('bottom',23*R),
              f.range('value','bottom','prior'),f.le(spread,25*R),
              f.either(*(f.eq('rho',x) for x in RADII)))
    quota=f.choose(f.lt('used','rho'),f.sub('rho','used'),0)
    kept=f.choose(f.lt(quota,'mass'),f.sub('mass',quota),0)
    src+=f.done(ok,f.add('acc',f.mul(spread,kept)))

    f=Function('finish','side acc used bottom last seen expected')
    total=f.add(f.mul('bottom',P),'acc')
    lo=f.choose(f.eq('side',0),-2*S,-23*S)
    hi=f.choose(f.eq('side',0),23*S,2*S)
    ok=f.both(f.range('side',0,1),f.range('expected',1,MAX),f.eq('seen','expected'),f.eq('used',P),
              f.eq('last','bottom'),f.range('bottom',f.choose(f.eq('side',0),-2*R,-23*R),
              f.choose(f.eq('side',0),23*R,2*R)),f.range('acc',0,f.sub(hi,f.mul('bottom',P))),
              f.range(total,lo,hi))
    src+=f.done(ok,total)

    f=Function('merge','best parent child')
    now=f.add('parent','child')
    ok=f.both(f.amp('best',25*S),f.range('parent',-2*S,23*S),f.range('child',-23*S,2*S))
    src+=f.done(ok,f.choose(f.lt(now,'best'),now,'best'))

    f=Function('bound','a b gain direction')
    ok=f.both(f.counts(),f.amp('gain',25*S),f.either(f.eq('direction',1),f.eq('direction',-1)))
    src+=f.done(ok,f.add('gain',f.mul('direction',f.error())))

    f=Function('verdict','a b cover seen g h z eligible')
    ok=f.both(f.counts(),f.eq('cover',f.add('a','b')),f.eq('seen','cover'),f.range('eligible',0,1),
              f.amp('g',25*S),f.amp('h',25*S),f.amp('z',25*S),f.le('z','h'),f.le('h','g'))
    e=f.error()
    bits=[]
    for j,key in enumerate(('g','h','z')):
        passbit=f.both(f.lt(e,key),f.eq('eligible',1))
        unsure=f.both(f.le(key,e),f.lt(f.sub(0,e),key))
        bits.append(f.choose(passbit,1<<j,f.choose(unsure,8<<j,0)))
    src+=f.done(ok,reduce(f.add,bits))
    return ('\n'.join(src)+'\n').encode()


if __name__=='__main__':
    with Path(__file__).with_name('transport.hia').open('xb') as f:
        f.write(generate())
