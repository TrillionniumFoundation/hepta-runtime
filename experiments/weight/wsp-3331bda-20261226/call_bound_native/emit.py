"""Generate the branch-free i64 arithmetic, comparisons and certificate gates."""
from pathlib import Path
from functools import reduce
import json

ROOT=Path(__file__).resolve().parent
BAD=-32768
B=1<<30
D=1<<40
ABI={'block':7,'sum':3,'round':3,'compare':3,'alpha':1,'coef':3,'factor':3,
     'judge':3,'record':4,'step':6,'done':2}


class Fn:
    def __init__(self,name,args,trap=False):
        assert len(args.split())==ABI[name]
        line=','.join(s+':i64' for s in args.split())
        eff='trap' if trap else ''
        self.body=[f'fn cb_{name}({line}) -> (i64) effects({eff}) entry(entry)',f'block entry({line})']
        self.const={}

    def op(self,code,*args,extra=''):
        def ref(x):
            if isinstance(x,str):
                return x
            if x not in self.const:
                self.const[x]=self.op('const',extra=' '+json.dumps({'value':x},separators=(',',':')))
            return self.const[x]
        inputs=','.join(map(ref,args))
        n='z'+str(len(self.body))
        dtype='bool' if code.startswith(('bool','compare')) else 'i64'
        self.body.append(f'  {n}:{dtype} = {code}({inputs}){extra}')
        return n

    def eq(self,x,y):return self.op('compare.eq',x,y)
    def lt(self,x,y):return self.op('compare.lt',x,y)
    def le(self,x,y):return self.op('compare.le',x,y)
    def add(self,x,y):return self.op('int.add.wrap',x,y)
    def sub(self,x,y):return self.op('int.sub.wrap',x,y)
    def mul(self,x,y):return self.op('int.mul.wrap',x,y)
    def div(self,x,y):return self.op('int.div.checked',x,y)
    def bit(self,x,y):return self.op('bit.and',x,y)
    def pick(self,c,x,y):return self.op('select',c,x,y)
    def both(self,*xs):return reduce(lambda x,y:self.op('bool.and',x,y),xs)
    def either(self,*xs):return reduce(lambda x,y:self.op('bool.or',x,y),xs)
    def bound(self,x,a,b):return self.both(self.le(a,x),self.le(x,b))
    def maximum(self,x,y):return self.pick(self.lt(x,y),y,x)
    def minimum(self,x,y):return self.pick(self.lt(x,y),x,y)
    def done(self,x):
        return self.body+[f'  ret({x})','end']
    def check(self,condition,x):
        return self.done(self.pick(condition,x,BAD))
    def power(self,x):
        return reduce(self.mul,(self.pick(self.eq(self.bit(x,j),j),1<<j,1)
                                for j in (1,2,4,8,16)))


def generate():
    v=['hia-asm.v1 hepta.hia.program.v8 call_bound_native',
       'exports('+','.join('cb_'+q for q in ABI)+')']
    f=Fn('block','a b c d e g acc')
    ok=f.both(*(f.bound(x,0,B-1) for x in 'abcdeg'),f.bound('acc',0,3*B*B+5*B))
    y=reduce(f.add,(f.mul('a','b'),f.mul('c','d'),f.mul('e','g'),'acc'))
    v+=f.check(ok,y)
    f=Fn('sum','a b carry')
    ok=f.both(f.bound('a',0,B-1),f.bound('b',0,B-1),f.bound('carry',0,1))
    v+=f.check(ok,f.add(f.add('a','b'),'carry'))
    f=Fn('round','word sticky up')
    ok=f.both(f.bound('word',0,B-1),f.bound('sticky',0,1),f.bound('up',0,1))
    v+=f.check(ok,f.add('word',f.mul('sticky','up')))
    f=Fn('compare','a b prev')
    ok=f.both(f.bound('a',0,B-1),f.bound('b',0,B-1),f.bound('prev',-1,1))
    c=f.pick(f.eq('a','b'),0,f.pick(f.lt('a','b'),-1,1))
    v+=f.check(ok,f.pick(f.eq('prev',0),c,'prev'))
    f=Fn('alpha','j')
    v+=f.check(f.bound('j',0,20),f.mul(800,f.power('j')))
    f=Fn('coef','m i selector')
    ok=f.both(f.bound('m',1,D),f.bound('i',1,512),f.bound('selector',0,1))
    y=f.pick(f.eq('selector',0),f.mul('i',f.sub(D,'m')),f.mul(f.sub(513,'i'),'m'))
    v+=f.check(ok,y)
    f=Fn('factor','m i j')
    ok=f.both(f.bound('m',1,6*D),f.bound('i',0,12),f.bound('j',0,21))
    t=f.pick(f.eq('j',21),0,f.mul(1<<22,f.power(f.sub(20,'j'))))
    u=f.power(f.sub(12,'i'))
    v+=f.check(ok,f.add(f.mul(4096,'m'),f.mul(f.sub(t,'m'),u)))
    f=Fn('judge','kind low high')
    ok=f.both(f.bound('kind',0,1),f.bound('low',-1,1),f.bound('high','low',1))
    # For tails, certify >=. For the mixture, certify >. 2 is inconclusive.
    yes=f.le('kind','low')
    no=f.lt('high','kind')
    v+=f.check(ok,f.pick(yes,1,f.pick(no,0,2)))
    f=Fn('record','slot earlier observed m',True)
    col=f.sub('slot',f.mul(22,f.div('slot',22)))
    mix=f.eq(col,21)
    ok=f.both(f.bound('slot',0,87),f.bound('earlier',0,512),
              f.bound('observed','earlier',512),f.either(f.lt(0,col),f.eq('earlier',0)),
              f.either(f.lt(col,21),f.eq('observed',512)),
              f.bound('m',0,f.pick(mix,6*D-1,D-1)))
    v+=f.check(ok,f.pick(mix,1,0))
    f=Fn('step','slot seen m nxt left right',True)
    col=f.sub('slot',f.mul(22,f.div('slot',22)))
    ok=f.both(f.bound('slot',0,87),f.eq('slot','seen'),f.eq('nxt',f.add('m',1)),
              f.bound('m',0,f.pick(f.eq(col,21),6*D-1,D-1)),
              f.eq('left',f.pick(f.eq('m',0),3,1)),f.eq('right',0))
    v+=f.check(ok,f.add('seen',1))
    f=Fn('done','seen endpoints')
    v+=f.check(f.both(f.eq('seen',88),f.eq('endpoints',176)),1)
    return ('\n'.join(v)+'\n').encode()


if __name__=='__main__':
    path=ROOT/'bounds.hia'
    if path.exists():
        if path.read_bytes()!=generate():
            raise ValueError('source changed')
    else:
        path.write_bytes(generate())
    print(len(path.read_bytes()))
