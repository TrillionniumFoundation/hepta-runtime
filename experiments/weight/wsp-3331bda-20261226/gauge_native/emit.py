"""Generate the finite scalar HIA kernels used by the gauge executor."""
from pathlib import Path
import json
from functools import reduce

ROOT=Path(__file__).resolve().parent
MAXN=1<<24
DIGITS=289
BAD=-32768
MANT=1<<23
SIGN=1<<31
OPS={'packet':1,'deposit':3,'flush':2,'anchor':3,'compare':3,'choose':4,
     'optimal':4,'scale':2,'match':4,'done':6}


class Fn:
    def __init__(self,name,args,trap=False):
        assert len(args.split())==OPS[name]
        fields=','.join(q+':i64' for q in args.split())
        effect='trap' if trap else ''
        self.code=[f'fn gn_{name}({fields}) -> (i64) effects({effect}) entry(entry)',f'block entry({fields})']
        self.c={}

    def op(self,code,*args,more=''):
        def v(x):
            if type(x) is str:return x
            if x not in self.c:
                self.c[x]=self.op('const',more=' '+json.dumps({'value':x},separators=(',',':')))
            return self.c[x]
        inputs=','.join(map(v,args))
        key='v'+str(len(self.code))
        kind='bool' if code.startswith(('compare.','bool.')) else 'i64'
        self.code.append(f'  {key}:{kind} = {code}({inputs}){more}')
        return key

    def pick(self,a,b,c):return self.op('select',a,b,c)
    def add(self,a,b):return self.op('int.add.wrap',a,b)
    def sub(self,a,b):return self.op('int.sub.wrap',a,b)
    def mul(self,a,b):return self.op('int.mul.wrap',a,b)
    def div(self,a,b):return self.op('int.div.checked',a,b)
    def mask(self,a,b):return self.op('bit.and',a,b)
    def eq(self,a,b):return self.op('compare.eq',a,b)
    def lt(self,a,b):return self.op('compare.lt',a,b)
    def le(self,a,b):return self.op('compare.le',a,b)
    def all(self,*xs):return reduce(lambda a,b:self.op('bool.and',a,b),xs)
    def any(self,*xs):return reduce(lambda a,b:self.op('bool.or',a,b),xs)
    def bound(self,x,a,b):return self.all(self.le(a,x),self.le(x,b))
    def finish(self,valid,value):
        out=self.pick(valid,value,BAD)
        return self.code+[f'  ret({out})','end']
    def split(self):
        z=self.mask('word',SIGN-1)
        raw=self.div(z,MANT)
        mant=self.mask(z,MANT-1)
        ok=self.all(self.bound('word',0,2*SIGN-1),self.lt(raw,255))
        sub=self.eq(raw,0)
        return ok,z,self.pick(sub,mant,self.add(mant,MANT)),self.pick(sub,0,self.sub(raw,1))
    def directions(self):
        return self.all(self.bound('a',0,DIGITS-1),self.bound('b',0,DIGITS-1),self.bound('order',-1,1))


def generate():
    src=['hia-asm.v1 hepta.hia.program.v8 gauge_native','exports('+','.join('gn_'+n for n in OPS)+')']
    f=Fn('packet','word',True)
    ok,z,m,e=f.split()
    src+=f.finish(ok,f.add(f.mul(e,1<<48),f.mul(m,m)))

    f=Fn('deposit','acc packet part',True)
    ok=f.all(f.bound('acc',0,(1<<48)-1),f.bound('packet',0,254*(1<<48)-1),f.bound('part',0,1))
    chunk=f.pick(f.eq('part',0),'packet',f.div('packet',1<<24))
    total=f.add('acc',f.mask(chunk,(1<<24)-1))
    src+=f.finish(f.all(ok,f.lt(total,1<<48)),total)

    f=Fn('flush','raw previous',True)
    ok=f.all(f.bound('raw',0,(1<<48)-1),f.bound('previous',0,(1<<49)-1))
    src+=f.finish(ok,f.add('raw',f.div('previous',4)))

    f=Fn('anchor','head total index')
    ok=f.all(f.bound('index',0,DIGITS-1),f.bound('head',-1,DIGITS-1),
             f.lt('head','index'),f.bound('total',0,(1<<49)-1))
    ok=f.all(ok,f.any(f.lt('index',DIGITS-1),f.lt('total',4)))
    src+=f.finish(ok,f.pick(f.eq(f.mask('total',3),0),'head','index'))

    f=Fn('compare','order x y')
    ok=f.all(f.bound('order',-1,1),f.bound('x',0,(1<<49)-1),f.bound('y',0,(1<<49)-1))
    x,y=f.mask('x',3),f.mask('y',3)
    src+=f.finish(ok,f.pick(f.lt(x,y),-1,f.pick(f.lt(y,x),1,'order')))

    f=Fn('choose','a b order count',True)
    shifted=f.add(f.sub('b','a'),288)
    num=f.add(shifted,f.pick(f.lt('order',0),1,0))
    src+=f.finish(f.all(f.directions(),f.eq('count',DIGITS)),f.sub(f.div(num,2),144))

    f=Fn('optimal','a b order k')
    ok=f.all(f.directions(),f.bound('k',-144,144))
    x=f.add('a',f.mul('k',2))
    hi=f.add(x,1)
    lo=f.sub(x,1)
    right=f.any(f.lt('b',hi),f.all(f.eq('b',hi),f.le(0,'order')))
    left=f.any(f.lt(lo,'b'),f.all(f.eq('b',lo),f.lt('order',0)))
    src+=f.finish(f.all(ok,right,left),'k')

    f=Fn('scale','word k',True)
    ok,z,m,e=f.split()
    # Normalize subnormal significands in five conditional doublings.
    for i in (16,8,4,2,1):
        up=f.lt(m,1<<(24-i))
        m=f.pick(up,f.mul(m,1<<i),m)
        e=f.pick(up,f.sub(e,i),e)
    within=f.bound('k',-276,276)
    t=f.add(e,f.pick(within,'k',0))
    normal=f.le(0,t)
    drop=f.sub(0,t)
    factors=[f.pick(f.eq(f.mask(drop,i),i),1<<i,1) for i in (1,2,4,8,16)]
    divisor=reduce(f.mul,factors)
    small=f.div(m,divisor)
    exact=f.any(normal,f.eq(f.mul(small,divisor),m))
    live=f.all(f.bound(t,-23,253),exact)
    value=f.pick(normal,f.add(f.mul(t,MANT),m),small)
    signed=f.add(f.mask('word',SIGN),value)
    zero=f.eq(z,0)
    src+=f.finish(f.all(ok,within,f.any(zero,live)),f.pick(zero,'word',signed))

    f=Fn('match','base expected read inverse')
    ok=f.all(f.bound('base',0,2*SIGN-1),f.bound('expected',0,2*SIGN-1),
             f.eq('read','expected'),f.eq('base','inverse'),
             f.lt(f.mask('base',SIGN-1),255*MANT),f.lt(f.mask('read',SIGN-1),255*MANT))
    src+=f.finish(ok,'inverse')

    f=Fn('done','na nb wrote read restored canonical')
    size=f.add('na','nb')
    ok=f.all(f.bound('na',1,MAXN),f.bound('nb',1,MAXN),f.eq('wrote',size),f.eq('read',size),
             f.eq('restored',size),f.eq('canonical',0))
    src+=f.finish(ok,size)
    return ('\n'.join(src)+'\n').encode()


if __name__=='__main__':
    path=ROOT/'gauge.hia'
    raw=generate()
    if path.exists():
        if path.read_bytes()!=raw:
            raise ValueError('HIA source changed')
    else:
        path.write_bytes(raw)
    print('source bytes',len(raw))
