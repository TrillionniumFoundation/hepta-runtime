"""Finite scalar HIA operations for a binary32 layer certificate."""
from pathlib import Path
from functools import reduce
import json

ROOT=Path(__file__).resolve().parent
BAD=-32768
MAX=1<<20
UNIT=1<<25
EXACT=1<<21
BIAS=320
ABI={'word':1,'join':2,'member':2,'term':5,'sum':3,'gate':6,'finish':4}


class Fn:
    def __init__(self,name,args,trap=False):
        assert len(args.split())==ABI[name]
        line=','.join(s+':i64' for s in args.split())
        eff='trap' if trap else ''
        self.body=[f'fn gc_{name}({line}) -> (i64) effects({eff}) entry(entry)',f'block entry({line})']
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
    def meta(self,h,l):return self.add(self.mul(self.add(h,BIAS),1024),self.add(l,BIAS))
    def high(self,value):return self.sub(self.div(value,1024),BIAS)
    def low(self,value):return self.sub(self.bit(value,1023),BIAS)
    def valid(self,x,a=-149,b=128):
        l,h=self.low(x),self.high(x)
        return self.either(self.eq(x,0),self.both(self.bound(l,a,b),self.bound(h,l,b)))
    def ceil_log(self,x,steps):
        top=0
        z=x
        for b in steps:
            use=self.le(1<<b,z)
            top=self.pick(use,self.add(top,b),top)
            if b!=1:z=self.pick(use,self.div(z,1<<b),z)
        is_power=self.eq(self.bit(x,self.sub(x,1)),0)
        return self.pick(is_power,top,self.add(top,1))
    def done(self,x):
        return self.body+[f'  ret({x})','end']
    def check(self,condition,x):
        return self.done(self.pick(condition,x,BAD))


def generate():
    lines=['hia-asm.v1 hepta.hia.program.v8 gauge_certificate',
           'exports('+','.join('gc_'+q for q in ABI)+')']
    f=Fn('word','w',True)
    mag=f.bit('w',(1<<31)-1)
    exp=f.div(mag,1<<23)
    ok=f.both(f.bound('w',0,(1<<32)-1),f.lt(exp,255))
    sub=f.eq(exp,0)
    frac=f.bit(mag,(1<<23)-1)
    sig=f.pick(sub,frac,f.add(frac,1<<23))
    e=f.pick(sub,-149,f.sub(exp,150))
    h=f.add(e,f.ceil_log(sig,(16,8,4,2,1)))
    low=e
    odd=sig
    for j in (16,8,4,2,1):
        even=f.eq(f.bit(odd,(1<<j)-1),0)
        odd=f.pick(even,f.div(odd,1<<j),odd)
        low=f.pick(even,f.add(low,j),low)
    signed=f.add(odd,f.pick(f.lt(mag,'w'),1<<24,0))
    bound=f.pick(f.eq(mag,0),0,f.meta(h,low))
    lines+=f.check(ok,f.add(f.mul(bound,UNIT),signed))

    f=Fn('join','a b',True)
    ok=f.both(f.valid('a',-298,256),f.valid('b',-298,256))
    both=f.meta(f.maximum(f.high('a'),f.high('b')),f.minimum(f.low('a'),f.low('b')))
    lines+=f.check(ok,f.pick(f.eq('a',0),'b',f.pick(f.eq('b',0),'a',both)))

    f=Fn('member','envelope observed',True)
    nonzero=f.both(f.le(f.low('envelope'),f.low('observed')),
                   f.le(f.high('observed'),f.high('envelope')))
    ok=f.both(f.valid('envelope'),f.valid('observed'),f.either(f.eq('observed',0),nonzero))
    lines+=f.check(ok,1)

    f=Fn('term','old new src dst x',True)
    a,b=f.div('old',UNIT),f.div('new',UNIT)
    ok=f.both(f.bound('old',0,(1<<45)-1),f.bound('new',0,(1<<45)-1),
              f.valid(a),f.valid(b),f.valid('x'),f.bound('src',-276,276),f.bound('dst',-276,276))
    d=f.sub('dst','src')
    pair=f.both(f.eq(f.bit('old',UNIT-1),f.bit('new',UNIT-1)),
                f.either(f.both(f.eq(a,0),f.eq(b,0)),
                         f.both(f.lt(0,a),f.lt(0,b),f.eq(f.add(f.low(a),d),f.low(b)),
                                f.eq(f.add(f.high(a),d),f.high(b)))))
    product=f.meta(f.add(f.high(a),f.high('x')),f.add(f.low(a),f.low('x')))
    out=f.pick(f.either(f.eq(a,0),f.eq('x',0)),0,product)
    lines+=f.check(ok,f.pick(pair,out,-2))

    f=Fn('sum','span part acc',True)
    h=f.high('span')
    x=f.high('part')
    ok=f.both(f.valid('span',-298,256),f.valid('part',-298,256),f.le(x,h),
              f.bound('acc',0,(MAX+1)<<32))
    shift=f.maximum(0,f.add(32,f.sub(x,h)))
    value=reduce(f.mul,[f.pick(f.eq(f.bit(shift,j),j),1<<j,1) for j in (32,16,8,4,2,1)])
    total=f.add('acc',f.pick(f.eq('part',0),0,value))
    lines+=f.check(f.both(ok,f.le(total,(MAX+1)<<32)),total)

    f=Fn('gate','span value width seen dst strict',True)
    empty=f.eq('span',0)
    ok=f.both(f.valid('span',-298,256),f.bound('width',1,MAX+1),f.eq('width','seen'),
              f.bound('dst',-276,276),f.bound('strict',0,1),
              f.either(f.both(empty,f.eq('value',0)),
                       f.both(f.lt(0,'span'),f.bound('value',1<<32,f.mul('width',1<<32)))))
    q=f.add(f.high('span'),f.sub(f.ceil_log('value',(32,16,8,4,2,1)),32))
    l=f.low('span')
    lattice=f.le(-149,f.add(l,f.minimum('dst',0)))
    passthrough=f.eq('dst',0)
    precise=f.both(lattice,f.le(f.sub(q,l),24))
    # At most 2^20 + 1 leaf terms. Multiplicative rounding growth < 2.
    general=f.pick(lattice,f.add(q,1),f.add(f.maximum(q,-128),2))
    upper=f.pick(precise,q,general)
    safe=f.le(f.add(upper,f.maximum('dst',0)),127)
    bound=f.meta(upper,f.maximum(-149,l))
    verdict=f.add(bound,f.pick(precise,EXACT,0))
    out=f.pick(f.either(precise,f.eq('strict',0)),verdict,-5)
    out=f.pick(safe,out,-4)
    out=f.pick(f.either(lattice,passthrough),out,-3)
    lines+=f.check(ok,f.pick(empty,EXACT,out))

    f=Fn('finish','expected seen final dst')
    ok=f.both(f.bound('expected',1,MAX),f.eq('expected','seen'),f.bound('final',0,1),
              f.bound('dst',-276,276))
    lines+=f.check(ok,f.pick(f.either(f.eq('final',0),f.eq('dst',0)),1,-6))
    return ('\n'.join(lines)+'\n').encode()


if __name__=='__main__':
    file=ROOT/'certificate.hia'
    if file.exists() and file.read_bytes()!=generate():
        raise ValueError('source mismatch')
    if not file.exists():
        file.write_bytes(generate())
    print(len(file.read_bytes()))
