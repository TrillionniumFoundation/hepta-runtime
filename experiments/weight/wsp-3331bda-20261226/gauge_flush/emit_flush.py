"""Scalar HIA additions. The prior HIA layer certificate remains a read-only dependency."""
from pathlib import Path
from functools import reduce
import json

ROOT=Path(__file__).resolve().parent
BAD=-32768
ABI={'bucket':7,'done':3,'weights':4,'lattice':2}
MAX=(1<<44)


class Fn:
    def __init__(self,name,args,trap=False):
        assert len(args.split())==ABI[name]
        a=','.join(x+':i64' for x in args.split())
        effect='trap' if trap else ''
        self.src=[f'fn gf_{name}({a}) -> (i64) effects({effect}) entry(entry)',f'block entry({a})']
        self.c={}

    def emit(self,op,*args,extra=''):
        def var(v):
            if type(v) is str:return v
            if v not in self.c:
                self.c[v]=self.emit('const',extra=' '+json.dumps({'value':v},separators=(',',':')))
            return self.c[v]
        inp=','.join(map(var,args))
        key='v'+str(len(self.src))
        t='bool' if op.startswith(('compare','bool.')) else 'i64'
        self.src.append(f'  {key}:{t} = {op}({inp}){extra}')
        return key

    def add(self,a,b):return self.emit('int.add.wrap',a,b)
    def sub(self,a,b):return self.emit('int.sub.wrap',a,b)
    def mul(self,a,b):return self.emit('int.mul.wrap',a,b)
    def div(self,a,b):return self.emit('int.div.checked',a,b)
    def mask(self,a,b):return self.emit('bit.and',a,b)
    def eq(self,a,b):return self.emit('compare.eq',a,b)
    def lt(self,a,b):return self.emit('compare.lt',a,b)
    def le(self,a,b):return self.emit('compare.le',a,b)
    def both(self,*a):return reduce(lambda x,y:self.emit('bool.and',x,y),a)
    def either(self,*a):return reduce(lambda x,y:self.emit('bool.or',x,y),a)
    def pick(self,c,a,b):return self.emit('select',c,a,b)
    def lo(self,a,b):return self.pick(self.le(a,b),a,b)
    def hi(self,a,b):return self.pick(self.le(a,b),b,a)
    def between(self,x,a,b):return self.both(self.le(a,x),self.le(x,b))
    def power(self,x):
        return reduce(self.mul,[self.pick(self.eq(self.mask(x,i),i),1<<i,1) for i in (16,8,4,2,1)])
    def final(self,ok,v):
        x=self.pick(ok,v,BAD)
        return self.src+[f'  ret({x})','end']


def generate():
    src=['hia-asm.v1 hepta.hia.program.v8 gauge_flush','exports('+','.join('gf_'+k for k in ABI)+')']
    f=Fn('bucket','env index bits top n seen robust',True)
    unit=1<<23
    low=f.sub(f.mask('env',1023),320)
    high=f.sub(f.div('env',1024),320)
    domain=f.either(f.eq('env',0),f.both(f.between(low,-149,128),f.between(high,low,128)))
    base=f.mul('index',unit)
    edge=f.add(base,unit-1)
    seen=f.add('seen','n')
    valid=f.both(domain,f.between('index',0,255),f.between('bits',base,edge),f.between('top',base,edge),
                 f.eq(f.mask('bits','top'),'top'),f.le('top','bits'),f.between('n',1,MAX),
                 f.between('seen',0,MAX),f.le(seen,MAX),f.between('robust',0,1),
                 f.either(f.lt(0,'top'),f.eq('bits',0)))
    finite=f.lt('index',255)
    sub=f.eq('index',0)
    zero=f.eq('bits',0)
    allowed=f.either(zero,f.eq('robust',0),f.lt(0,'index'))
    h_sub=f.power(f.add(high,149))
    h_normal=f.mul(f.add(high,127),unit)
    cap=f.pick(f.lt(high,-126),h_sub,h_normal)
    good_mag=f.both(f.lt(0,'env'),f.le('top',cap))
    sig=f.add(f.mask('bits',unit-1),f.pick(sub,0,unit))
    e=f.pick(sub,-149,f.sub('index',150))
    trailing=f.hi(0,f.sub(low,e))
    m=f.sub(f.power(trailing),1)
    align=f.both(f.le(trailing,23),f.eq(f.mask(sig,m),0))
    member=f.either(zero,f.both(good_mag,align))
    v=f.pick(finite,f.pick(allowed,f.pick(member,seen,-8),-11),-1)
    src+=f.final(valid,v)

    f=Fn('done','expected seen covered')
    ok=f.both(f.between('expected',1,MAX),f.eq('expected','seen'),f.eq('expected','covered'))
    src+=f.final(ok,1)

    f=Fn('weights','minimum maximum count seen')
    ok=f.both(f.between('count',1,MAX),f.eq('count','seen'),
              f.between('minimum',1,(1<<31)-1),f.between('maximum',0,(1<<31)-1),
              f.either(f.both(f.eq('maximum',0),f.eq('minimum',(1<<31)-1)),
                       f.both(f.lt(0,'maximum'),f.le('minimum','maximum'))))
    finite=f.lt('maximum',255*unit)
    src+=f.final(ok,f.pick(finite,f.pick(f.le(unit,'minimum'),1,-12),-1))

    f=Fn('lattice','span dst',True)
    l=f.sub(f.mask('span',1023),320)
    h=f.sub(f.div('span',1024),320)
    empty=f.eq('span',0)
    legal=f.either(empty,f.both(f.between(l,-298,256),f.between(h,l,256)))
    ok=f.both(legal,f.between('dst',-276,276))
    safe=f.either(empty,f.le(-126,f.add(l,f.lo(0,'dst'))))
    src+=f.final(ok,f.pick(safe,1,-13))
    return ('\n'.join(src)+'\n').encode()


if __name__=='__main__':
    src=generate()
    out=ROOT/'flush.hia'
    if out.exists() and out.read_bytes()!=src:
        raise ValueError('source drift')
    out.write_bytes(src)
    print(len(src))
