"""Emit the six small integer HIA v8 entry points."""
from pathlib import Path
from guard import D,Q,G,S,L,K,UNIT0,UNIT1,BAD,EXPORTS,MAX_RADIUS,MAX_EPS,ROOT2,TRAIN
from functools import reduce

OUT=[]
FN={}

class Kernel:
    def __init__(self,name,fields,division=False):
        self.consts={}
        self.n=0
        FN['cg_'+name]=len(fields)
        sig=','.join(k+':i64' for k in fields)
        OUT.append(f"fn cg_{name}({sig}) -> (i64) effects({'trap' if division else ''}) entry(entry)")
        OUT.append(f'block entry({sig})')

    def arg(self,x):
        if type(x)==int:
            if x not in self.consts:
                self.consts[x]=self.op('const',suffix=' {"value":'+str(x)+'}')
            return self.consts[x]
        return x

    def op(self,code,*args,suffix=''):
        words=','.join(self.arg(v) for v in args)
        t='bool' if code.startswith(('compare.','bool.')) else 'i64'
        self.n+=1
        ref='v'+str(self.n)
        OUT.append(f'  {ref}:{t} = {code}({words}){suffix}')
        return ref

    def ands(self,*args): return reduce(lambda x,y:self.op('bool.and',x,y),args)
    def eq(self,x,y): return self.op('compare.eq',x,y)
    def either(self,x,a,b): return self.op('bool.or',self.eq(x,a),self.eq(x,b))
    def limit(self,x,a,b): return self.ands(self.op('compare.ge',x,a),self.op('compare.le',x,b))
    def add(self,x,y): return self.op('int.add.wrap',x,y)
    def sub(self,x,y): return self.op('int.sub.wrap',x,y)
    def mul(self,x,y): return self.op('int.mul.wrap',x,y)
    def div(self,x,y): return self.op('int.div.checked',x,y)
    def select(self,f,x,y): return self.op('select',f,x,y)
    def maximum(self,x,y): return self.select(self.op('compare.gt',x,y),x,y)
    def minimum(self,x,y): return self.select(self.op('compare.lt',x,y),x,y)
    def absolute(self,x): return self.maximum(x,self.sub(0,x))
    def clamp(self,x,m): return self.maximum(0,self.minimum(m,x))
    def total(self,a): return reduce(self.add,a)
    def dot(self,a,b): return self.total([self.mul(x,y) for x,y in zip(a,b,strict=True)])

    def done(self,value,*tests):
        result=self.select(self.ands(*tests),value,BAD)
        OUT.extend(['  ret('+result+')','end'])

def col(k):
    return [k+str(i) for i in range(7)]

def generate():
    OUT.clear()
    FN.clear()
    h=Kernel('edge',['q','b','side'])
    value=h.add(h.mul('q',Q//G),h.mul('b','side'))
    h.done(h.clamp(value,Q),h.limit('q',1,G-1),h.limit('b',0,Q//512),h.either('side',-1,1))

    n,e=col('n'),col('e')
    h=Kernel('box',n+e+['tv','side'])
    span=h.sub(reduce(h.maximum,e),reduce(h.minimum,e))
    mid=h.mul(K,h.dot(n,e))
    value=h.add(mid,h.mul('side',h.mul(span,'tv')))
    h.done(h.clamp(value,UNIT0),*(h.limit(v,0,D) for v in n),
           *(h.limit(v,0,Q) for v in e),h.eq(h.total(n),D),
           h.limit('tv',0,7*K),h.either('side',-1,1))

    h=Kernel('radius',['r','norm','extra','input'])
    train=h.mul('extra',TRAIN)
    change=h.mul('r',h.add('norm',train))
    drift=h.add('input',h.mul('extra',ROOT2*(L//D)))
    value=h.add(change,h.mul(2,drift))
    h.done(value,h.limit('r',0,MAX_RADIUS),h.limit('norm',0,4096),
           h.either('extra',0,1),h.limit('input',0,ROOT2),h.limit(value,0,MAX_EPS))

    x,m=col('x'),col('m')
    h=Kernel('center',x+m+['eps','side'])
    value=h.add(h.dot(x,m),h.mul('eps','side'))
    h.done(value,*(h.limit(v,-L,L) for v in x),*(h.limit(v,-3*Q,3*Q) for v in m),
           h.eq(h.total(x),0),h.limit(h.total([h.absolute(v) for v in x]),0,2*L),
           h.limit('eps',0,MAX_EPS),h.either('side',-1,1))

    h=Kernel('scale',['z','count','lo','hi','side'],True)
    # Convert lower bounds to upper bounds via negation. Split abs(z) before
    # multiplying by the scale to avoid materializing a 79-bit product.
    oriented=h.mul('z','side')
    positive=h.op('compare.ge',oriented,0)
    k=h.select(positive,'hi','lo')
    mag=h.absolute(oriented)
    high=h.div(mag,S)
    low=h.sub(mag,h.mul(high,S))
    base=h.mul(high,k)
    frac=h.div(h.add(h.mul(low,k),h.select(positive,S-1,0)),S)
    value=h.add(base,frac)
    direction=h.mul('side',h.select(positive,value,h.sub(0,value)))
    prior=h.div(h.add(h.mul('count',UNIT1),h.select(h.eq('side',1),38,0)),39)
    h.done(h.clamp(h.add(prior,direction),UNIT1),h.limit('z',-7*UNIT1,7*UNIT1),
           h.limit('count',1,33),h.limit('lo',0,'hi'),h.limit('hi',0,S),h.either('side',-1,1))

    a,b=col('a'),col('b')
    h=Kernel('winner',a+b+['unit'])
    result=-1
    for j in reversed(range(7)):
        rival=reduce(h.maximum,b[:j]+b[j+1:])
        result=h.select(h.op('compare.gt',a[j],rival),j,result)
    h.done(result,h.either('unit',UNIT0,UNIT1),*(h.ands(h.limit(v,0,w),h.limit(w,0,'unit'))
                                             for v,w in zip(a,b,strict=True)))
    if FN!=EXPORTS:
        raise ValueError('ABI drift')
    return ('\n'.join(['hia-asm.v1 hepta.hia.program.v8 channel_guard',
                       'exports('+','.join(FN)+')',*OUT])+'\n').encode()

if __name__=='__main__':
    p=Path(__file__).with_name('guard.hia')
    p.write_bytes(generate())
