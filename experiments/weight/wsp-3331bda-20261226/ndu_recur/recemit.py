"""Integer-only Q32 recurrence, ties-to-even multiplication and exact root comparison."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
Q=1<<32
H=Q//2
MASK=Q-1
HALF=1<<16
CAP=512
UINT=(1<<64)-1
LOW=-(1<<63)
HIGH=(1<<63)-1
IH=28
OH=24
EVENT=17
HEAD=16
NAMES=('q32_paths','q32_product')
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 ndu_recur']
        self.serial=0

    def var(self,kind):
        self.serial+=1
        return V('x'+str(self.serial),kind)

    def params(self,layout):
        return {n:self.var(t if type(t) is str else t.kind) for n,t in layout.items()}

    def signature(self,values):
        return ','.join(x.name+':'+x.kind for x in values.values())

    def fn(self,name,layout,out='u32',write=False):
        self.errors=set()
        a=self.params(layout)
        effects='read,write,trap' if write else 'read,trap'
        sig=self.signature(a)
        self.lines.extend([f'fn {name}({sig}) -> ({out}) effects({effects}) entry(entry)',
                           f'block entry({sig})'])
        return a

    def mark(self,label,layout):
        a=self.params(layout)
        self.lines.append('block '+label+'('+self.signature(a)+')')
        return a

    def op(self,name,*args,t=U,extra=None):
        a=self.var(t) if t else None
        lhs=(a.name+':'+a.kind) if t else '_'
        line='  '+lhs+' = '+name+'('+','.join(v.name for v in args)+')'
        if extra is not None:
            line+=' '+json.dumps(extra,separators=(',',':'))
        self.lines.append(line)
        return a

    def val(self,x,t=U):
        return x if isinstance(x,V) else self.op('const',t=t,extra=dict(value=x))

    def cast(self,x,t=U):
        return self.op('int.cast',x,t=t,extra=dict(mode='wrap')) if x.kind!=t else x
    def add(self,x,y):return self.op('int.add.checked',self.val(x),self.val(y))
    def sub(self,x,y):return self.op('int.sub.checked',self.val(x),self.val(y))
    def mul(self,x,y):return self.op('int.mul.checked',self.val(x),self.val(y))
    def div(self,x,y):return self.op('int.div.checked',self.val(x),self.val(y))
    def eq(self,x,y):return self.op('compare.eq',self.val(x),self.val(y),t='bool')
    def le(self,x,y):return self.op('compare.le',self.val(x),self.val(y),t='bool')
    def lt(self,x,y):return self.op('compare.lt',self.val(x),self.val(y),t='bool')
    def both(self,*v):return reduce(lambda a,b:self.op('bool.and',a,b,t='bool'),v)
    def either(self,*v):return reduce(lambda a,b:self.op('bool.or',a,b,t='bool'),v)
    def choose(self,p,x,y):return self.op('select',p,self.val(x),self.val(y))
    def size(self,buf):return self.op('buffer.len',buf)
    def byte(self,buf,i):return self.cast(self.op('buffer.load',buf,self.val(i),t='u8'))
    def write(self,buf,i,v):self.op('buffer.store',buf,self.val(i),self.cast(self.val(v),'u8'),t=None)
    def link(self,label,a):
        return label+'('+','.join(v.name for v in a.values())+')'
    def jump(self,label,a):
        self.lines.append('  jump '+self.link(label,a))
    def split(self,cond,lname,left,rname,right):
        self.lines.append('  branch '+cond.name+' '+self.link(lname,left)+' '+self.link(rname,right))
    def guard(self,a,cond,code):
        name='ok'+str(len(self.lines))
        self.errors.add(code)
        self.split(cond,name,a,'bad'+str(code),{})
        return self.mark(name,a)
    def ret(self,v):
        self.lines.append('  ret('+self.val(v,'u32').name+')')
    def end(self):
        for k in sorted(self.errors):
            self.mark('bad'+str(k),{})
            self.ret(k)
        self.lines.append('end')



    def band(self,x,y):return self.op('bit.and',self.val(x),self.val(y))
    def bor(self,x,y):return self.op('bit.or',self.val(x),self.val(y))
    def shr(self,x,y):return self.op('int.shr.checked',self.val(x),self.val(y))
    def shl(self,x,y):return self.op('int.shl.checked',self.val(x),self.val(y))
    def call(self,name,*xs,t='u32'):
        return self.op('call',*xs,t=t,extra=dict(function=name))
    def short(self,g,pos):
        return self.add(self.byte(g,pos),self.mul(256,self.byte(g,self.add(pos,1))))
    def status(self,v):return self.eq(self.cast(v),0)
    def u32(self,g,p):return self.call('word',g,self.val(p),t=U)
    def put(self,g,p,v):self.call('put',g,self.val(p),self.val(v))
    def read(self,g,p):
        return self.u32(g,p),self.band(self.add(self.u32(g,self.add(p,4)),H),MASK)
    def save(self,g,p,v):
        self.put(g,p,v[0])
        self.put(g,self.add(p,4),self.band(self.add(v[1],H),MASK))
    def less(self,x,y):
        return self.either(self.lt(x[1],y[1]),self.both(self.eq(x[1],y[1]),self.lt(x[0],y[0])))
    def leq(self,x,y):
        return self.either(self.lt(x[1],y[1]),self.both(self.eq(x[1],y[1]),self.le(x[0],y[0])))
    def pair(self,p,x,y):return tuple(self.choose(p,a,b) for a,b in zip(x,y))
    def magnitude(self,x):
        l,h=x
        neg=self.lt(h,H)
        borrow=self.choose(self.lt(0,l),1,0)
        low=self.choose(neg,self.band(self.sub(Q,l),MASK),l)
        high=self.choose(neg,self.band(self.sub(self.sub(Q+H,h),borrow),MASK),
                         self.band(self.add(h,H),MASK))
        return self.choose(neg,1,0),low,high
    def signed(self,l,h,neg):
        borrow=self.choose(self.lt(0,l),1,0)
        low=self.choose(neg,self.band(self.sub(Q,l),MASK),l)
        high=self.choose(neg,self.band(self.sub(self.sub(Q+H,h),borrow),MASK),
                         self.band(self.add(h,H),MASK))
        return low,high
    def ceilframe(self,n):return self.add(IH,self.mul(16,n))
    def outframe(self,n):return self.add(OH,self.mul(EVENT,n))
    def iv(self,a,k):return a[k+'l'],a[k+'h']
    def wid(self,k,x):return {k+'l':x[0],k+'h':x[1]}


def memory(f):
    a=f.fn('word',dict(g='readbuf',p=U),out=U)
    parts=[f.shl(f.byte(a['g'],f.add(a['p'],j)),8*j) for j in range(4)]
    f.ret(reduce(f.add,parts))
    f.end()
    a=f.fn('put',dict(y='mutbuf',p=U,v=U),write=True)
    for j in range(4):
        f.write(a['y'],f.add(a['p'],j),f.shr(a['v'],8*j))
    f.ret(0)
    f.end()


def product(f):
    a=f.fn('times',dict(y='mutbuf',p=U,al=U,ah=U,bl=U,bh=U),write=True)
    sign,x0,x1=f.magnitude(f.iv(a,'a'))
    other,y0,y1=f.magnitude(f.iv(a,'b'))
    def parts(l,h):
        return [f.band(l,HALF-1),f.shr(l,16),f.band(h,HALF-1),f.shr(h,16)]
    x,y=parts(x0,x1),parts(y0,y1)
    digits=[]
    carry=f.val(0)
    for k in range(8):
        acc=carry
        for j in range(4):
            if 0<=k-j<4:
                acc=f.add(acc,f.mul(x[j],y[k-j]))
        digits.append(f.band(acc,HALF-1))
        carry=f.shr(acc,16)
    rem,b0,b1,b2=[f.add(digits[j],f.shl(digits[j+1],16)) for j in range(0,8,2)]
    up=f.either(f.lt(H,rem),f.both(f.eq(H,rem),f.eq(f.band(b0,1),1)))
    l=f.add(b0,f.choose(up,1,0))
    h=f.add(b1,f.shr(l,32))
    a['l'],a['h']=f.band(l,MASK),f.band(h,MASK)
    a['negative']=f.choose(f.eq(sign,other),0,1)
    fits=f.both(f.eq(carry,0),f.eq(b2,0),f.eq(f.shr(h,32),0),
                f.either(f.lt(a['h'],H),f.both(f.eq(a['h'],H),f.eq(a['l'],0),
                                                f.eq(a['negative'],1))))
    a=f.guard(a,fits,1)
    result=f.signed(a['l'],a['h'],f.eq(a['negative'],1))
    f.save(a['y'],a['p'],result)
    f.ret(0)
    f.end()


def scalar(f):
    a=f.fn(NAMES[1],dict(g='readbuf',y='mutbuf'),write=True)
    n=f.div(f.size(a['g']),16)
    a['n']=n
    a=f.guard(a,f.both(f.lt(0,n),f.eq(f.size(a['g']),f.mul(n,16)),f.eq(f.size(a['y']),f.mul(n,9))),1)
    loop=dict(a,i=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['i'],a['n']),'pair',a,'finish',{})
    a=f.mark('pair',loop)
    start=f.mul(a['i'],16)
    x=f.read(a['g'],start)
    y=f.read(a['g'],f.add(start,8))
    dest=f.mul(a['i'],9)
    f.put(a['y'],dest,0)
    f.put(a['y'],f.add(dest,4),0)
    rc=f.call('times',a['y'],dest,*x,*y)
    f.write(a['y'],f.add(dest,8),f.cast(rc))
    f.jump('loop',dict(a,i=f.add(a['i'],1)))
    f.mark('finish',{})
    f.ret(0)
    f.end()


def validate(f):
    a=f.fn('validate',dict(g='readbuf',base=U,n=U))
    term=f.read(a['g'],f.add(a['base'],4))
    lower=f.read(a['g'],f.add(a['base'],12))
    upper=f.read(a['g'],f.add(a['base'],20))
    a.update(f.wid('low',lower))
    a.update(f.wid('high',upper))
    a=f.guard(a,f.both(f.less(lower,upper),f.leq(lower,term),f.leq(term,upper)),1)
    loop=dict(a,j=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['j'],a['n']),'event',a,'done',{})
    a=f.mark('event',loop)
    pos=f.add(f.add(a['base'],IH),f.mul(a['j'],16))
    instant=f.read(a['g'],pos)
    disc=f.read(a['g'],f.add(pos,8))
    a.update(f.wid('x',instant))
    a=f.guard(a,f.both(f.leq((0,H),disc),f.leq(disc,(0,H+1))),2)
    a=f.guard(a,f.both(f.leq(f.iv(a,'low'),f.iv(a,'x')),f.leq(f.iv(a,'x'),f.iv(a,'high'))),1)
    f.jump('loop',dict({k:a[k] for k in loop},j=f.add(a['j'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def replay(f):
    a=f.fn('replay',dict(g='readbuf',y='mutbuf',base=U,dest=U,n=U),write=True)
    term=f.read(a['g'],f.add(a['base'],4))
    lo=f.read(a['g'],f.add(a['base'],12))
    hi=f.read(a['g'],f.add(a['base'],20))
    f.put(a['y'],a['dest'],a['n'])
    f.save(a['y'],f.add(a['dest'],8),term)
    loop=dict(a,t=a['n'],count=f.val(0),**f.wid('low',lo),**f.wid('high',hi),**f.wid('next',term))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(0,a['t']),'step',a,'done',a)
    a=f.mark('step',loop)
    a['t']=f.sub(a['t'],1)
    pos=f.add(f.add(a['base'],IH),f.mul(a['t'],16))
    a['p']=f.add(f.add(a['dest'],OH),f.mul(a['t'],EVENT))
    disc=f.read(a['g'],f.add(pos,8))
    a.update(f.wid('x',f.read(a['g'],pos)))
    rc=f.call('times',a['y'],f.add(a['p'],8),*disc,*f.iv(a,'next'))
    a=f.guard(a,f.status(rc),5)
    c=f.read(a['y'],f.add(a['p'],8))
    # x and c use the common bias 2^63. The sum uses twice that bias.
    low=f.add(a['xl'],c[0])
    raw=f.band(low,MASK),f.add(f.add(a['xh'],c[1]),f.shr(low,32))
    left=f.less(raw,(a['lowl'],f.add(a['lowh'],H)))
    right=f.less((a['highl'],f.add(a['highh'],H)),raw)
    plain=raw[0],f.band(f.add(raw[1],H),MASK)
    v=f.pair(left,f.iv(a,'low'),f.pair(right,f.iv(a,'high'),plain))
    changed=f.choose(left,1,f.choose(right,2,0))
    f.save(a['y'],a['p'],v)
    f.write(a['y'],f.add(a['p'],16),changed)
    count=f.add(a['count'],f.choose(f.eq(changed,0),0,1))
    f.jump('loop',dict({k:a[k] for k in loop},count=count,**f.wid('next',v)))
    a=f.mark('done',loop)
    f.put(a['y'],f.add(a['dest'],4),a['count'])
    f.save(a['y'],f.add(a['dest'],16),f.iv(a,'next'))
    f.ret(0)
    f.end()


def difference(f):
    a=f.fn('difference',dict(y='mutbuf'),write=True)
    g=a['y']
    x=f.read(g,HEAD+16)
    y=f.read(g,f.add(HEAD+16,f.outframe(f.u32(g,HEAD))))
    increase=f.less(x,y)
    decrease=f.less(y,x)
    big=f.pair(increase,y,x)
    small=f.pair(increase,x,y)
    low=f.sub(f.add(Q,big[0]),small[0])
    high=f.sub(f.sub(big[1],small[1]),f.choose(f.lt(low,Q),1,0))
    f.put(g,4,f.choose(increase,1,f.choose(decrease,2,0)))
    f.put(g,8,f.band(low,MASK))
    f.put(g,12,high)
    f.ret(0)
    f.end()


def paths(f):
    a=f.fn(NAMES[0],dict(g='readbuf',mode=U,y='mutbuf'),write=True)
    a=f.guard(a,f.both(f.le(a['mode'],1),f.le(HEAD,f.size(a['y'])),f.le(IH,f.size(a['g']))),4)
    loop=dict(a,seen=f.val(0),base=f.val(0),dest=f.val(HEAD))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.eq(a['base'],f.size(a['g'])),'done',a,'header',a)
    a=f.mark('header',loop)
    a=f.guard(a,f.le(f.add(a['base'],IH),f.size(a['g'])),4)
    a['n']=f.u32(a['g'],a['base'])
    a=f.guard(a,f.both(f.le(1,a['n']),f.le(a['n'],CAP)),3)
    a['base2']=f.add(a['base'],f.ceilframe(a['n']))
    a['dest2']=f.add(a['dest'],f.outframe(a['n']))
    a=f.guard(a,f.both(f.le(a['base2'],f.size(a['g'])),f.le(a['dest2'],f.size(a['y']))),4)
    rc=f.call('validate',a['g'],a['base'],a['n'])
    f.split(f.status(rc),'replay',a,'domain',dict(rc=rc))
    b=f.mark('domain',dict(rc='u32'))
    f.ret(b['rc'])
    a=f.mark('replay',a)
    rc=f.call('replay',a['g'],a['y'],a['base'],a['dest'],a['n'])
    a=f.guard(a,f.status(rc),5)
    f.jump('loop',dict({k:a[k] for k in loop},base=a['base2'],dest=a['dest2'],seen=f.add(a['seen'],1)))
    a=f.mark('done',loop)
    a=f.guard(a,f.eq(a['dest'],f.size(a['y'])),4)
    a=f.guard(a,f.either(f.eq(a['mode'],0),f.eq(a['seen'],2)),6)
    f.put(a['y'],0,a['seen'])
    f.split(f.eq(a['mode'],1),'pair',dict(y=a['y']),'batch',dict(y=a['y']))
    b=f.mark('pair',dict(y='mutbuf'))
    f.ret(f.call('difference',b['y']))
    b=f.mark('batch',dict(y='mutbuf'))
    for j in (4,8,12):
        f.put(b['y'],j,0)
    f.ret(0)
    f.end()


def generate():
    f=Assembly()
    for fn in (memory,product,scalar,validate,replay,difference,paths):
        fn(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'recur.hia'
    data=generate()
    if p.exists():
        if p.read_bytes()!=data:
            raise ValueError('source drift')
    else:
        p.write_bytes(data)
    print(len(data))
