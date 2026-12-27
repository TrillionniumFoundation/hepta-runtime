"""Integer-only sparse support cuts from signed affine constraints."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
U='usize'
B=1<<24
MASK=B-1
INT=(1<<63)-1
D=49
N=3*D
KEEP=46
FREE=N-KEEP
ACTIVE=64
FEATURE=8*D
REM=N
BASE=REM+18
ROW=23
QV=15
START=QV+N*12
ITEM=10
CELLS=27
POS=0
NEG=N*CELLS
ERR=2*N*CELLS
RPOS=3*N*CELLS
RNEG=RPOS+CELLS
MASS=RNEG+CELLS
MSQ=MASS+9
DENQ=MSQ+54
DENT=DENQ+54
CONST=DENT+54
VAL=CONST+54
SQ=VAL+54
PROD=SQ+54
DIFF=PROD+54
BASEQ=DIFF+54
PROJ=BASEQ+START
MUST=PROJ+15
OUT=MUST+15
WORK=OUT+FREE*12
NAMES=('support_cut',)



@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 support_cut']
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
    def digit(self,g,pos):return self.call('digit',g,self.val(pos),t=U)
    def put(self,g,pos,v):return self.call('put',g,self.val(pos),self.val(v))
    def at(self,p,j):return self.add(p,self.mul(j,3))
    def d(self,g,p,j):return self.digit(g,self.at(p,j))
    def setd(self,g,p,j,v):self.put(g,self.at(p,j),v)
    def minimum(self,x,y):return self.choose(self.lt(x,y),x,y)
    def maximum(self,x,y):return self.choose(self.lt(x,y),y,x)
    def loaded(self,g,i):
        return self.add(self.digit(g,i),self.add(self.shl(self.digit(g,self.add(i,3)),24),
                 self.shl(self.band(self.short(g,self.add(i,6)),32767),48)))
    def words(self,g,i):
        return self.call('word',g,self.val(i),t=U)
    def support(self,name,w,*args):
        return self.call(name,w,*(self.val(q) for q in args),t=U)
    def compare(self,w,a,b,k):
        return self.support('cmp',w,a,b,k)
    def copy(self,w,to,g,s,n):
        self.call('copy',w,self.val(to),g,self.val(s),self.val(n))
    def multiply(self,w,to,p,n,q,m):
        self.call('times',w,self.val(to),self.val(p),self.val(n),self.val(q),self.val(m))
    def added(self,w,to,p,q,n):
        return self.support('sum',w,to,p,q,n)
    def minus(self,w,to,p,q,n):
        return self.support('minus',w,to,p,q,n)
    def split3(self,v):
        return self.band(v,MASK),self.band(self.shr(v,24),MASK),self.shr(v,48)
    def join(self,v):return self.band(v,MASK),self.shr(v,24)


def memory(f):
    a=f.fn('digit',dict(g='readbuf',p=U),out=U)
    f.ret(reduce(f.add,(f.shl(f.byte(a['g'],f.add(a['p'],i)),8*i) for i in range(3))))
    f.end()
    a=f.fn('word',dict(g='readbuf',p=U),out=U)
    f.ret(f.loaded(a['g'],a['p']))
    f.end()
    a=f.fn('put',dict(w='mutbuf',p=U,v=U),write=True)
    for j in range(3):
        f.write(a['w'],f.add(a['p'],j),f.shr(a['v'],8*j))
    f.ret(0)
    f.end()
    a=f.fn('copy',dict(w='mutbuf',to=U,g='readbuf',p=U,n=U),write=True)
    loop=dict(a,i=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['i'],a['n']),'take',a,'done',{})
    a=f.mark('take',loop)
    f.setd(a['w'],a['to'],a['i'],f.d(a['g'],a['p'],a['i']))
    f.jump('loop',dict(a,i=f.add(a['i'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def arithmetic(f):
    # Unsigned base-2^24 little-endian limbs.
    for name in ('sum','minus','cmp'):
        spec=dict(w='mutbuf',to=U,p=U,q=U,n=U)
        if name=='cmp':
            spec=dict(w='readbuf',p=U,q=U,n=U)
        a=f.fn(name,spec,out=U,write=name!='cmp')
        loop=dict(a,i=f.val(0),carry=f.val(0))
        f.jump('loop',loop)
        a=f.mark('loop',loop)
        f.split(f.lt(a['i'],a['n']),'digit',a,'done',a)
        a=f.mark('digit',loop)
        x=f.d(a['w'],a['p'],a['i'])
        y=f.d(a['w'],a['q'],a['i'])
        if name=='cmp':
            # 0 equal, 1 greater, 2 less.
            c=f.choose(f.eq(x,y),a['carry'],f.choose(f.lt(x,y),2,1))
        else:
            z=f.add(y,a['carry'])
            if name=='sum':
                v,c=f.join(f.add(x,z))
            else:
                v=f.band(f.sub(f.add(x,B),z),MASK)
                c=f.choose(f.lt(x,z),1,0)
            f.setd(a['w'],a['to'],a['i'],v)
        f.jump('loop',dict(a,i=f.add(a['i'],1),carry=c))
        a=f.mark('done',loop)
        f.ret(a['carry'])
        f.end()
    a=f.fn('times',dict(w='mutbuf',to=U,p=U,n=U,q=U,m=U),write=True)
    loop=dict(a,i=f.val(0),carry=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['i'],f.add(a['n'],a['m'])),'column',a,'done',{})
    a=f.mark('column',loop)
    after=f.add(a['i'],1)
    first=f.sub(f.maximum(after,a['m']),a['m'])
    terms=dict(a,j=first,end=f.minimum(after,a['n']))
    f.jump('terms',terms)
    a=f.mark('terms',terms)
    f.split(f.lt(a['j'],a['end']),'term',a,'save',{k:a[k] for k in loop})
    a=f.mark('term',terms)
    x=f.d(a['w'],a['p'],a['j'])
    y=f.d(a['w'],a['q'],f.sub(a['i'],a['j']))
    f.jump('terms',dict(a,j=f.add(a['j'],1),carry=f.add(a['carry'],f.mul(x,y))))
    a=f.mark('save',loop)
    v,c=f.join(a['carry'])
    f.setd(a['w'],a['to'],a['i'],v)
    f.jump('loop',dict(a,i=f.add(a['i'],1),carry=c))
    f.mark('done',{})
    f.ret(0)
    f.end()


def capped(f):
    # Six limbs, magnitude upper bound equal to cap * B^5.
    a=f.fn('capped',dict(g='readbuf',pos=U,cap=U,positive=U))
    vals=[f.d(a['g'],a['pos'],j) for j in range(6)]
    low=reduce(f.add,vals[:5])
    top=vals[5]
    ok=f.either(f.lt(top,a['cap']),f.both(f.eq(top,a['cap']),f.eq(low,0)))
    nonzero=f.either(f.eq(a['positive'],0),f.lt(0,f.add(low,top)))
    f.ret(f.cast(f.choose(f.both(ok,nonzero),0,1),'u32'))
    f.end()


def feature(f):
    a=f.fn('feature',dict(h='readbuf',w='mutbuf',start=U,action=U,weight=U,reverse=U),write=True)
    use=f.both(f.le(1,a['action']),f.le(a['action'],3))
    f.split(use,'block',a,'done',{})
    a=f.mark('block',a)
    base=f.mul(f.sub(a['action'],1),D)
    loop=dict(a,index=f.val(0),base=base)
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['index'],D),'feature',a,'done',{})
    a=f.mark('feature',loop)
    a['pos']=f.add(a['start'],f.mul(a['index'],8))
    a['bits']=f.words(a['h'],a['pos'])
    a=f.guard(a,f.le(a['bits'],1023<<52),1)
    # h * 2^128 = mantissa * 2^(biased_exponent-947).
    bits=a['bits']
    e=f.shr(bits,52)
    raw=f.band(bits,(1<<52)-1)
    mant=f.choose(f.eq(e,0),raw,f.add(raw,1<<52))
    right=f.minimum(53,f.sub(947,f.minimum(e,947)))
    scale=f.sub(f.maximum(e,947),947)
    unit=f.shr(mant,right)
    offset=f.div(scale,24)
    shift=f.sub(scale,f.mul(offset,24))
    # Underflow of the 128-bit grid gives a strict one-unit error before weighting.
    lost=f.choose(f.eq(f.shl(unit,right),mant),0,1)
    idx=f.add(a['base'],a['index'])
    w=a['w']
    negative=f.shr(f.byte(a['h'],f.add(a['pos'],7)),7)
    bank=f.choose(f.eq(negative,a['reverse']),POS,NEG)
    dst=f.add(f.add(bank,f.mul(CELLS,idx)),f.mul(offset,3))
    x=f.split3(unit)
    y=f.split3(a['weight'])
    carry=f.val(0)
    partial=f.val(0)
    for k in range(6):
        p=carry
        for i in range(3):
            j=k-i
            if 0<=j<3:
                p=f.add(p,f.mul(x[i],y[j]))
        digit,carry=f.join(p)
        update=f.add(f.add(f.shl(digit,shift),partial),f.d(w,dst,k))
        result,partial=f.join(update)
        f.setd(w,dst,k,result)
    # Carry may propagate to a higher limb if earlier terms already filled it.
    a['extra']=partial
    a['slot']=f.add(f.add(bank,f.mul(CELLS,idx)),f.mul(f.add(offset,6),3))
    a['stop']=f.add(bank,f.mul(CELLS,f.add(idx,1)))
    a['lost']=lost
    tail=a.copy()
    f.jump('tail',tail)
    a=f.mark('tail',tail)
    f.split(f.eq(a['extra'],0),'residue',a,'propagate',a)
    a=f.mark('propagate',tail)
    a=f.guard(a,f.lt(a['slot'],a['stop']),2)
    v,c=f.join(f.add(f.digit(a['w'],a['slot']),a['extra']))
    f.put(a['w'],a['slot'],v)
    f.jump('tail',dict(a,slot=f.add(a['slot'],3),extra=c))
    a=f.mark('residue',tail)
    f.split(f.eq(a['lost'],0),'next',{k:a[k] for k in loop},'sticky',a)
    a=f.mark('sticky',tail)
    at=f.add(ERR,f.mul(CELLS,f.add(a['base'],a['index'])))
    old=f.words(a['w'],at)
    value=f.add(old,a['weight'])
    for j,v in enumerate(f.split3(value)):
        f.setd(a['w'],at,j,v)
    f.jump('next',{k:a[k] for k in loop})
    a=f.mark('next',loop)
    f.jump('loop',dict(a,index=f.add(a['index'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def aggregate(f):
    a=f.fn('aggregate',dict(h='readbuf',g='readbuf',q='readbuf',w='mutbuf'),write=True)
    loop=dict(a,t=f.val(START),mass=f.val(0),prior=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['t'],f.size(a['q'])),'pick',a,'save',a)
    a=f.mark('pick',loop)
    a['id']=f.short(a['q'],a['t'])
    a['z']=f.add(BASE,f.mul(a['id'],ROW))
    a['weight']=f.words(a['q'],f.add(a['t'],2))
    ok=f.both(f.le(f.add(a['z'],ROW),f.size(a['g'])),
              f.either(f.eq(a['t'],START),f.lt(a['prior'],a['id'])),
              f.lt(f.byte(a['q'],f.add(a['t'],9)),128),f.lt(0,a['weight']),
              f.le(a['weight'],f.sub(INT,a['mass'])))
    a=f.guard(a,ok,1)
    a['origin']=f.mul(f.short(a['g'],a['z']),FEATURE)
    a['target']=f.byte(a['g'],f.add(a['z'],2))
    a['other']=f.byte(a['g'],f.add(a['z'],3))
    a['sign']=f.byte(a['g'],f.add(a['z'],4))
    a['mag']=f.add(a['z'],5)
    ok=f.both(f.le(f.add(a['origin'],FEATURE),f.size(a['h'])),f.lt(a['target'],6),
              f.lt(a['other'],6),f.either(f.lt(a['target'],a['other']),f.lt(a['other'],a['target'])),
              f.le(a['sign'],1))
    a=f.guard(a,ok,2)
    good=f.call('capped',a['g'],a['mag'],f.val(1<<18),a['sign'])
    a=f.guard(a,f.status(good),3)
    w=a['w']
    f.copy(w,CONST,a['g'],a['mag'],6)
    for j,v in enumerate(f.split3(a['weight'])):
        f.setd(w,VAL,j,v)
    f.multiply(w,SQ,CONST,6,VAL,3)
    # R is the negation of the weighted upper constants.
    at=f.choose(f.eq(a['sign'],1),RPOS,RNEG)
    a=f.guard(a,f.eq(f.added(w,at,at,SQ,9),0),4)
    for j,name in enumerate(('target','other')):
        rc=f.call('feature',a['h'],a['w'],a['origin'],a[name],a['weight'],f.val(j))
        a=f.guard(a,f.status(rc),5+j)
    f.jump('loop',dict({k:a[k] for k in loop},mass=f.add(a['mass'],a['weight']),
                       t=f.add(a['t'],ITEM),prior=a['id']))
    a=f.mark('save',loop)
    for j,v in enumerate(f.split3(a['mass'])):
        f.setd(a['w'],MASS,j,v)
    f.ret(0)
    f.end()


def quotient(f):
    # Check exact floor (mode 0) or ceil (mode 1), including divisibility.
    a=f.fn('quotient',dict(w='mutbuf',den=U,mode=U),write=True)
    w=a['w']
    f.multiply(w,SQ,VAL,9,VAL,9)
    f.multiply(w,PROD,a['den'],13,CONST,5)
    ceil=f.eq(a['mode'],1)
    left=f.choose(ceil,PROD,SQ)
    right=f.choose(ceil,SQ,PROD)
    a=f.guard(a,f.eq(f.minus(w,DIFF,left,right,18),0),1)
    a=f.guard(a,f.eq(f.compare(a['w'],DIFF,a['den'],18),2),2)
    f.ret(0)
    f.end()


def denominators(f):
    a=f.fn('denominators',dict(w='mutbuf',g='readbuf'),write=True)
    ok=f.call('capped',a['g'],f.val(REM),f.val(256),f.val(1))
    a=f.guard(a,f.status(ok),1)
    w=a['w']
    f.multiply(w,MSQ,MASS,3,MASS,3)
    # Q^2 / 2^90 = 2^166.
    f.op('buffer.fill_range',w,f.val(CONST),f.val(21),f.val(0,'u8'),t=None)
    f.setd(w,CONST,6,1<<22)
    f.multiply(w,DENQ,MSQ,6,CONST,7)
    # Q / 2^90 = 2^38. Multiply the upward budget integer by this factor.
    carry=f.val(0)
    for j in range(6):
        v=f.add(carry,f.shl(f.d(a['g'],REM,j),14))
        digit,carry=f.join(v)
        f.setd(w,CONST,j+1,digit)
    f.multiply(w,DENT,MSQ,6,CONST,7)
    # max(R,0).
    larger=f.eq(f.compare(w,RPOS,RNEG,9),1)
    rc=f.minus(w,VAL,f.choose(larger,RPOS,RNEG),RNEG,9)
    a=f.guard(a,f.eq(rc,0),2)
    f.op('buffer.move_within',a['w'],f.val(CONST),f.val(BASEQ),f.val(15),t=None)
    f.ret(f.call('quotient',a['w'],f.val(DENT),f.val(0)))
    f.end()


def columns(f):
    a=f.fn('columns',dict(w='mutbuf',g='readbuf'),write=True)
    f.setd(a['w'],CONST,4,0)
    loop=dict(a,j=f.val(0),free=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['j'],N),'magnitude',a,'finish',a)
    a=f.mark('magnitude',loop)
    at=f.mul(a['j'],CELLS)
    plus=f.add(POS,at)
    minus=f.add(NEG,at)
    smaller=f.eq(f.compare(a['w'],plus,minus,9),2)
    big=f.choose(smaller,minus,plus)
    small=f.choose(smaller,plus,minus)
    diff=f.minus(a['w'],VAL,big,small,9)
    err=f.added(a['w'],VAL,VAL,f.add(ERR,at),9)
    a=f.guard(a,f.both(f.eq(diff,0),f.eq(err,0)),1)
    a['hint']=f.add(BASEQ+QV,f.mul(a['j'],12))
    f.op('buffer.move_within',a['w'],f.val(CONST),a['hint'],f.val(12),t=None)
    rc=f.call('quotient',a['w'],f.val(DENQ),f.val(1))
    a=f.guard(a,f.status(rc),2)
    a['old']=f.byte(a['g'],a['j'])
    a=f.guard(a,f.le(a['old'],1),3)
    f.split(f.eq(a['old'],1),'old',a,'new',a)
    b=f.mark('old',a)
    b=f.guard(b,f.eq(f.added(b['w'],PROJ,PROJ,CONST,5),0),4)
    f.jump('loop',dict({k:b[k] for k in loop},j=f.add(b['j'],1)))
    a=f.mark('new',a)
    a=f.guard(a,f.lt(a['free'],FREE),5)
    dest=f.add(OUT,f.mul(a['free'],12))
    f.op('buffer.move_within',a['w'],dest,a['hint'],f.val(12),t=None)
    f.jump('loop',dict({k:a[k] for k in loop},j=f.add(a['j'],1),free=f.add(a['free'],1)))
    a=f.mark('finish',loop)
    a=f.guard(a,f.eq(a['free'],FREE),6)
    bigger=f.eq(f.compare(a['w'],BASEQ,PROJ,5),1)
    r=f.minus(a['w'],MUST,f.choose(bigger,BASEQ,PROJ),PROJ,5)
    a=f.guard(a,f.eq(r,0),7)
    top=f.d(a['w'],MUST,4)
    low=reduce(f.add,(f.d(a['w'],MUST,j) for j in range(4)))
    a=f.guard(a,f.either(f.eq(top,0),f.both(f.eq(top,1),f.eq(low,0))),8)
    f.ret(0)
    f.end()


def entry(f):
    a=f.fn(NAMES[0],dict(h='readbuf',g='readbuf',q='readbuf',w='mutbuf'),write=True)
    h,g,q=(f.size(a[k]) for k in ('h','g','q'))
    valid=f.both(f.le(FEATURE,h),f.le(BASE+ROW,g),f.le(START+ITEM,q),f.le(q,START+ACTIVE*ITEM),
                 f.eq(f.size(a['w']),WORK))
    a=f.guard(a,valid,1)
    h,g,q=(f.size(a[k]) for k in ('h','g','q'))
    def divisible(x,n):
        return f.eq(x,f.mul(f.div(x,n),n))
    a=f.guard(a,f.both(divisible(h,FEATURE),divisible(f.sub(g,BASE),ROW),
                      divisible(f.sub(q,START),ITEM)),2)
    f.op('buffer.fill',a['w'],f.val(0,'u8'),t=None)
    f.copy(a['w'],BASEQ,a['q'],0,START//3)
    rc=f.call('aggregate',a['h'],a['g'],a['q'],a['w'])
    a=f.guard(a,f.status(rc),3)
    rc=f.call('denominators',a['w'],a['g'])
    a=f.guard(a,f.status(rc),4)
    rc=f.call('columns',a['w'],a['g'])
    a=f.guard(a,f.status(rc),5)
    f.ret(0)
    f.end()


def generate():
    f=Assembly()
    for fn in (memory,arithmetic,capped,feature,aggregate,quotient,denominators,columns,entry):
        fn(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'support.hia'
    data=generate()
    if p.exists():
        if p.read_bytes()!=data:
            raise ValueError('source drift')
    else:
        p.write_bytes(data)
    print(len(data))
