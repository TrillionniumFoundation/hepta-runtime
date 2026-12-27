"""Exact coverage of all three-column selections by a family of integer inequalities."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
N=101
TOTAL=166650
LIMIT=1000
HALF=500
B=1<<48
STRIDE=13
INDEX=STRIDE*(N+1)
ROW=INDEX+N
PAIR=N*N*STRIDE
WORK=PAIR+(N+1)*STRIDE
OUT=32+TOTAL
NAMES=('verify_triples',)
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 triple_cover']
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
    def rd(self,g,pos):
        return (self.call('low',g,pos,t=U),self.call('high',g,pos,t=U))
    def id_at(self,a,order):
        return self.byte(a['g'],self.add(self.add(a['base'],INDEX),order))
    def q(self,a,idx):
        return self.rd(a['g'],self.add(a['base'],self.mul(idx,STRIDE)))
    def rank(self,a,pos):
        return self.q(a,self.id_at(a,pos))
    def allowed(self,l,h):
        return self.either(self.lt(h,B),self.both(self.eq(h,B),self.eq(l,0)))
    def excluded(self,a,s,u):
        # s is an uncarried pair. No intermediate exceeds fifty bits.
        lo=self.add(s[0],u[0])
        carry=self.shr(lo,48)
        hi=self.add(self.add(s[1],u[1]),carry)
        return self.either(self.lt(hi,a['rh']),self.both(self.eq(hi,a['rh']),
                           self.lt(self.band(lo,B-1),a['rl'])))
    def plus(self,u,v):return self.add(u[0],v[0]),self.add(u[1],v[1])
    def extreme(self,a,p):
        return self.excluded(a,self.plus(self.rank(a,p),self.rank(a,p+1)),self.rank(a,p+2))
    def status(self,value):
        return self.eq(self.cast(value),0)


def integer(f):
    for name,lo,size in [('low',0,6),('high',6,7)]:
        a=f.fn(name,dict(g='readbuf',pos=U),out=U)
        pieces=[f.mul(1<<(8*j),f.byte(a['g'],f.add(a['pos'],j+lo))) for j in range(size)]
        f.ret(reduce(f.add,pieces))
        f.end()


def validate(f):
    a=f.fn('check',dict(g='readbuf',rows=U))
    state=dict(a,row=f.val(0))
    f.jump('row',state)
    a=f.mark('row',state)
    f.split(f.lt(a['row'],a['rows']),'threshold',a,'valid',{})
    a=f.mark('threshold',state)
    a['base']=f.mul(a['row'],ROW)
    lo,hi=f.q(a,N)
    a=f.guard(a,f.allowed(lo,hi),2)
    scan=dict(a,i=f.val(0),lastid=f.val(0),lastlo=f.val(0),lasthi=f.val(0))
    f.jump('scan',scan)
    a=f.mark('scan',scan)
    f.split(f.lt(a['i'],N),'index',a,'row',dict(g=a['g'],rows=a['rows'],row=f.add(a['row'],1)))
    a=f.mark('index',scan)
    a['idx']=f.id_at(a,a['i'])
    a=f.guard(a,f.lt(a['idx'],N),3)
    a['l'],a['h']=f.q(a,a['idx'])
    a=f.guard(a,f.allowed(a['l'],a['h']),4)
    # Raw ids unambiguously determine values. A strict (value,id) order
    # with N in-range ids implies a complete permutation.
    greater=f.either(f.lt(a['lasthi'],a['h']),
             f.both(f.eq(a['lasthi'],a['h']),f.either(f.lt(a['lastlo'],a['l']),
             f.both(f.eq(a['lastlo'],a['l']),f.lt(a['lastid'],a['idx'])))))
    a=f.guard(a,f.either(f.eq(a['i'],0),greater),5)
    b={k:a[k] for k in scan}
    f.jump('scan',dict(b,i=f.add(a['i'],1),lastid=a['idx'],lastlo=a['l'],lasthi=a['h']))
    f.mark('valid',{})
    f.ret(0)
    f.end()


def prefixes(f):
    a=f.fn('prefixes',dict(g='readbuf',w='mutbuf',base=U),write=True)
    state=dict(a,i=f.val(0))
    f.jump('loop',state)
    a=f.mark('loop',state)
    f.split(f.lt(a['i'],N),'extend',a,'done',{})
    a=f.mark('extend',state)
    idx=f.id_at(a,a['i'])
    old=f.add(PAIR,f.mul(a['i'],STRIDE))
    new=f.add(old,STRIDE)
    f.op('buffer.move_within',a['w'],new,old,f.val(STRIDE),t=None)
    at=f.add(new,f.shr(idx,3))
    f.write(a['w'],at,f.bor(f.byte(a['w'],at),f.shl(1,f.band(idx,7))))
    f.jump('loop',dict(a,i=f.add(a['i'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def sweep(f):
    g=f.fn('sweep',dict(g='readbuf',w='mutbuf',base=U,rl=U,rh=U),write=True)
    # Iterate unordered pairs in value order. The third index is allowed
    # anywhere in that order. Original-index restrictions are imposed later.
    outer=dict(g,i=f.val(0))
    f.jump('outer',outer)
    a=f.mark('outer',outer)
    f.split(f.lt(a['i'],N-1),'seed',a,'done',{})
    a=f.mark('seed',outer)
    a['u']=f.id_at(a,a['i'])
    a['ul'],a['uh']=f.q(a,a['u'])
    inner=dict(a,j=f.add(a['i'],1),cut=f.val(N))
    f.jump('inner',inner)
    a=f.mark('inner',inner)
    f.split(f.lt(a['j'],N),'pair',a,'advance',{k:a[k] for k in outer})
    a=f.mark('pair',inner)
    a['v']=f.id_at(a,a['j'])
    a['pl'],a['ph']=f.plus((a['ul'],a['uh']),f.q(a,a['v']))
    seek=a.copy()
    f.jump('seek',a)
    a=f.mark('seek',seek)
    f.split(f.eq(a['cut'],0),'empty',{k:a[k] for k in inner},'compare',a)
    a=f.mark('compare',seek)
    c=f.sub(a['cut'],1)
    ok=f.excluded(a,(a['pl'],a['ph']),f.rank(a,c))
    f.split(ok,'merge',a,'seek',dict(a,cut=c))
    a=f.mark('empty',inner)
    # The very first pair at this i was too large even with the minimum
    # term. All subsequent pairs must also be too large.
    f.split(f.eq(a['j'],f.add(a['i'],1)),'done',{},'advance',{k:a[k] for k in outer})
    a=f.mark('advance',outer)
    f.jump('outer',dict(a,i=f.add(a['i'],1)))
    a=f.mark('merge',seek)
    order=f.lt(a['u'],a['v'])
    small=f.choose(order,a['u'],a['v'])
    large=f.choose(order,a['v'],a['u'])
    at=f.mul(f.add(f.mul(small,N),large),STRIDE)
    pos=f.add(PAIR,f.mul(a['cut'],STRIDE))
    # Precomputed prefix is a little-endian bitset of original ids.
    for off in range(STRIDE):
        location=f.add(at,off)
        value=f.bor(f.byte(a['w'],location),f.byte(a['w'],f.add(pos,off)))
        f.write(a['w'],location,value)
    b={k:a[k] for k in inner}
    f.jump('inner',dict(b,j=f.add(a['j'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def accumulate(f):
    a=f.fn('accumulate',dict(g='readbuf',rows=U,w='mutbuf'),write=True)
    loop=dict(a,row=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['row'],a['rows']),'pick',a,'done',{})
    a=f.mark('pick',loop)
    a['base']=f.mul(a['row'],ROW)
    a['rl'],a['rh']=f.q(a,N)
    f.split(f.extreme(a,0),'testmax',a,'next',{k:a[k] for k in loop})
    a=f.mark('testmax',a)
    f.split(f.extreme(a,N-3),'all',dict(w=a['w']),'run',a)
    a=f.mark('run',a)
    rc=f.call('prefixes',a['g'],a['w'],a['base'])
    a=f.guard(a,f.status(rc),6)
    rc=f.call('sweep',a['g'],a['w'],a['base'],a['rl'],a['rh'])
    a=f.guard(a,f.status(rc),7)
    f.jump('next',{k:a[k] for k in loop})
    a=f.mark('next',loop)
    f.jump('loop',dict(a,row=f.add(a['row'],1)))
    a=f.mark('all',dict(w='mutbuf'))
    f.op('buffer.fill_range',a['w'],f.val(0),f.val(PAIR),f.val(255,'u8'),t=None)
    f.ret(0)
    f.mark('done',{})
    f.ret(0)
    f.end()


def report(f):
    a=f.fn('report',dict(w='readbuf',out='mutbuf',rows=U),write=True)
    pad=f.val((1<<32)-1)
    state=dict(a,i=f.val(0),j=f.val(1),k=f.val(2),seen=f.val(0),covered=f.val(0),
               a=pad,b=pad,c=pad,index=pad)
    f.jump('loop',state)
    a=f.mark('loop',state)
    f.split(f.lt(a['i'],N-2),'triple',a,'finish',a)
    a=f.mark('triple',state)
    i,j,k=a['i'],a['j'],a['k']
    offset=f.add(f.mul(f.add(f.mul(i,N),j),STRIDE),f.shr(k,3))
    bit=f.band(f.shr(f.byte(a['w'],offset),f.band(k,7)),1)
    first=f.both(f.eq(bit,0),f.eq(a['covered'],a['seen']))
    f.write(a['out'],f.add(32,a['seen']),bit)
    next_k=f.add(k,1)
    reset=f.eq(next_k,N)
    row=f.both(reset,f.eq(j,N-2))
    ni=f.choose(row,f.add(i,1),i)
    nj=f.choose(reset,f.choose(row,f.add(ni,1),f.add(j,1)),j)
    nk=f.choose(reset,f.add(nj,1),next_k)
    f.jump('loop',dict(a,i=ni,j=nj,k=nk,seen=f.add(a['seen'],1),covered=f.add(a['covered'],bit),
                       a=f.choose(first,i,a['a']),b=f.choose(first,j,a['b']),
                       c=f.choose(first,k,a['c']),index=f.choose(first,a['seen'],a['index'])))
    a=f.mark('finish',state)
    a=f.guard(a,f.both(f.eq(a['seen'],TOTAL),f.le(a['covered'],TOTAL)),8)
    info=(a['rows'],a['seen'],a['covered'],f.sub(TOTAL,a['covered']),a['a'],a['b'],a['c'],a['index'])
    for i,value in enumerate(info):
        for j in range(4):
            f.write(a['out'],4*i+j,f.shr(value,8*j))
    f.ret(0)
    f.end()


def verify(f):
    a=f.fn(NAMES[0],dict(x='readbuf',y='readbuf',rows=U,w='mutbuf',out='mutbuf'),write=True)
    ok=f.both(f.le(1,a['rows']),f.le(a['rows'],LIMIT),f.eq(f.size(a['w']),WORK),
              f.eq(f.size(a['out']),OUT))
    a=f.guard(a,ok,9)
    a['left']=f.choose(f.lt(a['rows'],HALF),a['rows'],HALF)
    a['right']=f.sub(a['rows'],a['left'])
    a=f.guard(a,f.both(f.eq(f.size(a['x']),f.mul(a['left'],ROW)),
                       f.eq(f.size(a['y']),f.mul(a['right'],ROW))),10)
    for g,num,code in (('x','left',11),('y','right',12)):
        a=f.guard(a,f.status(f.call('check',a[g],a[num])),code)
    # Both panels must be valid even if the first inequality covers everything.
    f.op('buffer.fill',a['w'],f.val(0,'u8'),t=None)
    for g,num,code in (('x','left',13),('y','right',14)):
        a=f.guard(a,f.status(f.call('accumulate',a[g],a[num],a['w'])),code)
    f.ret(f.call('report',a['w'],a['out'],a['rows']))
    f.end()


def generate():
    f=Assembly()
    for fn in (integer,validate,prefixes,sweep,accumulate,report,verify):
        fn(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'cover.hia'
    data=generate()
    if p.exists():
        if p.read_bytes()!=data:
            raise ValueError('source drift')
    else:
        p.write_bytes(data)
    print(len(data))
