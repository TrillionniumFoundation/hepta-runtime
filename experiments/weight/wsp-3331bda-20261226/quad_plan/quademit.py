"""Exact quartet survivor planning with native bounds, pruning and enumeration."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
N=101
TOTAL=4082925
LIMIT=1000
HALF=500
B=1<<48
T=252
STRIDE=13
INDEX=STRIDE*(N+1)
ROW=INDEX+N+2
PAIRS=N*(N-1)//2
LIVE=2*PAIRS
ACTIVE=2*LIVE
EXTREMA=ACTIVE+2*HALF
WORK=EXTREMA+4*N*HALF
HEAD=48
SIZE=(TOTAL+7)//8
OUT=HEAD+SIZE
PAD=(1<<32)-1
NAMES=('plan_quads',)
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 quad_plan']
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
            self.ret(self.val(k) if k>500 else k)
        self.lines.append('end')



    def band(self,x,y):return self.op('bit.and',self.val(x),self.val(y))
    def bor(self,x,y):return self.op('bit.or',self.val(x),self.val(y))
    def shr(self,x,y):return self.op('int.shr.checked',self.val(x),self.val(y))
    def shl(self,x,y):return self.op('int.shl.checked',self.val(x),self.val(y))
    def call(self,name,*xs,t='u32'):
        return self.op('call',*xs,t=t,extra=dict(function=name))
    def rd(self,g,pos):
        return (self.call('low',g,pos,t=U),self.call('high',g,pos,t=U))
    def q(self,g,base,idx):
        return self.rd(g,self.add(base,self.mul(idx,STRIDE)))
    def coarse(self,g,base,idx):
        return self.byte(g,self.add(self.add(base,INDEX),idx))
    def allowed(self,l,h):
        return self.either(self.lt(h,B),self.both(self.eq(h,B),self.eq(l,0)))
    def total(self,*xs):
        return (reduce(self.add,(p[0] for p in xs)),reduce(self.add,(p[1] for p in xs)))
    def norm(self,t):
        return self.band(t[0],B-1),self.add(t[1],self.shr(t[0],48))
    def less(self,a,b):
        return self.either(self.lt(a[1],b[1]),self.both(self.eq(a[1],b[1]),self.lt(a[0],b[0])))
    def loeq(self,a,b):
        return self.either(self.lt(a[1],b[1]),self.both(self.eq(a[1],b[1]),self.le(a[0],b[0])))
    def product(self,t,m):
        return self.norm((self.mul(t[0],m),self.mul(t[1],m)))
    def larger(self,x,y):return self.choose(self.lt(x,y),y,x)
    def smaller(self,x,y):return self.choose(self.lt(x,y),x,y)
    def count(self,n):return self.shr(self.mul(n,self.sub(n,1)),1)
    def short(self,w,pos):return self.add(self.byte(w,pos),self.mul(256,self.byte(w,self.add(pos,1))))
    def live(self,i):return self.add(LIVE,self.mul(2,i))
    def kth(self,w,i):
        p=self.live(i)
        return self.byte(w,p),self.byte(w,self.add(p,1))
    def item(self,w,j):return self.short(w,self.add(ACTIVE,self.mul(j,2)))
    def status(self,v):return self.eq(self.cast(v),0)
    def put32(self,g,idx,v):
        for j in range(4):
            self.write(g,idx*4+j,self.shr(v,8*j))


def integer(f):
    for name,lo,size in [('low',0,6),('high',6,7)]:
        a=f.fn(name,dict(g='readbuf',pos=U),out=U)
        pieces=[f.mul(1<<(8*j),f.byte(a['g'],f.add(a['pos'],j+lo))) for j in range(size)]
        f.ret(reduce(f.add,pieces))
        f.end()


def dominated(f):
    # A implies C if the sum of the four largest (A_i-C_i) is <= r_A-r_C.
    a=f.fn('dominated',dict(g='readbuf',first=U,second=U))
    vals={s+str(k):f.val(0) for k in range(4) for s in ('l','h')}
    state=dict(a,**vals,i=f.val(0))
    f.jump('scan',state)
    a=f.mark('scan',state)
    f.split(f.lt(a['i'],N),'update',a,'finish',a)
    a=f.mark('update',state)
    x,y=f.q(a['g'],a['first'],a['i']),f.q(a['g'],a['second'],a['i'])
    lo=f.sub(f.add(B,x[0]),y[0])
    hi=f.sub(f.add(B,x[1]),f.add(y[1],f.choose(f.lt(lo,B),1,0)))
    curr=f.band(lo,B-1),hi
    b=dict(a,i=f.add(a['i'],1))
    for k in range(4):
        key='l'+str(k),'h'+str(k)
        v=(a[key[0]],a[key[1]])
        greater=f.less(v,curr)
        for j in range(2):
            b[key[j]]=f.choose(greater,curr[j],v[j])
        curr=tuple(f.choose(greater,v[j],curr[j]) for j in range(2))
    f.jump('scan',b)
    a=f.mark('finish',state)
    ra=f.q(a['g'],a['first'],N)
    rc=f.q(a['g'],a['second'],N)
    four=[(a['l'+str(k)],a['h'+str(k)]) for k in range(4)]
    safe=f.loeq(f.norm(f.total(rc,*four)),(ra[0],f.add(4*B,ra[1])))
    f.ret(f.cast(f.choose(safe,0,1),'u32'))
    f.end()


def prepare(f):
    a=f.fn('prepare',dict(g='readbuf',n=U,w='mutbuf'),out=U,write=True)
    state=dict(a,row=f.val(0),kept=f.val(0))
    f.jump('row',state)
    a=f.mark('row',state)
    f.split(f.lt(a['row'],a['n']),'threshold',a,'done',a)
    a=f.mark('threshold',state)
    a['base']=f.mul(a['row'],ROW)
    a['rl'],a['rh']=f.q(a['g'],a['base'],N)
    a=f.guard(a,f.allowed(a['rl'],a['rh']),501)
    loop=dict(a,j=f.val(N),min1=f.val(T),min2=f.val(T),max1=f.val(0),max2=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(0,a['j']),'verify',a,'dom',{k:a[k] for k in state}|{'base':a['base']})
    a=f.mark('verify',loop)
    a['j']=f.sub(a['j'],1)
    a['l'],a['h']=f.q(a['g'],a['base'],a['j'])
    a['p']=f.coarse(a['g'],a['base'],a['j'])
    a=f.guard(a,f.both(f.allowed(a['l'],a['h']),f.le(a['p'],T)),502)
    x=f.product((a['l'],a['h']),T)
    r=(a['rl'],a['rh'])
    a=f.guard(a,f.both(f.loeq(f.product(r,a['p']),x),f.either(f.eq(a['p'],T),
                       f.less(x,f.product(r,f.add(a['p'],1))))),503)
    at=f.add(EXTREMA,f.mul(4,f.add(f.mul(N,a['row']),a['j'])))
    for j,key in enumerate(('min1','min2','max1','max2')):
        f.write(a['w'],f.add(at,j),a[key])
    p=a['p']
    f.jump('loop',dict({k:a[k] for k in loop},
           min1=f.smaller(a['min1'],p),min2=f.smaller(a['min2'],f.larger(a['min1'],p)),
           max1=f.larger(a['max1'],p),max2=f.larger(a['max2'],f.smaller(a['max1'],p))))
    d={k:state[k] for k in state}|{'base':U}
    a=f.mark('dom',d)
    a['prev']=f.short(a['g'],f.add(a['base'],ROW-2))
    f.split(f.eq(a['prev'],65535),'keep',{k:a[k] for k in state},'prove',a)
    a=f.mark('prove',a)
    a=f.guard(a,f.lt(a['prev'],a['row']),504)
    rc=f.call('dominated',a['g'],f.mul(a['prev'],ROW),a['base'])
    a=f.guard(a,f.status(rc),505)
    f.jump('row',dict({k:a[k] for k in state},row=f.add(a['row'],1)))
    a=f.mark('keep',state)
    pos=f.add(ACTIVE,f.mul(a['kept'],2))
    f.write(a['w'],pos,a['row'])
    f.write(a['w'],f.add(pos,1),f.shr(a['row'],8))
    f.jump('row',dict(a,row=f.add(a['row'],1),kept=f.add(a['kept'],1)))
    a=f.mark('done',state)
    f.ret(a['kept'])
    f.end()


def master(f):
    a=f.fn('master',dict(w='mutbuf'),write=True)
    loop=dict(a,k=f.val(0),l=f.val(1),pos=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['k'],N-1),'pair',a,'done',a)
    a=f.mark('pair',loop)
    f.write(a['w'],a['pos'],a['k'])
    f.write(a['w'],f.add(a['pos'],1),a['l'])
    reset=f.eq(a['l'],N-1)
    k=f.choose(reset,f.add(a['k'],1),a['k'])
    l=f.choose(reset,f.add(k,1),f.add(a['l'],1))
    f.jump('loop',dict(a,k=k,l=l,pos=f.add(a['pos'],2)))
    a=f.mark('done',loop)
    a=f.guard(a,f.eq(a['pos'],LIVE),1)
    f.ret(0)
    f.end()


def seed(f):
    a=f.fn('seed',dict(s='readbuf',w='mutbuf',start=U,length=U),out=U,write=True)
    a['first']=f.sub(PAIRS,a['length'])
    f.split(f.eq(f.size(a['s']),0),'full',a,'subset',a)
    full=f.mark('full',a)
    f.op('buffer.move_within',full['w'],f.val(LIVE),f.mul(full['first'],2),
         f.mul(full['length'],2),t=None)
    f.ret(full['length'])
    a=f.mark('subset',a)
    state=dict(a,j=f.val(0),kept=f.val(0))
    f.jump('loop',state)
    a=f.mark('loop',state)
    f.split(f.lt(a['j'],a['length']),'bit',a,'done',a)
    a=f.mark('bit',state)
    absolute=f.add(a['start'],a['j'])
    shift=f.band(absolute,7)
    bits=f.shr(f.byte(a['s'],f.shr(absolute,3)),shift)
    stop=f.eq(bits,0)
    inc=f.choose(stop,f.sub(8,shift),1)
    f.split(f.eq(f.band(bits,1),0),'loop',dict(a,j=f.add(a['j'],inc)),'insert',a)
    a=f.mark('insert',state)
    pos=f.mul(f.add(a['first'],a['j']),2)
    dest=f.live(a['kept'])
    f.write(a['w'],dest,f.byte(a['w'],pos))
    f.write(a['w'],f.add(dest,1),f.byte(a['w'],f.add(pos,1)))
    f.jump('loop',dict(a,j=f.add(a['j'],1),kept=f.add(a['kept'],1)))
    a=f.mark('done',state)
    f.ret(a['kept'])
    f.end()


def exact(f):
    a=f.fn('exact',dict(g='readbuf',base=U,i=U,j=U,k=U,l=U),out=U)
    values=[f.q(a['g'],a['base'],a[k]) for k in ('i','j','k','l')]
    total=f.norm(f.total(*values))
    threshold=f.q(a['g'],a['base'],N)
    f.ret(f.choose(f.less(total,threshold),0,1))
    f.end()


def filter_row(f):
    a=f.fn('shrink',dict(g='readbuf',w='mutbuf',base=U,i=U,j=U,pair=U,end=U),out=U,write=True)
    loop=dict(a,t=f.val(0),hard=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['t'],a['end']),'check',a,'done',a)
    a=f.mark('check',loop)
    a['k'],a['l']=f.kth(a['w'],a['t'])
    s=f.add(f.coarse(a['g'],a['base'],a['k']),f.coarse(a['g'],a['base'],a['l']))
    a['four']=f.add(a['pair'],s)
    state={k:a[k] for k in loop}
    f.split(f.le(T,a['four']),'loop',dict(state,t=f.add(a['t'],1)),'more',a)
    a=f.mark('more',a)
    state={k:a[k] for k in loop}
    f.split(f.le(a['four'],T-4),'remove',state,'narrow',a)
    a=f.mark('narrow',a)
    ok=f.call('exact',a['g'],a['base'],a['i'],a['j'],a['k'],a['l'],t=U)
    state=dict({k:a[k] for k in loop},hard=f.add(a['hard'],1))
    f.split(f.eq(ok,1),'loop',dict(state,t=f.add(a['t'],1)),'remove',state)
    a=f.mark('remove',loop)
    end=f.sub(a['end'],1)
    k,l=f.kth(a['w'],end)
    pos=f.live(a['t'])
    f.write(a['w'],pos,k)
    f.write(a['w'],f.add(pos,1),l)
    f.jump('loop',dict(a,end=end))
    a=f.mark('done',loop)
    f.ret(f.add(f.shl(a['hard'],13),a['end']))
    f.end()


def process(f):
    a=f.fn('process',dict(g='readbuf',w='mutbuf',i=U,j=U,kept=U,live=U),out=U,write=True)
    loop=dict(a,r=f.val(0),visited=f.val(0),hard=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.both(f.lt(a['r'],a['kept']),f.lt(0,a['live'])),'row',a,'done',a)
    a=f.mark('row',loop)
    row=f.item(a['w'],a['r'])
    a['base']=f.mul(row,ROW)
    a['at']=f.add(EXTREMA,f.mul(f.add(f.mul(row,N),a['j']),4))
    a['pair']=f.add(f.coarse(a['g'],a['base'],a['i']),f.coarse(a['g'],a['base'],a['j']))
    least=f.add(f.byte(a['w'],a['at']),f.byte(a['w'],f.add(a['at'],1)))
    b=dict({k:a[k] for k in loop},r=f.add(a['r'],1))
    f.split(f.le(T,f.add(a['pair'],least)),'loop',b,'test',a)
    a=f.mark('test',a)
    largest=f.add(f.byte(a['w'],f.add(a['at'],2)),f.byte(a['w'],f.add(a['at'],3)))
    b=dict({k:a[k] for k in loop},live=f.val(0))
    f.split(f.le(f.add(a['pair'],largest),T-4),'done',b,'filter',a)
    a=f.mark('filter',a)
    code=f.call('shrink',a['g'],a['w'],a['base'],a['i'],a['j'],a['pair'],a['live'],t=U)
    f.jump('loop',dict({k:a[k] for k in loop},r=f.add(a['r'],1),live=f.band(code,8191),
                       visited=f.add(a['visited'],a['live']),hard=f.add(a['hard'],f.shr(code,13))))
    a=f.mark('done',loop)
    f.ret(f.add(a['live'],f.add(f.shl(a['visited'],13),f.shl(a['hard'],36))))
    f.end()


def publish(f):
    a=f.fn('publish',dict(w='readbuf',out='mutbuf',start=U,length=U,live=U,j=U),out=U,write=True)
    f.split(f.eq(a['live'],a['length']),'full',a,'sparse',a)
    state=a
    a=f.mark('full',state)
    end=f.sub(f.add(a['start'],a['length']),1)
    left=f.add(HEAD,f.shr(a['start'],3))
    right=f.add(HEAD,f.shr(end,3))
    a['answer']=f.add(f.mul(f.add(a['j'],1),256),f.add(a['j'],2))
    a['left']=left
    a['right']=right
    a['low']=f.band(f.shl(255,f.band(a['start'],7)),255)
    a['high']=f.sub(f.shl(2,f.band(end,7)),1)
    f.split(f.eq(left,right),'one',a,'many',a)
    b=f.mark('one',a)
    old=f.byte(b['out'],b['left'])
    f.write(b['out'],b['left'],f.bor(old,f.band(b['low'],b['high'])))
    f.ret(b['answer'])
    a=f.mark('many',a)
    old=f.byte(a['out'],a['left'])
    f.write(a['out'],a['left'],f.bor(old,a['low']))
    first=f.add(a['left'],1)
    f.op('buffer.fill_range',a['out'],first,f.sub(a['right'],first),f.val(255,'u8'),t=None)
    f.write(a['out'],a['right'],a['high'])
    f.ret(a['answer'])
    a=f.mark('sparse',state)
    loop=dict(a,p=f.val(0),best=f.val(65535))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['p'],a['live']),'take',a,'done',a)
    a=f.mark('take',loop)
    k,l=f.kth(a['w'],a['p'])
    value=f.add(f.mul(256,k),l)
    before=f.sub(a['length'],f.count(f.sub(N,k)))
    local=f.add(before,f.sub(l,f.add(k,1)))
    rank=f.add(a['start'],local)
    at=f.add(HEAD,f.shr(rank,3))
    f.write(a['out'],at,f.bor(f.byte(a['out'],at),f.shl(1,f.band(rank,7))))
    f.jump('loop',dict(a,p=f.add(a['p'],1),best=f.smaller(a['best'],value)))
    a=f.mark('done',loop)
    f.ret(a['best'])
    f.end()


def execute(f):
    a=f.fn('execute',dict(g='readbuf',s='readbuf',w='mutbuf',out='mutbuf',kept=U,n=U,stop=U),write=True)
    loop=dict(a,i=f.val(0),j=f.val(1),start=f.val(0),groups=f.val(0),count=f.val(0),
               fi=f.val(PAD),fj=f.val(PAD),fk=f.val(PAD),fl=f.val(PAD),rank=f.val(PAD),
               visited=f.val(0),hard=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    end=f.either(f.eq(a['i'],N-3),f.both(f.eq(a['stop'],1),f.lt(0,a['count'])))
    f.split(end,'done',a,'group',a)
    a=f.mark('group',loop)
    length=f.count(f.sub(N-1,a['j']))
    seed=f.call('seed',a['s'],a['w'],a['start'],length,t=U)
    rc=f.call('process',a['g'],a['w'],a['i'],a['j'],a['kept'],seed,t=U)
    live=f.band(rc,8191)
    visited=f.band(f.shr(rc,13),(1<<23)-1)
    hard=f.shr(rc,36)
    code=f.call('publish',a['w'],a['out'],a['start'],length,live,a['j'],t=U)
    found=f.lt(0,live)
    k=f.choose(found,f.shr(code,8),f.add(a['j'],1))
    l=f.choose(found,f.band(code,255),f.add(a['j'],2))
    before=f.sub(length,f.count(f.sub(N,k)))
    rank=f.add(a['start'],f.add(before,f.sub(l,f.add(k,1))))
    first=f.both(found,f.eq(a['count'],0))
    reset=f.eq(a['j'],N-3)
    i=f.choose(reset,f.add(a['i'],1),a['i'])
    j=f.choose(reset,f.add(i,1),f.add(a['j'],1))
    f.jump('loop',dict(a,i=i,j=j,start=f.add(a['start'],length),groups=f.add(a['groups'],1),
                count=f.add(a['count'],live),visited=f.add(a['visited'],visited),hard=f.add(a['hard'],hard),
                fi=f.choose(first,a['i'],a['fi']),fj=f.choose(first,a['j'],a['fj']),
                fk=f.choose(first,k,a['fk']),fl=f.choose(first,l,a['fl']),
                rank=f.choose(first,rank,a['rank'])))
    a=f.mark('done',loop)
    valid=f.either(f.eq(a['start'],TOTAL),f.both(f.eq(a['stop'],1),f.lt(0,a['count'])))
    a=f.guard(a,f.both(valid,f.le(a['count'],a['start'])),8)
    complete=f.choose(f.eq(a['start'],TOTAL),1,0)
    info=[a[k] for k in ('n','kept','groups','count','fi','fj','fk','fl','rank')]
    for i,x in enumerate(info+[complete,a['visited'],a['hard']]):
        f.put32(a['out'],i,x)
    f.ret(0)
    f.end()


def verify(f):
    a=f.fn(NAMES[0],dict(g='readbuf',s='readbuf',mode=U,w='mutbuf',out='mutbuf'),write=True)
    a['n']=f.band(a['mode'],65535)
    a['stop']=f.shr(a['mode'],16)
    a=f.guard(a,f.both(f.le(1,a['n']),f.le(a['n'],HALF),f.le(a['stop'],1)),1)
    ok=f.both(f.eq(f.size(a['g']),f.mul(a['n'],ROW)),f.eq(f.size(a['w']),WORK),
              f.eq(f.size(a['out']),OUT),f.either(f.eq(f.size(a['s']),0),f.eq(f.size(a['s']),SIZE)))
    a=f.guard(a,ok,2)
    f.split(f.eq(f.size(a['s']),0),'prepare',a,'tail',a)
    b=f.mark('tail',a)
    b=f.guard(b,f.lt(f.byte(b['s'],SIZE-1),1<<(TOTAL%8)),3)
    f.jump('prepare',b)
    a=f.mark('prepare',a)
    a['kept']=f.call('prepare',a['g'],a['n'],a['w'],t=U)
    a=f.guard(a,f.both(f.le(1,a['kept']),f.le(a['kept'],a['n'])),4)
    rc=f.call('master',a['w'])
    a=f.guard(a,f.status(rc),5)
    f.op('buffer.fill',a['out'],f.val(0,'u8'),t=None)
    f.ret(f.call('execute',a['g'],a['s'],a['w'],a['out'],a['kept'],a['n'],a['stop']))
    f.end()


def generate():
    f=Assembly()
    for fn in (integer,dominated,prepare,master,seed,exact,filter_row,process,publish,execute,verify):
        fn(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'quad.hia'
    data=generate()
    if p.exists():
        if p.read_bytes()!=data:
            raise ValueError('source drift')
    else:
        p.write_bytes(data)
    print(len(data))
