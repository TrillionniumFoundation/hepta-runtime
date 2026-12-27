"""Exact positive-integer mixtures and lower/upper branch certificates."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
N=101
B=1<<48
STRIDE=13
ROW=STRIDE*(N+1)
COLS=N+1
CELL=16
LIMIT=500
MORE=32
COEF=4095
NAMES=('form_rows','branch_bounds')
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 quad_mix']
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
    def rd(self,g,pos,wide=True):
        low=self.call('six',g,pos,t=U)
        if not wide:
            return low,self.call('seven',g,self.add(pos,6),t=U)
        return low,self.call('six',g,self.add(pos,6),t=U),self.call('four',g,self.add(pos,12),t=U)
    def store(self,g,pos,limbs):
        self.call('store',g,pos,*limbs)
    def allowed(self,l,h):
        return self.either(self.lt(h,B),self.both(self.eq(h,B),self.eq(l,0)))
    def norm(self,l,m,h):
        mid=self.add(m,self.shr(l,48))
        return self.band(l,B-1),self.band(mid,B-1),self.add(h,self.shr(mid,48))
    def less(self,a,b):
        ans=self.lt(a[0],b[0])
        for i in (1,2):
            ans=self.either(self.lt(a[i],b[i]),self.both(self.eq(a[i],b[i]),ans))
        return ans
    def equal(self,a,b):
        return self.both(*(self.eq(x,y) for x,y in zip(a,b)))
    def times(self,row,col):
        return self.add(self.mul(row,COLS),col)
    def where(self,row,col):
        return self.mul(self.times(row,col),CELL)
    def get(self,g,row,col):
        return self.rd(g,self.where(row,col))
    def plus(self,a,b):
        return tuple(self.add(x,y) for x,y in zip(a,b))
    def three(self,state,key):
        return tuple(state[key+s] for s in 'lmh')
    def put(self,key,values):
        return {key+s:t for s,t in zip('lmh',values)}
    def blank(self,key):
        return self.put(key,(self.val(0),)*3)


def integer(f):
    for name,size in [('four',4),('six',6),('seven',7)]:
        a=f.fn(name,dict(g='readbuf',pos=U),out=U)
        pieces=[f.mul(1<<(8*j),f.byte(a['g'],f.add(a['pos'],j))) for j in range(size)]
        f.ret(reduce(f.add,pieces))
        f.end()
    a=f.fn('store',dict(g='mutbuf',pos=U,l=U,m=U,h=U),write=True)
    for v,off,size in [('l',0,6),('m',6,6),('h',12,4)]:
        for i in range(size):
            f.write(a['g'],f.add(a['pos'],off+i),f.shr(a[v],8*i))
    f.ret(0)
    f.end()


def materialize(f):
    a=f.fn('materialize',dict(g='readbuf',z='readbuf',n=U,row=U,table='mutbuf'),write=True)
    state=dict(a,j=f.val(0))
    f.jump('col',state)
    a=f.mark('col',state)
    f.split(f.lt(a['j'],COLS),'begin',a,'done',{})
    a=f.mark('begin',state)
    f.split(f.lt(a['row'],a['n']),'direct',a,'mixture',a)
    a=f.mark('direct',state)
    p=f.mul(f.times(a['row'],a['j']),STRIDE)
    a['l'],a['h']=f.rd(a['g'],p,False)
    a=f.guard(a,f.allowed(a['l'],a['h']),1)
    f.store(a['table'],f.where(a['row'],a['j']),f.norm(a['l'],a['h'],0))
    f.jump('col',dict({k:a[k] for k in state},j=f.add(a['j'],1)))
    a=f.mark('mixture',state)
    pos=f.mul(f.sub(a['row'],a['n']),a['n'])
    loop=dict(a,p=pos,t=f.val(0),mass=f.val(0),**f.blank('v'))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['t'],a['n']),'add',a,'finish',a)
    a=f.mark('add',loop)
    a['mult']=f.short(a['z'],f.mul(f.add(a['p'],a['t']),2))
    a=f.guard(a,f.le(a['mult'],COEF),2)
    f.split(f.eq(a['mult'],0),'loop',dict({k:a[k] for k in loop},t=f.add(a['t'],1)),'nonzero',a)
    a=f.mark('nonzero',a)
    # Each original row was range checked in the earlier direct-copy phase.
    l,h=f.rd(a['g'],f.mul(f.times(a['t'],a['j']),STRIDE),False)
    v=f.norm(f.add(a['vl'],f.mul(l,a['mult'])),f.add(a['vm'],f.mul(h,a['mult'])),a['vh'])
    f.jump('loop',dict({k:a[k] for k in loop},t=f.add(a['t'],1),
                       mass=f.add(a['mass'],a['mult']),**f.put('v',v)))
    a=f.mark('finish',loop)
    a=f.guard(a,f.lt(0,a['mass']),3)
    f.store(a['table'],f.where(a['row'],a['j']),f.three(a,'v'))
    f.jump('col',dict({k:a[k] for k in state},j=f.add(a['j'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def validate(f):
    a=f.fn('validate',dict(g='readbuf',ids='readbuf',row=U))
    loop=dict(a,i=f.val(0),last=f.val(0),**f.blank('p'))
    f.jump('scan',loop)
    a=f.mark('scan',loop)
    f.split(f.lt(a['i'],N),'check',a,'endrow',a)
    a=f.mark('check',loop)
    a['id']=f.byte(a['ids'],f.add(f.mul(a['row'],N),a['i']))
    a=f.guard(a,f.lt(a['id'],N),1)
    v=f.get(a['g'],a['row'],a['id'])
    a.update(f.put('v',v))
    old=f.three(a,'p')
    order=f.either(f.eq(a['i'],0),f.less(old,v),f.both(f.equal(old,v),f.lt(a['last'],a['id'])))
    a=f.guard(a,f.both(order,f.lt(v[2],1<<21)),2)
    f.jump('scan',dict({k:a[k] for k in loop},i=f.add(a['i'],1),last=a['id'],**f.put('p',f.three(a,'v'))))
    a=f.mark('endrow',loop)
    a=f.guard(a,f.lt(f.get(a['g'],a['row'],N)[2],1<<21),3)
    f.ret(0)
    f.end()


def forge(f):
    a=f.fn(NAMES[0],dict(g='readbuf',z='readbuf',mode=U,table='mutbuf'),write=True)
    a['n']=f.band(a['mode'],65535)
    a['m']=f.shr(a['mode'],16)
    a=f.guard(a,f.both(f.le(1,a['n']),f.le(a['n'],LIMIT),f.le(a['m'],MORE)),1)
    a['total']=f.add(a['n'],a['m'])
    a=f.guard(a,f.both(f.eq(f.size(a['g']),f.mul(a['n'],ROW)),
              f.eq(f.size(a['z']),f.mul(f.mul(a['n'],a['m']),2)),
              f.eq(f.size(a['table']),f.mul(a['total'],COLS*CELL))),2)
    state=dict(a,row=f.val(0))
    f.jump('run',state)
    a=f.mark('run',state)
    f.split(f.lt(a['row'],a['total']),'make',a,'done',{})
    a=f.mark('make',state)
    rc=f.call('materialize',a['g'],a['z'],a['n'],a['row'],a['table'])
    a=f.guard(a,f.status(rc),3)
    f.jump('run',dict(a,row=f.add(a['row'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def prefix(f):
    # Validate a canonical increasing prefix with enough columns left for completion.
    a=f.fn('prefix',dict(q='readbuf',p=U),out=U)
    a['d']=f.byte(a['q'],a['p'])
    f.split(f.le(a['d'],4),'start',a,'bad',{})
    a=f.mark('start',a)
    state=dict(a,j=f.val(0),first=f.val(0))
    f.jump('scan',state)
    a=f.mark('scan',state)
    f.split(f.lt(a['j'],4),'read',a,'done',a)
    a=f.mark('read',state)
    v=f.byte(a['q'],f.add(f.add(a['p'],1),a['j']))
    active=f.lt(a['j'],a['d'])
    value=f.both(f.le(a['first'],v),f.le(v,f.add(N-4,a['j'])))
    valid=f.either(f.both(active,value),f.both(f.le(a['d'],a['j']),f.eq(v,255)))
    f.split(valid,'scan',dict(a,j=f.add(a['j'],1),first=f.choose(active,f.add(v,1),a['first'])),'bad',{})
    a=f.mark('done',state)
    f.ret(a['first'])
    f.mark('bad',{})
    f.ret(f.val(N+1))
    f.end()


def endpoint(f):
    a=f.fn('endpoint',dict(g='readbuf',ids='readbuf',q='readbuf',out='mutbuf',
           row=U,p=U,d=U,first=U,reverse=U,dest=U),write=True)
    loop=dict(a,j=f.val(0),index=f.val(0),**f.blank('acc'))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['j'],4),'choose',a,'finish',a)
    a=f.mark('choose',loop)
    f.split(f.lt(a['j'],a['d']),'prefix_value',a,'suffix',a)
    a=f.mark('prefix_value',loop)
    taken=dict(a,column=f.byte(a['q'],f.add(f.add(a['p'],1),a['j'])))
    f.jump('take',taken)
    a=f.mark('suffix',loop)
    a=f.guard(a,f.lt(a['index'],N),1)
    pos=f.choose(f.eq(a['reverse'],0),a['index'],f.sub(N-1,a['index']))
    col=f.byte(a['ids'],f.add(f.mul(a['row'],N),pos))
    b=dict(a,index=f.add(a['index'],1))
    f.split(f.lt(col,a['first']),'loop',b,'take',dict(b,column=col))
    a=f.mark('take',taken)
    value=f.get(a['g'],a['row'],a['column'])
    v=f.plus(f.three(a,'acc'),value)
    f.jump('loop',dict({k:a[k] for k in loop},j=f.add(a['j'],1),**f.put('acc',v)))
    a=f.mark('finish',loop)
    f.store(a['out'],a['dest'],f.norm(*f.three(a,'acc')))
    f.ret(0)
    f.end()


def query(f):
    a=f.fn('query',dict(g='readbuf',ids='readbuf',q='readbuf',out='mutbuf',
           count=U,n=U,p=U,at=U),write=True)
    a['first']=f.call('prefix',a['q'],a['p'],t=U)
    a=f.guard(a,f.le(a['first'],N),1)
    a['d']=f.byte(a['q'],a['p'])
    loop=dict(a,row=f.val(0),all=f.val(1),single=f.val(1),witness=f.val(65535))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['row'],a['count']),'record',a,'done',a)
    a=f.mark('record',loop)
    a['dest']=f.add(f.add(a['at'],4),f.mul(33,a['row']))
    for mode in (0,1):
        rc=f.call('endpoint',a['g'],a['ids'],a['q'],a['out'],a['row'],a['p'],a['d'],a['first'],
                  f.val(mode),f.add(a['dest'],16*mode))
        a=f.guard(a,f.status(rc),2+mode)
    lo=f.rd(a['out'],a['dest'])
    hi=f.rd(a['out'],f.add(a['dest'],16))
    r=f.get(a['g'],a['row'],N)
    fails=f.less(hi,r)
    tag=f.choose(fails,2,f.choose(f.less(lo,r),0,1))
    f.write(a['out'],f.add(a['dest'],32),tag)
    entire=f.choose(f.either(f.eq(a['all'],2),fails),2,
                    f.choose(f.both(f.eq(a['all'],1),f.eq(tag,1)),1,0))
    individual=f.choose(f.lt(a['row'],a['n']),entire,a['single'])
    witness=f.choose(f.both(f.eq(a['witness'],65535),fails),a['row'],a['witness'])
    f.jump('loop',dict({k:a[k] for k in loop},row=f.add(a['row'],1),all=entire,
                       single=individual,witness=witness))
    a=f.mark('done',loop)
    for j,value in enumerate((a['single'],a['all'],a['witness'],f.shr(a['witness'],8))):
        f.write(a['out'],f.add(a['at'],j),value)
    f.ret(0)
    f.end()


def bound(f):
    a=f.fn(NAMES[1],dict(g='readbuf',ids='readbuf',q='readbuf',mode=U,out='mutbuf'),write=True)
    a['n']=f.band(a['mode'],65535)
    a['m']=f.shr(a['mode'],16)
    a=f.guard(a,f.both(f.le(1,a['n']),f.le(a['n'],LIMIT),f.le(a['m'],MORE)),1)
    a['count']=f.add(a['n'],a['m'])
    a['width']=f.add(4,f.mul(33,a['count']))
    a['blocks']=f.div(f.size(a['q']),5)
    ok=f.both(f.eq(f.size(a['g']),f.mul(a['count'],COLS*CELL)),
              f.eq(f.size(a['ids']),f.mul(a['count'],N)),f.le(1,a['blocks']),
              f.eq(f.size(a['q']),f.mul(5,a['blocks'])),
              f.eq(f.size(a['out']),f.mul(a['blocks'],a['width'])))
    a=f.guard(a,ok,2)
    loop=dict(a,i=f.val(0))
    f.jump('validate',loop)
    a=f.mark('validate',loop)
    f.split(f.lt(a['i'],a['count']),'row',a,'run',dict(a,i=f.val(0)))
    a=f.mark('row',loop)
    rc=f.call('validate',a['g'],a['ids'],a['i'])
    a=f.guard(a,f.status(rc),3)
    f.jump('validate',dict(a,i=f.add(a['i'],1)))
    a=f.mark('run',loop)
    f.split(f.lt(a['i'],a['blocks']),'block_row',a,'done',{})
    a=f.mark('block_row',loop)
    rc=f.call('query',a['g'],a['ids'],a['q'],a['out'],a['count'],a['n'],
              f.mul(a['i'],5),f.mul(a['i'],a['width']))
    a=f.guard(a,f.status(rc),4)
    f.jump('run',dict(a,i=f.add(a['i'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def generate():
    f=Assembly()
    for fn in (integer,materialize,validate,forge,prefix,endpoint,query,bound):
        fn(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'mixture.hia'
    data=generate()
    if p.exists():
        if p.read_bytes()!=data:
            raise ValueError('source drift')
    else:
        p.write_bytes(data)
    print(len(data))
