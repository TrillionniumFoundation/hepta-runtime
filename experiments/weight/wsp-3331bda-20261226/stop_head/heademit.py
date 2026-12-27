"""Exact Q24 stop-relative terminal/continuation selection and cell margins."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
S=1<<24
UNIT=S*S
K=5
TERMINAL=49
F=1<<58
R=1<<61
IH=36
OH=48
NAMES=('stop_head',)
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 stop_head']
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
    def u64(self,g,p):
        return self.add(self.u32(g,p),self.shl(self.u32(g,self.add(p,4)),32))
    def save(self,g,p,v):
        self.put(g,p,v)
        self.put(g,self.add(p,4),self.shr(v,32))
    def minimum(self,x,y):return self.choose(self.lt(x,y),x,y)
    def maximum(self,x,y):return self.choose(self.lt(x,y),y,x)
    def pos(self,x,y):return self.sub(self.maximum(x,y),y)
    def score(self,p,x,g,b):
        return self.call('terminal',self.val(p),self.val(x),self.val(g),self.val(b),t=U)
    def pick(self,values,index):
        out=values[0]
        for i,x in enumerate(values[1:],1):
            out=self.choose(self.eq(index,i),x,out)
        return out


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


def terminal(f):
    # p is probability of *correct* submission. x is cost - eta plus 3g.
    a=f.fn('terminal',dict(p=U,x=U,g=U,b=U),out=U)
    p,x,g,b=a.values()
    h=f.pos(x,f.mul(2,g))
    l=f.pos(x,f.mul(4,g))
    c=f.pos(x,f.mul(3,g))
    slope=f.add(f.mul(2,g),f.mul(K,f.sub(h,l)))
    gain=f.add(f.mul(p,slope),f.mul(K,f.mul(g,c)))
    loss=f.mul(g,f.add(g,f.mul(K,h)))
    f.ret(f.sub(f.add(b,gain),loss))
    f.end()


def select(f):
    a=f.fn('select_row',dict(y='mutbuf',pos=U,p=U,c=U,e=U,mask=U,q1=U,q2=U,q3=U),write=True)
    y,pos,p,c,e,mask,*q=a.values()
    x=f.sub(f.add(c,4*S),e)
    success=[f.sub(S,p),p]
    scores=[F,*q]+[f.score(s,x,S,F) for s in success]
    legal=[f.eq(f.band(mask,1<<j),1<<j) for j in range(6)]

    # The three legal terminal scores are positive after bias, so sentinel 0 is safe.
    best,runner=F,0
    winner,second=0,0
    for j in range(1,6):
        candidate=f.choose(legal[j],scores[j],0)
        first=f.lt(best,candidate)
        nxt=f.lt(runner,candidate)
        runner=f.choose(first,best,f.choose(nxt,candidate,runner))
        second=f.choose(first,winner,f.choose(nxt,j,second))
        winner=f.choose(first,j,winner)
        best=f.choose(first,candidate,best)

    # Closed half-cells intersected with the declared domain. Denominator 2*S.
    def lower(v):return f.pos(f.mul(2,v),1)
    def upper(v,m):return f.minimum(f.add(f.mul(2,v),1),2*m)
    xl=f.sub(f.add(lower(c),8*S),upper(e,4*S))
    xh=f.sub(f.add(upper(c,2*S),8*S),lower(e))
    mid=f.minimum(xh,f.maximum(xl,6*S))
    lo=[R]+[f.add(R-4*F-2,f.mul(4,v)) for v in q]
    hi=[R]+[f.add(R-4*F+2,f.mul(4,v)) for v in q]
    for s in success:
        m=lower(s)
        u=upper(s,S)
        lo.append(f.score(m,mid,2*S,R))
        hi.append(f.maximum(f.score(u,xl,2*S,R),f.score(u,xh,2*S,R)))

    # Both terminal scores depend on the SAME p and cost. Optimize their difference.
    small=f.choose(f.eq(winner,4),lower(success[0]),lower(success[1]))
    far=f.choose(f.lt(small,S),xh,xl)
    v=f.score(small,far,2*S,R)
    w=f.score(f.sub(2*S,small),far,2*S,R)
    opposite=f.sub(f.add(R,v),w)
    base=f.add(R,f.pick(lo,winner))
    worst=3*R
    which=0
    for j in range(6):
        gap=f.sub(base,hi[j])
        if j in (4,5):
            gap=f.choose(f.eq(winner,9-j),opposite,gap)
        use=f.both(legal[j],f.either(f.lt(j,winner),f.lt(winner,j)),f.lt(gap,worst))
        which=f.choose(use,j,which)
        worst=f.choose(use,gap,worst)
    exact=f.either(f.lt(R,worst),f.both(f.eq(R,worst),f.lt(winner,which)))
    for i,x in enumerate((winner,second,f.choose(exact,1,0),which)):
        f.put(y,f.add(pos,4*i),x)
    for i,x in enumerate((f.sub(best,runner),scores[4],scores[5],worst)):
        f.save(y,f.add(pos,16+8*i),x)
    f.ret(0)
    f.end()


def entry(f):
    a=f.fn(NAMES[0],dict(g='readbuf',y='mutbuf'),write=True)
    a=f.guard(a,f.le(4+IH,f.size(a['g'])),1)
    n=f.div(f.sub(f.size(a['g']),4),IH)
    a['n']=n
    a=f.guard(a,f.both(f.eq(f.add(4,f.mul(n,IH)),f.size(a['g'])),
                       f.eq(f.mul(n,OH),f.size(a['y']))),1)
    a['e']=f.u32(a['g'],0)
    a=f.guard(a,f.le(a['e'],4*S),2)
    loop=dict(a,i=f.val(0))
    f.jump('loop',loop)
    a=f.mark('loop',loop)
    f.split(f.lt(a['i'],a['n']),'row',a,'done',{})
    a=f.mark('row',loop)
    pos=f.add(4,f.mul(a['i'],IH))
    for i,k in enumerate(('p','c','mask')):
        a[k]=f.u32(a['g'],f.add(pos,4*i))
    for i,k in enumerate(('q1','q2','q3')):
        a[k]=f.u64(a['g'],f.add(pos,12+8*i))
    a=f.guard(a,f.both(f.le(a['p'],S),f.le(a['c'],2*S)),3)
    a=f.guard(a,f.both(f.le(a['mask'],63),f.eq(f.band(a['mask'],TERMINAL),TERMINAL)),4)
    a=f.guard(a,f.both(*(f.le(a[k],2*F) for k in ('q1','q2','q3'))),5)
    f.call('select_row',a['y'],f.mul(a['i'],OH),a['p'],a['c'],a['e'],a['mask'],
           a['q1'],a['q2'],a['q3'])
    f.jump('loop',dict({k:a[k] for k in loop},i=f.add(a['i'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def generate():
    f=Assembly()
    for fn in (memory,terminal,select,entry):
        fn(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'head.hia'
    data=generate()
    if p.exists():
        if p.read_bytes()!=data:
            raise ValueError('source drift')
    else:
        p.write_bytes(data)
    print(len(data))
