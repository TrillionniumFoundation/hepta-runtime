"""Integer-only certificates for four affine readouts and six masked actions."""
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
import json

ROOT=Path(__file__).resolve().parent
MAX=1<<20
D=49
N=50
S=1<<44
K=1<<62
M=(1<<52)-1
ONE=1023<<52
LIMIT=2048
W=4*N*8
ROW=N*8+2
OBS=40
OUT=164
NAMES=('verify_actions',)
U='usize'


@dataclass(frozen=True)
class V:
    name:str
    kind:str


class Assembly:
    def __init__(self):
        self.lines=['hia-asm.v1 hepta.hia.program.v8 action_guard']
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
    def absbits(self,g,pos):return self.call('mag',g,self.val(pos),t=U)
    def neg(self,g,pos):return self.le(128,self.byte(g,self.add(pos,7)))
    def store(self,g,pos,x):self.call('store',g,self.val(pos),self.val(x))
    def load(self,g,pos):return self.absbits(g,pos)
    def maximum(self,x,y):return self.choose(self.lt(x,y),y,x)
    def minimum(self,x,y):return self.choose(self.lt(x,y),x,y)
    def centered(self,x):return self.sub(self.maximum(x,K),self.minimum(x,K))
    def powmul(self,x,y,b):
        # Top two base-2^b limbs of an unsigned product, with low carry.
        lo=(1<<b)-1
        x0,x1=self.band(x,lo),self.shr(x,b)
        y0,y1=self.band(y,lo),self.shr(y,b)
        p=self.add(self.add(self.mul(x0,y1),self.mul(x1,y0)),self.shr(self.mul(x0,y0),b))
        hi=self.add(self.mul(x1,y1),self.shr(p,b))
        return hi,self.band(p,lo)
    def fixed(self,x,y):
        return self.powmul(x,y,22)[0]
    def status(self,x):return self.eq(self.cast(x),0)
    def action(self,out,offset,j):
        pos=self.add(self.add(offset,64),self.mul(j,16))
        return self.load(out,pos),self.load(out,self.add(pos,8))


def memory(f):
    a=f.fn('mag',dict(g='readbuf',pos=U),out=U)
    pieces=[f.byte(a['g'],f.add(a['pos'],j)) for j in range(8)]
    pieces[-1]=f.band(pieces[-1],127)
    f.ret(reduce(f.add,(f.shl(x,8*i) for i,x in enumerate(pieces))))
    f.end()
    a=f.fn('store',dict(g='mutbuf',pos=U,x=U),write=True)
    for i in range(8):
        f.write(a['g'],f.add(a['pos'],i),f.shr(a['x'],8*i))
    f.ret(0)
    f.end()


def multiply(f):
    a=f.fn('multiply',dict(x=U,y=U),out=U)
    x,y=a['x'],a['y']
    ex,ey=f.shr(x,52),f.shr(y,52)
    # If either is subnormal the shift discards the entire product.
    shift=f.minimum(58,f.sub(2058,f.add(ex,ey)))
    high,mid=f.powmul(f.bor(f.band(x,M),1<<52),f.bor(f.band(y,M),1<<52),26)
    floor48=f.bor(f.shl(high,4),f.shr(mid,22))
    f.ret(f.shr(floor48,shift))
    f.end()


def dot(f):
    a=f.fn('dot',dict(w='readbuf',x='readbuf',y='mutbuf',wi=U,xi=U,yi=U),write=True)
    state=dict(a,j=f.val(0),pos=f.val(0),neg=f.val(0))
    f.jump('loop',state)
    a=f.mark('loop',state)
    f.split(f.lt(a['j'],N),'term',a,'finish',a)
    a=f.mark('term',state)
    offset=f.mul(a['j'],8)
    a['p']=f.add(a['wi'],offset)
    a['q']=f.add(a['xi'],offset)
    a['u']=f.absbits(a['w'],a['p'])
    a['v']=f.absbits(a['x'],a['q'])
    a=f.guard(a,f.both(f.le(a['u'],1033<<52),f.le(a['v'],1025<<52)),1)
    same=f.eq(f.choose(f.neg(a['w'],a['p']),1,0),f.choose(f.neg(a['x'],a['q']),1,0))
    amount=f.call('multiply',a['u'],a['v'],t=U)
    old={k:a[k] for k in state}
    f.jump('loop',dict(old,j=f.add(a['j'],1),pos=f.add(a['pos'],f.choose(same,amount,0)),
                      neg=f.add(a['neg'],f.choose(same,0,amount))))
    a=f.mark('finish',state)
    middle=f.sub(f.add(K,a['pos']),a['neg'])
    radius=f.add(53,f.shr(f.add(a['pos'],a['neg']),47))
    f.store(a['y'],a['yi'],f.sub(middle,radius))
    f.store(a['y'],f.add(a['yi'],8),f.add(middle,radius))
    f.ret(0)
    f.end()


def sigmoid(f):
    a=f.fn('sigmoid',dict(x=U),out=U)
    # Signed input is offset by K, signed output by S.
    y=f.shr(f.minimum(f.centered(a['x']),32*S),5)
    terms=dict(x=a['x'],y=y,j=f.val(16),p=f.val(S))
    f.jump('taylor',terms)
    a=f.mark('taylor',terms)
    squared=dict(x=a['x'],p=a['p'],j=f.val(5))
    f.split(f.lt(0,a['j']),'decrease',a,'squares',squared)
    a=f.mark('decrease',terms)
    prod=f.fixed(a['p'],a['y'])
    f.jump('taylor',dict(a,j=f.sub(a['j'],1),p=f.sub(S,f.div(prod,a['j']))))
    a=f.mark('squares',squared)
    division=dict(x=a['x'],den=f.add(S,a['p']),rem=f.sub(S,a['p']),q=f.val(0),i=f.val(44))
    f.split(f.lt(0,a['j']),'square',a,'divide',division)
    a=f.mark('square',squared)
    f.jump('squares',dict(a,j=f.sub(a['j'],1),p=f.fixed(a['p'],a['p'])))
    a=f.mark('divide',division)
    f.split(f.lt(0,a['i']),'bit',a,'finish',a)
    a=f.mark('bit',division)
    d=f.mul(2,a['rem'])
    include=f.le(a['den'],d)
    rem=f.sub(d,f.choose(include,a['den'],0))
    q=f.add(f.mul(a['q'],2),f.choose(include,1,0))
    f.jump('divide',dict(a,i=f.sub(a['i'],1),q=q,rem=rem))
    a=f.mark('finish',division)
    f.ret(f.choose(f.lt(a['x'],K),f.sub(S,a['q']),f.add(S,a['q'])))
    f.end()


def observation(f):
    a=f.fn('inside',dict(z='readbuf',y='readbuf',zi=U,yi=U))
    state=dict(a,j=f.val(0))
    f.jump('loop',state)
    a=f.mark('loop',state)
    f.split(f.lt(a['j'],5),'value',a,'done',{})
    a=f.mark('value',state)
    a['at']=f.add(a['zi'],f.mul(a['j'],8))
    a['raw']=f.absbits(a['z'],a['at'])
    a=f.guard(a,f.lt(a['raw'],1041<<52),1)
    exp=f.shr(a['raw'],52)
    mant=f.band(a['raw'],M)
    significand=f.choose(f.eq(exp,0),mant,f.add(1<<52,mant))
    # floor and ceiling of S * abs(binary64), preserving subnormal stickiness.
    left=f.sub(f.maximum(1031,exp),1031)
    right=f.minimum(53,f.sub(1031,f.minimum(1031,exp)))
    full=f.shl(significand,left)
    low=f.shr(full,right)
    high=f.add(low,f.choose(f.eq(full,f.shl(low,right)),0,1))
    negative=f.neg(a['z'],a['at'])
    lo=f.choose(negative,f.sub(K,high),f.add(K,low))
    hi=f.choose(negative,f.sub(K,low),f.add(K,high))
    pos=f.add(a['yi'],f.choose(f.lt(a['j'],4),f.mul(a['j'],16),144))
    inside=f.both(f.le(f.load(a['y'],pos),lo),f.le(hi,f.load(a['y'],f.add(pos,8))))
    a=f.guard(a,inside,2)
    f.jump('loop',dict({k:a[k] for k in state},j=f.add(a['j'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def classify(f):
    a=f.fn('classify',dict(y='mutbuf',yi=U,mask=U,target=U),write=True)
    state=dict(a,i=f.val(0),maxlo=f.val(0),maxhi=f.val(0),rival=f.val(255))
    f.jump('scan',state)
    a=f.mark('scan',state)
    f.split(f.lt(a['i'],6),'test',a,'decide',a)
    a=f.mark('test',state)
    legal=f.eq(f.band(f.shr(a['mask'],a['i']),1),1)
    skip=f.eq(a['i'],a['target'])
    f.split(f.both(legal,f.eq(f.choose(skip,1,0),0)),'update',a,'scan',dict(a,i=f.add(a['i'],1)))
    a=f.mark('update',state)
    low,high=f.action(a['y'],a['yi'],a['i'])
    rival=f.choose(f.lt(a['maxhi'],high),a['i'],a['rival'])
    f.jump('scan',dict(a,i=f.add(a['i'],1),rival=rival,maxlo=f.maximum(low,a['maxlo']),
                       maxhi=f.maximum(high,a['maxhi'])))
    a=f.mark('decide',state)
    low,high=f.action(a['y'],a['yi'],a['target'])
    result=f.choose(f.lt(a['maxhi'],low),1,f.choose(f.lt(high,a['maxlo']),2,3))
    for j,v in enumerate([result,a['rival'],a['mask'],a['target']]):
        f.write(a['y'],f.add(a['yi'],160+j),v)
    f.ret(0)
    f.end()


def readout(f):
    a=f.fn('readout',dict(w='readbuf',x='readbuf',y='mutbuf',xi=U,yi=U),write=True)
    pos=f.add(a['xi'],D*8)
    one=f.both(f.eq(f.absbits(a['x'],pos),ONE),f.lt(f.byte(a['x'],f.add(pos,7)),128))
    a=f.guard(a,one,1)
    a['mask']=f.byte(a['x'],f.add(a['xi'],N*8))
    a['target']=f.byte(a['x'],f.add(a['xi'],N*8+1))
    a=f.guard(a,f.both(f.lt(0,a['mask']),f.lt(a['mask'],64),f.lt(a['target'],6)),2)
    a=f.guard(a,f.eq(f.band(f.shr(a['mask'],a['target']),1),1),3)
    state=dict(a,j=f.val(0))
    f.jump('affine',state)
    a=f.mark('affine',state)
    f.split(f.lt(a['j'],4),'dot',a,'collect',a)
    a=f.mark('dot',state)
    pos=f.add(a['yi'],f.mul(a['j'],16))
    rc=f.call('dot',a['w'],a['x'],a['y'],f.mul(a['j'],N*8),a['xi'],pos)
    a=f.guard(a,f.status(rc),4)
    f.jump('affine',dict(a,j=f.add(a['j'],1)))
    a=f.mark('collect',state)
    y,p=a['y'],a['yi']
    f.store(y,f.add(p,64),K)
    f.store(y,f.add(p,72),K)
    f.op('buffer.move_within',y,f.add(p,80),p,f.val(48),t=None)
    lo=f.call('sigmoid',f.load(y,f.add(p,48)),t=U)
    hi=f.call('sigmoid',f.load(y,f.add(p,56)),t=U)
    # No signed overflow or approximation-dependent branch in outward padding.
    f.store(y,f.add(p,128),f.sub(K+S-512,hi))
    f.store(y,f.add(p,136),f.sub(K+S+512,lo))
    f.store(y,f.add(p,144),f.add(K-S-512,lo))
    f.store(y,f.add(p,152),f.add(K-S+512,hi))
    f.ret(f.call('classify',y,p,a['mask'],a['target']))
    f.end()


def verify(f):
    a=f.fn(NAMES[0],dict(w='readbuf',x='readbuf',z='readbuf',n=U,y='mutbuf'),write=True)
    a=f.guard(a,f.both(f.le(1,a['n']),f.le(a['n'],LIMIT)),1)
    a=f.guard(a,f.both(f.eq(f.size(a['w']),W),f.eq(f.size(a['x']),f.mul(a['n'],ROW)),
              f.eq(f.size(a['y']),f.mul(a['n'],OUT)),
              f.either(f.eq(f.size(a['z']),0),f.eq(f.size(a['z']),f.mul(a['n'],OBS)))),2)
    state=dict(a,i=f.val(0))
    f.jump('loop',state)
    a=f.mark('loop',state)
    f.split(f.lt(a['i'],a['n']),'invoke',a,'done',{})
    a=f.mark('invoke',state)
    rc=f.call('readout',a['w'],a['x'],a['y'],f.mul(a['i'],ROW),f.mul(a['i'],OUT))
    a=f.guard(a,f.status(rc),3)
    f.split(f.eq(f.size(a['z']),0),'next',a,'actual',a)
    a=f.mark('actual',state)
    rc=f.call('inside',a['z'],a['y'],f.mul(a['i'],OBS),f.mul(a['i'],OUT))
    a=f.guard(a,f.status(rc),4)
    f.jump('next',a)
    a=f.mark('next',state)
    f.jump('loop',dict(a,i=f.add(a['i'],1)))
    f.mark('done',{})
    f.ret(0)
    f.end()


def generate():
    f=Assembly()
    for fn in (memory,multiply,dot,sigmoid,observation,classify,readout,verify):
        fn(f)
    return ('\n'.join(f.lines)+'\n').encode()


if __name__=='__main__':
    p=ROOT/'action.hia'
    data=generate()
    if p.exists():
        if p.read_bytes()!=data:
            raise ValueError('source drift')
    else:
        p.write_bytes(data)
    print(len(data))
