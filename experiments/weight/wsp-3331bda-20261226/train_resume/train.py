"""One pending microbatch, deterministic serial Adam, five checkpoint objects."""
from pathlib import Path
from typing import NamedTuple
import hashlib,json,struct,zlib,math

HERE=Path(__file__).resolve().parent
PIN='25272b657da8f6331ab23d794b8dae726fc76ac07f46ea6925dab64d18953486'
ROLES=('decoder','first','second','pending','clock')
SIZE=(32,32,32,32,7)
Q=2**22
P=2147483647
BAD=0x7ff8000000000000
VERSION='tr02-serial-1'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(a):
    return json.dumps(a,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def bits(x):
    return struct.unpack('<q',struct.pack('<d',x))[0]


def sample(packet,seed):
    assert sha(packet)==PIN and 244<=seed<=259
    data=struct.unpack_from('<64f',packet,256*(seed-244))
    assert all(0<=v<=1 for v in data[:32])
    return data[:32],data[32:]


class State(NamedTuple):
    w:tuple
    m:tuple
    v:tuple
    g:tuple
    clock:tuple


def prefix(i):
    head=encode({ROLES[i]:dict(dtype='F64',shape=[SIZE[i]],data_offsets=[0,SIZE[i]*8])})
    head+=b' '*(-len(head)%8)
    return struct.pack('<Q',len(head))+head


HEADERS=tuple(map(prefix,range(5)))


def pack(s):
    return tuple(header+struct.pack('<%dd'%n,*values)
                 for header,n,values in zip(HEADERS,SIZE,s,strict=True))


def unpack(files):
    arrays=[]
    for i,b in enumerate(files):
        if not b.startswith(HEADERS[i]) or len(b)!=len(HEADERS[i])+8*SIZE[i]:
            raise ValueError('role, size or dtype mismatch')
        row=struct.unpack('<%dd'%SIZE[i],b[len(HEADERS[i]):])
        if not all(math.isfinite(v) for v in row):
            raise ValueError('invalid training value')
        arrays.append(row)
    s=State(*arrays)
    if min(s.v)<0 or any(int(q)!=q for j,q in enumerate(s.clock) if j!=1):
        raise ValueError('corrupt moment or control')
    return s._replace(clock=tuple(int(q) if j!=1 else q for j,q in enumerate(s.clock)))


def seal(seed,objects):
    return sha(encode([VERSION,PIN,seed,[(name,sha(data)) for name,data in zip(ROLES,objects,strict=True)]]))


def identity(seed,s):
    return seal(seed,pack(s))


class Ref:
    @staticmethod
    def draw(x):
        return 48271*x%P if 0<x<P else -1

    @staticmethod
    def amplitude(x):
        return 5+x//(2**29) if 0<x<P else -1

    @staticmethod
    def clock(t,lr,cursor,rng,correct,index,a,n):
        return int(0<=t<=128 and lr==(1018-t//4)*2**52 and cursor==(2*t+1)%8
                   and 0<rng==correct<P and index==(2*t)%8 and a==5+rng//(2**29) and n==1)

    @staticmethod
    def choose(j,score,previous):
        if not 0<=j<32 or not 0<=score<=2**54 or not 0<=previous<2**61:
            return -1
        return max(previous,64*score+32-j)

    @staticmethod
    def moments(g,m,v,after_m,after_v):
        return int(max(abs(g),abs(m),abs(after_m))<=8*Q and min(v,after_v)>=0 and max(v,after_v)<=64*Q
                   and abs(8*after_m-7*m-g)<=9 and abs((32*after_v-31*v)*Q-g*g)<=64*Q)

    @staticmethod
    def word(role,j,before,current,proposal,inverse):
        if (not 0<=role<5 or not 0<=j<SIZE[role] or inverse not in (0,1)
            or any((u&0x7fffffffffffffff)>bits(float(2**31)) for u in (before,proposal))
            or (role in (2,4) and min(before,proposal)<0)):
            return BAD
        want,answer=(proposal,before) if inverse else (before,proposal)
        return answer if current==want else BAD

    @staticmethod
    def binding(slot,previous,correct):
        if not 0<=slot<5 or not 0<=previous<(1<<slot) or correct not in (0,1):
            return -1
        return previous+(correct<<slot)

    @staticmethod
    def gate(mask,parent,clock,moment,replay,quality,manifest):
        return int(mask!=31)+sum(1<<(j+1) for j,v in enumerate(
            (parent,clock,moment,replay,quality,manifest)) if v!=1)

    @staticmethod
    def reader(head,mask,parent):
        if parent!=1 or not 0<=mask<128:
            return -1
        return int(head==1 and mask==0)


def seed_state(seed):
    return 103721+seed*197


def stream(ops,seed,count):
    s=seed_state(seed)
    for _ in range(count):
        s=ops.draw(s)
        assert 0<s<P
    return s


def valid_clock(ops,seed,s):
    t,lr,cursor,rng,index,a,n=s.clock
    if not 0<=t<=128:
        return False
    return bool(ops.clock(t,bits(lr),cursor,rng,stream(ops,seed,2*t+1),index,a,n))


def residual(e,w,k):
    return tuple(math.fsum(w[4*i+j]*e[8*j+k] for j in range(4))-int(k==i) for i in range(8))


def gradient(e,w,k,code):
    """Gradient of half squared loss at the scaled identity probe."""
    z=residual(e,w,k)
    u=(code/8)**2
    return tuple(u*z[i]*e[8*j+k] for i in range(8) for j in range(4))


def loss(e,w):
    return math.fsum(x*x for k in range(8) for x in residual(e,w,k))


def initial(ops,e,w,seed):
    rng=ops.draw(seed_state(seed))
    a=ops.amplitude(rng)
    return State(w,(0.,)*32,(0.,)*32,gradient(e,w,0,a),(0,1/32,1,rng,0,a,1))


def step(ops,e,s):
    """Finish one Adam update and acquire the next pending microbatch."""
    t,lr,cursor,rng,index,a,n=s.clock
    assert 0<=t<128 and 0<=cursor<8 and n==1
    rng=ops.draw(rng)
    amp=ops.amplitude(rng)
    grad=gradient(e,s.w,cursor,amp)
    g=tuple((x+y)*.5 for x,y in zip(s.g,grad,strict=True))
    m=tuple(.875*x+.125*y for x,y in zip(s.m,g,strict=True))
    v=tuple(.96875*x+.03125*y*y for x,y in zip(s.v,g,strict=True))
    t+=1
    den1=1-7**t/8**t
    den2=1-31**t/32**t
    w=tuple(x-lr*(y/den1)/(math.sqrt(z/den2)+2.**-20) for x,y,z in zip(s.w,m,v,strict=True))
    lr=lr/2 if t%4==0 else lr
    next_key=(cursor+1)%8
    rng=ops.draw(rng)
    next_a=ops.amplitude(rng)
    new=State(w,m,v,gradient(e,w,next_key,next_a),(t,lr,(next_key+1)%8,rng,next_key,next_a,1))
    return new,g


def good_moments(ops,prior,current,g):
    return all(ops.moments(*(round(v*Q) for v in args))==1
               for args in zip(g,prior.m,prior.v,current.m,current.v,strict=True))


def parent(ops,e,w,seed):
    s=initial(ops,e,w,seed)
    for _ in range(7):
        after,g=step(ops,e,s)
        assert good_moments(ops,s,after,g)
        s=after
    assert valid_clock(ops,seed,s)
    return s


def replace(values,j,x):
    return values[:j]+(x,)+values[j+1:]


def choose(ops,e,w):
    grads=[gradient(e,w,k,8) for k in range(8)]
    norms=[math.fsum(x*x for x in e[j*8:j*8+8]) for j in range(4)]
    top=0
    alternatives=[]
    for i in range(32):
        g=math.fsum(z[i] for z in grads)
        denom=norms[i%4]
        improvement=g*g/denom
        top=ops.choose(i,math.floor(improvement*2**40),top)
        if top<=0:
            raise ArithmeticError('unverified direction')
        alternatives.append((-g/denom,improvement))
    slot=32-top%64
    return slot,*alternatives[slot]


def edit(ops,e,a,kind='repair'):
    j,u,gain=choose(ops,e,a.w)
    w=replace(a.w,j,a.w[j]+(-u if kind=='reverse' else u))
    m,v=(a.m,a.v) if kind=='keep' else (replace(a.m,j,0.),replace(a.v,j,0.))
    g=gradient(e,w,a.clock[4],a.clock[5])
    if kind=='stale':
        g=a.g
    if kind=='zero':
        g=(0.,)*32
    return State(w,m,v,g,a.clock)


def run(ops,e,a,kind='repair'):
    x=edit(ops,e,a,kind)
    b,g=step(ops,e,x)
    c,_=step(ops,e,b)
    return x,b,c,g


def quality(ops,e,a,b,c):
    base,_=step(ops,e,a)
    later,_=step(ops,e,base)
    return loss(e,b.w)<loss(e,base.w) and loss(e,c.w)<loss(e,later.w)


def actual(ops,e,a,kind):
    _,b,_,_=run(ops,e,a,'reverse' if kind=='reverse' else 'repair')
    if kind=='wrong_m':
        return b._replace(m=replace(b.m,0,a.m[0]))
    if kind=='wrong_rng':
        return b._replace(clock=replace(b.clock,3,b.clock[3]+1))
    return b


def audit(ops,e,seed,a,objects,kind,manifest,ok_parent):
    """The trusted regeneration path does not consume candidate-derived target bytes."""
    x,b,c,g=run(ops,e,a,'reverse' if kind=='reverse' else 'repair')
    expected=pack(b)
    mask=0
    for j in range(5):
        mask=ops.binding(j,mask,int(len(objects)>j and objects[j]==expected[j]))
    try:
        state=unpack(objects)
        after,_=step(ops,e,state)
        clock=valid_clock(ops,seed,state)
        moments=good_moments(ops,x,state,g)
        event=pack(after)==pack(c)
        gain=quality(ops,e,a,state,after)
        weight=pack(after)[0]==pack(c)[0]
    except (ValueError,AssertionError,ArithmeticError,TypeError,IndexError,OverflowError):
        clock=moments=event=gain=weight=False
    status=ops.gate(mask,int(ok_parent),int(clock),int(moments),int(event),int(gain),int(manifest))
    return dict(mask=mask,clock=clock,moments=moments,replay=event,quality=gain,next_weight=weight,
                manifest=bool(manifest),reason=status)
