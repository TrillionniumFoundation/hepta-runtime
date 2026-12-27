"""Pure stdlib TR04 arithmetic contracts and orchestration. No target table input."""
import math,struct,json,zlib,hashlib,itertools
from pathlib import Path

Q=2**29
B=2**20
T=B*B+512*B
DELTA=B//128
MAX=144*B*B
KEY=16384
UNIT=2**51
BAD=-2**60
MONEY=8*16*20*B*B
UNSAFE=16*B+1
DIMS=(8,14)
SEEDS=range(192,204)
ACTIONS=(0,1)
HERE=Path(__file__).resolve().parent
PIN='87d9078662c27a604b851f206c42499ae7df2bacaa0a963f875b22a9d1928efe'


def encode(x):
    return json.dumps(x,separators=(',',':'),sort_keys=True,allow_nan=False).encode()


def sha(x):
    return hashlib.sha256(x).hexdigest()


def bits(f):
    return struct.unpack('<I',struct.pack('<f',f))[0]


class Reference:
    @staticmethod
    def step(high,*items):
        p,v=items[:8],items[8:]
        if not (high in (0,1) and min(p+v)>=0 and max(p)<=Q+1 and max(v)<=2*Q
                and Q-8<=sum(p)<=Q+8):
            return -1
        k=(sum(a*b for a,b in zip(p,v,strict=True))+(Q-1)*high)//Q
        return k if k<=2*Q else -1

    @staticmethod
    def sign(a,b,c,d):
        if not (0<=a<=b<=2*Q and 0<=c<=d<=2*Q):
            return 0
        return int(c>b)-int(a>d)

    @staticmethod
    def pre(q,x,*slots):
        if not (0<=q<8 and abs(x)<=8*B and max(map(abs,slots))<=4*B):
            return BAD
        return x+sum(slots[2*j+((q>>(2-j))&1)] for j in range(3))

    @staticmethod
    def coefficient(s,a,b):
        if abs(s)!=1 or max(abs(a),abs(b))>4*B:
            return BAD
        return s*(b-a)

    @staticmethod
    def margin(*terms):
        c,z=terms[:8],terms[8:]
        if max(map(abs,c))>8*B or max(map(abs,z))>20*B:
            return BAD
        return sum(x*max(y,0) for x,y in zip(c,z,strict=True))

    @staticmethod
    def bound(c,old,z,total):
        if abs(c)>8*B or abs(old)>4*B or abs(z)>16*B or abs(total)>MONEY:
            return UNSAFE
        need=T-total+c*max(z,0)
        if c>0:
            return max(0,8*B+old-z+(need+c-1)//c) if need>0 else 0
        if need>0:
            return UNSAFE
        if c==0:
            return 0
        return max(0,8*B-old+z-(-need)//(-c))

    @staticmethod
    def choose(j,c,old,*items):
        zs,v=items[:8],items[8:]
        if not (0<=j<8 and abs(c)<=8*B and abs(old)<=4*B and
                max(map(abs,zs))<=16*B and max(map(abs,v))<=MONEY):
            return -1
        if min(v)>=T:
            return 0
        bound=max(Reference.bound(c,old,z,t) for z,t in zip(zs,v,strict=True))
        oriented=(bound+DELTA-1)//DELTA-1024
        grid=oriented if c>0 else -oriented
        if not -1024<=grid<1024:
            return -1
        cost=(grid*DELTA-old)**2
        return cost*KEY+j*2048+grid+1025

    @staticmethod
    def elect_row(a,b):
        return min((x for x in (a,b) if 0<=x<=(MAX+1)*KEY),default=-1)

    @staticmethod
    def fuse(shift,*keys):
        if abs(shift)>8*B or not 0<=min(keys)<=max(keys)<=(MAX+1)*KEY:
            return -1
        costs=sum((k-1)//KEY for k in keys if k)+shift*shift
        count=sum(k!=0 for k in keys)+int(shift!=0)
        return UNIT*count+costs

    @staticmethod
    def elect(current,previous,budget,criterion):
        if not 0<=budget<=9 or criterion not in (0,1):
            return -1
        options=[]
        for x in (previous,current):
            n,total=divmod(x,UNIT)
            if 0<=n<=budget and total<=n*MAX:
                options.append(x)
        return min(options,key=lambda u:(u%UNIT,u//UNIT) if criterion else (u,),default=-1)

    @staticmethod
    def word(i,planned,grid,parent,current,reason):
        if (not 0<=i<128 or i!=planned or not -1024<=grid<1024 or not 0<=reason<=8
            or not 0<=parent<2**32 or parent%(2**31)>bits(8.)
            or (i>=112 and abs(grid) not in (128,256,512)) or (i<112 and i%14>=8)):
            return -1
        fresh=bits(grid/128.)
        if fresh==parent:
            return -1
        if not reason:
            return fresh if parent==current else -1
        return parent if current==fresh else -1

    @staticmethod
    def reject(margin,mismatch,count,planned,budget):
        return (int(not T<=margin<=MONEY)+2*int(mismatch!=0)
                +4*int(not (0<=planned==count<=budget<=9)))


def targets(ops,p,r,h=4):
    bounds=[]
    for high in (0,1):
        convert=math.ceil if high else math.floor
        coeff=[tuple(convert(v*Q) for v in p[j:j+8]) for j in range(0,64,8)]
        layer=[[convert(v*Q) for v in r[a::2]] for a in range(2)]
        for _ in range(h-1):
            layer=[[ops.step(high,*row,*col) for row in coeff] for col in layer]
            if min(map(min,layer))<0:
                return
        bounds.append(layer)
    goal=[ops.sign(bounds[0][0][x],bounds[1][0][x],bounds[0][1][x],bounds[1][1][x])
          for x in range(8)]
    if 0 not in goal:
        return goal


def safefile(network):
    assert len(network)==512
    return PREFIX+network


header=encode({'delayed':dict(dtype='F32',shape=[128],data_offsets=[0,512])})
header+=b' '*(-len(header)%8)
PREFIX=struct.pack('<Q',len(header))+header


def parse(blob):
    if not blob.startswith(PREFIX) or len(blob)!=len(PREFIX)+512:
        raise ValueError('unexpected checkpoint')
    w=struct.unpack('<128f',blob[-512:])
    if not all(math.isfinite(v) and abs(v)<=(8 if i<112 and i%14<8 else 4) for i,v in enumerate(w)):
        raise ValueError('parameter out of range')
    return tuple(round(v*B) for v in w)


def loads(raw):
    assert sha(raw)==PIN and len(raw)==1152*len(SEEDS)
    for k,seed in enumerate(SEEDS):
        start=k*1152
        blob=safefile(raw[start:start+512])
        pr=struct.unpack('<80d',raw[start+512:start+1152])
        p,r=pr[:64],pr[64:]
        assert all(0<=x<=1 for x in pr)
        assert all(abs(sum(p[i:i+8])-1)<1.e-12 for i in range(0,64,8))
        yield seed,blob,p,r


def inputs(ops,w):
    return [[[ops.pre(q,w[14*j+x],*w[14*j+8:14*j+14]) for j in range(8)]
             for q in range(8)] for x in range(8)]


def logits(ops,pending,decoder,goal):
    for state,s in enumerate(goal):
        c=[ops.coefficient(s,a,b) for a,b in zip(decoder[:8],decoder[8:],strict=True)]
        pre=pending[state]
        yield c,pre,[ops.margin(*c,*z) for z in pre]


def lowest(ops,blob,goal):
    w=parse(blob)
    return min(min(v) for _,_,v in logits(ops,inputs(ops,w),w[112:],goal))


def catalogue():
    yield None,0
    for a in range(16):
        for grid in (-512,-256,-128,128,256,512):
            yield a,grid


def unpack(plan):
    if plan is None:
        return []
    index,level,keys=plan
    edits=[]
    for x,k in enumerate(keys):
        if k>0:
            j,slot=divmod((k-1)%KEY,2048)
            edits.append((j*14+x,slot-1024))
    if index is not None:
        edits.append((index+112,level))
    return sorted(edits)


def plan(ops,blob,goal,budget=9):
    if goal is None:
        return {}
    w=parse(blob)
    pre=inputs(ops,w)
    if lowest(ops,blob,goal)>=T:
        return {key:(0,[]) for key in ('words','norm','frozen')}
    if max(map(abs,w))>4*B:
        return {}
    choices={}
    for index,level in catalogue():
        d=list(w[112:])
        shift=0
        if index is not None:
            shift=level*DELTA-d[index]
            if not shift:
                continue
            d[index]=level*DELTA
        keys=[]
        for x,(coeff,z,vals) in enumerate(logits(ops,pre,d,goal)):
            best=ops.choose(0,coeff[0],w[x],*(q[0] for q in z),*vals)
            for j in range(1,8):
                if best==0:
                    break
                other=ops.choose(j,coeff[j],w[14*j+x],*(q[j] for q in z),*vals)
                best=ops.elect_row(other,best)
            keys.append(best)
        packed=ops.fuse(shift,*keys)
        for mode,criterion in (('words',0),('norm',1),('frozen',0)):
            if mode=='frozen' and index is not None:
                continue
            previous=choices.get(mode,(-1,None))[0]
            winner=ops.elect(packed,previous,budget,criterion)
            if winner!=-1 and winner!=previous:
                edits=unpack((index,level,keys))
                assert len(edits)==winner//UNIT
                choices[mode]=(winner,edits)
    return choices


def materialize(ops,source,edits,reason=0,readback=None):
    words=struct.unpack('<128I',source[-512:])
    observed=struct.unpack('<128I',(readback or source)[-512:])
    out=list(observed)
    entries=[]
    for i,g in edits:
        val=ops.word(i,i,g,words[i],observed[i],reason)
        if val<0:
            raise ArithmeticError('word refused')
        out[i]=val
        entries.append(dict(index=i,expected_hex=struct.pack('<I',observed[i]).hex(),
                            replacement_hex=struct.pack('<I',val).hex()))
    return safefile(struct.pack('<128I',*out)),entries


def certify(ops,source,readback,proposal,goal,budget):
    predicted,_=materialize(ops,source,proposal)
    count=sum(a!=b for a,b in zip(struct.unpack('<128I',source[-512:]),
                                  struct.unpack('<128I',readback[-512:]),strict=True))
    low=lowest(ops,readback,goal)
    reason=ops.reject(low,int(predicted!=readback),count,len(proposal),budget)
    return low,reason
