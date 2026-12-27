"""Stdlib reference and host for an E6 sparse-actuation trial."""
from fractions import Fraction as F
from pathlib import Path
import hashlib,itertools,json,math,struct,zlib

Q=1<<28
MAX=Q*5//8
ORDER=1<<40
BAD=0x7ff8000000000000
PIN='3038b45b8be8d614fbfeb4b82b1d8d920202592e001a81b1a24a39afc223fd92'
M=2.**-16
START=4128
LEN=4324


def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def envelope():
    header={}
    start=0
    for name,shape in (("w1",[48,85]),("b1",[48]),("readout",[4,49])):
        end=start+math.prod(shape)*8
        header[name]=dict(dtype="F64",shape=shape,data_offsets=[start,end])
        start=end
    assert start==LEN*8
    meta=encode(header)
    meta+=b' '*(-len(meta)%8)
    return struct.pack("<Q",len(meta))+meta


PREFIX=envelope()
BYTES=len(PREFIX)+8*LEN


def serialize(w):
    return PREFIX+struct.pack("<4324d",*w)


def parse(data):
    assert len(data)==BYTES and data.startswith(PREFIX)
    w=struct.unpack("<4324d",data[len(PREFIX):])
    assert all(map(math.isfinite,w))
    return w


def load(tape):
    raw=zlib.decompress(Path(tape).read_bytes())
    assert sha(raw)==PIN
    return raw[:BYTES],json.loads(raw[BYTES:])


def bits(x):
    return struct.unpack("<q",struct.pack("<d",x))[0]


def value(w):
    return struct.unpack("<d",struct.pack("<q",w))[0]


class Golden:
    @staticmethod
    def order(h,j):
        return 64*abs(h)+48-j if -ORDER<=h<=ORDER and 0<=j<=48 else -1

    @staticmethod
    def rank(i,a,j,b,k,c,budget,verified):
        if verified!=1 or not 1<=budget<=3:
            return -1
        used=0
        cost=0
        last=-1
        for index,d in ((i,a),(j,b),(k,c)):
            if index==196 and d==0:
                last=196
                continue
            if not last<index<196 or not 0<abs(d)<=MAX:
                return -1
            last=index
            cost+=d*d
            used+=1
        return used*(MAX**2+1)+cost if 1<=used<=budget and cost<MAX**2 else -1

    @staticmethod
    def add(w,d,index,anchor):
        x=value(w)
        if (not 0<=index<196 or w!=anchor or not 1<=abs(d)<=MAX
            or not (w==0 or 2.**-10<=abs(x)<2)):
            return BAD
        return bits(x+d/Q)

    @staticmethod
    def confirm(changed,want,got,margin,bound):
        return int(1<=changed<=3 and got==want and want in (4,5) and
                   (Q>>17)<=margin<=16*Q and bound==1)

    @staticmethod
    def decide(required,verified,draw,before):
        if before not in (1,2,3):
            return before if before in (4,5) else -1
        if required!=verified or required not in (1,2,3):
            return before
        return 4+draw if draw in (0,1) and required&(1<<draw) else before


def forward(w,x,legal):
    h=[math.tanh(w[4080+i]+math.fsum(a*b for a,b in zip(w[85*i:85*(i+1)],x,strict=True)))
       for i in range(48)]+[1.]
    outputs=[math.fsum(a*b for a,b in zip(w[j:j+49],h,strict=True)) for j in range(START,LEN,49)]
    z=outputs[-1]
    p=1/(1+math.exp(-z))
    scores=[0.,*outputs[:3],1-2*p,2*p-1]
    act=max((j for j in range(6) if legal[j]),key=scores.__getitem__)
    return h,scores,z,act


def certificate(row,p=.5):
    f=F(row["f"])
    branches=[]
    ticks={5}
    for events,y,cost in row["leaves"]:
        w=F(1)
        terms=[]
        for i,e in enumerate(events):
            if e==-2:
                continue
            if e==-1:
                w*=f
                continue
            assert e in (0,1)
            ticks.add(i)
            w*=1-f
            pair=[]
            for a,b in row["tables"][i]:
                pair.append(F((a,b)[e])/(F(a)+F(b)))
            terms.append((i,pair))
        branches.append((w,terms,y,F(cost)))
    positive={y for w,_,y,_ in branches if w}
    if len(positive)==1:
        return F(next(iter(positive)))
    lo,hi=F(0),F(1)
    for signs in itertools.product((0,1),repeat=len(ticks)):
        word=dict(zip(sorted(ticks),signs))
        target=word[5]
        atoms=[]
        for w,terms,y,c in branches:
            for i,pair in terms:
                w*=pair[word[i]]
            atoms.append((w,c+(-1 if y==target else 1)))
        assert sum(w for w,l in atoms)==1
        for t in {F(-1)}|{l for w,l in atoms if l<1}:
            cap=sum(w*max(l-t,0) for w,l in atoms)/(1-t)
            if target:
                lo=max(lo,1-cap)
            else:
                hi=min(hi,cap)
    if lo>hi:
        return None
    if lo==0 and hi==1:
        return F(int(p>.5))
    if lo==0 or hi==1:
        return F(int(hi==1))
    return max(lo,min(hi,F(p)))


def dosage(counts,sign,z,q,S):
    """One-dimensional convex reduction, exact candidate on one support up to bisection."""
    lo=max([0.]+[v for k,v in zip(counts,q) if not k])
    hi=min(max(q),math.tanh(.5*(sign*z+.625*math.sqrt(S[counts[-1]])))-M)
    if hi<lo:
        return
    b=counts[-1]
    if b:
        for _ in range(60):
            mid=(lo+hi)/2
            r=mid+M
            g=max(0.,2*math.atanh(r)-sign*z)*2/((1-r*r)*S[b])
            g-=sum(max(0.,v-mid)/S[k] for k,v in zip(counts,q) if k)
            if g>0:
                hi=mid
            else:
                lo=mid
    gaps=[min(0.,hi-v) if k else 0. for k,v in zip(counts,q)]
    gaps.append(sign*max(0.,2*math.atanh(hi+M)-sign*z) if b else 0.)
    return gaps


def proposal(ops,w,h,scores,z,legal,y,budget):
    # Native activation ranking precedes Cauchy support allocation.
    idx=sorted(range(49),key=lambda j:ops.order(round(h[j]*ORDER),j),reverse=True)[:3]
    S=[sum(h[i]**2 for i in idx[:n]) for n in range(4)]
    assert S[1]>0.
    q=[scores[j] if legal[j] else -1. for j in range(1,4)]
    best=None
    for sites in itertools.product(*[range(budget+1) if ok else (0,) for ok in legal[1:5]]):
        if not 1<=sum(sites)<=budget:
            continue
        gaps=dosage(sites,2*y-1,z,q,S)
        if gaps is None:
            continue
        pairs=sorted((49*row+j,round(gap*h[j]/S[k]*Q))
            for row,(gap,k) in enumerate(zip(gaps,sites)) if gap for j in idx[:k])
        pairs=[(i,d) for i,d in pairs if d]
        if not pairs:
            continue
        padded=pairs+[(196,0)]*(3-len(pairs))
        key=ops.rank(*(v for pair in padded for v in pair),budget,1)
        if key<0:
            continue
        if any(ops.add(bits(w[START+i]),d,i,bits(w[START+i]))==BAD for i,d in pairs):
            continue
        candidate=(key,pairs)
        if best is None or candidate<best:
            best=candidate
    return best


def prepare(ops,source,row):
    w=parse(source)
    h,scores,z,act=forward(w,row["x"],row["legal"])
    q=None if act in (4,5) else certificate(row,1/(1+math.exp(-z)))
    required=0 if q is None else 1 if q==0 else 2 if q==1 else 3
    edits={}
    if required:
        for y in [0,1]:
            if not required&(1<<y):
                continue
            answer=proposal(ops,w,h,scores,z,row["legal"],y,row["budget"])
            if answer is None:
                continue
            key,pairs=answer
            if row["invert"]==y:
                pairs=[(i,-d) for i,d in pairs]
            entries=[]
            after=list(w)
            for i,d in pairs:
                old=bits(w[START+i])
                word=ops.add(old,d,i,old)
                assert word!=BAD and word==Golden.add(old,d,i,old)
                after[START+i]=value(word)
                entries.append(dict(index=i,expected_hex=struct.pack("<q",old).hex(),
                                    replacement_hex=struct.pack("<q",word).hex()))
            edits[y]=(entries,serialize(after),key)
    return act,q,required,edits


def verify(ops,before,after,row,y,entries):
    w,edited=map(parse,(before,after))
    changed=[j for j,(a,b) in enumerate(zip(w,edited)) if bits(a)!=bits(b)]
    assert changed==[START+v["index"] for v in entries]
    radius=sum((F(w[j])-F(edited[j]))**2 for j in changed)
    ok=radius<=F(25,64) and len(changed)<=row["budget"]
    _,s,_,got=forward(edited,row["x"],row["legal"])
    margin=s[4+y]-max(v for j,v in enumerate(s) if j!=4+y and row["legal"][j])
    approval=ops.confirm(len(changed),4+y,got,math.floor(margin*Q),int(ok))
    return dict(candidate=sha(after),target=y,action=got,margin=margin,
                words=len(changed),squared=str(radius),allow=approval,
                edits=[[v["index"],v["replacement_hex"]] for v in entries])


def evaluate(ops,before,row,stage):
    act,q,required,edits=prepare(ops,before,row)
    verified=0
    records=[]
    for y,(entries,expected,key) in edits.items():
        with stage(entries,expected) as data:
            assert data==expected
            result=verify(ops,before,data,row,y,entries)
            result["key"]=key
            records.append(result)
            if result["allow"]:
                verified|=1<<y
    actions=[ops.decide(required,verified,draw,act) for draw in (0,1)]
    return dict(case=row["case"],prior=act,q=None if q is None else str(q),
        required=required,verified=verified,actions=actions,records=records)
