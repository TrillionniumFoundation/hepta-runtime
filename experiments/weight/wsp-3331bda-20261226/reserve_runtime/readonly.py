"""Read-only activation, exact active bounds and observable channel encoder."""
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
import sys,struct,math,json,itertools,zlib
HERE=Path(__file__).resolve().parent
sys.path.insert(1,str(HERE.parent/"sparse_runtime"))
import oracle as old
from oracle import bits,value,sha,encode,START

Q=1<<29
S=1<<26
R=.625*(1-2.**-36)
U=math.sqrt((R*R-2*.025**2)/(3+2*.8**2))
D=[0]+[math.floor(R*math.sqrt(j/5)*S)-1 for j in (1,2,3,5,4)]
SHELL=[(0,0,4),(4,0,0),(2,0,3),(3,0,2),(3,2,0),(1,1,3),(2,1,2),(2,2,1),(3,1,1),(5,0,1)]
EXTRA="3110b4976fbda2d7c0ba07b8b6e57f9bb2e63d6ecb60cff7a92cc1444d1a6fc0"


def curve(v):
    x=v if 0<=v<=3*S else 0
    z=S
    for k in range(16,0,-1):
        z=S+x*z//(k*S)
    return (z-S)*S//(z+S)


class Golden:
    @staticmethod
    def atom(a,b,c,wrong,fee,knot,acc):
        if not all(0<=v<=Q for v in (a,b,c,fee,knot)) or wrong not in (0,1) or not 0<=acc<=3*Q*Q:
            return -1
        n=acc+(a*b//Q*c//Q)*max(0,fee+2*Q*wrong-knot)
        return n if n<=3*Q*Q else -1

    @staticmethod
    def cap(num,knot):
        return min(Q,num//(2*Q-knot)) if 0<=num<=3*Q*Q and 0<=knot<=Q else -1

    @staticmethod
    def reduce(pair,cap,label):
        if not 0<=pair<=Q*(Q+2) or not 0<=cap<=Q or label not in (0,1):
            return -1
        a,b=divmod(pair,Q+1)
        return (max(a,Q-cap) if label else a)*(Q+1)+(b if label else min(b,cap))

    @staticmethod
    def prob(pair,p):
        lo,hi=divmod(pair,Q+1)
        if not 0<=lo<=hi<=Q or not 0<=p<=Q:
            return -1
        if lo==0 and hi==Q:
            return Q*int(p>Q//2)
        return 0 if lo==0 else Q if hi==Q else max(lo,min(p,hi))

    @staticmethod
    def live(pair,cap,label,count):
        if not 0<=pair<=Q*(Q+2) or not 0<=cap<=Q or label not in (0,1) or not 1<=count<=27:
            return 0
        lo,hi=divmod(pair,Q+1)
        return int(cap<=(Q-lo if label else hi)+16*count+8)

    @staticmethod
    def pick(left,right,z,n):
        if not 1<=n<=5 or max(abs(left),abs(right),abs(z))>2*S:
            return 0
        a,b=max(left,right),min(left,right)
        for i,j,k in SHELL:
            if sum(t!=0 for t in (i,j,k))>n:
                continue
            if curve(z+D[k])>=max(0,a-D[i],b-D[j])+(S>>17):
                return 128*int(right>left)+25*i+5*j+k
        return 0

    @staticmethod
    def best(magnitude,slot,previous):
        if not 0<=magnitude<=S or not 0<=slot<48 or not 0<=previous<=64*S+48:
            return -1
        return max(previous,magnitude*64+48-slot)

    @staticmethod
    def more(left,right,z,n,h1,h2):
        if n!=5 or max(abs(left),abs(right),abs(z))>2*S or not 0<=min(h1,h2)<=max(h1,h2)<=S:
            return 0
        a=max(left,right)-math.floor((U+.025)*S)+1
        b=min(left,right)-math.floor((U-.025)*S)+1
        raised=z+math.floor(U*S)-1+(h1+h2)*(math.floor(.8*U*S)-1)//S
        if curve(raised)>=max(0,a,b)+(S>>17):
            return 256+128*int(right>left)
        return 0

    @staticmethod
    def verify(words,budget,target,got,margin,bound):
        return int(1<=words<=budget<=5 and target==got and target in (4,5)
                   and S>>17<=margin<=16*S and bound==1)

    decide=staticmethod(old.Golden.decide)


def load_extra(tape):
    data=zlib.decompress(Path(tape).read_bytes())
    assert sha(data)==EXTRA
    return json.loads(data)


def valid_tree(rows):
    if len(rows)==1 and not rows[0]:
        return
    assert rows and all(rows)
    events={v[0] for v in rows}
    assert events=={-2} or events=={-1,0,1}
    for e in events:
        valid_tree([v[1:] for v in rows if v[0]==e])


def prepare(row):
    valid_tree([events for events,y,fee in row["leaves"]])
    assert 1<=len(row["leaves"])<=27
    f=F(row["f"])
    assert 0<=f<=1
    channels={}
    tags={5}
    entries=[]
    for path,y,cost in row["leaves"]:
        fee=F(cost)
        assert 0<=fee<=1 and y in (0,1) and len(path)<=6
        terms=[]
        for i,e in enumerate(path):
            if e==-2:
                continue
            if e==-1:
                terms.append((i,(f,f)))
                continue
            tags.add(i)
            if (i,e) not in channels:
                pair=[]
                for a,b in row["tables"][i]:
                    assert a>0 and b>0
                    pair.append((1-f)*F((a,b)[e])/(F(a)+F(b)))
                channels[i,e]=pair
            terms.append((i,channels[i,e]))
        assert len(terms)<=3
        entries.append((terms,y,fee,math.floor(fee*Q)))
    paths=[]
    for signs in itertools.product((0,1),repeat=len(tags)):
        word=dict(zip(sorted(tags),signs))
        label=word[5]
        atoms=[]
        knots={F(0)}
        for terms,y,fee,lower in entries:
            probs=tuple(v[word.get(i,0)] for i,v in terms)
            quantized=tuple(math.floor(x*Q) for x in probs)+(Q,)*(3-len(probs))
            if y==label:
                knots.add(fee)
            atoms.append((quantized,int(y!=label),lower,probs,fee))
        paths.append((label,atoms,[(t,math.floor(t*Q),math.ceil(t*Q)) for t in sorted(knots)]))
    return paths


def choose(lo,hi,p):
    if lo>hi:
        return
    if not lo and hi==1:
        return F(int(p>.5))
    return F(0) if not lo else F(1) if hi==1 else max(lo,min(F(p),hi))


def risk(ops,tape,p,exact):
    bounds=Q
    lines=[]
    for label,atoms,knots in tape:
        for t,floor,ceil in knots:
            acc=0
            for abc,wrong,fee,_,_ in atoms:
                acc=ops.atom(*abc,wrong,fee,ceil,acc)
            cap=ops.cap(acc,floor)
            bounds=ops.reduce(bounds,cap,label)
            if bounds<0:
                raise ArithmeticError("out-of-domain loss or probability")
            lines.append((label,atoms,t,cap))
    safe=ops.prob(bounds,round(p*Q))
    if not exact:
        return (F(safe,Q) if safe>=0 else None),len(lines),0,bounds
    lo,hi=F(0),F(1)
    active=0
    for label,atoms,t,cap in lines:
        if not ops.live(bounds,cap,label,len(atoms)):
            continue
        active+=1
        acc=sum(math.prod(probs,start=F(1))*max(2*wrong+fee-t,0)
                for _,wrong,_,probs,fee in atoms)
        current=acc/(2-t)
        if label:
            lo=max(lo,1-current)
        else:
            hi=min(hi,current)
    return choose(lo,hi,p),len(lines),active,bounds


def table(w):
    """20 regular vocabulary words plus 107 reserve words. Row-major E6 readout."""
    b=[w[START+49*j+48] for j in range(4)]
    keys=set()
    for i,j,k in itertools.product(range(5),repeat=3):
        if tuple(sorted([i,j,k])) in ((0,0,4),(1,1,3),(1,2,2)):
            for sign in [-1,1]:
                keys.update([(i,j,0,sign*k),(i,0,j,sign*k)])
    loc={}
    values=[]
    for key in sorted(keys):
        for j,k in enumerate(key):
            if not k or (j,k) in loc:
                continue
            step=R*math.sqrt([0.,.2,.4,.6,1.][abs(k)])
            loc[j,k]=len(values)
            values.append(b[j]+(step if j==3 and k>0 else -step))
    assert len(values)==20
    values.extend(b[j]-R*math.sqrt(.8) for j in range(3))
    values.extend(b[j]-U-d for j in range(3) for d in (.025,-.025))
    values.extend(b[3]+shift*U for shift in (-1,1))
    values.extend(w[START+147+j]+shift*.8*U for j in range(48) for shift in (-1,1))
    return struct.pack("<127d",*values),loc


def gain(h):
    return math.floor(abs(h)*S)


def top_two(ops,h):
    selected=[]
    for _ in range(2):
        high=0
        for j,v in enumerate(h[:48]):
            if j not in selected:
                high=ops.best(gain(v),j,high)
        assert high>0
        selected.append(48-high%64)
    return selected


def route(ops,w,bank,row,h,scores,z,y):
    words,loc=bank
    sign=2*y-1
    n=row["budget"]
    alt=2 if row["legal"][3] else 1
    assert not (row["legal"][2] and row["legal"][3]) and row["legal"][1]
    left=math.ceil(scores[1]*S)+1
    right=math.ceil(scores[alt+1]*S)+1 if row["legal"][alt+1] else -2*S
    base=math.floor(sign*z*S)-1
    code=ops.pick(left,right,base,n)
    ids=None
    if not code and n==5 and row["legal"][alt+1]:
        ids=top_two(ops,h)
        code=ops.more(left,right,base,n,*(gain(h[i]) for i in ids))
    if not code:
        return
    pair=[alt,0] if code&128 else [0,alt]
    updates={}
    if code>=256:
        assert ids is not None
        for k,j in enumerate(pair):
            updates[49*j+48]=23+2*j+k
        updates[195]=29+y
        for j in ids:
            updates[147+j]=31+2*j+int(sign*h[j]>0)
    else:
        i,rest=divmod(code%128,25)
        j,k=divmod(rest,5)
        for a,t in zip(pair,(i,j)):
            if t:
                updates[49*a+48]=20+a if t==5 else loc[a,t]
        if k:
            # One deliberately incorrect read-only table reference for the negative fixture.
            use=-sign if row["invert"]==y else sign
            updates[195]=loc[3,use*k]
    return code,updates


def apply(ops,w,bank,row,h,y,code,updates):
    words,loc=bank
    values=[]
    for j in range(4):
        values.append(math.fsum(h[k]*(words[updates[49*j+k]] if 49*j+k in updates else
                                w[START+49*j+k]) for k in range(49)))
    p=1/(1+math.exp(-values[-1]))
    scores=[0.,*values[:3],1-2*p,2*p-1]
    legal=row["legal"]
    got=max((j for j in range(6) if legal[j]),key=scores.__getitem__)
    margin=scores[4+y]-max(v for j,v in enumerate(scores) if j!=4+y and legal[j])
    norm=sum((F(words[t])-F(w[START+i]))**2 for i,t in updates.items())
    passed=ops.verify(len(updates),row["budget"],4+y,got,math.floor(margin*S),int(norm<=F(25,64)))
    return dict(target=y,code=code,words=len(updates),indices=sorted([i,t] for i,t in updates.items()),
                margin=margin,action=got,allowed=passed)


def decide(ops,w,bank,row,tape,exact):
    h,s,z,a=old.forward(w,row["x"],row["legal"])
    q,lines,active,bounds=(None,0,0,None) if a>=4 else risk(ops,tape,1/(1+math.exp(-z)),exact)
    required=0 if q is None else 1 if q==0 else 2 if q==1 else 3
    verified=0
    selected=[]
    for y in (0,1):
        if required&(1<<y):
            answer=route(ops,w,bank,row,h,s,z,y)
            if answer:
                rec=apply(ops,w,bank,row,h,y,*answer)
                selected.append(rec)
                verified|=rec["allowed"]<<y
    decisions=[ops.decide(required,verified,y,a) for y in (0,1)]
    return dict(case=row["case"],prior=a,q=None if q is None else str(q),lines=lines,
                active=active,bounds=bounds,required=required,verified=verified,
                records=selected,actions=decisions)
