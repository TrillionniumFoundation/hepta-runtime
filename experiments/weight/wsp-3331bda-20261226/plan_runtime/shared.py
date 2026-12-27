"""Public E6 adapters and experiment-only utility functions."""
from pathlib import Path
from fractions import Fraction as F
import hashlib,sys,json,struct,math,random,zlib
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
for directory in ('bridge','adaptive','native_rank1','circuit_repair'):
    sys.path.insert(0,str(ROOT/directory))
import repair
import trial
import identify
import kernels
import qualify
import model
from stdio_local import server
TOOLS=('keep','align_one','response_one','rank_one')
ROLES=('w1','b1','w2','b2')
SEEDS=[811427709,811427710]
Q=1<<36
RUNTIME=trial.RUNTIME
CONTRACT=dict(schema='e6-plan-v1',interface='85-48-4-tanh-F64',tools=TOOLS,words=126,
    laws=['intrinsic','independent'],worlds=16,holdout=64,gain_q36=1,complete=True,
    protection='exact-F32-and-action',activation=False,recovery='cold-rea')
PIN='74a35e55e04d76b895578c777ebfbe35e3815cb68b76d6c1afb87c54c6dc648d'


def require(cond,reason):
    if not cond:
        raise ValueError(reason)


def wire(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def digest(v):
    return sha(wire(v))


def decode(raw):
    def unique(fields):
        out={}
        for key,value in fields:
            require(key not in out,'duplicate_key')
            out[key]=value
        return out
    def nonfinite(v):
        raise ValueError('nonfinite')
    return json.loads(raw,object_pairs_hook=unique,parse_constant=nonfinite)


def load(path):
    raw=zlib.decompress(Path(path).read_bytes())
    require(sha(raw)==PIN,'untrusted_fixture')
    data=decode(raw)
    require(wire(data)==raw and data['seeds']==SEEDS,'fixture_format')
    return data


def damage(w,i):
    """Construction only. No adapter sees these case indices or changes."""
    weights=list(w)
    single={
        1:('b2',0,.375),2:('b2',1,.3125),3:('b2',3,.5),4:('w1',85*7+14,-.25),
        5:('b2',0,112314/2**20),6:('b2',1,115615/2**20),
        7:('b2',2,119941/2**20),8:('b2',3,109801/2**20),
        9:('w2',67,-106673/2**20),10:('b1',15,121125/2**20)}
    if i in single:
        role,j,z=single[i]
        weights[identify.OFFSET[role]+j]+=z
    elif i in (11,12,13,15):
        rng=random.Random(189193+i)
        a=[15,-11,7] if i!=12 else [12,13,-10]
        v=[rng.choice([-1,1])*rng.randrange(32,1024) if j%8 or i==15 and j==0 else 0 for j in range(48)]
        for lane in range(3):
            for j in range(48):
                change=a[lane]*v[j]+int(i==13 and j==22 and lane==1)
                weights[4128+48*lane+j]+=change/2**20
    elif i==14:
        weights[4320]+=.25
        weights[4323]-=.25
    else:
        require(i==0,'case')
    return tuple(weights)


def anchor(w):
    rng=random.Random(731511340)
    perm=rng.sample(range(48),48)
    signs=[rng.choice([-1,1]) for _ in range(48)]
    moved=repair.cd.moved(repair.cd.split(w,48),perm,signs)
    return repair.cd.materialize(moved,572481,(0,2))[0]


def signed_words(w):
    values=[F(t)*model.Q for t in w[4128:4272]]
    require(all(z.denominator==1 and abs(z)<=model.Q for z in values),'not_q40')
    return list(map(int,values))


def probes(w):
    return model.response(signed_words(w),model.probes())


def labels(w,rows):
    values=[]
    for x,mask in rows:
        score=identify.evaluate(w,x)[2]
        values.append([list(identify.cast(score,'f')),identify.pick(score,mask)])
    return values


def forward(w,x,legal):
    return identify.pick(identify.evaluate(w,x)[2],legal)
