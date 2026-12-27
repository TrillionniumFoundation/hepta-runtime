"""Public constants for a seven-class probability readout. No external data required."""
from pathlib import Path
import hashlib,json,struct,random
HERE=Path(__file__).resolve().parent
D=1<<24
N=32
C=7
L=N*D
R=L*L
Q=1<<27
H=R//Q
S=1<<22
G=1<<23
V=64
BAD=-(1<<60)
UNIT=39*S*(Q//G)
F32=0x3f800000
RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
SCENES=('rotation','missing','constant','aligned','shift')
MIN_GAIN=(V*G*G+99)//100
BUDGET=49


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(v):
    return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def bits(v):
    return struct.unpack('<I',struct.pack('<f',v))[0]


def simplex(numerators):
    """Largest-remainder encoding of nonnegative integer ratios."""
    if len(numerators)!=C or not all(type(v) is int and v>=0 for v in numerators) or not sum(numerators):
        raise ValueError('invalid probability weights')
    den=sum(numerators)
    qr=[divmod(v*D,den) for v in numerators]
    values=[q for q,r in qr]
    for j in sorted(range(C),key=lambda i:(-qr[i][1],i))[:D-sum(values)]:
        values[j]+=1
    return values


def dataset(name,validation=False):
    if name not in SCENES:
        raise ValueError(name)
    base='rotation' if name=='shift' else name
    rng=random.Random(78121+227*SCENES.index(base)+int(validation))
    result=[]
    for i in range(V if validation else N):
        y=(5*i+3)%C
        if base=='constant':
            y=0 if i%4 else 1+i%6
            v=[1]*7
        elif base=='missing':
            y=i%2
            v=[3]*7
            v[1-y]+=9+rng.randrange(8)
        else:
            match=base=='aligned' or (name=='shift' and validation)
            j=y if match else (y+2)%7
            v=[1+rng.randrange(5) for _ in range(7)]
            v[j]+=42+rng.randrange(26)
        result.append((simplex(v),y))
    return result


def file_of(words):
    meta=encode(dict(channel=dict(dtype='F32',shape=[C,C],data_offsets=[0,C*C*4])))
    meta+=b' '*(-len(meta)%8)
    return struct.pack('<Q',len(meta))+meta+struct.pack('<49I',*words)


def words(data):
    points=list(struct.unpack('<49I',data[-196:]))
    if data!=file_of(points):
        raise ValueError('layout changed')
    return points


BASE_WORDS=[F32 if i%8==0 else 0 for i in range(49)]
PARENT=file_of(BASE_WORDS)
