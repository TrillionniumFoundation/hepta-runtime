"""Pinned E6 calibration fixture and the finite readout interface."""
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
import random,struct,json,gzip

ROOT=Path(__file__).resolve().parent
PARENT="da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d"
Q=1<<40
H=1<<20


def check(cond,msg):
    if not cond:
        raise ValueError(msg)


def digest(b):
    return sha256(b).hexdigest()


def wire(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def block(raw):
    return b"".join(struct.pack("<q",x) for x in raw)


def bits(q):
    return struct.unpack("<q",struct.pack("<d",q/Q))[0]


def sign(k,j):
    return 1-2*((k&j).bit_count()%2)


def probes():
    return [[sign(k,j) for j in range(48)] for k in range(64)]


def holdout():
    rng=random.Random(97315027)
    x=[[rng.choice((-1,1)) for _ in range(48)] for _ in range(16)]
    check(not {tuple(row) for row in probes()}.intersection(map(tuple,x)),"duplicate probes")
    return x


def response(weights,rows):
    return [[sum(weights[48*i+j]*u for j,u in enumerate(x)) for x in rows] for i in range(3)]


def teacher(raw):
    check(digest(raw)==PARENT,"unexpected E6 parent")
    net=json.loads(gzip.decompress(raw))["network"]
    q=[Fraction(x)*Q for row in net["w2"][:3] for x in row]
    check(len(q)==144 and all(x.denominator==1 and abs(x)<=Q for x in q),"parent off lattice")
    return list(map(int,q))


def fixture(raw):
    clean=teacher(raw)
    # Corruption is confined to setup. The planner receives only the damaged
    # readout and measured affine residuals, never the factors or pristine W2.
    rng=random.Random(34973615)
    b=[0 if j%8==0 else rng.choice((-1,1))*rng.randrange(1,1024) for j in range(48)]
    damaged=[w+a*v*H for w,(a,v) in zip(clean,((a,v) for a in (15,-11,7) for v in b),strict=True)]
    ref=response(clean,probes())
    out=response(damaged,probes())
    residual=[[x-y for x,y in zip(a,b)] for a,b in zip(ref,out)]
    check(all(v%H==0 for r in residual for v in r),"non-integral residuals")
    return dict(damaged=damaged,residuals=[[v//H for v in r] for r in residual],
                heldout_response=response(clean,holdout()))


def view(body):
    header=wire({"readout":{"dtype":"F64","shape":[3,48],"data_offsets":[0,1152]}})
    header+=b" "*(-len(header)%8)
    check(len(body)==1152,"tensor size")
    return struct.pack("<Q",len(header))+header+body


def patch_args(path,base,edited):
    old=view(base)
    edits=[dict(index=i,expected_hex=base[8*i:8*i+8].hex(),replacement_hex=edited[8*i:8*i+8].hex())
           for i in range(144) if base[8*i:8*i+8]!=edited[8*i:8*i+8]]
    check(len(edits)==126 and all(x["index"]%8 for x in edits),"unapproved support")
    return dict(path=str(path),expected_sha256=digest(old),tensor_name="readout",edits=edits)


if __name__=="__main__":
    import sys
    print(wire(fixture(Path(sys.argv[1]).read_bytes())).decode())
