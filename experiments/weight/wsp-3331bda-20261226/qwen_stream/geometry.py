"""Exact rank-one compatibility with the observed BF16 cells. This cannot identify an author."""
from release import (HERE,H,W,LAYERS,COUNTS,BEFORE,AFTER,PATCH,PINS,check,sha,encode,digest,metadata,pairs)
from tiles import Ref,finite,compile_hia,library
from fractions import Fraction as F
from functools import lru_cache
from pathlib import Path
import sys,math,hashlib,struct,tempfile,zlib,json

MODES=('real','sum32','product32')


def unit32(ordinal):
    """Signed monotonically ordered code (zero collapsed), units 2**-150."""
    e,m=divmod(abs(ordinal),1<<23)
    if e>=255:
        raise ArithmeticError('FP32 overflow')
    value=((1<<23)+m)<<e if e else m*2
    return -value if ordinal<0 else value


def value(w):
    k=(w&32767)<<16
    return unit32(-k if w>=32768 else k)


def lower_code(n):
    """Largest signed FP32 ordinal whose real value does not exceed n units."""
    if n<0:
        a=lower_code(-n)
        return -a-int(unit32(a)<-n)
    if n<1<<24:
        return n//2
    e=n.bit_length()-24
    return ((e-1)<<23)+(n>>e)


def reflect(box):
    a,b,c,d=box
    return -b,-a,d,c


def undo_f32(box):
    """Invert nearest-even FP32 on an interval expressed in integer units."""
    a,b,open_l,open_u=box
    lo=-lower_code(-a-int(open_l))
    hi=lower_code(b-int(open_u))
    if lo>hi:
        return None
    return ((unit32(lo-1)+unit32(lo))//2,(unit32(hi)+unit32(hi+1))//2,bool(lo&1),bool(hi&1))


class Cells:
    def __init__(self,ops):
        self.ops=ops
        self.cache={}

    def target(self,y,mode):
        key=y,int(mode!='real')
        if key in self.cache:
            return self.cache[key]
        m=y&32767
        if not finite(y) or m>=0x7f7f:
            raise ValueError('unsupported extreme BF16')
        if mode=='real':
            v=unit32(m<<16)
            low=(unit32((m-1)<<16)+v)//2 if m else 0
            high=(v+unit32((m+1)<<16))//2
            bounds=(low,high,bool(m&1),bool(m&1))
        else:
            lo=self.ops.edge(y,0)
            hi=self.ops.edge(y,1)
            check(0<=lo<=hi and self.ops.round32(lo)==self.ops.round32(hi)==m,'incorrect HIA cell')
            low=(unit32(lo-1)+unit32(lo))//2 if m else 0
            high=(unit32(hi)+unit32(hi+1))//2
            bounds=(low,high,bool(lo&1),bool(hi&1))
        if y>=32768:
            if m==0:
                bounds=(0,bounds[1],True,bounds[3])
            bounds=reflect(bounds)
        self.cache[key]=bounds
        return bounds

    def delta(self,x,y,mode):
        a,b,c,d=self.target(y,mode)
        v=value(x)
        result=(a-v,b-v,c,d)
        return undo_f32(result) if mode=='product32' else result


def sign(box):
    a,b,c,d=box
    return 1 if a>0 or (a==0 and c) else -1 if b<0 or (b==0 and d) else 0


def orient(boxes,columns):
    forced=[(k,s) for k,box in enumerate(boxes) if (s:=sign(box))]
    if not forced:
        return 0,[]
    first,s=forced[0]
    r=s*columns[first]
    for k,s in forced:
        if s*columns[k]!=r:
            return None,(first,k)
    return r,[(box if r*c>0 else reflect(box)) for box,c in zip(boxes,columns,strict=True)]


def rows(root,layer,cols):
    iterator=pairs(root/PATCH,layer,COUNTS[layer])
    pending=next(iterator,None)
    before=hashlib.sha256()
    after=hashlib.sha256()
    with (root/f'span-{LAYERS[layer]}').open('rb') as f:
        for i in range(H):
            data=bytearray(f.read(2*W))
            before.update(data)
            row=[]
            for col in cols:
                x=struct.unpack_from('<H',data,2*col)[0]
                y=x
                if pending and pending[0]==i*W+col:
                    y=pending[1]
                    check(finite(y) and x!=y,'invalid change')
                    struct.pack_into('<H',data,2*col,y)
                    pending=next(iterator,None)
                row.append((x,y))
            after.update(data)
            yield row
        assert not f.read(1)
    assert pending is None and before.hexdigest()==BEFORE[layer] and after.hexdigest()==AFTER[layer]


def update(edges,row,r):
    # For every positive lower bound l_i and upper bound u_j,
    # b_j / b_i <= u_j / l_i. The strict endpoint is inherited on equality.
    for i,(lower,_,exclusive,_) in enumerate(row):
        if lower<=0:
            continue
        dest=edges[i]
        for j,(_,upper,_,open_high) in enumerate(row):
            here=dest[j]
            strict=exclusive or open_high
            if here is not None:
                n,d,is_open,_=here
                delta=upper*d-n*lower
                if delta>0 or (delta==0 and (is_open or not strict)):
                    continue
            dest[j]=(upper,lower,strict,r)


def compare(n,d,s,p,q,t):
    return n*q<p*d or (n*q==p*d and s>t)


def cycle(path):
    for a in range(len(path)):
        n=d=1
        strict=False
        for b in range(a,len(path)):
            i,j,top,bot,flag,row=path[b]
            strict|=flag
            n*=top;d*=bot
            if path[a][0]==j and (n<d or (n==d and strict)):
                edges=[[r,u,v] for u,v,x,y,s,r in path[a:b+1]]
                ratio=F(n,d)
                return dict(edges=edges,strict=strict,ratio=float(ratio),deficit=float(1-ratio),
                            certificate=sha(encode([ratio.numerator,ratio.denominator])))
    raise ArithmeticError('no negative cycle found')


def solve(edges):
    arcs=[]
    for i,line in enumerate(edges):
        for j,item in enumerate(line):
            if item is not None:
                a,b,s,r=item
                g=math.gcd(a,b)
                arcs.append((i,j,a//g,b//g,s,r))
    n=len(edges)
    dist=[(1,1,0,())]*n
    for step in range(n):
        old=dist.copy()
        last=None
        for edge in arcs:
            i,j,a,b,strict,r=edge
            x,y,k,p=old[i]
            top,bot,order=x*a,y*b,k+int(strict)
            if compare(top,bot,order,*dist[j][:3]):
                dist[j]=(top,bot,order,p+(edge,))
                last=j
        if last is None:
            break
    else:
        return None,cycle(dist[last][-1])
    # Lexicographic strictness has a rational realization for a sufficiently small perturbation.
    for precision in (12,24,48,96,192,384,768,1536,3072,6144,12288):
        z=1<<precision
        data=[F(a*(z-k),b*z) for a,b,k,_ in dist]
        if all((data[j]*b<data[i]*a if strict else data[j]*b<=data[i]*a)
               for i,j,a,b,strict,r in arcs):
            assert min(data)>0
            return data,None
    raise ArithmeticError('unable to separate a strict endpoint')


def inside(v,box):
    a,b,c,d=box
    x,y=v.numerator,v.denominator
    return (a*y<x if c else a*y<=x) and (x<b*y if d else x<=b*y)


def stamp(h,x):
    h.update(encode([x.numerator,x.denominator])+b'\n')


def rank_certificate(row_factory,mode,cells):
    anchor=None
    zeros=0
    for r,row in enumerate(row_factory()):
        boxes=[cells.delta(x,y,mode) for x,y in row]
        for j,item in enumerate(boxes):
            if item is None:
                return dict(verdict='empty_cell',coordinate=[r,j])
        vector=list(map(sign,boxes))
        if anchor is None and all(vector):
            columns=vector
            anchor=r
        zeros+=sum((x&32767)==0 or (y&32767)==0 for x,y in row)
    if anchor is None:
        return dict(verdict='no_anchor')
    n=len(columns)
    edges=[[None]*n for _ in range(n)]
    erased=[]
    normal=[0]*n
    peak=[0]*n
    row_count=0
    for r,row in enumerate(row_factory()):
        row_count+=1
        boxes=[cells.delta(x,y,mode) for x,y in row]
        s,magnitudes=orient(boxes,columns)
        if s is None:
            return dict(verdict='sign_conflict',anchor=anchor,other=r,pair=list(magnitudes))
        for j,(x,y) in enumerate(row):
            # Necessary column equation ||d||^2 + 6 <x,d> = 0 for the exact projection.
            v=value(x)
            lo,hi,_,_=boxes[j]
            q=max(lo,min(hi,-3*v))
            normal[j]+=q*(q+6*v)
            peak[j]+=max(lo*(lo+6*v),hi*(hi+6*v))
        if not s:
            erased.append(r)
            continue
        update(edges,magnitudes,r)
    flags=[j for j in range(n) if normal[j]>0 or peak[j]<0]
    summary=dict(anchor=anchor,zero_rows=len(erased),zero_cells=zeros,rows=row_count,columns=n,
                 ratio_edges=sum(x is not None for row in edges for x in row),
                 excludes_alpha6=flags)
    solution,proof=solve(edges)
    if proof is not None:
        return dict(summary,verdict='cycle',proof=proof)
    # Reread every cell. The witness is retained only by its digest.
    archive=hashlib.sha256()
    for x in solution:
        stamp(archive,x)
    checked=0
    tight=0
    for r,row in enumerate(row_factory()):
        boxes=[cells.delta(x,y,mode) for x,y in row]
        s,magnitudes=orient(boxes,columns)
        if s:
            low=max([F(0)]+[F(b[0])/v for b,v in zip(magnitudes,solution,strict=True)])
            high=min(F(b[1])/v for b,v in zip(magnitudes,solution,strict=True))
            assert low<=high
            a=s*(low+high)/2
            tight+=int(low==high)
        else:
            a=F(0)
        stamp(archive,a)
        for box,b,side in zip(boxes,solution,columns,strict=True):
            assert inside(side*a*b,box)
            checked+=1
    assert checked==row_count*n
    archive.update(encode(columns))
    return dict(summary,verdict='compatible',witness=archive.hexdigest(),checked=checked,tight=tight)


def run(root,reply,reference):
    cols=metadata(root)
    with tempfile.TemporaryDirectory() as folder:
        file,compiler=(None,None) if reference else compile_hia(Path(folder))
        ops=library(file)
        cells=Cells(ops)
        results={}
        for j,k in enumerate(LAYERS):
            values={}
            for mode in MODES:
                values[mode]=rank_certificate(lambda:rows(root,j,cols[j]),mode,cells)
                print('analysis',k,mode,values[mode]['verdict'],flush=True)
            results[str(k)]=values
    out=dict(layers=results,compiler=compiler,bases=BEFORE,targets=AFTER,inputs=PINS,
             files={f:digest(HERE/f) for f in ('stream.hia','tiles.py','geometry.py','release.py')})
    data=encode(out)
    reply.write_bytes(zlib.compress(data,9))
    print(json.dumps(dict(result=sha(data),bytes=len(data))))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    run(Path(sys.argv[1]),Path(sys.argv[2]),'--reference' in sys.argv)
