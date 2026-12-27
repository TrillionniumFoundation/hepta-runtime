"""Exact saturated-row, shared-exponent, fixed-width rank-one coding on a finite grid."""
from projection import (intersection,MODES,Cells,Ref,H,W,LAYERS,Path,sys,sha,digest,encode,
                        BEFORE,AFTER,HERE,metadata,rows,value,orient,sign,unit_round,f32,
                        json,zlib,math,magnitudes)
import hashlib,struct
from collections import Counter


def problem(data):
    cells=Cells(Ref)
    boxes=[[intersection([cells.delta(x,y,m) for m in MODES]) for x,y in line] for line in data]
    columns=next(s for line in boxes if all(s:=list(map(sign,line))))
    entries=[]
    signs=[]
    for line in boxes:
        s,oriented=orient(line,columns)
        assert s is not None
        signs.append(s)
        if s:
            entries.append(oriented)
        else:
            # All changes may vanish. If this row is not the peak, setting it to zero
            # preserves any solution. Rule out a hidden peak using absolute upper bounds.
            entries.append([magnitudes(x) for x in line])
    peaks=possible_peaks(entries)
    assert peaks and all(signs[i] for i in peaks),'ambiguous all-zero peak'
    return boxes,entries,signs,columns,peaks


def possible_peaks(entries):
    strongest=[max(b[0] for b in col) for col in zip(*entries,strict=True)]
    return [i for i,line in enumerate(entries)
            if all(b[1]>=v for b,v in zip(line,strongest,strict=True))]


def real_lower(entries,r,P):
    """Least integer rows with continuous column factors, or a contradiction."""
    p=[int(any(l>0 or l==0 and a for l,u,a,b in line)) for line in entries]
    p[r]=P
    rounds=0
    while True:
        rounds+=1
        # Tight upper bound u/v for each B_j, retaining strictness.
        bounds=[(u,P,b) for l,u,a,b in entries[r]]
        for row,k in zip(entries,p,strict=True):
            if not k:
                continue
            for j,(_,u,_,b) in enumerate(row):
                top,den,op=bounds[j]
                d=u*den-top*k
                if d<0 or d==0 and b and not op:
                    bounds[j]=(u,k,b)
        changed=False
        for i,row in enumerate(entries):
            if not p[i]:
                continue
            k=p[i]
            for j,(l,_,a,_) in enumerate(row):
                if l<0:
                    continue
                top,den,op=bounds[j]
                if top<=0:
                    return None,rounds
                required=(l*den+top-(not (a or op)))//top
                if required>k:
                    k=required
            if k>P:
                return None,rounds
            if k>p[i]:
                changed=True
                p[i]=k
        if not changed:
            return p,rounds


def discrete(entries,lower,P,Q,e):
    """Monotone finite-lattice propagation with outward caps and inward strict rounding."""
    p=lower.copy()
    m=len(entries[0])
    rounds=0
    while True:
        rounds+=1
        q=[Q]*m
        for row,k in zip(entries,p,strict=True):
            if not k:
                continue
            den=k<<e
            for j,(_,u,_,op) in enumerate(row):
                v=(u-op)//den
                if v<q[j]:
                    q[j]=v
        if min(q)<=0:
            return None,rounds
        scaled=[v<<e for v in q]
        changed=False
        for i,row in enumerate(entries):
            if not p[i]:
                continue
            k=p[i]
            for j,(l,_,op,_) in enumerate(row):
                if l<0:
                    continue
                d=scaled[j]
                v=(l+d-(not op))//d
                if v>k:
                    k=v
            if k>P:
                return None,rounds
            if k>p[i]:
                p[i]=k
                changed=True
        if not changed:
            return (p,q),rounds


def search(entries,peaks,max_bits=63,max_exponent=255):
    """Minimize n*k + m*t over all saturated peaks and all finite exponent choices."""
    n=len(entries)
    m=len(entries[0])
    stats=Counter()
    first=None
    best=None
    solution=None
    for k in range(2,max_bits+1):
        if best and n*k+2*m>=best:
            break
        P=(1<<(k-1))-1
        for r in peaks:
            rows0,steps=real_lower(entries,r,P)
            stats['continuous_tests']+=1
            stats['continuous_rounds']+=steps
            if not rows0:
                continue
            if first is None:
                first=k
            # With p_r=P, q_j must lie in the corresponding scaled peak interval.
            cap=min((b[1]-b[3])//P for b in entries[r])
            for e in range(min(max_exponent,cap.bit_length()-1),-1,-1):
                den=P<<e
                min_peak=max((l+den-(not a))//den for l,u,a,b in entries[r])
                max_peak=max((u-b)//den for l,u,a,b in entries[r])
                low=max(2,min_peak.bit_length()+1)
                high=min(max_bits,max_peak.bit_length()+1)
                if low>max_bits or best and n*k+m*low>=best:
                    break
                if any((l+den-(not a))//den>(u-b)//den for l,u,a,b in entries[r]):
                    stats['empty_peak']+=1
                    continue
                for t in range(low,high+1):
                    cost=n*k+m*t
                    if best and cost>=best:
                        break
                    result,iterations=discrete(entries,rows0,P,(1<<(t-1))-1,e)
                    stats['integer_tests']+=1
                    stats['integer_rounds']+=iterations
                    if result is not None:
                        best=cost
                        solution=(*result,k,t,e,r)
                        break
    return solution,dict(stats,continuous_min_k=first)


def pack(p,q,k,t,e):
    bits=0
    z=0
    header=(((k*64+t)<<8)+e).to_bytes(3,'big')
    for vec,width in ((p,k),(q,t)):
        for v in vec:
            assert abs(v)<1<<(width-1)
            z=(z<<width)|(v%(1<<width))
            bits+=width
    return header+z.to_bytes((bits+7)//8,'big')


def unpack(blob,n,m):
    header,e=divmod(int.from_bytes(blob[:3],'big'),256)
    k,t=divmod(header,64)
    assert 2<=k<=63 and 2<=t<=63
    assert len(blob)==3+(n*k+m*t+7)//8
    z=int.from_bytes(blob[3:],'big')
    def take(width):
        nonlocal z
        z,v=divmod(z,1<<width)
        return v-(1<<width) if v>=(1<<(width-1)) else v
    q=[take(t) for _ in range(m)][::-1]
    p=[take(k) for _ in range(n)][::-1]
    assert z==0
    return p,q,e


def check_data(boxes,p,q,e):
    checked=0
    for i,line in enumerate(boxes):
        for j,(l,u,a,b) in enumerate(line):
            d=p[i]*q[j]<<e
            assert l+a<=d<=u-b
            checked+=1
    return checked


def replay(root,j,cols,p,q,e):
    out={}
    for mode in MODES:
        before=hashlib.sha256()
        after=hashlib.sha256()
        with (root/f'span-{LAYERS[j]}').open('rb') as f:
            for a in p:
                row=bytearray(f.read(2*W))
                before.update(row)
                for c,b in zip(cols,q,strict=True):
                    x=value(struct.unpack_from('<H',row,2*c)[0])
                    d=a*b<<e
                    y=x+(f32(d,1) if mode=='product32' else d)
                    if mode!='real':
                        y=f32(y,1)
                    word=unit_round(y,1,16)+(32768 if y<0 else 0)
                    struct.pack_into('<H',row,2*c,word)
                after.update(row)
            assert not f.read(1) and before.hexdigest()==BEFORE[j]
        assert after.hexdigest()==AFTER[j]
        out[mode]=after.hexdigest()
    return out


def solve(data,writer=None):
    boxes,entries,signs,columns,peaks=problem(data)
    solution,stats=search(entries,peaks)
    assert solution is not None
    mag,coef,k,t,e,r=solution
    p=[s*v for s,v in zip(signs,mag,strict=True)]
    q=[s*v for s,v in zip(columns,coef,strict=True)]
    assert abs(p[r])==(1<<(k-1))-1
    blob=pack(p,q,k,t,e)
    decoded=unpack(blob,len(p),len(q))
    assert decoded==(p,q,e)
    p,q,e=decoded
    checked=check_data(boxes,p,q,e)
    out=dict(stats=stats,k=k,t=t,e=e,peak_options=len(peaks),bits=len(p)*k+len(q)*t+20,
             nbytes=len(blob),checked=checked,code_sha=sha(blob))
    if writer:
        out['replay']=writer(p,q,e)
    return out


def run(root,reply):
    cols=metadata(root)
    results={}
    for j,k in enumerate(LAYERS):
        data=list(rows(root,j,cols[j]))
        out=solve(data,lambda p,q,e:replay(root,j,cols[j],p,q,e))
        print(k,out,flush=True)
        results[str(k)]=out
    info=dict(layers=results,bases=BEFORE,targets=AFTER,
        files={f:digest(HERE/f) for f in ('packing.py','projection.py','tiles.py','geometry.py','release.py')})
    data=encode(info)
    reply.write_bytes(zlib.compress(data,9))
    print(json.dumps(dict(result=sha(data),bytes=len(data))))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    run(Path(sys.argv[1]),Path(sys.argv[2]))
