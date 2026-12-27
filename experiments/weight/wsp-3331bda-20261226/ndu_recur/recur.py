"""Numerical replay only. Sequence, provenance, units and authority are host obligations."""
from fractions import Fraction
from itertools import islice
from pathlib import Path
from struct import pack,unpack_from,iter_unpack
import ctypes as C
from recbuild import require,verify
from recemit import ROOT,MAX,NAMES,LOW,HIGH,CAP,HEAD,OH,EVENT,Q,H

U=C.c_uint64
P=C.c_void_p
SIGN=(0,1,-1)
TAG=(0,-1,1)


class Refused(ValueError):
    def __init__(self,code):
        self.status=code&0xffffffff
        self.abi=code>>32
        reason={1:'InvalidBounds',2:'InvalidDiscount',3:'Horizon',4:'Layout',5:'Arithmetic',6:'Pair'}
        super().__init__('numerical refusal',self.abi,self.status,
                         'ABI' if self.abi else reason.get(self.status,'unknown'))


def _int(x):
    require(type(x) is int and LOW<=x<=HIGH,'raw signed Q32 integer')
    return x


def _pair(t):
    a=tuple(islice(t,3))
    require(len(a)==2,'pair')
    return _int(a[0]),_int(a[1])


def _path(path):
    if type(path) is dict:
        keys=('events','terminal','lower','upper')
        require(set(path)==set(keys),'numerical path keys')
        items=tuple(path[k] for k in keys)
    else:
        items=tuple(islice(path,5))
        require(len(items)==4,'numerical path tuple')
    events=tuple(_pair(p) for p in islice(items[0],CAP+1))
    if not 1<=len(events)<=CAP:
        raise Refused(3)
    return (events,*map(_int,items[1:]))


def _encode(path):
    events,t,l,h=path
    return pack('<Iqqq',len(events),t,l,h)+b''.join(pack('<qq',i,d) for i,d in events)


def _read(buf,start,path):
    events,t,l,h=path
    n,pc,term,root=unpack_from('<IIqq',buf,start)
    require(n==len(events) and l<h and l<=term==t<=h,'frame readback')
    v=[0]*n+[term]
    c=[0]*n
    direction=[0]*n
    adjustment=[0]*n
    residual=[0]*n
    for i in range(n-1,-1,-1):
        v[i],c[i],tag=unpack_from('<qqB',buf,start+OH+i*EVENT)
        x,d=events[i]
        require(l<=x<=h and 0<=d<=Q and tag<=2,'event domain')
        r=Q*c[i]-d*v[i+1]
        require(abs(r)<H or (abs(r)==H and c[i]%2==0),'multiplication readback')
        z=x+c[i]
        require(v[i]==min(h,max(l,z)) and tag==(1 if z<l else 2 if z>h else 0),'projection readback')
        direction[i]=TAG[tag]
        adjustment[i]=v[i]-z
        residual[i]=r
    require(root==v[0] and pc==sum(j!=0 for j in direction),'root readback')
    return dict(root=root,values=v,projection_count=pc,continuations=c,projections=direction,
                adjustments=adjustment,rounding_residuals=residual)


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        p=Path(folder).resolve()
        self.receipt=verify(p)
        if expected_binary is not None:
            require(expected_binary==self.receipt['binary'],'binary identity')
        self.lib=C.CDLL(str(p/'scalar.so'))
        self._call=getattr(self.lib,NAMES[0])
        self._call.argtypes=[P,U,U,P,U]
        self._call.restype=U
        self._product=getattr(self.lib,NAMES[1])
        self._product.argtypes=[P,U,P,U]
        self._product.restype=U

    def products(self,pairs):
        """Return signed raw products or explicit None for individually overflowing cases."""
        out=[]
        it=iter(pairs)
        while True:
            block=tuple(map(_pair,islice(it,MAX//16)))
            if not block:
                break
            data=b''.join(pack('<qq',*t) for t in block)
            buf=C.create_string_buffer(9*len(block))
            rc=self._product(data,len(data),buf,len(buf))
            if rc:
                raise Refused(rc)
            for (value,status),(a,b) in zip(iter_unpack('<qB',buf.raw),block):
                if status==1:
                    prod=a*b
                    require(value==0 and (prod>=HIGH*Q+H or prod<LOW*Q-H),'overflow readback')
                    out.append(None)
                else:
                    residual=Q*value-a*b
                    require(status==0 and (abs(residual)<H or
                            (abs(residual)==H and value%2==0)),'product readback')
                    out.append(value)
        require(out,'empty products')
        return out

    def mul(self,a,b):
        value=self.products([(a,b)])[0]
        if value is None:
            raise OverflowError('Arithmetic')
        return value

    def _run(self,data,size,mode):
        buf=C.create_string_buffer(size)
        rc=self._call(data,len(data),mode,buf,size)
        if rc:
            raise Refused(rc)
        return buf.raw

    def _block(self,paths,mode):
        data=b''.join(_encode(p) for p in paths)
        sizes=[OH+len(p[0])*EVENT for p in paths]
        buf=self._run(data,HEAD+sum(sizes),mode)
        n,sign,magnitude=unpack_from('<IIQ',buf)
        require(n==len(paths) and sign<=2,'frame count')
        offset=HEAD
        result=[]
        for p,width in zip(paths,sizes):
            result.append(_read(buf,offset,p))
            offset+=width
        if not mode:
            require(sign==magnitude==0,'batch header')
            return result
        left,right=result
        delta=SIGN[sign]*magnitude
        require((sign==0)==(magnitude==0) and delta==right['root']-left['root'],'difference')
        same=len(left['values'])==len(right['values'])
        changes=[y-x for x,y in zip(left['values'],right['values'])] if same else None
        return dict(before=left,after=right,delta=delta,sign=SIGN[sign],value_deltas=changes,
                    same_bounds=paths[0][2:]==paths[1][2:],same_horizon=same,
                    same_discounts=same and all(a[1]==b[1] for a,b in zip(paths[0][0],paths[1][0])))

    def evaluate(self,events,terminal,lower,upper):
        return self._block([_path((events,terminal,lower,upper))],0)[0]

    def batch(self,paths):
        results=[]
        chunk=[]
        source=0
        dest=HEAD
        for item in paths:
            p=_path(item)
            src=28+len(p[0])*16
            out=OH+len(p[0])*EVENT
            if source+src>MAX or dest+out>MAX:
                results.extend(self._block(chunk,0))
                chunk=[]
                source=0
                dest=HEAD
            source+=src
            dest+=out
            chunk.append(p)
        if chunk:
            results.extend(self._block(chunk,0))
        require(results,'empty paths')
        return results

    def compare(self,before,after):
        return self._block([_path(before),_path(after)],1)

    def explain(self,before,after,reference='before'):
        """Exact arithmetic decomposition of the raw root change; same horizon only."""
        require(reference in ('before','after'),'reference')
        paths=_path(before),_path(after)
        pair=self._block(paths,1)
        require(pair['same_horizon'],'equal horizons required')
        left,right=pair['before'],pair['after']
        weight=1
        scale=1
        amounts=[0]*4
        for i,((a,x),(b,y)) in enumerate(zip(paths[0][0],paths[1][0])):
            # d' * v' - d * v = d * (v' - v) + (d' - d) * v', or its reverse.
            d,next_value=(x,right['values'][i+1]) if reference=='before' else (y,left['values'][i+1])
            change=(Q*(b-a),(y-x)*next_value,
                    right['rounding_residuals'][i]-left['rounding_residuals'][i],
                    Q*(right['adjustments'][i]-left['adjustments'][i]))
            amounts=[Q*total+weight*diff for total,diff in zip(amounts,change)]
            scale*=Q
            weight*=d
        names=('instant','discount','rounding','projection','terminal')
        amounts.append(weight*(paths[1][1]-paths[0][1]))
        require(sum(amounts)==scale*pair['delta'],'decomposition')
        return {key:Fraction(v,scale) for key,v in zip(names,amounts)}
