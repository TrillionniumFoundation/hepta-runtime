"""Conservative integer support cuts. HIA re-derives and checks all proposed quotients."""
from collections.abc import Mapping
from fractions import Fraction
from pathlib import Path
from struct import pack,unpack_from,iter_unpack
from itertools import islice
from hashlib import sha256
import ctypes as C
from spbuild import require,verify,sha
from spemit import (ROOT,N,D,KEEP,FREE,FEATURE,ACTIVE,ROW,MAX,BASE,INT,START,WORK,MASS,
                    RPOS,RNEG,PROJ,QV,MUST,OUT,NAMES)

U=C.c_uint64
P=C.c_void_p
Q=1<<128
DIV=1<<90
LIMIT=1<<96


class Refused(ValueError):
    def __init__(self,code):
        self.status=code&0xffffffff
        self.abi=code>>32
        cause={1:'layout',2:'length',3:'signed inputs or mass',4:'threshold quotient',
               5:'column quotient, projection or range'}
        super().__init__('native refusal',self.abi,self.status,cause.get(self.status,'ABI'))


def _real(x):
    if type(x) is float:
        return x
    if type(x) in (int,Fraction):
        require(-1<=x<=1 and Fraction(float(x))==x,'inexact conversion')
        return float(x)
    raise ValueError('binary64 feature')


def _hidden(h):
    if type(h) in (bytes,bytearray):
        raw=bytes(h)
    else:
        try:
            view=memoryview(h)
        except TypeError:
            rows=tuple(islice(h,MAX//FEATURE+1))
            data=bytearray()
            for row in rows:
                words=tuple(islice(row,D+1))
                require(len(words)==D,'feature width')
                data+=pack('<49d',*map(_real,words))
            raw=bytes(data)
        else:
            require(view.ndim==2 and view.shape[1]==D and view.format in ('d','<d','=d','@d')
                    and view.nbytes<=MAX,'binary64 array shape or endian')
            raw=view.tobytes(order='C')
    require(FEATURE<=len(raw)<=MAX and len(raw)%FEATURE==0,'hidden size')
    quant=[]
    for (v,) in iter_unpack('<d',raw):
        require(-1.<=v<=1.,'hidden range')
        num,den=v.as_integer_ratio()
        mag,rem=divmod(abs(num)*Q,den)
        quant.append((-mag if num<0 else mag,int(rem!=0)))
    return raw,tuple(tuple(quant[i:i+D]) for i in range(0,len(quant),D))


def _bank(comparisons,old,rem_hi,n):
    allowed=tuple(islice(old,KEEP+1))
    require(len(allowed)==KEEP and all(type(i) is int and 0<=i<N for i in allowed)
            and allowed==tuple(sorted(set(allowed))),'allowed columns')
    require(type(rem_hi) is int and 1<=rem_hi<=Q,'upper budget')
    selected=set(allowed)
    data=bytearray(int(i in selected) for i in range(N))
    data+=rem_hi.to_bytes(18,'little')
    rows=[]
    for spec in comparisons:
        t=tuple(islice(spec,5))
        require(len(t)==4 and all(type(a) is int for a in t),'comparison')
        i,j,k,x=t
        require(0<=i<n and 0<=j<6 and 0<=k<6 and j!=k and abs(x)<=1024*Q,'comparison domain')
        data+=pack('<HBBB',i,j,k,int(x<0))+abs(x).to_bytes(18,'little')
        require(len(data)<=MAX,'bank length')
        rows.append(t)
    require(rows,'empty bank')
    return bytes(data),tuple(rows),allowed,tuple(i for i in range(N) if i not in selected)


def _terms(left,n):
    require(isinstance(left,Mapping),'multipliers mapping')
    items=[]
    seen=set()
    for i,v in left.items():
        require(type(i) is int and 0<=i<n and i not in seen,'index')
        require(type(v) is int and 0<=v<=INT,'weight')
        seen.add(i)
        if v:
            items.append((i,v))
    require(1<=len(items)<=ACTIVE and sum(v for i,v in items)<=INT,'active count or mass')
    return tuple(sorted(items))


def _uint(data,start,n):
    return int.from_bytes(data[start:start+n],'little')


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        p=Path(folder).resolve()
        self.receipt=verify(p)
        if expected_binary is not None:
            require(expected_binary==self.receipt['binary'],'binary identity')
        self.lib=C.CDLL(str(p/'cuts.so'))
        self._call=getattr(self.lib,NAMES[0])
        self._call.argtypes=[P,U,P,U,P,U,P,U]
        self._call.restype=U

    def _run(self,h,g,q):
        result=C.create_string_buffer(WORK)
        rc=self._call(h,len(h),g,len(g),q,len(q),result,WORK)
        if rc:
            raise Refused(rc)
        return result.raw

    def prepare(self,hidden,comparisons,old,rem_hi,*,expected_input=None):
        return _Plan(self,hidden,comparisons,old,rem_hi,expected_input)


class _Plan:
    def __init__(self,engine,hidden,comparisons,old,rem_hi,expected_input):
        self._engine=engine
        self._h,self._quant=_hidden(hidden)
        self._g,self._rows,self.old,self.free=_bank(comparisons,old,rem_hi,len(self._quant))
        self._budget=rem_hi
        header=pack('<8sII',b'SUPPT128',len(self._quant),len(self._rows))
        self.input_sha256=sha(header+self._h+self._g)
        if expected_input is not None:
            require(expected_input==self.input_sha256,'input digest')

    def _proposal(self,left):
        terms=_terms(left,len(self._rows))
        mass=0
        rhs=0
        g=[0]*N
        err=[0]*N
        for i,a in terms:
            state,t,c,k=self._rows[i]
            mass+=a
            rhs-=a*k
            for action,weight in ((t,a),(c,-a)):
                if 1<=action<=3:
                    base=D*(action-1)
                    for j,(v,sticky) in enumerate(self._quant[state],base):
                        g[j]+=weight*v
                        if sticky:
                            err[j]+=a
        # Quotient hints only. No proposed value is used without native re-evaluation.
        norm=mass**2
        threshold=max(rhs,0)**2*DIV//(norm*Q*self._budget)
        require(threshold<1<<120,'raw threshold width')
        den=norm*Q**2
        qs=[((abs(v)+u)**2*DIV+den-1)//den for v,u in zip(g,err)]
        hints=threshold.to_bytes(QV,'little')+b''.join(v.to_bytes(12,'little') for v in qs)
        body=b''.join(pack('<HQ',i,w) for i,w in terms)
        return hints+body,mass,rhs,qs,threshold

    def _derive(self,left):
        q,mass,rhs,qs,t=self._proposal(left)
        w=self._engine._run(self._h,self._g,q)
        require(_uint(w,MASS,9)==mass and _uint(w,RPOS,27)-_uint(w,RNEG,27)==rhs,'aggregate')
        proj=_uint(w,PROJ,15)
        must=_uint(w,MUST,15)
        retained=[_uint(w,OUT+j*12,12) for j in range(FREE)]
        require(proj==sum(qs[i] for i in self.old) and must==max(t-proj,0)<=LIMIT
                and retained==[qs[i] for i in self.free],'projection readback')
        return ((retained,must) if must else None),q,w,mass

    def derive(self,left):
        return self._derive(left)[0]

    def batch(self,witnesses):
        results=[]
        count=max_size=max_mass=0
        queries=sha256()
        outputs=sha256()
        for left in witnesses:
            row,q,w,m=self._derive(left)
            size=(len(q)-START)//10
            count+=size
            max_size=max(max_size,size)
            max_mass=max(max_mass,m)
            queries.update(pack('<I',size)+q)
            outputs.update(w[MUST:])
            results.append(row)
        require(results,'empty query list')
        info=dict(rows=len(results),nonempty=sum(x is not None for x in results),terms=count,
                  max_terms=max_size,max_mass=max_mass,input_sha256=self.input_sha256,
                  query_sha256=queries.hexdigest(),output_sha256=outputs.hexdigest(),
                  program=self._engine.receipt['program'])
        return results,info
