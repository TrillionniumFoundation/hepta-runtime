"""Native quartet planner. Exact input integers, immutable batches and cached full masks."""
from dataclasses import dataclass
from itertools import combinations,islice
from math import comb
from heapq import nlargest
from random import Random
from pathlib import Path
from struct import pack,unpack_from
from copy import deepcopy
import ctypes as C
from quadbuild import require,sha,verify
from quademit import ROOT,N,T,LIMIT,HALF,ROW,INDEX,WORK,OUT,SIZE,HEAD,TOTAL,PAD,NAMES

U=C.c_uint64
P=C.c_void_p
TOP=1<<96


class Refused(ValueError):
    def __init__(self,code):
        self.status=code&0xffffffff
        self.abi=code>>32
        super().__init__('native refusal',self.abi,self.status)


@dataclass(frozen=True)
class _Row:
    q:tuple
    r:int
    raw:bytes
    hints:bytes
    score:int


def _sample():
    # An ordering heuristic only. The machine must still verify every constraint.
    rng=Random(40219923)
    return tuple(tuple(rng.sample(range(N),4)) for _ in range(128))


_SAMPLES=_sample()


def _parse(rows):
    incoming=tuple(islice(rows,LIMIT+1))
    require(1<=len(incoming)<=LIMIT,'row count')
    out=[]
    for item in incoming:
        fields=tuple(islice(item,3))
        require(len(fields)==2,'constraint expected')
        q=tuple(islice(fields[0],N+1))
        r=fields[1]
        require(len(q)==N and all(type(v) is int and 0<=v<=TOP for v in (*q,r)),'integer domain')
        raw=b''.join(v.to_bytes(13,'little') for v in (*q,r))
        h=bytes(min(T,v*T//r) if r else T for v in q)
        score=sum(h[i]+h[j]+h[k]+h[l]<T for i,j,k,l in _SAMPLES)
        out.append(_Row(q,r,raw,h,score))
    return tuple(out)


def _digest(rows,tag=b'QUADS001'):
    return sha(pack('<8sII',tag,N,len(rows))+b''.join(row.raw for row in rows))


def _implies(a,b):
    return sum(nlargest(4,(x-y for x,y in zip(a.q,b.q))))<=a.r-b.r


def _encode(batch,dominance):
    previous={}
    raw=bytearray()
    for j,row in enumerate(batch):
        hint=65535
        if dominance and j:
            # Cheap proposals for the HIA-verified exact implication test.
            candidates=(previous.get(row.hints),j-1,0)
            for i in dict.fromkeys(candidates):
                if i is not None and _implies(batch[i],row):
                    hint=i
                    break
        previous[row.hints]=j
        raw+=row.raw+row.hints+pack('<H',hint)
    return bytes(raw)


def rank(i,j,k,l):
    require(0<=i<j<k<l<N,'ascending indices')
    return (TOTAL-comb(N-i,4)+comb(N-i-1,3)-comb(N-j,3)
            +comb(N-j-1,2)-comb(N-k,2)+l-k-1)


def unrank(index):
    require(type(index) is int and 0<=index<TOTAL,'rank')
    result=[]
    left=0
    for size in (4,3,2,1):
        start=comb(N-left,size)
        right=N-size+1
        while right-left>1:
            mid=(left+right)//2
            if start-comb(N-mid,size)<=index:
                left=mid
            else:
                right=mid
        result.append(left)
        index-=start-comb(N-left,size)
        left+=1
    return tuple(result)


def _check(mask,index,quad,rows):
    require(rank(*quad)==index and mask[index//8]&(1<<(index%8)),'rank readback')
    require(all(sum(r.q[i] for i in quad)>=r.r for r in rows),'survivor failed')


def _inspect(data,wire,n,seed,early):
    m,kept,groups,count,i,j,k,l,index,done,visits,hard=unpack_from('<12I',data)
    mask=data[HEAD:]
    bits=int.from_bytes(mask,'little')
    require(m==n and 1<=kept<=n and len(mask)==SIZE and bits.bit_length()<=TOTAL and
            bits.bit_count()==count and hard<=visits<=n*TOTAL,'count readback')
    require(1<=groups<=4851 and done==int(groups==4851) and
            (done or (early and count)),'search completeness')
    if seed:
        require(len(seed)==SIZE and bits&~int.from_bytes(seed,'little')==0,'nonmonotone mask')
    first=None
    if count:
        first=(i,j,k,l)
        require(rank(*first)==index==(bits&-bits).bit_length()-1,'first readback')
    else:
        require((i,j,k,l,index)==(PAD,)*5,'empty first')
    stage=dict(rows=m,kept=kept,groups=groups,remaining=count,visits=visits,exact=hard,
               exhaustive=bool(done),wire_sha256=sha(wire),mask_sha256=sha(mask),
               prior_sha256=sha(seed) if seed else None)
    return stage,first,mask


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        p=Path(folder).resolve()
        self.receipt=verify(p)
        if expected_binary is not None:
            require(expected_binary==self.receipt['binary'],'binary identity')
        self.lib=C.CDLL(str(p/'quartets.so'))
        self._call=getattr(self.lib,NAMES[0])
        self._call.argtypes=[P,U,P,U,U,P,U,P,U]
        self._call.restype=U

    def _run(self,wire,n,seed=b'',early=False):
        w=C.create_string_buffer(WORK)
        out=C.create_string_buffer(OUT)
        rc=self._call(wire,len(wire),seed,len(seed),n+(int(early)<<16),w,WORK,out,OUT)
        if rc:
            raise Refused(rc)
        return out.raw

    def prepare(self,rows,*,expected_input=None,order='guided',dominance=True):
        return _Plan(self,_parse(rows),expected_input,order,dominance)

    def enumerate(self,rows,**options):
        return self.prepare(rows,**options).enumerate()

    def certify(self,rows,**options):
        return self.prepare(rows,**options).certify()

    def first(self,rows,**options):
        return self.prepare(rows,**options).first()


class _Plan:
    def __init__(self,engine,rows,expected_input,order,dominance,parent=None):
        require(1<=len(rows)<=LIMIT,'combined row count')
        require(order in ('guided','natural') and type(dominance) is bool,'schedule')
        self._engine,self._rows=engine,rows
        self._order,self._dominance=order,dominance
        self._pin=_digest(rows)
        if expected_input is not None:
            require(expected_input==self._pin,'input digest')
        self._full=None
        self._first=None
        self._seed=b''
        self._prior=()
        offset=0
        if parent is not None and parent._full is not None:
            meta,self._seed=parent._full
            self._prior=tuple(meta['stages'])
            offset=len(parent._rows)
            require(_digest(rows[:offset])==meta['input_sha256'] and
                    sha(self._seed)==meta['mask_sha256'],'parent readback')
        fresh=rows[offset:]
        if order=='guided':
            fresh=sorted(fresh,key=lambda x:(-x.score,sum(x.hints)))
        self._panels=[]
        for i in range(0,len(fresh),HALF):
            batch=fresh[i:i+HALF]
            self._panels.append((_encode(batch,dominance),len(batch)))

    def _query(self,early):
        stages=list(self._prior)
        seed=self._seed
        for index,(wire,n) in enumerate(self._panels):
            stop=early and index==len(self._panels)-1
            raw=self._engine._run(wire,n,seed,stop)
            stage,first,seed=_inspect(raw,wire,n,seed,stop)
            stages.append(stage)
        if first is not None:
            _check(seed,rank(*first),first,self._rows)
        if self._first is not None:
            require(first==self._first,'early query changed')
        self._first=first
        if stage['exhaustive']:
            count=stage['remaining']
            meta=dict(rows=len(self._rows),total=TOTAL,covered=TOTAL-count,remaining=count,
                      complete=count==0,example=list(first) if first is not None else None,
                      input_sha256=self._pin,triple_input_sha256=_digest(self._rows,b'TRIPLES1'),
                      mask_sha256=sha(seed),program=self._engine.receipt['program'],stages=stages)
            require(sum(x['rows'] for x in stages)==len(self._rows),'incomplete stages')
            self._full=meta,seed

    def first(self):
        if self._first is None and self._full is None:
            self._query(True)
        return self._first

    def enumerate(self):
        if self._full is None:
            self._query(False)
        info,data=self._full
        return deepcopy(info),data

    def certify(self):
        return self.enumerate()[0]

    def survivors(self):
        info,mask=self.enumerate()
        if info['remaining']>100000:
            for j,quad in enumerate(combinations(range(N),4)):
                if mask[j>>3]&(1<<(j&7)):
                    yield quad
        elif info['remaining']:
            for i,byte in enumerate(mask):
                while byte:
                    bit=byte&-byte
                    yield unrank((i<<3)+bit.bit_length()-1)
                    byte^=bit

    def extend(self,extra_rows,*,expected_input=None):
        return _Plan(self._engine,self._rows+_parse(extra_rows),expected_input,
                     self._order,self._dominance,self)
