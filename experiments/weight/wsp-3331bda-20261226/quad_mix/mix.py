"""Checked adapter to positive-integer mixtures and exact four-column branch bounds."""
from pathlib import Path
from itertools import islice,combinations
from math import comb
from struct import pack,unpack_from
import ctypes as C
from mixbuild import require,verify,sha
from mixemit import N,COLS,ROW,CELL,LIMIT,MORE,COEF,MAX,ROOT,NAMES

U=C.c_uint64
P=C.c_void_p
TOP=1<<96
TOTAL=comb(N,4)
STATE=('open','all','reject')


class Refused(ValueError):
    def __init__(self,gate,code):
        self.status=code&0xffffffff
        self.abi=code>>32
        super().__init__(gate,self.abi,self.status)


def _values(rows,mixtures):
    inp=tuple(islice(rows,LIMIT+1))
    require(1<=len(inp)<=LIMIT,'original rows')
    pairs=[]
    for row in inp:
        parts=tuple(islice(row,3))
        require(len(parts)==2,'row')
        q,r=tuple(islice(parts[0],N+1)),parts[1]
        require(len(q)==N and all(type(v) is int and 0<=v<=TOP for v in (*q,r)),'integer domain')
        pairs.append((q,r))
    coefs=[]
    for mix in islice(mixtures,MORE+1):
        vector=tuple(islice(mix,len(inp)+1))
        require(len(vector)==len(inp) and all(type(v) is int and 0<=v<=COEF for v in vector)
                and any(vector),'multiplier')
        coefs.append(vector)
    require(len(coefs)<=MORE,'too many multipliers')
    return tuple(pairs),tuple(coefs)


def _wire(rows,coefs):
    g=b''.join(v.to_bytes(13,'little') for q,r in rows for v in (*q,r))
    z=b''.join(pack('<%dH'%len(rows),*mix) for mix in coefs)
    return g,z


def _decode(table):
    return tuple(tuple(int.from_bytes(table[j:j+CELL],'little')
                       for j in range(base,base+COLS*CELL,CELL))
                 for base in range(0,len(table),COLS*CELL))


def _order(fields):
    return b''.join(bytes(sorted(range(N),key=x.__getitem__)) for x in fields)


def _prefix(value):
    prefix=tuple(islice(value,5))
    require(len(prefix)<=4 and all(type(i) is int and 0<=i<=N-4+j and
            (not j or prefix[j-1]<i) for j,i in enumerate(prefix)),'illegal prefix')
    return prefix


def _queries(prefixes):
    return b''.join(bytes((len(p),*p))+bytes([255])*(4-len(p)) for p in prefixes)


def _read(data,offset,values,n,prefix):
    single,joined,witness=unpack_from('<BBH',data,offset)
    start=offset+4
    parts=[]
    bad=None
    all_pass=True
    for j,row in enumerate(values):
        r=row[-1]
        at=start+33*j
        lo=int.from_bytes(data[at:at+16],'little')
        hi=int.from_bytes(data[at+16:at+32],'little')
        code=data[at+32]
        require(lo<=hi and code==(2 if hi<r else 1 if lo>=r else 0),'bounds readback')
        if code==2 and bad is None:
            bad=j
        all_pass&=code==1
        parts.append((lo,hi,r))
        status=2 if bad is not None else int(all_pass)
        if j+1==n:
            require(single==status,'original classification')
    require(status==joined and witness==(65535 if bad is None else bad),'joint classification')
    return dict(prefix=prefix,single=STATE[single],joint=STATE[joined],witness=bad,bounds=parts)


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        p=Path(folder).resolve()
        self.receipt=verify(p)
        if expected_binary is not None:
            require(expected_binary==self.receipt['binary'],'binary identity')
        self.lib=C.CDLL(str(p/'bounds.so'))
        self._forge=getattr(self.lib,NAMES[0])
        self._forge.argtypes=[P,U,P,U,U,P,U]
        self._forge.restype=U
        self._bound=getattr(self.lib,NAMES[1])
        self._bound.argtypes=[P,U,P,U,P,U,U,P,U]
        self._bound.restype=U

    def _materialize(self,g,z,n,m):
        size=(n+m)*COLS*CELL
        buf=C.create_string_buffer(size)
        rc=self._forge(g,len(g),z,len(z),n+(m<<16),buf,size)
        if rc:
            raise Refused('form',rc)
        return buf.raw

    def _run(self,table,order,query,n,m):
        length=(4+33*(n+m))*(len(query)//5)
        buf=C.create_string_buffer(length)
        rc=self._bound(table,len(table),order,len(order),query,len(query),n+(m<<16),buf,length)
        if rc:
            raise Refused('bounds',rc)
        return buf.raw

    def prepare(self,rows,mixtures=(),*,expected_input=None):
        original,spec=_values(rows,mixtures)
        return _Plan(self,original,spec,expected_input)


class _Plan:
    def __init__(self,engine,rows,spec,expected_input):
        self._engine=engine
        self._rows=rows
        self._spec=spec
        self._n,self._m=n,m=len(rows),len(spec)
        g,z=_wire(rows,spec)
        code=pack('<8sIII',b'QMAX0001',N,n,m)+g+z
        self.pin=sha(code)
        if expected_input is not None:
            require(expected_input==self.pin,'input digest')
        self._table=engine._materialize(g,z,n,m)
        self.fields=_decode(self._table)
        require(self.fields[:n]==tuple((*q,r) for q,r in rows),'original copy')
        self._ids=_order(self.fields)
        self._width=4+33*(n+m)
        self._limit=MAX//self._width
        self.table_sha256=sha(self._table)

    def bounds(self,prefixes):
        it=iter(prefixes)
        result=[]
        while True:
            batch=tuple(map(_prefix,islice(it,self._limit)))
            if not batch:
                break
            frames=self._engine._run(self._table,self._ids,_queries(batch),self._n,self._m)
            result.extend(_read(frames,i*self._width,self.fields,self._n,p)
                          for i,p in enumerate(batch))
        require(len(result)>0,'query list')
        return result

    def search(self,depth=2):
        # HIA classifies complete prefix subtrees. At the chosen frontier
        # Python enumerates only unresolved leaves with the original rows.
        require(type(depth) is int and 0<=depth<=4,'depth')
        rejected=accepted=tested=hits=joint=0
        winner=None
        counts=[0]*(depth+1)
        def visit(level,d):
            nonlocal rejected,accepted,tested,hits,joint,winner
            children=[]
            for k in range(0,len(level),self._limit):
                reports=self.bounds(level[k:k+self._limit])
                for rec in reports:
                    prefix=rec['prefix']
                    first=prefix[-1]+1 if d else 0
                    ways=comb(N-first,4-d)
                    counts[d]+=1
                    action=rec['joint']
                    if action=='reject':
                        rejected+=ways
                        if rec['single']!='reject':
                            joint+=ways
                    elif action=='all':
                        accepted+=ways
                        pick=prefix+tuple(range(first,first+4-d))
                        winner=pick if winner is None else min(winner,pick)
                    elif d<depth:
                        children.extend(prefix+(u,) for u in range(first,N-3+d))
                        if len(children)>=self._limit:
                            visit(children,d+1)
                            children.clear()
                    else:
                        require(d<4,'undecided leaf')
                        for extra in combinations(range(first,N),4-d):
                            i,j,k1,l=prefix+extra
                            tested+=1
                            for q,r in self._rows:
                                if q[i]+q[j]+q[k1]+q[l]<r:
                                    break
                            else:
                                hits+=1
                                pick=(i,j,k1,l)
                                winner=pick if winner is None else min(winner,pick)
            if children:
                visit(children,d+1)
        visit([()],0)
        require(rejected+accepted+tested==TOTAL,'prefix coverage')
        if winner is not None:
            require(all(sum(q[i] for i in winner)>=r for q,r in self._rows),'first witness')
        return dict(count=hits+accepted,first=list(winner) if winner is not None else None,
                    rejected=rejected,accepted=accepted,direct=tested,mixed_only=joint,
                    branches=counts,input_sha256=self.pin,table_sha256=self.table_sha256,
                    program=self._engine.receipt['program'])
