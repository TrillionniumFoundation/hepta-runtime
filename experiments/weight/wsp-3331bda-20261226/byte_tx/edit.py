"""Strict, length-preserving safetensors byte edits in private snapshots."""
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from struct import pack,unpack_from
import json,ctypes as C

from build import sha,require,verify
from emit import ROOT,PAGE,BATCH,MAXFILE,MAX,MAGIC

U=C.c_uint64
P=C.c_void_p
WIDTH={k:v for v,keys in ((1,'BOOL U8 I8 F8_E4M3 F8_E5M2 F8_E4M3FN F8_E8M0'),
                         (2,'U16 I16 F16 BF16'),(4,'U32 I32 F32'),(8,'U64 I64 F64 C64'))
                   for k in keys.split()}


class Rejected(ValueError):
    def __init__(self,code,at):
        self.status=code&0xffffffff
        self.abi=code>>32
        self.at=at
        super().__init__('HIA refused',self.abi,self.status,at)


@dataclass(frozen=True)
class Span:
    offset:int
    old:bytes
    new:bytes

    def __post_init__(self):
        require(type(self.offset) is int and 0<=self.offset<=MAXFILE,'offset')
        require(type(self.old) is bytes and type(self.new) is bytes and
                len(self.old)==len(self.new) and 0<len(self.old)<=MAXFILE,'span length')

    def reverse(self):
        return Span(self.offset,self.new,self.old)


@dataclass(frozen=True)
class Edition:
    data:bytes
    journal:bytes
    source:str
    target:str
    segments:int
    pages:int
    batches:int
    declared_bytes:int


def _mapping(pairs):
    d=dict(pairs)
    require(len(d)==len(pairs),'duplicate key')
    return d


def layout(blob):
    require(type(blob) is bytes and 10<=len(blob)<=MAXFILE,'immutable safetensors bytes')
    n=unpack_from('<Q',blob)[0]
    h=n+8
    require(2<=n<=100_000_000 and h<=len(blob) and blob[8]==123,'header length')
    s=blob[8:h].decode('utf-8')
    obj,end=json.JSONDecoder(object_pairs_hook=_mapping).raw_decode(s)
    require(type(obj) is dict and not s[end:].strip(' '),'header padding')
    meta=obj.pop('__metadata__',{})
    require(type(meta) is dict and all(type(v) is str for v in meta.values()),'metadata')
    for k,v in meta.items():
        k.encode()
        v.encode()
    tensors=[]
    for name,q in obj.items():
        name.encode()
        require(type(q) is dict and set(q)=={'shape','dtype','data_offsets'},'tensor fields')
        dtype=q['dtype']
        require(type(dtype) is str and dtype in WIDTH,'unsupported dtype')
        shape=q['shape']
        require(type(shape) is list and len(shape)<=64 and
                all(type(d) is int and 0<=d<=MAXFILE for d in shape),'shape')
        size=WIDTH[dtype]
        for d in shape:
            size*=d
            require(size<=MAXFILE,'tensor extent')
        bounds=q['data_offsets']
        require(type(bounds) is list and len(bounds)==2 and
                all(type(d) is int and 0<=d<=len(blob)-h for d in bounds),'offsets')
        a,b=bounds
        require(b-a==size,'dtype extent')
        tensors.append((a+h,b+h,name))
    prev=h
    nonempty=[]
    for a,b,name in sorted(tensors):
        require(a==prev,'hole or overlap')
        prev=b
        if a<b:
            nonempty.append((a,b,name))
    require(prev==len(blob),'unclaimed bytes')
    return h,tuple(nonempty)


def diff(parent,candidate,*,gap=0):
    h,tensors=layout(parent)
    require(type(candidate) is bytes and len(candidate)==len(parent) and
            candidate[:h]==parent[:h],'layout changed')
    require(type(gap) is int and 0<=gap<=MAXFILE,'gap')
    result=[]
    for a,b,name in tensors:
        start=last=None
        for lo in range(a,b,PAGE):
            hi=min(lo+PAGE,b)
            if parent[lo:hi]==candidate[lo:hi]:
                continue
            for i in range(lo,hi):
                if parent[i]==candidate[i]:
                    continue
                if start is None:
                    start=i
                elif i-last>gap+1:
                    result.append(Span(start,parent[start:last+1],candidate[start:last+1]))
                    start=i
                last=i
        if start is not None:
            result.append(Span(start,parent[start:last+1],candidate[start:last+1]))
    return tuple(result)


def _pages(spans,length):
    group={}
    for s in spans:
        delta=0
        while delta<len(s.old):
            absolute=s.offset+delta
            base=absolute//PAGE*PAGE
            take=min(len(s.old)-delta,PAGE-absolute+base)
            group.setdefault(base,[]).append((absolute-base,s.old[delta:delta+take],
                                             s.new[delta:delta+take]))
            delta+=take
    result={}
    for base,v in group.items():
        packet=bytearray(pack('<4IQ',MAGIC,len(v),min(PAGE,length-base),0,base))
        for pos,old,new in v:
            packet+=pack('<II',pos,len(old))+old+new
        require(len(packet)<=MAX,'page budget')
        result[base]=bytes(packet)
    return result


def _wrap(items,size):
    data=bytearray(pack('<8sQQ',b'INVLOG01',size,len(items)))
    for base,b in items.items():
        data+=pack('<I',len(b))+b
    return bytes(data)


def _read(wire,length):
    require(type(wire) is bytes and len(wire)>=24,'journal')
    tag,n,count=unpack_from('<8sQQ',wire)
    require(tag==b'INVLOG01' and n==length and count<=(n+PAGE-1)//PAGE,'log header')
    pos=24
    frames={}
    spans=[]
    for _ in range(count):
        require(pos+4<=len(wire),'frame size')
        size=unpack_from('<I',wire,pos)[0]
        pos+=4
        require(24<=size<=MAX and pos+size<=len(wire),'frame bounds')
        b=wire[pos:pos+size]
        pos+=size
        magic,k,m,reserved,base=unpack_from('<4IQ',b)
        require(magic==MAGIC and base<length and base%PAGE==0 and
                m==min(PAGE,length-base) and 0<k<=m and not reserved and base not in frames,'frame')
        frames[base]=b
        j=24
        for _ in range(k):
            require(j+8<=len(b),'run')
            where,amount=unpack_from('<II',b,j)
            j+=8
            require(0<amount<=m-where and j+2*amount<=len(b),'run size')
            spans.append(Span(base+where,b[j:j+amount],b[j+amount:j+2*amount]))
            j+=2*amount
        require(j==len(b),'unused frame')
    require(pos==len(wire),'unused log')
    return tuple(spans),frames


class Engine:
    def __init__(self,folder=ROOT,*,expected_binary=None):
        folder=Path(folder).resolve()
        self.record=verify(folder)
        if expected_binary is not None:
            require(self.record['binary']==expected_binary,'binary pin')
        self.lib=C.CDLL(str(folder/'spans.so'))
        self.schedule=self.lib.tx_schedule
        self.schedule.argtypes=[P,U,U,U,U,U,U,U,P,U]
        self.schedule.restype=U
        self.patch=self.lib.tx_patch
        self.patch.argtypes=[P,U,P,U,U,P,U,P,U]
        self.patch.restype=U

    def _validate(self,spans,h,tensors,length,permit):
        if permit is not None:
            require(type(permit) is frozenset and permit<={t[2] for t in tensors},'allowlist')
        starts=[x[0] for x in tensors]
        require(tensors or not spans,'no payload')
        total=len(spans)
        require(total<=1<<31,'count')
        first=0
        prev=h
        batches=0
        while True:
            rows=spans[first:first+BATCH]
            buf=bytearray()
            for v in rows:
                l,r,name=tensors[max(0,bisect_right(starts,v.offset)-1)]
                require(permit is None or name in permit,'tensor denied')
                buf+=pack('<QQQQ',v.offset,len(v.old),l,r)
            dst=C.create_string_buffer(16)
            rc=self.schedule(bytes(buf),len(buf),len(rows),first,total,h,length,prev,dst,16)
            if rc:
                raise Rejected(rc,first)
            seen,cursor=unpack_from('<QQ',dst.raw)
            require(seen==first+len(rows) and cursor==(rows[-1].offset+len(rows[-1].old)
                                               if rows else h),'schedule receipt')
            batches+=1
            first,prev=seen,cursor
            if seen==total:
                return batches

    def _page(self,source,packet,base):
        out=C.create_string_buffer(len(source))
        reverse=C.create_string_buffer(len(packet))
        rc=self.patch(source,len(source),packet,len(packet),base,out,len(source),reverse,len(packet))
        if rc:
            raise Rejected(rc,base)
        return out.raw,reverse.raw

    def stage(self,blob,spans,*,expected,target,permit=None):
        return self._stage(blob,spans,expected,target,permit,None)

    def _stage(self,blob,spans,expected,target,permit,frames):
        require(type(blob) is bytes and sha(blob)==expected,'parent digest')
        require(type(spans) is tuple and all(type(x) is Span for x in spans),'tuple of Span')
        ordered=tuple(sorted(spans,key=lambda x:x.offset))
        h,tensors=layout(blob)
        batches=self._validate(ordered,h,tensors,len(blob),permit)
        controls=_pages(ordered,len(blob))
        if frames is not None:
            require(list(frames.items())==list(controls.items()),'inverse frame ordering')
            controls=frames
        y=bytearray(blob)
        undo={}
        for base,packet in controls.items():
            x=blob[base:base+PAGE]
            value,undo[base]=self._page(x,packet,base)
            y[base:base+len(value)]=value
        result=bytes(y)
        require(sha(result)==target and result[:h]==blob[:h],'candidate digest')
        check=_pages(tuple(x.reverse() for x in ordered),len(blob))
        require(check==undo,'native inverse')
        return Edition(result,_wrap(undo,len(blob)),expected,target,len(spans),len(controls),batches,
                       sum(len(x.old) for x in ordered))

    def apply(self,blob,spans,*,expected,target,permit=None):
        return self.stage(blob,spans,expected=expected,target=target,permit=permit).data

    def revert(self,blob,spans,*,expected,target,permit=None):
        require(type(spans) is tuple and all(type(x) is Span for x in spans),'tuple of Span')
        return self.apply(blob,tuple(x.reverse() for x in spans),expected=expected,target=target,
                          permit=permit)

    def undo(self,blob,journal,*,expected,target,log_sha256,permit=None):
        require(type(journal) is bytes and sha(journal)==log_sha256,'inverse digest')
        require(type(blob) is bytes and sha(blob)==expected,'input')
        spans,frames=_read(journal,len(blob))
        return self._stage(blob,spans,expected,target,permit,frames).data
