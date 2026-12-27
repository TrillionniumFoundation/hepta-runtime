"""Lossless UTF-8 object coordinates and a second semantic parser."""
from dataclasses import dataclass
from array import array
from struct import pack
import json,re
from emit import LIMIT,MAX,OBS,SPEC
from build import require

KINDS=('any','str','bool','int','float','null','object','array','number')
NUM=re.compile(r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
SPACE=re.compile(r'[ \n\r\t]*')


@dataclass(frozen=True)
class Spec:
    keys:tuple
    types:tuple|None=None

    def __post_init__(self):
        require(type(self.keys) is tuple and len(self.keys)<=LIMIT,'keys tuple')
        require(all(type(x) is str for x in self.keys) and len(set(self.keys))==len(self.keys),'declared keys')
        require(sum(len(x.encode()) for x in self.keys)+8+12*len(self.keys)<=MAX,'contract bytes')
        if self.types is None:
            object.__setattr__(self,'types',('any',)*len(self.keys))
        require(type(self.types) is tuple and len(self.keys)==len(self.types) and
                all(type(x) is str and x in KINDS for x in self.types),'types tuple')

    def wire(self):
        n=len(self.keys)
        data=bytearray(pack('<II',SPEC,n))
        keys=bytearray()
        for name,typ in zip(self.keys,self.types):
            k=name.encode()
            data+=pack('<III',KINDS.index(typ),8+12*n+len(keys),len(k))
            keys+=k
        return bytes(data+keys)


@dataclass(frozen=True)
class Member:
    name:str
    start:int
    keyend:int
    colon:int
    value:int
    end:int
    sep:int
    after:int
    kind:int


@dataclass(frozen=True)
class Node:
    start:int
    end:int
    members:tuple

    def observed(self):
        n=len(self.members)
        require(n<=LIMIT,'member limit')
        prefix=(self.members[0].start if n else self.end)-self.start
        data=bytearray(pack('<IIII',OBS,n,self.end-self.start,prefix))
        keys=bytearray()
        for f in self.members:
            k=f.name.encode()
            row=(f.start,f.keyend,f.colon,f.value,f.end,f.sep,f.after)
            data+=pack('<10I',*(u-self.start for u in row),f.kind,16+40*n+len(keys),len(k))
            keys+=k
        require(len(data)+len(keys)<=MAX,'observation bytes')
        return bytes(data+keys)

    def reference(self,body,contract):
        by_name={v.name:i for i,v in enumerate(self.members)}
        require(len(by_name)==len(contract.keys) and set(by_name)==set(contract.keys),'key mismatch')
        plan=tuple(by_name[x] for x in contract.keys)
        pos=self.start
        cutoff=self.members[0].start-pos if self.members else len(body)
        out=[body[:cutoff]]
        for dst,src,want in zip(self.members,plan,contract.types):
            item=self.members[src]
            kind=KINDS[item.kind]
            require(want in ('any',kind) or (want=='number' and kind in ('int','float')),'type mismatch')
            out.append(body[item.start-pos:item.end-pos])
            out.append(body[dst.end-pos:dst.after-pos])
        return b''.join(out),plan


def semantic(data):
    def obj(pairs):
        v=dict(pairs)
        require(len(v)==len(pairs),'repeated name')
        return v
    def invalid(x):
        raise ValueError('nonfinite')
    return json.loads(data.decode('utf-8'),object_pairs_hook=obj,
                      parse_float=lambda s:('float',s),parse_int=lambda s:('int',s),
                      parse_constant=invalid)


class Document:
    def __init__(self,data):
        require(type(data) is bytes and 2<=len(data)<=MAX,'raw UTF-8 bytes')
        t=self.text=data.decode('utf-8')
        if t.isascii():
            self.off=range(len(t)+1)
        else:
            pos=array('I',(i for i,b in enumerate(data) if b&192!=128))
            pos.append(len(data))
            self.off=pos
        self.objects={}
        self.total=0
        end,kind=self._value(self._skip(0),(),0)
        require(kind==6 and self._skip(end)==len(t),'root object and EOF')
        self.value=semantic(data)

    def _skip(self,i):
        return SPACE.match(self.text,i).end()

    def _ch(self,i):
        require(i<len(self.text),'truncation')
        return self.text[i]

    def _string(self,i):
        require(self._ch(i)=='"','quoted string')
        text,end=json.decoder.scanstring(self.text,i+1,True)
        text.encode('utf-8')
        return text,end

    def _value(self,i,path,depth):
        self.total+=1
        require(depth<=48 and self.total<=65536,'parse capacity')
        c=self._ch(i)
        if c=='"':
            return self._string(i)[1],1
        if c=='{':
            pos=self.off
            j=self._skip(i+1)
            fields=[]
            seen=set()
            if self._ch(j)!='}':
                while True:
                    k,ke=self._string(j)
                    require(k not in seen,'duplicate key')
                    seen.add(k)
                    colon=self._skip(ke)
                    require(self._ch(colon)==':','colon')
                    val=self._skip(colon+1)
                    end,kind=self._value(val,path+(k,),depth+1)
                    sep=self._skip(end)
                    stop=self._ch(sep)=='}'
                    require(stop or self._ch(sep)==',','object separator')
                    after=sep+1 if stop else self._skip(sep+1)
                    fields.append(Member(k,*(pos[x] for x in (j,ke,colon,val,end,sep,after)),kind))
                    if stop:
                        break
                    j=after
            else:
                after=j+1
            self.objects[path]=Node(pos[i],pos[after],tuple(fields))
            return after,6
        if c=='[':
            j=self._skip(i+1)
            if self._ch(j)==']':
                return j+1,7
            count=0
            while True:
                j,_=self._value(j,path+(count,),depth+1)
                j=self._skip(j)
                if self._ch(j)==']':
                    return j+1,7
                require(self._ch(j)==',','array separator')
                j=self._skip(j+1)
                count+=1
        for text,kind in (('true',2),('false',2),('null',5)):
            if self.text.startswith(text,i):
                return i+len(text),kind
        m=NUM.match(self.text,i)
        require(m is not None,'number')
        return m.end(),4 if any(x in m[0] for x in '.eE') else 3
