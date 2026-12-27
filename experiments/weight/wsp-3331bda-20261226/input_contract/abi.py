"""Functional boundary checks against the documented borrowed-byte ABI."""
from contract import Engine,Spec,C,Document,Refused,require,MAX
from struct import unpack_from,pack_into
import json,sys
from pathlib import Path


def probe(e):
    original=b'{"a":true,"b":8}'
    node=Document(original).objects[()]
    obs=node.observed()
    target=Spec(('b','a'),('int','bool')).wire()
    count=2
    cap=5*count+1
    def buf(content):
        return C.create_string_buffer(content,len(content))
    def call(x=original,o=obs,t=target,w=cap,y=len(original)):
        out=buf(b'~'*y)
        scratch=buf(b'~'*w)
        rc=e._order(x,len(x),o,len(o),t,len(t),scratch,w,out,y)
        if rc:
            require(out.raw==b'~'*y,'changed on reject')
        else:
            require(out.raw==b'{"b":8,"a":true}' and
                    unpack_from('<2I',scratch.raw)==(1,0),'permutation')
        return rc
    require(call()==0,'native')
    def field(b,slot,value):
        tmp=bytearray(b)
        pack_into('<I',tmp,slot*4,value)
        return bytes(tmp)
    statuses=[]
    for label,pos,length in (('x',original,len(original)),('o',obs,len(obs)),('t',target,len(target))):
        for i in range(length):
            rc=call(**{label:pos[:i]})
            require(0<rc<1<<32,'truncated')
            statuses.append(rc)
    for k,v in [('x',original+b' '),('o',obs+b'\0'),('t',target+b'\0'),
                ('w',cap-1),('w',cap+1),('y',len(original)-1),('y',len(original)+1)]:
        code=call(**{k:v})
        require(0<code<1<<32,'size')
        statuses.append(code)
    for name,b in [('o',obs),('t',target)]:
        slots=(4+10*count) if name=='o' else (2+3*count)
        for i in range(slots):
            code=call(**{name:field(b,i,0xffffffff)})
            require(0<code<1<<32,'field')
            statuses.append(code)
    for key,value,want in [
        ('t',Spec(('a','x')).wire(),6),('t',Spec(('b','a')).wire()[:-1]+b'b',8),
        ('t',Spec(('b','a'),('float','bool')).wire(),7),
        ('o',obs[:-1]+b'a',6),('x',b'{"a";true,"b":8}',4),
        ('x',b'{"a":true;"b":8}',4),('x',b'{"a":1e00,"b":8}',4)]:
        rc=call(**{key:value})
        require(rc==want,('wrong refusal',rc,want))
        statuses.append(rc)

    # The wrapper permits identical read-only loans but the schemas still disagree.
    x,o,t,w,y=(buf(v) for v in (original,obs,target,b'~'*cap,b'~'*len(original)))
    rc=e._order(x,len(x),o,len(o),o,len(o),w,len(w),y,len(y))
    require(rc==2 and y.raw==b'~'*len(y),'read-only alias')
    before=(x.raw,o.raw,t.raw,w.raw,y.raw)
    calls=[(x,len(x),o,len(o),t,len(t),w,len(w),x,len(x)),
           (x,len(x),o,len(o),t,len(t),C.byref(y,1),cap,y,len(y)),
           (x,len(x),o,len(o),t,len(t),C.byref(o,1),cap,y,len(y))]
    for args in calls:
        require(e._order(*args)==(4<<32),'alias')
    huge=C.create_string_buffer(MAX+1)
    require(e._order(huge,len(huge),o,len(o),t,len(t),w,len(w),y,len(y))==(1<<32),'extent')
    require(e._order(None,1,o,len(o),t,len(t),w,len(w),y,len(y))==(2<<32),'null')
    require(before==(x.raw,o.raw,t.raw,w.raw,y.raw),'caller memory')
    require(e._order(None,0,o,len(o),t,len(t),w,len(w),y,len(y))==1,'empty')
    require(e.reorder(b'{"b":8,"a":true}',('a','b'))==original,'restore')

    # Negative control for the explicit parser trust boundary.
    # Changing ONLY the decoded-name metadata can fool the raw ABI.
    fake=obs[:-2]+b'ba'
    forged=Spec(('b','a')).wire()
    out,plan=e._apply(original,fake,forged,2)
    require(out==original and plan==(0,1),'parser negative control')
    require(e.reorder(original,('b','a'))!=out,'trusted parser')
    hist={str(c):statuses.count(c) for c in sorted(set(statuses))}
    return dict(invalid=len(statuses),core=hist,mutable_alias=3,readonly_alias=1,
                null=1,oversize=1,empty=1,external_metadata_is_untrusted=1)


if __name__=='__main__':
    print(json.dumps(probe(Engine(Path(sys.argv[1]))),sort_keys=True))
