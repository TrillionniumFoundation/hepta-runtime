"""Only generated examples. All offsets in tests are complete file offsets."""
from edit import Span,pack,PAGE
import json,random


def assemble(entries):
    header={'__metadata__':{'format':'pt','test':'synthetic'}}
    pos=0
    for name,typ,shape,data in entries:
        header[name]={'dtype':typ,'shape':shape,'data_offsets':[pos,pos+len(data)]}
        pos+=len(data)
    h=json.dumps(header,separators=(',',':'),ensure_ascii=False).encode()
    h+=b' '*(-len(h)%8)
    return pack('<Q',len(h))+h+b''.join(e[3] for e in entries),8+len(h)


def materialize(x,spans):
    out=bytearray(x)
    for span in spans:
        i=span.offset
        j=i+len(span.old)
        if bytes(out[i:j])!=span.old:
            raise ValueError('overlap or bad prior')
        out[i:j]=span.new
    return bytes(out)


def small():
    n=PAGE+13
    x,h=assemble([('first','U8',[n],b'\x18'*n),('空','F32',[0,3],b''),
                  ('middle','BF16',[32770],b'\0?'*32770),
                  ('tail','F32',[8,8],pack('<f',.5)*64)])
    boundary=h+n
    edits=[(h,b'abc'),(PAGE-2,b'0X123'),(boundary-2,b'\0!'),(boundary,b'\0>\0@\0='),
           (len(x)-4,pack('<f',.25))]
    actions=tuple(Span(i,x[i:i+len(new)],new) for i,new in reversed(edits))
    return x,materialize(x,actions),actions


def large():
    n=PAGE*18+23
    x,h=assemble([('large','U8',[n],b'\1'*n),
                  ('wide','U8',[PAGE],b'\2'*PAGE),
                  ('last','BF16',[2],b'\0?'*2)])
    s=(Span(h,b'\1'*n,b'\3'*n),)+tuple(Span(h+n+i*2,b'\2',b'\5') for i in range(17000))
    return x,materialize(x,s),s


def random_case(seed):
    rng=random.Random(seed)
    n=1+rng.getrandbits(14)
    a,b=rng.randbytes(n),rng.randbytes(2*n)
    x,h=assemble([('w','U8',[n],a),('b','U8',[2*n],b)])
    edits=[]
    for lo,hi in [(h,h+n),(h+n,len(x))]:
        pos=lo
        for _ in range(seed%17):
            pos+=rng.randrange(5)
            if pos>=hi:
                break
            amount=min(hi-pos,rng.randrange(1,40))
            edits.append(Span(pos,x[pos:pos+amount],rng.randbytes(amount)))
            pos+=amount
    rng.shuffle(edits)
    return x,materialize(x,edits),tuple(edits)
