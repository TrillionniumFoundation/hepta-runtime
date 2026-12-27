"""Additional checks, including every Unicode scalar and independent malformed metadata."""
from checked import StrictEngine,Engine,Spec,Document,Refused,ROOT,C,Path,require
from build import sha
from struct import pack,pack_into
from collections import Counter
import sys,json,argparse
import study,byte_example

FILES=('strict.hia','strict_emit.py','strict_build.py','checked.py','byte_example.py',
       'strict_study.py','STRICT_PLAN.zh.md','study.py','answer.json','emit.py','lexical.py','contract.py')


def test_metadata(g,old):
    def supplied(raw,o,t,n):
        w=C.create_string_buffer(5*n+1)
        result=C.create_string_buffer(b'~'*len(raw),len(raw))
        rc=g._order(raw,len(raw),o,len(o),t,len(t),w,len(w),result,len(raw))
        require(0<rc<1<<32 and result.raw==b'~'*len(raw),'failed output isolation')
        return rc
    def header(raw,n,prefix):
        return pack('<4I',0x53504e31,n,len(raw),prefix)
    def single(raw,ty):
        m=len(raw)
        return header(raw,1,1)+pack('<10I',1,4,4,5,m-1,m-1,m,ty,56,1)+b'a'
    def wire(names):
        return Spec(names).wire()
    raw=b'{"a":1,"b":2}'
    o=Document(raw).objects[()].observed()
    experiments=[
        (raw,o[:-2]+b'ba',('b','a')),
        (raw,header(raw,0,len(raw)),()),
        (raw,single(raw,3),('a',)),
        (b'{"a":1.25}',single(b'{"a":1.25}',3),('a',)),
        (b'{"a":-98}',single(b'{"a":-98}',4),('a',))]
    ref=[]
    for x,a,keys in experiments:
        t=wire(keys)
        out,p=old._apply(x,a,t,len(keys))
        require(out==x and p==tuple(range(len(keys))),'initial control differs')
        ref.append(supplied(x,a,t,len(keys)))
    require(ref==[13,12,15,15,15],ref)
    # Conditional nature of the extra check: this is not a JSON grammar.
    invalid=b'{"a":truX}'
    out,_=g._apply(invalid,single(invalid,2),wire(('a',)),1)
    require(out==invalid,'grammar boundary changed')
    study.refuse(lambda:g.reorder(invalid,('a',)))
    # Every single bit of the metadata for this object is changed in turn.
    doc=b'{\n "x" : [1,",]\\\"",{}] ,  "\\u0041": 2.5e-4 , "":null, "\\uD83D\\uDC3E":false }'
    obj=Document(doc).objects[()]
    o=obj.observed()
    keys=tuple(v.name for v in reversed(obj.members))
    t=wire(keys)
    check=g._apply(doc,o,t,len(keys))
    require(check==obj.reference(doc,Spec(keys)),'setup')
    errors=Counter()
    for i in range(len(o)):
        for bit in range(8):
            a=bytearray(o)
            a[i]^=1<<bit
            code=supplied(doc,bytes(a),t,len(keys))
            errors[str(code)]+=1
    for i in range(len(o)):
        supplied(doc,o[:i],t,len(keys))
    w=C.create_string_buffer(5*len(keys)+1)
    z=C.create_string_buffer(doc,len(doc))
    saved=z.raw
    rc=g._order(z,len(z),o,len(o),t,len(t),w,len(w),z,len(z))
    require(rc==(4<<32) and z.raw==saved,'alias')
    return dict(old_accept_strict_reject=ref,bit_flips=sum(errors.values()),
                reasons=dict(errors),truncations=len(o),alias=1,grammar_negative=1)


def escaped(cp):
    if cp<65536:
        return '\\u%04X'%cp
    v=cp-65536
    return '\\u%04X\\u%04x'%(55296+v//1024,56320+v%1024)


def unicode_test(g):
    logs=[]
    seen=0
    total=0
    for start in range(0,0x110000,16384):
        codes=[cp for cp in range(start,start+16384) if not 0xd800<=cp<0xe000]
        chars=''.join(map(chr,codes))
        seen+=len(chars)
        expected=Spec(('other',chars),('null','int'))
        for literal in ('"'+''.join(map(escaped,codes))+'"',json.dumps(chars,ensure_ascii=False)):
            key=literal.encode()
            part=key+b':0'
            src=b'{'+part+b',"other":null}'
            obj=Document(src).objects[()]
            require(obj.members[0].name==chars,'reference scalar')
            y,plan=g._apply(src,obj.observed(),expected.wire(),2)
            require(plan==(1,0) and y==b'{"other":null,'+part+b'}','scalar sequence')
            total+=len(src)
            logs.append(sha(y))
    require(seen==1112064,'scalar coverage')
    src=b'{"\\\\\\\"\\/\\b\\f\\n\\r\\t":1}'
    require(g.reorder(src,('\\"/\b\f\n\r\t',))==src,'eight simple escapes')
    # Replace valid escapes with malformed spellings of the same byte length.
    wrong=0
    for baseline,mutants in [
        (b'\\uabcd',[b'\\uxbcd',b'\\uDFFF',b'\\uD800',b'\\u00+1']),
        (b'\\uD800\\uDC00',[b'\\uD800\\uDBFF',b'\\uD800\\uE000',b'\\uD800\\nDC00']),
        (b'\\n',[b'\\N',b'\\x'])]:
        good=b'{"'+baseline+b'":1}'
        node=Document(good).objects[()]
        target=Spec((node.members[0].name,)).wire()
        for bad in mutants:
            x=good.replace(baseline,bad)
            try:
                g._apply(x,node.observed(),target,1)
            except Refused as exc:
                require(exc.core==13,'escape refusal code')
                wrong+=1
            else:
                raise AssertionError('illegal escape')
    return dict(unique_scalars=seen,objects=len(logs),bytes=total,invalid=wrong,
                simple=8,digest=sha(study.encode(logs)))


def run(folder,prior):
    old=Engine(prior)
    g=StrictEngine(folder)
    result=json.loads((ROOT/'answer.json').read_bytes())['facts']
    sizes,times=study.timing(g)
    replay=dict(contrast=study.demonstrate(g),exhaustive=study.exhaustive(g),
                generated=study.generated(g),negative=study.malformed(g),transaction=study.rollback(g),
                sizes=sizes)
    require(all(result[k]==v for k,v in replay.items()),'compatibility')
    data=dict(replay=sha(study.encode(replay,True)),metadata=test_metadata(g,old),
              text=unicode_test(g),direct=byte_example.run(folder/'strict.so',g.record['binary']))
    return dict(facts=data,digest=sha(study.encode(data,True)),cpu=times,
                pins={n:sha((ROOT/n).read_bytes()) for n in FILES},
                program=g.record['program'],library=g.record['binary'])


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--prior',type=Path,default=ROOT)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',type=Path)
    a=p.parse_args()
    report=run(a.lib.resolve(),a.prior.resolve())
    if a.compare:
        other=json.loads(a.compare.read_bytes())
        require(other['digest']==report['digest']==sha(study.encode(other['facts'],True))
                and other['pins']==report['pins'] and other['program']==report['program'],'repeat')
    if a.out:
        with a.out.open('x') as fp:
            fp.write(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(report['digest'],report['facts'],report['cpu'])
