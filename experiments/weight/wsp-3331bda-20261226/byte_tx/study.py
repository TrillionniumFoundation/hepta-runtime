"""Fixed synthetic byte tests plus full process-death replay."""
from edit import Engine,Span,sha,layout,diff,Rejected,require,_pages,_wrap,C,PAGE,BATCH,ROOT,MAX
from fixtures import small,large,random_case,materialize,assemble
from pathlib import Path
from struct import pack_into,pack
from collections import Counter
import json,argparse,time,statistics,sys
import crash

FILES=('PROTOCOL.zh.md','spans.hia','emit.py','build.py','sources.json','edit.py','sandbox.py',
       'crash.py','fixtures.py','study.py','cuts.json')


def digest(obj):
    return sha(json.dumps(obj,separators=(',',':'),sort_keys=True).encode())


def roundtrip(e,x,y,s):
    a,b=sha(x),sha(y)
    before=e.stage(x,s,expected=a,target=b)
    require(before.data==y and sha(x)==a,'forward')
    require(e.revert(y,s,expected=b,target=a)==x,'inverse spans')
    require(e.undo(y,before.journal,expected=b,target=a,log_sha256=sha(before.journal))==x,'inverse log')
    return dict(size=len(x),source=a,target=b,segments=len(s),pages=before.pages,
               batches=before.batches,declared=before.declared_bytes,
               log=sha(before.journal),log_bytes=len(before.journal))


def stress(e):
    log=[]
    for seed in range(56031,56159):
        x,y,s=random_case(seed)
        p=diff(x,y,gap=seed%8)
        require(materialize(x,p)==y,'independent forward')
        log.append(roundtrip(e,x,y,p))
    return dict(count=len(log),trace=digest(log))


def faults(e):
    x,y,s=small()
    a,b=sha(x),sha(y)
    stats=Counter()
    def no(fn,key,expected=None):
        try:
            fn()
        except ValueError as err:
            if expected is not None:
                require(type(err) is Rejected and err.status==expected,(key,expected,str(err)))
            stats[key]+=1
        else:
            raise AssertionError(key)
    def make(spans):
        return e.stage(x,spans,expected=a,target=b)
    h,t=layout(x)
    edge=t[0][1]
    for invalid,code in [((Span(0,x[:1],b'x'),),3),
                         ((Span(edge-1,x[edge-1:edge+1],b'xx'),),4),
                         ((Span(len(x),b'0',b'1'),),4),
                         (s+s[:1],5),
                         ((Span(PAGE-1,x[PAGE-1:PAGE+1],b'12'),)+s,5)]:
        no(lambda:make(invalid),'schedule',code)
    late=s[0]
    bad=Span(late.offset,late.old[:-1]+bytes([late.old[-1]^1]),late.new)
    no(lambda:make((bad,)+s[1:]),'stale_last',10)
    # Conflict at exactly the boundary between HIA schedule batches.
    u,v,p=large()
    dup=p[:BATCH]+(p[BATCH-1],)+p[BATCH:]
    no(lambda:e.apply(u,dup,expected=sha(u),target=sha(v)),'batch',5)
    no(lambda:e.apply(x,s,expected=a,target='0'*64),'target')
    no(lambda:e.apply(x,s,expected='0'*64,target=b),'source')
    no(lambda:e.apply(x,s,expected=a,target=b,permit=frozenset(['first'])),'not_permitted')
    no(lambda:e.apply(x,s,expected=a,target=b,permit=frozenset(['missing'])),'bad_allowlist')
    no(lambda:Span(True,b'a',b'b'),'types')
    no(lambda:Span(0,b'a',b'aa'),'length')
    no(lambda:Span(0,b'',b''),'empty_span')
    no(lambda:diff(x,x[:10]),'header')
    no(lambda:diff(x,x[:10]+bytes([x[10]^1])+x[11:]),'header')
    before=make(s)
    undo=before.journal
    for bad in (undo+b'0',undo[:-1],undo[:24],undo[:32],undo[1:],undo[:-1]+bytes([undo[-1]^2])):
        no(lambda:e.undo(y,bad,expected=b,target=a,log_sha256=sha(undo)),'log_pin')
        no(lambda:e.undo(y,bad,expected=b,target=a,log_sha256=sha(bad)),'log_structure_or_target')
    no(lambda:e.revert(y,s,expected=b,target='0'*64),'bad_restore')
    for bad in (x[:h+8],x+b'a',x[:2],x[:8]+x[8:].replace(b'"U8"',b'"Q7"',1),
                x[:8]+x[8:].replace(b'"dtype"',b'"tyype"',1),
                x[:8]+x[8:].replace(b'[0,65549]',b'[1,65549]',1)):
        no(lambda:layout(bad),'structure')
    require(sha(x)==a and sha(y)==b,'immutable parents')
    return dict(stats)


def primitive(e):
    src=b'0123456789'
    s=(Span(1,b'12',b'AB'),Span(5,b'56',b'CD'))
    wire=_pages(s,len(src))[0]
    def call(raw,x=src):
        out=C.create_string_buffer(b'~'*len(x),len(x))
        inv=C.create_string_buffer(b'~'*len(raw),len(raw))
        rc=e.patch(x,len(x),raw,len(raw),0,out,len(x),inv,len(raw))
        if rc:
            require(out.raw==b'~'*len(x) and inv.raw==b'~'*len(raw),'partial write')
        else:
            require(out.raw==b'0AB34CD789' and
                    inv.raw==_pages(tuple(a.reverse() for a in s),len(src))[0],'raw output')
        return rc
    require(call(wire)==0,'wire')
    hist=Counter()
    cases=[wire[:i] for i in range(1,len(wire))]+[wire+b'x']
    for pos,value in [(0,1),(4,0),(4,99),(8,9),(12,1),(16,65536),(24,9),(28,0),
                      (28,0xffffffff),(36,2),(40,4),(40,0xffffffff)]:
        raw=bytearray(wire)
        pack_into('<I',raw,pos,value)
        cases.append(bytes(raw))
    for v in cases:
        code=call(v)
        require(0<code<1<<32,'expected refusal')
        hist[str(code)]+=1
    require(call(wire,b'012345x789')==10,'last prior')
    live=C.create_string_buffer(src,len(src))
    log=C.create_string_buffer(wire,len(wire))
    kept=C.create_string_buffer(len(src))
    saved=(live.raw,log.raw,kept.raw)
    require(e.patch(live,len(src),wire,len(wire),0,live,len(src),log,len(wire))==4<<32,'overlap')
    require(e.patch(live,len(src),log,len(wire),0,kept,len(src),log,len(wire))==4<<32,'log overlap')
    big=C.create_string_buffer(MAX+1)
    require(e.patch(big,len(big),wire,len(wire),0,kept,len(src),log,len(wire))==1<<32,'extent')
    require((live.raw,log.raw,kept.raw)==saved,'alias effect')
    # A true >32-bit absolute offset in an isolated numeric schedule.
    prev=1<<36
    data=pack('<4Q',prev+123,65,prev,prev+1000)
    for delta in (0,1):
        buf=C.create_string_buffer(16)
        rc=e.schedule(data,32,1,7,8,64,prev+1000,prev+123+delta,buf,16)
        if not delta:
            require(rc==0 and buf.raw==pack('<QQ',8,prev+188),'wide schedule')
        else:
            require(rc==5 and buf.raw==bytes(16),'carry conflict')
    return dict(records=len(cases),codes=dict(hist),last_original=1,alias_or_extent=3,large_offset=2)


def speed(e,case):
    x,y,spans=case()
    a,b=sha(x),sha(y)
    r=e.stage(x,spans,expected=a,target=b)
    inverse=sha(r.journal)
    methods=[lambda:e.apply(x,spans,expected=a,target=b),
             lambda:e.undo(y,r.journal,expected=b,target=a,log_sha256=inverse),
             lambda:materialize(x,spans)]
    times=[[] for _ in methods]
    for turn in range(6):
        for j in range(3):
            i=(turn+j)%3
            t=time.process_time_ns()
            z=methods[i]()
            elapsed=time.process_time_ns()-t
            require(z==(x if i==1 else y),'benchmark')
            if turn:
                times[i].append(elapsed)
    return dict(zip(('forward_ns','recover_ns','reference_slices_ns'),map(statistics.median,times)))


def experiment(lib):
    e=Engine(lib)
    x,y,s=small()
    require(e.apply(x,s,expected=sha(x),target=sha(y),
            permit=frozenset(('first','middle','tail')))==y,'allowlist')
    findings=dict(small=roundtrip(e,x,y,s),large=roundtrip(e,*large()),
                  no_change=roundtrip(e,x,x,()),random=stress(e),negative=faults(e),primitive=primitive(e))
    observations=crash.exercise(lib)
    require(observations==json.loads((ROOT/'cuts.json').read_bytes()),'cuts differ')
    findings['recovery']=digest(observations)
    return dict(facts=findings,digest=digest(findings),program=e.record['program'],binary=e.record['binary'],
                times=dict(small=speed(e,small),large=speed(e,large)),files={f:sha((ROOT/f).read_bytes()) for f in FILES})


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--lib',type=Path,default=ROOT)
    p.add_argument('--compare',type=Path)
    p.add_argument('--out',type=Path)
    a=p.parse_args()
    r=experiment(a.lib)
    if a.compare:
        ref=json.loads(a.compare.read_bytes())
        require(ref['digest']==r['digest']==digest(ref['facts']) and r['files']==ref['files']
                and r['program']==ref['program'],'reproduction')
    if a.out:
        with a.out.open('x') as f:
            f.write(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print(r['digest'],r['times'],r['facts'])
