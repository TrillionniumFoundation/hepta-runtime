# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent floating-point reference and deterministic bounded byte fixtures."""
import math, random, struct
from selector_codegen import MAGIC, OUT_MAGIC, U64

MAX_EXTENT=131648
def bits(x): return struct.unpack('<Q',struct.pack('<d',x))[0]
def number(x): return struct.unpack('<d',struct.pack('<Q',x))[0]
def candidate(cid,value=1.0,risk=.1,norm=.01,edits=(1,),flags=15):
    return {'id':cid,'flags':flags,'value':bits(value),'risk':bits(risk),'norm':bits(norm),'edits':list(edits)}
def pack(rows,domains=((0,147),),words=147,floor=0.0,riskcap=.5,normcap=.1,maxedit=8192,batch=(17,23)):
    edits=[];records=[]
    for row in rows:
        start=len(edits);edits+=row['edits']
        records.append(struct.pack('<8Q',row['id'],row['flags'],row['value'],row['risk'],row['norm'],start,len(row['edits']),0))
    header=struct.pack('<16Q',MAGIC,1,len(rows),len(domains),len(edits),words,bits(floor),bits(riskcap),bits(normcap),15,maxedit,0,batch[0],batch[1],0,0)
    data=header+b''.join(records)+b''.join(struct.pack('<2Q',*x) for x in domains)+b''.join(struct.pack('<Q',x) for x in edits)
    return data,64+16*len(rows)+16*len(edits)

def reference(raw,extent,fill=165):
    """Uses Python finite float comparisons, not generated monotone integer keys."""
    untouched=bytes([fill])*extent
    if len(raw)<128:return 3,untouched,{'error':'header-extent'}
    h=struct.unpack_from('<16Q',raw)
    magic,ver,n,r,e,t,fl,rc,nc,required,maxedit,res,b0,b1,res2,res3=h
    if magic!=MAGIC or ver!=1 or required!=15 or any((res,res2,res3)):return 2,untouched,{'error':'header'}
    if n>32 or r>32 or e>8192 or not 1<=t<=1048576 or maxedit>8192:return 4,untouched,{'error':'bounds'}
    floor,riskcap,normcap=map(number,(fl,rc,nc))
    if not all(map(math.isfinite,(floor,riskcap,normcap))) or riskcap<0 or normcap<0:return 2,untouched,{'error':'threshold'}
    rangebase=128+n*64;editbase=rangebase+16*r
    if len(raw)!=editbase+8*e or extent!=64+16*n+16*e:return 3,untouched,{'error':'extent'}
    domains=[struct.unpack_from('<2Q',raw,rangebase+16*i) for i in range(r)]
    previous=0
    for lo,hi in domains:
        if not lo<hi<=t or lo<previous:return 5,untouched,{'error':'domain-layout'}
        previous=hi
    rows=[struct.unpack_from('<8Q',raw,128+64*i) for i in range(n)]
    cursor=0;seen=set()
    for cid,flags,v,risk,norm,start,count,reserved in rows:
        if cid>=64 or reserved or start!=cursor or count>e:return 6,untouched,{'error':'record'}
        cursor=start+count
        if cursor>e or cid in seen:return 6,untouched,{'error':'record'}
        seen.add(cid)
    if cursor!=e:return 6,untouched,{'error':'partition'}
    edits=struct.unpack_from('<%dQ'%e,raw,editbase) if e else ()
    reasons=[];feasible=[];rejected=0;mask=0
    for ordinal,(cid,flags,v,risk,norm,start,count,reserved) in enumerate(rows):
        v,risk,norm=map(number,(v,risk,norm));reason=0
        coords=edits[start:start+count]
        if flags!=required:reason=1
        elif not all(map(math.isfinite,(v,risk,norm))):reason=2
        elif risk<0 or norm<0:reason=3
        elif v<floor:reason=4
        elif risk>riskcap:reason=5
        elif norm>normcap:reason=6
        elif count==0:reason=7
        elif count>maxedit:reason=8
        else:
            previous=None
            for c in coords:
                if c>=t or (previous is not None and c<=previous):
                    reason=9;break
                if not any(lo<=c<hi for lo,hi in domains):
                    reason=10;break
                previous=c
        reasons.append((cid,reason))
        if reason:rejected|=1<<cid
        else:
            mask|=1<<cid
            feasible.append({'id':cid,'ordinal':ordinal,'value':v,'risk':risk,'count':count,'start':start})
    best=min(feasible,key=lambda q:(-q['value'],q['risk'],q['count'],q['id'])) if feasible else None
    out=bytearray(untouched)
    struct.pack_into('<8Q',out,0,OUT_MAGIC,best['id'] if best else U64,best['ordinal'] if best else U64,best['count'] if best else 0,rejected,mask,b0,b1)
    for i,(cid,reason) in enumerate(reasons):struct.pack_into('<2Q',out,64+16*i,cid,reason)
    inverse=[]
    if best:
        for j in range(best['count']):
            k=best['start']+j;inverse.append((edits[k],k))
            struct.pack_into('<2Q',out,64+16*n+16*j,edits[k],k)
    return (0 if best else 1),bytes(out),{'selected':best,'reasons':reasons,'inverse':inverse,'rejected_mask':rejected,'feasible_mask':mask}

def fixtures():
    cases=[]
    def add(name,rows=None,**kwargs):
        raw,extent=pack(rows or [],**kwargs);cases.append({'name':name,'raw':raw,'extent':extent});return raw,extent
    a=[candidate(7,1.0,edits=(1,3)),candidate(2,2.0,edits=(2,))]
    good,goodext=add('best-ndu',a)
    add('empty-batch')
    add('all-infeasible',[candidate(1,-1),candidate(2,2,risk=1)])
    add('negative-ndu',[candidate(7,-3),candidate(2,-2)],floor=-5)
    add('tie-risk',[candidate(7,2,.2),candidate(3,2,.1)])
    add('tie-count',[candidate(7,2,edits=(1,3)),candidate(3,2,edits=(2,))])
    add('tie-id',[candidate(7,2),candidate(3,2)])
    add('signed-zero-tie',[candidate(7,-0.0,-0.0,-0.0),candidate(3,0.0,0.0,0.0)],floor=-0.0,riskcap=-0.0,normcap=-0.0)
    add('threshold-equality',[candidate(2,0.0,.5,.1)])
    add('ndu-one-ulp-below',[candidate(2,math.nextafter(1.0,-math.inf))],floor=1.0)
    add('risk-one-ulp-above',[candidate(2,1,math.nextafter(.5,math.inf))])
    add('norm-one-ulp-above',[candidate(2,1,.1,math.nextafter(.1,math.inf))])
    for name,b in [('qnan',0x7ff8000000000001),('snan',0x7ff0000000000001),('pinf',0x7ff0000000000000),('ninf',0xfff0000000000000)]:
        for field in ('value','risk','norm'):
            row=candidate(2);row[field]=b;add(name+'-'+field,[row,candidate(4,.5)])
    add('negative-risk',[candidate(2,risk=-.1)])
    add('negative-norm',[candidate(2,norm=-.1)])
    add('subnormal-order',[candidate(7,5e-324),candidate(3,0)])
    add('negative-subnormal',[candidate(7,-5e-324),candidate(3,-0.0)],floor=-1)
    add('finite-extremes',[candidate(7,1.7976931348623157e308),candidate(3,-1.7976931348623157e308)],floor=-1.7976931348623157e308)
    for flags in (0,1,7,14,31):add('incomplete-flags-'+str(flags),[candidate(2,flags=flags)])
    add('zero-edit-count',[candidate(2,edits=())])
    add('candidate-edit-count-gate',[candidate(2,edits=(1,2,3))],maxedit=2)
    add('duplicate-coordinate',[candidate(2,edits=(1,1))])
    add('reverse-coordinate',[candidate(2,edits=(3,1))])
    add('coordinate-outside',[candidate(2,edits=(147,))])
    add('protected-coordinate',[candidate(2,2,edits=(49,)),candidate(4,1,edits=(2,))],domains=((0,49),))
    add('disabled-protection-ablation',[candidate(2,2,edits=(49,)),candidate(4,1,edits=(2,))],domains=((0,147),))
    add('empty-domain',[candidate(2)],domains=())
    add('multi-domain',[candidate(2,edits=(0,48,98,146))],domains=((0,49),(98,147)))
    add('late-protected',[candidate(2,2,edits=(0,48,49))],domains=((0,49),))
    add('invalid-domain-overlap',a,domains=((0,49),(48,147)))
    add('invalid-domain-empty',a,domains=((0,0),))
    add('invalid-domain-outside',a,domains=((0,148),))
    add('invalid-duplicate-id',[candidate(2),candidate(2)])
    add('invalid-id-64',[candidate(64)])
    add('id-63',[candidate(63)])
    add('max-candidate-count',[candidate(i,float(i),edits=(i,)) for i in range(32)])
    add('candidate-count-overflow',[candidate(i,float(i),edits=(i,)) for i in range(33)])
    for name,offset,value in [('wrong-magic',0,0),('wrong-version',8,2),('wrong-required',72,7),
        ('nonzero-reserved',88,1),('word-cap-overflow',40,1048577),('range-count-overflow',24,33),
        ('edit-count-overflow',32,8193),('maxedit-overflow',80,8193),('threshold-nan',48,0x7ff8000000000001),
        ('threshold-negative-risk',56,bits(-1.0)),('partition-gap',128+40,1),('record-reserved',128+56,1)]:
        z=bytearray(good);struct.pack_into('<Q',z,offset,value);cases.append({'name':name,'raw':bytes(z),'extent':goodext})
    cases.append({'name':'short-header','raw':good[:127],'extent':goodext})
    cases.append({'name':'short-records','raw':good[:-1],'extent':goodext})
    cases.append({'name':'wrong-output-extent','raw':good,'extent':goodext-1})
    cases.append({'name':'extra-input-byte','raw':good+b'x','extent':goodext})
    rng=random.Random(46720261222)
    for seed in range(16):
        rows=[candidate(i,rng.uniform(-2,2),rng.uniform(0,.7),rng.uniform(0,.14),edits=sorted(rng.sample(range(147),rng.randint(1,5)))) for i in range(6)]
        add('heldout-random-'+str(seed),rows,domains=((0,49),(98,147)),floor=-1)
        add('heldout-reversed-'+str(seed),rows[::-1],domains=((0,49),(98,147)),floor=-1)
    add('actual-support-shape-6142',[candidate(2,edits=tuple(range(3070))+tuple(range(768*768-3072,768*768)))],domains=((0,3072),(768*768-3072,768*768)),words=768*768)
    add('maximum-8192-edits',[candidate(2,edits=range(8192))],domains=((0,8192),),words=8192)
    for c in cases:
        status,out,meta=reference(c['raw'],c['extent']);c.update(expected_status=status,expected=out,reference=meta)
    return cases
