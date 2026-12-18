"""Fixed IEEE controls, exact integer oracle; no native or Actor evaluation."""
from pathlib import Path
import hashlib,json,struct
from fp_word_oracle import add,mul,widen,head_row48

WORD='hia_fp_word_batch_v1'
HEAD='hia_saved_head_seq48_v1'
BOUND=2<<20
def word_wire(rows):
    return struct.pack('<4Q',int.from_bytes(b'HFWORD01','little'),1,len(rows),0)+b''.join(struct.pack('<3Q',*r) for r in rows)
def head_wire(weights,rows):
    return struct.pack('<8Q',int.from_bytes(b'HFHEAD01','little'),1,len(rows),49,3,424,147,0)+struct.pack('<147Q',*weights)+b''.join(struct.pack('<53Q',*r) for r in rows)
def head_expected(weights,rows):
    raw=bytearray(struct.pack('<6Q',int.from_bytes(b'HFARGM01','little'),1,len(rows),6,56,0));cache={}
    for row in rows:
        if row not in cache:
            scores=[head_row48(weights[49*a:49*a+48],weights[49*a+48],row[:48]) for a in range(3)]
            cache[row]=struct.pack('<7Q',row[52],row[49],*scores,row[50],row[51])
        raw.extend(cache[row])
    return bytes(raw)
def changed(raw,offset,value):
    out=bytearray(raw);struct.pack_into('<Q',out,offset,value);return bytes(out)
def fixtures():
    cases=[]
    def put(name,export,raw,size,status=0,expected=None,mxcsr=None,override=None):
        d={'name':name,'export':export,'raw':raw,'output_bytes':size,'expected_status':status,'mxcsr':mxcsr,'abi_override':override}
        if expected is not None:d['expected']=expected
        cases.append(d)
    anchors=[(1,0,1<<63,0),(1,1<<63,1<<63,1<<63),
      (1,0x3ff0000000000000,0xbff0000000000000,0),
      (1,0x3ff0000000000000,0x3ca0000000000000,0x3ff0000000000000),
      (1,0x3ff0000000000001,0x3ca0000000000000,0x3ff0000000000002),
      (2,1,0x3fe0000000000000,0),(2,3,0x3fe0000000000000,2),
      (2,0x8000000000000001,0x3fe0000000000000,1<<63),
      (2,0x7fefffffffffffff,0x4000000000000000,0x7ff0000000000000),
      (2,0,0x7ff0000000000000,0x7ff8000000000000),
      (1,0x7ff0000000000000,0xfff0000000000000,0x7ff8000000000000),
      (3,1,0,0x36a0000000000000),(3,0x80000000,0,1<<63),
      (3,0x7f800001,0,0x7ff8000000000000)]
    for k,a,z,answer in anchors:
        assert (add(a,z) if k==1 else mul(a,z) if k==2 else widen(a))==answer
    magnitudes=[0,1,2,0xfffffffffffff,0x0010000000000000,0x0010000000000001,
      0x0020000000000000,0x3c90000000000000,0x3ca0000000000000,0x3cb0000000000000,
      0x3fe0000000000000,0x3fefffffffffffff,0x3ff0000000000000,0x3ff0000000000001,
      0x4000000000000000,0x4340000000000000,0x7fdfffffffffffff,0x7fe0000000000000,
      0x7fefffffffffffff,0x7ff0000000000000,0x7ff0000000000001,0x7ff8000000000000,0x7ff80000000000a5]
    words=[v|s for v in magnitudes for s in (0,1<<63)]
    f32={s|v for s in (0,1<<31) for v in (0,1,2,0x7fffff,0x800000,0x800001,
      0x3f000000,0x3f7fffff,0x3f800000,0x3f800001,0x7f7fffff,0x7f800000,0x7f800001,0x7fc00000,0x7fc000a5)}
    f32.update(s|(e<<23)|m for s in (0,1<<31) for e in range(1,255) for m in (0,1,0x7fffff))
    ops=[(k,a,z) for k,a,z,_ in anchors]+[(k,a,z) for k in (1,2) for a in words for z in words]+[(3,w,0) for w in sorted(f32)]
    answers=[add(a,z) if k==1 else mul(a,z) if k==2 else widen(a) for k,a,z in ops]
    modes=[0x1f80|(rc<<13)|(ftz<<15)|(daz<<6)|flags for rc in range(4) for ftz in range(2) for daz in range(2) for flags in (0,63)]
    modes += [0x1f80^(1<<bit) for bit in range(7,13)]+[0]
    assert len(modes)==len(set(modes))==39
    for mode in modes:
        for start in range(0,len(ops),4096):
            chunk=ops[start:start+4096];answer=struct.pack('<%dQ'%len(chunk),*answers[start:start+4096])
            put('word_mode_%04x_%d'%(mode,start),WORD,word_wire(chunk),len(answer),expected=answer,mxcsr=mode)
    one=0x3ff0000000000000;half=0x3fe0000000000000;sign=1<<63
    r0=(0,)*48+(one,0,half,sign|half,63)
    r1=tuple(one if k%2==0 else sign|one for k in range(48))+(one,0,0,sign,63)
    r2=tuple(1 if k%2==0 else sign|1 for k in range(48))+(one,0,one,sign|one,63)
    r3=tuple(0x3fefffffffffffff if k%3==0 else half if k%3==1 else 0 for k in range(48))+(one,0,half,sign|half,63)
    zero=[0]*147;negzero=[0x80000000]*147
    alternating=[0x3f800000 if k%2==0 else 0xbf800000 for k in range(147)]
    extreme=[0x7f7fffff if k%2==0 else 0xff7fffff for k in range(147)]
    tiny=[1 if k%2==0 else 0x80000001 for k in range(147)]
    patterns=[('all_zero',zero,[r0]),('signed_zero',negzero,[r0,r1]),('cancellation',alternating,[r1,r3]),
      ('finite_max',extreme,[r1,r3]),('underflow',tiny,[r2]),
      ('mixed_mask',alternating,[r0[:-1]+(1,),r1[:-1]+(32,),r3]),('maximum_batch',alternating,[r0,r1,r3,r2]*1024)]
    for name,weights,rows in patterns:
        expect=head_expected(weights,rows)
        put('head_'+name,HEAD,head_wire(weights,rows),len(expect),expected=expect)
    w=word_wire([(1,0,0)]);wo=8
    bad=[('magic',changed(w,0,0),wo,1),('version',changed(w,8,2),wo,1),('reserved',changed(w,24,1),wo,1),
      ('n0',changed(w,16,0),wo,2),('n_over',changed(w,16,4097),wo,2),('header_short',w[:31],wo,2),
      ('input_short',w[:-1],wo,2),('input_long',w+b'\0',wo,2),('output_short',w,7,2),('output_long',w,9,2),
      ('kind0',changed(w,32,0),wo,3),('kind_over',changed(w,32,4),wo,3),
      ('widen_highword',word_wire([(3,1<<32,0)]),wo,3),('widen_unused',word_wire([(3,0,1)]),wo,3),
      ('last_invalid',word_wire([(1,0,0),(0,0,0)]),16,3)]
    for name,raw,n,status in bad:put('word_refuse_'+name,WORD,raw,n,status)
    h=head_wire(zero,[r0]);ho=104
    bad=[('magic',changed(h,0,0),ho,1),('version',changed(h,8,2),ho,1),('h49',changed(h,24,48),ho,1),
      ('channels',changed(h,32,4),ho,1),('row_width',changed(h,40,416),ho,1),('weights',changed(h,48,196),ho,1),
      ('reserved',changed(h,56,1),ho,1),('n0',changed(h,16,0),ho,2),('n_over',changed(h,16,4097),ho,2),
      ('header_short',h[:63],ho,2),('input_short',h[:-1],ho,2),('input_long',h+b'\0',ho,2),
      ('output_short',h,103,2),('output_long',h,105,2)]
    for label,v in [('nan',0x7fc00000),('snan',0x7f800001),('inf',0x7f800000),('neg_inf',0xff800000),('highword',1<<32)]:
        bad.append(('weight_'+label,changed(h,64,v),ho,3))
    for label,v in [('nan',0x7ff8000000000000),('snan',0x7ff0000000000001),('inf',0x7ff0000000000000),('neg_inf',0xfff0000000000000),('over_one',one+1)]:
        bad.append(('hidden_'+label,changed(h,1240,v),ho,4))
    bad += [('last_H_not_one',changed(h,1240+384,0),ho,4),('q0_negative',changed(h,1240+392,sign),ho,4),
      ('terminal_nan',changed(h,1240+400,0x7ff8000000000000),ho,4),('terminal_over',changed(h,1240+408,one+1),ho,4),
      ('mask0',changed(h,1240+416,0),ho,5),('mask_over',changed(h,1240+416,64),ho,5),
      ('last_invalid',head_wire(zero,[r0,r0[:-1]+(0,)]),160,5)]
    for name,raw,n,status in bad:put('head_refuse_'+name,HEAD,raw,n,status)
    for export,raw,n,prefix in [(WORD,w,wo,'word'),(HEAD,h,ho,'head')]:
        for name,status in [('extent_limit',1),('input_null',2),('output_null',2),('address_wrap',3),('alias',4)]:
            put(prefix+'_abi_'+name,export,raw,n,status<<32,override=name)
    assert len({c['name'] for c in cases})==len(cases)
    return cases
def manifest(cases):
    rows=[]
    for c in cases:
        d={k:v for k,v in c.items() if k not in ('raw','expected')}
        d.update(input_bytes=len(c['raw']),input_sha256=hashlib.sha256(c['raw']).hexdigest())
        if 'expected' in c:d['expected_sha256']=hashlib.sha256(c['expected']).hexdigest()
        rows.append(d)
    return rows
if __name__=='__main__':
    cases=fixtures()
    result={'schema':'hepta.FP64_head_control_manifest.v1','cases':manifest(cases),'native_calls':len(cases),
      'positive_calls':sum(c['expected_status']==0 for c in cases),'refusal_calls':sum(c['expected_status']!=0 for c in cases),
      'mxcsr_settings':39,'fixture_generation_only':True,'actual_native_calls':0,'actual_compile_calls':0,'Actor_calls':0}
    raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    path=Path(__file__).with_name('CONTROL_CASES_FOR_REVIEW.json')
    if path.exists() and path.read_bytes()!=raw:raise ValueError('fixture revision requires explicit review')
    path.write_bytes(raw)
    print(json.dumps({k:v for k,v in result.items() if k!='cases'}))
    print(hashlib.sha256(raw).hexdigest())
