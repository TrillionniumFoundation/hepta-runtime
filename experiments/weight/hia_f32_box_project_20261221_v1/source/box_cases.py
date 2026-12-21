"""Finite predetermined synthetic cases; no adaptive search or model data."""
from fractions import Fraction as F
import hashlib
import struct
from box_layout import *
from box_reference import exact64_word, exact64, pack_wire, full_reference_geometry
from f32_box_projection import exact_value, rn32_word


def positive_rows():
    rows=[]
    def add(name,p,eta,q): rows.append({'name':name,'row':[p,eta,q]})
    parents=[0,0x80000000,1,0x80000001,0x007fffff,0x00800000,
        0x3f000001,0xbf000001,0x3f800000,0xbf800000,0x7f7fffff,0xff7fffff]
    for p in parents:
        for eta in [0,1<<63]:
            add(f'point-{p:08x}-eta-{eta:016x}',p,eta,exact64_word(exact_value(p)))
    # Explicit input -0 queries, with both spellings of parent and eta zero.
    for p in [0,0x80000000]:
        for eta in [0,1<<63]: add(f'negative-zero-query-{p:08x}-{eta}',p,eta,1<<63)
    half=exact64_word(F(1,1<<150))
    for qmag in [1,half-1,half,half+1,exact64_word(F(3,1<<150))]:
        for sign in [0,1<<63]:
            for eta in [0,0x7fefffffffffffff]:
                add(f'underflow-{qmag|sign:016x}-{eta:016x}',0,eta,qmag|sign)
    pairs=[(0,1),(1,2),(0x007fffff,0x00800000),(0x00800000,0x00800001),
        (0x3f7fffff,0x3f800000),(0x3f800000,0x3f800001),
        (0x3f800001,0x3f800002),(0x7f7ffffe,0x7f7fffff)]
    for a,b in pairs:
        for negative in [False,True]:
            lo,hi=(b|0x80000000,a|0x80000000) if negative else (a,b)
            mid=exact64_word((exact_value(lo)+exact_value(hi))/2)
            for delta in [-1,0,1]:
                add(f'adjacent-mid-{lo:08x}-{hi:08x}-{delta}',lo,0x7fefffffffffffff,mid+delta)
    pvalue=F(3,1<<25)
    for sign in [-1,1]:
        p=rn32_word(sign*pvalue)
        for direction in [-1,1]:
            add(f'continuous-boundary-{sign}-{direction}',p,exact64_word(F(1,2)),
                exact64_word(sign*pvalue+direction*F(1,2)))
    for sign in [0,1<<63]:
        add(f'outside-clipped-{sign}',0,exact64_word(F(1,2)),F32_MAX_AS_F64|sign)
    add('clip-to-lower-negative-zero',1,exact64_word(F(1,1<<149)),exact64_word(-1))
    add('clip-to-upper-positive-zero',0x80000001,exact64_word(F(1,1<<149)),exact64_word(1))
    for p in [0x7f7fffff,0xff7fffff]:
        for eta in [exact64_word(1),F32_MAX_AS_F64,0x7fefffffffffffff]:
            add(f'finite-extreme-parent-{p:08x}-{eta:016x}',p,eta,exact64_word(exact_value(p)))
    return rows


def fixed_cases(method_sha):
    bindings=[bytes.fromhex(method_sha)] + [hashlib.sha256(('synthetic-'+s).encode()).digest()
        for s in ['parent','query_eta','scope-box-only','owner-synthetic']]
    pos=positive_rows()
    goodrows=[r['row'] for r in pos]
    cases=[]
    def add(name,rows,code=0,mutation=None,out_bytes=OUTPUT_BYTES):
        wire,expected=pack_wire(rows,bindings)
        if mutation:wire,expected=mutation(wire,expected)
        cases.append({'name':name,'rows':rows,'wire':wire,'expected':expected,
            'code':code,'output_bytes':out_bytes})
    add('synthetic-boundaries',goodrows)
    capacity=[goodrows[i%len(goodrows)] for i in range(MAX_COORDINATES)]
    add('capacity-1024',capacity)
    base=[0,0,0]
    bads={0:[0x7fc00000,0x7f800001,0x7f800000,0xff800000,1<<32],
          1:[0x7ff8000000000000,0x7ff0000000000001,0x7ff0000000000000,
             0xfff0000000000000,0x8000000000000001,0xffefffffffffffff],
          2:[0x7ff8000000000000,0x7ff0000000000001,0x7ff0000000000000,
             0xfff0000000000000,0x7fefffffffffffff,0xffefffffffffffff,
             F32_MAX_AS_F64+1,(F32_MAX_AS_F64+1)|(1<<63)]}
    for field,values in bads.items():
        for value in values:
            row=base.copy();row[field]=value
            add(f'reject-numeric-field{field}-{value:016x}',[row],4)
    def change_word(word,value,both=False):
        def change(w,e):
            w=bytearray(w);struct.pack_into('<Q',w,word*8,value)
            return bytes(w),bytes(w[:HEADER_BYTES]) if both else e
        return change
    for word,value in [(0,0),(1,2),(3,40),(4,OUTPUT_BYTES+8),(5,0),(6,0),(7,1)]:
        add(f'reject-schema-word{word}',[base],1,change_word(word,value,True))
    for n in [0,1025,(1<<64)-1]:
        add(f'reject-count-{n}',[base],2,change_word(2,n,True))
    add('reject-binding',[base],3,change_word(8,0))
    add('reject-first-ordinal',[base],2,change_word(HEADER_BYTES//8,1))
    add('reject-last-ordinal-at-capacity',capacity,2,
        change_word((HEADER_BYTES+(MAX_COORDINATES-1)*ROW_BYTES)//8,0))
    add('reject-short-input',[base],2,lambda w,e:(w[:255],e))
    add('reject-length-mismatch',[base],2,lambda w,e:(w[:-1],e))
    add('reject-short-expected',[base],2,lambda w,e:(w,e[:-1]))
    add('reject-short-output',[base],2,out_bytes=OUTPUT_BYTES-1)
    return cases,pos


def geometry_controls():
    zero=[0]*196;five=rn32_word(5);edited=set(range(147,196))
    ref=zero.copy();ref[0]=five
    first=full_reference_geometry(zero,ref,zero,edited,4)
    parent=zero.copy();parent[147]=five
    second=full_reference_geometry(parent,zero,zero,edited,4)
    if not (first['parent_budget_pass'] and not first['reference_budget_pass']
            and second['reference_budget_pass'] and not second['parent_budget_pass']
            and first['unedited_words_unchanged'] and second['unedited_words_unchanged']):
        raise ValueError('independent centers must disagree in the intended direction')
    return {'schema':'hepta.f32box.independent-reference-controls.v1',
        'scope':'host exact arithmetic only; not native R4 qualification',
        'reference-outside-unedited-row':first,'parent-outside-edited-row':second,
        'model_calls':0,'checkpoint_candidates':0}
