"""Exact-rational qualification of the integer-only finite F64 divider."""
import argparse
import ctypes
from fractions import Fraction
import json
import math
from pathlib import Path
import random
import resource
import struct
import time
import traceback

from layout import *
from generate_division import source_text
from native_harness import configure_sources, build, execute, need, sha, save


def value(word):return struct.unpack('<d',struct.pack('<Q',word))[0]
def word(value):return struct.unpack('<Q',struct.pack('<d',value))[0]


def exact_quotient(x,y):
    """Independent CPython rational rounding, not the HIA long-division code."""
    if x&MAGNITUDE==0:return x&SIGN
    rational=Fraction.from_float(value(x))/Fraction.from_float(value(y))
    try:return word(float(rational))
    except OverflowError:return (x&SIGN)|EXPONENT


def pack(pairs):
    return struct.pack('<4Q',DIV_MAGIC,1,len(pairs),0)+b''.join(struct.pack('<2Q',*p) for p in pairs)


def reference(raw,initial):
    if len(raw)<DIV_HEADER:return 2,initial
    magic,version,n,reserved=struct.unpack_from('<4Q',raw)
    if (magic,version,reserved)!=(DIV_MAGIC,1,0):return 1,initial
    if not 1<=n<=DIV_MAX_PAIRS or len(raw)!=DIV_HEADER+16*n or len(initial)!=DIV_HEADER+8*n:return 2,initial
    pairs=[struct.unpack_from('<2Q',raw,DIV_HEADER+16*i) for i in range(n)]
    for x,y in pairs:
        if x&EXPONENT==EXPONENT or y&EXPONENT==EXPONENT:return 3,initial
        if y&SIGN or y==0:return 4,initial
    answers=[exact_quotient(x,y) for x,y in pairs]
    if any(q&EXPONENT==EXPONENT for q in answers):return 5,initial
    return 0,struct.pack('<4Q',DIV_OUT_MAGIC,1,n,1)+struct.pack('<'+'Q'*n,*answers)


def cases():
    one=0x3ff0000000000000;two=0x4000000000000000
    literals=[(0,one,0),(SIGN,one,SIGN),(one,one,one),(one,two,0x3fe0000000000000),
              (one,0x4008000000000000,0x3fd5555555555555),
              (one|SIGN,0x4008000000000000,0xbfd5555555555555),
              (1,two,0),(3,two,2),(5,two,2),(7,two,4),(SIGN|3,two,SIGN|2),
              (HIDDEN,two,HIDDEN//2),(FRACTION,two,0x0008000000000000),
              (HIDDEN+1,two,0x0008000000000000),
              (HIDDEN-1,word(0.5),2*(HIDDEN-1)),
              (1,1,one),(HIDDEN,HIDDEN,one),(0x7fefffffffffffff,one,0x7fefffffffffffff),
              (one,0x7fefffffffffffff,0x0004000000000000)]
    for x,y,expected in literals:need(exact_quotient(x,y)==expected,'Handwritten exact division literal')
    fixtures=[]
    def add(name,pairs,status=0):
        fixtures.append({'name':name,'wire':pack(pairs),'out_bytes':DIV_HEADER+8*len(pairs),'status':status})
    add('finite_literal_edges',[(x,y) for x,y,_ in literals])
    rng=random.Random(20261221)
    pairs=[(x,y) for x,y,_ in literals]
    # Deliberate underflow halfway cases, including signed-zero outcomes.
    for k in range(1,65):
        pairs.extend([(k,two),(SIGN|k,two),(HIDDEN+k,two),(k,word(4.0))])
    while len(pairs)<DIV_MAX_PAIRS:
        x=rng.getrandbits(64);y=rng.getrandbits(63)
        if x&EXPONENT==EXPONENT or y&EXPONENT==EXPONENT or not y:continue
        if exact_quotient(x,y)&EXPONENT==EXPONENT:continue
        pairs.append((x,y))
    add('4096_seeded_finite_pairs_and_ties',pairs)
    add('first_overflow',[(0x7fefffffffffffff,word(0.5))],5)
    add('late_overflow_no_partial_publication',[(one,two),(one,1)],5)
    for name,x,y,status in [
        ('nan_numerator',0x7ff8000000000001,one,3),('signaling_nan_numerator',0x7ff0000000000001,one,3),
        ('positive_infinite_numerator',EXPONENT,one,3),('negative_infinite_numerator',SIGN|EXPONENT,one,3),
        ('nan_denominator',one,0x7ff8000000000000,3),('infinite_denominator',one,EXPONENT,3),
        ('positive_zero_pivot',one,0,4),('negative_zero_pivot',one,SIGN,4),
        ('negative_normal_pivot',one,SIGN|one,4),('negative_subnormal_pivot',one,SIGN|1,4)]:
        add(name,[(x,y)],status)
    add('late_nonfinite_input_before_arithmetic',[(one,1),(0x7ff8000000000000,one)],3)
    add('late_zero_pivot_no_partial_publication',[(one,two),(one,0)],4)
    base={'wire':pack([(one,two)]),'out_bytes':DIV_HEADER+8}
    for name,at,new,status in [('bad_magic',0,0,1),('bad_version',8,2,1),('reserved',24,1,1),
                               ('zero_pairs',16,0,2),('too_many_pairs',16,DIV_MAX_PAIRS+1,2)]:
        raw=bytearray(base['wire']);struct.pack_into('<Q',raw,at,new)
        fixtures.append(dict(base,name=name,wire=bytes(raw),status=status))
    for name,raw,n in [('short_header',base['wire'][:31],base['out_bytes']),
                       ('short_payload',base['wire'][:-1],base['out_bytes']),
                       ('extra_payload',base['wire']+b'\0',base['out_bytes']),
                       ('short_output',base['wire'],base['out_bytes']-1),
                       ('extra_output',base['wire'],base['out_bytes']+1)]:
        fixtures.append(dict(name=name,wire=raw,out_bytes=n,status=2))
    return fixtures, {'seed':20261221,'literal_word_checks':len(literals),
                      'successful_quotients':len(literals)+len(pairs),'maximum_batch':len(pairs)}


def main(out):
    wall,cpu=time.perf_counter_ns(),time.process_time_ns();children=resource.getrusage(resource.RUSAGE_CHILDREN)
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    sources=out/'source_at_execution';sources.mkdir()
    for p in sorted(Path(__file__).resolve().parent.glob('*.py')):(sources/p.name).write_bytes(p.read_bytes())
    result={'passed':False,'native_calls':0,'cases':[],
            'scope':'finite binary64 numerator / strictly positive finite binary64 denominator; overflow rejected without publication',
            'real_training_statistics_used':False,'compiler_modified':False,'profile_modified':False}
    try:
        pinned=configure_sources();save(out/'INPUTS.json',pinned)
        fixtures,coverage=cases();result['fixture_coverage']=coverage
        save(out/'FROZEN_CASES.json',[{'name':x['name'],'wire_sha256':sha(x['wire']),
              'out_bytes':x['out_bytes'],'expected_status':x['status']} for x in fixtures])
        source=source_text().encode();start=time.perf_counter_ns()
        handle,identity=build(source,DIV_TARGET,DIV_HEADER+16*DIV_MAX_PAIRS+4096,out,pinned)
        result.update(identity);result['build_wall_ns']=time.perf_counter_ns()-start
        fn=getattr(handle,DIV_TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*2;fn.restype=ctypes.c_uint64
        for ordinal,fixture in enumerate(fixtures):
            initial=b'\xa5'*fixture['out_bytes']
            start=time.process_time_ns();status,expected=reference(fixture['wire'],initial)
            ref_cpu=time.process_time_ns()-start
            need(status==fixture['status'],'Frozen reference status')
            record,_=execute(fn,[fixture['wire'],initial],[True,False],status,[fixture['wire'],expected],
                             out,ordinal,fixture['name'])
            record['reference_cpu_ns']=ref_cpu;result['cases'].append(record);result['native_calls']+=1
        result['passed']=True
    except BaseException as error:
        result['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
        raise
    finally:
        result['total_wall_ns']=time.perf_counter_ns()-wall;result['total_cpu_ns']=time.process_time_ns()-cpu
        now=resource.getrusage(resource.RUSAGE_CHILDREN)
        result['child_cpu_seconds']=now.ru_utime+now.ru_stime-children.ru_utime-children.ru_stime
        save(out/'RESULT.json',result)
        print(json.dumps({k:v for k,v in result.items() if k not in ('cases',)}),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True)
    main(parser.parse_args().output)
