"""Frozen numeric edge/path fixtures; no model or scientific observations."""
import random
import struct
from layout import *
from reference_q32 import encode, signed


def cases():
    rows = []; pairs = []
    def add(name, events, terminal, lower=MIN_I64, upper=MAX_I64):
        rows.append({'name': name, 'wire': encode(events, terminal, lower, upper),
                     'out_bytes': OUT_HEADER + 8 * (len(events) + 1), 'status': 0,
                     'events': len(events)})
        return len(rows) - 1
    add('NDU_GV_001', [(SCALE // 2, 3435973837), (SCALE // 4, 3435973837)], SCALE, -2*SCALE, 2*SCALE)
    add('zero_discount', [(7, 0), (-9, 0)], 11)
    add('unit_discount', [(3, SCALE), (-5, SCALE)], 17)
    for value in [1, 3, 5, -1, -3, -5]: add('half_tie_' + str(value), [(0, HALF)], value)
    add('positive_i64_overflow_projects', [(MAX_I64, SCALE)], MAX_I64)
    add('negative_i64_overflow_projects', [(MIN_I64, SCALE)], MIN_I64)
    add('opposite_extremes', [(MAX_I64, SCALE)], MIN_I64)
    add('min_discount_near_one', [(0, SCALE-1)], MIN_I64)
    add('positive_projection', [(SCALE, SCALE)], SCALE, -SCALE, SCALE)
    add('negative_projection', [(-SCALE, SCALE)], -SCALE, -SCALE, SCALE)
    a=add('rounding_not_strict_contraction_low', [(0, SCALE-1)], 0)
    b=add('rounding_not_strict_contraction_high', [(0, SCALE-1)], 1)
    pairs.append({'kind':'noncontracting_quantization','low':a,'high':b})
    rng = random.Random(2026122105)
    for i in range(16):
        events=[(signed(rng.getrandbits(64)), rng.randrange(SCALE+1)) for _ in range(MAX_EVENTS)]
        add('full512_random_%02d' % i, events, signed(rng.getrandbits(64)))
    for i in range(32):
        n=1+i%8
        events=[(rng.randrange(-(1<<60),1<<60), rng.choice([0,1,HALF,SCALE-1,SCALE,rng.randrange(SCALE+1)])) for _ in range(n)]
        lower=-(1<<61);upper=1<<61;low=rng.randrange(-(1<<55),1<<55);high=low+1+rng.randrange(1<<30)
        a=add('monotone_%02d_low' % i,events,low,lower,upper)
        b=add('monotone_%02d_high' % i,events,high,lower,upper)
        pairs.append({'kind':'same_events_ordered_terminal','low':a,'high':b})
    good=encode([(0,SCALE)],0,-SCALE,SCALE);out_bytes=OUT_HEADER+16
    def invalid(name, status, wire=good, output=out_bytes):
        rows.append({'name':name,'wire':wire,'out_bytes':output,'status':status,'events':0})
    def set_word(blob, at, value):
        raw=bytearray(blob);struct.pack_into('<Q',raw,at,value&MASK64);return bytes(raw)
    invalid('short_header',2,good[:63])
    for name,at,value in [('bad_magic',0,MAGIC+1),('bad_version',8,2),('reserved_48',48,1),('reserved_56',56,1)]:invalid(name,1,set_word(good,at,value))
    invalid('empty_horizon',3,set_word(good,16,0));invalid('over_horizon',3,set_word(good,16,513))
    invalid('short_events',2,good[:-1]);invalid('extra_input',2,good+b'\0')
    invalid('short_output',2,output=out_bytes-1);invalid('extra_output',2,output=out_bytes+1)
    invalid('equal_bounds',4,set_word(good,32,SCALE))
    invalid('terminal_low',4,set_word(good,24,-SCALE-1));invalid('terminal_high',4,set_word(good,24,SCALE+1))
    invalid('instant_low',4,set_word(good,64,-SCALE-1));invalid('instant_high',4,set_word(good,64,SCALE+1))
    invalid('negative_discount',5,set_word(good,72,-1));invalid('discount_over_one',5,set_word(good,72,SCALE+1))
    return rows,pairs
