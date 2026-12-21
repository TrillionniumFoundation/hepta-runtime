"""Emit F64-centered F32 projection with an exact unsigned dyadic128 radius."""
from limb_primitives import checked_call, selected, store_word, bit_as_word
from common_math import out_get, out_put, out_at
from common_validation import finite64
from common_layout import slot, L_SLOT, U_SLOT, Y_SLOT, J_SLOT, M_SLOT, D_SLOT, ZERO_SLOT
from common_f32 import rank_word
from box_layout import *


def emit_validation(b):
    c = b.fn('box_validate_row', [('g','readbuf'),('at','usize'),('ordinal','usize')], ['read','trap'])
    for key, offset in [('actual_ordinal',0),('parent',8),('eta_lo',16),
                        ('eta_hi',24),('eta_power',32),('query',40),
                        ('reserved0',48),('reserved1',56)]:
        c[key] = b.load(c['g'],c['at'],offset)
    c = b.guard(b.cmp('eq',c['actual_ordinal'],b.cast(c['ordinal'],'u64')),2,c)
    c = b.guard(b.all(b.cmp('eq',c['reserved0'],b.const(0,'u64')),
                     b.cmp('eq',c['reserved1'],b.const(0,'u64'))),1,c)
    nonzero = b.cmp('ne',b.binary('bit.or',c['eta_lo'],c['eta_hi']),b.const(0,'u64'))
    power_zero = b.cmp('eq',c['eta_power'],b.const(0,'u64'))
    odd = b.cmp('eq',b.binary('bit.and',c['eta_lo'],b.const(1,'u64')),b.const(1,'u64'))
    canonical = b.any(power_zero,b.all(nonzero,odd))
    query_mag = b.binary('bit.and',c['query'],b.const(ABS64,'u64'))
    c = b.guard(b.all(finite64(b,c['parent']),finite64(b,c['query']),
        b.cmp('le',query_mag,b.const(F32_MAX_AS_F64,'u64')),
        b.cmp('le',c['eta_power'],b.const(MAX_DENOMINATOR_POWER,'u64')),
        canonical),4,c)
    b.ret(b.const(0,'u32')); b.end()


def emit_coordinate(b):
    c = b.fn('box_project_row', [('g','readbuf'),('out','mutbuf'),('i','usize')], ['read','write','trap'])
    c['parent'] = b.load(c['g'],input_at(b,c['i']),8)
    c['eta_lo'] = b.load(c['g'],input_at(b,c['i']),16)
    c['eta_hi'] = b.load(c['g'],input_at(b,c['i']),24)
    c['eta_power'] = b.load(c['g'],input_at(b,c['i']),32)
    c['query'] = b.load(c['g'],input_at(b,c['i']),40)
    c = checked_call(b,'common_decode_f64',[c['out'],b.const(slot(Y_SLOT)),c['parent']],c)
    c = checked_call(b,'limb_clear34',[c['out'],b.const(slot(J_SLOT))],c)
    store_word(b,c['out'],b.const(slot(J_SLOT)),c['eta_lo'])
    store_word(b,c['out'],b.const(slot(J_SLOT)+8),c['eta_hi'])
    shift = b.cast(b.binary('int.sub.wrap',b.const(1074,'u64'),c['eta_power']),'usize')
    c = checked_call(b,'limb_shift_left34',[c['out'],b.const(slot(J_SLOT)),shift],c)
    c = checked_call(b,'kkt_set_sign',[c['out'],b.const(slot(J_SLOT)),b.const(0,'u64')],c)
    c = checked_call(b,'common_decode_f64',[c['out'],b.const(slot(M_SLOT)),c['query']],c)
    c = checked_call(b,'kkt_signed_sum',[c['out'],b.const(slot(L_SLOT)),
        b.const(slot(Y_SLOT)),b.const(slot(J_SLOT)),b.const(1,'u64')],c)
    c = checked_call(b,'kkt_signed_sum',[c['out'],b.const(slot(U_SLOT)),
        b.const(slot(Y_SLOT)),b.const(slot(J_SLOT)),b.const(0,'u64')],c)
    for endpoint, include, result_word in [(L_SLOT,True,O_LOWER_RANK),
                                         (U_SLOT,False,O_UPPER_EXCLUSIVE_RANK),
                                         (M_SLOT,True,O_QUERY_CEIL_RANK)]:
        c = checked_call(b,'common_f32_first',[c['out'],b.const(slot(endpoint)),
            b.cmp('eq',b.const(0),b.const(0 if include else 1)),out_at(b,result_word)],c)
    c['lo'] = out_get(b,c['out'],O_LOWER_RANK)
    c['ux'] = out_get(b,c['out'],O_UPPER_EXCLUSIVE_RANK)
    c['qc'] = out_get(b,c['out'],O_QUERY_CEIL_RANK)
    c = b.guard(b.cmp('lt',c['lo'],c['ux']),8,c)
    c = b.guard(b.all(b.cmp('le',c['ux'],b.const(F32_COUNT,'u64')),
        b.cmp('lt',c['qc'],b.const(F32_COUNT,'u64'))),7,c)
    c['high'] = b.binary('int.sub.wrap',c['ux'],b.const(1,'u64'))
    low_word = rank_word(b,c['lo'])
    c['lower_word'] = selected(b,b.cmp('eq',low_word,b.const(0,'u64')),
        b.const(0x80000000,'u64'),low_word)
    c['upper_word'] = rank_word(b,c['high'])
    c['ceil_word'] = rank_word(b,c['qc'])
    # The canonical rank's zero needs the ceil helper's negative-zero spelling.
    c['ceil_word'] = selected(b,b.cmp('eq',c['ceil_word'],b.const(0,'u64')),
        b.const(0x80000000,'u64'),c['ceil_word'])
    c = checked_call(b,'common_decode_f32',[c['out'],b.const(slot(J_SLOT)),c['ceil_word']],c)
    c['ceil_relation'] = b.call('kkt_signed_compare',[c['out'],b.const(slot(J_SLOT)),b.const(slot(M_SLOT))])
    c = b.guard(b.all(b.cmp('ne',c['ceil_relation'],b.const(1,'u32')),
        b.any(b.cmp('eq',c['ceil_relation'],b.const(0,'u32')),
              b.cmp('gt',c['qc'],b.const(0,'u64')))),7,c)
    c['qf'] = selected(b,b.cmp('eq',c['ceil_relation'],b.const(0,'u32')),
        c['qc'],b.binary('int.sub.wrap',c['qc'],b.const(1,'u64')))
    c['floor_word'] = rank_word(b,c['qf'])
    c = checked_call(b,'common_decode_f32',[c['out'],b.const(slot(Y_SLOT)),c['floor_word']],c)
    c = checked_call(b,'kkt_signed_sum',[c['out'],b.const(slot(D_SLOT)),
        b.const(slot(M_SLOT)),b.const(slot(Y_SLOT)),b.const(1,'u64')],c)
    c = checked_call(b,'kkt_signed_sum',[c['out'],b.const(slot(ZERO_SLOT)),
        b.const(slot(J_SLOT)),b.const(slot(M_SLOT)),b.const(1,'u64')],c)
    c['distance_relation'] = b.call('kkt_signed_compare',[c['out'],b.const(slot(D_SLOT)),b.const(slot(ZERO_SLOT))])
    c['equal_distance'] = b.cmp('eq',c['distance_relation'],b.const(0,'u32'))
    c['floor_even'] = b.cmp('eq',b.binary('bit.and',c['floor_word'],b.const(1,'u64')),b.const(0,'u64'))
    c['take_floor'] = b.any(b.cmp('eq',c['distance_relation'],b.const(1,'u32')),
        b.all(c['equal_distance'],c['floor_even']))
    c['rn_word'] = selected(b,c['take_floor'],c['floor_word'],c['ceil_word'])
    c['rn_rank'] = selected(b,c['take_floor'],c['qf'],c['qc'])
    c['below'] = b.cmp('lt',c['rn_rank'],c['lo'])
    c['above'] = b.cmp('gt',c['rn_rank'],c['high'])
    c['stored'] = selected(b,c['below'],c['lower_word'],selected(b,c['above'],c['upper_word'],c['rn_word']))
    c['clipped'] = bit_as_word(b,b.cmp('ne',c['stored'],c['rn_word']))
    values = [b.cast(c['i'],'u64'),c['parent'],c['lower_word'],c['upper_word'],
        c['rn_word'],c['stored'],c['clipped'],c['floor_word'],c['ceil_word'],
        bit_as_word(b,c['equal_distance']),c['lo'],c['ux']]
    for word,value in enumerate(values):
        store_word(b,c['out'],result_at(b,c['i'],word),value)
    out_put(b,c['out'],3,b.add(out_get(b,c['out'],3),c['clipped']))
    b.ret(b.const(0,'u32')); b.end()


def emit_entry(b):
    c = b.fn(EXPORT,[('g','readbuf'),('expected','readbuf'),('out','mutbuf')],['read','write','trap'])
    c['input_len'] = b.op('buffer.len',[c['g']],'usize')
    c['expected_len'] = b.op('buffer.len',[c['expected']],'usize')
    c['output_len'] = b.op('buffer.len',[c['out']],'usize')
    c = b.guard(b.all(b.cmp('ge',c['input_len'],b.const(HEADER_BYTES)),
        b.cmp('le',c['input_len'],b.const(MAX_INPUT_BYTES)),
        b.cmp('eq',c['expected_len'],b.const(HEADER_BYTES)),
        b.cmp('eq',c['output_len'],b.const(OUTPUT_BYTES))),2,c)
    for name,index in [('magic',0),('version',1),('n64',2),('row_bytes',3),
                       ('out_bytes',4),('zero_rule',5),('binding_mode',6),('reserved',7)]:
        c[name] = b.load(c['g'],b.const(index*8))
    c = b.guard(b.all(b.cmp('eq',c['magic'],b.const(MAGIC,'u64')),
        b.cmp('eq',c['version'],b.const(VERSION,'u64')),
        b.cmp('eq',c['row_bytes'],b.const(ROW_BYTES,'u64')),
        b.cmp('eq',c['out_bytes'],b.const(OUTPUT_BYTES,'u64')),
        b.cmp('eq',c['zero_rule'],b.const(1,'u64')),
        b.cmp('eq',c['binding_mode'],b.const(1,'u64')),
        b.cmp('eq',c['reserved'],b.const(0,'u64'))),1,c)
    c = b.guard(b.all(b.cmp('ge',c['n64'],b.const(1,'u64')),
        b.cmp('le',c['n64'],b.const(MAX_COORDINATES,'u64'))),2,c)
    c['n'] = b.cast(c['n64'],'usize')
    c = b.guard(b.cmp('eq',c['input_len'],
        b.add(b.const(HEADER_BYTES),b.mul(c['n'],b.const(ROW_BYTES)))),2,c)
    for word in range(HEADER_BYTES//8):
        c = b.guard(b.cmp('eq',b.load(c['g'],b.const(word*8)),
            b.load(c['expected'],b.const(word*8))),3,c)
    short = [('g','readbuf'),('out','mutbuf'),('n','usize')]
    rows = short + [('i','usize')]
    b.jump('validate_rows',[c[k] for k,_ in short]+[b.const(0)])
    c = b.block('validate_rows',rows)
    b.branch(b.cmp('lt',c['i'],c['n']),'validate_one',list(c.values()),'all_valid',[c[k] for k,_ in short])
    c = b.block('validate_one',rows)
    status = b.call('box_validate_row',[c['g'],input_at(b,c['i']),c['i']])
    b.branch(b.cmp('eq',status,b.const(0,'u32')),'validate_rows',
        [c[k] for k,_ in short]+[b.add(c['i'],b.const(1))],'invalid_row',[status])
    c = b.block('invalid_row',[('status','u32')]); b.ret(c['status'])
    c = b.block('all_valid',short)
    b.op('buffer.fill',[c['out'],b.const(0,'u8')])
    for field,value in [(1,b.const(VERSION,'u64')),(2,b.cast(c['n'],'u64')),
        (4,b.const(1,'u64')),(5,b.const(1,'u64')),
        (6,b.mul(b.cast(c['n'],'u64'),b.const(3,'u64')))]:
        out_put(b,c['out'],field,value)
    for word in range(HEADER_BYTES//8):
        out_put(b,c['out'],64+word,b.load(c['g'],b.const(word*8)))
    b.jump('project',[c[k] for k,_ in short]+[b.const(0)])
    c = b.block('project',rows)
    b.branch(b.cmp('lt',c['i'],c['n']),'one',list(c.values()),'finish',[c[k] for k,_ in short])
    c = b.block('one',rows)
    status = b.call('box_project_row',[c['g'],c['out'],c['i']])
    b.branch(b.cmp('eq',status,b.const(0,'u32')),'project',
        [c[k] for k,_ in short]+[b.add(c['i'],b.const(1))],'projection_failed',[status])
    c = b.block('projection_failed',[('status','u32')]); b.ret(c['status'])
    c = b.block('finish',short)
    c = b.guard(b.cmp('le',out_get(b,c['out'],O_SEARCH_STEPS),
        b.mul(b.cast(c['n'],'u64'),b.const(96,'u64'))),7,c)
    b.op('buffer.fill_range',[c['out'],b.const(OUTPUT_HEADER_BYTES),b.const(SCRATCH_BYTES),b.const(0,'u8')])
    for word in (O_LOWER_RANK,O_UPPER_EXCLUSIVE_RANK,O_QUERY_CEIL_RANK):
        out_put(b,c['out'],word,b.const(0,'u64'))
    out_put(b,c['out'],0,b.const(SUCCESS_MAGIC,'u64'))
    b.ret(b.const(0,'u32')); b.end()
