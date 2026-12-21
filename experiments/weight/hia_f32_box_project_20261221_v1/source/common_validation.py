"""Emit complete row validation without any output stores or FP operations."""
from limb_primitives import selected
from common_layout import *

ABS64 = 0x7fffffffffffffff

def row_at(b, index):
    return b.add(b.const(HEADER_BYTES), b.mul(index, b.const(ROW_BYTES)))

def at_word(b, at, word):
    return b.add(at, b.const(word * 8))

def mask_bit(b, mask, index):
    return b.cmp('ne', b.binary('bit.and', mask,
        b.binary('int.shl.checked', b.const(1, 'u64'), b.cast(index, 'u64'))),
        b.const(0, 'u64'))

def finite64(b, word):
    exponent = b.binary('bit.and',
        b.binary('int.shr.checked', word, b.const(52, 'u64')),
        b.const(2047, 'u64'))
    return b.cmp('ne', exponent, b.const(2047, 'u64'))

def emit_validation(b):
    c = b.fn('common_validate_row',
        [('g','readbuf'),('at','usize'),('ordinal','usize')], ['read','trap'])
    for key, word in [('actual_ordinal',0),('mask',3),('target',4),('ranks',5)]:
        c[key] = b.load(c['g'], at_word(b,c['at'],word))
    c = b.guard(b.all(
        b.cmp('eq',c['actual_ordinal'],b.cast(c['ordinal'],'u64')),
        b.cmp('le',c['mask'],b.const(63,'u64')),
        b.cmp('lt',c['target'],b.const(6,'u64')),
        b.cmp('lt',c['ranks'],b.const(1<<18,'u64')),
        b.cmp('eq',b.load(c['g'],at_word(b,c['at'],6)),b.const(0,'u64')),
        b.cmp('eq',b.load(c['g'],at_word(b,c['at'],7)),b.const(0,'u64'))), 2, c)
    c['seen'] = b.const(0,'u64')
    for action in range(ACTIONS):
        c['rank'] = b.binary('bit.and',
            b.binary('int.shr.checked',c['ranks'],b.const(3*action,'u64')),
            b.const(7,'u64'))
        c = b.guard(b.cmp('lt',c['rank'],b.const(6,'u64')),2,c)
        c['rank_bit'] = b.binary('int.shl.checked',b.const(1,'u64'),c['rank'])
        c = b.guard(b.cmp('eq',b.binary('bit.and',c['seen'],c['rank_bit']),
            b.const(0,'u64')),2,c)
        c['seen'] = b.binary('bit.or',c['seen'],c['rank_bit'])
    c = b.guard(b.cmp('eq',c['seen'],b.const(63,'u64')),2,c)
    for action in range(ACTIONS):
        score = b.load(c['g'],at_word(b,c['at'],8+action))
        c = b.guard(finite64(b,score),4,c)
        margin = b.load(c['g'],at_word(b,c['at'],14+action))
        mag = b.binary('bit.and',margin,b.const(ABS64,'u64'))
        nonnegative = b.any(
            b.cmp('eq',b.binary('int.shr.checked',margin,b.const(63,'u64')),b.const(0,'u64')),
            b.cmp('eq',mag,b.const(0,'u64')))
        active = b.all(mask_bit(b,c['mask'],b.const(action)),
            b.cmp('ne',c['target'],b.const(action,'u64')))
        canonical = selected(b,active,b.cmp('eq',b.const(0),b.const(0)),
            b.cmp('eq',mag,b.const(0,'u64')))
        c = b.guard(b.all(finite64(b,margin),nonnegative,canonical),4,c)
    q0 = b.load(c['g'],at_word(b,c['at'],8))
    q4 = b.load(c['g'],at_word(b,c['at'],12))
    q5 = b.load(c['g'],at_word(b,c['at'],13))
    a0 = b.binary('bit.and',q0,b.const(ABS64,'u64'))
    a4 = b.binary('bit.and',q4,b.const(ABS64,'u64'))
    a5 = b.binary('bit.and',q5,b.const(ABS64,'u64'))
    opposite = b.any(
        b.cmp('eq',q4,b.binary('bit.xor',q5,b.const(1<<63,'u64'))),
        b.all(b.cmp('eq',a4,b.const(0,'u64')),b.cmp('eq',a5,b.const(0,'u64'))))
    c = b.guard(b.all(b.cmp('eq',a0,b.const(0,'u64')),opposite,
        b.cmp('le',a5,b.const(0x3ff0000000000000,'u64'))),4,c)
    b.ret(b.const(0,'u32')); b.end()
