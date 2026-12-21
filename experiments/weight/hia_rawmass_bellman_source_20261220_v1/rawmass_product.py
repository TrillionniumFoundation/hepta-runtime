"""New exact 53x53-bit F64 product emitter; not compiled/qualified.

Input bit patterns are decoded to signed integer significands and nonnegative
grid shifts. There is no hardware F64 multiply, divide, normalization or FMA.
"""
from limb_primitives66 import selected, checked_call, store_word
from rawmass_support import finite

def emit_product(b):
    c=b.fn('bellman_product_f64',[
        ('out','mutbuf'),('dst','usize'),('left','u64'),('right','u64')],
        ['read','write','trap'])
    c=b.guard(b.all(finite(b,c['left']),finite(b,c['right'])),4,c)
    c=checked_call(b,'limb_clear66',[c['out'],c['dst']],c)
    for label in ('left','right'):
        exponent=b.binary('bit.and',b.binary('int.shr.checked',c[label],b.const(52,'u64')),b.const(2047,'u64'))
        fraction=b.binary('bit.and',c[label],b.const((1<<52)-1,'u64'))
        normal=b.cmp('ne',exponent,b.const(0,'u64'))
        c[label+'_mantissa']=selected(b,normal,b.binary('bit.or',fraction,b.const(1<<52,'u64')),fraction)
        c[label+'_shift']=selected(b,normal,b.binary('int.sub.wrap',exponent,b.const(1,'u64')),b.const(0,'u64'))
    mask=b.const(0xffffffff,'u64')
    a0=b.binary('bit.and',c['left_mantissa'],mask)
    a1=b.binary('int.shr.checked',c['left_mantissa'],b.const(32,'u64'))
    b0=b.binary('bit.and',c['right_mantissa'],mask)
    b1=b.binary('int.shr.checked',c['right_mantissa'],b.const(32,'u64'))
    # a0,b0<2^32; a1,b1<2^21. All four products and the
    # following carries fit u64. Checked operations may not silently wrap.
    p00=b.mul(a0,b0)
    p01=b.mul(a0,b1)
    p10=b.mul(a1,b0)
    p11=b.mul(a1,b1)
    t=b.add(p10,b.binary('int.shr.checked',p00,b.const(32,'u64')))
    middle=b.add(b.binary('bit.and',t,mask),p01)
    low=b.binary('bit.or',
        b.binary('int.shl.checked',b.binary('bit.and',middle,mask),b.const(32,'u64')),
        b.binary('bit.and',p00,mask))
    high=b.add(p11,b.add(b.binary('int.shr.checked',t,b.const(32,'u64')),
                         b.binary('int.shr.checked',middle,b.const(32,'u64'))))
    store_word(b,c['out'],c['dst'],low)
    store_word(b,c['out'],b.add(c['dst'],b.const(8)),high)
    c['shift']=b.cast(b.add(c['left_shift'],c['right_shift']),'usize')
    c=checked_call(b,'limb_shift_left66',[c['out'],c['dst'],c['shift']],c)
    sign=b.binary('bit.xor',b.binary('int.shr.checked',c['left'],b.const(63,'u64')),
                           b.binary('int.shr.checked',c['right'],b.const(63,'u64')))
    b.ret(b.call('bellman_set_sign',[c['out'],c['dst'],sign]));b.end()
