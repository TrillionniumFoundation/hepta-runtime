"""Emit exact 24x53 products, signed modular 22-limb sums and comparisons."""
from head_layout import LIMBS, SLOT_BYTES, SUM_REL, TERM_REL, PRODUCT_REL, MAX_PRODUCT_SHIFT


def selected(b, test, yes, no):
    return b.op('select', [test, yes, no], yes.typ)


def word_bool(b, test):
    return selected(b, test, b.const(1, 'u64'), b.const(0, 'u64'))


def at(b, base, relative=0, index=None):
    result = base if relative == 0 else b.add(base, b.const(relative))
    return result if index is None else b.add(result, b.mul(index, b.const(8)))


def put(b, mem, address, word):
    b.op('buffer.store.u64.le', [mem, address, word])


def checked(b, name, args, context):
    status = b.call(name, args)
    return b.guard(b.cmp('eq', status, b.const(0, 'u32')), 7, context)


def parts(b, word, fraction_bits, exponent_bits):
    exponent = b.binary('bit.and', b.binary('int.shr.checked', word, b.const(fraction_bits, 'u64')),
                        b.const((1 << exponent_bits) - 1, 'u64'))
    fraction = b.binary('bit.and', word, b.const((1 << fraction_bits) - 1, 'u64'))
    normal = b.cmp('ne', exponent, b.const(0, 'u64'))
    mantissa = selected(b, normal,
        b.binary('bit.or', fraction, b.const(1 << fraction_bits, 'u64')), fraction)
    shift = selected(b, normal,
        b.binary('int.sub.wrap', exponent, b.const(1, 'u64')), b.const(0, 'u64'))
    sign = b.binary('int.shr.checked', word, b.const(fraction_bits + exponent_bits, 'u64'))
    return mantissa, b.cast(shift, 'usize'), sign


def emit_product(b):
    c = b.fn('head_u24_u53', [('out', 'mutbuf'), ('scratch', 'usize'),
                            ('left', 'u64'), ('right', 'u64')], ['write', 'trap'])
    c = b.guard(b.all(b.cmp('lt', c['left'], b.const(1 << 24, 'u64')),
                     b.cmp('lt', c['right'], b.const(1 << 53, 'u64'))), 7, c)
    mask = b.const((1 << 32) - 1, 'u64')
    low_part = b.mul(c['left'], b.binary('bit.and', c['right'], mask))
    high_part = b.mul(c['left'], b.binary('int.shr.checked', c['right'], b.const(32, 'u64')))
    high_low = b.binary('int.shl.checked', b.binary('bit.and', high_part, mask), b.const(32, 'u64'))
    low = b.binary('int.add.wrap', low_part, high_low)
    carry = word_bool(b, b.cmp('lt', low, low_part))
    high = b.add(b.binary('int.shr.checked', high_part, b.const(32, 'u64')), carry)
    put(b, c['out'], at(b, c['scratch'], PRODUCT_REL), low)
    put(b, c['out'], at(b, c['scratch'], PRODUCT_REL + 8), high)
    b.ret(b.const(0, 'u32')); b.end()


def emit_term(b):
    fields = [('out', 'mutbuf'), ('scratch', 'usize'), ('low', 'u64'), ('high', 'u64'), ('shift', 'usize')]
    c = b.fn('head_make_term', fields, ['write', 'trap'])
    c = b.guard(b.all(b.cmp('le', c['shift'], b.const(MAX_PRODUCT_SHIFT)),
                     b.cmp('lt', c['high'], b.const(1 << 13, 'u64'))), 7, c)
    b.op('buffer.fill_range', [c['out'], at(b, c['scratch'], TERM_REL), b.const(SLOT_BYTES), b.const(0, 'u8')])
    c['q'] = b.binary('int.shr.checked', c['shift'], b.const(6))
    c['r'] = b.binary('bit.and', c['shift'], b.const(63))
    del c['shift']
    branch_fields = [(key, value.typ) for key, value in c.items()]
    b.branch(b.cmp('eq', c['r'], b.const(0)), 'whole', list(c.values()), 'split', list(c.values()))
    c = b.block('whole', branch_fields)
    put(b, c['out'], at(b, c['scratch'], TERM_REL, c['q']), c['low'])
    put(b, c['out'], at(b, c['scratch'], TERM_REL, b.add(c['q'], b.const(1))), c['high'])
    b.ret(b.const(0, 'u32'))
    c = b.block('split', branch_fields)
    shift = b.cast(c['r'], 'u64')
    back = b.binary('int.sub.wrap', b.const(64, 'u64'), shift)
    words = [b.binary('int.shl.checked', c['low'], shift),
             b.binary('bit.or', b.binary('int.shr.checked', c['low'], back),
                 b.binary('int.shl.checked', c['high'], shift)),
             b.binary('int.shr.checked', c['high'], back)]
    for offset, value in enumerate(words):
        index = c['q'] if offset == 0 else b.add(c['q'], b.const(offset))
        put(b, c['out'], at(b, c['scratch'], TERM_REL, index), value)
    b.ret(b.const(0, 'u32')); b.end()


def emit_accumulators(b):
    for kind in ('add', 'sub'):
        c = b.fn('head_' + kind + '22', [('out', 'mutbuf'), ('scratch', 'usize')], ['read', 'write', 'trap'])
        fields = [('out', 'mutbuf'), ('scratch', 'usize'), ('i', 'usize'), ('carry', 'u64')]
        b.jump('loop', [c['out'], c['scratch'], b.const(0), b.const(0, 'u64')])
        c = b.block('loop', fields)
        b.branch(b.cmp('lt', c['i'], b.const(LIMBS)), 'one', list(c.values()), 'done', [])
        c = b.block('one', fields)
        left = b.load(c['out'], at(b, c['scratch'], SUM_REL, c['i']))
        right = b.load(c['out'], at(b, c['scratch'], TERM_REL, c['i']))
        middle = b.binary('int.' + kind + '.wrap', left, right)
        value = b.binary('int.' + kind + '.wrap', middle, c['carry'])
        first = b.cmp('lt', middle, left) if kind == 'add' else b.cmp('lt', left, right)
        second = b.cmp('lt', value, middle) if kind == 'add' else b.cmp('lt', middle, c['carry'])
        carry = word_bool(b, b.any(first, second))
        put(b, c['out'], at(b, c['scratch'], SUM_REL, c['i']), value)
        b.jump('loop', [c['out'], c['scratch'], b.add(c['i'], b.const(1)), carry])
        b.block('done', [])
        # Intentional modulo 2^1408. A negative partial sum has a final borrow.
        b.ret(b.const(0, 'u32')); b.end()


def emit_copy(b):
    c = b.fn('head_copy22', [('out', 'mutbuf'), ('destination', 'usize'), ('source', 'usize')], ['read', 'write', 'trap'])
    fields = [('out', 'mutbuf'), ('destination', 'usize'), ('source', 'usize'), ('i', 'usize')]
    b.jump('loop', [c['out'], c['destination'], c['source'], b.const(0)])
    c = b.block('loop', fields)
    b.branch(b.cmp('lt', c['i'], b.const(LIMBS)), 'one', list(c.values()), 'done', [])
    c = b.block('one', fields)
    value = b.load(c['out'], at(b, c['source'], 0, c['i']))
    put(b, c['out'], at(b, c['destination'], 0, c['i']), value)
    b.jump('loop', [c['out'], c['destination'], c['source'], b.add(c['i'], b.const(1))])
    b.block('done', []); b.ret(b.const(0, 'u32')); b.end()


def emit_greater(b):
    c = b.fn('head_signed_greater22', [('out', 'mutbuf'), ('left', 'usize'), ('right', 'usize')], ['read', 'trap'])
    left_top = b.load(c['out'], at(b, c['left'], (LIMBS-1)*8))
    right_top = b.load(c['out'], at(b, c['right'], (LIMBS-1)*8))
    left_sign = b.binary('int.shr.checked', left_top, b.const(63, 'u64'))
    right_sign = b.binary('int.shr.checked', right_top, b.const(63, 'u64'))
    b.branch(b.cmp('eq', left_sign, right_sign), 'same_sign', list(c.values()), 'different_sign', [left_sign])
    c = b.block('different_sign', [('left_sign', 'u64')])
    b.ret(b.cast(word_bool(b, b.cmp('eq', c['left_sign'], b.const(0, 'u64'))), 'u32'))
    c = b.block('same_sign', [('out', 'mutbuf'), ('left', 'usize'), ('right', 'usize')])
    fields = [('out', 'mutbuf'), ('left', 'usize'), ('right', 'usize'), ('i', 'usize')]
    b.jump('loop', [c['out'], c['left'], c['right'], b.const(LIMBS)])
    c = b.block('loop', fields)
    b.branch(b.cmp('eq', c['i'], b.const(0)), 'equal', [], 'one', list(c.values()))
    c = b.block('one', fields)
    index = b.binary('int.sub.wrap', c['i'], b.const(1))
    left = b.load(c['out'], at(b, c['left'], 0, index))
    right = b.load(c['out'], at(b, c['right'], 0, index))
    b.branch(b.cmp('eq', left, right), 'loop', [c['out'], c['left'], c['right'], index], 'different_word', [left, right])
    c = b.block('different_word', [('left', 'u64'), ('right', 'u64')])
    b.ret(b.cast(word_bool(b, b.cmp('gt', c['left'], c['right'])), 'u32'))
    b.block('equal', []); b.ret(b.const(0, 'u32')); b.end()


def emit_primitives(b):
    emit_product(b)
    emit_term(b)
    emit_accumulators(b)
    emit_copy(b)
    emit_greater(b)
