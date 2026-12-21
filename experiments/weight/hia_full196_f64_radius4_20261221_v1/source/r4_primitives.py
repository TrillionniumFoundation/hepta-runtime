"""Emit exact sparse u53 products and 66-word arithmetic; no HIA runs here."""
from r4_layout import SUM_AT, SUM_LIMBS, TERM_AT, TERM_BYTES, PRODUCT_AT, MAX_TERM_SHIFT


def selected(b, condition, yes, no):
    return b.op('select', [condition, yes, no], yes.typ)


def bit_as_word(b, condition):
    return selected(b, condition, b.const(1, 'u64'), b.const(0, 'u64'))


def word_at(b, base, index):
    return b.add(b.const(base), b.mul(index, b.const(8)))


def store_word(b, mem, at, value):
    b.op('buffer.store.u64.le', [mem, at, value])


def checked_internal(b, name, args, context):
    status = b.call(name, args)
    return b.guard(b.cmp('eq', status, b.const(0, 'u32')), 7, context)


def emit_product(b):
    c = b.fn('r4_u53_product', [('mem', 'mutbuf'), ('left', 'u64'), ('right', 'u64')], ['write', 'trap'])
    c = b.guard(b.all(b.cmp('lt', c['left'], b.const(1 << 53, 'u64')),
                     b.cmp('lt', c['right'], b.const(1 << 53, 'u64'))), 7, c)
    mask = b.const((1 << 32) - 1, 'u64')
    low_a = b.binary('bit.and', c['left'], mask)
    low_b = b.binary('bit.and', c['right'], mask)
    high_a = b.binary('int.shr.checked', c['left'], b.const(32, 'u64'))
    high_b = b.binary('int.shr.checked', c['right'], b.const(32, 'u64'))
    p00 = b.mul(low_a, low_b)
    p01 = b.mul(low_a, high_b)
    p10 = b.mul(high_a, low_b)
    p11 = b.mul(high_a, high_b)
    t = b.add(b.add(b.binary('int.shr.checked', p00, b.const(32, 'u64')), p01), p10)
    low = b.binary('bit.or', b.binary('bit.and', p00, mask),
        b.binary('int.shl.checked', b.binary('bit.and', t, mask), b.const(32, 'u64')))
    high = b.add(p11, b.binary('int.shr.checked', t, b.const(32, 'u64')))
    store_word(b, c['mem'], b.const(PRODUCT_AT), low)
    store_word(b, c['mem'], b.const(PRODUCT_AT + 8), high)
    b.ret(b.const(0, 'u32')); b.end()


def emit_term(b):
    c = b.fn('r4_make_term', [('mem', 'mutbuf'), ('left', 'u64'), ('right', 'u64'), ('shift', 'usize')], ['read', 'write', 'trap'])
    c = b.guard(b.cmp('le', c['shift'], b.const(MAX_TERM_SHIFT)), 7, c)
    c = checked_internal(b, 'r4_u53_product', [c['mem'], c['left'], c['right']], c)
    b.op('buffer.fill_range', [c['mem'], b.const(TERM_AT), b.const(TERM_BYTES), b.const(0, 'u8')])
    low = b.load(c['mem'], b.const(PRODUCT_AT))
    high = b.load(c['mem'], b.const(PRODUCT_AT + 8))
    quotient = b.binary('int.shr.checked', c['shift'], b.const(6))
    remainder = b.binary('bit.and', c['shift'], b.const(63))
    c = {'mem': c['mem'], 'low': low, 'high': high, 'q': quotient, 'r': remainder}
    fields = [('mem', 'mutbuf'), ('low', 'u64'), ('high', 'u64'), ('q', 'usize'), ('r', 'usize')]
    b.branch(b.cmp('eq', c['r'], b.const(0)), 'whole_words', list(c.values()), 'split_words', list(c.values()))
    c = b.block('whole_words', fields)
    store_word(b, c['mem'], word_at(b, TERM_AT, c['q']), c['low'])
    store_word(b, c['mem'], word_at(b, TERM_AT, b.add(c['q'], b.const(1))), c['high'])
    b.ret(b.const(0, 'u32'))
    c = b.block('split_words', fields)
    shift = b.cast(c['r'], 'u64')
    back = b.binary('int.sub.wrap', b.const(64, 'u64'), shift)
    low = b.binary('int.shl.checked', c['low'], shift)
    middle = b.binary('bit.or', b.binary('int.shr.checked', c['low'], back),
                      b.binary('int.shl.checked', c['high'], shift))
    high = b.binary('int.shr.checked', c['high'], back)
    for offset, value in enumerate((low, middle, high)):
        at = c['q'] if offset == 0 else b.add(c['q'], b.const(offset))
        store_word(b, c['mem'], word_at(b, TERM_AT, at), value)
    b.ret(b.const(0, 'u32')); b.end()


def emit_accumulators(b):
    for kind in ('add', 'sub'):
        c = b.fn('r4_' + kind + '66', [('mem', 'mutbuf')], ['read', 'write', 'trap'])
        fields = [('mem', 'mutbuf'), ('i', 'usize'), ('carry', 'u64')]
        b.jump('loop', [c['mem'], b.const(0), b.const(0, 'u64')])
        c = b.block('loop', fields)
        b.branch(b.cmp('lt', c['i'], b.const(SUM_LIMBS)), 'one', list(c.values()), 'done', [c['carry']])
        c = b.block('one', fields)
        left = b.load(c['mem'], word_at(b, SUM_AT, c['i']))
        right = b.load(c['mem'], word_at(b, TERM_AT, c['i']))
        middle = b.binary('int.' + kind + '.wrap', left, right)
        value = b.binary('int.' + kind + '.wrap', middle, c['carry'])
        first = b.cmp('lt', middle, left) if kind == 'add' else b.cmp('lt', left, right)
        second = b.cmp('lt', value, middle) if kind == 'add' else b.cmp('lt', middle, c['carry'])
        carry = bit_as_word(b, b.any(first, second))
        store_word(b, c['mem'], word_at(b, SUM_AT, c['i']), value)
        b.jump('loop', [c['mem'], b.add(c['i'], b.const(1)), carry])
        c = b.block('done', [('carry', 'u64')])
        b.ret(b.cast(c['carry'], 'u32')); b.end()


def emit_compare(b):
    c = b.fn('r4_compare_fixed16', [('mem', 'mutbuf')], ['read', 'trap'])
    fields = [('mem', 'mutbuf'), ('i', 'usize')]
    b.jump('loop', [c['mem'], b.const(SUM_LIMBS)])
    c = b.block('loop', fields)
    b.branch(b.cmp('eq', c['i'], b.const(0)), 'equal', [], 'one', list(c.values()))
    c = b.block('one', fields)
    index = b.binary('int.sub.wrap', c['i'], b.const(1))
    left = b.load(c['mem'], word_at(b, SUM_AT, index))
    right = selected(b, b.cmp('eq', index, b.const(33)), b.const(1 << 40, 'u64'), b.const(0, 'u64'))
    b.branch(b.cmp('eq', left, right), 'loop', [c['mem'], index], 'unequal', [left, right])
    c = b.block('unequal', [('left', 'u64'), ('right', 'u64')])
    b.ret(selected(b, b.cmp('lt', c['left'], c['right']), b.const(1, 'u32'), b.const(2, 'u32')))
    b.block('equal', []); b.ret(b.const(0, 'u32')); b.end()


def emit_primitives(b):
    emit_product(b)
    emit_term(b)
    emit_accumulators(b)
    emit_compare(b)
