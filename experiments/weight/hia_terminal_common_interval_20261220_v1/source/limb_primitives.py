"""Emit bounded 34-limb HIA integer helpers. This module does not execute HIA."""
LIMBS = 34
VALUE_BYTES = LIMBS * 8
CAPACITY_BITS = LIMBS * 64


def selected(b, condition, yes, no):
    return b.op('select', [condition, yes, no], yes.typ)


def bit_as_word(b, condition):
    return selected(b, condition, b.const(1, 'u64'), b.const(0, 'u64'))


def word_at(b, base, index):
    return b.add(base, b.mul(index, b.const(8)))


def store_word(b, mem, at, value):
    b.op('buffer.store.u64.le', [mem, at, value])


def checked_call(b, name, args, c):
    result = b.call(name, args)
    return b.guard(b.cmp('eq', result, b.const(0, 'u32')), 7, c)


def emit_primitives(b):
    c = b.fn('limb_clear34', [('mem', 'mutbuf'), ('dst', 'usize')], ['write', 'trap'])
    b.op('buffer.fill_range', [c['mem'], c['dst'], b.const(VALUE_BYTES), b.const(0, 'u8')])
    b.ret(b.const(0, 'u32')); b.end()

    c = b.fn('limb_copy34', [('mem', 'mutbuf'), ('dst', 'usize'), ('src', 'usize')], ['read', 'write', 'trap'])
    b.jump('loop', list(c.values()) + [b.const(0)])
    spec = [('mem', 'mutbuf'), ('dst', 'usize'), ('src', 'usize'), ('i', 'usize')]
    c = b.block('loop', spec)
    b.branch(b.cmp('lt', c['i'], b.const(LIMBS)), 'body', list(c.values()), 'done', [])
    c = b.block('body', spec)
    value = b.load(c['mem'], word_at(b, c['src'], c['i']))
    store_word(b, c['mem'], word_at(b, c['dst'], c['i']), value)
    b.jump('loop', [c['mem'], c['dst'], c['src'], b.add(c['i'], b.const(1))])
    b.block('done', []); b.ret(b.const(0, 'u32')); b.end()

    for kind in ('add', 'sub'):
        c = b.fn('limb_' + kind + '34', [('mem', 'mutbuf'), ('dst', 'usize'), ('left', 'usize'), ('right', 'usize')], ['read', 'write', 'trap'])
        b.jump('loop', list(c.values()) + [b.const(0), b.const(0, 'u64')])
        spec = [('mem', 'mutbuf'), ('dst', 'usize'), ('left', 'usize'), ('right', 'usize'), ('i', 'usize'), ('carry', 'u64')]
        c = b.block('loop', spec)
        b.branch(b.cmp('lt', c['i'], b.const(LIMBS)), 'body', list(c.values()), 'done', [c['carry']])
        c = b.block('body', spec)
        left = b.load(c['mem'], word_at(b, c['left'], c['i']))
        right = b.load(c['mem'], word_at(b, c['right'], c['i']))
        intermediate = b.binary('int.' + kind + '.wrap', left, right)
        value = b.binary('int.' + kind + '.wrap', intermediate, c['carry'])
        first = b.cmp('lt', intermediate, left) if kind == 'add' else b.cmp('lt', left, right)
        second = b.cmp('lt', value, intermediate) if kind == 'add' else b.cmp('lt', intermediate, c['carry'])
        carry = bit_as_word(b, b.any(first, second))
        store_word(b, c['mem'], word_at(b, c['dst'], c['i']), value)
        b.jump('loop', [c['mem'], c['dst'], c['left'], c['right'], b.add(c['i'], b.const(1)), carry])
        c = b.block('done', [('carry', 'u64')]); b.ret(b.cast(c['carry'], 'u32')); b.end()

    c = b.fn('limb_compare34', [('mem', 'mutbuf'), ('left', 'usize'), ('right', 'usize')], ['read', 'trap'])
    b.jump('loop', list(c.values()) + [b.const(LIMBS)])
    spec = [('mem', 'mutbuf'), ('left', 'usize'), ('right', 'usize'), ('i', 'usize')]
    c = b.block('loop', spec)
    b.branch(b.cmp('eq', c['i'], b.const(0)), 'equal', [], 'body', list(c.values()))
    c = b.block('body', spec)
    index = b.binary('int.sub.wrap', c['i'], b.const(1))
    left = b.load(c['mem'], word_at(b, c['left'], index))
    right = b.load(c['mem'], word_at(b, c['right'], index))
    b.branch(b.cmp('eq', left, right), 'loop', [c['mem'], c['left'], c['right'], index], 'unequal', [left, right])
    c = b.block('unequal', [('left', 'u64'), ('right', 'u64')])
    b.ret(selected(b, b.cmp('lt', c['left'], c['right']), b.const(1, 'u32'), b.const(2, 'u32')))
    b.block('equal', []); b.ret(b.const(0, 'u32')); b.end()

    c = b.fn('limb_shift_left34', [('mem', 'mutbuf'), ('dst', 'usize'), ('shift', 'usize')], ['read', 'write', 'trap'])
    c = b.guard(b.cmp('lt', c['shift'], b.const(CAPACITY_BITS)), 7, c)
    quotient = b.binary('int.shr.checked', c['shift'], b.const(6))
    remainder = b.binary('bit.and', c['shift'], b.const(63))
    b.jump('validate_full', [c['mem'], c['dst'], quotient, remainder, b.binary('int.sub.wrap', b.const(LIMBS), quotient)])
    spec = [('mem', 'mutbuf'), ('dst', 'usize'), ('q', 'usize'), ('r', 'usize'), ('i', 'usize')]
    c = b.block('validate_full', spec)
    b.branch(b.cmp('lt', c['i'], b.const(LIMBS)), 'validate_word', list(c.values()), 'validate_partial', [c[k] for k in ('mem', 'dst', 'q', 'r')])
    c = b.block('validate_word', spec)
    c = b.guard(b.cmp('eq', b.load(c['mem'], word_at(b, c['dst'], c['i'])), b.const(0, 'u64')), 7, c)
    b.jump('validate_full', [c['mem'], c['dst'], c['q'], c['r'], b.add(c['i'], b.const(1))])
    short = [('mem', 'mutbuf'), ('dst', 'usize'), ('q', 'usize'), ('r', 'usize')]
    c = b.block('validate_partial', short)
    b.branch(b.cmp('eq', c['r'], b.const(0)), 'write_start', list(c.values()), 'check_partial', list(c.values()))
    c = b.block('check_partial', short)
    index = b.binary('int.sub.wrap', b.const(LIMBS - 1), c['q'])
    value = b.load(c['mem'], word_at(b, c['dst'], index))
    shift = b.cast(b.binary('int.sub.wrap', b.const(64), c['r']), 'u64')
    c = b.guard(b.cmp('eq', b.binary('int.shr.checked', value, shift), b.const(0, 'u64')), 7, c)
    b.jump('write_start', list(c.values()))
    c = b.block('write_start', short); b.jump('write_loop', list(c.values()) + [b.const(LIMBS)])
    c = b.block('write_loop', spec)
    b.branch(b.cmp('eq', c['i'], b.const(0)), 'done', [], 'write_body', list(c.values()))
    c = b.block('write_body', spec)
    j = b.binary('int.sub.wrap', c['i'], b.const(1))
    b.branch(b.cmp('lt', j, c['q']), 'write_zero', [c[k] for k in ('mem', 'dst', 'q', 'r')] + [j], 'write_low', [c[k] for k in ('mem', 'dst', 'q', 'r')] + [j])
    c = b.block('write_zero', spec)
    store_word(b, c['mem'], word_at(b, c['dst'], c['i']), b.const(0, 'u64'))
    b.jump('write_loop', list(c.values()))
    c = b.block('write_low', spec)
    source = b.binary('int.sub.wrap', c['i'], c['q'])
    low = b.binary('int.shl.checked', b.load(c['mem'], word_at(b, c['dst'], source)), b.cast(c['r'], 'u64'))
    join = b.all(b.cmp('gt', c['r'], b.const(0)), b.cmp('gt', c['i'], c['q']))
    b.branch(join, 'write_high', list(c.values()) + [low], 'write_store', list(c.values()) + [low])
    extended = spec + [('low', 'u64')]
    c = b.block('write_high', extended)
    source = b.binary('int.sub.wrap', b.binary('int.sub.wrap', c['i'], c['q']), b.const(1))
    shift = b.cast(b.binary('int.sub.wrap', b.const(64), c['r']), 'u64')
    high = b.binary('int.shr.checked', b.load(c['mem'], word_at(b, c['dst'], source)), shift)
    value = b.binary('bit.or', c['low'], high)
    b.jump('write_store', [c[k] for k in ('mem', 'dst', 'q', 'r', 'i')] + [value])
    c = b.block('write_store', extended)
    store_word(b, c['mem'], word_at(b, c['dst'], c['i']), c['low'])
    b.jump('write_loop', [c[k] for k in ('mem', 'dst', 'q', 'r', 'i')])
    b.block('done', []); b.ret(b.const(0, 'u32')); b.end()

    for name, fraction_bits, exponent_bits in [('f32_magnitude34', 23, 8), ('f64_magnitude34', 52, 11)]:
        c = b.fn(name, [('mem', 'mutbuf'), ('dst', 'usize'), ('word', 'u64')], ['read', 'write', 'trap'])
        c = checked_call(b, 'limb_clear34', [c['mem'], c['dst']], c)
        exponent = b.binary('bit.and', b.binary('int.shr.checked', c['word'], b.const(fraction_bits, 'u64')), b.const((1 << exponent_bits) - 1, 'u64'))
        fraction = b.binary('bit.and', c['word'], b.const((1 << fraction_bits) - 1, 'u64'))
        normal = b.cmp('ne', exponent, b.const(0, 'u64'))
        magnitude = selected(b, normal, b.binary('bit.or', fraction, b.const(1 << fraction_bits, 'u64')), fraction)
        shift = selected(b, normal, b.binary('int.sub.wrap', exponent, b.const(1, 'u64')), b.const(0, 'u64'))
        store_word(b, c['mem'], c['dst'], magnitude)
        result = b.call('limb_shift_left34', [c['mem'], c['dst'], b.cast(shift, 'usize')])
        b.ret(result); b.end()

    c = b.fn('limb_abs_difference34', [('mem', 'mutbuf'), ('dst', 'usize'), ('left', 'usize'), ('right', 'usize'), ('same_sign', 'bool')], ['read', 'write', 'trap'])
    b.branch(c['same_sign'], 'same', [c[k] for k in ('mem', 'dst', 'left', 'right')], 'opposite', [c[k] for k in ('mem', 'dst', 'left', 'right')])
    spec = [('mem', 'mutbuf'), ('dst', 'usize'), ('left', 'usize'), ('right', 'usize')]
    c = b.block('opposite', spec); b.ret(b.call('limb_add34', list(c.values())))
    c = b.block('same', spec)
    relation = b.call('limb_compare34', [c['mem'], c['left'], c['right']])
    swap = b.cmp('eq', relation, b.const(1, 'u32'))
    left = selected(b, swap, c['right'], c['left']); right = selected(b, swap, c['left'], c['right'])
    b.ret(b.call('limb_sub34', [c['mem'], c['dst'], left, right])); b.end()

    c = b.fn('limb_times100', [('mem', 'mutbuf'), ('dst', 'usize'), ('src', 'usize'), ('tmp', 'usize')], ['read', 'write', 'trap'])
    c = checked_call(b, 'limb_copy34', [c['mem'], c['dst'], c['src']], c)
    c = checked_call(b, 'limb_shift_left34', [c['mem'], c['dst'], b.const(6)], c)
    for shift in (5, 2):
        c = checked_call(b, 'limb_copy34', [c['mem'], c['tmp'], c['src']], c)
        c = checked_call(b, 'limb_shift_left34', [c['mem'], c['tmp'], b.const(shift)], c)
        c = checked_call(b, 'limb_add34', [c['mem'], c['dst'], c['dst'], c['tmp']], c)
    b.ret(b.const(0, 'u32')); b.end()

    c = b.fn('limb_times_gamma', [('mem', 'mutbuf'), ('dst', 'usize'), ('src', 'usize'), ('small', 'usize'), ('tmp', 'usize')], ['read', 'write', 'trap'])
    c = checked_call(b, 'limb_copy34', [c['mem'], c['dst'], c['src']], c)
    c = checked_call(b, 'limb_shift_left34', [c['mem'], c['dst'], b.const(53)], c)
    c = checked_call(b, 'limb_times100', [c['mem'], c['small'], c['src'], c['tmp']], c)
    c = checked_call(b, 'limb_sub34', [c['mem'], c['dst'], c['dst'], c['small']], c)
    b.ret(b.const(0, 'u32')); b.end()
