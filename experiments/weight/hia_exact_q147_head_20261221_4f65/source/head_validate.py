"""Emit complete prevalidation before any output write."""
from head_layout import *
from head_primitives import at


def row_at(b, ordinal):
    return b.add(b.const(INPUT_ROWS_AT), b.mul(ordinal, b.const(INPUT_ROW_BYTES)))


def finite(b, word, fraction_bits, exponent_bits):
    exponent = b.binary('bit.and', b.binary('int.shr.checked', word, b.const(fraction_bits, 'u64')),
                        b.const((1 << exponent_bits) - 1, 'u64'))
    return b.cmp('ne', exponent, b.const((1 << exponent_bits) - 1, 'u64'))


def bounded_one(b, word):
    magnitude = b.binary('bit.and', word, b.const((1 << 63) - 1, 'u64'))
    return b.cmp('le', magnitude, b.const(F64_ONE, 'u64'))


def emit_validation(b):
    c = b.fn('head_validate_q', [('g', 'readbuf'), ('i', 'usize')], ['read', 'trap'])
    c['word'] = b.load(c['g'], b.add(b.const(Q_AT), b.mul(c['i'], b.const(Q_SLOT_BYTES))))
    c = b.guard(b.cmp('eq', b.binary('int.shr.checked', c['word'], b.const(32, 'u64')), b.const(0, 'u64')), 4, c)
    c = b.guard(finite(b, c['word'], 23, 8), 4, c)
    b.ret(b.const(0, 'u32')); b.end()

    c = b.fn('head_validate_row', [('g', 'readbuf'), ('row', 'usize')], ['read', 'trap'])
    c['base'] = row_at(b, c['row'])
    c = b.guard(b.cmp('eq', b.load(c['g'], c['base']), b.cast(c['row'], 'u64')), 2, c)
    c = b.guard(b.cmp('eq', b.load(c['g'], c['base'], INPUT_RESERVED_AT), b.const(0, 'u64')), 1, c)
    c['legal'] = b.load(c['g'], c['base'], 16)
    c['safe'] = b.load(c['g'], c['base'], 24)
    c = b.guard(b.all(b.cmp('ge', c['legal'], b.const(1, 'u64')),
                     b.cmp('le', c['legal'], b.const(63, 'u64')),
                     b.cmp('le', c['safe'], b.const(63, 'u64'))), 6, c)
    fields = [('g', 'readbuf'), ('base', 'usize'), ('i', 'usize')]
    b.jump('hidden_loop', [c['g'], c['base'], b.const(0)])
    c = b.block('hidden_loop', fields)
    b.branch(b.cmp('lt', c['i'], b.const(H_WORDS)), 'hidden_one', list(c.values()),
             'terminal_loop', [c['g'], c['base'], b.const(0)])
    c = b.block('hidden_one', fields)
    c['word'] = b.load(c['g'], at(b, c['base'], H_AT, c['i']))
    c = b.guard(finite(b, c['word'], 52, 11), 4, c)
    c = b.guard(bounded_one(b, c['word']), 5, c)
    c = b.guard(b.any(b.cmp('ne', c['i'], b.const(H_WORDS - 1)),
                     b.cmp('eq', c['word'], b.const(F64_ONE, 'u64'))), 5, c)
    b.jump('hidden_loop', [c['g'], c['base'], b.add(c['i'], b.const(1))])
    c = b.block('terminal_loop', fields)
    b.branch(b.cmp('lt', c['i'], b.const(2)), 'terminal_one', list(c.values()), 'done', [])
    c = b.block('terminal_one', fields)
    c['word'] = b.load(c['g'], at(b, c['base'], TERMINAL_AT, c['i']))
    c = b.guard(finite(b, c['word'], 52, 11), 4, c)
    c = b.guard(bounded_one(b, c['word']), 5, c)
    b.jump('terminal_loop', [c['g'], c['base'], b.add(c['i'], b.const(1))])
    b.block('done', []); b.ret(b.const(0, 'u32')); b.end()
