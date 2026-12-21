"""Generate exact signed Q32 path recursion using bounded integer HIA operations."""
from layout import *


def emit_multiply(b):
    entry = [('g', 'readbuf'), ('x', 'u64'), ('at', 'usize')]
    c = b.fn('q32_discount_rne', entry, ['read', 'trap'], result='u64')
    discount = b.load(c['g'], c['at'])
    spec = [('x', 'u64'), ('d', 'u64')]
    negative = b.cmp('ne', band(b, c['x'], SIGN), b.const(0, 'u64'))
    b.branch(negative, 'negative', [c['x'], discount], 'nonnegative', [c['x'], discount])
    calc = [('mag', 'u64'), ('d', 'u64'), ('negative', 'bool')]
    c = b.block('negative', spec)
    magnitude = b.add(xor(b, c['x'], MASK64), b.const(1, 'u64'))
    b.jump('calculate', [magnitude, c['d'], b.const(True, 'bool')])
    c = b.block('nonnegative', spec)
    b.jump('calculate', [c['x'], c['d'], b.const(False, 'bool')])
    c = b.block('calculate', calc)
    low_product = b.mul(band(b, c['mag'], MASK32), c['d'])
    quotient = b.add(b.mul(shift(b, c['mag'], 32), c['d']), shift(b, low_product, 32))
    remainder = band(b, low_product, MASK32)
    round_up = b.any(b.cmp('gt', remainder, b.const(HALF, 'u64')),
                     b.all(b.cmp('eq', remainder, b.const(HALF, 'u64')),
                           b.cmp('ne', band(b, quotient, 1), b.const(0, 'u64'))))
    rounded = b.add(quotient, choose(b, round_up, b.const(1, 'u64'), b.const(0, 'u64')))
    b.branch(b.all(c['negative'], b.cmp('ne', rounded, b.const(0, 'u64'))),
             'signed_negative', [rounded], 'signed_nonnegative', [rounded])
    c = b.block('signed_negative', [('q', 'u64')])
    b.ret(b.add(xor(b, c['q'], MASK64), b.const(1, 'u64')))
    c = b.block('signed_nonnegative', [('q', 'u64')]); b.ret(c['q']); b.end()


def add_project(b, x, y, lower, upper):
    # Two 32-bit limbs avoid overflowing checked u64 while forming the modulo sum.
    lo = b.add(band(b, x, MASK32), band(b, y, MASK32))
    hi = b.add(b.add(shift(b, x, 32), shift(b, y, 32)), shift(b, lo, 32))
    raw = b.binary('bit.or', shift(b, band(b, hi, MASK32), 32, left=True), band(b, lo, MASK32))
    sx, sy, ss = shift(b, x, 63), shift(b, y, 63), shift(b, raw, 63)
    overflow = b.all(b.cmp('eq', sx, sy), b.cmp('ne', sx, ss))
    within = choose(b, slt(b, raw, lower), lower, choose(b, slt(b, upper, raw), upper, raw))
    overflow_bound = choose(b, b.cmp('ne', sx, b.const(0, 'u64')), lower, upper)
    projected = choose(b, overflow, overflow_bound, within)
    clipped = b.any(overflow, b.cmp('ne', raw, projected))
    return projected, clipped


def emit_path(b):
    base = [('g', 'readbuf'), ('out', 'mutbuf')]
    c = b.fn(TARGET, base, ['read', 'write', 'trap'])
    c = b.guard(b.cmp('ge', b.op('buffer.len', [c['g']], 'usize'), b.const(HEADER)), 2, c)
    checks = [b.cmp('eq', b.load(c['g'], b.const(at)), b.const(value, 'u64'))
              for at, value in [(0, MAGIC), (8, 1), (48, 0), (56, 0)]]
    c = b.guard(b.all(*checks), 1, c)
    c['nraw'] = b.load(c['g'], b.const(16))
    c = b.guard(b.all(b.cmp('ge', c['nraw'], b.const(1, 'u64')),
                       b.cmp('le', c['nraw'], b.const(MAX_EVENTS, 'u64'))), 3, c)
    c['n'] = b.cast(c['nraw'], 'usize'); del c['nraw']
    needed_in = offset(b, c['n'], HEADER, 16)
    needed_out = offset(b, b.add(c['n'], b.const(1)), OUT_HEADER, 8)
    c = b.guard(b.all(b.cmp('eq', b.op('buffer.len', [c['g']], 'usize'), needed_in),
                       b.cmp('eq', b.op('buffer.len', [c['out']], 'usize'), needed_out)), 2, c)
    c['terminal'] = b.load(c['g'], b.const(24))
    c['lower'] = b.load(c['g'], b.const(32)); c['upper'] = b.load(c['g'], b.const(40))
    c = b.guard(b.all(slt(b, c['lower'], c['upper']), sle(b, c['lower'], c['terminal']),
                       sle(b, c['terminal'], c['upper'])), 4, c)
    shared = base + [('n', 'usize'), ('terminal', 'u64'), ('lower', 'u64'), ('upper', 'u64')]
    scan = shared + [('i', 'usize')]
    b.jump('validate_loop', arguments(c, shared) + [b.const(0)])
    c = b.block('validate_loop', scan)
    b.branch(b.cmp('lt', c['i'], c['n']), 'validate_event', arguments(c, scan),
             'initialize', arguments(c, shared))
    c = b.block('validate_event', scan)
    discount = b.load(c['g'], offset(b, c['i'], HEADER + 8, 16))
    c = b.guard(b.cmp('le', discount, b.const(SCALE, 'u64')), 5, c)
    instant = b.load(c['g'], offset(b, c['i'], HEADER, 16))
    c = b.guard(b.all(sle(b, c['lower'], instant), sle(b, instant, c['upper'])), 4, c)
    b.jump('validate_loop', arguments(c, shared) + [b.add(c['i'], b.const(1))])
    c = b.block('initialize', shared)
    store(b, c['out'], offset(b, c['n'], OUT_HEADER, 8), c['terminal'])
    loop = shared + [('i', 'usize'), ('value', 'u64'), ('count', 'u64')]
    b.jump('backward_loop', arguments(c, shared) + [c['n'], c['terminal'], b.const(0, 'u64')])
    c = b.block('backward_loop', loop)
    b.branch(b.cmp('gt', c['i'], b.const(0)), 'backward_event', arguments(c, loop),
             'publish', [c['out'], c['n'], c['count']])
    c = b.block('backward_event', loop)
    c['i'] = sub(b, c['i'], b.const(1))
    instant = b.load(c['g'], offset(b, c['i'], HEADER, 16))
    discount_at = offset(b, c['i'], HEADER + 8, 16)
    continuation = b.call('q32_discount_rne', [c['g'], c['value'], discount_at], 'u64')
    c['value'], clipped = add_project(b, instant, continuation, c['lower'], c['upper'])
    c['count'] = b.add(c['count'], choose(b, clipped, b.const(1, 'u64'), b.const(0, 'u64')))
    store(b, c['out'], offset(b, c['i'], OUT_HEADER, 8), c['value'])
    b.jump('backward_loop', arguments(c, loop))
    c = b.block('publish', [('out', 'mutbuf'), ('n', 'usize'), ('count', 'u64')])
    for at, value in [(0, b.const(OUT_MAGIC, 'u64')), (8, b.const(1, 'u64')),
                      (16, b.cast(c['n'], 'u64')), (24, c['count'])]:
        store(b, c['out'], b.const(at), value)
    b.ret(b.const(0, 'u32')); b.end()


def source_text():
    from hia_builder import Builder
    b = Builder(); b.lines[0] = 'hia-asm.v1 ' + PROFILE + ' ndu_q32_path_v1'
    emit_multiply(b); emit_path(b)
    return '\n'.join(b.lines) + '\n'
