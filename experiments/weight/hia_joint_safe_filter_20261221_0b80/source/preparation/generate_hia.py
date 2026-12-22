"""Source-only draft. Not imported, generated, assembled or executed in preparation."""
from hia_builder import Builder

TARGET = 'hia_joint_safe_filter_v1'
INPUT_MAGIC = int.from_bytes(b'HWSPSAF1', 'little')
OUTPUT_MAGIC = int.from_bytes(b'HWSPSAO1', 'little')
MAX_N = 131072
NONE = (1 << 64) - 1


def source_text():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 joint_safe_filter_v1'
    spec = [('g', 'readbuf'), ('out', 'mutbuf')]
    c = b.fn(TARGET, spec, ['read', 'write', 'trap'])
    c['glen'] = b.op('buffer.len', [c['g']], 'usize')
    c['olen'] = b.op('buffer.len', [c['out']], 'usize')
    c = b.guard(b.cmp('ge', c['glen'], b.const(64)), 1, c)
    for key, offset in (('magic', 0), ('version', 8), ('nw', 16), ('expected_nw', 24),
                        ('stride', 32), ('header_bytes', 40), ('r0', 48), ('r1', 56)):
        c[key] = b.load(c['g'], b.const(offset))
    checks = [b.cmp('eq', c[key], b.const(wanted, 'u64')) for key, wanted in
              (('magic', INPUT_MAGIC), ('version', 1), ('stride', 4),
               ('header_bytes', 64), ('r0', 0), ('r1', 0))]
    c = b.guard(b.all(*checks), 2, c)
    c = b.guard(b.all(b.cmp('ge', c['nw'], b.const(1, 'u64')),
                     b.cmp('le', c['nw'], b.const(MAX_N, 'u64')),
                     b.cmp('eq', c['nw'], c['expected_nw'])), 3, c)
    c['n'] = b.cast(c['nw'], 'usize')
    in_len = b.add(b.const(64), b.mul(c['n'], b.const(4)))
    out_len = b.add(b.const(64), c['n'])
    c = b.guard(b.all(b.cmp('eq', c['glen'], in_len), b.cmp('eq', c['olen'], out_len)), 1, c)
    common = spec + [('n', 'usize')]
    loop = common + [('i', 'usize')]
    b.jump('validate_loop', [c[k] for k, _ in common] + [b.const(0)])
    c = b.block('validate_loop', loop)
    b.branch(b.cmp('lt', c['i'], c['n']), 'validate_row', list(c.values()),
             'validated', [c[k] for k, _ in common])
    c = b.block('validate_row', loop)
    at = b.add(b.const(64), b.mul(c['i'], b.const(4)))
    for key, offset in (('old', 0), ('parent', 1), ('legal', 2), ('safe', 3)):
        c[key] = b.op('buffer.load', [c['g'], b.add(at, b.const(offset))], 'u8')

    # Every ordinary rejection precedes any store. Row failure returns its
    # 1-based ordinal in high bits, plus the low-four-bit reason code.
    def row_guard(test, code, context):
        label = 'row_guard_' + str(code)
        b.branch(test, label, list(context.values()), 'row_error_' + str(code), [context['i']])
        return b.block(label, [(k, v.typ) for k, v in context.items()])

    c = row_guard(b.all(b.cmp('ge', c['legal'], b.const(1, 'u8')),
                        b.cmp('le', c['legal'], b.const(63, 'u8'))), 4, c)
    c = row_guard(b.all(b.cmp('le', c['safe'], b.const(63, 'u8')),
                        b.cmp('eq', b.binary('bit.and', c['safe'], c['legal']), c['safe'])), 5, c)
    c = row_guard(b.all(b.cmp('le', c['old'], b.const(5, 'u8')),
                        b.cmp('le', c['parent'], b.const(5, 'u8'))), 6, c)
    c['old_bit'] = b.binary('int.shl.checked', b.const(1, 'u8'), c['old'])
    c['parent_bit'] = b.binary('int.shl.checked', b.const(1, 'u8'), c['parent'])
    c = row_guard(b.cmp('ne', b.binary('bit.and', c['old_bit'], c['legal']), b.const(0, 'u8')), 7, c)
    c = row_guard(b.cmp('ne', b.binary('bit.and', c['parent_bit'], c['legal']), b.const(0, 'u8')), 8, c)
    c = row_guard(b.cmp('ne', b.binary('bit.and', c['parent_bit'], c['safe']), b.const(0, 'u8')), 9, c)
    b.jump('validate_loop', [c[k] for k, _ in common] + [b.add(c['i'], b.const(1))])

    c = b.block('validated', common)
    apply = common + [('i', 'usize'), ('kept', 'u64'), ('fallback', 'u64'), ('first', 'u64')]
    b.jump('apply_loop', [c[k] for k, _ in common] +
           [b.const(0), b.const(0, 'u64'), b.const(0, 'u64'), b.const(NONE, 'u64')])
    c = b.block('apply_loop', apply)
    finish = [('out', 'mutbuf'), ('n', 'usize'), ('kept', 'u64'), ('fallback', 'u64'), ('first', 'u64')]
    b.branch(b.cmp('lt', c['i'], c['n']), 'apply_row', list(c.values()),
             'finish', [c[k] for k, _ in finish])
    c = b.block('apply_row', apply)
    at = b.add(b.const(64), b.mul(c['i'], b.const(4)))
    old = b.op('buffer.load', [c['g'], at], 'u8')
    parent = b.op('buffer.load', [c['g'], b.add(at, b.const(1))], 'u8')
    safe = b.op('buffer.load', [c['g'], b.add(at, b.const(3))], 'u8')
    old_bit = b.binary('int.shl.checked', b.const(1, 'u8'), old)
    keep = b.cmp('ne', b.binary('bit.and', safe, old_bit), b.const(0, 'u8'))
    selected = b.op('select', [keep, old, parent], 'u8')
    b.op('buffer.store', [c['out'], b.add(b.const(64), c['i']), selected])
    kept_inc = b.op('select', [keep, b.const(1, 'u64'), b.const(0, 'u64')], 'u64')
    fallback_inc = b.op('select', [keep, b.const(0, 'u64'), b.const(1, 'u64')], 'u64')
    first_here = b.all(b.op('bool.not', [keep], 'bool'), b.cmp('eq', c['first'], b.const(NONE, 'u64')))
    first = b.op('select', [first_here, b.cast(c['i'], 'u64'), c['first']], 'u64')
    b.jump('apply_loop', [c[k] for k, _ in common] +
           [b.add(c['i'], b.const(1)), b.add(c['kept'], kept_inc), b.add(c['fallback'], fallback_inc), first])
    c = b.block('finish', finish)
    for offset, value in ((0, b.const(OUTPUT_MAGIC, 'u64')), (8, b.const(1, 'u64')),
                          (16, b.cast(c['n'], 'u64')), (24, c['kept']), (32, c['fallback']),
                          (40, c['fallback']), (48, c['first']), (56, b.const(1, 'u64'))):
        b.op('buffer.store.u64.le', [c['out'], b.const(offset), value])
    b.ret(b.const(0, 'u32'))
    for code in range(4, 10):
        c = b.block('row_error_' + str(code), [('i', 'usize')])
        ordinal = b.add(b.cast(c['i'], 'u32'), b.const(1, 'u32'))
        status = b.add(b.mul(ordinal, b.const(16, 'u32')), b.const(code, 'u32'))
        b.ret(status)
    b.end()
    return '\n'.join(b.lines) + '\n'
