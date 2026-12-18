"""Emit exact saved-score stability in integer HIA; no execution in this module."""
from limb_primitives import VALUE_BYTES, checked_call, selected

HEADER_BYTES = 64
OLD_WEIGHTS = 64
NEW_WEIGHTS = 64 + 147 * 8
ROWS_BASE = 64 + 294 * 8
ROW_BYTES = 56
WORKSPACE_BYTES = 15 * VALUE_BYTES
MAX_ROWS = 4096
EXPORT_BOUND = 262144
SIGN64 = 1 << 63
MAG64 = SIGN64 - 1
EXP64 = 0x7ff0000000000000


def row_at(b, i):
    return b.add(b.const(ROWS_BASE), b.mul(i, b.const(ROW_BYTES)))


def score_at(b, base, action):
    return b.add(base, b.add(b.const(8), b.mul(action, b.const(8))))


def slot(b, c, index):
    index = b.const(index) if isinstance(index, int) else index
    return b.add(c['scratch'], b.mul(index, b.const(VALUE_BYTES)))


def emit_order_and_validation(b):
    # Same finite-word ordering as the qualified first-legal-argmax kernel.
    c = b.fn('finite_word_gt', [('context', 'readbuf'), ('a', 'u64'), ('z', 'u64')], [])
    ma = b.binary('bit.and', c['a'], b.const(MAG64, 'u64'))
    mz = b.binary('bit.and', c['z'], b.const(MAG64, 'u64'))
    zeros = b.all(b.cmp('eq', ma, b.const(0, 'u64')), b.cmp('eq', mz, b.const(0, 'u64')))
    b.branch(zeros, 'no', [], 'sign', [c['a'], c['z']])
    c = b.block('sign', [('a', 'u64'), ('z', 'u64')])
    b.branch(b.cmp('lt', c['a'], b.const(SIGN64, 'u64')), 'nonnegative', list(c.values()), 'negative', list(c.values()))
    c = b.block('nonnegative', [('a', 'u64'), ('z', 'u64')])
    b.branch(b.cmp('ge', c['z'], b.const(SIGN64, 'u64')), 'yes', [], 'both_nonnegative', list(c.values()))
    c = b.block('both_nonnegative', [('a', 'u64'), ('z', 'u64')])
    b.branch(b.cmp('gt', c['a'], c['z']), 'yes', [], 'no', [])
    c = b.block('negative', [('a', 'u64'), ('z', 'u64')])
    b.branch(b.cmp('lt', c['z'], b.const(SIGN64, 'u64')), 'no', [], 'both_negative', list(c.values()))
    c = b.block('both_negative', [('a', 'u64'), ('z', 'u64')])
    b.branch(b.cmp('lt', c['a'], c['z']), 'yes', [], 'no', [])
    b.block('yes', []); b.ret(b.const(1, 'u32'))
    b.block('no', []); b.ret(b.const(0, 'u32')); b.end()

    c = b.fn('validate_score_row', [('g', 'readbuf'), ('i', 'usize')], ['read', 'trap'])
    c['base'] = row_at(b, c['i']); c['mask'] = b.load(c['g'], c['base'])
    c = b.guard(b.all(b.cmp('gt', c['mask'], b.const(0, 'u64')), b.cmp('lt', c['mask'], b.const(64, 'u64'))), 3, c)
    for action in range(6):
        word = b.load(c['g'], c['base'], 8 + 8 * action)
        exponent = b.binary('bit.and', word, b.const(EXP64, 'u64'))
        c = b.guard(b.cmp('ne', exponent, b.const(EXP64, 'u64')), 4, c)
    b.ret(b.const(0, 'u32')); b.end()

    c = b.fn('first_legal_argmax_row', [('g', 'readbuf'), ('i', 'usize')], ['read', 'trap'])
    base = row_at(b, c['i']); mask = b.load(c['g'], base)
    loop = [('g', 'readbuf'), ('base', 'usize'), ('mask', 'u64'), ('action', 'usize'), ('best', 'usize'), ('word', 'u64')]
    b.jump('walk', [c['g'], base, mask, b.const(0), b.const(6), b.const(0, 'u64')])
    c = b.block('walk', loop)
    b.branch(b.cmp('lt', c['action'], b.const(6)), 'legal_check', list(c.values()), 'done', [c['best']])
    c = b.block('legal_check', loop)
    legal = b.binary('bit.and', b.binary('int.shr.checked', c['mask'], b.cast(c['action'], 'u64')), b.const(1, 'u64'))
    b.branch(b.cmp('ne', legal, b.const(0, 'u64')), 'candidate', list(c.values()), 'advance', list(c.values()))
    c = b.block('candidate', loop)
    c['candidate'] = b.load(c['g'], score_at(b, c['base'], c['action']))
    b.branch(b.cmp('eq', c['best'], b.const(6)), 'choose', list(c.values()), 'compare', list(c.values()))
    c = b.block('compare', loop + [('candidate', 'u64')])
    greater = b.call('finite_word_gt', [c['g'], c['candidate'], c['word']])
    b.branch(b.cmp('ne', greater, b.const(0, 'u32')), 'choose', list(c.values()), 'advance', [c[k] for k, _ in loop])
    c = b.block('choose', loop + [('candidate', 'u64')])
    b.jump('advance', [c['g'], c['base'], c['mask'], c['action'], c['action'], c['candidate']])
    c = b.block('advance', loop)
    b.jump('walk', [c['g'], c['base'], c['mask'], b.add(c['action'], b.const(1)), c['best'], c['word']])
    c = b.block('done', [('best', 'usize')]); b.ret(b.cast(c['best'], 'u32')); b.end()


def emit_error_preparation(b):
    c = b.fn('prepare_one_head', [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('head', 'usize')], ['read', 'write', 'trap'])
    for index in (6, 7, 8):
        c = checked_call(b, 'limb_clear34', [c['out'], slot(b, c, index)], c)
    spec = [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('head', 'usize'), ('j', 'usize')]
    b.jump('loop', list(c.values()) + [b.const(0)])
    c = b.block('loop', spec)
    b.branch(b.cmp('lt', c['j'], b.const(49)), 'weight', list(c.values()), 'norms_ready', [c[k] for k in ('g', 'out', 'scratch', 'head')])
    c = b.block('weight', spec)
    index = b.add(b.mul(c['head'], b.const(49)), c['j'])
    offset = b.mul(index, b.const(8))
    c['old_word'] = b.load(c['g'], b.add(b.const(OLD_WEIGHTS), offset))
    c['new_word'] = b.load(c['g'], b.add(b.const(NEW_WEIGHTS), offset))
    c['same_sign'] = b.cmp('eq', b.binary('int.shr.checked', c['old_word'], b.const(31, 'u64')), b.binary('int.shr.checked', c['new_word'], b.const(31, 'u64')))
    c = checked_call(b, 'f32_magnitude34', [c['out'], slot(b, c, 9), c['old_word']], c)
    c = checked_call(b, 'f32_magnitude34', [c['out'], slot(b, c, 10), c['new_word']], c)
    c = checked_call(b, 'limb_add34', [c['out'], slot(b, c, 6), slot(b, c, 6), slot(b, c, 9)], c)
    c = checked_call(b, 'limb_add34', [c['out'], slot(b, c, 7), slot(b, c, 7), slot(b, c, 10)], c)
    c = checked_call(b, 'limb_abs_difference34', [c['out'], slot(b, c, 11), slot(b, c, 9), slot(b, c, 10), c['same_sign']], c)
    c = checked_call(b, 'limb_add34', [c['out'], slot(b, c, 8), slot(b, c, 8), slot(b, c, 11)], c)
    b.jump('loop', [c['g'], c['out'], c['scratch'], c['head'], b.add(c['j'], b.const(1))])
    c = b.block('norms_ready', spec[:-1])
    c = checked_call(b, 'limb_times_gamma', [c['out'], slot(b, c, c['head']), slot(b, c, 8), slot(b, c, 12), slot(b, c, 13)], c)
    c = checked_call(b, 'limb_add34', [c['out'], slot(b, c, 11), slot(b, c, 6), slot(b, c, 7)], c)
    c = checked_call(b, 'limb_times100', [c['out'], slot(b, c, 12), slot(b, c, 11), slot(b, c, 13)], c)
    c = checked_call(b, 'limb_add34', [c['out'], slot(b, c, c['head']), slot(b, c, c['head']), slot(b, c, 12)], c)
    b.ret(b.const(0, 'u32')); b.end()

    c = b.fn('prepare_errors', [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize')], ['read', 'write', 'trap'])
    for head in range(3):
        c = checked_call(b, 'prepare_one_head', [c['g'], c['out'], c['scratch'], b.const(head)], c)
    for destination, left, right in [(3, 0, 1), (4, 0, 2), (5, 1, 2)]:
        c = checked_call(b, 'limb_add34', [c['out'], slot(b, c, destination), slot(b, c, left), slot(b, c, right)], c)
    for index in range(6):
        c = checked_call(b, 'limb_shift_left34', [c['out'], slot(b, c, index), b.const(925)], c)
    b.ret(b.const(0, 'u32')); b.end()


def emit_screen_row(b):
    c = b.fn('screen_row', [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('i', 'usize')], ['read', 'write', 'trap'])
    c['winner32'] = b.call('first_legal_argmax_row', [c['g'], c['i']])
    c = b.guard(b.cmp('lt', c['winner32'], b.const(6, 'u32')), 7, c)
    c['winner'] = b.cast(c['winner32'], 'usize')
    c['base'] = row_at(b, c['i']); c['mask'] = b.load(c['g'], c['base'])
    c['winner_word'] = b.load(c['g'], score_at(b, c['base'], c['winner']))
    c = checked_call(b, 'f64_magnitude34', [c['out'], slot(b, c, 9), c['winner_word']], c)
    keys = [('g', 'readbuf'), ('out', 'mutbuf'), ('scratch', 'usize'), ('base', 'usize'), ('mask', 'u64'), ('winner', 'usize'), ('winner_word', 'u64'), ('action', 'usize')]
    b.jump('loop', [c[k] for k, _ in keys[:-1]] + [b.const(0)])
    c = b.block('loop', keys)
    b.branch(b.cmp('lt', c['action'], b.const(6)), 'legal', list(c.values()), 'stable', [c['winner']])
    c = b.block('legal', keys)
    legal = b.binary('bit.and', b.binary('int.shr.checked', c['mask'], b.cast(c['action'], 'u64')), b.const(1, 'u64'))
    examine = b.all(b.cmp('ne', legal, b.const(0, 'u64')), b.cmp('ne', c['action'], c['winner']))
    b.branch(examine, 'competitor', list(c.values()), 'advance', list(c.values()))
    c = b.block('competitor', keys)
    c['competitor_word'] = b.load(c['g'], score_at(b, c['base'], c['action']))
    # The gap sign is checked before using absolute signed-magnitude subtraction.
    greater = b.call('finite_word_gt', [c['g'], c['competitor_word'], c['winner_word']])
    c = b.guard(b.cmp('eq', greater, b.const(0, 'u32')), 7, c)
    winner_edit = b.all(b.cmp('ge', c['winner'], b.const(1)), b.cmp('le', c['winner'], b.const(3)))
    action_edit = b.all(b.cmp('ge', c['action'], b.const(1)), b.cmp('le', c['action'], b.const(3)))
    c['winner_edit'] = winner_edit; c['action_edit'] = action_edit
    b.branch(b.any(winner_edit, action_edit), 'with_error', list(c.values()), 'advance', [c[k] for k, _ in keys])
    spec = keys + [('competitor_word', 'u64'), ('winner_edit', 'bool'), ('action_edit', 'bool')]
    c = b.block('with_error', spec)
    pair = b.all(c['winner_edit'], c['action_edit'])
    editable = selected(b, c['winner_edit'], c['winner'], c['action'])
    index = selected(b, pair, b.add(c['winner'], c['action']), b.binary('int.sub.wrap', editable, b.const(1)))
    c['right'] = slot(b, c, index)
    c['same_sign'] = b.cmp('eq', b.binary('int.shr.checked', c['winner_word'], b.const(63, 'u64')), b.binary('int.shr.checked', c['competitor_word'], b.const(63, 'u64')))
    c = checked_call(b, 'f64_magnitude34', [c['out'], slot(b, c, 10), c['competitor_word']], c)
    c = checked_call(b, 'limb_abs_difference34', [c['out'], slot(b, c, 11), slot(b, c, 9), slot(b, c, 10), c['same_sign']], c)
    c = checked_call(b, 'limb_times_gamma', [c['out'], slot(b, c, 14), slot(b, c, 11), slot(b, c, 12), slot(b, c, 13)], c)
    relation = b.call('limb_compare34', [c['out'], slot(b, c, 14), c['right']])
    strict = b.cmp('lt', c['action'], c['winner'])
    passes = b.any(b.cmp('eq', relation, b.const(2, 'u32')), b.all(b.op('bool.not', [strict], 'bool'), b.cmp('eq', relation, b.const(0, 'u32'))))
    b.branch(passes, 'advance', [c[k] for k, _ in keys], 'unstable', [c['winner']])
    c = b.block('advance', keys)
    b.jump('loop', [c[k] for k, _ in keys[:-1]] + [b.add(c['action'], b.const(1))])
    c = b.block('unstable', [('winner', 'usize')]); b.ret(b.cast(c['winner'], 'u32'))
    c = b.block('stable', [('winner', 'usize')]); b.ret(b.add(b.cast(c['winner'], 'u32'), b.const(256, 'u32'))); b.end()


def emit_entry(b):
    c = b.fn('hia_f32_f64_stability_screen_v1', [('g', 'readbuf'), ('out', 'mutbuf')], ['read', 'write', 'trap'])
    c['input_len'] = b.op('buffer.len', [c['g']], 'usize')
    c['output_len'] = b.op('buffer.len', [c['out']], 'usize')
    c = b.guard(b.cmp('ge', c['input_len'], b.const(HEADER_BYTES)), 2, c)
    fields = [('magic', 0), ('version', 8), ('n', 16), ('weights', 24), ('actions', 32), ('row_width', 40), ('workspace', 48), ('reserved', 56)]
    for name, offset in fields:
        c[name] = b.load(c['g'], b.const(offset))
    valid = b.all(b.cmp('eq', c['magic'], b.const(int.from_bytes(b'HGAMMA01', 'little'), 'u64')),
                  b.cmp('eq', c['version'], b.const(1, 'u64')),
                  b.cmp('eq', c['weights'], b.const(147, 'u64')),
                  b.cmp('eq', c['actions'], b.const(6, 'u64')),
                  b.cmp('eq', c['row_width'], b.const(ROW_BYTES, 'u64')),
                  b.cmp('eq', c['workspace'], b.const(WORKSPACE_BYTES, 'u64')),
                  b.cmp('eq', c['reserved'], b.const(0, 'u64')))
    c = b.guard(valid, 1, c)
    c = b.guard(b.all(b.cmp('ge', c['n'], b.const(1, 'u64')), b.cmp('le', c['n'], b.const(MAX_ROWS, 'u64'))), 2, c)
    expected_input = b.add(b.const(ROWS_BASE, 'u64'), b.mul(c['n'], b.const(ROW_BYTES, 'u64')))
    expected_output = b.add(b.mul(c['n'], b.const(2, 'u64')), b.const(WORKSPACE_BYTES, 'u64'))
    c = b.guard(b.all(b.cmp('eq', b.cast(c['input_len'], 'u64'), expected_input), b.cmp('eq', b.cast(c['output_len'], 'u64'), expected_output)), 2, c)
    rows = [('g', 'readbuf'), ('out', 'mutbuf'), ('n', 'usize'), ('i', 'usize')]
    b.jump('validate_weights', [c['g'], c['out'], b.cast(c['n'], 'usize'), b.const(0)])
    c = b.block('validate_weights', rows)
    b.branch(b.cmp('lt', c['i'], b.const(294)), 'validate_weight', list(c.values()), 'rows_start', [c[k] for k in ('g', 'out', 'n')])
    c = b.block('validate_weight', rows)
    value = b.load(c['g'], b.add(b.const(OLD_WEIGHTS), b.mul(c['i'], b.const(8))))
    exponent = b.binary('bit.and', value, b.const(0x7f800000, 'u64'))
    c = b.guard(b.all(b.cmp('le', value, b.const(0xffffffff, 'u64')), b.cmp('ne', exponent, b.const(0x7f800000, 'u64'))), 5, c)
    b.jump('validate_weights', [c['g'], c['out'], c['n'], b.add(c['i'], b.const(1))])
    c = b.block('rows_start', rows[:-1]); b.jump('validate_rows', list(c.values()) + [b.const(0)])
    c = b.block('validate_rows', rows)
    b.branch(b.cmp('lt', c['i'], c['n']), 'validate_row', list(c.values()), 'validated', [c[k] for k in ('g', 'out', 'n')])
    c = b.block('validate_row', rows)
    status = b.call('validate_score_row', [c['g'], c['i']])
    b.branch(b.cmp('eq', status, b.const(0, 'u32')), 'validate_advance', list(c.values()), 'failure', [status])
    c = b.block('validate_advance', rows); b.jump('validate_rows', [c['g'], c['out'], c['n'], b.add(c['i'], b.const(1))])
    # Every input word has been checked before the first output/workspace store.
    c = b.block('validated', rows[:-1])
    b.op('buffer.fill', [c['out'], b.const(0, 'u8')])
    c['scratch'] = b.mul(c['n'], b.const(2))
    c = checked_call(b, 'prepare_errors', [c['g'], c['out'], c['scratch']], c)
    spec = [('g', 'readbuf'), ('out', 'mutbuf'), ('n', 'usize'), ('scratch', 'usize'), ('i', 'usize')]
    b.jump('emit', [c['g'], c['out'], c['n'], c['scratch'], b.const(0)])
    c = b.block('emit', spec)
    b.branch(b.cmp('lt', c['i'], c['n']), 'emit_row', list(c.values()), 'success', [c['out'], c['scratch']])
    c = b.block('emit_row', spec)
    c['packed'] = b.call('screen_row', [c['g'], c['out'], c['scratch'], c['i']])
    action = b.binary('bit.and', c['packed'], b.const(255, 'u32'))
    stable = b.binary('int.shr.checked', c['packed'], b.const(8, 'u32'))
    c = b.guard(b.all(b.cmp('lt', action, b.const(6, 'u32')), b.cmp('le', stable, b.const(1, 'u32'))), 7, c)
    at = b.mul(c['i'], b.const(2))
    b.op('buffer.store', [c['out'], at, b.cast(c['packed'], 'u8')])
    b.op('buffer.store', [c['out'], b.add(at, b.const(1)), b.cast(b.binary('int.shr.checked', c['packed'], b.const(8, 'u32')), 'u8')])
    b.jump('emit', [c['g'], c['out'], c['n'], c['scratch'], b.add(c['i'], b.const(1))])
    c = b.block('success', [('out', 'mutbuf'), ('scratch', 'usize')])
    b.op('buffer.fill_range', [c['out'], c['scratch'], b.const(WORKSPACE_BYTES), b.const(0, 'u8')])
    b.ret(b.const(0, 'u32'))
    c = b.block('failure', [('status', 'u32')]); b.ret(c['status']); b.end()
