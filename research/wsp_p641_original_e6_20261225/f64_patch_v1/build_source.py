"""Derive a fixed-domain P641 word patcher from the official P321 pattern.

Uses HIA v8 byte buffers and u64 integer operations. It does not perform
floating-point addition or implement the E6 actor/JSON/gzip evaluator.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LINES = ["hia-asm.v1 hepta.hia.program.v8 checked_head147_f64_patch_v1"]
counter = 0


def emit(s): LINES.append(s)


def name():
    global counter
    counter += 1
    return "v" + str(counter)


def op(t, s):
    v = name(); emit("  " + v + ":" + t + " = " + s); return v


def const(t, n): return op(t, 'const() {"value":' + str(n) + '}')
def calc(t, operation, *vs): return op(t, operation + '(' + ','.join(vs) + ')')
def cast(t, v): return op(t, 'int.cast(' + v + ') {"mode":"wrap"}')
def call(t, label, *vs): return op(t, 'call(' + ','.join(vs) + ') {"function":"' + label + '"}')


def block(label, types):
    vs = [name() for _ in types]
    emit('block ' + label + '(' + ','.join(v + ':' + t for v, t in zip(vs, types)) + ')')
    return vs


def fn(label, types, result, effects):
    vs = [name() for _ in types]; args = ','.join(v + ':' + t for v, t in zip(vs, types))
    emit('fn ' + label + '(' + args + ') -> (' + result + ') effects(' + effects + ') entry(entry)')
    emit('block entry(' + args + ')'); return vs


def branch(c, y, ya, n, na): emit('  branch ' + c + ' ' + y + '(' + ','.join(ya) + ') ' + n + '(' + ','.join(na) + ')')
def jump(label, args): emit('  jump ' + label + '(' + ','.join(args) + ')')
def ret(v): emit('  ret(' + v + ')')


def and_all(checks):
    v = checks[0]
    for c in checks[1:]: v = calc('bool', 'bool.and', v, c)
    return v


def finite(word):
    return calc('bool', 'compare.ne', calc('u64', 'bit.and', word, const('u64', 0x7ff0000000000000)), const('u64', 0x7ff0000000000000))


for label, kind, width in [('load32ro', 'readbuf', 4), ('load64ro', 'readbuf', 8), ('load64rw', 'mutbuf', 8)]:
    typ = 'u32' if width == 4 else 'u64'
    buf, offset = fn(label, [kind, 'usize'], typ, 'read,trap'); word = const(typ, 0)
    for i in range(width):
        at = calc('usize', 'int.add.checked', offset, const('usize', i))
        byte = calc('u8', 'buffer.load', buf, at)
        shifted = calc(typ, 'int.shl.checked', cast(typ, byte), const(typ, 8*i))
        word = calc(typ, 'bit.or', word, shifted)
    ret(word); emit('end')

buf, offset, word = fn('store64', ['mutbuf', 'usize', 'u64'], 'u32', 'write,trap')
for i in range(8):
    at = calc('usize', 'int.add.checked', offset, const('usize', i))
    byte = cast('u8', calc('u64', 'int.shr.checked', word, const('u64', 8*i)))
    emit('  _ = buffer.store(' + ','.join([buf, at, byte]) + ')')
ret(const('u32', 0)); emit('end')

patch, payload = fn('patch_head147_f64', ['readbuf', 'mutbuf'], 'u32', 'read,write,trap')
ilen = calc('usize', 'buffer.len', patch)
branch(calc('bool', 'compare.ge', ilen, const('usize', 12)), 'header', [patch, payload, ilen], 'error10', [])
patch, payload, ilen = block('header', ['readbuf', 'mutbuf', 'usize'])
magic = call('u32', 'load32ro', patch, const('usize', 0))
count32 = call('u32', 'load32ro', patch, const('usize', 4))
words32 = call('u32', 'load32ro', patch, const('usize', 8))
good = and_all([calc('bool', 'compare.eq', magic, const('u32', int.from_bytes(b'P641', 'little'))),
                calc('bool', 'compare.eq', words32, const('u32', 4324)),
                calc('bool', 'compare.le', count32, const('u32', 147))])
branch(good, 'extent', [patch, payload, ilen, cast('usize', count32), cast('usize', words32)], 'error10', [])
patch, payload, ilen, count, words = block('extent', ['readbuf', 'mutbuf'] + ['usize']*3)
expected = calc('usize', 'int.add.checked', const('usize', 12), calc('usize', 'int.mul.checked', count, const('usize', 20)))
olen = calc('usize', 'buffer.len', payload)
good = and_all([calc('bool', 'compare.eq', ilen, expected), calc('bool', 'compare.eq', olen, const('usize', 34592))])
branch(good, 'finite_loop', [patch, payload, count, words, const('usize', 0)], 'error10', [])

patch, payload, count, words, index = block('finite_loop', ['readbuf', 'mutbuf'] + ['usize']*3)
branch(calc('bool', 'compare.lt', index, words), 'finite_word', [patch, payload, count, words, index],
       'record_loop', [patch, payload, count, words, const('usize', 0), const('usize', 0)])
patch, payload, count, words, index = block('finite_word', ['readbuf', 'mutbuf'] + ['usize']*3)
word = call('u64', 'load64rw', payload, calc('usize', 'int.mul.checked', index, const('usize', 8)))
branch(finite(word), 'finite_loop', [patch, payload, count, words, calc('usize', 'int.add.checked', index, const('usize', 1))], 'error11', [])

patch, payload, count, words, record, previous = block('record_loop', ['readbuf', 'mutbuf'] + ['usize']*4)
branch(calc('bool', 'compare.lt', record, count), 'record', [patch, payload, count, words, record, previous],
       'apply_loop', [patch, payload, count, const('usize', 0)])
patch, payload, count, words, record, previous = block('record', ['readbuf', 'mutbuf'] + ['usize']*4)
at = calc('usize', 'int.add.checked', const('usize', 12), calc('usize', 'int.mul.checked', record, const('usize', 20)))
index = cast('usize', call('u32', 'load32ro', patch, at))
ordered = calc('bool', 'bool.or', calc('bool', 'compare.eq', record, const('usize', 0)), calc('bool', 'compare.gt', index, previous))
q_weight = and_all([calc('bool', 'compare.ge', index, const('usize', 4128)), calc('bool', 'compare.le', index, const('usize', 4271))])
q_bias = and_all([calc('bool', 'compare.ge', index, const('usize', 4320)), calc('bool', 'compare.le', index, const('usize', 4322))])
allowed = calc('bool', 'bool.or', q_weight, q_bias)
good = and_all([ordered, calc('bool', 'compare.lt', index, words), allowed])
branch(good, 'values', [patch, payload, count, words, record, index, at], 'error12', [])
patch, payload, count, words, record, index, at = block('values', ['readbuf', 'mutbuf'] + ['usize']*5)
old = call('u64', 'load64ro', patch, calc('usize', 'int.add.checked', at, const('usize', 4)))
new = call('u64', 'load64ro', patch, calc('usize', 'int.add.checked', at, const('usize', 12)))
actual = call('u64', 'load64rw', payload, calc('usize', 'int.mul.checked', index, const('usize', 8)))
branch(calc('bool', 'compare.eq', old, actual), 'new_value', [patch, payload, count, words, record, index, new], 'error13', [])
patch, payload, count, words, record, index, new = block('new_value', ['readbuf', 'mutbuf'] + ['usize']*4 + ['u64'])
branch(finite(new), 'record_loop', [patch, payload, count, words, calc('usize', 'int.add.checked', record, const('usize', 1)), index], 'error11', [])

patch, payload, count, record = block('apply_loop', ['readbuf', 'mutbuf', 'usize', 'usize'])
branch(calc('bool', 'compare.lt', record, count), 'apply_record', [patch, payload, count, record], 'success', [])
patch, payload, count, record = block('apply_record', ['readbuf', 'mutbuf', 'usize', 'usize'])
at = calc('usize', 'int.add.checked', const('usize', 12), calc('usize', 'int.mul.checked', record, const('usize', 20)))
index = cast('usize', call('u32', 'load32ro', patch, at))
new = call('u64', 'load64ro', patch, calc('usize', 'int.add.checked', at, const('usize', 12)))
call('u32', 'store64', payload, calc('usize', 'int.mul.checked', index, const('usize', 8)), new)
jump('apply_loop', [patch, payload, count, calc('usize', 'int.add.checked', record, const('usize', 1))])
block('success', []); ret(const('u32', 0))
for e in (10, 11, 12, 13):
    block('error' + str(e), []); ret(const('u32', e))
emit('end')

raw = ('\n'.join(LINES) + '\n').encode()
destination = ROOT / 'patch_head147_f64.hia'
if destination.exists() and destination.read_bytes() != raw:
    raise SystemExit('refusing to overwrite different generated P641 source')
destination.write_bytes(raw)
print(str(destination), len(raw))
