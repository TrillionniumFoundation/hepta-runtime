# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""HIA decodes k, validates both full policies and chooses one at the root."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'native'))
from hia_builder import Builder
from selector_contract import *


def source_text():
    b = Builder()
    b.lines[0] = 'hia-asm.v1 hepta.hia.program.v9 root_lottery396_v1'
    spec = [('g', 'readbuf'), ('out', 'mutbuf')]
    c = b.fn(TARGET, spec, ['read', 'write', 'trap'])
    def u(v): return b.const(v, 'u64')
    def load(c, at): return b.load(c['g'], b.const(at))
    def shr(x, y): return b.binary('int.shr.checked', x, y)
    def band(x, y): return b.binary('bit.and', x, y)
    def sel(t, x, y): return b.op('select', [t, x, y], x.typ)
    c = b.guard(b.all(b.cmp('eq', b.op('buffer.len', [c['g']], 'usize'), b.const(INPUT_BYTES)),
        b.cmp('eq', b.op('buffer.len', [c['out']], 'usize'), b.const(OUTPUT_BYTES))), 10, c)
    tests = [b.cmp('eq', load(c, i*8), u(v)) for i,v in ((0,MAGIC_IN),(1,1),(2,N),(7,0))]
    tests += [b.any(*[b.cmp('ne', load(c, at+8*j), u(0)) for j in range(4)]) for at in range(64,256,32)]
    c = b.guard(b.all(*tests), 11, c)
    c['word'] = load(c, 24)
    b.branch(b.cmp('eq', c['word'], u(0)), 'zero', list(c.values()), 'nonzero', list(c.values()))
    c = b.block('zero', spec + [('word','u64')])
    b.jump('decoded', [c[k] for k,_ in spec] + [u(0)])
    c = b.block('nonzero', spec + [('word','u64')])
    c['exponent'] = band(shr(c['word'], u(52)), u(2047))
    c = b.guard(b.all(b.cmp('eq',shr(c['word'],u(63)),u(0)),
        b.cmp('ge',c['exponent'],u(1023)),b.cmp('le',c['exponent'],u(1071))),12,c)
    c['sig'] = b.binary('bit.or', band(c['word'], u((1<<52)-1)), u(1<<52))
    c['shift'] = b.binary('int.sub.checked',u(1075),c['exponent'])
    mask = b.binary('int.sub.checked',b.binary('int.shl.checked',u(1),c['shift']),u(1))
    c = b.guard(b.cmp('eq',band(c['sig'],mask),u(0)),12,c)
    c['k'] = shr(c['sig'],c['shift'])
    c = b.guard(b.cmp('le',c['k'],u(Q)),12,c)
    b.jump('decoded',[c[k] for k,_ in spec]+[c['k']])
    common = spec + [('k','u64')]
    c = b.block('decoded',common)
    c = b.guard(b.all(b.cmp('lt',load(c,32),u(Q)),
        *[b.all(b.cmp('ge',load(c,at),u(1)),b.cmp('lt',load(c,at),u(1<<63))) for at in (40,48)]),13,c)
    loop = common + [('i','usize')]
    b.jump('validate',[c[k] for k,_ in common]+[b.const(0)])
    c = b.block('validate',loop)
    b.branch(b.cmp('lt',c['i'],b.const(N)),'validate_row',list(c.values()),'ready',[c[k] for k,_ in common])
    c = b.block('validate_row',loop)
    offset = b.add(b.const(HEADER),b.mul(c['i'],b.const(8)))
    c['mask'] = b.load(c['g'],offset)
    c['a'] = b.load(c['g'],offset,8*N)
    c['b'] = b.load(c['g'],offset,16*N)
    good = b.all(b.any(*[b.cmp('eq',c['mask'],u(x)) for x in (49,51,55,59)]),
        b.cmp('lt',c['a'],u(6)),b.cmp('lt',c['b'],u(6)))
    b.branch(good,'check_mask',list(c.values()),'bad_row',[c['i']])
    c = b.block('check_mask',loop+[('mask','u64'),('a','u64'),('b','u64')])
    good = b.all(*[b.cmp('ne',band(c['mask'],b.binary('int.shl.checked',u(1),c[name])),u(0)) for name in ('a','b')])
    b.branch(good,'next', [c[k] for k,_ in loop], 'bad_row',[c['i']])
    c = b.block('next',loop)
    b.jump('validate',[c[k] for k,_ in common]+[b.add(c['i'],b.const(1))])
    c = b.block('ready',common)
    c['choice'] = sel(b.cmp('lt',load(c,32),c['k']),u(1),u(0))
    values = [u(MAGIC_OUT),u(1),u(N),c['choice'],c['k'],load(c,32),load(c,40),load(c,48)]
    values += [load(c,64+8*i) for i in range(8)]
    for i,v in enumerate(values): b.op('buffer.store.u64.le',[c['out'],b.const(8*i),v])
    copy = common + [('choice','u64'),('i','usize')]
    b.jump('copy',[c[k] for k,_ in common]+[c['choice'],b.const(0)])
    c = b.block('copy',copy)
    b.branch(b.cmp('lt',c['i'],b.const(N)),'copy_row',list(c.values()),'done',[])
    c = b.block('copy_row',copy)
    base = sel(b.cmp('eq',c['choice'],u(1)),b.const(HEADER+16*N),b.const(HEADER+8*N))
    v = b.load(c['g'],b.add(base,b.mul(c['i'],b.const(8))))
    b.op('buffer.store.u64.le',[c['out'],b.add(b.const(OUT_HEADER),b.mul(c['i'],b.const(8))),v])
    b.jump('copy',[c[k] for k,_ in common]+[c['choice'],b.add(c['i'],b.const(1))])
    b.block('done',[]);b.ret(b.const(0,'u32'))
    c = b.block('bad_row',[('i','usize')]);b.ret(b.add(b.cast(c['i'],'u32'),b.const(1000,'u32')))
    b.end()
    return '\n'.join(b.lines)+'\n'


if __name__ == '__main__':
    Path(sys.argv[1]).write_text(source_text())
