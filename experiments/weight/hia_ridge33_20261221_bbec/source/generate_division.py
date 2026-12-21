"""Finite binary64 / strictly positive finite binary64, using integer opcodes.

The scalar helper requires prevalidated operands. It returns correctly rounded
IEEE words, including signed zero and infinity on overflow. The buffer entry
rejects overflow before publishing any output. No compiler opcode is added.
"""
from layout import (DIV_TARGET, DIV_HELPER, DIV_MAGIC, DIV_OUT_MAGIC, DIV_HEADER,
                    DIV_MAX_PAIRS, SIGN, FRACTION, HIDDEN, EXPONENT, MAGNITUDE,
                    PROFILE, arguments, sub, band, choose, finite, offset, store)


def emit_division_helper(b):
    # Read the two operand words through a real borrowed view. This matches
    # the retained byte-ABI contract; no unguarded scalar C entry is exposed.
    c = b.fn(DIV_HELPER, [('source','readbuf'),('xat','usize'),('yat','usize')],
             ['read','trap'], result='u64')
    c['x']=b.load(c['source'],c['xat']);c['y']=b.load(c['source'],c['yat'])
    sign = band(b,c['x'],SIGN)
    mag = band(b,c['x'],MAGNITUDE)
    b.branch(b.cmp('eq',mag,b.const(0,'u64')), 'zero', [sign], 'nonzero', [mag,c['y'],sign])
    c=b.block('zero',[('sign','u64')]);b.ret(c['sign'])
    c=b.block('nonzero',[('x','u64'),('y','u64'),('sign','u64')])
    spec=[('sign','u64'),('mx','u64'),('my','u64'),('ex','i64'),('ey','i64')]
    for suffix in ('x','y'):
        field=b.binary('int.shr.checked',band(b,c[suffix],EXPONENT),b.const(52,'u64'))
        normal=b.cmp('ne',field,b.const(0,'u64'))
        mantissa=b.binary('bit.or',band(b,c[suffix],FRACTION),
                          choose(b,normal,b.const(HIDDEN,'u64'),b.const(0,'u64')))
        exponent=choose(b,normal,sub(b,b.cast(field,'i64'),b.const(1023,'i64')),b.const(-1022,'i64'))
        c['m'+suffix],c['e'+suffix]=mantissa,exponent
    b.jump('normalize_x',arguments(c,spec))
    c=b.block('normalize_x',spec)
    b.branch(b.cmp('lt',c['mx'],b.const(HIDDEN,'u64')), 'shift_x',arguments(c,spec),
             'normalize_y',arguments(c,spec))
    c=b.block('shift_x',spec)
    c['mx']=b.mul(c['mx'],b.const(2,'u64'));c['ex']=sub(b,c['ex'],b.const(1,'i64'))
    b.jump('normalize_x',arguments(c,spec))
    c=b.block('normalize_y',spec)
    b.branch(b.cmp('lt',c['my'],b.const(HIDDEN,'u64')), 'shift_y',arguments(c,spec),
             'ratio',arguments(c,spec))
    c=b.block('shift_y',spec)
    c['my']=b.mul(c['my'],b.const(2,'u64'));c['ey']=sub(b,c['ey'],b.const(1,'i64'))
    b.jump('normalize_y',arguments(c,spec))
    c=b.block('ratio',spec)
    below=b.cmp('lt',c['mx'],c['my'])
    numerator=choose(b,below,b.mul(c['mx'],b.const(2,'u64')),c['mx'])
    exponent=sub(b,sub(b,c['ex'],c['ey']),choose(b,below,b.const(1,'i64'),b.const(0,'i64')))
    base=[('sign','u64'),('mx','u64'),('my','u64'),('e','i64')]
    b.jump('exponent_low',[c['sign'],numerator,c['my'],exponent])
    c=b.block('exponent_low',base)
    b.branch(b.cmp('lt',c['e'],b.const(-1075,'i64')), 'zero',[c['sign']], 'exponent_high',arguments(c,base))
    c=b.block('exponent_high',base)
    b.branch(b.cmp('gt',c['e'],b.const(1023,'i64')), 'overflow',[c['sign']], 'half_minimum',arguments(c,base))
    c=b.block('overflow',[('sign','u64')])
    b.ret(b.binary('bit.or',c['sign'],b.const(EXPONENT,'u64')))
    c=b.block('half_minimum',base)
    b.branch(b.cmp('eq',c['e'],b.const(-1075,'i64')), 'tiny_tie',arguments(c,base), 'precision',arguments(c,base))
    c=b.block('tiny_tie',base)
    # At exponent -1075, normalized ratio lies in [1,2): exact 1 is the
    # halfway tie rounding to even zero; every strictly larger ratio rounds 1.
    magnitude=choose(b,b.cmp('gt',c['mx'],c['my']),b.const(1,'u64'),b.const(0,'u64'))
    b.ret(b.binary('bit.or',c['sign'],magnitude))
    c=b.block('precision',base)
    precision=choose(b,b.cmp('lt',c['e'],b.const(-1022,'i64')),
                     b.add(c['e'],b.const(1075,'i64')),b.const(53,'i64'))
    loop=[('sign','u64'),('my','u64'),('e','i64'),('bits','usize'),
          ('count','usize'),('q','u64'),('r','u64')]
    b.jump('quotient',[c['sign'],c['my'],c['e'],b.cast(precision,'usize'),b.const(1),
                       b.const(1,'u64'),sub(b,c['mx'],c['my'])])
    c=b.block('quotient',loop)
    b.branch(b.cmp('lt',c['count'],c['bits']), 'quotient_bit',arguments(c,loop), 'round',arguments(c,loop))
    c=b.block('quotient_bit',loop)
    doubled=b.mul(c['r'],b.const(2,'u64'));one=b.cmp('ge',doubled,c['my'])
    c['r']=sub(b,doubled,choose(b,one,c['my'],b.const(0,'u64')))
    c['q']=b.add(b.mul(c['q'],b.const(2,'u64')),choose(b,one,b.const(1,'u64'),b.const(0,'u64')))
    c['count']=b.add(c['count'],b.const(1));b.jump('quotient',arguments(c,loop))
    c=b.block('round',loop)
    twice=b.mul(c['r'],b.const(2,'u64'))
    odd=b.cmp('ne',band(b,c['q'],1),b.const(0,'u64'))
    up=b.any(b.cmp('gt',twice,c['my']),b.all(b.cmp('eq',twice,c['my']),odd))
    rounded=b.add(c['q'],choose(b,up,b.const(1,'u64'),b.const(0,'u64')))
    rounded_spec=[('sign','u64'),('e','i64'),('q','u64')]
    b.branch(b.cmp('lt',c['e'],b.const(-1022,'i64')), 'subnormal',[c['sign'],c['e'],rounded],
             'normal',[c['sign'],c['e'],rounded])
    c=b.block('subnormal',rounded_spec)
    # A rounded q == 2**52 naturally encodes the smallest normal result.
    b.ret(b.binary('bit.or',c['sign'],c['q']))
    c=b.block('normal',rounded_spec)
    carry=b.cmp('eq',c['q'],b.const(2*HIDDEN,'u64'))
    c['q']=choose(b,carry,b.binary('int.shr.checked',c['q'],b.const(1,'u64')),c['q'])
    c['e']=b.add(c['e'],choose(b,carry,b.const(1,'i64'),b.const(0,'i64')))
    b.branch(b.cmp('gt',c['e'],b.const(1023,'i64')), 'overflow',[c['sign']], 'encode',arguments(c,rounded_spec))
    c=b.block('encode',rounded_spec)
    biased=b.cast(b.add(c['e'],b.const(1023,'i64')),'u64')
    bits=b.binary('int.shl.checked',biased,b.const(52,'u64'))
    bits=b.binary('bit.or',bits,sub(b,c['q'],b.const(HIDDEN,'u64')))
    b.ret(b.binary('bit.or',c['sign'],bits));b.end()


def emit_division_wrapper(b):
    c=b.fn(DIV_TARGET,[('g','readbuf'),('out','mutbuf')],['read','write','trap'])
    c['ilen']=b.op('buffer.len',[c['g']],'usize');c['olen']=b.op('buffer.len',[c['out']],'usize')
    c=b.guard(b.cmp('ge',c['ilen'],b.const(DIV_HEADER)),2,c)
    checks=[b.cmp('eq',b.load(c['g'],b.const(off)),b.const(value,'u64'))
            for off,value in [(0,DIV_MAGIC),(8,1),(24,0)]]
    c=b.guard(b.all(*checks),1,c)
    c['nword']=b.load(c['g'],b.const(16))
    c=b.guard(b.all(b.cmp('ge',c['nword'],b.const(1,'u64')),
                   b.cmp('le',c['nword'],b.const(DIV_MAX_PAIRS,'u64'))),2,c)
    c['n']=b.cast(c['nword'],'usize')
    c=b.guard(b.all(b.cmp('eq',c['ilen'],offset(b,c['n'],DIV_HEADER,16)),
                   b.cmp('eq',c['olen'],offset(b,c['n'],DIV_HEADER,8))),2,c)
    base=[('g','readbuf'),('out','mutbuf'),('n','usize')]
    loop=base+[('i','usize')]
    b.jump('validate',arguments(c,base)+[b.const(0)])
    c=b.block('validate',loop)
    b.branch(b.cmp('lt',c['i'],c['n']), 'validate_pair',arguments(c,loop),
             'check_quotient',arguments(c,base)+[b.const(0)])
    c=b.block('validate_pair',loop);at=offset(b,c['i'],DIV_HEADER,16)
    c['x']=b.load(c['g'],at);c['y']=b.load(c['g'],at,8)
    c=b.guard(b.all(finite(b,c['x']),finite(b,c['y'])),3,c)
    c=b.guard(b.all(b.cmp('eq',band(b,c['y'],SIGN),b.const(0,'u64')),
                   b.cmp('gt',c['y'],b.const(0,'u64'))),4,c)
    b.jump('validate',arguments(c,base)+[b.add(c['i'],b.const(1))])
    c=b.block('check_quotient',loop)
    b.branch(b.cmp('lt',c['i'],c['n']), 'precompute',arguments(c,loop), 'publish',arguments(c,base))
    c=b.block('precompute',loop);at=offset(b,c['i'],DIV_HEADER,16)
    word=b.call(DIV_HELPER,[c['g'],at,b.add(at,b.const(8))],'u64')
    c=b.guard(finite(b,word),5,c)
    b.jump('check_quotient',arguments(c,base)+[b.add(c['i'],b.const(1))])
    c=b.block('publish',base)
    for off,value in [(0,DIV_OUT_MAGIC),(8,1),(24,0)]:store(b,c['out'],b.const(off),b.const(value,'u64'))
    store(b,c['out'],b.const(16),b.cast(c['n'],'u64'))
    b.jump('write',arguments(c,base)+[b.const(0)])
    c=b.block('write',loop)
    b.branch(b.cmp('lt',c['i'],c['n']), 'write_word',arguments(c,loop), 'done',[c['out']])
    c=b.block('write_word',loop);at=offset(b,c['i'],DIV_HEADER,16)
    word=b.call(DIV_HELPER,[c['g'],at,b.add(at,b.const(8))],'u64')
    store(b,c['out'],offset(b,c['i'],DIV_HEADER,8),word)
    b.jump('write',arguments(c,base)+[b.add(c['i'],b.const(1))])
    c=b.block('done',[('out','mutbuf')]);store(b,c['out'],b.const(24),b.const(1,'u64'))
    b.ret(b.const(0,'u32'));b.end()


def source_text():
    from hia_builder import Builder
    b=Builder();b.lines[0]='hia-asm.v1 '+PROFILE+' finite_positive_divide_v1'
    emit_division_helper(b);emit_division_wrapper(b)
    return '\n'.join(b.lines)+'\n'
