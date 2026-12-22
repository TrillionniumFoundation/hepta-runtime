"""Construct assembly text only; no assembly, native code or scientific input."""
from hia_builder import Builder

TARGET='hia_b49_scalar_interval_v1'
MAGIC_IN=int.from_bytes(b'HWSBGI01','little')
MAGIC_OUT=int.from_bytes(b'HWSBGO01','little')
MAX_N=21417
SIGN=1<<63
MAG=SIGN-1
EXP=0x7ff0000000000000
ONE=0x3ff0000000000000
NONE=(1<<64)-1


def source_text():
    b=Builder();b.lines[0]='hia-asm.v1 hepta.hia.program.v9 b49_scalar_interval_v1'
    spec=[('g','readbuf'),('out','mutbuf')]
    c=b.fn(TARGET,spec,['read','write','trap'])
    c['glen']=b.op('buffer.len',[c['g']],'usize')
    c['olen']=b.op('buffer.len',[c['out']],'usize')
    c=b.guard(b.cmp('ge',c['glen'],b.const(64)),1,c)
    for name,offset in [('magic',0),('version',8),('nw',16),('expected',24),
                        ('stride',32),('header',40),('r0',48),('r1',56)]:
        c[name]=b.load(c['g'],b.const(offset))
    c=b.guard(b.all(*[b.cmp('eq',c[k],b.const(v,'u64')) for k,v in
        [('magic',MAGIC_IN),('version',1),('stride',48),('header',64),('r0',0),('r1',0)]]),2,c)
    c=b.guard(b.all(b.cmp('ge',c['nw'],b.const(1,'u64')),
        b.cmp('le',c['nw'],b.const(MAX_N,'u64')),b.cmp('eq',c['nw'],c['expected'])),3,c)
    c['n']=b.cast(c['nw'],'usize')
    c=b.guard(b.all(b.cmp('eq',c['glen'],b.add(b.const(64),b.mul(c['n'],b.const(48)))),
        b.cmp('eq',c['olen'],b.add(b.const(64),b.mul(c['n'],b.const(32))))),1,c)
    common=spec+[('n','usize')]; loop=common+[('i','usize')]
    b.jump('validate_loop',[c[k] for k,_ in common]+[b.const(0)])
    c=b.block('validate_loop',loop)
    b.branch(b.cmp('lt',c['i'],c['n']),'validate_row',list(c.values()),
             'validated',[c[k] for k,_ in common])
    c=b.block('validate_row',loop)
    at=b.add(b.const(64),b.mul(c['i'],b.const(48)))
    for k,o in [('mask',0),('teacher',8),('q0',16),('q1',24),('q2',32),('q3',40)]:
        c[k]=b.load(c['g'],at,o)

    def row_guard(test,code,values):
        label='row_guard_'+str(code)
        b.branch(test,label,list(values.values()),'row_error_'+str(code),[values['i']])
        return b.block(label,[(k,v.typ) for k,v in values.items()])

    c=row_guard(b.all(b.cmp('ge',c['mask'],b.const(1,'u64')),
                     b.cmp('le',c['mask'],b.const(63,'u64'))),4,c)
    c=row_guard(b.cmp('le',c['teacher'],b.const(5,'u64')),5,c)
    bit=b.binary('int.shl.checked',b.const(1,'u64'),c['teacher'])
    c=row_guard(b.cmp('ne',b.binary('bit.and',c['mask'],bit),b.const(0,'u64')),6,c)
    c=row_guard(b.all(*[b.cmp('ne',b.binary('bit.and',c['q'+str(j)],b.const(EXP,'u64')),
                            b.const(EXP,'u64')) for j in range(4)]),7,c)
    c=row_guard(b.cmp('eq',b.binary('bit.and',c['q0'],b.const(MAG,'u64')),b.const(0,'u64')),8,c)
    b.jump('validate_loop',[c[k] for k,_ in common]+[b.add(c['i'],b.const(1))])
    c=b.block('validated',common)
    apply=common+[('i','usize'),('empty','u64'),('first','u64')]
    b.jump('apply_loop',[c[k] for k,_ in common]+[b.const(0),b.const(0,'u64'),b.const(NONE,'u64')])
    c=b.block('apply_loop',apply)
    finish=[('out','mutbuf'),('n','usize'),('empty','u64'),('first','u64')]
    b.branch(b.cmp('lt',c['i'],c['n']),'apply_row',list(c.values()),
             'finish',[c[k] for k,_ in finish])
    c=b.block('apply_row',apply)
    at=b.add(b.const(64),b.mul(c['i'],b.const(48)))
    mask=b.load(c['g'],at);teacher=b.load(c['g'],at,8)
    zero=b.const(0,'u64');one=b.const(ONE,'u64');negative_one=b.const(ONE|SIGN,'u64')
    kz=b.const(0,'i64');ko=b.const(ONE,'i64');kn=b.const(-1-ONE,'i64')
    false=b.cmp('ne',zero,zero);true=b.cmp('eq',zero,zero)

    def choose(test,yes,no):return b.op('select',[test,yes,no],yes.typ)
    def norm(word):
        return choose(b.cmp('eq',b.binary('bit.and',word,b.const(MAG,'u64')),zero),zero,word)
    def key(word):
        negative=b.cmp('ne',b.binary('bit.and',word,b.const(SIGN,'u64')),zero)
        folded=choose(negative,b.binary('bit.xor',word,b.const(MAG,'u64')),word)
        return b.cast(folded,'i64')
