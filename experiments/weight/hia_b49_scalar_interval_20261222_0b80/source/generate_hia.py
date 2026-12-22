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
    def negate(word):return norm(b.binary('bit.xor',word,b.const(SIGN,'u64')))
    def permitted(j):return b.cmp('ne',b.binary('bit.and',mask,b.const(1<<j,'u64')),zero)

    q=[norm(b.load(c['g'],at,16+8*j)) for j in range(4)]
    qk=[key(x) for x in q]
    nq=[negate(x) for x in q];nqk=[key(x) for x in nq]
    legal=[permitted(j) for j in range(6)]
    fixed=b.cmp('lt',teacher,b.const(4,'u64'))
    t4=b.cmp('eq',teacher,b.const(4,'u64'))
    t5=b.cmp('eq',teacher,b.const(5,'u64'))
    score,scorek,negative_score,negative_scorek=q[3],qk[3],nq[3],nqk[3]
    for j in (2,1,0):
        selected=b.cmp('eq',teacher,b.const(j,'u64'))
        score,scorek=choose(selected,q[j],score),choose(selected,qk[j],scorek)
        negative_score=choose(selected,nq[j],negative_score)
        negative_scorek=choose(selected,nqk[j],negative_scorek)
    lost=[]
    for j in range(4):
        earlier=b.cmp('lt',b.const(j,'u64'),teacher)
        later=b.cmp('gt',b.const(j,'u64'),teacher)
        bad=b.any(b.all(earlier,b.cmp('le',scorek,qk[j])),
                  b.all(later,b.cmp('lt',scorek,qk[j])))
        lost.append(b.all(legal[j],bad))
    lost=b.all(fixed,b.any(*lost))
    update_lo=b.all(legal[4],b.cmp('gt',negative_scorek,kn))
    fl,flk=choose(update_lo,negative_score,negative_one),choose(update_lo,negative_scorek,kn)
    update_hi=b.all(legal[5],b.cmp('lt',scorek,ko))
    fu,fuk=choose(update_hi,score,one),choose(update_hi,scorek,ko)

    # Terminal 4 has strict upper bounds from all earlier fixed actions.
    u4,u4k,u4open=one,ko,false
    for j in range(4):
        tighter=b.all(legal[j],b.cmp('lt',nqk[j],u4k))
        equal=b.all(legal[j],b.cmp('eq',nqk[j],u4k))
        u4open=choose(tighter,true,b.any(u4open,equal))
        u4,u4k=choose(tighter,nq[j],u4),choose(tighter,nqk[j],u4k)
    tighter=b.all(legal[5],b.cmp('lt',kz,u4k))
    u4open=choose(tighter,false,u4open)  # Equal closed bound keeps prior strictness.
    u4,u4k=choose(tighter,zero,u4),choose(tighter,kz,u4k)

    # Terminal 5 strictly beats every earlier action, including terminal 4.
    l5,l5k,l5open=negative_one,kn,false
    for j in range(4):
        tighter=b.all(legal[j],b.cmp('gt',qk[j],l5k))
        equal=b.all(legal[j],b.cmp('eq',qk[j],l5k))
        l5open=choose(tighter,true,b.any(l5open,equal))
        l5,l5k=choose(tighter,q[j],l5),choose(tighter,qk[j],l5k)
    tighter=b.all(legal[4],b.cmp('gt',kz,l5k))
    equal=b.all(legal[4],b.cmp('eq',kz,l5k))
    l5open=choose(tighter,true,b.any(l5open,equal))
    l5,l5k=choose(tighter,zero,l5),choose(tighter,kz,l5k)
    lower=choose(t5,l5,choose(t4,negative_one,fl))
    lowerk=choose(t5,l5k,choose(t4,kn,flk))
    upper=choose(t4,u4,choose(t5,one,fu))
    upperk=choose(t4,u4k,choose(t5,ko,fuk))
    loopen=b.all(t5,l5open);upopen=b.all(t4,u4open)
    incompatible=b.any(b.cmp('gt',lowerk,upperk),
        b.all(b.cmp('eq',lowerk,upperk),b.any(loopen,upopen)))
    empty=b.any(lost,incompatible)
    reason=choose(lost,b.const(1,'u64'),choose(incompatible,b.const(2,'u64'),zero))
    lower,upper=choose(lost,zero,lower),choose(lost,zero,upper)
    loopen=b.all(b.op('bool.not',[lost],'bool'),loopen)
    upopen=b.all(b.op('bool.not',[lost],'bool'),upopen)
    flags=b.add(b.add(choose(loopen,b.const(1,'u64'),zero),choose(upopen,b.const(2,'u64'),zero)),
                choose(empty,b.const(4,'u64'),zero))
    dst=b.add(b.const(64),b.mul(c['i'],b.const(32)))
    for offset,value in [(0,lower),(8,upper),(16,flags),(24,reason)]:
        b.op('buffer.store.u64.le',[c['out'],b.add(dst,b.const(offset)),value])
    first_here=b.all(empty,b.cmp('eq',c['first'],b.const(NONE,'u64')))
    first=choose(first_here,b.cast(c['i'],'u64'),c['first'])
    b.jump('apply_loop',[c[k] for k,_ in common]+[b.add(c['i'],b.const(1)),
        b.add(c['empty'],choose(empty,b.const(1,'u64'),zero)),first])
    c=b.block('finish',finish)
    n=b.cast(c['n'],'u64')
    for offset,value in [(0,b.const(MAGIC_OUT,'u64')),(8,b.const(1,'u64')),(16,n),
                         (24,b.binary('int.sub.checked',n,c['empty'])),(32,c['empty']),
                         (40,c['first']),(48,b.const(32,'u64')),(56,b.const(1,'u64'))]:
        b.op('buffer.store.u64.le',[c['out'],b.const(offset),value])
    b.ret(b.const(0,'u32'))
    for code in range(4,9):
        c=b.block('row_error_'+str(code),[('i','usize')])
        ordinal=b.add(b.cast(c['i'],'u32'),b.const(1,'u32'))
        b.ret(b.add(b.mul(ordinal,b.const(16,'u32')),b.const(code,'u32')))
    b.end()
    return '\n'.join(b.lines)+'\n'
