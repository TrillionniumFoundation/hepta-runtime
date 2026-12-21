"""Emit finite-F32 order searches with exact dyadic comparisons only."""
from limb_primitives import checked_call, selected
from common_layout import *
from common_math import out_get, out_put, out_at

def rank_word(b, rank):
    negative=b.cmp('lt',rank,b.const(F32_MAX_MAG_WORD,'u64'))
    magnitude=selected(b,negative,
        b.binary('int.sub.wrap',b.const(F32_MAX_MAG_WORD,'u64'),rank),
        b.binary('int.sub.wrap',rank,b.const(F32_MAX_MAG_WORD,'u64')))
    return selected(b,negative,
        b.binary('bit.or',magnitude,b.const(0x80000000,'u64')),magnitude)

def emit_search(b):
    c=b.fn('common_f32_first',[('out','mutbuf'),('endpoint','usize'),
        ('include_equal','bool'),('result_at','usize')],['read','write','trap'])
    short=[(k,v.typ) for k,v in c.items()]
    spec=short+[('lo','u64'),('hi','u64'),('steps','usize')]
    b.jump('loop',list(c.values())+[b.const(0,'u64'),b.const(F32_VALUE_COUNT,'u64'),b.const(0)])
    c=b.block('loop',spec)
    b.branch(b.cmp('lt',c['lo'],c['hi']),'body',list(c.values()),'done',list(c.values()))
    c=b.block('body',spec)
    c=b.guard(b.cmp('lt',c['steps'],b.const(32)),6,c)
    half=b.binary('int.shr.checked',b.binary('int.sub.wrap',c['hi'],c['lo']),b.const(1,'u64'))
    c['mid']=b.add(c['lo'],half)
    word=rank_word(b,c['mid'])
    c=checked_call(b,'common_decode_f32',[c['out'],b.const(slot(F_SLOT)),word],c)
    relation=b.call('kkt_signed_compare',[c['out'],b.const(slot(F_SLOT)),c['endpoint']])
    before_boundary=b.any(b.cmp('eq',relation,b.const(2,'u32')),
        b.all(b.cmp('eq',relation,b.const(0,'u32')),c['include_equal']))
    new_lo=selected(b,before_boundary,c['lo'],b.add(c['mid'],b.const(1,'u64')))
    new_hi=selected(b,before_boundary,c['mid'],c['hi'])
    b.jump('loop',[c[k] for k,_ in short]+[new_lo,new_hi,b.add(c['steps'],b.const(1))])
    c=b.block('done',spec)
    from limb_primitives import store_word
    store_word(b,c['out'],c['result_at'],c['lo'])
    out_put(b,c['out'],O_F32_SEARCH_STEPS,
        b.add(out_get(b,c['out'],O_F32_SEARCH_STEPS),b.cast(c['steps'],'u64')))
    b.ret(b.const(0,'u32'));b.end()

def emit_f32_report(b):
    c=b.fn('common_report_f32',[('out','mutbuf')],['read','write','trap'])
    spec=[('out','mutbuf')]
    # Rank zero is -maxfinite; rank VALUE_COUNT is the upper sentinel.
    out_put(b,c['out'],O_F32_LOWER_RANK,b.const(0,'u64'))
    out_put(b,c['out'],O_F32_UPPER_EXCLUSIVE_RANK,b.const(F32_VALUE_COUNT,'u64'))
    b.branch(b.cmp('eq',out_get(b,c['out'],O_L_PRESENT),b.const(1,'u64')),
        'lower',list(c.values()),'upper_start',list(c.values()))
    c=b.block('lower',spec)
    include=b.cmp('eq',out_get(b,c['out'],O_L_OPEN),b.const(0,'u64'))
    c=checked_call(b,'common_f32_first',[c['out'],b.const(slot(L_SLOT)),include,
        out_at(b,O_F32_LOWER_RANK)],c)
    b.jump('upper_start',list(c.values()))
    c=b.block('upper_start',spec)
    b.branch(b.cmp('eq',out_get(b,c['out'],O_U_PRESENT),b.const(1,'u64')),
        'upper',list(c.values()),'result',list(c.values()))
    c=b.block('upper',spec)
    # For an open U the first disallowed value is >= U; for closed U it is > U.
    include=b.cmp('eq',out_get(b,c['out'],O_U_OPEN),b.const(1,'u64'))
    c=checked_call(b,'common_f32_first',[c['out'],b.const(slot(U_SLOT)),include,
        out_at(b,O_F32_UPPER_EXCLUSIVE_RANK)],c)
    b.jump('result',list(c.values()))
    c=b.block('result',spec)
    c['lo']=out_get(b,c['out'],O_F32_LOWER_RANK)
    c['upper_exclusive']=out_get(b,c['out'],O_F32_UPPER_EXCLUSIVE_RANK)
    ext=[(k,v.typ) for k,v in c.items()]
    b.branch(b.cmp('lt',c['lo'],c['upper_exclusive']),'nonempty',list(c.values()),
        'empty',[c['out']])
    c=b.block('empty',spec)
    out_put(b,c['out'],O_F32_INTERVAL_STATUS,b.const(1,'u64'))
    b.ret(b.const(0,'u32'))
    c=b.block('nonempty',ext)
    c=b.guard(b.all(b.cmp('lt',c['lo'],b.const(F32_VALUE_COUNT,'u64')),
        b.cmp('le',c['upper_exclusive'],b.const(F32_VALUE_COUNT,'u64'))),7,c)
    high=b.binary('int.sub.wrap',c['upper_exclusive'],b.const(1,'u64'))
    out_put(b,c['out'],O_F32_MIN_WORD,rank_word(b,c['lo']))
    out_put(b,c['out'],O_F32_MAX_WORD,rank_word(b,high))
    out_put(b,c['out'],O_F32_INTERVAL_STATUS,b.const(2,'u64'))
    b.ret(b.const(0,'u32'));b.end()
