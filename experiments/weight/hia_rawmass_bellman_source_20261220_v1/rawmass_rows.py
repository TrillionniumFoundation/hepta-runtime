"""Exact expanded per-edge expression; no normalized-probability rounding."""
from limb_primitives66 import selected, checked_call, store_word, bit_as_word
from rawmass_layout import *
from rawmass_support import *

def emit_rows(b):
    c=b.fn('bellman_evaluate_row',[
        ('g','readbuf'),('out','mutbuf'),('n','usize'),('i','usize')],
        ['read','write','trap'])
    c['work']=work_at(b,c['n'])
    c['acc']=slot(b,c['work'],0)
    c['tmp']=slot(b,c['work'],1)
    c['w']=word(b,c['g'],node_at(b,c['i']),0)
    c['reward']=word(b,c['g'],node_at(b,c['i']),1)
    c['a']=word(b,c['g'],node_at(b,c['i']),2)
    c['start']=b.cast(word(b,c['g'],node_at(b,c['i']),5),'usize')
    c['count']=b.cast(word(b,c['g'],node_at(b,c['i']),6),'usize')
    c=checked_call(b,'limb_clear66',[c['out'],c['acc']],c)
    c=checked_call(b,'bellman_set_sign',[c['out'],c['acc'],b.const(0,'u64')],c)
    short=[(k,v.typ) for k,v in c.items()]
    b.branch(terminal(b,c['a']),'terminal',list(c.values()),'edges_start',list(c.values()))
    c=b.block('terminal',short)
    for left,flip in (('reward',0),('w',1)):
        c=checked_call(b,'bellman_product_f64',[c['out'],c['tmp'],c[left],b.const(ONE_BITS,'u64')],c)
        c=checked_call(b,'bellman_signed_sum',[c['out'],c['acc'],c['acc'],c['tmp'],b.const(flip,'u64')],c)
    b.jump('row_result',[c[k] for k,_ in short])
    c=b.block('edges_start',short);b.jump('edges',list(c.values())+[b.const(0)])
    loop=short+[('j','usize')]
    c=b.block('edges',loop)
    b.branch(b.cmp('lt',c['j'],c['count']),'edge_body',list(c.values()),'row_result',[c[k] for k,_ in short])
    c=b.block('edge_body',loop)
    at=edge_at(b,c['n'],b.add(c['start'],c['j']))
    c['mass']=word(b,c['g'],at,0)
    c['fee']=word(b,c['g'],at,1)
    child=b.cast(word(b,c['g'],at,2),'usize')
    c['child_w']=word(b,c['g'],node_at(b,child),0)
    for right,flip in (('child_w',0),('fee',1),('w',1)):
        c=checked_call(b,'bellman_product_f64',[c['out'],c['tmp'],c['mass'],c[right]],c)
        c=checked_call(b,'bellman_signed_sum',[c['out'],c['acc'],c['acc'],c['tmp'],b.const(flip,'u64')],c)
    b.jump('edges',[c[k] for k,_ in short]+[b.add(c['j'],b.const(1))])
    c=b.block('row_result',short)
    zero=b.cmp('eq',b.call('bellman_mag_zero',[c['out'],c['acc']]),b.const(1,'u32'))
    signbit=b.load(c['out'],b.add(c['acc'],b.const(MAG_BYTES)))
    negative=b.all(b.cmp('eq',signbit,b.const(1,'u64')),b.op('bool.not',[zero],'bool'))
    positive_value=b.all(b.cmp('eq',signbit,b.const(0,'u64')),b.op('bool.not',[zero],'bool'))
    signcode=selected(b,zero,b.const(0,'u64'),selected(b,negative,b.const(1,'u64'),b.const(2,'u64')))
    lower=b.cmp('eq',b.load(c['g'],b.const(16)),b.const(MODE_LOWER,'u64'))
    passes=b.any(zero,selected(b,lower,positive_value,negative))
    c['signcode']=signcode
    c['passes']=passes
    c['zero']=zero
    c['negative']=negative
    c['positive']=positive_value
    c=checked_call(b,'limb_copy66',[c['out'],b.add(out_node(b,c['i']),b.const(48)),c['acc']],c)
    for k,value in enumerate((b.cast(c['i'],'u64'),c['a'],b.cast(c['count'],'u64'),c['signcode'],bit_as_word(b,c['passes']),b.const(0,'u64'))):
        store_word(b,c['out'],b.add(out_node(b,c['i']),b.const(8*k)),value)
    increment(b,c['out'],O_ZERO,bit_as_word(b,c['zero']))
    increment(b,c['out'],O_NEGATIVE,bit_as_word(b,c['negative']))
    increment(b,c['out'],O_POSITIVE,bit_as_word(b,c['positive']))
    failed=b.op('bool.not',[c['passes']],'bool')
    increment(b,c['out'],O_REFUSED_ROWS,bit_as_word(b,failed))
    old=get(b,c['out'],O_FIRST_REFUSED)
    first=b.all(failed,b.cmp('eq',old,b.const(NO_INDEX,'u64')))
    put(b,c['out'],O_FIRST_REFUSED,selected(b,first,b.cast(c['i'],'u64'),old))
    b.ret(b.const(0,'u32'));b.end()
