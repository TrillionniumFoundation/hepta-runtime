"""Reconstructed v2 exact KKT equations; emits integer HIA only."""
from limb_primitives import checked_call, selected, bit_as_word, store_word
from kkt_primitives import sign_at
from kkt_layout import *

def slot(b, index):
    if isinstance(index, int): return b.const(slot_offset(index))
    return b.add(b.const(OUTPUT_HEADER_BYTES), b.mul(index, b.const(SIGNED_BYTES)))

def temp(b, index): return slot(b, TEMP_SLOT + index)

def clear_signed(b, mem, at):
    b.op('buffer.fill_range', [mem, at, b.const(SIGNED_BYTES), b.const(0, 'u8')])

def emit_prepare(b):
    c = b.fn('kkt_prepare_delta', [('g','readbuf'),('out','mutbuf')], ['read','write','trap'])
    c = checked_call(b, 'kkt_read_signed', [c['g'],c['out'],slot(b,D_SLOT),b.const(D_AT)], c)
    for i in range(ACTIVE_COUNT):
        c = checked_call(b, 'kkt_read_signed',
            [c['g'],c['out'],slot(b,LAMBDA_SLOT+i),b.const(LAMBDA_AT+i*SIGNED_BYTES)], c)
    spec = [('g','readbuf'),('out','mutbuf'),('j','usize')]
    b.jump('loop', list(c.values())+[b.const(0)])
    c = b.block('loop', spec)
    b.branch(b.cmp('lt',c['j'],b.const(DIM)), 'body',list(c.values()),'done',[])
    c = b.block('body', spec)
    c = checked_call(b, 'kkt_read_signed',
        [c['g'],c['out'],temp(b,0),b.add(b.const(Q_AT),b.mul(c['j'],b.const(SIGNED_BYTES)))], c)
    word = b.load(c['g'],b.add(b.const(BASE_WORDS_AT),b.mul(c['j'],b.const(8))))
    c = checked_call(b, 'kkt_scaled_f32', [c['out'],temp(b,1),slot(b,D_SLOT),word], c)
    c = checked_call(b, 'kkt_signed_sum',
        [c['out'],slot(b,c['j']),temp(b,0),temp(b,1),b.const(1,'u64')], c)
    b.jump('loop',[c['g'],c['out'],b.add(c['j'],b.const(1))])
    b.block('done',[]); b.ret(b.const(0,'u32')); b.end()

def emit_rounding(b):
    c = b.fn('kkt_rn32', [('out','mutbuf'),('q','usize'),('word','u64')], ['read','write','trap'])
    sign = b.binary('int.shr.checked',c['word'],b.const(31,'u64'))
    c = b.guard(b.cmp('eq',b.load(c['out'],sign_at(b,c['q'])),sign),20,c)
    mag = b.binary('bit.and',c['word'],b.const(0x7fffffff,'u64'))
    zero = b.cmp('eq',mag,b.const(0,'u64'))
    negative = b.cmp('ne',b.binary('int.shr.checked',c['word'],b.const(31,'u64')),b.const(0,'u64'))
    minus = b.binary('int.sub.wrap',c['word'],b.const(1,'u64'))
    plus = b.binary('int.add.wrap',c['word'],b.const(1,'u64'))
    c['previous'] = selected(b,zero,b.const(0x80000001,'u64'),selected(b,negative,plus,minus))
    c['next'] = selected(b,zero,b.const(1,'u64'),selected(b,negative,minus,plus))
    c = checked_call(b,'kkt_scaled_f32',[c['out'],temp(b,11),slot(b,D_SLOT),c['previous']],c)
    c = checked_call(b,'kkt_scaled_f32',[c['out'],temp(b,12),slot(b,D_SLOT),c['word']],c)
    c = checked_call(b,'kkt_scaled_f32',[c['out'],temp(b,13),slot(b,D_SLOT),c['next']],c)
    c = checked_call(b,'kkt_signed_sum',[c['out'],temp(b,14),temp(b,11),temp(b,12),b.const(0,'u64')],c)
    c = checked_call(b,'kkt_signed_sum',[c['out'],temp(b,15),temp(b,12),temp(b,13),b.const(0,'u64')],c)
    c = checked_call(b,'kkt_shift_right_exact',[c['out'],temp(b,14),b.const(1)],c)
    c = checked_call(b,'kkt_shift_right_exact',[c['out'],temp(b,15),b.const(1)],c)
    lower = b.call('kkt_signed_compare',[c['out'],c['q'],temp(b,14)])
    upper = b.call('kkt_signed_compare',[c['out'],c['q'],temp(b,15)])
    even = b.cmp('eq',b.binary('bit.and',c['word'],b.const(1,'u64')),b.const(0,'u64'))
    good_lower = b.any(b.cmp('eq',lower,b.const(2,'u32')),
                      b.all(even,b.cmp('eq',lower,b.const(0,'u32'))))
    good_upper = b.any(b.cmp('eq',upper,b.const(1,'u32')),
                      b.all(even,b.cmp('eq',upper,b.const(0,'u32'))))
    c = b.guard(b.all(good_lower,good_upper),20,c)
    b.ret(b.const(0,'u32')); b.end()

    c = b.fn('kkt_boxes_and_rounding',[('g','readbuf'),('out','mutbuf')],['read','write','trap'])
    spec = [('g','readbuf'),('out','mutbuf'),('j','usize')]
    b.jump('loop',list(c.values())+[b.const(0)])
    c=b.block('loop',spec)
    b.branch(b.cmp('lt',c['j'],b.const(DIM)),'body',list(c.values()),'done',[])
    c=b.block('body',spec)
    c=checked_call(b,'kkt_read_signed',[c['g'],c['out'],temp(b,8),
        b.add(b.const(Q_AT),b.mul(c['j'],b.const(SIGNED_BYTES)))],c)
    for index,offset in [(9,LOWER_WORDS_AT),(10,UPPER_WORDS_AT)]:
        word=b.load(c['g'],b.add(b.const(offset),b.mul(c['j'],b.const(8))))
        c=checked_call(b,'kkt_scaled_f32',[c['out'],temp(b,index),slot(b,D_SLOT),word],c)
    lower=b.call('kkt_signed_compare',[c['out'],temp(b,8),temp(b,9)])
    upper=b.call('kkt_signed_compare',[c['out'],temp(b,8),temp(b,10)])
    c=b.guard(b.all(b.cmp('ne',lower,b.const(1,'u32')),
                    b.cmp('ne',upper,b.const(2,'u32'))),20,c)
    word=b.load(c['g'],b.add(b.const(CANDIDATE_WORDS_AT),b.mul(c['j'],b.const(8))))
    c=checked_call(b,'kkt_rn32',[c['out'],temp(b,8),word],c)
    b.jump('loop',[c['g'],c['out'],b.add(c['j'],b.const(1))])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()

def delta_source(b, action, feature):
    editable=b.all(b.cmp('ge',action,b.const(1,'u64')),b.cmp('le',action,b.const(3,'u64')))
    head=selected(b,editable,b.binary('int.sub.wrap',action,b.const(1,'u64')),b.const(0,'u64'))
    index=b.add(b.mul(b.cast(head,'usize'),b.const(FEATURES)),feature)
    return selected(b,editable,slot(b,index),temp(b,0))

def emit_rows(b):
    c=b.fn('kkt_check_row',[('g','readbuf'),('out','mutbuf'),('at','usize'),('tight','bool')],['read','write','trap'])
    clear_signed(b,c['out'],temp(b,0));clear_signed(b,c['out'],temp(b,1))
    c['w']=b.load(c['g'],c['at'],16);c['u']=b.load(c['g'],c['at'],24)
    short=[(k,v.typ) for k,v in c.items()];spec=short+[('j','usize')]
    b.jump('loop',list(c.values())+[b.const(0)]);c=b.block('loop',spec)
    b.branch(b.cmp('lt',c['j'],b.const(FEATURES)),'body',list(c.values()),
             'compare',[c[k] for k,_ in short])
    c=b.block('body',spec)
    c=checked_call(b,'kkt_signed_sum',
        [c['out'],temp(b,2),delta_source(b,c['w'],c['j']),delta_source(b,c['u'],c['j']),b.const(1,'u64')],c)
    word=b.load(c['g'],b.add(c['at'],b.add(b.const(ROW_H_AT),b.mul(c['j'],b.const(8)))))
    c=checked_call(b,'kkt_mul_h69',[c['out'],temp(b,3),temp(b,2),word,temp(b,4),temp(b,5)],c)
    c=checked_call(b,'kkt_signed_sum',[c['out'],temp(b,1),temp(b,1),temp(b,3),b.const(0,'u64')],c)
    b.jump('loop',[c[k] for k,_ in short]+[b.add(c['j'],b.const(1))])
    c=b.block('compare',short)
    c=checked_call(b,'kkt_read_signed',[c['g'],c['out'],temp(b,6),b.add(c['at'],b.const(ROW_RHS_AT))],c)
    c=checked_call(b,'limb_shift_left34',[c['out'],temp(b,6),b.const(H_SCALE)],c)
    relation=b.call('kkt_signed_compare',[c['out'],temp(b,1),temp(b,6)])
    good=selected(b,c['tight'],b.cmp('eq',relation,b.const(0,'u32')),b.cmp('ne',relation,b.const(1,'u32')))
    c=b.guard(good,20,c);b.ret(b.const(0,'u32'));b.end()

def emit_stationarity(b):
    c=b.fn('kkt_stationarity',[('g','readbuf'),('out','mutbuf')],['read','write','trap'])
    outer=[('g','readbuf'),('out','mutbuf'),('j','usize')]
    b.jump('coordinates',list(c.values())+[b.const(0)]);c=b.block('coordinates',outer)
    b.branch(b.cmp('lt',c['j'],b.const(DIM)),'start',list(c.values()),'done',[])
    c=b.block('start',outer);clear_signed(b,c['out'],temp(b,1))
    c['head']=b.add(b.binary('int.div.checked',c['j'],b.const(FEATURES)),b.const(1))
    c['feature']=b.binary('int.rem.checked',c['j'],b.const(FEATURES))
    short=[(k,v.typ) for k,v in c.items()];inner=short+[('i','usize')]
    b.jump('active',list(c.values())+[b.const(0)]);c=b.block('active',inner)
    b.branch(b.cmp('lt',c['i'],b.const(ACTIVE_COUNT)),'classify',list(c.values()),
             'compare',[c[k] for k,_ in short])
    c=b.block('classify',inner)
    at=b.add(b.const(COMMON_BYTES),b.mul(c['i'],b.const(ROW_BYTES)))
    c['w']=b.load(c['g'],at,16);c['u']=b.load(c['g'],at,24)
    contributes=b.any(b.cmp('eq',b.cast(c['head'],'u64'),c['w']),
                      b.cmp('eq',b.cast(c['head'],'u64'),c['u']))
    b.branch(contributes,'multiply',list(c.values()),'active',
             [c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('multiply',inner+[('w','u64'),('u','u64')])
    at=b.add(b.const(COMMON_BYTES),b.mul(c['i'],b.const(ROW_BYTES)))
    word=b.load(c['g'],b.add(at,b.add(b.const(ROW_H_AT),b.mul(c['feature'],b.const(8)))))
    lam=slot(b,b.add(b.const(LAMBDA_SLOT),c['i']))
    c=checked_call(b,'kkt_mul_h69',[c['out'],temp(b,3),lam,word,temp(b,4),temp(b,5)],c)
    flip=bit_as_word(b,b.cmp('eq',b.cast(c['head'],'u64'),c['u']))
    c=checked_call(b,'kkt_signed_sum',[c['out'],temp(b,1),temp(b,1),temp(b,3),flip],c)
    b.jump('active',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('compare',short)
    c=checked_call(b,'kkt_copy_signed',[c['out'],temp(b,6),slot(b,c['j'])],c)
    c=checked_call(b,'limb_shift_left34',[c['out'],temp(b,6),b.const(H_SCALE)],c)
    relation=b.call('kkt_signed_compare',[c['out'],temp(b,1),temp(b,6)])
    c=b.guard(b.cmp('eq',relation,b.const(0,'u32')),20,c)
    b.jump('coordinates',[c['g'],c['out'],b.add(c['j'],b.const(1))])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()

def emit_fixed(b):
    c=b.fn('kkt_finite_word_gt',[('context','readbuf'),('left','u64'),('right','u64')],['trap'])
    lm=b.binary('bit.and',c['left'],b.const((1<<63)-1,'u64'))
    rm=b.binary('bit.and',c['right'],b.const((1<<63)-1,'u64'))
    ls=b.binary('int.shr.checked',c['left'],b.const(63,'u64'))
    rs=b.binary('int.shr.checked',c['right'],b.const(63,'u64'))
    bothzero=b.all(b.cmp('eq',lm,b.const(0,'u64')),b.cmp('eq',rm,b.const(0,'u64')))
    same=b.cmp('eq',ls,rs)
    samegt=selected(b,b.cmp('eq',ls,b.const(0,'u64')),
                    b.cmp('gt',c['left'],c['right']),b.cmp('lt',c['left'],c['right']))
    gt=selected(b,same,samegt,b.cmp('eq',ls,b.const(0,'u64')))
    b.ret(selected(b,bothzero,b.const(0,'u32'),selected(b,gt,b.const(1,'u32'),b.const(0,'u32'))));b.end()
    c=b.fn('kkt_check_fixed',[('g','readbuf'),('at','usize')],['read','trap'])
    w=b.load(c['g'],c['at'],8);u=b.load(c['g'],c['at'],16)
    qw=b.load(c['g'],c['at'],24);qu=b.load(c['g'],c['at'],32)
    gt=b.call('kkt_finite_word_gt',[c['g'],qw,qu]);lt=b.call('kkt_finite_word_gt',[c['g'],qu,qw])
    good=selected(b,b.cmp('lt',u,w),b.cmp('eq',gt,b.const(1,'u32')),b.cmp('eq',lt,b.const(0,'u32')))
    c=b.guard(good,20,c);b.ret(b.const(0,'u32'));b.end()

def emit_math(b):
    emit_prepare(b);emit_rounding(b);emit_rows(b);emit_stationarity(b);emit_fixed(b)

