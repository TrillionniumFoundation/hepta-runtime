"""Reconstructed v2 complete read-only input guards."""
from limb_primitives import checked_call,selected,word_at
from kkt_layout import *

def emit_validation(b):
    c=b.fn('kkt_validate_signed',[('g','readbuf'),('at','usize'),('positive','bool')],['read','trap'])
    spec=[('g','readbuf'),('at','usize'),('positive','bool'),('i','usize'),('aggregate','u64')]
    b.jump('loop',list(c.values())+[b.const(0),b.const(0,'u64')]);c=b.block('loop',spec)
    b.branch(b.cmp('lt',c['i'],b.const(MAG_LIMBS)),'body',list(c.values()),'done',[c[k] for k in ('g','at','positive','aggregate')])
    c=b.block('body',spec);c['word']=b.load(c['g'],word_at(b,c['at'],c['i']))
    c=b.guard(b.any(b.cmp('lt',c['i'],b.const(25)),b.cmp('eq',c['word'],b.const(0,'u64'))),3,c)
    b.jump('loop',[c['g'],c['at'],c['positive'],b.add(c['i'],b.const(1)),b.binary('bit.or',c['aggregate'],c['word'])])
    c=b.block('done',[('g','readbuf'),('at','usize'),('positive','bool'),('aggregate','u64')])
    c['sign']=b.load(c['g'],b.add(c['at'],b.const(MAG_BYTES)))
    good=b.all(b.cmp('le',c['sign'],b.const(1,'u64')),
        b.any(b.cmp('ne',c['aggregate'],b.const(0,'u64')),b.cmp('eq',c['sign'],b.const(0,'u64'))),
        b.any(b.op('bool.not',[c['positive']],'bool'),b.all(b.cmp('ne',c['aggregate'],b.const(0,'u64')),b.cmp('eq',c['sign'],b.const(0,'u64')))))
    c=b.guard(good,3,c);b.ret(b.const(0,'u32'));b.end()
    c=b.fn('kkt_validate_h69',[('g','readbuf'),('word','u64')],['trap'])
    c['mag']=b.binary('bit.and',c['word'],b.const((1<<63)-1,'u64'))
    c=b.guard(b.cmp('le',c['mag'],b.const(0x3ff0000000000000,'u64')),4,c)
    b.branch(b.cmp('eq',c['mag'],b.const(0,'u64')),'success',[],'nonzero',list(c.values()))
    c=b.block('nonzero',[('g','readbuf'),('word','u64'),('mag','u64')]);c['exp']=b.binary('int.shr.checked',c['mag'],b.const(52,'u64'))
    c=b.guard(b.cmp('ge',c['exp'],b.const(954,'u64')),4,c)
    b.branch(b.cmp('ge',c['exp'],b.const(1006,'u64')),'success',[],'fraction_grid',list(c.values()))
    c=b.block('fraction_grid',[('g','readbuf'),('word','u64'),('mag','u64'),('exp','u64')])
    shift=b.binary('int.sub.wrap',b.const(1006,'u64'),c['exp'])
    mask=b.binary('int.sub.wrap',b.binary('int.shl.checked',b.const(1,'u64'),shift),b.const(1,'u64'))
    c=b.guard(b.cmp('eq',b.binary('bit.and',c['mag'],mask),b.const(0,'u64')),4,c);b.jump('success',[])
    b.block('success',[]);b.ret(b.const(0,'u32'));b.end()
    c=b.fn('kkt_validate_f32',[('g','readbuf'),('word','u64')],[])
    mag=b.binary('bit.and',c['word'],b.const(0x7fffffff,'u64'))
    c=b.guard(b.all(b.cmp('le',c['word'],b.const(0xffffffff,'u64')),b.cmp('le',mag,b.const(0x3f800000,'u64'))),5,c)
    b.ret(b.const(0,'u32'));b.end()
    emit_row_validation(b)

def emit_row_validation(b):
    c=b.fn('kkt_validate_row',[('g','readbuf'),('at','usize'),('gid','u64')],['read','trap'])
    c['mask']=b.load(c['g'],c['at'],8);c['w']=b.load(c['g'],c['at'],16);c['u']=b.load(c['g'],c['at'],24)
    edit=lambda a:b.all(b.cmp('ge',a,b.const(1,'u64')),b.cmp('le',a,b.const(3,'u64')))
    good=b.all(b.cmp('eq',b.load(c['g'],c['at']),c['gid']),b.cmp('gt',c['mask'],b.const(0,'u64')),b.cmp('lt',c['mask'],b.const(64,'u64')),
        b.cmp('lt',c['w'],b.const(6,'u64')),b.cmp('lt',c['u'],b.const(6,'u64')),b.cmp('ne',c['w'],c['u']),b.any(edit(c['w']),edit(c['u'])))
    c=b.guard(good,6,c)
    for name in ('w','u'):
        bit=b.binary('bit.and',b.binary('int.shr.checked',c['mask'],c[name]),b.const(1,'u64'))
        c=b.guard(b.cmp('eq',bit,b.const(1,'u64')),6,c)
    c=checked_call(b,'kkt_validate_signed',[c['g'],b.add(c['at'],b.const(ROW_RHS_AT)),b.const(False,'bool')],c)
    c=b.guard(b.cmp('eq',b.load(c['g'],c['at'],ROW_H_AT+48*8),b.const(0x3ff0000000000000,'u64')),4,c)
    short=[(k,v.typ) for k,v in c.items()];spec=short+[('j','usize')]
    b.jump('loop',list(c.values())+[b.const(0)]);c=b.block('loop',spec)
    b.branch(b.cmp('lt',c['j'],b.const(FEATURES)),'body',list(c.values()),'done',[])
    c=b.block('body',spec);word=b.load(c['g'],b.add(c['at'],b.add(b.const(ROW_H_AT),b.mul(c['j'],b.const(8)))))
    c=checked_call(b,'kkt_validate_h69',[c['g'],word],c)
    b.jump('loop',[c[k] for k,_ in short]+[b.add(c['j'],b.const(1))])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()
    c=b.fn('kkt_validate_fixed',[('g','readbuf'),('at','usize')],['read','trap'])
    c['mask']=b.load(c['g'],c['at']);c['w']=b.load(c['g'],c['at'],8);c['u']=b.load(c['g'],c['at'],16)
    fixed=lambda a:b.any(b.cmp('eq',a,b.const(0,'u64')),b.cmp('eq',a,b.const(4,'u64')),b.cmp('eq',a,b.const(5,'u64')))
    c=b.guard(b.all(b.cmp('gt',c['mask'],b.const(0,'u64')),b.cmp('lt',c['mask'],b.const(64,'u64')),fixed(c['w']),fixed(c['u']),b.cmp('ne',c['w'],c['u'])),6,c)
    for name,offset in [('w',24),('u',32)]:
        legal=b.binary('bit.and',b.binary('int.shr.checked',c['mask'],c[name]),b.const(1,'u64'));word=b.load(c['g'],c['at'],offset)
        finite=b.cmp('ne',b.binary('bit.and',word,b.const(0x7ff0000000000000,'u64')),b.const(0x7ff0000000000000,'u64'))
        c=b.guard(b.all(b.cmp('eq',legal,b.const(1,'u64')),finite),6,c)
    b.ret(b.const(0,'u32'));b.end()

def emit_common_validation(b):
    c=b.fn('kkt_validate_common',[('g','readbuf')],['read','trap'])
    c=checked_call(b,'kkt_validate_signed',[c['g'],b.const(D_AT),b.const(True,'bool')],c)
    good=b.all(b.cmp('eq',b.load(c['g'],b.const(D_AT)),b.const(0,'u64')),b.cmp('eq',b.load(c['g'],b.const(D_AT+8)),b.const(0,'u64')),
        b.cmp('eq',b.binary('bit.and',b.load(c['g'],b.const(D_AT+16)),b.const((1<<22)-1,'u64')),b.const(0,'u64')))
    c=b.guard(good,3,c);spec=[('g','readbuf'),('j','usize')];b.jump('q_loop',[c['g'],b.const(0)])
    c=b.block('q_loop',spec);b.branch(b.cmp('lt',c['j'],b.const(DIM)),'q_body',list(c.values()),'lambda_start',[c['g']])
    c=b.block('q_body',spec)
    c=checked_call(b,'kkt_validate_signed',[c['g'],b.add(b.const(Q_AT),b.mul(c['j'],b.const(SIGNED_BYTES))),b.const(False,'bool')],c)
    for offset in (BASE_WORDS_AT,CANDIDATE_WORDS_AT,LOWER_WORDS_AT,UPPER_WORDS_AT):
        word=b.load(c['g'],b.add(b.const(offset),b.mul(c['j'],b.const(8))))
        c=checked_call(b,'kkt_validate_f32',[c['g'],word],c)
    b.jump('q_loop',[c['g'],b.add(c['j'],b.const(1))])
    c=b.block('lambda_start',[('g','readbuf')]);b.jump('lambda_loop',[c['g'],b.const(0),b.const(0,'u64')])
    spec=[('g','readbuf'),('i','usize'),('previous','u64')];c=b.block('lambda_loop',spec)
    b.branch(b.cmp('lt',c['i'],b.const(ACTIVE_COUNT)),'lambda_body',list(c.values()),'done',[])
    c=b.block('lambda_body',spec);at=b.add(b.const(LAMBDA_AT),b.mul(c['i'],b.const(SIGNED_BYTES)))
    c=checked_call(b,'kkt_validate_signed',[c['g'],at,b.const(False,'bool')],c)
    at=b.add(b.const(LAMBDA_AT),b.mul(c['i'],b.const(SIGNED_BYTES)));c['gid']=b.load(c['g'],b.add(b.const(ACTIVE_IDS_AT),b.mul(c['i'],b.const(8))))
    good=b.all(b.cmp('eq',b.load(c['g'],b.add(at,b.const(MAG_BYTES))),b.const(0,'u64')),b.cmp('lt',c['gid'],b.const(TOTAL_CONSTRAINTS,'u64')),
        b.any(b.cmp('eq',c['i'],b.const(0)),b.cmp('gt',c['gid'],c['previous'])))
    c=b.guard(good,3,c);b.jump('lambda_loop',[c['g'],b.add(c['i'],b.const(1)),c['gid']])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()
