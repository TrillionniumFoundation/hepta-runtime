"""Reconstructed v2 signed integer generators; no HIA or fixture execution."""
from limb_primitives66 import checked_call,selected,bit_as_word,word_at,store_word
from rawmass_layout import MAG_BYTES,MAG_LIMBS,SIGNED_BYTES

def sign_at(b,at):return b.add(at,b.const(MAG_BYTES))

def emit_copy_and_sign(b):
    c=b.fn('bellman_copy_signed',[('mem','mutbuf'),('dst','usize'),('src','usize')],['read','write','trap'])
    c['sign']=b.load(c['mem'],sign_at(b,c['src']))
    c=checked_call(b,'limb_copy66',[c['mem'],c['dst'],c['src']],c)
    store_word(b,c['mem'],sign_at(b,c['dst']),c['sign']);b.ret(b.const(0,'u32'));b.end()
    c=b.fn('bellman_read_signed',[('g','readbuf'),('mem','mutbuf'),('dst','usize'),('src','usize')],['read','write','trap'])
    short=[(k,v.typ) for k,v in c.items()];spec=short+[('i','usize')]
    b.jump('loop',list(c.values())+[b.const(0)]);c=b.block('loop',spec)
    b.branch(b.cmp('lt',c['i'],b.const(67)),'body',list(c.values()),'done',[])
    c=b.block('body',spec);store_word(b,c['mem'],word_at(b,c['dst'],c['i']),b.load(c['g'],word_at(b,c['src'],c['i'])))
    b.jump('loop',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()
    c=b.fn('bellman_mag_zero',[('mem','mutbuf'),('at','usize')],['read','trap'])
    spec=[('mem','mutbuf'),('at','usize'),('i','usize')];b.jump('loop',list(c.values())+[b.const(0)])
    c=b.block('loop',spec);b.branch(b.cmp('lt',c['i'],b.const(MAG_LIMBS)),'body',list(c.values()),'zero',[])
    c=b.block('body',spec);z=b.cmp('eq',b.load(c['mem'],word_at(b,c['at'],c['i'])),b.const(0,'u64'))
    b.branch(z,'loop',[c['mem'],c['at'],b.add(c['i'],b.const(1))],'nonzero',[])
    b.block('zero',[]);b.ret(b.const(1,'u32'));b.block('nonzero',[]);b.ret(b.const(0,'u32'));b.end()
    c=b.fn('bellman_set_sign',[('mem','mutbuf'),('dst','usize'),('sign','u64')],['read','write','trap'])
    z=b.call('bellman_mag_zero',[c['mem'],c['dst']])
    store_word(b,c['mem'],sign_at(b,c['dst']),selected(b,b.cmp('eq',z,b.const(1,'u32')),b.const(0,'u64'),c['sign']))
    b.ret(b.const(0,'u32'));b.end()
    c=b.fn('bellman_signed_compare',[('mem','mutbuf'),('left','usize'),('right','usize')],['read','trap'])
    c['ls']=b.load(c['mem'],sign_at(b,c['left']));c['rs']=b.load(c['mem'],sign_at(b,c['right']))
    spec=[(k,v.typ) for k,v in c.items()]
    b.branch(b.cmp('eq',c['ls'],c['rs']),'same',list(c.values()),'different',[c['ls']])
    c=b.block('different',[('ls','u64')]);b.ret(selected(b,b.cmp('eq',c['ls'],b.const(1,'u64')),b.const(1,'u32'),b.const(2,'u32')))
    c=b.block('same',spec);rel=b.call('limb_compare66',[c['mem'],c['left'],c['right']])
    reverse=b.all(b.cmp('eq',c['ls'],b.const(1,'u64')),b.cmp('ne',rel,b.const(0,'u32')))
    b.ret(selected(b,reverse,b.binary('int.sub.wrap',b.const(3,'u32'),rel),rel));b.end()
    c=b.fn('bellman_signed_sum',[('mem','mutbuf'),('dst','usize'),('left','usize'),('right','usize'),('flip','u64')],['read','write','trap'])
    c['ls']=b.load(c['mem'],sign_at(b,c['left']));c['rs']=b.binary('bit.xor',b.load(c['mem'],sign_at(b,c['right'])),c['flip'])
    spec=[(k,v.typ) for k,v in c.items()]
    b.branch(b.cmp('eq',c['ls'],c['rs']),'same',list(c.values()),'opposite',list(c.values()))
    c=b.block('same',spec);c=checked_call(b,'limb_add66',[c['mem'],c['dst'],c['left'],c['right']],c)
    b.ret(b.call('bellman_set_sign',[c['mem'],c['dst'],c['ls']]))
    c=b.block('opposite',spec);rel=b.call('limb_compare66',[c['mem'],c['left'],c['right']]);small=b.cmp('eq',rel,b.const(1,'u32'))
    c['big']=selected(b,small,c['right'],c['left']);c['small']=selected(b,small,c['left'],c['right']);c['sign']=selected(b,small,c['rs'],c['ls'])
    c=checked_call(b,'limb_sub66',[c['mem'],c['dst'],c['big'],c['small']],c)
    b.ret(b.call('bellman_set_sign',[c['mem'],c['dst'],c['sign']]));b.end()
