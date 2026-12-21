"""Emit exact four-dyadic forcing and sign diagnostics; no data evaluation."""
from secant_support import *

def emit_nodes(b):
    short=[('g','readbuf'),('out','mutbuf'),('n','usize'),('e','usize'),('work','usize')]
    c=b.fn('secant_exact_nodes',short,['read','write','trap'])
    spec=short+[('i','usize')]
    b.jump('loop',list(c.values())+[b.const(0)])
    c=b.block('loop',spec)
    b.branch(b.cmp('lt',c['i'],c['n']),'node',list(c.values()),'done',[])
    c=b.block('node',spec);c['at']=node_at(b,c['i'])
    for slot_number,field in enumerate((N_Y0,N_V1,N_YD,N_V0)):
        c=checked_call(b,'secant_decode_f64',
            [c['out'],slot(b,c['work'],slot_number),word(b,c['g'],c['at'],field)],c)
    for left,right,flip in ((0,1,0),(4,2,1),(4,3,1)):
        c=checked_call(b,'kkt_signed_sum',
            [c['out'],slot(b,c['work'],4),slot(b,c['work'],left),
             slot(b,c['work'],right),b.const(flip,'u64')],c)
    c['forcing']=b.call('kkt_signed_compare',
        [c['out'],slot(b,c['work'],4),slot(b,c['work'],5)])
    c['delta']=b.call('secant_compare_f64_bits',
        [word(b,c['g'],c['at'],N_V1),word(b,c['g'],c['at'],N_V0)])
    neg=b.cmp('eq',c['forcing'],b.const(1,'u32'))
    setnode(b,c['out'],c['i'],0,bit_as_word(b,neg))
    setnode(b,c['out'],c['i'],1,b.cast(c['delta'],'u64'))
    setnode(b,c['out'],c['i'],2,b.cast(c['forcing'],'u64'))
    signs=[]
    for first,second in ((N_Y0,N_F0),(N_V0,N_F0),(N_V1,N_YD)):
        signs.append(b.cast(b.call('secant_compare_f64_bits',
            [word(b,c['g'],c['at'],first),word(b,c['g'],c['at'],second)]),'u64'))
    packed=b.binary('bit.or',signs[0],b.binary('int.shl.checked',signs[1],b.const(2,'u64')))
    packed=b.binary('bit.or',packed,b.binary('int.shl.checked',signs[2],b.const(4,'u64')))
    setnode(b,c['out'],c['i'],4,packed)
    increment(b,c['out'],O_NEG_FORCING,bit_as_word(b,neg))
    increment(b,c['out'],O_POS_FORCING,bit_as_word(b,b.cmp('eq',c['forcing'],b.const(2,'u32'))))
    mark_first_if(b,c['out'],c['i'],b.const(NO_INDEX),neg)
    increment(b,c['out'],O_N_DONE)
    b.jump('loop',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()
