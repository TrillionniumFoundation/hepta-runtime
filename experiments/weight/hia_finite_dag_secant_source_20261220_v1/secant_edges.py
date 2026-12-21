"""Emit finite-pair secant signs; no division or cross multiplication."""
from secant_support import *

def emit_edges(b):
    short=[('g','readbuf'),('out','mutbuf'),('n','usize'),('e','usize')]
    c=b.fn('secant_edge_relations',short,['read','write','trap'])
    ns=short+[('i','usize')]
    b.jump('nodes',list(c.values())+[b.const(0)])
    c=b.block('nodes',ns)
    b.branch(b.cmp('lt',c['i'],c['n']),'node',list(c.values()),'done',[])
    c=b.block('node',ns)
    at=node_at(b,c['i'])
    first=b.cast(word(b,c['g'],at,N_FIRST),'usize')
    degree=b.cast(word(b,c['g'],at,N_DEGREE),'usize')
    es=ns+[('first','usize'),('degree','usize'),('j','usize')]
    b.jump('edges',list(c.values())+[first,degree,b.const(0)])
    c=b.block('edges',es)
    b.branch(b.cmp('lt',c['j'],c['degree']),'edge',list(c.values()),
             'nodes',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('edge',es)
    c['index']=b.add(c['first'],c['j'])
    c['ea']=edge_at(b,c['n'],c['index'])
    c['child']=b.cast(word(b,c['g'],c['ea'],E_CHILD),'usize')
    dv=nodeword(b,c['out'],c['child'],1)
    dy=b.cast(b.call('secant_compare_f64_bits',
        [word(b,c['g'],c['ea'],E_AFTER),word(b,c['g'],c['ea'],E_BEFORE)]),'u64')
    dvzero=b.cmp('eq',dv,b.const(0,'u64'))
    zerobad=b.all(dvzero,b.cmp('ne',dy,b.const(0,'u64')))
    signbad=b.all(b.cmp('ne',dv,b.const(0,'u64')),
        b.cmp('ne',dy,b.const(0,'u64')),b.cmp('ne',dv,dy))
    bad=b.any(zerobad,signbad)
    positive=b.all(b.cmp('ne',dv,b.const(0,'u64')),
        b.cmp('ne',dy,b.const(0,'u64')),b.cmp('eq',dv,dy))
    flags=b.binary('bit.or',bit_as_word(b,zerobad),
        b.mul(bit_as_word(b,signbad),b.const(2,'u64')))
    setedge(b,c['out'],c['n'],c['index'],0,flags)
    setedge(b,c['out'],c['n'],c['index'],1,bit_as_word(b,positive))
    old=nodeword(b,c['out'],c['i'],0)
    setnode(b,c['out'],c['i'],0,b.binary('bit.or',old,
        b.mul(bit_as_word(b,bad),b.const(2,'u64'))))
    increment(b,c['out'],O_BAD_SECANT,bit_as_word(b,bad))
    increment(b,c['out'],O_POS_EDGES,bit_as_word(b,positive))
    increment(b,c['out'],O_ZERO_DENOM,bit_as_word(b,dvzero))
    child_at=node_at(b,c['child'])
    word_change=b.all(dvzero,b.cmp('ne',word(b,c['g'],child_at,N_V0),
                                         word(b,c['g'],child_at,N_V1)))
    increment(b,c['out'],O_ZERO_WORD_CHANGE,bit_as_word(b,word_change))
    mark_first_if(b,c['out'],c['i'],c['index'],bad)
    increment(b,c['out'],O_E_DONE)
    b.jump('edges',[c[k] for k,_ in ns]+[c['first'],c['degree'],b.add(c['j'],b.const(1))])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()
