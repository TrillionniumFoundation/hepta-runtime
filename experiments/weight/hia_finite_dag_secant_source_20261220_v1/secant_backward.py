"""Emit reverse topological strictness and complete pair consistency."""
from secant_support import *

def emit_backward(b):
    short=[('g','readbuf'),('out','mutbuf'),('n','usize'),('e','usize')]
    c=b.fn('secant_backward_signs',short,['read','write','trap'])
    loop=short+[('cursor','usize')]
    b.jump('nodes',list(c.values())+[c['n']])
    c=b.block('nodes',loop)
    b.branch(b.cmp('eq',c['cursor'],b.const(0)),'done',[],'node',list(c.values()))
    c=b.block('node',loop)
    i=b.binary('int.sub.wrap',c['cursor'],b.const(1));at=node_at(b,i)
    first=b.cast(word(b,c['g'],at,N_FIRST),'usize')
    degree=b.cast(word(b,c['g'],at,N_DEGREE),'usize')
    reach=b.cmp('eq',nodeword(b,c['out'],i,2),b.const(2,'u64'))
    es=short+[('i','usize'),('first','usize'),('degree','usize'),('j','usize'),('reach','bool')]
    b.jump('edges',[c[k] for k,_ in short]+[i,first,degree,b.const(0),reach])
    c=b.block('edges',es)
    b.branch(b.cmp('lt',c['j'],c['degree']),'edge',list(c.values()),'publish',list(c.values()))
    c=b.block('edge',es)
    edge=b.add(c['first'],c['j']);at=edge_at(b,c['n'],edge)
    child=b.cast(word(b,c['g'],at,E_CHILD),'usize')
    through=b.all(b.cmp('eq',edgeword(b,c['out'],c['n'],edge,1),b.const(1,'u64')),
                  b.cmp('eq',nodeword(b,c['out'],child,3),b.const(1,'u64')))
    reach=b.any(c['reach'],through)
    b.jump('edges',[c[k] for k,_ in short]+[c['i'],c['first'],c['degree'],
                 b.add(c['j'],b.const(1)),reach])
    c=b.block('publish',es)
    delta=nodeword(b,c['out'],c['i'],1)
    bad=b.any(b.cmp('eq',delta,b.const(1,'u64')),
        b.cmp('ne',bit_as_word(b,c['reach']),bit_as_word(b,b.cmp('eq',delta,b.const(2,'u64')))))
    root=word(b,c['g'],node_at(b,c['i']),N_ROOT)
    strict=b.cmp('eq',root,b.const(2,'u64'))
    strict_ok=b.all(c['reach'],b.cmp('eq',delta,b.const(2,'u64')))
    strict_bad=b.all(strict,b.cmp('eq',bit_as_word(b,strict_ok),b.const(0,'u64')))
    flags=nodeword(b,c['out'],c['i'],0)
    flags=b.binary('bit.or',flags,b.mul(bit_as_word(b,bad),b.const(4,'u64')))
    flags=b.binary('bit.or',flags,b.mul(bit_as_word(b,strict_bad),b.const(8,'u64')))
    setnode(b,c['out'],c['i'],0,flags)
    setnode(b,c['out'],c['i'],3,bit_as_word(b,c['reach']))
    increment(b,c['out'],O_DELTA_FAILURE,bit_as_word(b,bad))
    increment(b,c['out'],O_STRICT_FAILURE,bit_as_word(b,strict_bad))
    increment(b,c['out'],O_ROOTS,bit_as_word(b,b.cmp('ne',root,b.const(0,'u64'))))
    increment(b,c['out'],O_STRICT_ROOTS,bit_as_word(b,strict))
    increment(b,c['out'],O_STRICT_OK,bit_as_word(b,b.all(strict,strict_ok)))
    mark_first_if(b,c['out'],c['i'],b.const(NO_INDEX),b.any(bad,strict_bad))
    b.jump('nodes',[c[k] for k,_ in short]+[c['i']])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()
