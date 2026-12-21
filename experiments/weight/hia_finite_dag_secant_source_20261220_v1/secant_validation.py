"""Full immutable input validation; this function has no output buffer."""
from limb_primitives import selected,bit_as_word
from secant_support import *

def emit_validation(b):
    c=b.fn('secant_validate_graph',[('g','readbuf'),('expected','readbuf'),('out_len','usize')],['read','trap'])
    c['size']=b.op('buffer.len',[c['g']],'usize')
    elen=b.op('buffer.len',[c['expected']],'usize')
    c=b.guard(b.all(b.cmp('ge',c['size'],b.const(HEADER_BYTES)),
        b.cmp('le',c['size'],b.const(MAX_INPUT_BYTES)),
        b.cmp('eq',elen,b.const(HEADER_BYTES))),2,c)
    for k in range(16):c['h'+str(k)]=b.load(c['g'],b.const(8*k))
    fixed={0:MAGIC,1:1,4:NODE_BYTES,5:EDGE_BYTES,8:1,9:1,11:0,12:1,13:0,14:0,15:0}
    c=b.guard(b.all(*(b.cmp('eq',c['h'+str(k)],b.const(v,'u64')) for k,v in fixed.items())),1,c)
    c=b.guard(b.all(b.cmp('ge',c['h2'],b.const(1,'u64')),
        b.cmp('le',c['h2'],b.const(MAX_STATES,'u64')),
        b.cmp('le',c['h3'],b.const(MAX_EDGES,'u64')),
        b.cmp('le',c['h7'],c['h2']),b.cmp('eq',c['h10'],c['h2'])),2,c)
    c['n']=b.cast(c['h2'],'usize');c['e']=b.cast(c['h3'],'usize')
    needed=b.add(edge_base(b,c['n']),b.mul(c['e'],b.const(EDGE_BYTES)))
    outsize=output_size(b,c['n'],c['e'])
    c=b.guard(b.all(b.cmp('eq',c['size'],needed),b.cmp('eq',c['out_len'],outsize),
        b.cmp('eq',c['h6'],b.cast(outsize,'u64'))),2,c)
    for k in range(HEADER_BYTES//8):
        c=b.guard(b.cmp('eq',b.load(c['g'],b.const(8*k)),b.load(c['expected'],b.const(8*k))),3,c)
    short=[('g','readbuf'),('n','usize'),('e','usize'),('roots_required','u64')]
    vals=[c['g'],c['n'],c['e'],c['h7']]
    spec=short+[('i','usize'),('cursor','usize'),('roots','u64')]
    b.jump('nodes',vals+[b.const(0),b.const(0),b.const(0,'u64')])
    c=b.block('nodes',spec)
    b.branch(b.cmp('lt',c['i'],c['n']),'node',list(c.values()),'done',[c['cursor'],c['e'],c['roots'],c['roots_required']])
    c=b.block('node',spec)
    c['at']=node_at(b,c['i'])
    c['first']=b.cast(word(b,c['g'],c['at'],N_FIRST),'usize')
    c['degree']=b.cast(word(b,c['g'],c['at'],N_DEGREE),'usize')
    c['root']=word(b,c['g'],c['at'],N_ROOT)
    c=b.guard(b.all(
        b.cmp('eq',word(b,c['g'],c['at'],N_INDEX),b.cast(c['i'],'u64')),
        b.cmp('eq',word(b,c['g'],c['at'],N_RESERVED),b.const(0,'u64')),
        b.cmp('eq',c['first'],c['cursor']),
        b.cmp('le',c['degree'],c['e']),b.cmp('le',c['root'],b.const(2,'u64'))),5,c)
    c['end']=b.add(c['first'],c['degree'])
    c=b.guard(b.cmp('le',c['end'],c['e']),5,c)
    for k in (N_V0,N_V1,N_F0,N_Y0,N_YD):
        c=b.guard(finite(b,word(b,c['g'],c['at'],k)),4,c)
    c['roots']=b.add(c['roots'],bit_as_word(b,b.cmp('ne',c['root'],b.const(0,'u64'))))
    extras=[('at','usize'),('first','usize'),('degree','usize'),('end','usize')]
    es=spec+extras+[('k','usize'),('previous_child','usize'),('previous_y','u64')]
    b.jump('edges',[c[k] for k,_ in spec+extras]+[b.const(0),b.const(0),word(b,c['g'],c['at'],N_Y0)])
    c=b.block('edges',es)
    b.branch(b.cmp('lt',c['k'],c['degree']),'edge',list(c.values()),'node_done',list(c.values()))
    c=b.block('edge',es)
    c['ea']=edge_at(b,c['n'],b.add(c['first'],c['k']))
    childword=word(b,c['g'],c['ea'],E_CHILD)
    c=b.guard(b.all(b.cmp('gt',childword,b.cast(c['i'],'u64')),
        b.cmp('lt',childword,b.cast(c['n'],'u64')),
        b.cmp('eq',word(b,c['g'],c['ea'],E_ORDINAL),b.cast(c['k'],'u64'))),5,c)
    c['child']=b.cast(word(b,c['g'],c['ea'],E_CHILD),'usize')
    c=b.guard(b.any(b.cmp('eq',c['k'],b.const(0)),b.cmp('gt',c['child'],c['previous_child'])),5,c)
    c=b.guard(b.cmp('eq',word(b,c['g'],c['ea'],E_BEFORE),c['previous_y']),5,c)
    c=b.guard(b.all(finite(b,word(b,c['g'],c['ea'],E_BEFORE)),finite(b,word(b,c['g'],c['ea'],E_AFTER))),4,c)
    b.jump('edges',[c[k] for k,_ in spec+extras]+[b.add(c['k'],b.const(1)),c['child'],word(b,c['g'],c['ea'],E_AFTER)])
    c=b.block('node_done',es)
    c=b.guard(b.cmp('eq',c['previous_y'],word(b,c['g'],c['at'],N_YD)),5,c)
    b.jump('nodes',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1)),c['end'],c['roots']])
    c=b.block('done',[('cursor','usize'),('e','usize'),('roots','u64'),('required','u64')])
    c=b.guard(b.all(b.cmp('eq',c['cursor'],c['e']),b.cmp('eq',c['roots'],c['required'])),5,c)
    b.ret(b.const(0,'u32'));b.end()
