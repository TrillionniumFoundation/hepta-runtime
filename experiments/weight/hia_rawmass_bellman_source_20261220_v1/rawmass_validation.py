"""All input/DAG preflight before any output store."""
from limb_primitives66 import selected
from rawmass_layout import *
from rawmass_support import *

def emit_validate_node(b):
    c=b.fn('bellman_validate_node',[
        ('g','readbuf'),('n','usize'),('e','usize'),('i','usize'),('cursor','usize')],
        ['read','trap'])
    at=node_at(b,c['i'])
    for key,k in (('w',0),('reward',1),('a',2),('mask',3),('tick',4),('start',5),('count',6),('reserved',7)):
        c[key]=word(b,c['g'],at,k)
    c=b.guard(b.all(b.cmp('lt',c['a'],b.const(6,'u64')),
        b.cmp('le',c['tick'],b.const(6,'u64')),
        b.cmp('gt',c['mask'],b.const(0,'u64')),
        b.cmp('lt',c['mask'],b.const(64,'u64')),
        b.cmp('eq',c['reserved'],b.const(0,'u64'))),5,c)
    legal=b.binary('bit.and',b.binary('int.shr.checked',c['mask'],c['a']),b.const(1,'u64'))
    c=b.guard(b.cmp('eq',legal,b.const(1,'u64')),5,c)
    c=b.guard(b.all(finite(b,c['w']),finite(b,c['reward'])),4,c)
    c=b.guard(b.all(b.cmp('eq',c['start'],b.cast(c['cursor'],'u64')),
        b.cmp('le',c['cursor'],c['e']),b.cmp('le',c['count'],b.const(MAX_DEGREE,'u64'))),5,c)
    available=b.cast(b.binary('int.sub.wrap',c['e'],c['cursor']),'u64')
    c=b.guard(b.cmp('le',c['count'],available),5,c)
    keep=('g','n','e','i','cursor','w','reward','a','mask','tick','start','count','reserved')
    spec=[(k,c[k].typ) for k in keep]
    b.branch(terminal(b,c['a']),'terminal',[c[k] for k in keep],'continuation',[c[k] for k in keep])
    c=b.block('terminal',spec)
    c=b.guard(b.cmp('eq',c['count'],b.const(0,'u64')),5,c)
    b.ret(b.const(0,'u32'))
    c=b.block('continuation',spec)
    c=b.guard(b.all(b.cmp('gt',c['count'],b.const(0,'u64')),
                   b.cmp('eq',c['reward'],b.const(0,'u64'))),5,c)
    loop=[(k,c[k].typ) for k in ('g','n','e','i','cursor','tick','count')]+[('j','usize'),('seen','bool')]
    b.jump('edges',[c[k] for k in ('g','n','e','i','cursor','tick','count')]+[b.const(0),b.const(False,'bool')])
    c=b.block('edges',loop)
    b.branch(b.cmp('lt',c['j'],b.cast(c['count'],'usize')),
             'edge_body',list(c.values()),'edge_done',[c['seen']])
    c=b.block('edge_body',loop)
    edge=edge_at(b,c['n'],b.add(c['cursor'],c['j']))
    c['mass']=word(b,c['g'],edge,0)
    c['fee']=word(b,c['g'],edge,1)
    c['child']=b.cast(word(b,c['g'],edge,2),'usize')
    c=b.guard(b.all(finite(b,c['mass']),finite(b,c['fee']),
                   nonnegative(b,c['mass']),nonnegative(b,c['fee'])),4,c)
    c=b.guard(b.all(b.cmp('gt',c['child'],c['i']),b.cmp('lt',c['child'],c['n'])),5,c)
    child_tick=word(b,c['g'],node_at(b,c['child']),4)
    c=b.guard(b.cmp('eq',child_tick,b.add(c['tick'],b.const(1,'u64'))),5,c)
    seen=b.any(c['seen'],positive(b,c['mass']))
    b.jump('edges',[c[k] for k in ('g','n','e','i','cursor','tick','count')]+[b.add(c['j'],b.const(1)),seen])
    c=b.block('edge_done',[('seen','bool')]);c=b.guard(c['seen'],5,c)
    b.ret(b.const(0,'u32'));b.end()

def emit_validate(b):
    emit_validate_node(b)
    c=b.fn('bellman_validate',[
        ('g','readbuf'),('expected','readbuf'),('out','mutbuf')],['read','trap'])
    glen=b.op('buffer.len',[c['g']],'usize')
    hlen=b.op('buffer.len',[c['expected']],'usize')
    c=b.guard(b.all(b.cmp('ge',glen,b.const(HEADER_BYTES)),
                   b.cmp('eq',hlen,b.const(HEADER_BYTES))),2,c)
    c['n']=b.cast(b.load(c['g'],b.const(24)),'usize')
    c['e']=b.cast(b.load(c['g'],b.const(32)),'usize')
    c=b.guard(b.all(b.cmp('gt',c['n'],b.const(0)),b.cmp('le',c['n'],b.const(MAX_N)),
                   b.cmp('le',c['e'],b.const(MAX_EDGES))),2,c)
    fixed=((0,MAGIC),(1,1),(5,NODE_BYTES),(6,EDGE_BYTES),(7,GRID_SHIFT),
           (8,MAG_LIMBS),(9,MAX_DEGREE),(10,6),(11,HEADER_BYTES),(14,0),(15,0))
    tests=[b.cmp('eq',b.load(c['g'],b.const(8*k)),b.const(value,'u64')) for k,value in fixed]
    mode=b.load(c['g'],b.const(16))
    tests.append(b.any(b.cmp('eq',mode,b.const(MODE_LOWER,'u64')),
                      b.cmp('eq',mode,b.const(MODE_UPPER,'u64'))))
    tests.append(b.cmp('eq',b.load(c['g'],b.const(96)),b.cast(edge_base(b,c['n']),'u64')))
    tests.append(b.cmp('eq',b.load(c['g'],b.const(104)),b.cast(output_size(b,c['n']),'u64')))
    c=b.guard(b.all(*tests),1,c)
    required=b.add(edge_base(b,c['n']),b.mul(c['e'],b.const(EDGE_BYTES)))
    c=b.guard(b.all(b.cmp('eq',b.op('buffer.len',[c['g']],'usize'),required),
                   b.cmp('eq',b.op('buffer.len',[c['out']],'usize'),output_size(b,c['n']))),2,c)
    short=[(k,v.typ) for k,v in c.items()]
    b.jump('header',list(c.values())+[b.const(0)])
    c=b.block('header',short+[('j','usize')])
    b.branch(b.cmp('lt',c['j'],b.const(HEADER_BYTES//8)),
             'header_word',list(c.values()),'node_start',[c[k] for k,_ in short])
    c=b.block('header_word',short+[('j','usize')])
    at=b.mul(c['j'],b.const(8))
    c=b.guard(b.cmp('eq',b.load(c['g'],at),b.load(c['expected'],at)),3,c)
    b.jump('header',[c[k] for k,_ in short]+[b.add(c['j'],b.const(1))])
    c=b.block('node_start',short)
    loop=[('g','readbuf'),('n','usize'),('e','usize'),('i','usize'),('cursor','usize')]
    b.jump('nodes',[c['g'],c['n'],c['e'],b.const(0),b.const(0)])
    c=b.block('nodes',loop)
    b.branch(b.cmp('lt',c['i'],c['n']),'node_body',list(c.values()),'nodes_done',[c['cursor'],c['e']])
    c=b.block('node_body',loop)
    result=b.call('bellman_validate_node',list(c.values()))
    b.branch(b.cmp('eq',result,b.const(0,'u32')),'node_next',list(c.values()),'node_error',[result])
    c=b.block('node_error',[('result','u32')]);b.ret(c['result'])
    c=b.block('node_next',loop)
    count=b.cast(word(b,c['g'],node_at(b,c['i']),6),'usize')
    b.jump('nodes',[c['g'],c['n'],c['e'],b.add(c['i'],b.const(1)),b.add(c['cursor'],count)])
    c=b.block('nodes_done',[('cursor','usize'),('e','usize')])
    c=b.guard(b.cmp('eq',c['cursor'],c['e']),5,c)
    b.ret(b.const(0,'u32'));b.end()
