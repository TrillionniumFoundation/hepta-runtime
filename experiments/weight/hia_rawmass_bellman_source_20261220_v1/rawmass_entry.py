"""One new buffer entry. COMPLETE is distinct from all-row acceptance."""
from limb_primitives66 import checked_call
from rawmass_layout import *
from rawmass_support import *

def emit_entry(b):
    c=b.fn(EXPORT,[('g','readbuf'),('expected','readbuf'),('out','mutbuf')],
        ['read','write','trap'])
    result=b.call('bellman_validate',list(c.values()))
    b.branch(b.cmp('eq',result,b.const(0,'u32')),
             'accepted_input',list(c.values()),'rejected_input',[result])
    c=b.block('rejected_input',[('result','u32')]);b.ret(c['result'])
    c=b.block('accepted_input',[('g','readbuf'),('expected','readbuf'),('out','mutbuf')])
    c['n']=b.cast(b.load(c['g'],b.const(24)),'usize')
    c['e']=b.cast(b.load(c['g'],b.const(32)),'usize')
    b.op('buffer.fill_range',[c['out'],b.const(0),output_size(b,c['n']),b.const(0,'u8')])
    for k,value in ((O_MAGIC,OUTPUT_MAGIC),(O_VERSION,1),(O_FIRST_REFUSED,NO_INDEX),
                    (O_GRID_SHIFT,GRID_SHIFT),(O_MAG_LIMBS,MAG_LIMBS)):
        put(b,c['out'],k,b.const(value,'u64'))
    put(b,c['out'],O_N,b.cast(c['n'],'u64'))
    put(b,c['out'],O_E,b.cast(c['e'],'u64'))
    put(b,c['out'],O_MODE,b.load(c['g'],b.const(16)))
    spec=[('g','readbuf'),('out','mutbuf'),('n','usize'),('i','usize')]
    b.jump('nodes',[c['g'],c['out'],c['n'],b.const(0)])
    c=b.block('nodes',spec)
    b.branch(b.cmp('lt',c['i'],c['n']),'body',list(c.values()),'done',[c['out']])
    c=b.block('body',spec)
    increment(b,c['out'],O_ATTEMPTED)
    c=checked_call(b,'bellman_evaluate_row',list(c.values()),c)
    increment(b,c['out'],O_COMPLETED)
    b.jump('nodes',[c['g'],c['out'],c['n'],b.add(c['i'],b.const(1))])
    c=b.block('done',[('out','mutbuf')])
    put(b,c['out'],O_DONE,b.const(1,'u64'))
    b.ret(b.const(0,'u32'));b.end()
