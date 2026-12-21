"""Only admitted buffer target; helpers are not public invocation contracts."""
from secant_support import *

def emit_entry(b):
    c=b.fn(EXPORT,[('g','readbuf'),('expected','readbuf'),('out','mutbuf')],['read','write','trap'])
    c['out_len']=b.op('buffer.len',[c['out']],'usize')
    result=b.call('secant_validate_graph',[c['g'],c['expected'],c['out_len']])
    c['status']=result
    spec=[(k,v.typ) for k,v in c.items()]
    b.branch(b.cmp('eq',result,b.const(0,'u32')),'valid',list(c.values()),'refused',[result])
    d=b.block('refused',[('status','u32')]);b.ret(d['status'])
    c=b.block('valid',spec)
    c['n']=b.cast(b.load(c['g'],b.const(16)),'usize')
    c['e']=b.cast(b.load(c['g'],b.const(24)),'usize')
    c['work']=work_at(b,c['n'],c['e'])
    b.op('buffer.fill_range',[c['out'],b.const(0),c['out_len'],b.const(0,'u8')])
    for k,value in ((O_VERSION,b.const(1,'u64')),(O_N,b.cast(c['n'],'u64')),
                    (O_E,b.cast(c['e'],'u64')),(O_LIMBS,b.const(MAG_LIMBS,'u64')),
                    (O_FIRST_NODE,b.const(NO_INDEX,'u64')),(O_FIRST_EDGE,b.const(NO_INDEX,'u64'))):
        put(b,c['out'],k,value)
    for k in range(HEADER_BYTES//8):
        store_word(b,c['out'],b.const(256+8*k),b.load(c['g'],b.const(8*k)))
    c=checked_call(b,'secant_exact_nodes',[c['g'],c['out'],c['n'],c['e'],c['work']],c)
    c=checked_call(b,'secant_edge_relations',[c['g'],c['out'],c['n'],c['e']],c)
    c=checked_call(b,'secant_backward_signs',[c['g'],c['out'],c['n'],c['e']],c)
    passed=b.all(*(b.cmp('eq',get(b,c['out'],k),b.const(0,'u64'))
                   for k in (O_NEG_FORCING,O_BAD_SECANT,O_DELTA_FAILURE,O_STRICT_FAILURE)))
    put(b,c['out'],O_PAIR_PASSED,bit_as_word(b,passed))
    b.op('buffer.fill_range',[c['out'],c['work'],b.const(WORKSPACE_BYTES),b.const(0,'u8')])
    put(b,c['out'],O_MAGIC,b.const(DONE_MAGIC,'u64'))
    b.ret(b.const(0,'u32'));b.end()
