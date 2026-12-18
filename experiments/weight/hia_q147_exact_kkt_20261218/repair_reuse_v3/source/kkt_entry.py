"""One bounded proof entry; complete structural validation precedes all stores."""
from limb_primitives import checked_call, selected, store_word
from kkt_layout import *

def row_at(b, index): return b.add(b.const(COMMON_BYTES),b.mul(index,b.const(ROW_BYTES)))
def fixed_at(b, index): return b.add(b.const(COMMON_BYTES+ACTIVE_COUNT*ROW_BYTES),b.mul(index,b.const(FIXED_ROW_BYTES)))

def emit_entry(b):
    c=b.fn(EXPORT,[('g','readbuf'),('out','mutbuf')],['read','write','trap'])
    c['input_len']=b.op('buffer.len',[c['g']],'usize')
    c['output_len']=b.op('buffer.len',[c['out']],'usize')
    c=b.guard(b.all(b.cmp('ge',c['input_len'],b.const(HEADER_BYTES)),
                   b.cmp('le',c['input_len'],b.const(EXPORT_BOUND)),
                   b.cmp('eq',c['output_len'],b.const(OUTPUT_BYTES))),2,c)
    for name,index in [('magic',0),('version',1),('mode',2),('n64',3),('total',4),
                       ('start64',5),('dim',6),('features',7),('active',8),('width',9),
                       ('bits',10),('workspace',11),('fixed',12),('scale',13),('r0',14),('r1',15)]:
        c[name]=b.load(c['g'],b.const(index*8))
    constant_fields=[('magic',MAGIC),('version',1),('total',TOTAL_CONSTRAINTS),
        ('dim',DIM),('features',FEATURES),('active',ACTIVE_COUNT),('width',SIGNED_BYTES),
        ('bits',INPUT_BITS),('workspace',WORKSPACE_BYTES),('fixed',TOTAL_FIXED),
        ('scale',H_SCALE),('r0',0),('r1',0)]
    c=b.guard(b.all(*[b.cmp('eq',c[name],b.const(value,'u64')) for name,value in constant_fields]),1,c)
    c=b.guard(b.all(b.any(b.cmp('eq',c['mode'],b.const(1,'u64')),b.cmp('eq',c['mode'],b.const(2,'u64'))),
        b.cmp('ge',c['n64'],b.const(1,'u64')),b.cmp('le',c['n64'],b.const(MAX_BATCH_ROWS,'u64')),
        b.cmp('le',c['start64'],b.const(TOTAL_CONSTRAINTS,'u64'))),2,c)
    core=b.cmp('eq',c['mode'],b.const(1,'u64'))
    good_core=b.all(b.cmp('eq',c['n64'],b.const(ACTIVE_COUNT,'u64')),
        b.cmp('eq',c['start64'],b.const(0,'u64')),b.cmp('eq',c['input_len'],b.const(CORE_INPUT_BYTES)))
    expected=b.add(b.const(COMMON_BYTES),b.mul(b.cast(c['n64'],'usize'),b.const(ROW_BYTES)))
    good_batch=b.all(b.cmp('le',b.add(c['start64'],c['n64']),b.const(TOTAL_CONSTRAINTS,'u64')),
                    b.cmp('eq',c['input_len'],expected))
    c=b.guard(selected(b,core,good_core,good_batch),2,c)
    c=checked_call(b,'kkt_validate_common',[c['g']],c)
    short=[('g','readbuf'),('out','mutbuf'),('mode','u64'),('n','usize'),('start','usize')]
    rows=short+[('i','usize')]
    b.jump('validate_rows',[c['g'],c['out'],c['mode'],b.cast(c['n64'],'usize'),b.cast(c['start64'],'usize'),b.const(0)])
    c=b.block('validate_rows',rows)
    b.branch(b.cmp('lt',c['i'],c['n']),'validate_one',list(c.values()),
             'fixed_start',[c[k] for k,_ in short])
    c=b.block('validate_one',rows)
    core=b.cmp('eq',c['mode'],b.const(1,'u64'))
    safe_index=selected(b,core,c['i'],b.const(0))
    active_gid=b.load(c['g'],b.add(b.const(ACTIVE_IDS_AT),b.mul(safe_index,b.const(8))))
    gid=selected(b,core,active_gid,b.cast(b.add(c['start'],c['i']),'u64'))
    c=checked_call(b,'kkt_validate_row',[c['g'],row_at(b,c['i']),gid],c)
    b.jump('validate_rows',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('fixed_start',short)
    b.branch(b.cmp('eq',c['mode'],b.const(1,'u64')),'validate_fixed',list(c.values())+[b.const(0)],
             'all_valid',list(c.values()))
    c=b.block('validate_fixed',rows)
    b.branch(b.cmp('lt',c['i'],b.const(TOTAL_FIXED)),'validate_fixed_one',list(c.values()),
             'all_valid',[c[k] for k,_ in short])
    c=b.block('validate_fixed_one',rows)
    c=checked_call(b,'kkt_validate_fixed',[c['g'],fixed_at(b,c['i'])],c)
    b.jump('validate_fixed',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('all_valid',short)
    # This is the first write of any output byte on every accepted input path.
    b.op('buffer.fill',[c['out'],b.const(0,'u8')])
    c=checked_call(b,'kkt_prepare_delta',[c['g'],c['out']],c)
    b.branch(b.cmp('eq',c['mode'],b.const(1,'u64')),'core_checks',list(c.values()),
             'proof_rows',list(c.values())+[b.const(0)])
    c=b.block('core_checks',short)
    c=checked_call(b,'kkt_boxes_and_rounding',[c['g'],c['out']],c)
    c=checked_call(b,'kkt_stationarity',[c['g'],c['out']],c)
    b.jump('proof_rows',list(c.values())+[b.const(0)])
    c=b.block('proof_rows',rows)
    b.branch(b.cmp('lt',c['i'],c['n']),'proof_one',list(c.values()),
             'proof_fixed_start',[c[k] for k,_ in short])
    c=b.block('proof_one',rows)
    gid=b.load(c['g'],row_at(b,c['i']))
    tight=b.any(*[b.cmp('eq',gid,b.load(c['g'],b.const(ACTIVE_IDS_AT+i*8))) for i in range(ACTIVE_COUNT)])
    c=checked_call(b,'kkt_check_row',[c['g'],c['out'],row_at(b,c['i']),tight],c)
    b.jump('proof_rows',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('proof_fixed_start',short)
    b.branch(b.cmp('eq',c['mode'],b.const(1,'u64')),'proof_fixed',list(c.values())+[b.const(0)],
             'success',list(c.values()))
    c=b.block('proof_fixed',rows)
    b.branch(b.cmp('lt',c['i'],b.const(TOTAL_FIXED)),'proof_fixed_one',list(c.values()),
             'success',[c[k] for k,_ in short])
    c=b.block('proof_fixed_one',rows)
    c=checked_call(b,'kkt_check_fixed',[c['g'],fixed_at(b,c['i'])],c)
    b.jump('proof_fixed',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('success',short)
    b.op('buffer.fill_range',[c['out'],b.const(OUTPUT_HEADER_BYTES),b.const(WORKSPACE_BYTES),b.const(0,'u8')])
    core=b.cmp('eq',c['mode'],b.const(1,'u64'))
    values=[b.const(SUCCESS_MAGIC,'u64'),c['mode'],b.cast(c['n'],'u64'),b.cast(c['start'],'u64')]
    values += [selected(b,core,b.const(value,'u64'),b.const(0,'u64')) for value in (DIM,2*DIM,DIM,TOTAL_FIXED)]
    for index,value in enumerate(values):store_word(b,c['out'],b.const(index*8),value)
    b.ret(b.const(0,'u32'));b.end()

