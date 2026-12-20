"""Emit the bounded compiler entry; all input validation precedes output stores."""
from limb_primitives import checked_call, selected, store_word, bit_as_word
from common_layout import *
from common_validation import row_at, at_word, mask_bit
from common_math import out_get, out_put

def emit_entry(b):
    c=b.fn(EXPORT,[('g','readbuf'),('expected','readbuf'),('out','mutbuf')],
        ['read','write','trap'])
    c['input_len']=b.op('buffer.len',[c['g']],'usize')
    c['expected_len']=b.op('buffer.len',[c['expected']],'usize')
    c['output_len']=b.op('buffer.len',[c['out']],'usize')
    c=b.guard(b.all(b.cmp('ge',c['input_len'],b.const(HEADER_BYTES)),
        b.cmp('le',c['input_len'],b.const(MAX_INPUT_BYTES)),
        b.cmp('eq',c['expected_len'],b.const(EXPECTED_BINDING_BYTES)),
        b.cmp('eq',c['output_len'],b.const(OUTPUT_BYTES))),2,c)
    for name,index in [('magic',0),('version',1),('n64',2),('row_bytes',3),
        ('out_bytes',4),('flags',5),('binding_mode',6),('reserved',7)]:
        c[name]=b.load(c['g'],b.const(index*8))
    c=b.guard(b.all(
        b.cmp('eq',c['magic'],b.const(MAGIC,'u64')),
        b.cmp('eq',c['version'],b.const(1,'u64')),
        b.cmp('eq',c['row_bytes'],b.const(ROW_BYTES,'u64')),
        b.cmp('eq',c['out_bytes'],b.const(OUTPUT_BYTES,'u64')),
        b.cmp('eq',c['binding_mode'],b.const(1,'u64')),
        b.cmp('eq',c['reserved'],b.const(0,'u64'))),1,c)
    c=b.guard(b.all(b.cmp('le',c['n64'],b.const(MAX_STATES,'u64')),
        b.cmp('le',c['flags'],b.const(1,'u64'))),2,c)
    c['n']=b.cast(c['n64'],'usize')
    size=b.add(b.const(HEADER_BYTES),b.mul(c['n'],b.const(ROW_BYTES)))
    c=b.guard(b.cmp('eq',c['input_len'],size),2,c)
    # Expected header is independently owned by the frozen invocation.
    # This equality is not a hash computation or a provenance-authenticity proof.
    for word in range(HEADER_BYTES//8):
        c=b.guard(b.cmp('eq',b.load(c['g'],b.const(word*8)),
            b.load(c['expected'],b.const(word*8))),3,c)
    short=[('g','readbuf'),('out','mutbuf'),('n','usize'),('flags','u64')]
    rows=short+[('i','usize')]
    b.jump('validate_rows',[c[k] for k,_ in short]+[b.const(0)])
    c=b.block('validate_rows',rows)
    b.branch(b.cmp('lt',c['i'],c['n']),'validate_one',list(c.values()),
        'all_valid',[c[k] for k,_ in short])
    c=b.block('validate_one',rows)
    status=b.call('common_validate_row',[c['g'],row_at(b,c['i']),c['i']])
    b.branch(b.cmp('eq',status,b.const(0,'u32')),'validate_rows',
        [c[k] for k,_ in short]+[b.add(c['i'],b.const(1))],
        'invalid_row_result',[status])
    c=b.block('invalid_row_result',[('status','u32')]);b.ret(c['status'])
    c=b.block('all_valid',short)
    b.op('buffer.fill',[c['out'],b.const(0,'u8')])
    for field in (O_L_ROW,O_L_TARGET,O_L_COMPETITOR,O_U_ROW,O_U_TARGET,
        O_U_COMPETITOR,O_FIRST_FAILURE_ROW,O_FIRST_FAILURE_TARGET,O_FIRST_FAILURE_COMPETITOR):
        out_put(b,c['out'],field,b.const(NO_SOURCE,'u64'))
    out_put(b,c['out'],O_VERSION,b.const(1,'u64'))
    out_put(b,c['out'],O_STATES,b.cast(c['n'],'u64'))
    out_put(b,c['out'],O_FLAGS,c['flags'])
    out_put(b,c['out'],O_EXACT_DYADIC,b.const(1,'u64'))
    for word in range(HEADER_BYTES//8):
        out_put(b,c['out'],64+word,b.load(c['g'],b.const(word*8)))
    # A nonnegative domain is explicit; the default is a signed readout offset.
    out_put(b,c['out'],O_L_PRESENT,c['flags'])
    out_put(b,c['out'],O_L_KIND,selected(b,b.cmp('eq',c['flags'],b.const(1,'u64')),
        b.const(2,'u64'),b.const(0,'u64')))
    b.jump('states',[c[k] for k,_ in short]+[b.const(0)])
    c=b.block('states',rows)
    b.branch(b.cmp('lt',c['i'],c['n']),'state',list(c.values()),
        'finalize',[c[k] for k,_ in short])
    c=b.block('state',rows)
    at=row_at(b,c['i'])
    target=b.cast(b.load(c['g'],at_word(b,at,4)),'usize')
    mask=b.load(c['g'],at_word(b,at,3))
    legal=mask_bit(b,mask,target)
    b.branch(legal,'comparisons',list(c.values())+[b.const(0)],
        'invalid_target',list(c.values()))
    c=b.block('invalid_target',rows)
    c=checked_call(b,'common_note_failure',[c['g'],c['out'],c['i'],
        b.const(NO_SOURCE),b.const(2,'u64')],c)
    b.jump('states',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    comparisons=rows+[('j','usize')]
    c=b.block('comparisons',comparisons)
    b.branch(b.cmp('lt',c['j'],b.const(ACTIONS)),'comparison_select',list(c.values()),
        'next_state',[c[k] for k,_ in rows])
    c=b.block('comparison_select',comparisons)
    at=row_at(b,c['i'])
    target=b.cast(b.load(c['g'],at_word(b,at,4)),'usize')
    mask=b.load(c['g'],at_word(b,at,3))
    active=b.all(b.cmp('ne',c['j'],target),mask_bit(b,mask,c['j']))
    b.branch(active,'comparison',list(c.values()),'next_comparison',list(c.values()))
    c=b.block('comparison',comparisons)
    c=checked_call(b,'common_compile_comparison',[c['g'],c['out'],c['i'],c['j']],c)
    b.jump('next_comparison',[c[k] for k,_ in comparisons])
    c=b.block('next_comparison',comparisons)
    b.jump('comparisons',[c[k] for k,_ in rows]+[b.add(c['j'],b.const(1))])
    c=b.block('next_state',rows)
    b.jump('states',[c[k] for k,_ in short]+[b.add(c['i'],b.const(1))])
    c=b.block('finalize',short)
    c=b.guard(b.cmp('le',out_get(b,c['out'],O_COMPARISONS),
        b.const(MAX_COMPARISONS,'u64')),7,c)
    relation=b.call('kkt_signed_compare',[c['out'],b.const(slot(L_SLOT)),b.const(slot(U_SLOT))])
    both=b.all(b.cmp('eq',out_get(b,c['out'],O_L_PRESENT),b.const(1,'u64')),
        b.cmp('eq',out_get(b,c['out'],O_U_PRESENT),b.const(1,'u64')))
    strict=b.any(b.cmp('eq',out_get(b,c['out'],O_L_OPEN),b.const(1,'u64')),
        b.cmp('eq',out_get(b,c['out'],O_U_OPEN),b.const(1,'u64')))
    empty=b.all(both,b.any(b.cmp('eq',relation,b.const(2,'u32')),
        b.all(b.cmp('eq',relation,b.const(0,'u32')),strict)))
    out_put(b,c['out'],O_INTERVAL_EMPTY,bit_as_word(b,empty))
    feasible=b.all(b.cmp('eq',out_get(b,c['out'],O_INTERVAL_EMPTY),b.const(0,'u64')),
        b.cmp('eq',out_get(b,c['out'],O_INDEPENDENT_FAILURES),b.const(0,'u64')),
        b.cmp('eq',out_get(b,c['out'],O_INVALID_TARGETS),b.const(0,'u64')))
    out_put(b,c['out'],O_REAL_FEASIBLE,bit_as_word(b,feasible))
    c=checked_call(b,'common_report_f32',[c['out']],c)
    # Scratch is cleared. Endpoints, failure bitmap and provenance survive.
    b.op('buffer.fill_range',[c['out'],b.const(WORKSPACE_AT),b.const(WORKSPACE_BYTES),b.const(0,'u8')])
    out_put(b,c['out'],O_MAGIC,b.const(SUCCESS_MAGIC,'u64'))
    b.ret(b.const(0,'u32'));b.end()
