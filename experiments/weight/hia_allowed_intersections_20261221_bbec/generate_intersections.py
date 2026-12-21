"""Generate a bounded HIA integer kernel for finite-F32 allowed-set intersections.

Each family is independent. This kernel aggregates already projected intervals;
it does not calculate inverse projections, choose a joint edit, or estimate NDU.
The retained HIA Builder is supplied through --source at execution time.
"""

TARGET = 'hia_f32_allowed_intersections_v1'
MAGIC = 0x3149474741485057
OUT_MAGIC = 0x314f474741485057
HEADER = 128
FAMILIES = 147
MAX_STATES = 192  # All borrowed buffers remain below the existing 1 MiB ABI cap.
MAX_RANK = 2 * 0x7f7fffff
DOMAINS = FAMILIES * 16
OUTPUT_BYTES = 64 + FAMILIES * 32
CAP = HEADER + DOMAINS + MAX_STATES * FAMILIES * 32


def valid(b, lo, hi):
    empty = b.all(b.cmp('eq',lo,b.const(1,'u64')), b.cmp('eq',hi,b.const(0,'u64')))
    interval = b.all(b.cmp('le',lo,hi), b.cmp('le',hi,b.const(MAX_RANK,'u64')))
    return b.any(empty, interval)


def subset(b, lo, hi, base_lo, base_hi):
    empty = b.cmp('gt',lo,hi)
    within = b.all(b.cmp('le',base_lo,lo),b.cmp('le',hi,base_hi),b.cmp('le',base_lo,base_hi))
    return b.any(empty,within)


def at(b, index, base, stride):
    return b.add(b.const(base), b.mul(index,b.const(stride)))


def args(c, spec):
    return [c[k] for k,_ in spec]


def store(b, out, off, value):
    b.op('buffer.store.u64.le',[out,off,value])


def select(b, test, yes, no):
    return b.op('select',[test,yes,no],yes.typ)


def entry(b):
    c=b.fn(TARGET,[('g','readbuf'),('expected','readbuf'),('out','mutbuf')],['read','write','trap'])
    for key,buf in [('ilen','g'),('elen','expected'),('olen','out')]:
        c[key]=b.op('buffer.len',[c[buf]],'usize')
    c=b.guard(b.all(b.cmp('ge',c['ilen'],b.const(HEADER)),b.cmp('eq',c['elen'],b.const(HEADER)),
                    b.cmp('eq',c['olen'],b.const(OUTPUT_BYTES))),2,c)
    c['nword']=b.load(c['g'],b.const(16))
    tests=[b.cmp('eq',b.load(c['g'],b.const(off)),b.const(value,'u64'))
           for off,value in [(0,MAGIC),(8,1),(24,FAMILIES),(40,8),(48,0),(56,0)]]
    tests.append(b.cmp('ge',b.load(c['g'],b.const(32)),b.const(1,'u64')))
    c=b.guard(b.all(*tests),1,c)
    c=b.guard(b.all(b.cmp('ge',c['nword'],b.const(1,'u64')),
                    b.cmp('le',c['nword'],b.const(MAX_STATES,'u64'))),2,c)
    expected_size=b.add(b.const(HEADER+DOMAINS,'u64'),b.mul(c['nword'],b.const(FAMILIES*32,'u64')))
    c=b.guard(b.cmp('eq',b.cast(c['ilen'],'u64'),expected_size),2,c)
    binding=[('g','readbuf'),('expected','readbuf'),('out','mutbuf'),('n','usize'),('i','usize')]
    b.jump('binding',[c['g'],c['expected'],c['out'],b.cast(c['nword'],'usize'),b.const(0)])
    c=b.block('binding',binding)
    b.branch(b.cmp('lt',c['i'],b.const(HEADER//8)),'binding_word',args(c,binding),
             'validate_start',[c['g'],c['out'],c['n']])
    c=b.block('binding_word',binding); off=b.mul(c['i'],b.const(8))
    c=b.guard(b.cmp('eq',b.load(c['g'],off),b.load(c['expected'],off)),3,c)
    b.jump('binding',[c['g'],c['expected'],c['out'],c['n'],b.add(c['i'],b.const(1))])
    return c


def validation_and_aggregation(b):
    base=[('g','readbuf'),('out','mutbuf'),('n','usize')]
    families=base+[('i','usize')]
    states=families+[('dl','u64'),('du','u64'),('s','usize')]
    c=b.block('validate_start',base)
    b.jump('validate_family',args(c,base)+[b.const(0)])
    c=b.block('validate_family',families)
    b.branch(b.cmp('lt',c['i'],b.const(FAMILIES)),'domain',args(c,families),'all_valid',args(c,base))
    c=b.block('domain',families); off=at(b,c['i'],HEADER,16)
    c['dl']=b.load(c['g'],off); c['du']=b.load(c['g'],off,8)
    c=b.guard(valid(b,c['dl'],c['du']),4,c)
    b.jump('validate_state',args(c,states[:-1])+[b.const(0)])
    c=b.block('validate_state',states)
    b.branch(b.cmp('lt',c['s'],c['n']),'state_bounds',args(c,states),'family_done',args(c,families))
    c=b.block('state_bounds',states)
    index=b.add(b.mul(c['s'],b.const(FAMILIES)),c['i'])
    off=at(b,index,HEADER+DOMAINS,32)
    for key,shift in [('il',0),('iu',8),('ol',16),('ou',24)]: c[key]=b.load(c['g'],off,shift)
    tests=[valid(b,c['il'],c['iu']),valid(b,c['ol'],c['ou']),
           subset(b,c['il'],c['iu'],c['ol'],c['ou']),subset(b,c['ol'],c['ou'],c['dl'],c['du'])]
    c=b.guard(b.all(*tests),5,c)
    b.jump('validate_state',args(c,states[:-1])+[b.add(c['s'],b.const(1))])
    c=b.block('family_done',families)
    b.jump('validate_family',args(c,base)+[b.add(c['i'],b.const(1))])
    c=b.block('all_valid',base)
    for off,value in [(0,OUT_MAGIC),(8,1),(24,FAMILIES),(40,0),(48,0),(56,0)]:
        store(b,c['out'],b.const(off),b.const(value,'u64'))
    store(b,c['out'],b.const(16),b.cast(c['n'],'u64'))
    store(b,c['out'],b.const(32),b.load(c['g'],b.const(32)))
    b.jump('aggregate_family',args(c,base)+[b.const(0)])
    c=b.block('aggregate_family',families)
    b.branch(b.cmp('lt',c['i'],b.const(FAMILIES)),'aggregate_init',args(c,families),'success',[c['out']])
    c=b.block('aggregate_init',families); off=at(b,c['i'],HEADER,16)
    lo=b.load(c['g'],off); hi=b.load(c['g'],off,8)
    accum=families+[('s','usize'),('il','u64'),('iu','u64'),('ol','u64'),('ou','u64')]
    b.jump('aggregate_state',args(c,families)+[b.const(0),lo,hi,lo,hi])
    c=b.block('aggregate_state',accum)
    b.branch(b.cmp('lt',c['s'],c['n']),'intersect',args(c,accum),'emit_family',args(c,accum))
    c=b.block('intersect',accum)
    index=b.add(b.mul(c['s'],b.const(FAMILIES)),c['i']); off=at(b,index,HEADER+DOMAINS,32)
    updated=[]
    for key,shift,is_lower in [('il',0,True),('iu',8,False),('ol',16,True),('ou',24,False)]:
        value=b.load(c['g'],off,shift)
        updated.append(select(b,b.cmp('gt' if is_lower else 'lt',value,c[key]),value,c[key]))
    b.jump('aggregate_state',args(c,families)+[b.add(c['s'],b.const(1))]+updated)
    c=b.block('emit_family',accum); off=at(b,c['i'],64,32)
    for low,high,shift in [('il','iu',0),('ol','ou',16)]:
        empty=b.cmp('gt',c[low],c[high])
        lo=select(b,empty,b.const(1,'u64'),c[low]); hi=select(b,empty,b.const(0,'u64'),c[high])
        store(b,c['out'],b.add(off,b.const(shift)),lo)
        store(b,c['out'],b.add(off,b.const(shift+8)),hi)
    b.jump('aggregate_family',args(c,base)+[b.add(c['i'],b.const(1))])
    c=b.block('success',[('out','mutbuf')])
    store(b,c['out'],b.const(40),b.const(1,'u64'))
    b.ret(b.const(0,'u32'))


def source_text():
    from hia_builder import Builder
    b=Builder()
    b.lines[0]='hia-asm.v1 hepta.hia.program.fp64_words_research.v1 f32_allowed_intersections_v1'
    entry(b)
    validation_and_aggregation(b)
    b.end()
    return '\n'.join(b.lines)+'\n'
