"""Emit exact dyadic decoding, endpoint provenance and independent failures."""
from limb_primitives import checked_call, selected, store_word, bit_as_word
from common_layout import *
from common_validation import finite64, row_at, at_word

def out_at(b, word):
    return b.const(8 * word)

def out_get(b, out, word):
    return b.load(out,out_at(b,word))

def out_put(b, out, word, value):
    store_word(b,out,out_at(b,word),value)

def emit_decoders(b):
    for width in (64,32):
        name = 'common_decode_f' + str(width)
        c = b.fn(name,[('out','mutbuf'),('dst','usize'),('word','u64')],
            ['read','write','trap'])
        if width == 64:
            c = b.guard(finite64(b,c['word']),4,c)
        else:
            mag = b.binary('bit.and',c['word'],b.const(0x7fffffff,'u64'))
            c = b.guard(b.all(b.cmp('le',c['word'],b.const(0xffffffff,'u64')),
                b.cmp('le',mag,b.const(F32_MAX_MAG_WORD,'u64'))),4,c)
        c = checked_call(b,'f'+str(width)+'_magnitude34',
            [c['out'],c['dst'],c['word']],c)
        if width == 32:
            c = checked_call(b,'limb_shift_left34',[c['out'],c['dst'],b.const(925)],c)
        sign = b.binary('int.shr.checked',c['word'],b.const(width-1,'u64'))
        b.ret(b.call('kkt_set_sign',[c['out'],c['dst'],sign])); b.end()

def emit_failure(b):
    c = b.fn('common_note_failure',[('g','readbuf'),('out','mutbuf'),
        ('row','usize'),('competitor','usize'),('kind','u64')],['read','write','trap'])
    c = b.guard(b.all(b.cmp('lt',c['row'],b.const(MAX_STATES)),
        b.any(b.cmp('eq',c['kind'],b.const(1,'u64')),
            b.cmp('eq',c['kind'],b.const(2,'u64')))),2,c)
    illegal = b.cmp('eq',c['kind'],b.const(2,'u64'))
    c = b.guard(b.any(illegal,b.cmp('lt',c['competitor'],b.const(ACTIONS))),2,c)
    illegal = b.cmp('eq',c['kind'],b.const(2,'u64'))
    index = selected(b,illegal,b.const(6),c['competitor'])
    fmap = b.add(b.const(FAILMAP_AT),b.mul(c['row'],b.const(8)))
    bit = b.binary('int.shl.checked',b.const(1,'u64'),b.cast(index,'u64'))
    store_word(b,c['out'],fmap,b.binary('bit.or',b.load(c['out'],fmap),bit))
    count_at = selected(b,illegal,out_at(b,O_INVALID_TARGETS),out_at(b,O_INDEPENDENT_FAILURES))
    store_word(b,c['out'],count_at,b.add(b.load(c['out'],count_at),b.const(1,'u64')))
    spec=[(k,v.typ) for k,v in c.items()]
    first=b.cmp('eq',out_get(b,c['out'],O_FIRST_FAILURE_ROW),b.const(NO_SOURCE,'u64'))
    b.branch(first,'record',list(c.values()),'done',[])
    c=b.block('record',spec)
    at=row_at(b,c['row'])
    out_put(b,c['out'],O_FIRST_FAILURE_ROW,b.cast(c['row'],'u64'))
    out_put(b,c['out'],O_FIRST_FAILURE_TARGET,b.load(c['g'],at_word(b,at,4)))
    out_put(b,c['out'],O_FIRST_FAILURE_COMPETITOR,b.cast(c['competitor'],'u64'))
    out_put(b,c['out'],O_FIRST_FAILURE_KIND,c['kind'])
    out_put(b,c['out'],O_FIRST_FAILURE_ID_LO,b.load(c['g'],at_word(b,at,1)))
    out_put(b,c['out'],O_FIRST_FAILURE_ID_HI,b.load(c['g'],at_word(b,at,2)))
    b.jump('done',[])
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()

def emit_endpoints(b):
    for lower in (True,False):
        name='common_update_lower' if lower else 'common_update_upper'
        fields=(O_L_PRESENT,O_L_OPEN,O_L_ROW,O_L_TARGET,O_L_COMPETITOR,O_L_KIND,O_L_ID_LO,O_L_ID_HI) if lower else (
            O_U_PRESENT,O_U_OPEN,O_U_ROW,O_U_TARGET,O_U_COMPETITOR,O_U_KIND,O_U_ID_LO,O_U_ID_HI)
        present,opened,row,target,comp,kind,lo,hi=fields
        endpoint=slot(L_SLOT if lower else U_SLOT)
        c=b.fn(name,[('g','readbuf'),('out','mutbuf'),('row','usize'),
            ('competitor','usize'),('strict','bool')],['read','write','trap'])
        relation=b.call('kkt_signed_compare',[c['out'],b.const(slot(D_SLOT)),b.const(endpoint)])
        absent=b.cmp('eq',out_get(b,c['out'],present),b.const(0,'u64'))
        stronger=b.cmp('eq',relation,b.const(2 if lower else 1,'u32'))
        equal_stricter=b.all(b.cmp('eq',relation,b.const(0,'u32')),c['strict'],
            b.cmp('eq',out_get(b,c['out'],opened),b.const(0,'u64')))
        spec=[(k,v.typ) for k,v in c.items()]
        b.branch(b.any(absent,stronger,equal_stricter),'replace',list(c.values()),'done',[])
        c=b.block('replace',spec)
        c=checked_call(b,'kkt_copy_signed',[c['out'],b.const(endpoint),b.const(slot(D_SLOT))],c)
        at=row_at(b,c['row'])
        out_put(b,c['out'],present,b.const(1,'u64'))
        out_put(b,c['out'],opened,bit_as_word(b,c['strict']))
        out_put(b,c['out'],row,b.cast(c['row'],'u64'))
        out_put(b,c['out'],target,b.load(c['g'],at_word(b,at,4)))
        out_put(b,c['out'],comp,b.cast(c['competitor'],'u64'))
        out_put(b,c['out'],kind,b.const(1,'u64'))
        out_put(b,c['out'],lo,b.load(c['g'],at_word(b,at,1)))
        out_put(b,c['out'],hi,b.load(c['g'],at_word(b,at,2)))
        b.jump('done',[])
        b.block('done',[]);b.ret(b.const(0,'u32'));b.end()

def emit_comparison(b):
    c=b.fn('common_compile_comparison',[('g','readbuf'),('out','mutbuf'),
        ('row','usize'),('competitor','usize')],['read','write','trap'])
    c['at']=row_at(b,c['row'])
    c['target']=b.cast(b.load(c['g'],at_word(b,c['at'],4)),'usize')
    c['margin_word']=b.load(c['g'],b.add(at_word(b,c['at'],14),b.mul(c['competitor'],b.const(8))))
    ranks=b.load(c['g'],at_word(b,c['at'],5))
    rank_y=b.binary('bit.and',b.binary('int.shr.checked',ranks,
        b.cast(b.mul(c['target'],b.const(3)),'u64')),b.const(7,'u64'))
    rank_j=b.binary('bit.and',b.binary('int.shr.checked',ranks,
        b.cast(b.mul(c['competitor'],b.const(3)),'u64')),b.const(7,'u64'))
    margin_zero=b.cmp('eq',b.binary('bit.and',c['margin_word'],
        b.const(0x7fffffffffffffff,'u64')),b.const(0,'u64'))
    c['strict']=b.all(margin_zero,b.cmp('lt',rank_j,rank_y))
    yword=b.load(c['g'],b.add(at_word(b,c['at'],8),b.mul(c['target'],b.const(8))))
    c=checked_call(b,'common_decode_f64',[c['out'],b.const(slot(Y_SLOT)),yword],c)
    jword=b.load(c['g'],b.add(at_word(b,c['at'],8),b.mul(c['competitor'],b.const(8))))
    c=checked_call(b,'common_decode_f64',[c['out'],b.const(slot(J_SLOT)),jword],c)
    c=checked_call(b,'common_decode_f64',[c['out'],b.const(slot(M_SLOT)),c['margin_word']],c)
    c=checked_call(b,'kkt_signed_sum',[c['out'],b.const(slot(D_SLOT)),
        b.const(slot(Y_SLOT)),b.const(slot(J_SLOT)),b.const(1,'u64')],c)
    c=checked_call(b,'kkt_signed_sum',[c['out'],b.const(slot(D_SLOT)),
        b.const(slot(D_SLOT)),b.const(slot(M_SLOT)),b.const(1,'u64')],c)
    out_put(b,c['out'],O_COMPARISONS,b.add(out_get(b,c['out'],O_COMPARISONS),b.const(1,'u64')))
    yterm=b.cmp('ge',c['target'],b.const(4))
    jterm=b.cmp('ge',c['competitor'],b.const(4))
    same=b.any(b.all(yterm,jterm),b.all(b.cmp('lt',c['target'],b.const(4)),
        b.cmp('lt',c['competitor'],b.const(4))))
    spec=[(k,v.typ) for k,v in c.items()]
    b.branch(same,'independent',list(c.values()),'dependent',list(c.values()))
    c=b.block('independent',spec)
    relation=b.call('kkt_signed_compare',[c['out'],b.const(slot(D_SLOT)),b.const(slot(ZERO_SLOT))])
    zero_ok=b.all(b.cmp('eq',relation,b.const(0,'u32')),
        b.cmp('eq',bit_as_word(b,c['strict']),b.const(0,'u64')))
    good=b.any(b.cmp('eq',relation,b.const(2,'u32')),zero_ok)
    b.branch(good,'done',[],'failure',list(c.values()))
    c=b.block('failure',spec)
    b.ret(b.call('common_note_failure',[c['g'],c['out'],c['row'],c['competitor'],b.const(1,'u64')]))
    c=b.block('dependent',spec)
    b.branch(b.cmp('lt',c['target'],b.const(4)),'lower',list(c.values()),'upper',list(c.values()))
    c=b.block('lower',spec)
    sign=b.binary('bit.xor',b.load(c['out'],b.const(slot(D_SLOT)+MAG_BYTES)),b.const(1,'u64'))
    c=checked_call(b,'kkt_set_sign',[c['out'],b.const(slot(D_SLOT)),sign],c)
    b.ret(b.call('common_update_lower',[c['g'],c['out'],c['row'],c['competitor'],c['strict']]))
    c=b.block('upper',spec)
    b.ret(b.call('common_update_upper',[c['g'],c['out'],c['row'],c['competitor'],c['strict']]))
    b.block('done',[]);b.ret(b.const(0,'u32'));b.end()
