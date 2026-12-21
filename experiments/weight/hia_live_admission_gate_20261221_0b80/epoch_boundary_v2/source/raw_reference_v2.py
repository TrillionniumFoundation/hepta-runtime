# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent expectations from original JSON; never consumes typed args or HIA."""
import re
import hashlib
from fractions import Fraction
from contract import U32,U64,COUNT_MAX,SCHEMAS,CORE,ABI,KINDS,KEYS,I_BITS,Q_BITS
def row(x):return x if isinstance(x,dict) else {}
def sha_ok(v):return isinstance(v,str) and re.fullmatch('[0-9a-f]{64}',v) is not None
def gen(v):
    if v is None:return 1,0
    if not isinstance(v,str) or re.fullmatch('0|[1-9][0-9]*',v) is None:return 3,0
    if len(v)>20 or int(v)>U64:return 2,0
    return 0,int(v)
def rat(v):
    if v is None:return 0,None
    if not isinstance(v,str) or len(v)>4096 or re.fullmatch('-?(0|[1-9][0-9]*)(/[1-9][0-9]*)?',v) is None:return 3,None
    try:q=Fraction(v)
    except (ValueError,ZeroDivisionError):return 3,None
    if str(q)!=v:return 3,None
    if abs(q.numerator)>U64 or q.denominator>U64:return 2,None
    return 1,q
def assess_raw(evidence,slot):
    e,s=row(evidence),row(slot)
    sub,n,sc,d=[row(e.get(k)) for k in ['subject','numerical','science','ndu']]
    laws=row(sc.get('laws'))
    ir=set(); qr=set()
    # The encoder always supplies the fixed wire version, same canonical record,
    # and zero reserved fields. Their on-wire enforcement is inspected separately.
    digest_values=[sub.get('candidate_sha256'),s.get('candidate_sha256'),
        n.get('candidate_sha256'),sc.get('candidate_sha256'),d.get('candidate_sha256'),
        sub.get('parent_sha256'),s.get('parent_sha256'),n.get('parent_sha256'),
        sc.get('parent_sha256'),sc.get('result_sha256'),
        n.get('scientific_result_sha256'),d.get('scientific_result_sha256')]
    epoch_ok=all(isinstance(v,str) and bool(v) for v in [e.get('epoch'),s.get('epoch')])
    if not all(sha_ok(v) for v in digest_values) or not epoch_ok:ir.add('DIGEST_REPRESENTATION')
    if not epoch_ok:ir.add('EPOCH_REPRESENTATION')
    eg,sg=gen(e.get('generation')),gen(s.get('generation'))
    if 2 in [eg[0],sg[0]]:ir.add('GENERATION_UNSUPPORTED')
    if any(x[0] in [1,3] for x in [eg,sg]):ir.add('GENERATION_INVALID')
    if eg[0]==sg[0]==0 and eg[1]!=sg[1]:ir.add('STALE_GENERATION')
    for obj,key,target,label in [
        (s,'candidate_sha256',sub.get('candidate_sha256'),'SLOT_CANDIDATE_MISMATCH'),
        (n,'candidate_sha256',sub.get('candidate_sha256'),'NUMERICAL_CANDIDATE_MISMATCH'),
        (sc,'candidate_sha256',sub.get('candidate_sha256'),'SCIENCE_CANDIDATE_MISMATCH'),
        (d,'candidate_sha256',sub.get('candidate_sha256'),'NDU_CANDIDATE_MISMATCH'),
        (s,'parent_sha256',sub.get('parent_sha256'),'SLOT_PARENT_MISMATCH'),
        (n,'parent_sha256',sub.get('parent_sha256'),'NUMERICAL_PARENT_MISMATCH'),
        (sc,'parent_sha256',sub.get('parent_sha256'),'SCIENCE_PARENT_MISMATCH'),
        (n,'scientific_result_sha256',sc.get('result_sha256'),'NUMERICAL_SCIENCE_MISMATCH'),
        (d,'scientific_result_sha256',sc.get('result_sha256'),'NDU_SCIENCE_MISMATCH')]:
        # Invalid digests are represented by zero limbs and already reject.
        a=obj.get(key) if sha_ok(obj.get(key)) else '0'*64
        b=target if sha_ok(target) else '0'*64
        if a!=b:ir.add(label)
    def epoch_bytes(value):
        return hashlib.sha256(value.encode('utf-8')).digest() if isinstance(value,str) and value else bytes(32)
    if epoch_bytes(e.get('epoch'))!=epoch_bytes(s.get('epoch')):ir.add('EPOCH_MISMATCH')
    wanted=[(e,'hepta.wsp.admission-evidence.v1'),(s,'hepta.wsp.review-slot.v1'),
            (n,'hepta.wsp.numerical-qualification.v1'),(sc,'hepta.wsp.scientific-quality.v1'),
            (d,'hepta.wsp.ndu-review.v1')]
    if any(obj.get('schema')!=schema for obj,schema in wanted):qr.add('SCHEMA')
    objects={'slot':slot,'evidence':evidence,'subject':e.get('subject'),
             'numerical':e.get('numerical'),'science':e.get('science'),'ndu':e.get('ndu'),
             'laws':sc.get('laws'),'independent':laws.get('independent'),'learned':laws.get('learned')}
    if any(not isinstance(objects[k],dict) or set(objects[k])!=set(keys) for k,keys in KEYS.items()):qr.add('SHAPE')
    if not isinstance(sub.get('kind'),str) or sub.get('kind') not in KINDS:qr.add('SUBJECT_KIND')
    for key,field,known,label in [
        ('accepted_core_schemas','core_schema',CORE,'CORE_SCHEMA_UNSUPPORTED'),
        ('accepted_abis','abi',ABI,'ENTRY_ABI_UNSUPPORTED')]:
        allowed=s.get(key)
        if not isinstance(allowed,list) or len(allowed)!=1:qr.add('SLOT_LIST_UNSUPPORTED')
        if (not isinstance(allowed,list) or len(allowed)!=1
            or not isinstance(allowed[0],str) or allowed[0] not in known
            or not isinstance(sub.get(field),str) or sub[field] not in known
            or sub[field]!=allowed[0]):qr.add(label)
    values={'worlds':sc.get('worlds'),'states':sc.get('states')}
    for law in ['independent','learned']:
        lr=row(laws.get(law))
        for k in ['negative_roots','positive_roots','zero_roots','negative_states','positive_states']:
            values[law+'_'+k]=lr.get(k)
    if any(type(x) is not int or not 0<=x<=U32 for x in values.values()):qr.add('COUNT_TYPE')
    if any(type(x) is int and 0<=x<=U32 and x>COUNT_MAX for x in values.values()):qr.add('COUNT_RANGE')
    valid={k:type(x) is int and 0<=x<=COUNT_MAX for k,x in values.items()}
    if valid['worlds'] and valid['states'] and (values['worlds']==0 or values['states']<values['worlds']):
        qr.add('WORLD_STATE_ACCOUNTING')
    for law in ['independent','learned']:
        prefix=law.upper(); ks=[law+'_'+x for x in ['negative_roots','positive_roots','zero_roots']]
        if valid['worlds'] and all(valid[k] for k in ks) and sum(values[k] for k in ks)!=values['worlds']:
            qr.add(prefix+'_ROOT_ACCOUNTING')
        ks=[law+'_'+x for x in ['negative_states','positive_states']]
        if valid['states'] and all(valid[k] for k in ks) and sum(values[k] for k in ks)>values['states']:
            qr.add(prefix+'_STATE_ACCOUNTING')
        if any(valid[law+'_'+x] and values[law+'_'+x]>0 for x in ['negative_roots','negative_states']):
            qr.add(prefix+'_REGRESSION')
        k=law+'_positive_roots'
        if valid[k] and values[k]==0:qr.add(prefix+'_NO_POSITIVE_ROOT')
        tag,q=rat(row(laws.get(law)).get('mean_root_delta_exact'))
        if tag==2:qr.add('RATIONAL_UNSUPPORTED')
        elif tag!=1:qr.add('RATIONAL_INVALID')
        elif q<=0:qr.add(prefix+'_NONPOSITIVE_MEAN')
    if n.get('passed') is not True:qr.add('NUMERICAL_FAILED')
    if n.get('native_execution_observed') is not True:qr.add('NATIVE_EXECUTION_UNOBSERVED')
    if sc.get('all_outcomes_retained') is not True:qr.add('OUTCOMES_INCOMPLETE')
    if d.get('pricing_complete') is not True:qr.add('NDU_UNPRICED')
    else:
        if not sha_ok(d.get('cost_receipt_sha256')):qr.add('NDU_COST_RECEIPT')
        tag,q=rat(d.get('net_gain_exact'))
        if tag==2:qr.add('RATIONAL_UNSUPPORTED')
        elif tag!=1:qr.add('RATIONAL_INVALID')
        elif q<=0:qr.add('NDU_NONPOSITIVE_NET_GAIN')
    if not sha_ok(n.get('result_sha256')) or not sha_ok(sc.get('protocol_sha256')):
        qr.add('AUXILIARY_DIGEST')
    return {'identity_mask':sum(I_BITS[x] for x in ir),
            'quality_mask':sum(Q_BITS[x] for x in qr),
            'identity_reasons':sorted(ir),'quality_reasons':sorted(qr),
            'eligible_for_review':not ir and not qr,
            'production_admission':False,'server_authority_granted':False}
