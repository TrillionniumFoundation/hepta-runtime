# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact JSON-to-u32 adapter. Authentication remains outside this conversion."""
import hashlib
import json
import re
from fractions import Fraction
from contract import (U32,U64,GROUPS,IDENTITY_FIELDS,QUALITY_FIELDS,SCHEMAS,
                      CORE,ABI,KINDS,KEYS,COUNTS,RATIONALS)
HEX = re.compile(r'[0-9a-f]{64}\Z')
DEC = re.compile(r'(0|[1-9][0-9]*)\Z')
RAT = re.compile(r'-?(0|[1-9][0-9]*)(/[1-9][0-9]*)?\Z')
def get(obj,key):
    return obj.get(key) if isinstance(obj,dict) else None
def enum(mapping,value):
    return mapping.get(value,0) if isinstance(value,str) else 0
def canonical_bytes(record):
    return (json.dumps(record,sort_keys=True,separators=(',',':'),
                       ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8')
def digest_words(value):
    valid = isinstance(value,str) and HEX.fullmatch(value) is not None
    b = bytes.fromhex(value) if valid else bytes(32)
    return [int.from_bytes(b[i:i+4],'little') for i in range(0,32,4)], bool(valid)
def epoch_digest(value):
    if not isinstance(value,str) or not value:
        return None
    return hashlib.sha256(value.encode('utf-8')).hexdigest()
def generation(value):
    length = len(value) if isinstance(value,str) and len(value) <= U32 else 0
    if value is None: return (0,0,length,1)
    if not isinstance(value,str) or DEC.fullmatch(value) is None:
        return (0,0,length,3)
    if len(value)>20: return (0,0,length,2)
    n=int(value)
    if n>U64: return (0,0,length,2)
    return (n & U32,n>>32,length,0)
def boolean(value):
    if value is None:return 0
    if value is False:return 1
    if value is True:return 2
    return 3
def count(value):
    if type(value) is bool:return (0,1)
    if type(value) is not int:return (0,2)
    if not 0<=value<=U32:return (0,3)
    return (value,0)
def rational(value):
    # Explicitly preserve the complete raw value outside this bounded wire.
    if value is None:return [0,0,0,0,0,0]
    if not isinstance(value,str) or len(value)>4096 or RAT.fullmatch(value) is None:
        return [3,0,0,0,0,0]
    try:q=Fraction(value)
    except (ValueError,ZeroDivisionError):return [3,0,0,0,0,0]
    if str(q)!=value:return [3,0,0,0,0,0]
    n,d=abs(q.numerator),q.denominator
    if n>U64 or d>U64:return [2,0,0,0,0,0]
    sign=0 if q==0 else (1 if q>0 else 2)
    return [1,sign,n & U32,n>>32,d & U32,d>>32]
def shape(row,keys):
    if not isinstance(row,dict):return 0,0
    present=sum(1<<i for i,k in enumerate(keys) if k in row)
    extra=len(set(row)-set(keys))
    if extra>U32:raise ValueError('unsupported object field count')
    return present,extra
def list_slot(row,key,mapping):
    value=get(row,key)
    if not isinstance(value,list):return U32,0
    if len(value)>U32:raise ValueError('unsupported list length')
    return len(value),enum(mapping,value[0]) if len(value)==1 else 0
def encode(evidence,slot):
    record={'evidence':evidence,'slot':slot}
    raw=canonical_bytes(record)
    record_sha=hashlib.sha256(raw).hexdigest()
    subject=get(evidence,'subject'); numerical=get(evidence,'numerical')
    science=get(evidence,'science'); ndu=get(evidence,'ndu')
    laws=get(science,'laws')
    rows={'slot':slot,'evidence':evidence,'subject':subject,'numerical':numerical,
          'science':science,'ndu':ndu,'laws':laws,
          'independent':get(laws,'independent'),'learned':get(laws,'learned')}
    values=[record_sha,get(subject,'candidate_sha256'),get(slot,'candidate_sha256'),
            get(numerical,'candidate_sha256'),get(science,'candidate_sha256'),
            get(ndu,'candidate_sha256'),get(subject,'parent_sha256'),
            get(slot,'parent_sha256'),get(numerical,'parent_sha256'),
            get(science,'parent_sha256'),epoch_digest(get(evidence,'epoch')),
            epoch_digest(get(slot,'epoch')),get(science,'result_sha256'),
            get(numerical,'scientific_result_sha256'),get(ndu,'scientific_result_sha256')]
    identity={}; tags=0
    for j,(name,value) in enumerate(zip(GROUPS,values)):
        words,valid=digest_words(value)
        identity.update({f'{name}_limb{i}':x for i,x in enumerate(words)})
        tags |= int(valid)<<(4+j)
    eg=generation(get(evidence,'generation')); sg=generation(get(slot,'generation'))
    identity.update(dict(zip(IDENTITY_FIELDS[120:],
        [eg[0],eg[1],sg[0],sg[1],eg[2],sg[2],1,tags|eg[3]|(sg[3]<<2)])))
    quality={'wire_version':1}; record_words,_=digest_words(record_sha)
    for name in ['identity_record_sha256','quality_record_sha256']:
        quality.update({f'{name}_limb{i}':x for i,x in enumerate(record_words)})
    for name in ['evidence','slot','numerical','science','ndu']:
        quality[name+'_schema_tag']=enum(SCHEMAS,get(rows[name],'schema'))
    quality['subject_kind_tag']=enum(KINDS,get(subject,'kind'))
    quality['candidate_core_tag']=enum(CORE,get(subject,'core_schema'))
    quality['candidate_abi_tag']=enum(ABI,get(subject,'abi'))
    quality['slot_core_list_length'],quality['slot_core_tag']=list_slot(slot,'accepted_core_schemas',CORE)
    quality['slot_abi_list_length'],quality['slot_abi_tag']=list_slot(slot,'accepted_abis',ABI)
    for name,keys in KEYS.items():
        quality[name+'_present_key_mask'],quality[name+'_unknown_key_count']=shape(rows[name],keys)
    count_values=[get(science,'worlds'),get(science,'states')]+[
        get(rows[law],field) for law in ['independent','learned']
        for field in ['negative_roots','positive_roots','zero_roots','negative_states','positive_states']]
    tags=0
    for i,(name,value) in enumerate(zip(COUNTS,count_values)):
        quality[name],tag=count(value);tags |= tag<<(2*i)
    quality['count_type_tags']=tags
    for name,value in [
        ('numerical_passed_tag',get(numerical,'passed')),
        ('native_execution_observed_tag',get(numerical,'native_execution_observed')),
        ('all_outcomes_retained_tag',get(science,'all_outcomes_retained')),
        ('pricing_complete_tag',get(ndu,'pricing_complete'))]:
        quality[name]=boolean(value)
    rv=[get(rows['independent'],'mean_root_delta_exact'),
        get(rows['learned'],'mean_root_delta_exact'),get(ndu,'net_gain_exact')]
    fields=['representation','sign','numerator_lo','numerator_hi','denominator_lo','denominator_hi']
    for name,value in zip(RATIONALS,rv):
        quality.update({name+'_'+f:x for f,x in zip(fields,rational(value))})
    cost=get(ndu,'cost_receipt_sha256');words,valid=digest_words(cost)
    quality['cost_receipt_representation']=0 if cost is None else (1 if valid else 2)
    quality.update({f'cost_receipt_sha256_limb{i}':x for i,x in enumerate(words)})
    aux=3
    for bit,name,value in [(2,'numerical_result_sha256',get(numerical,'result_sha256')),
                           (3,'science_protocol_sha256',get(science,'protocol_sha256'))]:
        words,valid=digest_words(value);aux |= int(valid)<<bit
        quality.update({f'{name}_limb{i}':x for i,x in enumerate(words)})
    quality['auxiliary_digest_representation_tags']=aux
    assert set(identity)==set(IDENTITY_FIELDS) and set(quality)==set(QUALITY_FIELDS)
    args=[[identity[n] for n in IDENTITY_FIELDS],[quality[n] for n in QUALITY_FIELDS]]
    assert all(type(x) is int and 0<=x<=U32 for a in args for x in a)
    return {'record_bytes_utf8':raw.decode('utf-8'),'record_sha256':record_sha,
            'identity':identity,'quality':quality,'arguments':args}
