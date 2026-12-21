# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Emit only published v8 scalar integer/bool ops; no host implementation fallback."""
import json
from contract import (U32,COUNT_MAX,GROUPS,IDENTITY_FIELDS,QUALITY_FIELDS,
                      KEYS,COUNTS,I_BITS,Q_BITS)
class Builder:
    def __init__(self,name,fields,bits):
        self.name,self.fields,self.bits=name,fields,bits
        self.lines=[];self.counter=0;self.cache={};self.errors={}
        self.zero=self.const(0);self.true=self.cmp('eq',self.zero,self.zero)
        self.false=self.op('bool','bool.not',self.true)
    def op(self,typ,opcode,*args,attrs=None):
        self.counter+=1;v='v'+str(self.counter)
        line=f'  {v}:{typ} = {opcode}('+','.join(args)+')'
        if attrs is not None:line+=' '+json.dumps(attrs,separators=(',',':'))
        self.lines.append(line);return v
    def const(self,n,typ='u32'):
        key=(typ,n)
        if key not in self.cache:self.cache[key]=self.op(typ,'const',attrs={'value':n})
        return self.cache[key]
    def cmp(self,which,a,b):return self.op('bool','compare.'+which,a,b)
    def no(self,x):return self.op('bool','bool.not',x)
    def all(self,*xs):
        if not xs:return self.true
        v=xs[0]
        for x in xs[1:]:v=self.op('bool','bool.and',v,x)
        return v
    def any(self,*xs):
        if not xs:return self.false
        v=xs[0]
        for x in xs[1:]:v=self.op('bool','bool.or',v,x)
        return v
    def sel(self,cond,a,b,typ='u32'):return self.op(typ,'select',cond,a,b)
    def bits_of(self,x,mask):return self.op('u32','bit.and',x,self.const(mask))
    def eqn(self,x,n):return self.cmp('eq',x,self.const(n))
    def nen(self,x,n):return self.cmp('ne',x,self.const(n))
    def cast64(self,x):return self.op('u64','int.cast',x,attrs={'mode':'wrap'})
    def u64(self,lo,hi):
        l,h=self.cast64(lo),self.cast64(hi)
        h=self.op('u64','int.mul.wrap',h,self.const(1<<32,'u64'))
        return self.op('u64','bit.or',l,h)
    def hash_eq(self,a,b):
        return self.all(*[self.cmp('eq',f'{a}_limb{i}',f'{b}_limb{i}') for i in range(8)])
    def fail(self,name,condition):self.errors.setdefault(name,[]).append(condition)
    def finish(self):
        result=self.zero
        for name,bit in self.bits.items():
            if name not in self.errors:continue
            cond=self.any(*self.errors[name])
            word=self.sel(cond,self.const(bit),self.zero)
            result=self.op('u32','bit.or',result,word)
        params=','.join(x+':u32' for x in self.fields)
        return ('fn '+self.name+'('+params+') -> (u32) effects() entry(entry)\n'
                +'block entry('+params+')\n'+'\n'.join(self.lines)
                +'\n  ret('+result+')\nend\n')
def identity():
    b=Builder('wsp_identity_gate_v1',IDENTITY_FIELDS,I_BITS)
    b.fail('WIRE_VERSION',b.nen('wire_version',1))
    flags='representation_tags'
    b.fail('RECORD_REPRESENTATION',b.nen(b.bits_of(flags,1<<4),1<<4))
    remainder=((1<<15)-1)<<4 ^ (1<<4)
    b.fail('DIGEST_REPRESENTATION',b.nen(b.bits_of(flags,remainder),remainder))
    epoch_mask=(1<<14)|(1<<15)
    b.fail('EPOCH_REPRESENTATION',b.nen(b.bits_of(flags,epoch_mask),epoch_mask))
    b.fail('RESERVED_TAG_BITS',b.nen(b.bits_of(flags,U32 ^ ((1<<19)-1)),0))
    eg=b.u64('evidence_generation_lo','evidence_generation_hi')
    sg=b.u64('slot_generation_lo','slot_generation_hi')
    et,st=b.bits_of(flags,3),b.bits_of(flags,12)
    b.fail('GENERATION_UNSUPPORTED',b.any(b.eqn(et,2),b.eqn(st,8)))
    b.fail('GENERATION_INVALID',b.any(b.eqn(et,1),b.eqn(et,3),b.eqn(st,4),b.eqn(st,12)))
    for name,value,tag in [('evidence',eg,et),('slot',sg,st)]:
        valid=b.eqn(tag,0)
        b.fail('GENERATION_INVALID',b.all(b.no(valid),b.cmp('ne',value,b.const(0,'u64'))))
        digits=b.const(1)
        # No 10**20 constant or overflow: the largest threshold is 10**19.
        for k in range(1,20):
            digits=b.sel(b.cmp('ge',value,b.const(10**k,'u64')),b.const(k+1),digits)
        b.fail('GENERATION_NONCANONICAL',
               b.all(valid,b.cmp('ne',name+'_generation_decimal_length',digits)))
    b.fail('STALE_GENERATION',b.all(b.eqn(et,0),b.eqn(st,0),b.cmp('ne',eg,sg)))
    for a,c,label in [
        ('subject_candidate_sha256','slot_candidate_sha256','SLOT_CANDIDATE_MISMATCH'),
        ('subject_candidate_sha256','numerical_candidate_sha256','NUMERICAL_CANDIDATE_MISMATCH'),
        ('subject_candidate_sha256','science_candidate_sha256','SCIENCE_CANDIDATE_MISMATCH'),
        ('subject_candidate_sha256','ndu_candidate_sha256','NDU_CANDIDATE_MISMATCH'),
        ('subject_parent_sha256','slot_parent_sha256','SLOT_PARENT_MISMATCH'),
        ('subject_parent_sha256','numerical_parent_sha256','NUMERICAL_PARENT_MISMATCH'),
        ('subject_parent_sha256','science_parent_sha256','SCIENCE_PARENT_MISMATCH'),
        ('evidence_epoch_sha256','slot_epoch_sha256','EPOCH_MISMATCH'),
        ('science_result_sha256','numerical_scientific_result_sha256','NUMERICAL_SCIENCE_MISMATCH'),
        ('science_result_sha256','ndu_scientific_result_sha256','NDU_SCIENCE_MISMATCH')]:
        b.fail(label,b.no(b.hash_eq(a,c)))
    return b.finish(),b.counter
def quality():
    b=Builder('wsp_quality_gate_v1',QUALITY_FIELDS,Q_BITS)
    b.fail('WIRE_VERSION',b.nen('wire_version',1))
    b.fail('RECORD_BINDING_MISMATCH',b.no(b.hash_eq('identity_record_sha256','quality_record_sha256')))
    aux='auxiliary_digest_representation_tags'
    b.fail('RECORD_REPRESENTATION',b.nen(b.bits_of(aux,3),3))
    b.fail('AUXILIARY_DIGEST',b.nen(b.bits_of(aux,12),12))
    b.fail('RESERVED_TAG_BITS',b.nen(b.bits_of(aux,U32 ^ 15),0))
    for name,tag in [('evidence',1),('slot',2),('numerical',3),('science',4),('ndu',5)]:
        b.fail('SCHEMA',b.nen(name+'_schema_tag',tag))
    for name,keys in KEYS.items():
        b.fail('SHAPE',b.any(b.nen(name+'_present_key_mask',(1<<len(keys))-1),
                            b.nen(name+'_unknown_key_count',0)))
    b.fail('SUBJECT_KIND',b.no(b.any(b.eqn('subject_kind_tag',1),b.eqn('subject_kind_tag',2))))
    for prefix,label in [('core','CORE_SCHEMA_UNSUPPORTED'),('abi','ENTRY_ABI_UNSUPPORTED')]:
        cand,slot='candidate_'+prefix+'_tag','slot_'+prefix+'_tag'
        b.fail(label,b.any(b.cmp('ne',cand,slot),
                          b.eqn(cand,0),b.cmp('gt',cand,b.const(3)),
                          b.eqn(slot,0),b.cmp('gt',slot,b.const(3))))
        b.fail('SLOT_LIST_UNSUPPORTED',b.nen('slot_'+prefix+'_list_length',1))
    tags='count_type_tags';valid={};safe={}
    b.fail('COUNT_TYPE',b.nen(b.bits_of(tags,U32 ^ ((1<<24)-1)),0))
    b.fail('RESERVED_TAG_BITS',b.nen(b.bits_of(tags,U32 ^ ((1<<24)-1)),0))
    # Check type/range first, then select a legal count before any sum.
    # Each sanitized count lies in [0,1e9]; root sums never exceed 3e9.
    for i,name in enumerate(COUNTS):
        typed=b.eqn(b.bits_of(tags,3<<(2*i)),0)
        bounded=b.cmp('le',name,b.const(COUNT_MAX))
        b.fail('COUNT_TYPE',b.no(typed));b.fail('COUNT_RANGE',b.no(bounded))
        valid[name]=b.all(typed,bounded)
        safe[name]=b.cast64(b.sel(valid[name],name,b.zero))
    world,state=safe['worlds'],safe['states']
    b.fail('WORLD_STATE_ACCOUNTING',b.all(valid['worlds'],valid['states'],
        b.any(b.cmp('eq',world,b.const(0,'u64')),b.cmp('lt',state,world))))
    for law in ['independent','learned']:
        p=law.upper()
        nr,pr,zr,ns,ps=[law+'_'+x for x in [
            'negative_roots','positive_roots','zero_roots','negative_states','positive_states']]
        roots=b.op('u64','int.add.wrap',safe[nr],safe[pr])
        roots=b.op('u64','int.add.wrap',roots,safe[zr])
        states=b.op('u64','int.add.wrap',safe[ns],safe[ps])
        b.fail(p+'_ROOT_ACCOUNTING',b.all(valid['worlds'],valid[nr],valid[pr],valid[zr],
                                          b.cmp('ne',roots,world)))
        b.fail(p+'_STATE_ACCOUNTING',b.all(valid['states'],valid[ns],valid[ps],
                                           b.cmp('gt',states,state)))
        b.fail(p+'_REGRESSION',b.any(b.all(valid[nr],b.nen(nr,0)),
                                    b.all(valid[ns],b.nen(ns,0))))
        b.fail(p+'_NO_POSITIVE_ROOT',b.all(valid[pr],b.eqn(pr,0)))
    for field,label in [
        ('numerical_passed_tag','NUMERICAL_FAILED'),
        ('native_execution_observed_tag','NATIVE_EXECUTION_UNOBSERVED'),
        ('all_outcomes_retained_tag','OUTCOMES_INCOMPLETE'),
        ('pricing_complete_tag','NDU_UNPRICED')]:
        b.fail(label,b.nen(field,2))
    priced=b.eqn('pricing_complete_tag',2)
    for name,label,active in [
        ('independent_mean','INDEPENDENT_NONPOSITIVE_MEAN',b.true),
        ('learned_mean','LEARNED_NONPOSITIVE_MEAN',b.true),
        ('net_gain','NDU_NONPOSITIVE_NET_GAIN',priced)]:
        rep,sign=name+'_representation',name+'_sign'
        num=b.u64(name+'_numerator_lo',name+'_numerator_hi')
        den=b.u64(name+'_denominator_lo',name+'_denominator_hi')
        exact=b.eqn(rep,1);unsupported=b.eqn(rep,2)
        b.fail('RATIONAL_UNSUPPORTED',b.all(active,unsupported))
        zero=b.cmp('eq',num,b.const(0,'u64'))
        signzero=b.eqn(sign,0)
        consistent=b.any(b.all(zero,signzero),b.all(b.no(zero),b.no(signzero)))
        exact_bad=b.any(b.cmp('gt',sign,b.const(2)),
            b.cmp('eq',den,b.const(0,'u64')),b.no(consistent),
            b.all(zero,b.cmp('ne',den,b.const(1,'u64'))))
        empty_payload=b.all(b.eqn(sign,0),b.cmp('eq',num,b.const(0,'u64')),
                            b.cmp('eq',den,b.const(0,'u64')))
        representation_bad=b.any(b.all(b.no(exact),b.no(unsupported)),
                                   b.all(b.no(exact),b.no(empty_payload)),
                                   b.all(exact,exact_bad))
        b.fail('RATIONAL_INVALID',b.all(active,representation_bad))
        b.fail(label,b.all(active,exact,b.nen(sign,1)))
    b.fail('NDU_COST_RECEIPT',b.all(priced,b.nen('cost_receipt_representation',1)))
    return b.finish(),b.counter
def generate():
    i,ni=identity();q,nq=quality()
    source=('hia-asm.v1 hepta.hia.program.v8 wsp_admission_gate_v1\n'
            'exports(wsp_identity_gate_v1,wsp_quality_gate_v1)\n'+i+'\n'+q)
    return source,{'identity_ssa_values':ni,'quality_ssa_values':nq,
                   'identity_parameters':128,'quality_parameters':108,
                   'effects':[],'generation_max_threshold':10**19,
                   'count_sanitized_max':10**9,'root_sum_max':3*10**9}
