# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded scalar wire contract; no evidence-authentication or execution authority."""
U32 = (1 << 32) - 1
U64 = (1 << 64) - 1
COUNT_MAX = 10**9
GROUPS = [
 'record_sha256', 'subject_candidate_sha256', 'slot_candidate_sha256',
 'numerical_candidate_sha256', 'science_candidate_sha256', 'ndu_candidate_sha256',
 'subject_parent_sha256', 'slot_parent_sha256', 'numerical_parent_sha256',
 'science_parent_sha256', 'evidence_epoch_sha256', 'slot_epoch_sha256',
 'science_result_sha256', 'numerical_scientific_result_sha256',
 'ndu_scientific_result_sha256']
IDENTITY_FIELDS = [f'{g}_limb{i}' for g in GROUPS for i in range(8)] + [
 'evidence_generation_lo','evidence_generation_hi','slot_generation_lo',
 'slot_generation_hi','evidence_generation_decimal_length',
 'slot_generation_decimal_length','wire_version','representation_tags']
SCHEMAS = {
 'hepta.wsp.admission-evidence.v1': 1, 'hepta.wsp.review-slot.v1': 2,
 'hepta.wsp.numerical-qualification.v1': 3, 'hepta.wsp.scientific-quality.v1': 4,
 'hepta.wsp.ndu-review.v1': 5}
CORE = {'hepta.hia.program.v8':1, 'hepta.hia.program.v9':2,
        'native.safetensors.f32.v1':3}
ABI = {'integer-bool-scalar-v1':1, 'borrowed-bytes-v1':2,
       'weight_artifact_patch.v1':3}
KINDS = {'program':1, 'tensor':2}
KEYS = {
 'slot':['schema','generation','epoch','parent_sha256','candidate_sha256',
         'accepted_core_schemas','accepted_abis'],
 'evidence':['schema','generation','epoch','subject','numerical','science','ndu'],
 'subject':['candidate_sha256','parent_sha256','kind','core_schema','abi'],
 'numerical':['schema','candidate_sha256','parent_sha256','result_sha256',
              'scientific_result_sha256','passed','native_execution_observed'],
 'science':['schema','candidate_sha256','parent_sha256','result_sha256',
            'protocol_sha256','worlds','states','all_outcomes_retained','laws'],
 'ndu':['schema','candidate_sha256','scientific_result_sha256','pricing_complete',
        'net_gain_exact','cost_receipt_sha256'],
 'laws':['independent','learned'],
 'independent':['negative_roots','positive_roots','zero_roots','negative_states',
                'positive_states','mean_root_delta_exact'],
 'learned':['negative_roots','positive_roots','zero_roots','negative_states',
            'positive_states','mean_root_delta_exact']}
COUNTS = ['worlds','states'] + [
 f'{law}_{field}' for law in ['independent','learned']
 for field in ['negative_roots','positive_roots','zero_roots',
               'negative_states','positive_states']]
RATIONALS = ['independent_mean','learned_mean','net_gain']
QUALITY_FIELDS = ['wire_version'] + [
 f'{g}_limb{i}' for g in ['identity_record_sha256','quality_record_sha256']
 for i in range(8)] + [
 x+'_schema_tag' for x in ['evidence','slot','numerical','science','ndu']] + [
 'subject_kind_tag','candidate_core_tag','slot_core_tag',
 'candidate_abi_tag','slot_abi_tag'] + [
 x+'_'+y for x in KEYS for y in ['present_key_mask','unknown_key_count']] + [
 'count_type_tags'] + COUNTS + [
 'numerical_passed_tag','native_execution_observed_tag',
 'all_outcomes_retained_tag','pricing_complete_tag'] + [
 x+'_'+y for x in RATIONALS for y in [
 'representation','sign','numerator_lo','numerator_hi','denominator_lo','denominator_hi']] + [
 'cost_receipt_representation'] + [
 f'cost_receipt_sha256_limb{i}' for i in range(8)] + [
 'slot_core_list_length','slot_abi_list_length'] + [
 f'{g}_limb{i}' for g in ['numerical_result_sha256','science_protocol_sha256']
 for i in range(8)] + ['auxiliary_digest_representation_tags']
I_NAMES = [
 'WIRE_VERSION','RECORD_REPRESENTATION','DIGEST_REPRESENTATION',
 'GENERATION_UNSUPPORTED','GENERATION_INVALID','GENERATION_NONCANONICAL',
 'STALE_GENERATION','SLOT_CANDIDATE_MISMATCH','NUMERICAL_CANDIDATE_MISMATCH',
 'SCIENCE_CANDIDATE_MISMATCH','NDU_CANDIDATE_MISMATCH','SLOT_PARENT_MISMATCH',
 'NUMERICAL_PARENT_MISMATCH','SCIENCE_PARENT_MISMATCH','EPOCH_MISMATCH',
 'NUMERICAL_SCIENCE_MISMATCH','NDU_SCIENCE_MISMATCH','RESERVED_TAG_BITS',
 'EPOCH_REPRESENTATION']
Q_NAMES = [
 'WIRE_VERSION','RECORD_BINDING_MISMATCH','RECORD_REPRESENTATION','SCHEMA',
 'SHAPE','SUBJECT_KIND','CORE_SCHEMA_UNSUPPORTED','ENTRY_ABI_UNSUPPORTED',
 'SLOT_LIST_UNSUPPORTED','COUNT_TYPE','COUNT_RANGE','WORLD_STATE_ACCOUNTING',
 'INDEPENDENT_ROOT_ACCOUNTING','LEARNED_ROOT_ACCOUNTING',
 'INDEPENDENT_STATE_ACCOUNTING','LEARNED_STATE_ACCOUNTING',
 'INDEPENDENT_REGRESSION','LEARNED_REGRESSION','INDEPENDENT_NO_POSITIVE_ROOT',
 'LEARNED_NO_POSITIVE_ROOT','NUMERICAL_FAILED','NATIVE_EXECUTION_UNOBSERVED',
 'OUTCOMES_INCOMPLETE','NDU_UNPRICED','RATIONAL_UNSUPPORTED',
 'RATIONAL_INVALID','INDEPENDENT_NONPOSITIVE_MEAN','LEARNED_NONPOSITIVE_MEAN',
 'NDU_NONPOSITIVE_NET_GAIN','NDU_COST_RECEIPT','AUXILIARY_DIGEST',
 'RESERVED_TAG_BITS']
I_BITS = {name:1<<i for i,name in enumerate(I_NAMES)}
Q_BITS = {name:1<<i for i,name in enumerate(Q_NAMES)}
assert len(IDENTITY_FIELDS) == 128 and len(QUALITY_FIELDS) == 108
assert len(set(IDENTITY_FIELDS)) == 128 and len(set(QUALITY_FIELDS)) == 108
def layout():
    return {'schema':'hepta.wsp.hia-admission-wire.v1','input_type':'u32',
            'output_type':'u32 refusal bitmask; zero is bounded review eligibility only',
            'exports':[
             {'name':'wsp_identity_gate_v1','arguments':IDENTITY_FIELDS},
             {'name':'wsp_quality_gate_v1','arguments':QUALITY_FIELDS}],
            'identity_bits':I_BITS,'quality_bits':Q_BITS,
            'generation_tags':{'valid':0,'missing':1,'unsupported':2,'invalid':3},
            'identity_representation_tags':'generation bits 0..1 and 2..3; fifteen valid-digest bits 4..18; all higher bits zero',
            'boolean_tags':{'missing':0,'false':1,'true':2,'invalid_type':3},
            'count_tags':'two bits per count; 0 exact u32 int, 1 bool, 2 non-int/missing, 3 int outside u32; bits 24..31 zero',
            'rational_tags':{'absent':0,'exact_canonical_u64':1,'unsupported':2,'invalid':3},
            'rational_sign':{'zero':0,'positive':1,'negative':2},
            'quality_auxiliary_tags':'bits 0,1 identity/quality record digest valid; bits 2,3 numerical-result/science-protocol digest valid; higher bits zero',
            'cost_receipt_tags':{'absent':0,'valid_sha256':1,'invalid':2},
            'authority':'No server enforcement, JSON parser, evidence authenticity, UtilityContributionV1 aggregation or execution authority.'}
