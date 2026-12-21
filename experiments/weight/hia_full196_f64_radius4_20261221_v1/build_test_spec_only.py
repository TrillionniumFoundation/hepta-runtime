"""Serialize fixed test specifications only; no vectors, norms, or kernels run."""
from pathlib import Path
import json

R = Path(__file__).resolve().parent
Z='0000000000000000'; T='0000000000000001'; NT='8000000000000001'
O='3ff0000000000000'; NO='bff0000000000000'; TWO='4000000000000000'
FOUR='4010000000000000'; NF='c010000000000000'; FIVE='4014000000000000'
M='7fefffffffffffff'; NM='ffefffffffffffff'


def specification():
    valid=[]
    def add(name, within, expression, **construction):
        valid.append({'name':name,'expected_native_status':0,'expected_within_radius4':within,
            'exact_norm2_expression':expression,'construction':{'dimension':196,'initial_fill':Z,**construction}})
    add('all-identical-zero',True,'0')
    add('opposite-zero-spellings',True,'0',reference_repeat=[Z,'8000000000000000'],candidate_repeat=['8000000000000000',Z])
    add('identical-extreme-mixture',True,'0',reference_repeat=[M,NM,T,NT,O,NO,'47efffffe0000000','c7efffffe0000000'],candidate_copy_reference=True)
    add('Q0-exact-radius4',True,'16',candidate_patch=[[0,FOUR]])
    add('Q0-immediately-below4',True,'(4-2^-51)^2',candidate_patch=[[0,'400fffffffffffff']])
    add('Q0-immediately-above4',False,'(4+2^-50)^2',candidate_patch=[[0,'4010000000000001']])
    add('Q-last-bias-negative4',True,'16',candidate_patch=[[146,NF]])
    add('B-first-exact4',True,'16',candidate_patch=[[147,FOUR]])
    add('B-last-bias-exact4',True,'16',candidate_patch=[[195,FOUR]])
    add('B-first-exceeds4',False,'25',candidate_patch=[[147,FIVE]])
    add('B-last-bias-exceeds4',False,'25',candidate_patch=[[195,FIVE]])
    add('sixteen-units-across-four-rows',True,'16',candidate_patch=[[i,O] for i in [0,1,48,49,50,97,98,99,146,147,148,149,150,151,194,195]])
    add('sixteen-Q-units-plus-minimum-B',False,'16+2^-2148',candidate_patch=[[i,O] for i in range(16)]+[[195,T]])
    add('exact4-plus-minimum-B',False,'16+2^-2148',candidate_patch=[[0,FOUR],[195,T]])
    add('exact4-plus-negative-minimum-B',False,'16+2^-2148',candidate_patch=[[0,FOUR],[195,NT]])
    add('all196-minimum-subnormals',True,'196*2^-2148',candidate_repeat=[T])
    add('all196-opposite-minimum-subnormals',True,'784*2^-2148',reference_repeat=[T],candidate_repeat=[NT])
    add('single-minimum-subnormal',True,'2^-2148',candidate_patch=[[195,T]])
    add('normal-subnormal-seam',True,'2^-2148',reference_patch=[[195,'000fffffffffffff']],candidate_patch=[[195,'0010000000000000']])
    add('same-sign-maximum-minimum-gap',False,'(max_f64-2^-1074)^2',reference_patch=[[0,M]],candidate_patch=[[0,T]])
    add('opposite-sign-maximum-minimum-gap',False,'(max_f64+2^-1074)^2',reference_patch=[[0,M]],candidate_patch=[[0,NT]])
    add('all196-opposite-maximum-f64',False,'784*max_f64^2',reference_repeat=[NM],candidate_repeat=[M])
    add('all196-identical-maximum-f64',True,'0',reference_repeat=[M],candidate_copy_reference=True)
    add('all196-identical-negative-maximum-f64',True,'0',reference_repeat=[NM],candidate_copy_reference=True)
    add('mixed-exact-F32-lifts-and-literal-F64-B49',True,'0',reference_regions=[
        {'range':[0,147],'repeat':['3fb99999a0000000',NO,'36a0000000000000','47efffffe0000000','8000000000000000']},
        {'range':[147,196],'repeat':['3ff0000000000001',T,'bff0000000000001',NT]}],candidate_copy_reference=True,
        F32_origin_words_for_Q_pattern=['3dcccccd','bf800000','00000001','7f7fffff','80000000'])
    add('literal-F64-B49-not-rounded-away',True,'2^-104',reference_patch=[[195,'3ff0000000000001']],candidate_patch=[[195,O]])
    add('current-source-zero-but-original-R-differs-in-B',False,'25',reference_patch=[[195,FIVE]],current_edit_source_metadata_only='all zero; not the R4 reference')
    add('candidate-equals-original-R-despite-different-current-source',True,'0',reference_patch=[[195,FIVE]],candidate_copy_reference=True,current_edit_source_metadata_only='all zero; current-source step squared is25')
    rp=[[0,O],[1,NO],[2,TWO]]; cp=[[0,NO],[1,O],[3,TWO]]
    add('four-sign-and-subtraction-branches-on-boundary',True,'16',reference_patch=rp,candidate_patch=cp)
    add('four-sign-branches-plus-minimum-B',False,'16+2^-2148',reference_patch=rp,candidate_patch=cp+[[195,T]])
    add('all196-unit-differences',False,'196',candidate_repeat=[O])
    pairs=[['3ff00000ffffffff','3ff0000100000000'],['3fffffffffffffff','bff0000000000001'],
        ['0010000000000000','000fffffffffffff'],['5f2fffffffffffff','5f30000000000000'],
        [M,'7fe0000000000001'],[NM,M],['0000000100000000','000fffffffffffff']]
    add('mantissa-cross-carry-and-shift-matrix',False,'25+sum_{i=1..195}(C_i-R_i)^2',
        reference_repeat=[p[0] for p in pairs],candidate_repeat=[p[1] for p in pairs],reference_patch=[[0,Z]],candidate_patch=[[0,FIVE]])
    rejected=[]
    def reject(name, code, mutation):
        rejected.append({'name':name,'expected_native_status':code,'output_mode':'entire_sentinel_unchanged','base':'all-identical-zero','mutation':mutation})
    for name,w,v in [('magic',0,0),('version',1,2),('row-width',3,24),('output-extent',4,2040),
                     ('squared-bound-smaller',5,15),('squared-bound-larger',5,17),('grid-power',6,2147),('flags',7,0)]:
        reject('reject-header-'+name,1,{'header_word':w,'replacement_u64':v,'rebind_header':True})
    for n in [0,195,197,(1<<64)-1]:
        reject('reject-count-'+str(n),2,{'header_word':2,'replacement_u64':n,'rebind_header':True})
    for name,mutation in [('short-header',{'wire_bytes':255}),('short-wire',{'wire_bytes':6527}),
        ('extra-wire-word',{'wire_bytes':6536}),('short-expected-header',{'expected_bytes':255}),
        ('short-output',{'output_bytes':2047}),('long-output',{'output_bytes':2049})]:
        reject('reject-'+name,2,mutation)
    for row,wrong in [(0,1),(195,194)]:
        reject('reject-ordinal-'+str(row),2,{'row':row,'word_in_row':0,'replacement_u64':wrong,'rebind_body':True})
    for row in [0,195]:
        reject('reject-reserved-'+str(row),1,{'row':row,'word_in_row':3,'replacement_u64':1,'rebind_body':True})
    for slot in range(6):
        reject('reject-independent-binding-slot-'+str(slot),3,{'digest_slot':slot,'xor_first_byte':1,'expected_header_unchanged':True})
    for role,field in [('reference',1),('candidate',2)]:
        for row in [0,195]:
            for label,word in [('positive-inf','7ff0000000000000'),('negative-inf','fff0000000000000'),
                               ('quiet-NaN','7ff8000000000000'),('signaling-NaN','7ff0000000000001')]:
                reject('reject-'+role+'-'+str(row)+'-'+label,4,{'row':row,'word_in_row':field,'replacement_hex':word,'rebind_body':True})
    host=[{'name':name,'native_calls':0,'expected_host_admission':False} for name in [
        'wire-bytes-disagree-with-frozen-whole-wire-sha','row-body-disagrees-with-header-body-sha',
        'reference196-words-disagree-with-bound-original-reference-head-sha','candidate196-words-disagree-with-bound-candidate-head-sha']]
    if len(valid)!=32 or len(rejected)!=44 or sum(c['expected_within_radius4'] for c in valid)!=19:
        raise ValueError('fixed specification counts changed')
    return {'schema':'hepta.full196-f64-r4.synthetic-function-specification.v1',
        'state':'design only; reference outputs and native fixtures not generated',
        'valid_calculation_cases':valid,'structural_rejection_cases':rejected,'host_binding_refusals':host,
        'native_calls_planned':76,'valid_calculation_count':32,'within_radius4_count':19,'outside_radius4_count':13,
        'rejection_count':44,'host_no_native_checks':4,
        'construction_order':'initialize zero; reference repeat/regions then reference patches; copy reference if requested; candidate repeat then candidate patches',
        'repeat_rule':'repeat from absolute index0 and truncate196; regions repeat from their lower index',
        'negative_binding':'rebuild header/body commitments after intended changes except explicit independent-binding mismatch cases',
        'no_actual_model_or_checkpoint_inputs':True,'model_calls':0,'training_updates':0,'new_checkpoint_candidates':0,
        'reference_norm_calls_so_far':0,'native_calls_so_far':0,'full196_summands_per_valid_calculation':196}


if __name__=='__main__':
    data=specification()
    with (R/'FUNCTIONAL_TEST_PLAN.json').open('x') as f:
        json.dump(data,f,ensure_ascii=False,sort_keys=True,indent=2); f.write('\n')
    print(json.dumps({k:data[k] for k in ['native_calls_planned','valid_calculation_count','within_radius4_count',
        'outside_radius4_count','rejection_count','host_no_native_checks','reference_norm_calls_so_far','native_calls_so_far']},sort_keys=True))
