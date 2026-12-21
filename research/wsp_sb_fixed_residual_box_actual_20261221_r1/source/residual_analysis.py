"""Consume only fixed149, saved membership, original Q center and box metadata."""
from pathlib import Path
from fractions import Fraction as F
import gzip
import json
import re
import struct
from archive_inputs import Archive
from saved_bytes_io import need,sha,pinned,rational
from q147_linear import UNIT,word_units,model_q_bytes,nonq_canonical
import exact_branch_core as exact
import residual_box_core as box
ROOT=Path(__file__).resolve().parents[1]

def same(pin,raw):
    return pin=={'bytes':len(raw),'sha256':sha(raw)}

def evaluate(p,writer,counts,budget,limits):
    archives={}
    try:
        for key,pin in p['archives'].items():archives[key]=Archive(pin,counts)
        prior,old,b=[archives[k] for k in ('previous_exact','fixed149','B177')]
        raw=prior.read('run/RESULT.json');previous=json.loads(raw)
        owner=prior.json('owner/OWNER_RESULT.json')
        need(raw==pinned(ROOT,p['prior_result']) and previous['status']=='COMPLETE'
             and previous['decision']=='UNDECIDED' and previous['claim_admission'] is True
             and previous['protocol_sha256']==p['prior_exact_protocol_sha256']
             and owner['passed']is True and owner['child_reaped']is True and owner['returncode']==0
             and same(owner['worker_result'],raw),'original exact diagnostic complete')
        identity_raw=prior.read('run/OLD_DUAL_IDENTITY.private.json');identity=json.loads(identity_raw)
        need(same(previous['old_fixed149_identity'],identity_raw)
             and identity['all_original_multipliers_nonnegative']is True
             and identity['all149_rows_bound_to_original_comparison']is True
             and identity['original_support_changed']is False and identity['new_weights_solved']is False
             and identity['coefficient_identity']==[['0x0','0x1']]*148+[['0x1','0x1']]
             and identity['rhs']==['0x0','0x1'],'inherit the already qualified complete exact identity')
        transfer_raw=prior.read('run/OLD149_TRANSFER_RESULT.private.json')
        transfer=json.loads(transfer_raw)
        need(same(previous['old149_transfer'],transfer_raw)
             and transfer['all_positive_weight_variable_rows_mapped']is False
             and not transfer['uniform_margin_branch_excluded']
             and not transfer['original_first_index_branch_excluded'],'preserve original UNDECIDED')
        memberships=[]
        for chunk in previous['membership']['chunks']:
            raw=prior.read('run/'+chunk['path'])
            need(same({k:chunk[k] for k in ('bytes','sha256')},raw),'fixed membership chunk pin')
            lines=gzip.decompress(raw).splitlines();need(len(lines)==chunk['records'],'membership chunk count')
            memberships.extend(json.loads(x) for x in lines)
        need(len(memberships)==previous['membership']['records']==149,'complete original membership')
        rows_raw=old.read('run/SELECTED_ORIGINAL_ROWS.private.json')
        weights_raw=old.read('run/FIXED_SUPPORT_MULTIPLIERS.private.json')
        for path,raw in [('run/SELECTED_ORIGINAL_ROWS.private.json',rows_raw),
                         ('run/FIXED_SUPPORT_MULTIPLIERS.private.json',weights_raw)]:
            need(same(previous['original_member_reads']['fixed149'][path],raw),
                 'identical original rows and multipliers used by prior exact event')
        rows=json.loads(rows_raw);weights=json.loads(weights_raw)
        need(weights['support_changed']is False and weights['not_model_parameters']is True
             and rows['indices']==weights['support_indices']
             and len(rows['rows'])==len(weights['weighted_rows'])==149,'original fixed149 support')
        residual=[F(0)]*147;intercept=F(0);constant=F(0);scale=F(0)
        strict=False;retained=[];seen=set()
        for index,obj,w,m in zip(rows['indices'],rows['rows'],weights['weighted_rows'],memberships):
            budget()
            need(w['row_index']==m['support_index']==index
                 and obj['row_id']==w['row_id']==m['row_id'] and obj['row_id']not in seen,
                 'same ordered support; no dropping or reweighting')
            seen.add(obj['row_id'])
            match=re.fullmatch(r'comparison\.w([0-9]{3})\.s([0-9]+)\.a([0-5])\.j([0-5])',obj['row_id'])
            need(match is not None and obj['rhs']==['0x0','0x1'],'old comparison, never a box/normalization row')
            desired,other=map(int,match.groups()[2:])
            terms=tuple((k,exact.parse(v,limits)) for k,v in obj['terms'])
            need(all(type(k)is int and 0<=k<149 and a!=0 for k,a in terms)
                 and [k for k,_ in terms]==sorted(set(k for k,_ in terms)),'original sparse row')
            td=dict(terms)
            need(td.get(148,F(0))==F(int(other<desired)),'original first-index eta coefficient')
            physical={k:a for k,a in terms if k<147};k0=td.get(147,F(0))
            y=exact.parse(w['multiplier'],limits)
            need(y>=0 and y==exact.parse(m['original_multiplier'],limits),'unaltered nonnegative weight')
            counts['original_support_records_bound']+=1
            status=m['status']
            if y==0:
                need(status=='ZERO_WEIGHT_RECORDED_NOT_REQUIRED','saved zero-weight status')
                counts['zero_weight_rows_recorded']+=1
            elif not physical:
                need(status=='FIXED_CONSTANT_CONTRIBUTION','saved constant status')
                constant=exact.add(constant,exact.product(y,k0,limits),limits)
                counts['constant_rows_aggregated']+=1
            elif status=='EXACT_POSITIVE_PROPORTIONAL_MATCH':
                factor=exact.parse(m['positive_factor'],limits);need(factor>0,'qualified positive factor')
                scale=exact.add(scale,exact.product(y,factor,limits),limits)
                counts['matched_scale_products']+=1
                if 'earliest_strict_current'in m:
                    need(m['earliest_strict_current']['original_strict_tie']is True
                         and exact.parse(m['earliest_strict_positive_factor'],limits)>0,
                         'qualified original strict comparison with positive weight/factor')
                    strict=True;counts['strict_matched_records']+=1
            else:
                need(status=='NO_POSITIVE_PROPORTIONAL_CURRENT_ROW','only saved unmatched rows enter residual')
                for j,a in physical.items():
                    residual[j]=exact.add(residual[j],exact.product(y,a,limits),limits)
                    counts['residual_weighted_variable_coefficients']+=1
                intercept=exact.add(intercept,exact.product(y,k0,limits),limits)
                counts['residual_weighted_constants']+=1
                counts['unmatched_rows_aggregated']+=1
                retained.append({'row_id':obj['row_id'],'support_index':index,
                                 'original_multiplier':rational(y)})
        need(counts['original_support_records_bound']==149 and counts['matched_scale_products']==106
             and counts['unmatched_rows_aggregated']==43 and counts['strict_matched_records']==69,
             'same fixed106/43 split and original69 strict matches')
        need(constant==exact.parse(transfer['constant_contribution'],limits)
             and scale==exact.parse(transfer['positive_scaled_multiplier_sum'],limits)
             and strict==transfer['some_positive_weight_mapped_row_is_originally_strict'],
             'complete C and Lambda equal already saved fixed membership sum')
        counts['new_complete_dual_recomputations']=0
        bresult=b.json('run/RESULT.json');inputs=b.json('preparation/INPUT_MANIFEST.private.json')['files']
        modelpin=inputs['model/r3'];modelraw=b.read(modelpin['path'])
        need(same({k:modelpin[k] for k in ('bytes','sha256')},modelraw)
             and sha(modelraw)==p['original_R3_model_sha256']==bresult['baseline_model_sha256']['r3'],
             'original full R3 artifact center')
        model=json.loads(gzip.decompress(modelraw))
        need(sha(nonq_canonical(model))==bresult['fixed_non_Q_canonical_sha256'],'same typed non-Q center')
        qraw=model_q_bytes(model);need(len(qraw)==1176,'exact147 original Q words')
        center=[F(word_units(qraw[i:i+8]),UNIT) for i in range(0,len(qraw),8)]
        counts['original_center_words_read']=147
        matrix_raw=pinned(ROOT,p['original_matrix']);matrix=json.loads(matrix_raw)
        need(same(previous['original_member_reads']['SB']['run/MATRIX_MANIFEST.private.json'],matrix_raw)
             and matrix['shape']==[40589,148] and len(matrix['bounds'])==148
             and matrix['physical_variable_margin']==['0x1','0x100000'],'same original LP box and gamma')
        for c,(lo,hi) in zip(center,matrix['bounds'][:147]):
            loq=F(word_units(struct.pack('<d',lo)),UNIT);hiq=F(word_units(struct.pack('<d',hi)),UNIT)
            need(c-F(1,8)<=loq<=c<=hiq<=c+F(1,8),'original inward numerical box is inside exact physical box')
            counts['original_box_coordinate_containments']+=1
        need(matrix['bounds'][147]==[0.,.125],'unchanged auxiliary distance interval, not a policy constraint')
        middle,norm,upper=box.support_upper(residual,intercept,center,limits,counts,budget)
        answer=box.decision(upper,constant,scale,strict,limits)
        proof=writer.write('RESIDUAL_BOX_PROOF.private.json',{
            'residual_variable_coefficients':[rational(v) for v in residual],
            'residual_constant':rational(intercept),'complete_constant_C':rational(constant),
            'matched_Lambda':rational(scale),'residual_at_original_center':rational(middle),
            'residual_coefficient_L1':rational(norm),'exact_box_upper':rational(upper),
            'box_halfwidth':['0x1','0x8'],'original_center_Q147_sha256':sha(qraw),
            'unmatched_rows_with_original_weights':retained,
            'previous_dual_and_membership_qualified_identity_reused':True,
            'no_new_support_or_comparison_scan':True,'independent_extreme_point_equality_passed':True,
            'extreme_point_is_mathematical_only_not_a_model_artifact':True,
            'scope':'original exact R3 plus/minus1/8 box; same fixed branch only',**answer},compressed=True)
        result={'decision':('EXACT_FIXED_FIRST_INDEX_BRANCH_IN_ORIGINAL_BOX_EXCLUDED'
                            if answer['original_first_index_box_excluded'] else
                           'EXACT_GAMMA_BRANCH_IN_ORIGINAL_BOX_ONLY_EXCLUDED'
                            if answer['gamma_box_excluded'] else 'UNDECIDED'),
                'residual_box_proof':proof,'gamma_box_excluded':answer['gamma_box_excluded'],
                'original_first_index_box_excluded':answer['original_first_index_box_excluded'],
                'unbounded_fixed_branch_excluded':False,'all_SB_or_root_family_excluded':False,
                'original_member_reads':{key:dict(a.reads) for key,a in archives.items()}}
        return result
    finally:
        for archive in archives.values():archive.after()
