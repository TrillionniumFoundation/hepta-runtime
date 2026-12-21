"""One fixed row scan, fixed-y transfer and deterministic opposite witnesses."""
from fractions import Fraction as F
from saved_bytes_io import need,rational
from q147_linear import UNIT
import exact_branch_core as core

def analyze(system,writer,counts,budget,limits):
    old=system.old_rows_and_weights(limits)
    combined=[F(0) for _ in range(149)];upper=F(0)
    for item in old:
        row,y=item['row'],item['weight']
        for j,a in row.terms:
            combined[j]=core.add(combined[j],core.product(y,a,limits),limits)
            counts['old_weighted_coefficient_products']+=1
        upper=core.add(upper,core.product(y,row.rhs,limits),limits)
        budget()
    need(combined==[F(0)]*148+[F(1)] and upper==0,'same complete original yD=e_eta and yrhs=0')
    counts['old_fixed_dual_exact_identity_recomputations']=1
    proof=writer.write('OLD_DUAL_IDENTITY.private.json',{
        'all_original_multipliers_nonnegative':True,'all149_rows_bound_to_original_comparison':True,
        'coefficient_identity':[rational(x) for x in combined],
        'rhs':rational(upper),'original_support_changed':False,'new_weights_solved':False})
    registry={};keybytes=0;pairs={'first_any':None,'first_originally_strict':None}

    def descriptor(row,index):
        g=system.groups[row.group]
        return {'compiled_comparison_index':index,'group':row.group,
                'desired':row.desired,'other':row.other,'original_strict_tie':row.strict,
                'first_member':g['first_member'],'H49_sha256':g['H49_sha256']}

    def full(ref):
        d=ref['descriptor'];row=system.row(d['group'],d['desired'],d['other'])
        return {**ref,'vector':core.affine(row.terms,row.constant)}

    for index,row in system.compiled_rows():
        counts['exact_comparison_rows_reconstructed']+=1
        if not row.terms:
            counts['constant_rows_rechecked']+=1
        else:
            vector=core.affine(row.terms,row.constant)
            key,negative,content=core.primitive(vector,limits)
            ref={'descriptor':descriptor(row,index),'content':content,'strict':row.strict}
            current={**ref,'vector':vector}
            opposite=registry.get(negative)
            if opposite is not None:
                if pairs['first_any'] is None:
                    pairs['first_any']=core.opposing(full(opposite[0]),current,limits)
                    writer.write('FIRST_OPPOSITE_PAIR.private.json',pairs['first_any'])
                earlier=opposite[0] if row.strict else opposite[1]
                if pairs['first_originally_strict'] is None and earlier is not None:
                    pairs['first_originally_strict']=core.opposing(full(earlier),current,limits)
                    need(pairs['first_originally_strict']['original_first_index_branch_excluded'],
                         'strict pair has a genuinely strict original comparison')
                    writer.write('FIRST_STRICT_OPPOSITE_PAIR.private.json',pairs['first_originally_strict'])
            if key not in registry:
                keybytes+=len(key)
                need(keybytes<=limits['canonical_keys_total_bytes'],'retained canonical key memory bound')
                registry[key]=[ref,ref if row.strict else None]
            elif row.strict and registry[key][1] is None:
                registry[key][1]=ref
            counts['variable_rows_canonicalized']+=1
        if index%512==0:budget()
    need(counts['exact_comparison_rows_reconstructed']==113819
         and counts['constant_rows_rechecked']==73524 and counts['variable_rows_canonicalized']==40295,
         'complete current branch exact counts')
    counts['canonical_distinct_affine_keys']=len(registry)
    counts['canonical_key_payload_bytes']=keybytes
    counts['existing_epigraph_records_bound']=147
    summary={'constant':F(0),'factor_sum':F(0),'complete':True,'strict':False}

    def memberships():
        for item in old:
            budget();row,y=item['comparison'],item['weight'];gi=row.group
            entry={'row_id':item['row'].row_id,'support_index':item['support_index'],
                   'world':item['world'],'state':item['state'],'group':gi,
                   'old_desired':row.desired,'old_other':row.other,'original_old_strict':row.strict,
                   'original_multiplier':rational(y),'new_selected_witness':system.witness[gi],
                   'new_group_forced':gi in system.forced}
            if y==0:
                entry.update(status='ZERO_WEIGHT_RECORDED_NOT_REQUIRED')
                counts['zero_weight_rows_recorded']+=1
            elif not row.terms:
                contribution=core.product(y,F(row.constant,UNIT),limits)
                summary['constant']=core.add(summary['constant'],contribution,limits)
                entry.update(status='FIXED_CONSTANT_CONTRIBUTION',constant=rational(F(row.constant,UNIT)),
                             weighted_constant=rational(contribution))
                counts['positive_weight_constant_rows']+=1
            else:
                vector=core.affine(row.terms,row.constant)
                key,_,content=core.primitive(vector,limits)
                hit=registry.get(key)
                if hit is None:
                    summary['complete']=False
                    entry.update(status='NO_POSITIVE_PROPORTIONAL_CURRENT_ROW',
                        same_group_old_comparison_is_current=(row.desired==system.witness[gi]
                            and (gi in system.forced or row.other not in system.groups[gi]['safe'])))
                    counts['positive_weight_unmatched_rows']+=1
                else:
                    ref=hit[0];other=full(ref)
                    factor=F(content,ref['content'])
                    core.same_scaled(vector,other['vector'],factor,limits)
                    summary['factor_sum']=core.add(summary['factor_sum'],core.product(y,factor,limits),limits)
                    entry.update(status='EXACT_POSITIVE_PROPORTIONAL_MATCH',
                                 matched_current=ref['descriptor'],positive_factor=rational(factor))
                    counts['positive_weight_matched_rows']+=1
                    if hit[1] is not None:
                        strict=full(hit[1]);factor_strict=F(content,strict['content'])
                        core.same_scaled(vector,strict['vector'],factor_strict,limits)
                        need(strict['strict'],'selected strict row actually strict')
                        summary['strict']=True
                        entry.update(earliest_strict_current=strict['descriptor'],
                                     earliest_strict_positive_factor=rational(factor_strict))
                        counts['positive_weight_strict_match_available']+=1
            counts['old_support_memberships_recorded']+=1
            yield entry

    membership=writer.jsonlines('OLD149_MEMBERSHIP.private.jsonl',memberships())
    need(counts['old_support_memberships_recorded']==149,'complete unchanged support records')
    transfer=core.transferred_bound(summary['constant'],summary['factor_sum'],
                                    summary['complete'],summary['strict'],limits)
    transfer_pin=writer.write('OLD149_TRANSFER_RESULT.private.json',transfer)
    margin=transfer['uniform_margin_branch_excluded'] or pairs['first_any'] is not None
    bare=transfer['original_first_index_branch_excluded'] or pairs['first_originally_strict'] is not None
    need(not bare or margin,'original-branch exclusion also excludes its positive-margin subset')
    return {
        'decision':('EXACT_FIXED_FIRST_INDEX_BRANCH_EXCLUDED' if bare else
                    'EXACT_UNIFORM_MARGIN_BRANCH_ONLY_EXCLUDED' if margin else 'UNDECIDED'),
        'uniform_margin_branch_excluded':margin,'original_first_index_branch_excluded':bare,
        'trust_box_used_in_proof':False,'current_target_or_witness_changed':False,
        'old_fixed149_identity':proof,'old149_transfer':transfer_pin,
        'membership':membership,'opposite_pairs':pairs,
    }
