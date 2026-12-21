"""One predetermined membership check of the original verified FB support.
Never deletes, changes, searches, or recomputes its multipliers.
"""
from fractions import Fraction
from pathlib import Path
import json
import struct
from saved_bytes_io import need,pinned,sha,rational
from concat_saved_system import UNIT
import concat_exact_math as exact

def fraction(pair):
    need(isinstance(pair,list) and len(pair)==2 and all(isinstance(s,str) and len(s)<=4098 for s in pair),'bounded original fraction')
    n,d=int(pair[0],16),int(pair[1],16);need(d>0,'positive original denominator')
    v=Fraction(n,d);need(rational(v)==pair,'canonical original fraction');return v

def check_original_support(event_root,system,p,counts,budget):
    refs=p['retained_FB_evidence']
    result_raw=pinned(event_root,refs['result']);result=json.loads(result_raw)
    owner=json.loads(pinned(event_root,refs['owner']))
    proof_raw=pinned(event_root,refs['proof']);proof=json.loads(proof_raw)
    desc=pinned(event_root,refs['descriptors'])
    need(result['status']=='COMPLETE' and result['decision']=='PROVEN_IDEAL_FIXED_ACTION_EXCLUDED'
         and owner['passed'] is True and owner['worker_result']=={'bytes':len(result_raw),'sha256':sha(result_raw)}
         and result['dual']=={'bytes':len(proof_raw),'sha256':sha(proof_raw)},'original actual FB terminal/proof binding')
    need(len(desc)==210428*16 and proof['passed'] is True and proof['support_size']==100
         and proof['support_indices']==[r['row_index'] for r in proof['weighted_rows']],'all original fixed support')
    need(len(set(proof['support_indices']))==100,'unchanged unique original support')
    rows={};weights=[];records=[];all_positive_kept=True
    for retained in proof['weighted_rows']:
        budget();index=retained['row_index']
        need(type(index)is int and 0<=index<210129,'original comparison-only witness')
        wi,si,a,j=struct.unpack_from('<4i',desc,index*16)
        need(0<=wi<177 and 0<=si<system.worlds[wi]['item']['states'],'original state mapping')
        world=system.worlds[wi]
        need(world['actions'][si]==a and world['masks'][si][j] and a!=j,'same original legal anchor/competitor')
        hidden,scores=system.state_words(wi,si)
        row,_=exact.comparison('comparison.w%03d.s%d.a%d.j%d'%(wi,si,a,j),a,j,world['masks'][si],
                               [Fraction(x,UNIT) for x in hidden],[Fraction(x,UNIT) for x in scores])
        terms=tuple((k,fraction(v)) for k,v in retained['terms']);rhs=fraction(retained['rhs']);y=fraction(retained['multiplier'])
        need(y>=0 and row.row_id==retained['row_id'] and row.terms==terms and row.rhs==rhs,'same original coefficients and nonnegative multiplier')
        kept=not bool(system.safe_bits[wi][si]&(1<<j))
        if y>0 and not kept:all_positive_kept=False
        counts['retained_FB_rows_checked']+=1
        counts['retained_FB_terms_checked']+=len(terms)
        counts['retained_FB_positive_rows']+=int(y>0)
        counts['retained_FB_zero_rows']+=int(y==0)
        counts['retained_FB_positive_rows_removed_by_CB']+=int(y>0 and not kept)
        rows[row.row_id]=row;weights.append((row.row_id,y))
        records.append({'original_row_index':index,'row_id':row.row_id,'world':wi,'state':si,'baseline_action':a,
                        'competitor':j,'original_multiplier':rational(y),'competitor_in_saved_safe_set':not kept,
                        'comparison_retained_by_CB':kept,'required_for_this_witness':y>0})
    checked=exact.verify_exact_dual(rows,tuple(weights))
    need(checked['passed'] is True and checked['objective_upper_bound']==0,'same original exact 149-coordinate identity')
    counts['retained_FB_exact_coefficient_identities_checked']=149
    need(counts['retained_FB_rows_checked']==100 and counts['retained_FB_terms_checked']<=14900,'complete fixed membership accounting')
    return {'passed':all_positive_kept,'original_exact_identity_reverified':True,
            'all_original_100_rows_and_multipliers_retained':True,'no_new_or_reduced_support':True,
            'rows':records,'original_objective_upper_bound':rational(checked['objective_upper_bound']),
            'reason':'original_nonnegative_witness_transfers_to_CB' if all_positive_kept else 'some_original_positive_weight_rows_are_not_CB_constraints',
            'failure_to_transfer_is_not_CB_feasibility':True,
            'scope':'CB ideal baseline-anchor inner system only; not SB, root-value safety, or actual floating policy'}

