"""Fixed 24-arm roster. No historical480 argument or file access."""
from readout_math import (affine_ball,ridge_problem,direct_constrained_ridge,
    projected_gradient_checkpoints,row_from_reduced,norm_matched_random,
    radius_float_down,require_release,ARM_CHECKPOINTS)
VARIANTS=('unprotected','protect40')
METHODS=('direct_ridge','ridge_pgd_1','ridge_pgd_10','ridge_pgd_64','ridge_pgd_1000',
         'ce_pgd_1','ce_pgd_10','ce_pgd_64','ce_pgd_1000','permuted_ridge','norm_matched_random')
ROSTER=('original_latest_noop','canonical_latest_repack')+tuple(v+'__'+m for v in VARIANTS for m in METHODS)


def construct(train_H,train_labels,protection_H,parent_row,latest_row,budget,*,release=False):
    require_release(release)
    import numpy as np
    if np.asarray(train_H).shape!=(32,7,768) or np.asarray(protection_H).shape!=(40,7,768):
        raise ValueError('OLD_32_40_DOMAIN')
    permutation=np.random.Generator(np.random.PCG64(2026122001)).permutation(32)
    records=[{'arm':ROSTER[0],'status':'USE_ORIGINAL_ARTIFACT_BYTES'},
             {'arm':ROSTER[1],'status':'IDEAL_PROPOSAL','ideal_row':np.asarray(latest_row,dtype=np.float64).copy()}]
    counts={'permutation_rng_instances':1,'permutation_calls':1,
            'permuted_label_positions_changed':int(np.count_nonzero(np.asarray(train_labels)[permutation]!=np.asarray(train_labels))),
            'unchanged_label_permutation_is_retained_without_resampling':True,
            'normal_direction_rng_instances':0,'direct_calls_started':0,
            'direct_calls_completed':0,'pgd_tracks_started':0,'pgd_tracks_completed':0,
            'completed_gradient_steps':0,'scalar_dual_steps_completed':0,
            'numpy_eigh_calls_started':0,'protection_svd_calls_started':0,
            'CE_L_svd_calls_started':0,'target_network_backward_calls':0,
            'historical480_inputs_accessed':0}
    radius=radius_float_down(budget['construction_radius_squared'])
    for variant in VARIANTS:
        first=len(records)
        try:
            if variant=='protect40':counts['protection_svd_calls_started']+=1
            section=affine_ball(parent_row,latest_row,protection_H if variant=='protect40' else None,radius,release=True)
            counts['numpy_eigh_calls_started']+=1
            problem=ridge_problem(train_H,train_labels,section,release=True)
            def record(method,point,extra=None):
                item={'arm':variant+'__'+method,'status':'IDEAL_PROPOSAL',
                      'ideal_row':row_from_reduced(section,point),
                      'protection_numeric_rank':section['rank'],
                      'protection_svd_cutoff':section['rank_cutoff'],
                      'affine_center_residual':section['affine_residual']}
                if extra:item.update(extra)
                records.append(item)
            def direct(p):
                counts['direct_calls_started']+=1
                c={'variant':variant}
                counts.setdefault('direct_attempt_details',[]).append(c)
                u,c=direct_constrained_ridge(p,release=True,accounting=c)
                counts['direct_calls_completed']+=1
                counts['scalar_dual_steps_completed']+=c['dual_bracket_steps']+c['dual_bisection_steps']
                return u,c
            u,dc=direct(problem);record('direct_ridge',u,{'direct_counts':dc})
            for objective in ('ridge','ce'):
                counts['pgd_tracks_started']+=1
                if objective=='ce':counts['CE_L_svd_calls_started']+=1
                c={'variant':variant,'objective':objective}
                counts.setdefault('pgd_attempt_details',[]).append(c)
                points,c=projected_gradient_checkpoints(problem,objective,release=True,accounting=c)
                counts['pgd_tracks_completed']+=1
                counts['completed_gradient_steps']+=c['gradient_steps']
                for n in ARM_CHECKPOINTS:record(objective+'_pgd_'+str(n),points[n],{'track':c,'checkpoint':n})
            shuffled=dict(problem)
            target=np.eye(7)[np.asarray(train_labels,dtype=np.int64)[permutation]]-1./7.
            fixed=section['parent']+section['center']
            shuffled['c']=(problem['X']@fixed-target.reshape(-1))/problem['scale']
            shuffled['gradient']=problem['M'].T@shuffled['c']/224.
            up,pc=direct(shuffled);record('permuted_ridge',up,{'permutation':permutation.tolist(),'direct_counts':pc})
            counts['normal_direction_rng_instances']+=1
            ur=norm_matched_random(problem,u,2026122002+(variant=='protect40'),release=True)
            record('norm_matched_random',ur,{'ideal_parent_norm_matching':True,'post_storage_norm_match_relative_tolerance':1e-3})
        except (ValueError, np.linalg.LinAlgError, FloatingPointError, OverflowError) as exc:
            done={x['arm'] for x in records[first:]}
            for method in METHODS:
                name=variant+'__'+method
                if name not in done:records.append({'arm':name,'status':'CONSTRUCTION_FAILED','reason':type(exc).__name__+':'+str(exc)})
            counts.setdefault('failures',[]).append({'variant':variant,'reason':type(exc).__name__+':'+str(exc),
                'incomplete_operations_not_assumed_complete':True})
    if set(x['arm'] for x in records)!=set(ROSTER) or len(records)!=24:raise ValueError('FIXED_ROSTER_INCOMPLETE')
    counts['completed_gradient_steps']=sum(x.get('gradient_steps',0) for x in counts.get('pgd_attempt_details',[]))
    counts['gradient_steps_started']=sum(x.get('gradient_steps_started',0) for x in counts.get('pgd_attempt_details',[]))
    counts['scalar_dual_steps_completed']=sum(x.get('dual_bracket_steps',0)+x.get('dual_bisection_steps',0) for x in counts.get('direct_attempt_details',[]))
    return {'records':sorted(records,key=lambda x:ROSTER.index(x['arm'])),'accounting':counts,
            'all_480_inputs_still_forbidden':True,'new_encoder_calls':0,
            'failure_cost_scope':'Owner must retain full wall/CPU and attempts, including incomplete operations; no retry.'}
