"""Once-released old32 construction and old40 protection. No 480 loader exists here."""
from pathlib import Path
import argparse
from fractions import Fraction
import json
import os
import resource
import sys
import time
from experiment_support import load_approved,verify_manifest,verify_runtime,verify_loaded_image_membership,Evidence,sha,ResourceLimitError,cpu_runtime_boundary
from capture_contract import read_pin,read_stable,unique_json
from pinned_parent_death_guard import install
from runtime_bridge import load_bound_context
from storage_and_replay import (effective_and_original_norm,raw_f32,price_row_replay,
    compile_original_act_tail,bind_act_receiver,replay_act_tail,
    canonical_row_artifact,restore_all_factors)
from protection_guards import logit_drift,price_argmax_stability,protected_row_guard
from readout_math import exact_budget,ideal_margin_outer_bounds,fraction_json,f32_scaled_integers
from candidate_plan import construct,ROSTER


def jsonify(x):
    if isinstance(x,Fraction):return fraction_json(x)
    if isinstance(x,dict):return {k:jsonify(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)):return [jsonify(v) for v in x]
    return x


def evaluate_old(bound,tail,receiver,counts):
    import torch
    ctx=bound['context'];out=[]
    for i,row in enumerate(bound['old72']['rows']):
        counts['PRICE_pair_started']+=1
        p=price_row_replay(ctx,row['tensors']['scorer3_input'])
        counts['PRICE_pair_completed']+=1
        rec={'index':i,'kind':row['metadata']['kind'],'price_unmerged_hex':p['unmerged'].hex(),'price_merged_hex':p['merged'].hex()}
        if i>=32:
            counts['ACT_tail_started']+=1
            a=replay_act_tail(ctx,tail,receiver,row['tensors']['act_input'],p['unmerged'])
            counts['ACT_tail_completed']+=1
            rec.update(action_hex=a['action_logits'].hex(),action_decision=a['decisions'])
        out.append(rec)
    return out


def capture_compatibility(bound,outputs,counts):
    import torch
    ctx=bound['context'];rows=[]
    for i,(original,observed) in enumerate(zip(bound['old72']['rows'],outputs)):
        p0=original['tensors']['price_logits'];p1=bytes.fromhex(observed['price_unmerged_hex'])
        drift=logit_drift(p0,p1,7,scale=32.)
        arg=price_argmax_stability(p0,p1)
        item={'index':i,'price':drift,'argmax_equal':arg['argmax_equal']}
        ok=drift['within_declared_residual'] and arg['argmax_equal']
        if i>=32:
            a0=original['tensors']['action_logits'];a1=bytes.fromhex(observed['action_hex'])
            ad=logit_drift(a0,a1,2,scale=32.)
            with torch.no_grad():
                original_gate=ctx['modules']['resident_action_v2_research'].v2_action_inference(ctx['tensor'](a0,(1,2)),ctx['profile'])
            counts['original_capture_v2_decision_calls']+=1
            same=original_gate['recommendations']==observed['action_decision']['recommendations']
            item.update(ACT=ad,ACT_research_signal_equal=same)
            ok=ok and ad['within_declared_residual'] and same
        item['passed']=ok;rows.append(item)
    return {'passed':all(x['passed'] for x in rows),'rows':rows,'word_parity_claimed':False}


def price_metrics(rows,labels):
    import numpy as np
    z=np.array([np.frombuffer(bytes.fromhex(x['price_unmerged_hex']),dtype='<f4').astype(np.float64) for x in rows])
    y=np.asarray(labels,dtype=np.int64);pred=z.argmax(axis=1)
    shift=z-z.max(axis=1,keepdims=True);prob=np.exp(shift);normal=prob.sum(axis=1,keepdims=True);prob/=normal
    ce=np.log(normal[:,0])-shift[np.arange(len(y)),y]
    brier=np.sum((prob-np.eye(7)[y])**2,axis=1)
    confusion=np.zeros((7,7),dtype=np.int64)
    for a,b in zip(y,pred):confusion[a,b]+=1
    return {'rows':len(y),'correct':int(np.sum(pred==y)),'accuracy':float(np.mean(pred==y)),
            'raw_logit_CE':float(np.mean(ce)),'Brier':float(np.mean(brier)),
            'confusion':confusion.tolist(),'per_row_correct':(pred==y).tolist(),
            'per_row_CE':ce.tolist(),'per_row_Brier':brier.tolist(),
            'metric_arithmetic':'F64 stable statistics on original unmerged F32 logits; no temperature change'}


def factor_word_distance(original,candidate):
    parts={}
    for name in ('model.scorer.3.A','model.scorer.3.B'):
        p=f32_scaled_integers(original.tensors[name].raw)
        q=f32_scaled_integers(candidate.tensors[name].raw)
        parts[name]=Fraction(sum((a-b)**2 for a,b in zip(p,q)),1<<298)
    return {'squared_by_factor':{k:fraction_json(v) for k,v in parts.items()},
            'total_squared':fraction_json(sum(parts.values())),
            'center':'Original latest stored A/B words, distinct from the original parent effective-weight norm center',
            'admission_budget':False}


def merged_comparison(outputs):
    rows=[logit_drift(bytes.fromhex(x['price_unmerged_hex']),bytes.fromhex(x['price_merged_hex']),7)
          for x in outputs]
    return {'rows':len(rows),'changed_F32_words':sum(x['changed_F32_words'] for x in rows),
            'max_absolute_drift':max((x['max_absolute_drift'] for x in rows),default=0.),
            'all_word_equal':all(x['exact_F32_word_equality'] for x in rows),
            'acceptance_gate':False,'quality_metrics_use_original_unmerged_outputs':True}


def run(protocol_path,expected_parent):
    p,c,protocol_sha=load_approved(protocol_path,'phase_A')
    if c['candidate_roster']!=list(ROSTER):raise ValueError('FIXED_24_ROSTER')
    limits=c['resources']
    if limits['CPU_seconds']!=180 or limits['wall_seconds']!=240 or limits['output_bytes']!=128*1024**2:
        raise ValueError('REVIEWED_RESOURCE_CONTRACT')
    if not 1024**3<=limits['AS_bytes']<=12*1024**3:raise ValueError('ADDRESS_SPACE_CAP')
    resource.setrlimit(resource.RLIMIT_CPU,(180,181))
    resource.setrlimit(resource.RLIMIT_AS,(limits['AS_bytes'],limits['AS_bytes']))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    if os.nice(0)<15:os.nice(15-os.nice(0))
    death=install(expected_parent)
    verify_manifest(c['source_manifest_pin']);verify_manifest(c['input_manifest_pin'])
    verify_runtime(c['numeric_profile_pin'])
    parent=Path(c['output_directory']).parent
    if os.statvfs(parent).f_bavail*os.statvfs(parent).f_frsize<c['minimum_free_bytes']:
        raise ValueError('MINIMUM_FREE_SPACE')
    evidence=Evidence(c['output_directory'],limits['output_bytes']-2*1024**2)
    counts={'PRICE_pair_started':0,'PRICE_pair_completed':0,'ACT_tail_started':0,'ACT_tail_completed':0,
            'original_norm_started':0,'original_norm_completed':0,'original_capture_v2_decision_calls':0,
            'candidate_artifact_attempts':0,'candidate_artifacts_written':0,'real_fitting_events_started':0,
            'quantization_attempts_started':0,'quantization_attempts_completed':0,
            'real_fitting_events_completed':0,'new_encoder_calls':0,'new480_output_reads':0,'native_owner_calls':0}
    t=time.monotonic();bound=None;failure=None;summary=[]
    evidence.json('WORKER_STARTED.json',{'protocol_sha256':protocol_sha,'event_key':c['event_key'],'parent_death_guard':death,'counts':counts})
    try:
        import numpy as np
        import torch
        torch.set_num_threads(1)
        torch.set_num_interop_threads(1)
        runtime_profile=cpu_runtime_boundary(evidence,'CPU_STATE_BEFORE_CONSTRUCTOR.json',torch,c['numeric_profile_pin'])
        spec=unique_json(read_pin(c['runtime_spec_pin']['path'],c['runtime_spec_pin']['sha256']))
        rng_before=sha(torch.get_rng_state().numpy().tobytes())
        torch.random.default_generator.manual_seed(2026122010)
        rng_after_seed=sha(torch.get_rng_state().numpy().tobytes())
        construct_wall=time.monotonic();construct_cpu=time.process_time()
        bound=load_bound_context(spec)
        ctx=bound['context'];original=bound['original_adapter']
        evidence.json('MAPPED_IMAGES_AFTER_CONSTRUCTOR.json',verify_loaded_image_membership(runtime_profile))
        cpu_runtime_boundary(evidence,'CPU_STATE_AFTER_CONSTRUCTOR.json',torch,c['numeric_profile_pin'])
        evidence.json('CONSTRUCTOR_ACCOUNTING.json',{'CPU_default_generator_seed':2026122010,
            'CPU_default_generator_manual_seed_calls':1,'RNG_state_before_seed_sha256':rng_before,
            'RNG_state_after_seed_sha256':rng_after_seed,'RNG_state_after_construction_sha256':sha(torch.get_rng_state().numpy().tobytes()),
            'profiled_CPU_rng_operator_counts':None,'dynamic_native_rng_operator_counts_observed':False,
            'diagnostic_torch_profiler_initialized':False,
            'constructor_count_basis':'Pinned original source and returned adapter count; no dynamic native operator tracing.',
            'nn_Linear_base_instances':len(ctx['adapters']),
            'local_torch_Generator_instances_from_pinned_constructor_source':3,
            'local_torch_Generator_seeds_from_pinned_source':[20261007,20261008,2026100801],
            'wrapper_class_names':[type(x).__name__ for x in ctx['adapters'].values()],
            'wall_seconds':time.monotonic()-construct_wall,'CPU_seconds':time.process_time()-construct_cpu,
            'random_initializers_are_overwritten_before_evaluation':True,
            'whole_model_or_encoder_initialized':False,'scope':'Original constructor and following CPU-boundary verification I/O are included; no diagnostic profiler. Native RNG counts are unobserved; PCG64 controls are separate.'})
        counts['original_norm_started']+=1
        latest_words,baseline_norm=effective_and_original_norm(ctx,original)
        counts['original_norm_completed']+=1
        if not baseline_norm['within_profile']:raise ValueError('ORIGINAL_LATEST_OUTSIDE_ORIGINAL_BUDGET')
        parent_words={name:raw_f32(tensor) for name,tensor in ctx['parents'].items()}
        budget=exact_budget(parent_words,latest_words)
        evidence.json('EXACT_IDEAL_BUDGET.private.json',jsonify(budget))
        for name,raw in latest_words.items():evidence.write('latest_effective/'+name+'.f32le',raw)
        tail,tail_sha=compile_original_act_tail(bound['common'],spec['common_source']['sha256'])
        receiver=bind_act_receiver(ctx,bound['act0']['act_head.0.weight'],bound['act0']['act_head.0.bias'])
        evidence.json('TAIL_BINDING.json',{'original_tail_AST_sha256':tail_sha,'original_common_sha256':spec['common_source']['sha256'],'encoder_initialized':False})
        baseline=evaluate_old(bound,tail,receiver,counts)
        evidence.json('BASELINE_OUTPUTS.private.json',baseline)
        compatibility=capture_compatibility(bound,baseline,counts)
        evidence.json('BASELINE_COMPATIBILITY.private.json',compatibility)
        if not compatibility['passed']:raise ValueError('NOOP_CAPTURE_COMPATIBILITY_FAILED_NO_FIT')
        old=bound['old72']['rows'];labels=[x['metadata']['target_class'] for x in old[:32]]
        raw_train=b''.join(x['tensors']['scorer3_input'] for x in old[:32])
        H=np.frombuffer(raw_train,dtype='<f4').astype(np.float64).reshape(32,7,768)
        C=np.frombuffer(b''.join(x['tensors']['scorer3_input'] for x in old[32:]),dtype='<f4').astype(np.float64).reshape(40,7,768)
        bounds=ideal_margin_outer_bounds(raw_train,parent_words['scorer.3'],labels,budget['nominal_radius_squared'])
        evidence.json('TRAIN32_IDEAL_OUTER_BOUNDS.private.json',bounds)
        evidence.json('MAPPED_IMAGES_BEFORE_FIT.json',verify_loaded_image_membership(runtime_profile))
        evidence.json('FITTING_STARTED.json',{'candidate_roster':list(ROSTER),'new480_outputs_permitted':False})
        counts['real_fitting_events_started']+=1
        plan=construct(H,labels,C,np.frombuffer(parent_words['scorer.3'],dtype='<f4').astype(np.float64),np.frombuffer(latest_words['scorer.3'],dtype='<f4').astype(np.float64),budget,release=True)
        counts['real_fitting_events_completed']+=1
        evidence.json('CONSTRUCTION_ACCOUNTING.json',plan['accounting'])
        evidence.json('MAPPED_IMAGES_AFTER_FIT.json',verify_loaded_image_membership(runtime_profile))
        base_row=raw_f32(ctx['adapters']['scorer.3'].base.weight)
        direct_norms={}
        for record in plan['records']:
            name=record['arm'];item={k:v for k,v in record.items() if k!='ideal_row'}
            if record['status']=='CONSTRUCTION_FAILED':
                summary.append(item);evidence.json('arms/'+name+'/RESULT.json',item);continue
            try:
                if record['status']=='USE_ORIGINAL_ARTIFACT_BYTES':candidate=original
                else:
                    evidence.write('arms/'+name+'/ideal_row.f64le',np.asarray(record['ideal_row'],dtype='<f8').tobytes())
                    counts['quantization_attempts_started']+=1
                    candidate=canonical_row_artifact(original,base_row,record['ideal_row'])
                    counts['quantization_attempts_completed']+=1
                counts['candidate_artifact_attempts']+=1
                artifact=evidence.write('arms/'+name+'/adapter.safetensors',candidate.raw)
                counts['candidate_artifacts_written']+=1
                item.update(artifact=artifact,storage_completed=True)
                candidate=type(original).parse(read_pin(evidence.root/artifact['path'],artifact['sha256']))
                item['factor_word_distance_from_original_latest']=factor_word_distance(original,candidate)
                if name=='original_latest_noop':words,norm,outputs=latest_words,baseline_norm,baseline
                else:
                    counts['original_norm_started']+=1
                    words,norm=effective_and_original_norm(ctx,candidate)
                    counts['original_norm_completed']+=1
                    item.update(original_norm_report=norm,within_original_three_layer_budget=norm['within_profile'])
                    outputs=evaluate_old(bound,tail,receiver,counts)
                evidence.write('arms/'+name+'/stored_effective_row.f32le',words['scorer.3'])
                evidence.json('arms/'+name+'/OLD72_OUTPUTS.private.json',outputs)
                guards=[]
                for index in range(32,72):
                    b=baseline[index];q=outputs[index]
                    guards.append(protected_row_guard(bytes.fromhex(b['price_unmerged_hex']),bytes.fromhex(q['price_unmerged_hex']),bytes.fromhex(b['action_hex']),bytes.fromhex(q['action_hex']),b['action_decision'],q['action_decision']))
                item.update(status='STORED_AND_REPLAYED',artifact=artifact,original_norm_report=norm,
                    train32_metrics=price_metrics(outputs[:32],labels),original40_protection=guards,
                    within_original_three_layer_budget=norm['within_profile'],
                    protection_required=name.startswith('protect40__'),
                    protection_pass=all(g['protected_pass'] for g in guards),
                    merged_unmerged_PRICE_comparison=merged_comparison(outputs),
                    ACT_research_signal_diagnostic={
                        'rows':40,
                        'PRICE_answers_changed_vs_noop':sum(not g['same_noop_PRICE_answer'] for g in guards),
                        'v2_research_recommendations_changed_vs_noop':sum(not g['original_v2_research_recommendation_equal'] for g in guards),
                        'ACT_logit_rows_with_changed_F32_words':sum(not g['ACT']['exact_F32_word_equality'] for g in guards),
                        'historical_parent_correctness_labels_used':False,
                        'edited_answer_correctness_or_trading_cost_computed':False,
                        'scope':'Recommendation and answer-change diagnostics only. Old parent_correct labels do not automatically label an edited answer. protect40 additionally requires the same PRICE answer and original research recommendation.'},
                    allowed_factor_changes=original.changes(candidate,{'model.scorer.3.A','model.scorer.3.B'}),
                    quality_admission=False)
                if name.endswith('__direct_ridge'):direct_norms[name.split('__')[0]]=norm['layers']['scorer.3']['delta_squared']
                if name.endswith('__norm_matched_random'):
                    d=direct_norms.get(name.split('__')[0]);v=norm['layers']['scorer.3']['delta_squared']
                    err=abs(v**.5-d**.5)/(d**.5) if d else (0. if v==0 else None)
                    item['stored_parent_norm_match_relative_error']=err
                    item['stored_parent_norm_match_pass']=err is not None and err<=1e-3
            except (MemoryError,TimeoutError,ResourceLimitError):
                raise
            except (ValueError,FloatingPointError,OverflowError) as exc:
                item.update(status='STORAGE_OR_REPLAY_FAILED',reason=type(exc).__name__+':'+str(exc),quality_admission=False)
            summary.append(item);evidence.json('arms/'+name+'/RESULT.json',jsonify(item))
        if [x['arm'] for x in summary]!=list(ROSTER):raise ValueError('ALL_24_TERMINALS_REQUIRED')
        verify_manifest(c['source_manifest_pin']);verify_manifest(c['input_manifest_pin']);verify_runtime(c['numeric_profile_pin'],loaded=True)
        if sha(read_stable(protocol_path))!=protocol_sha:raise ValueError('PROTOCOL_CHANGED')
    except (MemoryError,TimeoutError,ResourceLimitError):
        raise
    except Exception as exc:
        failure=type(exc).__name__+':'+str(exc)
    finally:
        if bound is not None:restore_all_factors(bound['context'],bound['original_adapter'])
    result={'status':'CANDIDATES_COMPLETE_NO_480_READ' if failure is None else 'FAILED_NO_RETRY',
            'failure':failure,'protocol_sha256':protocol_sha,'counts':counts,'arms':summary,
            'worker_wall_until_final_receipts':time.monotonic()-t,
            'worker_CPU_sample':resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
            'quality_admission':False,'incomplete_PRICE_pair_internal_calls_not_assumed_complete':True,
            'original_in_memory_factors_restored':bound is not None,'new480_output_reads':0}
    evidence.json('RESULT.json',jsonify(result));evidence.finish()
    return 0 if failure is None else 1


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',required=True);parser.add_argument('--expected-parent',type=int,required=True)
    args=parser.parse_args();sys.exit(run(args.protocol,args.expected_parent))
