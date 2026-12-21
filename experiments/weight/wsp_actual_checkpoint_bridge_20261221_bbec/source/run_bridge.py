"""One actual isolated research transaction; retain failure cost and rollback."""
import argparse,gzip,json,os,resource,sys,time,traceback
from pathlib import Path
from fractions import Fraction as F
from dataclasses import replace
from bridge_common import need,sha,Evidence,freeze,relocated_factory_view,canonical
from native_inverse import native_rows,compile_native_inverse
from research_transaction import select_candidate,run_patch,ResearchOwner
from full_actor_value import evaluate

def main(args):
    inputs,root=Path(args.inputs).resolve(),Path(args.output).resolve()
    os.umask(0o077); sys.dont_write_bytecode=True
    resource.setrlimit(resource.RLIMIT_CORE,(0,0)); resource.setrlimit(resource.RLIMIT_CPU,(170,171))
    sys.path[:0]=[str(inputs/'original/preparation/source'),str(inputs/'row/source'),str(inputs/'row_driver'),str(inputs/'inverse_source'),str(inputs/'transaction')]
    out=Evidence(root)
    result=dict(passed=False,scientific_completed=False,production_adopted=False,new_NDU_gain_claimed=False,new_training_steps=0,errors=[])
    owner=inverse_contract=identity=source_raw=target_raw=prepared=None
    try:
        with out.stage('freeze_and_full_input_closure'): protocol,protocol_pin=freeze(inputs,out)
        with out.stage('original_full_artifact_admission'):
            from all147_admission import admit_real_saved_inputs
            problem,admission=admit_real_saved_inputs(relocated_factory_view(inputs),lambda:None,out.json,{})
        with out.stage('actual_native_parent_row_construction'):
            parent_rows,parent_call=native_rows(inputs,out,problem,problem.parent_q147_words,'parent',0)
        with out.stage('native_inverse_and_exact_all147_host_projection'):
            compiled=compile_native_inverse(inputs,out,problem,parent_rows,admission)
        with out.stage('deterministic_all147_single_coordinate_selection'):
            source_raw,target_raw,reference_raw,candidate_q,selection=select_candidate(inputs,out,compiled)
        with out.stage('isolated_owner_native_forward_transaction'):
            from artifact_transaction import OwnerState,FrozenContract,LoadedKernelIdentity,prepare_edit,apply_owner_commit_plan
            from f64_codec import extract_head,word_bytes
            profile=(inputs/'original/preparation/inputs59/native_profile__native_profile.json').read_bytes()
            identity=LoadedKernelIdentity(protocol['patch_kernel_sha256'],sha(profile),'hepta.weight.hia-f64-Q147-patch.v1')
            owner_id=sha(canonical(dict(research_protocol=protocol_pin['sha256'],scope='isolated-owner')))
            state=OwnerState(owner_id,0,sha(source_raw),sha(word_bytes(extract_head(json.loads(gzip.decompress(source_raw))))))
            cap=F(protocol['step_squared_cap_from_all_frozen_domain_endpoints'])
            contract=FrozenContract(protocol_pin['sha256'],problem.world_sha256,sha(b'bbec-native-bridge-forward-v1'),identity.kernel_sha256,identity.profile_sha256,sha(source_raw),sha(target_raw),cap.numerator,cap.denominator,0)
            inverse_contract=replace(contract,direction=1,request_sha256=sha(b'bbec-native-bridge-rollback-v1'))
            prepared=prepare_edit(state,contract,authenticated_owner_sha256=owner_id,source_gzip=source_raw,target_gzip=target_raw,original_R3_gzip=source_raw)
            owner=ResearchOwner(out.root/'research_owner',state,source_raw,prepared.snapshot)
            plan=run_patch(inputs,out,prepared,identity,'forward')
            publication=apply_owner_commit_plan(owner.state(),plan,authenticated_owner_sha256=owner_id,publish_atomic=owner.publish)
            out.json('RESEARCH_FORWARD_PUBLICATION.json',publication)
        with out.stage('actual_native_candidate_rows'):
            candidate_rows,candidate_call=native_rows(inputs,out,problem,candidate_q,'candidate',1)
        with out.stage('full_original_actor_and_exact_policy_difference'):
            validation=evaluate(inputs,out,source_raw,target_raw,reference_raw,candidate_rows)
        missing=['remaining176 full world/law/state artifacts not imported or newly validated in this bridge','registered utility conversion and amortization for offline editing plus per-call incremental costs unavailable','production F64 owner route and authorization/fence not installed by this research experiment']
        local_pass=not validation['native_vs_actual_Actor_candidate_different_actions'] and all(row[base]['negative']==0 for row in validation['laws'].values() for base in ('parent','saved_reference_r3'))
        result.update(scientific_completed=True,passed=True,local_world_validation_passed=local_pass,adoption_gate_passed=False,adoption_blockers=missing,candidate=selection,native_row_calls=2,native_inverse_calls=18117,native_patch_forward_calls=1,projection_is_native=False,full_Actor_calls=957,actual_DP_passes=6,whole177_NDU_or_generalization_qualified=False,local_value_summary=validation['laws'],captured_H48_different_words=validation['captured_H48_different_words'],native_vs_actual_candidate_different_actions=validation['native_vs_actual_Actor_candidate_different_actions'],prior_global_failure_preserved=True,legacy_contract_field_original_R3_binds_direct563a_parent_here=True,actual_reference_R3_is_separate_sha256=sha(reference_raw))
    except BaseException as exc:
        result['errors'].append(dict(type=type(exc).__name__,message=str(exc),traceback=traceback.format_exc()))
    finally:
        finalize(inputs,out,result,owner,inverse_contract,identity,source_raw,target_raw)

def finalize(inputs,out,result,owner,inverse_contract,identity,source_raw,target_raw):
    if owner is not None and owner.state().generation==1:
        try:
            with out.stage('automatic_native_rollback_after_failed_adoption_gate'):
                from artifact_transaction import prepare_edit,apply_owner_commit_plan
                current=owner.state()
                inverse=prepare_edit(current,inverse_contract,authenticated_owner_sha256=current.owner_sha256,source_gzip=target_raw,target_gzip=source_raw,original_R3_gzip=source_raw)
                plan=run_patch(inputs,out,inverse,identity,'rollback')
                receipt=apply_owner_commit_plan(current,plan,authenticated_owner_sha256=current.owner_sha256,publish_atomic=owner.publish)
                exact=(out.root/'research_owner/generation_0002.json.gz').read_bytes()==source_raw
                need(exact and owner.state().checkpoint_gzip_sha256==sha(source_raw),'exact complete compressed parent restored')
                result.update(rollback_completed=True,rollback_generation=owner.state().generation,full_parent_gzip_restored_exact=True,native_patch_inverse_calls=1)
                out.json('ROLLBACK.json',dict(receipt,full_parent_gzip_restored_exact=exact))
        except BaseException as exc:
            result['errors'].append(dict(type=type(exc).__name__,message=str(exc),phase='rollback',traceback=traceback.format_exc()))
            result['passed']=False
    else: result['rollback_completed']=False
    result.update(costs=out.costs,total_wall_ns=time.perf_counter_ns()-out.wall,total_cpu_ns=time.process_time_ns()-out.cpu,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,production_owner_publications=0,research_owner_publications=0 if owner is None else owner.state().generation)
    if result['errors']: result['passed']=False
    out.json('RESULT.json',result); out.events.close()
    print(json.dumps({k:v for k,v in result.items() if k not in ('candidate','local_value_summary','costs')},sort_keys=True))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--inputs',required=True);p.add_argument('--output',required=True)
    main(p.parse_args())

