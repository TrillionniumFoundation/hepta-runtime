"""Single existing-e6 functional transaction; no model/quality evaluation."""
from pathlib import Path
import json,os,resource,sys,time,traceback
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,pin_read,sha,stable_read
from native_driver import Journal,NativeSet
from actual_binding import stored_inputs,verify_box_input,projection_join,verify_R4_input
from owner_binding import unwrap,make_forward,make_inverse,patch_wire,expected_subject,verify_operation_response,verify_artifact,same
from recorded_mcp import RecordedMcp
from check_cached_e6 import check as cached_binding
from actual_control import check_closure,validate_success_result

def main():
    need(not sys.flags.optimize and sys.flags.isolated==sys.flags.no_site==1,'isolated unoptimized worker')
    need(len(sys.argv)==3,'protocol SHA and child output directory')
    raw=stable_read(ROOT/'PROTOCOL_FROZEN.json',1<<20);psha=sha(raw)
    need(psha==sys.argv[1],'fixed protocol');p=parse(raw)
    need(str(ROOT)==p['frozen_root'] and sys.executable==p['python_executable'],'fixed host paths')
    out=Path(sys.argv[2]);need(str(out)==p['execution_root']+'/worker','fixed child output')
    out.mkdir(mode=0o700,exist_ok=False);j=Journal(out,p['counter_caps'])
    start=time.process_time();wall=time.monotonic();client=None;error=None;result_data=None;close_error=None
    try:
        check_closure(ROOT,p)
        need(os.sched_getaffinity(0)==set(p['cpu_affinity']) and os.getpriority(os.PRIO_PROCESS,0)==p['nice'],'CPU placement')
        need(resource.getrlimit(resource.RLIMIT_CPU)==(p['worker_cpu_seconds'],)*2,'worker CPU bound')
        need(resource.getrlimit(resource.RLIMIT_AS)==(p['worker_address_space_bytes'],)*2,'worker address-space bound')
        j.bump('cached_binding_started','saved_quality_metadata_binding_intent')
        cached=cached_binding(ROOT/'inputs')
        j.save('CACHED_VALUE_BINDING.json',cached);j.bump('cached_binding_returned','saved_quality_metadata_binding_complete')
        need(cached['original46686_passed'] is True and cached['original49_predicates_passed'] is True,'old target protection')
        need(cached['cached_quality_admitted'] is False,'existing fixed negative endpoint')
        values=stored_inputs(ROOT,p);verify_box_input(ROOT,p,values)
        native=NativeSet(ROOT,p['kernels'],j)
        projected,join=projection_join(native.call(p['cases'][0]),values)
        j.save('PLANNER_CAUSAL_BINDING.json',join)
        j.save('R4_INPUT_CAUSAL_BINDING.json',verify_R4_input(ROOT,p,values,projected))
        native.call(p['cases'][1])
        forward=make_forward(p,psha);wire,header,binding=patch_wire(values['R3_head'],projected,forward,p)
        j.save('ACTUAL_PATCH_REQUEST.json',forward);j.save('PLANNED_OWNER_PATCH_REQUEST.bin',wire)
        j.save('OWNER_REQUEST_BINDING.json',binding)
        state=Path(p['state_dir']);state.mkdir(mode=0o700,exist_ok=False)
        fd=os.open(state.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
        client=RecordedMcp(Path(p['runtime_binary']['path']),ROOT/'actual_inputs/RUNTIME_CONFIG.json',out/'MCP.stderr',j)
        result_data=owner_transaction(client,j,p,values,forward,cached)
        closed=client.close();need(closed['graceful_exit'] is True and closed['process_returncode']==0,'normal MCP EOF')
        check_closure(ROOT,p)
        need(j.counts==p['counter_caps'],'all four-call path counts exactly completed')
    except BaseException as exc:error={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    finally:
        if client is not None and client.close_result is None and j.counts['MCP_EOF_started']==0:
            try:client.close()
            except BaseException as exc:close_error={'type':type(exc).__name__,'message':str(exc)}
    passed=error is None and close_error is None and result_data is not None
    child=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':'hepta.e6-owner.actual-functional-result.v1','execution_key':p['execution_key'],
        'protocol_sha256':psha,'status':'PASS_EXISTING_E6_REJECTED_AND_R3_BYTES_RESTORED' if passed else 'FAILED_OR_UNKNOWN',
        'passed':passed,'counts':j.counts,'error':error,'MCP_close_error':close_error,'transaction':result_data,
        'CPU_seconds_worker_increment':time.process_time()-start,'CPU_seconds_reaped_MCP_children':child.ru_utime+child.ru_stime,
        'child_CPU_is_already_in_parent_wait4_scope':True,'wall_seconds_worker':time.monotonic()-wall,
        'scope':p['scope'],'retry_count':0}
    if passed:
        try:validate_success_result(result,p,psha)
        except BaseException as exc:
            passed=False;result.update(passed=False,status='FAILED_OR_UNKNOWN',
                error={'type':type(exc).__name__,'message':str(exc),'phase':'final_result_schema'})
    j.save('RESULT.json',result);print(json.dumps(result));return 0 if passed else 1

def owner_transaction(client,j,p,values,forward,cached):
    listed=client.request('tools/list',{})
    need(type(listed) is dict and type(listed.get('tools')) is list,'actual tool inventory')
    names=[t['name'] for t in listed['tools']]
    need(len(names)==len(set(names)) and all(t in names for t in
        ['weight_gzip_f64_patch','weight_gzip_f64_subject','weight_gzip_f64_restore']),'installed F64 research owner routes')
    j.bump('owner_operations_started','owner_patch_intent',request_id=p['patch_request_id'])
    response=unwrap(client.call('weight_gzip_f64_patch',forward),p)
    subject=response['subject'];aid=subject['artifact_id']
    want=expected_subject(p,aid,forward,len(values['e6_gzip']))
    verify_operation_response(response,p,want)
    complete=unwrap(client.call('weight_gzip_f64_subject',{'artifact_id':aid}),p)
    same(complete,want,'separate owner complete subject after patch')
    check,wire=verify_artifact(p,complete,forward,values['R3_gzip'],values['e6_gzip'],values['R3_head'],values['e6_head'])
    j.save('CANDIDATE_COMPLETE.json',check);j.save('ACTUAL_OWNER_PATCH_REQUEST.bin',wire)
    j.bump('owner_operations_verified','owner_patch_and_full_readback_verified',artifact_id=aid)
    j.bump('whole_gzip_readbacks_verified','candidate_entire_gzip_equals_old_e6')
    gate=cached['cached_full177_reference_r3']
    admitted=all(value is True for value in gate.values())
    need(admitted is False and cached['complete_candidate_gzip']['sha256']==check['whole_gzip_sha256'],
         'cached negative value gate applies only to entire identical model')
    decision={'schema':'hepta.e6-owner.cached-quality-controller-decision.v1',
        'complete_candidate_gzip_sha256':check['whole_gzip_sha256'],'artifact_id':aid,
        'cached_result_sha256':p['cached_quality_result_sha256'],'gate':gate,'admitted':False,
        'original49_passed':True,'original46686_passed':True,'new_quality_forwards':0,
        'not_owner_internal_atomic_NDU_transaction':True,'next_action':'explicit_original_R3_byte_restore'}
    j.save('CACHED_QUALITY_REJECTION.json',decision)
    inverse=make_inverse(forward,p,aid)
    j.save('ACTUAL_INVERSE_PATCH_REQUEST.json',inverse)
    j.bump('owner_operations_started','owner_restore_intent',request_id=p['restore_request_id'],artifact_id=aid)
    response=unwrap(client.call('weight_gzip_f64_restore',{'request_id':p['restore_request_id'],'artifact_id':aid}),p)
    restored_id=response['subject']['artifact_id'];need(restored_id!=aid,'separate inverse artifact')
    restored_want=expected_subject(p,restored_id,inverse,len(values['R3_gzip']),aid)
    verify_operation_response(response,p,restored_want)
    complete=unwrap(client.call('weight_gzip_f64_subject',{'artifact_id':restored_id}),p)
    same(complete,restored_want,'separate owner complete subject after restore')
    restored,inverse_wire=verify_artifact(p,complete,inverse,values['e6_gzip'],values['R3_gzip'],values['e6_head'],values['R3_head'],aid)
    need(restored['non_q_raw_commitment_sha256']==check['non_q_raw_commitment_sha256'],'same retained non-Q identity through inverse')
    j.save('RESTORED_COMPLETE.json',restored);j.save('ACTUAL_OWNER_INVERSE_REQUEST.bin',inverse_wire)
    j.bump('owner_operations_verified','owner_restore_and_full_readback_verified',artifact_id=restored_id)
    j.bump('whole_gzip_readbacks_verified','restored_entire_gzip_equals_original_R3')
    return {'candidate_artifact_id':aid,'restored_artifact_id':restored_id,
        'candidate_whole_gzip_sha256':check['whole_gzip_sha256'],'restored_whole_gzip_sha256':restored['whole_gzip_sha256'],
        'quality_admitted':False,'restored_exact_original_gzip':True,'historical_R3_protection_failures_retained':2,
        'actual_native_calls_verified':4,'direct_native_calls':2,'owner_native_calls':2,
        'immutable_artifact_copies':2,'new_parameter_candidates':0,'new_quality_evaluations':0,
        'owner_model_parses_source_derived_normal_path':14,'owner_source_Q_norms_source_derived_normal_path':7,
        'owner_Q_norm_square_terms_source_derived':1029,'owner_internal_quality_transaction':False,
        'source_derived_counts_not_instrumented':True,'production_eligible':False}

if __name__=='__main__':raise SystemExit(main())
