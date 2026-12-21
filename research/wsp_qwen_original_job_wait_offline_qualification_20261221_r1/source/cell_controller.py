"""Exactly one submitted cell and one cloud dispatch, with durable observation."""
from pathlib import Path
import time

from formal_cli import response
from host_support import file_identity, private_dir, remaining
from stream_sink import StreamSink, canonical, need, write_once
from terminal_collection import TERMINAL, collect_terminal, verify_terminal
from wait_original_job import initial_state, wait_original_job


def validate_job(job, cell, bound, *, queued=False):
    need(type(job) is dict and type(job.get('job_id')) is str, 'PROVIDER_JOB_OBJECT')
    need(job.get('code_sha256') == cell['launcher_sha256'], 'PROVIDER_CODE_IDENTITY')
    for key, bkey in (('endpoint','endpoint'), ('kernel_id','kernel_id'),
                      ('session_id','client_session_id')):
        need(job.get(key) == bound[bkey], 'PROVIDER_RUNTIME_IDENTITY_'+key)
    need(type(job.get('payload_sha256')) is str and len(job['payload_sha256']) == 64,
         'PROVIDER_PAYLOAD_IDENTITY')
    if queued:
        need(job.get('state') == 'queued' and job.get('submit_attempts') == 0,
             'SUBMISSION_NOT_FRESH_QUEUED')
    return job


def continuation_decision(transport, owner, worker):
    """Correctness is deliberately absent from the dependency decision."""
    if transport.get('status') not in ('VERIFIED_TERMINAL_TRANSPORT',
            'VERIFIED_TERMINAL_ARTIFACTS_WITH_INCOMPLETE_STREAM') or owner is None:
        return {'qualified':False,'reason':'NO_VERIFIED_TERMINAL_OWNER'}
    if transport.get('owner_tail_acceptance',{}).get('verified') is not True:
        return {'qualified':False,'reason':'FINAL_OWNER_STREAM_TAIL_GATE_NOT_VERIFIED'}
    eligibility = owner.get('eligibility')
    if not isinstance(eligibility, dict) or type(eligibility.get('qualification_eligible')) is not bool:
        return {'qualified':False,'reason':'MISSING_EXPLICIT_ENVIRONMENT_ELIGIBILITY'}
    collected = (owner.get('one_child_started') is True and
                 type(owner.get('child_exit_code')) is int and
                 owner.get('collection_complete') is True and
                 owner.get('final_owner_wall_within3570') is True)
    if not collected:
        return {'qualified':False,'reason':'CHILD_OR_COLLECTION_NOT_CERTIFIED',
                'eligibility':eligibility}
    if eligibility['qualification_eligible'] is not True:
        return {'qualified':False,'reason':'QUALIFICATION_OR_CACHE_OR_RUNTIME_FAILED',
                'eligibility':eligibility}
    return {'qualified':True,'reason':'EXPLICIT_PINNED_OWNER_QUALIFICATION_PASSED',
            'eligibility':eligibility,
            'scientific_status':worker.get('status') if isinstance(worker,dict) else None,
            'wrong_answers_do_not_block':True,
            'trusted_scientific_budget_failure_does_not_block':True,
            'accuracy_not_computed_by_controller':True}


def run_cell(cli, cell, bound, output, slot_deadline, stop_event, host_guard):
    root = private_dir(output)
    started = time.monotonic()
    deadline = min(started+3900, slot_deadline-120)
    need(deadline-started >= 3899, 'NO_FULL_CELL_AND_COLLECTION_BUDGET')
    source = Path(cell['launcher_path'])
    need(file_identity(source,262144) == {'bytes':cell['launcher_bytes'],
         'sha256':cell['launcher_sha256']}, 'CELL_LAUNCHER_PIN')
    write_once(root/'CELL_INTENT.json', canonical({'cell':cell,'runtime':{
        k:bound[k] for k in ('key','endpoint','kernel_id','client_session_id','profile_hash')},
        'original_c00':'UNKNOWN_PRESERVED','dispatches_allowed':1,
        'started_at_unix_ns':time.time_ns(),'cell_wall_and_collection_cap':3900})+b'\n')
    submitted = None
    runner = None
    sink = None
    run_started = None
    dispatch_attempted = False
    cancelled = False
    observation_state = initial_state()
    observed_terminal = None
    collected = None
    owner = worker = None
    error = None
    decision = {'qualified':False,'reason':'NOT_YET_EVALUATED'}

    def cancel_once():
        nonlocal cancelled
        if (cancelled or submitted is None or observed_terminal is not None
                or observation_state['terminal'] is not None):
            return
        cancelled = True
        try:
            value = cli.call('cancel_%02d'%cell['ordinal'], 'run',
                ['cancel','--job-id',submitted['job_id']], remaining(deadline,60), True)
            write_once(root/'CANCEL_RETURN.json', canonical(value)+b'\n')
        except BaseException as exc:
            write_once(root/'CANCEL_UNCONFIRMED.json', canonical({'type':type(exc).__name__,
                'cloud_stop_proof':False,'original_job_id':submitted['job_id']})+b'\n')

    try:
        host_guard()
        # Inspect the original key; absence is not inferred from an empty directory.
        inspect = response(cli.call('inspect_%02d'%cell['ordinal'], 'run',
            ['inspect-key','--key',cell['event_key']], remaining(deadline,60)))
        need(inspect.get('found') is False and inspect.get('absence_verified') is True
             and inspect.get('ledger_present') is True, 'CELL_KEY_NOT_PROVEN_FRESH')
        need(inspect.get('profile_hash') == bound['profile_hash'], 'CELL_PROFILE_IDENTITY')
        submit_result = cli.call('submit_%02d'%cell['ordinal'], 'run',
            ['submit','--key',cell['event_key'],'--code-file',str(source),
             '--artifact','QWEN_CELL_EVIDENCE.zip','--artifact','QWEN_CELL_OWNER.json',
             '--artifact','QWEN_CELL_RESULT.json','--wall-seconds','3600'], remaining(deadline,60), True)
        try:
            submitted = validate_job(response(submit_result),cell,bound,queued=True)
        except BaseException:
            # Observe this same key once. Never issue submit again or make a new key.
            inspected = response(cli.call('reconcile_submit_%02d'%cell['ordinal'],'run',
                ['inspect-key','--key',cell['event_key']],remaining(deadline,60)))
            need(inspected.get('found') is True and inspected.get('profile_hash') == bound['profile_hash'],
                 'SUBMIT_IDENTITY_UNKNOWN')
            submitted = validate_job(inspected.get('job'),cell,bound,queued=True)
        write_once(root/'SUBMITTED.json',canonical(submitted)+b'\n')
        sink = StreamSink(root/'stream',cell['event_key'])
        write_once(root/'DISPATCH_INTENT.json',canonical({'job_id':submitted['job_id'],
            'event_key':cell['event_key'],'run_invocations_allowed':1,
            'source_sha256':cell['launcher_sha256']})+b'\n')
        dispatch_attempted = True
        runner = cli.start('run_%02d'%cell['ordinal'],'run',
            ['run','--job-id',submitted['job_id']], min(3650,remaining(deadline,3650)),True)
        run_started = runner.process is not None
        observed_terminal = wait_original_job(cli, cell, submitted, runner, sink,
            root, deadline, stop_event, host_guard, observation_state)
        collected, owner, worker = collect_terminal(cli,cell,submitted,observed_terminal,
            sink,root/'collected',min(deadline,time.monotonic()+300))
        decision = continuation_decision(collected,owner,worker)
        need(file_identity(source,262144) == {'bytes':cell['launcher_bytes'],
             'sha256':cell['launcher_sha256']}, 'CELL_SOURCE_CHANGED_AFTER')
        host_guard()
    except BaseException as exc:
        error={'type':type(exc).__name__,'message':str(exc)[:400]}
        cancel_once()
        if runner is not None:
            runner.stop_local(); runner.finish()
        if runner is not None and not observation_state['run_return_recorded']:
            write_once(root/'RUN_RETURN.json',canonical(runner.result or runner.finish())+b'\n')
            observation_state['run_return_recorded'] = True
        decision={'qualified':False,'reason':'TRANSPORT_OR_IDENTITY_OR_RESOURCE_FAILURE',
                  'failure':error}
    finally:
        if sink is not None:
            sink.close()
            write_once(root/'OBSERVED_PREFIX_SUMMARY.json',canonical(sink.summary())+b'\n')
    final={'event_key':cell['event_key'],'ordinal':cell['ordinal'],
           'status':'COLLECTED_VERIFIED' if collected is not None and error is None else 'FAILED_OR_UNKNOWN_PRESERVED',
           'error':error,'submitted_job_id':submitted.get('job_id') if submitted else None,
           'run_dispatch_intent_recorded':dispatch_attempted,'local_run_cli_child_started':run_started,'read_attempts_including_failures':observation_state['reads'],
           'status_attempts_including_failures':observation_state['statuses'],
           'observation_attempts_including_failures':observation_state['observations'],
           'stream_disabled_after_transport_error':observation_state['stream_disabled'],
           'cancel_invoked':cancelled,'provider_terminal_state':(observed_terminal or observation_state['terminal'] or {}).get('state'),
           'original_model_actual_counts':worker.get('counts') if isinstance(worker,dict) else 'UNKNOWN_NOT_ZERO',
           'scientific_status':worker.get('status') if isinstance(worker,dict) else None,
           'continuation':decision,'elapsed_seconds':time.monotonic()-started,
           'no_new_attempt_on_failure':True,'model_accuracy_not_graded':True}
    write_once(root/'CELL_CONTROLLER_RESULT.json',canonical(final)+b'\n')
    return final
