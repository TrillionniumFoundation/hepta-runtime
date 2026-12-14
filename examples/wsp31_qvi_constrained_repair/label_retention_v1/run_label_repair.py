"""Unique two-parent retained-baseline run; never writes a production model."""
from pathlib import Path
import argparse
from fractions import Fraction as F
import json
import os
import signal
import time
import traceback
from bindings import HERE,UPSTREAM,PARENTS,verify_source,fixed_rules,activate_upstream,read_prior_protocol,read_bound,require,sha

PRIVATE_SUFFIXES=('lp.json','lp_upper.json','qp.json','candidate.hcsnq',
                  'actual_delta.json','qp_bound.json','candidate.npz')
PUBLIC_STAGES=('BEFORE_LP','BEFORE_QP','BEFORE_CANDIDATE','DEADLINE_PARTIAL')


def identities(directory,allowed):
    files=[]
    for p in sorted(directory.iterdir()):
        require(p.is_file() and not p.is_symlink() and p.name in allowed,
                'Undeclared output entry: '+p.name)
        body=p.read_bytes();files.append(dict(name=p.name,bytes=len(body),sha256=sha(body)))
    return files


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--source-cache',required=True)
    ap.add_argument('--retained-inputs',required=True)
    ap.add_argument('--protocol-sha256',required=True)
    ap.add_argument('--output',required=True)
    ap.add_argument('--private-output',required=True)
    args=ap.parse_args();os.umask(0o077)
    raw=(HERE/'PROTOCOL_FROZEN.json').read_bytes()
    require(sha(raw)==args.protocol_sha256,'Outer-pinned new protocol differs')
    protocol=json.loads(raw);fixed_rules(protocol);verify_source(protocol)
    source_cache=Path(args.source_cache).resolve(strict=True)
    retained_root=Path(args.retained_inputs).resolve(strict=True)
    output=Path(args.output).resolve();private=Path(args.private_output).resolve()
    require(source_cache.is_dir() and retained_root.is_dir(),'Existing input directories required')
    for out in (output,private):
        for inp in (UPSTREAM,source_cache,retained_root):
            require(not out.is_relative_to(inp) and not inp.is_relative_to(out),'Outputs overlap inputs/source')
    require(not output.is_relative_to(private) and not private.is_relative_to(output),'Output roots overlap')
    output.mkdir(parents=True,exist_ok=False);private.mkdir(parents=True,exist_ok=False)
    start,cpu=time.perf_counter(),time.process_time()
    activate_upstream()
    import highs_adapter_v2 as adapter
    from input_binding import load_inputs,module
    from quality_gate import CandidateBudget
    from label_case import ExperimentDeadline,utc,save,case_run
    budget=CandidateBudget();cases=[];failure=None;profile=None;inputs=None
    progress=dict(stage='numeric_profile',lp_attempts=0,qp_attempts=0,parents_loaded=0)
    status='EXECUTION_FAILED'
    def deadline(signum,frame):raise ExperimentDeadline('Declared 1800-second inner deadline')
    signal.signal(signal.SIGALRM,deadline)
    signal.setitimer(signal.ITIMER_REAL,max(.000001,1800-(time.perf_counter()-start)))
    try:
        require(adapter.RUN_CALLS==0,'Adapter already used before experiment')
        profile=adapter.assert_profile()
        require(len(os.sched_getaffinity(0))==1,'Expected exactly one bound CPU')
        require(all(os.environ.get(k)=='1' for k in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS')),
                'Thread limits must precede NumPy import')
        save(output/'RUN_STARTED.json',dict(utc=utc(),protocol_sha256=sha(raw),parents=PARENTS,
            profile=profile,maximum_original_oracle_batch_calls=236,maximum_highs_run_calls=4,
            maximum_full_baselines=0,inner_deadline_seconds=1800,no_retry=True,
            production_parameter_writes=0,primary_gate=protocol['primary_gate'],secondary_gate=protocol['secondary_gate']))
        progress['stage']='retained_input_hashes'
        for name in PARENTS:
            for kind in ('baseline','selection'):read_bound(retained_root,protocol['retained_inputs'][name][kind])
        public_runtime,private_runtime=module(UPSTREAM/'vendor/profile_runtime.py','_wsp31_label_runtime').profile()
        save(output/'NUMERIC_PROFILE.json',public_runtime);save(private/'RUNTIME_PROFILE.json',private_runtime)
        progress['stage']='load_public_original_inputs'
        inputs=load_inputs(read_prior_protocol(),source_cache)
        inputs['retained_root']=retained_root;progress['parents_loaded']=len(inputs['parents'])
        binding=dict(parent_artifacts=read_prior_protocol()['parent_artifacts'],
            original_data_sha256=inputs['audit']['data_sha256'],original_split_sha256=inputs['audit']['split_sha256'],
            fit_rows=5999,development_rows=1495,original_source_files_verified=14,
            original_model_data_sources_public=True,new_baselines_recomputed=False,
            retained_wsp31_private_members_verified=4,retained_private_archive_sha256=protocol['retained_private_archive_sha256'],
            original_entry_source_downloads=0,historical_qvi90_archives_read=0,
            official_test_arrays_deserialized=0,official_test_rows_scored=0)
        save(output/'INPUT_BINDING.json',binding);save(private/'INPUT_AUDIT.json',inputs['audit'])
        oracle=module(source_cache/(inputs['qio'].NATIVE+'fixtures/numpy_oracle.py'),'_wsp31_label_original_oracle')
        for name in PARENTS:
            case=case_run(name,inputs,oracle,protocol,output,private,budget,progress)
            save(output/('CASE_'+name+'.json'),case);cases.append(case)
        progress['stage']='verify_original_inputs_retained'
        prior=read_prior_protocol()
        for name in PARENTS:
            require((source_cache/prior['parent_artifacts'][name]['path']).read_bytes()==inputs['parents'][name]['bytes'],
                    'Original parent changed')
            for kind in ('baseline','selection'):read_bound(retained_root,protocol['retained_inputs'][name][kind])
        require(adapter.RUN_CALLS<=4 and progress['lp_attempts']<=2 and progress['qp_attempts']<=2,
                'Actual solver budget exceeded')
        require(all(v['phase']=='candidate' for v in budget.summary()['full_model_evaluations']),
                'Unexpected baseline forward')
        status='FIXED_CASES_OBSERVED';progress['stage']='complete'
    except BaseException as error:
        failure=dict(type=type(error).__name__,message=str(error),stage=progress['stage'],
                     traceback=traceback.format_exc(),utc=utc())
        save(output/'FAILURE.json',failure)
    finally:signal.setitimer(signal.ITIMER_REAL,0)
    private_allowed={'INPUT_AUDIT.json','RUNTIME_PROFILE.json'}
    private_allowed.update(p+'__'+s for p in PARENTS for s in PRIVATE_SUFFIXES)
    private_files=identities(private,private_allowed)
    result=dict(schema='wsp31-two-fixed-label-closure-cases-v1',status=status,completed_utc=utc(),
        protocol_sha256=args.protocol_sha256,profile=profile,wall_seconds=time.perf_counter()-start,
        cpu_seconds=time.process_time()-cpu,cases=cases,completed_case_reports=len(cases),
        accepted_cases=sum(c['accepted'] for c in cases),failure=failure,progress=progress,
        budget=budget.summary(),actual_highs_run_calls=adapter.RUN_CALLS,private_artifacts=private_files,
        actual_new_baseline_forward_calls=0,production_parameter_writes=0,live_rollback_claim=False,
        original_wsp31_results_unchanged=True,old_ten_arm_results_unchanged=True,
        retained_wsp31_baselines_reused=True,historical_qvi90_private_archive_input=False,
        official_test_arrays_deserialized=0,development_used_as_constraints=True,
        independent_validation_set=False,unseen_quality_claim=False,global_ndu_optimality_claim=False,
        full_166_word_repair_claim=False,hia_forward_claim=False,optional_hia_validation_executed=False,
        scope='Two exposed fixtures; exact affine 90-word label closure and full original candidate oracle',
        closed_domain_failure_excludes_all_machine_edits=False,
        primary_gate=protocol['primary_gate'],secondary_gate=protocol['secondary_gate'])
    save(output/'RESULTS.json',result)
    public_allowed={'RUN_STARTED.json','NUMERIC_PROFILE.json','INPUT_BINDING.json','RESULTS.json','FAILURE.json'}
    public_allowed.update('CASE_'+p+'.json' for p in PARENTS)
    public_allowed.update(p+'__'+s+'.json' for p in PARENTS for s in PUBLIC_STAGES)
    save(output/'MANIFEST.json',dict(schema='wsp31-label-output-manifest-v1',
        public_files=identities(output,public_allowed),private_files=private_files,
        public_contents_exclude_parameter_arrays=True,utc=utc()))
    complete=dict(status=status,accepted_cases=result['accepted_cases'],failure=failure is not None,
        results_sha256=sha((output/'RESULTS.json').read_bytes()),manifest_sha256=sha((output/'MANIFEST.json').read_bytes()),
        actual_highs_run_calls=adapter.RUN_CALLS,budget=budget.summary(),utc=utc())
    save(output/'COMPLETE.json',complete);print(json.dumps(complete,sort_keys=True,allow_nan=False),flush=True)
    return 0 if failure is None else 1


if __name__=='__main__':raise SystemExit(main())
