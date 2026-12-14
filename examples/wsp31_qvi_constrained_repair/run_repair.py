"""Frozen two-parent QVI experiment controller; never modifies a live model."""
from pathlib import Path
import argparse
from fractions import Fraction as F
import json
import os
import signal
import time
import traceback
import highs_adapter_v2 as adapter
from repair_problem import TAU,RADIUS
from input_binding import HERE,load_inputs,module,require,sha
from full_forward import ForwardBudget
from repair_case import ExperimentDeadline,utc,save,file_reference,case_run

PARENTS=['trained_raw','trained_anchored_folded']
PRIVATE_SUFFIXES=('baseline.npz','selection.json','lp.json','lp_upper.json','qp.json',
                  'candidate.hcsnq','actual_delta.json','qp_bound.json','candidate.npz')
PUBLIC_STAGES=('BEFORE_BASELINE','BEFORE_LP','BEFORE_QP','BEFORE_CANDIDATE','DEADLINE_PARTIAL')


def identities(directory,allowed):
    result=[]
    for path in sorted(directory.iterdir()):
        require(path.is_file() and not path.is_symlink(),'Unexpected result directory entry')
        require(path.name in allowed,'Undeclared output file: '+path.name)
        result.append(file_reference(path))
    return result


def source_check(protocol):
    for category in ('source_sha256','qualification_evidence_sha256'):
        for name,expected in protocol[category].items():
            path=HERE/name
            require(path.is_file() and not path.is_symlink(),'Bound source missing: '+name)
            require(path.resolve().is_relative_to(HERE),'Source path escapes bundle')
            require(sha(path.read_bytes())==expected,'Bound source hash differs: '+name)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--source-cache',required=True)
    parser.add_argument('--protocol-sha256',required=True)
    parser.add_argument('--output',required=True)
    parser.add_argument('--private-output',required=True)
    args=parser.parse_args()
    os.umask(0o077)
    source_cache=Path(args.source_cache).resolve(strict=True)
    output=Path(args.output).resolve();private=Path(args.private_output).resolve()
    for path in (output,private):
        require(not path.is_relative_to(HERE) and not HERE.is_relative_to(path),'Outputs overlap frozen source')
        require(not path.is_relative_to(source_cache) and not source_cache.is_relative_to(path),
                'Outputs overlap original input cache')
    require(not output.is_relative_to(private) and not private.is_relative_to(output),'Output roots overlap')
    output.mkdir(parents=True,exist_ok=False);private.mkdir(parents=True,exist_ok=False)
    start,cpu=time.perf_counter(),time.process_time()
    budget=ForwardBudget(472);cases=[];failure=None;protocol={};inputs=None
    progress=dict(stage='source_and_protocol_check',lp_attempts=0,qp_attempts=0,parents_loaded=0)
    profile=None;status='EXECUTION_FAILED'
    def deadline(signum,frame):
        raise ExperimentDeadline('Declared 1800-second inner experiment deadline')
    try:
        raw=(HERE/'PROTOCOL_FROZEN.json').read_bytes()
        require(sha(raw)==args.protocol_sha256,'Outer-pinned protocol hash differs')
        protocol=json.loads(raw);source_check(protocol)
        require(protocol['parents']==PARENTS,'Parent order changed')
        require(protocol['maximum_original_oracle_batch_calls']==472,'Forward budget changed')
        require(protocol['maximum_highs_run_calls']==4,'Solver run budget changed')
        require(protocol['maximum_lp_attempts']==2 and protocol['maximum_qp_attempts']==2,'Stage budget changed')
        require(F(protocol['tau'])==TAU and F(protocol['physical_linf_radius'])==RADIUS,'Declared domain differs')
        require(F(protocol['minimum_norm_gap_max'])==F(1,2**30),'Minimum norm gap gate changed')
        require(protocol['inner_deadline_seconds']==1800,'Deadline changed')
        require(adapter.RUN_CALLS==0,'Adapter already ran before this experiment')
        profile=adapter.assert_profile()
        require(len(os.sched_getaffinity(0))==1,'Expected exactly one bound CPU')
        require(all(os.environ.get(k)=='1' for k in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS')),
                'Thread limits must be set before this process imports NumPy')
        save(output/'RUN_STARTED.json',dict(utc=utc(),protocol_sha256=sha(raw),profile=profile,
            parents=PARENTS,maximum_original_oracle_batch_calls=472,maximum_highs_run_calls=4,
            maximum_lp_attempts=2,maximum_qp_attempts=2,inner_deadline_seconds=1800,
            no_solver_or_model_retry=True,production_model_writes=0))
        signal.signal(signal.SIGALRM,deadline);signal.setitimer(signal.ITIMER_REAL,1800)
        progress['stage']='numeric_runtime_profile'
        public_runtime,private_runtime=module(HERE/'vendor/profile_runtime.py','_wsp31_runtime_profile').profile()
        save(output/'NUMERIC_PROFILE.json',public_runtime);save(private/'RUNTIME_PROFILE.json',private_runtime)
        progress['stage']='load_public_original_inputs'
        inputs=load_inputs(protocol,source_cache);progress['parents_loaded']=len(inputs['parents'])
        save(output/'INPUT_BINDING.json',inputs['binding_summary'])
        save(private/'INPUT_AUDIT.json',inputs['audit'])
        oracle=module(source_cache/(inputs['qio'].NATIVE+'fixtures/numpy_oracle.py'),
                      '_wsp31_original_numpy_oracle')
        for name in PARENTS:
            result=case_run(name,inputs,oracle,protocol,output,private,budget,progress)
            save(output/('CASE_'+name+'.json'),result);cases.append(result)
        progress['stage']='verify_original_parent_retention'
        for name in PARENTS:
            path=source_cache/protocol['parent_artifacts'][name]['path']
            require(path.read_bytes()==inputs['parents'][name]['bytes'],'Original cached parent changed')
        require(adapter.RUN_CALLS<=4,'Actual HiGHS run count exceeded')
        require(progress['lp_attempts']<=2 and progress['qp_attempts']<=2,'Stage attempt count exceeded')
        status='FIXED_CASES_OBSERVED';progress['stage']='complete'
    except BaseException as error:
        failure=dict(type=type(error).__name__,message=str(error),stage=progress['stage'],
                     traceback=traceback.format_exc(),utc=utc())
        save(output/'FAILURE.json',failure)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
    private_allowed={'INPUT_AUDIT.json','RUNTIME_PROFILE.json'}
    private_allowed.update(name+'__'+suffix for name in PARENTS for suffix in PRIVATE_SUFFIXES)
    private_files=identities(private,private_allowed)
    result=dict(schema='wsp31-two-fixed-cases-v1',status=status,completed_utc=utc(),
        protocol_sha256=args.protocol_sha256,profile=profile,
        wall_seconds=time.perf_counter()-start,cpu_seconds=time.process_time()-cpu,
        cases=cases,completed_case_reports=len(cases),accepted_cases=sum(c['accepted'] for c in cases),
        failure=failure,progress=progress,budget=budget.summary(),actual_highs_run_calls=adapter.RUN_CALLS,
        private_artifacts=private_files,production_parameter_writes=0,live_rollback_claim=False,
        private_old_archive_scientific_input=False,private_old_archive_transmitted_to_colab=False,
        old_ten_arm_results_unchanged=True,official_test_arrays_deserialized=0,
        development_used_as_constraints=True,independent_validation_set=False,
        scope='Two exposed finite train/development fixtures; physical 90-word affine readout only',
        unseen_quality_claim=False,global_ndu_optimality_claim=False,
        full_166_word_repair_claim=False,hia_forward_claim=False)
    save(output/'RESULTS.json',result)
    public_allowed={'RUN_STARTED.json','NUMERIC_PROFILE.json','INPUT_BINDING.json',
                    'RESULTS.json','FAILURE.json'}
    public_allowed.update('CASE_'+name+'.json' for name in PARENTS)
    public_allowed.update(name+'__'+stage+'.json' for name in PARENTS for stage in PUBLIC_STAGES)
    manifest=dict(schema='wsp31-allowlisted-output-manifest-v1',
        public_files=identities(output,public_allowed),private_files=private_files,
        public_contents_exclude_parameter_arrays=True,utc=utc())
    save(output/'MANIFEST.json',manifest)
    complete=dict(status=status,accepted_cases=result['accepted_cases'],failure=failure is not None,
        results_sha256=sha((output/'RESULTS.json').read_bytes()),
        manifest_sha256=sha((output/'MANIFEST.json').read_bytes()),
        actual_highs_run_calls=adapter.RUN_CALLS,budget=budget.summary(),utc=utc())
    save(output/'COMPLETE.json',complete)
    print(json.dumps(complete,sort_keys=True,allow_nan=False),flush=True)
    return 0 if failure is None else 1


if __name__=='__main__':
    raise SystemExit(main())
