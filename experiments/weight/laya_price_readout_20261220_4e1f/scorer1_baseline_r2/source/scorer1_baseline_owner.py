"""Once-only CPU owner for released original scorer1 saved-input NOOP qualification."""
from pathlib import Path
import argparse
import json
import os
import resource
import signal
import subprocess
import sys
import time
from experiment_support import load_approved,read_pin,read_stable,unique_json,canonical,sha


def create_json(path,obj):
    with path.open('xb') as f:f.write(canonical(obj));f.flush();os.fsync(f.fileno())


def main(protocol_path,phase='scorer1_baseline_qualification'):
    started=time.monotonic();cpu0=time.process_time()
    if phase!='scorer1_baseline_qualification':raise ValueError('OWNER_PHASE')
    p,c,protocol_sha=load_approved(protocol_path,phase)
    cpu_limit,wall_limit,expected_status=45,75,'SCORER1_BASELINE_COMPATIBILITY_PASSED'
    root=Path(c['owner_directory'])
    if not root.is_absolute() or root.parent.resolve()!=root.parent or Path(c['output_directory'])!=root/'worker':
        raise ValueError('FROZEN_OWNER_OUTPUT_PATH')
    wp=c['worker_pin'];read_pin(wp['path'],wp['sha256'])
    if c['resources']['wall_seconds']!=wall_limit or c['resources']['CPU_seconds']!=cpu_limit:
        raise ValueError('WALL_CPU_CONTRACT')
    root.mkdir(mode=0o700)
    create_json(root/'OWNER_INTENT.json',{'event_key':c['event_key'],'protocol_sha256':protocol_sha,
        'owner_calls':1,'replay_allowed':False,'phase':phase,'new480_reads_authorized':False})
    env=os.environ.copy();env.update(OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1',PYTHONHASHSEED='0',
        NUMEXPR_NUM_THREADS='1',HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1',USE_TF='0',
        PYTHONDONTWRITEBYTECODE='1',HIP_VISIBLE_DEVICES='',ROCR_VISIBLE_DEVICES='')
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    termination=None;rss_peak=0
    child_launch=time.monotonic()
    with (root/'worker.stdout').open('xb') as stdout,(root/'worker.stderr').open('xb') as stderr:
        bootstrap="import sys,runpy,pathlib; p=sys.argv.pop(1); sys.path.insert(0,str(pathlib.Path(p).parent)); sys.argv[0]=p; runpy.run_path(p,run_name='__main__')"
        proc=subprocess.Popen([sys.executable,'-I','-B','-c',bootstrap,wp['path'],
            '--protocol',str(Path(protocol_path).resolve()),'--expected-parent',str(os.getpid())],
            env=env,stdout=stdout,stderr=stderr,start_new_session=True)
        while proc.poll() is None:
            elapsed=time.monotonic()-started
            try:
                for line in Path('/proc/'+str(proc.pid)+'/status').read_text().splitlines():
                    if line.startswith('VmRSS:'):rss_peak=max(rss_peak,int(line.split()[1])*1024)
            except FileNotFoundError:pass
            if elapsed>wall_limit:termination='WALL_LIMIT'
            if rss_peak>c['resources']['RSS_bytes']:termination='RSS_LIMIT'
            if sum((root/x).stat().st_size for x in ('worker.stdout','worker.stderr'))>1024**2:
                termination='LOG_OUTPUT_LIMIT'
            if termination:
                try:os.killpg(proc.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    try:os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    proc.wait()
                break
            time.sleep(.05)
        code=proc.wait()
    child_wall=time.monotonic()-child_launch;after=resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    error=None;result={};result_path=Path(c['output_directory'])/'RESULT.json';terminal_files=0;result_sha=None
    try:
        if sha(read_stable(protocol_path))!=protocol_sha:raise ValueError('PROTOCOL_CHANGED')
        result_raw=read_stable(result_path,cap=16*1024**2)
        result=unique_json(result_raw);result_sha=sha(result_raw)
        if result['protocol_sha256']!=protocol_sha:raise ValueError('WORKER_PROTOCOL')
        manifest_path=Path(c['output_directory'])/'MANIFEST.json'
        manifest=unique_json(read_stable(manifest_path))
        expected={'MANIFEST.json'}
        for item in manifest['files']:
            q=Path(item['path'])
            if q.is_absolute() or '..' in q.parts:raise ValueError('TERMINAL_RELATIVE_PATH')
            if item['path'] in expected:raise ValueError('DUPLICATE_TERMINAL_MEMBER')
            data=read_pin(Path(c['output_directory'])/q,item['sha256'],cap=c['resources']['output_bytes'])
            if len(data)!=item['bytes']:raise ValueError('TERMINAL_LENGTH')
            expected.add(item['path']);terminal_files+=1
        actual={str(x.relative_to(c['output_directory'])) for x in Path(c['output_directory']).rglob('*') if x.is_file()}
        if actual!=expected:raise ValueError('TERMINAL_FILE_DOMAIN')
        if result.get('new480_output_reads')!=0:raise ValueError('PHASE_A_480_SCOPE')
        counts=result.get('counts',{})
        expected_counts={'rows_started':72,'rows_completed':72,
            'scorer1_unmerged_started':72,'scorer1_unmerged_completed':72,
            'scorer_GELU_started':72,'scorer_GELU_completed':72,
            'scorer3_unmerged_started':72,'scorer3_unmerged_completed':72,
            'ACT_tail_started':40,'ACT_tail_completed':40,'original_saved_ACT_v2_decision_calls':40,
            'runtime_profile_hash_passes_started':4,'runtime_profile_hash_passes_completed':4,
            'row_loaded_image_membership_checks':72,'real_fit_calls':0,'gradient_updates':0,
            'encoder_calls':0,'native_owner_calls':0,'new480_output_reads':0,'candidate_artifacts_created':0}
        if result.get('status')==expected_status:
            if counts!=expected_counts:raise ValueError('BASELINE_EXACT_COMPLETION_COUNTS')
            if [x.get('index') for x in result.get('rows',[])]!=list(range(72)):
                raise ValueError('BASELINE_EXACT_ROW_ORDER')
            if not all(result.get(x) is True for x in ('all_72_compatibility_passed',
                    'in_memory_parameter_words_unchanged','terminal_identity_recheck_completed')):
                raise ValueError('BASELINE_COMPATIBILITY_OR_IDENTITY')
        if any(result.get(x)!=0 for x in ('real_fit_calls','encoder_calls','native_owner_calls','calibration_evaluations')):
            raise ValueError('BASELINE_SCOPE')
    except Exception as exc:error=type(exc).__name__+':'+str(exc)
    wall=time.monotonic()-started;owner_cpu=time.process_time()-cpu0
    passed=(code==0 and termination is None and wall<=wall_limit and child_cpu+owner_cpu<=cpu_limit and error is None
            and result.get('status')==expected_status)
    wall=time.monotonic()-started;owner_cpu=time.process_time()-cpu0
    output_bytes=sum(x.stat().st_size for x in root.rglob('*') if x.is_file())
    if wall>wall_limit or child_cpu+owner_cpu>cpu_limit or output_bytes+16384>c['resources']['output_bytes']:
        passed=False
        if termination is None:termination='WHOLE_EVENT_TERMINAL_RESOURCE_LIMIT'
    receipt={'status':'COMPLETE' if passed else 'FAILED_NO_RETRY','event_key':c['event_key'],
        'protocol_sha256':protocol_sha,'phase':phase,'exit_code':code,'termination':termination,'identity_error':error,
        'child_CPU_seconds_full_reaped':child_cpu,'owner_CPU_until_receipt_sample':owner_cpu,
        'combined_CPU_until_receipt_sample':child_cpu+owner_cpu,
        'child_launch_to_reaped_exit_wall_seconds':child_wall,
        'wall_until_receipt_sample_including_terminal_hash_closure':wall,
        'timing_excludes_final_receipt_write_and_process_exit':True,
        'worker_peak_RSS_bytes_observed':rss_peak,'output_bytes_before_owner_receipt':output_bytes,
        'worker_result_sha256':result_sha,
        'terminal_files_verified':terminal_files,'owner_calls':1,'science_retry_allowed':False,
        'new480_output_reads':result.get('new480_output_reads'),'quality_admission':False,
        'partial_head_calls_without_a_complete_worker_terminal':'UNKNOWN_NOT_ZERO' if not result else 'See retained started/completed counts; never infer unrecorded operations are zero',
        'candidate_edit_or_fit_authorized':False,
        'RSS_scope':'Periodic child-process observation, not an aggregate cgroup or guaranteed continuous RSS bound; address-space limit is separately enforced in the child.',
        'nested_worker_CPU_must_not_be_added':True}
    create_json(root/'OWNER_RESULT.json',receipt);print(json.dumps(receipt))
    return 0 if passed else 1


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',required=True)
    parser.add_argument('--phase',choices=('scorer1_baseline_qualification',),default='scorer1_baseline_qualification')
    args=parser.parse_args();sys.exit(main(args.protocol,args.phase))
