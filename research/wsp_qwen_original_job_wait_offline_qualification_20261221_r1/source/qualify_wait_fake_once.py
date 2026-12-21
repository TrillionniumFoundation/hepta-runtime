"""Prepared offline state-machine regression. No provider or model imports."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import resource
import signal
import sys
import time

from host_support import check_pins, file_identity, json_file
from wait_original_job import initial_state, wait_original_job

IDENTITY = {'job_id': 'synthetic-job-1', 'payload_sha256': 'a'*64,
            'code_sha256': 'b'*64, 'endpoint': 'synthetic-endpoint',
            'kernel_id': 'synthetic-kernel', 'session_id': 'synthetic-session',
            'remote_dir': '/synthetic/job-1', 'submit_attempts': 0, 'state': 'queued'}


class FakeClock:
    def __init__(self):
        self.value = 0.0
    def monotonic(self):
        return self.value
    def sleep(self, seconds):
        assert 0 <= seconds <= 1
        self.value += seconds


class FakeStop:
    def is_set(self):
        return False


def status(state='running'):
    value = dict(IDENTITY, state=state, submit_attempts=1)
    if state in ('succeeded', 'failed', 'cancelled', 'timed_out'):
        value['cloud_receipt'] = {k: value[k] for k in
            ('job_id', 'payload_sha256', 'endpoint', 'kernel_id', 'session_id')}
        value['cloud_receipt'].update(state=state, exit_code=0 if state=='succeeded' else 1,
            cloud_execution_stopped=True, cloud_process_group_alive=False)
        value['artifacts'] = {n:{'remote_path':IDENTITY['remote_dir']+'/'+n+'.bin',
            'size':0,'sha256':hashlib.sha256(b'').hexdigest()} for n in ('stdout','stderr')}
    return value


def raw_response(value, exit_code=0):
    return {'local_error':None,'parse_error':None,'exit_code':exit_code,
            'response':value,'raw_evidence_directory':'synthetic-only',
            'local_child_reaped':True,'stdout_bytes':0,'stderr_bytes':0}


class FakeRunner:
    def __init__(self, clock, return_at, exit_code=0, reply=None):
        self.clock, self.return_at, self.exit_code = clock, return_at, exit_code
        self.reply = reply
        self.result = None
        self.stops = 0
    def poll(self):
        if self.result is None and self.clock.value >= self.return_at:
            self.result = self.reply if self.reply is not None else raw_response(status(), self.exit_code)
        return self.result
    def stop_local(self):
        self.stops += 1
        self.return_at = self.clock.value
        self.exit_code = -15
        self.poll()
    def finish(self):
        assert self.poll() is not None
        return self.result


class FakeSink:
    def __init__(self):
        self.offset = 0
        self.accepted = 0
    def accept(self, item, job_id):
        assert item['job_id'] == job_id and type(item['verified']) is bool
        self.accepted += 1


class FakeCLI:
    def __init__(self, clock, statuses, reads, return_at=0, exit_code=0, run_reply=None):
        self.clock, self.statuses, self.reads = clock, list(statuses), list(reads)
        self.return_at, self.exit_code = return_at, exit_code
        self.run_reply = run_reply
        self.calls, self.submits, self.runs = [], 0, 0
    def submit_once(self):
        self.submits += 1
        assert self.submits == 1
        return dict(IDENTITY)
    def run_once(self):
        self.runs += 1
        assert self.runs == 1
        return FakeRunner(self.clock, self.return_at, self.exit_code, self.run_reply)
    def call(self, label, action, args, timeout, mutating=False):
        assert action == 'run' and not mutating
        assert args[0] in ('status','read') and args[1:3] == ['--job-id',IDENTITY['job_id']]
        assert 0 < timeout <= 60
        self.calls.append({'verb':args[0],'args':args,'timeout':timeout,'at':self.clock.value})
        self.clock.value += 0.01
        if args[0] == 'status':
            value = self.statuses.pop(0) if self.statuses else status()
            if type(value) is dict and set(value)=={'scripted_raw'}:
                return value['scripted_raw']
            return raw_response(value)
        value = self.reads.pop(0) if self.reads else False
        if type(value) is dict and set(value)=={'scripted_raw'}:
            return value['scripted_raw']
        if value == 'error':
            return raw_response({'error':'ConnectionError'},2)
        return raw_response({'job_id':IDENTITY['job_id'],'verified':value})


def exercise(root, name, statuses, reads, *, return_at=0, exit_code=0,
             expected_error=None, expect_stops=0, run_reply=None):
    folder = root/name
    folder.mkdir(mode=0o700)
    clock = FakeClock()
    cli = FakeCLI(clock,statuses,reads,return_at,exit_code,run_reply)
    submitted, runner = cli.submit_once(), cli.run_once()
    state = initial_state()
    error = None
    result = None
    try:
        result = wait_original_job(cli,{'ordinal':0},submitted,runner,FakeSink(),
            folder,3900,FakeStop(),lambda:None,state,clock=clock)
    except ValueError as exc:
        error = str(exc)
    assert error == expected_error, (error,expected_error)
    assert cli.submits == 1 and cli.runs == 1
    assert not any(x['verb'] in ('submit','run','cancel') for x in cli.calls)
    assert state['observations'] == len(cli.calls) <= 256
    assert state['reads'] <= 256 and state['statuses'] <= 128
    assert runner.stops == expect_stops
    assert clock.value <= 3900
    if expected_error is None:
        assert result['state']=='succeeded' and state['terminal'] is not None
    return {'case':name,'passed':True,'virtual_elapsed':clock.value,
        'synthetic_submit_calls':cli.submits,'synthetic_run_calls':cli.runs,
        'observation_calls':len(cli.calls),'reads':state['reads'],'statuses':state['statuses'],
        'local_cli_stop_calls':runner.stops,'expected_error':expected_error,
        'actual_provider_calls':0,'actual_model_calls':0}


class BudgetStop(BaseException):
    pass


def main():
    started=time.monotonic()
    cpu=time.process_time()
    for which,soft,hard in (
        (resource.RLIMIT_CPU,10,11),
        (resource.RLIMIT_AS,256<<20,256<<20),
        (resource.RLIMIT_FSIZE,2<<20,2<<20)):
        old=resource.getrlimit(which)
        assert all(v==resource.RLIM_INFINITY or v>=w for v,w in zip(old,(soft,hard)))
        resource.setrlimit(which,(soft,hard))
    def stop(signum,frame):
        raise BudgetStop('OFFLINE_FIXTURE_RESOURCE_LIMIT')
    signal.signal(signal.SIGALRM,stop)
    signal.signal(signal.SIGXCPU,stop)
    signal.alarm(20)
    ap=argparse.ArgumentParser()
    ap.add_argument('--output',required=True)
    ap.add_argument('--protocol',required=True)
    ap.add_argument('--protocol-sha256',required=True)
    args=ap.parse_args()
    protocol_path=Path(args.protocol)
    assert protocol_path.is_absolute()
    protocol_pin=file_identity(protocol_path,2097152)
    assert protocol_pin['sha256']==args.protocol_sha256
    protocol=json_file(protocol_path)
    assert protocol['schema']=='hepta.qwen.original_job_wait.preparation.v1'
    assert protocol['status']=='APPROVED_OFFLINE_ONCE'
    assert protocol['event_key']=='wsp-qwen-original-job-wait-offline-4e1f-20261221-v1'
    base=Path(__file__).resolve().parent.parent
    assert str(base)==protocol['preparation_root']
    fixed_pins=[protocol[k] for k in ('source_manifest_pin','input_manifest_pin',
                                    'root_release_pin','runtime_profile_pin')]
    check_pins(base,fixed_pins)
    source_manifest=json_file(base/protocol['source_manifest_pin']['path'])
    input_manifest=json_file(base/protocol['input_manifest_pin']['path'])
    profile=json_file(base/protocol['runtime_profile_pin']['path'])
    assert str(Path(sys.executable).resolve())==profile['executable']['path']
    assert sys.version==profile['sys_version']
    check_pins(base,[profile['executable']])
    release=json_file(base/protocol['root_release_pin']['path'])
    assert release['event_key']==protocol['event_key']
    assert release['status']=='APPROVED_OFFLINE_ONCE'
    pre_pins=check_pins(base,source_manifest['files']+input_manifest['files'])
    root=Path(args.output)
    assert root.is_absolute() and str(root)==protocol['offline_fixture']['output_path']
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    results=[]
    failure=None
    try:
        original_content_error=json_file(base/'evidence/c01_read_failure033_original/RETURN.json')
        original_content_stdout=json.loads((base/'evidence/c01_read_failure033_original/stdout.bin').read_bytes())
        assert original_content_error['response']==original_content_stdout=={
            'error':'IntegrityError','code':'contents_non_success_response'}
        cases=[
            ('run_returned_running_then_terminal',[status(),status('succeeded')],[True],{}),
            ('stream_failure_status_fallback',[status(),status(),status('succeeded')],
                ['error'],{}),
            ('local_cli_error_but_authoritative_terminal',[status('succeeded')],[],
                {'exit_code':2,'run_reply':raw_response(None,2)}),
            ('absolute_deadline_no_reset',[status()],[False],
                {'return_at':577.978,'expected_error':'OBSERVATION_DEADLINE_EXHAUSTED'}),
            ('wrong_payload_rejected',[dict(status(),payload_sha256='c'*64)],[],
                {'expected_error':'OBSERVATION_IDENTITY_payload_sha256'}),
            ('terminal_before_local_cli_returns',[status('succeeded')],[True],
                {'return_at':10000,'expect_stops':1}),
            ('run_log_cap_cannot_be_hidden_by_timeout',[status('succeeded')],[],
                {'run_reply':dict(raw_response(None,2),stdout_bytes=524289,
                    local_error={'kind':'FINAL_LOCAL_CLI_TIMEOUT'}),
                 'expected_error':'RUN_LOCAL_LOG_CAP'}),
            ('run_identity_conflict_not_repaired_by_status',[status('succeeded')],[],
                {'run_reply':raw_response(dict(status(),payload_sha256='c'*64)),
                 'expected_error':'RUN_IDENTITY_payload_sha256'}),
            ('actual_read033_content_error_status_recovery',[status(),status('succeeded')],
                [{'scripted_raw':original_content_error}],{}),
            ('same_content_error_in_status_not_exempt',
                [{'scripted_raw':original_content_error}],[],
                {'expected_error':'OBSERVATION_OFFICIAL_INTEGRITY_FAILURE'}),
        ]
        for name,states,reads,kw in cases:
            result=exercise(root,name,states,reads,**kw)
            results.append(result)
            with (root/(name+'.json')).open('x') as f:
                json.dump(result,f,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
        post_pins=check_pins(base,source_manifest['files']+input_manifest['files'])
        check_pins(base,fixed_pins+[profile['executable']])
        assert file_identity(protocol_path,2097152)==protocol_pin
        assert pre_pins==post_pins
        total=sum(p.stat().st_size for p in root.rglob('*') if p.is_file())
        assert total<=8<<20 and time.monotonic()-started<=20 and time.process_time()-cpu<=10
    except BaseException as exc:
        failure={'type':type(exc).__name__,'message':str(exc)[:240]}
    out={'schema':'hepta.qwen.original_job_wait.offline_regression.v1',
         'event_key':protocol['event_key'],'protocol_sha256':protocol_pin['sha256'],
         'status':'COMPLETE' if failure is None and len(results)==10 else 'FAILED_NO_RETRY',
         'cases':results,'failure':failure,'actual_provider_calls':0,'actual_model_calls':0,
         'scope':'New wait helper under explicit fake clock/CLI/runner/sink; not a live provider or full scientific-collection test',
         'source_input_count':len(pre_pins),'source_input_final_hashes_passed':failure is None,
         'cpu_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-started,
         'timing_scope':'Through case records, before RESULT serialization; outer exit and final gates also required'}
    with (root/'RESULT.json').open('x') as f:
        json.dump(out,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    total=sum(p.stat().st_size for p in root.rglob('*') if p.is_file())
    assert total<=8<<20 and time.monotonic()-started<=20 and time.process_time()-cpu<=10
    signal.alarm(0)
    return 0 if out['status']=='COMPLETE' else 1


if __name__=='__main__':
    raise SystemExit(main())
