"""Single create-only worker owner; all terminal outcomes and reaped cost retained."""
from pathlib import Path
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import time
import traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'source'))
from audit_runtime import (bootstrap,parent_guard,apply_limits,sufficient_for,budget,
    source_checks,runtime_checks,output_inventory,write_new,stop_child,pin_file,need)


def main():
    os.umask(0o077)
    started=time.monotonic();cpu0=time.process_time()
    expected=sys.argv[1];p=bootstrap(expected)
    parent_guard(int(os.environ['SB15_AUDIT_EXPECTED_PARENT_PID']))
    out=ROOT/'owner';out.mkdir(mode=0o700,exist_ok=False)
    child=None;attempted=False;error=None;worker=None;worker_pin=None;reaped=None
    r0=resource.getrusage(resource.RUSAGE_CHILDREN)
    before=r0.ru_utime+r0.ru_stime
    logs=(out/'worker.stdout',out/'worker.stderr')
    receipt={'schema':'hepta.sb15.exact-audit-owner.v1','event_key':p['event_key'],
             'protocol_sha256':expected,'passed':False,'worker_launch_attempts':0}
    try:
        need(shutil.disk_usage(ROOT).free>=p['resources']['minimum_free_output_bytes'], 'free output reserve')
        sufficient_for(p,'worker')
        receipt['runtime_before']=runtime_checks(p)
        argv=[p['runtime_python']['path'],'-I','-B',str(ROOT/'source/worker_once.py'),expected]
        write_new(out/'WORKER_INTENT.json',{'event_key':p['event_key'],'argv':argv,'attempt':1,
            'new_solver_Actor_DP_model_world_calls_permitted':0})
        with logs[0].open('xb') as stdout,logs[1].open('xb') as stderr:
            env=dict(os.environ);env['SB15_AUDIT_EXPECTED_PARENT_PID']=str(os.getpid())
            attempted=True;receipt['worker_launch_attempts']=1
            child=subprocess.Popen(argv,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,start_new_session=True)
            write_new(out/'WORKER_STARTED.json',{'pid':child.pid,'parent_pid':os.getpid()})
            apply_limits(p,'owner')
            while child.poll() is None:
                budget(p,'owner',started)
                need(time.monotonic()-started<p['resources']['owner_child_wall_seconds'], 'worker reap deadline')
                for path in logs:need(path.stat().st_size<=p['resources']['log_bytes_per_stream'],'live bounded log')
                time.sleep(.05)
            child.wait()
            need(time.monotonic()-started<p['resources']['owner_child_wall_seconds'], 'worker reap deadline')
            stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        for path in logs:need(path.stat().st_size<=p['resources']['log_bytes_per_stream'],'final bounded log')
        result_path=ROOT/'run/RESULT.json'
        worker_pin=pin_file(result_path)
        need(worker_pin['bytes']<=p['resources']['single_file_bytes'],'bounded worker result')
        worker=json.loads(result_path.read_bytes())
        need(type(worker) is dict and worker['protocol_sha256']==expected and worker['event_key']==p['event_key'],
             'actual worker identity')
        need(child.returncode==0 and worker['status']=='COMPLETE_EXACT_DIAGNOSTIC', 'complete worker, not a partial prefix')
        for key in ('new_solver_calls','new_feature_evaluations','new_model_or_tail_calls','new_Actor_calls',
                    'new_DP_calls','new_worlds_or_RNG_calls','new_candidates_or_parameter_edits',
                    'new_target_or_witness_selection'):
            need(worker[key]==0,'forbidden scientific call remains zero')
        need(worker['counts']['rows_completed']==179222 and worker['counts']['pair_pass_completed']==1,
             'complete single prescribed audit')
        receipt['passed']=True
    except BaseException as e:
        error=repr(e);receipt['traceback']=traceback.format_exc();receipt['passed']=False
    finally:
        try:reaped=stop_child(child)
        except BaseException as e:
            reaped={'started':child is not None,'reaped':False,'error':repr(e)};receipt['passed']=False
        try:
            receipt['sources_after']=source_checks(p)
            receipt['runtime_after']=runtime_checks(p)
            receipt['outputs_before_owner_result']=output_inventory(p)
            for path in logs:
                if path.exists():need(path.stat().st_size<=p['resources']['log_bytes_per_stream'],'complete final log extent')
            budget(p,'owner',started)
        except BaseException as e:
            receipt['terminal_identity_or_resource_error']=repr(e);receipt['passed']=False
        r1=resource.getrusage(resource.RUSAGE_CHILDREN)
        child_cpu=r1.ru_utime+r1.ru_stime-before
        if r1.ru_maxrss*1024>p['resources']['worker_RSS_bytes']:
            receipt['passed']=False;receipt['child_peak_RSS_rejected']=True
        receipt.update(error=error,worker_launch_attempted=attempted,reap=reaped,
            worker_result=worker_pin,worker_status=None if worker is None else worker.get('status'),
            counts_unknown_if_worker_result_missing=None if worker is None else False,
            returncode=None if child is None else child.returncode,
            reaped_worker_CPU_seconds=child_cpu,owner_CPU_seconds_in_main=time.process_time()-cpu0,
            owner_wall_seconds_in_main=time.monotonic()-started,
            child_peak_RSS_bytes=r1.ru_maxrss*1024,
            cost_scope='Owner main sample excludes final owner serialization/readback/print. Reaped child CPU is separate; outer includes both once.',
            resource_scope='Per-process RLIMITs and observed acceptance, no aggregate cgroup claim')
        identity=write_new(out/'OWNER_RESULT.json',receipt)
        inventory=output_inventory(p)
        budget(p,'owner',started)
        write_new(out/'OWNER_FINAL_ACCEPTANCE.json',{'event_key':p['event_key'],'protocol_sha256':expected,
            'passed':receipt['passed'],'owner_result':identity,'outputs_after_owner_result':inventory,
            'sample_before_this_small_acceptance_serialization':True})
        output_inventory(p)
        budget(p,'owner',started)
        signal.alarm(0)
        print(json.dumps({'passed':receipt['passed'],'owner_result':identity}),flush=True)
    return 0 if receipt['passed'] else 2


if __name__=='__main__':
    raise SystemExit(main())
