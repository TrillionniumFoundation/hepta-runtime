"""One local parent for the released owner; never retries an attempted worker."""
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
from audit_runtime import (bootstrap,apply_limits,sufficient_for,budget,source_checks,
    runtime_checks,output_inventory,write_new,stop_child,pin_file,need)


def main():
    os.umask(0o077)
    started=time.monotonic();cpu0=time.process_time()
    expected=sys.argv[1];p=bootstrap(expected)
    out=ROOT/'outer';out.mkdir(mode=0o700,exist_ok=False)
    child=None;attempted=False;error=None;owner=None;owner_pin=None;acceptance=None;reaped=None
    r0=resource.getrusage(resource.RUSAGE_CHILDREN)
    before=r0.ru_utime+r0.ru_stime
    logs=(out/'owner.stdout',out/'owner.stderr')
    receipt={'schema':'hepta.sb15.exact-audit-outer.v1','event_key':p['event_key'],
        'protocol_sha256':expected,'passed':False,'owner_launch_attempts':0}
    try:
        need(shutil.disk_usage(ROOT).free>=p['resources']['minimum_free_output_bytes'],'free output reserve')
        for role in ('worker','owner'):sufficient_for(p,role)
        receipt['runtime_before']=runtime_checks(p)
        argv=[p['runtime_python']['path'],'-I','-B',str(ROOT/'source/owner_once.py'),expected]
        write_new(out/'OWNER_INTENT.json',{'event_key':p['event_key'],'argv':argv,'attempt':1})
        with logs[0].open('xb') as stdout,logs[1].open('xb') as stderr:
            env=dict(os.environ);env['SB15_AUDIT_EXPECTED_PARENT_PID']=str(os.getpid())
            attempted=True;receipt['owner_launch_attempts']=1
            child=subprocess.Popen(argv,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,start_new_session=True)
            write_new(out/'OWNER_STARTED.json',{'pid':child.pid,'parent_pid':os.getpid()})
            apply_limits(p,'outer')
            while child.poll() is None:
                budget(p,'outer',started)
                need(time.monotonic()-started<p['resources']['outer_child_wall_seconds'],'owner reap deadline')
                for path in logs:need(path.stat().st_size<=p['resources']['log_bytes_per_stream'],'live bounded log')
                time.sleep(.05)
            child.wait()
            need(time.monotonic()-started<p['resources']['outer_child_wall_seconds'], 'owner reap deadline')
            stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        for path in logs:need(path.stat().st_size<=p['resources']['log_bytes_per_stream'],'final bounded log')
        owner_path=ROOT/'owner/OWNER_RESULT.json'
        owner_pin=pin_file(owner_path);need(owner_pin['bytes']<=p['resources']['single_file_bytes'],'bounded owner result')
        owner=json.loads(owner_path.read_bytes())
        acceptance_path=ROOT/'owner/OWNER_FINAL_ACCEPTANCE.json'
        acceptance_pin=pin_file(acceptance_path)
        need(acceptance_pin['bytes']<=p['resources']['single_file_bytes'],'bounded acceptance')
        acceptance=json.loads(acceptance_path.read_bytes())
        need(child.returncode==0 and owner['passed'] is True and acceptance['passed'] is True,
            'actual complete owner and its final acceptance')
        need(owner['event_key']==acceptance['event_key']==p['event_key']
             and owner['protocol_sha256']==acceptance['protocol_sha256']==expected
             and acceptance['owner_result']==owner_pin,'same original owner identity')
        need(owner['worker_launch_attempts']==1 and owner['reap']['reaped'] is True
             and owner['returncode']==0,'one reaped original worker')
        actual_worker=pin_file(ROOT/'run/RESULT.json')
        need(owner['worker_result']==actual_worker,'final actual worker bytes')
        receipt.update(passed=True,owner_acceptance=acceptance_pin,worker_result=actual_worker)
    except BaseException as e:
        error=repr(e);receipt.update(passed=False,traceback=traceback.format_exc())
    finally:
        try:reaped=stop_child(child)
        except BaseException as e:
            reaped={'started':child is not None,'reaped':False,'error':repr(e)};receipt['passed']=False
        try:
            receipt['sources_after']=source_checks(p)
            receipt['runtime_after']=runtime_checks(p)
            receipt['outputs_before_outer_result']=output_inventory(p)
            for path in logs:
                if path.exists():need(path.stat().st_size<=p['resources']['log_bytes_per_stream'],'complete final log extent')
            budget(p,'outer',started)
        except BaseException as e:
            receipt['terminal_identity_or_resource_error']=repr(e);receipt['passed']=False
        r1=resource.getrusage(resource.RUSAGE_CHILDREN)
        child_cpu=r1.ru_utime+r1.ru_stime-before
        self_cpu=resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime
        combined=self_cpu+child_cpu
        if combined>p['resources']['observed_tree_CPU_acceptance_seconds']:
            receipt['passed']=False;receipt['observed_tree_CPU_rejected']=True
        receipt.update(error=error,owner_launch_attempted=attempted,reap=reaped,
            owner_result=owner_pin,owner_status=None if owner is None else owner.get('passed'),
            worker_calls_unknown_if_owner_missing=None if owner is None else False,
            returncode=None if child is None else child.returncode,
            launcher_CPU_seconds_in_main=time.process_time()-cpu0,
            whole_launcher_CPU_seconds=self_cpu,reaped_owner_and_worker_CPU_seconds=child_cpu,
            combined_observed_CPU_seconds=combined,wall_seconds_in_main=time.monotonic()-started,
            peak_reaped_child_RSS_bytes=r1.ru_maxrss*1024,
            cost_scope='Reaped owner includes its reaped worker once; do not add the inner worker sample again. Final outer serialization/readback/print is excluded.',
            resource_scope='Per-process RLIMIT hard limits and observed aggregate acceptance; no whole-tree cgroup CPU guarantee')
        identity=write_new(out/'OUTER_RESULT.json',receipt)
        output_inventory(p)
        budget(p,'outer',started)
        signal.alarm(0)
        print(json.dumps({'passed':receipt['passed'],'outer_result':identity}),flush=True)
    return 0 if receipt['passed'] else 2


if __name__=='__main__':
    raise SystemExit(main())
