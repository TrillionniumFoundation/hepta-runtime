#!/usr/bin/env python3
"""Bounded Python-only original-function physical fixture controls."""
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
OUT = HERE / 'actual-physical-controls-v1'
FIELDS = ('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns')

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def save(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True)+'\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(raw)

def inventory(paths):
    rows = {}
    for path in sorted(paths):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            pieces = []
            while True:
                raw = os.read(fd, 1 << 20)
                if not raw: break
                pieces.append(raw)
            after = os.fstat(fd); named = os.stat(path, follow_symlinks=False)
            assert all(getattr(before,k)==getattr(after,k)==getattr(named,k) for k in FIELDS)
            rows[str(path)] = dict(pin(b''.join(pieces)),stat={k:getattr(before,k) for k in FIELDS})
        finally:
            os.close(fd)
    return rows

def start_identity(pid):
    raw = Path('/proc/%d/stat' % pid).read_text()
    rest = raw[raw.rindex(')')+2:].split()
    return {'pid':pid,'starttime_ticks':int(rest[19]),'process_group':int(rest[2]),
            'session':int(rest[3]),'raw_stat':raw}

def observe(label, variant, group, expected_rc):
    started = time.monotonic_ns(); deadline = started + 60_000_000_000
    argv = [sys.executable,'-I','-B',str(HERE/'test_physical_fixture_lifecycle.py'),
            '--variant',variant,'--group',group,'--observations',str(OUT/(label+'.observations.json'))]
    receipt = {'argv':argv,'cwd':str(HERE),'timeout_seconds':60,'cleanup_seconds':3,
               'started_monotonic_ns':started,'deadline_monotonic_ns':deadline,
               'expected_exit_code':expected_rc,'native_or_rust_executed':False}
    process = None; cleanup_deadline = None
    try:
        with (OUT/(label+'.stdout')).open('xb') as stdout, (OUT/(label+'.stderr')).open('xb') as stderr:
            process = subprocess.Popen(argv,cwd=HERE,stdout=stdout,stderr=stderr,start_new_session=True)
            receipt['owner'] = start_identity(process.pid)
            assert receipt['owner']['process_group']==process.pid==receipt['owner']['session']
            try:
                rc = process.wait(timeout=max(0,(deadline-time.monotonic_ns())/1e9))
                receipt['timed_out'] = False
            except subprocess.TimeoutExpired:
                receipt['timed_out'] = True
                raise
            receipt['exit_code'] = rc
            assert time.monotonic_ns() < deadline, 'whole control command deadline exceeded'
            stdout.flush(); os.fsync(stdout.fileno()); stderr.flush(); os.fsync(stderr.fileno())
        assert rc == expected_rc, (label,rc,expected_rc)
        observed = json.loads((OUT/(label+'.observations.json')).read_bytes())
        receipt['observation_pin'] = pin((OUT/(label+'.observations.json')).read_bytes())
        assert observed['failures']==0 and observed['skipped']==0
        if group == 'lifecycle':
            assert observed['tests']==2 and len(observed['observations'])==2
            assert observed['errors']==(2 if variant=='before' else 0)
            assert {x['scope'] for x in observed['observations']}=={'params','diff'}
            for row in observed['observations']:
                assert row['complete_source_bytes_and_modes_equal']
                assert len(row['before'])==4 and len(row['input_snapshot'])==4
                if variant == 'before':
                    assert row['guard_status']=='REJECT' and row['error']=={
                        'type':'ValueError','message':'original source member identity changed'}
                    assert row['actual_changed_fields']
                else:
                    assert row['guard_status']=='PASS' and row['before']==row['after']
                    assert row['actual_changed_fields']=={}
        else:
            assert observed['tests']==5 and observed['errors']==0
        receipt['status'] = 'EXPECTED_ORIGINAL_REFUSAL' if expected_rc else 'PASS'
    except BaseException as error:
        receipt['status']='HOLD'
        receipt['error']={'type':type(error).__name__,'message':str(error)}
        raise
    finally:
        if process is not None:
            if process.poll() is None:
                cleanup_deadline = time.monotonic_ns()+3_000_000_000
                try: os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                process.wait(timeout=max(0,(cleanup_deadline-time.monotonic_ns())/1e9))
            receipt['reaped']=process.poll() is not None
            try: os.waitpid(process.pid,os.WNOHANG)
            except ChildProcessError: receipt['ECHILD']=True
            else: receipt['ECHILD']=False
            try: os.killpg(process.pid,0)
            except ProcessLookupError: receipt['process_group_absent']=True
            else: receipt['process_group_absent']=False
        receipt['elapsed_ns']=time.monotonic_ns()-started
        for suffix in ('stdout','stderr'):
            p=OUT/(label+'.'+suffix)
            if p.exists(): receipt[suffix]=pin(p.read_bytes())
        save(OUT/(label+'.owner.json'),receipt)
    assert receipt['reaped'] and receipt['ECHILD'] and receipt['process_group_absent']
    return receipt

def main():
    OUT.mkdir(mode=0o700)
    paths = [HERE/'derive_candidates.py',HERE/'exact-successor.json',
             HERE/'test_physical_fixture_lifecycle.py',Path(__file__).resolve()]
    paths += list((HERE/'before').rglob('*.py')) + list((HERE/'after').rglob('*.py'))
    source=HERE.parent/'runtime-v2-batch-original-independent-v1/source'
    paths += [source/'hia_native_prepare.exact.py',source/'hia_native_filesystem_hex_profile.py',
              source/'tests/hia_native/test_batch_edit_params_original_evidence.py',
              source/'tests/hia_native/test_batch_diff_original_evidence.py']
    before = inventory(paths)
    before_pin = save(OUT/'inputs-before.json',before)
    started=time.monotonic_ns()
    report={'schema':'hia.runtime.batch-source-fixture-copy-physical-controls.v1',
            'python':{'executable':sys.executable,'version':sys.version,'platform':platform.platform()},
            'scope':'private physical source/output fixtures with exact original snapshot and source guard statements',
            'original_full_suites_executed':False,'native_or_rust_executed':False,
            'historical_changed_field_inferred':False,'inputs_before':before_pin,
            'runs':[],'status':'HOLD'}
    try:
        for row in [('baseline','before','lifecycle',1),('candidate','after','lifecycle',0),
                    ('boundaries','after','boundaries',0)]:
            report['runs'].append(observe(*row))
        report['status']='PASS'
    finally:
        after=inventory(paths)
        report['inputs_after']=save(OUT/'inputs-after.json',after)
        report['complete_source_before_after_equal']=before==after
        report['source_files']=len(paths)
        report['elapsed_ns']=time.monotonic_ns()-started
        if before!=after: report['status']='HOLD'
        identity=save(OUT/'report.json',report)
        print(json.dumps({'status':report['status'],'report':identity,'elapsed_ns':report['elapsed_ns'],
                          'runs':[{k:r[k] for k in ('status','exit_code','elapsed_ns')} for r in report['runs']]},sort_keys=True))
    assert report['status']=='PASS'

if __name__=='__main__': main()
