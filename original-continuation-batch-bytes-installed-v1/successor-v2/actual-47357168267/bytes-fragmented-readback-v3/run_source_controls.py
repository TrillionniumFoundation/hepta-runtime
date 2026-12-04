#!/usr/bin/env python3
"""One source-only Python child under the existing 60-second plus 3-second limits."""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def fields(st):
    return [st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_uid,st.st_gid,
            st.st_size,st.st_mtime_ns,st.st_ctime_ns]

def capture(paths, copy_to=None):
    rows={}
    for path in paths:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as source:
            before=os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:raise ValueError('source type or links')
            raw=source.read()
            if fields(before)!=fields(os.fstat(source.fileno())) or fields(before)!=fields(path.lstat()):
                raise ValueError('source changed during complete read')
        rows[path.name]={**pin(raw),'stat9':fields(before)}
        if copy_to is not None:(copy_to/path.name).write_bytes(raw)
    return rows

def save(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as target:
        target.write(raw);target.flush();os.fsync(target.fileno())
    return pin(raw)

def main():
    started=time.monotonic_ns();deadline=started+60_000_000_000
    def left():
        remaining=(deadline-time.monotonic_ns())/1_000_000_000
        if remaining<=0:raise TimeoutError('original source-control 60-second deadline')
        return remaining
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True)
    args=parser.parse_args()
    root=Path(__file__).resolve().parent
    output=Path(args.output).absolute();output.mkdir(mode=0o700,parents=False,exist_ok=False)
    source_copy=output/'source';source_copy.mkdir(mode=0o700)
    paths=sorted(p for p in root.iterdir() if p.is_file())
    before=capture(paths,source_copy);save(output/'before.json',before)
    raw_test=(root/'test_fixed_bytes_fragments.py').read_text()
    expected=sorted(n.name for n in ast.walk(ast.parse(raw_test)) if isinstance(n,ast.FunctionDef) and n.name.startswith('test_'))
    if len(expected)!=25 or len(set(expected))!=25:raise ValueError('exact 25 source methods required')
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(36,1,0,0,0)!=0:raise OSError(ctypes.get_errno(),'PR_SET_CHILD_SUBREAPER')
    command=[sys.executable,'-I','-B',str(root/'test_fixed_bytes_fragments.py')]
    child=None;first=None;cleanup=None;rc=None;timed_out=False
    report={'schema':'hepta.runtime.fragment-source-controls.v1','status':'HOLD','budget_seconds':60,
            'cleanup_seconds':3,'started_monotonic_ns':started,'deadline_monotonic_ns':deadline,
            'command':command,'cwd':'/tmp','native_or_archived_execution':False,'error':None}
    try:
        with (output/'stdout').open('xb') as out,(output/'stderr').open('xb') as err:
            child=subprocess.Popen(command,cwd='/tmp',stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
            process_stat=Path('/proc/'+str(child.pid)+'/stat').read_text()
            (output/'child-start.stat').write_text(process_stat)
            report['pid']=child.pid
            report['pid_starttime']=process_stat[process_stat.rfind(')')+2:].split()[19]
            rc=child.wait(timeout=left())
        left()
    except BaseException as error:
        first=error;timed_out=isinstance(error,(TimeoutError,subprocess.TimeoutExpired))
    finally:
        if child is not None and child.poll() is None:
            cleanup=time.monotonic_ns()+3_000_000_000
            try:
                os.killpg(child.pid,signal.SIGKILL)
                rc=child.wait(timeout=max(0.001,(cleanup-time.monotonic_ns())/1_000_000_000))
            except BaseException as error:
                if first is None:first=error
                else:BaseException.add_note(first,'source control cleanup: '+repr(error))
    after=capture(paths);save(output/'after.json',after)
    namespace_same=paths==sorted(p for p in root.iterdir() if p.is_file())
    try:os.waitpid(-1,os.WNOHANG);echild=False
    except ChildProcessError:echild=True
    try:
        if child is None:group_absent=False
        else:os.killpg(child.pid,0);group_absent=False
    except ProcessLookupError:group_absent=True
    stdout=(output/'stdout').read_bytes();stderr=(output/'stderr').read_bytes()
    text=stderr.decode('utf-8','strict')
    ids=re.findall(r'^(test_[a-z0-9_]+) \(__main__\.FragmentControls\.\1\) \.\.\. ok$',text,re.M)
    report.update({'returncode':rc,'timed_out':timed_out,'cleanup_deadline_monotonic_ns':cleanup,
                   'all_children_reaped_echild':echild,'group_absent':group_absent,
                   'source_count':len(before),'source_before_after_equal':before==after,
                   'source_namespace_equal':namespace_same,'stdout':pin(stdout),'stderr':pin(stderr),
                   'expected_methods':expected,'actual_success_methods':sorted(ids),
                   'elapsed_ns':time.monotonic_ns()-started})
    success=(first is None and rc==0 and not timed_out and echild and group_absent and before==after
             and namespace_same and not stdout and sorted(ids)==expected and len(ids)==len(expected)
             and re.search(r'\nRan 25 tests in [0-9.]+s\n\nOK\n\Z',text) is not None)
    if first is not None:report['error']={'type':type(first).__name__,'message':str(first),'notes':getattr(first,'__notes__',[])}
    if success:report['status']='PASS'
    observed=save(output/'report.json',report)
    print(json.dumps({'report':observed,'status':report['status'],'elapsed_ns':time.monotonic_ns()-started},sort_keys=True),flush=True)
    try:left()
    except BaseException as error:
        save(output/'terminal-hold.json',{'status':'HOLD','first_report':observed,'error':repr(error),'same_deadline':deadline})
        return 1
    return 0 if success else 1

if __name__=='__main__':raise SystemExit(main())
