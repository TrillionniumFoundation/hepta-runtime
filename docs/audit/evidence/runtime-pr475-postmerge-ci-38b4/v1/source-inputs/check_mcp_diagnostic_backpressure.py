#!/usr/bin/env python3
"""Qualify private stdio error replies while the actual stderr pipe is full."""
from pathlib import Path
import hashlib,json,os,selectors,stat,subprocess,threading,time,traceback

import argparse,re,sys

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary',required=True,type=Path)
parser.add_argument('--expected-binary-sha256',required=True)
parser.add_argument('--expected-source',required=True)
parser.add_argument('--output',required=True,type=Path)
args=parser.parse_args()
assert re.fullmatch('[0-9a-f]{64}',args.expected_binary_sha256)
assert re.fullmatch('[0-9a-f]{40}',args.expected_source)
source_root=Path(__file__).resolve().parents[1]
head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=source_root,timeout=10,text=True).strip()
assert head==args.expected_source, 'actual source differs from expected source'
tree=subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=source_root,timeout=10,text=True).strip()
tracked_status=subprocess.check_output(['git','status','--porcelain','--untracked-files=no'],cwd=source_root,timeout=10,text=True)
assert not tracked_status, 'tracked source is modified'
binary=args.binary.resolve(strict=True)
assert binary.is_file()
expected=args.expected_binary_sha256
assert hashlib.sha256(binary.read_bytes()).hexdigest()==expected
root=args.output.absolute()
assert not root.exists(), 'a fresh private evidence directory is required'
root.mkdir(mode=0o700,parents=True)
root=root.resolve(strict=True)
os.umask(0o022)
report={'schema':'hepta.runtime.mcp-stderr-backpressure.v1','production_modified':False,'qualification_scope':'private_stdio_error_responses_under_full_stderr','source_commit':head,'source_tree':tree,'tracked_status':tracked_status,'source_script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'image_sha256':expected,'cases':[],'whole_release_qualified':False}

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def run_case(trace_enabled):
    directory=root/('trace-on' if trace_enabled else 'trace-off');directory.mkdir(mode=0o700)
    state=directory/'state';state.mkdir(mode=0o700)
    config=directory/'config.json'
    config.write_text(json.dumps({'state_dir':str(state),'controller_workspace_roots':[str(directory)],'hosts':{'fixture':{'ssh_target':'never-connect.invalid','remote_state_dir':'/private/never-dispatched-audit-probe','platform':'linux','execution_mode':'operator'}}})+'\n')
    config.chmod(0o600)
    stderr_read,stderr_write=os.pipe()
    environment={**os.environ,'HEPTA_REQUEST_AUDIT_TRACE':'1' if trace_enabled else '0','RUST_LOG':'warn'}
    child=subprocess.Popen([str(binary),'mcp','--path',str(directory),'--runtime-config',str(config)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr_write,env=environment,cwd=directory,bufsize=0)
    row={'trace_enabled':trace_enabled,'pid':child.pid,'config':pin(config.read_bytes()),'new_observation_wait_seconds':5,'new_after_release_wait_seconds':10,'cleanup_signals':[]}
    report['cases'].append(row)
    selector=selectors.DefaultSelector();selector.register(child.stdout,selectors.EVENT_READ)
    buffered=bytearray();transcript=bytearray();error_raw=bytearray();drainer=None
    stderr_eof=threading.Event();stop_stderr=threading.Event()
    os.set_blocking(child.stdin.fileno(),False)
    os.set_blocking(stderr_read,False)
    def send(value,deadline_ns):
        raw=(json.dumps(value,separators=(',',':'))+'\n').encode();written=0
        with selectors.DefaultSelector() as writable:
            writable.register(child.stdin,selectors.EVENT_WRITE)
            while written<len(raw):
                remaining=(deadline_ns-time.monotonic_ns())/1_000_000_000
                if remaining<=0 or not writable.select(remaining):
                    raise TimeoutError('private request send exceeded its original absolute deadline')
                if time.monotonic_ns()>=deadline_ns:
                    raise TimeoutError('private request send returned after its absolute deadline')
                try:count=os.write(child.stdin.fileno(),raw[written:])
                except BlockingIOError:continue
                if count<=0:raise RuntimeError('private request send made no progress')
                written+=count
    def receive(wanted,seconds=None,deadline_ns=None):
        if deadline_ns is None:deadline_ns=time.monotonic_ns()+int(seconds*1_000_000_000)
        while True:
            if time.monotonic_ns()>=deadline_ns:return None
            while b'\n' in buffered:
                line,_,rest=buffered.partition(b'\n');buffered[:]=rest
                if not line.strip():continue
                value=json.loads(line)
                if value.get('id')==wanted:
                    return value if time.monotonic_ns()<deadline_ns else None
            remaining=(deadline_ns-time.monotonic_ns())/1_000_000_000
            if remaining<=0:return None
            if not selector.select(remaining):return None
            data=os.read(child.stdout.fileno(),65536)
            if not data:raise RuntimeError('private controller stdout closed before requested response')
            transcript.extend(data);buffered.extend(data)
    def drain():
        with selectors.DefaultSelector() as readable:
            readable.register(stderr_read,selectors.EVENT_READ)
            while not stop_stderr.is_set():
                if not readable.select(0.1):continue
                try:data=os.read(stderr_read,65536)
                except BlockingIOError:continue
                if not data:stderr_eof.set();return
                error_raw.extend(data)
    try:
        initialization_deadline=time.monotonic_ns()+10_000_000_000
        send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'private-audit-stderr-probe','version':'1'}}},initialization_deadline)
        initialized=receive(1,deadline_ns=initialization_deadline);row['initialize_response']=initialized
        assert initialized is not None and 'result' in initialized
        send({'jsonrpc':'2.0','method':'notifications/initialized'},time.monotonic_ns()+5_000_000_000)
        refused=state/'request-audit';assert not refused.exists()
        refused.write_bytes(b'private intentional audit-directory refusal\n');refused.chmod(0o600)
        os.set_blocking(stderr_write,False);padding=0
        while padding<1048576:
            try:padding+=os.write(stderr_write,b'private-pipe-padding\n'*1024)
            except BlockingIOError:break
        # A large nonblocking write can refuse with less than PIPE_BUF free.
        # Consume that residual space too, so even a short warning must wait.
        pipe_full=False
        while padding<1048576:
            try:padding+=os.write(stderr_write,b'.')
            except BlockingIOError:pipe_full=True;break
        assert 0<padding<1048576
        assert pipe_full
        os.set_blocking(stderr_write,True);os.close(stderr_write);stderr_write=None
        row['stderr_padding_bytes']=padding
        row['stderr_one_byte_write_refused_before_call']=pipe_full
        started=time.monotonic_ns()
        request_deadline=started+5_000_000_000
        send({'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'effective_config','arguments':{}}},request_deadline)
        response=receive(2,deadline_ns=request_deadline)
        row['response_before_stderr_release']=response
        row['before_release_elapsed_ns']=time.monotonic_ns()-started
        row['child_alive_before_release']=child.poll() is None
        drainer=threading.Thread(target=drain,daemon=True);released=time.monotonic_ns();drainer.start()
        if response is None:response=receive(2,10)
        row['response_after_stderr_release']=response
        row['after_release_elapsed_ns']=time.monotonic_ns()-released
        row['total_elapsed_ns']=time.monotonic_ns()-started
        assert response is not None and 'error' in response
        assert 'request audit unavailable' in response['error']['message'] and 'dispatch refused' in response['error']['message']
        row['dispatch_refused']=True
    except BaseException as error:
        row['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
    finally:
        if stderr_write is not None:os.close(stderr_write)
        if drainer is None:drainer=threading.Thread(target=drain,daemon=True);drainer.start()
        if child.stdin and not child.stdin.closed:child.stdin.close()
        try:child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.terminate();row['cleanup_signals'].append('SIGTERM_original_owned_child')
            try:child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill();row['cleanup_signals'].append('SIGKILL_original_owned_child');child.wait(timeout=3)
        drainer.join(timeout=5);row['stderr_eof']=stderr_eof.is_set()
        stop_stderr.set();drainer.join(timeout=1)
        row['stderr_collector_stopped']=not drainer.is_alive()
        row['stdout_eof']=False
        drain_deadline=time.monotonic_ns()+5_000_000_000
        while time.monotonic_ns()<drain_deadline:
            remaining=(drain_deadline-time.monotonic_ns())/1_000_000_000
            if remaining<=0 or not selector.select(remaining):break
            data=os.read(child.stdout.fileno(),65536)
            if not data:row['stdout_eof']=True;break
            transcript.extend(data)
        os.close(stderr_read);selector.close();child.stdout.close()
        row['returncode']=child.returncode
        original_stdout=bytes(transcript);original_stderr=bytes(error_raw)
        (directory/'stdout.bin').write_bytes(original_stdout);(directory/'stderr.bin').write_bytes(original_stderr)
        row['stdout']=pin(original_stdout);row['stderr']=pin(original_stderr)
        row['actual_audit_trace_seen']=b'opt-in request audit diagnostic stage=' in original_stderr
        try:
            frames=[json.loads(line) for line in original_stdout.splitlines() if line.strip()]
            row['stdout_only_expected_responses']=len(frames)==2 and [frame.get('id') for frame in frames]==[1,2] and all(frame.get('jsonrpc')=='2.0' for frame in frames)
        except (ValueError,AttributeError):row['stdout_only_expected_responses']=False
        row['audit_refusal_file_unchanged']=refused.is_file() and refused.read_bytes()==b'private intentional audit-directory refusal\n' if 'refused' in locals() else False
    return row

off=run_case(False);on=run_case(True)
report['installed_image_unchanged']=hashlib.sha256(binary.read_bytes()).hexdigest()==expected
report['all_replies_before_stderr_release']=all(
    not row.get('error') and row.get('response_before_stderr_release') is not None
    and row.get('before_release_elapsed_ns',5_000_000_000)<5_000_000_000
    and row.get('dispatch_refused') is True and row.get('child_alive_before_release') is True
    and row.get('stderr_one_byte_write_refused_before_call') is True
    and row.get('stderr_eof') is True and row.get('stdout_eof') is True
    and row.get('stderr_collector_stopped') is True and row.get('stdout_only_expected_responses') is True
    and row.get('returncode')==0
    and not row.get('cleanup_signals') and row.get('audit_refusal_file_unchanged') is True
    for row in report['cases'])
report['original_error_responses_equal']=off.get('response_after_stderr_release')==on.get('response_after_stderr_release')
report['status']='PASS' if report['all_replies_before_stderr_release'] and report['installed_image_unchanged'] and report['original_error_responses_equal'] else 'HOLD'
raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode();out=root/'report.json';out.write_bytes(raw)
print(json.dumps({'report':str(out),**pin(raw),'status':report['status'],'all_replies_before_stderr_release':report['all_replies_before_stderr_release'],'source_commit':head,'image_sha256':expected,'case_summary':[{key:row.get(key) for key in ('trace_enabled','before_release_elapsed_ns','after_release_elapsed_ns','actual_audit_trace_seen','dispatch_refused','returncode','error')} for row in report['cases']]}),flush=True)
sys.exit(0 if report['status']=='PASS' else 1)
