"""One create-only launch and wait4 observation; the sealed owner owns cleanup."""
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


if len(sys.argv) != 5:
    raise SystemExit('REQUEST REQUEST_SHA OWNER_PROTOCOL_SHA NEW_EXTERNAL_ROOT')
request_path, request_sha, owner_sha, external_root = sys.argv[1:]
raw = Path(request_path).read_bytes()
if pin(raw)['sha256'] != request_sha:
    raise ValueError('immutable private request')
request = json.loads(raw)
source = Path(request['program']['path']).resolve(strict=True).parent
if pin((source/'OWNER_PROTOCOL.json').read_bytes())['sha256'] != owner_sha:
    raise ValueError('immutable owner protocol')
try:
    os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
except ChildProcessError:
    pass
else:
    raise RuntimeError('external waiter must be fresh with ECHILD')
out = Path(external_root)
out.mkdir(mode=0o700, exist_ok=False)
argv = [sys.executable, '-B', str(source/'owned_trial.py'), request_path, request_sha, owner_sha]
put(out/'CLAIM_BEFORE_FORK.json',dict(argv=argv, request_sha256=request_sha,
    owner_protocol_sha256=owner_sha, external_source=pin(Path(__file__).read_bytes()),
    single_new_scientific_attempt=True, no_automatic_retry=True))
stdout = (out/'STDOUT.log').open('xb')
stderr = (out/'STDERR.log').open('xb')
pid = None
result = dict(schema='hepta.registered-v2.external-wait.v1', reaped=False,
    no_automatic_retry=True, original_study_attempts=1, exit_code=None,
    waited_cpu_seconds=None, error=None,
    cost_scope='Complete outer-owner wait4 CPU includes that owner and its fully waited descendants. Inner native/science CPU is nested, not added again. Launcher CPU is separate.')
wall = time.monotonic(); cpu = time.process_time()
try:
    pid = os.fork()
    if pid == 0:
        try:
            os.dup2(stdout.fileno(), 1); os.dup2(stderr.fileno(), 2)
            resource.setrlimit(resource.RLIMIT_CPU, (480,485))
            os.sched_setaffinity(0,{0})
            environment = dict(os.environ, OPENBLAS_NUM_THREADS='1', OMP_NUM_THREADS='1',
                MKL_NUM_THREADS='1', NUMEXPR_NUM_THREADS='1', PYTHONDONTWRITEBYTECODE='1')
            environment.pop('PYTHONPATH',None)
            os.execve(sys.executable, argv, environment)
        except BaseException:
            traceback.print_exc(file=sys.stderr)
            os._exit(125)
    result['pid'] = pid
    got, status, usage = os.wait4(pid,0)
    if got != pid:
        raise RuntimeError('unexpected waited owner')
    result.update(reaped=True, exit_code=os.waitstatus_to_exitcode(status),
        waited_cpu_seconds=usage.ru_utime+usage.ru_stime)
except BaseException as exc:
    result['error'] = dict(type=type(exc).__name__, message=str(exc))
finally:
    stdout.flush(); stderr.flush(); os.fsync(stdout.fileno()); os.fsync(stderr.fileno())
    stdout.close(); stderr.close()
    result['wall_seconds'] = time.monotonic()-wall
    result['launcher_cpu_seconds'] = time.process_time()-cpu
    result['stdout'] = pin((out/'STDOUT.log').read_bytes())
    result['stderr'] = pin((out/'STDERR.log').read_bytes())
    result['cleanup_claim_from_waiter'] = False
    put(out/'EXTERNAL_WAIT.json',result)
print(json.dumps(result,sort_keys=True))
raise SystemExit(0 if result['reaped'] and result['exit_code']==0 else 1)
