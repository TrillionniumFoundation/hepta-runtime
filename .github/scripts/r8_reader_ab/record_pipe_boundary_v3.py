"""Small Python IPC identity diagnostic; never run native/Worker programs."""
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import types

ROOT = Path(__file__).resolve().parent
START = time.monotonic()
DEADLINE = START + 60
OUT = ROOT / 'pipe-boundary-v3-identity.json'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def expire(signum, frame):
    raise TimeoutError('tiny IPC diagnostic absolute 60 seconds')

signal.signal(signal.SIGALRM, expire)
signal.setitimer(signal.ITIMER_REAL, 60)
report = {'schema': 'runtime.r8-anonymous-pipe-wrapper.identity-diagnostic.v1', 'status': 'HOLD',
          'scope': 'original Python request body with explicit tiny child fixture; no archived/native/Worker execution',
          'original900_qualified': False, 'budget_seconds': 60, 'python': sys.version,
          'syscall_trace_claimed': False, 'fd_evidence': 'actual os.fstat and kernel /proc/self/fd readlink', 'arms': {}}
active = None
events = []

def audit(event, args):
    if active is not None and event == 'open' and len(args) >= 3 and type(args[0]) is int:
        info = os.fstat(args[0])
        events.append({'arm': active, 'descriptor': args[0], 'mode': args[1], 'flags': args[2],
                       'dev': info.st_dev, 'inode': info.st_ino, 'st_mode': info.st_mode,
                       'nlink': info.st_nlink, 'pipe': stat.S_ISFIFO(info.st_mode),
                       'target': os.readlink('/proc/self/fd/' + str(args[0]))})

sys.addaudithook(audit)
rc = 1
try:
    frozen = (ROOT / 'frozen_batch_recipe.py').read_bytes()
    assert pin(frozen)['git_blob'] == 'e6b1974e990cf62ef11e711870b29665ee9780e2'
    compiled = compile(frozen, str(ROOT / 'frozen_batch_recipe.py'), 'exec', dont_inherit=True, optimize=0)
    request_node = next(n for n in ast.parse(frozen).body if isinstance(n, ast.FunctionDef) and n.name == '_request')
    report['frozen_source'] = pin(frozen)
    report['original_request_body'] = ast.get_source_segment(frozen.decode(), request_node)
    source_paths = [ROOT / 'parallel_reader.py', ROOT / 'pipe-audit-v3-before/parallel_reader.py', ROOT / 'frozen_batch_recipe.py']
    before = {str(p): pin(p.read_bytes()) for p in source_paths}
    with tempfile.TemporaryDirectory(prefix='r8-original-pipe-identity-') as name:
        directory = Path(name)
        child = directory / 'tiny_request.py'
        child.write_text("import json,sys\nvalue=json.load(sys.stdin)\nprint(json.dumps({'custody':{'tiny':True},'result':value},sort_keys=True))\n")
        request = {'module': 'control', 'name': 'identity', 'value': [0, 255, 2**63 + 17]}
        env = dict(__file__=str(child), Path=Path, sys=sys, os=os, signal=signal,
                   subprocess=subprocess, json=json, receipt=lambda: {'tiny': True},
                   root=lambda: directory, environment=lambda inherited: dict(os.environ))
        for name in ('_encode', '_decode', '_request'):
            code = next(n for n in compiled.co_consts if type(n) is types.CodeType and n.co_name == name)
            env[name] = types.FunctionType(code, env)
        for arm, path in [('baseline', ROOT / 'pipe-audit-v3-before/parallel_reader.py'),
                          ('candidate', ROOT / 'parallel_reader.py')]:
            spec = importlib.util.spec_from_file_location('pipe_' + arm, path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            entered = time.monotonic()
            active = arm
            try:
                with module.ReadOnlyCalls():
                    result = env['_request'](request)
                report['arms'][arm] = {'result': result, 'elapsed_seconds': time.monotonic() - entered,
                                       'source': pin(path.read_bytes())}
            except Exception as error:
                report['arms'][arm] = {'error': {'type': type(error).__name__, 'message': str(error),
                    'traceback': traceback.format_exc()}, 'elapsed_seconds': time.monotonic() - entered,
                    'source': pin(path.read_bytes())}
            finally:
                active = None
        assert report['arms']['baseline']['error']['type'] == 'ValueError'
        assert report['arms']['baseline']['error']['message'] == 'read-only original reader attempted a filesystem write'
        assert report['arms']['candidate']['result'] == request
        assert not module.descendants()
    after = {str(p): pin(p.read_bytes()) for p in source_paths}
    assert before == after
    report.update(source_before=before, source_after=after, actual_pipe_events=events,
                  request=request, status='PASS_TINY_ORIGINAL_REQUEST_TRANSPORT_ONLY')
    assert events and all(row['pipe'] and row['target'] == 'pipe:[' + str(row['inode']) + ']' for row in events)
    rc = 0
except BaseException as error:
    report['error'] = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
finally:
    report['elapsed_seconds'] = time.monotonic() - START
    try:
        if time.monotonic() >= DEADLINE:
            raise TimeoutError('diagnostic expired before save')
        raw = (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()
        with OUT.open('xb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        print(json.dumps({'status': report['status'], 'report': pin(raw), 'elapsed': time.monotonic() - START}), flush=True)
        if time.monotonic() >= DEADLINE:
            raise TimeoutError('diagnostic expired after save and flush')
    except BaseException as error:
        rc = 1
        signal.setitimer(signal.ITIMER_REAL, 0)
        (ROOT / 'pipe-boundary-v3-identity-terminal-hold.json').write_text(json.dumps({'status': 'HOLD', 'error': str(error)}) + '\n')
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
sys.exit(rc)
