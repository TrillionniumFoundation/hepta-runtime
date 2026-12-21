"""Bounded stdlib-only execution and exact pre/post input identity checks."""
from pathlib import Path
import ctypes
import hashlib
import json
import os
import resource
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
EVENT = 'wsp4e1f-sb15-exact-obstruction-audit-20261221-r1'


def need(ok, why):
    if not ok:
        raise ValueError(why)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def pin_file(path):
    path = Path(path)
    need(path.is_file() and not path.is_symlink() and path.resolve() == path, 'canonical regular file')
    before = path.stat()
    h, size = hashlib.sha256(), 0
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''):
            h.update(block); size += len(block)
    after = path.stat()
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    need(all(getattr(before,k)==getattr(after,k) for k in fields) and size==before.st_size,
         'stable regular-file identity')
    return {'bytes':size, 'sha256':h.hexdigest()}


def owned(relative):
    need(type(relative) is str and relative and not Path(relative).is_absolute()
         and '..' not in Path(relative).parts, 'owned relative path')
    p=ROOT/relative
    need(p.resolve()==p, 'no path alias')
    return p


def read_pin(identity, absolute=False):
    path=Path(identity['path']) if absolute else owned(identity['path'])
    need(pin_file(path)=={k:identity[k] for k in ('bytes','sha256')}, 'complete pinned file '+str(path))
    return path.read_bytes()


def source_checks(p):
    manifest=json.loads(read_pin(p['source_manifest']))
    for identity in manifest['files']:
        read_pin(identity)
    return len(manifest['files'])


def input_checks(p):
    manifest=json.loads(read_pin(p['input_manifest']))
    for identity in manifest['files']:
        read_pin(identity)
    return {'files':len(manifest['files']), 'bytes':sum(x['bytes'] for x in manifest['files'])}


def runtime_checks(p):
    m=json.loads(read_pin(p['runtime_manifest']))
    for identity in m['files']:
        need(pin_file(Path(identity['path']))=={k:identity[k] for k in ('bytes','sha256')},
             'original stdlib runtime image')
    forbidden=('numpy','scipy','torch','jax','sympy')
    need(not any(n.split('.')[0] in forbidden for n in sys.modules), 'no scientific framework import')
    return {'files':len(m['files']), 'bytes':sum(x['bytes'] for x in m['files']),
            'scientific_framework_imports':0}


def bootstrap(expected):
    raw=owned('preparation/PROTOCOL_FROZEN.private.json').read_bytes()
    need(hashlib.sha256(raw).hexdigest()==expected, 'full frozen protocol identity')
    p=json.loads(raw)
    need(p['event_key']==EVENT and p['execution_authorized'] is True and p['status']=='ROOT_RELEASED',
         'only a root-released exact audit')
    prepared_raw=owned('preparation/PROTOCOL_PREPARED.private.json').read_bytes()
    prepared=json.loads(prepared_raw)
    normalized=dict(p)
    for key in ('status','execution_authorized','root_release'):
        normalized[key]=prepared[key]
    need(normalized==prepared, 'only the three final metadata fields changed')
    rel=json.loads(read_pin(p['root_release']))
    need(rel['authorized'] is True and rel['event_key']==EVENT
         and rel['prepared_protocol_sha256']==hashlib.sha256(prepared_raw).hexdigest(),
         'separate root release binds prepared contract without circular hash')
    py=p['runtime_python']
    need(Path(sys.executable).resolve()==Path(py['path']).resolve()
         and pin_file(Path('/proc/self/exe').resolve())=={k:py[k] for k in ('bytes','sha256')}
         and sys.dont_write_bytecode, 'original Python ELF and bytecode disabled')
    source_checks(p)
    return p


def only_lower(kind,soft,hard):
    old=resource.getrlimit(kind)
    need(all(a==resource.RLIM_INFINITY or a>=b for a,b in zip(old,(soft,hard))),
         'inherited bound cannot be widened')
    resource.setrlimit(kind,(soft,hard))


def parent_guard(expected):
    need(expected>1 and os.getppid()==expected, 'live explicitly owned parent')
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==expected,
         'Linux parent-death SIGKILL binding')


def sufficient_for(p,role):
    r=p['resources']
    for kind,v in ((resource.RLIMIT_CPU,r[role+'_CPU_hard_seconds']),
                   (resource.RLIMIT_AS,r[role+'_AS_bytes']),
                   (resource.RLIMIT_FSIZE,r['single_file_bytes'])):
        need(all(x==resource.RLIM_INFINITY or x>=v for x in resource.getrlimit(kind)),
             'child budget possible before parent narrows its own limits')


def apply_limits(p,role):
    r=p['resources']
    only_lower(resource.RLIMIT_CPU,r[role+'_CPU_soft_seconds'],r[role+'_CPU_hard_seconds'])
    only_lower(resource.RLIMIT_AS,r[role+'_AS_bytes'],r[role+'_AS_bytes'])
    only_lower(resource.RLIMIT_FSIZE,r['single_file_bytes'],r['single_file_bytes'])
    only_lower(resource.RLIMIT_CORE,0,0)
    need(set(p['cpu_affinity']).issubset(os.sched_getaffinity(0)), 'fixed available CPU affinity')
    os.sched_setaffinity(0,p['cpu_affinity'])
    def stop(*_):
        raise TimeoutError('frozen CPU/wall limit')
    for sig in (signal.SIGALRM,signal.SIGXCPU,signal.SIGTERM,signal.SIGINT):signal.signal(sig,stop)
    signal.alarm(r[role+'_wall_seconds'])


def budget(p,role,started):
    r=p['resources'];u=resource.getrusage(resource.RUSAGE_SELF)
    need(time.monotonic()-started<r[role+'_wall_seconds'], 'wall acceptance')
    need(u.ru_utime+u.ru_stime<=r[role+'_CPU_soft_seconds'], 'whole self CPU acceptance')
    need(u.ru_maxrss*1024<=r[role+'_RSS_bytes'], 'observed peak RSS acceptance')


def output_inventory(p):
    files=[];total=0
    for base in ('run','owner','outer'):
        folder=ROOT/base
        if not folder.exists():continue
        for path in sorted(folder.rglob('*')):
            need(not path.is_symlink(),'no output symlink')
            if not path.is_file():continue
            n=path.stat().st_size
            need(n<=p['resources']['single_file_bytes'],'single output acceptance')
            total+=n;files.append({'path':str(path.relative_to(ROOT)),**pin_file(path)})
    need(total<=p['resources']['total_output_bytes'] and len(files)<=p['resources']['output_file_count'],
         'complete observed output bytes/file count')
    return {'files':files,'bytes':total,'count':len(files)}


def write_new(path,value):
    raw=canonical(value)
    with path.open('xb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    need(path.read_bytes()==raw,'complete created-file readback')
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def stop_child(child,grace=2):
    if child is None:return {'started':False,'reaped':True}
    if child.poll() is None:
        try:os.killpg(child.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        try:child.wait(timeout=grace)
        except Exception:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            child.wait(timeout=5)
    return {'started':True,'reaped':child.poll() is not None,'returncode':child.returncode}
