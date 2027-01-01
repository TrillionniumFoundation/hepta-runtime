import time
START = time.monotonic()
import signal, resource, sys
def stop(*_): raise TimeoutError('SAVED_AUDIT_BOOTSTRAP_DEADLINE')
signal.signal(signal.SIGALRM, stop)
signal.signal(signal.SIGXCPU, stop)
signal.setitimer(signal.ITIMER_REAL, max(.001, START + 115 - time.monotonic()))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_CPU, (110, 111))
resource.setrlimit(resource.RLIMIT_AS, (1073741824, 1073741824))
resource.setrlimit(resource.RLIMIT_FSIZE, (201326592, 201326592))
import hashlib, json, os, stat
from pathlib import Path
ROOT = Path('/home/qian-qi/HeptaRuntimeTasks/wsp-fullnorm582-saved-audit-bd719729-v1')
os.umask(0o077)
def need(v, c):
    if not v: raise ValueError(c)
raw = sys.stdin.buffer.read(1048577)
need(len(raw) <= 1048576, 'BOUNDED_SOURCE_ENVELOPE')
value = json.loads(raw)
need(value['schema'] == 'hepta.fullnorm582.saved-audit-source-envelope.v1', 'ENVELOPE_SCHEMA')
need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize,
     'ISOLATED_STDLIB_BOOTSTRAP')
need(ROOT.resolve() == ROOT and not ROOT.exists(), 'UNIQUE_NEW_AUDIT_NAMESPACE')
need(set(value['files']) == {'source/audit_saved.py', 'PROTOCOL.json', 'SOURCE_FREEZE.json',
     'source/bootstrap_once.py'}, 'EXACT_FROZEN_INPUT_SET')
for rel, row in value['files'].items():
    p = Path(rel); b = row['text'].encode()
    need(not p.is_absolute() and '..' not in p.parts and len(b) == row['bytes'] and
         hashlib.sha256(b).hexdigest() == row['sha256'], 'EXACT_ENVELOPE_MEMBER')
ROOT.mkdir(mode=0o700, parents=False, exist_ok=False)
for rel, row in sorted(value['files'].items()):
    p = ROOT / rel; p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as f:
            f.write(row['text'].encode()); f.flush(); os.fsync(f.fileno())
    finally: os.close(fd)
    need(p.read_bytes() == row['text'].encode(), 'SOURCE_MATERIALIZATION_READBACK')
for p in (ROOT / 'source', ROOT):
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
freeze = json.loads(value['files']['SOURCE_FREEZE.json']['text'])
need(freeze['schema'] == 'hepta.fullnorm582.saved-audit-source-freeze.v1', 'FREEZE_SCHEMA')
for row in freeze['files']:
    actual = value['files'][row['path']]
    need(actual['sha256'] == row['sha256'] and actual['bytes'] == row['bytes'], 'FROZEN_SOURCE_CLOSURE')
need({x['path'] for x in freeze['files']} == {'source/audit_saved.py', 'PROTOCOL.json', 'source/bootstrap_once.py'},
     'EXACT_FREEZE_MEMBERS')
need(time.monotonic() < START + 110, 'SETUP_COUNTS_WITHIN_SAME_AUDIT_BUDGET')
source = value['files']['source/audit_saved.py']
namespace = {'__name__': '__main__', '__file__': str(ROOT / 'source/audit_saved.py'),
    '_AUDIT_BOOT': {'start_monotonic': START, 'source_sha256': source['sha256'],
        'protocol_sha256': value['files']['PROTOCOL.json']['sha256'], 'single_process': True}}
exec(compile(source['text'], namespace['__file__'], 'exec'), namespace)
