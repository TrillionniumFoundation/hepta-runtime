"""One specifically admitted text generation; no compiler or numeric reference."""
from pathlib import Path
import hashlib
import importlib
import json
import os
import re
import resource
import signal
import sys
import time

B = Path('/workspace/scratch/601614ff46a5/hia_v57_recovery')
S = B / 'inverse_add_source_v2'
P = B / 'inverse_add_execution_preparation_v1'
GENERATOR_SHA = 'b8e4fc6d5acfd509a79fd9b1a9dfd4a15cac7950bbb656b4533a8b3f7d367ba2'
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
signal.alarm(10)
cpu0, wall0 = time.process_time_ns(), time.monotonic_ns()
def digest(raw): return hashlib.sha256(raw).hexdigest()
def create(path, raw):
    with path.open('xb') as out:
        out.write(raw); out.flush(); os.fsync(out.fileno())
    assert path.read_bytes() == raw
def js(value): return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

ready_raw = (S / 'SOURCE_READY.json').read_bytes()
ready = json.loads(ready_raw)
assert len(ready['source_files']) == 16
pins = []
for pin in ready['source_files']:
    path = S / pin['relative']; raw = path.read_bytes()
    assert len(raw) == pin['bytes'] and digest(raw) == pin['sha256']
    pins.append(dict(pin, path=str(path)))
assert digest((S / 'source/generate_inverse_add64.py').read_bytes()) == GENERATOR_SHA
assert os.statvfs(P).f_bavail * os.statvfs(P).f_frsize >= 67108864
intent = {'schema':'inverse64-one-text-generation', 'generator_sha256':GENERATOR_SHA,
    'root_admitted_source_text_calls':1, 'source_ready_sha256':digest(ready_raw),
    'scope':'one source_text call and structural text metadata; no parser/emitter/compiler/reference/native',
    'source_pins':pins, 'limits':{'cpu_soft':5,'cpu_hard':6,'wall_alarm':10,'AS_bytes':256<<20}}
create(P / 'TEXT_GENERATION_INTENT.json', js(intent))
sys.path.insert(0, str(S / 'source'))
assert not any(n == 'hepta' or n.startswith('hepta.') for n in sys.modules)
module = importlib.import_module('generate_inverse_add64')
calls = 0
calls += 1
text = module.source_text()
assert calls == 1 and isinstance(text, str)
raw = text.encode('utf-8')
assert len(raw) <= 262144
out = P / 'source/inverse_add64.hepta'
create(out, raw)
functions, blocks, ops = [], [], 0
scope = None
for line in text.splitlines():
    if line.startswith('fn '):
        functions.append(line); scope = None
    elif line.startswith('block '):
        blocks.append(line)
        match = re.fullmatch(r'block ([A-Za-z0-9_]+)\((.*)\)', line)
        assert match
        params = [] if not match[2] else [p.split(':', 1)[0] for p in match[2].split(',')]
        assert len(params) == len(set(params))
        scope = set(params)
    elif line.startswith('  ') and ' = ' in line:
        ops += 1
        result = line.strip().split(' = ', 1)[0]
        if result != '_':
            name = result.split(':', 1)[0]
            assert scope is not None and name not in scope
            scope.add(name)
assert len(functions) == 10
allowed = {'generate_inverse_add64','asm_builder','generate_limb_helpers',
           'generate_inverse_helpers','reused_scalar_helpers','layout'}
actual = {n for n, mod in sys.modules.items() if getattr(mod, '__file__', None)
          and Path(mod.__file__).resolve().parent == (S / 'source').resolve()}
assert actual == allowed
assert not any(n == 'hepta' or n.startswith('hepta.') for n in sys.modules)
for pin in pins:
    v = Path(pin['path']).read_bytes()
    assert len(v) == pin['bytes'] and digest(v) == pin['sha256']
report = {'schema':'inverse64-text-generation-result', 'passed':True,
    'source_text_intents':1,'source_text_returns':1,'parser':0,'emitter':0,'compiler':0,
    'fixture':0,'numeric_reference':0,'native':0,'model':0,
    'target_source':{'path':str(out),'bytes':len(raw),'sha256':digest(raw)},
    'source_ready_sha256':digest(ready_raw),'generator_sha256':GENERATOR_SHA,
    'core_shape_text_metadata':{'functions':len(functions),'blocks':len(blocks),'ops':ops},
    'function_signatures':functions,'exact_loaded_authoring_modules':sorted(actual),
    'structural_text_metadata_is_not_hia_parse_or_machine_proof':True,
    'cpu_ns':time.process_time_ns()-cpu0,'wall_ns':time.monotonic_ns()-wall0}
create(P / 'TEXT_GENERATION_RESULT.json', js(report))
signal.alarm(0)
print(json.dumps(report, sort_keys=True))

