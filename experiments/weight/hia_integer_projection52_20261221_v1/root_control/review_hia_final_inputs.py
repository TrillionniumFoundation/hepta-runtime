"""Read-only byte/metadata review. Never imports compiler, reference, or target."""
import ast
import hashlib
import json
import os
from pathlib import Path
import stat

B = Path('/tmp/wsp601614-hia-integer-projection-qualification-preparation-20261221-v1')
R = Path('/tmp/wsp601614-root-v51-recovery-20261221/continuation_v55')
EXPECTED_PROTOCOL = 'e05d6297c707102f3da4171b43e7ab319ea20c8d14236176bffd04ec9222a06a'
EXPECTED_REQUEST = 'e14f3f1f031a0a679aeedb9b4dc55c651c0f7c2bd1411ecedfb3f7e6f073d147'

def sha(data):
    return hashlib.sha256(data).hexdigest()

protocol_raw = (B / 'PROTOCOL_FROZEN.json').read_bytes()
request_raw = (B / 'REQUEST_FROZEN.json').read_bytes()
assert sha(protocol_raw) == EXPECTED_PROTOCOL
assert sha(request_raw) == EXPECTED_REQUEST
p, q = json.loads(protocol_raw), json.loads(request_raw)
assert p['scientific_key'] == q['scientific_key'] == 'wsp601614-hia-integer-projection52-20261221-v1'
assert q['argv'][3:] == [p['drivers']['launcher']['path'], str(B/'PROTOCOL_FROZEN.json'), EXPECTED_PROTOCOL]
rows = []
for pin in p['all_input_pins']:
    path = Path(pin['path'])
    resolved = path.resolve(strict=True)
    assert str(resolved) == pin['resolved']
    before = resolved.stat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    data = resolved.read_bytes()
    after = resolved.stat()
    assert before == after
    assert len(data) == pin['bytes'] and sha(data) == pin['sha256']
    if pin.get('private'):
        assert stat.S_IMODE(before.st_mode) == 0o600 and before.st_uid == os.getuid()
    rows.append({'path':str(path),'bytes':len(data),'sha256':sha(data)})
assert len(rows) == 129 and len(p['compiler_pins']) == 99
assert sum(x['bytes'] for x in p['compiler_pins']) == 2224700
assert sum(x['bytes'] for x in rows) == 20268557
for key in ('claim_path', 'execution_root'):
    path = Path(p[key])
    assert not path.exists() and not path.is_symlink()
assert not any(k.startswith('HEPTA_HIA_') for k in os.environ)
assert {k:os.environ[k] for k in p['frozen_environment_keys'] if k in os.environ} == p['frozen_environment']
assert sorted(os.sched_getaffinity(0)) == p['affinity']
assert sum(p['output_limits'].values()) == 6946816
assert p['static_max_complete_retained_bytes'] == 8060928 < p['limits']['all_output_bytes']
ast_records = []
for label, pin in p['drivers'].items():
    tree = ast.parse(Path(pin['path']).read_text())
    ast_records.append({'role':label,'nodes':sum(1 for _ in ast.walk(tree)), 'sha256':pin['sha256']})
out = {
    'schema':'hepta.wsp.root-input-byte-review.v1',
    'scientific_key':p['scientific_key'],
    'protocol_sha256':EXPECTED_PROTOCOL, 'request_sha256':EXPECTED_REQUEST,
    'reviewed_input_count':len(rows), 'reviewed_input_bytes':sum(x['bytes'] for x in rows),
    'input_rows':rows,'driver_ast':ast_records,
    'execution_before_this_review':{'compiler_import':0,'reference':0,'target':0},
    'root_source_review':'worker, supervisor, evidence IO fully read; prior target and reference source fully read',
    'authorized_scope':'one exact frozen normal compile and 52-case qualification; no automatic retry',
    'fault_injection':False,'production_change':False,
    'mathematical_universal_or_model_quality_result':False,
}
raw = (json.dumps(out,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
dest = R/'ROOT_HIA_FINAL_INPUT_BYTE_REVIEW.json'
with dest.open('xb') as f:
    f.write(raw)
os.chmod(dest,0o600)
print(json.dumps({'path':str(dest),'bytes':len(raw),'sha256':sha(raw),'inputs':len(rows),'all_passed':True}))
