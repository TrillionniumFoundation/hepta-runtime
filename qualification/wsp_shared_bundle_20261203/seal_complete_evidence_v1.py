"""Pure-byte extraction and durable evidence packaging; no model/DP/QR calls."""
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import time
import zipfile

sys.dont_write_bytecode = True
start = time.monotonic()
resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
resource.setrlimit(resource.RLIMIT_AS, (1024**3, 1024**3))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
root = Path('/home/qq/.local/state/hepta-compute/wsp-20a6-shared-bundle-actual-v1')
actual = root / 'actual_v1'
source = root / 'source' / 'actual'
destination = root / 'evidence_complete_v1'
destination.mkdir(exist_ok=False)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def save(name, raw):
    path = destination / name
    with path.open('xb') as f:
        assert f.write(raw) == len(raw)
        f.flush()
        os.fsync(f.fileno())
    assert path.read_bytes() == raw
    return pin(raw)

def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()

result_raw = (actual / 'RESULT.json').read_bytes()
assert pin(result_raw) == {'bytes': 42888, 'sha256': 'b101a515f1a45ba431b49560949007a5f52bdc57fca61c11810c9e67d0d243b2'}
result = json.loads(result_raw)
assert result['status'] == 'PASS_REGISTERED_MECHANICAL_QUALIFICATION'
call = next(c for c in result['native_dispatches'] if c['kind'] == 'native_shared_scientific')
reply_raw = (actual / call['stdout']['path']).read_bytes()
assert pin(reply_raw) == {k: call['stdout'][k] for k in ('bytes', 'sha256')}
reply = json.loads(reply_raw)
candidate = bytes.fromhex(reply['final_checkpoint_hex'])
assert pin(candidate)['sha256'] == reply['final_sha256'] == result['shared']['candidate_sha256']
assert reply['accepted'] is True and result['accepted_candidates'] == 1
candidate_pin = save('SHARED_CANDIDATE.MODEL.json', candidate)
binding = {'schema': 'hepta.shared-candidate.existing-evidence-extraction.v1',
           'candidate': candidate_pin, 'original_anchor_sha256': reply['anchor_checkpoint_sha256'],
           'named_source_binding_sha256': reply['named_source_binding_sha256'],
           'objective_profile': reply['objective_profile'], 'planning_profile': reply['planning_profile'],
           'goal_profile': reply['goal_profile'], 'coordinate_registry_sha256': reply['coordinate_registry_sha256'],
           'native_report': pin(reply_raw), 'qualified_result': pin(result_raw),
           'shared_request_sha256': reply['request_sha256'],
           'semantic_problem_sha256': result['shared']['semantic_problem_sha256'],
           'numerical_problem_sha256': result['shared']['numerical_problem_sha256'],
           'same_candidate_all_two_development_graphs_accepted': True,
           'new_science_during_extraction': 0, 'unseen_generalization_proved': False,
           'production_model_adoption': False, 'market_or_general_NDU_claimed': False}
binding_pin = save('CANDIDATE_BINDING.json', encode(binding))
print(json.dumps({'candidate_extracted': candidate_pin, 'binding': binding_pin,
                  'path': str(destination/'SHARED_CANDIDATE.MODEL.json')}), flush=True)

protocol = json.loads((source / 'PROTOCOL_FROZEN.json').read_bytes())
manifest_raw = (actual / 'OUTPUT_MANIFEST.json').read_bytes()
manifest = json.loads(manifest_raw)
assert {str(p.relative_to(actual)) for p in actual.rglob('*') if p.is_file()} == set(manifest) | {'OUTPUT_MANIFEST.json'}
files = {}
for name, expected in manifest.items():
    path = actual / name
    assert pin(path.read_bytes()) == expected
    files['actual/'+name] = path
files['actual/OUTPUT_MANIFEST.json'] = actual / 'OUTPUT_MANIFEST.json'
inputs = Path(protocol['retained_inputs_directory'])
assert {str(p.relative_to(inputs)) for p in inputs.rglob('*') if p.is_file()} == set(protocol['inputs'])
for name, expected in protocol['inputs'].items():
    path = inputs / name
    assert pin(path.read_bytes()) == expected
    files['inputs/'+name] = path
for path in source.rglob('*'):
    if path.is_file():
        files['frozen_source/'+str(path.relative_to(source))] = path
for role in ['native', 'checker']:
    path = Path(protocol[role+'_binary_path'])
    assert pin(path.read_bytes()) == protocol[role+'_binary']
    files['executables/'+path.name] = path
files['SHARED_REQUEST.private.json'] = Path(protocol['shared_request']['path'])
assert pin(files['SHARED_REQUEST.private.json'].read_bytes()) == protocol['shared_request']['pin']
for name in ['SOURCE_STAGING_RESULT.json', 'launch_frozen_once_v1.py', 'seal_complete_evidence_v1.py']:
    files['transport/'+name] = root / name
for name in ['SHARED_CANDIDATE.MODEL.json', 'CANDIDATE_BINDING.json']:
    files['derived/'+name] = destination / name
volume = os.statvfs(destination)
assert volume.f_bavail * volume.f_frsize >= 2*1024**3
assert sum(p.stat().st_size for p in files.values()) < 256*1024**2
member_pins = {}
archive = destination / 'SHARED_ACTUAL_COMPLETE_v1.private.zip'
with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for name, path in sorted(files.items()):
        raw = path.read_bytes()
        member_pins[name] = pin(raw)
        z.writestr(name, raw)
    z.writestr('COMPLETE_MEMBERS.json', encode(member_pins))
with archive.open('rb') as f:
    os.fsync(f.fileno())
with zipfile.ZipFile(archive) as z:
    assert set(z.namelist()) == set(member_pins) | {'COMPLETE_MEMBERS.json'}
    for name, expected in member_pins.items():
        assert pin(z.read(name)) == expected
archive_pin = pin(archive.read_bytes())
usage = resource.getrusage(resource.RUSAGE_SELF)
cost = {'whole_process_cpu_seconds': usage.ru_utime+usage.ru_stime,
        'main_wall_seconds': time.monotonic()-start,
        'source_input_output_verification_and_all_pack_readback_counted': True,
        'only_final_small_receipt_serialization_excluded': True,
        'new_NN_DP_QR_weight_edits': 0}
assert cost['whole_process_cpu_seconds'] <= 20 and cost['main_wall_seconds'] <= 60
receipt = {'status': 'PASS_EXACT_PRIVATE_EVIDENCE_SEAL', 'candidate': candidate_pin,
           'archive': {'path': str(archive), **archive_pin},
           'members': len(member_pins)+1, 'total_uncompressed_member_bytes': sum(p['bytes'] for p in member_pins.values()),
           'cost': cost, 'scientific_result_unchanged': pin(result_raw)}
save('SEAL_RESULT.json', encode(receipt))
print(json.dumps(receipt, sort_keys=True), flush=True)
