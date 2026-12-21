"""Copy already completed evidence by exact bytes; no scientific evaluator imports."""
from pathlib import Path
import hashlib
import json
import os

BASE = Path('/home/agent/wsp601614-hia-source-restored-20261220-v2')
DEST = Path('/home/agent/wsp601614-hia-value-owner-source-20261220-v1')
ACTUAL = BASE / 'actual_real_value_potential24_v1'
DELIVERY = BASE / 'real_value_potential_delivery_v1'
OLD = Path('/home/agent/wsp601614-wsp-continuation-20261220/recovery/r1/execution/work/wsp601614-q147-native-final-rn32-original46686-20261220-v1/scientific')
FILES = {
    'archive': BASE / 'Hepta_Rawmass_RealValue_ThreeWorld24_Actual_20261220_V1.private.zip',
    'archive_byte_review': DELIVERY / 'ACTUAL_ARCHIVE_BYTE_REVIEW.json',
    'worker': ACTUAL / 'worker/RESULT.json',
    'roots': ACTUAL / 'worker/ROOT_ENCLOSURES.json',
    'calls': ACTUAL / 'worker/CALL_RESULTS.json',
    'graphs': ACTUAL / 'worker/GRAPH_MANIFEST.json',
    'source_admission': ACTUAL / 'worker/SOURCE_ADMISSION.json',
    'profile': ACTUAL / 'worker/NUMERIC_AND_REUSE_PROFILE.json',
    'completion': ACTUAL / 'COMPLETION_RECEIPT.json',
    'launcher': ACTUAL / 'LAUNCH_RESULT.json',
    'mirror': ACTUAL / 'PERSISTENT_TERMINAL_MIRROR.json',
    'protocol': BASE / 'real_value_potential_execution_preparation_v1/PROTOCOL_FROZEN.json',
    'request': BASE / 'real_value_potential_execution_preparation_v1/REQUEST_FROZEN.json',
    'tool': DELIVERY / 'ROOT_HIA_REAL24_EXECUTION_TOOL_ORIGINALS.json',
    'root_admission': DELIVERY / 'ROOT_HIA_REAL24_EXECUTION_ADMISSION.json',
    'root_byte_review': DELIVERY / 'ROOT_HIA_REAL24_ACTUAL_BYTE_REVIEW.json',
    'prior_exact': OLD / 'EXACT_ORIGINAL46686_RESULT.json',
    'prior_binding': OLD / 'CANDIDATE_BINDING.json',
    'prior_domain': OLD / 'PARAMETER_DOMAIN_DIAGNOSTICS.json',
    'prior_worker': OLD / 'RESULT.json',
    'prior_lifted_q': OLD / 'CANDIDATE_Q147_EXACT_LIFT.f64le',
}
DEST.joinpath('evidence').mkdir(mode=0o700)
DEST.joinpath('source').mkdir(mode=0o700)
pins = {}
provenance = []
for role, source in FILES.items():
    raw = source.read_bytes()
    suffix = '.zip' if role == 'archive' else '.f64le' if role == 'prior_lifted_q' else '.json'
    target = DEST / 'evidence' / (role + suffix)
    with target.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(target, 0o600)
    assert target.read_bytes() == raw
    pin = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    assert 0 < len(raw) <= 2 * 1024 * 1024
    pins[role] = pin
    provenance.append({'role': role, 'source_path': str(source), 'local_path': str(target), **pin})
assert len(pins) == 21 and sum(p['bytes'] for p in pins.values()) < 4 * 1024 * 1024
manifest = {'schema': 'hepta.weight.saved-rawmass-root-loss-pins.real24.v1', 'files': pins}
for name, data in [('source/weight_saved_rawmass_value_pins.json', manifest),
                   ('EVIDENCE_BYTE_COPY_RECEIPT.json', {'schema': 'hepta.value-owner.evidence-byte-copy.v1', 'new_scientific_calls': 0, 'files': provenance})]:
    with (DEST / name).open('x') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')
print(json.dumps({'files': len(pins), 'total_bytes': sum(p['bytes'] for p in pins.values()), 'new_scientific_calls': 0}))
