"""Read-only source/artifact identity inventory; no numeric head or model parsing."""
from pathlib import Path
import hashlib
import json
import os
import time
import zipfile

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
N2 = WORK / 'neuron_audit/e6_n1_storage_preparation'
SAFE = WORK / 'neuron_audit/e6_full_safe_actions_preparation'
HEAD = WORK / 'native_exact_q147_head_preparation'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def obj(path):
    return json.loads(Path(path).read_bytes())


def write(path, value):
    with path.open('x') as handle:
        json.dump(value, handle, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False)
        handle.write('\n'); handle.flush(); os.fsync(handle.fileno())


def main():
    cpu, wall = time.process_time(), time.monotonic()
    out = ROOT / 'upstream_inventory_v1'
    out.mkdir(mode=0o700, exist_ok=False)
    write(out / 'CLAIM.json', dict(key='wsp4f65-n2-native-interop-upstream-inventory-v1',
                                 numeric_execution=False))
    n2p = obj(N2 / 'PROTOCOL_FROZEN.json')
    n2parent = obj(N2 / 'execution_v1/PARENT_RECEIPT.json')
    artifact = {x['name']: x for x in n2parent['artifacts']}
    paths = {
        'N2_PROTOCOL': N2 / 'PROTOCOL_FROZEN.json',
        'N2_CLAIM': N2 / 'execution_v1/CLAIM.json',
        'N2_PARENT': N2 / 'execution_v1/PARENT_RECEIPT.json',
        'N2_RESULT': N2 / 'execution_v1/RESULT_PUBLIC.json',
        'N2_REVIEW': WORK / 'neuron_audit/e6_n2_value_preparation/inputs/N2_REVIEW.json',
        'Q147': N2 / 'execution_v1/CANDIDATE_Q147.f32le',
        'Q147_LIFT': N2 / 'execution_v1/CANDIDATE_Q147_EXACT_LIFT.f64le',
        'CANDIDATE_MODEL': N2 / 'execution_v1/QUARANTINED_CANDIDATE_MODEL.json.gz',
        'SAVED_SCORES': N2 / 'execution_v1/GROUP_Q_SCORES.i1408le',
        'GROUP_ACTIONS': N2 / 'execution_v1/GROUP_ACTIONS.u8',
        'STATE_ACTIONS': N2 / 'execution_v1/STATE_ACTIONS.u8',
        'INTEGER_HEAD_SOURCE': N2 / 'source/integer_head.py',
        'SAFE_GENERATOR_SOURCE': SAFE / 'source/extend_full_safe_actions.py',
        'HEAD_PROTOCOL': HEAD / 'PROTOCOL_FROZEN.json',
        'HEAD_RESULT': HEAD / 'native_execution_v1/worker/RESULT.json',
        'HEAD_PARENT': HEAD / 'native_execution_v1/LAUNCH_RESULT.json',
        'HEAD_BUILD': HEAD / 'native_execution_v1/worker/BUILD_RECEIPT.json',
        'HEAD_REVIEW': WORK / 'pocket4_audit/native_q147_head_review/postexecution_v1/INDEPENDENT_EXECUTION_REVIEW.json',
        'KERNEL': HEAD / 'native_execution_v1/worker/exact_f32_q147_f64_h49_safe_argmax.so',
        'HIA_SOURCE': HEAD / 'source/exact_f32_q147_f64_h49_safe_argmax.hepta',
    }
    for role in ('GROUP_RECORDS', 'SAFE_GROUPS', 'SAFE_ROWS', 'SAFE_PROTOCOL',
                 'SAFE_PARENT', 'SAFE_RESULT', 'SAFE_REVIEW'):
        paths[role] = Path(n2p['shared_inputs'][role]['path'])
    pins = {k: pin(v) for k, v in paths.items()}
    for role in ('GROUP_RECORDS', 'SAFE_GROUPS', 'SAFE_ROWS', 'SAFE_PROTOCOL',
                 'SAFE_PARENT', 'SAFE_RESULT', 'SAFE_REVIEW'):
        need(pins[role] == n2p['shared_inputs'][role], 'original N2 input pin ' + role)
    for role in ('Q147', 'Q147_LIFT', 'CANDIDATE_MODEL', 'SAVED_SCORES',
                 'GROUP_ACTIONS', 'STATE_ACTIONS', 'N2_RESULT'):
        old = artifact[paths[role].name]
        need(all(pins[role][k] == old[k] for k in ('bytes', 'sha256')),
             'completed N2 parent artifact ' + role)
    integer = n2p['source_pins']['integer_head.py']
    need(all(pins['INTEGER_HEAD_SOURCE'][k] == integer[k] for k in ('bytes', 'sha256')),
         'original exact scorer source')
    hp = obj(paths['HEAD_PROTOCOL']); hr = obj(paths['HEAD_RESULT'])
    need(pins['KERNEL']['sha256'] == hr['kernel_sha256']
         and pins['KERNEL']['bytes'] == hr['kernel_bytes'], 'qualified ELF identity')
    need(pins['HIA_SOURCE']['sha256'] == hp['generated_source']['sha256'], 'qualified HIA source')
    host = {}
    for name, prior in hp['host_files'].items():
        if name == 'linker':
            continue
        host[name] = pin(prior['path'])
        need(host[name] == prior, 'unchanged qualified host ' + name)
    # The ZIP is already pinned as a whole.  Only its small manifest is parsed
    # here; no raw H row, row mapping, protected label or model is decoded.
    with zipfile.ZipFile(paths['GROUP_RECORDS']) as z:
        names = z.namelist()
        need(len(names) == len(set(names)), 'unique ZIP names')
        manifest_raw = z.read('MANIFEST.json')
        members = json.loads(manifest_raw)
        need(set(names) == set(members) | {'MANIFEST.json'}, 'exact original archive namespace')
    result = dict(
        schema='wsp.n2-exact-head.upstream-byte-inventory.v1',
        status='COMPLETE_METADATA_AND_BYTE_IDENTITIES', input_roles=pins, host_files=host,
        group_archive_manifest=members,
        group_archive_manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
        source_scope='Actual files hashed; small original metadata parsed; no H/A/score/F32/F64 numerical decoding.',
        actual_H_values_decoded=0, actual_score_slots_decoded=0, model_JSON_parses=0,
        native_calls=0, Python_dot_products=0, Actor=0, DP=0, new_candidates=0,
        process_cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-wall)
    write(out / 'RESULT.json', result)
    print(json.dumps(dict(status=result['status'], files=len(pins), host_files=len(host),
                         process_cpu_seconds=result['process_cpu_seconds'],
                         wall_seconds=result['wall_seconds'], result=pin(out/'RESULT.json'))))


if __name__ == '__main__':
    main()
