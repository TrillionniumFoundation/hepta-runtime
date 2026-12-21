"""Copy fixed completed development artifacts and transpose saved bytes only.

No official-test path is accepted or opened. No NumPy/model import, floating
arithmetic, classification, fitting, compiler, or scientific execution.
"""
from pathlib import Path
import ast
import hashlib
import json
import struct
import zipfile

ROOT = Path(__file__).resolve().parents[1]
STITCH = Path('/home/agent/wsp_hcsn_feature_stitch_20261221_v1')
COMPONENT = Path('/home/agent/wsp_hcsn_component_attribution_20261221_v2/actual/complete')
NAMES = ('stitch_ols', 'stitch_diagonal', 'stitch_permuted', 'stitch_gd_10',
         'stitch_gd_100', 'stitch_gd_1000', 'label_ridge', 'label_ce_gd_10',
         'label_ce_gd_100', 'label_ce_gd_1000')
ARMS = ('raw_raw', 'raw_anchored', 'anchored_anchored') + NAMES


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def put(path, raw):
    with path.open('xb') as stream:
        stream.write(raw)
    need(path.read_bytes() == raw, 'exact create-only byte readback')
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': sha(raw)}


def npy_member(archive, name, dtype, shape):
    raw = archive.read(name + '.npy')
    need(raw[:6] == b'\x93NUMPY', 'NPY magic')
    if raw[6:8] == b'\x01\x00':
        length, start = struct.unpack('<H', raw[8:10])[0], 10
    elif raw[6:8] == b'\x02\x00':
        length, start = struct.unpack('<I', raw[8:12])[0], 12
    else:
        raise ValueError('unapproved NPY header version')
    header = ast.literal_eval(raw[start:start + length].decode('latin1').strip())
    need(header == {'descr': dtype, 'fortran_order': False, 'shape': shape}, 'fixed original NPY descriptor')
    return raw[start + length:]


def main():
    need(not (ROOT / 'inputs').exists(), 'single preparation; no overwrite')
    result_bytes = (STITCH / 'run/RESULT.json').read_bytes()
    need(sha(result_bytes) == '4a94f77fc564f5fd64b533eaacd0d13e340d17a10a13fc114701b63faa334ec3', 'original completed stitch result')
    result = json.loads(result_bytes)
    complete = json.loads((STITCH / 'run/COMPLETE.json').read_bytes())
    owner_bytes = (STITCH / 'owner/OWNER_RESULT.json').read_bytes()
    need(sha(owner_bytes) == 'a403aedd4d6606a1056a1969129592603b1e96da197d28fd11102d6ee788471b', 'original owner bytes')
    owner = json.loads(owner_bytes)
    need(result['status'] == complete['status'] == owner['status'] == 'COMPLETE' and owner['passed'], 'original event complete')
    need(complete['result'] == owner['worker_result'] == {'bytes': len(result_bytes), 'sha256': sha(result_bytes)}, 'original terminal binding')
    need(result['protocol_sha256'] == '739d11069f90f96081a577ab73df7cef37a9b68f4e8c3e221c0b3e9b676f1539', 'original one-event protocol')
    scope = result['scope_results'][5]
    need(scope['scope'] == 'all_fit' and tuple(a['arm'] for a in scope['arms']) == NAMES,
         'predeclared all-fit scope and all ten arms')
    saved_npz = (STITCH / 'run/ALL_FIT_LOGITS.private.npz').read_bytes()
    need(result['all_saved_logits']['all_fit'] == {'bytes': len(saved_npz), 'sha256': sha(saved_npz)}, 'saved all-fit logits container')
    with zipfile.ZipFile(STITCH / 'run/ALL_FIT_LOGITS.private.npz') as z:
        need(z.testzip() is None and set(z.namelist()) == {'logits.npy', 'labels.npy', 'row_indices.npy', 'arm_names.npy'}, 'original complete NPZ members')
        logits = npy_member(z, 'logits', '<f8', (10, 1495, 10))
        label_words = npy_member(z, 'labels', '<i8', (1495,))
        indices = npy_member(z, 'row_indices', '<i8', (1495,))
        names = npy_member(z, 'arm_names', '<U32', (10,))
    need(len(logits) == 10 * 1495 * 10 * 8, 'complete saved logits bytes')
    need(tuple(struct.unpack('<1495q', indices)) == tuple(range(1495)), 'original row order')
    need(tuple(names[i * 128:(i + 1) * 128].decode('utf-32-le').rstrip('\0') for i in range(10)) == NAMES,
         'original arm order')
    labels = bytes(struct.unpack('<1495q', label_words))
    old = (ROOT / 'inherited/ALL_FEATURES_LOGITS.private.bin').read_bytes()
    need(sha(old) == 'a4d55f63304c9115fcb510b9ebe6b224ff076fde54b6d0f4cb7d4cd96bfe1e2b', 'original component feature bytes')
    need(old[:8] == b'HCSNC01\0' and struct.unpack('>4I', old[8:24]) == (1495, 4, 8, 10), 'old component schema')
    need(labels == old[24:24 + 1495], 'identical exposed development labels')
    raw = (COMPONENT / 'inputs/trained_raw.hcsnq').read_bytes()
    teacher = (COMPONENT / 'inputs/trained_anchored_folded.hcsnq').read_bytes()
    cross = (COMPONENT / 'run/raw_anchored.hcsnq').read_bytes()
    need(sha(raw) == '143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299', 'original raw model')
    need(sha(teacher) == '0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26', 'original teacher model')
    need(cross == raw[:806] + teacher[806:], 'saved cross-arm exact original word selection')
    candidates = [raw, cross, teacher]
    for a in scope['arms']:
        artifact = a['artifact']
        rel = Path(artifact['path'])
        need(not rel.is_absolute() and '..' not in rel.parts, 'fixed relative candidate path')
        b = (STITCH / rel).read_bytes()
        need(len(b) == artifact['bytes'] == 1526 and sha(b) == artifact['sha256'] and b[:806] == raw[:806],
             'original all-fit candidate bytes and raw dynamics prefix')
        candidates.append(b)
    inputs = ROOT / 'inputs'
    inputs.mkdir(mode=0o700)
    models = inputs / 'models'
    models.mkdir(mode=0o700)
    records = []
    for name, b in zip(ARMS, candidates):
        records.append({'arm': name, **put(models / (name + '.hcsnq'), b)})
    put(inputs / 'ARMS13.tsv', ''.join(name + '\t' + name + '.hcsnq\n' for name in ARMS).encode())
    reference = bytearray(b'HCSNDR01' + struct.pack('>3I', 1495, 13, 10))
    for row in range(1495):
        for arm in (0, 1, 3):
            offset = 24 + 1495 + ((row * 4 + arm) * 18 + 8) * 8
            reference.extend(old[offset:offset + 80])
        for arm in range(10):
            offset = (arm * 1495 + row) * 80
            reference.extend(logits[offset:offset + 80])
    need(len(reference) == 20 + 1495 * 13 * 10 * 8, 'complete thirteen-arm reference byte transpose')
    refpin = put(inputs / 'DEV_REFERENCE_LOGITS13.private.bin', bytes(reference))
    for name, b in (('ALL_FIT_LOGITS.original.private.npz', saved_npz), ('STITCH_RESULT.original.json', result_bytes),
                    ('STITCH_OWNER.original.json', owner_bytes)):
        put(ROOT / 'inherited' / name, b)
    summary = {'schema': 'hepta.hcsn.test-replay.development-binding.v1', 'model_roster': records,
               'saved_reference': refpin, 'source_complete_result_sha256': sha(result_bytes),
               'all_fit_logits_npz_sha256': sha(saved_npz), 'primary_fixed': 'stitch_ols',
               'optional_fourteenth_arm': 'stitch_ols_q23_hia, only if a qualified artifact is fixed before first official-test parse',
               'official_test_opened': False, 'official_test_rows_or_labels_parsed': 0,
               'NumPy_imports': 0, 'float_arithmetic_or_classification': 0,
               'model_or_dynamic_forwards': 0, 'compiler_calls': 0, 'fit_calls': 0,
               'scope': 'Byte copying, integer label/order verification for already exposed development, and exact saved-logit byte transposition only.'}
    put(ROOT / 'preparation/DEVELOPMENT_BINDING_READBACK.private.json',
        (json.dumps(summary, indent=2, sort_keys=True) + '\n').encode())
    print(json.dumps({'models': 13, 'test_opened': False, 'model_forwards': 0, 'saved_reference': refpin}, sort_keys=True))


if __name__ == '__main__':
    main()
