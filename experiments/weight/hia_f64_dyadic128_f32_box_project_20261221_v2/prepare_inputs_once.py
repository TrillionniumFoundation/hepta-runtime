"""Freeze exact host expectations and original parameter words before HIA use."""
from pathlib import Path
from fractions import Fraction
import hashlib
import json
import os
import resource
import struct
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'source'))
from box_cases import fixed_cases
from box_reference import exact64, dyadic128, pack_wire, expected_output, project
from box_layout import OUTPUT_BYTES, MAX_COORDINATES


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def main():
    start, cpu = time.monotonic(), time.process_time()
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    os.umask(0o077)
    destination = ROOT / 'prepared_inputs_v1'
    destination.mkdir(mode=0o700, exist_ok=False)
    def save(name, raw):
        with (destination / name).open('xb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        return {'path': name, 'bytes': len(raw), 'sha256': digest(raw)}
    save('PREPARATION_CLAIM.json', canonical({
        'key': 'wsp4f65-f64-dyadic128-box-input-preparation-20261221-v1',
        'pid': os.getpid(), 'automatic_retry': False, 'started_unix': time.time()}))
    method = (ROOT / 'MATH_AND_ABI_ZH.md').read_bytes()
    cases, identities = fixed_cases(digest(method))
    save('SYNTHETIC_ROW_IDENTITIES.json', canonical(identities))
    source_root = WORKSPACE / 'neuron_audit/e6_shared_solver/inputs'
    params = (source_root / 'SHARED_PARAMETERS.f64le').read_bytes()
    need(len(params) == 5488 and digest(params) == '03df48130e871f380525541268c41399b3fb9f3b1df64916063902b40e3dbe4a',
         'original 686 exact F64 words')
    archive = source_root / 'SHARED_EXACT_CONTRACT.zip'
    archive_raw = archive.read_bytes()
    need(len(archive_raw) == 1147800 and digest(archive_raw) == '5c98e38ec7a741fe3e5489934a26b87a01908bef0355d71db0a7559b3b17e7fb',
         'original admitted contract archive')
    with zipfile.ZipFile(archive) as z:
        contract_raw = z.read('CONTRACT.json')
    need(digest(contract_raw) == 'a5c6167eda206e8f095d814045accb06cf4b09c6c676d34d44c4a455943814ec',
         'original contract member')
    contract = json.loads(contract_raw)
    need(contract['parameter_layout_f64_words'] == {
        'q0': [0, 147], 'lower': [147, 294], 'upper': [294, 441],
        'B49': [441, 490], 'parent196': [490, 686]}, 'original word roles')
    eta = Fraction(contract['outer_box_halfside_exact'])
    need(eta == Fraction(112263146002103006206191890674319089359, 1 << 128),
         'original exact eta, never converted to F64')
    words = struct.unpack('<686Q', params)
    parent_words, q0_words = words[490:637], words[:147]
    need(len(parent_words) == len(q0_words) == 147, '147 true parent and reference words')
    for word in parent_words + q0_words:
        exact64(word)
    original_copies = [save('ORIGINAL_SHARED_PARAMETERS.private.f64le', params),
                       save('ORIGINAL_CONTRACT.private.json', contract_raw)]
    for name, queries in [('original147-parent-query', parent_words), ('original147-R3-query', q0_words)]:
        rows = [[p, *dyadic128(eta), query] for p, query in zip(parent_words, queries)]
        bindings = [bytes.fromhex(digest(method)), bytes.fromhex(digest(params)),
                    bytes.fromhex(digest(contract_raw)), hashlib.sha256(name.encode()).digest(),
                    hashlib.sha256(b'functional original-box projection only; no checkpoint candidate').digest()]
        wire, binding = pack_wire(rows, bindings)
        cases.append({'name': name, 'rows': rows, 'wire': wire, 'binding': binding,
                      'expected_return': 0, 'output_bytes': OUTPUT_BYTES})
    frozen = []
    reference_coordinates, empty_references = 0, 0
    for ordinal, case in enumerate(cases):
        stem = 'case' + str(ordinal).zfill(3)
        mode = 'full_normalized' if case['expected_return'] == 0 else (
            'incomplete_zero_magic' if case['expected_return'] == 8 else 'sentinel_unchanged')
        if mode == 'full_normalized':
            output, details = expected_output(case['rows'], case['binding'])
            reference_coordinates += len(case['rows'])
            save(stem + '.reference.private.json', canonical(details))
        elif mode == 'incomplete_zero_magic':
            rejected = False
            for row in case['rows']:
                try:
                    project(row)
                except ArithmeticError:
                    rejected = True
                    break
            need(rejected, 'predetermined exact empty-box case')
            empty_references += 1
            output = b'\0' * 8
        else:
            output = b'\xa5' * case['output_bytes']
        frozen.append({'ordinal': ordinal, 'name': case['name'], 'expected_return': case['expected_return'],
                       'output_mode': mode, 'physical_rows': len(case['rows']),
                       'output_bytes': case['output_bytes'],
                       'wire': save(stem + '.wire', case['wire']),
                       'binding': save(stem + '.binding', case['binding']),
                       'output': save(stem + '.expected', output)})
    need(len(cases) == 44 and reference_coordinates == 1360 and empty_references == 7,
         'predetermined44 calls,1360 valid coordinate expectations,7 empty references')
    need((source_root / 'SHARED_PARAMETERS.f64le').read_bytes() == params
         and archive.read_bytes() == archive_raw, 'original inputs unchanged')
    result = {
        'schema': 'hepta.f64-dyadic128-f32box.inputs.v2', 'method_sha256': digest(method),
        'cases': frozen, 'case_count': len(cases), 'valid_cases': 4, 'empty_cases': 7,
        'structural_rejection_cases': 33, 'synthetic_boundary_coordinates': len(identities),
        'reference_coordinate_evaluations': reference_coordinates,
        'empty_box_reference_evaluations': empty_references,
        'original_parameter_coordinates_used': 147, 'original_parameter_query_batches': 2,
        'original_parameters_sha256': digest(params), 'original_contract_member_sha256': digest(contract_raw),
        'original_archive_sha256': digest(archive_raw), 'original_input_copies': original_copies,
        'native_calls': 0, 'compiler_imports': 0, 'new_model_calls': 0, 'new_head_calls': 0,
        'new_checkpoint_candidates': 0, 'new_training': 0, 'new_Actor': 0, 'new_DP': 0,
        'full196_R4_evaluations': 0, 'quality_admitted': False, 'Fresh6_read': False,
        'cpu_seconds': time.process_time() - cpu, 'wall_seconds': time.monotonic() - start,
        'parameter_projections_are_not_checkpoint_or_quality_qualification': True,
    }
    save('MANIFEST.json', canonical(result))
    print(json.dumps({key: result[key] for key in ['case_count', 'valid_cases', 'empty_cases',
        'structural_rejection_cases', 'synthetic_boundary_coordinates', 'reference_coordinate_evaluations',
        'cpu_seconds', 'wall_seconds']}, sort_keys=True))


if __name__ == '__main__':
    main()
