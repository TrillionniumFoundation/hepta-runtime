"""Pin already completed synthetic bytes; no head/reference reconstruction."""
from pathlib import Path
import hashlib
import json
import os
import struct
import time

ROOT = Path(__file__).resolve().parent
INPUTS = ROOT / 'host_qualification_v1'


def pin(path, base):
    data = path.read_bytes()
    return {'path': path.relative_to(base).as_posix(), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'))+'\n').encode()
    with (ROOT/name).open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def main():
    cpu, wall = time.process_time(), time.monotonic()
    raw = (INPUTS/'RESULT.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != '013b807ef61d5171d7a6f428842375b53021c919c690918a41307cbbe4c33e01':
        raise ValueError('original host terminal')
    result = json.loads(raw)
    if result['passed'] is not True or result['counts']['native_calls'] != 0:
        raise ValueError('passed host-only preparation')
    raw_manifest = json.loads((INPUTS/'INPUT_MANIFEST.json').read_bytes())
    cases = []; pins = []
    for record in raw_manifest['cases']:
        case = {'index': record['ordinal'], 'name': record['name'],
            'kind': 'valid' if record['status'] == 0 else 'rejected',
            'expected_native_status': record['status'], 'valid_rows': record['valid_rows']}
        for old, new in [('input', 'wire'), ('expected', 'expected_header'), ('initial', 'initial_output'), ('reference', 'expected_output')]:
            source = Path(record[old]['path'])
            data = source.read_bytes()
            if len(data) != record[old]['bytes'] or hashlib.sha256(data).hexdigest() != record[old]['sha256']:
                raise ValueError('saved original byte pin')
            row = pin(source, INPUTS)
            case[new] = row
            pins.append(row)
        case['output_bytes'] = case['initial_output']['bytes']
        cases.append(case)
    if len(cases) != 104 or len(pins) != 416 or len({row['path'] for row in pins}) != 416:
        raise ValueError('complete unique native inputs')
    valid = [row for row in cases if row['kind'] == 'valid']
    if len(valid) != 42 or sum(row['valid_rows'] for row in valid) != 360:
        raise ValueError('fixed104 scope')
    save('NATIVE_INPUT_MANIFEST.json', {'cases': cases, 'valid_count': 42, 'rejected_count': 62,
        'valid_rows': 360, 'actual_model_inputs': 0, 'source': pin(INPUTS/'INPUT_MANIFEST.json', ROOT),
        'no_reference_or_fixture_reconstruction': True})
    save('NATIVE_INPUT_PIN_LIST.json', {'files': sorted(pins, key=lambda row: row['path'])})
    save('NATIVE_INPUT_RETENTION_RECEIPT.json', {'input_files': len(pins), 'valid_rows': 360,
        'references_recomputed': 0, 'new_native_or_model_calls': 0,
        'CPU_seconds': time.process_time()-cpu, 'wall_seconds': time.monotonic()-wall})
    print(json.dumps({'input_files': len(pins), 'cases': len(cases), 'valid_rows': 360,
        'new_reference_or_native_or_model_calls': 0}))


if __name__ == '__main__':
    main()
