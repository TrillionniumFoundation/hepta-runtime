"""Join saved host104 and saved one-frame carry supplement; no numerical work."""
from pathlib import Path
import hashlib
import json
import os
import time

ROOT = Path(__file__).resolve().parent


def save(name, obj):
    raw = (json.dumps(obj, sort_keys=True, separators=(',', ':'))+'\n').encode()
    with (ROOT/name).open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def main():
    cpu, wall = time.process_time(), time.monotonic()
    old = json.loads((ROOT/'NATIVE_INPUT_MANIFEST.json').read_bytes())
    first = hashlib.sha256((ROOT/'HOST_PREPARATION_PROTOCOL.json').read_bytes()).hexdigest()
    second = hashlib.sha256((ROOT/'CARRY_SUPPLEMENT_PROTOCOL.json').read_bytes()).hexdigest()
    if first != '80316ac553d2438f4e846370725d32be2ad1c61c1ed714c4cca4196d668db949' or second != '11aaa1fa15fb51f223f1471b7d354366e21f61fadcf834dc6b073a426857c7e5':
        raise ValueError('two exact synthetic preparation identities')
    cases = old['cases']
    for case in cases:
        case['preparation_protocol_sha256'] = first
        for key in ('wire', 'expected_header', 'initial_output', 'expected_output'):
            case[key]['path'] = 'host_qualification_v1/' + case[key]['path']
    supplement = json.loads((ROOT/'host_carry_supplement_v1/RESULT.json').read_bytes())
    if supplement['passed'] is not True or supplement['counts']['old_host_cases_replayed'] != 0:
        raise ValueError('single completed carry supplement')
    rec = supplement['completed_case']
    case = {'index': 104, 'name': rec['name'], 'kind': 'valid', 'expected_native_status': 0,
            'valid_rows': 1, 'output_bytes': rec['initial']['bytes'], 'preparation_protocol_sha256': second}
    for old_key, new_key in [('input', 'wire'), ('expected', 'expected_header'), ('initial', 'initial_output'), ('reference', 'expected_output')]:
        value = dict(rec[old_key]); value['path'] = Path(value['path']).relative_to(ROOT).as_posix(); case[new_key] = value
    cases.append(case)
    pins = []
    for row in cases:
        for key in ('wire', 'expected_header', 'initial_output', 'expected_output'):
            item = row[key]; data = (ROOT/item['path']).read_bytes()
            if len(data) != item['bytes'] or hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('unchanged original raw bytes')
            pins.append(item)
    if len(cases) != 105 or len(pins) != 420 or len({p['path'] for p in pins}) != 420:
        raise ValueError('fixed new input closure')
    if sum(row['valid_rows'] for row in cases) != 361:
        raise ValueError('fixed complete rows')
    save('NATIVE_INPUT_MANIFEST_V2.json', {'cases': cases, 'valid_count': 43, 'rejected_count': 62,
        'valid_rows': 361, 'actual_model_inputs': 0, 'old104_preserved_without_replay': True,
        'one_new_synthetic_carry_frame': True})
    save('NATIVE_INPUT_PIN_LIST_V2.json', {'files': sorted(pins, key=lambda row: row['path'])})
    save('NATIVE_INPUT_RETENTION_RECEIPT_V2.json', {'input_files': 420, 'cases': 105, 'valid_rows': 361,
        'new_reference_or_native_or_model_calls': 0, 'CPU_seconds': time.process_time()-cpu,
        'wall_seconds': time.monotonic()-wall})
    print(json.dumps({'input_files': 420, 'cases': 105, 'valid_rows': 361, 'new_numerical_calls': 0}))


if __name__ == '__main__':
    main()
