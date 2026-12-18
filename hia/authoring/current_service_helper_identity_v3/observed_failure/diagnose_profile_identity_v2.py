#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read completed compiler custody; execute no compiler or native target."""
import copy
import hashlib
import json
import os
from pathlib import Path
import stat

OUT = Path('/home/qq/hia-runtime-helper-ordinary-a205-f5cf-identity-v2')
OLD = Path('/home/qq/hia-runtime-helper-a205-bac614-v1/current-g3')
NEW = Path('/home/qq/hia-runtime-helper-ordinary-a205-f5cf-v1/ordinary/compiler')
observed = {}

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def read(path, expected=None, *, retain=True):
    path = Path(path)
    assert path.resolve(strict=True) == path
    before = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    stamp = lambda info: tuple(getattr(info, field) for field in fields)
    # Read-only custody diagnosis: all regular producer bytes must match their
    # existing exact pins. Unlike the first diagnostic, stream large records
    # instead of introducing a new 32 MiB limit absent from production admission.
    assert stat.S_ISREG(before.st_mode) and before.st_nlink >= 1, str(path)
    assert expected is not None or before.st_size <= 2 << 20, str(path)
    if expected is not None:
        assert type(expected) is dict and set(expected) == {'bytes', 'sha256'}
        assert type(expected['bytes']) is int and before.st_size == expected['bytes'], str(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        assert stamp(os.fstat(fd)) == stamp(before), str(path)
        parts, count, digest = [], 0, hashlib.sha256()
        while True:
            part = os.read(fd, 1 << 20)
            if not part:
                break
            digest.update(part); count += len(part)
            assert count <= before.st_size, str(path)
            if retain:
                parts.append(part)
        actual = {'bytes': count, 'sha256': digest.hexdigest()}
        assert count == before.st_size and stamp(os.fstat(fd)) == stamp(before), str(path)
        assert stamp(path.lstat()) == stamp(before), str(path)
    finally:
        os.close(fd)
    if expected is not None:
        assert actual == expected, str(path)
    current = (stamp(before), actual)
    assert path not in observed or observed[path] == current, str(path)
    observed[path] = current
    return b''.join(parts) if retain else actual

def record(row):
    assert set(row) == {'path', 'bytes', 'sha256'}
    return read(Path(row['path']), {key: row[key] for key in ('bytes', 'sha256')}, retain=False)

def normalize(value):
    # Exact existing content derivation. Its old whole digest is independently
    # checked against the immutable profile before reporting any difference.
    value = copy.deepcopy(value)
    slot = value.pop('slot_packer')
    assert set(slot) == {'source', 'compilation', 'image', 'slot_abi', 'actual_complete_image', 'native_compile_calls'}
    assert slot['native_compile_calls'] == 6
    value['slot_packer'] = {key: slot[key] for key in ('source', 'image', 'slot_abi', 'actual_complete_image', 'native_compile_calls')}
    def content(item):
        if type(item) is dict:
            if set(item) == {'path', 'bytes', 'sha256'}:
                record(item)
                return {key: item[key] for key in ('bytes', 'sha256')}
            return {key: content(child) for key, child in item.items()}
        if type(item) is list:
            return [content(child) for child in item]
        return item
    return content(value)

def differences(left, right, path=()):
    if type(left) is dict and type(right) is dict and set(left) == set(right):
        return [item for key in sorted(left) for item in differences(left[key], right[key], (*path, key))]
    if type(left) is list and type(right) is list and len(left) == len(right):
        return [item for i, (a, b) in enumerate(zip(left, right, strict=True)) for item in differences(a, b, (*path, i))]
    return [] if type(left) is type(right) and left == right else [{'path': list(path), 'old': left, 'new': right}]

os.umask(0o022)
OUT.mkdir(mode=0o700)
profile_raw = read(OLD / 'current_service_helper_03b2e88c_g3.json',
    {'bytes': 17531, 'sha256': '99d8834e0f1af4c937e4e9825ab96d4ce1be0f3584eb7540ab1ef132970a14b3'})
profile = json.loads(profile_raw)
qualified = json.loads(read(OLD / 'QUALIFICATION.json',
    {'bytes': 113181, 'sha256': '81ca3ff8200962195787c3711626e3f99a6227faee99a7112c14cb3bcb065174'}))
old_ref = qualified['stage_producer_readbacks']['actor']['compiler_custody']
assert Path(old_ref['record']) == OLD / 'actor-compiler/COMPILER_CUSTODY.json'
new_loader_raw = read(NEW / 'CURRENT_LOADER_RELATION.json')
new_loader = json.loads(new_loader_raw)
new_ref = new_loader['compiler_custody']
assert Path(new_ref['record']) == NEW / 'COMPILER_CUSTODY.json'
assert new_loader['runtime_source']['commit'] == 'f5cf6fafabdd3355f4145bb950c7a80f2ac85ebc'
raws = [read(Path(ref['record']), ref['pin']) for ref in (old_ref, new_ref)]
values = [json.loads(raw) for raw in raws]
normalized = [normalize(value) for value in values]
normalized_raws = [encode(value) for value in normalized]
assert pin(normalized_raws[0]) == profile['compiler']['complete_custody_content']
driver_paths = [OLD / 'actor-compiler/current-slot-packer/driver-source-map.json',
                NEW / 'current-slot-packer/driver-source-map.json']
driver_raws = [read(path, value['driver_source_map']) for path, value in zip(driver_paths, values, strict=True)]
drivers = [json.loads(raw) for raw in driver_raws]
for driver in drivers:
    assert set(driver) == {'schema', 'root', 'files'}
    assert driver['schema'] == 'hepta.audit.current-G3-driver-source-map.v1' and len(driver['files']) == 4
    for name, expected in driver['files'].items():
        assert Path(name).name == name
        read(Path(driver['root']) / name, expected)
remaining = [copy.deepcopy(value) for value in normalized]
for value in remaining:
    value.pop('driver_source_map')
report = {'schema': 'hia.helper-profile-completed-custody-diagnostic.v2',
    'status': 'COMPLETED_READBACK', 'native_calls': 0, 'previous_failure_reclassified': False,
    'old_custody': old_ref, 'new_custody': new_ref,
    'old_normalized_content': pin(normalized_raws[0]), 'new_normalized_content': pin(normalized_raws[1]),
    'old_normalization_exact_immutable_profile': True,
    'normalized_differences': differences(*normalized),
    'driver_source_map_differences': differences(*drivers),
    'all_other_normalized_fields_exact': remaining[0] == remaining[1],
    'all_four_driver_file_bytes_exact': drivers[0]['files'] == drivers[1]['files'],
    'scope': 'Read only already produced receipts; no image or compiler was invoked.'}
for label, collection in [('custody', raws), ('normalized', normalized_raws), ('driver-source-map', driver_raws)]:
    for side, raw in zip(('old', 'new'), collection, strict=True):
        with (OUT / (side + '.' + label + '.json')).open('xb') as stream:
            stream.write(raw)
for path, (identity, expected) in tuple(observed.items()):
    assert read(path, expected, retain=False) == expected
report['all_physical_inputs_terminal_unchanged'] = True
report['inputs'] = {str(path): {'pin': expected, 'physical_identity': list(identity)} for path, (identity, expected) in observed.items()}
report['original_diagnostic_rejected_regular_records'] = {str(path): {'bytes': expected['bytes'], 'nlink': identity[3]} for path, (identity, expected) in observed.items() if identity[3] != 1 or expected['bytes'] > 32 << 20}
with (OUT / 'REPORT.json').open('xb') as stream:
    stream.write(encode(report))
print(json.dumps({key: value for key, value in report.items() if key != 'inputs'}), flush=True)
