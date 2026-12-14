#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the explicit process-wait typed owner over retained read/status bytes.

This is development source authoring. It never executes a tool or qualifies an
installed route. The complete predecessor is reconstructed before output.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import stat
import types

HERE = Path(__file__).resolve().parent
BASE = 'authoring/public_process_v1/staged/public_process_observation_params_v1.hepta'
BASE_PIN = {'bytes': 306013, 'sha256': '0897d404a4085dde52020f72d333fd6c771aae3ac55c22559e486c9d18a31a77'}
SUPPORT = 'authoring/public_publication_v1/source_support.py'
SUPPORT_PIN = {'bytes': 10613, 'sha256': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
NAME = 'public_process_wait_params_v1'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def capture(path):
    path = Path(path).absolute()
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and path.resolve(strict=True) == path,
            'ordinary canonical source required')
    raw = path.read_bytes()
    after = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(all(getattr(before, key) == getattr(after, key) for key in fields),
            'source changed during capture')
    return raw


def derive(runtime, hepta):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    inputs = {BASE: capture(runtime / BASE), SUPPORT: capture(runtime / SUPPORT)}
    require(pin(inputs[BASE]) == BASE_PIN and pin(inputs[SUPPORT]) == SUPPORT_PIN,
            'complete retained process-parameter input differs')
    support = types.ModuleType('wait_parameter_source_support')
    support.__file__ = str(runtime / SUPPORT)
    exec(compile(inputs[SUPPORT], support.__file__, 'exec', dont_inherit=True), support.__dict__)
    api = support.tools(hepta)
    before = api[3](inputs[BASE]).as_dict()
    document = copy.deepcopy(before)
    functions = {f['name']: f for f in document['functions']}
    aliases = {'entry': 'f0', 'fields': 'f1', 'literal_error': 'f8', 'result': 'f46',
               'retained_key': 'f6', 'load': 'f9', 'get': 'f10', 'put': 'f11',
               'scan_string': 'f14', 'scan_value': 'f16', 'field_value': 'f45',
               'append_error_byte': 'f35'}
    copied = {}
    for original, alias in (('f0', 'admitted_entry'), ('f1', 'retained_fields'),
                            ('f8', 'retained_literal_error'), ('f46', 'retained_result')):
        duplicate = copy.deepcopy(functions[original])
        duplicate['name'] = 'f' + str(len(document['functions']))
        document['functions'].append(duplicate)
        aliases[alias] = duplicate['name']
        copied[duplicate['name']] = original
    entry = document['functions'][int(aliases['admitted_entry'][1:])]
    block = next(b for b in entry['blocks'] if b['id'] == 'b7')
    bound = next(op for op in block['ops'] if op.get('out') == [{'name': 'v56', 'type': 'u64'}])
    require(bound == {'op': 'const', 'args': [], 'attrs': {'value': 2},
                      'out': [{'name': 'v56', 'type': 'u64'}]}, 'retained operation bound differs')
    bound['attrs']['value'] = 4
    pseudo = capture(HERE / 'params.pseudo')
    suffix = b'`, expected one of `host`, `job_id`, `timeout_seconds`'
    generated_suffix = ('\ndef wait_unknown_suffix(w:mutbuf,o:mutbuf) -> u64:\n'
                        + ''.join('    append_error_byte(w,o,' + str(byte) + ')\n' for byte in suffix)
                        + '    return 0\n')
    raw, names, proof = support.compile_delta(api, api[4](document).encode(), aliases,
        pseudo.decode() + generated_suffix,
        {'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1,
         'TIMEOUT_HEAD': int.from_bytes(b'"timeout', 'little'),
         'TIMEOUT_TAIL': int.from_bytes(b'_seconds', 'little')}, 'runtime_' + NAME)
    after = api[3](raw).as_dict()
    restored = copy.deepcopy(after)
    old = {f['name']: f for f in before['functions']}
    unchanged = set(old) - {'f0', 'f1', 'f8', 'f46'}
    current = {f['name']: f for f in after['functions']}
    require(all(current[name] == old[name] for name in unchanged),
            'unselected retained parameter function changed')
    restored_functions = {name: copy.deepcopy(current[name]) for name in old}
    for name, origin in copied.items():
        restored_copy = copy.deepcopy(current[name])
        restored_copy['name'] = origin
        if origin == 'f0':
            node = next(b for b in restored_copy['blocks'] if b['id'] == 'b7')
            op = next(op for op in node['ops'] if op.get('out') == [{'name': 'v56', 'type': 'u64'}])
            require(op['attrs']['value'] == 4, 'explicit wait bound differs')
            op['attrs']['value'] = 2
        require(restored_copy == old[origin], 'retained function body differs: ' + origin)
        restored_functions[origin] = restored_copy
    restored['functions'] = [restored_functions[f['name']] for f in before['functions']]
    restored['module'] = before['module']
    require(api[4](restored).encode() == inputs[BASE], 'complete predecessor inverse differs')
    for name, previous in inputs.items():
        require(capture(runtime / name) == previous, 'source changed at terminal readback')
    require(capture(HERE / 'params.pseudo') == pseudo, 'wait policy changed during authoring')
    proof.update(schema='hepta.runtime.public-process-wait-params-source.v1',
        baseline=BASE, baseline_identity=BASE_PIN, aliases=names,
        source_inputs={name: pin(value) for name, value in inputs.items()},
        author=pin(capture(Path(__file__))), pseudo=pin(pseudo),
        retained_function_copies=copied, whole_original_source_inverse_exact=True,
        admitted_operations=[1, 2, 4], wait_operation=4,
        wait_fields=['host', 'job_id', 'timeout_seconds'],
        wait_result_fields={'104': 'effective timeout, default 10 and capped at 30',
                            '112': 'non-null timeout present', '120': 'original unsigned timeout'},
        native_executed=False, source_registered=False, public_route_qualified=False,
        production_activated=False, whole_runtime_replaced=False)
    return {NAME + '.hepta': raw, NAME + '_composition.json': support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    generated = derive(args.runtime, args.hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in generated.items()}, sort_keys=True))


if __name__ == '__main__':
    main()
