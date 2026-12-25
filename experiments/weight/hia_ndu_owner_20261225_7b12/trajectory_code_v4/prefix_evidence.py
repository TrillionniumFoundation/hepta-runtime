# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only binding of five completed original partitions; never replay them."""
import json
from pathlib import Path
from preflight import ROOT, pin


def read(path):
    return json.loads(Path(path).read_bytes())


def recover_prefix(workload):
    contract = read(ROOT / 'PREFIX_INPUTS.json')
    output = Path(contract['prior_output_root'])
    source = Path(contract['prior_source_root'])
    for directory, files in ((output, contract['output_files']),
                             (source, contract['source_files'])):
        if directory != directory.resolve(strict=True) or directory.is_symlink():
            raise ValueError('original prefix root identity changed')
        for name, expected in files.items():
            path = directory / name
            if path.is_symlink() or not path.is_file() or pin(path.read_bytes()) != expected:
                raise ValueError('original closed prefix artifact changed: ' + name)
    audit = read(source / 'PREFIX_AUDIT.json')
    execution = read(source / 'state_code/EXECUTION.json')
    if (audit['prefix_range'] != [0, 2560] or audit['remaining_range'] != [2560, 3773]
            or audit['VM_calls_confirmed'] != 5120 or audit['native_calls_confirmed'] != 5120
            or audit['original_request_reissued'] is not False
            or execution['completed'] is not False or execution['returncode'] != 1
            or pin((ROOT / 'WORKLOAD.private.json').read_bytes()) != audit['full_workload']):
        raise ValueError('original completed/unexecuted coverage differs')
    code = output / 'code'
    rejection = read(code / 'worker-0070.stdout.json')
    if (rejection['complete'] is not True or rejection['tool'] != 'hia_context'
            or rejection['response']['status'] != 'rejected'
            or rejection['response']['error']['code'] != 'E_HIA_BUDGET'
            or rejection['response']['request_id'] != audit['sixth_context_rejection']['request_id']
            or len(list(code.glob('worker-*.request.json'))) != 70):
        raise ValueError('remaining cases lack the original pre-dispatch rejection evidence')
    elf = pin((code / 'ORIGINAL_SHARED_ELF.private.so').read_bytes())
    if elf != audit['ELF']:
        raise ValueError('original complete image bytes changed')
    rows = []
    maximum_steps = 0
    native_ns = {'baseline': 0, 'candidate': 0}
    for index in range(5):
        part = read(code / ('PART_%02d_RESULT.json' % index))
        raw = (code / ('PART_%02d_MEASUREMENTS.private.json' % index)).read_bytes()
        measurements = json.loads(raw)
        if (part['index'] != index or part['range'] != [512 * index, 512 * (index + 1)]
                or part['cases'] != 512 or part['completed'] is not True
                or part['ELF'] != elf or pin(raw) != part['measurements']
                or measurements['outcome'] != 'unchanged'
                or measurements['planned_workload_complete'] is not True
                or len(measurements['observations']) != 512):
            raise ValueError('original full partition qualification is incomplete')
        expected = workload['cases'][512 * index:512 * (index + 1)]
        for case, observed in zip(expected, measurements['observations']):
            for name in ('baseline_vm', 'candidate_vm', 'baseline_native', 'candidate_native'):
                value = observed[name]
                if value['status'] != 'returned' or value['values'] != case['expected']['values']:
                    raise ValueError('retained value differs from original full workload')
                if name.endswith('native'):
                    if value['mismatch'] is not False:
                        raise ValueError('retained native mismatch')
                else:
                    maximum_steps = max(maximum_steps, value['ledger']['steps'])
        for name in ('baseline', 'candidate'):
            item = read(code / ('PART_%02d_%s_ELF_PIN.json' % (index, name)))
            if item['exact_bytes'] != elf:
                raise ValueError('original emit image identity differs')
            native_ns[name] += int(measurements['native_runs'][name]['total_native_ns'])
        rows.append(part)
    return {'parts': rows, 'cases': 2560, 'emit_requests': 10,
            'native_function_calls': 5120, 'VM_function_calls': 5120,
            'ELF': elf, 'maximum_steps': maximum_steps,
            'native_plus_ctypes_ns': native_ns,
            'prefix_contract': pin((ROOT / 'PREFIX_INPUTS.json').read_bytes()),
            'source_prefix_audit': pin((source / 'PREFIX_AUDIT.json').read_bytes()),
            'new_emit_VM_native_calls': 0,
            'scope': 'Read and compare original retained evidence only; no VM/compiler/native replay.'}
