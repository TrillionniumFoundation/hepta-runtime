#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the frozen pure Worker23 native image and independent machine.

The existing bounded single-call observer is an input, never generated here.
Original Rust observations are replayed as immutable data; this script does not
start the original oracle, a compiler selection chain, a service or a public route.
"""
if not __debug__:
    raise SystemExit('optimized Python disables development checks; run without -O/-OO')

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
INPUTS_SHA = 'cc65fb455a09eb6fb725b9156fc4a447ec8dff6953067c2a4d7e87b6df26ba9c'
COMPONENT_COMMIT = 'e79b6939239952d0a945714ac5de9ecc9b24020f'
ARENA = WORKSPACE = 131072
STEPS, HEAP, CALLS = 8000000, 8388608, 128
FRAME, CAPACITY, JSON_ERROR, LIMIT = range(0xffffffe0, 0xffffffe4)
REUSE = ('base-defaults', 'typed-mask-127', 'execution-combination-1-1',
         'disabled', 'required-type-host-1', 'base-defaults', 'typed-enum-0',
         'disabled-no-host', 'base-defaults')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def frozen_inputs(runtime):
    table_raw = (HERE / 'SOURCE_INPUTS.json').read_bytes()
    require(pin(table_raw)['sha256'] == INPUTS_SHA, 'source input table differs')
    table = json.loads(table_raw)
    require(table['component_commit'] == COMPONENT_COMMIT and len(table['files']) == 35,
            'frozen component identity differs')
    captured = {str(HERE / 'SOURCE_INPUTS.json'): pin(table_raw),
                str(Path(__file__).resolve()): pin(Path(__file__).read_bytes())}
    seen = set()
    for item in table['files']:
        relative = Path(item['path'])
        require(not relative.is_absolute() and '..' not in relative.parts,
                'unsafe frozen input path')
        require(item['path'] not in seen and item['mode'] == '100644' and item['type'] == 'blob',
                'frozen path/mode duplicated or differs')
        seen.add(item['path'])
        path = runtime / relative
        raw = path.read_bytes()
        require(pin(raw) == {k: item[k] for k in ('bytes', 'sha256')}
                and git_blob(raw) == item['git_blob_sha1'], 'frozen bytes differ: ' + item['path'])
        captured[str(path)] = pin(raw)
    component = runtime / table['component_directory']
    corpus = load_module(component / 'corpus.py', 'frozen_worker23_corpus')
    helper = load_module(component / 'qualify_profile.py', 'frozen_worker23_helpers')
    return table, captured, component, corpus, helper


def plan(component, corpus, helper):
    cases = corpus.cases()
    cases_raw = encoded(cases)
    corpus_receipt = json.loads((component / 'receipts/corpus.json').read_bytes())
    require(pin(cases_raw) == corpus_receipt['cases'], 'regenerated corpus differs')
    requests = ''.join(json.dumps({'label': case['label'], 'payload': case['payload']},
                                  ensure_ascii=False, separators=(',', ':')) + '\n'
                       for case in cases).encode()
    original_receipt = json.loads((component / 'receipts/original-rust-replay.json').read_bytes())
    original_raw = (component / 'receipts/original-rust-results.jsonl').read_bytes()
    require(pin(requests) == corpus_receipt['requests'] == original_receipt['requests'],
            'original requests differ')
    require(pin(original_raw) == original_receipt['stdout'] and original_receipt['exit_code'] == 0
            and original_receipt['binary_unchanged'] and original_receipt['source_inputs_unchanged']
            and original_receipt['original_profile_predicate_executed']
            and original_receipt['request_count'] == original_receipt['result_count'] == 640,
            'original Rust observations are not closed')
    original_rows = [json.loads(row) for row in original_raw.splitlines()]
    require([row['label'] for row in original_rows] == [case['label'] for case in cases],
            'original Rust ordering differs')
    originals = {row['label']: row['result'] for row in original_rows}
    by_label = {case['label']: case for case in cases}
    require(len(cases) == len(by_label) == 640, 'corpus label count differs')
    main_report = json.loads((component / 'receipts/independent-equivalence.json').read_bytes())
    boundary_report = json.loads((component / 'receipts/private-boundaries.json').read_bytes())
    for report in (main_report, boundary_report):
        require(report['status'] == 'PASS' and report['source'] == pin(
            (component / 'generated/worker_profile_v1.hepta').read_bytes()), 'retained VM evidence differs')
        require((report['step_limit'], report['heap_limit'], report['call_limit']) == (STEPS, HEAP, CALLS),
                'retained machine budgets differ')
    previous_rows = main_report['results'] + boundary_report['observations']
    require(len(previous_rows) == 683 and all(row['passed'] for row in previous_rows),
            'retained VM case evidence is incomplete')
    previous = {row['label']: row for row in previous_rows}
    require(len(previous) == 683, 'retained case labels repeat')
    items = []

    def add(label, wire, kind, original_label=None, out_size=ARENA, work_size=WORKSPACE,
            expected=None, reuse=False):
        prior = previous[label]
        require(pin(wire) == prior['request'] and out_size == prior['output']['bytes']
                and work_size == prior['workspace']['bytes'], 'retained request/capacity differs: ' + label)
        require(expected is None or expected == prior['code'], 'retained expected code differs: ' + label)
        items.append({'label': label, 'wire': wire, 'kind': kind, 'original_label': original_label,
                      'output_size': out_size, 'workspace_size': work_size,
                      'expected_code': prior['code'], 'previous': prior, 'reuse': reuse})

    for case in cases:
        add(case['label'], helper.framed(case['payload'].encode()), case['kind'], case['label'])
    for index, label in enumerate(REUSE):
        add('reuse-' + str(index) + '-' + label, helper.framed(by_label[label]['payload'].encode()),
            'reused-buffer', label, reuse=True)
    base_payload = by_label['base-defaults']['payload'].encode()
    valid = helper.framed(base_payload)
    guards = [
        ('frame-short', b'', FRAME, ARENA, WORKSPACE),
        ('frame-magic', b'X' + valid[1:], FRAME, ARENA, WORKSPACE),
        ('frame-version', valid[:8] + struct.pack('<Q', 2) + valid[16:], FRAME, ARENA, WORKSPACE),
        ('frame-length', valid[:16] + struct.pack('<Q', len(base_payload) + 1) + valid[24:], FRAME, ARENA, WORKSPACE),
        ('frame-json-maximum', helper.framed(base_payload + b' ' * (65537 - len(base_payload))), FRAME, ARENA, WORKSPACE),
        ('capacity-output-short', valid, CAPACITY, ARENA - 1, WORKSPACE),
        ('capacity-output-long', valid, CAPACITY, ARENA + 1, WORKSPACE),
        ('capacity-workspace-short', valid, CAPACITY, ARENA, WORKSPACE - 1),
        ('capacity-workspace-long', valid, CAPACITY, ARENA, WORKSPACE + 1),
        ('utf8-invalid', helper.framed(base_payload.replace(b'/usr/bin/python3', b'/usr/\xff')), JSON_ERROR, ARENA, WORKSPACE),
        ('unknown-root-key', helper.framed(b'{"profile":null,"host_policy":null,"x":null}'), FRAME, ARENA, WORKSPACE),
        ('missing-host-policy', helper.framed(b'{"profile":null}'), FRAME, ARENA, WORKSPACE),
    ]
    for label, wire, code, out_size, work_size in guards:
        add(label, wire, 'private-abi-guard', out_size=out_size, work_size=work_size, expected=code)
    boundaries = []
    for depth, leaf, expected in ((64, b'0', FRAME), (65, b'0', LIMIT), (65, b'', FRAME), (66, b'', LIMIT)):
        boundaries.append(('depth-' + str(depth) + '-' + ('scalar' if leaf else 'empty'),
                           b'[' * depth + leaf + b']' * depth, expected))
    for count, expected in ((511, FRAME), (512, LIMIT)):
        boundaries.append(('node-array-' + str(count + 1), b'[' + b','.join([b'0'] * count) + b']', expected))
    for count, expected in ((498, 0), (499, LIMIT)):
        policy = {**corpus.host(), 'allowed_read_path_prefixes': ['/'] * count}
        boundaries.append(('valid-frame-nodes-' + str(count + 14),
                           corpus.encode(dict(profile=None, host_policy=policy)).encode(), expected))
    valid_json = corpus.encode(dict(profile=corpus.base(), host_policy=corpus.host())).encode()
    for label, invalid in (('lone-low-surrogate', b'\\udc00'), ('double-high-surrogate', b'\\ud800\\ud800'),
                           ('overlong', b'\xc0\xaf'), ('beyond-max-scalar', b'\xf4\x90\x80\x80'),
                           ('truncated-multibyte', b'\xe2\x82')):
        boundaries.append(('unicode-' + label, valid_json.replace(b'/usr/bin/python3', b'/usr/' + invalid), JSON_ERROR))
    boundaries.append(('unicode-max-scalar', valid_json.replace(b'/usr/bin/python3', b'/usr/' + chr(0x10ffff).encode()), 0))
    for label, policy in (('host-empty', {}), ('host-array', []), ('host-string', 'fixture-host'),
                          ('host-null-cap', {**corpus.host(), 'allow_execute': None}),
                          ('host-number-cap', {**corpus.host(), 'allow_write': 1}),
                          ('host-unknown-key', {**corpus.host(), 'other': None}),
                          ('host-invalid-platform', {**corpus.host(), 'platform': 'windows'}),
                          ('host-policy-scalar', {**corpus.host(), 'protected_path_prefixes': '/secret'})):
        boundaries.append((label, corpus.encode(dict(profile=None, host_policy=policy)).encode(), FRAME))
    require(len(boundaries) == 22, 'boundary count differs')
    for label, payload, expected in boundaries:
        add(label, helper.framed(payload), 'private-boundary', expected=expected)
    require([item['label'] for item in items] == [row['label'] for row in previous_rows],
            'planned invocations differ from retained order')
    summary = {'schema': 'hepta.runtime.current-worker-profile.native-plan.v1', 'status': 'PLAN_ONLY',
               'component_commit': COMPONENT_COMMIT, 'invocations': len(items),
               'cases': pin(cases_raw), 'requests': pin(requests), 'original': pin(original_raw),
               'original_receipt': pin((component / 'receipts/original-rust-replay.json').read_bytes()),
               'original_binary': original_receipt['binary'],
               'original_oracle_replayed': False, 'HIA_native_executed': False,
               'kinds': dict(Counter(item['kind'] for item in items)),
               'distinct_corpus_json_payloads': len({case['payload'] for case in cases}),
               'distinct_framed_inputs': len({item['wire'] for item in items}),
               'retained_full_buffer_expectations_verified': True,
               'items': [{key: value for key, value in item.items() if key not in ('wire', 'previous')}
                         | {'request': pin(item['wire'])} for item in items]}
    return items, originals, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--hepta', type=Path)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--probe', type=Path)
    parser.add_argument('--plan-only', action='store_true')
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'use isolated python -I -B')
    args.runtime = args.runtime.resolve()
    args.output = args.output.resolve()
    table, captured, component, corpus, helper = frozen_inputs(args.runtime)
    items, originals, plan_report = plan(component, corpus, helper)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'PLAN.json').write_bytes(encoded(plan_report))
    if args.plan_only:
        require(all(pin(Path(path).read_bytes()) == wanted for path, wanted in captured.items()),
                'captured inputs changed during plan')
        print(json.dumps({key: value for key, value in plan_report.items() if key != 'items'}, sort_keys=True), flush=True)
        return
    require(args.hepta is not None and args.build is not None and args.probe is not None,
            'native qualification requires --hepta, --build and --probe')
    args.hepta, args.build, args.probe = args.hepta.resolve(), args.build.resolve(), args.probe.resolve()
    build_raw = args.build.read_bytes()
    build = json.loads(build_raw)
    require(build['status'] == 'PASS' and build['component_commit'] == COMPONENT_COMMIT
            and build['source'] == table['source'] and build['compiler'] == table['compiler']
            and build['source_inputs'] == pin((HERE / 'SOURCE_INPUTS.json').read_bytes())
            and build['captured_inputs_unchanged'] and build['compiler_development_only']
            and not build['component_executed'] and not build['production_qualified']
            and build['compiler_output_bytes'] == build['compiler_workspace_bytes'] == 1048576,
            'development compile receipt differs')
    compile_receipt = build['receipt']
    require(compile_receipt['status'] == 'returned' and compile_receipt['abi_status'] == 0
            and compile_receipt['source_unchanged'] and compile_receipt['forbidden_compiler_modules_loaded'] == []
            and compile_receipt['artifact_sha256'] == table['compiler']['sha256']
            and compile_receipt['input_sha256'] == table['source']['sha256']
            and compile_receipt['produced_bytes'] == build['image']['bytes']
            and compile_receipt['produced_sha256'] == build['image']['sha256'],
            'compiler result is not closed')
    image = Path(build['image_path']).resolve()
    require(pin(image.read_bytes()) == build['image'], 'compiled image changed')
    require(pin(args.probe.read_bytes()) == table['application_observer'], 'existing application observer differs')
    captured[str(args.build)] = pin(build_raw)
    captured[str(image)] = pin(image.read_bytes())
    captured[str(args.probe)] = pin(args.probe.read_bytes())
    runtime_pins = {}
    for path, expected in helper.HEPTA_BLOBS.items():
        raw = (args.hepta / path).read_bytes()
        require(git_blob(raw) == expected, 'independent VM dependency differs: ' + path)
        captured[str(args.hepta / path)] = pin(raw)
        runtime_pins[path] = {**pin(raw), 'git_blob': expected}
    source = (component / 'generated/worker_profile_v1.hepta').read_bytes()
    require(pin(source) == table['source'], 'frozen HIA source differs')
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner, _View
    from tests.hia_independent_vm import IndependentMachine
    program = assemble_program(source)
    report = {'schema': 'hepta.runtime.current-worker-profile.native-equivalence.v1', 'status': 'RUNNING',
              'component_commit': COMPONENT_COMMIT, 'source': pin(source), 'image': build['image'],
              'compiler': table['compiler'], 'compiler_development_only': True,
              'build': pin(build_raw), 'qualifier': pin(Path(__file__).read_bytes()),
              'source_inputs': pin((HERE / 'SOURCE_INPUTS.json').read_bytes()),
              'application_observer': table['application_observer'], 'hepta_inputs': runtime_pins,
              'original_binary': plan_report['original_binary'], 'original': plan_report['original'],
              'original_receipt': plan_report['original_receipt'], 'original_oracle_replayed': False,
              'step_limit': STEPS, 'heap_limit': HEAP, 'call_limit': CALLS,
              'native_child_timeout_seconds': 20, 'native_child_cpu_seconds': 10,
              'reuse_semantics': 'exact prior bytes restored into a fresh guarded child allocation',
              'same_physical_native_allocation_reused': False,
              'complete_transitive_dependency_seal': False,
              'full_runtime_loader_qualified': False, 'installed_qualified': False,
              'public_route_registered': False, 'production_qualified': False,
              'old_stack_removal_qualified': False, 'source_files_modified': False,
              'planned_invocations': len(items), 'native_attempts': 0, 'native_returned': 0,
              'independent_attempts': 0, 'independent_returned': 0, 'successful_comparisons': 0,
              'captured_inputs': captured, 'failures': []}
    (args.output / 'RESULT.json').write_bytes(encoded(report))
    started = time.monotonic()
    log = (args.output / 'observations.jsonl').open('xb')
    results = []
    previous_native = None
    current_case = None
    try:
        for index, item in enumerate(items):
            current_case = item['label']
            wire = item['wire']
            initial_out = bytes([0xa5]) * item['output_size']
            initial_work = bytes([0x5a]) * item['workspace_size']
            if item['reuse'] and previous_native is not None:
                initial_out, initial_work = previous_native
            case_dir = args.output / 'cases' / (str(index).zfill(4) + '-' + current_case)
            case_dir.mkdir(parents=True, exist_ok=False)
            for filename, data in (('request.bin', wire), ('output-initial.bin', initial_out),
                                   ('workspace-initial.bin', initial_work)):
                (case_dir / filename).write_bytes(data)
            owners = [_Owner(1, bytearray(wire)), _Owner(2, bytearray(initial_out)),
                      _Owner(3, bytearray(initial_work))]
            machine = IndependentMachine(program, STEPS, HEAP, None, CALLS)
            report['independent_attempts'] += 1
            before = time.monotonic()
            vm_code = machine.invoke(machine.functions['f0'],
                [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
            vm_seconds = time.monotonic() - before
            report['independent_returned'] += 1
            vm_out, vm_work = bytes(owners[1].data), bytes(owners[2].data)
            (case_dir / 'vm-output.bin').write_bytes(vm_out)
            (case_dir / 'vm-workspace.bin').write_bytes(vm_work)
            require(bytes(owners[0].data) == wire, 'independent readonly input changed: ' + current_case)
            prior = item['previous']
            require(vm_code == item['expected_code'] and machine.steps == prior['steps']
                    and pin(vm_out) == prior['output'] and pin(vm_work) == prior['workspace'],
                    'fresh VM differs from retained full-buffer expectation: ' + current_case)
            require(vm_work[33016:] == initial_work[33016:], 'VM workspace tail changed: ' + current_case)
            request = {'format': 'flat-x86-64-continuation-v1',
                       'source': str(case_dir / 'request.bin'), 'source_sha256': pin(wire)['sha256'],
                       'image': str(image), 'image_sha256': build['image']['sha256'],
                       'capacity': len(initial_out), 'workspace_size': len(initial_work),
                       'output_initial': str(case_dir / 'output-initial.bin'),
                       'output_initial_sha256': pin(initial_out)['sha256'],
                       'workspace_initial': str(case_dir / 'workspace-initial.bin'),
                       'workspace_initial_sha256': pin(initial_work)['sha256'],
                       'output': str(case_dir / 'native-output.bin'),
                       'workspace': str(case_dir / 'native-workspace.bin')}
            request_path = case_dir / 'native-request.json'
            request_path.write_bytes(encoded(request))
            report['native_attempts'] += 1
            try:
                child = subprocess.run([sys.executable, '-I', '-B', str(args.probe), str(request_path)],
                                       capture_output=True, timeout=20, check=False)
            except subprocess.TimeoutExpired as error:
                (case_dir / 'native.stdout').write_bytes(error.stdout or b'')
                (case_dir / 'native.stderr').write_bytes(error.stderr or b'')
                raise
            (case_dir / 'native.stdout').write_bytes(child.stdout)
            (case_dir / 'native.stderr').write_bytes(child.stderr)
            require(child.returncode == 0 and child.stderr == b'', 'native child refused/failed: ' + current_case)
            native = json.loads(child.stdout)
            require(native['status'] == 'returned' and native['abi_status'] == 0
                    and native['core_u32'] == native['result_u64'] == vm_code
                    and native['input_bytes'] == len(wire) and native['input_sha256'] == pin(wire)['sha256']
                    and native['artifact_sha256'] == build['image']['sha256']
                    and native['runner_sha256'] == table['application_observer']['sha256'],
                    'native return identity differs: ' + current_case)
            for key in ('source_unchanged', 'readonly_source', 'sealed_read_execute_image',
                        'inaccessible_buffer_boundary_pages', 'explicit_initial_buffers_verified'):
                require(native[key] is True, 'native observation guarantee absent: ' + key)
            require(native['forbidden_compiler_modules_loaded'] == []
                    and native['compiler_qualification_granted'] is False
                    and native['production_loader_admitted'] is False, 'unexpected native observer scope')
            native_out = (case_dir / 'native-output.bin').read_bytes()
            native_work = (case_dir / 'native-workspace.bin').read_bytes()
            require(native['output_sha256'] == pin(native_out)['sha256']
                    and native['workspace_sha256'] == pin(native_work)['sha256'], 'native buffer receipt differs')
            report['native_returned'] += 1
            require(native_out == vm_out and native_work == vm_work,
                    'native full output/workspace differs from independent machine: ' + current_case)
            require((case_dir / 'request.bin').read_bytes() == wire
                    and (case_dir / 'output-initial.bin').read_bytes() == initial_out
                    and (case_dir / 'workspace-initial.bin').read_bytes() == initial_work,
                    'case input files changed: ' + current_case)
            observation = {'label': current_case, 'kind': item['kind'], 'code': vm_code,
                           'request': pin(wire), 'output_initial': pin(initial_out),
                           'workspace_initial': pin(initial_work), 'output': pin(native_out),
                           'workspace': pin(native_work), 'native_receipt': pin(child.stdout),
                           'native_elapsed_ns': native['native_elapsed_ns'], 'vm_steps': machine.steps,
                           'vm_seconds': vm_seconds, 'full_output_equal': True, 'full_workspace_equal': True,
                           'retained_full_buffer_expectation_equal': True, 'readonly_input_unchanged': True,
                           'workspace_tail_unchanged': True, 'case_directory': str(case_dir.relative_to(args.output)),
                           'passed': True}
            if vm_code < FRAME:
                end = helper.word(native_out, 32)
                require(64 <= end <= len(native_out) and native_out[end:] == initial_out[end:],
                        'native decoded arena tail changed: ' + current_case)
                observation['arena_bytes'] = end
                observation['arena_tail_unchanged'] = True
            if item['original_label'] is not None:
                original = originals[item['original_label']]
                observation['original_label'] = item['original_label']
                observation['original_code'] = original['code']
                if item['kind'] == 'json_guard':
                    require(vm_code in (JSON_ERROR, LIMIT, 0xffffffe4) and original['accepted'] is False,
                            'strict JSON guard changed: ' + current_case)
                    observation['strict_json_guard_not_predicate_result'] = True
                else:
                    require(vm_code == original['code'], 'original predicate code differs: ' + current_case)
                    observation['exact_original_code_equal'] = True
                    if original['phase'] == 'validate':
                        projection = helper.profile_projection(native_out, native_work, wire[24:])
                        require(projection == original.get('profile'), 'original fields/defaults differ: ' + current_case)
                        observation['field_projection_equal'] = True
            if item['reuse']:
                previous_native = native_out, native_work
            results.append(observation)
            report['successful_comparisons'] += 1
            log.write(json.dumps(observation, sort_keys=True, separators=(',', ':')).encode() + b'\n')
            log.flush()
            if (index + 1) % 100 == 0:
                print(json.dumps({'completed_native_full_buffer_comparisons': index + 1,
                                  'planned': len(items), 'failed': len(report['failures'])}), flush=True)
        require(report['successful_comparisons'] == report['native_returned'] == report['independent_returned'] == 683,
                'native/VM comparison count is incomplete')
        require(all(pin(Path(path).read_bytes()) == wanted for path, wanted in captured.items()),
                'captured source/dependency changed during qualification')
        report['captured_inputs_unchanged'] = True
        report['status'] = 'PASS'
    except BaseException as error:
        report['status'] = 'FAIL'
        report['failures'].append({'label': current_case, 'exception': repr(error)})
        (args.output / 'failure.traceback').write_text(traceback.format_exc())
        raise
    finally:
        log.close()
        report['seconds'] = time.monotonic() - started
        report['HIA_native_executed'] = report['native_attempts'] > 0
        report['kinds'] = dict(Counter(row['kind'] for row in results))
        report['original_code_comparisons'] = sum(row.get('exact_original_code_equal', False) for row in results)
        report['field_projection_comparisons'] = sum(row.get('field_projection_equal', False) for row in results)
        report['strict_json_guards'] = sum(row.get('strict_json_guard_not_predicate_result', False) for row in results)
        report['distinct_framed_inputs'] = len({row['request']['sha256'] for row in results})
        report['max_vm_steps'] = max((row['vm_steps'] for row in results), default=0)
        report['max_native_elapsed_ns'] = max((row['native_elapsed_ns'] for row in results), default=0)
        report['observations'] = pin((args.output / 'observations.jsonl').read_bytes())
        report['plan'] = pin((args.output / 'PLAN.json').read_bytes())
        (args.output / 'RESULT.json').write_bytes(encoded(report))
        print(json.dumps({key: value for key, value in report.items()
                          if key not in ('captured_inputs', 'hepta_inputs')}, sort_keys=True), flush=True)
    require(report['status'] == 'PASS', 'native qualification failed')


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
