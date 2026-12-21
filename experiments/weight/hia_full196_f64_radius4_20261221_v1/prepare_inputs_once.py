"""One frozen pure-host preparation: no assembler, native, or model calls."""
import datetime
import json
import os
from pathlib import Path
import resource
import struct
import sys
import time
import traceback

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
sys.path.insert(0, str(BASE / 'source'))
from io_support import need, parse, sha, pin_read, write_new, canonical
from r4_layout import DIM, HEADER_BYTES, OUTPUT_BYTES
from r4_reference import exact_full196
from r4_shadow import fresh_counts, fixed_unit_checks, full196_sparse, f32_exact_lift
from r4_wire import bound_wire, admit_bound_wire, expected_output, sentinel
from r4_cases import valid_vectors, rejected_wire
from generate_r4 import source_bytes


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, value):
    write_new(path, json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode() + b'\n')
    sync_dir(path.parent)


def pin(path, root):
    raw = path.read_bytes()
    return {'path': path.relative_to(root).as_posix(), 'bytes': len(raw), 'sha256': sha(raw)}


def main():
    need(sys.flags.optimize == 0, 'unoptimized Python for reviewed preparation')
    contract_raw = (BASE / 'PREPARATION_PROTOCOL.json').read_bytes()
    contract = parse(contract_raw)
    for item in contract['source_pins']:
        pin_read(BASE, item)
    plan_raw = pin_read(BASE, contract['test_plan'])
    plan = parse(plan_raw)
    need(plan['native_calls_planned'] == 76, 'fixed synthetic plan')
    run = BASE / 'preparation_execution_v1'
    run.mkdir(mode=0o700, exist_ok=False)
    sync_dir(run.parent)
    inputs = run / 'inputs'; inputs.mkdir(mode=0o700)
    save(run / 'CLAIM.json', {'key': contract['execution_key'], 'protocol_sha256': sha(contract_raw),
                            'automatic_retry': False, 'native_calls': 0, 'model_calls': 0})
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    start, cpu = time.monotonic(), time.process_time()
    counts = {'unit_qualification_started': 0, 'unit_qualification_completed': 0,
              'reference_full196_started': 0, 'reference_full196_completed': 0,
              'shadow_full196_started': 0, 'shadow_full196_completed': 0,
              'host_binding_rejections_started': 0, 'host_binding_rejections_completed': 0,
              'symbolic_source_construction_started': 0, 'symbolic_source_construction_completed': 0,
              'symbolic_files_written': 0, 'native_calls': 0, 'assembler_calls': 0,
              'model_calls': 0, 'training_calls': 0, 'new_checkpoint_candidates': 0}
    result = {'schema': 'hepta.full196-r4.host-preparation-result.v1', 'passed': False,
              'key': contract['execution_key'], 'protocol_sha256': sha(contract_raw)}
    phase = 'entered'

    def progress(label):
        nonlocal phase
        phase = label
        tmp = run / 'PROGRESS.next.json'
        write_new(tmp, canonical({'phase': phase, 'counts': counts}) + b'\n')
        os.replace(tmp, run / 'PROGRESS.json'); sync_dir(run)

    try:
        counts['unit_qualification_started'] += 1; progress('fixed-host-unit-qualification')
        units = fixed_unit_checks()
        counts['unit_qualification_completed'] += 1
        save(run / 'HOST_UNIT_QUALIFICATION.json', units)
        cases = []; summaries = []; sparse_counts = fresh_counts(); lifted = 0
        first_bound = None
        for case in plan['valid_calculation_cases']:
            index = len(cases); name = case['name']
            reference, candidate = valid_vectors(case)
            origin = case['construction'].get('F32_origin_words_for_Q_pattern', [])
            if origin:
                for i, word in enumerate(origin):
                    need(f32_exact_lift(int(word, 16)) == reference[i], 'exact F32-to-F64 lift pattern')
                    lifted += 1
            counts['reference_full196_started'] += 1; progress('direct-reference:' + name)
            exact = exact_full196(reference, candidate)
            counts['reference_full196_completed'] += 1
            need(exact['within_radius4'] is case['expected_within_radius4'], 'frozen expected radius decision:' + name)
            counts['shadow_full196_started'] += 1; progress('sparse-shadow:' + name)
            sparse = full196_sparse(reference, candidate, sparse_counts)
            counts['shadow_full196_completed'] += 1
            need(sparse == exact['exact_sum_bytes_le'], 'full direct/sparse exact equality:' + name)
            wire, original, changed = bound_wire(reference, candidate, name, sha(plan_raw))
            expected = wire[:HEADER_BYTES]
            admit_bound_wire(wire, expected, sha(wire), sha(plan_raw), original, changed)
            if first_bound is None:
                first_bound = (wire, expected, original, changed)
            record = {'index': index, 'name': name, 'kind': 'valid', 'expected_native_status': 0,
                      'expected_within_radius4': case['expected_within_radius4'],
                      'output_bytes': OUTPUT_BYTES, 'full196_coordinates': DIM}
            for field, raw in [('wire', wire), ('expected_header', expected),
                               ('expected_output', expected_output(expected, exact)),
                               ('original_artifact', original), ('candidate_artifact', changed)]:
                path = inputs / ('case%03d.%s.bin' % (index, field))
                write_new(path, raw); record[field] = pin(path, run)
            cases.append(record)
            summaries.append({'index': index, 'name': name, 'frozen_expression': case['exact_norm2_expression'],
                              **{k: v for k, v in exact.items() if k != 'exact_sum_bytes_le'}})
        for case in plan['structural_rejection_cases']:
            index = len(cases)
            wire, expected, size, original, changed = rejected_wire(case, sha(plan_raw))
            record = {'index': index, 'name': case['name'], 'kind': 'rejected',
                      'expected_native_status': case['expected_native_status'], 'output_bytes': size,
                      'output_mode': 'entire_sentinel_unchanged', 'full196_coordinates': 0}
            for field, raw in [('wire', wire), ('expected_header', expected),
                               ('expected_output', sentinel(size)),
                               ('original_artifact', original), ('candidate_artifact', changed)]:
                path = inputs / ('case%03d.%s.bin' % (index, field))
                write_new(path, raw); record[field] = pin(path, run)
            cases.append(record)
        need(len(cases) == 76 and len(summaries) == 32, 'fixed complete case count')
        need(sparse_counts == {'u53_products': 18816, 'shifted_terms': 18816,
                              'wide_calls': 18816, 'wide_limb_iterations': 1241856,
                              'f64_decompositions': 12544, 'coordinates': 6272}, 'fixed full sparse work')
        binding_failures = []
        for number, item in enumerate(plan['host_binding_refusals']):
            counts['host_binding_rejections_started'] += 1; progress('host-binding:' + item['name'])
            wire, expected, original, changed = first_bound
            frozen = sha(wire)
            raw = bytearray(wire)
            if number in (0, 1):
                raw[HEADER_BYTES + 8] ^= 1
                label = 'whole-wire-sha' if number == 0 else 'row-body-sha'
            else:
                raw[64 + (2 if number == 2 else 4) * 32] ^= 1
                expected = bytes(raw[:HEADER_BYTES])
                label = 'original-reference196-head-sha' if number == 2 else 'candidate196-head-sha'
            if number:
                frozen = sha(raw)
            try:
                admit_bound_wire(bytes(raw), expected, frozen, sha(plan_raw), original, changed)
            except ValueError as error:
                need(str(error) == label, 'binding failure at intended boundary')
                binding_failures.append({'name': item['name'], 'observed_error': str(error), 'native_calls': 0})
            else:
                raise ValueError('host binding mutation unexpectedly admitted')
            counts['host_binding_rejections_completed'] += 1
        save(inputs / 'CASE_MANIFEST.json', {'schema': 'hepta.full196-r4.fixed-native-cases.v1',
            'functional_plan_sha256': sha(plan_raw), 'cases': cases, 'native_calls_planned': 76,
            'valid_count': 32, 'rejected_count': 44, 'within_count': 19, 'outside_count': 13,
            'full196_coordinate_outputs': 6272, 'actual_model_inputs': 0})
        save(inputs / 'EXACT_REFERENCE_SUMMARIES.json', {'cases': summaries, 'native_evidence': False})
        save(inputs / 'HOST_BINDING_REFUSALS.json', {'checks': binding_failures, 'native_calls': 0})
        counts['symbolic_source_construction_started'] += 1; progress('single-symbolic-construction')
        hia, generation = source_bytes()
        counts['symbolic_source_construction_completed'] += 1
        write_new(BASE / 'source/full196_f64_radius4.hepta', hia)
        save(BASE / 'source/full196_f64_radius4.generation.json', generation)
        counts['symbolic_files_written'] += 2
        for item in contract['source_pins']:
            pin_read(BASE, item)
        save(run / 'INPUT_PINS.json', {'files': [pin(path, run) for path in sorted(inputs.iterdir())]})
        result.update(passed=True, unit_qualification=units, full_sparse_counts=sparse_counts,
                      exact_F32_lift_words_checked=lifted, native_cases=76, host_binding_refusals=4,
                      symbolic_generation=generation, source_pins_unchanged=True,
                      fixture_math_is_host_only=True, actual_model_inputs=0)
        progress('complete')
    except BaseException as error:
        result['failure'] = {'phase': phase, 'error': type(error).__name__ + ': ' + str(error),
                             'traceback': traceback.format_exc()}
    finally:
        result.update(counts=counts, own_CPU_seconds=time.process_time() - cpu,
                      wall_seconds=time.monotonic() - start,
                      peak_rss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      work_accounting='complete_host_preparation' if result['passed'] else 'partial_preserved_no_retry',
                      final_receipt_fsync_cost_not_included=True)
        save(run / 'RESULT.json', result)
        print(json.dumps(result, sort_keys=True))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
