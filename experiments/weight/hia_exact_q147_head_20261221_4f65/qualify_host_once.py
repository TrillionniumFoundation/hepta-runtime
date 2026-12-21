"""One frozen host-only qualification; no subprocess, compiler or native library."""
from pathlib import Path
import hashlib
import json
import os
import resource
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')) + '\n').encode()


def write(path, data):
    with path.open('xb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def pin(path):
    data = path.read_bytes()
    return {'path': str(path), 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def main():
    start_cpu, start_wall = time.process_time(), time.monotonic()
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or len(sys.argv) != 1:
        raise RuntimeError('ordinary isolated unoptimized -I -S execution required')
    protocol_path = ROOT / 'HOST_PREPARATION_PROTOCOL.json'
    raw_protocol = protocol_path.read_bytes()
    protocol = json.loads(raw_protocol)
    protocol_sha = hashlib.sha256(raw_protocol).hexdigest()
    for expected in protocol['source_and_input_pins']:
        actual = pin(Path(expected['path']))
        if actual != expected:
            raise RuntimeError('frozen source or table pin: ' + expected['path'])
    if pin(Path(sys.executable).resolve()) != protocol['python_executable']:
        raise RuntimeError('frozen interpreter identity')
    if protocol['cpu'] not in os.sched_getaffinity(0):
        raise RuntimeError('frozen CPU unavailable')
    output = ROOT / 'host_qualification_v1'
    output.mkdir()
    write(output / 'CLAIM.json', encode({'execution_key': protocol['execution_key'],
        'protocol_sha256': protocol_sha, 'source_pins_reverified': True, 'retry_count': 0}))
    os.sched_setaffinity(0, {protocol['cpu']})
    os.nice(15)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_AS, (512*1024*1024, 512*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16*1024*1024, 16*1024*1024))
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / 'source'))
    import head_reference
    import head_shadow
    from head_wire import pack_frame
    from head_layout import OUTPUT_HEADER_BYTES, OUTPUT_ROW_BYTES
    from generate_head import source_bytes
    reference_counts = head_reference.fresh_counts()
    shadow_counts = head_shadow.fresh_counts()
    counts = {'symbolic_generation_started': 0, 'symbolic_generation_completed': 0,
              'primitive_qualification_started': 0, 'primitive_qualification_completed': 0,
              'case_started': 0, 'case_completed': 0, 'valid_completed': 0, 'refused_completed': 0,
              'compiler_calls': 0, 'assembler_calls': 0, 'native_calls': 0,
              'actual_model_or_parameter_reads': 0, 'new_parameter_candidates': 0}
    completed = []
    manifest = []
    error = None
    try:
        write(output / 'SYMBOLIC_GENERATION_INTENT.json', encode({'maximum_calls': 1}))
        counts['symbolic_generation_started'] = 1
        generated, generation = source_bytes()
        write(output / 'exact_f32_q147_f64_h49_safe_argmax.hepta', generated)
        write(output / 'SYMBOLIC_GENERATION_RESULT.json', encode(generation))
        counts['symbolic_generation_completed'] = 1
        counts['primitive_qualification_started'] = 1
        write(output / 'PRIMITIVE_QUALIFICATION_INTENT.json', encode(protocol['primitive_cases']))
        primitives = head_shadow.fixed_primitive_checks()
        for key, value in protocol['primitive_cases'].items():
            if primitives[key] != value:
                raise AssertionError('frozen primitive count: ' + key)
        write(output / 'PRIMITIVE_QUALIFICATION_RESULT.json', encode(primitives))
        counts['primitive_qualification_completed'] = 1
        table = json.loads((ROOT / 'SYNTHETIC_CASE_TABLE.json').read_text())['cases']
        for ordinal, case in enumerate(table):
            counts['case_started'] += 1
            base = output / ('case' + str(ordinal).zfill(3))
            write(base.with_suffix('.intent.json'), encode({'name': case['name'], 'expected_status': case['expected_status']}))
            g, expected, out_size = pack_frame(case['q'], case['rows'],
                protocol['upstream_semantics']['sha256'], protocol_sha, case['name'])
            g, expected = bytearray(g), bytearray(expected)
            for mutation in case['mutations']:
                kind = mutation['kind']
                if kind == 'input_word':
                    struct.pack_into('<Q', g, mutation['offset'], mutation['value'])
                elif kind == 'xor_input_word':
                    old = struct.unpack_from('<Q', g, mutation['offset'])[0]
                    struct.pack_into('<Q', g, mutation['offset'], old ^ mutation['value'])
                elif kind == 'xor_expected_word':
                    old = struct.unpack_from('<Q', expected, mutation['offset'])[0]
                    struct.pack_into('<Q', expected, mutation['offset'], old ^ mutation['value'])
                elif kind == 'input_trim':
                    del g[-mutation['bytes']:]
                elif kind == 'input_append':
                    g.extend(b'\0' * mutation['bytes'])
                elif kind == 'expected_trim':
                    del expected[-mutation['bytes']:]
                elif kind == 'output_resize':
                    out_size += mutation['delta']
                else:
                    raise ValueError('unknown fixed mutation')
            g, expected = bytes(g), bytes(expected)
            initial = b'\xa5' * out_size
            for suffix, data in [('input.bin', g), ('expected.bin', expected), ('initial.bin', initial)]:
                write(base.with_suffix('.' + suffix), data)
            status, reference = head_reference.exact_reference(g, expected, initial, reference_counts)
            if status != case['expected_status']:
                raise AssertionError('declared rejection status mismatch: ' + case['name'])
            if status == 0:
                shadow = head_shadow.shadow(g, expected, initial, shadow_counts)
                write(base.with_suffix('.shadow.bin'), shadow)
                if shadow != reference:
                    raise AssertionError('full Fraction versus limb bytes: ' + case['name'])
                actions = [struct.unpack_from('<Q', reference, OUTPUT_HEADER_BYTES+i*OUTPUT_ROW_BYTES+32)[0]
                           for i in range(len(case['rows']))]
                if case['manual_actions'] is not None and actions != case['manual_actions']:
                    raise AssertionError('hand-derived first-argmax: ' + case['name'])
                counts['valid_completed'] += 1
            else:
                if reference != initial:
                    raise AssertionError('whole refusal sentinel')
                counts['refused_completed'] += 1
            write(base.with_suffix('.reference.bin'), reference)
            record = {'ordinal': ordinal, 'name': case['name'], 'status': status,
                'input': pin(base.with_suffix('.input.bin')), 'expected': pin(base.with_suffix('.expected.bin')),
                'initial': pin(base.with_suffix('.initial.bin')), 'reference': pin(base.with_suffix('.reference.bin')),
                'valid_rows': len(case['rows']) if status == 0 else 0, 'new_actual_model_calls': 0}
            write(base.with_suffix('.completed.json'), encode(record))
            manifest.append(record)
            completed.append(case['name'])
            counts['case_completed'] += 1
        expected_counts = protocol['expected_counts']
        if (counts['case_completed'] != expected_counts['cases'] or
            counts['valid_completed'] != expected_counts['valid_cases'] or
            counts['refused_completed'] != expected_counts['refused_cases'] or
            reference_counts['rows'] != expected_counts['valid_rows'] or
            shadow_counts['rows'] != expected_counts['valid_rows']):
            raise AssertionError('fixed complete case accounting')
        write(output / 'INPUT_MANIFEST.json', encode({'cases': manifest}))
    except BaseException:
        error = traceback.format_exc()
    finally:
        result = {'schema': 'hepta.exact-q147-head.host-qualification.v1',
            'execution_key': protocol['execution_key'], 'protocol_sha256': protocol_sha,
            'passed': error is None, 'error': error, 'counts': counts,
            'reference_counts': reference_counts, 'shadow_counts': shadow_counts,
            'completed_cases': completed, 'unknown_work_if_started_exceeds_completed': True,
            'CPU_seconds': time.process_time()-start_cpu, 'wall_seconds': time.monotonic()-start_wall,
            'native_or_actual_model_qualification_claimed': False}
        write(output / 'RESULT.json', encode(result))
    print(json.dumps(result, sort_keys=True))
    return 0 if error is None else 1


if __name__ == '__main__':
    raise SystemExit(main())
