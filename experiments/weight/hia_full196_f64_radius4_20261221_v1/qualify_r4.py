"""Unique native functional qualification with no mathematical fallback."""
from pathlib import Path
import ctypes
import datetime
import json
import os
import platform
import resource
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
START = time.monotonic()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'source'))
from io_support import Guarded, canonical, need, parse, pin_read, sha, stable_read, write_new
from r4_wire import admit_bound_wire, sentinel
from terminal_validation import COUNTER_LIMITS, SCHEMA, FENV_SCOPE, SOURCE_COUNTS

COUNTERS = {key: 0 for key in COUNTER_LIMITS}
OUT = None


def save(name, value):
    raw = canonical(value) + b'\n'; write_new(OUT / name, raw)
    return {'path': name, 'bytes': len(raw), 'sha256': sha(raw)}


def save_bytes(name, raw):
    write_new(OUT / name, raw)
    return {'path': name, 'bytes': len(raw), 'sha256': sha(raw)}


def log(value):
    with (OUT / 'ATTEMPTS.jsonl').open('ab') as handle:
        handle.write(canonical(value) + b'\n'); handle.flush(); os.fsync(handle.fileno())


def check_closure(p):
    for key, base in [('driver_files', ROOT), ('source_files', ROOT / 'source'),
                      ('compiler_files', Path(p['compiler_root'])), ('input_files', Path(p['input_root']))]:
        for item in p[key]:
            pin_read(base, item)
    for name, item in p['host_files'].items():
        raw = stable_read(item['path'], 32 << 20)
        need((len(raw), sha(raw)) == (item['bytes'], item['sha256']), 'host ' + name)
    imported = []
    pins = {str(Path(p['compiler_root']) / item['path']): item for item in p['compiler_files']}
    for name, module in sorted(sys.modules.items()):
        if name == 'hepta' or name.startswith('hepta.'):
            path = str(Path(module.__file__).resolve())
            need(path in pins, 'closed compiler import ' + name)
            raw = stable_read(path, 1 << 20)
            need(sha(raw) == pins[path]['sha256'], 'loaded compiler ' + name)
            imported.append({'name': name, 'sha256': sha(raw)})
    return imported


class FloatEnvironment:
    def __init__(self, cap):
        self.cap = cap; COUNTERS['process_global_handle_acquisitions'] += 1
        self.handle = ctypes.CDLL(None)
        self.get_function = self.handle.fegetenv
        self.set_function = self.handle.fesetenv
        self.get_function.argtypes = self.set_function.argtypes = [ctypes.c_void_p]
        self.get_function.restype = self.set_function.restype = ctypes.c_int

    def get(self):
        need(COUNTERS['fegetenv_call_intents'] < 3 * self.cap, 'bounded fenv reads')
        raw = (ctypes.c_ubyte * 32)(); COUNTERS['fegetenv_call_intents'] += 1
        status = self.get_function(ctypes.addressof(raw)); COUNTERS['fegetenv_calls_returned'] += 1
        need(status == 0, 'fegetenv success')
        return bytes(raw)

    def restore(self, raw):
        need(len(raw) == 32 and COUNTERS['fesetenv_call_intents'] < self.cap, 'bounded restore')
        value = (ctypes.c_ubyte * 32).from_buffer_copy(raw); COUNTERS['fesetenv_call_intents'] += 1
        status = self.set_function(ctypes.addressof(value)); COUNTERS['fesetenv_calls_returned'] += 1
        need(status == 0, 'fesetenv success')


def run_case(function, env, case, p):
    inputs = Path(p['input_root'])
    wire = pin_read(inputs, case['wire'])
    binding_raw = pin_read(inputs, case['expected_header'])
    frozen = pin_read(inputs, case['expected_output'])
    valid = case['kind'] == 'valid'
    if valid:
        COUNTERS['host_binding_intents'] += 1
        original = pin_read(inputs, case['original_artifact'])
        changed = pin_read(inputs, case['candidate_artifact'])
        admit_bound_wire(wire, binding_raw, case['wire']['sha256'],
                         p['functional_specification_sha256'], original, changed)
        COUNTERS['host_binding_returns'] += 1
    else:
        need(case['kind'] == 'rejected' and case['expected_native_status'] in (1, 2, 3, 4), 'precommitted structural or nonfinite refusal')
    g, binding, out = Guarded(wire), Guarded(binding_raw), Guarded(sentinel(case['output_bytes']))
    ranges = sorted((x.pointer, x.pointer + x.size) for x in (g, binding, out))
    need(all(ranges[i][1] <= ranges[i + 1][0] for i in range(2)), 'three nonaliasing native buffers')
    need(COUNTERS['target_call_intents'] < p['target_call_cap'], 'one call per fixed case')
    log({'phase': 'before_target_call', 'case': case['index'], 'name': case['name'],
         'next_intent': COUNTERS['target_call_intents'] + 1, 'wire_sha256': sha(wire), **COUNTERS})
    began = time.monotonic(); before = env.get()
    COUNTERS['target_call_intents'] += 1
    COUNTERS['valid_target_calls' if valid else 'invalid_target_calls'] += 1
    status = int(function(g.pointer, len(wire), binding.pointer, len(binding_raw), out.pointer, case['output_bytes']))
    COUNTERS['target_calls_returned'] += 1
    after = env.get(); env.restore(before); restored = env.get()
    raw = out.data()
    fields = struct.unpack_from('<10Q', raw) if valid and len(raw) == 2048 else None
    complete = bool(fields and fields[0] == int.from_bytes(b'R4F_DONE', 'little') and fields[1:5] == (1, 196, 16, 2148)
                    and fields[5] in (0, 1) and fields[6:8] == (66, 196)
                    and fields[8] in (0, 1, 2) and fields[9] == 4206
                    and fields[5] == int(fields[8] != 2) and raw[512:768] == binding_raw)
    controls = [{'mxcsr': struct.unpack_from('<I', value, 28)[0],
                 'x87_control_word': struct.unpack_from('<H', value, 0)[0]} for value in (before, after, restored)]
    report = {'index': case['index'], 'name': case['name'], 'kind': case['kind'],
        'return_word': status, 'expected_return': case['expected_native_status'],
        'complete_expected_output_equal': raw == frozen,
        'input_and_binding_unchanged': g.all() == g.before and binding.all() == binding.before,
        'all_canaries_unchanged': g.canaries() and binding.canaries() and out.canaries(),
        'fenv_before_hex': before.hex(), 'fenv_after_hex': after.hex(), 'fenv_restored_hex': restored.hex(),
        'control_states': controls, 'controls_unchanged': controls[0] == controls[1] == controls[2],
        'complete_math_output': complete if valid else False,
        'within_radius4': fields[5] if complete else None,
        'completed_coordinates': fields[7] if complete else 0,
        'radius_gate_admitted': bool(status == 0 and complete and fields[5] == 1),
        'owner_or_model_quality_admitted': False,
        'wall_seconds': time.monotonic() - began,
        'output': save_bytes('native_outputs/case%03d.bin' % case['index'], raw)}
    if not valid:
        report['complete_output_unchanged'] = out.all() == out.before
    output_ok = (complete and fields[5] == int(case['expected_within_radius4'])) if valid else out.all() == out.before
    report['passed'] = bool(status == case['expected_native_status'] and raw == frozen and output_ok
        and report['input_and_binding_unchanged'] and report['all_canaries_unchanged'] and report['controls_unchanged'])
    save('case%03d.json' % case['index'], report)
    log({'phase': 'target_return', 'case': case['index'], 'return_word': status, 'passed': report['passed'], **COUNTERS})
    return report


def main(p):
    need(sys.flags.isolated == sys.flags.no_site == 1, 'isolated no-site interpreter')
    need(platform.system() == 'Linux' and platform.machine() == 'x86_64' and sys.byteorder == 'little', 'native target')
    need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) == 8, 'LP64')
    need(os.sched_getaffinity(0) == {p['cpu']}, 'one pinned CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU) == (30, 30), 'CPU30 per process')
    need(resource.getrlimit(resource.RLIMIT_AS) == (1 << 30, 1 << 30), 'AS1GiB per process')
    need(resource.getrlimit(resource.RLIMIT_FSIZE) == (8 << 20, 8 << 20), 'FSIZE8MiB')
    need(not any(key.startswith('HEPTA_HIA_') for key in os.environ), 'no compiler override')
    need(str(ROOT) == p['preparation_root'] and str(OUT) == p['execution_root'] + '/worker', 'frozen roots')
    save('IMPORTS_BEFORE.json', check_closure(p))
    inputs = Path(p['input_root']); manifest = parse(pin_read(inputs, p['input_manifest']))
    need(len(manifest['cases']) == p['target_call_cap'] == 76, 'fixed76 cases')
    need(manifest['valid_count'] == 32 and manifest['rejected_count'] == 44 and manifest['within_count'] == 19
         and manifest['outside_count'] == 13 and manifest['full196_coordinate_outputs'] == 6272
         and manifest['actual_model_inputs'] == 0, 'fixed synthetic functional scope')
    need([case['index'] for case in manifest['cases']] == list(range(76)), 'unique ordered fixed calls')
    source = pin_read(ROOT / 'source', p['generated_source'])
    need(source.startswith(b'hia-asm.v1 hepta.hia.program.v9 '), 'real HIA v9 source')
    need(not any(op in source for op in [b'f64.bits.add.rne', b'f64.bits.mul.rne', b'f32.bits.widen.rne']), 'integer-only source arithmetic')
    sys.path.insert(0, p['compiler_root'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    save('IMPORTS_PRE_ASSEMBLY.json', check_closure(p))
    log({'phase': 'before_assembly', **COUNTERS}); COUNTERS['assembly_calls'] += 1
    program = assemble_program(source)
    COUNTERS['emission_calls'] += 1
    image = emit_program_machine(program, foreign_buffer_exports=((p['native_export'], 1048576),))
    save('EMISSION_RECEIPT.json', {'exports': list(image.exports), 'implementation_sha256': image.implementation_sha256,
        'source_sha256': sha(source), 'object_bytes': len(image.object_bytes), 'object_sha256': sha(image.object_bytes)})
    need(image.exports == (p['native_export'],) and image.implementation_sha256 == p['compiler_implementation_sha256'], 'qualified compiler and single export')
    library = OUT / 'full196_f64_radius4.so'; commands = []
    try:
        COUNTERS['compile_wrapper_calls'] += 1
        build = compile_program_machine(image, program=program, output=library,
            linker=p['host_files']['linker']['path'], timeout_seconds=20, command_log=commands, parent_death_guard=True)
        save('BUILD_RECEIPT.json', build)
    finally:
        save('COMMAND_LOG.json', commands)
    need(build['implementation_sha256'] == p['compiler_implementation_sha256'], 'build identity')
    need(len(commands) == 2 and commands[0]['argv'][-1] == '--version' and '-shared' in commands[1]['argv'], 'one linker identity query and one shared link')
    need(all(command['returncode'] == 0 and command['status'] == 'completed' for command in commands), 'link completed')
    need(set(build['binary_inventory']['unresolved_imports']) <= {'abort', 'memset'}, 'integer kernel imports')
    check_closure(p); kernel = stable_read(library, 2 << 20)
    log({'phase': 'before_ELF_load', 'sha256': sha(kernel), **COUNTERS})
    COUNTERS['target_ELF_load_intents'] += 1
    handle = ctypes.CDLL(str(library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
    COUNTERS['target_ELF_loads_returned'] += 1
    function = getattr(handle, p['native_export']); function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    function.restype = ctypes.c_uint64
    env = FloatEnvironment(76); (OUT / 'native_outputs').mkdir(mode=0o700)
    reports = []
    try:
        for case in manifest['cases']:
            report = run_case(function, env, case, p); reports.append(report)
            need(report['passed'], 'stop on first native mismatch: ' + case['name'])
    finally:
        save('CALL_RESULTS.json', reports)
    need(all(COUNTERS[key] == cap for key, cap in COUNTER_LIMITS.items()), 'complete fixed counters including zero scientific work')
    save('IMPORTS_AFTER.json', check_closure(p))
    return {'kernel_sha256': sha(kernel), 'kernel_bytes': len(kernel), 'native_cases_passed': len(reports),
        'native_coordinate_outputs': sum(report['completed_coordinates'] for report in reports),
        'complete_norm_outputs': sum(report['complete_math_output'] for report in reports),
        'within_radius4_outputs': sum(report['within_radius4'] == 1 for report in reports),
        'outside_radius4_outputs': sum(report['within_radius4'] == 0 for report in reports),
        'synthetic_inputs_only': True, 'checkpoint_or_quality_qualification': False,
        'fenv_scope': FENV_SCOPE, 'source_defined_machine_emissions': 2,
        'shared_links': 1, 'linker_identity_queries': 1,
        'source_defined_full196_arithmetic_counts': SOURCE_COUNTS}


if __name__ == '__main__':
    need(len(sys.argv) == 4, 'protocol SHA and unique worker output')
    protocol_path, expected_sha, output = sys.argv[1:]
    OUT = Path(output); OUT.mkdir(mode=0o700)
    report = {}; failure = None; passed = False
    try:
        raw = stable_read(protocol_path, 131072); need(sha(raw) == expected_sha, 'frozen protocol')
        p = parse(raw)
        need(p['execution_key'] == 'wsp-full196-f64-r4-native-functional-20261221-4f65-v1', 'one new key')
        report = main(p); passed = True
    except BaseException as error:
        failure = {'error': repr(error), 'traceback': traceback.format_exc()}
    own = resource.getrusage(resource.RUSAGE_SELF); children = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = {'schema': SCHEMA, 'passed': passed, 'failure': failure, **report, **COUNTERS,
        'own_CPU_seconds': own.ru_utime + own.ru_stime, 'completed_child_CPU_seconds': children.ru_utime + children.ru_stime,
        'own_maxrss_KiB': own.ru_maxrss, 'child_maxrss_KiB': children.ru_maxrss, 'wall_seconds': time.monotonic() - START,
        'NDU_quality_admission': False, 'production_admission': False, 'automatic_retry': False,
        'completed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
    save('RESULT.json', result); print(json.dumps(result, sort_keys=True), flush=True)
    raise SystemExit(0 if passed else 1)
