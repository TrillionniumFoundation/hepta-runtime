"""Unique native exact-head qualification with no mathematical fallback."""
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
from head_layout import *
from native_binding_v2 import admit_bound_frame
from terminal_validation_v2 import COUNTER_LIMITS, SCHEMA, FENV_SCOPE, SOURCE_COUNTS, ARITHMETIC_SCOPE, EXECUTION_KEY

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


def complete_output(raw, wire, binding, n):
    if len(raw) != output_bytes(n):
        return False, None
    fields = struct.unpack_from('<16Q', raw)
    fixed = {0: DONE, 1: VERSION, 2: n, 3: SCALE, 4: LIMBS, 5: OUTPUT_ROW_BYTES,
             7: n, 8: Q_WORDS, 9: n*H_WORDS, 10: n*2, 11: n*Q_WORDS,
             12: n*Q_WORDS*2, 15: n}
    if (not all(fields[k] == v for k, v in fixed.items()) or fields[6] not in (0, 1)
        or raw[128:256] != bytes(128) or raw[256:512] != binding
        or raw[scratch_at(n):] != bytes(SCRATCH_BYTES)):
        return False, None
    safe_values = []; comparisons = 0
    for index in range(n):
        meta = struct.unpack_from('<8Q', raw, OUTPUT_HEADER_BYTES+index*OUTPUT_ROW_BYTES)
        source_meta = struct.unpack_from('<4Q', wire, INPUT_ROWS_AT+index*INPUT_ROW_BYTES)
        if (meta[:4] != source_meta or meta[4] >= ACTIONS or meta[5] not in (0, 1)
            or not (meta[2] & (1 << meta[4])) or meta[5] != int(bool(meta[3] & (1 << meta[4])))
            or meta[6] != meta[2].bit_count()-1 or meta[7] != 0):
            return False, None
        safe_values.append(meta[5]); comparisons += meta[6]
    if fields[6] != int(all(safe_values)) or fields[13] != comparisons or fields[14] != n-sum(safe_values):
        return False, None
    return True, {'rows': n, 'all_safe': fields[6], 'unsafe_rows': fields[14],
                  'legal_comparisons': comparisons, 'Q49_scores': n*3}


def run_case(function, env, case, p):
    inputs = Path(p['input_root'])
    wire = pin_read(inputs, case['wire'])
    binding_raw = pin_read(inputs, case['expected_header'])
    initial = pin_read(inputs, case['initial_output'])
    frozen = pin_read(inputs, case['expected_output'])
    valid = case['kind'] == 'valid'
    if valid:
        COUNTERS['host_binding_intents'] += 1
        admit_bound_frame(wire, binding_raw, case['wire']['sha256'], case, p)
        COUNTERS['host_binding_returns'] += 1
    else:
        need(case['kind'] == 'rejected' and case['expected_native_status'] in (1, 2, 3, 4, 5, 6), 'fixed prevalidation refusal')
    need(len(initial) == len(frozen) == case['output_bytes'], 'frozen exact output sizes')
    g, binding, out = Guarded(wire), Guarded(binding_raw), Guarded(initial)
    ranges = sorted((x.pointer, x.pointer+x.size) for x in (g, binding, out))
    need(all(ranges[i][1] <= ranges[i+1][0] for i in range(2)), 'three nonaliasing native buffers')
    images = {}
    for name, buffer in [('input', g), ('binding', binding), ('output', out)]:
        images[name+'_before'] = save_bytes('guarded/case%03d.%s.before.bin' % (case['index'], name), buffer.all())
    need(COUNTERS['target_call_intents'] < p['target_call_cap'], 'one native entry per fixed case')
    log({'phase': 'before_target_call', 'case': case['index'], 'name': case['name'],
         'next_intent': COUNTERS['target_call_intents']+1, 'wire_sha256': sha(wire), **COUNTERS})
    began = time.monotonic(); before = env.get()
    COUNTERS['target_call_intents'] += 1
    COUNTERS['valid_target_calls' if valid else 'invalid_target_calls'] += 1
    status = int(function(g.pointer, len(wire), binding.pointer, len(binding_raw), out.pointer, len(initial)))
    COUNTERS['target_calls_returned'] += 1
    after = env.get(); env.restore(before); restored = env.get()
    raw = out.data()
    for name, buffer in [('input', g), ('binding', binding), ('output', out)]:
        images[name+'_after'] = save_bytes('guarded/case%03d.%s.after.bin' % (case['index'], name), buffer.all())
    complete, summary = complete_output(raw, wire, binding_raw, case['valid_rows']) if valid else (False, None)
    controls = [{'mxcsr': struct.unpack_from('<I', value, 28)[0],
                 'x87_control_word': struct.unpack_from('<H', value, 0)[0]} for value in (before, after, restored)]
    report = {'index': case['index'], 'name': case['name'], 'kind': case['kind'],
        'return_word': status, 'expected_return': case['expected_native_status'],
        'complete_expected_output_equal': raw == frozen,
        'input_and_binding_unchanged': g.all() == g.before and binding.all() == binding.before,
        'all_canaries_unchanged': g.canaries() and binding.canaries() and out.canaries(),
        'guarded_buffers': images,
        'fenv_before_hex': before.hex(), 'fenv_after_hex': after.hex(), 'fenv_restored_hex': restored.hex(),
        'control_states': controls, 'controls_unchanged': controls[0] == controls[1] == controls[2],
        'complete_head_output': complete, 'head_summary': summary,
        'safe_mask_gate_admitted': bool(status == 0 and complete and summary['all_safe'] == 1),
        'owner_or_model_quality_admitted': False,
        'status7_only_normal_internal_return_not_process_signal': True,
        'wall_seconds': time.monotonic()-began,
        'output': save_bytes('native_outputs/case%03d.bin' % case['index'], raw)}
    if not valid:
        report['complete_output_unchanged'] = out.all() == out.before
    output_ok = complete if valid else out.all() == out.before
    report['passed'] = bool(status == case['expected_native_status'] and raw == frozen and output_ok
        and report['input_and_binding_unchanged'] and report['all_canaries_unchanged'] and report['controls_unchanged'])
    save('case%03d.json' % case['index'], report)
    log({'phase': 'target_return', 'case': case['index'], 'return_word': status, 'passed': report['passed'], **COUNTERS})
    return report


def main(p):
    need(sys.flags.isolated == sys.flags.no_site == 1 and sys.flags.optimize == 0, 'isolated unoptimized no-site interpreter')
    need(platform.system() == 'Linux' and platform.machine() == 'x86_64' and sys.byteorder == 'little', 'native target')
    need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) == 8, 'LP64')
    need(os.sched_getaffinity(0) == {p['cpu']}, 'one pinned CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU) == (30, 30), 'CPU30 per process')
    need(resource.getrlimit(resource.RLIMIT_AS) == (1 << 30, 1 << 30), 'AS1GiB per process')
    need(resource.getrlimit(resource.RLIMIT_FSIZE) == (8 << 20, 8 << 20), 'FSIZE8MiB')
    need(not any(key.startswith('HEPTA_HIA_') for key in os.environ), 'no compiler override')
    need(str(ROOT) == p['preparation_root'] and str(OUT) == p['execution_root'] + '/worker', 'frozen roots')
    save('IMPORTS_BEFORE.json', check_closure(p))
    manifest = parse(pin_read(ROOT, p['input_manifest']))
    need(len(manifest['cases']) == p['target_call_cap'] == 105, 'fixed105 cases')
    need(manifest['valid_count'] == 43 and manifest['rejected_count'] == 62
         and manifest['valid_rows'] == 361 and manifest['actual_model_inputs'] == 0, 'fixed synthetic scope')
    need([case['index'] for case in manifest['cases']] == list(range(105)), 'unique ordered calls')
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
    image = emit_program_machine(program, foreign_buffer_exports=((p['native_export'], EXPORT_BOUND),))
    save('EMISSION_RECEIPT.json', {'exports': list(image.exports), 'implementation_sha256': image.implementation_sha256,
        'source_sha256': sha(source), 'object_bytes': len(image.object_bytes), 'object_sha256': sha(image.object_bytes)})
    need(image.exports == (p['native_export'],) and image.implementation_sha256 == p['compiler_implementation_sha256'], 'qualified compiler and single export')
    library = OUT / 'exact_f32_q147_f64_h49_safe_argmax.so'; commands = []
    try:
        COUNTERS['compile_wrapper_calls'] += 1
        build = compile_program_machine(image, program=program, output=library,
            linker=p['host_files']['linker']['path'], timeout_seconds=20, command_log=commands, parent_death_guard=True)
        save('BUILD_RECEIPT.json', build)
    finally:
        save('COMMAND_LOG.json', commands)
    need(build['implementation_sha256'] == p['compiler_implementation_sha256'], 'build identity')
    need(len(commands) == 2 and commands[0]['argv'][-1] == '--version' and '-shared' in commands[1]['argv'], 'one identity query and one shared link')
    need(all(command['returncode'] == 0 and command['status'] == 'completed' for command in commands), 'link completed')
    need(set(build['binary_inventory']['unresolved_imports']) <= {'abort', 'memset'}, 'integer kernel imports')
    check_closure(p); kernel = stable_read(library, 2 << 20)
    log({'phase': 'before_ELF_load', 'sha256': sha(kernel), **COUNTERS})
    COUNTERS['target_ELF_load_intents'] += 1
    handle = ctypes.CDLL(str(library), mode=os.RTLD_NOW | os.RTLD_LOCAL)
    COUNTERS['target_ELF_loads_returned'] += 1
    function = getattr(handle, p['native_export']); function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    function.restype = ctypes.c_uint64
    env = FloatEnvironment(105)
    (OUT / 'native_outputs').mkdir(mode=0o700)
    (OUT / 'guarded').mkdir(mode=0o700)
    reports = []
    try:
        for case in manifest['cases']:
            report = run_case(function, env, case, p); reports.append(report)
            need(report['passed'], 'stop on first native mismatch: ' + case['name'])
    finally:
        save('CALL_RESULTS.json', reports)
    need(all(COUNTERS[key] == cap for key, cap in COUNTER_LIMITS.items()), 'complete counters including zero scientific work')
    need(sum(row['head_summary']['legal_comparisons'] for row in reports if row['complete_head_output']) == 818, 'fixed valid comparison total')
    save('IMPORTS_AFTER.json', check_closure(p))
    return {'kernel_sha256': sha(kernel), 'kernel_bytes': len(kernel), 'native_cases_passed': len(reports),
        'complete_head_batches': sum(row['complete_head_output'] for row in reports),
        'native_Q49_scores': sum(row['head_summary']['Q49_scores'] for row in reports if row['complete_head_output']),
        'argmax_outputs': sum(row['head_summary']['rows'] for row in reports if row['complete_head_output']),
        'safe_membership_outputs': sum(row['head_summary']['rows'] for row in reports if row['complete_head_output']),
        'synthetic_inputs_only': True, 'checkpoint_or_quality_qualification': False,
        'fenv_scope': FENV_SCOPE, 'source_defined_machine_emissions': 2, 'shared_links': 1,
        'linker_identity_queries': 1, 'source_defined_valid_arithmetic_counts': SOURCE_COUNTS,
        'arithmetic_count_scope': ARITHMETIC_SCOPE, 'exact_real_not_floating_Actor_equivalence': True}


if __name__ == '__main__':
    need(len(sys.argv) == 4, 'protocol SHA and unique worker output')
    protocol_path, expected_sha, output = sys.argv[1:]
    OUT = Path(output); OUT.mkdir(mode=0o700)
    report = {}; failure = None; passed = False
    try:
        raw = stable_read(protocol_path, 131072); need(sha(raw) == expected_sha, 'frozen protocol')
        p = parse(raw)
        need(p['execution_key'] == EXECUTION_KEY, 'one new key')
        report = main(p); passed = True
    except BaseException as error:
        failure = {'error': repr(error), 'traceback': traceback.format_exc()}
    own = resource.getrusage(resource.RUSAGE_SELF); children = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = {'schema': SCHEMA, 'execution_key': EXECUTION_KEY, 'protocol_sha256': expected_sha,
        'passed': passed, 'failure': failure, **report, **COUNTERS,
        'own_CPU_seconds': own.ru_utime+own.ru_stime, 'completed_child_CPU_seconds': children.ru_utime+children.ru_stime,
        'own_maxrss_KiB': own.ru_maxrss, 'child_maxrss_KiB': children.ru_maxrss, 'wall_seconds': time.monotonic()-START,
        'NDU_quality_admission': False, 'production_admission': False, 'automatic_retry': False,
        'completed_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
    save('RESULT.json', result); print(json.dumps(result, sort_keys=True), flush=True)
    raise SystemExit(0 if passed else 1)


