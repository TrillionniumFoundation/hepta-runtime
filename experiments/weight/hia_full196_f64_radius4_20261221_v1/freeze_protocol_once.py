"""Freeze existing synthetic inputs/tools, without executing their code."""
import ast
import hashlib
import json
import os
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parent
OLD = ROOT.parent / 'native_exact_dyadic_box'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path, base=None):
    need(path.is_file() and not path.is_symlink(), 'regular pin: ' + str(path))
    data = path.read_bytes()
    return {'path': str(path) if base is None else path.relative_to(base).as_posix(),
            'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def save(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode() + b'\n'
    with path.open('xb') as handle:
        handle.write(raw); handle.flush(); os.fsync(handle.fileno())
    return pin(path, ROOT)


def collect():
    need(not (ROOT / 'PROTOCOL_FROZEN.json').exists(), 'create-only freeze')
    need(not (ROOT / 'native_execution_v1').exists(), 'unused native key')
    old_path = OLD / 'PROTOCOL_FROZEN.json'
    need(pin(old_path)['sha256'] == '508297ed83f7eb94967f10473b6cc2a6659b92a98aaac0caa0072f78a0ae7d4e', 'old v2 identity')
    old = json.loads(old_path.read_bytes())
    input_root = ROOT / 'preparation_execution_v1'
    prepared = json.loads((input_root / 'RESULT.json').read_bytes())
    controls = json.loads((ROOT / 'terminal_control_execution_v1/RESULT.json').read_bytes())
    need(prepared['passed'] is True and controls['passed'] is True and controls['checks'] == 57, 'host prerequisites')
    for name in ('native_calls', 'assembler_calls', 'model_calls', 'new_checkpoint_candidates'):
        need(prepared['counts'][name] == 0, 'no native/scientific work')
    for path in list(ROOT.glob('*.py')) + list((ROOT / 'source').glob('*.py')):
        ast.parse(path.read_text(), filename=str(path))
    source_files = [pin(path, ROOT / 'source') for path in sorted((ROOT / 'source').iterdir()) if path.is_file()]
    compiler_root = Path(old['compiler_root'])
    for item in old['compiler_files']:
        need(pin(compiler_root / item['path'], compiler_root) == item, 'qualified compiler closure')
    hosts = {name: old['host_files'][name] for name in ('python', 'linker', 'timeout', 'libc', 'libm', 'fenv_header')}
    for name, item in hosts.items():
        need(pin(Path(item['path'])) == item, 'current host identity:' + name)
    need(str(Path(sys.executable).resolve()) == hosts['python']['path'], 'interpreter identity')
    need(8 in os.sched_getaffinity(0), 'CPU8 available')
    inputs = json.loads((input_root / 'INPUT_PINS.json').read_bytes())['files']
    for item in inputs:
        need(pin(input_root / item['path'], input_root) == item, 'fixture identity')
    paths = list(ROOT.glob('*.py')) + list(ROOT.glob('*.md')) + list(ROOT.glob('*.json'))
    paths += [path for path in input_root.iterdir() if path.is_file()]
    paths += [path for path in (ROOT / 'terminal_control_execution_v1').iterdir() if path.is_file() and not path.is_symlink()]
    drivers = [pin(path, ROOT) for path in sorted(set(paths))]
    generated = pin(ROOT / 'source/full196_f64_radius4.hepta', ROOT / 'source')
    need(generated['sha256'] == prepared['symbolic_generation']['sha256'], 'single prepared source')
    free = os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize
    need(free >= 32 << 20, '32MiB evidence floor')
    return old, old_path, input_root, prepared, controls, source_files, compiler_root, hosts, inputs, drivers, generated, free


def main():
    old, old_path, input_root, prepared, controls, sources, compiler_root, hosts, inputs, drivers, generated, free = collect()
    protocol = {
        'schema': 'hepta.full196-f64-r4.synthetic-native-protocol.v1',
        'execution_key': 'wsp-full196-f64-r4-native-functional-20261221-4f65-v1',
        'preparation_root': str(ROOT), 'execution_root': str(ROOT / 'native_execution_v1'),
        'compiler_root': str(compiler_root), 'compiler_files': old['compiler_files'],
        'compiler_implementation_sha256': old['compiler_implementation_sha256'],
        'source_files': sources, 'driver_files': drivers, 'host_files': hosts,
        'input_root': str(input_root), 'input_files': inputs,
        'input_manifest': pin(input_root / 'inputs/CASE_MANIFEST.json', input_root),
        'generated_source': generated, 'native_export': 'hia_full196_f64_radius4_v1',
        'functional_specification_sha256': pin(ROOT / 'FUNCTIONAL_TEST_PLAN.json')['sha256'],
        'target_call_cap': 76, 'cpu': 8,
        'scope': {'valid_calculations': 32, 'structural_nonfinite_refusals': 44,
                  'full196_coordinate_outputs': 6272, 'within_radius4': 19, 'outside_radius4': 13,
                  'all_inputs_are_fixed_synthetic': True, 'actual_model_or_checkpoint_inputs': 0,
                  'owner_qualification': False, 'model_quality_admission': False},
        'arithmetic': {'units': '2^-1074', 'square_units': '2^-2148',
                       'original_reference_dimensions': 196, 'fixed_squared_radius': 16,
                       'full_sum_limbs_u64': 66, 'proof_bound_bits': 4206,
                       'algorithm': '53x53 sparse A^2+B^2-2AB, full 66-limb carry/borrow'},
        'binding_scope': 'Slot0 binds the functional specification; outer protocol pins math/source/tools/all fixtures. Six digest fields are host-checked and echoed/compared by the kernel; the kernel does not hash artifacts.',
        'failure_policy': 'First mismatch stops. Preserve raw receipts and unknown incomplete work. No automatic retry, altered fixtures or replay of a failed key.',
        'prior_compiler_provenance': {'protocol': str(old_path), 'sha256': pin(old_path)['sha256'],
                                    'old_v2_unchanged': True, 'new_kernel_does_not_inherit_native_PASS': True},
        'state_at_freeze': {'native_execution_directory_exists': False, 'native_calls': 0,
                            'assembly_calls': 0, 'new_model_calls': 0,
                            'awaiting_independent_review_and_root_execution_authorization': True},
    }
    protocol['host_preparation'] = {
        'result': pin(input_root / 'RESULT.json', ROOT), 'own_cpu_seconds': prepared['own_CPU_seconds'],
        'reference_full196': 32, 'shadow_full196': 32,
        'host_unit_qualification': prepared['unit_qualification'], 'single_symbolic_construction': True}
    protocol['terminal_controls'] = {
        'result': pin(ROOT / 'terminal_control_execution_v1/RESULT.json', ROOT),
        'checks': 57, 'own_cpu_seconds': controls['own_CPU_seconds'], 'all_receipts_are_synthetic': True}
    protocol['host_observation'] = {
        'platform': platform.platform(), 'machine': platform.machine(), 'python_version': sys.version,
        'affinity': sorted(os.sched_getaffinity(0)), 'free_bytes': free}
    protocol['acceptance'] = {
        'valid': 'Exact complete 2048 output bytes, status0/full196, bindings/canaries unchanged; independently frozen within/outside bit.',
        'radius_gate': 'status0 plus complete bound output and within_radius4=1; status0 alone insufficient.',
        'rejected': 'Exact status1/2/3/4 and complete sentinel output unchanged.',
        'floating_environment': 'Observed MXCSR/x87 control equality; full snapshots retained, not universal proof.',
        'terminal': 'Strict schema, bounded nonboolean counters, paired intents/returns, normal reap and final CPU/wall admission.'}
    protocol['budget'] = {
        'assembly_calls': 1, 'top_level_machine_emissions': 1, 'compile_wrapper_calls': 1,
        'source_defined_total_machine_emissions': 2, 'shared_links': 1, 'linker_identity_queries': 1,
        'target_ELF_loads': 1, 'native_entries': 76, 'native_returns': 76, 'host_binding_validations': 32,
        'fegetenv_calls': 228, 'fesetenv_calls': 76, 'reference_norm_evaluations_during_native': 0,
        'fixture_reconstruction_during_native': 0, 'model_training_Actor_DP_NDU_calls': 0, 'new_checkpoint_candidates': 0}
    protocol['resource_limits'] = {
        'worker_cpu_hard_seconds': 30, 'worker_AS_bytes': 1 << 30,
        'parent_cpu_hard_seconds': 10, 'parent_AS_bytes_after_fork': 256 << 20,
        'file_bytes': 8 << 20, 'core_bytes': 0, 'nice': 15,
        'sampled_group_cpu_threshold_seconds': 30, 'group_wall_seconds': 45,
        'outer_timeout_seconds': 55, 'process_scope_not_cgroup': True}
    data = json.dumps(protocol, sort_keys=True, indent=2, allow_nan=False).encode() + b'\n'
    need(len(data) <= 131072, 'bounded frozen protocol')
    frozen = save(ROOT / 'PROTOCOL_FROZEN.json', protocol)
    save(ROOT / 'REQUEST_TEMPLATE.json', {
        'state': 'TEMPLATE_ONLY_NOT_EXECUTION_AUTHORIZATION', 'execution_key': protocol['execution_key'],
        'protocol_sha256': frozen['sha256'], 'argv': [hosts['timeout']['path'], '--signal=KILL', '55s',
            hosts['python']['path'], '-I', '-S', str(ROOT / 'launch_once.py'),
            str(ROOT / 'PROTOCOL_FROZEN.json'), frozen['sha256'], protocol['execution_root']],
        'independent_review': None, 'required_review_fields': ['review_status=PASS', 'protocol_sha256', 'generated_source_sha256'],
        'root_execution_authorization_required': True})
    print(json.dumps({'protocol': frozen, 'source_files': len(sources), 'driver_files': len(drivers),
                      'compiler_files': len(old['compiler_files']), 'input_files': len(inputs),
                      'host_files': len(hosts), 'native_calls': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
