"""Freeze saved synthetic inputs, qualified compiler identity and reviewed budget."""
from pathlib import Path
import ast
import hashlib
import json
import os
import platform
import sys

ROOT = Path(__file__).resolve().parent
OLD = ROOT.parent/'native_exact_r4_preparation'


def need(ok, text):
    if not ok: raise ValueError(text)


def pin(path, base=None):
    need(path.is_file() and not path.is_symlink(), 'regular original pin')
    raw = path.read_bytes()
    return {'path': str(path) if base is None else path.relative_to(base).as_posix(),
            'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def save(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2, allow_nan=False).encode()+b'\n'
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(path, ROOT)


def main():
    need(sys.flags.isolated == sys.flags.no_site == 1 and sys.flags.optimize == 0, 'isolated unoptimized freeze')
    need(not (ROOT/'PROTOCOL_FROZEN.json').exists() and not (ROOT/'native_execution_v1').exists(), 'unused native key')
    old_protocol = OLD/'PROTOCOL_FROZEN.json'
    old = json.loads(old_protocol.read_bytes())
    old_result = OLD/'native_execution_v1/worker/RESULT.json'
    old_done = json.loads(old_result.read_bytes())
    need(old_done['passed'] is True and old_done['kernel_sha256'] == '107fb9f351f9858162cc3024171357cc6322ced4006c85711c12e81a15595851', 'existing real compiler qualification')
    host_result = json.loads((ROOT/'host_qualification_v1/RESULT.json').read_bytes())
    carry_result = json.loads((ROOT/'host_carry_supplement_v1/RESULT.json').read_bytes())
    controls = json.loads((ROOT/'terminal_control_v2/RESULT.json').read_bytes())
    need(host_result['passed'] is True and carry_result['passed'] is True and controls['passed'] is True, 'completed host preparations')
    need(host_result['counts']['native_calls'] == carry_result['counts']['native_or_model_calls'] == 0, 'no prior native or model')
    need(controls['case_checks'] == 52 and controls['parent_checks'] == 12, 'fixed updated control checks')
    for path in list(ROOT.glob('*.py')) + list((ROOT/'source').glob('*.py')):
        ast.parse(path.read_bytes(), filename=str(path))
    sources = [pin(path, ROOT/'source') for path in sorted((ROOT/'source').iterdir()) if path.is_file()]
    compiler_root = Path(old['compiler_root'])
    for item in old['compiler_files']:
        need(pin(compiler_root/item['path'], compiler_root) == item, 'unchanged qualified compiler closure')
    hosts = {name: old['host_files'][name] for name in ('python', 'linker', 'timeout', 'libc', 'libm', 'fenv_header')}
    for name, item in hosts.items():
        need(pin(Path(item['path'])) == item, 'current host identity: '+name)
    need(str(Path(sys.executable).resolve()) == hosts['python']['path'], 'actual interpreter')
    need(8 in os.sched_getaffinity(0), 'CPU8 available')
    inputs = json.loads((ROOT/'NATIVE_INPUT_PIN_LIST_V2.json').read_bytes())['files']
    need(len(inputs) == 420, 'four exact buffers for105 cases')
    for item in inputs:
        need(pin(ROOT/item['path'], ROOT) == item, 'unchanged prepared raw bytes')
    generated = pin(ROOT/'source/exact_f32_q147_f64_h49_safe_argmax.hepta', ROOT/'source')
    need(generated['sha256'] == '50900404b7f1a8ce6e89999036b5781ad764e5eaaa01eba24d7a1af7af670dc5', 'one unchanged symbolic source')
    paths = list(ROOT.glob('*.py')) + list(ROOT.glob('*.md')) + list(ROOT.glob('*.json'))
    for relative in ['host_qualification_v1/CLAIM.json', 'host_qualification_v1/RESULT.json',
                     'host_qualification_v1/SYMBOLIC_GENERATION_RESULT.json', 'host_qualification_v1/PRIMITIVE_QUALIFICATION_RESULT.json',
                     'host_qualification_v1/INPUT_MANIFEST.json', 'host_carry_supplement_v1/CLAIM.json',
                     'host_carry_supplement_v1/RESULT.json', 'host_carry_supplement_v1/CARRY_WITNESS.json',
                     'terminal_control_v1/RESULT.json', 'terminal_control_v2/CLAIM.json', 'terminal_control_v2/RESULT.json']:
        paths.append(ROOT/relative)
    drivers = [pin(path, ROOT) for path in sorted(set(paths))]
    free = os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize
    need(free >= 32 << 20, '32MiB retained evidence floor')
    first = pin(ROOT/'HOST_PREPARATION_PROTOCOL.json')['sha256']
    second = pin(ROOT/'CARRY_SUPPLEMENT_PROTOCOL.json')['sha256']
    protocol = {'schema': 'hepta.exact-q147-head.synthetic-native-protocol.v1',
        'execution_key': 'wsp-exact-q147-h49-native-functional-20261221-4f65-v1',
        'preparation_root': str(ROOT), 'execution_root': str(ROOT/'native_execution_v1'),
        'compiler_root': str(compiler_root), 'compiler_files': old['compiler_files'],
        'compiler_implementation_sha256': old['compiler_implementation_sha256'],
        'source_files': sources, 'driver_files': drivers, 'host_files': hosts,
        'input_root': str(ROOT), 'input_files': inputs,
        'input_manifest': pin(ROOT/'NATIVE_INPUT_MANIFEST_V2.json', ROOT),
        'generated_source': generated, 'native_export': 'hia_exact_f32_q147_f64_h49_safe_argmax_v1',
        'upstream_semantics_sha256': '981c47a22d40c41e456b6bba71c183882366b1afc274f1442d27bea0c2189691',
        'host_preparation_protocol_sha256': first, 'carry_preparation_protocol_sha256': second,
        'allowed_preparation_protocol_sha256s': [first, second], 'target_call_cap': 105, 'cpu': 8,
        'scope': {'valid_batches': 43, 'complete_synthetic_H49_rows': 361, 'prevalidation_refusals': 62,
                  'actual_model_or_checkpoint_inputs': 0, 'owner_qualification': False,
                  'model_quality_admission': False, 'actual_N2_inputs_or_parameter_replay': False},
        'arithmetic': {'Q_dtype': 'exact finite F32 words', 'H_and_terminal_dtype': 'exact bounded F64 words',
            'H49_last_word': '+1 raw word required', 'H_and_terminal_absolute_bound': 1,
            'integer_units': '2^-1223', 'signed_limbs_u64': 22, 'signed_bits': 1408,
            'strict_prefix_absolute_bound_bits': 1357, 'products_per_row': 147,
            'product_mantissa_bits': 77, 'first_legal_argmax_tie': 'strict greater only',
            'empty_safe_set': 'valid computation; safe flag false',
            'not_actual_NumPy_or_Actor_arithmetic_equivalence': True},
        'acceptance': {'valid': 'status0, complete exact frozen output, legal first-argmax and membership, all bindings/canaries unchanged',
            'safe_mask_gate': 'status0 plus complete output and all_safe=1; functional PASS may intentionally have all_safe=0',
            'rejected': 'exact precommitted status1..6 and entire output sentinel unchanged',
            'trap': 'retain process signal and unmatched intents/unknown; never remap to normal status7',
            'floating_environment': 'observed MXCSR/x87 control equality; all snapshots retained',
            'terminal': 'strict105-counter schema, exact protocol binding, normal wait4 and final CPU/wall gate'},
        'binding_scope': 'Host hashes all bytes and checks five header identities; kernel compares/echoes header but does not hash. All masks and rows synthetic, not checkpoint-source attestation.',
        'failure_policy': 'Stop on first mismatch or process failure. No automatic retry, altered fixture, fallback arithmetic, actual model or key replay.',
        'budget': {'assembly_calls': 1, 'top_level_machine_emissions': 1, 'compile_wrapper_calls': 1,
            'source_defined_total_machine_emissions': 2, 'shared_links': 1, 'linker_identity_queries': 1,
            'target_ELF_loads': 1, 'native_entries': 105, 'native_returns': 105,
            'valid_host_payload_bindings': 43, 'FENV_reads': 315, 'FENV_restores': 105,
            'head_references_during_native': 0, 'fixtures_reconstructed_during_native': 0,
            'real_parameter_candidates_model_Actor_DP_training_calls': 0},
        'source_defined_completed_valid_work': {'rows': 361, 'Q49_forms': 1083,
            'Q_validation_words': 6321, 'H_validation_words': 17689, 'terminal_validation_words': 722,
            'Q_product_decompositions': 53067, 'H_product_decompositions': 53067, 'terminal_arithmetic_decompositions': 722,
            'integer_products': 53067, 'u64_small_products': 106134, 'wide_limb_iterations': 1183358, 'legal_comparisons': 818,
            'not_hardware_counts_or_refused_prefix_totals': True},
        'resource_limits': {'worker_cpu_hard_seconds': 30, 'worker_AS_bytes': 1 << 30,
            'parent_cpu_hard_seconds': 10, 'parent_AS_bytes_after_fork': 256 << 20,
            'file_bytes': 8 << 20, 'core_bytes': 0, 'nice': 15, 'sampled_group_cpu_threshold_seconds': 30,
            'group_wall_seconds': 45, 'outer_timeout_seconds': 55, 'process_scope_not_cgroup': True},
        'preparation': {'original_host104': pin(ROOT/'host_qualification_v1/RESULT.json', ROOT),
            'original_host_CPU_seconds': host_result['CPU_seconds'], 'original104_not_replayed': True,
            'carry_supplement': pin(ROOT/'host_carry_supplement_v1/RESULT.json', ROOT),
            'carry_host_CPU_seconds': carry_result['CPU_seconds'],
            'controls_v1_CPU_seconds': json.loads((ROOT/'terminal_control_v1/RESULT.json').read_bytes())['CPU_seconds'],
            'controls_v2_CPU_seconds': controls['CPU_seconds'], 'updated_controls': 64,
            'single_symbolic_generation': True, 'native_or_model_calls_before': 0},
        'prior_compiler_provenance': {'protocol': pin(old_protocol), 'successful_native_result': pin(old_result),
            'old_sources_unmodified': True, 'new_kernel_does_not_inherit_prior_native_PASS': True},
        'host_observation': {'python': sys.version, 'platform': platform.platform(), 'machine': platform.machine(),
            'available_CPUs': sorted(os.sched_getaffinity(0)), 'free_bytes': free},
        'state_at_freeze': {'native_execution_directory_exists': False, 'native_calls': 0, 'assembler_calls': 0,
            'awaiting_independent_review_and_root_execution_authorization': True}}
    data = json.dumps(protocol, sort_keys=True, indent=2, allow_nan=False).encode()+b'\n'
    need(len(data) <= 131072, 'bounded protocol read cap')
    frozen = save(ROOT/'PROTOCOL_FROZEN.json', protocol)
    save(ROOT/'REQUEST_TEMPLATE.json', {'state': 'TEMPLATE_ONLY_NOT_EXECUTION_AUTHORIZATION',
        'execution_key': protocol['execution_key'], 'protocol_sha256': frozen['sha256'],
        'argv': [hosts['timeout']['path'], '--signal=KILL', '55s', hosts['python']['path'], '-I', '-S',
            str(ROOT/'launch_once.py'), str(ROOT/'PROTOCOL_FROZEN.json'), frozen['sha256'], protocol['execution_root']],
        'independent_review': None, 'required_review_fields': ['review_status=PASS', 'protocol_sha256', 'generated_source_sha256'],
        'root_execution_authorization_required': True})
    result = {'protocol': frozen, 'sources': len(sources), 'drivers': len(drivers), 'compiler_files': len(old['compiler_files']),
              'input_files': len(inputs), 'host_files': len(hosts), 'new_native_or_model_calls': 0}
    save(ROOT/'NATIVE_FREEZE_RECEIPT.json', result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
