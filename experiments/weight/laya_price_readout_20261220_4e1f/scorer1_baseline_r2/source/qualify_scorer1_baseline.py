"""Released once-only CPU NOOP qualifier on saved old72; no fit/encoder/edit."""
from pathlib import Path
import argparse
import json
import os
import resource
import sys
import time
from capture_contract import read_pin, read_stable, unique_json
from experiment_support import (Evidence, sha, load_approved, verify_manifest,
    verify_runtime, verify_loaded_image_membership, cpu_runtime_boundary)
from pinned_parent_death_guard import install
from runtime_bridge import load_bound_context
from storage_and_replay import (restore_all_factors, raw_f32, compile_original_act_tail,
    bind_act_receiver, replay_act_tail)
from protection_guards import logit_drift, price_argmax_stability
from original_scorer_stage import bind_original_gelu, original_scorer_forward, parameter_word_identity

PHASE = 'scorer1_baseline_qualification'


def run(protocol_path, expected_parent):
    p, c, protocol_sha = load_approved(protocol_path, PHASE)
    limits = c['resources']
    required = {'CPU_seconds': 45, 'wall_seconds': 75, 'AS_bytes': 4 * 1024**3,
                'RSS_bytes': 1024**3, 'output_bytes': 8 * 1024**2}
    if limits != required or c['compatibility_scale_eps32'] != 32:
        raise ValueError('SCORER1_FIXED_RESOURCE_OR_TOLERANCE_CONTRACT')
    if (c['row_count'] != 72 or c['PRICE_rows'] != 32 or c['ACT_protection_rows'] != 40
            or c['real_fit_calls'] != 0 or c['candidate_roster'] != []
            or c['historical480_activation_reads'] != 0):
        raise ValueError('SCORER1_BASELINE_SCOPE')
    resource.setrlimit(resource.RLIMIT_CPU, (45, 46))
    resource.setrlimit(resource.RLIMIT_AS, (limits['AS_bytes'], limits['AS_bytes']))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    if os.nice(0) < 15:
        os.nice(15 - os.nice(0))
    death = install(expected_parent)
    vfs = os.statvfs(Path(c['output_directory']).parent)
    if vfs.f_bavail * vfs.f_frsize < c['minimum_free_bytes']:
        raise ValueError('MINIMUM_FREE_SPACE')
    evidence = Evidence(c['output_directory'], limits['output_bytes'] - 512 * 1024)
    counts = {name: 0 for name in (
        'rows_started', 'rows_completed', 'scorer1_unmerged_started', 'scorer1_unmerged_completed',
        'scorer_GELU_started', 'scorer_GELU_completed', 'scorer3_unmerged_started', 'scorer3_unmerged_completed',
        'ACT_tail_started', 'ACT_tail_completed', 'original_saved_ACT_v2_decision_calls',
        'runtime_profile_hash_passes_started', 'runtime_profile_hash_passes_completed',
        'row_loaded_image_membership_checks', 'real_fit_calls', 'gradient_updates',
        'encoder_calls', 'native_owner_calls', 'new480_output_reads', 'candidate_artifacts_created')}
    started = time.monotonic()
    failure = None
    stage = 'IDENTITY_PRECHECK'
    rows = []
    bound = None
    before_words = None
    parameter_words_unchanged = None
    terminal_identity_recheck_completed = False
    evidence.json('WORKER_STARTED.json', {'event_key': c['event_key'], 'phase': PHASE,
        'protocol_sha256': protocol_sha, 'parent_death_guard': death,
        'already_exposed_rows': 72, 'CPU_only': True, 'counts': counts})
    try:
        verify_manifest(c['source_manifest_pin'])
        verify_manifest(c['input_manifest_pin'])
        base_plan = unique_json(read_pin(c['base_reconstruction_pin']['path'], c['base_reconstruction_pin']['sha256']))
        spec = unique_json(read_pin(c['runtime_spec_pin']['path'], c['runtime_spec_pin']['sha256']))
        counts['runtime_profile_hash_passes_started'] += 1
        profile = verify_runtime(c['numeric_profile_pin'])
        counts['runtime_profile_hash_passes_completed'] += 1
        stage = 'FRAMEWORK_IMPORT'
        import torch
        torch.set_num_threads(1)
        torch.set_num_interop_threads(1)
        stage = 'CPU_BOUNDARY_BEFORE_CONSTRUCTOR'
        counts['runtime_profile_hash_passes_started'] += 1
        cpu_runtime_boundary(evidence, 'CPU_STATE_BEFORE_CONSTRUCTOR.json', torch, c['numeric_profile_pin'])
        counts['runtime_profile_hash_passes_completed'] += 1
        rng_before = sha(torch.get_rng_state().numpy().tobytes())
        torch.random.default_generator.manual_seed(2026122010)
        rng_seeded = sha(torch.get_rng_state().numpy().tobytes())
        stage = 'ORIGINAL_CONSTRUCTOR_AND_WEIGHT_RESTORATION'
        ct = time.monotonic()
        cc = time.process_time()
        bound = load_bound_context(spec)
        ctx = bound['context']
        restore_all_factors(ctx, bound['original_adapter'])
        gelu, gelu_identity = bind_original_gelu(bound['common'], spec['common_source']['sha256'])
        tail, tail_sha = compile_original_act_tail(bound['common'], spec['common_source']['sha256'])
        receiver = bind_act_receiver(ctx, bound['act0']['act_head.0.weight'], bound['act0']['act_head.0.bias'])
        before_words = parameter_word_identity(ctx)
        for layer, item in base_plan['layers'].items():
            if before_words[layer + '.base.weight'] != item['reconstructed_base']:
                raise ValueError('FULL_BASE_RECONSTRUCTION_WORDS')
            if before_words[layer + '.base.bias'] != item['bias']:
                raise ValueError('FULL_BASE_BIAS_WORDS')
        for layer, wrapper in ctx['adapters'].items():
            for factor in ('A', 'B'):
                name = 'model.' + layer + '.' + factor
                if raw_f32(getattr(wrapper, factor)) != bound['original_adapter'].tensors[name].raw:
                    raise ValueError('ACTUAL_NOOP_FACTOR_WORDS')
            if wrapper.training or any(x.requires_grad for x in wrapper.parameters()):
                raise ValueError('NOOP_EVAL_FROZEN_PARAMETERS')
        evidence.json('CONSTRUCTOR_ACCOUNTING.json', {
            'CPU_default_generator_seed': 2026122010, 'manual_seed_calls': 1,
            'before_seed_sha256': rng_before, 'after_seed_sha256': rng_seeded,
            'after_constructor_sha256': sha(torch.get_rng_state().numpy().tobytes()),
            'dynamic_native_rng_operator_counts_observed': False, 'CPU_rng_operator_counts': None,
            'diagnostic_torch_profiler_initialized': False,
            'nn_Linear_base_instances': len(ctx['adapters']),
            'local_torch_Generator_seeds_from_pinned_source': [20261007, 20261008, 2026100801],
            'random_initializers_overwritten_before_forward': True,
            'full_original_base_reconstruction_checked': True,
            'encoder_or_full_model_constructed': False,
            'CPU_seconds': time.process_time() - cc, 'wall_seconds': time.monotonic() - ct})
        evidence.json('PARAMETER_WORD_IDENTITIES_BEFORE.json', before_words)
        evidence.json('ORIGINAL_GRAPH_IDENTITY.json', {'scorer_GELU': gelu_identity,
            'ACT_tail_AST_sha256': tail_sha, 'context_evidence': ctx['evidence'],
            'scorer1_and_scorer3_execution': 'ORIGINAL_UNMERGED_RowLoRALinear.forward',
            'saved_scorer1_input_scope': 'Original scorer LayerNorm output; encoder and LayerNorm are not rerun.'})
        stage = 'CPU_BOUNDARY_BEFORE_FIRST_HEAD'
        evidence.json('MAPPED_IMAGES_AFTER_CONSTRUCTOR.json', verify_loaded_image_membership(profile))
        counts['runtime_profile_hash_passes_started'] += 1
        cpu_runtime_boundary(evidence, 'CPU_STATE_AFTER_CONSTRUCTOR_BEFORE_HEAD.json', torch, c['numeric_profile_pin'])
        counts['runtime_profile_hash_passes_completed'] += 1
        stage = 'NOOP_OLD72_HEAD_REPLAY'
        for i, original in enumerate(bound['old72']['rows']):
            counts['rows_started'] += 1
            observed = original_scorer_forward(ctx, gelu, original['tensors']['scorer1_input'], counts)
            saved = {}
            for name, raw in observed.items():
                saved[name] = evidence.write('rows/' + f'{i:03d}_' + name + '.f32le', raw)
            hidden_gate = logit_drift(original['tensors']['scorer3_input'], observed['scorer3_input'], 7 * 768, scale=32.)
            price_gate = logit_drift(original['tensors']['price_logits'], observed['price_logits'], 7, scale=32.)
            decision = price_argmax_stability(original['tensors']['price_logits'], observed['price_logits'])
            item = {'index': i, 'kind': original['metadata']['kind'], 'output_artifacts': saved,
                    'scorer3_input_compatibility': hidden_gate, 'raw_PRICE_compatibility': price_gate,
                    'raw_PRICE_argmax': decision,
                    'passed': hidden_gate['within_declared_residual'] and price_gate['within_declared_residual'] and decision['argmax_equal']}
            if i >= 32:
                counts['ACT_tail_started'] += 1
                act = replay_act_tail(ctx, tail, receiver, original['tensors']['act_input'], observed['price_logits'])
                counts['ACT_tail_completed'] += 1
                item['ACT_output_artifact'] = evidence.write('rows/' + f'{i:03d}_action_logits.f32le', act['action_logits'])
                act_gate = logit_drift(original['tensors']['action_logits'], act['action_logits'], 2, scale=32.)
                with torch.no_grad():
                    old_decision = ctx['modules']['resident_action_v2_research'].v2_action_inference(
                        ctx['tensor'](original['tensors']['action_logits'], (1, 2)), ctx['profile'])
                counts['original_saved_ACT_v2_decision_calls'] += 1
                signal_equal = old_decision['recommendations'] == act['decisions']['recommendations']
                item.update(ACT_compatibility=act_gate, ACT_research_signal_equal=signal_equal)
                item['passed'] = item['passed'] and act_gate['within_declared_residual'] and signal_equal
            evidence.json('rows/' + f'{i:03d}_compatibility.json', item)
            rows.append(item)
            counts['rows_completed'] += 1
            verify_loaded_image_membership(profile)
            counts['row_loaded_image_membership_checks'] += 1
        stage = 'CPU_BOUNDARY_AFTER_HEADS'
        counts['runtime_profile_hash_passes_started'] += 1
        cpu_runtime_boundary(evidence, 'CPU_STATE_AFTER_HEADS.json', torch, c['numeric_profile_pin'])
        counts['runtime_profile_hash_passes_completed'] += 1
        after_words = parameter_word_identity(ctx)
        evidence.json('PARAMETER_WORD_IDENTITIES_AFTER.json', after_words)
        parameter_words_unchanged = before_words == after_words
        if not parameter_words_unchanged:
            raise ValueError('NOOP_PARAMETER_WORDS_CHANGED')
        stage = 'TERMINAL_IDENTITY_RECHECK'
        verify_manifest(c['source_manifest_pin'])
        verify_manifest(c['input_manifest_pin'])
        read_pin(c['base_reconstruction_pin']['path'], c['base_reconstruction_pin']['sha256'])
        read_pin(c['runtime_spec_pin']['path'], c['runtime_spec_pin']['sha256'])
        if sha(read_stable(protocol_path)) != protocol_sha:
            raise ValueError('PROTOCOL_CHANGED')
        terminal_identity_recheck_completed = True
        stage = 'NOOP_COMPATIBILITY_GATE'
        if len(rows) != 72 or not all(x['passed'] for x in rows):
            raise ValueError('NOOP_CAPTURE_COMPATIBILITY_FAILED_NO_THRESHOLD_RETRY')
    except Exception as exc:
        failure = {'stage': stage, 'type': type(exc).__name__, 'message': str(exc)}
    result = {'schema': 'wsp.price.scorer1.NOOP_baseline_qualification.v1',
        'status': 'SCORER1_BASELINE_COMPATIBILITY_PASSED' if failure is None else 'FAILED_NO_RETRY',
        'event_key': c['event_key'], 'phase': PHASE, 'protocol_sha256': protocol_sha,
        'failure': failure, 'counts': counts, 'rows': rows,
        'all_72_compatibility_passed': len(rows) == 72 and all(x['passed'] for x in rows),
        'in_memory_parameter_words_unchanged': parameter_words_unchanged,
        'terminal_identity_recheck_completed': terminal_identity_recheck_completed,
        'real_fit_calls': 0, 'encoder_calls': 0, 'native_owner_calls': 0,
        'new480_output_reads': 0, 'calibration_evaluations': 0,
        'raw_classification_or_trading_quality_admission': False,
        'qualification_scope': 'Saved-input CPU NOOP compatibility of original scorer1/GELU/scorer3 and old40 ACT tail. No fresh generalization or edit quality claim.',
        'word_parity_with_original_ROCm_claimed': False,
        'tolerance_policy': '32 * 2^-23 * max(1, abs(saved_F32_word)); empirical, fixed before execution',
        'worker_wall_until_final_receipts': time.monotonic() - started,
        'worker_CPU_total_sample': time.process_time(),
        'worker_peak_RSS_ru_maxrss_bytes': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
        'incomplete_internal_calls_not_assumed_complete': True,
        'quality_admission': False}
    evidence.json('RESULT.json', result)
    evidence.finish()
    print(json.dumps({'status': result['status'], 'counts': counts, 'failure': failure}))
    return 0 if failure is None else 1


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--protocol', required=True)
    ap.add_argument('--expected-parent', type=int, required=True)
    args = ap.parse_args()
    sys.exit(run(args.protocol, args.expected_parent))
