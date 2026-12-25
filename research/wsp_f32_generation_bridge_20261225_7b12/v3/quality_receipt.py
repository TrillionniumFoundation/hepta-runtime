# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Consume the one frozen original-ROCm report, without rescoring a model.

This module is part of the trusted controller's pinned source closure. A caller
cannot replace that authority with a hash string or a true boolean. The two
actual study candidates both fail the unchanged behavior gate. This revision
does not authorize any positive model publication.
"""
import json
import hashlib
import struct
from snapshot_contract import Snapshot, need, pin
from fresh_head_loader import BUFFER_WORDS

REPORT = {'bytes': 54687,
          'sha256': '59e13b2995d7310b5abe40e4718b5314627644d147c917d9df33f87c526ced2d'}
SOURCE_FREEZE = {'bytes': 1301,
    'sha256': 'f6c1fad16ca8f8645dd70586a2fd143a6e1ba3eb2f05c79166985547cd7cf699'}
QUALITY_SOURCE = '668b1f74562cb52eea3a88e4e122c892cd0e9c2b7684add0de38942c93d24e1e'
QUALITY_CONFIG = '779d08e16ec57cd8027ade5d5a23d79df3c9a7a5e170d0630c351628b197f720'
QUALITY_ENVIRONMENT = {'bytes': 555,
    'sha256': '52937e5ba2be5fab7892a8182e40117469576469662b6ebaed082c23123215b9'}
QUALITY_NUMERIC = {
    'Python': '3.14.4 (main, Aug 20 2026, 10:41:58) [GCC 15.2.0]',
    'Torch': '2.13.0+rocm7.14.0',
    'Torch_git_version': '4be323cffdd92aeb272b15958ebafe9a5e6c6a33',
    'HIP': '7.14.60850', 'threads': 1, 'interop_threads': 1,
    'float32_matmul_precision': 'highest', 'matmul_allow_tf32': False,
    'grad_enabled': False, 'autocast_cpu': False, 'autocast_cuda': False,
    'device_architecture': 'gfx1150'}
CURRENT = {'bytes': 9988,
    'sha256': '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'}
BUDGET_ANCHOR = {'bytes': 9572,
    'sha256': '52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73'}
CANDIDATES = {
    'original_cap': 'd2487fae0964e310679f22e33a71f9a48f2fb888e38a2526a4203220ea23b119',
    'research_cap': '0a07b3305b10009123e802821fc6997b7294dccd7142879b305897691352462a'}


def _pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, 'duplicate scientific report key')
        result[key] = value
    return result


def _constant(value):
    raise ValueError('nonfinite scientific report constant')


def derive_quality(report_raw, parent, candidate, profile):
    need(type(report_raw) is bytes and pin(report_raw) == REPORT,
         'only the complete original frozen quality receipt is admitted')
    need(type(parent) is Snapshot and pin(parent.raw) == CURRENT
         and type(candidate) is Snapshot and len(candidate.raw) == 9988,
         'complete original current/candidate identities required')
    need(profile['budget_anchor_snapshot'] == BUDGET_ANCHOR,
         'budget reference is distinct from the current transaction parent')
    need(profile['numeric'] == QUALITY_NUMERIC,
         'loader and the separately retained original quality environment differ')
    names = [name for name, sha in CANDIDATES.items() if sha == pin(candidate.raw)['sha256']]
    need(len(names) == 1, 'candidate is outside the frozen two-state study')
    name = names[0]
    report = json.loads(report_raw, object_pairs_hook=_pairs, parse_constant=_constant)
    need(report['schema'] == 'original72-matched-two-unique-states-quality-v1'
         and report['complete'] is True and report['status'] == 'BOUNDED_QUALITY_MENU_COMPLETE'
         and report['source_sha256'] == QUALITY_SOURCE
         and report['configuration_sha256'] == QUALITY_CONFIG
         and report['attempted_head_calls'] == report['completed_head_calls'] == 144
         and [item['name'] for item in report['arms']] == list(CANDIDATES)
         and report['automatic_promotion'] is False,
         'original complete 144-call/source/configuration evidence differs')
    need(report['original_source_sha256'] == profile['original_source_sha256']
         and report['extracted_AST_sha256'] == profile['extracted_AST_sha256'],
         'scientific report and loader source/AST differ')
    arm = next(item for item in report['arms'] if item['name'] == name)
    need(arm['complete'] is True and arm['adapter_sha256'] == CANDIDATES[name]
         and arm['attempted_head_calls'] == arm['completed_head_calls'] == 72
         and len(arm['rows']) == 72 and [r['index'] for r in arm['rows']] == list(range(72))
         and arm['production_promotion'] is False,
         'original complete candidate evidence differs')
    need(arm['support'] == {'allowed_key': 'model.scorer.3.A',
        'allowed_absolute_byte_interval': [6912, 9984], 'other_container_bytes_exact': True},
        'original complete-container support differs')
    before = arm['state_before']
    need(before == arm['state_after'] and len(before) == 21
         and arm['all_21_state_tensors_unchanged_during_evaluation'] is True,
         'complete 14-parameter/4-mask/3-reference scientific identity differs')
    paths = {'model.scorer.1.A': 'scorer.0.A', 'model.scorer.1.B': 'scorer.0.B',
             'model.scorer.3.A': 'scorer.2.A', 'model.scorer.3.B': 'scorer.2.B',
             'model.act_head.2.A': 'act_head.2.A', 'model.act_head.2.B': 'act_head.2.B'}
    for span in candidate.tensors:
        need(before[paths[span.name]] == {'shape': list(span.shape), 'dtype': 'torch.float32',
                                        'sha256': span.sha256}, 'evaluated factor differs: ' + span.name)
    for key, expected in profile['base_parameters'].items():
        need(before[key] == expected, 'evaluated immutable base differs: ' + key)
    for key, expected in profile['reference_effective'].items():
        need(before['parent_effective/' + key] == expected, 'evaluated budget anchor differs: ' + key)
    for key, words in BUFFER_WORDS.items():
        raw = struct.pack('<' + 'q' * len(words), *words)
        need(before['buffer/' + key] == {'shape': [len(words)], 'dtype': 'torch.int64',
             'sha256': hashlib.sha256(raw).hexdigest()}, 'evaluated mask differs: ' + key)
    metrics = arm['metrics']
    for key, maximum in [('PRICE32_old_correct', 32), ('PRICE32_new_correct', 32),
        ('PRICE32_breaks', 32), ('protected40_PRICE_winner_changes', 40),
        ('protected40_ACT_winner_changes', 40)]:
        need(type(metrics[key]) is int and 0 <= metrics[key] <= maximum,
             'typed finite development count required')
    behavior = (metrics['PRICE32_new_correct'] > metrics['PRICE32_old_correct']
        and metrics['PRICE32_breaks'] == metrics['protected40_PRICE_winner_changes']
        == metrics['protected40_ACT_winner_changes'] == 0)
    need(metrics['development_behavior_gate_passed'] is behavior,
         'stored behavior verdict is inconsistent with the fixed count rule')
    norm = arm['norm_domains']
    fields = ('actual_F32_physical_ball', 'unmerged_real_physical_ball',
              'actual_F32_matches_simulated_RNE', 'original_machine_profile_passed',
              'exact_original_all_layer_cap')
    need(all(type(norm[key]) is bool for key in fields), 'typed original numerical-domain verdicts required')
    numerical = all(norm[key] for key in fields[:3])
    need(arm['numerical_domain_qualified'] is numerical
         and arm['original_norm_report_before'] == arm['original_norm_report_after']
         and arm['same_norm_report_before_after'] is True,
         'original numerical-domain receipt differs')
    decision = (name == 'original_cap' and numerical and norm['original_machine_profile_passed']
                and norm['exact_original_all_layer_cap'] and behavior)
    need(arm['original_cap_development_candidate_passed'] is decision
         and decision is False, 'this frozen actual-study revision admits rejection only')
    return {'schema': 'hepta.pocket-six-f32-frozen-quality.v1',
        'scope': 'isolated-original-head-six-factor-development-only',
        'parent': dict(CURRENT), 'candidate': pin(candidate.raw), 'budget_anchor': dict(BUDGET_ANCHOR),
        'evidence': dict(REPORT), 'numeric_evidence': dict(QUALITY_ENVIRONMENT),
        'source_closure_sha256': SOURCE_FREEZE['sha256'],
        'preverified_decision': decision,
        'authority': 'trusted-controller-frozen-original-scientific-evidence',
        'production_authority': False}
