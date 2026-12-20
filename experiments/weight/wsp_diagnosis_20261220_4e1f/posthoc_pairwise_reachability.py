#!/usr/bin/env python3
"""Posthoc pair-order reachability on the 40 already exposed ACT labels.

The real-arithmetic certificate covers every first-64-column 2x64 effective
head in the parent-centered Frobenius ball, hence also the rank-one subset.
F32 error allowances are empirical on stored arms, not uniform certificates.
"""
import argparse, hashlib, json, math, time
from pathlib import Path
import numpy as np
from action_head_diagnostic import load, fwd, effective, parse_safetensors


def auc(d):
    return float(np.mean((d > 0).astype(float) + .5 * (d == 0)))


def run(packed, candidate_dir):
    started = time.perf_counter()
    data, H, captured, W, P, b, raw, header, tensors, offset = load(packed)
    rows = np.array([i for i, row in enumerate(data['rows']) if row['kind'] == 'ACT'])
    y = np.array([bool(row['parent_correct']) for row in data['rows']])
    pos, neg = rows[y[rows]], rows[~y[rows]]
    assert len(pos) == len(neg) == 20
    hf = H.astype(np.float64)
    parent_real = hf @ P.astype(np.float64).T + b.astype(np.float64)
    parent_margin = parent_real[:, 0] - parent_real[:, 1]
    parent_f32 = fwd(H, W, b, np.zeros((1, 64), np.float32), np.zeros((2, 1), np.float32))
    radius = .005 * np.linalg.norm(P.astype(np.float64))
    diffs = hf[pos, None, :64] - hf[neg, :64][None, :, :]
    bound = math.sqrt(2) * radius * np.linalg.norm(diffs, axis=2)
    d = parent_margin[pos, None] - parent_margin[neg][None, :]
    low, high = d - bound, d + bound
    impossible_wrong = (d < 0) & (high < 0)
    guaranteed_right = low > 0

    def pair_d(logits):
        m = logits[:, 0].astype(np.float64) - logits[:, 1].astype(np.float64)
        return m[pos, None] - m[neg][None, :]

    # Includes split-linear vs merged effective-head storage-roundoff effects.
    observations = []
    parent_error = float(np.max(np.abs((parent_f32[:, 0].astype(float) - parent_f32[:, 1].astype(float)) - parent_margin)))
    max_margin_error = parent_error
    paths = sorted(p for p in Path(candidate_dir).glob('*.safetensors') if '.rollback.' not in p.name)
    cases = [('baseline_latest', raw)] + [(p.stem, p.read_bytes()) for p in paths]
    for name, blob in cases:
        _, tensor, _ = parse_safetensors(blob)
        A, B = tensor['model.act_head.2.A'], tensor['model.act_head.2.B']
        logits = fwd(H, W, b, A, B)
        E = effective(W, A, B)
        ideal_logits = hf @ E.astype(float).T + b.astype(float)
        error = float(np.max(np.abs((logits[:, 0].astype(float) - logits[:, 1].astype(float)) - (ideal_logits[:, 0] - ideal_logits[:, 1]))))
        max_margin_error = max(max_margin_error, error)
        delta_norm = float(np.linalg.norm(E.astype(float) - P.astype(float)))
        assert delta_norm <= radius + 1e-10
        observations.append({'name': name, 'adapter_sha256': hashlib.sha256(blob).hexdigest(), 'F32_AUC': auc(pair_d(logits)),
                             'effective_head_F64_AUC': auc(pair_d(ideal_logits)), 'max_abs_F32_margin_error': error,
                             'effective_head_norm': delta_norm})
    # Deliberately enlarged descriptive sensitivity; not a universal F32 bound.
    empirical_pair_buffer = max(.01, 20 * max_margin_error)
    high_empirical = high + empirical_pair_buffer
    report = {
        'schema': 'wsp.actual-act-pairwise-reachability.v1',
        'status': 'POSTHOC_RETROSPECTIVE_DIAGNOSTIC_ONLY',
        'input_sha256': hashlib.sha256(packed).hexdigest(),
        'all_labels_previously_exposed': True, 'fresh_holdout_rows': 0,
        'new_labels': 0, 'new_model_forwards': 0, 'weight_fitting_calls': 0,
        'positive_rows': len(pos), 'negative_rows': len(neg), 'pairs': int(d.size),
        'label_definition': 'ACT positive = parent_correct, not seven-class target_class',
        'parent_centered_Frobenius_radius': float(radius), 'editable_columns': 64,
        'formula': '|delta(m_positive-m_negative)| <= sqrt(2)*radius*norm(h_positive[:64]-h_negative[:64])',
        'certificate_scope': 'Ideal real arithmetic for all 2x64 effective-head edits in the per-layer ball; a superset of the rank-one policy. Pairwise maxima need not be jointly attainable. No global admission claim.',
        'parent_AUC_real': auc(d), 'parent_AUC_F32': auc(pair_d(parent_f32)),
        'captured_latest_AUC_F32': auc(pair_d(captured)),
        'parent_wrong_pairs': int((d < 0).sum()), 'parent_tied_pairs': int((d == 0).sum()),
        'parent_correct_pairs': int((d > 0).sum()),
        'ideal_unflippable_wrong_pairs': int(impossible_wrong.sum()),
        'ideal_guaranteed_correct_pairs': int(guaranteed_right.sum()),
        'ideal_optimistic_AUC_upper_bound': auc(high),
        'ideal_AUC_lower_bound': auc(low),
        'pair_difference_range': [float(d.min()), float(d.max())],
        'pair_shift_bound_range': [float(bound.min()), float(bound.max())],
        'closest_unflippable_wrong_to_zero_after_best_edit': float(high[impossible_wrong].max()) if impossible_wrong.any() else None,
        'F32': {
            'uniform_certificate_claimed': False,
            'reason': 'Finite measured arms do not certify every allowed factorization, accumulation kernel, or possible cancellation.',
            'parent_max_abs_margin_error': parent_error,
            'observed_max_abs_margin_error_across_parent_and_31_stored_arms': max_margin_error,
            'diagnostic_pair_buffer': empirical_pair_buffer,
            'buffer_rule': 'max(0.01, 20 * observed single-row margin error); posthoc descriptive sensitivity only',
            'wrong_pairs_remaining_unflippable_after_empirical_buffer': int(((d < 0) & (high_empirical < 0)).sum()),
            'optimistic_AUC_upper_with_empirical_buffer': auc(high_empirical),
            'observed_stored_arms': observations,
        },
        'calibration_invariance': 'A common bias shift and any strictly positive temperature scaling preserve pair ordering. The beta=0 infinite-temperature limit collapses all margins to ties and AUC=0.5; it creates no discrimination.',
        'per_pair': [{'positive_row': int(pos[i]), 'negative_row': int(neg[j]), 'parent_difference': float(d[i, j]),
                      'maximum_difference_shift': float(bound[i, j]), 'lowest_possible_difference': float(low[i, j]),
                      'highest_possible_difference': float(high[i, j]), 'unflippable_wrong_ideal': bool(impossible_wrong[i, j])}
                     for i in range(len(pos)) for j in range(len(neg))],
        'elapsed_seconds': time.perf_counter() - started,
    }
    return report


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--inputs', required=True)
    ap.add_argument('--candidate-dir', required=True)
    ap.add_argument('--output', required=True)
    args = ap.parse_args()
    result = run(Path(args.inputs).read_bytes(), args.candidate_dir)
    Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k not in ('per_pair', 'F32')}, ensure_ascii=False, indent=2))
    print(json.dumps({k: v for k, v in result['F32'].items() if k != 'observed_stored_arms'}, ensure_ascii=False, indent=2))
