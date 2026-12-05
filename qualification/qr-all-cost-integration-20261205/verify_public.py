"""Check the public source projection and anonymous numerical arithmetic only."""
from fractions import Fraction
import hashlib
import json
from pathlib import Path


def main():
    scope = Path(__file__).resolve().parent
    root = scope.parent.parent
    manifest = json.loads((scope / 'PUBLIC_FILES.json').read_text())
    checks = 0
    for item in manifest['files']:
        relative = Path(item['path'])
        assert not relative.is_absolute() and '..' not in relative.parts
        data = (root / relative).read_bytes()
        assert len(data) == item['bytes']
        assert hashlib.sha256(data).hexdigest() == item['sha256']
        checks += 3
    numerical = json.loads((scope / 'ANONYMOUS_NUMERICAL_CONTROLS.json').read_text())
    maximum = Fraction(0)
    for case in numerical['cases']:
        request = case['request']
        scale = Fraction(request['features'][0][0])
        penalty = Fraction(request['lambda'])
        assert penalty > 0
        assert request['features'] == [[float(scale), float(scale)]]
        assert request['targets'] == [[2 * float(scale)]]
        oracle = 2 * scale * scale / (2 * scale * scale + penalty)
        assert Fraction(case['exact_real_minimizer_each_coordinate']) == oracle
        errors = list(map(Fraction, case['observed_absolute_f64_errors']))
        assert len(errors) == 2 and all(0 <= error < Fraction(3, 10**16) for error in errors)
        maximum = max(maximum, *errors)
        assert case['observed_augmented_qr_fallback_outputs'] == 1
        assert case['observed_penalty_changed'] is False
        assert case['observed_gradient_steps'] == 0
        checks += 8
    refusal = numerical['explicit_radius_control']
    assert refusal['request']['max_update_l2_norm'] == 0.1
    assert refusal['unconstrained_fallback_bypassed_radius'] is False
    assert numerical['checkpoint_used'] is False
    assert numerical['task_quality_improvement_claimed'] is False
    checks += 4
    summary = json.loads((scope / 'VALIDATION_SUMMARY.json').read_text())
    assert summary['build']['prior_attempt_status'] == 'FAIL'
    assert summary['build']['successor_status'] == 'PASS'
    assert summary['build']['no_default_focused_tests'] == 111
    assert summary['build']['all_features_ridge_tests'] == 23
    assert summary['build']['all_features_external_mcp_tests'] == 2
    assert summary['qualification_scope']['production_deployment'] is False
    assert summary['qualification_scope']['incumbent_adoption'] is False
    assert summary['private_raw_evidence_bindings']['public_projection_is_not_full_private_science_reproduction'] is True
    checks += 8
    print(json.dumps({'status': 'PASS', 'checks': checks,
                      'maximum_recorded_numerical_error': str(maximum),
                      'model_calls': 0, 'rust_calls': 0,
                      'private_evidence_reverified': False}, sort_keys=True))


if __name__ == '__main__':
    main()
