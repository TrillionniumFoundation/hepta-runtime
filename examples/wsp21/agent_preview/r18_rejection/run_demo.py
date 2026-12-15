"""One actual R18 HIA apply/head-forward/necessary-budget-reject/recover demo."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from ..runner import PROFILE_SHA, SOURCE_SHA, run
from . import validator

ROOT = Path(__file__).resolve().parent
CANDIDATE = 'e877c10853c07dd75aaa77b904c0ea2dc5a820ae6451aafaa29654dfba8c4dc4'


def digest(body):
    return sha256(body).hexdigest()


def encode(value):
    return (json.dumps(value, indent=2, allow_nan=False) + '\n').encode()


def require(value, message):
    if not value:
        raise ValueError(message)


def main(args):
    for name in ('plan.json', 'trust.json', 'actual_audit.json'):
        require(not (ROOT / name).exists(), 'actual demo already materialized: ' + name)
    inputs = {'parent': args.parent, 'training_snapshot': args.snapshot, 'activation_audit': args.activation_audit}
    expected = {'parent': validator.PARENT, 'training_snapshot': validator.SNAPSHOT, 'activation_audit': validator.AUDIT}
    for name, path in inputs.items():
        require(digest(path.read_bytes()) == expected[name], 'input identity differs: ' + name)
    require(digest(args.source.read_bytes()) == SOURCE_SHA and digest(args.candidate.read_bytes()) == CANDIDATE, 'source/candidate differs')
    code = (ROOT / 'validator.py').read_bytes()
    trust = {'schema': 'hepta.wsp21.agent-preview-trust.v1', 'source_sha256': SOURCE_SHA,
             'parameter_profile_sha256': PROFILE_SHA, 'validator_sha256': digest(code),
             'input_identities': {name: {'sha256': expected[name], 'maximum_bytes': 1 << 20} for name in inputs},
             'allowed_selection': {'model.scorer.3.A': list(range(768))},
             'budget': {'kind': 'configured_parent_effective_f32', 'layers': ['scorer.1', 'scorer.3', 'act_head.2'],
                        'norm_scale_power': 298, 'layer_denominator': 200, 'global_denominator': 400, 'maximum_changed_words': 768},
             'goal': {'mode': 'unavailable', 'reason': 'Necessary output-layer rejection only; no full-global norm or quality evaluation is claimed.'},
             'validation_scope': 'Actual existing R18 direct_m4_r128; necessary output layer rejection only; not the pending actual-budget m=1 candidate.'}
    trust_bytes = encode(trust)
    plan = {'schema': 'hepta.wsp21.agent-preview-plan.v1', 'trust_sha256': digest(trust_bytes),
            'source_sha256': SOURCE_SHA, 'candidate_sha256': CANDIDATE,
            'parameter_profile_sha256': PROFILE_SHA, 'validator_sha256': digest(code),
            'input_identities': trust['input_identities'], 'selection': trust['allowed_selection'],
            'budget': trust['budget'], 'goal': trust['goal']}
    plan_bytes = encode(plan)
    for name, body in (('trust.json', trust_bytes), ('plan.json', plan_bytes)):
        with (ROOT / name).open('xb') as output:
            output.write(body)
    audit = run(plan_bytes, trust_bytes, digest(trust_bytes), runtime=args.runtime, source_path=args.source,
                candidate_path=args.candidate, validator_path=ROOT / 'validator.py', input_paths=inputs)
    checks = {'necessary_rejection_observed': audit.get('decision_scope') == 'necessary_constraint_rejection',
              'output_layer_failed': audit.get('layer_budget_pass') == {'scorer.3': False},
              'no_global_or_quality_claim': audit.get('global_budget_pass') is None and audit.get('goal_pass') is None,
              'no_proposal': audit['candidate_admissible'] is False and audit['proposed'] is False,
              'one_application_and_restore': audit.get('private_applications') == audit.get('private_restorations') == 1,
              'source_restored_and_unchanged': audit.get('private_restored') is True and audit.get('source_file_unchanged') is True,
              'no_runtime_error': 'error_type' not in audit,
              'references_unchanged': all(digest(path.read_bytes()) == expected[name] for name, path in inputs.items())}
    audit['demo_checks'] = checks
    audit['demo_passed'] = all(checks.values())
    audit['run_demo_sha256'] = digest(Path(__file__).read_bytes())
    with (ROOT / 'actual_audit.json').open('xb') as output:
        output.write(encode(audit))
    print(json.dumps({'demo_passed': audit['demo_passed'], 'candidate_admissible': audit['candidate_admissible'],
                      'decision_scope': audit.get('decision_scope'), 'changed_words': audit.get('changed_words'),
                      'private_restored': audit.get('private_restored'),
                      'diagnostics': audit.get('validator_metrics', {}).get('diagnostics'), 'checks': checks}, indent=2))
    return 0 if audit['demo_passed'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name in ('runtime', 'source', 'candidate', 'parent', 'snapshot', 'activation-audit'):
        parser.add_argument('--' + name, type=Path, required=True)
    raise SystemExit(main(parser.parse_args()))
