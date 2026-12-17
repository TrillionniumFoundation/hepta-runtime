"""One frozen actual-m1 HIA/budget demonstration, with explicitly fixture artifacts.

The native Rust artifact protocol is NOT executed by this demo. Its purpose is
to exercise the real recovered HIA bytes and real serialized-model budget
callback through the durable coordinator while native MCP availability is a
separate prerequisite. No quality data is read and no candidate is admitted.
"""

import argparse
import json
from pathlib import Path

import transaction as T
from native_backend import canonical, digest, read_regular, require, worker_environment
from qualify import FixtureBackend

SOURCE = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
CANDIDATE = 'b108884bf1d49f80108be2beb8125babba8a38221735f2cf22a723e7d2bf625b'
PROFILE = '0af025e69780a9ea50f2d25ee89379b365d92d20c8c02f974c1c43cf6f43eec8'
CAPTURE = '361291dda18c9b59bed89e774ddf8a751486401ea9d71212d9e5aac90287ed8f'
SNAPSHOT = '50ec76539118f5e666b58d4387616c8a85261660a396d06ee915b8a3e153254e'


def run(source_path, candidate_path, capture_path, snapshot_path, runtime_root, private_root):
    private_root = Path(private_root)
    private_root.mkdir(mode=0o700)
    source = read_regular(Path(source_path), 9988)
    candidate = read_regular(Path(candidate_path), 9988)
    require(digest(source) == SOURCE and digest(candidate) == CANDIDATE, 'fixed actual m1 identities differ')
    # Preserve the original files; the fixture artifact source is an explicitly
    # private exact copy. Its source SHA is checked again by the coordinator.
    native_source = private_root / 'source.safetensors'
    native_source.write_bytes(source)
    native_source.chmod(0o600)
    backend = FixtureBackend(private_root)
    inputs = {'profile_capture': read_regular(Path(capture_path), 1 << 20),
              'profile_snapshot': read_regular(Path(snapshot_path), 16 << 20)}
    require(digest(inputs['profile_capture']) == CAPTURE and digest(inputs['profile_snapshot']) == SNAPSHOT,
            'original actual configured-parent capture/snapshot identity differs')
    validator = (T.HERE / 'gated_validator.py').read_bytes()
    model_validator = (T.HERE / 'hepta_m1_budget_validator.py').read_bytes()
    budget = {'kind': 'actual-configured-parent-effective-f32-v1',
              'layers': ['scorer.1', 'scorer.3', 'act_head.2'], 'norm_scale_power': 298,
              'layer_denominator': 200, 'global_denominator': 400, 'maximum_changed_words': 768}
    trust = {'schema': 'hepta.wsp21.agent-preview-trust.v1', 'source_sha256': SOURCE,
             'parameter_profile_sha256': PROFILE, 'validator_sha256': digest(validator),
             'input_identities': {name: {'sha256': digest(body), 'maximum_bytes': len(body)} for name, body in inputs.items()},
             'allowed_selection': {'model.scorer.3.A': list(range(768))}, 'budget': budget,
             'goal': {'mode': 'unavailable', 'reason': 'No approved end-to-end quality dataset is part of this budget integration.'},
             'validation_scope': 'Actual serialized m1, three configured-parent effective F32 matrices; no model forward or quality claim.'}
    trust_body = canonical(trust)
    plan = {'schema': 'hepta.wsp21.agent-preview-plan.v1', 'trust_sha256': digest(trust_body),
            'candidate_sha256': CANDIDATE, 'selection': {'model.scorer.3.A': list(range(768))},
            **{name: trust[name] for name in ('source_sha256', 'parameter_profile_sha256', 'validator_sha256',
                                             'input_identities', 'budget', 'goal')}}
    plan_body = canonical(plan)
    journal_root = private_root / 'transactions'
    approval = {'schema': T.SCHEMA + '.approval', 'evaluation_id': digest(b'wsp22 actual-m1 budget-only HIA integration v1'),
                'journal_root': str(journal_root), 'implementation_sha256': T.implementation(),
                'worker_environment': worker_environment(), 'backend_identity': backend.identity(),
                'native_source_path': str(native_source), 'validation_timeout_seconds': 120,
                'runner_sha256': digest(read_regular(Path(runtime_root) / 'examples/wsp21/agent_preview/runner.py', 1 << 20)),
                'source_sha256': SOURCE, 'candidate_sha256': CANDIDATE, 'trust_sha256': digest(trust_body),
                'plan_sha256': digest(plan_body), 'validator_sha256': digest(validator),
                'validator_dependencies': {'model_validator.py': digest(model_validator)}}
    approval_body = canonical(approval)
    # Concrete contract persisted before any HIA application or callback.
    (private_root / 'frozen_approval.json').write_bytes(approval_body)
    completion = T.Coordinator(journal_root, backend).start(
        approval_body, digest(approval_body), source=source, candidate=candidate,
        trust=trust_body, plan=plan_body, validator=validator, inputs=inputs,
        dependencies={'model_validator.py': model_validator}, runtime_root=runtime_root)
    transaction_dir = journal_root / approval['evaluation_id']
    audit = T.document((transaction_dir / 'validation_result.json').read_bytes())
    require(audit['budget_stage_called'] is True and audit['budget_stage']['passed'] is True,
            'actual m1 configured-parent budget did not pass')
    require(audit['quality_stage_called'] is False and audit['private_restored'] is True
            and audit['private_applications'] == audit['private_restorations'] == 1,
            'HIA restoration or quality isolation failed')
    require(not completion['candidate_admissible_for_offline_review'], 'budget-only candidate must remain rejected')
    require(read_regular(Path(source_path), 9988) == source and read_regular(Path(candidate_path), 9988) == candidate,
            'original snapshot changed')
    return {'schema': 'hepta.wsp22.actual-m1-budget-hia-demo.v1', 'passed': True,
            'source_sha256': SOURCE, 'candidate_sha256': CANDIDATE,
            'input_sha256': {name: digest(body) for name, body in inputs.items()},
            'approval_sha256': digest(approval_body), 'model_validator_sha256': digest(model_validator),
            'demo_source_sha256': digest(Path(__file__).read_bytes()),
            'implementation_sha256': T.implementation(), 'completion': completion, 'audit': audit,
            'native_artifact_executed': False, 'artifact_backend': 'explicit qualification fixture',
            'hia_kernel_executed': True, 'actual_budget_measured': True,
            'model_forward_executed': False, 'model_quality_evaluated': False,
            'production_admitted': False,
            'scope': 'One actual HIA private application/recovery and full actual-parent budget; Rust native artifact execution remains separate.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'candidate', 'capture', 'snapshot', 'runtime', 'private-root', 'output'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--acknowledge-fixture-artifacts', action='store_true', required=True)
    args = parser.parse_args()
    result = run(args.source, args.candidate, args.capture, args.snapshot, args.runtime, args.private_root)
    Path(args.output).write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
    print(json.dumps({'passed': True, 'hia_kernel_executed': True, 'native_artifact_executed': False,
                      'quality_evaluated': False, 'output': args.output}))
