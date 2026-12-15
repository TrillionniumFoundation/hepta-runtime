"""Pure-data plan -> approved validator -> private HIA recovery -> offline audit.

The trust document hash is supplied by the operator, outside the agent plan.
Approved Python validators are trusted code, not an OS sandbox or an AI assertion.
"""

from datetime import datetime, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import platform
import sys
import tempfile
from types import MappingProxyType, ModuleType
import uuid

import numpy as np

QUALIFICATION_SHA = '61a9ef828d355112b79a0709cb5cda1b2af95f4f97a505e831da331b37afd421'
SOURCE_SHA = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
PROFILE_SHA = '0af025e69780a9ea50f2d25ee89379b365d92d20c8c02f974c1c43cf6f43eec8'


def digest(body):
    return sha256(body).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def objects(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'duplicate document key')
        out[key] = value
    return out


def document(body):
    def bad_constant(value):
        raise ValueError('nonfinite JSON number: ' + value)
    out = json.loads(body, object_pairs_hook=objects, parse_constant=bad_constant)
    require(isinstance(out, dict), 'document must be an object')
    return out


def keys(value, names, optional=()):
    require(isinstance(value, dict) and set(names) <= set(value)
            and set(value) <= set(names) | set(optional), 'missing or unexpected fields')


def finite(value):
    require(type(value) in (int, float) and math.isfinite(value), 'metric must be a finite number')
    return value


def integer(value, minimum=0):
    require(type(value) is int and value >= minimum, 'invalid integer')
    return value


def freeze(value):
    if isinstance(value, dict):
        return MappingProxyType({k: freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(freeze(v) for v in value)
    return value


def bounded(path, limit):
    with Path(path).open('rb') as source:
        body = source.read(limit + 1)
    require(len(body) <= limit, 'input exceeds approved extent')
    return body


def runtime_snapshot(runtime):
    root = Path(runtime).resolve(strict=True) / 'examples/wsp21/tensor_preview'
    qb = (root / 'qualification.json').read_bytes()
    require(digest(qb) == QUALIFICATION_SHA, 'native qualification identity changed')
    q = document(qb)
    require(q['passed'] and len(q['cases']) == 13, 'native qualification did not pass')
    verified = {}
    for name, expected in q['artifacts_sha256'].items():
        body = (root / name).read_bytes()
        require(digest(body) == expected, 'native source/build identity changed: ' + name)
        verified[name] = body
    build = document(verified['target/build.json'])
    for name, field in (('target/f32.o', 'object_sha256'), ('target/f32.so', 'shared_sha256')):
        body = bounded(root / name, 4 << 20)
        require(digest(body) == build[field], 'qualified native binary identity changed: ' + name)
        verified[name] = body
    # Native.__init__ reads its ROOT again. Point ROOT at a complete private
    # snapshot, so a later rebuild cannot change what the qualified code loads.
    lease = tempfile.TemporaryDirectory(prefix='w21-qualified-runtime-')
    private_root = Path(lease.name)
    for name, body in verified.items():
        target = private_root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
        target.chmod(0o400)
    # Compile verified bytes into fresh namespaces, not the import cache.
    package_name = '_w21_private_' + uuid.uuid4().hex
    package = ModuleType(package_name)
    package.__path__ = [str(private_root)]
    sys.modules[package_name] = package
    names = [package_name]
    try:
        for short in ('native', 'preview'):
            name = package_name + '.' + short
            module = ModuleType(name)
            module.__file__ = str(private_root / (short + '.py'))
            module.__package__ = package_name
            sys.modules[name] = module
            names.append(name)
            exec(compile(verified[short + '.py'], module.__file__, 'exec'), module.__dict__)
        return module, names, q['artifacts_sha256'], lease
    except BaseException:
        for name in reversed(names):
            sys.modules.pop(name, None)
        lease.cleanup()
        raise


def validate_trust(trust):
    keys(trust, ('schema', 'source_sha256', 'parameter_profile_sha256', 'validator_sha256',
                 'input_identities', 'allowed_selection', 'budget', 'goal', 'validation_scope'))
    require(trust['schema'] == 'hepta.wsp21.agent-preview-trust.v1', 'trust schema')
    require(trust['source_sha256'] == SOURCE_SHA and trust['parameter_profile_sha256'] == PROFILE_SHA, 'source/profile not approved')
    keys(trust['budget'], ('kind', 'layers', 'norm_scale_power', 'layer_denominator', 'global_denominator', 'maximum_changed_words'))
    for field in ('layer_denominator', 'global_denominator'):
        integer(trust['budget'][field], 1)
    integer(trust['budget']['maximum_changed_words'])
    integer(trust['budget']['norm_scale_power'])
    require(isinstance(trust['budget']['kind'], str) and trust['budget']['kind'], 'budget kind missing')
    layers = trust['budget']['layers']
    require(isinstance(layers, list) and layers and all(isinstance(n, str) and n for n in layers)
            and len(set(layers)) == len(layers), 'budget layer identity')
    if trust['goal'].get('mode') == 'unavailable':
        keys(trust['goal'], ('mode', 'reason'))
        require(isinstance(trust['goal']['reason'], str) and trust['goal']['reason'], 'unavailable goal needs a reason')
    else:
        keys(trust['goal'], ('metric', 'dataset_sha256', 'count', 'direction', 'minimum_improvement', 'strict'))
        integer(trust['goal']['count'], 1)
        require(trust['goal']['direction'] in ('minimize', 'maximize') and type(trust['goal']['strict']) is bool, 'goal rule')
        require(finite(trust['goal']['minimum_improvement']) >= 0, 'goal improvement must be nonnegative')
        require(isinstance(trust['goal']['metric'], str) and trust['goal']['metric'], 'quality metric missing')
    require(isinstance(trust['validation_scope'], str) and trust['validation_scope'], 'validation scope missing')
    require(isinstance(trust['input_identities'], dict), 'input identities missing')
    for item in trust['input_identities'].values():
        keys(item, ('sha256', 'maximum_bytes'))
        integer(item['maximum_bytes'], 1)


def decide(receipt, trust, snapshot_sha, source_sha, identities):
    require(isinstance(receipt, dict), 'validator receipt must be an object')
    necessary = receipt.get('schema') == 'hepta.wsp21.agent-validator-necessary-rejection.v1'
    require(necessary or receipt.get('schema') == 'hepta.wsp21.agent-validator-receipt.v1', 'validator schema')
    required = ('schema', 'candidate_sha256', 'source_sha256', 'input_sha256', 'norms', 'norm_scale_power', 'budget_kind')
    keys(receipt, required if necessary else required + ('quality',), ('diagnostics',))
    require(receipt['candidate_sha256'] == snapshot_sha and receipt['source_sha256'] == source_sha,
            'validator did not bind the actual candidate/source snapshot')
    require(receipt['input_sha256'] == identities and receipt['budget_kind'] == trust['budget']['kind'], 'validator evidence identities differ')
    require(type(receipt['norm_scale_power']) is int
            and receipt['norm_scale_power'] == trust['budget']['norm_scale_power'], 'norm scale differs')
    require(isinstance(receipt['norms'], dict) and receipt['norms'], 'validator omitted norm evidence')
    actual_layers, required_layers = set(receipt['norms']), set(trust['budget']['layers'])
    require(actual_layers <= required_layers if necessary else actual_layers == required_layers,
            'validator norm layer identity differs')
    norms = {}
    for name, row in receipt['norms'].items():
        keys(row, ('parent_squared_scaled', 'delta_squared_scaled'))
        values = []
        for key in ('parent_squared_scaled', 'delta_squared_scaled'):
            value = row[key]
            require(isinstance(value, str) and value.isascii() and value.isdecimal()
                    and 0 < len(value) <= 2048, 'norm requires nonnegative exact integer strings')
            values.append(int(value))
        parent, delta = values
        require(parent > 0, 'zero parent norm')
        norms[name] = (parent, delta)
    budget = trust['budget']
    layer_pass = {name: budget['layer_denominator'] ** 2 * delta <= parent
                  for name, (parent, delta) in norms.items()}
    if necessary:
        require(not all(layer_pass.values()), 'partial evidence with no violated necessary constraint cannot decide')
        return {'decision_scope': 'necessary_constraint_rejection', 'layer_budget_pass': layer_pass,
                'global_budget_pass': None, 'goal_pass': None, 'improvement': None,
                'not_evaluated': ['full_global_norm', 'quality'], 'validator_metrics': receipt}, False
    require(trust['goal'].get('mode') != 'unavailable', 'quality validation unavailable; no candidate can be proposed')
    global_pass = (budget['global_denominator'] ** 2 * sum(v[1] for v in norms.values())
                   <= sum(v[0] for v in norms.values()))
    quality, goal = receipt['quality'], trust['goal']
    keys(quality, ('metric', 'dataset_sha256', 'count', 'baseline', 'candidate'))
    require(all(quality[k] == goal[k] for k in ('metric', 'dataset_sha256', 'count'))
            and type(quality['count']) is int, 'quality data/metric scope differs')
    baseline, candidate = finite(quality['baseline']), finite(quality['candidate'])
    improvement = baseline - candidate if goal['direction'] == 'minimize' else candidate - baseline
    finite(improvement)
    goal_pass = improvement > goal['minimum_improvement'] if goal['strict'] else improvement >= goal['minimum_improvement']
    return {'layer_budget_pass': layer_pass, 'global_budget_pass': global_pass,
            'goal_pass': goal_pass, 'improvement': improvement,
            'validator_metrics': receipt}, all(layer_pass.values()) and global_pass and goal_pass


def run(plan_bytes, trust_bytes, trusted_sha256, *, runtime, source_path, candidate_path,
        validator_path, input_paths):
    """Return an audit even on rejection; never deploy or write a checkpoint."""
    audit = {'schema': 'hepta.wsp21.agent-preview-audit.v1',
             'created_at_utc': datetime.now(timezone.utc).isoformat(),
             'plan_sha256': digest(plan_bytes), 'trust_sha256': digest(trust_bytes),
             'candidate_admissible': False, 'proposed': False, 'production_admitted': False,
             'deployment_performed': False, 'validator_called': False,
             'python': platform.python_version(), 'numpy': np.__version__,
             'execution': 'Host plan orchestration and approved Python validator over a qualified HIA parameter guard.'}
    source = preview = None
    module_names = []
    runtime_lease = None
    phase = 'preflight'
    try:
        require(digest(trust_bytes) == trusted_sha256, 'operator trust identity differs')
        trust, plan = document(trust_bytes), document(plan_bytes)
        validate_trust(trust)
        keys(plan, ('schema', 'trust_sha256', 'source_sha256', 'candidate_sha256', 'parameter_profile_sha256',
                    'validator_sha256', 'input_identities', 'selection', 'budget', 'goal'), ('claims',))
        require(plan['schema'] == 'hepta.wsp21.agent-preview-plan.v1' and plan['trust_sha256'] == trusted_sha256, 'plan trust identity differs')
        for key in ('source_sha256', 'parameter_profile_sha256', 'validator_sha256', 'input_identities', 'budget', 'goal'):
            require(plan[key] == trust[key], 'plan exceeds or changes the approved contract: ' + key)
        source, candidate = bounded(source_path, 9988), bounded(candidate_path, 9988)
        require(digest(source) == SOURCE_SHA and digest(candidate) == plan['candidate_sha256'], 'checkpoint identity differs')
        validator_bytes = bounded(validator_path, 1 << 20)
        require(digest(validator_bytes) == trust['validator_sha256'], 'validator code identity differs')
        require(set(input_paths) == set(trust['input_identities']), 'reference inputs differ')
        inputs, identities = {}, {}
        for name, item in trust['input_identities'].items():
            body = bounded(input_paths[name], item['maximum_bytes'])
            require(digest(body) == item['sha256'], 'reference input identity differs: ' + name)
            inputs[name], identities[name] = body, digest(body)
        module, module_names, native_sources, runtime_lease = runtime_snapshot(runtime)
        spec = module.profile()
        _, source_words = module.parse(source, spec)
        _, candidate_words = module.parse(candidate, spec)
        selected, selection = module.permissions(plan['selection'], spec)
        permitted, _ = module.permissions(trust['allowed_selection'], spec)
        require(not np.any((selected != 0) & (permitted == 0)), 'plan permission exceeds operator mask')
        changed = int(np.count_nonzero(source_words != candidate_words))
        require(changed <= trust['budget']['maximum_changed_words'], 'changed word budget exceeded')
        audit.update(source_sha256=SOURCE_SHA, candidate_sha256=digest(candidate),
                     validator_sha256=digest(validator_bytes), input_sha256=identities,
                     parameter_profile_sha256=PROFILE_SHA, native_qualification_sha256=QUALIFICATION_SHA,
                     native_sources=native_sources, changed_words=changed,
                     selection=selection, validation_scope=trust['validation_scope'],
                     agent_claims_used_for_decision=False)
        preview = module.Preview(source_path)
        context = freeze({'source_bytes': source, 'inputs': inputs, 'goal': trust['goal'],
                          'budget': trust['budget'], 'input_sha256': identities})
        with preview.apply(candidate, candidate_sha256=digest(candidate), selection=selection):
            snapshot = preview.snapshot()
            observed_sha = digest(snapshot)
            require(observed_sha == plan['candidate_sha256'], 'private snapshot is not the planned candidate')
            audit['validator_snapshot_sha256'] = observed_sha
            audit['validator_called'] = True
            phase = 'validator_load'
            namespace = {'__name__': '_approved_wsp_validator_' + uuid.uuid4().hex,
                         '__file__': str(Path(validator_path).resolve())}
            exec(compile(validator_bytes, namespace['__file__'], 'exec'), namespace)
            callback = namespace.get('evaluate')
            require(callable(callback), 'approved validator has no evaluate entrypoint')
            phase = 'validator_evaluate'
            receipt = callback(snapshot, context)
            phase = 'receipt_validation'
            # Own an ordinary JSON receipt, not a mutable custom object supplied
            # by the callback or references into its background work.
            receipt = document(json.dumps(receipt, allow_nan=False).encode())
            decision, admissible = decide(receipt, trust, observed_sha, SOURCE_SHA, identities)
            audit.update(decision)
            phase = 'private_recovery'
        require(preview.snapshot() == source and not preview.invalid, 'private recovery incomplete')
        audit.update(candidate_admissible=admissible, proposed=admissible,
                     outcome='proposed_for_offline_review' if admissible else 'validator_rejected')
    except BaseException as error:
        audit.update(candidate_admissible=False, proposed=False, outcome='rejected_or_error',
                     error_type=type(error).__name__, error_phase=phase,
                     error='Approved validator failed; private details omitted' if phase.startswith('validator_') else str(error))
    finally:
        if preview is not None:
            audit.update(private_restored=preview.snapshot() == source,
                         private_applications=preview.applied, private_restorations=preview.restored,
                         preview_invalid=preview.invalid,
                         native_events=preview.events, native_rejections=preview.rejections)
        if source is not None:
            try:
                after = bounded(source_path, 9988)
                audit.update(source_file_after_sha256=digest(after), source_file_unchanged=after == source)
                if after != source:
                    audit.update(candidate_admissible=False, proposed=False, outcome='source_changed')
            except BaseException as error:
                audit.update(candidate_admissible=False, proposed=False, source_file_unchanged=False,
                             outcome='source_recheck_failed', source_recheck_error=type(error).__name__)
        for name in reversed(module_names):
            sys.modules.pop(name, None)
        if runtime_lease is not None:
            runtime_lease.cleanup()
    return audit
