"""Targeted host-protocol fault injection. Fixture artifacts are NOT native proof.

These tests do not evaluate a trained model. They qualify one-use validation,
identity conflicts, durable interruption handling, and unknown-state refusal.
"""

import importlib.util
import errno
import json
import os
from pathlib import Path
import signal
import struct
import sys
import tempfile
import time
from unittest.mock import patch

import transaction as T
from native_backend import NativeArtifactBackend, StdioTransport, canonical, digest, require, worker_environment


class FixtureBackend(NativeArtifactBackend):
    def __init__(self, root):
        self.root = Path(root)
        self.store = self.root / 'fixture-native-store'
        self.store.mkdir()
        self.fail_patch_reply = self.fail_restore_reply = False
        super().__init__(self.call, identity={'kind': 'qualification-fixture-NOT-native'}, artifact_root=self.store)

    def publish(self, body, source_sha, kind, key):
        ident = 'wa1_' + digest(canonical({'body': digest(body), 'kind': kind, 'key': key}))
        target = self.store / ident
        target.mkdir(exist_ok=True)
        path = target / 'model.safetensors'
        if path.exists():
            require(path.read_bytes() == body, 'fixture retained artifact corrupt')
        else:
            path.write_bytes(body)
        receipt = {'schema': 'hepta.weight.native-artifact-receipt.v1', 'artifact_id': ident,
                   'artifact_path': str(path), 'manifest_path': str(target / 'manifest.json'),
                   'source_sha256': source_sha, 'sha256': digest(body), 'kind': kind,
                   'byte_length': len(body), 'source_modified': False,
                   'production_eligible': False, 'behavior_evaluated': False}
        (target / 'manifest.json').write_bytes(canonical(receipt))
        return receipt

    def call(self, name, params):
        if name == 'weight_artifact_patch':
            source = self.source(params['path'], 1 << 20)
            require(digest(source) == params['expected_sha256'], 'fixture source differs')
            header_size = struct.unpack('<Q', source[:8])[0]
            header = json.loads(source[8:8 + header_size])
            begin = 8 + header_size + header[params['tensor_name']]['data_offsets'][0]
            body = bytearray(source)
            for edit in params['edits']:
                offset = begin + 4 * edit['index']
                require(body[offset:offset + 4].hex() == edit['expected_hex'], 'fixture CAS')
                body[offset:offset + 4] = bytes.fromhex(edit['replacement_hex'])
            receipt = self.publish(bytes(body), digest(source), 'patch', params)
            (self.store / receipt['artifact_id'] / 'original').write_bytes(source)
            if self.fail_patch_reply:
                self.fail_patch_reply = False
                raise TimeoutError('fault: publication happened, reply lost')
            return receipt
        require(name == 'weight_artifact_restore', 'fixture unexpected operation')
        parent = self.store / params['artifact_id']
        original = (parent / 'original').read_bytes()
        candidate = (parent / 'model.safetensors').read_bytes()
        require(digest(candidate) == json.loads((parent / 'manifest.json').read_bytes())['sha256'], 'fixture corrupt parent')
        receipt = self.publish(original, digest(candidate), 'restore', params)
        if self.fail_restore_reply:
            self.fail_restore_reply = False
            raise TimeoutError('fault: inverse happened, reply lost')
        return receipt


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        self.backend = FixtureBackend(root)
        self.source_path = self.root / 'source.safetensors'
        header = canonical({'x': {'dtype': 'F32', 'shape': [2], 'data_offsets': [0, 8]}})
        self.source = struct.pack('<Q', len(header)) + header + struct.pack('<ff', 1.0, 2.0)
        self.candidate = self.source[:-8] + struct.pack('<ff', 1.01, 2.0)
        self.source_path.write_bytes(self.source)
        self.validator = (T.HERE / 'gated_validator.py').read_bytes()
        self.dependencies = {'model_validator.py': b'# approved fixture; not a model-quality implementation\n'}
        self.inputs = {'frozen': b'fixture-data'}
        self.trust = {'schema': 'hepta.wsp21.agent-preview-trust.v1',
                      'source_sha256': digest(self.source), 'parameter_profile_sha256': 'a' * 64,
                      'validator_sha256': digest(self.validator),
                      'input_identities': {'frozen': {'sha256': digest(self.inputs['frozen']), 'maximum_bytes': 32}},
                      'allowed_selection': {'x': [0]},
                      'budget': {'kind': 'fixture-not-quality', 'layers': ['x'], 'norm_scale_power': 0,
                                 'layer_denominator': 10, 'global_denominator': 10, 'maximum_changed_words': 1},
                      'goal': {'mode': 'unavailable', 'reason': 'transaction qualification has no model quality'},
                      'validation_scope': 'fixture coordinator fault injection only'}
        self.trust_bytes = canonical(self.trust)
        self.plan = {'schema': 'hepta.wsp21.agent-preview-plan.v1', 'trust_sha256': digest(self.trust_bytes),
                     **{key: self.trust[key] for key in ('source_sha256', 'parameter_profile_sha256', 'validator_sha256',
                                                        'input_identities', 'budget', 'goal')},
                     'candidate_sha256': digest(self.candidate), 'selection': {'x': [0]}}
        self.runner_bytes = b'# runtime snapshot seam; no HIA execution in fixture tests\n'
        self.approval = {'schema': T.SCHEMA + '.approval', 'evaluation_id': 'f' * 64,
                         'implementation_sha256': T.implementation(), 'worker_environment': worker_environment(),
                         'backend_identity': self.backend.identity(), 'native_source_path': str(self.source_path),
                         'validation_timeout_seconds': 10, 'runner_sha256': digest(self.runner_bytes),
                         'validator_dependencies': {name: digest(body) for name, body in self.dependencies.items()}}
        for name, body in (('source', self.source), ('candidate', self.candidate), ('trust', self.trust_bytes),
                           ('plan', canonical(self.plan)), ('validator', self.validator)):
            self.approval[name + '_sha256'] = digest(body)
        self.log = self.root / 'evaluation-count'
        self.journal_root = self.root / 'journal'
        self.approval['journal_root'] = str(self.journal_root)

    def runtime(self, *args):
        return {'assets/runtime/examples/wsp21/agent_preview/runner.py': self.runner_bytes}

    def start(self, coordinator=None):
        coordinator = coordinator or FixtureCoordinator(self.journal_root, self.backend, self.log)
        body = canonical(self.approval)
        with patch.object(T, 'runtime_assets', self.runtime):
            return coordinator.start(body, digest(body), source=self.source, candidate=self.candidate,
                                     trust=self.trust_bytes, plan=canonical(self.plan), validator=self.validator,
                                     inputs=self.inputs, dependencies=self.dependencies, runtime_root=self.root)

    def directory(self):
        return self.journal_root / self.approval['evaluation_id']

    def recover(self):
        intent = (self.directory() / 'intent.json').read_bytes()
        return FixtureCoordinator(self.journal_root, self.backend, self.log).recover(self.approval['evaluation_id'], digest(intent))

    def count(self):
        return len(self.log.read_text().splitlines()) if self.log.exists() else 0


class FixtureCoordinator(T.Coordinator):
    def __init__(self, root, backend, log):
        super().__init__(root, backend)
        self.log = log
        self.raise_in_validation = False

    def _validate(self, journal, intent):
        with self.log.open('a') as log:
            log.write('fixture callback; not model quality\n')
            log.flush()
            os.fsync(log.fileno())
        if self.raise_in_validation:
            raise RuntimeError('fixture callback exception')
        result = {key: intent['approval'][key] for key in
                  ('source_sha256', 'candidate_sha256', 'trust_sha256', 'plan_sha256', 'validator_sha256')}
        result.update(production_admitted=False, deployment_performed=False, candidate_admissible=True,
                      proposed=True, private_restored=True, preview_invalid=False, source_file_unchanged=True,
                      global_budget_pass=True, goal_pass=True, layer_budget_pass={'x': True},
                      budget_stage={'passed': True}, quality_stage_called=True,
                      scope='fixture gate result; NOT actual HIA or quality evidence')
        return result


def rejected(action, text=None):
    try:
        action()
    except (ValueError, RuntimeError, TimeoutError, FileNotFoundError) as error:
        if text is not None:
            require(text in str(error), 'wrong rejection: ' + str(error))
        return
    raise RuntimeError('expected rejection was accepted')


def wait_for(path, timeout=8):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if path.exists():
            return
        time.sleep(.02)
    raise TimeoutError('fixture worker marker not observed')


def run():
    if sys.flags.optimize:
        raise RuntimeError('qualification must not run with optimization')
    cases = []

    def case(name, action):
        with tempfile.TemporaryDirectory(prefix='wsp22-transaction-qualification-') as temp:
            action(Fixture(temp))
        cases.append({'name': name, 'passed': True})

    def normal(f):
        result = f.start()
        require(result['candidate_admissible_for_offline_review'] and result['inverse_full_sha_verified'], 'fixture positive wiring')
        replay = f.recover()
        require(not replay['candidate_admissible_now'] and f.count() == 1, 'historical receipt became a new authorization')
    case('completed_receipt_is_history_not_reusable_admission', normal)

    def conflict(f):
        f.start()
        f.approval['validation_timeout_seconds'] += 1
        rejected(f.start, 'different approval')
        require(f.count() == 1, 'conflict consumed validation')
    case('same_evaluation_id_rejects_self_consistent_other_contract', conflict)

    def other_journal(f):
        f.start()
        rejected(lambda: f.start(FixtureCoordinator(f.root / 'other-journal', f.backend, f.log)), 'different journal authority')
        require(f.count() == 1, 'copying approval to another journal replayed quality')
    case('approval_cannot_move_to_an_empty_journal_to_repeat_quality', other_journal)

    def input_changed(f):
        f.inputs['frozen'] = b'other'
        rejected(f.start, 'input identity')
        require(not (f.directory() / 'intent.json').exists() and f.count() == 0, 'bad input admitted')
    case('input_tamper_rejected_before_native_effect', input_changed)

    def bad_mask(f):
        f.candidate = f.source[:-8] + struct.pack('<ff', 1.01, 3.0)
        f.plan['candidate_sha256'] = digest(f.candidate)
        f.approval['candidate_sha256'], f.approval['plan_sha256'] = digest(f.candidate), digest(canonical(f.plan))
        rejected(f.start, 'outside explicit selection')
        require(f.count() == 0, 'unauthorized support reached validator')
    case('self_consistent_candidate_cannot_exceed_operator_mask', bad_mask)

    def callback_error(f):
        coordinator = FixtureCoordinator(f.journal_root, f.backend, f.log)
        coordinator.raise_in_validation = True
        result = f.start(coordinator)
        require(not result['candidate_admissible_for_offline_review'] and result['inverse_full_sha_verified'] and f.count() == 1,
                'callback error did not restore and reject')
    case('validator_exception_restores_and_rejects', callback_error)

    def patch_lost(f):
        f.backend.fail_patch_reply = True
        rejected(f.start, 'reply lost')
        result = f.recover()
        require(result['outcome'] == 'rejected_after_interruption' and f.count() == 0, 'unknown patch was freshly evaluated')
    case('native_patch_publication_reply_loss_reconciles_same_request', patch_lost)

    def inverse_lost(f):
        f.backend.fail_restore_reply = True
        rejected(f.start, 'reply lost')
        result = f.recover()
        require(not result['candidate_admissible_for_offline_review'] and f.count() == 1, 'inverse reply loss replayed quality')
    case('native_inverse_reply_loss_never_replays_validation', inverse_lost)

    def crash_after_quality(f):
        pid = os.fork()
        if pid == 0:
            original = T.Journal.record
            def record(journal, name, value):
                original(journal, name, value)
                if name == 'validation_result':
                    os._exit(91)
            with patch.object(T.Journal, 'record', record):
                f.start()
            os._exit(92)
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 91, 'crash injection missed boundary')
        result = f.recover()
        require(not result['candidate_admissible_for_offline_review'] and f.count() == 1, 'survived positive receipt was promoted')
    case('real_process_exit_after_positive_audit_forces_rejection', crash_after_quality)

    def corrupt_candidate(f):
        f.backend.fail_restore_reply = True
        rejected(f.start)
        receipt = json.loads((f.directory() / 'candidate.json').read_bytes())
        path = Path(receipt['artifact_path'])
        corrupt = b'UNKNOWN-CANDIDATE-THIRD-STATE'
        path.write_bytes(corrupt)
        rejected(f.recover, 'unknown third state')
        require(path.read_bytes() == corrupt and not (f.directory() / 'completion.json').exists(), 'corruption overwritten')
    case('unknown_candidate_state_is_retained_and_refused', corrupt_candidate)

    def source_changed(f):
        f.backend.fail_patch_reply = True
        rejected(f.start)
        f.source_path.write_bytes(b'UNKNOWN-SOURCE-THIRD-STATE')
        rejected(f.recover, 'unknown third state')
        require(f.source_path.read_bytes() == b'UNKNOWN-SOURCE-THIRD-STATE' and f.count() == 0, 'source overwritten')
    case('unknown_original_source_is_never_overwritten', source_changed)

    def durable_tamper(f):
        f.backend.fail_patch_reply = True
        rejected(f.start)
        (f.directory() / 'assets/validator.py').write_bytes(b'other code')
        rejected(f.recover, 'durable asset changed')
        require(f.count() == 0, 'tampered approved code ran')
    case('durable_validator_snapshot_tamper_blocks_recovery_effects', durable_tamper)

    def kill_owner(f):
        marker = f.root / 'actual-worker-started'
        f.runner_bytes = ("import os,time\nfrom pathlib import Path\n"
                          "def run(*a,**k):\n"
                          f"    Path({str(marker)!r}).write_text(str(os.getpid()))\n"
                          "    while True: time.sleep(0.1)\n").encode()
        f.approval['runner_sha256'] = digest(f.runner_bytes)
        pid = os.fork()
        if pid == 0:
            f.start(T.Coordinator(f.journal_root, f.backend))
            os._exit(93)
        try:
            wait_for(marker)
            rejected(f.recover, 'already owned')
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            # Parent-death SIGKILL ends the actual isolated worker; inherited
            # flock prevents a successor from overlapping that quality reader.
            until = time.monotonic() + 5
            while True:
                try:
                    result = f.recover()
                    break
                except RuntimeError as error:
                    require('already owned' in str(error) and time.monotonic() < until, 'worker ownership did not terminate')
                    time.sleep(.02)
            require(result['outcome'] == 'rejected_after_interruption' and f.count() == 0, 'killed owner restarted evaluation')
        finally:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    case('real_isolated_worker_lock_and_parent_death_fence', kill_owner)

    # The real worker and its real budget gate are exercised below. Only the
    # HIA runner boundary is replaced by a labeled fixture that reuses the old
    # runner's exact integer/finite-metric decision helpers. No trained model is
    # involved and the source/kernel qualification is not being repeated.
    def budget_gate(f, *, layer_denominator, global_denominator, parent, delta, unavailable=False,
                    wrong_identity=False, expected_budget=True, expected_quality=True):
        old_runner = T.HERE.parents[1] / 'wsp21/agent_preview/runner.py'
        supplement = '''
def run(plan_bytes, trust_bytes, trusted_sha256, **kwargs):
    import _wsp22_budget_driver
    plan, trust = document(plan_bytes), document(trust_bytes)
    source = Path(kwargs['source_path']).read_bytes()
    snapshot = Path(kwargs['candidate_path']).read_bytes()
    inputs = {name: Path(path).read_bytes() for name,path in kwargs['input_paths'].items()}
    identities = {name: digest(body) for name,body in inputs.items()}
    context = freeze({'source_bytes': source, 'inputs': inputs, 'input_sha256': identities,
                      'budget': trust['budget'], 'goal': trust['goal']})
    audit = {'source_sha256': digest(source), 'candidate_sha256': digest(snapshot),
             'plan_sha256': digest(plan_bytes), 'trust_sha256': digest(trust_bytes),
             'validator_sha256': digest(Path(kwargs['validator_path']).read_bytes()),
             'production_admitted': False, 'deployment_performed': False,
             'candidate_admissible': False, 'proposed': False,
             'private_restored': True, 'preview_invalid': False, 'source_file_unchanged': True,
             'fixture_scope': 'budget gate only; no HIA or trained model'}
    try:
        receipt = _wsp22_budget_driver.evaluate(snapshot, context)
        decision, admissible = decide(receipt, trust, digest(snapshot), digest(source), identities)
        audit.update(decision)
        audit.update(candidate_admissible=admissible, proposed=admissible)
    except BaseException as error:
        audit.update(error_type=type(error).__name__)
    return audit
'''
        f.runner_bytes = old_runner.read_bytes() + supplement.encode()
        f.trust['budget'].update(layer_denominator=layer_denominator, global_denominator=global_denominator)
        if not unavailable:
            f.trust['goal'] = {'metric': 'fixture-counter-NOT-quality', 'dataset_sha256': digest(b'fixture'),
                               'count': 1, 'direction': 'maximize', 'minimum_improvement': 0, 'strict': True}
        f.trust_bytes = canonical(f.trust)
        f.plan.update(trust_sha256=digest(f.trust_bytes), budget=f.trust['budget'], goal=f.trust['goal'])
        quality_marker = f.root / 'quality-called'
        model = f'''from hashlib import sha256
from pathlib import Path
def measure_budget(snapshot, context):
    return {{'schema':'hepta.wsp22.budget-measurement.v1',
            'source_sha256':sha256(context['source_bytes']).hexdigest(),
            'candidate_sha256':{'"0"*64' if wrong_identity else 'sha256(snapshot).hexdigest()'},
            'input_sha256':dict(context['input_sha256']), 'budget_kind':context['budget']['kind'],
            'norm_scale_power':context['budget']['norm_scale_power'],
            'norms':{{'x':{{'parent_squared_scaled':{str(parent)!r},'delta_squared_scaled':{str(delta)!r}}}}}}}
def measure_quality(snapshot, context):
    Path({str(quality_marker)!r}).write_text('fixture counter, not actual model quality')
    return {{'metric':context['goal']['metric'],'dataset_sha256':context['goal']['dataset_sha256'],
            'count':1,'baseline':0,'candidate':1}}
'''.encode()
        f.dependencies['model_validator.py'] = model
        f.approval.update(runner_sha256=digest(f.runner_bytes), validator_dependencies={'model_validator.py':digest(model)},
                          plan_sha256=digest(canonical(f.plan)), trust_sha256=digest(f.trust_bytes))
        result = f.start(T.Coordinator(f.journal_root, f.backend))
        audit = json.loads((f.directory() / 'validation_result.json').read_bytes())
        require(audit['budget_stage_called'] is True, 'real worker budget stage was not called')
        require(audit['quality_stage_called'] is expected_quality and quality_marker.exists() is expected_quality,
                'quality ran before a valid budget conjunction')
        if not wrong_identity:
            require(audit['budget_stage']['passed'] is expected_budget, 'wrong integer budget decision')
        require(result['candidate_admissible_for_offline_review'] is expected_quality, 'wrong host gate decision')

    case('actual_worker_layer_budget_failure_prevents_quality',
         lambda f: budget_gate(f, layer_denominator=10, global_denominator=1, parent=100, delta=2,
                               expected_budget=False, expected_quality=False))
    case('actual_worker_global_budget_failure_prevents_quality',
         lambda f: budget_gate(f, layer_denominator=1, global_denominator=10, parent=100, delta=2,
                               expected_budget=False, expected_quality=False))
    case('actual_worker_exact_budget_boundary_allows_one_fixture_callback',
         lambda f: budget_gate(f, layer_denominator=10, global_denominator=10, parent=100, delta=1))
    case('actual_worker_quality_unavailable_never_becomes_acceptance',
         lambda f: budget_gate(f, layer_denominator=10, global_denominator=10, parent=100, delta=0,
                               unavailable=True, expected_quality=False))
    case('actual_worker_budget_receipt_cannot_change_serialized_candidate',
         lambda f: budget_gate(f, layer_denominator=10, global_denominator=10, parent=100, delta=0,
                               wrong_identity=True, expected_quality=False))

    def stopped_reader(f):
        program = ('import sys,json,time\n'
                   'request=json.loads(sys.stdin.readline())\n'
                   'print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":{}}),flush=True)\n'
                   'time.sleep(30)\n')
        executable = Path(sys.executable).resolve(strict=True)
        transport = StdioTransport([str(executable), '-I', '-B', '-c', program], digest(executable.read_bytes()),
                                   environment={}, cwd=str(f.root), timeout=1)
        arguments = {'path': '/fixture/source', 'expected_sha256': 'a' * 64, 'tensor_name': 'x',
                     'edits': [{'index': i, 'expected_hex': '00000000', 'replacement_hex': '01000000'} for i in range(1024)]}
        require(len(canonical(arguments)) > 65536, 'fixture did not exceed normal pipe capacity')
        started = time.monotonic()
        rejected(lambda: transport('weight_artifact_patch', arguments), 'write deadline')
        require(time.monotonic() - started < 3, 'native write backpressure bypassed bounded timeout')
    case('native_stdio_stalled_reader_large_request_obeys_deadline', stopped_reader)

    def disk_full_after_inverse(f):
        original = T.Journal.put
        def put(journal, name, body):
            if name == 'completion.json':
                raise OSError(errno.ENOSPC, 'fault: disk full at durable completion')
            return original(journal, name, body)
        with patch.object(T.Journal, 'put', put):
            try:
                f.start()
            except OSError as error:
                require(error.errno == errno.ENOSPC, 'wrong disk failure')
            else:
                raise RuntimeError('ENOSPC manufactured successful completion')
        require(not (f.directory() / 'completion.json').exists()
                and (f.directory() / 'restored.json').exists() and f.count() == 1, 'wrong pre-recovery disk state')
        result = f.recover()
        require(result['outcome'] == 'rejected_after_interruption' and f.count() == 1,
                'failed durable completion replayed or admitted the consumed evaluation')
    case('disk_full_after_inverse_never_fabricates_completion_or_replays_quality', disk_full_after_inverse)

    def unsafe_lock(f):
        f.journal_root.mkdir(mode=0o700)
        f.directory().mkdir(mode=0o700)
        lock = f.directory() / 'lock'
        lock.touch(mode=0o600)
        other = f.root / 'other-lock-name'
        os.link(lock, other)
        before = len(os.listdir('/proc/self/fd'))
        for _ in range(32):
            rejected(lambda: T.Journal(f.journal_root, f.approval['evaluation_id']), 'unsafe transaction lock')
        require(len(os.listdir('/proc/self/fd')) == before, 'unsafe-lock rejection leaked descriptors')
        lock.unlink()
        lock.symlink_to(other)
        for _ in range(8):
            try:
                T.Journal(f.journal_root, f.approval['evaluation_id'])
            except OSError:
                pass
            else:
                raise RuntimeError('symlink lock accepted')
        require(len(os.listdir('/proc/self/fd')) == before, 'lock-open failure leaked directory descriptors')
    case('unsafe_lock_and_open_failures_close_every_descriptor', unsafe_lock)

    def corrupted_completion(f):
        f.start()
        path = f.directory() / 'completion.json'
        original = path.read_bytes()
        changes = {'intent_sha256': '0' * 64, 'source_sha256': '0' * 64, 'candidate_sha256': '0' * 64,
                   'artifact_id': 'wa1_' + '0' * 64, 'restored_artifact_id': 'wa1_' + '0' * 64,
                   'declared_native_backend_identity': {'different': True}, 'source_unchanged': False,
                   'inverse_full_sha_verified': False, 'incumbent_pointer_modified': True,
                   'production_admitted': True, 'quality_replayed': True,
                   'validation_result_sha256': '0' * 64, 'recovery': True}
        for key, value in changes.items():
            modified = json.loads(original)
            modified[key] = value
            path.write_bytes(canonical(modified))
            rejected(f.recover, 'completion')
            require(f.count() == 1, 'historical corruption replayed validation')
        path.write_bytes(original)
        require(f.recover()['candidate_admissible_now'] is False, 'restored history became reusable authorization')
    case('historical_completion_rechecks_all_identity_and_effect_bindings', corrupted_completion)

    return {'schema': 'hepta.wsp22.agent-transaction-qualification.v1', 'passed': True, 'cases': cases,
            'implementation_sha256': T.implementation(), 'qualification_source_sha256': digest(Path(__file__).read_bytes()),
            'worker_environment': worker_environment(), 'native_artifact_executed': False,
            'hia_kernel_executed': False, 'model_quality_evaluated': False,
            'scope': 'Host transaction fault injection using explicitly labeled fixture backend/validator; existing native artifacts and HIA are not requalified.'}


if __name__ == '__main__':
    result = run()
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name('qualification.json')
    out.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'passed': result['passed'], 'cases': len(result['cases']), 'output': str(out)}))
