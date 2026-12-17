"""Durable, one-evaluation bridge to native immutable artifacts and HIA Preview.

This coordinator never installs a model or owns an incumbent pointer. A native
inverse is a new immutable source replica. An interrupted evaluation is rejected
and never rerun automatically, even if a complete positive audit survived.
"""

from contextlib import contextmanager
import ctypes
from hashlib import sha256
import fcntl
import json
import math
import os
from pathlib import Path
import signal
import stat
import struct
import subprocess
import sys
import time
import uuid

try:
    from .native_backend import canonical, digest, read_regular, require, worker_environment
except ImportError:
    from native_backend import canonical, digest, read_regular, require, worker_environment

HERE = Path(__file__).resolve().parent
SCHEMA = 'hepta.wsp22.agent-transaction.v1'
QUALIFICATION = '61a9ef828d355112b79a0709cb5cda1b2af95f4f97a505e831da331b37afd421'
MAX_CHECKPOINT = 1 << 20
MAX_ASSETS = 64 << 20


def document(body):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, 'duplicate JSON key')
            result[key] = value
        return result

    def nonfinite(value):
        raise ValueError('nonfinite JSON constant')

    value = json.loads(body, object_pairs_hook=pairs, parse_constant=nonfinite)
    require(isinstance(value, dict), 'JSON object required')
    return value


def valid_sha(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def implementation():
    return {name: digest(read_regular(HERE / name, 1 << 20))
            for name in ('transaction.py', 'native_backend.py', 'validate_worker.py', 'gated_validator.py')}


def open_directory(path, *, create=False, private=False):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'absolute journal path required')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for index, part in enumerate(path.parts[1:]):
            final = index == len(path.parts) - 2
            if create and final:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if private:
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    'journal directory must be private and owned by current account')
        return fd
    except BaseException:
        os.close(fd)
        raise


class Journal:
    def __init__(self, root, ident):
        require(valid_sha(ident), 'operator evaluation ID must be lowercase SHA-256 length')
        self.root, self.ident = Path(root), ident
        root_fd = open_directory(self.root, create=True, private=True)
        try:
            try:
                os.mkdir(ident, 0o700, dir_fd=root_fd)
                os.fsync(root_fd)
            except FileExistsError:
                pass
        finally:
            os.close(root_fd)
        self.path = self.root / ident
        self.fd = open_directory(self.path, private=True)
        self.lock = None
        try:
            self.lock = os.open('lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
            info = os.fstat(self.lock)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe transaction lock')
            try:
                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('same evaluation is already owned by a live coordinator or worker') from None
        except BaseException:
            if self.lock is not None:
                os.close(self.lock)
            os.close(self.fd)
            raise

    def close(self):
        os.close(self.lock)
        os.close(self.fd)

    def read(self, name):
        try:
            return read_regular(self.path / name, MAX_ASSETS)
        except FileNotFoundError:
            return None

    def put(self, name, body):
        """Immutable, fsynced, no-replace publication; records are never edited."""
        parts = Path(name).parts
        require(parts and not Path(name).is_absolute()
                and all(part not in ('..', '.') for part in parts), 'unsafe record name')
        parent = os.dup(self.fd)
        try:
            for part in parts[:-1]:
                try:
                    os.mkdir(part, 0o700, dir_fd=parent)
                    os.fsync(parent)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                info = os.fstat(child)
                require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, 'unsafe record directory')
                os.close(parent)
                parent = child
            old = self.read(name)
            if old is not None:
                require(old == body, 'immutable transaction record conflict: ' + name)
                return
            temporary = '.pending-' + uuid.uuid4().hex
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            try:
                view = memoryview(body)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                rename = ctypes.CDLL(None, use_errno=True).renameat2
                rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
                rename.restype = ctypes.c_int
                if rename(parent, os.fsencode(temporary), parent, os.fsencode(parts[-1]), 1) != 0:
                    raise OSError(ctypes.get_errno(), 'immutable journal publication failed')
                os.fsync(parent)
            except BaseException:
                try:
                    os.unlink(temporary, dir_fd=parent)
                except FileNotFoundError:
                    pass
                raise
        finally:
            os.close(parent)

    def record(self, name, value):
        self.put(name + '.json', canonical(value))


def exact_patch(source, candidate, plan, native_source_path):
    require(0 < len(source) == len(candidate) <= MAX_CHECKPOINT, 'checkpoint extent')
    require(len(source) >= 8, 'missing safetensors header')
    header_size = struct.unpack('<Q', source[:8])[0]
    start = 8 + header_size
    require(0 < header_size <= 65536 and start < len(source)
            and source[:start] == candidate[:start], 'header identity changed')
    header = document(source[8:start])
    selection = plan['selection']
    require(isinstance(selection, dict) and len(selection) == 1, 'v1 requires one explicit tensor selection')
    tensor, indices = next(iter(selection.items()))
    require(tensor in header and isinstance(indices, list), 'unknown tensor or permission list')
    row = header[tensor]
    require(set(row) == {'dtype', 'shape', 'data_offsets'} and row['dtype'] == 'F32', 'v1 tensor must be F32')
    require(isinstance(row['shape'], list) and row['shape']
            and all(type(x) is int and x > 0 for x in row['shape']), 'shape')
    begin, end = row['data_offsets']
    count = math.prod(row['shape'])
    require(type(begin) is type(end) is int and 0 <= begin < end <= len(source) - start
            and begin % 4 == end % 4 == 0 and end - begin == count * 4, 'tensor extent')
    require(all(type(x) is int and 0 <= x < count for x in indices)
            and len(set(indices)) == len(indices), 'permission index')
    changed, rebuilt = [], bytearray(source)
    for index in indices:
        offset = start + begin + index * 4
        before, after = source[offset:offset + 4], candidate[offset:offset + 4]
        if before != after:
            changed.append({'index': index, 'expected_hex': before.hex(), 'replacement_hex': after.hex()})
            rebuilt[offset:offset + 4] = after
    require(bytes(rebuilt) == candidate, 'candidate contains changes outside explicit selection')
    require(1 <= len(changed) <= 1024, 'v1 needs 1..1024 changed F32 words')
    return {'path': native_source_path, 'expected_sha256': digest(source), 'tensor_name': tensor,
            'edits': sorted(changed, key=lambda item: item['index'])}


def runtime_assets(runtime_root, runner_sha256):
    root = Path(runtime_root)
    prefix = 'examples/wsp21/tensor_preview/'
    qbody = read_regular(root / prefix / 'qualification.json', 1 << 20)
    require(digest(qbody) == QUALIFICATION, 'qualified HIA receipt identity')
    qualification = document(qbody)
    require(qualification['passed'] is True and len(qualification['cases']) == 13, 'HIA qualification')
    assets = {prefix + 'qualification.json': qbody}
    for name, expected in qualification['artifacts_sha256'].items():
        require(not Path(name).is_absolute() and '..' not in Path(name).parts, 'qualified asset name')
        body = read_regular(root / prefix / name, 4 << 20)
        require(digest(body) == expected, 'qualified HIA asset changed: ' + name)
        assets[prefix + name] = body
    build = document(assets[prefix + 'target/build.json'])
    for name, field in (('target/f32.o', 'object_sha256'), ('target/f32.so', 'shared_sha256')):
        body = read_regular(root / prefix / name, 4 << 20)
        require(digest(body) == build[field], 'qualified HIA binary changed')
        assets[prefix + name] = body
    runner = 'examples/wsp21/agent_preview/runner.py'
    body = read_regular(root / runner, 1 << 20)
    require(digest(body) == runner_sha256, 'approved runner changed')
    assets[runner] = body
    return {'assets/runtime/' + name: body for name, body in assets.items()}


class Coordinator:
    def __init__(self, root, backend):
        self.root, self.backend = Path(root), backend

    def start(self, approval_bytes, approved_sha256, *, source, candidate, trust, plan,
              validator, inputs, dependencies, runtime_root):
        require(digest(approval_bytes) == approved_sha256, 'operator approval identity differs')
        approval = document(approval_bytes)
        require(approval['schema'] == SCHEMA + '.approval', 'approval schema')
        require(approval['journal_root'] == str(self.root), 'approval is bound to a different journal authority')
        require(approval['implementation_sha256'] == implementation(), 'coordinator code identity differs')
        require(approval['worker_environment'] == worker_environment(), 'worker environment identity differs')
        require(approval['backend_identity'] == self.backend.identity(), 'native backend identity differs')
        ident = approval['evaluation_id']
        journal = Journal(self.root, ident)
        try:
            existing = journal.read('intent.json')
            if existing is not None:
                require(document(existing)['approval_sha256'] == approved_sha256, 'evaluation ID already binds a different approval')
                return self._advance(journal, document(existing), fresh=False)
            plan_doc, trust_doc = document(plan), document(trust)
            require(plan_doc['trust_sha256'] == digest(trust), 'plan trust differs')
            for field in ('source_sha256', 'parameter_profile_sha256', 'validator_sha256', 'input_identities', 'budget', 'goal'):
                require(plan_doc[field] == trust_doc[field], 'plan changes trusted contract: ' + field)
            require(plan_doc['source_sha256'] == digest(source) and plan_doc['candidate_sha256'] == digest(candidate), 'source/candidate identity')
            require(trust_doc['validator_sha256'] == digest(validator), 'validator identity')
            for label, body in (('source', source), ('candidate', candidate), ('trust', trust), ('plan', plan), ('validator', validator)):
                require(digest(body) == approval[label + '_sha256'], 'approval identity differs: ' + label)
            require(set(inputs) == set(trust_doc['input_identities']), 'input set differs')
            require(set(dependencies) == set(approval['validator_dependencies']), 'dependency set differs')
            require('model_validator.py' in dependencies, 'approved two-stage model validator is required')
            require(digest(validator) == approval['implementation_sha256']['gated_validator.py'], 'validator must be the two-stage gate')
            require(type(approval['validation_timeout_seconds']) is int and 1 <= approval['validation_timeout_seconds'] <= 3600, 'validation deadline')
            selection, permitted = plan_doc['selection'], trust_doc['allowed_selection']
            require(all(name in permitted and set(indices) <= set(permitted[name])
                        for name, indices in selection.items()), 'plan mask exceeds trusted permission')
            patch = exact_patch(source, candidate, plan_doc, approval['native_source_path'])
            require(len(patch['edits']) <= trust_doc['budget']['maximum_changed_words'], 'changed word budget exceeded')
            assets = {'assets/source.safetensors': source, 'assets/candidate.safetensors': candidate,
                      'assets/trust.json': trust, 'assets/plan.json': plan, 'assets/validator.py': validator,
                      'approval.json': approval_bytes}
            input_names = {}
            for name, body in inputs.items():
                rule = trust_doc['input_identities'][name]
                require(digest(body) == rule['sha256'] and len(body) <= rule['maximum_bytes'], 'input identity/extent differs')
                path = 'assets/inputs/' + digest(name.encode()) + '.bin'
                assets[path], input_names[name] = body, path
            for name, body in dependencies.items():
                require(name.endswith('.py') and not Path(name).is_absolute()
                        and all(part not in ('.', '..') for part in Path(name).parts), 'dependency path')
                require(digest(body) == approval['validator_dependencies'][name], 'dependency code differs')
                assets['assets/dependencies/' + name] = body
            assets.update(runtime_assets(runtime_root, approval['runner_sha256']))
            for name in ('validate_worker.py', 'native_backend.py'):
                body = read_regular(HERE / name, 1 << 20)
                require(digest(body) == approval['implementation_sha256'][name], 'worker code changed during preparation')
                assets['assets/' + name] = body
            require(sum(map(len, assets.values())) <= MAX_ASSETS, 'transaction asset quota exceeded')
            intent = {'schema': SCHEMA, 'approval_sha256': approved_sha256, 'approval': approval,
                      'patch': patch, 'input_files': input_names,
                      'assets_sha256': {name: digest(body) for name, body in assets.items()},
                      'scope': 'immutable artifact and private HIA validation; no deployment pointer'}
            for name, body in assets.items():
                journal.put(name, body)
            journal.record('intent', intent)
            return self._advance(journal, intent, fresh=True)
        finally:
            journal.close()

    def recover(self, evaluation_id, expected_intent_sha256):
        journal = Journal(self.root, evaluation_id)
        try:
            body = journal.read('intent.json')
            require(body is not None and digest(body) == expected_intent_sha256, 'recovery intent identity differs')
            return self._advance(journal, document(body), fresh=False)
        finally:
            journal.close()

    def _verify_assets(self, journal, intent):
        require(intent['approval']['implementation_sha256'] == implementation(), 'recovery implementation changed')
        require(intent['approval']['journal_root'] == str(self.root), 'recovery journal authority differs')
        require(intent['approval']['worker_environment'] == worker_environment(), 'recovery worker environment changed')
        require(intent['approval']['backend_identity'] == self.backend.identity(), 'recovery native backend changed')
        require(digest(journal.read('approval.json')) == intent['approval_sha256'], 'durable approval changed')
        for name, expected in intent['assets_sha256'].items():
            body = journal.read(name)
            require(body is not None and digest(body) == expected, 'durable asset changed: ' + name)

    def _source(self, intent):
        body = self.backend.source(intent['patch']['path'], MAX_CHECKPOINT)
        require(digest(body) == intent['approval']['source_sha256'], 'source is an unknown third state; nothing overwritten')

    def _receipt(self, receipt, intent, kind):
        approval = intent['approval']
        before = approval['source_sha256'] if kind == 'patch' else approval['candidate_sha256']
        after = approval['candidate_sha256'] if kind == 'patch' else approval['source_sha256']
        require(receipt.get('schema') == 'hepta.weight.native-artifact-receipt.v1'
                and receipt.get('kind') == kind and receipt.get('source_sha256') == before
                and receipt.get('sha256') == after, 'native receipt identity differs')
        require(all(receipt.get(key) is False for key in ('source_modified', 'production_eligible', 'behavior_evaluated')),
                'unexpected native side-effect/eligibility scope')
        body = self.backend.artifact(receipt, MAX_CHECKPOINT)
        require(digest(body) == after and len(body) == receipt.get('byte_length'), 'native artifact is an unknown third state')
        expected = 'assets/candidate.safetensors' if kind == 'patch' else 'assets/source.safetensors'
        require(digest(body) == intent['assets_sha256'][expected], 'native bytes differ from approved snapshot')
        return receipt

    def _validate(self, journal, intent):
        output = journal.path / ('worker-output-' + uuid.uuid4().hex + '.json')
        parent_pid = os.getpid()
        process = subprocess.Popen([sys.executable, '-I', '-B', str(journal.path / 'assets/validate_worker.py'),
                                    str(journal.path), str(output), str(parent_pid), str(journal.lock)],
                                   pass_fds=(journal.lock,), start_new_session=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            try:
                status = process.wait(timeout=intent['approval']['validation_timeout_seconds'])
            except subprocess.TimeoutExpired:
                raise TimeoutError('trusted validation exceeded its approved deadline; never automatically retry') from None
            require(status == 0, 'trusted worker failed; evaluation may have been consumed')
            body = read_regular(output, 4 << 20)
            return document(body)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()

    def _verify_completion(self, journal, intent, completion, candidate, restored):
        approval = intent['approval']
        required = {'schema': SCHEMA + '.completion', 'intent_sha256': digest(canonical(intent)),
                    'source_sha256': approval['source_sha256'], 'candidate_sha256': approval['candidate_sha256'],
                    'artifact_id': candidate['artifact_id'], 'restored_artifact_id': restored['artifact_id'],
                    'declared_native_backend_identity': approval['backend_identity']}
        for key, value in required.items():
            require(completion.get(key) == value, 'completion identity differs: ' + key)
        for key in ('source_unchanged', 'inverse_full_sha_verified'):
            require(completion.get(key) is True, 'completion integrity flag differs: ' + key)
        for key in ('incumbent_pointer_modified', 'production_admitted', 'quality_replayed'):
            require(completion.get(key) is False, 'completion prohibited-effect flag differs: ' + key)
        audit = journal.read('validation_result.json')
        require(completion.get('validation_result_sha256') == (digest(audit) if audit is not None else None),
                'completion validation-result commitment differs')
        admitted, recovery = completion.get('candidate_admissible_for_offline_review'), completion.get('recovery')
        require(type(admitted) is bool and type(recovery) is bool, 'completion decision types differ')
        expected_outcome = ('rejected_after_interruption' if recovery else
                            ('proposed_for_offline_review' if admitted else 'validator_rejected_or_failed'))
        require(completion.get('outcome') == expected_outcome and not (admitted and recovery),
                'completion decision/recovery scope differs')
        if admitted:
            require(audit is not None, 'positive historical completion has no audit')
            prior = document(audit)
            for key in ('source_sha256', 'candidate_sha256', 'trust_sha256', 'plan_sha256', 'validator_sha256'):
                require(prior.get(key) == approval[key], 'historical audit binding differs: ' + key)
            require(self._admissible(prior), 'positive historical completion disagrees with retained audit')

    @staticmethod
    def _admissible(audit):
        layers = audit.get('layer_budget_pass')
        return (audit.get('candidate_admissible') is True and audit.get('proposed') is True
                and audit.get('private_restored') is True and audit.get('preview_invalid') is False
                and audit.get('source_file_unchanged') is True
                and audit.get('global_budget_pass') is True and audit.get('goal_pass') is True
                and audit.get('budget_stage', {}).get('passed') is True
                and audit.get('quality_stage_called') is True
                and audit.get('production_admitted') is False and audit.get('deployment_performed') is False
                and isinstance(layers, dict) and bool(layers)
                and all(value is True for value in layers.values()))

    def _advance(self, journal, intent, *, fresh):
        phase = 'verify'
        try:
            self._verify_assets(journal, intent)
            self._source(intent)
            complete = journal.read('completion.json')
            if complete is not None:
                candidate = self._receipt(document(journal.read('candidate.json')), intent, 'patch')
                restored = self._receipt(document(journal.read('restored.json')), intent, 'restore')
                completion = document(complete)
                self._verify_completion(journal, intent, completion, candidate, restored)
                return {'schema': SCHEMA + '.historical', 'candidate_admissible_now': False,
                        'historical_completion': completion, 'quality_replayed': False}
            phase = 'native_patch'
            journal.record('patch_started', {'intent_sha256': digest(canonical(intent))})
            candidate = journal.read('candidate.json')
            if candidate is None:
                receipt = self._receipt(self.backend.patch(intent['patch']), intent, 'patch')
                journal.record('candidate', receipt)
            else:
                receipt = self._receipt(document(candidate), intent, 'patch')
            admissible = False
            audit = None
            evaluation_error = None
            if fresh:
                phase = 'validation'
                # This durable marker precedes any import/callback. Recovery never
                # reruns the callback, including a crash between marker and call.
                journal.record('validation_started', {'intent_sha256': digest(canonical(intent)),
                                                      'policy': 'one-attempt-no-automatic-replay'})
                try:
                    audit = self._validate(journal, intent)
                    self._verify_assets(journal, intent)
                    approval = intent['approval']
                    for field in ('source_sha256', 'candidate_sha256', 'trust_sha256', 'plan_sha256', 'validator_sha256'):
                        require(audit.get(field) == approval[field], 'trusted audit binding differs: ' + field)
                    require(audit.get('production_admitted') is False and audit.get('deployment_performed') is False,
                            'unexpected validator deployment scope')
                    # All budgets AND the quality rule AND verified private recovery.
                    # A tool's generic `ok`, agent claim, or protected label is irrelevant.
                    admissible = self._admissible(audit)
                    journal.record('validation_result', audit)
                except BaseException as error:
                    admissible = False
                    evaluation_error = type(error).__name__
                    journal.record('validation_failed', {'type': evaluation_error, 'retry_authorized': False})
            phase = 'native_restore'
            # Recheck the candidate before requesting any inverse; unknown bytes
            # are never papered over by producing or accepting a different image.
            self._receipt(receipt, intent, 'patch')
            journal.record('restore_started', {'artifact_id': receipt['artifact_id']})
            restored_body = journal.read('restored.json')
            if restored_body is None:
                restored = self._receipt(self.backend.restore(receipt['artifact_id']), intent, 'restore')
                journal.record('restored', restored)
            else:
                restored = self._receipt(document(restored_body), intent, 'restore')
            self._source(intent)
            self._verify_assets(journal, intent)
            completion = {'schema': SCHEMA + '.completion', 'intent_sha256': digest(canonical(intent)),
                          'source_sha256': intent['approval']['source_sha256'],
                          'candidate_sha256': intent['approval']['candidate_sha256'],
                          'declared_native_backend_identity': intent['approval']['backend_identity'],
                          'validation_result_sha256': digest(journal.read('validation_result.json'))
                                                      if journal.read('validation_result.json') is not None else None,
                          'artifact_id': receipt['artifact_id'], 'restored_artifact_id': restored['artifact_id'],
                          'candidate_admissible_for_offline_review': bool(fresh and admissible),
                          'outcome': 'proposed_for_offline_review' if fresh and admissible else
                                     ('rejected_after_interruption' if not fresh else 'validator_rejected_or_failed'),
                          'quality_replayed': False, 'recovery': not fresh,
                          'validation_error_type': evaluation_error,
                          'source_unchanged': True, 'inverse_full_sha_verified': True,
                          'incumbent_pointer_modified': False, 'production_admitted': False,
                          'rollback_scope': 'native inverse creates an immutable original-source replica'}
            journal.record('completion', completion)
            return completion
        except BaseException as error:
            # Append-only failure evidence; do not manufacture completion on an
            # unknown native effect, corrupted artifact, ENOSPC, or failed inverse.
            try:
                journal.record('failure-' + str(time.time_ns()) + '-' + uuid.uuid4().hex,
                               {'phase': phase, 'error_type': type(error).__name__,
                                'candidate_admissible': False, 'completion_published': False,
                                'recovery': 'same original intent only; no quality replay'})
            except BaseException:
                pass
            raise
