# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Trusted adapter from weight Session commands to the existing full snapshot owner.

The normal installed worker has no instance of this adapter. Its CPU-only
TorchProvider is not relabelled as the original ROCm receiver. A trusted future
embedding must already own that exact receiver and explicitly bind this object.
"""
from copy import deepcopy

from generation_contract import RULES, OPCODES, command as control_command
from generation_journal_cas import SixTensorJournal
from journal_admission import NativeAdmission, retained_control
from native_generation_bridge import NativeGenerationBridge
from owned_patch_bridge import canonical, digest
from fresh_head_loader import CandidateDiscarded
from quality_receipt import derive_quality
from snapshot_contract import need, pin, parse_snapshot
from weight_runtime.generation import GenerationBinding, GenerationPending, GenerationRejected


class SixTensorEndpoint:
    """No wire-selected model, factory, authority, code or boolean quality flag."""
    def __init__(self, *, journal, native, factory, quality_bytes, implementation_sha256):
        need(type(journal) is SixTensorJournal and type(native) is NativeGenerationBridge,
             'exact admitted journal revision and original native lease bridge required')
        need(journal.service is native.service, 'one original Runtime store must own both code and parameter effects')
        need(callable(factory) and type(quality_bytes) is bytes, 'trusted original factory and complete evidence required')
        for value in (implementation_sha256,):
            need(type(value) is str and len(value) == 64 and set(value) <= set('0123456789abcdef'),
                 'complete implementation identity required')
        journal._guard()
        native._guard()
        need(derive_quality(quality_bytes, journal.bridge.plan.parent, journal.bridge.plan.candidate,
                            journal.registry.profile) == journal.quality,
             'trusted original scientific evidence projection differs')
        with journal.store.lock:
            control = retained_control(journal)
            need(control['word'] == 0 and control['head']['pending'] is None
                 and not control['head']['fenced'], 'bind only the newly initialized complete parent')
            parent, snapshot = journal._version(0)
            entry = journal.registry.checked(parent['worker'])
            need(snapshot.raw == journal.bridge.plan.parent.raw and entry['snapshot'].raw == snapshot.raw,
                 'initial complete parent identity differs')
        self.journal, self.native, self.factory = journal, native, factory
        self.quality_bytes = quality_bytes
        self.initial_receiver = entry['receiver']
        self._session = None
        self._disabled = False
        self._closing = False
        self._closed = False
        self.identity = {'domain': 'pocket_six_f32_v1', 'owner_sha256': digest(journal.binding),
            'implementation_sha256': implementation_sha256,
            'load_profile_sha256': journal.registry.profile_sha,
            'quality_authority_sha256': digest(journal.quality),
            'native_reducer_sha256': native.binding_sha256, 'production_authority': False}
        self.identity_sha256 = digest(self.identity)

    def binding_for(self, session):
        self.check_session(session)
        return GenerationBinding(session_id=session.session_id,
            model_id=session.provider.model_id, backend_id=session.provider.backend_id,
            identity=self.identity, executor=self)

    def check_session(self, session):
        need(not self._disabled and digest(self.identity) == self.identity_sha256,
             'generation endpoint was detached or changed')
        need(session.provider is not None and not session.closed
             and getattr(session.provider, 'module', None) is self.initial_receiver,
             'session must already own the exact original receiver, not a reloaded or CPU-converted model')
        need(self._session is None or self._session is session,
             'a second session cannot inherit the resident or journal authority')
        # Attachment is process-local and one-way; no JSON open option reaches it.
        self._session = session
        self.journal._guard()
        need(digest(self.journal.binding) == self.identity['owner_sha256']
             and self.journal.registry.profile_sha == self.identity['load_profile_sha256']
             and digest(self.journal.quality) == self.identity['quality_authority_sha256']
             and self.native.binding_sha256 == self.identity['native_reducer_sha256'],
             'original generation dependency identity changed')

    def _view(self):
        self.journal._guard()
        with self.journal.store.lock:
            return retained_control(self.journal)

    def _observation(self, view):
        version = view['version']
        return {'schema': 'hepta.weight-generation-observation.v1',
            'owner_sha256': self.identity['owner_sha256'], 'expected': deepcopy(view['expected']),
            'published': {'generation': view['head']['generation'], 'epoch': view['head']['epoch'],
                          'fenced': view['head']['fenced'], 'snapshot': deepcopy(version['snapshot']),
                          'load_receipt_sha256': digest(version['load_receipt']),
                          'worker_token_sha256': digest(version['worker'])},
            'pending_transaction': view['head']['pending'],
            'quality_evidence': deepcopy(self.journal.quality['evidence']),
            'current_snapshot': deepcopy(self.journal.quality['parent']),
            'budget_anchor_snapshot': deepcopy(self.journal.quality['budget_anchor']),
            'recorded_control_only': True, 'resident_execution_requalified': False,
            'execution_permit': False, 'production_authority': False}

    def _verify_before(self, kind, transaction_id, view):
        j = self.journal
        if kind == 'fence':
            need(not view['head']['fenced'], 'already fenced state requires observation')
            return
        # The same frozen complete report is checked even for prepare/load.
        need(derive_quality(self.quality_bytes, j.bridge.plan.parent, j.bridge.plan.candidate,
                            j.registry.profile) == j.quality, 'quality evidence or trusted projection changed')
        parent, parent_snapshot = j._version(0)
        need(parent_snapshot.raw == j.bridge.plan.parent.raw, 'complete approved parent differs')
        if kind == 'recover_parent':
            need(view['head']['fenced'] and view['head']['pending'] is None
                 and view['version'].get('parent_generation') == 0
                 and view['version']['snapshot'] == j.bridge.plan.candidate.identity(),
                 'only an already published candidate with original direct parent can recover')
            need(j.registry.checked(view['version']['worker'])['snapshot'].raw == j.bridge.plan.candidate.raw,
                 'failed resident must remain completely readable')
            return
        need(not view['head']['fenced'], 'fenced generation cannot perform this command')
        version, current = j._version(view['head']['generation'])
        need(j.registry.checked(version['worker'])['snapshot'].raw == current.raw,
             'complete current resident and immutable artifact differ')
        if kind == 'prepare':
            need(view['head']['pending'] is None and j._operation(transaction_id) is None
                 and current.raw == j.bridge.plan.parent.raw,
                 'new transaction must use the complete current parent and no pending operation')
            return
        operation = view['operation']
        need(view['head']['pending'] == transaction_id and operation is not None,
             'command does not identify the original pending candidate')
        need(operation['phase'] == {'load':'patched', 'validate':'loaded', 'publish':'qualified'}[kind],
             'candidate phase does not permit this command')
        native_snapshot = operation['body']['native_transform']['native_snapshot']
        raw, metadata = j.store.get(native_snapshot, kind='pocket-six-f32-native-snapshot.v1')
        candidate = parse_snapshot(raw, pin(j.bridge.plan.candidate.raw))
        need(candidate.raw == j.bridge.plan.candidate.raw
             and metadata == {'session_sha256': j.bridge.binding_sha256, 'operation':'forward',
                              'snapshot': j.bridge.plan.candidate.identity()},
             'original complete native candidate differs')
        if kind in ('validate', 'publish'):
            need(j.registry.checked(operation['body']['worker'])['snapshot'].raw == candidate.raw,
                 'complete loaded candidate differs')
        if kind == 'publish':
            need(j.quality['preverified_decision'] is True
                 and operation['body']['quality']['accepted'] is True,
                 'false scientific quality cannot be changed into publication authority')

    def execute(self, command, *, request_id, request_sha256):
        kind, j = command['kind'], self.journal
        view = self._view()
        if kind == 'inspect':
            return self._observation(view)
        if kind == 'observe':
            with j.store.lock:
                operation = j._operation(command['transaction_id'])
            return {'schema': 'hepta.weight-generation-transaction-observation.v1',
                'transaction_id': command['transaction_id'], 'present': operation is not None,
                'phase': None if operation is None else operation['phase'],
                'original_record_sha256': None if operation is None else digest(operation),
                'retained_bounds': None if operation is None else {
                    k: deepcopy(operation['body'].get(k)) for k in ('native_calls_bounds', 'load_calls_bounds')},
                'expected': deepcopy(view['expected']), 'historical_observation_only': True,
                'absence_does_not_authorize_replay': True,
                'execution_permit': False, 'production_authority': False}
        if command['expected'] != view['expected']:
            raise GenerationRejected('expected_current_mismatch')
        transaction_id = command.get('transaction_id')
        try:
            with j.store.lock:
                self._verify_before(kind, transaction_id, view)
        except (ValueError, KeyError, TypeError) as error:
            raise GenerationRejected('original_owner_precondition') from error
        opcode_name = ('validate_allowed' if j.quality['preverified_decision'] else 'validate_denied') \
                      if kind == 'validate' else kind
        opcode = OPCODES[opcode_name]
        # Facts are created only after the actual checks above, not read from wire.
        facts = RULES[opcode][1]
        proposal = self.native.propose([view['word'], int(command['expected']['control_word']),
            control_command(opcode, facts)], request_id=request_id, request_sha256=request_sha256,
            owner_sha256=self.identity['owner_sha256'])
        if proposal['decoded']['code'] != 0:
            raise GenerationRejected('native_state_proposal_rejected')
        admission = NativeAdmission(owner=j.owner, command=kind, request_sha256=request_sha256,
            expected_sha256=view['expected']['head_sha256'], before_word=view['word'],
            after_word=proposal['native_response']['values'][0], native_receipt_sha256=digest(proposal))
        # Each original first transaction checks the complete descriptor again.
        # This closes a cross-process race between the native proposal and IO.
        if kind == 'prepare':
            result = j.patch(transaction_id, view['head'], admission=admission)
        elif kind == 'load':
            try:
                result = j.load(transaction_id, self.factory, admission=admission)
            except CandidateDiscarded as error:
                after = self._view()
                operation = j._operation(transaction_id)
                if (after['head']['pending'] is None and not after['head']['fenced']
                        and operation is not None and operation['phase'] == 'discarded'):
                    raise GenerationRejected('fresh_candidate_discarded') from error
                raise GenerationPending('discard_completion_unverified') from error
        elif kind == 'validate':
            result = j.qualify(transaction_id, self.quality_bytes, admission=admission)
        elif kind == 'publish':
            result = j.publish(transaction_id, admission=admission)
        elif kind == 'fence':
            result = j.fence(view['head'], {'kind':'explicit-isolated-session-request',
                'request_sha256': request_sha256, 'reason': command['reason'],
                'scientific_failure_claimed': False}, admission=admission)
        elif kind == 'recover_parent':
            result = j.recover_verified_parent(transaction_id, view['head'], self.factory, admission=admission)
        else:
            raise GenerationPending('unexpected_closed_command')
        after = self._view()
        need(after['word'] == admission.after_word,
             'completed original journal state differs from the native proposal')
        return {'schema': 'hepta.weight-generation-original-effect.v1', 'command': kind,
            'original_result_sha256': digest(result), 'native_proposal': proposal,
            'observation': self._observation(after),
            'scientific_quality_accepted': j.quality['preverified_decision'],
            'published_by_this_command': kind in ('publish', 'recover_parent'),
            'execution_permit': False, 'production_authority': False}

    def detach(self, session):
        need(self._session is session, 'only the original session can detach this endpoint')
        self._disabled = True
        self._closing = True
        # Existing owned-slot close retains any pending invocation and reports it.
        # It does not destroy a published receiver or release another owner's slot.
        original = self.native.detach()
        self._closed = True
        self._closing = False
        return {'closed':True,'original_owner_close_sha256':digest(original),
                'execution_permit':False,'production_authority':False}

    def observe_closed(self, command, *, session, request_id, request_sha256):
        need(self._session is session and self._disabled and (self._closing or self._closed)
             and command['kind'] in ('inspect','observe'),
             'only original historical observation is permitted during unresolved cleanup')
        need(digest(self.identity) == self.identity_sha256,
             'closing endpoint identity changed')
        view=self._view()
        owner=self.native.observe()
        if command['kind']=='observe':
            with self.journal.store.lock:
                operation=self.journal._operation(command['transaction_id'])
            transaction={'present':operation is not None,
                         'phase':None if operation is None else operation['phase'],
                         'record_sha256':None if operation is None else digest(operation)}
        else:
            transaction=None
        return {'schema':'hepta.weight-generation-closing-observation.v1',
            'observation':self._observation(view),'transaction':transaction,
            'original_native_owner_observation_sha256':digest(owner),
            'original_native_owner':{'exists':owner['exists'],'state':owner['state'],
                'closed':owner['closed'],'active_leases':sum(r['state']=='active' for r in owner['leases']),
                'pending_invocations':len(owner['pending_invocations']),
                'completed_invocations':owner['completed_invocations']},
            'cleanup_confirmed':False,'closing':True,'historical_observation_only':True,
            'new_native_calls':0,'new_model_calls':0,
            'host_source_and_journal_checks_still_performed':True,
            'execution_permit':False,'production_authority':False}
