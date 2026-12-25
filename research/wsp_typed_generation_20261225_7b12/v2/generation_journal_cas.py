# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One complete-snapshot publication head in the original Runtime journal.

HIA owns parameter transformation. This Python layer owns immutable artifacts,
SQLite publication, resident-instance binding and result-delivery fencing. The
quality decision is an exact, preverified scientific receipt selected by the
trusted controller before this session, never an Agent-supplied true flag.
"""
from copy import deepcopy
import uuid
from snapshot_contract import Snapshot, parse_snapshot, pin, need
from owned_patch_bridge import OwnedPatchBridge, NAMESPACE, canonical, digest, Unresolved
from fresh_head_loader import (validate_profile, environment, _check_head, load_fresh,
                               CandidateDiscarded, ActiveStateChanged, ActiveStateUnverified)
from quality_receipt import derive_quality, QUALITY_ENVIRONMENT

PREFIX = 'wsp_pocket_six_f32_'


def exact_digest(value):
    return type(value) is str and len(value) == 64 and set(value) <= set('0123456789abcdef')


def exact_pin(value, maximum):
    return (type(value) is dict and set(value) == {'bytes', 'sha256'}
            and type(value['bytes']) is int and 0 < value['bytes'] <= maximum
            and exact_digest(value['sha256']))


class ResidentHeads:
    """Private worker registry; it never determines the published generation."""
    def __init__(self, profile, torch):
        self.profile = validate_profile(profile)
        self.profile_sha = digest(self.profile)
        self.torch = torch
        self.session = uuid.uuid4().hex  # Resource identity, not a scientific draw.
        self.entries = {}

    def register(self, owner, generation, epoch, receiver, snapshot, receipt):
        need(digest(self.profile) == self.profile_sha, 'immutable resident profile changed')
        need(type(snapshot) is Snapshot and snapshot == parse_snapshot(snapshot.raw, pin(snapshot.raw)),
             'complete immutable resident snapshot required')
        need(not any(entry['receiver'] is receiver for entry in self.entries.values()),
             'a worker cannot be silently rebound across generations or epochs')
        need(environment(self.torch, self.profile['device']) == self.profile['numeric'],
             'resident numeric profile differs')
        _check_head(receiver, self.torch, self.profile, snapshot=snapshot)
        token = {'schema': 'hepta.pocket-six-f32-resident.v1', 'owner': owner,
                 'registry_session': self.session, 'sequence': len(self.entries),
                 'generation': generation, 'epoch': epoch,
                 'snapshot_sha256': pin(snapshot.raw)['sha256'], 'profile_sha256': self.profile_sha,
                 'load_receipt_sha256': digest(receipt)}
        key = digest(token)
        self.entries[key] = {'token': deepcopy(token), 'receiver': receiver,
                             'snapshot': snapshot, 'receipt': deepcopy(receipt)}
        return deepcopy(token)

    def checked(self, token):
        need(digest(self.profile) == self.profile_sha, 'immutable resident profile changed')
        need(type(token) is dict and token.get('registry_session') == self.session,
             'worker is unavailable in this original process; historical data is not an execution permit')
        entry = self.entries.get(digest(token))
        need(entry is not None and entry['token'] == token, 'resident worker identity differs')
        need(environment(self.torch, self.profile['device']) == self.profile['numeric'],
             'numeric state changed before worker use')
        _check_head(entry['receiver'], self.torch, self.profile, snapshot=entry['snapshot'])
        return entry

    def discard(self, token):
        # Only the journal decides whether this token was ever published.
        self.entries.pop(digest(token), None)


class SixTensorJournal:
    def __init__(self, bridge, registry, *, quality_contract, create=False):
        need(type(bridge) is OwnedPatchBridge and type(registry) is ResidentHeads,
             'typed original Runtime bridge and private worker registry required')
        need(registry.profile_sha == bridge.binding['load_profile_sha256'], 'load profile binding differs')
        self.bridge, self.service, self.store = bridge, bridge.service, bridge.service.store
        self.registry = registry
        q = deepcopy(quality_contract)
        need(type(q) is dict and set(q) == {'schema', 'scope', 'parent', 'candidate',
            'budget_anchor', 'evidence', 'numeric_evidence', 'source_closure_sha256', 'preverified_decision',
            'authority', 'production_authority'}
            and q['schema'] == 'hepta.pocket-six-f32-frozen-quality.v1'
            and q['scope'] == 'isolated-original-head-six-factor-development-only'
            and q['parent'] == pin(bridge.plan.parent.raw)
            and q['candidate'] == pin(bridge.plan.candidate.raw)
            and q['budget_anchor'] == registry.profile['budget_anchor_snapshot']
            and exact_pin(q['evidence'], 4 * 1024**2)
            and q['numeric_evidence'] == QUALITY_ENVIRONMENT
            and exact_digest(q['source_closure_sha256'])
            and type(q['preverified_decision']) is bool
            and q['authority'] == 'trusted-controller-frozen-original-scientific-evidence'
            and q['production_authority'] is False
            and digest(q) == bridge.binding['quality_contract_sha256'],
            'exact preverified scientific quality contract required')
        self.quality = q
        self.binding = {'schema': 'hepta.pocket-six-f32-generation-owner.v1',
            'native_owner': bridge.owner_name, 'native_binding_sha256': bridge.binding_sha256,
            'profile_sha256': registry.profile_sha, 'quality_contract': q,
            'parent_snapshot': bridge.plan.parent.identity(),
            'candidate_snapshot': bridge.plan.candidate.identity(),
            'production_authority': False}
        self.owner = NAMESPACE + '/generation-owner/' + digest(self.binding)
        if create:
            with self.store.transaction():
                definitions = [
                  '''CREATE TABLE IF NOT EXISTS wsp_pocket_six_f32_owners(
                    owner TEXT PRIMARY KEY,binding BLOB NOT NULL,head BLOB,
                    next_generation INTEGER NOT NULL,next_epoch INTEGER NOT NULL)''',
                  '''CREATE TABLE IF NOT EXISTS wsp_pocket_six_f32_versions(
                    owner TEXT NOT NULL,generation INTEGER NOT NULL,body BLOB NOT NULL,
                    PRIMARY KEY(owner,generation))''',
                  '''CREATE TABLE IF NOT EXISTS wsp_pocket_six_f32_operations(
                    owner TEXT NOT NULL,key TEXT NOT NULL,request BLOB NOT NULL,
                    phase TEXT NOT NULL,body BLOB NOT NULL,response BLOB,
                    PRIMARY KEY(owner,key))''',
                  '''CREATE TABLE IF NOT EXISTS wsp_pocket_six_f32_tickets(
                    owner TEXT NOT NULL,key TEXT NOT NULL,body BLOB NOT NULL,
                    state TEXT NOT NULL,response BLOB,PRIMARY KEY(owner,key))''']
                # executescript would implicitly commit an existing SQLite
                # transaction. Keep every DDL and identity write on this one.
                for definition in definitions:
                    self.store.db.execute(definition)
                need(self.store.db.execute('SELECT 1 FROM ' + PREFIX + 'owners WHERE owner=?',
                                           (self.owner,)).fetchone() is None,
                     'generation owner already exists; observe the original owner')
                self.store.db.execute('INSERT INTO ' + PREFIX + 'owners VALUES(?,?,NULL,1,1)',
                                      (self.owner, canonical(self.binding)))
        self._guard()

    def _decode(self, raw):
        import json
        value = json.loads(raw)
        need(canonical(value) == raw, 'noncanonical journal data')
        return value

    def _guard(self):
        self.bridge._guard()
        need(digest(self.registry.profile) == self.bridge.binding['load_profile_sha256'],
             'complete resident profile changed')
        row = self.store.db.execute('SELECT binding FROM ' + PREFIX + 'owners WHERE owner=?',
                                   (self.owner,)).fetchone()
        need(row is not None and row['binding'] == canonical(self.binding), 'original generation owner binding differs')

    def _head(self):
        row = self.store.db.execute('SELECT head FROM ' + PREFIX + 'owners WHERE owner=?', (self.owner,)).fetchone()
        need(row is not None and row['head'] is not None, 'generation owner is not initialized')
        head = self._decode(row['head'])
        need(type(head) is dict and set(head) in (
            {'owner', 'generation', 'epoch', 'fenced', 'pending'},
            {'owner', 'generation', 'epoch', 'fenced', 'pending', 'fence_trigger'})
            and head['owner'] == self.owner
            and type(head['generation']) is int and 0 <= head['generation'] < (1 << 63)
            and type(head['epoch']) is int and 0 <= head['epoch'] < (1 << 63)
            and type(head['fenced']) is bool
            and (head['pending'] is None or type(head['pending']) is str)
            and (head['fenced'] is ('fence_trigger' in head)),
            'typed complete current generation/epoch required')
        return head

    def _expect(self, expected, *, fenced=False):
        head = self._head()
        need(type(expected) is dict and head == expected and head['fenced'] is fenced,
             'complete expected-current owner/generation/epoch differs or is fenced')
        return head

    def _expect_execution(self, expected):
        head = self._head()
        actual = {name: head[name] for name in ('owner', 'generation', 'epoch', 'fenced')}
        need(type(expected) is dict and expected == actual and head['fenced'] is False,
             'execution ticket belongs to a stale or fenced generation/epoch')
        return head

    def _version(self, generation):
        row = self.store.db.execute('SELECT body FROM ' + PREFIX + 'versions WHERE owner=? AND generation=?',
                                   (self.owner, generation)).fetchone()
        need(row is not None, 'complete generation is missing')
        version = self._decode(row['body'])
        need(version['generation'] == generation and type(version['epoch']) is int
             and 0 <= version['epoch'] < (1 << 63)
             and version['worker']['owner'] == self.owner
             and version['worker']['generation'] == generation
             and version['worker']['epoch'] == version['epoch']
             and version['worker']['profile_sha256'] == self.registry.profile_sha
             and version['snapshot'] in (self.bridge.plan.parent.identity(), self.bridge.plan.candidate.identity())
             and version['worker']['snapshot_sha256'] == version['snapshot']['file']['sha256'],
             'complete stored generation binding differs')
        raw, metadata = self.store.get(version['snapshot_artifact'], kind='pocket-six-f32-generation-snapshot.v1')
        need(metadata == {'owner': self.owner, 'snapshot': version['snapshot']}, 'generation artifact owner differs')
        snapshot = parse_snapshot(raw, version['snapshot']['file'])
        need(snapshot.identity() == version['snapshot'], 'complete generation snapshot differs')
        return version, snapshot

    def inspect(self):
        """Historical observation. It neither loads a worker nor grants a ticket."""
        self._guard()
        with self.store.lock:
            head = self._head()
            version, _ = self._version(head['generation'])
            need(version['epoch'] == head['epoch'] or head['fenced'], 'head/version epoch mismatch')
            return {'head': deepcopy(head), 'version': deepcopy(version), 'execution_permit': False}

    def initialize(self, active):
        self._guard()
        snapshot = self.bridge.plan.parent
        receipt = {'schema': 'hepta.pocket-six-f32-initial-resident.v1',
                   'profile_sha256': self.registry.profile_sha, 'snapshot': snapshot.identity(),
                   'fixed_noop_evidence': self.registry.profile['fixed_noop_result'],
                   'new_model_forward_calls': 0, 'quality_recomputed': False}
        token = self.registry.register(self.owner, 0, 0, active, snapshot, receipt)
        with self.store.transaction():
            self._guard()
            row = self.store.db.execute('SELECT head FROM ' + PREFIX + 'owners WHERE owner=?', (self.owner,)).fetchone()
            need(row['head'] is None, 'initial generation is already present')
            artifact = self.store.put(snapshot.raw, 'pocket-six-f32-generation-snapshot.v1',
                                      {'owner': self.owner, 'snapshot': snapshot.identity()})
            version = {'generation': 0, 'epoch': 0, 'parent_generation': None,
                       'snapshot': snapshot.identity(), 'snapshot_artifact': artifact,
                       'worker': token, 'load_receipt': receipt, 'quality': 'frozen-initial-reference'}
            head = {'owner': self.owner, 'generation': 0, 'epoch': 0, 'fenced': False, 'pending': None}
            self.store.db.execute('INSERT INTO ' + PREFIX + 'versions VALUES(?,?,?)', (self.owner, 0, canonical(version)))
            self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=? WHERE owner=?', (canonical(head), self.owner))
        return deepcopy(head)

    def _operation(self, key):
        need(type(key) is str and 1 <= len(key) <= 96 and key.isascii()
             and all(c.isalnum() or c in '_.-' for c in key), 'complete stable operation key required')
        row = self.store.db.execute('SELECT * FROM ' + PREFIX + 'operations WHERE owner=? AND key=?',
                                   (self.owner, key)).fetchone()
        if row is None:
            return None
        return {'request': self._decode(row['request']), 'phase': row['phase'],
                'body': self._decode(row['body']),
                'response': None if row['response'] is None else self._decode(row['response'])}

    def patch(self, key, expected, *, admission=None):
        self._guard()
        request = {'expected': deepcopy(expected), 'plan': self.bridge.plan.identity()}
        with self.store.transaction():
            if admission is not None:
                from journal_admission import check_admission
                check_admission(self, admission, 'prepare')
            old = self._operation(key)
            if old is not None:
                need(old['request'] == request, 'operation key binds another complete request')
                if old['phase'] in ('patched', 'loaded', 'qualified', 'published', 'rejected', 'discarded'):
                    return {'phase': old['phase'], 'body': deepcopy(old['body']),
                            'historical_replay': True, 'new_native_calls': 0,
                            'execution_permit': False}
                raise Unresolved('original stage intent has no complete result; do not repeat it')
            head = self._expect(expected)
            need(head['pending'] is None, 'another original stage is unresolved')
            _, current = self._version(head['generation'])
            need(current.raw == self.bridge.plan.parent.raw, 'transform parent is not the current complete snapshot')
            counters = self.store.db.execute('SELECT next_generation,next_epoch FROM ' + PREFIX + 'owners WHERE owner=?',
                                            (self.owner,)).fetchone()
            generation, epoch = counters['next_generation'], counters['next_epoch']
            need(0 < generation < (1 << 63) - 1 and 0 < epoch < (1 << 63) - 1, 'generation/epoch exhausted')
            body = {'generation': generation, 'epoch': epoch, 'parent_generation': head['generation'],
                    'native_calls_bounds': [0, 1], 'load_calls_bounds': [0, 0]}
            self.store.db.execute('INSERT INTO ' + PREFIX + 'operations VALUES(?,?,?,\'patching\',?,NULL)',
                                  (self.owner, key, canonical(request), canonical(body)))
            self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=?,next_generation=?,next_epoch=? WHERE owner=?',
                                  (canonical({**head, 'pending': key}), generation + 1, epoch + 1, self.owner))
        result = self.bridge.apply('forward')
        raw, _ = self.store.get(result['native_snapshot'], kind='pocket-six-f32-native-snapshot.v1')
        need(raw == self.bridge.plan.candidate.raw, 'native complete candidate differs')
        with self.store.transaction():
            old = self._operation(key)
            need(old['phase'] == 'patching' and old['request'] == request
                 and self._head() == {**expected, 'pending': key}, 'stage changed before native commit')
            new_calls = result['new_native_calls']
            need(type(new_calls) is int and new_calls in (0, 1), 'typed original native replay count required')
            body = {**old['body'], 'native_calls_bounds': [new_calls, new_calls],
                    'retained_original_native_effects': [1, 1], 'native_transform': result}
            self.store.db.execute('UPDATE ' + PREFIX + 'operations SET phase=\'patched\',body=? WHERE owner=? AND key=?',
                                  (canonical(body), self.owner, key))
        return {'phase': 'patched', 'body': deepcopy(body), 'historical_replay': False,
                'new_native_calls': new_calls, 'execution_permit': False}

    def load(self, key, factory, *, admission=None):
        self._guard()
        with self.store.transaction():
            if admission is not None:
                from journal_admission import check_admission
                check_admission(self, admission, 'load')
            operation = self._operation(key)
            need(operation is not None and operation['phase'] == 'patched', 'one completed native stage required')
            head = self._head()
            need(head['pending'] == key and not head['fenced'], 'original pending head required')
            parent, current = self._version(head['generation'])
            active = self.registry.checked(parent['worker'])['receiver']
            body = {**operation['body'], 'load_calls_bounds': [0, 1]}
            self.store.db.execute('UPDATE ' + PREFIX + 'operations SET phase=\'loading\',body=? WHERE owner=? AND key=?',
                                  (canonical(body), self.owner, key))
        phases = []
        def emit(event):
            # Native phase/effect ownership stays in the original Runtime store.
            with self.store.transaction():
                ref = self.store.json({'owner': self.owner, 'operation': key, 'event': event},
                                      'pocket-six-f32-load-phase.v1')
                phases.append(ref)
                row = self._operation(key)
                need(row['phase'] == 'loading', 'load phase ownership changed')
                row['body']['load_phases'] = deepcopy(phases)
                self.store.db.execute('UPDATE ' + PREFIX + 'operations SET body=? WHERE owner=? AND key=?',
                                      (canonical(row['body']), self.owner, key))
        try:
            fresh, receipt = load_fresh(factory, active, current, self.bridge.plan.candidate,
                                       self.registry.profile, self.registry.torch, emit)
            token = self.registry.register(self.owner, body['generation'], body['epoch'], fresh,
                                           self.bridge.plan.candidate, receipt)
        except CandidateDiscarded as error:
            with self.store.transaction():
                row = self._operation(key)
                row['body']['discard_reason'] = type(error.__cause__).__name__
                row['body']['candidate_returned'] = False
                self.store.db.execute('UPDATE ' + PREFIX + 'operations SET phase=\'discarded\',body=? WHERE owner=? AND key=?',
                                      (canonical(row['body']), self.owner, key))
                current_head = self._head()
                need(current_head == head, 'head changed during discard')
                self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=? WHERE owner=?',
                                      (canonical({**head, 'pending': None}), self.owner))
            raise
        except (ActiveStateChanged, ActiveStateUnverified):
            self.fence(head, {'kind': 'active-state-unverified-during-load', 'operation': key})
            raise
        with self.store.transaction():
            row = self._operation(key)
            need(row['phase'] == 'loading' and self._head() == head, 'head changed before load receipt commit')
            row['body'].update(worker=token, load_receipt=receipt, load_calls_bounds=[1, 1])
            self.store.db.execute('UPDATE ' + PREFIX + 'operations SET phase=\'loaded\',body=? WHERE owner=? AND key=?',
                                  (canonical(row['body']), self.owner, key))
        return deepcopy(receipt)

    def qualify(self, key, evidence_bytes, *, admission=None):
        """Consume the controller-frozen original report; no new model scoring."""
        self._guard()
        need(type(evidence_bytes) is bytes and 0 < len(evidence_bytes) <= 4 * 1024**2
             and pin(evidence_bytes) == self.quality['evidence'], 'complete scientific evidence differs')
        need(derive_quality(evidence_bytes, self.bridge.plan.parent, self.bridge.plan.candidate,
                            self.registry.profile) == self.quality,
             'a caller flag cannot replace the trusted frozen report projection')
        with self.store.transaction():
            if admission is not None:
                from journal_admission import check_admission
                check_admission(self, admission, 'validate')
            operation = self._operation(key)
            need(operation is not None, 'original candidate stage required')
            if operation['phase'] in ('qualified', 'published', 'rejected'):
                need(operation['body']['quality']['evidence'] == pin(evidence_bytes), 'quality replay differs')
                return deepcopy(operation['body']['quality'])
            need(operation['phase'] == 'loaded', 'one complete isolated load required')
            head = self._head()
            need(head['pending'] == key and not head['fenced'], 'pending current head differs')
            entry = self.registry.checked(operation['body']['worker'])
            need(entry['snapshot'].raw == self.bridge.plan.candidate.raw, 'loaded candidate differs')
            artifact = self.store.put(evidence_bytes, 'pocket-six-f32-frozen-quality-evidence.v1',
                                      {'owner': self.owner, 'contract_sha256': digest(self.quality)})
            verdict = {'schema': 'hepta.pocket-six-f32-frozen-quality-consumption.v1',
                'contract_sha256': digest(self.quality), 'evidence': pin(evidence_bytes),
                'evidence_artifact': artifact, 'parent': self.quality['parent'],
                'candidate': self.quality['candidate'], 'budget_anchor': self.quality['budget_anchor'],
                'accepted': self.quality['preverified_decision'], 'scope': self.quality['scope'],
                'new_quality_evaluations': 0, 'production_authority': False}
            operation['body']['quality'] = verdict
            phase = 'qualified' if verdict['accepted'] else 'rejected'
            self.store.db.execute('UPDATE ' + PREFIX + 'operations SET phase=?,body=? WHERE owner=? AND key=?',
                                  (phase, canonical(operation['body']), self.owner, key))
            if not verdict['accepted']:
                self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=? WHERE owner=?',
                                      (canonical({**head, 'pending': None}), self.owner))
        if not verdict['accepted']:
            self.registry.discard(operation['body']['worker'])
        return deepcopy(verdict)

    def publish(self, key, *, admission=None):
        self._guard()
        with self.store.transaction():
            if admission is not None:
                from journal_admission import check_admission
                check_admission(self, admission, 'publish')
            operation = self._operation(key)
            need(operation is not None, 'original stage required')
            if operation['phase'] == 'published':
                return deepcopy(operation['response'])  # Historical receipt, not an execution ticket.
            need(operation['phase'] == 'qualified', 'complete positive frozen quality decision required')
            body = operation['body']
            expected = {**operation['request']['expected'], 'pending': key}
            self._expect(expected)
            parent, parent_snapshot = self._version(expected['generation'])
            need(parent_snapshot.raw == self.bridge.plan.parent.raw, 'full current snapshot changed')
            entry = self.registry.checked(body['worker'])
            need(entry['snapshot'].raw == self.bridge.plan.candidate.raw, 'complete loaded candidate changed')
            evidence, metadata = self.store.get(body['quality']['evidence_artifact'],
                                                kind='pocket-six-f32-frozen-quality-evidence.v1')
            need(pin(evidence) == self.quality['evidence']
                 and metadata == {'owner': self.owner, 'contract_sha256': digest(self.quality)}
                 and body['quality']['accepted'] is True, 'original quality evidence changed')
            need(derive_quality(evidence, self.bridge.plan.parent, self.bridge.plan.candidate,
                                self.registry.profile) == self.quality,
                 'publication requires the same complete scientific evidence projection')
            snapshot = entry['snapshot']
            artifact = self.store.put(snapshot.raw, 'pocket-six-f32-generation-snapshot.v1',
                                      {'owner': self.owner, 'snapshot': snapshot.identity()})
            version = {'generation': body['generation'], 'epoch': body['epoch'],
                'parent_generation': parent['generation'], 'predecessor_generation': parent['generation'],
                'snapshot': snapshot.identity(), 'snapshot_artifact': artifact,
                'worker': body['worker'], 'load_receipt': body['load_receipt'], 'quality': body['quality']}
            head = {'owner': self.owner, 'generation': body['generation'], 'epoch': body['epoch'],
                    'fenced': False, 'pending': None}
            reply = {'schema': 'hepta.pocket-six-f32-publication.v1', 'head': head,
                     'snapshot': snapshot.identity(), 'complete_six_tensor_publication': True,
                     'execution_permit': False, 'production_authority': False}
            self.store.db.execute('INSERT INTO ' + PREFIX + 'versions VALUES(?,?,?)',
                                  (self.owner, body['generation'], canonical(version)))
            self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=? WHERE owner=?',
                                  (canonical(head), self.owner))
            self.store.db.execute('UPDATE ' + PREFIX + 'operations SET phase=\'published\',response=? WHERE owner=? AND key=?',
                                  (canonical(reply), self.owner, key))
        return deepcopy(reply)

    def fence(self, expected, trigger, *, admission=None):
        self._guard()
        need(type(trigger) is dict and 0 < len(canonical(trigger)) <= 16384, 'bounded complete failure trigger required')
        with self.store.transaction():
            if admission is not None:
                from journal_admission import check_admission
                check_admission(self, admission, 'fence')
            head = self._expect(expected)
            epoch = self.store.db.execute('SELECT next_epoch FROM ' + PREFIX + 'owners WHERE owner=?',
                                         (self.owner,)).fetchone()['next_epoch']
            need(head['epoch'] < epoch < (1 << 63) - 1, 'monotonic fence epoch exhausted')
            evidence = self.store.json({'owner': self.owner, 'expected': expected, 'trigger': trigger},
                                       'pocket-six-f32-fence-trigger.v1')
            fenced = {**head, 'epoch': epoch, 'fenced': True, 'fence_trigger': evidence}
            self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=?,next_epoch=? WHERE owner=?',
                                  (canonical(fenced), epoch + 1, self.owner))
        return deepcopy(fenced)

    def issue_ticket(self, key, expected):
        """Bind one future private worker use; no bare receiver is returned."""
        self._guard()
        self._operation(key)  # Apply the same closed request-key grammar.
        with self.store.transaction():
            head = self._expect(expected)
            version, _ = self._version(head['generation'])
            self.registry.checked(version['worker'])
            body = {'schema': 'hepta.pocket-six-f32-execution-ticket.v1', 'owner': self.owner,
                    'key': key, 'head': {name: head[name] for name in ('owner', 'generation', 'epoch', 'fenced')},
                    'worker': version['worker'],
                    'snapshot': version['snapshot'], 'external_dispatch_authority': False}
            row = self.store.db.execute('SELECT body,state FROM ' + PREFIX + 'tickets WHERE owner=? AND key=?',
                                       (self.owner, key)).fetchone()
            if row is not None:
                need(row['body'] == canonical(body), 'ticket key binds another complete head')
                return {'ticket': body, 'state': row['state'], 'historical_replay': True}
            self.store.db.execute('INSERT INTO ' + PREFIX + 'tickets VALUES(?,?,?,\'issued\',NULL)',
                                  (self.owner, key, canonical(body)))
            return {'ticket': body, 'state': 'issued', 'historical_replay': False}

    def consume_ticket(self, ticket):
        self._guard()
        with self.store.transaction():
            need(type(ticket) is dict and ticket.get('owner') == self.owner, 'typed original-owner ticket required')
            self._expect_execution(ticket['head'])
            self.registry.checked(ticket['worker'])
            row = self.store.db.execute('SELECT body,state FROM ' + PREFIX + 'tickets WHERE owner=? AND key=?',
                                       (self.owner, ticket['key'])).fetchone()
            need(row is not None and row['body'] == canonical(ticket) and row['state'] == 'issued',
                 'ticket was already consumed, changed or has an unknown dispatch')
            self.store.db.execute('UPDATE ' + PREFIX + 'tickets SET state=\'inflight\' WHERE owner=? AND key=?',
                                  (self.owner, ticket['key']))
        # A trusted fixed worker may now use its private registry entry. This
        # API supplies no generic function, model object or broker permission.
        return {'ticket_sha256': digest(ticket), 'worker': deepcopy(ticket['worker']),
                'external_dispatch_authority': False}

    def complete_ticket(self, ticket, result_identity):
        self._guard()
        need(type(result_identity) is dict and set(result_identity) == {'bytes', 'sha256'}
             and type(result_identity['bytes']) is int and 0 <= result_identity['bytes'] <= 4 * 1024**2
             and exact_digest(result_identity['sha256']),
             'complete private worker result identity required')
        with self.store.transaction():
            self._expect_execution(ticket['head'])  # Recheck after work, before result delivery.
            self.registry.checked(ticket['worker'])
            row = self.store.db.execute('SELECT body,state,response FROM ' + PREFIX + 'tickets WHERE owner=? AND key=?',
                                       (self.owner, ticket['key'])).fetchone()
            need(row is not None and row['body'] == canonical(ticket), 'original ticket differs')
            reply = {'ticket_sha256': digest(ticket), 'head': ticket['head'],
                     'result': deepcopy(result_identity), 'external_dispatch_authority': False}
            if row['state'] == 'done':
                need(row['response'] == canonical(reply), 'terminal result replay differs')
                return deepcopy(reply)
            need(row['state'] == 'inflight', 'one original ticket dispatch required')
            self.store.db.execute('UPDATE ' + PREFIX + 'tickets SET state=\'done\',response=? WHERE owner=? AND key=?',
                                  (canonical(reply), self.owner, ticket['key']))
        return deepcopy(reply)

    def recover_verified_parent(self, key, expected_fenced, factory, *, admission=None):
        """After publication: load the complete approved parent into a new head.

        The current generation must already be durably fenced. This bounded
        version supports the direct original parent, not arbitrary ancestry or
        an unreadable/poisoned device. Such uncertainty remains fenced.
        """
        self._guard()
        request = {'schema': 'hepta.pocket-six-f32-parent-recovery.v1',
                   'expected_fenced': deepcopy(expected_fenced),
                   'parent_snapshot': self.bridge.plan.parent.identity()}
        with self.store.transaction():
            if admission is not None:
                from journal_admission import check_admission
                check_admission(self, admission, 'recover_parent')
            old = self._operation(key)
            if old is not None:
                need(old['request'] == request, 'recovery key binds another original request')
                if old['phase'] == 'restored':
                    return deepcopy(old['response'])
                raise Unresolved('original recovery is incomplete; do not repeat its load')
            head = self._expect(expected_fenced, fenced=True)
            need(head['pending'] is None and 'fence_trigger' in head, 'one original post-publication fence required')
            trigger, _ = self.store.get_json(head['fence_trigger'], kind='pocket-six-f32-fence-trigger.v1')
            need(trigger['owner'] == self.owner and trigger['expected']['generation'] == head['generation'],
                 'original failure trigger belongs to another generation')
            row = self.store.db.execute('SELECT body FROM ' + PREFIX + 'versions WHERE owner=? AND generation=?',
                                       (self.owner, head['generation'])).fetchone()
            need(row is not None, 'published failing generation record is missing')
            failed = self._decode(row['body'])
            need(failed['generation'] == head['generation']
                 and failed['snapshot'] == self.bridge.plan.candidate.identity()
                 and failed['parent_generation'] == 0,
                 'this recovery contract admits only the complete original parent')
            parent, target = self._version(0)
            need(target.raw == self.bridge.plan.parent.raw and parent['quality'] == 'frozen-initial-reference',
                 'approved complete parent content differs')
            # The failed retained artifact may be corrupt. Its private resident
            # must nevertheless be readable and bound before this load; a GPU
            # failure does not authorize us to pretend completion or retry.
            entry = self.registry.checked(failed['worker'])
            need(entry['snapshot'].raw == self.bridge.plan.candidate.raw, 'failed resident identity differs')
            counters = self.store.db.execute('SELECT next_generation,next_epoch FROM ' + PREFIX + 'owners WHERE owner=?',
                                            (self.owner,)).fetchone()
            generation, epoch = counters['next_generation'], counters['next_epoch']
            need(head['generation'] < generation < (1 << 63) - 1
                 and head['epoch'] < epoch < (1 << 63) - 1, 'monotonic recovery counters exhausted')
            body = {'generation': generation, 'epoch': epoch, 'restored_from': 0,
                    'predecessor_generation': head['generation'], 'load_calls_bounds': [0, 1],
                    'new_native_calls': 0, 'fence_trigger': head['fence_trigger']}
            self.store.db.execute('INSERT INTO ' + PREFIX + 'operations VALUES(?,?,?,\'recovery_loading\',?,NULL)',
                                  (self.owner, key, canonical(request), canonical(body)))
            recovery_head = {**head, 'pending': key}
            self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=?,next_generation=?,next_epoch=? WHERE owner=?',
                                  (canonical(recovery_head), generation + 1, epoch + 1, self.owner))
        phases = []
        def emit(event):
            with self.store.transaction():
                self._expect(recovery_head, fenced=True)
                ref = self.store.json({'owner': self.owner, 'recovery': key, 'event': event},
                                      'pocket-six-f32-recovery-phase.v1')
                phases.append(ref)
                operation = self._operation(key)
                need(operation['phase'] == 'recovery_loading', 'original recovery phase changed')
                operation['body']['load_phases'] = deepcopy(phases)
                self.store.db.execute('UPDATE ' + PREFIX + 'operations SET body=? WHERE owner=? AND key=?',
                                      (canonical(operation['body']), self.owner, key))
        fresh, load_receipt = load_fresh(factory, entry['receiver'], entry['snapshot'], target,
                                        self.registry.profile, self.registry.torch, emit)
        worker = self.registry.register(self.owner, generation, epoch, fresh, target, load_receipt)
        with self.store.transaction():
            self._guard()
            self._expect(recovery_head, fenced=True)
            operation = self._operation(key)
            need(operation['phase'] == 'recovery_loading' and operation['request'] == request,
                 'recovery ownership changed before commit')
            _, again = self._version(0)
            need(again.raw == target.raw, 'complete parent content changed before recovery commit')
            self.registry.checked(worker)
            artifact = self.store.put(target.raw, 'pocket-six-f32-generation-snapshot.v1',
                                      {'owner': self.owner, 'snapshot': target.identity()})
            version = {'generation': generation, 'epoch': epoch, 'parent_generation': 0,
                'predecessor_generation': expected_fenced['generation'], 'restored_from': 0,
                'snapshot': target.identity(), 'snapshot_artifact': artifact,
                'worker': worker, 'load_receipt': load_receipt,
                'quality': 'complete-original-approved-parent-restored',
                'fence_trigger': expected_fenced['fence_trigger']}
            new_head = {'owner': self.owner, 'generation': generation, 'epoch': epoch,
                        'fenced': False, 'pending': None}
            reply = {'schema': 'hepta.pocket-six-f32-published-parent-restored.v1',
                     'head': new_head, 'restored_from': 0, 'snapshot': target.identity(),
                     'all_six_tensor_bytes_restored': True, 'in_place_undo_copies': 0,
                     'new_native_calls': 0, 'new_model_forward_calls': 0,
                     'execution_permit': False, 'production_authority': False}
            operation['body'].update(load_calls_bounds=[1, 1], load_receipt=load_receipt, worker=worker)
            self.store.db.execute('INSERT INTO ' + PREFIX + 'versions VALUES(?,?,?)',
                                  (self.owner, generation, canonical(version)))
            self.store.db.execute('UPDATE ' + PREFIX + 'owners SET head=? WHERE owner=?',
                                  (canonical(new_head), self.owner))
            self.store.db.execute('UPDATE ' + PREFIX + 'operations SET phase=\'restored\',body=?,response=? WHERE owner=? AND key=?',
                                  (canonical(operation['body']), canonical(reply), self.owner, key))
        return deepcopy(reply)
