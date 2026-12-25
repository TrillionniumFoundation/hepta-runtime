# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reusable owner adapter: HIA decides trajectory transitions; SQLite commits.

This is an isolated embedding over existing code leases. It neither adds an
installed MCP tool nor turns a local action ticket into external I/O authority.
"""
import json
from pathlib import Path
import sys

from transition_contract import state, event, edges, decode, NONE
from scalar_bridge import ScalarLeaseBridge, Unresolved
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'root_lottery_v1'))
from bundle_contract import canonical, digest, pin
from lottery_owner import RootLotteryOwner, Refusal
from bootstrap import _fsync_directory, _fsync_regular


class NativeTrajectoryOwner(RootLotteryOwner):
    def __init__(self, root, bundle, quality, native, implementation, save,
                 transition, *, create=False, fault=None):
        if type(transition) is not ScalarLeaseBridge:
            raise Refusal('the typed scalar code-lease bridge is required')
        if native.qualifications.get('trajectory') != transition.qualification:
            raise Refusal('trajectory code identity must be in the complete physical owner binding')
        self.transition = transition
        super().__init__(root, bundle, quality, native, implementation, save,
                         create=create, fault=fault)
        if create:
            self.db.execute('''CREATE TABLE trajectory_requests(
                kind TEXT NOT NULL, key TEXT NOT NULL, request BLOB NOT NULL,
                facts BLOB NOT NULL, state TEXT NOT NULL, response BLOB,
                PRIMARY KEY(kind,key))''')
        elif self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='trajectory_requests'").fetchone() is None:
            self.close()
            raise Refusal('this owner was not created with the trajectory contract; no implicit migration')

    def _identity(self):
        super()._identity()
        self.transition.verify_identity()

    def _episode(self, key):
        row = self.db.execute('SELECT * FROM episodes WHERE key=?', (key,)).fetchone()
        if row is None:
            raise Refusal('unknown original episode')
        body = json.loads(row['body'])
        version, disposition = self._version(body['generation'])
        if disposition != 'approved':
            raise Refusal('episode generation is fenced')
        if (body['owner'] != self.owner_sha or body['bundle'] != self.bundle.sha256 or
                body['epoch'] != version['epoch']):
            raise Refusal('episode identity does not match its complete generation')
        policy = self._read(body['policy'])
        if policy not in (self.bundle.policies['safe'], self.bundle.policies['global']):
            raise Refusal('episode policy is not one complete retained policy')
        return row, body, policy

    def _words(self, body, policy, opcode, expected_cursor, child):
        node = body['node']
        if type(node) is not int or not 0 <= node < len(self.bundle.nodes):
            raise Refusal('episode node is outside its complete graph')
        graph = self.bundle.nodes[node]
        action = policy[node]
        children = [x['child'] for x in graph['branches'].get(str(action), [])]
        if child is not None and (type(child) is not int or not 0 <= child < len(self.bundle.nodes)):
            raise Refusal('observation node is not a bounded exact integer')
        child_tick = 7 if child is None else self.bundle.nodes[child]['tick']
        return [state(node, graph['tick'], body['cursor'], graph['legal_mask'], action,
                      phase=0, ticket=opcode),
                event(opcode, expected_cursor, NONE if child is None else child, child_tick),
                edges(children)]

    def _request(self, kind, key, values):
        self._key(key)
        return {'schema': 'hepta-lottery-trajectory-owner-request-v1', 'kind': kind,
                'key': key, 'owner': self.owner_sha, 'bundle': self.bundle.sha256,
                'implementation': self.implementation['sha256'], **values}

    def _prior(self, kind, key, request):
        row = self.db.execute('SELECT * FROM trajectory_requests WHERE kind=? AND key=?',
                              (kind, key)).fetchone()
        if row is not None and row['request'] != canonical(request):
            raise Refusal('original trajectory request key cannot be rebound')
        return row

    def _facts(self, request, episode_row, body, arguments, ticket):
        return {'request_sha256': digest(request), 'episode_key': episode_row['key'],
                'episode_sha256': pin(episode_row['body'])['sha256'],
                'generation': body['generation'], 'epoch': body['epoch'],
                'graph': self.bundle.manifest['files']['PROGRAM.private.json'],
                'policy': body['policy'], 'arguments': arguments, 'ticket': ticket,
                'qualification': self.transition.qualification['pin']}

    def _validate_facts(self, facts):
        self.bundle.reload()
        self._identity()
        row, body, policy = self._episode(facts['episode_key'])
        if (row['state'] != 'ready' or pin(row['body'])['sha256'] != facts['episode_sha256'] or
                body['policy'] != facts['policy'] or body['generation'] != facts['generation'] or
                body['epoch'] != facts['epoch'] or
                self.bundle.manifest['files']['PROGRAM.private.json'] != facts['graph'] or
                self.transition.qualification['pin'] != facts['qualification']):
            raise Refusal('original trajectory state, graph, policy or native qualification changed')
        return body

    def _native(self, facts, *, observe_only):
        self._validate_facts(facts)
        binding = {'owner': self.owner_sha, 'bundle': self.bundle.sha256,
                   'request_sha256': facts['request_sha256'],
                   'implementation': self.implementation['sha256']}
        if observe_only:
            return self.transition.observe(facts['arguments'], binding)
        return self.transition.invoke_once(facts['arguments'], binding)

    def _record_result(self, kind, key, state_name, response):
        self.db.execute('UPDATE trajectory_requests SET state=?,response=? WHERE kind=? AND key=?',
                        (state_name, canonical(response), kind, key))

    def _replay(self, key, request):
        # Preserve the original parameter-owner replay; trajectory calls have
        # their own strict kind/key rows and never reinterpret these records.
        return super()._replay(key, request)

    def _replay_transition(self, row):
        facts = json.loads(row['facts'])
        self.bundle.reload()
        version, disposition = self._version(facts['generation'])
        if disposition != 'approved' or version['epoch'] != facts['epoch']:
            raise Refusal('original ticket generation is fenced')
        response = json.loads(row['response'])
        if row['state'] == 'rejected':
            raise Refusal('retained native transition rejection: ' + str(response['native_code']))
        self.transition.observe(facts['arguments'], {'owner': self.owner_sha,
            'bundle': self.bundle.sha256, 'request_sha256': facts['request_sha256'],
            'implementation': self.implementation['sha256']})
        if row['kind'] == 'issue':
            ticket = self.db.execute('SELECT state FROM tickets WHERE key=?', (row['key'],)).fetchone()
            response['usable_local_ticket'] = ticket is not None and ticket['state'] == 'issued'
        response.update(replay=True, receipt_only=True, external_dispatch_authority=False)
        return response

    def action(self, episode, key, expected_cursor):
        self._key(episode)
        if type(expected_cursor) is not int or not 0 <= expected_cursor < 8:
            raise Refusal('bounded exact trajectory cursor required')
        request = self._request('issue', key, {'episode': episode, 'expected_cursor': expected_cursor})
        with self._locked():
            prior = self._prior('issue', key, request)
            if prior is not None and prior['state'] != 'pending':
                return self._replay_transition(prior)
            if prior is not None:
                return self._finish_issue(key, json.loads(prior['facts']), observe_only=True)
            self.bundle.reload()
            row, body, policy = self._episode(episode)
            if row['state'] != 'ready':
                raise Refusal('episode is not ready')
            if self.db.execute("SELECT 1 FROM tickets WHERE episode=? AND state IN ('issued','issuing','completing','unknown')", (episode,)).fetchone():
                raise Refusal('an original one-use action ticket is outstanding')
            if self.db.execute('SELECT 1 FROM tickets WHERE key=?', (key,)).fetchone():
                raise Refusal('ticket key already belongs to an original operation')
            arguments = self._words(body, policy, 0, expected_cursor, None)
            ticket = {'schema': 'hepta-root-lottery-action-ticket-v2', 'owner': self.owner_sha,
                'episode': episode, 'generation': body['generation'], 'epoch': body['epoch'],
                'cursor': body['cursor'], 'node': body['node'], 'action': policy[body['node']],
                'policy': body['policy'], 'bundle': self.bundle.sha256,
                'trajectory_qualification': self.transition.qualification['pin']}
            facts = self._facts(request, row, body, arguments, ticket)
            with self._transaction():
                self.db.execute('INSERT INTO trajectory_requests VALUES(?,?,?,?,?,NULL)',
                    ('issue', key, canonical(request), canonical(facts), 'pending'))
                self.db.execute('INSERT INTO tickets VALUES(?,?,?,?,NULL)',
                    (key, episode, canonical(ticket), 'issuing'))
            self.fault('after_trajectory_intent')
            return self._finish_issue(key, facts, observe_only=False)

    def _finish_issue(self, key, facts, *, observe_only):
        native = self._native(facts, observe_only=observe_only)
        decision = decode(native['value'])
        self.fault('after_trajectory_native')
        self._validate_facts(facts)
        ticket_row = self.db.execute('SELECT body,state FROM tickets WHERE key=?', (key,)).fetchone()
        if ticket_row is None or ticket_row['state'] != 'issuing' or ticket_row['body'] != canonical(facts['ticket']):
            raise Refusal('pending original ticket was replaced')
        if decision['code']:
            response = {'native_code': decision['code'], 'native': native,
                        'status': 'rejected', 'external_dispatch_authority': False}
            with self._transaction():
                self.db.execute("UPDATE tickets SET state='rejected' WHERE key=?", (key,))
                self._record_result('issue', key, 'rejected', response)
            raise Refusal('native trajectory refused issuance: ' + str(decision['code']))
        ticket = facts['ticket']
        if (decision['ticket'] != 1 or decision['done'] or
                (decision['node'], decision['cursor'], decision['action']) !=
                (ticket['node'], ticket['cursor'], ticket['action'])):
            raise Refusal('native successful issuance payload does not preserve original ticket identity')
        response = {**ticket, 'native': native, 'replay': False, 'receipt_only': False,
                    'usable_local_ticket': True, 'external_dispatch_authority': False}
        with self._transaction():
            self._validate_facts(facts)
            self.db.execute("UPDATE tickets SET state='issued' WHERE key=?", (key,))
            self._record_result('issue', key, 'complete', response)
        self.fault('after_trajectory_commit')
        return response

    def complete_action(self, key, child, *, request_key):
        """Consume one original ticket under a separate stable completion key.

        A refused observation may be corrected with a new completion request;
        an unknown request may only be observed under its original identity.
        """
        self._key(key)
        if child is not None and (type(child) is not int or not 0 <= child < 396):
            raise Refusal('bounded exact observation node or None required')
        request = self._request('complete', request_key, {'ticket_key': key, 'child': child})
        with self._locked():
            prior = self._prior('complete', request_key, request)
            if prior is not None and prior['state'] != 'pending':
                return self._replay_transition(prior)
            if prior is not None:
                return self._finish_completion(request_key, key, child, json.loads(prior['facts']), observe_only=True)
            self.bundle.reload()
            ticket_row = self.db.execute('SELECT * FROM tickets WHERE key=?', (key,)).fetchone()
            if ticket_row is None or ticket_row['state'] != 'issued':
                raise Refusal('ticket is not issued; observe its original completion request')
            ticket = json.loads(ticket_row['body'])
            row, body, policy = self._episode(ticket_row['episode'])
            if (row['state'] != 'ready' or
                    (body['cursor'], body['node'], body['policy'], body['generation'], body['epoch']) !=
                    (ticket['cursor'], ticket['node'], ticket['policy'], ticket['generation'], ticket['epoch']) or
                    ticket['owner'] != self.owner_sha or ticket['bundle'] != self.bundle.sha256 or
                    ticket['trajectory_qualification'] != self.transition.qualification['pin']):
                raise Refusal('ticket, original trajectory or generation has changed')
            arguments = self._words(body, policy, 1, ticket['cursor'], child)
            facts = self._facts(request, row, body, arguments, ticket)
            with self._transaction():
                self.db.execute('INSERT INTO trajectory_requests VALUES(?,?,?,?,?,NULL)',
                    ('complete', request_key, canonical(request), canonical(facts), 'pending'))
                self.db.execute("UPDATE tickets SET state='completing' WHERE key=?", (key,))
            self.fault('after_trajectory_intent')
            return self._finish_completion(request_key, key, child, facts, observe_only=False)

    def _finish_completion(self, request_key, ticket_key, child, facts, *, observe_only):
        native = self._native(facts, observe_only=observe_only)
        decision = decode(native['value'])
        self.fault('after_trajectory_native')
        body = self._validate_facts(facts)
        ticket_row = self.db.execute('SELECT body,state FROM tickets WHERE key=?', (ticket_key,)).fetchone()
        if ticket_row is None or ticket_row['state'] != 'completing' or ticket_row['body'] != canonical(facts['ticket']):
            raise Refusal('original pending completion ticket was replaced')
        if decision['code']:
            response = {'native_code': decision['code'], 'native': native,
                        'status': 'rejected', 'external_dispatch_authority': False}
            with self._transaction():
                self.db.execute("UPDATE tickets SET state='issued' WHERE key=?", (ticket_key,))
                self._record_result('complete', request_key, 'rejected', response)
            raise Refusal('native trajectory refused completion: ' + str(decision['code']))
        if decision['ticket'] != 2 or decision['action'] != facts['ticket']['action']:
            raise Refusal('native completion payload is not bound to the issued action')
        # The native output decides both the next state and terminal status.
        body['node'], body['cursor'] = decision['node'], decision['cursor']
        estate = 'done' if decision['done'] else 'ready'
        response = {'child': child, 'episode': facts['episode_key'],
                    'cursor': decision['cursor'], 'node': decision['node'], 'state': estate,
                    'request_key': request_key, 'ticket_key': ticket_key, 'native': native,
                    'replay': False, 'receipt_only': False, 'external_dispatch_authority': False}
        with self._transaction():
            self._validate_facts(facts)
            self.db.execute('UPDATE episodes SET state=?,body=? WHERE key=?',
                            (estate, canonical(body), facts['episode_key']))
            self.db.execute("UPDATE tickets SET state='complete',response=? WHERE key=?",
                            (canonical(response), ticket_key))
            self._record_result('complete', request_key, 'complete', response)
        self.fault('after_trajectory_commit')
        return response

    def transition_status(self, kind, key):
        """Observe original request custody; never compute or apply a transition."""
        if kind not in ('issue', 'complete'):
            raise Refusal('unknown trajectory request kind')
        self._key(key)
        with self._locked():
            self.bundle.reload()
            row = self.db.execute('SELECT * FROM trajectory_requests WHERE kind=? AND key=?', (kind, key)).fetchone()
            if row is None:
                return {'present': False, 'observation_only': True, 'execution_authority': False}
            facts = json.loads(row['facts'])
            binding = {'owner': self.owner_sha, 'bundle': self.bundle.sha256,
                       'request_sha256': facts['request_sha256'],
                       'implementation': self.implementation['sha256']}
            try:
                observed = self.transition.observe(facts['arguments'], binding)
            except (Unresolved, OSError, ValueError, KeyError, TypeError):
                observed = None
            return {'present': True, 'state': row['state'], 'request_sha256': facts['request_sha256'],
                    'original_native_completion': observed, 'observation_only': True,
                    'execution_authority': False, 'new_native_calls': 0}


def open_trajectory_owner(root, bundle, quality, native, implementation, save,
                          transition, *, create=False, fault=None):
    """Reuse the original durable constructor checks with the new owner type."""
    path = Path(root).absolute()
    if path != path.resolve(strict=False):
        raise Refusal('owner path must be canonical without aliases')
    if create:
        if path.exists() or path.is_symlink() or not path.parent.is_dir() or path.parent.is_symlink():
            raise Refusal('fresh owner below an existing canonical parent required')
    else:
        if not path.is_dir() or path.is_symlink():
            raise Refusal('original owner directory is missing')
        for name in ('owner.sqlite', 'OWNER.json', 'owner.lock'):
            value = path / name
            if not value.is_file() or value.is_symlink():
                raise Refusal('original metadata is missing; no implicit database creation')
    owner = NativeTrajectoryOwner(path, bundle, quality, native, implementation, save,
                                  transition, create=create, fault=fault)
    try:
        for name in ('owner.lock', 'OWNER.json', 'owner.sqlite', 'owner.sqlite-wal'):
            value = path / name
            if value.exists():
                _fsync_regular(value)
        _fsync_directory(path / 'objects')
        _fsync_directory(path)
        _fsync_directory(path.parent)
        return owner
    except BaseException:
        owner.close()
        raise
