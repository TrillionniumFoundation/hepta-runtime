"""Factory/dispatcher fault qualification with an explicitly fake HIA service.

Reads authorized original-E6 evidence, but imports no Actor and executes no
Core/native code. The fake owner applies the host reference word codec and
records complete byte effects in a private SQLite fixture. These observations
are transport/authority tests, never native numerical or model-quality claims.
"""
import argparse
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--worker-root', type=Path, required=True)
    parser.add_argument('--science-dir', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.worker_root.resolve()))
    from weight_runtime import p641_words as words
    from weight_runtime import native_p641 as adapter
    from weight_runtime import native_p641_science as science
    from weight_runtime.native_p641_transaction import PROFILE, P641Transaction
    from weight_runtime.native_factory import hepta_source_identity
    from weight_runtime.transport import Dispatcher
    from weight_runtime.artifacts import PathPolicy
    from weight_runtime.errors import canonical, digest

    start_wall, start_cpu = time.monotonic(), time.process_time()
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    source = out / 'fake_hepta'
    package = source / 'hepta'
    package.mkdir(mode=0o700, parents=True)
    (package / '__init__.py').write_text('# Explicit qualification fixture; not official Hepta.\n')
    (package / 'hia_owned_leases.py').write_text('# Owner fixture lives in qualification driver.\n')
    (package / 'hia_agent_service.py').write_text(
        'SERVICES = {}\nclass HIAAgentService:\n    def __new__(cls, root):\n        return SERVICES[root]\n')
    sys.path.insert(0, str(source))
    fake_module = importlib.import_module('hepta.hia_agent_service')
    source_pin = hepta_source_identity(source)
    worker_files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted((args.worker_root / 'weight_runtime').glob('*.py'))}
    worker_pin = digest(worker_files)

    def descriptor(path):
        return {'path': str(path.resolve()), **words.pin(path.read_bytes())}

    def write(path, value):
        path.write_bytes(canonical(value))
        return descriptor(path)

    def demand(condition, message):
        if not condition:
            raise AssertionError(message)

    class Store:
        def __init__(self, root):
            self.root = root
            root.mkdir(mode=0o700)
            (root / 'artifacts').mkdir(mode=0o700)
            self.db = sqlite3.connect(root / 'state.sqlite3')
            self.db.row_factory = sqlite3.Row
            self.db.execute('CREATE TABLE fixture_marker (fixture TEXT)')
            self.db.commit()
            self.rows = {}

        def put(self, raw, kind, metadata):
            ref = {'id': 'fixture-' + str(len(self.rows)), 'sha256': words.pin(raw)['sha256'],
                   'uri': 'fixture://' + str(len(self.rows))}
            self.rows[ref['id']] = raw, copy.deepcopy(metadata), kind, ref
            return ref

        def get(self, ref, kind=None):
            raw, metadata, actual_kind, reference = self.rows[ref['id']]
            demand(ref == reference and (kind is None or actual_kind == kind), 'fixture artifact mismatch')
            return raw, copy.deepcopy(metadata)

    class Owner:
        def __init__(self, service, owner, binding):
            self.service, self.owner = service, owner
            self.calls, self.closes = [], 0
            db = service.store.db
            db.execute('CREATE TABLE hia_owned_lease_owners_v1 (owner TEXT PRIMARY KEY, binding TEXT, state TEXT)')
            db.execute('CREATE TABLE hia_owned_leases_v1 (owner TEXT, request_id TEXT, request TEXT, lease_id TEXT, lease TEXT, state TEXT, release_result TEXT)')
            db.execute('CREATE TABLE hia_owned_lease_calls_v1 (owner TEXT, request_id TEXT, acquire_request_id TEXT, request TEXT, state TEXT, result TEXT)')
            body = {'schema': 'hepta.hia.owned-slot-leases.v1', 'owner': owner,
                    'session': binding, 'implementation': service.identities}
            db.execute('INSERT INTO hia_owned_lease_owners_v1 VALUES (?,?,?)', (owner, canonical(body).decode(), 'open'))
            db.commit()

        def acquire(self, key, **request):
            demand(key == 'acquire/p641' and request['expected_generation'] == '1'
                   and request['expected_artifact'] == self.service.ref, 'fixture acquire authority')
            self.lease = {'id': 'fixture-lease', 'generation': '1', 'artifact': self.service.ref,
                          'slot': request['target_slot']}
            self.service.store.db.execute('INSERT INTO hia_owned_leases_v1 VALUES (?,?,?,?,?,?,?)',
                (self.owner, key, canonical(request).decode(), self.lease['id'], canonical(self.lease).decode(), 'active', None))
            self.service.store.db.commit()
            return self.lease

        def invoke(self, acquire_request_id, request_id, function, arguments):
            demand(acquire_request_id == 'acquire/p641' and function == words.FUNCTION, 'fixture invocation authority')
            patch, payload = [bytes.fromhex(x['bytes_hex']) for x in arguments]
            code, actual = words.reference(patch, payload)
            demand(code == 0, 'fixture patch codec rejected')
            if self.service.fault == 'different_forward' and request_id == 'native/forward':
                actual = payload  # Returned bytes disagree with the authorized candidate.
            buffers = []
            for i, raw in enumerate((patch, actual)):
                metadata = {'argument': i, 'artifact': self.service.ref, 'function': function,
                            'generation': '1', 'lease': self.lease['id'], 'termination_confirmed': True}
                ref = self.service.store.put(raw, 'invocation-buffer', metadata)
                buffers.append({'argument': i, 'kind': 'readbuf' if i == 0 else 'mutbuf',
                                'byte_length': len(raw), 'sha256': words.pin(raw)['sha256'], 'artifact': ref})
            result = {'termination_confirmed': True, 'status': 'returned', 'values': [0],
                      'generation': '1', 'artifact': self.service.ref, 'buffers': buffers}
            self.calls.append({'request_id': request_id, 'actual_input': words.pin(payload), 'actual_output': words.pin(actual)})
            request = {'acquire_request_id': acquire_request_id, 'function': function,
                       'arguments': arguments, 'lease': self.lease}
            self.service.store.db.execute('INSERT INTO hia_owned_lease_calls_v1 VALUES (?,?,?,?,?,?)',
                (self.owner, request_id, acquire_request_id, canonical(request).decode(), 'complete', canonical(result).decode()))
            self.service.store.db.commit()
            if self.service.fault == request_id:
                raise RuntimeError('injected: byte effect committed, invocation ACK lost')
            return result

        def close(self, *, expected_acquisitions):
            demand(set(expected_acquisitions) == {'acquire/p641'}, 'fixture close mapping')
            self.closes += 1
            release = {'artifact_retained': True, 'generation': '1', 'released': True}
            self.service.store.db.execute("UPDATE hia_owned_leases_v1 SET state='released',release_result=?", (canonical(release).decode(),))
            self.service.store.db.execute("UPDATE hia_owned_lease_owners_v1 SET state='closed'")
            self.service.store.db.commit()
            if self.service.fault == 'close':
                raise RuntimeError('injected: owner release committed, close ACK lost')
            return {'closed': True, 'active': [], 'blocked': [], 'state': 'closed'}

    class Service:
        identities = {'fixture': 'explicit-fake-owner-no-native'}

        def __init__(self, root, fault=None):
            self.store = Store(root)
            self.fault, self.owner_count, self.owned, self.handle_closes = fault, 0, None, 0
            metadata = {'signatures': {words.FUNCTION: {'abi': 'hepta.hia.agent.borrowed-byte-snapshots.v1',
                        'params': ['readbuf', 'mutbuf'], 'returns': ['u32'], 'max_buffer_bytes': words.ABI_LIMIT}},
                        'foreign_buffer_exports': [[words.FUNCTION, words.ABI_LIMIT]]}
            self.ref = self.store.put(b'EXPLICIT_FAKE_NOT_EXECUTABLE', 'native', metadata)

        def owned_slot_leases(self, owner, binding):
            self.owner_count += 1
            demand(self.owner_count == 1, 'owner recreated')
            self.owned = Owner(self, owner, binding)
            return self.owned

        def close(self):
            self.handle_closes += 1

    science_dir = args.science_dir.resolve()
    names = {'before': 'before.private.json.gz', 'candidate': 'candidate.private.json.gz',
             'learner': 'learner.private.json.gz', 'recipe': 'recipe.f64le', 'seal': 'seal.json',
             'materialization': 'materialization.json', 'result': 'result.json', 'rollback': 'rollback.json'}
    science_files = {k: descriptor(science_dir / name) for k, name in names.items()}
    science_binding = science.check({k: Path(desc['path']).read_bytes() for k, desc in science_files.items()})
    reports = {}

    def fixture(label, fault=None, bad=None):
        root = out / label
        root.mkdir(mode=0o700)
        service = Service(root / 'service', fault)
        fake_module.SERVICES[str(service.store.root)] = service
        image, metadata = service.store.get(service.ref)
        source_guard = root / 'source_guard.py'
        source_guard.write_text('# immutable fixture source identity\n')
        word_profile = {'schema': PROFILE, 'owner': 'p641/fake-' + label,
            'source_files': {'fixture': descriptor(source_guard)},
            'before_checkpoint': science_files['before'], 'before_network': descriptor(science_dir / 'BEFORE.f64le'),
            'stage_network': descriptor(science_dir / 'STAGE.f64le'),
            'radius': '708199901541993/1125899906842624', 'kernel_source': descriptor(args.kernel),
            'native_artifact': service.ref, 'native_image': words.pin(image),
            'native_metadata_sha256': digest(metadata), 'target_slot': 'p641/fake-' + label,
            'generation': '1', 'service_identity': service.identities, 'max_native_calls': 2}
        contract = {'schema': adapter.CONTRACT_SCHEMA, 'service': 'patch', 'word_profile': word_profile,
                    'science_files': copy.deepcopy(science_files), 'science_binding': science_binding,
                    'candidate_key': adapter.candidate_key(word_profile, science_binding)}
        if label == 'science_changed':
            mutable = root / 'mutable_result.json'
            mutable.write_bytes((science_dir / 'result.json').read_bytes())
            contract['science_files']['result'] = descriptor(mutable)
        if bad == 'before':
            word_profile['before_network']['sha256'] = '0' * 64
        elif bad == 'image':
            word_profile['native_image']['sha256'] = '0' * 64
        elif bad == 'prior_quality':
            contract['science_files']['result']['sha256'] = '0' * 64
        contract_desc = write(root / 'CONTRACT.json', contract)
        profile = {'schema': adapter.PROFILE_SCHEMA, 'worker_package_sha256': worker_pin,
            'services': {'patch': {'state_root': str(service.store.root), 'implementation': service.identities}},
            'contract_sha256': contract_desc['sha256'], 'parameter_sha256': words.BASE_CHECKPOINT['sha256'],
            'quality_result_sha256': science.RESULT, 'max_native_invocations': 2, 'max_new_owners': 1}
        manifest = {'schema': adapter.AUTHORITY_SCHEMA, 'provider': 'hia_owned_v1',
                    'profile': profile, 'p641_contract': contract_desc}
        manifest_desc = write(root / 'MANIFEST.json', manifest)
        authority = {'native_manifest': manifest_desc['path'], 'native_manifest_sha256': manifest_desc['sha256'],
            'hepta_source': str(source), 'hepta_source_sha256': source_pin, 'worker_package_sha256': worker_pin,
            'native_service_roots': [str(service.store.root)]}
        params = {'provider': 'hia_owned_v1', 'expected_profile_sha256': digest(profile),
            'input_roots': [str(science_dir), str(args.kernel.parent.resolve()), str(root)],
            'output_root': str(root / 'output')}
        open_request = {'id': 'open', 'op': 'open', 'params': params}
        analyze_request = {'id': 'original', 'op': 'analyze', 'params': {
            'analysis_kind': adapter.ANALYSIS_KIND, 'expected_contract_sha256': contract_desc['sha256'],
            'candidate_ref': {'key': contract['candidate_key']}}}
        return root, service, authority, open_request, analyze_request, source_guard

    def counts(service):
        return {'fake_calls': len(service.owned.calls) if service.owned else 0,
                'fake_owner_creations': service.owner_count,
                'fake_owner_close_attempts': service.owned.closes if service.owned else 0}

    cases = [('success', None, None), ('forward_ack_lost', 'native/forward', None),
             ('inverse_ack_lost', 'native/inverse', None), ('close_ack_lost', 'close', None),
             ('prior_rejection_journal_lost', None, None), ('inverse_terminal_journal_lost', None, None),
             ('different_forward', 'different_forward', None),
             ('bad_before', None, 'before'), ('bad_image', None, 'image'), ('bad_prior_quality', None, 'prior_quality'),
             ('source_changed', None, None), ('science_changed', None, None), ('close_without_analyze', None, None)]
    for label, fault, bad in cases:
        root, service, authority, opening, analyze, source_guard = fixture(label, fault, bad)
        dispatch = Dispatcher('ws_fake_' + label, native_authority=authority)
        opened = dispatch.handle(opening)
        if bad:
            demand(opened['ok'] is False and counts(service)['fake_calls'] == service.owner_count == 0,
                   'bad descriptor reached an owner')
            reports[label] = {'passed': True, 'open_response': opened, **counts(service)}
            dispatch.session.detach()
            service.store.db.close()
            continue
        demand(opened['ok'] is True and opened['result']['fresh_official_leases'] == 0
               and service.owner_count == 0, 'open must not create owner or lease')
        if label == 'close_without_analyze':
            closed = dispatch.handle({'id': 'close', 'op': 'close', 'params': {}})
            demand(closed['ok'] and closed['result']['cleanup_confirmed'] and service.owner_count == 0, 'empty close')
            reports[label] = {'passed': True, 'close_response': closed, **counts(service)}
            dispatch.session.detach(); service.store.db.close(); continue
        if label == 'source_changed':
            source_guard.write_text('# changed identity\n')
        if label == 'science_changed':
            (root / 'mutable_result.json').write_bytes(b'{}\n')
        tx = dispatch.session.p641.transaction
        if label in ('prior_rejection_journal_lost', 'inverse_terminal_journal_lost'):
            original_write = tx._write
            failing_name = ('PRIOR_QUALITY_REJECTION.json' if label.startswith('prior_') else 'inverse.terminal.json')

            def fail_write(name, payload, *, original=original_write, target=failing_name):
                if name == target:
                    raise OSError('injected durability failure before ' + name)
                original(name, payload)
            tx._write = fail_write
        first = dispatch.handle(analyze)
        demand(first['ok'], 'typed response expected')
        expected = 'ROLLED_BACK' if label == 'success' else 'NOT_EVALUATED' if label in ('source_changed', 'science_changed') else 'UNKNOWN'
        demand(first['result']['status'] == expected, 'unexpected first outcome: ' + repr(first))
        before = counts(service)
        replay = dispatch.handle(analyze)
        demand(canonical(replay) == canonical(first), 'same request response changed')
        changed = copy.deepcopy(analyze); changed['params']['candidate_ref']['key'] = '0' * 64
        conflict = dispatch.handle(changed)
        demand(conflict['ok'] is False and conflict['error']['code'] == 'IDEMPOTENCY_CONFLICT', 'same-key mutation admitted')
        new = {**analyze, 'id': 'new-key'}
        blocked = dispatch.handle(new)
        demand(blocked['ok'] and blocked['result']['status'] == 'NOT_EVALUATED', 'new request replayed original attempt')
        cold = Dispatcher('ws_fake_' + label, native_authority=authority)
        cold_open = cold.handle(opening)
        if label in ('source_changed', 'science_changed'):
            demand(cold_open['ok'] is False, 'changed source cold admission')
        else:
            demand(cold_open['ok'], 'cold admission failed')
            cold_same = cold.handle(analyze)
            demand(canonical(cold_same) == canonical(first), 'cold response did not remain historical')
            cold_new = cold.handle({**analyze, 'id': 'cold-new-key'})
            demand(cold_new['ok'] and cold_new['result']['status'] == 'NOT_EVALUATED', 'cold new-key replay')
            direct = cold.session.p641.dispatch('analyze', analyze['params'], request_id='original')
            if label == 'success':
                demand(direct['status'] == 'HISTORICAL_RECEIPT' and direct['current_model_state_asserted'] is False,
                       'receipt incorrectly asserts current model state')
            else:
                demand(direct['status'] == 'UNKNOWN', 'cold UNKNOWN changed')
        closed = dispatch.handle({'id': 'close', 'op': 'close', 'params': {}})
        demand(closed['ok'] and closed['result']['closed'] == (label == 'success'), 'close invented confirmation')
        demand(counts(service) == before, 'replay, cold-open, or close introduced an effect')
        if label == 'different_forward':
            demand(before['fake_calls'] == 1 and before['fake_owner_close_attempts'] == 0,
                   'mismatched forward authorized inverse or release')
        if service.owned and len(service.owned.calls) == 2:
            demand(service.owned.calls[1]['actual_input'] == service.owned.calls[0]['actual_output'], 'inverse did not use actual stage')
        if label == 'success':
            directory = root / 'output/p641'
            demand((directory / 'ACTUAL_STAGE.private.json.gz').read_bytes() == (science_dir / names['candidate']).read_bytes(),
                   'complete candidate differs')
            demand((directory / 'RESTORED.private.json.gz').read_bytes() == (science_dir / names['before']).read_bytes(),
                   'complete original gzip not restored')
            # A different output root cannot obtain a new owner under this authority.
            replacement = copy.deepcopy(opening)
            replacement['params']['output_root'] = str(root / 'replacement-output')
            replacement_dispatch = Dispatcher('ws_fake_replacement', native_authority=authority)
            replacement_answer = replacement_dispatch.handle(replacement)
            demand(replacement_answer['ok'] is False and service.owner_count == 1, 'new journal recreated original owner')
            replacement_dispatch.session.detach()
            # A historical DONE is insufficient if the current lease rows change.
            service.store.db.execute("UPDATE hia_owned_leases_v1 SET state='active'")
            service.store.db.commit()
            observed = cold.session.p641.dispatch('close', {}, request_id='read-current')
            demand(observed['closed'] is False and observed['new_native_calls'] == 0, 'stale DONE declared current cleanup')
            service.store.db.execute("UPDATE hia_owned_leases_v1 SET state='released'")
            original_lease = service.store.db.execute('SELECT lease FROM hia_owned_leases_v1').fetchone()[0]
            changed_lease = json.loads(original_lease); changed_lease['slot'] += '-changed'
            service.store.db.execute('UPDATE hia_owned_leases_v1 SET lease=?', (canonical(changed_lease).decode(),))
            service.store.db.commit()
            demand(cold.session.p641.dispatch('close', {}, request_id='read-lease')['closed'] is False,
                   'changed generation-one lease identity declared cleanup')
            service.store.db.execute('UPDATE hia_owned_leases_v1 SET lease=?', (original_lease,))
            service.store.db.execute("UPDATE hia_owned_lease_calls_v1 SET result='{}' WHERE request_id='native/inverse'")
            service.store.db.commit()
            demand(cold.session.p641.dispatch('close', {}, request_id='read-call')['closed'] is False,
                   'changed complete call receipt declared cleanup')
            demand(counts(service) == before, 'read-only rejection introduced an effect')
        reports[label] = {'passed': True, 'first_status': expected, **before,
            'additional_effects_from_replay_new_key_cold_or_close': 0,
            'actual_fake_byte_effects': service.owned.calls if service.owned else [],
            'closed': closed['result']['closed'], 'source': 'explicit fake owner/reference codec'}
        cold.session.detach(); dispatch.session.detach(); service.store.db.close()

    # Cold-constructor failure must not leak the local journal lock handle.
    root, service, authority, opening, analyze, _ = fixture('cold_constructor_fd')
    original = Dispatcher('ws_fake_fd', native_authority=authority)
    demand(original.handle(opening)['ok'], 'fd fixture open')
    tx = original.session.p641.transaction
    bad_profile = copy.deepcopy(tx.profile); bad_profile['owner'] += '-other'
    fd_count = len(list(Path('/proc/self/fd').iterdir()))
    try:
        P641Transaction(service, tx.policy, tx.directory, bad_profile, create=False)
    except ValueError:
        pass
    else:
        raise AssertionError('mismatched cold profile admitted')
    demand(fd_count == len(list(Path('/proc/self/fd').iterdir())), 'cold constructor leaked lock FD')
    reports['cold_constructor_fd'] = {'passed': True, **counts(service), 'fd_count_unchanged': True}
    original.session.detach(); service.store.db.close()

    result = {'passed': True, 'scope': 'pure local authority/dispatcher/fault qualification with fake HIA',
        'cases': len(reports), 'Core_calls': 0, 'native_calls': 0, 'Actor_calls': 0, 'fit_calls': 0,
        'fake_word_invocations': sum(x['fake_calls'] for x in reports.values()),
        'Python': sys.version,
        'worker_source_sha256': worker_pin, 'worker_files': worker_files,
        'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'wall_seconds': time.monotonic() - start_wall, 'CPU_seconds': time.process_time() - start_cpu,
        'reports': reports}
    write(out / 'RESULT.json', result)
    print(json.dumps({k: result[k] for k in ('passed', 'cases', 'Core_calls', 'native_calls', 'Actor_calls', 'fake_word_invocations', 'wall_seconds')}))


if __name__ == '__main__':
    main()
