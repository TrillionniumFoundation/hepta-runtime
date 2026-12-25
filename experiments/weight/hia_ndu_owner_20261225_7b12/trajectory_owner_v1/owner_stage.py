# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen isolated owner faults; no model, DP or payoff sampling."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import traceback
from owner_preflight import ROOT, RUNTIME, Record, enter_stage, pin, read
from scalar_bridge import ScalarLeaseBridge, Unresolved
from trajectory_owner import open_trajectory_owner, Refusal
sys.path.insert(0, str(RUNTIME / 'root_lottery_v1'))
from bundle_contract import Bundle, WORLD_SHA, canonical
from selector_contract import parameter
from native_bridge import NativeBridge
from quality import QualityAuthority


class Injected(RuntimeError):
    pass


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def run(protocol, out, writer, record):
    save = writer.save
    clone = out / 'complete-bundle'
    clone.mkdir(mode=0o700)
    for path in sorted((RUNTIME / 'root_lottery_v1/bundle').iterdir()):
        if path.is_symlink() or not path.is_file():
            raise ValueError('original complete bundle is not regular')
        save(clone / path.name, path.read_bytes())
    bundle = Bundle(clone, protocol['bundle_manifest_sha256'])
    native = NativeBridge(RUNTIME, protocol['qualifications'], out / 'native', save)
    scalar_output = out / 'scalar'
    scalar_output.mkdir(mode=0o700)
    transition = ScalarLeaseBridge(RUNTIME, protocol['qualifications']['trajectory'], scalar_output, save)
    authority = QualityAuthority(bundle, native)
    owners, checks = [], []
    owner = None
    root_draws = 0

    def counters():
        completed = dispatches = intents = 0
        for directory in scalar_output.iterdir():
            if not directory.is_dir():
                raise ValueError('unexpected scalar custody object')
            intents += (directory / 'INTENT.json').exists()
            dispatches += (directory / 'DISPATCH.json').exists()
            if (directory / 'COMPLETION.json').exists():
                done = read(directory / 'COMPLETION.json')
                if done.get('completed') is True:
                    inv = read(directory / 'INVOCATION.json')
                    rel = read(directory / 'RELEASE.json')
                    need(inv['status'] == 'returned' and inv['termination_confirmed'] is True
                         and rel['released'] is True, 'completion lacks actual return and release')
                    completed += 1
        return {'old_native_intents': native.sequence, 'old_native_completed': native.completed,
                'trajectory_intents': intents, 'trajectory_dispatches': dispatches,
                'trajectory_completed': completed, 'native_completed_total': native.completed + completed,
                'receipt_observations': transition.observed_original_calls}

    def phase(name):
        c = counters()
        record.data.update(counters=c, native_calls_confirmed=c['native_completed_total'],
                           root_OS_entropy_draws_confirmed=root_draws)
        record.phase(name, {'remaining_native_calls': [0, 45 - c['native_completed_total']],
                            'remaining_root_OS_draws': [0, 3 - root_draws]})

    def report(name, value):
        checks.append({'name': name, 'passed': True, **value})
        save(out / ('CHECK_%02d_%s.json' % (len(checks), name)), checks[-1])

    def refuse(name, function):
        before = counters()
        try:
            function()
        except (Refusal, ValueError, Unresolved) as error:
            after = counters()
            need(after['old_native_intents'] == before['old_native_intents']
                 and after['trajectory_dispatches'] == before['trajectory_dispatches'],
                 'a host-only refusal dispatched native code')
            report(name, {'error_type': type(error).__name__, 'new_native_calls': 0})
            return
        raise AssertionError('expected refusal absent: ' + name)

    def open_owner(create=False):
        value = open_trajectory_owner(out / 'owner', bundle, authority, native,
            protocol['implementation'], save, transition, create=create)
        owners.append(value)
        return value

    def cold():
        nonlocal owner
        owner.close(); owners.remove(owner)
        owner = open_owner()

    def begin(key, current):
        nonlocal root_draws
        phase('root_draw_' + key)
        body = owner.begin_episode(key, current, WORLD_SHA)
        root_draws += 1
        need(body['entropy_draw_range'] == [1, 1] and body['native_call_range'] == [1, 1],
             'actual root draw and complete policy selection unconfirmed')
        return body

    def fixture(key, node, current, template):
        # Trusted test setup only, never a production or random-episode API.
        body = dict(template)
        body.pop('native', None)
        body.update(generation=current['generation'], epoch=current['epoch'], node=node,
            cursor=bundle.nodes[node]['tick'], policy_label='global', draw=0,
            policy=owner._put(bundle.policies['global']), entropy_draw_range=[0, 0],
            native_call_range=[0, 0], qualification_fixture=True,
            fixture_scope='fixed original graph node, not OS draw or payoff sample')
        request = {'fixture': key, 'node': node, 'protocol': pin((ROOT / 'OWNER_PROTOCOL.json').read_bytes())}
        owner.db.execute('INSERT INTO episodes VALUES(?,?,?,?)',
                         (key, canonical(request), 'ready', canonical(body)))
        return body

    def next_child(ticket):
        if ticket['action'] in (0, 4, 5):
            return None
        return bundle.nodes[ticket['node']]['branches'][str(ticket['action'])][0]['child']

    def complete(key, ticket, request_key):
        return owner.complete_action(key, next_child(ticket), request_key=request_key)

    def injected(function):
        try:
            function()
        except Injected:
            return
        raise AssertionError('frozen injection did not occur')

    try:
        phase('create_complete_typed_owner')
        owner = open_owner(create=True)
        phase('initialize_verified_safe_parent')
        init = owner.edit('init-safe', {'generation': 0, 'epoch': 0}, parameter(0), initialize=True)
        safe = owner.current()
        need(init['status'] == 'accepted' and safe['k'] == 0, 'safe parent initialization failed')
        episode = begin('actual-safe', safe['current'])
        phase('native_safe_terminal_ticket')
        ticket = owner.action('actual-safe', 'safe-ticket', 0)
        need(ticket['action'] == 4 and not ticket['external_dispatch_authority'], 'wrong complete safe policy')
        before = counters(); cold()
        again = owner.action('actual-safe', 'safe-ticket', 0)
        need(again['replay'] and again['usable_local_ticket']
             and counters()['trajectory_dispatches'] == before['trajectory_dispatches'], 'cold issuance reexecuted')
        refuse('outstanding_ticket', lambda: owner.action('actual-safe', 'other-safe-ticket', 0))
        refuse('noninteger_child', lambda: owner.complete_action('safe-ticket', True, request_key='bool-child'))
        try:
            owner.complete_action('safe-ticket', 0, request_key='wrong-terminal-child')
        except Refusal:
            row = owner.db.execute("SELECT response FROM trajectory_requests WHERE kind='complete' AND key='wrong-terminal-child'").fetchone()
            need(json.loads(row['response'])['native_code'] == 7, 'wrong terminal child not refused natively')
        else:
            raise AssertionError('terminal child accepted')
        refuse('completion_key_rebind', lambda: owner.complete_action('safe-ticket', None, request_key='wrong-terminal-child'))
        terminal = owner.complete_action('safe-ticket', None, request_key='safe-finish')
        need(terminal['state'] == 'done', 'safe terminal transition did not finish')
        before = counters(); cold()
        replay = owner.complete_action('safe-ticket', None, request_key='safe-finish')
        need(replay['replay'] and counters()['trajectory_dispatches'] == before['trajectory_dispatches'],
             'cold completion reexecuted')
        consumed = owner.action('actual-safe', 'safe-ticket', 0)
        need(consumed['receipt_only'] and not consumed['usable_local_ticket'], 'consumed replay became authority')
        refuse('consumed_ticket_new_key', lambda: owner.complete_action('safe-ticket', None, request_key='consume-twice'))
        report('safe_terminal_and_cold_replay', {'initialization': init, 'episode': episode,
            'native_terminal_refusal_code': 7, 'completion': terminal, 'new_native_on_replay': 0})

        phase('publish_actual_fixed_root_lottery')
        accepted = owner.edit('primary', safe['current'], bundle.data['MIX_Q48.f64le'])
        active = owner.current()
        need(accepted['status'] == 'accepted' and active['k'] == bundle.k, 'fixed primary not admitted')
        phase('actual_next_grid_rejection')
        rejected = owner.edit('next-grid', active['current'], parameter(bundle.k + 1))
        need(rejected['status'] == 'rejected' and rejected['live_parameter_publications'] == 0
             and owner.current() == active, 'quality rejection changed complete generation')
        report('actual_parameter_gate_and_refusal', {'accepted': accepted, 'rejected': rejected,
            'budget_anchor': 'E6', 'transaction_parent': 'support_safe_k0',
            'both_laws_improve_over_transaction_parent_claim': False})

        chosen = begin('actual-primary', active['current'])
        phase('one_root_policy_complete_native_trace')
        trace = []
        cursor = 0
        while True:
            key = 'trace-' + str(cursor)
            action = owner.action('actual-primary', key, cursor)
            need(action['policy'] == chosen['policy'] and action['action'] == owner._read(chosen['policy'])[action['node']],
                 'policy changed after the one root draw')
            response = complete(key, action, key + '-complete')
            trace.append({'node': action['node'], 'action': action['action'], 'child': response['child']})
            if response['state'] == 'done':
                break
            cursor = response['cursor']
            need(cursor <= 6, 'finite deadline exceeded')
        need(1 <= len(trace) <= 7, 'trace outside declared domain')
        before = counters()
        root_replay = owner.begin_episode('actual-primary', active['current'], WORLD_SHA)
        need(root_replay['draw'] == chosen['draw'] and root_replay['policy'] == chosen['policy']
             and counters()['old_native_intents'] == before['old_native_intents'], 'root replay redrew or reselected')
        report('actual_once_root_and_complete_trace', {'episode': chosen, 'trace': trace,
            'OS_draws': 1, 'all_following_actions_same_policy': True,
            'observations_are_fixed_legal_graph_fixtures': True, 'new_payoff_samples': 0})

        phase('three_original_continuation_channels')
        for action in (1, 2, 3):
            spec = protocol['fixtures'][str(action)]
            key = 'channel-' + str(action)
            body = fixture(key, spec['node'], active['current'], chosen)
            if action == 1:
                try:
                    owner.action(key, 'stale-cursor', body['cursor'] + 1)
                except Refusal:
                    row = owner.db.execute("SELECT response FROM trajectory_requests WHERE kind='issue' AND key='stale-cursor'").fetchone()
                    need(json.loads(row['response'])['native_code'] == 6, 'stale cursor not natively refused')
                else:
                    raise AssertionError('stale cursor accepted')
            ticket_key = key + '-ticket'
            action_ticket = owner.action(key, ticket_key, body['cursor'])
            need(action_ticket['action'] == action, 'wrong original full-policy channel')
            if action == 1:
                try:
                    owner.complete_action(ticket_key, spec['wrong_child'], request_key='wrong-continuation')
                except Refusal:
                    row = owner.db.execute("SELECT response FROM trajectory_requests WHERE kind='complete' AND key='wrong-continuation'").fetchone()
                    need(json.loads(row['response'])['native_code'] == 7, 'wrong continuation not natively refused')
                    current_body = json.loads(owner.db.execute('SELECT body FROM episodes WHERE key=?', (key,)).fetchone()[0])
                    need(current_body['node'] == body['node'], 'refused observation advanced trajectory')
                else:
                    raise AssertionError('wrong continuation accepted')
            response = complete(ticket_key, action_ticket, key + '-finish')
            need(response['state'] == 'ready' and response['cursor'] == body['cursor'] + 1,
                 'native continuation did not advance one tick')
            report(key, {'source_node': spec['node'], 'response': response,
                'fixed_graph_fixture_not_OS_episode': True})

        node = protocol['fixtures']['1']['node']
        phase('native_reply_loss_before_owner_commit')
        body = fixture('lost-return', node, active['current'], chosen)
        transition.fault = lambda name: (_ for _ in ()).throw(Injected()) if name == 'after_native_return' else None
        injected(lambda: owner.action('lost-return', 'lost-return-ticket', body['cursor']))
        transition.fault = lambda name: None
        before = counters(); cold()
        status = owner.transition_status('issue', 'lost-return-ticket')
        need(status['state'] == 'pending' and status['original_native_completion'] is not None,
             'original completed native call not retained')
        recovered_ticket = owner.action('lost-return', 'lost-return-ticket', body['cursor'])
        need(counters()['trajectory_dispatches'] == before['trajectory_dispatches'], 'pending issue reexecuted')
        complete('lost-return-ticket', recovered_ticket, 'lost-return-finish')
        report('lost_native_return_cold_observation', {'new_native_on_recovery': 0,
            'original_return_and_release_confirmed': True})

        phase('owner_commit_reply_loss')
        body = fixture('lost-commit', node, active['current'], chosen)
        owner.fault = lambda name: (_ for _ in ()).throw(Injected()) if name == 'after_trajectory_commit' else None
        injected(lambda: owner.action('lost-commit', 'lost-commit-ticket', body['cursor']))
        before = counters(); cold()
        recovered_ticket = owner.action('lost-commit', 'lost-commit-ticket', body['cursor'])
        need(recovered_ticket['replay'] and counters()['trajectory_dispatches'] == before['trajectory_dispatches'],
             'committed lost reply executed twice')
        complete('lost-commit-ticket', recovered_ticket, 'lost-commit-finish')
        report('lost_owner_commit_cold_replay', {'new_native_on_replay': 0, 'one_ticket_commit': True})

        phase('complete_graph_replaced_after_native')
        body = fixture('graph-replaced', node, active['current'], chosen)
        graph_path = clone / 'PROGRAM.private.json'
        original_graph = graph_path.read_bytes()
        replacement = bytes([original_graph[0] ^ 1]) + original_graph[1:]
        def replace_graph(name):
            if name == 'after_trajectory_native':
                with graph_path.open('wb') as stream:
                    stream.write(replacement); stream.flush(); os.fsync(stream.fileno())
        owner.fault = replace_graph
        try:
            owner.action('graph-replaced', 'graph-ticket', body['cursor'])
        except ValueError:
            pass
        else:
            raise AssertionError('mid-call graph replacement accepted')
        owner.fault = lambda name: None
        refuse('corrupt_graph_blocks_original_ticket', lambda: owner.action('graph-replaced', 'graph-ticket', body['cursor']))
        save(out / 'GRAPH_FAULT.json', {'original': pin(original_graph), 'observed': pin(graph_path.read_bytes()),
            'scope': 'new task-owned bundle clone only', 'new_parameter_publication': False})
        with graph_path.open('wb') as stream:
            stream.write(original_graph); stream.flush(); os.fsync(stream.fileno())
        before = counters(); cold()
        recovered_ticket = owner.action('graph-replaced', 'graph-ticket', body['cursor'])
        need(counters()['trajectory_dispatches'] == before['trajectory_dispatches'], 'restored closure reexecuted native')
        complete('graph-ticket', recovered_ticket, 'graph-finish')
        report('changed_graph_rejected_then_original_receipt', {'new_native_on_recovery': 0,
            'original_complete_graph_restored_only_in_owned_fixture': True})

        phase('incomplete_original_intents_are_not_reissued')
        for point, key in (('after_trajectory_intent', 'owner-intent-only'),
                           ('after_native_intent', 'native-intent-only')):
            body = fixture(key, node, active['current'], chosen)
            before = counters()
            stop = lambda name, target=point: (_ for _ in ()).throw(Injected()) if name == target else None
            if point == 'after_native_intent':
                transition.fault = stop
            else:
                owner.fault = stop
            injected(lambda: owner.action(key, key + '-ticket', body['cursor']))
            transition.fault = owner.fault = lambda name: None
            need(counters()['trajectory_dispatches'] == before['trajectory_dispatches'], 'pre-dispatch injection called native')
            refuse(key + '-same-key', lambda: owner.action(key, key + '-ticket', body['cursor']))
            refuse(key + '-other-key', lambda: owner.action(key, key + '-alternate', body['cursor']))
            status = owner.transition_status('issue', key + '-ticket')
            need(status['state'] == 'pending' and status['original_native_completion'] is None,
                 'missing completion fabricated')
            report(key, {'original_pending_retained': True, 'fixture_proven_new_native': 0,
                'operational_replay_status': 'unresolved; no automatic reissue'})

        phase('physical_owner_and_competing_connection')
        other = open_owner()
        with owner._locked():
            refuse('competing_owner_lock', lambda: other.action('actual-primary', 'competing-ticket', 0))
        other.close(); owners.remove(other)
        copied = out / 'copied-owner'
        shutil.copytree(owner.root, copied)
        refuse('copied_DB_is_not_original_owner', lambda: open_trajectory_owner(copied, bundle, authority,
            native, protocol['implementation'], save, transition))

        pending = begin('pending-recovery', active['current'])
        phase('original_native_ticket_before_fenced_recovery')
        old_ticket = owner.action('pending-recovery', 'old-generation-ticket', 0)
        corrupt = owner.root / 'objects' / active['parameter']['sha256']
        original_parameter = corrupt.read_bytes()
        need(original_parameter == bundle.data['MIX_Q48.f64le'], 'unexpected current parameter')
        with corrupt.open('wb') as stream:
            stream.write(parameter(bundle.k + 1)); stream.flush(); os.fsync(stream.fileno())
        save(out / 'PUBLISHED_PARAMETER_FAULT.json', {'generation': active['current'],
            'expected': pin(original_parameter), 'observed': pin(corrupt.read_bytes()),
            'scope': 'new isolated owner; actual content mismatch, not scientific regression trigger'})
        refuse('published_corruption_is_unusable', owner.current)
        phase('published_generation_fence_and_verified_parent_restore')
        owner.fault = lambda name: (_ for _ in ()).throw(Injected()) if name == 'after_commit' else None
        injected(lambda: owner.recover_integrity_failure('recover-safe-parent', active['current']))
        before = counters(); cold()
        recovery = owner.recover_integrity_failure('recover-safe-parent', active['current'])
        restored = owner.current()
        need(recovery['replay'] and counters()['old_native_intents'] == before['old_native_intents'],
             'published recovery reply loss reran parent validation')
        need(restored['k'] == 0 and restored['current']['generation'] > active['current']['generation']
             and restored['current']['epoch'] > active['current']['epoch']
             and owner._read(restored['parameter']) == parameter(0), 'verified full parent not restored')
        refuse('fenced_original_ticket', lambda: owner.complete_action('old-generation-ticket',
            next_child(old_ticket), request_key='fenced-complete'))
        refuse('fenced_incomplete_request', lambda: owner.action('owner-intent-only',
            'owner-intent-only-ticket', bundle.nodes[node]['tick']))
        refuse('fenced_completed_ticket_receipt', lambda: owner.action('actual-primary', 'trace-0', 0))
        safe_replay = owner.complete_action('safe-ticket', None, request_key='safe-finish')
        need(safe_replay['replay'] and safe_replay['receipt_only'], 'approved old parent receipt lost')
        report('postpublication_verified_safe_recovery', {'recovery': recovery, 'restored': restored,
            'parent_is_support_safe_k0_not_E6': True, 'new_native_on_recovery_replay': 0,
            'old_generation_tickets_fenced': True, 'corrupt_candidate_forensics_retained': True})

        counts = counters()
        need(native.sequence == native.completed == 13, 'fixed old native call inventory differs')
        need(counts['native_completed_total'] == 31 + 2 * len(trace)
             and counts['native_completed_total'] <= 45
             and counts['trajectory_dispatches'] == counts['trajectory_completed'],
             'actual scalar return/release inventory differs')
        need(root_draws == 3, 'fixed OS root draw inventory differs')
        need(owner.db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok', 'owner SQLite integrity failed')
        slot_observations = {}
        for kind, receipt in protocol['qualifications'].items():
            q = read(Path(receipt['path']))
            service = native.service_type(q['state_root'], artifact_roots=(q['artifact_root'],))
            try:
                observation = service.inspect_slot(q['target_slot'])
                need(observation['in_flight_leases'] == 0, 'original code lease remains active')
                need(observation['active_artifact'] == q['native_artifact'], 'qualified code image changed')
                slot_observations[kind] = observation
            finally:
                service.close()
        save(out / 'FINAL_CODE_SLOTS.json', slot_observations)
        record.data.update(completed=True, native_calls_confirmed=counts['native_completed_total'],
            counters=counts, checks=checks, root_OS_entropy_draws_confirmed=3,
            administrative_UUIDs_created=1, complete_parameter_publications=3,
            actual_payoff_samples=0, actual_complete_control_traces=2,
            original_E6_parameter_updates=0, original_parameter_owner_native_calls=13,
            trajectory_native_calls=counts['trajectory_completed'],
            all_actual_native_leases_released=True, live_MCP_called=False,
            external_action_dispatches=0, final_current=restored,
            host_persistence_is_native_claim=False, fixture_policy_selection_is_random_claim=False,
            fixed_graph_fixture_scope='original global policy at fixed nodes, trusted isolated setup, not sampled episode',
            production_or_population_adoption_claim=False)
        record.phase('qualified', {})
    finally:
        if owner is not None:
            try:
                record.data['retained_root_entropy_ranges'] = {
                    row['key']: json.loads(row['body'])['entropy_draw_range']
                    for row in owner.db.execute('SELECT key,body FROM episodes')
                    if not json.loads(row['body']).get('qualification_fixture', False)}
            except BaseException:
                record.data['retained_root_entropy_ranges_unavailable'] = True
        for current in owners:
            try:
                current.close()
            except BaseException:
                pass
        record.data['retained_call_counters'] = counters()
        record.data['native_calls_confirmed'] = record.data['retained_call_counters']['native_completed_total']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--parent-pid', type=int, required=True)
    args = parser.parse_args()
    protocol, out, writer = enter_stage('owner', args.parent_pid)
    record = Record('owner', out, writer)
    try:
        run(protocol, out, writer, record)
    except BaseException as error:
        record.data.update(completed=False, failure_type=type(error).__name__)
        writer.save(out / 'TRACEBACK.private.txt', traceback.format_exc().encode())
    finally:
        record.finish()
    print(json.dumps(record.data, sort_keys=True))
    return 0 if record.data['completed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
