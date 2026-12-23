#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inert contract/route controls; synthetic receipts never qualify a Runtime."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'deploy'))
import chatgpt_computer_operator as facade
import process_request_observation_pair as pair_module
from chatgpt_full_operator import (NativeProxy, MODERN_VERSION, VERSION_KEY,
    CAPABILITIES_KEY, valid_request)
from mcp_tool_contract import ToolContract, canonical, make_contract
from process_request_observation_pair import (ObservationPair, PinnedCatalogView,
    OBSERVATION, SCOPE, generate_pair, prepared_contract, read_artifact, write_pair)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture_tool():
    return {'name': 'fixture_unselected_native', 'description': 'Inert source-control tool.',
        'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
        'annotations': {'readOnlyHint': True, 'destructiveHint': False,
            'idempotentHint': True, 'openWorldHint': False}}


class PairFixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / 'legacy-state'
        self.state.mkdir(mode=0o700)
        self.inputs = {}
        self.commit, self.tree = '1' * 40, '2' * 40
        self.upstream = 'http://127.0.0.1:18081/mcp'
        names = {'legacy_contract': 'hepta-runtime-full-operator-v4.json',
            'retained_contract': 'hepta-runtime-full-operator-v12.json',
            'observation_contract': 'hepta-process-request-observation-v1.json'}
        for name, source in names.items():
            self.put(name, (ROOT / 'deploy/contracts' / source).read_bytes())
        v11 = ToolContract(json.loads((ROOT / 'deploy/contracts/hepta-runtime-full-operator-v11.json').read_bytes()))
        observation = ToolContract(json.loads(self.read('observation_contract')))
        self.full = make_contract(copy.deepcopy(v11.tools + observation.tools + [fixture_tool()]))
        self.put('catalog_response', canonical({'jsonrpc': '2.0', 'id': 'inert-list-1',
            'result': {'tools': self.full['tools']}}))
        self.put('runtime_binary', b'inert non-program bytes; never execute\n', mode=0o700)
        self.put('runtime_config', canonical({'state_dir': str(self.state), 'hosts': {}}))
        source = {'schema': 'hepta.runtime.release-source.v1', 'commit': self.commit,
            'tree': self.tree, 'files': {'inert.py': {'mode': '100644', 'blob': '3' * 40,
                'sha256': sha(b'pass\n'), 'bytes': 5}}}
        self.put('source_before', canonical(source))
        self.put('source_after', canonical(source))
        build = {'schema': 'hepta.runtime.private-release-build.v1', 'status': 'PASS',
            'returncode': 0, 'command': ['cargo', '+1.95.0', 'build', '--locked', '--release'],
            'source_commit': self.commit, 'source_tree': self.tree,
            'source_snapshot_sha256': sha(json.dumps(source, sort_keys=True,
                separators=(',', ':'), allow_nan=False).encode()),
            'binaries': {'hepta-runtime': {'sha256': self.inputs['runtime_binary'][1],
                'bytes': len(self.read('runtime_binary')), 'mode': '0700'}}}
        self.put('build_receipt', canonical(build))

    def put(self, name, raw, mode=0o600):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(mode)
        self.inputs[name] = (path, sha(raw))
        return path

    def read(self, name):
        return self.inputs[name][0].read_bytes()

    def change(self, name, callback):
        value = json.loads(self.read(name))
        callback(value)
        self.put(name, canonical(value))

    def generate(self):
        return generate_pair(inputs=self.inputs, legacy_upstream=self.upstream,
            legacy_state=str(self.state), expected_commit=self.commit, expected_tree=self.tree)


class Admission(PairFixture, unittest.TestCase):
    def test_complete_fixture_generates_explicit_unqualified_projection(self):
        pair = self.generate()
        self.assertEqual(len(pair.public.tools), 111)
        self.assertIn(pair.legacy.catalog_sha256, pair_module.LEGACY_CATALOGS)
        self.assertEqual(pair.value['scope'], SCOPE)
        self.assertIs(pair.value['default_selected'], False)
        self.assertIs(pair.value['scope']['installed_service_qualified'], False)
        self.assertEqual(pair.value['source']['commit'], self.commit)

    def test_missing_actual_catalog_input_is_not_synthesized(self):
        self.inputs.pop('catalog_response')
        with self.assertRaisesRegex(ValueError, 'all original input'):
            self.generate()

    def test_catalog_must_be_single_complete_original_response(self):
        original = self.read('catalog_response')
        for value in (
            {'jsonrpc': '2.0', 'id': True, 'result': {'tools': self.full['tools']}},
            {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': self.full['tools'], 'nextCursor': 'next'}},
            {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -1, 'message': 'inert'}},
            {'tools': self.full['tools']},
        ):
            with self.subTest(keys=tuple(value)):
                self.put('catalog_response', canonical(value))
                with self.assertRaisesRegex(ValueError, 'complete original tools/list'):
                    self.generate()
        self.put('catalog_response', original)

    def test_catalog_missing_observer_or_changed_selected_schema_refuses(self):
        original = self.read('catalog_response')
        def remove(value):
            value['result']['tools'] = [tool for tool in value['result']['tools']
                if tool['name'] != OBSERVATION]
        self.change('catalog_response', remove)
        with self.assertRaisesRegex(ValueError, 'complete pinned upstream'):
            self.generate()
        self.put('catalog_response', original)
        def mutate(value):
            tool = next(t for t in value['result']['tools'] if t['name'] == OBSERVATION)
            tool['inputSchema']['properties']['cpu_quota_percent']['minimum'] = False
        self.change('catalog_response', mutate)
        with self.assertRaisesRegex(ValueError, 'complete pinned upstream'):
            self.generate()

    def test_duplicate_catalog_name_and_duplicate_json_refuse(self):
        self.change('catalog_response', lambda value: value['result']['tools'].append(
            copy.deepcopy(value['result']['tools'][0])))
        with self.assertRaisesRegex(ValueError, 'duplicate tool'):
            self.generate()
        self.put('catalog_response', b'{"jsonrpc":"2.0","jsonrpc":"2.0"}')
        with self.assertRaisesRegex(ValueError, 'duplicate JSON'):
            self.generate()

    def test_build_source_binary_and_failure_status_are_independent_bindings(self):
        original = self.read('build_receipt')
        mutations = (
            lambda x: x.update(status='HOLD'),
            lambda x: x.update(returncode=False),
            lambda x: x.update(source_commit='4' * 40),
            lambda x: x.update(source_tree='5' * 40),
            lambda x: x.update(source_snapshot_sha256='6' * 64),
            lambda x: x['binaries']['hepta-runtime'].update(sha256='7' * 64),
            lambda x: x['binaries']['hepta-runtime'].update(mode='0755'),
            lambda x: x['command'].append('--unreviewed'),
        )
        for mutate in mutations:
            self.put('build_receipt', original)
            self.change('build_receipt', mutate)
            with self.assertRaisesRegex(ValueError, 'build/source/binary'):
                self.generate()

    def test_source_after_drift_is_not_promoted(self):
        self.change('source_after', lambda value: value['files']['inert.py'].update(bytes=6))
        with self.assertRaisesRegex(ValueError, 'before/after'):
            self.generate()

    def test_legacy_config_must_select_exact_original_state(self):
        self.change('runtime_config', lambda value: value.update(state_dir=str(self.root)))
        with self.assertRaisesRegex(ValueError, 'configured Runtime state'):
            self.generate()

    def test_metadata_scope_booleans_and_binding_counts_keep_json_types(self):
        pair = self.generate()
        for change in (
            lambda value: value['scope'].update(automatic_replay_authorized=0),
            lambda value: value.update(default_selected=0),
            lambda value: value['evidence']['catalog_response'].update(bytes=True),
            lambda value: value['legacy_owner'].update(role='current'),
            lambda value: value.update(unreviewed=True),
        ):
            value = copy.deepcopy(pair.value)
            change(value)
            with self.assertRaises(ValueError):
                ObservationPair(value)

    def test_unreviewed_retained_contract_cannot_be_named_a_successor(self):
        self.change('retained_contract', lambda value: value['tools'].pop())
        with self.assertRaises(ValueError):
            self.generate()
        retained = ToolContract(make_contract([fixture_tool()]))
        observation = ToolContract(json.loads(self.read('observation_contract')))
        with self.assertRaisesRegex(ValueError, 'reviewed retained'):
            prepared_contract(retained, observation)

    def test_admission_rechecks_runtime_config_binary_and_endpoint(self):
        pair = self.generate()
        kwargs = {'upstream': self.upstream, 'state_dir': str(self.state),
            'runtime_binary': self.inputs['runtime_binary'][0],
            'runtime_config': self.inputs['runtime_config'][0]}
        with self.assertRaisesRegex(ValueError, 'original legacy endpoint'):
            pair.admit_local(**{**kwargs, 'upstream': 'http://127.0.0.1:18082/mcp'})
        self.inputs['runtime_binary'][0].write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            pair.admit_local(**kwargs)

    def test_protected_regular_file_symlink_and_mode_admission(self):
        path, expected = self.inputs['catalog_response']
        link = self.root / 'symlink'
        link.symlink_to(path)
        with self.assertRaisesRegex(ValueError, 'symbolic link'):
            read_artifact(link, expected)
        path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, 'protected'):
            read_artifact(path, expected)

    def test_actual_read_bound_and_changed_path_refuse(self):
        path, expected = self.inputs['catalog_response']
        with self.assertRaisesRegex(ValueError, 'bounded'):
            read_artifact(path, expected, maximum=1)
        original_read = os.read
        swapped = False
        def replacement(fd, size):
            nonlocal swapped
            data = original_read(fd, size)
            if not swapped:
                swapped = True
                saved = path.read_bytes()
                path.rename(self.root / 'original')
                path.write_bytes(saved)
                path.chmod(0o600)
            return data
        with patch.object(pair_module.os, 'read', side_effect=replacement):
            with self.assertRaisesRegex(ValueError, 'changed during capture'):
                read_artifact(path, expected)

    def test_create_only_pair_round_trip_preserves_original_inputs(self):
        before = {name: self.read(name) for name in self.inputs}
        pair = self.generate()
        output = self.root / 'pair.json'
        receipt = write_pair(output, pair)
        loaded = ObservationPair.load(output, receipt['sha256'])
        self.assertEqual(canonical(pair.value), canonical(loaded.value))
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            write_pair(output, pair)
        self.assertEqual(before, {name: self.read(name) for name in self.inputs})

    def test_mutated_manifest_and_independent_contract_index_refuse(self):
        pair = self.generate()
        pair.value['legacy_owner']['upstream'] = 'http://127.0.0.1:18082/mcp'
        with self.assertRaisesRegex(ValueError, 'in-memory observation'):
            pair.verify_integrity()
        pair = self.generate()
        pair.upstream.by_name[OBSERVATION] = copy.deepcopy(pair.upstream.by_name[OBSERVATION])
        pair.upstream.by_name[OBSERVATION]['annotations']['readOnlyHint'] = 1
        with self.assertRaises(ValueError):
            pair.verify_integrity()

    def test_whole_catalog_attestation_keeps_unselected_tool_drift_visible(self):
        pair = self.generate()
        view = PinnedCatalogView(pair.observation, pair.upstream)
        view.verify(pair.upstream.tools)
        self.assertFalse(view.allows('fixture_unselected_native'))
        changed = copy.deepcopy(pair.upstream.tools)
        next(tool for tool in changed if tool['name'] == 'fixture_unselected_native')['description'] += ' drift'
        with self.assertRaisesRegex(ValueError, 'upstream tool contract drift'):
            view.verify(changed)
        with self.assertRaisesRegex(ValueError, 'upstream tool contract drift'):
            pair.observation.verify(pair.upstream.tools)

    def test_both_existing_native_attestation_sites_use_the_view(self):
        pair = self.generate()
        view = PinnedCatalogView(pair.observation, pair.upstream)
        proxy = NativeProxy(self.upstream, 'fixture-token', view)
        self.addCleanup(proxy.close, timeout=0)
        reply = {'jsonrpc': '2.0', 'id': 'fixture', 'result': {'tools': pair.upstream.tools}}
        with patch.object(proxy, 'internal', return_value=reply), patch.object(proxy,
                'exchange', return_value=reply):
            proxy._verify_catalog()
            self.assertEqual(proxy._verify_bound_catalog(('fixture-session', '2025-11-25')),
                ('fixture-session', '2025-11-25'))
            reply['result']['tools'] = copy.deepcopy(pair.upstream.tools[:-1])
            with self.assertRaises(ValueError):
                proxy._verify_catalog()
            with self.assertRaises(ValueError):
                proxy._verify_bound_catalog(('fixture-session', '2025-11-25'))


class InertProxy(NativeProxy):
    """Exercise original dispatch with synthetic responses and no sockets."""
    def __init__(self, upstream, token, contract, full_tools):
        super().__init__(upstream, token, contract, timeout=38)
        self.initialized = self.legacy_ready = True
        self.session, self.protocol = 'inert-session', '2025-11-25'
        self.full_tools = full_tools
        self.calls = []
        self.refuse = False
        self.payload = {'content': [{'type': 'text', 'text':
            '{"state":"UNKNOWN","reason":"not_retained","automatic_replay_authorized":false}'}],
            'isError': False}

    def exchange(self, request, **kwargs):
        if request['method'] == 'tools/list':
            return {'jsonrpc': '2.0', 'id': request['id'], 'result': {'tools': self.full_tools}}
        if request['method'] == 'tools/call':
            self.calls.append(copy.deepcopy(request))
            if self.refuse:
                raise ConnectionError('inert transport unavailable')
            return {'jsonrpc': '2.0', 'id': request['id'], 'result': copy.deepcopy(self.payload)}
        raise AssertionError('unexpected inert transport operation: ' + request['method'])


class Routes(PairFixture, unittest.TestCase):
    def configured(self):
        pair = self.generate()
        retained_contract = ToolContract(json.loads(self.read('retained_contract')))
        retained = InertProxy('http://127.0.0.1:18082/mcp', 'retained-fixture',
            retained_contract, retained_contract.tools)
        original = InertProxy(self.upstream, 'legacy-fixture',
            PinnedCatalogView(pair.legacy, pair.upstream), pair.upstream.tools)
        retained.native = SimpleNamespace(legacy=original, _original_effect_names={'process_start'},
            provenance=SimpleNamespace(original_root=self.state))
        observer = InertProxy(self.upstream, 'legacy-fixture',
            PinnedCatalogView(pair.observation, pair.upstream), pair.upstream.tools)
        proxy = facade.ProcessObservationOperatorProxy(retained, observer, pair)
        self.addCleanup(proxy.close, timeout=0)
        self.addCleanup(original.close, timeout=0)
        return pair, proxy, retained, observer

    def request(self, name=OBSERVATION):
        return {'jsonrpc': '2.0', 'id': 'original-correlated-request', 'method': 'tools/call',
            'params': {'name': name, 'arguments': {'host': 'ai395',
                'executable': '/fixture/original-program', 'args': ['literal $()', '字符'],
                'cwd': '/fixture/original-cwd', 'env': {'ORIGINAL': 'unchanged'},
                'stdin': 'original\nwire\x00', 'timeout_seconds': 0,
                'cpu_quota_percent': 100, 'memory_max_bytes': 1048576,
                'nice': 10, 'idempotency_key': 'original-stable-key'},
                '_meta': {VERSION_KEY: MODERN_VERSION, CAPABILITIES_KEY: {}}}}

    def test_unknown_reply_and_complete_request_stay_with_original_owner(self):
        pair, proxy, retained, observer = self.configured()
        request = self.request()
        raw = canonical(request)
        reply = proxy.dispatch(request)
        self.assertEqual(retained.calls, [])
        self.assertEqual(len(observer.calls), 1)
        self.assertEqual(observer.calls[0]['params']['name'], OBSERVATION)
        self.assertEqual(canonical(observer.calls[0]['params']['arguments']),
            canonical(request['params']['arguments']))
        self.assertEqual(canonical(reply['result']['content']), canonical(observer.payload['content']))
        self.assertEqual(reply['id'], request['id'])
        self.assertEqual(canonical(request), raw)
        self.assertEqual(observer.timeout, 38)
        self.assertNotIn(OBSERVATION, retained.contract.by_name)

    def test_transport_unavailable_never_falls_back_or_starts(self):
        _, proxy, retained, observer = self.configured()
        observer.refuse = True
        reply = proxy.dispatch(self.request())
        self.assertEqual(reply['error']['data']['outcome'], 'unavailable')
        self.assertIs(reply['error']['data']['automatic_retry'], False)
        self.assertEqual(len(observer.calls), 1)
        self.assertEqual(retained.calls, [])
        self.assertEqual({call['params']['name'] for call in observer.calls}, {OBSERVATION})

    def test_whole_legacy_catalog_drift_prevents_observer_submission(self):
        _, proxy, retained, observer = self.configured()
        observer.full_tools = copy.deepcopy(observer.full_tools)
        next(tool for tool in observer.full_tools if tool['name'] == 'fixture_unselected_native')['description'] += ' changed'
        reply = proxy.dispatch(self.request())
        self.assertIn('error', reply)
        self.assertEqual(observer.calls, [])
        self.assertEqual(retained.calls, [])

    def test_old_tool_calls_still_select_unchanged_retained_composition(self):
        _, proxy, retained, observer = self.configured()
        reply = proxy.dispatch(self.request('process_start'))
        self.assertIn('result', reply)
        self.assertEqual(len(retained.calls), 1)
        self.assertEqual(retained.calls[0]['params']['name'], 'process_start')
        self.assertEqual(observer.calls, [])

    def test_cancel_before_submission_preserves_no_child_submission(self):
        _, proxy, retained, observer = self.configured()
        request = self.request()
        context, refused = proxy._reserve(request)
        self.assertIsNone(refused)
        context.cancel_requested = True
        try:
            reply = proxy.dispatch(request, context)
        finally:
            proxy._finish(context)
        self.assertEqual(reply['error']['data']['outcome'], 'not_submitted')
        self.assertEqual(observer.calls, [])
        self.assertEqual(retained.calls, [])

    def test_current_owner_token_or_unrelated_view_cannot_be_substituted(self):
        pair, proxy, retained, observer = self.configured()
        observer.token = 'different-owner-credential'
        with self.assertRaisesRegex(ValueError, 'retained original process owner'):
            facade.ProcessObservationOperatorProxy(retained, observer, pair)

    def test_unselected_native_tools_remain_unavailable_to_model(self):
        _, proxy, retained, observer = self.configured()
        reply = proxy.dispatch(self.request('fixture_unselected_native'))
        self.assertEqual(reply['error']['code'], -32601)
        self.assertEqual(observer.calls, [])
        self.assertEqual(retained.calls, [])

    def test_endpoint_with_a_different_retained_state_is_refused(self):
        pair, _, retained, observer = self.configured()
        retained.native.provenance.original_root = self.root / 'unrelated-state'
        with self.assertRaisesRegex(ValueError, 'retained original process owner'):
            facade.ProcessObservationOperatorProxy(retained, observer, pair)

    def test_original_v12_still_refuses_new_name(self):
        _, _, retained, _ = self.configured()
        refusal = valid_request(self.request(), retained.contract)
        self.assertEqual(refusal['error']['code'], -32601)


class EntryControls(PairFixture, unittest.TestCase):
    def args(self, selected):
        values = {}
        for prefix, filename in (('', 'hepta-runtime-full-operator-v11.json'),
                ('legacy_', 'hepta-runtime-full-operator-v4.json'),
                ('predecessor_', 'hepta-runtime-full-operator-v10.json'),
                ('computer_', 'hepta-computer-operator-contract.json')):
            path = ROOT / 'deploy/contracts' / filename
            values[prefix + 'contract'], values[prefix + 'contract_sha256'] = str(path), sha(path.read_bytes())
            values[prefix + 'upstream'] = 'http://127.0.0.1:%d/mcp' % (18082 + len(values))
            token = self.root / (prefix + 'token')
            token.write_text(prefix + 'inert-token')
            token.chmod(0o600)
            values[prefix + 'token_file'] = str(token)
        values['legacy_upstream'] = self.upstream
        values['legacy_state'] = str(self.state)
        values['native_state'], values['predecessor_state'] = str(self.root / 'native'), str(self.root / 'predecessor')
        path = ROOT / 'deploy/contracts/hepta-runtime-full-operator-v12.json'
        values['combined_contract'], values['combined_contract_sha256'] = str(path), sha(path.read_bytes())
        values['retained_backends_current'] = False
        if selected:
            pair = self.generate()
            receipt = write_pair(self.root / 'selected-pair.json', pair)
            values.update(process_request_observation_pair=receipt['path'],
                process_request_observation_pair_sha256=receipt['sha256'],
                legacy_runtime_binary=str(self.inputs['runtime_binary'][0]),
                legacy_runtime_config=str(self.inputs['runtime_config'][0]))
        return argparse.Namespace(**values)

    def fake_layered(self, upstream, token, contract, legacy_upstream, legacy_token,
            legacy_contract, legacy_state, predecessor_upstream, predecessor_token,
            predecessor_contract, predecessor_state, native_state, **kwargs):
        proxy = InertProxy(upstream, token, contract, contract.tools)
        proxy.legacy = InertProxy(legacy_upstream, legacy_token, legacy_contract,
            getattr(legacy_contract, 'upstream_contract', legacy_contract).tools)
        proxy._original_effect_names = {'process_start'}
        proxy.provenance = SimpleNamespace(original_root=Path(legacy_state))
        self.addCleanup(proxy.legacy.close, timeout=0)
        return proxy

    def test_opt_in_is_explicit_and_default_build_stays_v12(self):
        with patch.object(facade, 'LayeredReadNativeProxy', side_effect=self.fake_layered):
            proxy = facade.build_proxy(self.args(False))
        self.addCleanup(proxy.close, timeout=0)
        self.assertIs(type(proxy), facade.ComputerOperatorProxy)
        self.assertEqual(proxy.contract.catalog_sha256, pair_module.V12)
        self.assertIs(type(proxy.native.legacy.contract), ToolContract)

    def test_explicit_entry_shares_original_endpoint_and_preserves_old_contract(self):
        with patch.object(facade, 'LayeredReadNativeProxy', side_effect=self.fake_layered):
            proxy = facade.build_proxy(self.args(True))
        self.addCleanup(proxy.close, timeout=0)
        self.assertIs(type(proxy), facade.ProcessObservationOperatorProxy)
        self.assertEqual(proxy.compatibility.upstream, proxy.native.native.legacy.upstream)
        self.assertEqual(proxy.compatibility.token, proxy.native.native.legacy.token)
        self.assertEqual(proxy.native.contract.catalog_sha256, pair_module.V12)
        self.assertEqual(set(proxy.compatibility.contract.by_name), {OBSERVATION})

    def test_partial_selection_and_wrong_pair_are_refused_before_proxy_creation(self):
        args = self.args(True)
        args.legacy_runtime_binary = None
        with patch.object(facade, 'LayeredReadNativeProxy') as factory:
            with self.assertRaisesRegex(ValueError, 'required together'):
                facade.build_proxy(args)
            factory.assert_not_called()
        args.legacy_runtime_binary = str(self.inputs['runtime_binary'][0])
        args.process_request_observation_pair_sha256 = '0' * 64
        with patch.object(facade, 'LayeredReadNativeProxy') as factory:
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                facade.build_proxy(args)
            factory.assert_not_called()

    def test_explicit_empty_selection_cannot_silently_fall_back_to_default(self):
        args = self.args(False)
        for name in ('process_request_observation_pair', 'process_request_observation_pair_sha256',
                'legacy_runtime_binary', 'legacy_runtime_config'):
            setattr(args, name, '')
        with patch.object(facade, 'LayeredReadNativeProxy') as factory:
            with self.assertRaisesRegex(ValueError, 'required together'):
                facade.build_proxy(args)
            factory.assert_not_called()

    def test_shared_http_parser_exposes_no_new_required_default_flags(self):
        parser = facade.add_proxy_arguments(argparse.ArgumentParser())
        actions = {action.dest: action for action in parser._actions}
        for name in ('process_request_observation_pair', 'process_request_observation_pair_sha256',
                'legacy_runtime_binary', 'legacy_runtime_config'):
            self.assertFalse(actions[name].required)
            self.assertIsNone(actions[name].default)


class CurrentPairFixture(PairFixture):
    def setUp(self):
        super().setUp()
        for name, filename in (
                ('legacy_contract', 'hepta-runtime-current-native-v1.json'),
                ('retained_contract', 'hepta-runtime-current-full-operator-v1.json')):
            self.put(name, (ROOT / 'deploy/contracts' / filename).read_bytes())
        raw = (ROOT / 'tests/fixtures/private-release-catalog-4a.json').read_bytes()
        self.assertEqual(sha(raw), 'd0ec6e380bd6666e0bd7128a8903753fcb82d8fbc65e4817ee95055c7c4258ef')
        self.put('catalog_response', raw)
        self.full = make_contract(json.loads(raw)['result']['tools'])

    def generate(self):
        return generate_pair(inputs=self.inputs, legacy_upstream=self.upstream,
            legacy_state=str(self.state), expected_commit=self.commit, expected_tree=self.tree,
            profile=pair_module.CURRENT_PROFILE)


class CurrentProjectionControls(CurrentPairFixture, unittest.TestCase):
    def load_contract(self, name):
        return ToolContract(json.loads((ROOT / 'deploy/contracts' / name).read_bytes()))

    def original_inputs(self):
        return [self.load_contract('hepta-runtime-full-operator-' + name + '.json')
            for name in ('v4', 'v11', 'v12')]

    def test_captured_115_deterministically_projects_exact_50_69_and_110(self):
        original_route, original_native, retained = self.original_inputs()
        projected = pair_module.project_current_contracts(ToolContract(self.full),
            original_route, original_native, retained)
        for name, filename, count in (
                ('route', 'hepta-runtime-current-route-v1.json', 50),
                ('native', 'hepta-runtime-current-native-v1.json', 69),
                ('retained', 'hepta-runtime-current-full-operator-v1.json', 110)):
            expected = (ROOT / 'deploy/contracts' / filename).read_bytes()
            derived = json.dumps(make_contract(projected[name].tools), indent=2,
                sort_keys=True, ensure_ascii=False, allow_nan=False).encode() + b'\n'
            self.assertEqual(derived, expected)
            self.assertEqual(len(projected[name].tools), count)
        self.assertEqual(len(self.full['tools']), 115)
        self.assertEqual(set(projected['route'].by_name), set(original_route.by_name))
        self.assertEqual(set(projected['native'].by_name), set(original_native.by_name))
        extras = set(retained.by_name) - set(original_native.by_name)
        self.assertEqual(len(extras), 41)
        for name in extras:
            self.assertEqual(canonical(retained.by_name[name]),
                canonical(projected['retained'].by_name[name]))
        for name in original_native.by_name:
            self.assertEqual(canonical(original_native.by_name[name]['annotations']),
                canonical(projected['native'].by_name[name]['annotations']))
        self.assertEqual(len(self.generate().public.tools), 111)

    def test_original_required_key_migration_is_not_description_only(self):
        old = self.original_inputs()[1]
        current = ToolContract(json.loads(self.read('legacy_contract')))
        actual = ToolContract(self.full)
        for name in ('process_start', 'privileged_action'):
            self.assertNotIn('idempotency_key', old.by_name[name]['inputSchema'].get('required', []))
            self.assertIn('idempotency_key', current.by_name[name]['inputSchema']['required'])
            self.assertEqual(canonical(current.by_name[name]), canonical(actual.by_name[name]))
        changed = copy.deepcopy(current.tools)
        next(t for t in changed if t['name'] == 'process_start')['inputSchema']['required'].remove('idempotency_key')
        self.put('legacy_contract', canonical(make_contract(changed)))
        with self.assertRaisesRegex(ValueError, 'unknown retained legacy'):
            self.generate()

    def test_projection_refuses_unknown_full_catalog_and_changed_owner_set(self):
        originals = self.original_inputs()
        changed = copy.deepcopy(self.full['tools'])
        unselected = next(t for t in changed if t['name'] not in originals[1].by_name
            and t['name'] != OBSERVATION)
        unselected['description'] += ' unreviewed drift'
        with self.assertRaisesRegex(ValueError, 'exact current projection inputs'):
            pair_module.project_current_contracts(ToolContract(make_contract(changed)), *originals)
        wrong_route = ToolContract(make_contract(originals[0].tools[:-1]))
        with self.assertRaisesRegex(ValueError, 'exact current projection inputs'):
            pair_module.project_current_contracts(ToolContract(self.full), wrong_route, *originals[1:])

    def test_current_pair_rejects_unselected_upstream_drift_not_just_selected_definitions(self):
        selected = ToolContract(json.loads(self.read('legacy_contract')))
        def mutate(value):
            next(t for t in value['result']['tools'] if t['name'] not in selected.by_name
                and t['name'] != OBSERVATION)['description'] += ' changed'
        self.change('catalog_response', mutate)
        with self.assertRaisesRegex(ValueError, 'current complete upstream catalog'):
            self.generate()

    def test_default_pair_profile_still_refuses_current_views(self):
        with self.assertRaisesRegex(ValueError, 'reviewed retained/observation'):
            generate_pair(inputs=self.inputs, legacy_upstream=self.upstream,
                legacy_state=str(self.state), expected_commit=self.commit, expected_tree=self.tree)

    def test_schema_profile_and_legacy_current_views_cannot_be_mixed(self):
        pair = self.generate()
        self.assertEqual(pair.value['schema'], pair_module.CURRENT_SCHEMA)
        self.assertEqual(pair.value['profile'], pair_module.CURRENT_PROFILE)
        self.assertIs(pair.value['default_selected'], False)
        self.assertEqual(pair.retained_catalog_sha256, pair_module.CURRENT_RETAINED)
        for key, value in (('schema', pair_module.SCHEMA),
                ('profile', pair_module.PROFILE), ('profile', 'auto-current')):
            altered = copy.deepcopy(pair.value)
            altered[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                ObservationPair(altered)

    def test_current_pair_roundtrip_and_original_owner_admission_still_bind_bytes(self):
        pair = self.generate()
        receipt = write_pair(self.root / 'current-pair.json', pair)
        loaded = ObservationPair.load(receipt['path'], receipt['sha256'])
        self.assertEqual(canonical(pair.value), canonical(loaded.value))
        self.assertEqual(loaded.value['scope'], SCOPE)
        self.inputs['runtime_config'][0].write_bytes(b'{"state_dir":"/wrong"}')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            loaded.admit_local(upstream=self.upstream, state_dir=str(self.state),
                runtime_binary=self.inputs['runtime_binary'][0], runtime_config=self.inputs['runtime_config'][0])


class CurrentRoutingControls(CurrentPairFixture, unittest.TestCase):
    configured = Routes.configured
    request = Routes.request

    def test_current_unknown_response_remains_with_original_owner_and_is_not_replayed(self):
        Routes.test_unknown_reply_and_complete_request_stay_with_original_owner(self)

    def test_current_observer_unavailable_does_not_fallback_or_start(self):
        Routes.test_transport_unavailable_never_falls_back_or_starts(self)

    def test_current_old_effect_keeps_original_retained_owner(self):
        Routes.test_old_tool_calls_still_select_unchanged_retained_composition(self)

    def test_unselected_actual_native_definitions_are_not_new_public_authority(self):
        pair, proxy, retained, observer = self.configured()
        unselected = next(name for name in pair.upstream.by_name if name not in pair.public.by_name)
        reply = proxy.dispatch(self.request(unselected))
        self.assertEqual(reply['error']['code'], -32601)
        self.assertEqual(retained.calls, [])
        self.assertEqual(observer.calls, [])

    def test_current_original_token_or_state_substitution_is_refused(self):
        Routes.test_current_owner_token_or_unrelated_view_cannot_be_substituted(self)
        Routes.test_endpoint_with_a_different_retained_state_is_refused(self)


class CurrentEntryControls(CurrentPairFixture, unittest.TestCase):
    def args(self):
        args = EntryControls.args(self, False)
        native = ROOT / 'deploy/contracts/hepta-runtime-current-native-v1.json'
        for prefix in ('', 'legacy_', 'predecessor_'):
            setattr(args, prefix + 'contract', str(native))
            setattr(args, prefix + 'contract_sha256', sha(native.read_bytes()))
        route = ROOT / 'deploy/contracts/hepta-runtime-current-route-v1.json'
        full = ROOT / 'deploy/contracts/hepta-runtime-current-full-operator-v1.json'
        args.retained_backends_current = True
        args.legacy_route_contract, args.legacy_route_contract_sha256 = str(route), sha(route.read_bytes())
        args.combined_contract, args.combined_contract_sha256 = str(full), sha(full.read_bytes())
        for name in ('native_state', 'predecessor_state'):
            Path(getattr(args, name)).mkdir(mode=0o700)
        for directory in (self.state, Path(args.native_state), Path(args.predecessor_state)):
            for name in ('jobs', 'terminals'):
                (directory / name).mkdir(mode=0o700)
        receipt = write_pair(self.root / 'current-selected-pair.json', self.generate())
        args.process_request_observation_pair = receipt['path']
        args.process_request_observation_pair_sha256 = receipt['sha256']
        args.legacy_runtime_binary = str(self.inputs['runtime_binary'][0])
        args.legacy_runtime_config = str(self.inputs['runtime_config'][0])
        return args

    def test_real_sdk_factory_attests_whole_115_for_each_selected_69_without_transport(self):
        args = self.args()
        with patch('socket.create_connection', side_effect=AssertionError('no real network allowed')):
            proxy = facade.build_proxy(args)
        self.addCleanup(proxy.close, timeout=0)
        self.assertEqual(proxy.contract.tools.__len__(), 111)
        retained = proxy.native
        layered = retained.native
        self.assertEqual(retained.contract.catalog_sha256, pair_module.CURRENT_RETAINED)
        for owner in (layered, layered.legacy, layered.predecessor):
            self.assertIsInstance(owner.contract, PinnedCatalogView)
            self.assertEqual(owner.contract.catalog_sha256, pair_module.CURRENT_NATIVE)
            self.assertEqual(owner.contract.upstream_contract.catalog_sha256, pair_module.CURRENT_UPSTREAM)
            full_reply = {'jsonrpc': '2.0', 'id': 'inert', 'result': {'tools': self.full['tools']}}
            with patch.object(owner, 'internal', return_value=full_reply), \
                    patch.object(owner, 'exchange', return_value=full_reply):
                owner._verify_catalog()
                owner._verify_bound_catalog(('inert-current', '2025-11-25'))
                full_reply['result']['tools'] = copy.deepcopy(self.full['tools'][:-1])
                with self.assertRaises(ValueError):
                    owner._verify_catalog()
                with self.assertRaises(ValueError):
                    owner._verify_bound_catalog(('inert-current', '2025-11-25'))
        self.assertEqual(set(proxy.compatibility.contract.by_name), {OBSERVATION})
        self.assertEqual(proxy.compatibility.upstream, layered.legacy.upstream)
        self.assertEqual(proxy.compatibility.token, layered.legacy.token)
        self.assertEqual(layered.provenance.original_root, self.state)

    def test_current_pair_requires_exact_current_route_and_all_three_native_views(self):
        args = self.args()
        original = copy.copy(args)
        for attribute, filename in (
                ('legacy_route_contract', 'hepta-runtime-full-operator-v4.json'),
                ('contract', 'hepta-runtime-full-operator-v11.json'),
                ('predecessor_contract', 'hepta-runtime-full-operator-v11.json')):
            args = copy.copy(original)
            path = ROOT / 'deploy/contracts' / filename
            setattr(args, attribute, str(path))
            setattr(args, attribute + '_sha256', sha(path.read_bytes()))
            with self.subTest(attribute=attribute), patch.object(facade, 'LayeredReadNativeProxy') as factory:
                with self.assertRaisesRegex(ValueError, 'exact 50/69'):
                    facade.build_proxy(args)
                factory.assert_not_called()

    def test_mixed_current_and_historical_route_pair_refuses_in_actual_dual_constructor(self):
        import chatgpt_v10_dual_read as dual
        args = self.args()
        current = ToolContract(json.loads(self.read('legacy_contract')))
        old_route = ToolContract(json.loads((ROOT / 'deploy/contracts/hepta-runtime-full-operator-v4.json').read_bytes()))
        with self.assertRaisesRegex(dual.UnsafeProvenance, 'reviewed_catalog_mismatch'):
            dual.DualReadNativeProxy(args.upstream, 'inert', current,
                args.legacy_upstream, 'inert', current, args.legacy_state, args.native_state,
                route_original_effects=True, route_v10_read_workflows=True,
                retained_backends_current=True, original_route_contract=old_route)


if __name__ == '__main__':
    unittest.main()
