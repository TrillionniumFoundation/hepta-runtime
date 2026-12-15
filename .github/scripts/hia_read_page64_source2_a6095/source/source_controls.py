"""Frozen data-only controls for the retained-artifact page-size successor.

This file is a proposed, inactive Source control. It does not launch MCP,
an SSH owner, a native image, a solver, or a workflow. The real Session and
ToolClient are loaded from pinned source. Only the original _hia_read method
is compiled from the pinned service AST; its store is a local SQLite/data
fixture. No AgentService constructor, producer, or selection is entered.
"""
from __future__ import annotations

import ast
import base64
import binascii
from contextlib import ExitStack
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
from jsonschema import ValidationError


ROOT = Path(__file__).resolve().parent
INPUTS = ROOT / 'inputs'
PINS = {
    'harness.py': 'f2c94a56b3364808c745190da55549000c763845ba4494af2c1be924ad306e4b',
    'client/hia_agent_native_qualification.py': 'f02d643f70ad2fcf705dfddbf91879246ec87c4584a849bd64d5afdcc1571c20',
    'client/hia_agent_native_transport.py': 'fee7fe26e6f8c52570d678d75572f494e33975deb36fb026f22ae16a8b2d5149',
    'service.py': 'b126ff278aa06469f392d772a1698da12c2b024efb200171779d5ce11a40c230',
    'catalog.json': '597fcaee0ba4b2581a6c756fdb13f629cdc1e8b88a91ec759d8c6e9923e34b83',
}


class FixtureRejected(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def fixture_wire(value):
    """Ordinary JSON fixture only: strings or the finite artifact/offset tuple.

    This is not the production binary64 renderer or an admission replacement.
    The selected read method uses it only to bound JSON strings and form its
    cursor digest. These cases contain no floating-point or native selector.
    """
    if type(value) is not str and not (
            type(value) is dict and set(value) == {'artifact', 'offset'}
            and type(value['offset']) is int and type(value['artifact']) is dict):
        raise AssertionError('unexpected fixture JSON domain')
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def fixture_reject(code, message):
    raise FixtureRejected(code, message)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CompilerOwnedReadPageBoundSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for relative, expected in PINS.items():
            raw = (INPUTS / relative).read_bytes()
            if sha256(raw).hexdigest() != expected:
                raise AssertionError('frozen source changed: ' + relative)
        cls.guard = ExitStack()
        cls.addClassCleanup(cls.guard.close)
        for name in ('Popen', 'run', 'call', 'check_call', 'check_output'):
            cls.guard.enter_context(mock.patch.object(subprocess, name,
                side_effect=AssertionError('Source control attempted a process')))
        cls.guard.enter_context(mock.patch.object(socket, 'create_connection',
            side_effect=AssertionError('Source control attempted a connection')))
        cls.guard.enter_context(mock.patch.object(socket, 'socket',
            side_effect=AssertionError('Source control attempted a socket')))
        cls.guard.enter_context(mock.patch.object(os, 'system',
            side_effect=AssertionError('Source control attempted a shell')))
        old_path = sys.path[:]
        cls.addClassCleanup(lambda: sys.path.__setitem__(slice(None), old_path))
        if 'hia_agent_native_transport' in sys.modules:
            raise AssertionError('transport dependency was already loaded')
        sys.path.insert(0, str(INPUTS / 'client'))
        cls.client_module = load_module('source_page_client',
            INPUTS / 'client/hia_agent_native_qualification.py')
        cls.addClassCleanup(lambda: sys.modules.pop('hia_agent_native_transport', None))
        cls.harness = load_module('source_page_harness', INPUTS / 'harness.py')
        source = (INPUTS / 'service.py').read_text()
        tree = ast.parse(source)
        matches = [node for node in ast.walk(tree)
                   if isinstance(node, ast.FunctionDef) and node.name == '_hia_read']
        if len(matches) != 1 or matches[0].decorator_list:
            raise AssertionError('service read method is not the unique frozen definition')
        selected = ast.Module(body=[matches[0]], type_ignores=[])
        namespace = {'base64': base64, 'wire': fixture_wire,
                     'digest': lambda value: sha256(fixture_wire(value)).hexdigest(),
                     'reject': fixture_reject}
        # Compile the exact original method definition, never the service module.
        exec(compile(selected, '<frozen-service-read-method>', 'exec'), namespace)
        cls.read_method = staticmethod(namespace['_hia_read'])
        cls.catalog_path = INPUTS / 'catalog.json'
        cls.catalog_sha = PINS['catalog.json']

    def reader(self, raw, *, mutate=None):
        ref = {'id': 'source-page-fixture', 'sha256': sha256(raw).hexdigest(),
               'uri': 'hia://artifacts/source-page-fixture'}
        db = sqlite3.connect(':memory:')
        db.row_factory = sqlite3.Row
        self.addCleanup(db.close)
        db.execute('CREATE TABLE cursors(id TEXT PRIMARY KEY, artifact_id TEXT, sha256 TEXT, offset INTEGER)')

        def get(selected):
            if selected != ref:
                raise FixtureRejected('FIXTURE_IDENTITY', 'store fixture received a foreign artifact')
            return raw, {'fixture': True}

        service = SimpleNamespace(store=SimpleNamespace(db=db, get=get))
        attempts, pages = [], []

        def endpoint(tool, arguments):
            self.assertEqual(tool, 'hia_read')
            self.assertEqual(arguments['artifact'], ref)
            self.assertEqual(arguments['catalog_sha256'], self.catalog_sha)
            # This assertion distinguishes the old16384 helper from the successor.
            self.assertEqual(arguments['max_bytes'], 65536)
            attempts.append(deepcopy(arguments))
            selected = deepcopy(arguments)
            if mutate == 'wrong-cursor' and len(attempts) == 2:
                selected['cursor'] = 'unissued-cursor'
            page = self.read_method(service, selected)
            if mutate == 'foreign-reference':
                page['artifact'] = {**ref, 'id': 'foreign-artifact',
                                    'uri': 'hia://artifacts/foreign-artifact'}
            elif mutate == 'early-eof':
                page['next_cursor'] = None
            elif mutate == 'changed-content' and len(attempts) == 1:
                page['content'] = 'z' + page['content'][1:]
            elif mutate == 'bad-base64':
                self.assertEqual(page['encoding'], 'base64')
                page['content'] = '?'
            pages.append(deepcopy(page))
            return {'contract_version': 'hepta.hia.agent-native.v1',
                    'request_id': 'source-page-' + str(len(attempts)),
                    'status': 'completed', 'result': page}

        client = self.client_module.ToolClient(endpoint, catalog_path=self.catalog_path)
        session = self.client_module.Session.__new__(self.client_module.Session)
        session.client = client
        session.catalog_sha256 = self.catalog_sha
        return session, ref, attempts, pages

    def test_exact_source_reader_keeps_unicode_binary_escaping_and_full_originals(self):
        cases = [
            ('empty', b'', [0]),
            ('exact-limit', b'A' * 65536, [65536]),
            ('one-more-byte', b'A' * 65536 + b'Z', [65536, 1]),
            # The Euro codepoint straddles the requested65536-byte boundary.
            ('unicode-boundary', b'A' * 65535 + '\u20acZ'.encode('utf-8'), [65535, 4]),
            ('binary', bytes(range(256)) * 257, [65536, 256]),
            # Original double-JSON230000 bound must still reduce this page.
            ('escaped-controls', b'\0' * 65537, None),
        ]
        for name, expected, expected_lengths in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                session, ref, attempts, pages = self.reader(expected)
                captured = []
                actual = self.harness.compiler_owned_source_read(
                    session, captured, Path(directory), ref, 'fixture')
                self.assertEqual(actual, expected)
                self.assertEqual((Path(directory) / 'read-001-fixture.bin').read_bytes(), expected)
                self.assertEqual(captured, [{'artifact': ref, 'path': 'read-001-fixture.bin',
                    'bytes': len(expected), 'sha256': sha256(expected).hexdigest()}])
                self.assertEqual(json.loads((Path(directory) / 'readback.json').read_bytes()), captured)
                self.assertEqual(len(attempts), len(pages))
                lengths = []
                for index, page in enumerate(pages):
                    decoded = page['content'].encode('utf-8') if page['encoding'] == 'utf8' \
                        else base64.b64decode(page['content'], validate=True)
                    lengths.append(len(decoded))
                    self.assertLessEqual(len(decoded), 65536)
                    self.assertLessEqual(len(fixture_wire(page['content'])) +
                        len(fixture_wire(fixture_wire(page['content']).decode('utf-8'))), 230000)
                    if index == 0:
                        self.assertNotIn('cursor', attempts[index])
                    else:
                        self.assertEqual(attempts[index]['cursor'], pages[index - 1]['next_cursor'])
                    self.assertEqual(page['artifact'], ref)
                self.assertIsNone(pages[-1]['next_cursor'])
                if expected_lengths is not None:
                    self.assertEqual(lengths, expected_lengths)
                else:
                    self.assertEqual(lengths[0], 16384)
                    self.assertGreater(len(lengths), 1)
                if name == 'binary':
                    self.assertEqual(pages[0]['encoding'], 'base64')
                    self.assertEqual(len(pages[0]['content']), 87384)

    def test_identity_cursor_eof_and_original_capture_caps_refuse_without_success(self):
        failures = [
            ('foreign-reference', b'A' * 65537, self.client_module.QualificationFailure),
            ('early-eof', b'A' * 65537, self.client_module.QualificationFailure),
            ('changed-content', b'A' * 65537, self.client_module.QualificationFailure),
            ('bad-base64', b'\xff' * 65537, binascii.Error),
            ('wrong-cursor', b'A' * 65537, FixtureRejected),
        ]
        for mutation, payload, error_type in failures:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                session, ref, attempts, pages = self.reader(payload, mutate=mutation)
                captured = []
                with self.assertRaises(error_type) as raised:
                    self.harness.compiler_owned_source_read(
                        session, captured, Path(directory), ref, 'fixture')
                if mutation == 'wrong-cursor':
                    self.assertEqual(raised.exception.code, 'E_HIA_CURSOR')
                self.assertEqual(captured, [])
                self.assertEqual(list(Path(directory).iterdir()), [])
        session, ref, attempts, _ = self.reader(b'valid')
        with self.assertRaises(ValidationError):
            session.client.result('hia_read', {'catalog_sha256': self.catalog_sha,
                'artifact': ref, 'max_bytes': 65537})
        self.assertEqual(attempts, [])
        for label, raw, previous, message in [
                ('single', b'x' * ((8 << 20) + 1), [], 'original read bound'),
                ('aggregate', b'x', [{'bytes': 64 << 20}], 'aggregate bound')]:
            with self.subTest(limit=label), tempfile.TemporaryDirectory() as directory:
                captured = deepcopy(previous)
                session = SimpleNamespace(read=mock.Mock(return_value=raw))
                with self.assertRaisesRegex(RuntimeError, message):
                    self.harness.compiler_owned_source_read(session, captured,
                        Path(directory), {'id': 'limit', 'sha256': sha256(raw).hexdigest(),
                                         'uri': 'hia://artifacts/limit'}, 'fixture')
                self.assertEqual(captured, previous)
                self.assertEqual(list(Path(directory).iterdir()), [])
                self.assertEqual(session.read.call_args.kwargs, {'max_bytes': 65536})


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CompilerOwnedReadPageBoundSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    clean = not (result.errors or result.failures or result.skipped or
                 result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if expected == result.testsRun == 2 and clean and result.wasSuccessful() else 1)
