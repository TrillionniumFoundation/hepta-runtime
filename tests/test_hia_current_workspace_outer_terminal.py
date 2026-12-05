#!/usr/bin/env python3
"""Exercise the exact frozen launch try/except/finally with neutral interfaces.

No production module is imported. The direct-child and physical-reader objects
are explicit test doubles; they do not confer process, parent, source, installed
package or native qualification. The original status/receipt/exception/finally
statements and real exclusive SUMMARY.json write are executed unchanged.
"""
from __future__ import annotations

import argparse
import ast
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import types
import unittest

ALLOWED = {
    '40369def63a5afc2d1c6368805c5f63ed84e55f3',
    '1b1d3a2644d42421d8f89440a6625557182acfdf',
    '1c6ae4be4a28969457adb86e0198feb5e2c83c44',
}
SUBJECT = None


def captured_tail(path):
    raw = path.read_bytes()
    blob = sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    if blob not in ALLOWED:
        raise ValueError('control requires an exact registered frozen source')
    tree = ast.parse(raw)
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    launch = functions['launch']
    tail = next(node for node in launch.body if isinstance(node, ast.Try))
    if len(tail.handlers) != 1 or len(tail.finalbody) != 2:
        raise ValueError('original outer terminal structure changed')
    names = ('require', 'encoded', 'parse', 'pin', 'absolute', 'write_new',
             'checked_owner_result', 'owner_cleanup_closed')
    body = [functions[name] for name in names]
    body.append(ast.FunctionDef(name='observed_launch_tail',
        args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
        body=[ast.Assign(targets=[ast.Name(id='process', ctx=ast.Store())], value=ast.Constant(None)), tail],
        decorator_list=[]))
    constants = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ('SCHEMA', 'PROFILE', 'OWNER_SHA256', 'AGGREGATE_SECONDS', 'CLEANUP_SECONDS', 'MAX_JSON'):
                value = node.value
                if isinstance(value, ast.BinOp) and isinstance(value.op, ast.LShift):
                    left, right = ast.literal_eval(value.left), ast.literal_eval(value.right)
                    if type(left) is not int or type(right) is not int or not 0 <= right <= 30:
                        raise ValueError('unexpected fixed-size constant')
                    constants[name] = left << right
                else:
                    constants[name] = ast.literal_eval(value)
    return compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])),
                   '<exact frozen launch try except finally>', 'exec'), constants, {
        'git_blob': blob, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


class FixtureProcess:
    """No child exists; only the expected Popen/wait observation interface."""
    pid = 19491

    def __init__(self, code, calls):
        self.selected_code = code
        self.returncode = None
        self.calls = calls

    def wait(self, timeout):
        self.calls.append(('wait', timeout))
        self.returncode = self.selected_code
        return self.returncode

    def send_signal(self, value):
        raise AssertionError('no timeout, cancellation, or real signal in this control')


class FixtureCaptures:
    """Fixture bytes and errors; not the physical-capture authority type."""
    def __init__(self, output, receipt, owner, terminal, mode, calls):
        self.output, self.receipt, self.owner = output, receipt, owner
        self.terminal, self.mode, self.calls = terminal, mode, calls

    def file(self, path, *, maximum, mode, raw=False):
        self.calls.append(('read', Path(path).name))
        if path == self.receipt:
            wire = (json.dumps(self.owner, sort_keys=True) + '\n').encode()
        elif path == self.output / 'qualification' / 'RESULT.json':
            if self.mode == 'missing-child':
                raise FileNotFoundError('neutral absent child result')
            wire = (json.dumps(self.terminal, sort_keys=True) + '\n').encode()
        else:
            wire = path.read_bytes()
        if raw:
            return wire
        return {'bytes': len(wire), 'sha256': sha256(wire).hexdigest(),
                'physical': ['explicit-synthetic-file-metadata']}

    def unchanged(self):
        self.calls.append(('physical-terminal',))
        if self.mode == 'physical-failure':
            raise OSError('neutral final physical readback failure')
        return {'fixture_only': True, 'qualification_issued': False}


class OriginalOuterTerminalControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code, cls.constants, cls.source_pin = captured_tail(SUBJECT)

    def observe(self, state, *, failure=None, owner_complete=True):
        with tempfile.TemporaryDirectory(prefix='workspace-terminal-fixture-') as temporary:
            output = Path(temporary)
            child_output = output / 'qualification'
            child_output.mkdir()
            started = time.monotonic_ns()
            receipt = output / 'owner.json'
            request = {'qualification_seconds': 1800, 'cleanup_seconds': 3,
                       'started_ns': started, 'deadline_ns': started + 1800_000_000_000}
            request_raw = (json.dumps(request, sort_keys=True) + '\n').encode()
            for name in ('stdout', 'stderr', 'owner.stdout', 'owner.stderr', 'INVOCATION.json'):
                (output / name).write_bytes(b'')
            request_path = output / 'owner.json.request.json'
            request_path.write_bytes(request_raw)
            terminal = {'schema': self.constants['SCHEMA'], 'profile': self.constants['PROFILE'],
                        'status': state, 'fixture_only': True}
            if failure == 'bad-child-scope':
                terminal['profile'] = 'unregistered-fixture-profile'
            elif failure == 'missing-child-status':
                del terminal['status']
            elif failure == 'null-child-status':
                terminal['status'] = None
            elif failure == 'boolean-child-status':
                terminal['status'] = False
            elif failure == 'unregistered-child-status':
                terminal['status'] = 'INCOMPLETE_FIXTURE_STATE'
            exitcode = 0 if state == 'PASS' else 1
            owner = {
                'schema': 'hepta.hia.selfhost-process-owner.v1',
                'request_sha256': sha256(request_raw).hexdigest(),
                'implementation_sha256': self.constants['OWNER_SHA256'],
                'supervisor_pid': FixtureProcess.pid, 'qualification_seconds': 1800,
                'cleanup_seconds': 3, 'returncode': exitcode,
                'status': 'OWNED_PROCESS_COMPLETED' if exitcode == 0 else 'OWNED_PROCESS_FAILED',
                'timed_out': False, 'exit_observed_before_deadline': True,
                'subreaper_enabled': True, 'event_overflow': False,
                'cleanup': {'complete': owner_complete, 'observed_echild': owner_complete,
                            'leader_reaped': owner_complete, 'deadline_exceeded': False,
                            'errors': [], 'remaining_direct_children': [], 'elapsed_ns': 1},
            }
            calls = []
            process = FixtureProcess(exitcode, calls)

            def popen(argv, **keywords):
                calls.append(('synthetic-popen', tuple(argv)))
                self.assertEqual(argv, [sys.executable, '-I', '-S', '-B',
                    '/explicit-fixture/owner.py', '--request', str(request_path),
                    '--request-sha256', sha256(request_raw).hexdigest()])
                self.assertIs(keywords['start_new_session'], True)
                self.assertIs(keywords['close_fds'], True)
                return process

            def root_read(*args):
                calls.append(('root-terminal',))
                if failure == 'root-failure':
                    raise OSError('neutral final root readback failure')
                return 'explicit-fixture-root-boundary'

            captures = FixtureCaptures(output, receipt, owner, terminal, failure, calls)
            report = {'status': 'UNKNOWN', 'fixture_only': True, 'whole_native_delivery_qualified': False}
            env = dict(self.constants, Path=Path, os=os, sys=sys, re=re, json=json,
                       sha256=sha256, time=time, signal=signal, traceback=traceback,
                       subprocess=types.SimpleNamespace(Popen=popen, DEVNULL=subprocess.DEVNULL,
                                                        TimeoutExpired=subprocess.TimeoutExpired),
                       report=report, output=output, child_output=child_output,
                       request_raw=request_raw, request_path=request_path, receipt=receipt,
                       started=started, owner_path=Path('/explicit-fixture/owner.py'),
                       physical=captures, runtime='R-fixture', source='F-fixture', hepta='D-fixture',
                       pair={'fixture_only': True}, root_boundary='explicit-fixture-root-boundary',
                       checked_source_roots=root_read)
            exec(self.code, env)
            result = env['observed_launch_tail']()
            written = json.loads((output / 'SUMMARY.json').read_bytes())
            self.assertEqual(written, report)
            self.assertEqual(len([r for r in calls if r[0] == 'synthetic-popen']), 1)
            self.assertEqual(len([r for r in calls if r[0] == 'wait']), 1)
            self.assertEqual(result, 0 if report['status'] == 'PASS' else 1)
            self.assertFalse(report['whole_native_delivery_qualified'])
            return written, calls

    def test_unknown_then_root_refusal_stays_unknown(self):
        report, calls = self.observe('UNKNOWN', failure='root-failure')
        self.assertEqual(report['qualification_result']['status'], 'UNKNOWN')
        self.assertEqual(report['status'], 'UNKNOWN')
        self.assertNotIn(('physical-terminal',), calls)

    def test_unknown_then_physical_refusal_stays_unknown(self):
        report, calls = self.observe('UNKNOWN', failure='physical-failure')
        self.assertEqual(report['qualification_result']['status'], 'UNKNOWN')
        self.assertEqual(report['status'], 'UNKNOWN')
        self.assertIn(('physical-terminal',), calls)

    def test_absent_child_cannot_become_settled_failure(self):
        report, _ = self.observe('UNKNOWN', failure='missing-child')
        self.assertNotIn('qualification_result', report)
        self.assertEqual(report['status'], 'UNKNOWN')

    def test_wrong_child_scope_cannot_become_settled_failure(self):
        report, _ = self.observe('FAILED', failure='bad-child-scope')
        self.assertEqual(report['status'], 'UNKNOWN')

    def test_missing_or_unregistered_child_status_stays_unknown(self):
        for kind in ('missing-child-status', 'null-child-status',
                     'boolean-child-status', 'unregistered-child-status'):
            with self.subTest(kind=kind):
                report, _ = self.observe('FAILED', failure=kind)
                self.assertEqual(report['status'], 'UNKNOWN')

    def test_complete_valid_success_stays_pass(self):
        report, _ = self.observe('PASS')
        self.assertEqual(report['status'], 'PASS')

    def test_complete_valid_known_failure_stays_failed(self):
        report, _ = self.observe('FAILED')
        self.assertEqual(report['status'], 'FAILED')

    def test_complete_valid_unknown_stays_unknown(self):
        report, _ = self.observe('UNKNOWN')
        self.assertEqual(report['status'], 'UNKNOWN')

    def test_known_child_status_requires_completed_physical_readback(self):
        for state in ('PASS', 'FAILED'):
            with self.subTest(state=state):
                report, _ = self.observe(state, failure='physical-failure')
                self.assertEqual(report['status'], 'UNKNOWN')

    def test_incomplete_owner_cannot_settle_a_known_child_failure(self):
        report, _ = self.observe('FAILED', owner_complete=False)
        self.assertEqual(report['status'], 'UNKNOWN')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--subject', type=Path, required=True)
    args = parser.parse_args()
    SUBJECT = args.subject
    unittest.main(argv=[sys.argv[0]], verbosity=2)
