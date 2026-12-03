#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real disposable PTY tests, using a new RPC client process for every call."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

HELPER = pathlib.Path(__file__).resolve().parents[1] / 'src/mcp/runtime/terminal_host.py'


class Terminals(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hepta-pty-test-')
        self.path = pathlib.Path(self.temp.name) / 'terminal'
        self.sid = 'dpty-test-' + uuid.uuid4().hex
        self.req = {'allow_detached_fallback': True, 'session_id': self.sid, 'executable': '/usr/bin/python3', 'args': [],
                    'env': {}, 'rows': 24, 'cols': 100, 'cwd': self.temp.name}

    def call(self, op, fail=False, **values):
        q = {'op': op, 'job_dir': str(self.path), 'session_id': self.sid, **values}
        p = subprocess.run([sys.executable, str(HELPER)], input=json.dumps(q), text=True, capture_output=True, timeout=30)
        if fail:
            self.assertNotEqual(p.returncode, 0)
            return p.stderr
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def start(self, code):
        self.req['args'] = ['-c', code]
        return self.call('start', request=self.req)

    def until(self, marker):
        for _ in range(80):
            value = self.call('read')
            if marker in value['text']: return value
            time.sleep(.05)
        self.fail('terminal marker not seen: ' + marker)

    def ended(self):
        for _ in range(100):
            value = self.call('status')
            if value['state'] != 'running': return value
            time.sleep(.05)
        self.fail('terminal did not finish')

    def tearDown(self):
        if (self.path / 'request.json').exists():
            try:
                self.call('close'); self.ended()
            except (AssertionError, subprocess.SubprocessError): pass
        self.temp.cleanup()

    def test_archive_exceeds_ring_and_retains_exact_bytes(self):
        count = 6*1024*1024+11
        self.start(f"import os;os.write(1,b'x'*{count});os.write(1,b'END')")
        final = self.ended()
        self.assertTrue(final['output_complete'], final)
        self.assertEqual(final['bytes_stored'], count+3)
        self.assertEqual(self.call('read', offset=count)['text'], 'END')
        self.assertEqual(hashlib.sha256((self.path/'output.log').read_bytes()).hexdigest(), hashlib.sha256(b'x'*count+b'END').hexdigest())
        self.assertEqual(self.call('read', offset=0, limit=1)['text'], 'x')

    def test_terminal_survives_client_exit_and_duplicate_launch(self):
        initial = self.start("import os,time;print('PID='+str(os.getpid()),flush=True);print(input(),flush=True);time.sleep(.2)")
        pid = initial['status']['pid']
        self.until('PID=')
        again = self.call('start', request=self.req)
        self.assertTrue(again['reused'])
        self.assertEqual(again['status']['pid'], pid)
        self.call('write', data='RESUMED\n', request_id='first')
        self.until('RESUMED')
        self.assertTrue(self.ended()['output_complete'])
        self.assertIn('different request', self.call('start', fail=True, request={**self.req,'cwd':'/'}))

    def test_input_deduplication_does_not_repeat_and_rejects_different_data(self):
        self.start("import time;print('READY',flush=True);time.sleep(3)")
        self.until('READY')
        first = self.call('write', data='ONE\n', request_id='input-1')
        second = self.call('write', data='ONE\n', request_id='input-1')
        self.assertFalse(first['reused']); self.assertTrue(second['reused'])
        self.assertIn('different bytes', self.call('write', fail=True, data='TWO\n', request_id='input-1'))
        self.assertNotIn('ONE', (self.path/'request.json').read_text())

    def test_unicode_split_write_and_exact_binary_cursor(self):
        data = '中文α🦀'.encode()
        self.start(f'import os,time;b={data!r};os.write(1,b[:2]);time.sleep(.2);os.write(1,b[2:])')
        text, raw, cursor = '', b'', 0
        for _ in range(100):
            part = self.call('read', offset=cursor, limit=1)
            text += part['text']; raw += bytes.fromhex(part['bytes_hex']); cursor=part['next_offset']
            self.assertFalse(part['text_is_lossy'])
            if part['status']['state'] != 'running' and cursor == part['available_end']: break
            time.sleep(.02)
        self.assertEqual(text, '中文α🦀'); self.assertEqual(raw, data)
        self.assertEqual(self.call('read', offset=0, limit=1, raw_bytes=True)['bytes_hex'], data[:1].hex())
        self.call('read', fail=True, offset=999999)

    def test_password_style_echo_is_disabled_and_input_not_stored(self):
        self.start("import getpass;value=getpass.getpass('LOCAL_PROMPT:');print('ACCEPTED' if value=='test-fixture-only' else 'WRONG',flush=True)")
        self.until('LOCAL_PROMPT:')
        self.call('write', data='test-fixture-only\n', request_id='password-fixture')
        final = self.ended(); self.assertTrue(final['output_complete'])
        log = (self.path/'output.log').read_text()
        self.assertIn('ACCEPTED', log); self.assertNotIn('test-fixture-only', log)
        # This validates echo transport, not the system sudo/PAM password path.

    def test_reboot_identity_reports_lost_without_relaunch(self):
        self.start("import time;print('READY',flush=True);time.sleep(3)")
        self.until('READY')
        path = self.path/'started.json'; original = json.loads(path.read_text())
        path.write_text(json.dumps({**original,'boot':'different-boot'}))
        state = self.call('status')
        self.assertEqual(state['state'],'lost'); self.assertEqual(state['reason'],'target_reboot')
        path.write_text(json.dumps(original))



class BootIdentityControls(unittest.TestCase):
    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('terminal_boot_controls', HELPER)
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)
        self.temp = tempfile.TemporaryDirectory(prefix='hp-', dir='/tmp')
        self.addCleanup(self.temp.cleanup)
        self.path = pathlib.Path(self.temp.name)
        self.old_boot = '{ sec = 1794536757, usec = 7049 } Fri Nov 13 10:25:57 2026'
        self.started = {'pid': 12345, 'owner_pid': 12344, 'boot': self.old_boot,
                        'created_unix_ms': 1796224389722, 'state': 'running', 'output_complete': False}

    def test_darwin_new_records_use_kernel_boot_session_uuid(self):
        from unittest import mock
        value = '670D05E1-9165-4537-8038-94F1BA0B97A9'
        with mock.patch.object(self.helper.sys, 'platform', 'darwin'), mock.patch.object(
                self.helper.subprocess, 'check_output', return_value=value + '\n') as query:
            self.assertEqual(self.helper.boot(), self.helper.DARWIN_BOOT_PREFIX + value.lower())
            query.assert_called_once_with(['/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid'], text=True, timeout=3)

    def test_invalid_kernel_uuid_refuses_instead_of_using_clock_time(self):
        from unittest import mock
        for value in ('', self.old_boot, 'not-a-uuid', '670D05E1-9165-4537-8038-94F1BA0B97A9-extra'):
            with self.subTest(value=value), mock.patch.object(self.helper.sys, 'platform', 'darwin'), mock.patch.object(
                    self.helper.subprocess, 'check_output', return_value=value):
                with self.assertRaisesRegex(ValueError, 'kernel boot session identity'):
                    self.helper.boot()

    def test_linux_record_identity_remains_its_original_kernel_boot_id(self):
        from unittest import mock
        with mock.patch.object(self.helper.sys, 'platform', 'linux'), mock.patch.object(
                self.helper.pathlib.Path, 'read_text', return_value='original-linux-boot-id\n'):
            self.assertEqual(self.helper.boot(), 'original-linux-boot-id')

    def test_legacy_clock_usec_and_display_drift_keep_only_same_boot_second(self):
        from unittest import mock
        variants = ['{ sec = 1794536757, usec = 84786 } Fri Nov 13 18:25:57 2026',
                    '{ sec = 1794536757, usec = 0 } another rendered timezone',
                    '{ sec = 1794536757, usec = 999999 }']
        with mock.patch.object(self.helper.sys, 'platform', 'darwin'):
            for value in variants:
                with self.subTest(value=value), mock.patch.object(self.helper.subprocess, 'check_output', return_value=value):
                    self.assertEqual(self.helper.boot_matches(self.started), (True, True))
            with mock.patch.object(self.helper.subprocess, 'check_output', return_value='{ sec = 1794536758, usec = 7049 }'):
                self.assertEqual(self.helper.boot_matches(self.started), (False, True))
            self.assertEqual(self.helper.boot_matches({**self.started, 'boot': 'different-boot'}), (False, False))

    def test_new_uuid_and_legacy_real_reboot_refuse_before_contacting_owner(self):
        from unittest import mock
        variants = [
            ({**self.started, 'boot': self.helper.DARWIN_BOOT_PREFIX + '0' * 36},
             self.helper.DARWIN_BOOT_PREFIX + '1' * 36),
            (self.started, '{ sec = 1794536758, usec = 7049 }'),
        ]
        with mock.patch.object(self.helper.sys, 'platform', 'darwin'):
            for started, current in variants:
                with self.subTest(started=started['boot']):
                    (self.path / 'started.json').write_text(json.dumps(started))
                    with mock.patch.object(self.helper, 'boot', return_value=current), mock.patch.object(
                            self.helper.subprocess, 'check_output', return_value=current), mock.patch.object(
                            self.helper, 'request_daemon') as daemon:
                        observed = self.helper.status(self.path)
                        self.assertEqual(observed['state'], 'lost')
                        self.assertEqual(observed['reason'], 'target_reboot')
                        daemon.assert_not_called()

    def test_missing_boot_identity_refuses_before_creating_a_child(self):
        from unittest import mock
        with mock.patch.object(self.helper, 'load', return_value={}), mock.patch.object(
                self.helper, 'boot', side_effect=ValueError('unavailable kernel identity')), mock.patch.object(
                self.helper.pty, 'fork') as fork:
            with self.assertRaisesRegex(ValueError, 'unavailable kernel identity'):
                self.helper.daemon(self.path)
            fork.assert_not_called()

    def test_connected_peer_and_every_retained_launch_field_must_match(self):
        import struct
        from unittest import mock
        class Socket:
            def __init__(self, peer):
                self.peer = peer
                self.sent = []
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def settimeout(self, timeout): self.timeout = timeout
            def connect(self, path): self.path = path
            def getsockopt(self, level, option, size):
                if (level, option, size) != (0, 2, 4): raise AssertionError('changed Darwin peer ABI')
                return struct.pack('=i', self.peer)
            def sendall(self, value): self.sent.append(value)
        cases = [('same', self.started, self.started['owner_pid'], True)]
        cases.append(('wrong-kernel-owner', self.started, self.started['owner_pid'] + 1, False))
        for key in ('pid', 'owner_pid', 'boot', 'created_unix_ms'):
            changed = dict(self.started)
            changed[key] = 'different' if key == 'boot' else changed[key] + 1
            cases.append(('wrong-' + key, changed, self.started['owner_pid'], False))
        changed = {**self.started, 'created_unix_ms': True}
        cases.append(('boolean-created-time', changed, self.started['owner_pid'], False))
        for name, response, peer, accepted in cases:
            connection = Socket(peer)
            with self.subTest(name=name), mock.patch.object(self.helper.socket, 'socket', return_value=connection), mock.patch.object(
                    self.helper, 'socket_path', return_value=self.path / 'owner.sock'), mock.patch.object(
                    self.helper, 'recv_json', return_value=response):
                if accepted:
                    self.assertEqual(self.helper.request_daemon(self.path, {'op': 'status'}, self.started), self.started)
                else:
                    with self.assertRaises(ValueError):
                        self.helper.request_daemon(self.path, {'op': 'status'}, self.started)
                if peer != self.started['owner_pid']:
                    self.assertEqual(connection.sent, [])

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin kernel peer identity control')
    def test_actual_darwin_socket_owner_is_authenticated_without_another_launch(self):
        import os
        import socket
        import threading
        from unittest import mock
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        path = self.path / 'owner.sock'
        listener.bind(str(path)); listener.listen(1); listener.settimeout(3)
        response = {**self.started, 'owner_pid': os.getpid()}
        seen = []
        def serve():
            with listener.accept()[0] as peer:
                peer.settimeout(3)
                seen.append(peer.recv(1024))
                peer.sendall(json.dumps(response).encode() + b'\n')
        server = threading.Thread(target=serve)
        server.start()
        try:
            with mock.patch.object(self.helper, 'socket_path', return_value=path):
                actual = self.helper.request_daemon(self.path, {'op': 'status'}, response)
            self.assertEqual(actual, response)
        finally:
            server.join(timeout=3)
        self.assertFalse(server.is_alive())
        self.assertEqual(seen, [b'{"op": "status"}\n'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
