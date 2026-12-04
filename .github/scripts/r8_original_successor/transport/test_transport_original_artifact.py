"""Source-only refusal controls for the fixed artifact transport; no native execution."""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('original_transport', HERE / 'transport_original_artifact.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class OriginalTransportControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hia-original-transport-control-')
        self.root = Path(self.temp.name)
        self.budget = m.Budget(60)

    def tearDown(self):
        self.temp.cleanup()

    def archive(self, entries):
        path = self.root / 'original.zip'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_STORED) as out:
                for name, raw, mode in entries:
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = mode << 16
                    out.writestr(info, raw)
        return path, m.pin(path.read_bytes())

    def normal(self, name='a/file', raw=b'original\0bytes\n'):
        return self.archive([(name, raw, stat.S_IFREG | 0o755)])

    def payload(self, raw=b'original bytes'):
        anchor = m.AnchoredDirectory(self.root / 'payload', create=True)
        self.addCleanup(anchor.close)
        payload = m.Payload(anchor, self.budget)
        payload.write(('a', 'file'), io.BytesIO(raw), len(raw), zlib.crc32(raw) & 0xffffffff)
        return payload, self.root / 'payload' / 'a' / 'file'

    def test_all_bytes_hidden_member_and_actual_reread(self):
        path, expected = self.archive([('.hidden/data', b'\x00\xff\n', stat.S_IFREG | 0o700),
                                       ('regular.json', b'{}\n', stat.S_IFREG | 0o644)])
        inventory, result = m.extract_payload(path, expected, self.root / 'payload', self.budget)
        self.assertEqual(result['files'], 2)
        self.assertEqual(result['bytes'], 6)
        self.assertEqual((self.root / 'payload/.hidden/data').read_bytes(), b'\x00\xff\n')
        self.assertTrue(result['independent_complete_leaf_sha_and_exact_namespace'])
        self.assertEqual([x['name'] for x in inventory], ['.hidden/data', 'regular.json'])

    def test_program_bytes_are_only_data(self):
        raw = b'#!/bin/sh\ntouch MUST_NOT_EXIST\n'
        path, expected = self.normal('payload-program', raw)
        m.extract_payload(path, expected, self.root / 'payload', self.budget)
        self.assertEqual((self.root / 'payload/payload-program').read_bytes(), raw)
        self.assertFalse((self.root / 'MUST_NOT_EXIST').exists())
        self.assertEqual(stat.S_IMODE((self.root / 'payload/payload-program').stat().st_mode), 0o644)

    def test_original_zip_whole_pin_refuses_before_output_creation(self):
        path, expected = self.normal()
        expected['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'full ZIP SHA'):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)
        self.assertFalse((self.root / 'payload').exists())

    def test_original_zip_size_refuses(self):
        path, expected = self.normal()
        expected['bytes'] += 1
        with self.assertRaisesRegex(ValueError, 'ZIP size'):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)

    def test_duplicate_zip_names_refuse(self):
        path, expected = self.archive([('x', b'a', stat.S_IFREG), ('x', b'b', stat.S_IFREG)])
        with self.assertRaisesRegex(ValueError, 'duplicate ZIP'):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)

    def test_path_traversal_absolute_backslash_empty_and_dot_refuse(self):
        for name in ('../outside', '/outside', 'a\\outside', 'a//file', './file', 'a/../file', ''):
            with self.subTest(name=name), self.assertRaises(ValueError):
                m.member_parts(name)

    def test_outer_symlink_refuses_without_following(self):
        outside = self.root / 'outside'
        outside.write_bytes(b'unchanged')
        path, expected = self.archive([('link', str(outside).encode(), stat.S_IFLNK | 0o777)])
        with self.assertRaisesRegex(ValueError, 'special outer'):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)
        self.assertEqual(outside.read_bytes(), b'unchanged')

    def test_fifo_outer_member_refuses(self):
        path, expected = self.archive([('fifo', b'', stat.S_IFIFO | 0o600)])
        with self.assertRaisesRegex(ValueError, 'special outer'):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)

    def test_unpreservable_empty_directory_refuses(self):
        path, expected = self.archive([('empty/', b'', stat.S_IFDIR | 0o755)])
        with self.assertRaisesRegex(ValueError, 'directory entry'):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)

    def test_file_parent_collision_refuses(self):
        path, expected = self.archive([('a', b'one', stat.S_IFREG), ('a/file', b'two', stat.S_IFREG)])
        with self.assertRaises((ValueError, FileExistsError)):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)

    def test_bad_crc_refuses_even_when_whole_zip_pin_is_valid(self):
        path, _ = self.normal('x', b'original')
        raw = bytearray(path.read_bytes())
        raw[31] ^= 1
        path.write_bytes(raw)
        with self.assertRaises(zipfile.BadZipFile):
            m.extract_payload(path, m.pin(raw), self.root / 'payload', self.budget)

    def test_create_only_payload_refuses_existing_output(self):
        path, expected = self.normal()
        (self.root / 'payload').mkdir()
        (self.root / 'payload/keep').write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):
            m.extract_payload(path, expected, self.root / 'payload', self.budget)
        self.assertEqual((self.root / 'payload/keep').read_bytes(), b'preserve')

    def test_parent_rename_symlink_window_does_not_write_or_chmod_outside(self):
        outside = self.root / 'outside'
        outside.mkdir(mode=0o751)
        outside.chmod(0o751)
        original_open = os.open
        switched = []
        with m.AnchoredDirectory(self.root / 'payload', create=True) as anchor:
            payload = m.Payload(anchor, self.budget)
            def swapped(path, flags, *args, **kwargs):
                if path == 'file' and flags & os.O_CREAT and not switched:
                    (self.root / 'payload/a').rename(self.root / 'payload/moved')
                    (self.root / 'payload/a').symlink_to(outside, target_is_directory=True)
                    switched.append(True)
                return original_open(path, flags, *args, **kwargs)
            with mock.patch.object(m.os, 'open', swapped), self.assertRaises(ValueError):
                payload.write(('a', 'file'), io.BytesIO(b'new'), 3, zlib.crc32(b'new'))
        self.assertTrue(switched)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)

    def test_parent_directory_same_name_replacement_refuses(self):
        payload, path = self.payload()
        path.parent.rename(self.root / 'moved')
        path.parent.mkdir()
        path.write_bytes(b'original bytes')
        with self.assertRaisesRegex(ValueError, 'parent changed'):
            payload.verify()

    def test_same_bytes_new_inode_refuses(self):
        payload, path = self.payload()
        raw = path.read_bytes()
        path.unlink()
        path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'identity changed'):
            payload.verify()

    def test_postwrite_byte_change_refuses(self):
        payload, path = self.payload()
        path.write_bytes(b'changed bytes!')
        with self.assertRaises(ValueError):
            payload.verify()

    def test_postwrite_mode_change_refuses(self):
        payload, path = self.payload()
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            payload.verify()

    def test_added_hardlink_refuses(self):
        payload, path = self.payload()
        os.link(path, self.root / 'outside-link')
        with self.assertRaises(ValueError):
            payload.verify()

    def test_missing_extra_file_and_extra_directory_refuse(self):
        payload, path = self.payload()
        extra = path.parent / 'extra'
        extra.write_bytes(b'x')
        with self.assertRaisesRegex(ValueError, 'additional'):
            payload.verify()
        extra.unlink()
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, 'additional'):
            payload.verify()
        extra.rmdir()
        path.unlink()
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            payload.verify()

    def test_cancel_closes_owned_deep_fds_and_preserves_callers(self):
        caller = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, caller)
        with m.AnchoredDirectory(self.root / 'payload', create=True) as anchor:
            payload = m.Payload(anchor, self.budget)
            before = set(os.listdir('/proc/self/fd'))
            class Cancel:
                def read(self, size):
                    raise KeyboardInterrupt('controlled cancellation')
            with self.assertRaises(KeyboardInterrupt):
                payload.write(('a', 'b', 'c', 'file'), Cancel(), 1, 0)
            self.assertEqual(before, set(os.listdir('/proc/self/fd')))
            self.assertTrue(stat.S_ISDIR(os.fstat(caller).st_mode))

    def test_manifest_entire_domain_and_identity_reject_missing_or_changed(self):
        value = json.loads((HERE / 'manifest.json').read_bytes())
        self.assertEqual(set(m.verify_manifest(value)), m.KEYS)
        for field, changed in [('runtime_source', '0' * 40), ('original_run', 1), ('original_attempt', 2),
                               ('transport_wall_seconds', 301)]:
            other = copy.deepcopy(value); other[field] = changed
            with self.subTest(field=field), self.assertRaises(ValueError):
                m.verify_manifest(other)
        value['artifacts'].pop()
        with self.assertRaises(ValueError):
            m.verify_manifest(value)

    def test_api_original_failed_label_retained_and_no_foreign_artifact(self):
        value = json.loads((HERE / 'manifest.json').read_bytes())
        item = value['artifacts'][0]
        artifact = next(x for x in value['original_api_metadata'] if x['id'] == item['id'])
        run = {'id': m.ORIGINAL_RUN, 'head_sha': m.ORIGINAL_HEAD, 'run_attempt': 1,
               'status': 'completed', 'conclusion': m.ORIGINAL_CONCLUSION, 'repository': {'full_name': m.REPOSITORY}}
        m.verify_api(run, artifact, item)
        run['conclusion'] = 'success'
        with self.assertRaises(ValueError):
            m.verify_api(run, artifact, item)
        run['conclusion'] = m.ORIGINAL_CONCLUSION
        other = copy.deepcopy(artifact); other['workflow_run']['head_sha'] = '0' * 40
        with self.assertRaises(ValueError):
            m.verify_api(run, other, item)

    def test_late_after_flush_preserves_first_report_and_returns_hold(self):
        clock = [0]
        budget = m.Budget(300, clock=lambda: clock[0])
        report = {'status': 'COMPLETE_ORIGINAL_PAYLOAD_TRANSPORT', 'error': None}
        def publish(saved):
            clock[0] = 300000000001
        self.assertFalse(m.finalize(self.root, report, budget, publish))
        self.assertEqual(json.loads((self.root / 'report.json').read_bytes()), report)
        late = json.loads((self.root / 'terminal-hold.json').read_bytes())
        self.assertEqual(late['status'], 'HOLD')
        self.assertFalse(late['completed_within_budget'])

    def test_success_requires_complete_report_and_same_deadline(self):
        budget = m.Budget()
        self.assertTrue(m.finalize(self.root, {'status': 'COMPLETE_ORIGINAL_PAYLOAD_TRANSPORT'}, budget, lambda _: None))
        self.assertFalse((self.root / 'terminal-hold.json').exists())

    def test_initial_failure_never_promoted_by_successful_save(self):
        report = {'status': 'HOLD', 'error': {'type': 'ValueError', 'message': 'original mismatch'}}
        self.assertFalse(m.finalize(self.root, report, m.Budget(), lambda _: None))
        self.assertEqual(json.loads((self.root / 'report.json').read_bytes()), report)

    def test_network_helper_nonzero_keeps_first_error_and_reaps(self):
        rows = []
        with self.assertRaisesRegex(ValueError, 'exited nonzero'):
            m.command_to_file([sys.executable, '-I', '-B', '-c', 'raise SystemExit(7)'],
                              self.root / 'api.json', 1024, self.budget, rows)
        self.assertEqual(rows[0]['returncode'], 7)
        self.assertTrue(rows[0]['reaped'])
        self.assertEqual(rows[0]['first_error']['type'], 'ValueError')

    def test_network_helper_deadline_kills_only_owned_group_and_reaps(self):
        rows = []
        def expire(*args):
            raise TimeoutError('controlled original transport timeout')
        previous = signal.signal(signal.SIGALRM, expire)
        signal.setitimer(signal.ITIMER_REAL, 0.1)
        try:
            with self.assertRaisesRegex(TimeoutError, 'controlled original'):
                m.command_to_file([sys.executable, '-I', '-B', '-c', 'import time; time.sleep(5)'],
                                  self.root / 'api.json', 1024, m.Budget(1), rows)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
        self.assertEqual(rows[0]['returncode'], -signal.SIGKILL)
        self.assertTrue(rows[0]['reaped'])
        self.assertEqual(rows[0]['first_error']['type'], 'TimeoutError')


if __name__ == '__main__':
    unittest.main(verbosity=2)
