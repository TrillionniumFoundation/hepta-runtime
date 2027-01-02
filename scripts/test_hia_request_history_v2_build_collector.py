#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Offline metadata, file, and tiny Python-owner controls; no product or Rust."""
from pathlib import Path
from unittest import mock
import copy
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    p = ROOT / 'scripts' / (name + '.py')
    m = types.ModuleType(name)
    m.__file__ = str(p)
    exec(compile(p.read_bytes(), str(p), 'exec', dont_inherit=True), m.__dict__)
    return m


B = module('hia_request_history_v2_job_budget')
O = module('hia_request_history_v2_build_owner')
C = module('collect_hia_request_history_v2_build')


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def write(p, raw, mode=0o644):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(raw)
    p.chmod(mode)
    return p


class BuildCollectorControls(unittest.TestCase):
    def setUp(self):
        evidence = os.environ.get('HIA_V2_BUILD_COLLECTOR_CONTROL_EVIDENCE')
        self.temporary = None
        if evidence:
            self.base = Path(evidence).resolve(strict=True) / self._testMethodName
            self.base.mkdir(mode=0o700)
        else:
            self.temporary = tempfile.TemporaryDirectory(prefix='hia-v2-collector-')
            self.base = Path(self.temporary.name).resolve()
        self.head = 'a' * 40

    def tearDown(self):
        if self.temporary:
            self.temporary.cleanup()

    def job(self):
        return dict(id=123, run_id=456, run_attempt=1, runner_id=789,
                    runner_name='offline-fixture', status='in_progress',
                    name=B.JOB_NAME, head_sha=self.head, started_at='2026-12-31T00:00:00Z')

    def select(self, doc):
        return B.select_job(doc, run_id=456, attempt=1,
                            runner_name='offline-fixture', event_head=self.head)

    def owner(self, name, code, seconds=2.0, job_seconds=5.1):
        start = time.monotonic()
        return O.run(self.base / name, name, [sys.executable, '-I', '-B', '-c', code],
                     start + seconds, job_deadline_monotonic=start + job_seconds,
                     cwd=self.base, env=dict(os.environ))

    def test_01_exact_and_nested_job_identity(self):
        j = self.job()
        self.assertEqual(self.select(dict(total_count=1, jobs=[j])), (j, 1798675200.0))
        j['name'] = 'Exact candidate / ' + B.JOB_NAME
        self.assertEqual(self.select(dict(total_count=1, jobs=[j]))[0], j)

    def test_02_ambiguous_runner_refuses(self):
        with self.assertRaisesRegex(ValueError, 'one actual'):
            self.select(dict(total_count=2, jobs=[self.job(), self.job()]))

    def test_03_wrong_metadata_identity_refuses(self):
        for key, value in [('head_sha', 'b'*40), ('run_attempt', 2),
                           ('runner_id', 0), ('id', 0), ('run_id', 457)]:
            j = self.job(); j[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.select(dict(total_count=1, jobs=[j]))

    def test_04_partial_or_completed_metadata_refuses(self):
        with self.assertRaisesRegex(ValueError, 'paginated'):
            self.select(dict(total_count=2, jobs=[self.job()]))
        j = self.job(); j['status'] = 'completed'
        with self.assertRaisesRegex(ValueError, 'one actual'):
            self.select(dict(total_count=1, jobs=[j]))

    def test_05_clock_deducts_elapsed_age_rtt_margin(self):
        c = B.deadline_from_http(job_started=1798675200.0,
            date_header='Thu, 31 Dec 2026 00:10:00 GMT', age_header='5',
            request_started=100.0, request_finished=103.0)
        self.assertEqual((c['remaining_seconds_at_capture'], c['job_deadline_monotonic'],
                          c['round_trip_seconds'], c['clock_margin_seconds']), (8390.0, 8493.0, 3.0, 2))

    def test_06_expired_job_does_not_restart(self):
        with self.assertRaisesRegex(ValueError, 'no remaining'):
            B.deadline_from_http(job_started=1798675200.0,
                date_header='Thu, 31 Dec 2026 02:30:00 GMT', age_header=None,
                request_started=100.0, request_finished=101.0)

    def test_07_invalid_clock_or_age_refuses(self):
        for start, finish, age in [(10., 9., None), (10., 31., None), (10., 11., '-1'), (10., 11., '9001')]:
            with self.subTest(start=start, finish=finish, age=age), self.assertRaises(ValueError):
                B.deadline_from_http(job_started=1798675200.0,
                    date_header='Thu, 31 Dec 2026 00:10:00 GMT', age_header=age,
                    request_started=start, request_finished=finish)

    def test_08_duplicate_json_keys_refuse(self):
        for decode in (B.decode, C.decode):
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                decode(b'{"jobs":[],"jobs":[]}')

    def test_09_nul_git_names_preserve_tab_and_newline(self):
        name = 'src/a\tb\nc.rs'
        value = C.parse_tree(b'100644 blob ' + b'a'*40 + b'\t' + name.encode() + b'\0')
        self.assertEqual(value, {name: {'git_mode': '100644', 'git_blob': 'a'*40}})

    def test_10_bad_git_inventory_refuses(self):
        row = b'100644 blob ' + b'a'*40 + b'\tsrc/a.rs\0'
        for raw in (row + row, row[:-1], row.replace(b'100644', b'120000')):
            with self.assertRaises(ValueError):
                C.parse_tree(raw)

    def test_11_full_source_body_change_refuses(self):
        root = self.base / 'source'; raw = b'original input\n'
        p = write(root / 'input.py', raw)
        entries = {'input.py': {'git_mode': '100644', 'git_blob': blob(raw)}}
        before = C.capture_source(root, entries, time.monotonic() + 2)
        self.assertEqual(before['input.py']['sha256'], hashlib.sha256(raw).hexdigest())
        p.write_bytes(b'modified input\n')
        with self.assertRaisesRegex(ValueError, 'complete source differs'):
            C.capture_source(root, entries, time.monotonic() + 2)

    def test_12_extra_file_or_directory_link_refuses(self):
        root = self.base / 'source'; raw = b'input\n'
        write(root / 'a', raw)
        entries = {'a': {'git_mode': '100644', 'git_blob': blob(raw)}}
        extra = write(root / 'extra', b'extra')
        with self.assertRaisesRegex(ValueError, 'path set'):
            C.capture_source(root, entries, time.monotonic() + 2)
        extra.unlink()
        outside = self.base / 'outside'; outside.mkdir()
        (root / 'link').symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'directory symlink'):
            C.capture_source(root, entries, time.monotonic() + 2)

    def test_13_source_hardlink_refuses(self):
        p = write(self.base / 'a', b'regular source')
        os.link(p, self.base / 'b')
        with self.assertRaisesRegex(ValueError, 'single-link'):
            C.read_regular(p)

    def test_14_cargo_hardlink_copied_to_independent_unexecuted_inode(self):
        root = self.base / 'source'; raw = b'non-executable fixture; never executed'
        p = write(root / 'target/release/hepta-runtime', raw, 0o755)
        os.link(p, p.with_name('cargo-deps-alias'))
        before = C.native9(p.stat())
        copied, data, row, original = C.retain_binary(root, self.base / 'evidence')
        self.assertEqual(copied.read_bytes(), raw)
        self.assertEqual(data, raw)
        self.assertEqual(original['native9'], before)
        self.assertEqual(C.native9(p.stat()), before)
        self.assertEqual(row['native9']['st_nlink'], 1)
        self.assertNotEqual(row['native9']['st_ino'], before['st_ino'])

    def test_15_ambiguous_selector_output_refuses(self):
        root = self.base / 'source'
        raw = b'cargo:rustc-cfg=hia_request_history_native\ncargo:rustc-cfg=hia_request_history_native_v2\n'
        for suffix in ('aaa', 'bbb'):
            write(root / 'target/release/build' / ('hepta-runtime-' + suffix) / 'output', raw)
        with self.assertRaisesRegex(ValueError, 'one original release'):
            C.select_build_script(root, self.base / 'evidence', time.monotonic() + 2)

    def test_16_v2_selector_required_and_v1_mix_refuses(self):
        root = self.base / 'source'
        p = write(root / 'target/release/build/hepta-runtime-aaa/output',
                  b'cargo:rustc-cfg=hia_request_history_native\n')
        with self.assertRaisesRegex(ValueError, 'v2 build selection'):
            C.select_build_script(root, self.base / 'evidence', time.monotonic() + 2)
        p.write_bytes(b'cargo:rustc-cfg=hia_request_history_native\n'
                      b'cargo:rustc-cfg=hia_request_history_native_v2\n'
                      b'cargo:rustc-cfg=hia_request_history_native_v1\n')
        with self.assertRaisesRegex(ValueError, 'mixed v1/v2'):
            C.select_build_script(root, self.base / 'evidence', time.monotonic() + 2)

    def test_17_original_build_argv_and_h79_inputs(self):
        self.assertEqual(C.BUILD_ARGV,
            ['cargo', 'build', '--locked', '--all-features', '--release', '--bins', '--examples'])
        expected = {
            'tests/request_history_v2_public_acceptance.py': (34543, 'ee4cf1f950cd012f1c71d3cebc653f0cb1069c2af8b18a142c9376ab984e0dfb'),
            'scripts/run_request_history_v2_public_gate.py': (5750, 'fdc7022e86756e84dcef507077a1bceeaf8000d249ec35e5e1432a5a781c68df'),
            'tests/test_request_history_v2_public_source.py': (14956, '64a5e0473e716c8cb7ef323f1af7d521f75be54f13dcf1bfcb623fae04f24f1a'),
            'tests/fixtures/request_history_v2_public_owner.py': (8296, 'a52e44f79911b7e3f0f855e5224c689857e6e24fe4ebdda2163db1b94471a5ce')}
        self.assertEqual(C.GATE_PINS, expected)

    def test_18_invalid_deadline_never_launches(self):
        for i, (seconds, job_seconds) in enumerate([(-1., 3.), (1., 3.5), (1., 9001.)]):
            now = time.monotonic()
            with self.subTest(seconds=seconds), mock.patch.object(O.subprocess, 'Popen') as child:
                with self.assertRaises(ValueError):
                    O.run(self.base / str(i), 'invalid', ['not-a-command'], now + seconds,
                          job_deadline_monotonic=now + job_seconds, cwd=self.base, env={})
                child.assert_not_called()

    def test_19_python_exit_zero_retains_streams_and_echild(self):
        r = self.owner('success', "print('complete original fixture output', flush=True)")
        self.assertTrue(r['passed']); self.assertEqual(r['returncode'], 0)
        self.assertTrue(r['echild']); self.assertTrue(r['exit_observed_within_deadline'])
        self.assertTrue(r['complete_within_job_deadline']); self.assertEqual(r['remaining_owned'], {})
        self.assertEqual((self.base / 'success/success.stdout').read_bytes(),
                         b'complete original fixture output\n')

    def test_20_zero_exit_observed_late_fails(self):
        real_popen = subprocess.Popen
        class DelayedZero:
            def __init__(self, *a, **k):
                self.actual = real_popen(*a, **k); self.delayed = False
            def __getattr__(self, name):
                return getattr(self.actual, name)
            def poll(self):
                r = self.actual.poll()
                if r == 0 and not self.delayed:
                    self.delayed = True
                    time.sleep(0.65)
                return r
        with mock.patch.object(O.subprocess, 'Popen', DelayedZero):
            r = self.owner('late-zero', 'pass', seconds=0.5, job_seconds=3.6)
        self.assertEqual(r['returncode'], 0); self.assertTrue(r['timed_out'])
        self.assertFalse(r['passed']); self.assertFalse(r['exit_observed_within_deadline'])
        self.assertTrue(r['echild'])

    def test_21_late_fsync_and_final_ownership_fail(self):
        fsync = os.fsync; delayed = False
        def late(fd):
            nonlocal delayed
            if os.readlink('/proc/self/fd/' + str(fd)).endswith('/late-sync.stderr') and not delayed:
                delayed = True
                time.sleep(3.8)
            return fsync(fd)
        with mock.patch.object(O.os, 'fsync', late):
            r = self.owner('late-sync', 'pass', seconds=0.4, job_seconds=3.5)
        self.assertTrue(delayed); self.assertEqual(r['returncode'], 0)
        self.assertFalse(r['passed']); self.assertFalse(r['complete_within_job_deadline'])
        self.assertFalse(r['cleanup_within_three_seconds'])
        self.assertTrue(r['receipt_sync_exceeded_job_deadline']); self.assertTrue(r['echild'])

    def test_22_actual_timeout_child_killed_and_reaped(self):
        r = self.owner('timeout', 'import time; time.sleep(2)', seconds=0.1, job_seconds=3.2)
        self.assertTrue(r['timed_out']); self.assertFalse(r['passed'])
        self.assertTrue(r['leader_reaped']); self.assertTrue(r['echild'])
        self.assertEqual(r['remaining_owned'], {}); self.assertFalse(r['group_remaining'])

    def test_23_export_retains_safe_originals_and_excludes_raw_streams(self):
        root = self.base / 'source'; root.mkdir()
        out = self.base / 'runtime-history-v2-release-build'; out.mkdir(mode=0o700)
        C.save(out / 'TERMINAL.json', {'passed': False, 'reason': 'fixture'})
        secret = write(self.base / 'restricted', b'PRIVATE_STREAM_SENTINEL')
        (out / 'BUILD_BINDING.json').symlink_to(secret)
        for name in ('whole-build.stdout', 'whole-build.stderr',
                     'original-release-build.stdout', 'original-release-build.stderr'):
            write(out / 'private-originals' / name, b'PRIVATE_STREAM_SENTINEL', 0o600)
        with mock.patch.object(C, 'paths', return_value=(root, out)):
            self.assertEqual(C.export(None), 0)
        with zipfile.ZipFile(out / 'PUBLIC_EVIDENCE.zip') as z:
            self.assertIsNone(z.testzip())
            names = set(z.namelist())
            self.assertIn('build/TERMINAL.json', names)
            self.assertNotIn('build/BUILD_BINDING.json', names)
            self.assertNotIn(b'PRIVATE_STREAM_SENTINEL', b''.join(z.read(n) for n in names))
            status = json.loads(z.read('EXPORT_STATUS.json'))
            self.assertEqual(len(status['capture_errors']), 1)
            self.assertEqual(status['capture_errors'][0]['path'], 'BUILD_BINDING.json')
            restricted = json.loads(z.read('RESTRICTED_ORIGINAL_STREAM_PINS.json'))
            self.assertEqual(len(restricted['streams']), 4)
            self.assertFalse(restricted['raw_streams_exported'])

    def test_24_full_support_source_pins(self):
        for name, expected in [('hia_request_history_v2_build_owner.py', C.OWNER_SHA256),
                               ('hia_request_history_v2_job_budget.py', C.BUDGET_SHA256)]:
            self.assertEqual(hashlib.sha256((ROOT / 'scripts' / name).read_bytes()).hexdigest(), expected)

    def test_25_fsync_error_retains_failure_receipt_and_restores_handlers(self):
        fsync = os.fsync
        old = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
        def fail(fd):
            if os.readlink('/proc/self/fd/' + str(fd)).endswith('/fsync-error.stderr'):
                raise OSError('injected original stderr fsync failure')
            return fsync(fd)
        with mock.patch.object(O.os, 'fsync', fail):
            r = self.owner('fsync-error', "print('retained failure stream', flush=True)")
        self.assertFalse(r['passed']); self.assertEqual(r['returncode'], 0)
        self.assertTrue(r['echild']); self.assertIsNone(r['streams_synced_monotonic'])
        self.assertIn('injected original stderr fsync failure', r['stream_sync_error'])
        self.assertIn('synchronization failed', r['error'])
        self.assertEqual(json.loads((self.base / 'fsync-error/fsync-error.json').read_bytes()),
                         json.loads(json.dumps(r)))
        self.assertEqual((self.base / 'fsync-error/fsync-error.stdout').read_bytes(), b'retained failure stream\n')
        self.assertEqual({s: signal.getsignal(s) for s in old}, old)

    def test_26_detached_adopted_descendant_reaped(self):
        code = ("import subprocess,sys\n"
                "c=subprocess.Popen([sys.executable,'-I','-B','-c','import time; time.sleep(5)'],"
                "start_new_session=True)\nprint(c.pid,flush=True)\n")
        r = self.owner('descendant', code)
        descendant = int((self.base / 'descendant/descendant.stdout').read_text().strip())
        self.assertTrue(r['echild']); self.assertEqual(r['remaining_owned'], {})
        self.assertFalse(r['group_remaining']); self.assertIn(descendant, r['known_birth_ticks'])
        self.assertIn(descendant, [v['pid'] for v in r['reaped_descendants']])
        self.assertFalse(Path('/proc', str(descendant)).exists()); self.assertEqual(r['returncode'], 0)

    def test_27_budget_identity_and_recomputed_deadline_mutations_refuse(self):
        root = self.base / 'source'
        write(root / 'scripts/hia_request_history_v2_job_budget.py',
              (ROOT / 'scripts/hia_request_history_v2_job_budget.py').read_bytes())
        d = self.base / 'budget'; d.mkdir()
        now = time.monotonic()
        official = C.encoded({'total_count': 1, 'jobs': [self.job()]})
        write(d / 'official-jobs.json', official, 0o600)
        clock = B.deadline_from_http(job_started=1798675200.0,
            date_header='Thu, 31 Dec 2026 00:01:00 GMT', age_header=None,
            request_started=now-1., request_finished=now-0.5)
        original = {'schema': 'runtime.request-history-v2.original-job-budget.v1',
            'repository': B.REPOSITORY, 'run_id': 456, 'attempt': 1,
            'job_id': 123, 'runner_id': 789, 'runner_name': 'offline-fixture',
            'event_head': self.head, 'job_started_at': self.job()['started_at'],
            'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'original_job_seconds': 9000, 'cleanup_seconds': 3,
            'official_url': 'https://api.github.com/repos/' + B.REPOSITORY +
                '/actions/runs/456/attempts/1/jobs?per_page=100&page=1',
            'official_jobs': C.pin(official),
            'http_date': 'Thu, 31 Dec 2026 00:01:00 GMT', 'http_age': None, **clock}
        def set_ledger(value):
            raw = C.encoded(value)
            write(d / 'BUDGET.json', raw, 0o600)
            write(d / 'TERMINAL.json', C.encoded({'passed': True, 'budget': C.pin(raw), 'product_calls': 0}), 0o600)
        env = {'GITHUB_REPOSITORY': B.REPOSITORY, 'GITHUB_RUN_ID': '456',
               'GITHUB_RUN_ATTEMPT': '1', 'RUNNER_NAME': 'offline-fixture'}
        with mock.patch.dict(os.environ, env):
            set_ledger(original)
            self.assertEqual(C.validate_budget(root, d / 'BUDGET.json', self.head), original)
            for key, value in [('job_id', 124), ('runner_id', 790), ('boot_id', 'other-boot'),
                               ('event_head', 'b'*40),
                               ('job_deadline_monotonic', original['job_deadline_monotonic']+60)]:
                candidate = copy.deepcopy(original); candidate[key] = value
                set_ledger(candidate)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    C.validate_budget(root, d / 'BUDGET.json', self.head)

    def test_28_failed_owner_never_issues_binding(self):
        with mock.patch.object(C, 'read_regular', side_effect=AssertionError('must not read failed draft')) as read:
            with self.assertRaisesRegex(ValueError, 'whole-loop build has not passed'):
                C.make_binding(self.base, self.base / 'out', {'passed': False},
                               {'passed': True}, time.monotonic()+2)
            read.assert_not_called()
        self.assertFalse((self.base / 'out/BUILD_BINDING.json').exists())


    def test_29_original_stream_replay_preserves_every_byte_and_short_writes(self):
        private = self.base / 'private-originals'
        original = {1: bytes(range(256))*8 + b'\n\0\xff',
                    2: bytes(reversed(range(256)))*4 + b'\r\n'}
        for suffix, fd in (('stdout', 1), ('stderr', 2)):
            write(private / ('original-release-build.' + suffix), original[fd], 0o600)
            write(private / ('whole-build.' + suffix), b'DO_NOT_EMIT_OWNER', 0o600)
        write(private / 'REQUEST.json', b'DO_NOT_EMIT_REQUEST', 0o600)
        write(private / 'environment', b'DO_NOT_EMIT_ENVIRONMENT', 0o600)
        emitted = {1: bytearray(), 2: bytearray()}
        interrupted = False; reads = []
        real_read = C.read_regular
        def read(path):
            reads.append(path.name)
            return real_read(path)
        def short_write(fd, raw):
            nonlocal interrupted
            self.assertIn(fd, (1, 2))
            if fd == 1 and not interrupted:
                interrupted = True
                raise InterruptedError('synthetic interrupted pipe write')
            n = min(len(raw), 7)
            emitted[fd].extend(raw[:n])
            return n
        with mock.patch.object(C.os, 'write', short_write), mock.patch.object(C, 'read_regular', read):
            r = C.replay_release_streams(private, time.monotonic()+2)
        self.assertTrue(r['passed'])
        self.assertEqual({fd: bytes(raw) for fd, raw in emitted.items()}, original)
        self.assertEqual(reads, ['original-release-build.stdout', 'original-release-build.stderr'])
        self.assertFalse(r['request_environment_owner_or_public_gate_streams_replayed'])
        for suffix, fd in (('stdout', 1), ('stderr', 2)):
            self.assertTrue(r['streams'][suffix]['complete'])
            self.assertEqual(r['streams'][suffix]['bytes_written'], len(original[fd]))
            self.assertEqual(r['streams'][suffix]['original']['sha256'], hashlib.sha256(original[fd]).hexdigest())

    def test_30_expired_replay_deadline_neither_reads_nor_emits(self):
        private = self.base / 'private-originals'
        write(private / 'original-release-build.stdout', b'not emitted', 0o600)
        with mock.patch.object(C, 'read_regular', side_effect=AssertionError('expired read')) as read, \
                mock.patch.object(C.os, 'write', side_effect=AssertionError('expired write')) as emit:
            r = C.replay_release_streams(private, time.monotonic()-1)
        self.assertFalse(r['passed'])
        read.assert_not_called(); emit.assert_not_called()
        self.assertEqual(set(r['streams']), {'stdout', 'stderr'})
        self.assertTrue(all(row['bytes_written']==0 and not row['complete'] for row in r['streams'].values()))

    def parent_build_fixture(self, passed):
        """Control flow fixture only: never invokes Cargo, Git, or any child."""
        root = self.base / 'source'; root.mkdir()
        out = self.base / 'runtime-history-v2-release-build'
        original = {1: b'fixture original cargo stdout\n\x00\xff', 2: b'fixture original cargo stderr\n\xfe'}
        emitted = {1: bytearray(), 2: bytearray()}
        ledger = {'job_deadline_monotonic': time.monotonic()+10,
                  'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
        def run(private, name, argv, deadline, **kwargs):
            for suffix, fd in (('stdout', 1), ('stderr', 2)):
                C.private_write(private / ('original-release-build.'+suffix), original[fd])
                C.private_write(private / ('whole-build.'+suffix), b'DO_NOT_EMIT_PRIVATE_OWNER')
            C.private_write(private / 'environment', b'DO_NOT_EMIT_PRIVATE_ENV')
            C.save(private / 'BUILD_CHILD.json',
                   {'passed': passed, 'binary_path': str(out/'bin/hepta-runtime'), 'fixture_only': True})
            return {'passed': passed, 'returncode': 0 if passed else 1, 'echild': True,
                    'complete_within_job_deadline': True, 'fixture_only': True}
        def binding(source_root, output, owner, child, deadline):
            C.save(output/'BUILD_BINDING.json', {'synthetic_control_fixture_only': True})
            return C.pin((output/'BUILD_BINDING.json').read_bytes())
        def emit(fd, raw):
            emitted[fd].extend(raw)
            return len(raw)
        args = types.SimpleNamespace(expected_source='c'*40, expected_head='d'*40,
                                     budget=self.base/'BUDGET.json')
        with mock.patch.object(C, 'paths', return_value=(root,out)), \
                mock.patch.object(C, 'validate_host'), \
                mock.patch.object(C, 'validate_budget', return_value=ledger), \
                mock.patch.object(C, 'load_fixed', return_value=types.SimpleNamespace(run=run)), \
                mock.patch.object(C, 'make_binding', side_effect=binding), \
                mock.patch.object(C.os, 'write', side_effect=emit), \
                mock.patch.object(C.subprocess, 'Popen', side_effect=AssertionError('no real build child')):
            rc = C.build(args)
        terminal = json.loads((out/'TERMINAL.json').read_bytes())
        self.assertEqual(rc, 0 if passed else 1)
        self.assertIs(terminal['passed'], passed)
        self.assertTrue(terminal['ci_build_log_replay']['passed'])
        self.assertEqual({fd: bytes(raw) for fd, raw in emitted.items()}, original)
        self.assertFalse(terminal['native_qualification_awarded'])
        self.assertLess(terminal['ci_build_log_replay']['finished_monotonic'], ledger['job_deadline_monotonic'])
        return terminal

    def test_31_failed_build_parent_replays_only_original_command_streams(self):
        terminal = self.parent_build_fixture(False)
        self.assertIn('whole-loop owner refused', terminal['error']['message'])
        self.assertNotIn('build_binding', terminal)

    def test_32_success_build_parent_also_replays_original_command_streams(self):
        terminal = self.parent_build_fixture(True)
        self.assertIn('build_binding', terminal)
        self.assertNotIn('error', terminal)

    def test_33_replay_write_error_records_partial_stdout_and_preserves_stderr(self):
        private = self.base/'private-originals'
        write(private/'original-release-build.stdout', b'complete original stdout', 0o600)
        write(private/'original-release-build.stderr', b'complete original stderr', 0o600)
        emitted = {1: bytearray(), 2: bytearray()}
        def fail(fd, raw):
            if fd == 1:
                if emitted[1]:
                    raise BrokenPipeError('synthetic CI stdout pipe failure')
                emitted[1].extend(raw[:3])
                return 3
            emitted[2].extend(raw)
            return len(raw)
        with mock.patch.object(C.os, 'write', fail):
            r = C.replay_release_streams(private, time.monotonic()+2)
        self.assertFalse(r['passed'])
        self.assertEqual(emitted[1], b'com')
        self.assertEqual(r['streams']['stdout']['bytes_written'], 3)
        self.assertFalse(r['streams']['stdout']['complete'])
        self.assertIn('synthetic CI stdout pipe failure', r['streams']['stdout']['error']['message'])
        self.assertEqual(emitted[2], b'complete original stderr')
        self.assertTrue(r['streams']['stderr']['complete'])

    def test_34_status_and_result_build_profiles_are_independently_required(self):
        root = (self.base / 'source').resolve()
        root.mkdir()
        environment = {
            'GITHUB_WORKSPACE': str(root), 'GITHUB_JOB': 'pending-native',
            'RUNNER_ENVIRONMENT': 'github-hosted', 'RUNNER_OS': 'Linux', 'RUNNER_ARCH': 'X64',
            'CARGO_INCREMENTAL': '0', 'CARGO_BUILD_JOBS': '1',
            'HEPTA_HIA_REQUEST_HISTORY_PROFILE': 'native-history-v2',
            'HEPTA_HIA_PENDING_VIEW_PROFILE': 'native-pending-v2',
            'HEPTA_HIA_USAGE_PROFILE': 'native-usage-v1',
            'HEPTA_HIA_REQUEST_STATUS_PROFILE': 'native-status-v1',
            'HEPTA_HIA_REQUEST_RESULT_PROFILE': 'native-result-v1',
        }
        with mock.patch.dict(os.environ, environment, clear=True):
            C.validate_host(root)
        for key in ('HEPTA_HIA_REQUEST_STATUS_PROFILE', 'HEPTA_HIA_REQUEST_RESULT_PROFILE'):
            for value in (None, 'reference', 'invalid'):
                changed = environment.copy()
                if value is None:
                    del changed[key]
                else:
                    changed[key] = value
                with self.subTest(key=key, value=value), mock.patch.dict(os.environ, changed, clear=True):
                    with self.assertRaisesRegex(ValueError, 'actual reviewed build profile differs'):
                        C.validate_host(root)

    def test_35_actual_status_and_result_cfg_lines_are_both_required_once(self):
        root = self.base / 'source'
        history = (b'cargo:rustc-cfg=hia_request_history_native\n'
                   b'cargo:rustc-cfg=hia_request_history_native_v2\n')
        status = b'cargo:rustc-cfg=hia_request_status_native\n'
        result = b'cargo:rustc-cfg=hia_request_result_native\n'
        original = history + status + result
        path = write(root / 'target/release/build/hepta-runtime-one/output', original)
        evidence = self.base / 'accepted-evidence'
        selected = C.select_build_script(root, evidence, time.monotonic() + 2)
        self.assertEqual((evidence / 'actual-build-script.stdout').read_bytes(), original)
        self.assertEqual(selected['record']['sha256'], hashlib.sha256(original).hexdigest())
        for index, changed in enumerate((
            history + result, history + status,
            history + b'# ' + status + result,
            history + status + b'# ' + result,
            original + status, original + result,
            history + b'HEPTA_HIA_REQUEST_STATUS_PROFILE=native-status-v1\n' + result,
        )):
            path.write_bytes(changed)
            out = self.base / ('refused-evidence-' + str(index))
            with self.subTest(case=index), self.assertRaisesRegex(ValueError, 'actual status/result build selection'):
                C.select_build_script(root, out, time.monotonic() + 2)
            self.assertFalse((out / 'actual-build-script.stdout').exists())


if __name__ == '__main__':
    unittest.main()
