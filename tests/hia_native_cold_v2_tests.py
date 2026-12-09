#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Offline current controls; synthetic evidence never claims native execution."""
from __future__ import annotations
import copy
from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'deploy'))
import hia_native_cold_v2 as current

CHECKS = ('export_manifest_matches_qualification', 'native_hia_toolchain_only',
    'nested_full_qualification_pass', 'nested_process_exit_zero', 'no_ancestor_git_identity',
    'no_bytecode_cache_created', 'fresh_home_and_tmp', 'no_inherited_target_or_successor_images',
    'origin_hashes_preserved', 'owned_process_tree_cleanup_confirmed', 'source_export_hashes_preserved',
    'all_independent_references_before_B0', 'lossless_phase_archives_verified', 'all_19_families_both_compilers')
FAMILIES = ('capacity', 'cfg', 'elf', 'chain', 'owned', 'bulk', 'loan', 'resource', 'tail',
    'select', 'effects', 'multi', 'keyword', 'signed', 'scalar-casts', 'explicit-traps', 'cli', 'names', 'exports')


def q(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def manifest(rows):
    return b'HIASXM01' + q(len(rows), 1, 0) + b''.join(q(len(name.encode()), len(raw))
        + sha256(raw).digest() + name.encode() for name, raw in sorted(rows.items()))


def metadata_fixture():
    compiler, observer = b'nonexecuting compiler fixture', b'x' * 1107
    phases = [dict(id='p' + str(i), kind='reference' if i < 21 else 'base' if i == 21 else 'qualification',
        family='', label='', plan_sha256=sha256(str(i).encode()).hexdigest(), node_count=i + 1) for i in range(60)]
    scheduler = {'phase_workers': 2, 'archive_workers': 1, 'max_pending_archives': 2, 'max_unsealed_phases': 4}
    contract = {'profile': 'synthetic-metadata-only', 'native_cold_qualification': {
        'schema': 'hepta.hia.selfhost-cold-replay.v2', 'qualification_wall_limit_seconds': 180,
        'cleanup_wall_limit_seconds': 3, 'checks': list(CHECKS), 'scheduler': scheduler, 'phase_plan_catalog': phases}}
    sources = {'fixture.hepta': 'a' * 64}
    report = {'schema': 'hepta.hia.selfhost-cold-replay.v2', 'status': 'NATIVE_COLD_SELFHOST_REPLAY_PASS',
        'profile': contract['profile'], 'source_manifest': sources, 'returncode': 0,
        'qualification_wall_limit_seconds': 180, 'cleanup_wall_limit_seconds': 3,
        'nested_wall_elapsed_ns': 1, 'cleanup_wall_elapsed_ns': 0, 'checks': dict.fromkeys(CHECKS, True),
        'generation_sha256': [sha256(compiler).hexdigest()] * 3,
        'modified_generation_sha256': ['b' * 64, 'c' * 64, 'c' * 64], 'seed_sha256': 'd' * 64,
        'native_flat_observer_hex': observer.hex(), 'scheduler': {**scheduler, 'peak_phase_workers': 2,
            'peak_archive_workers': 1, 'peak_pending_archives': 2, 'peak_unsealed_phases': 4},
        'qualification_families': {name: {'original': True, 'modified': True} for name in FAMILIES},
        'phases': [{**row, 'nodes_retained': row['node_count'], 'returncode': 0, 'cleanup_complete': True,
            'sealed': True, 'journal_sha256': 'e' * 64, 'archive_sha256': 'f' * 64} for row in phases]}
    return compiler, observer, contract, sources, report


class SourceIdentityTests(unittest.TestCase):
    def test_source_profile_rejects_numeric_aliases_and_extra_authority(self):
        value = {'schema': current.SOURCE_PROFILE, 'repository': 'TrillionniumFoundation/Hepta',
                 'commit': 'a' * 40, 'tree': 'b' * 40, 'cold_qualification_claimed': False,
                 'files': {name: current.pin(b'x') for name in
                           (current.CONTRACT, current.AUTHORITY, current.CATALOG, current.BOOTSTRAP)}}
        self.assertEqual(current.checked_profile(value), value)
        for changed in (True, 1.0, 0, -1, '1'):
            other = copy.deepcopy(value);other['files'][current.CONTRACT]['bytes'] = changed
            with self.subTest(bytes=changed), self.assertRaises(ValueError):current.checked_profile(other)
        for changed in (0, None, True):
            other = copy.deepcopy(value);other['cold_qualification_claimed'] = changed
            with self.subTest(claim=changed), self.assertRaises(ValueError):current.checked_profile(other)
        other = copy.deepcopy(value);other['files']['foreign.py'] = current.pin(b'x')
        with self.assertRaises(ValueError):current.checked_profile(other)

    def test_freezer_reads_the_exact_git_objects_despite_worktree_hints(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['/usr/bin/git', '-C', str(root), *args],
                    env={'PATH': '/usr/bin:/bin', 'GIT_AUTHOR_NAME': 'Fixture',
                         'GIT_AUTHOR_EMAIL': 'fixture@example.invalid', 'GIT_COMMITTER_NAME': 'Fixture',
                         'GIT_COMMITTER_EMAIL': 'fixture@example.invalid'}, stderr=subprocess.PIPE).decode().strip()
            git('init', '--quiet')
            expected = {}
            for name in (current.CONTRACT, current.AUTHORITY, current.CATALOG, current.BOOTSTRAP):
                path = root / name;path.parent.mkdir(parents=True, exist_ok=True)
                raw = name.encode();path.write_bytes(raw);expected[name] = current.pin(raw)
            git('add', '--all');git('commit', '--quiet', '-m', 'isolated source freezer fixture')
            commit = git('rev-parse', 'HEAD')
            git('update-index', '--assume-unchanged', current.CONTRACT)
            (root / current.CONTRACT).write_bytes(b'foreign unreported worktree bytes')
            value = current.source_profile(root, commit)
            self.assertEqual(value['files'], expected)
            self.assertEqual(value['commit'], commit)
            self.assertEqual(value['tree'], git('rev-parse', 'HEAD^{tree}'))
            self.assertIs(value['cold_qualification_claimed'], False)
            for selector in ('HEAD', commit[:12], commit.upper(), True):
                with self.subTest(selector=selector), self.assertRaises(ValueError):
                    current.source_profile(root, selector)


class FixedGateTests(unittest.TestCase):
    def setUp(self):
        self.capture = current.Capture()
        self.gate = current.fixed_reader('hia_native_cold_report_v2.py', self.capture)
        self.compiler, self.observer, self.contract, self.sources, self.report = metadata_fixture()

    def admit(self, report=None, raw=None):
        return self.gate.admit_native_report(self.compiler,
            current.encoded(self.report if report is None else report) if raw is None else raw,
            contract=self.contract, sources=self.sources, observer_bytes=self.observer)

    def test_original_complete_metadata_checker_is_pinned_and_executed(self):
        self.assertEqual(self.admit(), self.sources)
        self.capture.unchanged()
        self.assertEqual((len(self.report['phases']), len(self.report['checks']), len(self.report['qualification_families'])), (60, 14, 19))

    def test_missing_duplicate_phases_or_changed_original_limits_refuse(self):
        for field, value in [('qualification_wall_limit_seconds', 181), ('cleanup_wall_limit_seconds', 4),
                ('nested_wall_elapsed_ns', 180_000_000_001), ('cleanup_wall_elapsed_ns', 3_000_000_001),
                ('phases', self.report['phases'][:-1]), ('phases', [*self.report['phases'][:-1], self.report['phases'][0]])]:
            report = copy.deepcopy(self.report);report[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):self.admit(report)

    def test_json_bool_number_aliases_cannot_change_admission(self):
        for field, value in [('returncode', False), ('qualification_wall_limit_seconds', 180.0),
                            ('cleanup_wall_limit_seconds', 3.0), ('nested_wall_elapsed_ns', True)]:
            report = copy.deepcopy(self.report);report[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):self.admit(report)
        for field, value in [('returncode', False), ('node_count', 1.0), ('cleanup_complete', 1), ('sealed', 1)]:
            report = copy.deepcopy(self.report);report['phases'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):self.admit(report)
        for name in CHECKS:
            report = copy.deepcopy(self.report);report['checks'][name] = 1
            with self.subTest(check=name), self.assertRaises(ValueError):self.admit(report)

    def test_original_negative_zero_rules_and_duplicate_refusal_are_retained(self):
        raw = current.encoded(self.report)
        left, right = raw.rsplit(b'"returncode":0', 1)
        self.assertEqual(self.admit(raw=left + b'"returncode":-0' + right), self.sources)
        with self.assertRaises(ValueError):
            self.admit(raw=raw.replace(b'"returncode":0', b'"returncode":-0', 1))
        with self.assertRaises(ValueError):
            self.admit(raw=raw.replace(b'"returncode":0', b'"returncode":0,"returncode":0', 1))

    def test_other_source_profile_or_generation_cannot_be_promoted(self):
        for field, value in [('source_manifest', {}), ('profile', 'other'),
                ('generation_sha256', ['a' * 64] * 3), ('modified_generation_sha256', ['b' * 64] * 3)]:
            report = copy.deepcopy(self.report);report[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):self.admit(report)


class PhysicalEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory();self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.capture = current.Capture()
        self.reader = current.fixed_reader('hia_native_cold_stream_reader.py', self.capture)

    def write(self, name, raw):
        path = self.root / name;path.write_bytes(raw);path.chmod(0o600)
        return path

    def input_pair(self, loaded=b'original imported image'):
        data = b'root'
        plan = b'HIAQPL01' + q(1, 0, 0) + q(1, 1, 0, len(data)) + data
        log = b'HIAQJL01' + q(0, 1, 1, 0, len(data), len(loaded), 0) + data + loaded
        return plan, b'HIAQAZ02' + q(len(log), len(log), 0) + log

    def checked_journal(self, raw=None, plan=None):
        original_plan, original_log = self.input_pair()
        path = self.write('evidence.hiaqj', original_log if raw is None else raw)
        with self.capture.file(path) as held:
            return current.journal_plan(self.reader, held, original_plan if plan is None else plan,
                {b'root': current.pin(b'original imported image')})

    def test_descriptor_reads_reject_symlink_hardlink_and_later_drift(self):
        path = self.write('original', b'bytes');self.assertEqual(self.capture.read(path), b'bytes')
        alias = self.root / 'alias';alias.symlink_to(path)
        with self.assertRaises(OSError):self.capture.read(alias)
        directory = self.root / 'directory';directory.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):self.capture.read(directory / 'original')
        hard = self.root / 'hard';os.link(path, hard)
        with self.assertRaises(ValueError):self.capture.read(path)
        hard.unlink();path.write_bytes(b'other')
        with self.assertRaises(ValueError):self.capture.unchanged()

    def test_complete_plan_nodes_and_actual_loaded_input_are_checked(self):
        row = self.checked_journal();self.assertEqual((row['nodes'], row['imports']), (1, 1))
        self.assertIs(row['all_physical_frames_decoded'], True)
        self.assertIs(row['all_result_payload_semantics_reproved'], False)

    def test_foreign_loaded_image_fails_with_identical_extent(self):
        plan, raw = self.input_pair(b'Xriginal imported image')
        with self.assertRaisesRegex(ValueError, 'loaded image/source bytes'):
            self.checked_journal(raw=raw, plan=plan)

    def test_partial_unknown_extra_or_failed_nodes_refuse(self):
        plan, raw = self.input_pair()
        variants = [raw[:-1], b'HIAQAZ99' + raw[8:], raw + raw, raw + b'partial']
        for offset in (32 + 56, 32 + 64):
            changed = bytearray(raw);changed[offset] ^= 1;variants.append(bytes(changed))
        for index, changed in enumerate(variants):
            self.capture = current.Capture()
            with self.subTest(index=index), self.assertRaises(ValueError):self.checked_journal(raw=changed, plan=plan)

    def test_manifest_full_extent_order_and_hash_domain(self):
        raw = manifest({'a.hepta': b'first', 'nested/b.hepta': b'second'})
        self.assertEqual(current.manifest(raw), {'a.hepta': current.pin(b'first'), 'nested/b.hepta': current.pin(b'second')})
        for changed in (raw[:-1], raw + b'x', b'BADMAGIC' + raw[8:], manifest({'../escape': b'outside'})):
            with self.assertRaises(ValueError):current.manifest(changed)
        duplicate = b'HIASXM01' + q(2, 1, 0) + raw[32:32 + 48 + len('a.hepta')] * 2
        with self.assertRaises(ValueError):current.manifest(duplicate)

    def test_owner_deadlines_and_physical_extent_remain_original(self):
        words = [0] * 32;words[0] = int.from_bytes(b'HIACOR01', 'little')
        words[4:14] = [10, 180_000_000_010, 180, 3_000_000_000, 2, 0, 0, 1, 1, 1]
        words[19:24] = [20, 3_000_000_020, 0, 1, 30]
        words[25:32] = [4096, 16384, 65536, 1, 0, 0, 0]
        raw = q(*words);self.assertEqual(current.owner_receipt(raw)['body_ns'], 10)
        for field, value in [(6, 181), (7, 4_000_000_000), (10, 1), (22, 0), (19, 180_000_000_011), (23, 3_000_000_021)]:
            changed = list(words);changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):current.owner_receipt(q(*changed))
        with self.assertRaises(ValueError):current.owner_receipt(raw + b'x')

    def test_archive_member_hashes_and_complete_physical_extent(self):
        name, content = b'evidence.hiaqj', b'physical journal bytes'
        raw = (b'HIAQAR01' + q(1, 1, 32) + bytes.fromhex('a' * 64) + q(len(name), len(content))
               + sha256(content).digest() + name.ljust(128, b'\0') + content)
        path = self.write('phase.hiaqar', raw)
        with self.capture.file(path) as held:row = self.reader.archive_summary(held)
        self.assertEqual(row['members'][0]['sha256'], sha256(content).hexdigest())
        for changed in (raw[:-1], raw + b'x', raw[:-1] + bytes([raw[-1] ^ 1])):
            path.write_bytes(changed);self.capture = current.Capture()
            with self.assertRaises(ValueError):
                with self.capture.file(path) as held:self.reader.archive_summary(held)


if __name__ == '__main__':
    unittest.main()
