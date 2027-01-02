# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retained-file diagnostics only: no Worker, kernel observer or host-policy call."""
from copy import deepcopy
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

import failure_evidence
import kernel_denial_index as denial
import kernel_denial_index_tests as originals
import protocol as p


class ReceiveTimeExclusionsTests(unittest.TestCase):
    def assert_no_authority(self, value):
        self.assertIs(value['diagnostic_only'], True)
        self.assertIs(value['journal_receive_time_only'], True)
        for name in ('execution_proved', 'lease_release_authorized',
                     'permission_cause_determined', 'kernel_events_attributed_to_worker',
                     'kernel_event_birth_identity_proved', 'original_matcher_result_changed',
                     'original_window_widened', 'source_timestamp_substituted',
                     'new_kernel_observation_started'):
            self.assertIs(value[name], False)
        self.assertNotIn('reported_denial', value)
        self.assertNotIn('environment_prerequisite', value)

    def examine(self, root, case):
        original_case = deepcopy(case)
        original = denial.index(root, case)
        original_bytes = p.canonical(original)
        before = {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()}
        with patch.object(p, 'publish', side_effect=AssertionError('diagnostic write')):
            with patch.object(p.subprocess, 'Popen', side_effect=AssertionError('diagnostic process')):
                value = denial.receive_time_exclusions(root, case, original)
        self.assertEqual(p.canonical(original), original_bytes)
        self.assertEqual(case, original_case)
        self.assertEqual(before, {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()})
        self.assertEqual(p.canonical(denial.index(root, case)), original_bytes)
        self.assert_no_authority(value)
        if value['status'] == 'RETAINED_RECEIVE_TIME_EXCLUSIONS':
            self.assertEqual(value['original_matcher_status'], original['status'])
            self.assertEqual(value['original_matched_event_count'], original['matched_event_count'])
            self.assertEqual(value['original_matcher_sha256'], denial.digest(original_bytes))
            self.assertEqual(value['excluded_event_count'], len(value['excluded_events']))
        else:
            self.assertNotIn('excluded_events', value)
            self.assertNotIn('excluded_event_count', value)
        return original, value

    def test_late_receive_is_explained_without_turning_it_into_a_match(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = originals.fixture(root)
            event['__MONOTONIC_TIMESTAMP'] = '21001253'
            event['_SOURCE_MONOTONIC_TIMESTAMP'] = '21000400'
            originals.stream(root, case, p.canonical(event))
            original, value = self.examine(root, case)
            self.assertEqual((original['status'], original['matched_event_count']), ('NO_UNIQUE_MATCH', 0))
            self.assertEqual(value['original_receive_window_us'],
                             {'lower_inclusive': 21000000, 'upper_inclusive': 21001000})
            self.assertEqual(value['excluded_events'], [{
                'line': 1, 'line_sha256': denial.digest(p.canonical(event).rstrip(b'\n')),
                'journal_receive_monotonic_us': 21001253,
                'position': 'after_upper_bound', 'distance_to_original_window_us': 253}])

    def test_original_inclusive_boundaries_and_interior_are_not_excluded(self):
        for receive in ('21000000', '21000400', '21001000'):
            with self.subTest(receive=receive), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = originals.fixture(root)
                event['__MONOTONIC_TIMESTAMP'] = receive
                originals.stream(root, case, p.canonical(event))
                original, value = self.examine(root, case)
                self.assertEqual((original['status'], original['matched_event_count']), ('MATCHING_REPORTED_DENIAL', 1))
                self.assertEqual(value['excluded_events'], [])

    def test_before_and_after_are_distinct_and_preserve_stream_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = originals.fixture(root)
            early, late = deepcopy(event), deepcopy(event)
            early['__MONOTONIC_TIMESTAMP'] = '20999999'
            late['__MONOTONIC_TIMESTAMP'] = '21001001'
            originals.stream(root, case, p.canonical(late) + p.canonical(early))
            original, value = self.examine(root, case)
            self.assertEqual((original['status'], original['matched_event_count']), ('NO_UNIQUE_MATCH', 0))
            self.assertEqual([r['line'] for r in value['excluded_events']], [1, 2])
            self.assertEqual([r['position'] for r in value['excluded_events']], ['after_upper_bound', 'before_lower_bound'])
            self.assertEqual([r['distance_to_original_window_us'] for r in value['excluded_events']], [1, 1])

    def test_late_receive_does_not_resolve_duplicate_original_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = originals.fixture(root)
            late = deepcopy(event); late['__MONOTONIC_TIMESTAMP'] = '21001001'
            originals.stream(root, case, p.canonical(event) * 2 + p.canonical(late))
            original, value = self.examine(root, case)
            self.assertEqual((original['status'], original['matched_event_count']), ('NO_UNIQUE_MATCH', 2))
            self.assertEqual(value['excluded_event_count'], 1)
            self.assertEqual(value['excluded_events'][0]['line'], 3)
            self.assertNotIn('reported_denial', original)

    def test_every_original_reported_field_remains_required_for_explanation(self):
        changes = [('apparmor="DENIED"', 'apparmor="ALLOWED"'),
                   ('operation="exec"', 'operation="open"'), ('class="file"', 'class="other"'),
                   ('error=-13', 'error=-1'), ('profile="unprivileged_userns"', 'profile="other"'),
                   ('name="/proc/self/fd/20"', 'name="/proc/self/fd/21"'),
                   ('pid=4242', 'pid=4243'), ('fsuid=1001', 'fsuid=1002'),
                   ('ouid=1001', 'ouid=0'), ('requested_mask="x"', 'requested_mask="r"'),
                   ('denied_mask="x"', 'denied_mask="r"')]
        for old, new in changes:
            with self.subTest(field=old), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = originals.fixture(root)
                self.assertEqual(event['MESSAGE'].count(old), 1)
                event['MESSAGE'] = event['MESSAGE'].replace(old, new)
                event['__MONOTONIC_TIMESTAMP'] = '21001001'
                originals.stream(root, case, p.canonical(event))
                original, value = self.examine(root, case)
                self.assertEqual(original['matched_event_count'], 0)
                self.assertEqual(value['excluded_events'], [])

    def test_source_timestamp_never_substitutes_for_missing_or_invalid_receive(self):
        for receive in (None, 21001001, True, '21001001.0', '-1', '1' * 21):
            with self.subTest(receive=receive), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = originals.fixture(root)
                event['_SOURCE_MONOTONIC_TIMESTAMP'] = '21000400'
                if receive is None: event.pop('__MONOTONIC_TIMESTAMP')
                else: event['__MONOTONIC_TIMESTAMP'] = receive
                originals.stream(root, case, p.canonical(event))
                original, value = self.examine(root, case)
                self.assertEqual(original['status'], 'UNAVAILABLE')
                self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_original_boot_transport_birth_and_origin_rejections_remain(self):
        for kind in ('boot', 'transport', 'birth', 'origin', 'partial', 'witness'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = originals.fixture(root)
                event['__MONOTONIC_TIMESTAMP'] = '21001001'
                if kind == 'boot': event['_BOOT_ID'] = 'f' * 32
                if kind == 'transport': event['_TRANSPORT'] = 'stdout'
                originals.stream(root, case, p.canonical(event))
                if kind == 'birth':
                    originals.observation(root, case, 'worker-release-launch-diagnostic.json',
                                          lambda x: x['child_preexec'].update(child_birth_identity_observed=False))
                if kind == 'origin':
                    originals.observation(root, case, 'worker-release-cgroup.json', lambda x: x.update(supervisor_pid=4001))
                if kind == 'witness':
                    originals.observation(root, case, 'exit.witness.json', lambda x: x.update(exit_sha256='d' * 64))
                if kind == 'partial':
                    case['kernel_audit_window']['original_streams']['stdout']['prefix_only'] = True
                    originals.save_case(root, case)
                original, value = self.examine(root, case)
                self.assertEqual(original['status'], 'UNAVAILABLE')
                self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_original_custody_checks_are_not_bypassed_for_late_events(self):
        for kind in ('bytes', 'mode', 'hardlink', 'symlink'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = originals.fixture(root)
                event['__MONOTONIC_TIMESTAMP'] = '21001001'; originals.stream(root, case, p.canonical(event))
                target = root / 'kernel-audit.stdout.bin'
                if kind == 'bytes': target.write_bytes(target.read_bytes() + b' ')
                if kind == 'mode': target.chmod(0o644)
                if kind == 'hardlink': os.link(target, root / 'alias')
                if kind == 'symlink': target.rename(root / 'moved'); target.symlink_to(root / 'moved')
                original, value = self.examine(root, case)
                self.assertEqual(original['status'], 'UNAVAILABLE')
                self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_original_result_is_type_preserving_and_not_accepted_if_changed(self):
        for field, replacement in (('permission_cause_determined', 0), ('matched_event_count', True),
                                   ('status', 'NO_UNIQUE_MATCH')):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = originals.fixture(root)
                original = denial.index(root, case); changed = deepcopy(original); changed[field] = replacement
                value = denial.receive_time_exclusions(root, case, changed)
                self.assertEqual(value['status'], 'UNAVAILABLE')
                self.assertNotIn('excluded_events', value); self.assert_no_authority(value)
                self.assertEqual(denial.index(root, case), original)

    def test_changed_case_after_parsing_does_not_publish_partial_exclusions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = originals.fixture(root)
            event['__MONOTONIC_TIMESTAMP'] = '21001001'; originals.stream(root, case, p.canonical(event))
            original = denial.index(root, case); capture = p.capture; count = 0
            def altered(path, limit=1 << 20):
                nonlocal count
                raw = capture(path, limit)
                if Path(path).name == 'CASE.json':
                    count += 1
                    if count == 4: return raw + b' '
                return raw
            with patch.object(p, 'capture', side_effect=altered):
                value = denial.receive_time_exclusions(root, case, original)
            self.assertEqual(value['status'], 'UNAVAILABLE'); self.assertGreaterEqual(count, 4)
            self.assertNotIn('excluded_events', value); self.assert_no_authority(value)

    def test_changed_stream_after_parsing_does_not_publish_partial_exclusions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = originals.fixture(root)
            event['__MONOTONIC_TIMESTAMP'] = '21001001'; originals.stream(root, case, p.canonical(event))
            original = denial.index(root, case); capture = p.capture; count = 0
            def altered(path, limit=1 << 20):
                nonlocal count
                raw = capture(path, limit)
                if Path(path).name == 'kernel-audit.stdout.bin':
                    count += 1
                    if count == 3: return raw + b' '
                return raw
            with patch.object(p, 'capture', side_effect=altered):
                value = denial.receive_time_exclusions(root, case, original)
            self.assertEqual(value['status'], 'UNAVAILABLE'); self.assertGreaterEqual(count, 3)
            self.assertNotIn('excluded_events', value); self.assert_no_authority(value)

    def test_final_original_revalidation_catches_an_observation_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, event = originals.fixture(root)
            event['__MONOTONIC_TIMESTAMP'] = '21001001'; originals.stream(root, case, p.canonical(event))
            original = denial.index(root, case); capture = p.capture; count = 0
            def altered(path, limit=1 << 20):
                nonlocal count
                raw = capture(path, limit)
                if Path(path).name == 'kernel-audit-before-start.json':
                    count += 1
                    if count == 2: return raw + b' '
                return raw
            with patch.object(p, 'capture', side_effect=altered):
                value = denial.receive_time_exclusions(root, case, original)
            self.assertEqual(value['status'], 'UNAVAILABLE'); self.assertEqual(count, 2)
            self.assertNotIn('excluded_events', value); self.assert_no_authority(value)

    def test_record_limit_is_not_extended_and_summaries_remain_bounded(self):
        for count in (1024, 1025):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = originals.fixture(root)
                event['__MONOTONIC_TIMESTAMP'] = '21001001'
                originals.stream(root, case, p.canonical(event) * count)
                original, value = self.examine(root, case)
                if count == 1024:
                    self.assertEqual(value['excluded_event_count'], 1024)
                    self.assertLess(len(p.canonical(value)), denial.LIMIT)
                    self.assertEqual(original['matched_event_count'], 0)
                else:
                    self.assertEqual(original['status'], 'UNAVAILABLE')
                    self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_case_index_keeps_failure_and_primary_index_when_secondary_throws(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve(); root = output / 'failed'; root.mkdir()
            case, _ = originals.fixture(root); expected = denial.index(root, case)
            with patch.object(denial, 'receive_time_exclusions', side_effect=RuntimeError('secondary-only')):
                value = failure_evidence.case_index(output, 'failed')
            self.assertEqual((value['status'], value['reported_status']), ('RETAINED', 'FAIL'))
            self.assertEqual(value['reported_error'], case['error'])
            self.assertEqual(p.canonical(value['kernel_exec_denial']), p.canonical(expected))
            self.assertEqual(value['kernel_receive_time_exclusions']['status'], 'UNAVAILABLE')
            self.assert_no_authority(value['kernel_receive_time_exclusions'])

    def test_primary_capture_failure_does_not_start_secondary_index(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            with patch.object(denial, 'receive_time_exclusions', side_effect=AssertionError('not reachable')) as call:
                value = failure_evidence.case_index(output, 'failed')
            self.assertEqual(value['status'], 'UNAVAILABLE')
            self.assertNotIn('kernel_receive_time_exclusions', value)
            call.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
