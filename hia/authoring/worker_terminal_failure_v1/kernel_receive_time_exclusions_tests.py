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


class SealedExecStageTests(unittest.TestCase):
    """Complete retained-data bindings, without launching a Worker or observer."""

    def fixture(self, root):
        case, event = originals.fixture(root)
        files = case['failure_observations']['files']
        values = {name: row['value'] for name, row in files.items()}
        diagnostic = values['worker-release-launch-diagnostic.json']
        child = diagnostic['child_preexec']; record = child['record']
        diagnostic.update(scope='supervisor_launch_failure_before_capture_close',
            diagnostic_only=True, execution_proved=False, permission_cause_determined=False,
            uid=1001, euid=1001, gid=1001, egid=1001,
            image_seals={'status': 'observed', 'value': 15},
            image_descriptor_flags={'status': 'observed', 'value': 1})
        child.update(execution_proved=False)
        diagnostic['failed_popen'].update(execution_proved=False)
        record.update(uid=1001, euid=1001, gid=1001, egid=1001,
            image_path_stat={'status': 'observed', 'value': deepcopy(record['image'])},
            image_descriptor_flags={'status': 'observed', 'value': 1})
        child_raw = p.canonical(record)[:-1]
        child.update(bytes=len(child_raw), sha256=denial.digest(child_raw))
        diagnostic['sealed_compatibility'] = {
            'schema': 'hepta.hia.sealed-entry-compatibility.v1',
            'scope': 'one_original_sealed_launch_attempt',
            'status': 'BLOCKED_OBSERVED_SEALED_EXEC',
            'reason': 'original_child_exec_returned_eacces_for_bound_sealed_image',
            'diagnostic_only': True, 'execution_authorized': False, 'execution_proved': False,
            'fallback_selected': False, 'permission_cause_determined': False,
            'platform_compatibility_proved': False, 'policy_changed': False,
            'retry_attempted': False,
            'next_action': 'retain the failed job and review its bound child and kernel metadata',
            'child_pid': 4242, 'child_start_ticks': '2100',
            'child_record_sha256': child['sha256'], 'image_device': 1, 'image_inode': 19,
            'original_errno': 13,
        }
        subject = {'schema': 'hepta.hia.worker-release-subject.v1', 'worker': {'entry': {
            'path': 'hia-agent-worker', 'bytes': 976, 'mode': 0o500, 'sha256': 'd' * 64}}}
        subject_raw = p.canonical(subject); subject_sha = denial.digest(subject_raw)
        values['request.json']['hia_worker_release'].update(
            subject_json=subject_raw.decode(), subject_sha256=subject_sha)
        values['worker-release-cgroup.json'].update(
            schema='hepta.hia.worker-cgroup-origin.v1', subject_sha256=subject_sha)
        values['worker-release-entry.json'].update(
            schema='hepta.hia.worker-release-entry-capture.v1', subject_sha256=subject_sha,
            entry_sha256='d' * 64)
        values['exit.json'].update(timed_out=False, cancelled=False,
            output_complete=True, output_durable=True, terminal_publication_protocol=1)
        values['exit.witness.json'].update(terminal_publication_protocol=1,
            exit_sha256=denial.digest(p.canonical(values['exit.json'])))
        for name, value in values.items():
            raw = p.canonical(value); row = files[name]
            (root / row['path']).write_bytes(raw)
            row.update(bytes=len(raw), sha256=denial.digest(raw), value=value)
        window = case['kernel_audit_window']
        window['original_bindings']['subject_sha256'] = subject_sha
        anchor = p.decode((root / 'kernel-audit-before-start.json').read_bytes())
        anchor['original_bindings']['subject_sha256'] = subject_sha
        raw = p.canonical(anchor); (root / 'kernel-audit-before-start.json').write_bytes(raw)
        window['anchor'].update(bytes=len(raw), sha256=denial.digest(raw))
        originals.save_case(root, case)
        return case, event

    def assert_no_authority(self, value):
        self.assertIs(value['diagnostic_only'], True)
        self.assertIs(value['reported_classification_only'], True)
        for name in ('execution_proved', 'execution_authorized', 'lease_release_authorized',
                     'permission_cause_determined', 'platform_compatibility_proved',
                     'lifecycle_qualified', 'original_matcher_result_changed',
                     'original_window_widened', 'new_execution_observed', 'retry_attempted',
                     'fallback_selected', 'security_policy_changed'):
            self.assertIs(value[name], False)
        self.assertNotIn('environment_prerequisite', value)
        self.assertNotIn('reported_denial', value)

    def examine(self, root, case, supplied=None):
        original = denial.index(root, case); before_case = p.canonical(case)
        before = {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()}
        with patch.object(p, 'publish', side_effect=AssertionError('diagnostic write')):
            with patch.object(p.subprocess, 'Popen', side_effect=AssertionError('diagnostic process')):
                value = failure_evidence.sealed_exec_stage(root, case, original if supplied is None else supplied)
        self.assertEqual(p.canonical(case), before_case)
        self.assertEqual(before, {f.name: f.read_bytes() for f in root.iterdir() if f.is_file()})
        self.assertEqual(p.canonical(denial.index(root, case)), p.canonical(original))
        self.assert_no_authority(value)
        if value['status'] == 'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION':
            self.assertEqual(value['original_matcher_status'], original['status'])
            self.assertEqual(value['original_matched_event_count'], original['matched_event_count'])
            self.assertEqual(value['original_matcher_sha256'], denial.digest(p.canonical(original)))
            self.assertLess(len(p.canonical(value)), 16 << 10)
        else:
            self.assertNotIn('reported_classification', value)
            self.assertNotIn('reported_stage', value)
            self.assertNotIn('original_files', value)
        return original, value

    def test_complete_original_bindings_retain_only_the_reported_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = self.fixture(root)
            original, value = self.examine(root, case)
            self.assertEqual(value['status'], 'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION')
            self.assertEqual(value['reported_stage'], 'original_child_sealed_image_exec_refusal')
            self.assertEqual(value['reported_classification'], case['failure_observations']['files'][
                'worker-release-launch-diagnostic.json']['value']['sealed_compatibility'])
            self.assertEqual(value['child_observation'], original['child_observation'])
            self.assertEqual(value['original_files'], original['original_files'])
            self.assertEqual(value['captured_entry_sha256'], 'd' * 64)

    def test_no_unique_kernel_match_does_not_become_a_permission_cause(self):
        for count in (0, 2):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, event = self.fixture(root)
                if count == 0: event['__MONOTONIC_TIMESTAMP'] = '21001253'
                originals.stream(root, case, p.canonical(event) * (count or 1))
                original, value = self.examine(root, case)
                self.assertEqual((original['status'], original['matched_event_count']), ('NO_UNIQUE_MATCH', count))
                self.assertEqual(value['status'], 'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION')

    def test_reported_classification_alone_is_not_an_admission_api(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = originals.fixture(root)
            original, value = self.examine(root, case)
            self.assertEqual(original['status'], 'MATCHING_REPORTED_DENIAL')
            self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_wrong_reported_pid_birth_record_or_image_is_unavailable(self):
        for field, wrong in (('child_pid', 4243), ('child_start_ticks', '2101'),
                             ('child_record_sha256', 'e' * 64), ('image_device', 2), ('image_inode', 20)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                originals.observation(root, case, 'worker-release-launch-diagnostic.json',
                    lambda x: x['sealed_compatibility'].update({field: wrong}))
                original, value = self.examine(root, case)
                self.assertEqual(original['status'], 'MATCHING_REPORTED_DENIAL')
                self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_classification_schema_status_reason_and_extra_fields_are_exact(self):
        changes = [('schema', 'other'), ('scope', 'another_attempt'), ('status', 'UNKNOWN'),
                   ('reason', 'claimed_kernel_cause'), ('next_action', 'retry'),
                   ('original_errno', 1), ('extra_authority', False)]
        for field, wrong in changes:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                originals.observation(root, case, 'worker-release-launch-diagnostic.json',
                    lambda x: x['sealed_compatibility'].update({field: wrong}))
                _, value = self.examine(root, case); self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_all_classification_flags_preserve_boolean_types(self):
        names = ('execution_authorized', 'execution_proved', 'fallback_selected',
                 'permission_cause_determined', 'platform_compatibility_proved',
                 'policy_changed', 'retry_attempted')
        for name in names:
            for wrong in (True, 0, 0.0, None):
                with self.subTest(name=name, wrong=wrong), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary).resolve(); case, _ = self.fixture(root)
                    originals.observation(root, case, 'worker-release-launch-diagnostic.json',
                        lambda x: x['sealed_compatibility'].update({name: wrong}))
                    _, value = self.examine(root, case); self.assertEqual(value['status'], 'UNAVAILABLE')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = self.fixture(root)
            originals.observation(root, case, 'worker-release-launch-diagnostic.json',
                lambda x: x['sealed_compatibility'].update(diagnostic_only=1))
            _, value = self.examine(root, case); self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_complete_child_and_supervisor_classifier_inputs_are_required(self):
        changes = [lambda x: x.update(scope='another_scope'),
                   lambda x: x.update(execution_proved=0),
                   lambda x: x['failed_popen'].update(execution_proved=0),
                   lambda x: x['child_preexec'].update(execution_proved=0),
                   lambda x: x['child_preexec'].update(child_birth_identity_observed=False),
                   lambda x: x['child_preexec']['record'].update(parent_pid=4001),
                   lambda x: x['child_preexec']['record'].update(start_ticks='2101'),
                   lambda x: x['child_preexec']['record']['image_path_stat']['value'].update(inode=20),
                   lambda x: x['child_preexec']['record']['image_descriptor_flags'].update(value=True),
                   lambda x: x['image_descriptor_flags'].update(value=True),
                   lambda x: x['image_seals'].update(value=7),
                   lambda x: x['child_preexec']['record'].update(euid=0)]
        for number, change in enumerate(changes):
            with self.subTest(number=number), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                originals.observation(root, case, 'worker-release-launch-diagnostic.json', change)
                _, value = self.examine(root, case); self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_original_request_subject_entry_nonce_and_witness_stay_bound(self):
        changes = [('request.json', lambda x: x.update(request_digest='e' * 64)),
                   ('request.json', lambda x: x['hia_worker_release'].update(subject_sha256='e' * 64)),
                   ('request.json', lambda x: x['hia_worker_release'].update(subject_json='{}\n')),
                   ('worker-release-cgroup.json', lambda x: x.update(supervisor_pid=4001)),
                   ('worker-release-entry.json', lambda x: x.update(entry_sha256='e' * 64)),
                   ('worker-release-entry.json', lambda x: x.update(subject_sha256='e' * 64)),
                   ('exit.json', lambda x: x.update(launch_nonce='e' * 32)),
                   ('exit.witness.json', lambda x: x.update(exit_sha256='e' * 64))]
        for name, change in changes:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                originals.observation(root, case, name, change)
                _, value = self.examine(root, case); self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_inconsistent_terminal_status_is_rejected_even_after_witness_rebinding(self):
        changes = [('exit_code', 0), ('timed_out', True), ('cancelled', True),
                   ('output_complete', False), ('output_durable', False),
                   ('terminal_publication_protocol', True), ('launch_error', 'different failure')]
        for field, wrong in changes:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                originals.observation(root, case, 'exit.json', lambda x: x.update({field: wrong}))
                pin = case['failure_observations']['files']['exit.json']['sha256']
                originals.observation(root, case, 'exit.witness.json', lambda x: x.update(exit_sha256=pin))
                original, value = self.examine(root, case)
                self.assertEqual(original['status'], 'MATCHING_REPORTED_DENIAL')
                self.assertEqual(value['status'], 'UNAVAILABLE')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = self.fixture(root)
            originals.observation(root, case, 'exit.witness.json', lambda x: x.update(terminal_publication_protocol=0))
            _, value = self.examine(root, case); self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_missing_truncated_oversized_or_nonprivate_original_is_unavailable(self):
        for kind in ('missing', 'truncated', 'oversized', 'mode', 'hardlink', 'symlink', 'invalid_json'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                target = root / 'failed-original-worker-release-launch-diagnostic.json'
                if kind == 'missing': target.unlink()
                if kind == 'truncated': target.write_bytes(target.read_bytes()[:-1])
                if kind == 'oversized': target.write_bytes(b' ' * ((1 << 20) + 1))
                if kind == 'mode': target.chmod(0o644)
                if kind == 'hardlink': os.link(target, root / 'alias')
                if kind == 'symlink': target.rename(root / 'moved'); target.symlink_to(root / 'moved')
                if kind == 'invalid_json':
                    target.write_bytes(b'{'); row = case['failure_observations']['files'][
                        'worker-release-launch-diagnostic.json']
                    row.update(bytes=1, sha256=denial.digest(b'{')); originals.save_case(root, case)
                _, value = self.examine(root, case); self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_missing_embedded_classification_cannot_be_invented_from_errno(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = self.fixture(root)
            originals.observation(root, case, 'worker-release-launch-diagnostic.json',
                                  lambda x: x.pop('sealed_compatibility'))
            original, value = self.examine(root, case)
            self.assertEqual(original['status'], 'MATCHING_REPORTED_DENIAL')
            self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_changed_supplied_index_preserves_the_original_typed_result(self):
        for name, wrong in (('permission_cause_determined', 0), ('matched_event_count', True),
                            ('status', 'NO_UNIQUE_MATCH')):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                supplied = denial.index(root, case); supplied[name] = wrong
                _, value = self.examine(root, case, supplied)
                self.assertEqual(value['status'], 'UNAVAILABLE')

    def test_readback_rechecks_all_six_complete_files_and_case(self):
        names = ('request.json', 'worker-release-cgroup.json', 'worker-release-entry.json',
                 'worker-release-launch-diagnostic.json', 'exit.json', 'exit.witness.json')
        for name in (*names, 'CASE.json'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve(); case, _ = self.fixture(root)
                original = denial.index(root, case); capture = p.capture; count = 0
                target = name if name == 'CASE.json' else 'failed-original-' + name
                def altered(path, limit=1 << 20):
                    nonlocal count
                    raw = capture(path, limit)
                    if Path(path).name == target:
                        count += 1
                        if count == (4 if name == 'CASE.json' else 3): return raw + b' '
                    return raw
                with patch.object(p, 'capture', side_effect=altered):
                    value = failure_evidence.sealed_exec_stage(root, case, original)
                self.assertEqual(value['status'], 'UNAVAILABLE'); self.assert_no_authority(value)
                self.assertNotIn('reported_classification', value)
                self.assertGreaterEqual(count, 4 if name == 'CASE.json' else 3)

    def test_final_matcher_recheck_cannot_publish_a_changed_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(); case, _ = self.fixture(root)
            original = denial.index(root, case); index = denial.index; calls = 0
            def changed(*args):
                nonlocal calls
                calls += 1; value = index(*args)
                if calls == 2: value['permission_cause_determined'] = 0
                return value
            with patch.object(denial, 'index', side_effect=changed):
                value = failure_evidence.sealed_exec_stage(root, case, original)
            self.assertEqual(calls, 2); self.assertEqual(value['status'], 'UNAVAILABLE')
            self.assertNotIn('reported_classification', value); self.assert_no_authority(value)

    def test_secondary_exception_keeps_every_old_case_index_field(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve(); root = output / 'failed'; root.mkdir()
            case, _ = self.fixture(root); expected = failure_evidence.case_index(output, 'failed')
            expected.pop('sealed_exec_failure_stage')
            with patch.object(failure_evidence, 'sealed_exec_stage', side_effect=RuntimeError('secondary-only')):
                value = failure_evidence.case_index(output, 'failed')
            extra = value.pop('sealed_exec_failure_stage')
            self.assertEqual(p.canonical(value), p.canonical(expected))
            self.assertEqual(value['reported_error'], case['error'])
            self.assertEqual(extra['status'], 'UNAVAILABLE'); self.assert_no_authority(extra)

    def test_original_formal_index_propagates_only_a_fully_matched_case(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve(); root = output / 'formal' / 'failed'
            root.mkdir(parents=True); case, _ = self.fixture(root)
            raw = (root / 'CASE.json').read_bytes()
            report = {'schema': 'hepta.runtime.worker-terminal-formal-development.v1',
                'status': 'FAIL', 'error': 'retained original formal failure', 'failed_case': {
                    'case': 'failed', 'status': 'RETAINED', 'path': 'failed/CASE.json',
                    'bytes': len(raw), 'sha256': denial.digest(raw)}}
            p.publish(root.parent / 'REPORT.json', p.canonical(report))
            value = failure_evidence.formal_index(output)
            self.assertEqual(value['failed_case']['reported_error'], case['error'])
            self.assertEqual(value['failed_case']['sealed_exec_failure_stage']['status'],
                             'RETAINED_BOUND_SEALED_EXEC_CLASSIFICATION')
            report['failed_case']['sha256'] = 'f' * 64
            (root.parent / 'REPORT.json').write_bytes(p.canonical(report))
            value = failure_evidence.formal_index(output)
            self.assertEqual(value['failed_case']['status'], 'UNAVAILABLE')
            self.assertNotIn('sealed_exec_failure_stage', value['failed_case'])

    def test_nonfailure_or_missing_case_does_not_start_the_stage_index(self):
        for kind in ('missing', 'PASS'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary).resolve()
                if kind == 'PASS':
                    root = output / 'failed'; root.mkdir(); case, _ = self.fixture(root)
                    case['status'] = 'PASS'; originals.save_case(root, case)
                with patch.object(failure_evidence, 'sealed_exec_stage', side_effect=AssertionError('not reachable')) as call:
                    value = failure_evidence.case_index(output, 'failed')
                self.assertEqual(value['status'], 'UNAVAILABLE')
                self.assertNotIn('sealed_exec_failure_stage', value); call.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
