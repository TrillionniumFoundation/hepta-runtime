"""Explicit schema source selection and failure retention, with no native run."""
from __future__ import annotations
import hia_native_read_package_context as _package_context
from contextlib import ExitStack
import copy
import errno
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from hia_native_worker_read_declared_v1 import current_profile as current
from hia_native_worker_read_declared_v1 import schema_contract, schema_modules as native
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission

def _independent_schema_counts():
    from hepta.hia_agent_assembly import assemble_program
    context = _package_context.current()
    result = {}
    for name in ('agent_schema', 'agent_response_schema'):
        source = context.capture_source('examples/hia_bootstrap/' + name + '.hepta')
        functions = assemble_program(source).as_dict()['functions']
        blocks = [block for function in functions for block in function['blocks']]
        operations = [operation for block in blocks for operation in block['ops']]
        result[name] = {'functions': len(functions), 'blocks': len(blocks),
                        'ops': len(operations),
                        'calls': sum(operation['op'] == 'call' for operation in operations)}
    return result

class CurrentSchemaSourceTests(unittest.TestCase):

    def policy(self):
        return SimpleNamespace(OWNER_ROLES={'one': ('source', 'a' * 64, 'b' * 64, 123)})

    def request(self):
        name = 'agent_schema'
        row = native.SCHEMAS[name]
        _baseline, manifest = current.load_manifest()
        extensions = native.extensions()
        policy = self.policy()
        value = {'schema': native.REQUEST, 'profile': native.PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'root': str(native.ROOT), 'name': name, 'parts': 4, 'source': {k: row[k] for k in ('bytes', 'sha256')}, 'workspace': row['workspace'], 'partition': row['partition'], 'current_manifest': admission.pin(manifest), 'extensions': extensions, 'owners': native.owner_rows(policy), 'budgets': {'wall_seconds': 20, 'CPU_seconds': 10, 'cleanup_seconds': 3, 'address_bytes': 256 << 20, 'stack_bytes': 8 << 20}, 'target_execution': False}
        return (value, policy, manifest, extensions)

    def test_actual_source_replay_binds_both_complete_schema_partitions(self):
        manifest = schema_contract.load()
        schemas = schema_contract.schemas()
        self.assertEqual(schemas, native.SCHEMAS)
        expected_counts = _independent_schema_counts()
        self.assertEqual(schemas['agent_schema']['counts'], expected_counts['agent_schema'])
        self.assertEqual(schemas['agent_response_schema']['counts'],
                         expected_counts['agent_response_schema'])
        for name, row in schemas.items():
            self.assertEqual(row['workspace'], manifest['schema_partitions'][name]['workspace'])
            self.assertEqual(row['partition'], manifest['schema_partitions'][name]['partition'])
        self.assertEqual(manifest['native_target_entries'], 0)

    def test_changed_or_old_source_replay_cannot_be_relabelled(self):
        path = schema_contract.SOURCE_REPLAY['path']
        original = _package_context.capture_mapped_input(native.ROOT, path, schema_contract.SOURCE_REPLAY['pin'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / path
            target.parent.mkdir(parents=True)
            target.write_bytes(original)
            target.chmod(420)
            def capture_fixture(selected_root, selected_path, expected):
                self.assertEqual(selected_root, native.ROOT)
                self.assertEqual(selected_path, path)
                self.assertEqual(expected, schema_contract.SOURCE_REPLAY['pin'])
                return admission.capture(root, selected_path, expected)
            with patch.object(schema_contract._package_context, 'capture_mapped_input', side_effect=capture_fixture):
                self.assertEqual(schema_contract.load()['core'], current.CORE)
                changed = json.loads(original)
                changed['native_target_entries'] = 1
                target.write_bytes(current.canonical(changed))
                with self.assertRaises(admission.SourceRefused):
                    schema_contract.load()
                target.write_bytes(original.replace(current.CORE['commit'].encode(), b'a' * 40))
                with self.assertRaises(admission.SourceRefused):
                    schema_contract.load()

    def test_old_profile_core_and_budget_are_rejected(self):
        value, policy, manifest, extensions = self.request()
        native.admit_request(value, policy, manifest, extensions)
        for changed in ({'profile': 'current-a9f-retained-read-schema-modules-development-v1'}, {'core': {'commit': 'a9', 'tree': 'old'}}, {'parts': 3}, {'target_execution': True}, {'budgets': {**value['budgets'], 'wall_seconds': 21}}):
            with self.subTest(changed=changed), self.assertRaises(admission.SourceRefused):
                native.admit_request({**value, **changed}, policy, manifest, extensions)

    def test_partition_facts_and_extent_must_match_the_actual_replay(self):
        value, policy, manifest, extensions = self.request()
        for field, part in (('workspace', 'bytes'), ('partition', 'bytes'), ('partition', 'sha256')):
            changed = copy.deepcopy(value)
            changed[field][part] = changed[field][part] + 1 if part == 'bytes' else '0' * 64
            with self.subTest(field=field, part=part), self.assertRaises(admission.SourceRefused):
                native.admit_request(changed, policy, manifest, extensions)

    def test_original_owner_timeout_survives_component_report_failure(self):
        source = b'source-only retention fixture'
        workspace = b'workspace'
        facts = b'facts'
        timeout = subprocess.TimeoutExpired(['original-native-owner'], 20, output=b'original partial out', stderr=b'original partial err')
        pin = {**admission.pin(source), 'counts': {}, 'workspace_sha256': native.digest(workspace), 'workspace': admission.pin(workspace), 'partition': admission.pin(facts)}
        original_save = native.save
        failures = []

        def failing_save(path, raw, mode=384):
            if Path(path).name == 'component-result.json':
                error = OSError(errno.ENOSPC, 'actual report failure fixture')
                failures.append(error)
                raise error
            return original_save(path, raw, mode)
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            with patch.object(native, 'SCHEMAS', {'agent_schema': pin}), patch.object(native, 'partition', return_value=(workspace, facts, {'budgets': [], 'counts': {}})), patch.object(native, 'dependencies', return_value=(self.policy(), None, None, None, None, None)), patch.object(native, 'save', side_effect=failing_save), patch('tools.hia_selfhost_process_owner.run_owned', side_effect=timeout), self.assertRaises(subprocess.TimeoutExpired) as caught:
                native.build_schema(folder, 'agent_schema', source, None, None, {})
        self.assertIs(caught.exception, timeout)
        self.assertEqual(timeout.stdout, b'original partial out')
        self.assertEqual(timeout.stderr, b'original partial err')
        self.assertEqual(len(failures), 1)
        self.assertTrue(any(('component report' in note for note in timeout.__notes__)))

    def test_native_failure_survives_report_failure(self):
        original = admission.SourceRefused('original native pipeline rejection')
        self._native_report_retention_case(original)

    def test_report_failure_cannot_publish_a_successful_child(self):
        self._native_report_retention_case(None)

    def _native_report_retention_case(self, original):
        source = b'source-only child fixture'
        workspace = b'workspace'
        facts = b'facts'
        schema = {**admission.pin(source), 'counts': {}, 'workspace_sha256': native.digest(workspace), 'workspace': admission.pin(workspace), 'partition': admission.pin(facts)}
        policy = self.policy()
        image = b'source-only owner image'
        policy.OWNER_ROLES = {'one': ('source', 'a' * 64, native.digest(image), len(image))}
        manifest_raw = b'source-only manifest'
        baseline = {}
        frozen_extensions = {}
        failures = []
        factory_calls = []

        def compile_model(_workspace, _entry, _folder, _transport, observations, _events, factory):
            factory_calls.append('pipeline-entered-without-calling-owner-factory')
            if original is not None:
                raise original
            observations.extend(({'source_only_fixture': True} for _ in range(10)))
            return {'source_only_fixture': True}
        pipeline = SimpleNamespace(_compile_with_owner_factory=compile_model)
        retention_error = OSError(errno.ENOSPC, 'actual native report failure fixture')
        original_save = native.save

        def failing_save(path, raw, mode=384):
            if Path(path).name == 'native-result.json':
                failures.append(retention_error)
                raise retention_error
            return original_save(path, raw, mode)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folder = root / 'agent_schema'
            folder.mkdir()
            (root / 'owners').mkdir()
            (root / 'owners/module-owner-one.image.bin').write_bytes(image)
            request = {'schema': native.REQUEST, 'profile': native.PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'root': str(native.ROOT), 'name': 'agent_schema', 'parts': 4, 'source': admission.pin(source), 'workspace': admission.pin(workspace), 'partition': admission.pin(facts), 'current_manifest': admission.pin(manifest_raw), 'extensions': frozen_extensions, 'owners': native.owner_rows(policy), 'budgets': {'wall_seconds': 20, 'CPU_seconds': 10, 'cleanup_seconds': 3, 'address_bytes': 256 << 20, 'stack_bytes': 8 << 20}, 'target_execution': False}
            raw_request = native.canonical(request)
            for name, raw in (('request.json', raw_request), ('source.hepta', source), ('workspace.json', workspace), ('partition.json', facts)):
                (folder / name).write_bytes(raw)
            with ExitStack() as stack:
                for item in (patch.object(native.resource, 'setrlimit'), patch.object(native.Path, 'cwd', return_value=folder), patch.object(native, 'SCHEMAS', {'agent_schema': schema}), patch.object(native.current, 'load_manifest', return_value=(baseline, manifest_raw)), patch.object(native.current, 'capture_core', return_value={'source_fixture': 'unchanged'}), patch.object(native, 'extensions', return_value=frozen_extensions), patch.object(native, 'dependencies', return_value=(policy, None, None, pipeline, None, None)), patch.object(native, 'current_imports', return_value={}), patch('experiments.hia_word64_consumers.word64_partition_binding.bind_partition', return_value={'counts': {}}), patch.object(native, 'save', side_effect=failing_save)):
                    stack.enter_context(item)
                with self.assertRaises(admission.SourceRefused) as caught:
                    native.child(folder, native.digest(raw_request))
            self.assertFalse((folder / 'native-result.json').exists())
        self.assertEqual(factory_calls, ['pipeline-entered-without-calling-owner-factory'])
        self.assertEqual(failures, [retention_error])
        if original is not None:
            self.assertIs(caught.exception, original)
            self.assertTrue(any(('native report retention' in note for note in original.__notes__)))
        else:
            self.assertIs(caught.exception.__cause__, retention_error)
            self.assertIn('native report retention', str(caught.exception))
if __name__ == '__main__':
    unittest.main()
