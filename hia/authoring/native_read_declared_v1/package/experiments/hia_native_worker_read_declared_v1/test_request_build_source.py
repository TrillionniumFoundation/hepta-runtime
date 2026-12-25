"""Source controls for current native request compilation and byte binding."""
import hia_native_read_package_context as _package_context
import copy
import json
from pathlib import Path
import struct
import unittest
from hia_native_worker_read_declared_v1 import build_request as build
from experiments.hia_native_worker_read_recovery_v1 import request_author as templates
from experiments.hia_native_worker_read_recovery_v1 import request_controls as controls
HERE = build.RETAINED

def _independent_schema_program_pins():
    context = _package_context.current()
    result = {}
    for name in ('agent_schema', 'agent_response_schema'):
        source = 'examples/hia_bootstrap/' + name + '.hepta'
        row = context.core_rows[source]
        expected = {key: row[key] for key in ('bytes', 'sha256')}
        raw = context.capture_source(source)
        _package_context.require(build.admission.pin(raw) == expected,
                                 'independent current schema source differs')
        result[name] = expected
    return result

class CurrentRequestBuildSourceControls(unittest.TestCase):

    def prefixes(self):
        native, _ = templates.template_namespace(_package_context.package_input(HERE, 'historical', templates.FILTER).read_bytes(), templates.FILTER_FUNCTIONS, extra={'LINK_SOURCE': ''})
        stdio, _ = templates.template_namespace(_package_context.package_input(HERE, 'historical', templates.STDIO).read_bytes(), templates.STDIO_FUNCTIONS, extra={'WORKER_WORKSPACE_BYTES': native['WORKER_WORKSPACE_BYTES'], 'WORKER_PRIVATE_BYTES': native['WORKER_PRIVATE_BYTES']})
        result = {}
        for role, program in templates.ROLE_PROGRAMS.items():
            if role == 'hia-worker-admit':
                prefix, holes = native['template'](worker_request=True, workspace_bytes=native['WORKER_WORKSPACE_BYTES'])
                extra = {'magic': 'HIAWRF01', 'packer': 'worker_request_filter_packer'}
                hole = holes[0]
            else:
                mode = templates.ROLE_MODES[role]
                prefix, hole = templates.closed_template(stdio, mode)
                extra = {'mode': mode, 'packer': 'retained_request_stdio_packer'}
            result[role] = (prefix, {**build.admission.pin(prefix), 'image': program, 'call': hole, **extra})
        return result

    def report(self):
        drivers = {'current_request_author.py': b'current-author', 'CURRENT_REQUEST_SOURCE_PINS.json': b'current-inputs'}
        value = {'schema': 'hepta.hia.current-native-read-request-author-replay.v2', 'status': 'DECLARED_NATIVE_REQUEST_SOURCES_REPRODUCED', 'profile': build.profile.PROFILE, 'core': build.profile.CORE, 'catalog': build.profile.CATALOG, 'complete_core_source_files': len(_package_context.current().core_rows), 'native_target_entries': 0, 'driver': build.admission.pin(drivers['current_request_author.py']), 'source_manifest': build.admission.pin(drivers['CURRENT_REQUEST_SOURCE_PINS.json']), 'role_programs': templates.ROLE_PROGRAMS, 'role_modes': templates.ROLE_MODES, 'role_prefixes': {n: {} for n in templates.ROLE_PROGRAMS}, 'programs': build.PROGRAM_PINS, 'current_mcp_author_source_count': 222, 'current_public_tool_count': 12, 'schema_source_relation': {'catalog': build.profile.CATALOG, 'all_current_callers': 12, 'fixture_relabelled': False, 'native_relationship_qualified': False}, **{key: False for key in build.profile.FALSE_BOUNDARIES}}
        return (value, drivers)

    def test_current_schema_sources_and_every_role_have_a_bound_author(self):
        report, drivers = self.report()
        build.admit_author(report, drivers)
        expected = _independent_schema_program_pins()
        self.assertEqual({name: {key: build.PROGRAM_PINS[name][key]
                                for key in ('bytes', 'sha256')}
                          for name in expected}, expected)
        self.assertEqual(len(report['programs']), 5)
        self.assertEqual(len(report['role_programs']), 8)
        changed = copy.deepcopy(report)
        changed['programs']['agent_schema'].update(bytes=383646, sha256='702f3e2ae7bc223e44e4212434588fcf597813f93205a6d3483d5e7b3f660f54')
        with self.assertRaises(build.admission.SourceRefused):
            build.admit_author(changed, drivers)

    def test_legacy_identity_omissions_and_promoted_qualification_are_refused(self):
        original, drivers = self.report()
        values = [('core', {'commit': build.admission.CORE_COMMIT, 'tree': build.admission.CORE_TREE}), ('catalog', {}), ('complete_core_source_files', 4298), ('native_target_entries', False), ('native_target_entries', 1), ('role_programs', {}), ('role_modes', {}), ('current_public_tool_count', 11), ('current_mcp_author_source_count', 218)]
        values += [(key, True) for key in build.profile.FALSE_BOUNDARIES]
        for field, value in values:
            candidate = copy.deepcopy(original)
            candidate[field] = value
            with self.subTest(field=field), self.assertRaises(build.admission.SourceRefused):
                build.admit_author(candidate, drivers)
        for field in ('fixture_relabelled', 'native_relationship_qualified'):
            candidate = copy.deepcopy(original)
            candidate['schema_source_relation'][field] = True
            with self.assertRaises(build.admission.SourceRefused):
                build.admit_author(candidate, drivers)

    def test_original_terminal_controls_are_complete_pinned_sources(self):
        captured = build.capture_controls()
        self.assertEqual(set(captured), set(build.CONTROL_FILES))
        source = captured['tests/test_hia_worker_terminal_runtime.py']
        self.assertEqual(len(source), 5099)
        self.assertIn(b'timeout=30, check=False', source)
        self.assertIn(b'for digits in (0, 640, 2147483647):', source)

    def test_every_complete_prefix_and_body_survives_mechanical_packing(self):
        body = bytes(range(256)) * 2
        for role, (prefix, declaration) in self.prefixes().items():
            packet, image = build.packed_relation(role, prefix, declaration, body)
            self.assertEqual(image[len(prefix):], body)
            expected = bytearray(prefix)
            struct.pack_into('<2Q', expected, 96, len(image), len(image))
            struct.pack_into('<i', expected, declaration['call'], len(prefix) - declaration['call'] - 4)
            self.assertEqual(image, bytes(expected) + body)
            self.assertEqual(packet[16:], body)
            self.assertEqual(packet[:8], b'HIAWRF01' if role == 'hia-worker-admit' else b'HIAMCPK1')

    def test_role_mode_opcode_extent_and_prefix_substitution_are_refused(self):
        values = self.prefixes()
        prefix, declaration = values['hia-worker-terminal']
        for changed in ({**declaration, 'mode': 22}, {**declaration, 'mode': True}, {**declaration, 'image': 'agent_schema'}, {**declaration, 'call': False}):
            with self.assertRaises(build.admission.SourceRefused):
                build.packed_relation('hia-worker-terminal', prefix, changed, b'x')
        for body in (b'', bytes(1 << 20)):
            with self.assertRaises(build.admission.SourceRefused):
                build.packed_relation('hia-worker-terminal', prefix, declaration, body)
        for bad in (b'bad' + prefix[3:], prefix[:declaration['call'] - 1] + b'\x90' + prefix[declaration['call']:]):
            with self.assertRaises(build.admission.SourceRefused):
                build.packed_relation('hia-worker-terminal', bad, declaration, b'x')
        with self.assertRaises(build.admission.SourceRefused):
            build.packed_relation('unknown', prefix, declaration, b'x')

    def test_response_recipe_preserves_the_original_fixed_header_and_identity(self):
        body = controls.response_recipe('hepta.hia.agent-native.v1', 'r-' + 'a' * 64, True)
        digits, magic, size, reserved, recipe = struct.unpack('<Q8sQQ192s', body)
        self.assertEqual((digits, magic, reserved, len(body)), (4300, b'HIAWRC01', 0, 224))
        self.assertEqual(recipe[size:], bytes(192 - size))
        self.assertIn(b'r-' + b'a' * 64, recipe[:size])
        self.assertIn(b'completed', recipe[:size])
        with self.assertRaises(build.admission.SourceRefused):
            controls.response_recipe('hepta.hia.agent-native.v1', 'r-' + 'G' * 64, True)

    def test_rejected_response_matches_full_current_schema_and_omissions_refuse(self):
        from jsonschema import Draft202012Validator
        from hepta.hia_agent_contract import VERSION
        baseline, _ = build.profile.load_manifest()
        root = _package_context.current().core_root
        name = 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
        raw = build.admission.capture(root, name, baseline['core_files'][name])
        self.assertEqual(build.admission.pin(raw), build.profile.CATALOG)
        tools = json.loads(raw)['tools']
        tool = next((row for row in tools if row['name'] == 'hia_read'))
        self.assertEqual(tools.index(tool) + 1, 3)
        schema = tool['outputSchema']
        self.assertEqual(set(schema['properties']['error']['required']), {'code', 'phase', 'message', 'retry_action', 'details_artifact'})
        validator = Draft202012Validator(schema)
        value = controls.rejected_response(VERSION, 'r-' + 'a' * 64)
        self.assertTrue(validator.is_valid(value))
        old = {**value, 'error': {key: value['error'][key] for key in ('code', 'message')}}
        old_errors = list(validator.iter_errors(old))
        self.assertEqual({error.message for error in old_errors}, {repr(key) + ' is a required property' for key in ('phase', 'retry_action', 'details_artifact')})
        for missing in value['error']:
            omitted = {**value, 'error': {key: item for key, item in value['error'].items() if key != missing}}
            with self.subTest(missing=missing):
                self.assertFalse(validator.is_valid(omitted))
if __name__ == '__main__':
    unittest.main()
