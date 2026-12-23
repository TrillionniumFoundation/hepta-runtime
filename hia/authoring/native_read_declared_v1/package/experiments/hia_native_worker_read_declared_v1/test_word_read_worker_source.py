"""Source-only controls for the installed native Read observation owner."""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import ast, base64, json, os, signal, stat, struct, subprocess, sys, tempfile, time, unittest, zlib
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
ROOT = _package_context.current().core_root
sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_read_declared_v1 import qualify_word_read_worker as q
FIXTURE_PIN = _package_context.current().bound_value('test_word_read_worker_source.py', 'FIXTURE_PIN')

class CurrentNativeReadWorkerSourceTests(unittest.TestCase):

    def test_old_c245_manifest_cannot_be_relabelled_as_current(self):
        original = _package_context.mapped_input(q.ROOT, 'experiments/hia_native_worker_read_c245_v1/WORD_READ_WORKER_INPUTS.json')
        reader = q.admission.read_regular
        retained = reader(original)
        self.assertEqual(q.admission.pin(retained), {'bytes': 10101, 'sha256': 'ddea51c73cee6a25d5ceb263ad197483dec9264e2737d9e021b5a27d725fb35d'})
        for relabel in (False, True):
            value = json.loads(retained)
            if relabel:
                value.update(schema=q.SCHEMA + '.inputs', profile=q.PROFILE)
            raw = q.canonical(value)

            def selected(path, *args, **kwargs):
                return raw if Path(path) == _package_context.package_input(q.HERE, 'WORD_READ_WORKER_INPUTS.json') else reader(path, *args, **kwargs)
            with self.subTest(relabel=relabel), patch.object(q, 'MANIFEST_PIN', q.admission.pin(raw)), patch.object(q.admission, 'read_regular', side_effect=selected):
                with self.assertRaises(q.admission.SourceRefused):
                    q.load_inputs()

    def test_complete_current_preflight_has_no_native_or_state_side_effect(self):
        with patch.object(q.subprocess, 'run', side_effect=AssertionError('native forbidden')), patch.object(Path, 'mkdir', side_effect=AssertionError('mkdir forbidden')):
            value = q.preflight()
        self.assertTrue(value['passed'])
        self.assertEqual((value['complete_core_source_files'], value['physical_files'], value['native_target_entries'], len(value['role_names'])), (q.current.FILES, 27, 0, 19))
        self.assertEqual(value['catalog'], q.current.CATALOG)
        self.assertTrue(all((value[k] is False for k in q.FALSE_BOUNDARIES)))

    def test_public_launcher_verification_preserves_frozen_import_set(self):
        fixture = json.loads(q.admission.read_regular(_package_context.package_input(q.HERE, 'WORD_READ_WORKER_ORIGINAL_FIXTURES.json')))
        row = fixture['original_files']['installed-hia-agent-read-launcher']
        binary = zlib.decompress(base64.b64decode(row['data'], validate=True))
        self.assertEqual(q.admission.pin(binary), {k: row[k] for k in ('bytes', 'sha256')})
        state = q.snapshot()
        authority = binary[q.capsule.launcher.HEADER_SIZE + q.capsule.launcher.PLATFORM['bytes']:]
        with patch.object(q.subprocess, 'run', side_effect=AssertionError('native forbidden')):
            result = q.capsule.launcher.verify_launcher(binary, authority)
            q.recheck_sources(state)
        self.assertEqual(result['sha256'], row['sha256'])
        self.assertEqual(q.inventory.imported_sources(state[0], state[5]), state[6])
        for name in q.ENTRY_MODULES:
            self.assertIn(name.replace('.', '/') + '.py', state[6])

    def test_public_helper_foreign_origin_is_rejected(self):
        from types import SimpleNamespace
        with patch.object(q.importlib, 'import_module', return_value=SimpleNamespace(__file__='/foreign')):
            with self.assertRaises(q.admission.SourceRefused):
                q.entry_modules()

    def test_current_manifest_and_finite_tool_boundary(self):
        value, raw = q.load_inputs()
        self.assertEqual(q.admission.pin(raw), q.MANIFEST_PIN)
        self.assertEqual(value['components']['read_set']['commit'], '2b9efc6356b8a2128edbbd79b8e5cdd05bcf9758')
        self.assertEqual(value['components']['capsule']['commit'], 'd288749479ff883d03d85e7cf9823998fb301880')
        self.assertEqual(value['public_tools'], ['hia_read'])
        self.assertEqual(value['resource_tools'], ['hia_resource_read'])
        self.assertEqual([value['budgets'][k] for k in ('wall_seconds', 'cleanup_seconds', 'native_process_seconds')], [20, 3, 3])

    def test_original_current_word_capsule_bytes_and_all_31_rows(self):
        raw = q.admission.read_regular(_package_context.package_input(q.HERE, 'WORD_READ_WORKER_ORIGINAL_FIXTURES.json'))
        self.assertEqual(q.admission.pin(raw), FIXTURE_PIN)
        fixture = json.loads(raw)
        manifest, _ = q.load_inputs()
        decoded = {}
        for name, row in fixture['original_files'].items():
            self.assertEqual(row['encoding'], 'base64-zlib')
            data = zlib.decompress(base64.b64decode(row['data'], validate=True))
            self.assertEqual(q.admission.pin(data), {k: row[k] for k in ('bytes', 'sha256')})
            decoded[name] = data
        self.assertEqual(q.admission.pin(decoded['BUILD.json']), manifest['components']['capsule']['report'])
        self.assertEqual(q.admission.pin(decoded['native-identity.json']), manifest['native_identity'])
        identity = json.loads(decoded['native-identity.json'])
        self.assertEqual(q.capsule.wire(identity), decoded['native-identity.json'])
        self.assertNotEqual(q.canonical(identity), decoded['native-identity.json'])
        report = json.loads(decoded['BUILD.json'])
        self.assertEqual(len(report['native_calls']), 31)
        q.admit_capsule_report(report, manifest)
        for mutate in (lambda d: d.update(native_calls=31), lambda d: d['native_calls'].pop(), lambda d: d['native_calls'][0].update(guards_unchanged=False), lambda d: d['native_calls'][20].update(returncode=1), lambda d: d['native_calls'][1].update(ordinal=0), lambda d: d['native_calls'][2].update(selected_sha256='0' * 64)):
            changed = json.loads(decoded['BUILD.json'])
            mutate(changed)
            with self.assertRaises(q.admission.SourceRefused):
                q.admit_capsule_report(changed, manifest)

    def test_complete_set_extent_does_not_widen_original_member_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = bytes((8 << 20) + 1)
            path = root / 'collection.hiaset'
            path.write_bytes(raw)
            path.chmod(256)
            pin = q.admission.pin(raw)
            observed, identity = q.capture_original(root, 'collection.hiaset', pin, 256)
            self.assertEqual(observed, raw)
            self.assertEqual(identity, list(q.admission.identity(path.lstat())))
            with self.assertRaises(q.admission.SourceRefused):
                q.inventory.capture_file(root, 'collection.hiaset', pin, 256)
            self.assertEqual(q.inventory.MAX_FILE, 8 << 20)

    def test_semantic_manifest_drift_refuses_with_its_own_digest(self):
        value, _ = q.load_inputs()
        read = q.admission.read_regular
        for mutation in (lambda d: d.update(profile='legacy'), lambda d: d['public_tools'].append('hia_emit'), lambda d: d['budgets'].update(native_process_seconds=30), lambda d: d['budgets'].update(file_bytes=8 << 20), lambda d: d['budgets'].update(file_bytes=q.FILE_BYTES + 1), lambda d: d['budgets'].update(file_bytes=float(q.FILE_BYTES)), lambda d: d['process_boundary'].update(protocol='legacy-python-reload'), lambda d: d['process_boundary'].update(deadline_start='after-exec'), lambda d: d['process_boundary'].update(deadline_nanoseconds=3000000001), lambda d: d['file_resource_contract'].update(hard_bytes=q.FILE_BYTES + 1), lambda d: d['file_resource_contract']['retained_sources'].pop(q.capsule.launcher.PACKER), lambda d: d['file_resource_contract']['retained_sources'][q.capsule.launcher.PACKER].update(sha256='0' * 64), lambda d: d.update(ordinary_mcp_worker_qualified=True), lambda d: d.update(python_store_used=True)):
            doc = json.loads(q.canonical(value))
            mutation(doc)
            raw = q.canonical(doc)

            def selected(path, *a, **kw):
                return raw if Path(path) == _package_context.package_input(q.HERE, 'WORD_READ_WORKER_INPUTS.json') else read(path, *a, **kw)
            with patch.object(q, 'MANIFEST_PIN', q.admission.pin(raw)), patch.object(q.admission, 'read_regular', side_effect=selected):
                with self.assertRaises(q.admission.SourceRefused):
                    q.load_inputs()

    def test_original_launcher_file_contract_is_distinct_from_pipe_bound(self):
        manifest, _ = q.load_inputs()
        self.assertEqual(manifest['budgets']['file_bytes'], 67112960)
        self.assertEqual(manifest['budgets']['output_bytes'], 8388608)
        self.assertEqual(manifest['file_resource_contract'], q.file_resource_contract())
        fixture = json.loads(q.admission.read_regular(_package_context.package_input(q.HERE, 'WORD_READ_WORKER_ORIGINAL_FIXTURES.json')))

        def decoded(name):
            row = fixture['original_files'][name]
            data = zlib.decompress(base64.b64decode(row['data'], validate=True))
            self.assertEqual(q.admission.pin(data), {k: row[k] for k in ('bytes', 'sha256')})
            return (row, data)
        _, image = decoded('installed-hia-agent-read-launcher')
        platform = image[q.capsule.launcher.HEADER_SIZE:][:q.capsule.launcher.PLATFORM['bytes']]
        self.assertEqual(q.admission.pin(platform), q.capsule.launcher.PLATFORM)
        self.assertEqual(platform[4315:4324], b'H\xc7D$ ' + struct.pack('<I', q.FILE_BYTES))
        self.assertEqual(platform[4329:4338], b'H\xc7D$(' + struct.pack('<I', q.FILE_BYTES))
        self.assertEqual(platform[4324:4329], b'\xb8\xa0\x00\x00\x00')
        self.assertEqual(platform[4338:4343], b'j\x01_\x0f\x05')
        row, limits = decoded('trace-r2.child-limits.json')
        self.assertEqual(row['producer'], 'fe39662885a5f4fc8703e045bac2a704a874a028')
        self.assertEqual(row['original_diagnostic_job'], '1a29dc3ef24-d253-a4ec')
        actual = json.loads(limits)
        self.assertEqual(actual['after_observer']['FSIZE'], [q.CAPACITY, q.CAPACITY])
        row, refusal = decoded('trace-r2.file-limit-failure.txt')
        self.assertEqual(row['original_complete_file'], {'bytes': 1205613, 'sha256': '89cf524cb129c5f3f1d0bca8cf2205b42ce7074f9aa563fb935b042bb4c16d86'})
        self.assertEqual(row['selected_lines'], [1539, 1547])
        self.assertIn(b'setrlimit(RLIMIT_FSIZE, {rlim_cur=65540*1024, rlim_max=65540*1024}) = -1 EPERM', refusal)
        self.assertIn(b'WIFEXITED(s) && WEXITSTATUS(s) == 4', refusal)
        self.assertLess(actual['after_observer']['FSIZE'][1], q.FILE_BYTES)

    def test_native_resources_apply_original_file_limit_and_preserve_other_bounds(self):
        names = ('CORE', 'CPU', 'AS', 'STACK', 'FSIZE', 'NOFILE')
        limits = {getattr(q.resource, 'RLIMIT_' + name): (-1, -1) for name in names}
        limits[q.resource.RLIMIT_NOFILE] = (1024, 1048576)
        calls = []

        def apply(number, pair):
            calls.append((number, pair))
            limits[number] = pair
        with patch.object(q.resource, 'getrlimit', side_effect=lambda number: limits[number]), patch.object(q.resource, 'setrlimit', side_effect=apply):
            actual = q.apply_native_limits(dict(q.BUDGETS))
        self.assertEqual(actual, {'CORE': [0, 0], 'CPU': [10, 10], 'AS': [2 << 30, 2 << 30], 'STACK': [8 << 20, 8 << 20], 'FSIZE': [67112960, 67112960], 'NOFILE': [1024, 1048576]})
        self.assertEqual(len(calls), 5)
        self.assertNotIn(q.resource.RLIMIT_NOFILE, [number for number, _ in calls])
        self.assertEqual([q.BUDGETS[k] for k in ('wall_seconds', 'cleanup_seconds', 'native_process_seconds', 'output_bytes')], [20, 3, 3, 8 << 20])

    def test_resource_budget_substitution_or_application_failure_is_not_retried(self):
        for key in q.BUDGETS:
            changed = dict(q.BUDGETS)
            changed[key] += 1
            with self.subTest(field=key), patch.object(q.resource, 'setrlimit', side_effect=AssertionError('no limit change')):
                with self.assertRaises(q.admission.SourceRefused):
                    q.apply_native_limits(changed)
        primary = ValueError('inherited hard file limit cannot be raised')
        with patch.object(q.resource, 'getrlimit', return_value=(1024, 1048576)), patch.object(q.resource, 'setrlimit', side_effect=primary) as apply:
            with self.assertRaises(ValueError) as caught:
                q.apply_native_limits(dict(q.BUDGETS))
        self.assertIs(caught.exception, primary)
        self.assertEqual(apply.call_count, 1)

    def test_store_wire_is_byte_exact_to_original_direct_controls(self):
        module = ast.parse(_package_context.mapped_input(ROOT, 'tests/test_hia_agent_store_runtime.py').read_text())
        selected = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name in ('command', 'text_bindings')]
        self.assertEqual(len(selected), 2)
        scope = {'struct': struct}
        exec(compile(ast.Module(body=selected, type_ignores=[]), 'original-store-controls', 'exec'), scope)
        for values in [(), ('id', '0' * 64, 'hia://artifacts/id', 'input', '{}', '1' * 64), (None, 'escaped \\ " and 中文')]:
            for table in (None, 9):
                magic = b'HIAQPA01' if table is None else b'HIAINS01'
                self.assertEqual(q.text_bindings(magic, values, insert_table=table), scope['text_bindings'](magic, values, insert_table=table))
        for kind, target in ((27, 1), (27, 5), (27, 6), (2, 0), (3, 0)):
            self.assertEqual(q.command(1, kind, target, b'body'), scope['command'](1, kind, target, b'body'))

    @staticmethod
    def ack(request, kind, generation=0):
        return struct.pack('<8s9Q', b'HIATXR01', 1, request, kind, 0, 0, generation, 0, 0, 0)

    def test_actual_ready_shape_allows_only_generation_variation(self):
        for generation in (0, 1, 1024):
            result = q.store_replies(self.ack(0, 0, generation) + self.ack(1, 3), [3], [], 0, queries=[])
            self.assertTrue(result['startup_ready_observed'])
        for offset in (8, 16, 24, 32, 40, 56, 64, 72):
            raw = bytearray(self.ack(0, 0))
            struct.pack_into('<Q', raw, offset, 2)
            with self.subTest(offset=offset), self.assertRaises(q.admission.SourceRefused):
                q.store_replies(bytes(raw), [], [], 0, queries=[])

    def test_artifact_rows_and_complete_query_boundary(self):
        values = ('id', '0' * 64, 'hia://artifacts/id', 'input', '{}', '1' * 64)
        body = q.text_bindings(b'HIAROW01', values)
        body = struct.pack('<8s3Q', b'HIAROW01', 1, 1, 6) + body[32:]

        def frame(kind, table, rowid, offset, payload):
            return struct.pack('<8s7Q', b'HIAQRF01', kind, table, rowid, offset, len(payload), 0, 0) + payload

        def output(table, finish=True):
            header = b'HIAIXLF1' + bytes(120)
            proof = bytearray(416)
            struct.pack_into('<4Q', proof, 384, 2, 63, 1, 1)
            return self.ack(0, 0) + frame(1, table, 1, 0, header) + frame(2, table, 1, 0, body) + frame(3, table, 1, len(body), b'') + (frame(4, table, 0, 0, proof) if finish else b'') + self.ack(1, 27) + self.ack(2, 3)
        result = q.store_replies(output(1), [27, 3], [values], 0, queries=[2])
        self.assertEqual((result['artifact_rows'], result['query_completions']), (1, 1))
        for raw in (output(4), output(1, False), output(1) + b'x'):
            with self.assertRaises(q.admission.SourceRefused):
                q.store_replies(raw, [27, 3], [values], 0, queries=[2])
        with self.assertRaises(q.admission.SourceRefused):
            q.store_replies(output(1), [27, 3], [values], 0, queries=[2, 3])

    def test_original_artifact_query_proofs_bind_id_uri_mask_and_counts(self):
        fixture = json.loads(q.admission.read_regular(_package_context.package_input(q.HERE, 'WORD_READ_WORKER_ORIGINAL_FIXTURES.json')))
        row = fixture['original_files']['store-reopen-artifacts.stdout.bin']
        raw = zlib.decompress(base64.b64decode(row['data'], validate=True))
        self.assertEqual(q.admission.pin(raw), {'bytes': 2642, 'sha256': '6f28431c0f05cb070c2c6c8b3515e0dfbb07102afbcfc0359d98717d4688027c'})
        self.assertEqual(row['producer'], 'a198522250e1a2c9668bf517b546ee2c81d34a2f')
        self.assertEqual(row['original_native_job'], '1a29da3da57-d253-a11e')
        payloads = {'text': b'Current native Read retained bytes.\n' * 31, 'binary': b'\x00HIA\xff' + bytes(range(64))}
        values = []
        for name, payload in payloads.items():
            digest = sha256(payload).hexdigest()
            values.append(('native-read-' + name, digest, 'hia://artifacts/native-read-' + name, 'input', '{}', sha256(q.wire({'sha256': digest, 'kind': 'input', 'metadata': {}})).hexdigest()))
        result = q.store_replies(raw, [27, 27, 3], values, 0, queries=[2, 3])
        self.assertEqual((result['artifact_rows'], result['query_completions']), (2, 2))
        original_raw = q.admission.read_regular(_package_context.mapped_input(q.ROOT, 'experiments/hia_native_worker_read_recovery_v1/controls/hepta/hia_agent_store_native.py'))
        self.assertEqual(q.admission.pin(original_raw), {'bytes': 45348, 'sha256': '71b8aa6874dcbccc659de1a68a92633f3f8e335a75e30d8de12fa6dc20444f26'})
        original = ast.parse(original_raw)
        selects = next((node.value for node in original.body if isinstance(node, ast.Assign) and any((isinstance(t, ast.Name) and t.id == '_SELECTS' for t in node.targets))))
        plan = next((node for node in original.body if isinstance(node, ast.FunctionDef) and node.name == '_query_plan'))
        event = next((node for node in ast.walk(original) if isinstance(node, ast.FunctionDef) and node.name == '_reference_query_event'))
        event.decorator_list = []
        scope = {'struct': struct, '_SELECTS': ast.literal_eval(selects)}
        exec(compile(ast.Module(body=[plan, event], type_ignores=[]), 'original-artifact-query-api', 'exec'), scope)
        self.assertEqual(scope['_query_plan'](2), (5, 2, 1, 'artifacts', 63))
        self.assertEqual(scope['_query_plan'](3), (6, 3, 1, 'artifacts', 63))
        completions = []
        row_boundaries = []
        at = 0
        while at < len(raw):
            if raw[at:at + 8] == b'HIATXR01':
                at += 80
                continue
            self.assertEqual(raw[at:at + 8], b'HIAQRF01')
            words = struct.unpack_from('<8s7Q', raw, at)
            size = words[5]
            if words[1] == 4:
                completions.append((at, at + 64, size))
            if words[1] in (1, 3):
                row_boundaries.append((at, words[1]))
            at += 64 + size
        self.assertEqual(len(completions), 2)
        self.assertEqual(len(row_boundaries), 4)
        for frame, kind in row_boundaries:
            changed = bytearray(raw)
            if kind == 1:
                struct.pack_into('<Q', changed, frame + 32, 1)
            else:
                struct.pack_into('<Q', changed, frame + 40, 1)
                changed[frame + 64:frame + 64] = b'x'
            with self.subTest(row_boundary=kind, frame=frame), self.assertRaises(q.admission.SourceRefused):
                q.store_replies(bytes(changed), [27, 27, 3], values, 0, queries=[2, 3])
        for query, (frame, body, size) in zip((2, 3), completions):
            self.assertEqual(size, 416)
            self.assertEqual(struct.unpack_from('<4Q', raw, body + 384), (query, 63, 1, 1))
            self.assertEqual(scope['_reference_query_event'](4, 0, 0, raw[body:body + size], pending_id=0, pending_size=None, limit=1 << 20, rows=1, unique=True, plan=query, mask=63), (4, 1))
            for offset, value in ((384, 9), (384, 5 - query), (392, 31), (400, 0), (400, 2), (408, 0), (408, 2)):
                changed = bytearray(raw)
                struct.pack_into('<Q', changed, body + offset, value)
                with self.subTest(query=query, offset=offset, value=value), self.assertRaises(q.admission.SourceRefused):
                    q.store_replies(bytes(changed), [27, 27, 3], values, 0, queries=[2, 3])
            for changed in (raw[:frame] + raw[body + size:], raw[:body + size] + raw[frame:body + size] + raw[body + size:]):
                with self.assertRaises(q.admission.SourceRefused):
                    q.store_replies(changed, [27, 27, 3], values, 0, queries=[2, 3])
        for selected in (2, [9], [3, 2], [2], [2, 3, 2], [True, 3]):
            with self.assertRaises(q.admission.SourceRefused):
                q.store_replies(raw, [27, 27, 3], values, 0, queries=selected)

    def request(self, mode='read', case='test'):
        manifest, _ = q.load_inputs()
        tool = {'read': 'hia-agent-read-launcher', 'init': 'hia-agent-store-init', 'put': 'hia-artifact', 'get': 'hia-artifact', 'store': 'hia-agent-store'}[mode]
        return {'mode': mode, 'tool': tool, 'case': case, 'input': q.admission.pin(b''), 'digest': None, 'capsule_sha256': manifest['capsule']['sha256'], 'locations': {'state': '/private/state', 'installed': '/private/installed', 'capsule': '/private/capsule.bin'}}

    def test_installed_entry_and_closed_argv_without_python_identity(self):
        request = self.request()
        self.assertEqual(q.expected_command('/evidence/call', request), ['/private/installed/hia-agent-read-launcher', '/private/state', '/private/installed', '/private/capsule.bin', request['capsule_sha256']])
        request['tool'] = 'hia-agent-store'
        with self.assertRaises(q.admission.SourceRefused):
            q.expected_command('/x', request)
        request = self.request()
        request['capsule_sha256'] = 'f' * 64
        with self.assertRaises(q.admission.SourceRefused):
            q.expected_command('/x', request)
        request = self.request(case='capsule-mismatch')
        request['capsule_sha256'] = '0' * 64
        self.assertEqual(q.expected_command('/x', request)[-1], '0' * 64)
        request = self.request('init')
        self.assertEqual(q.expected_command('/x', request), ['/private/installed/hia-agent-store-init', '/private/state', 'store'])

    def test_request_hash_preserves_nested_names_and_unicode(self):
        operator = {'profile': q.PROFILE, 'native_identity': 'fixed'}
        args = {'nested': {'request_sha256': 'nested-value'}, 'text': '中文'}
        request, raw = q.request_body('hia_read', args, operator)
        independent = {k: v for k, v in request.items() if k != 'request_sha256'}
        expected = json.dumps(independent, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
        self.assertEqual(request['request_sha256'], sha256(expected).hexdigest())
        self.assertEqual(request['profile_sha256'], sha256(q.wire(operator)).hexdigest())
        self.assertEqual(json.loads(raw), request)

    def terminal_fixture(self):
        request, _ = q.request_body('hia_read', {}, {'profile': q.PROFILE})
        bindings = {'catalog_sha256': q.current.CATALOG['sha256'], 'backend_sha256': 'b' * 64, 'worker_sha256': 'c' * 64, 'native_helpers_sha256': 'd' * 64}
        value = {'schema': 'hia-agent-worker-report-v1', 'complete': True, 'response': {'contract_version': 'hepta.hia.agent-native.v1', 'request_id': 'request', 'status': 'completed', 'result': {'artifact': {'id': 'artifact'}, 'content': 'hello', 'encoding': 'utf8', 'next_cursor': None}}, **{k: request[k] for k in ('tool', 'request_sha256', 'profile_sha256', 'catalog_sha256')}, **bindings}
        return (value, request, bindings)

    def test_terminal_binds_all_native_domains_and_exact_request(self):
        value, request, bindings = self.terminal_fixture()
        _, response = q.terminal(q.wire(value), request, bindings)
        self.assertEqual(q.completed_content(response, {'id': 'artifact'}), (b'hello', None, 'utf8'))
        for key in ('tool', 'request_sha256', 'profile_sha256', 'catalog_sha256', 'backend_sha256', 'worker_sha256', 'native_helpers_sha256', 'complete', 'schema'):
            changed = dict(value)
            changed[key] = False if key == 'complete' else 'different'
            with self.subTest(key=key), self.assertRaises(q.admission.SourceRefused):
                q.terminal(q.wire(changed), request, bindings)
        changed = dict(value)
        changed['python_installation'] = True
        with self.assertRaises(q.admission.SourceRefused):
            q.terminal(q.wire(changed), request, bindings)

    def test_binary_page_rejects_bad_base64_or_substituted_reference(self):
        value, _, _ = self.terminal_fixture()
        response = value['response']
        response['result'].update(encoding='base64', content='AEhJQf8=')
        self.assertEqual(q.completed_content(response, {'id': 'artifact'})[0], b'\x00HIA\xff')
        with self.assertRaises(q.admission.SourceRefused):
            q.completed_content(response, {'id': 'different'})
        response['result']['content'] = 'not base64!'
        with self.assertRaises(ValueError):
            q.completed_content(response, {'id': 'artifact'})

    def test_evidence_attempts_both_streams_and_keeps_original_failure(self):
        primary = subprocess.TimeoutExpired(['native'], 3, output=b'partial-out', stderr=b'partial-err')
        attempts = []

        def failed(path, raw, *a):
            attempts.append((Path(path).name, raw))
            if Path(path).name != 'native.stderr.bin':
                raise OSError(28, 'ENOSPC')
        with patch.object(q, 'save', side_effect=failed):
            q.retain_process(Path('/private'), {'timed_out': True}, b'partial-out', b'partial-err', primary)
        self.assertEqual([name for name, _ in attempts], ['native.stdout.bin', 'native.stderr.bin', 'native-process.json'])
        self.assertIn('ENOSPC', ' '.join(primary.__notes__))
        with patch.object(q, 'save', side_effect=OSError(28, 'ENOSPC')):
            with self.assertRaises(q.admission.SourceRefused):
                q.retain_process('/private', {}, b'', b'', None)

    def test_timeout_keeps_original_partial_streams_without_reexecution(self):
        primary = subprocess.TimeoutExpired(['native'], 3, output=b'out', stderr=b'err')
        request = {'case': 'timeout', 'input': q.admission.pin(b'body')}
        kept = []
        with patch.object(q, 'load_call', return_value=(None, request, b'raw', [])), patch.object(q, 'read_file', return_value=b'body'), patch.object(q, 'forked_process', side_effect=primary) as run, patch.object(q, 'retain_process', side_effect=lambda *args: kept.append(args)):
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                q.observe_call(Path('/private'), q.admission.pin(b'raw'))
        self.assertIs(caught.exception, primary)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(kept[0][2:4], (b'out', b'err'))
        self.assertIs(kept[0][4], primary)
        self.assertTrue(kept[0][1]['timed_out'])
        self.assertFalse(kept[0][1]['completed'])

    def test_observer_uses_one_parent_admission_and_actual_native_command(self):
        request = {'case': 'source', 'input': q.admission.pin(b'body')}
        admitted = (object(), request, b'raw', ['/exact/native', 'argument'])
        kept = []

        def read(path, *_args):
            return b'body' if Path(path).name == 'input.bin' else b'raw'
        with patch.object(q, 'load_call', return_value=admitted) as load, patch.object(q, 'read_file', side_effect=read), patch.object(q, 'forked_process', return_value=subprocess.CompletedProcess(admitted[3], 0, b'out', b'')) as run, patch.object(q, 'recheck_sources') as check, patch.object(q, 'retain_process', side_effect=lambda *args: kept.append(args)):
            q.observe_call(Path('/private'), q.admission.pin(b'raw'))
        self.assertEqual(load.call_count, 1)
        self.assertEqual(run.call_count, 1)
        self.assertIs(run.call_args.args[2], admitted)
        self.assertEqual(run.call_args.args[3:5], (b'body', admitted[3]))
        check.assert_called_once_with(admitted[0])
        self.assertEqual(kept[0][1]['command'], admitted[3])
        self.assertEqual(kept[0][1]['schema'], q.SCHEMA + '.fork-process')
        self.assertEqual(kept[0][1]['process_boundary'], q.PROCESS_BOUNDARY)

    def test_inherited_call_rechecks_live_request_before_exec(self):
        admitted = (object(), {'case': 'bound'}, b'original', ['/held/native'])
        with patch.object(q, 'admit_call', return_value=admitted) as fresh, patch.object(q, 'exec_admitted_call', return_value='not executed') as execute:
            value = q.fork_exec_call('/private', {}, admitted, {'started_ns': 1, 'deadline_ns': 3000000001})
        self.assertEqual(value, 'not executed')
        fresh.assert_called_once_with('/private', {}, admitted[0])
        execute.assert_called_once_with('/private', {}, admitted, boundary={'started_ns': 1, 'deadline_ns': 3000000001})
        for changed in ((admitted[0], {'case': 'different'}, *admitted[2:]), (*admitted[:2], b'changed', admitted[3]), (*admitted[:3], ['/substituted'])):
            with patch.object(q, 'admit_call', return_value=changed), patch.object(q, 'exec_admitted_call', side_effect=AssertionError('must not exec')):
                with self.assertRaises(q.admission.SourceRefused):
                    q.fork_exec_call('/private', {}, admitted, {'started_ns': 1, 'deadline_ns': 3000000001})

    def test_inherited_preexec_keeps_full_source_check_and_closes_fd(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'held'
            path.write_bytes(b'held')
            fd = os.open(path, os.O_RDONLY)
            real_fstat = os.fstat
            from types import SimpleNamespace

            def fstat(number):
                return SimpleNamespace(st_mode=stat.S_IFIFO) if number in (0, 1, 2) else real_fstat(number)
            request = {'locations': {'installed': tmp}, 'tool': 'hia-agent-read-launcher', 'program': q.admission.pin(b'held')}
            admitted = (object(), request, b'raw', ['/held/native'])
            primary = q.admission.SourceRefused('complete source changed')
            with patch.object(q.read_set, 'acquire', return_value=fd), patch.object(q.os, 'fstat', side_effect=fstat), patch.object(q, 'recheck_sources', side_effect=primary) as check, patch.object(q, 'apply_native_limits', side_effect=AssertionError('no exec preparation')):
                with self.assertRaises(q.admission.SourceRefused) as caught:
                    q.exec_admitted_call('/private', {}, admitted, boundary={'started_ns': 1, 'deadline_ns': 3000000001})
            self.assertIs(caught.exception, primary)
            check.assert_called_once_with(admitted[0])
            with self.assertRaises(OSError):
                os.fstat(fd)

    def run_pipe_fixture(self, child, data=b'', *, streams=None):
        timing = {}
        streams = {} if streams is None else streams
        with tempfile.TemporaryDirectory() as tmp, patch.object(q, 'fork_exec_call', side_effect=child):
            result = q.forked_process(Path(tmp), {}, None, data, ['source-pipe-fixture'], timing, streams)
        return (result, timing, streams)

    def test_fork_real_pipes_full_binary_streams_and_no_inherited_extra_fd(self):
        data = bytes(range(256)) * 512
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'extra'
            path.write_bytes(b'parent-only')
            extra = os.open(path, os.O_RDONLY)
            os.set_inheritable(extra, True)
            try:

                def child(*_args):
                    if not all((stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 1, 2))):
                        os._exit(20)
                    try:
                        os.fstat(extra)
                    except OSError:
                        pass
                    else:
                        os._exit(21)
                    chunks = []
                    while True:
                        part = os.read(0, 4096)
                        if not part:
                            break
                        chunks.append(part)
                    result = b''.join(chunks)
                    if result != data:
                        os._exit(22)
                    pending = result[::-1]
                    while pending:
                        pending = pending[os.write(1, pending):]
                    os.write(2, b'complete diagnostic\x00')
                    os._exit(0)
                result, timing, streams = self.run_pipe_fixture(child, data)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, data[::-1], b'complete diagnostic\x00'))
                self.assertEqual(streams, {'stdout': result.stdout, 'stderr': result.stderr})
                self.assertTrue(timing['child_reaped'])
                self.assertEqual(timing['deadline_ns'] - timing['started_ns'], 3000000000)
                self.assertLess(timing['completed_ns'], timing['deadline_ns'])
                self.assertEqual(os.read(extra, 64), b'parent-only')
                with self.assertRaises(ChildProcessError):
                    os.waitpid(timing['child_pid'], os.WNOHANG)
            finally:
                os.close(extra)

    def test_fork_deadline_starts_before_pipe_allocation(self):
        descriptors = []
        real_pipe = os.pipe2
        clock = iter([100, 3000000100])

        def pipe(flags):
            pair = real_pipe(flags)
            descriptors.extend(pair)
            return pair
        timing = {}
        streams = {}
        with patch.object(q.time, 'monotonic_ns', side_effect=lambda: next(clock, 3000000100)), patch.object(q.os, 'pipe2', side_effect=pipe), patch.object(q.os, 'fork', side_effect=AssertionError('deadline must reject before fork')) as fork:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                q.forked_process('/private', {}, None, b'', [], timing, streams)
        self.assertEqual(caught.exception.timeout, 3)
        fork.assert_not_called()
        self.assertIsNone(timing['child_pid'])
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_fork_timeout_keeps_partial_bytes_and_reaps_original_child(self):
        timing = {}
        streams = {}

        def child(*_args):
            os.write(1, b'partial-out\x00')
            os.write(2, b'partial-err\xff')
            while True:
                signal.pause()
        with tempfile.TemporaryDirectory() as tmp, patch.object(q, 'fork_exec_call', side_effect=child):
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                q.forked_process(Path(tmp), {}, None, b'', [], timing, streams)
        self.assertEqual(caught.exception.timeout, 3)
        self.assertEqual((caught.exception.stdout, caught.exception.stderr), (b'partial-out\x00', b'partial-err\xff'))
        self.assertEqual(streams, {'stdout': b'partial-out\x00', 'stderr': b'partial-err\xff'})
        self.assertTrue(timing['child_reaped'])
        self.assertEqual(os.waitstatus_to_exitcode(timing['wait_status']), -signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitpid(timing['child_pid'], os.WNOHANG)

    def test_fork_nonzero_and_signal_exit_are_not_changed_to_success(self):
        for signalled in (False, True):

            def child(*_args):
                os.write(1, b'retained')
                if signalled:
                    os.kill(os.getpid(), signal.SIGTERM)
                os._exit(7)
            result, timing, streams = self.run_pipe_fixture(child)
            self.assertEqual(result.returncode, -signal.SIGTERM if signalled else 7)
            self.assertEqual(result.stdout, b'retained')
            self.assertTrue(timing['child_reaped'])

    def test_fork_pipe_and_fork_acquisition_failures_close_all_acquired_fds(self):
        for fail_at in ('second-pipe', 'fork'):
            descriptors = []
            real_pipe = os.pipe2
            primary = OSError(24, 'EMFILE')
            timing = {}
            streams = {}

            def pipe(flags):
                if fail_at == 'second-pipe' and descriptors:
                    raise primary
                pair = real_pipe(flags)
                descriptors.extend(pair)
                return pair
            with patch.object(q.os, 'pipe2', side_effect=pipe), patch.object(q.os, 'fork', side_effect=primary):
                with self.assertRaises(OSError) as caught:
                    q.forked_process('/private', {}, None, b'', [], timing, streams)
            self.assertIs(caught.exception, primary)
            for fd in descriptors:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_fork_output_overflow_retains_failure_bytes_and_closes_child(self):
        timing = {}
        streams = {}

        def child(*_args):
            pending = b'e' * 65537
            while pending:
                pending = pending[os.write(2, pending):]
            os._exit(0)
        with tempfile.TemporaryDirectory() as tmp, patch.object(q, 'fork_exec_call', side_effect=child):
            with self.assertRaises(q.admission.SourceRefused):
                q.forked_process(Path(tmp), {}, None, b'', [], timing, streams)
        self.assertEqual(streams['stderr'], b'e' * 65537)
        self.assertTrue(timing['child_reaped'])
        with self.assertRaises(ChildProcessError):
            os.waitpid(timing['child_pid'], os.WNOHANG)

    def test_fork_retention_failure_keeps_primary_and_still_closes_fds(self):

        class BrokenStreams(dict):

            def update(self, **_kwargs):
                raise OSError(28, 'ENOSPC')
        descriptors = []
        real_pipe = os.pipe2
        primary = OSError(11, 'EAGAIN')

        def pipe(flags):
            pair = real_pipe(flags)
            descriptors.extend(pair)
            return pair
        with patch.object(q.os, 'pipe2', side_effect=pipe), patch.object(q.os, 'fork', side_effect=primary):
            with self.assertRaises(OSError) as caught:
                q.forked_process('/private', {}, None, b'', [], {}, BrokenStreams())
        self.assertIs(caught.exception, primary)
        self.assertIn('ENOSPC', ' '.join(primary.__notes__))
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_fork_deadline_and_wait_receipt_cannot_substitute_completion(self):
        value = {'returncode': 0, 'timing': {'started_ns': 10, 'deadline_ns': 3000000010, 'parent_pid': 101, 'child_pid': 102, 'child_reaped': True, 'fork_returned_ns': 20, 'wait_status': 0, 'child_reaped_ns': 30, 'completed_ns': 40, 'observer_finished_ns': 50}}
        self.assertEqual(q.admit_fork_timing(value, {'qualification_pid': 101}), value['timing'])
        for change in (lambda t: t.update(started_ns=11), lambda t: t.update(completed_ns=t['deadline_ns']), lambda t: t.update(child_reaped=False), lambda t: t.update(child_pid=t['parent_pid']), lambda t: t.update(parent_pid=999), lambda t: t.update(wait_status=7 << 8), lambda t: t.update(child_pid=True), lambda t: t.update(observer_finished_ns=39), lambda t: t.pop('fork_returned_ns')):
            doc = json.loads(json.dumps(value))
            change(doc['timing'])
            with self.assertRaises(ValueError):
                q.admit_fork_timing(doc, {'qualification_pid': 101})

    def test_original_fd_closed_when_pipe_admission_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'held'
            path.write_bytes(b'held')
            fd = os.open(path, os.O_RDONLY)
            real = os.fstat
            request = {'locations': {'installed': tmp}, 'tool': 'hia-agent-read-launcher', 'program': q.admission.pin(b'held')}

            def status(number):
                return real(fd) if number in (0, 1, 2) else real(number)
            with patch.object(q, 'load_call', return_value=(None, request, b'', [])), patch.object(q.read_set, 'acquire', return_value=fd), patch.object(q.os, 'fstat', side_effect=status):
                with self.assertRaises(q.admission.SourceRefused):
                    q.exec_call('/private', q.admission.pin(b''))
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_existing_output_rejected_before_source_or_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            one = root / 'one'
            two = root / 'two'
            out = root / 'out'
            for p in (one, two, out):
                p.mkdir()
            with patch.object(q, 'snapshot', side_effect=AssertionError('source must not start')):
                with self.assertRaises(q.admission.SourceRefused):
                    q.build({'read_set': one, 'capsule': two}, out)

    def test_state_observation_refuses_fifo_without_opening_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.mkfifo(root / 'fifo')
            with patch.object(q.admission, 'read_regular', side_effect=AssertionError('FIFO read')):
                with self.assertRaises(q.admission.SourceRefused):
                    q.state_snapshot(root)
if __name__ == '__main__':
    unittest.main(verbosity=2)
