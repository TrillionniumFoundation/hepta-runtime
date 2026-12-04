"""Retain the exact workflow replay and exercise both other current entries."""
from pathlib import Path
import ast
import hashlib
import json

ROOT = Path('/workspace/scratch/63dc82d6d364/runtime-evidence')


def main():
    source = (ROOT / 'run_pr184_custody_target_v2.py').read_text()
    changes = [
        ('hia-pr184-custody-63dc-v2', 'hia-pr184-custody-63dc-v3'),
        ('hia-pr184-custody-input-63dc-v2.tar.xz', 'hia-pr184-custody-input-63dc-v3.tar.xz'),
        ("SOURCE = ROOT / 'source'", "SOURCE = ROOT / 'candidate'"),
        ("'bytes': 12054140, 'sha256': '28d40db13f32f4cd09e914f9366e4c8f2fe6d1951697b5ac8bb7972143140b24'",
         "'bytes': 12082004, 'sha256': '103b6f2b299b1b110f1eb7905729aa7fd51cca2bbef81496084f9aa1cc837f67'"),
        ("'bytes': 8973054, 'sha256': '77290091b909f0e15e9d52b028efef37415ce4e58398b38f57a4d116ba2de723'",
         "'bytes': 8992834, 'sha256': 'da8089e74f147891541885b452347610ed14abe56e26617695189c258791733d'"),
        ('29554', '29599'),
        ('94ecda88aad4e8b851d494a0a4f391a42379645f', '5a892108837b011fba2f8b899c65c42c8941f3ec'),
    ]
    for old, new in changes:
        assert old in source, old
        source = source.replace(old, new)
    anchor = "        report.update(status='PASS', all_original_28_controls_passed=True, original_readers_and_assertions_unchanged=True,\n"
    assert source.count(anchor) == 1
    extra = r'''
        report['exact_six_workflow_commands_completed_seconds'] = time.monotonic() - began
        report['additional_entry_processes'] = []
        save()

        def managed(label, command, timeout, cwd=SOURCE, environment=env):
            out = ROOT / (label + '.stdout'); err = ROOT / (label + '.stderr')
            start = time.monotonic()
            with out.open('xb') as stdout, err.open('xb') as stderr:
                process = subprocess.Popen(command, cwd=cwd, env=environment, stdout=stdout,
                    stderr=stderr, start_new_session=True)
                try: code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL); process.wait(); raise
                finally:
                    row = {'label': label, 'argv': command, 'returncode': process.returncode,
                           'seconds': time.monotonic() - start, 'limit_seconds': timeout,
                           'stdout': pin(out), 'stderr': pin(err)}
                    report['additional_entry_processes'].append(row); save()
            assert code == 0, (label, code, err.read_text(errors='replace'))
            print(json.dumps({'entry': label, 'status': 'PASS', 'seconds': row['seconds']}), flush=True)
            return row

        prefix = SOURCE / 'tests/hia_native/historical_public58'
        managed('current-materialize', ['/usr/bin/python3', '-I', '-B', str(prefix / 'materialize.py'),
            '--source', str(SOURCE), '--output', str(ROOT / 'historical58')], 180)
        materialized = json.loads((ROOT / 'current-materialize.stdout').read_bytes())
        assert materialized['upload_source_projection']['current_runtime_hia_images'] == 207
        assert materialized['workflow_source_boundary']['restored_paths'] == sorted([
            '.github/workflows/hia-historical-source-custody.yml', '.github/workflows/hia-public-current.yml',
            'tests/hia_native/historical_public58/materialize.py', 'tests/hia_native/test_public_routes_projection.py'])
        report['current_materialization_result'] = materialized
        report['additional_original_test_counts'] = []
        for label, path, expected in [
            ('current-public-controls', SOURCE / 'tests/hia_native/test_public_routes_projection.py', 16),
            ('original-migration', ROOT / 'historical58/tests/hia_native/test_migration_target.py', 22),
            ('original-snapshot', ROOT / 'historical58/tests/hia_native/test_evidence_snapshot.py', 5),
            ('original-pipeline', ROOT / 'historical58/tests/hia_native/test_native_pipeline.py', 64),
            ('original-batch-routing', ROOT / 'historical58/tests/hia_native/test_batch_recipe_routing.py', 8),
            ('original-shell-capture', ROOT / 'historical58/tests/hia_native/test_shell_process_spawn_capture.py', 12)]:
            managed(label, ['/usr/bin/python3', '-I', '-B', str(path)], 300)
            text = (ROOT / (label + '.stdout')).read_text() + (ROOT / (label + '.stderr')).read_text()
            assert re.findall(r'\bRan (\d+) tests?\b', text) == [str(expected)], (label, text)
            assert re.search(r'^OK\s*$', text, re.MULTILINE) and not re.search(r'\bskipped\b', text, re.I)
            report['additional_original_test_counts'].append(expected); save()

        public_steps = workflow_steps((SOURCE / '.github/workflows/hia-public-current.yml').read_bytes())
        names = ['Restore exact public207, public190 and writer175 source boundaries',
                 'Restore the complete retained public126 source without changing current inputs']
        public_steps = [s for s in public_steps if s['name'] in names]
        assert [s['name'] for s in public_steps] == names
        public_env = dict(env, GITHUB_WORKSPACE=str(ROOT), GITHUB_ENV=str(ROOT / 'public-github-env'))
        public_start = time.monotonic()
        for ordinal, step in enumerate(public_steps):
            managed('public126-source-entry-' + str(ordinal),
                ['/usr/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step['run']],
                900 - (time.monotonic() - public_start), ROOT, public_env)
        report['public126_source_entry_exact_workflow_commands'] = public_steps
        report['public126_fresh_build_requalified'] = False
        report['public126_uploaded_full_readback_requalified'] = False

        import types
        module_path = prefix / 'workflow_source_projection.py'
        raw = module_path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == '4200612d4a5c703f37f66d4aa398ac4cae653fe50909082d9d29f49d541bd75a'
        boundary = types.ModuleType('verified_current_source_boundary'); boundary.__file__ = str(module_path)
        exec(compile(raw, str(module_path), 'exec'), boundary.__dict__)
        _, _, _, reader = boundary.readers(SOURCE)
        controls = ROOT / 'boundary-negative-controls'; controls.mkdir()
        paths = [boundary.WORKFLOW, boundary.PUBLIC_WORKFLOW, boundary.MATERIALIZER, boundary.PUBLIC_TEST,
                 boundary.SELF, boundary.FIXTURE, boundary.PUBLIC_FIXTURE, boundary.MATERIALIZER_FIXTURE,
                 boundary.PUBLIC_TEST_FIXTURE]
        for name in paths:
            target = controls / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((SOURCE / name).read_bytes()); target.chmod((SOURCE / name).stat().st_mode & 0o777)
        checked = types.ModuleType('actual_negative_boundary'); checked.__file__ = str(controls / boundary.SELF)
        exec(compile(raw, checked.__file__, 'exec'), checked.__dict__)
        assert checked.replacements(controls, reader) == boundary.replacements(SOURCE, reader)
        records = []
        for name in paths:
            path = controls / name; original = path.read_bytes()
            try:
                path.write_bytes(original + b'\0')
                try: checked.replacements(controls, reader)
                except (ValueError, AssertionError) as error: records.append({'path': str(name), 'refused': repr(error)})
                else: raise AssertionError(('modified source accepted', str(name)))
            finally: path.write_bytes(original)
        unknown = controls / boundary.FIXTURE.parent / 'undeclared'
        try:
            unknown.write_bytes(b'undeclared')
            try: checked.replacements(controls, reader)
            except ValueError as error: records.append({'extra_fixture': True, 'refused': repr(error)})
            else: raise AssertionError('undeclared fixture accepted')
        finally: unknown.unlink()
        alias = controls / boundary.MATERIALIZER_FIXTURE; original = alias.read_bytes()
        held = ROOT / 'boundary-held-materializer'; held.write_bytes(original)
        try:
            alias.unlink(); alias.symlink_to(held)
            try: checked.replacements(controls, reader)
            except (ValueError, AssertionError) as error: records.append({'symlink_fixture': True, 'refused': repr(error)})
            else: raise AssertionError('redirected fixture accepted')
        finally: alias.unlink(); alias.write_bytes(original)
        assert len(records) == 11
        report['new_boundary_negative_controls'] = records
        verify(index['current_files'])
        report['complete_all_entry_terminal_read'] = 29599
        report['additional_original_controls_passed'] = 127
        save()
'''
    source = source.replace(anchor, extra + anchor)
    ast.parse(source)
    output = ROOT / 'run_pr184_custody_target_v3.py'
    with output.open('x') as stream: stream.write(source)
    raw = source.encode()
    result = {'path': str(output), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
              'original_28_workflow_commands_and_600_seconds_unchanged': True,
              'additional_original_controls': 127, 'new_boundary_negative_controls': 11,
              'public126_source_only': True}
    (ROOT / 'pr184-custody-controller-v3.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__': main()
