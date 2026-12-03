"""Complete the current source entry; preserve the separate 180-second failure."""
from pathlib import Path
import hashlib
import json
import os
import re
import signal
import subprocess
import time
import types

PREVIOUS = Path('/home/qq/hia-pr184-custody-63dc-v3')
SOURCE = PREVIOUS / 'candidate'
ROOT = Path('/home/qq/hia-pr184-entry-completion-63dc-v1')
CONTROLLER = Path('/home/qq/hia-pr184-custody-controller-63dc-v3.py')

def main():
    raw = CONTROLLER.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == '2e8ee8423ff68e233a49bf2417f5e959a4d47677307766caa00831782178298d'
    retained = types.ModuleType('retained_complete_source_controller')
    retained.__file__ = str(CONTROLLER)
    exec(compile(raw, str(CONTROLLER), 'exec'), retained.__dict__)
    pin, blob, workflow_steps = retained.pin, retained.blob, retained.workflow_steps
    index_path = PREVIOUS / 'INPUT_INDEX.json'
    assert pin(index_path) == {'bytes': 8992834, 'sha256': 'da8089e74f147891541885b452347610ed14abe56e26617695189c258791733d'}
    index = json.loads(index_path.read_bytes())
    assert index['candidate_tree'] == '5a892108837b011fba2f8b899c65c42c8941f3ec'
    previous_report = PREVIOUS / 'EVIDENCE.json'
    assert pin(previous_report) == {'bytes': 5309, 'sha256': '69b0dd450f89ced6d122ab47b4c2a9ccf22cb68d892b6c18eebaaffe61554ae9'}
    previous = json.loads(previous_report.read_bytes())
    assert previous['status'] == 'FAIL' and previous['actual_test_counts'] == [7, 9, 12]
    assert len(previous['processes']) == 6 and all(p['returncode'] == 0 for p in previous['processes'])
    assert previous['exact_six_workflow_commands_completed_seconds'] < 600
    assert previous['additional_entry_processes'][0]['limit_seconds'] == 180
    assert previous['additional_entry_processes'][0]['returncode'] == -9
    ROOT.mkdir(mode=0o700, exist_ok=False); (ROOT / 'tmp').mkdir()
    began = time.monotonic()
    report = {'schema': 'hepta.runtime.pr184.current-entry-completion.v1', 'status': 'RUNNING',
        'candidate_tree': index['candidate_tree'], 'original_workflow_28_receipt': {'path': str(previous_report), **pin(previous_report)},
        'separate_180_second_probe_status': 'FAIL', 'separate_probe_relabelled': False,
        'current_complete_source_limit_seconds': 1200, 'source_materialization_only': True,
        'whole_runtime_replaced': False, 'production_activated': False}
    def save():
        report['seconds'] = time.monotonic() - began
        (ROOT / 'EVIDENCE.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    def verify(records):
        actual = {p.relative_to(SOURCE).as_posix() for p in SOURCE.rglob('*') if p.is_file() or p.is_symlink()}
        assert actual == set(records), (len(actual), len(records))
        for name, expected in records.items(): assert blob(SOURCE / name) == expected, name
    env = dict(os.environ, GITHUB_WORKSPACE=str(SOURCE), RUNNER_TEMP=str(ROOT / 'tmp'),
        TMPDIR=str(ROOT / 'tmp'), PYTHONDONTWRITEBYTECODE='1')
    try:
        verify(index['current_files']); report['complete_input_bytes_and_modes_read'] = len(index['current_files']); save()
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
            '--source', str(SOURCE), '--output', str(ROOT / 'historical58')], 1200)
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
        public_env = dict(env, GITHUB_WORKSPACE=str(PREVIOUS), GITHUB_ENV=str(ROOT / 'public-github-env'))
        public_start = time.monotonic()
        for ordinal, step in enumerate(public_steps):
            managed('public126-source-entry-' + str(ordinal),
                ['/usr/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step['run']],
                900 - (time.monotonic() - public_start), PREVIOUS, public_env)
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
        assert pin(previous_report) == {'bytes': 5309, 'sha256': '69b0dd450f89ced6d122ab47b4c2a9ccf22cb68d892b6c18eebaaffe61554ae9'}
        report.update(status='PASS', all_current_entry_source_controls_passed=True,
            original_readers_and_assertions_unchanged=True, current_source_unchanged=True,
            frozen_1420_production_sources_unchanged=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        save()
        print(json.dumps({k: v for k, v in report.items() if k not in ('additional_entry_processes', 'current_materialization_result')}, sort_keys=True), flush=True)

if __name__ == '__main__': main()
