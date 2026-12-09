"""Freeze a publishable manifest from immutable reviewed Git source objects."""
from pathlib import Path
import hashlib
import json
import os
import subprocess

ROOT = Path('<private-path-019>')
REPO = ROOT / 'hepta-runtime'
EVIDENCE = ROOT / 'audit-evidence'
OUT = EVIDENCE / 'runtime/archive-preflight-publication'
PARENT = 'a7b23862c0ba25b399dc89c9a03e70f127215eba'
CURRENT = '9a042852ff48fb647700f5f722293edf68d71ef2'
TREE = 'd91e05352a08559cf42a45feefdf59a44b1d9f66'
PREFIX = 'docs/evidence/hia-audit-20261209/archive-control-recovery-preflight/'


def git(*args):
    return subprocess.check_output(['git', '-C', str(REPO), *args])


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def main():
    OUT.mkdir(exist_ok=True)
    assert git('rev-parse', CURRENT + '^{tree}').decode().strip() == TREE
    restored = json.loads((EVIDENCE / 'runtime/archive-controls-inputs/RESTORED_INPUTS.json').read_bytes())
    donor_rows = {row['path']: row for row in restored['new_files']}
    donor_tree = {}
    for row in git('ls-tree', '-rz', restored['donor_commit']).split(b'\0'):
        if row:
            prefix, name = row.split(b'\t', 1)
            mode, kind, oid = prefix.decode().split()
            donor_tree[name.decode()] = (mode, kind, oid)
    changes = []
    for record in git('diff', '--name-status', '-z', PARENT, CURRENT).split(b'\0')[:-1][::2]:
        assert record in (b'A', b'M')
    parts = git('diff', '--name-status', '-z', PARENT, CURRENT).split(b'\0')[:-1]
    assert len(parts) == 246 * 2
    for status, encoded_path in zip(parts[::2], parts[1::2]):
        name = encoded_path.decode()
        listed = git('ls-tree', CURRENT, '--', name)
        header, actual_name = listed.rstrip(b'\n').split(b'\t', 1)
        mode, kind, oid = header.decode().split()
        assert kind == 'blob' and actual_name == encoded_path
        raw = git('cat-file', 'blob', oid)
        row = {'path': name, 'change': status.decode(), 'mode': mode, **pin(raw),
               'immutable_local_object_repository': str(REPO), 'reuse_remote_blob': False}
        assert row['git_blob'] == oid
        if name in donor_rows:
            donor = donor_rows[name]
            assert donor_tree[donor['donor_path']] == (donor['mode'], 'blob', donor['git_blob'])
            row['original_restoration_donor'] = {
                'commit': donor['donor_commit'], 'path': donor['donor_path'],
                'git_blob': donor['git_blob'], 'mode': donor['mode']}
            if oid == donor['git_blob'] and mode == donor['mode']:
                row['reuse_remote_blob'] = True
                row['remote_blob_authority'] = row['original_restoration_donor']
        changes.append(row)
    assert sum(row['change'] == 'A' for row in changes) == 239
    assert sum(row['change'] == 'M' for row in changes) == 7
    assert sum(row['reuse_remote_blob'] for row in changes) == 238
    assert sum(not row['reuse_remote_blob'] for row in changes) == 8

    selected = [
        ('runtime/archive-preflight-publication-README.md', 'README.md'),
        ('runtime/archive-controls-inputs/LOCAL_CANDIDATE.json', 'restoration/LOCAL_CANDIDATE.json'),
        ('runtime/archive-controls-inputs/RESTORED_INPUTS.json', 'restoration/RESTORED_INPUTS.json'),
        ('runtime/archive-controls-inputs/STATIC_DEPENDENCY_CANDIDATE.json', 'restoration/STATIC_DEPENDENCY_CANDIDATE.json'),
        ('runtime/archive-controls-inputs/MODULE_INITIALIZER_CALLS.json', 'restoration/MODULE_INITIALIZER_CALLS.json'),
        ('runtime/archive-controls-inputs/IMPORT_PROBES.json', 'restoration/IMPORT_PROBES.json'),
        ('runtime/archive-controls-inputs/nine-suite-original-source.json', 'restoration/nine-suite-original-source.json'),
        ('runtime/archive-controls-inputs/CLOSURE_SCOPE.json', 'restoration/CLOSURE_SCOPE.json'),
        ('runtime/archive-controls-inputs/DIAGNOSTIC_RESULT.json', 'restoration/DIAGNOSTIC_RESULT.json'),
        ('runtime/archive-controls-inputs/BUDGET_RUNNER_RELATION.json', 'restoration/BUDGET_RUNNER_RELATION.json'),
        ('runtime/metadata-preflight/SOURCE_CANDIDATE.json', 'preflight/SOURCE_CANDIDATE.json'),
        ('runtime/metadata-preflight/ASSERTION_GATES.json', 'preflight/ASSERTION_GATES.json'),
        ('runtime/metadata-preflight/REGENERATION.json', 'preflight/REGENERATION.json'),
        ('runtime/metadata-preflight/EQUIVALENCE.json', 'preflight/EQUIVALENCE.json'),
        ('runtime/metadata-preflight/source-capture.log', 'preflight/source-capture.log'),
        ('runtime/metadata-preflight/current.log', 'preflight/current.log'),
        ('runtime/metadata-preflight/original-prepare-assertions.log', 'preflight/original-prepare-assertions.log'),
        ('runtime/metadata-preflight/DESKTOP_CAPTURE_UNKNOWN.json', 'preflight/DESKTOP_CAPTURE_UNKNOWN.json'),
        ('runtime/metadata-preflight/DESKTOP_CAPTURE_RETIREMENT.json', 'preflight/DESKTOP_CAPTURE_RETIREMENT.json'),
        ('runtime/metadata-preflight/DESKTOP_RECOVERY_CAPTURE.json', 'preflight/DESKTOP_RECOVERY_CAPTURE.json'),
        ('runtime/transport-invocation-fixture/SOURCE_CANDIDATE.json', 'invocation/SOURCE_CANDIDATE.json'),
        ('runtime/transport-invocation-fixture/SOURCE_MANIFEST.json', 'invocation/SOURCE_MANIFEST.json'),
        ('runtime/transport-invocation-fixture/RELATION.json', 'invocation/RELATION.json'),
        ('runtime/transport-invocation-fixture/actual-source-assertions.log', 'invocation/actual-source-assertions.log'),
        ('runtime/transport-invocation-fixture/observer-namespace-no-tests.log', 'invocation/observer-namespace-no-tests.log'),
        ('runtime/transport-invocation-fixture/BUDGET_RUNNER_RELATION.json', 'invocation/BUDGET_RUNNER_RELATION.json'),
        ('runtime/main-relation-capture/BEFORE.json', 'open-main-capture/BEFORE.json'),
        ('verifier/runtime-archive-input-closure-review.json', 'review/runtime-archive-input-closure-review.json'),
        ('verifier/runtime-archive-batch-authority-review.json', 'review/runtime-archive-batch-authority-review.json'),
        ('verifier/runtime-archive-batch-SOURCE.json', 'review/runtime-archive-batch-SOURCE.json'),
        ('verifier/runtime-metadata-preflight-review.json', 'review/runtime-metadata-preflight-review.json'),
    ]
    review = EVIDENCE / 'verifier/runtime-transport-invocation-fixture-review.json'
    if review.exists():
        selected.append((str(review.relative_to(EVIDENCE)), 'review/' + review.name))
    for folder, destination in [('archive-controls-inputs', 'restoration'), ('transport-invocation-fixture', 'invocation')]:
        directory = EVIDENCE / 'runtime' / folder / 'desktop-original-300s'
        files = sorted(path for path in directory.iterdir() if path.is_file())
        assert len(files) == 17
        selected.extend((str(path.relative_to(EVIDENCE)), destination + '/desktop-original-300s/' + path.name) for path in files)
    for path in sorted((EVIDENCE / 'runtime/archive-controls-inputs').glob('import-*.std*')):
        selected.append((str(path.relative_to(EVIDENCE)), 'restoration/imports/' + path.name))
    scripts = [
        'collect_archive_control_dependencies.py', 'restore_inherited_archive_inputs.py',
        'probe_archive_control_imports.py', 'regenerate_source_metadata_preflight.py',
        'run_source_metadata_preflight_gates.py', 'run_inherited_archive_controls_239_budget.py',
        'run_inherited_archive_controls_9a042_budget.py', 'run_archive_remaining_assertions_diagnostic.py',
        'capture_metadata_preflight_desktop_recovery.py', 'capture_invocation_fixture_desktop.py',
        'reproduce_main_relation_capture_fifo.py', 'build_archive_preflight_publication.py']
    selected.extend(('runtime/' + name, 'scripts/' + name) for name in scripts)
    for name in ('review_runtime_archive_input_closure.py', 'review_runtime_metadata_preflight.py'):
        selected.append(('verifier/' + name, 'review/' + name))
    evidence = []
    for source, destination in selected:
        path = EVIDENCE / source
        raw = path.read_bytes()
        evidence.append({'path': PREFIX + destination, 'source_path': str(path), 'mode': '100644', **pin(raw)})
    assert len({row['path'] for row in evidence}) == len(evidence)
    history = [json.loads((EVIDENCE / relative).read_bytes()) for relative in (
        'runtime/archive-controls-inputs/LOCAL_CANDIDATE.json',
        'runtime/metadata-preflight/SOURCE_CANDIDATE.json',
        'runtime/transport-invocation-fixture/SOURCE_CANDIDATE.json')]
    manifest = {'schema': 'hepta.runtime.archive-preflight-publication.v1',
        'publication_parent': PARENT, 'publication_parent_tree': git('rev-parse', PARENT + '^{tree}').decode().strip(),
        'reviewed_source_commit': CURRENT, 'reviewed_source_tree': TREE,
        'source_history': [{key: item[key] for key in ('commit', 'tree', 'parent_commit', 'parent_tree', 'raw_commit_base64', 'raw_commit_bytes', 'raw_commit_sha256')} for item in history],
        'source_entries': changes, 'evidence_entries': evidence,
        'source_changed_paths': len(changes), 'source_remote_reusable_blobs': 238,
        'source_new_blobs': 8, 'evidence_files': len(evidence),
        'evidence_bytes': sum(row['bytes'] for row in evidence),
        'evidence_outside_hia_source_domain': True,
        'original_inherited_whole_300_seconds_qualified': False,
        'current_product_qualified': False, 'installed_mcp_qualified': False,
        'main_reader_chain_fixed_at_this_source_revision': False,
        'published_to_remote': False}
    target = OUT / 'PUBLICATION_MANIFEST.json'
    target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'path': str(target), **pin(target.read_bytes()),
        'source_paths': len(changes), 'new_source_blobs': 8,
        'evidence_files': len(evidence), 'evidence_bytes': manifest['evidence_bytes']}))


if __name__ == '__main__':
    main()
