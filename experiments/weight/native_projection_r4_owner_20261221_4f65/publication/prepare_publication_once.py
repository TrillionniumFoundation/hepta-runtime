"""Hash and stream completed evidence; never import or run scientific workers."""
from pathlib import Path
import hashlib
import json
import os
import stat
import time
import zipfile

ROOT = Path('/workspace/scratch/4f65de059a71')
OUT = ROOT / 'native_projection_r4_owner_deliverables'
SCI = ROOT / 'native_projection_r4_owner_preparation'


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode()


def save(name, obj):
    data = encode(obj)
    with (OUT / name).open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def pin(path):
    return {'path': str(path.relative_to(ROOT)), 'bytes': path.stat().st_size,
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}


def main():
    start_cpu, start_wall = time.process_time(), time.monotonic()
    save('PUBLICATION_CLAIM.json', {'key': 'wsp4f65-e6-owner-completed-publication-v1',
                                  'only_completed_evidence': True, 'new_scientific_calls': 0})
    actual_parent = json.loads((SCI / 'actual_received/extracted/execution_v1/LAUNCH_RESULT.json').read_text())
    actual = json.loads((SCI / 'actual_received/extracted/execution_v1/worker/RESULT.json').read_text())
    host_parent = json.loads((SCI / 'host_received/host_execution_v1/LAUNCH_RESULT.json').read_text())
    host = json.loads((SCI / 'host_received/host_execution_v1/worker/RESULT.json').read_text())
    if not (actual_parent['passed'] and actual['passed'] and host_parent['passed'] and host['passed']):
        raise ValueError('completed stored results required')
    save('SCALAR_SUMMARY.json', {
        'schema': 'hepta.e6-existing-owner.publication-scalar.v1',
        'functional_status': actual['status'], 'quality_admitted': False,
        'production_eligible': False, 'owner_internal_atomic_NDU_transaction': False,
        'actual_execution_key': actual['execution_key'], 'host_execution_key': host['execution_key'],
        'counts': actual['counts'], 'scope': actual['scope'], 'transaction': actual['transaction'],
        'actual_CPU_seconds': {'parent_wait4': actual_parent['wait4_cpu_seconds'],
                              'parent_after_claim': actual_parent['parent_CPU_seconds_after_claim'],
                              'worker_and_MCP_already_in_wait4': True,
                              'preclaim_parent_not_measured': True},
        'actual_wall_seconds': actual_parent['wall_seconds'],
        'host_synthetic_native_calls': host['counts']['native_returned'],
        'host_wait4_CPU_seconds': host_parent['wait4_cpu_seconds'],
        'host_parent_own_CPU_not_measured': True,
        'actual_postreview_all_versions_CPU_seconds': .470415731,
        'host_postreview_success_CPU_seconds': .032647432,
        'historical_source_protection_failures_retained': 2,
        'historical_cached_full177_rejection_unchanged': True,
        'new_model_or_quality_calls': 0,
        'raw_runtime_binary_not_in_archive': {'bytes': 122730080,
            'sha256': '84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec',
            'source_commit': '482d393f9ff737e76080cdcb25a6629f0852a3ce',
            'host': 'desktop',
            'path': '/home/qian-qi/.local/state/hepta-research/wsp4f65-runtime-repair-20261221-v2/frozen-built-binary-v1/hepta-runtime-all-features'},
        'B49_appendix_is_later_addendum_not_revision': True})
    terminal = {'state': 'COMPLETE_ACTUAL4_AND_HOST6_INDEPENDENT_POSTERIOR_PASS',
        'prior_STATUS_CURRENT_is_preexecution_historical_record': True,
        'actual_native_calls': 4, 'host_synthetic_native_calls': 6,
        'actual_MCP_requests': 6, 'new_parameter_candidates': 0, 'new_quality_evaluations': 0,
        'quality_admitted': False, 'whole_R3_restored': True,
        'actual_result': pin(SCI / 'actual_received/extracted/execution_v1/worker/RESULT.json'),
        'independent_posterior': pin(ROOT / 'pocket4_audit/native_owner_actual4_review/postexecution/independent_posterior_v2/INDEPENDENT_EXECUTION_REVIEW.json')}
    save('STATUS_TERMINAL.json', terminal)
    roots = ['native_projection_r4_owner_preparation',
             'pocket4_audit/native_owner_actual4_review',
             'pocket4_audit/native_owner_host_review',
             'neuron_audit/actual4_aux_review',
             'neuron_audit/cached_e6_quality_binding_aux',
             'owner_inputs/native_owner_actual4_root_review',
             'pocket4_audit/b49_four_case_review']
    files = []
    for name in roots:
        for path in sorted((ROOT / name).rglob('*')):
            if '__pycache__' in path.parts or path.is_dir():
                continue
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ValueError('regular original files only: ' + str(path))
            files.append(path)
    for path in sorted(OUT.iterdir()):
        if path.is_file() and path.suffix in ('.py', '.md', '.json'):
            files.append(path)
    for name in ('LOCAL_COMPLETED_ARCHIVE_RELEASE_INTENT.json', 'LOCAL_COMPLETED_ARCHIVE_RELEASE_RECEIPT_V2.json'):
        path = ROOT / 'b49_value_deliverables' / name
        if path.exists():
            files.append(path)
    files = sorted(set(files))
    manifest = [pin(path) for path in files]
    total = sum(row['bytes'] for row in manifest)
    free = os.statvfs(OUT).f_bavail * os.statvfs(OUT).f_frsize
    if free < 2 * total + 32 * 1024 * 1024:
        raise RuntimeError(f'publication disk margin: free={free}, input={total}')
    name = 'Hepta_E6_Native_Projection_R4_Owner_Complete_Evidence_20261221_4f65.private.zip'
    plan = {'schema': 'hepta.e6-owner.private-retention-plan.v1', 'roots': roots,
        'input_files': len(manifest), 'input_bytes': total, 'free_before_bytes': free,
        'archive_name': name, 'runtime_binary_excluded_with_pin': True,
        'no_scientific_execution': True, 'large_external_tool_closure_not_duplicated': True,
        'later_B49_H49_appendix_preserves_old_publication': True}
    save('PRIVATE_BUNDLE_PLAN.json', plan)
    save('PRIVATE_BUNDLE_MANIFEST.json', {'files': manifest})
    with (OUT / name).open('xb') as raw:
        with zipfile.ZipFile(raw, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for path, row in zip(files, manifest):
                archive.write(path, row['path'])
            archive.writestr('PACKAGE_MANIFEST.json', encode({'files': manifest}))
            archive.writestr('PACKAGE_SCOPE.json', encode(plan))
        raw.flush()
        os.fsync(raw.fileno())
    with zipfile.ZipFile(OUT / name) as archive:
        if len(archive.infolist()) != len(manifest) + 2:
            raise ValueError('archive count')
        for path, row in zip(files, manifest):
            data = archive.read(row['path'])
            if len(data) != row['bytes'] or hashlib.sha256(data).hexdigest() != row['sha256']:
                raise ValueError('archive exact readback: ' + row['path'])
            if pin(path) != row:
                raise ValueError('source changed: ' + row['path'])
    result = {'archive': pin(OUT / name), 'original_files': len(manifest), 'archive_members': len(manifest)+2,
              'original_bytes': total, 'all_members_read_back_and_sources_unchanged': True,
              'CPU_seconds': time.process_time()-start_cpu, 'wall_seconds': time.monotonic()-start_wall,
              'new_native_or_model_or_scientific_calls': 0}
    save('PRIVATE_BUNDLE_RESULT.json', result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
