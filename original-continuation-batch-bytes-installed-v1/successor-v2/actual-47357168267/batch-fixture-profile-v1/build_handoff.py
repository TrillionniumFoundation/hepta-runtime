"""Describe the exact source/profile successor without publishing a native gate."""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).absolute().parent
PRODUCTS = (
    '.github/scripts/hia_native_batch_fixture_copy_profile.py',
    '.github/scripts/hia_native_observer_pipeline.py',
    '.github/scripts/hia_native_collector_workflow.py',
    '.github/scripts/hia_current_native_ci.py',
    '.github/workflows/hia-current-native-original-runtime.yml',
    '.github/workflows/hia-current-native-original-shard.yml',
    '.github/workflows/hia-current-native-integration.yml',
    'tests/hia_native/test_batch_edit_params_original_evidence.py',
    'tests/hia_native/test_batch_diff_original_evidence.py',
)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(name):
    return json.loads((ROOT/name).read_bytes())


def source(path):
    raw = path.read_bytes()
    return {**pin(raw), 'text': raw.decode()}


def main():
    source_successor = read('source-successor.json')
    workflow = read('workflow-exact-successor.json')
    report = read('actual-source-controls-v1/report.json')
    assert report['status'] == 'PASS_SOURCE_CONTROLS' and report['expected_tests'] == 33
    assert report['source_before_after_equal'] and report['observed_echild']
    assert report['owned_process_group_absent'] and report['returncode'] == 0 and not report['timed_out']
    changed = {}
    for name in PRODUCTS:
        previous = ROOT/'before'/name
        changed[name] = {'before': source(previous) if previous.exists() else None,
                         'after': source(ROOT/'after'/name)}
    files = read('publication-manifest.json')['files']
    value = {
      'schema': 'hepta.runtime.batch-fixture-copy.execution-profile-handoff.v1',
      'status': 'SOURCE_CANDIDATE_WITH_33_ACTUAL_CONTROLS',
      'repository_full_name': 'TrillionniumFoundation/hepta-runtime',
      'normal_dispatcher_base': {'git_blob': '076ddd544a7150ad6f8ae988fbea7217c5e239c0',
           'bytes': 33863, 'public_original_context_retained': True},
      'source_role': 'acceptance pipeline and physical evidence fixture; no Rust MCP routing change',
      'products': changed,
      'private_source_successor': source_successor,
      'dispatcher_successor': read('dispatcher-exact-successor.json'),
      'workflow_successor': workflow,
      'selected_full_sources': {str(p.relative_to(ROOT/'selected-source')): source(p)
                               for p in sorted((ROOT/'selected-source').rglob('*')) if p.is_file()},
      'actual_source_controls': report,
      'actual_source_controls_report': pin((ROOT/'actual-source-controls-v1/report.json').read_bytes()),
      'source_control_test': source(ROOT/'test_batch_fixture_profile.py'),
      'complete_file_index': files,
      'earlier_source_copy_independent_review': {
           'reader_git': 'cab99d8591db74de235291c2a19c417aa288a8c5',
           'report_git': 'a3007914d711b8e84d2300c89379b0614615a285'},
      'normal_source_integration': {
        'final_r9_source_tuple': None, 'actual_r9_original_195': None,
        'update_existing_product_rows': [n for n in PRODUCTS if n not in (
             '.github/scripts/hia_native_batch_fixture_copy_profile.py',
             'tests/hia_native/test_batch_edit_params_original_evidence.py',
             'tests/hia_native/test_batch_diff_original_evidence.py')],
        'new_relation_rows_with_original_native_preimages': [
             'tests/hia_native/test_batch_edit_params_original_evidence.py',
             'tests/hia_native/test_batch_diff_original_evidence.py'],
        'new_relation_rows_absent_native': ['.github/scripts/hia_native_batch_fixture_copy_profile.py'],
        'prepare_functional_layer_required': False,
        'prepare_full_base_pin': workflow['prepare_whole_source_unchanged'],
        'prepare_owner_eight_methods_unchanged': True,
        'existing_reader_identity_and_relation_derivation_still_required': True,
        'normalizer_native_491_map_or_nine_historical_workflows_changed': False,
        'current_wrappers_fully_inverse_to_original_base': True,
        'final_counts_must_be_derived_from_actual_product_tree': True,
        'public_original_binding_whole_pipeline_export_admit_ownership_unmodified': True,
        'continuation_hooks_or_cross_invocation_adapters_imported': False,
      },
      'explicit_lifecycle': {
        'prepare': 'flag binds original modules; produces no private fixture or output change',
        'nonbatch_shards': 'flag binds original modules; no batch fixture use or private files allowed',
        'batch': 'original source/native admission first; two actual private scripts with explicit original ROOT and original 180-second test owners; seven retained sources/receipt exported by original export',
        'collect': 'original eight shard admissions and original full collectors run; private seven members reopened, exact per-group receipt/file/seal/report bindings checked with no test execution',
        'failure': 'original first exception retained; additional ownership refusal becomes an unbound BaseException.add_note; only owned aliases restored',
      },
      'qualification': {
        'new_original_batch_gate_executed': False, 'new_original_batch_gate_passed': False,
        'root_24_8_64_on_combined_successor_executed': False,
        'new_original_195_executed': False,
        'historical_actual_changed_source_stat_field_known': False,
        'separate_physical_source_copy_causality_proved': True,
        'all_original_EvidenceTests_and_WORKER_bytes_unchanged': True,
        'per_suite_groups': 2, 'per_suite_refusals': 12, 'per_suite_relocations': 2,
        'per_suite_timeout_seconds': 180, 'original_workflow_budgets_unchanged': True,
        'old_failure_relabelled': False, 'old_receipt_or_original_source_pin_map_rewritten': False,
        'future_r9_or_new_hepta_qualification_transferred': False,
      },
    }
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    (ROOT/'handoff.json').write_bytes(raw)
    print(json.dumps(pin(raw),sort_keys=True))


if __name__ == '__main__':
    main()
