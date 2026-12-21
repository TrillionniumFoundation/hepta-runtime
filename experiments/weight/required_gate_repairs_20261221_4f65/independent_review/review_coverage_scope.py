"""Append-only correction of intended selectors versus executed coverage."""
import ast
import hashlib
import json
import re
from pathlib import Path

BASE=Path('/workspace/scratch/4f65de059a71')
REPO=BASE/'runtime-wsp'
OUT=Path(__file__).resolve().parent
EXP=REPO/'experiments/weight/required_gate_repairs_20261221_4f65'


def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def main():
    original=OUT/'SEVEN_FILE_SUPPLEMENTARY_REVIEW.json'
    old=original.read_bytes()
    assert pin(old)==dict(bytes=12064,sha256='da8590fa7e670c263e81f7d6233cf4b8a4b30c229dcf0be12dc0966f643d45ef')
    result=OUT/'EXECUTION_COVERAGE_CORRECTION_PENDING_SUPPLEMENT.json'
    assert not result.exists()
    snapshot=OUT/'coverage_scope_snapshot'
    snapshot.mkdir()
    files={
       'rea_model.rs':REPO/'src/mcp/rea_model.rs',
       'rea_model_tests.rs':REPO/'src/mcp/rea_model_tests.rs',
       'weight_artifact_evaluation_tests.rs':REPO/'src/mcp/weight_artifact_evaluation_tests.rs',
       'original_targeted_driver.py':EXP/'run_targeted_repair_validation.py',
       'supplement_driver.py':EXP/'run_descriptor_and_mcp_supplement.py'}
    pins={}
    for name,path in files.items():
        raw=path.read_bytes();pins[name]=dict(path=str(path),**pin(raw))
        (snapshot/name).write_bytes(raw)
    module=(snapshot/'rea_model.rs').read_text()
    assert '#[path = "rea_model_tests.rs"]\nmod rea_model_tests;' in module
    testsource=(snapshot/'rea_model_tests.rs').read_text()
    expected={
       'header_only_and_streaming_full_hash_are_distinct_for_large_real_file',
       'read_requires_fresh_descriptor_header_and_optional_full_content_identity',
       'descriptor_policy_rejects_symlinks_and_outside_roots_for_model_reads',
       'public_continuation_contract_rejects_unbound_pages_before_runtime_access',
       'response_limit_refuses_oversized_metadata_without_transport_truncation',
       'prefix_hash_future_keeps_its_io_buffer_off_the_stack'}
    declared=set(re.findall(r'^(?:async )?fn (\w+)\(',testsource,re.M))
    assert expected<=declared and len(expected)==6
    olddriver=(snapshot/'original_targeted_driver.py').read_text()
    assert "'mcp::rea_model::tests::'" in olddriver
    assert "'mcp::weight_artifact::cohort::saved_head::evaluation::'" in olddriver
    archived=(snapshot/'weight_artifact_evaluation_tests.rs').read_text()
    assert '#[ignore = "requires pinned private archived owner evidence and explicit receipt path"]' in archived
    assert 'HEPTA_OWNER_EVIDENCE_ROOT' in archived and 'HEPTA_OWNER_READBACK_RECEIPT' in archived
    supplement=(snapshot/'supplement_driver.py').read_text();ast.parse(supplement)
    assert "FILTER = 'test(mcp::rea_model::rea_model_tests::)'" in supplement
    assert all("'"+name+"'" in supplement for name in expected)
    assert "if set(selected) != EXPECTED or any(x['ignored'] for x in selected.values()):" in supplement
    assert "raise ValueError('ambiguous selected test identity')" in supplement
    assert "['--test-threads', '1', '--retries', '0', '--no-fail-fast']" in supplement
    record=dict(schema='hepta.independent.runtime-coverage-correction.v1',
      status='SOURCE_COVERAGE_CORRECTION_RECORDED_SUPPLEMENT_RESULTS_PENDING',
      original_static_review_unchanged=pin(old),source_and_driver_pins=pins,
      correction=dict(
        original_field='checks.driver_filters_new_evaluation_module_and_affected_model_guard_journal_codec_gzip_tests',
        original_field_is_not_evidence_of_execution_coverage=True,
        wrong_selector='mcp::rea_model::tests::',actual_module='mcp::rea_model::rea_model_tests::',
        missed_model_test_names=sorted(expected),
        evaluation_selector_was_correct=True,
        evaluation_archived_test_ignored=True,
        ignored_reason='requires pinned private archived owner evidence and explicit receipt path',
        ignored_test_name='actual_archived_owner_complete_projection_readback_ef9a',
        required_environment=['HEPTA_OWNER_EVIDENCE_ROOT','HEPTA_OWNER_READBACK_RECEIPT']),
      original_run_information=dict(source='root coordination message, not independent captured-log review yet',
        all_features_reported_passed=30,no_default_features_reported_passed=30,
        full_affected_module_coverage_claimed=False),
      supplemental_plan=dict(source_only_review_passed=True,explicit_test_names_each_feature=6,
        feature_modes=['--all-features','--no-default-features'],
        nextest_list_exact_set_and_not_ignored_checks=True,
        test_threads=1,retries=0,previous_30_tests_replayed=False,
        archived_ignored_test_enabled=False,
        separate_production_MCP_expected_requests=5,
        new_binary_sha256='84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec',
        actual_execution_results_independently_reviewed=False),
      no_original_static_review_rewritten=True,
      reviewer_builds=0,reviewer_Rust_tests=0,reviewer_MCP_calls=0,reviewer_model_calls=0)
    encoded=(json.dumps(record,indent=2,sort_keys=True)+'\n').encode()
    with result.open('xb') as handle:handle.write(encoded)
    assert original.read_bytes()==old
    print(json.dumps(dict(path=str(result),**pin(encoded))))


if __name__=='__main__':main()
