from pathlib import Path
import base64
import hashlib
import json

P=Path(__file__).parent
def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def read(name):return json.loads((P/name).read_bytes())
def file_pin(name):return pin((P/name).read_bytes())
def main():
    expected=read('r8v6-expected-whole-source.json')
    original=read('r8v6-complete-product-source-handoff.json')
    report=read('r8v6-report.json')
    readback=read('r8v6-independent-artifact-readback.json')
    final=read('r8v6-final-commit.json')
    assert final['tree']['sha']==expected['prepared']['tree']
    assert [x['sha']for x in final['parents']]==[original['base_final'],original['product']['commit']]
    assert report['status']=='PASS' and report['tests_passed']==195
    assert report['input']['current_tuple']==original['current_tuple']
    index=read('r8v6-derived/.github/scripts/hia_runtime_fusion_source_relation.json')
    assert len(index['pages'])==2 and all(x['bytes']<=1048576 for x in index['pages'])
    compressed=(P/'r8v6-complete-expected-source-inventory.json.gz').read_bytes()
    assert pin(compressed)=={k:expected['expected_inventory_gzip'][k]for k in pin(compressed)}
    carrier=dict(schema='hepta.runtime.expected-source-inventory-gzip-carrier.v1',
                 scope='Expected complete Git tree, not physical whole source or native qualification',
                 final_runtime=dict(commit=final['sha'],tree=final['tree']['sha']),
                 prepared_tree=expected['prepared'],gzip=pin(compressed),
                 decoded_bytes=expected['expected_inventory_gzip']['decoded_bytes'],
                 payload_base64=base64.b64encode(compressed).decode())
    carrier_raw=(json.dumps(carrier,sort_keys=True,separators=(',',':'))+'\n').encode()
    (P/'r8v6-whole-inventory-carrier.json').write_bytes(carrier_raw)
    prior=read('r8v5-source-ready-handoff.json')
    old_composition=dict(prior['separate_physical_composition_controls'])
    old_composition['actual_prior_component_reader_git']=old_composition.pop('exact_same_reader_git_as_the_195_run')
    terminal_line=next(line for line in (P/'r8v6-original-job.log').read_text().splitlines() if 'HIA_RELATION_TERMINAL ' in line)
    terminal=json.loads(terminal_line.split('HIA_RELATION_TERMINAL ',1)[1])
    assert terminal['status']=='PASS' and terminal['tests_passed']==195 and terminal['seconds']<300
    files=[{'path':r['path'],**{k:None if r[k] is None else {n:v for n,v in r[k].items()if n!='text'}for k in ('before','after')}}for r in original['files']]
    source_controls=dict(run=47235301301,job=144712708636,
        observer_head='ed5dff1fec198eca4659fd16ccedf28bd3d03ac2',observer_tree='f735bd61b9166bbd742f9ec6ae268663e903d673',
        tests=195,groups=report['groups'],body_seconds=report['seconds'],module_seconds=60,outer_seconds=300,
        full_source_files=152,sparse_source_files=144,
        complete_snapshot_before_after_equal=report['full_source_before']==report['full_source_after'] and report['sparse_source_before']==report['sparse_source_after'],
        snapshot_fields=list(next(iter(report['full_source_before'].values()))),
        packet=file_pin('r8v6-complete-packet.json'),report=file_pin('r8v6-report.json'),
        independent_readback=file_pin('r8v6-independent-artifact-readback.json'),
        reader=file_pin('read_r8v6_relation_artifact.py'),artifact=readback['artifact'],whole_zip=readback['archive'],
        zip_members=len(readback['members']),decoded_bytes=readback['decoded_bytes'],
        original_terminal=terminal,
        complete_original_job_log_carrier=file_pin('r8v6-original-job-log-carrier.json'))
    result=dict(schema='hepta.runtime.r8-u16-final-frozen-source-handoff.v6',
        status='ORIGINAL_195_SOURCE_CONTROLS_PASS_FINAL_RUNTIME_CREATED_REF_NOT_YET_PUBLISHED',
        repository='TrillionniumFoundation/hepta-runtime',
        final_runtime=dict(commit=final['sha'],tree=final['tree']['sha'],parents=[x['sha']for x in final['parents']],ref_published=False),
        source_product=original['product'],tuple=original['current_tuple'],
        root_delivery_readback_blob='0442eb42a5893a153ffb618978896633e8aceb18',
        tuple_successor_handoff=file_pin('u16-tuple-v1/tuple-handoff.json'),
        base_final=original['base_final'],
        expected_complete_source={k:expected['prepared'][k] for k in ('tree','files','bytes','inventory_sha256')},
        physical_complete_source_qualified=False,
        product_files=files,product_complete_source_handoff=file_pin('r8v6-complete-product-source-handoff.json'),
        derived_files=report['derived_pins'],
        functional_consumer_successor=report['functional_consumer_successor'],
        test_fixture_successor=report['test_fixture_successor'],
        reader_substitutions=report['reader_substitutions'],test_substitutions=report['test_substitutions'],
        additional_derived_reader_pin_assignments=['FUSION_PRODUCT_MAP_PIN','FUSION_RELATION_LOGICAL_PIN','FUSION_RELATION_PAGE_PATHS'],
        relation=dict(logical=index['logical_relation'],pages=index['pages'],total_paths=133,selected_paths=125,excluded_docs=8,
                      native_removed_paths=57,unchanged_R7_rows=115,updated_R7_rows=11,new_rows=7,
                      all_133_full_byte_forward_inverse_verified=True,each_physical_file_one_MiB_bound_preserved=True),
        actual_original_source_controls=source_controls,
        separate_physical_composition_controls=dict(old_composition,
            scope='Prior same functional successor controls; the final identity constants are separately regenerated and exercised by this exact 195 run. No qualification is moved between heads.'),
        preserved_original_source_failures=prior['preserved_original_source_failures'],
        expected_complete_inventory=dict(carrier=pin(carrier_raw),whole_tree_report=file_pin('r8v6-expected-whole-source.json'),whole_tree_author=file_pin('derive_r8v6_expected_tree.py')),
        unchanged_budget_lines=file_pin('r8v6-budget-delta-review.json'),
        original_tests_internal_limits_or_assertions_relaxed=False,
        original_normalizer_and_map_verifier_changed=False,
        production_activated=False,native_900_jobs_common_Rust_installed_or_full_pipeline_qualified=False,
        new_F_or_D_whole_qualification_inherited=False)
    raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    (P/'r8v6-final-handoff.json').write_bytes(raw)
    print(json.dumps({'handoff':pin(raw),'carrier':pin(carrier_raw),'final':result['final_runtime'],'expected':result['expected_complete_source']},sort_keys=True))
if __name__=='__main__':main()
