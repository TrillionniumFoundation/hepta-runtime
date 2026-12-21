"""Read-only post-review of captured tests and production MCP evidence."""
import hashlib,json,re,struct,time,zipfile
from pathlib import Path
BASE=Path('/workspace/scratch/4f65de059a71')
INPUT=BASE/'owner_inputs/runtime_repair_actual_72'
ROOT=INPUT/'extracted'
OUT=Path(__file__).resolve().parent
BINARY='84a727e0aaba7f75749e8241ecee43ccec3bec1d3e044b319ab288d3c70c92ec'
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def obj(path):return json.loads(path.read_bytes())
def passed_names(text):return re.findall(r'^\s*PASS\s+\[[^\]]+\]\s+\(\s*\d+/\d+\)\s+\S+\s+(\S+)',text,re.M)
def main():
    cpu,wall=time.process_time(),time.monotonic()
    original=(OUT/'SEVEN_FILE_SUPPLEMENTARY_REVIEW.json').read_bytes()
    assert pin(original)==dict(bytes=12064,sha256='da8590fa7e670c263e81f7d6233cf4b8a4b30c229dcf0be12dc0966f643d45ef')
    archive=INPUT/'runtime-repaired-72tests-mcp-evidence-v1.private.zip'
    assert pin(archive.read_bytes())==dict(bytes=323706,sha256='852df185662d1211d0d716434ead4a8c21d2ceb2e7e8b697ba3f0e9bd4de2361')
    manifest=obj(ROOT/'ARCHIVE_MANIFEST.json')
    files={str(p.relative_to(ROOT)) for p in ROOT.rglob('*') if p.is_file()}
    assert files=={x['path'] for x in manifest}|{'ARCHIVE_MANIFEST.json'}
    with zipfile.ZipFile(archive) as z:
        assert {n for n in z.namelist() if not n.endswith('/')}==files
        for name in files:assert z.read(name)==(ROOT/name).read_bytes()
    for item in manifest:assert pin((ROOT/item['path']).read_bytes())=={k:item[k] for k in ('bytes','sha256')}
    source_manifest=(ROOT/'REPAIR_SOURCE_MANIFEST.json').read_bytes()
    assert pin(source_manifest)['sha256']=='465e70a2efcf39ee87f6b3c68130b481a022f70daca11d584385bae4935e9b7c'
    protocol=obj(ROOT/'PROTOCOL.json');terminal=obj(ROOT/'RESULT.json')
    assert terminal['protocol_sha256']==pin((ROOT/'PROTOCOL.json').read_bytes())['sha256']
    assert terminal['passed'] and terminal['source_unchanged'] and not terminal['full_matrix_or_release_qualification']
    assert terminal['new_runtime_binary']['sha256']==BINARY and terminal['new_runtime_binary']['bytes']==122730080
    assert not protocol['stack_limit_override']
    for step in terminal['steps']:
        assert step['exit_code']==0
        log=(ROOT/(step['step']+'.private.log')).read_bytes()
        assert pin(log)==dict(bytes=step['log_bytes'],sha256=step['log_sha256'])
    correction=obj(OUT/'EXECUTION_COVERAGE_CORRECTION_PENDING_SUPPLEMENT.json')
    expected={'mcp::rea_model::rea_model_tests::'+x for x in correction['correction']['missed_model_test_names']}
    coverage={};supplement_costs=[]
    for feature in ['all-features','no-default-features']:
        original_names=passed_names((ROOT/f'affected-nextest-{feature}.private.log').read_text())
        assert len(original_names)==len(set(original_names))==30 and not set(original_names)&expected
        sub=ROOT/'descriptor-mcp-supplement-v1'
        listing=obj(sub/f'list-{feature}.stdout');matched={};archived=[]
        for suite in listing['rust-suites'].values():
            for name,item in suite.get('testcases',{}).items():
                if item['filter-match']['status']=='matches':
                    assert name not in matched;matched[name]=item
                if 'actual_archived_owner_complete_projection' in name:archived.append((name,item))
        assert set(matched)==expected and all(not x['ignored'] for x in matched.values())
        assert matched==obj(sub/f'selected-{feature}.json')
        assert len(archived)==1 and archived[0][1]['ignored'] and archived[0][1]['filter-match']['reason']=='ignored'
        additional=passed_names((sub/f'run-{feature}.stderr').read_text())
        assert len(additional)==6 and set(additional)==expected
        assert not set(original_names)&set(additional)
        for phase in ['list','run']:
            record=obj(sub/f'{phase}-{feature}.json');assert record['exit_code']==0
            assert record['stdout_sha256']==pin((sub/f'{phase}-{feature}.stdout').read_bytes())['sha256']
            assert record['stderr_sha256']==pin((sub/f'{phase}-{feature}.stderr').read_bytes())['sha256']
            if phase=='run':
                command=record['argv'];assert command[command.index('--test-threads')+1]=='1' and command[command.index('--retries')+1]=='0'
            supplement_costs.append(record)
        coverage[feature]=dict(original_passed=30,supplemental_passed=6,total_unique_passed=36,
            original_names=original_names,supplemental_names=additional,archived_ignored_test=archived[0][0])
    first=ROOT/'descriptor-mcp-supplement-v1';failure=obj(first/'new-binary-mcp.json')
    error=(first/'new-binary-mcp.stderr').read_text()
    assert failure['exit_code']==1 and 'exact independent production binary' in error
    assert not (first/'mcp/PROTOCOL_FROZEN.json').exists() and not (first/'mcp/RESULT.json').exists()
    driver=ROOT/'source/experiments/weight/complete_subject_mcp_20261221/run_actual_readback.py'
    driver_raw=driver.read_bytes();assert pin(driver_raw)['sha256']=='d4919a476de960dff12ffbecdc595d0a1f9488f5ddeed51f24fd9a27362c738f'
    text=driver_raw.decode();assert text.index('need(binary_sha == args.binary_sha256')<text.index('client = Mcp(')
    retention=obj(ROOT/'frozen-built-binary-v1/RETENTION.json')
    assert retention['retained']['sha256']==BINARY and retention['new_compile']==retention['new_tests']==retention['new_mcp']==0
    assert retention['named_candidates'][0]['sha256']==BINARY
    assert json.loads(retention['named_candidates'][0]['features'])==['default','remote-fs']
    assert all(x['sha256']=='a8c3e17299794cc87936810ad58ba60fd7ab9a95b1599147f2f1707ce301bec1' for x in retention['mutable_entry_and_refused_snapshot'])
    mcp=ROOT/'mcp-readback-v2';mp=obj(mcp/'PROTOCOL_FROZEN.json');mr=obj(mcp/'RESULT.json')
    assert mp['binary_sha256']==mr['binary_sha256']==BINARY and mp['driver_sha256']==pin(driver_raw)['sha256']
    assert mp['runtime_config_sha256']==pin((mcp/'runtime.private.json').read_bytes())['sha256']
    client=ROOT/'source/experiments/weight/mcp_eof_lifecycle_20261217/mcp_fixture_client.py'
    assert pin(client.read_bytes())['sha256']==mp['client_sha256']=='5c0dd909b9cd0f214387725294150d93496e79d790f6f72dfe9a889dcdfd5351'
    assert mr['passed'] and mr['normal_eof_exit'] and mr['non_test_binary']
    assert (mr['mcp_tool_calls'],mr['complete_readback_calls'],mr['rejected_requests'],mr['mcp_processes'])==(5,3,2,1)
    assert mr['new_patch_restore_transactions']==mr['new_model_calls']==mr['new_training_calls']==0
    assert not mr['scope_admitted'] and not mr['quality_admitted'] and not mr['production_installation']
    schema=obj(mcp/'TOOL_SCHEMA.json');assert schema['name']=='weight_cohort_complete_subject'
    assert schema['annotations']['readOnlyHint'] and schema['inputSchema']['additionalProperties'] is False
    assert set(schema['inputSchema']['properties'])=={'artifact_id'}
    audit=[obj(p) for p in sorted((mcp/'state/request-audit').glob('*.json'))]
    assert len(audit)==5 and [x['state'] for x in audit].count('completed')==3 and [x['state'] for x in audit].count('failed')==2
    assert all(x['tool_name']=='weight_cohort_complete_subject' for x in audit)
    for p in (mcp/'state/request-audit').glob('*.json'):assert p.read_bytes()==(mcp/'state/request-archive-v11'/p.name).read_bytes()
    subjects=[]
    for index in (1,2):
        subject=obj(mcp/f'SUBJECT_{index}.private.json');s=subject['subject'];artifact=s['artifact_id']
        folder=mcp/'state/weight-artifacts-v1'/artifact
        manifest_raw=(folder/'manifest.json').read_bytes();manifest_value=json.loads(manifest_raw);model=(folder/'model.safetensors').read_bytes()
        assert pin(model)['sha256']==s['target_sha256']==manifest_value['target_sha256']
        assert s['identity']==manifest_value['request']['identity'] and s['source_sha256']==manifest_value['request']['expected_sha256']
        payload=dict(schema='hepta.weight.complete-member-manifest.v1',request_members=manifest_value['request']['members'],saved_patches=manifest_value['patches'])
        assert hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()==subject['complete_member_manifest_sha256']
        inverse=bytearray(model);members=subject['members'];assert len(members)==2 and sum(len(m['requested_indices']) for m in members)==49
        for patch in manifest_value['patches']:
            member=next(x for x in members if x['tensor_name']==patch['tensor_name'])
            assert member['requested_indices']==[x['index'] for x in patch['changes']]
            assert member['verified_elements']==[dict(index=x['index'],file_offset=x['file_offset']) for x in patch['changes']]
            for change in patch['changes']:
                offset=change['file_offset'];before=bytes.fromhex(change['expected_hex']);after=bytes.fromhex(change['replacement_hex'])
                assert len(before)==len(after)==4 and bytes(inverse[offset:offset+4])==after
                inverse[offset:offset+4]=before
        assert pin(bytes(inverse))['sha256']==s['source_sha256']==subject['reconstructed_source_sha256']
        assert not subject['behavior_evaluated'] and not subject['scope_admitted'] and not subject['production_eligible'] and not s['production_eligible']
        assert 'expected_hex' not in json.dumps(subject) and 'replacement_hex' not in json.dumps(subject)
        for name in ['manifest.json','model.safetensors']:assert (folder/name).read_bytes()==(first/'mcp/state/weight-artifacts-v1'/artifact/name).read_bytes()
        subjects.append(s)
    assert subjects[1]['restoration_of']==subjects[0]['artifact_id']
    assert subjects[0]['source_sha256']==subjects[1]['target_sha256'] and subjects[0]['target_sha256']==subjects[1]['source_sha256']
    assert not (mcp/'state/weight-cohort-journal-v1').exists()
    result=dict(status='PASS_TARGETED_72_AND_NEW_BINARY_MCP_ONLY',archive=pin(archive.read_bytes()),archive_files=len(files),
        original_static_review_unchanged=pin(original),source_manifest_sha256=pin(source_manifest)['sha256'],
        coverage=coverage,total_test_executions=72,unique_test_names_across_features=36,full_matrix_qualification=False,
        archived_private_owner_test_remains_ignored=True,
        initial_MCP_attempt=dict(exit_code=1,reason='binary pin mismatch after mutable cargo target entry changed',
            copied_unexpected_binary_sha256='a8c3e17299794cc87936810ad58ba60fd7ab9a95b1599147f2f1707ce301bec1',
            runtime_processes=0,tool_requests=0,child_CPU_seconds=failure['child_cpu_seconds'],wall_seconds=failure['wall_seconds']),
        new_MCP_result=mr,retained_binary_sha256=BINARY,retained_binary_bytes=122730080,
        binary_bytes_in_this_archive=False,local_ELF_rehash_claimed=False,
        binary_identity_evidence='retention record plus exact-pin-checked independent driver execution',
        independent_memory_inverse_checks=2,complete_member_manifest_hashes_recomputed=2,
        readback_does_not_reauthenticate_old_mutation_journal_for_new_source=True,
        descriptor_parser_workers_source_implied=6,descriptor_worker_spawn_count_measured=False,
        initial_targeted_stage_child_CPU_seconds=sum(x['child_cpu_seconds'] for x in terminal['steps']),
        supplementary_list_run_child_CPU_seconds=sum(x['child_cpu_seconds'] for x in supplement_costs),
        reviewer_Rust_builds=0,reviewer_Rust_tests=0,reviewer_MCP_calls=0,reviewer_model_calls=0,
        reviewer_CPU_seconds=time.process_time()-cpu,reviewer_wall_seconds=time.monotonic()-wall)
    target=OUT/'INDEPENDENT_72_TESTS_AND_MCP_EXECUTION_REVIEW.json'
    with target.open('x') as stream:stream.write(json.dumps(result,indent=2,sort_keys=True)+'\n')
    assert (OUT/'SEVEN_FILE_SUPPLEMENTARY_REVIEW.json').read_bytes()==original
    print(json.dumps(dict(path=str(target),**pin(target.read_bytes()),status=result['status'])))
if __name__=='__main__':main()
