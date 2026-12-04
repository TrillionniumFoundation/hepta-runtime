"""Refresh exact source and scoped original outcomes without transferring qualification."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
PRIOR = WORK / 'status-v24'
spec = importlib.util.spec_from_file_location('original_status', PRIOR / 'scripts/hia_current_status.py')
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(relative):
    return json.loads((WORK / relative).read_bytes())


def main():
    previous_raw = (PRIOR / 'input-v24.json').read_bytes()
    previous = renderer.load(PRIOR / 'input-v24.json')
    assert pin(previous_raw)['git_blob'] == '0f4ca0a63fc25df235e024161eb8e01db5773471'
    assert pin((PRIOR / 'scripts/hia_current_status.py').read_bytes())['git_blob'] == '41b77042ac4960a10e92b256fad896d6796024c7'
    data = copy.deepcopy(previous)
    api = HERE / 'api'
    paths = json.loads((api / 'paths.json').read_bytes())
    captures = {row['path']: json.loads((api / row['file']).read_bytes()) for row in paths}
    data['github_tracks'] = json.loads((api / 'tracks.json').read_bytes())
    data = renderer.refresh_github(data, lambda path: copy.deepcopy(captures[path]))
    assert all(row['complete'] for row in data['github_snapshot'].values())
    data['observed_at'] = json.loads((api / 'capture-clock.json').read_bytes())['current_time'].replace(' UTC', 'Z').replace(' ', 'T')
    data['frozen']['repositories']['Hepta'] = '524da27dc40a5f88911699710be27be7696259ab'
    assert data['frozen']['repositories']['hepta-runtime'] == '3b623b54cc5326736f6e23a5ca826f0de7c68326'
    formal = read('f25-original-ci-root/formal-full-readback.json')
    catalog = [r for r in formal['actual_sources'] if r['path'] == 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json']
    assert len(catalog) == 1 and catalog[0]['sha256'] == data['frozen']['artifacts']['catalog']
    assert formal['all_actual_sources_match_f25'] is True and formal['actual_source_count'] == 1897
    assert formal['all_members_crc_and_hash_read'] is True and formal['member_count'] == 2192
    assert formal['source_head'] == data['frozen']['repositories']['Hepta']
    assert formal['source_tree'] == '298381dd3d654ec436f9527eabde6d0d75fcec6b'
    base = '/repos/TrillionniumFoundation/Hepta'
    for run in (47326978365, 47326978270, 47326978313, 47326978450, 47326978570, 47326978336):
        assert captures[base + '/actions/runs/' + str(run)]['head_sha'] == formal['source_head']
    five = read('f25-original-five-actual-v1/result.json')
    cold = read('f25-original-five-actual-v1/hia-cold.json')
    assert five['source_head'] == formal['source_head'] and five['source_tree'] == formal['source_tree']
    assert five['all_8600_source_files_unchanged'] and five['cold_and_index_unchanged'] and five['source_git_clean']
    assert five['all_five_frozen_commands_passed'] is False
    assert cold['status'] == 'NATIVE_COLD_SELFHOST_REPLAY_PASS' and cold['returncode'] == 0
    assert cold['nested_wall_elapsed_ns'] == 103281635143
    assert cold['qualification_wall_limit_seconds'] == 180 and cold['cleanup_wall_limit_seconds'] == 3
    assert len(cold['checks']) == 14 and all(cold['checks'].values())
    assert len(cold['phases']) == 60
    collector = read('runtime-r8-original900-v1/actual-run/collector-independent-readback.json')
    assert collector['status'] == 'ACTUAL_ORIGINAL900_COLLECTOR_SUCCESS_FULL_READBACK'
    assert collector['actual_whole_job']['seconds'] == 877 and collector['actual_whole_job']['budget_seconds'] == 900
    assert collector['runtime'] == '6f91f697f1025281f428267b1a871d46bc71fdec'
    assert collector['compiler'] == 'd3e2c90173cf733e42b299d0c4274df4b593a12f'
    assert collector['F23_R9_or_installed_qualification_inherited'] is False
    slot = read('f24-source49-original-v1/original-pass-read.json')
    protocol = read('f24-source72-original-v1/original-pass-read.json')
    assert slot['status'] == 'ACTUAL_F24_ORIGINAL_SOURCE49_V4_GATE_PASS'
    assert slot['raw_v3_status'] == 'HOLD' and slot['original_v1_qualified'] is False
    assert protocol['status'] == 'ACTUAL_F24_ORIGINAL_SOURCE72_AND73_PASS'
    assert protocol['whole_native_stack_qualified'] is False
    assert slot['source_commit'] == protocol['source_commit'] == '19770161b2589ff80457482f96f8006b3da81693'
    profile = read('f25-original-ci-root/formal-profile-summary.json')
    assert profile['complete_records'] == 452803 and profile['planned_records'] == 479882
    assert profile['only_process_timeout']['request_deadline_ns'] == profile['global_deadline_ns']
    assert profile['only_process_timeout']['ordinary_request_clamped_to_global_deadline'] is True
    assert profile['native_executed'] is False and profile['original_cold_pass'] is False
    observations = [
        ('Current F25 source, independent roots and remaining image binding',
         'F25 Hepta 524da27dc40a5f88911699710be27be7696259ab/tree298381dd3d654ec436f9527eabde6d0d75fcec6b is exactly four paths above F24, with8600 files/563857282 bytes and1897 native-source inputs. The full289-member actual source-authoring archive and all131 version-pinned transport chunks were independently read before freezing. Runtime R9 staging remains3b623b54cc5326736f6e23a5ca826f0de7c68326. The old PR heads, both mains, ROG execution source and historical installed image are separate facts. The final combined compiler/checker/loaded image/Worker identities remain UNKNOWN; no main merge or installed-image activation is claimed.'),
        ('F25 ROG complete original cold and first three dependent gates',
         'Unique original-five job1a240feb82f-e37d-97d0 executed all five original workflow command bodies from one clean F25 worktree. Cold succeeded with103.281635143/180 seconds internally and.015672548/3 seconds cleanup; all60 phases/479882 nodes/19 families under both compilers and all14 checks passed. Complete step7 including bootstrap took204.728912179 seconds. Decoder/CNF manifest2.850138187, ledger1.643464742 and SQLite37.673588970 seconds passed. Complete command/result/261558-byte cold report are retained. All8600 source files and cold/index bytes stayed unchanged. The CI cold180 gate is a separate still-failing domain.'),
        ('F25 original package/install failure and precise static cause',
         'Original step11 failed after91.944094141 seconds: build_hia_core_static called the native Core application packer, which returned18. No installed Core tests started. Complete1813-byte stderr and2022-byte stdout are retained. Two independent static readers find exactly one stale whole-row digest among13: ordinal7 publish_program still matches the F23 row SHA b9e339d989e7c844e5db574c72aa1a49dbf19713131818901a5335503d8c4393; the F25 row is3cade7df9b192145442c40e931604b0eebb76a3968a5c4d6d9e0b172aefdf36e. Only its first32 source-digest bytes changed; all2478 remaining bytes match. A minimal generator and pin refresh is being prepared. This is static failure-branch evidence, not a captured at-failure memfd wire.'),
        ('F25 original Formal180 failure with complete raw journal diagnosis',
         'Formal run47326978270/job145020533465 failed the unchanged cold180 gate: bootstrap50.807479581/180 passed, cold180.002712539/180 timed out, cleanup.018062982/3 completed with ECHILD and no remaining children. All2192 original ZIP members/1566820842 raw bytes and every1897 source file were fully checked against F25. All51 existing journals were decoded as data with complete plan/payload equality:452803/479882 records,49 complete plans,23690 actual process receipts. The original-ELF seq134 linked observer was terminated after.208839277 seconds when its original20-second request was clamped to the global cold deadline531373156254; it was not an observed fixture byte mismatch. The whole gate remains FAIL. Parallel child-time sums are not wall time and journal gaps do not prove a CPU cause.'),
        ('F25 unchanged original CI and environmental native prerequisite failure',
         'At the captured API snapshot, the F25 Core Source job145020535745 is executing original step49. Formal, cold-native-transport and final-machine validation failed at original cold construction. Derivation job145020535063 passed its complete original seven-stage construction. All four native record Python versions3.11/3.12/3.13/3.14 and privilege encoding passed. Core native job145020536325 failed earlier at installing Clang20 because apt.llvm.org DNS resolution failed, exit6; its dependent stages did not execute. A same-job rerun request was rejected because the overall Core run is still active; it was not accepted. No test budget or workflow body was changed.'),
        ('F24 complete original Source outcomes, with exact public scope',
         'F24 Core run47316838631/source144985946369 is terminal SUCCESS. Step49 original v4 Slot gate passed all7822 public cases per backend, including7574 derived VM cases in1470.302935569 seconds; independent full readback completed within the shared1590.791315549/1800-second budget. All178 original artifact members/684654782 bytes were read. Raw capture v3 remains HOLD on two GC-count leaves, original_v1_qualified=false and whole_stack_qualified=false. These scope limits and the old F23 timeout remain retained; no F25 result is inherited.'),
        ('F24 complete15830 protocol domain and Source72/73 originals',
         'The original eight methods passed in1524.772 seconds, with the original owner1525.001691438/1800 and original3-second cleanup. All153 artifact members/3253557844 raw bytes were read. VM executed all15830 cases with1358722 entries; four complete760288413-byte observation streams and four6243557-byte terminal streams match byte-for-byte, including actual CI GC thresholds[2000,10,10]. All586 source pins and305 physical report references were checked. This is SOURCE_AND_VM_ONLY; current public dispatch covers the original8 init and12 program cases, and whole_native_stack_qualified=false. The superseded same-host240-case diagnostic was not launched.'),
        ('R8 original900 collector now passed; subsequent exact group blockers',
         'R8 original900 collector run47315807199/job144983929823 completed in877/900 whole-job seconds, including post steps, under one absolute clock and unchanged3-second cleanup. Complete144 reader statements/84 semantic values and all87339 payload references/7554922348 logical bytes were verified. Scope is Runtime6f91f697f1025281f428267b1a871d46bc71fdec, compilerd3e2c90173cf733e42b299d0c4274df4b593a12f, native producer47239181793-1. Six original groups passed; batch and bytes failed, so aggregate and installed groups were skipped. The explicit batch/bytes/aggregate continuation candidate passed66 source/model controls but has not executed these native/Rust gates. A separate installed-reader current-invocation mismatch is being fixed before that continuation. No R9 or F25 qualification transfers from this collector.'),
        ('Cold throughput candidate remains unadopted until native and full-domain measurements',
         'A narrowly pinned author transform groups45 consecutive fixed-offset write sequences, preserving all original fallback calls and complete AST inverse, with178 writes. Four source/model tests passed4626 exact short-view, partial-write, alias, evaluation-order and trap trials. Independent peer AST review found no semantic counterexample. The candidate has not executed natively and no speedup is claimed. The historical digest_memo=False lane, original full60-phase/479882-node/180+3 budget and existing worker counts must remain unchanged. Original frame-only microbenchmarks cannot qualify these45 groups.'),
        ('Remaining full integration and P1 closure',
         'The combined current source/compiler/checker/catalog/actually loaded image tuple is incomplete. CI original cold180, package/install, native default Worker/state/recovery/public routes and installed source rebuild still need same-freeze complete outcomes. Checker soundness and ISA/ELF/ABI-to-loaded-byte connection, all verifier loop/call/memory/allocation/FFI/concurrency rows, independently checked machine plans with actual task performance, matched-model/information/budget NDU with all costs, and same-function cold/hot/incremental/RSS/write/install/cache measurements remain required. Current source or scoped past successes do not close these aggregate requirements.')
    ]
    data['observations'] = [{'object': name, 'detail': detail} for name, detail in observations] + previous['observations']
    prefix = 'docs/evidence/hia-current-status/v25'
    data['github_snapshot_capture'] = {
        'source': 'Complete read-only connector API responses and unchanged original renderer refresh.',
        'paths': paths, 'responses_sha256': renderer.digest(captures),
        'original_generator_git_blob': '41b77042ac4960a10e92b256fad896d6796024c7',
        'contains_credentials': False, 'current_capture_path': prefix + '/api',
        'prior_capture': previous['github_snapshot_capture'], 'actual_observation_utc': data['observed_at']}
    for repo, runs in {'Hepta': [47326978570, 47326978336, 47316838631],
                       'hepta-runtime': [47250918343]}.items():
        retained = data['retained_additional_workflow_ids'].setdefault(repo, [])
        for run in runs:
            if run not in retained:
                retained.append(run)
    evidence = [
        ('f25-cold-policy-history-v1/root-actual-review/actual-authoring-root-review.json', 'F25 complete actual source authoring; no whole-cold or installed qualification is inferred.'),
        ('f25-original-five-actual-v1/result.json', 'Complete original-five ROG terminal result: four passes, original install failure18.'),
        ('f25-original-five-actual-v1/hia-cold.json', 'Complete original F25 ROG cold result under180+3; does not replace CI cold180.'),
        ('f25-original-five-actual-v1/step-11.stderr', 'Complete original install stderr; no omitted tail.'),
        ('f25-original-five-actual-v1/step-11.stdout', 'Complete original install stdout.'),
        ('f25-original-ci-root/formal-profile-summary.json', 'All51 original journal diagnostic summaries; data read only, original cold remains failed.'),
        ('runtime-r8-original900-v1/actual-run/collector-independent-readback.json', 'Full original R8 collector readback, exact old Runtime/compiler tuple only.'),
        ('f24-source49-original-v1/original-pass-read.json', 'Complete original F24 v4 public Slot gate; raw v3 HOLD and original_v1 false are retained.'),
        ('f24-source72-original-v1/original-pass-read.json', 'Complete original F24 Source72/73 raw evidence reader; Source/VM only.')
    ]
    manifest = []
    for relative, scope in evidence:
        raw = (WORK / relative).read_bytes()
        target = prefix + '/complete-reports/' + relative.replace('/', '--')
        manifest.append({'local_absolute': str(WORK / relative), 'path': target, **pin(raw)})
        data['new_complete_report_pins'].append({
            'repo': 'TrillionniumFoundation/hepta-runtime', **pin(raw),
            'path_in_current_status_update': target,
            'url': 'https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/' + pin(raw)['git_blob'],
            'scope': scope})
    data['corrections'].append({
        'corrected_commit': 'f9d4904bd76ff898783f656ae06c913fd70d231f',
        'input_sha256': pin(previous_raw)['sha256'], 'observed_at': data['observed_at'],
        'object': 'Exact F25 originals, F24 full Source outcomes and terminal R8 original900 scope',
        'reason': 'Retain all32 original gate objects and their historical conclusions/budgets verbatim. Add complete scoped successors without relabelling old failures or borrowing success across source/compiler/host domains. Missing installed identity and dependent gates remain open.'})
    assert data['gates'] == previous['gates'] and len(data['gates']) == 32
    result = renderer.assess(data)
    assert result['all_blockers_closed'] is False and result['identity_complete'] is False
    assert len(result['requirements']) == 10 and all(r['status'] == 'OPEN' for r in result['requirements'])
    outputs = {
        'input-v25.json': data,
        'HIA_CURRENT_STATUS_RESULT.json': result,
        'complete-report-upload-manifest.json': manifest,
        'update-review.json': {
            'schema': 'hepta.current-status.v25.root-update-review.v1',
            'original_renderer': pin((PRIOR / 'scripts/hia_current_status.py').read_bytes()),
            'prior_published_input': pin(previous_raw), 'all32_original_gate_objects_unchanged': True,
            'source_catalog_rechecked_against_all1897_F25_inputs': True,
            'complete_api_responses': len(captures), 'current_scoped_observations_added': len(observations),
            'all_blockers_closed': False, 'requirements_open': 10,
            'source_or_native_commands_executed': False, 'actual_observation_utc': data['observed_at']}}
    for name, value in outputs.items():
        (HERE / name).write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + '\n')
    (HERE / 'HIA_CURRENT_STATUS.md').write_text(renderer.render(data, result))
    print(json.dumps(outputs['update-review.json'], sort_keys=True))


if __name__ == '__main__':
    main()
