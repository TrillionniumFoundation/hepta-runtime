"""Bind current F28 failures and R9 source work without transferring old qualification."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
spec = importlib.util.spec_from_file_location('unchanged_status', ROOT / 'scripts/hia_current_status.py')
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def read(path):
    return json.loads(path.read_bytes())

def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + '\n')

def main():
    prior_raw = (HERE / 'prior-input-v26.json').read_bytes()
    assert pin(prior_raw)['git_blob'] == 'b3b50722988632ec8afb8fa52eb6b78906153ca9'
    renderer_before = (ROOT / 'scripts/hia_current_status.py').read_bytes()
    assert pin(renderer_before)['git_blob'] == '41b77042ac4960a10e92b256fad896d6796024c7'
    previous = renderer.load(HERE / 'prior-input-v26.json')
    data = copy.deepcopy(previous)
    capture = read(HERE / 'api-capture.json')
    assert len(capture['responses']) == 28
    responses = {row['path']: row['response'] for row in capture['responses']}
    assert len(responses) == 28
    data['github_tracks'] = capture['tracks']
    data = renderer.refresh_github(data, lambda path: copy.deepcopy(responses[path]))
    assert all(row['complete'] for row in data['github_snapshot'].values())
    data['observed_at'] = '2026-12-04T18:07:29Z'
    data['github_snapshot_capture'] = {'clock': capture['clock'],
        'complete_api_response_count': 28, 'raw_capture': pin((HERE / 'api-capture.json').read_bytes()),
        'scope': 'Exact read-only API capture at its own clock; later host and evidence observations have separate timestamps.'}
    data['frozen'] = {'repositories': {
        'Hepta': '0054e4851ddaffe4cb8caa10de25a886d4f8bcb7',
        'hepta-runtime': '3b623b54cc5326736f6e23a5ca826f0de7c68326'},
        'artifacts': dict.fromkeys(('compiler', 'checker', 'catalog', 'runtime_image', 'worker_sources'))}
    data['retained_prior_ledgers'].append({'published_commit': 'c5dc6de86ca7216995e0d489100c9f47b4864420',
        **pin(prior_raw), 'path': 'docs/evidence/hia-current-status/v27/prior-input-v26.json',
        'scope': 'Complete immutable V26 input, all 32 gate rows, every retained earlier ledger and original outcome.'})
    if 'c5dc6de86ca7216995e0d489100c9f47b4864420' not in data['retained_status_commits']:
        data['retained_status_commits'].append('c5dc6de86ca7216995e0d489100c9f47b4864420')
    reports = HERE / 'complete-reports'
    expected = {
        'f27-original-driver-mismatch.json': 'acc3c23f81313a43866f015a221f595b97cd4ed5',
        'f27-original-driver-full-binding.json': 'bdd36da76bcc0ec87757b14af7f4fdc3e878db5b',
        'd27-original-verified-owner.json': '11d7d0b78c23878577f4b360a7167c234d997b87',
        'd27-original-verified-full-readback.json': '6a20a1d673159213b0f6aadfdadf882c8d27280e',
        'f27-native-author-report.json': 'e9a8e0895e5e92678a107ce1b33f541abd842d71',
        'f26-original-five-complete.json': 'ae3de2dbc9a574d674542777109e781e7563d427',
        'f26-source49-original-failure.json': 'c50046aed1f87366479d9bc80e8ea2958dd884ec',
        'f26-source72-original-failure.json': '8fdbb22239373532dc780929037a766e1298fe37',
        'f28-original-verified-failure.json': '396e12a2c8596b763d38f71a911dce1213432f9e',
        'vm-comparison-60-independent-readback.json': '09744da3e1eb468cd25f6ea9a0f20e287dd065f2',
        'runtime-combined96-source-controls.json': '15c1f8ae9037abf873a208120ad496bfe26a74b5',
        'runtime-composed7-source-controls.json': '73dff4645c09526865614dfec2e209d32e5afa0d',
        'runtime-batch33-source-controls.json': '62709d601fa10041bcac19f7de1ed81cd627b7aa',
        'abba-a1-complete-custody.json': '6b03e9c827c3c697a3f5305f6c659632f11dbe9a',
        'runtime-fragment-v2-independent-review.json': 'b046669fd699b515a5e378ec047db5ebc8168fc7',
    }
    current_pins = []
    for path in sorted(reports.iterdir()):
        raw = path.read_bytes()
        if path.name in expected:
            assert pin(raw)['git_blob'] == expected[path.name], path.name
        json.loads(raw)
        current_pins.append({'repo': 'TrillionniumFoundation/hepta-runtime',
            'path_in_current_status_update': str(path.relative_to(ROOT)), **pin(raw),
            'url': 'https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/' + pin(raw)['git_blob'],
            'scope': 'Full retained report; only its expressly recorded source/domain/budget is qualified.'})
    assert set(expected) <= {path.name for path in reports.iterdir()}
    data['new_complete_report_pins'].extend(current_pins)
    records = {Path(row['path_in_current_status_update']).name: row for row in current_pins}
    def evidence(name):
        row = records[name]
        return {'evidence': row['url'], 'evidence_sha256': row['sha256']}
    new_observations = [
        ('F28 current source and unchanged native manifest',
         'F28 0054e4851ddaffe4cb8caa10de25a886d4f8bcb7/tree1dfd5d3dd4fab01b1c6a47dff0f50b6d30c5b065 has8603 files/563966497 bytes. Its sole parent is D27 631af998eeee403f6cb0e26c9677eb6128e68f72. Exactly four general VM comparison source files change by3884 bytes;8599 other files and all workflows match D27. The existing1897 native input manifest is unchanged. Actual60 source controls belong to F27 plus those same four bytes; they do not qualify the whole F28/D27 source or original long Source49/72 gates.'),
        ('F27 original driver mismatch and actual D27 derivation',
         'Original F27 verified47377162507 failed whole bootstrap driver equality at s1 ordinal211/op6[21,9,0]. Its fixed driver was334491 bytes; the actual363045-byte emitted driver exactly matches D27 delivery. D27 original derivation47377162605 completed its unchanged seven stages in62.98118/180 with13 outputs; the old comparison was preserved. The remedy changed the delivery binding, and neither source derivation nor equality diagnosis closes cold.'),
        ('F28 and D27 actual original cold failures',
         'F28 verified47385247015/job145223745317 timed out at180.002674811/180, after a66.261306511/180 toolchain pass. Cleanup.020039209/3 reaped all recorded identities; original steps8/9 skipped. This is not the F27 old-driver mismatch. The full report, full job log and14 complete selected original members were read; the2115-entry central inventory is not a claim of whole-ZIP/all-member readback. D27 verified47380765488 separately timed out180.009180699/180, with full.036980054/3 cleanup. D27 all2115 raw members were separately read; their carrier publication remains partial.'),
        ('Original ROG ABBA A1 fails both work and cleanup budgets',
         'The four exact D26/D27 worktrees were materialized in26.681567274/180 with full byte/tree/mode checks. ABBA job1a2421dca64-e37d-abe7 ran only A1: original command396.489526512 seconds, return1, native observer394.816509743/756 return74. Toolchain34.146996980/180 passed. Cold timed out180.004292103/180 and cleanup took6.497153454/3, yielding original status5 with ECHILD and empty-children flags false. The runner stopped correctly; B1/B2/A2 did not start. Exact small original records are complete at Hepta99f56a713937c18dac13b9bad7386dcdcaed7fbc. Later PID absence cannot retrospectively pass the original cleanup budget.'),
        ('Later host resource observations have their own scope',
         'A bounded read-only ROG observation found the five known A1 PID paths absent at1796406434322204589 unix ns. ROG then reported IO PSI some avg10/60/300=65.34/68.60/66.94 and full=62.15/66.35/64.85. A later hardware snapshot had only252kB swap free. AI395 read-only observation1796407103665656295 had41480176kB available memory and70269352kB swap free, but IO PSI some39.89/40.53/21.18. Both have actual Python3.14.4, distinct boots and distinct hosts. These samples do not prove A1 causality or a matched performance benefit; no native replay was started by the probes.'),
        ('F26 exact original five and private installed rebuild now complete',
         'ROG F26 original-five job1a241a2b71a-e37d-a291 passed all five unchanged workflow bodies in2244.3375/3600. Exact cold96.1765/180 and toolchain34.0179/180 passed. Three compiler generations and installed-source rebuild match641344 bytes/SHAacb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9. Private installed101-file/83241845-byte package and233965-byte catalog/SHA bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26 are retained. This is F26 private original-domain acceptance; none of these identities is assigned to the new F28/R9 frozen artifact roles.'),
        ('Original Source49 and Source72 failures retained in full',
         'F26 Source49 retained164 complete raw files/518933971 bytes:3850 of7574 derived candidate cases complete and equal to both original oracles,3724 unobserved, original1800 exceeded. F26 Source72 retained all103 members/2185608671 decoded bytes:11765 complete candidate cases equal to both originals,4065 unfinished, no natural candidate terminal or source-after observation. Outer1800.059042974999 exceeded; captured PIDFD cleanup reaped all. Source72 complete raw packet was reconstructed and read before local temporary-file loss; only63 of159 Git carriers are currently complete. Failure and partial transport states remain distinct.'),
        ('R9 staged whole original Rust acceptance and current source repair',
         'Staged Runtime3b623b54cc5326736f6e23a5ca826f0de7c68326 has the actual original23-command success47264927805/job144813115887 and original release24931888 bytes/SHA2114e3c7083d0953fc206a0e1a67e417a5c1f8c0ac6efbf965fb81497d670049. That build is not identified as an installed public image. Eleven additional functional source changes now combine batch fixture copying, public original export/admit, filesystem callback routing and exact workflow wiring. These changes still require a final product commit, complete F/D/R relation and original native aggregate/install acceptance.'),
        ('Actual combined source controls:33,96 and7',
         'Batch profile33 passed12.805450861/60+3 with37 complete source files unchanged. Root ran unchanged24+8+64 controls on the combined11-file closure in2.644533568/.949844075/1.918209739 seconds per original60+3 module;48 complete source files and nine stat fields stayed equal. Seven simultaneous public+batch controls passed10.467053345/60+3, with79 unchanged complete sources. Original export/admit and selected qualification bodies ran; native producer inputs were small mocked fixtures. These are source controls, not original batch8/bytes16/native/Rust acceptance.'),
        ('Original Runtime batch and bytes continuation remains open',
         'Original68c938c834a7d88be8a902d6039ec9de0e5da9ce run47357168267 ended26 success/2 failure/2 skipped. Bytes16 recipes passed1671/2700, batch8 returned before a filesystem identity refusal; aggregate and installed jobs skipped. The next exact source successor will rerun both original batch8 and bytes16 on the same revision with original180/recipe,45-minute groups and downstream budgets. An old bytes pass will not be reused across changed dispatcher bytes. The concrete successor is still under source review; no rerun has yet completed.'),
        ('Large original artifact readback: inventory complete, semantic reader held',
         'The unchanged plain reader retained its64MiB-member refusal. The inventory-only run47376305047 read all6713 original ZIP members/3236354638 decoded bytes in95.670631920/300, with the exact686980631-byte archive SHA8ee37b0580b38acffe20d2d969486d4814afb34bd0897e05d7da429bb94d83a6. A separate lossless fragment reader uses32MiB raw fragments and retains all semantic checks and300+3 budget. Independent review found that candidate7cd1209fe87a78f6b748e9ae4d3442f64b44ea9d recomputed late metadata hashes without comparing earlier pins. It remains unpublished/HOLD despite20 source tests passing; a narrow correction and metadata-replacement controls are being prepared. No whole business qualification follows from inventory-only success.'),
        ('Exact R9 sparse source inputs are ready for final relation',
         'Root reconstructed2543 exact Git tree objects and three exact real commit objects. The base150-file and staged156-file selected source checkouts have genuine sparse Git indexes, full29900-scale leaf inventories and clean declared sparse status. All306 materialized source byte/stat identities passed in11.993317004 seconds; input files remained unchanged. This is selected source materialization, not a complete build checkout or product qualification. The new final relation author and original195 source controls remain required.'),
        ('Current freeze has five unknown artifact roles',
         'All compiler/checker/catalog/runtime-image/Worker-source artifact fields for the F28/R9 candidate pair are null. Old main and integration PR heads, separately retained ROG checkouts, F26 private installed catalog, and staged release remain explicit observations. The unchanged renderer keeps all ten requirements OPEN. No production activation, main merge, broad verifier/ISA proof or matched all-cost NDU benefit is claimed.'),
    ]
    data['observations'] = [{'object': name, 'detail': detail} for name, detail in new_observations] + previous['observations']
    data['corrections'].append({'kind': 'v27_exact_scope', 'detail':
        'F28 replaces F26 only as the current source candidate. The F26 private installed catalog is retained as historical evidence and is not bound to F28. All32 original V26 gate observations remain nested verbatim and in the immutable full prior input. Later PID absence does not close A1 cleanup. Source-control passes and inventory reads are not original whole native gates.'})
    gate_updates = {
        'source_bindings': ('in_progress', new_observations[0][1] + ' ' + new_observations[12][1], 'vm-comparison-60-independent-readback.json'),
        'elf_fixture': ('unknown', 'Earlier exact-domain ELF fixture successes are retained. The F28 original verified gate stopped at cold; its later fixture/final-machine stages skipped. The F27 whole-driver equality failure was separately bound to the stale fixed driver and its actual D27 successor. Current complete F28/R9 acceptance is absent.', 'f27-original-driver-full-binding.json'),
        'native_cold': ('failure', new_observations[2][1] + ' ' + new_observations[3][1], 'f28-original-verified-failure.json'),
        'runtime_prepare': ('unknown', 'Original900-second preparation outcomes remain retained. New R9 public/batch profile composition has33+96+7 actual source controls. Exact original whole preparation on a final F28/D/R product tuple has not completed.', 'runtime-composed7-source-controls.json'),
        'runtime_collect': ('failure', new_observations[9][1], 'runtime-batch33-source-controls.json'),
        'manifest': ('unknown', 'F26 ROG original five, including unchanged manifest/CNF, completed successfully. F28 verified cold failure skipped its later original stages. A final R9 frozen manifest has not been qualified.', 'f26-original-five-complete.json'),
        'payload_state': ('in_progress', new_observations[7][1] + ' ' + new_observations[8][1], 'runtime-combined96-source-controls.json'),
        'combined_interfaces': ('in_progress', new_observations[8][1] + ' ' + new_observations[9][1], 'runtime-composed7-source-controls.json'),
        'combined_cold': ('failure', new_observations[2][1] + ' A full combined Runtime native cold result on the final frozen tuple remains absent.', 'f28-original-verified-failure.json'),
        'combined_install': ('unknown', new_observations[5][1] + ' R9 original aggregate and installed continuation remain skipped on68c; the final frozen product requires their actual execution.', 'f26-original-five-complete.json'),
        'clean_build_install': ('unknown', new_observations[5][1] + ' New F28 and the combined R9 source changes have no corresponding complete original clean build/install receipt.', 'f26-original-five-complete.json'),
        'installed_source_rebuild': ('unknown', new_observations[5][1], 'f26-original-five-complete.json'),
        'public_tool_calls': ('in_progress', 'The combined public pipeline now retains whole original export/admit and fixed batch fixture source identities, with7 simultaneous source controls plus96 unchanged controls. Full original public calls, aggregate and installed continuation on the final source/image still need to execute.', 'runtime-composed7-source-controls.json'),
        'cancel_restart': ('not_run', 'Staged R9 original23 acceptance and race controls are retained. Full native default Worker cancellation/restart/state recovery on the new combined frozen installed image has not been accepted.', 'runtime-combined96-source-controls.json'),
        'process_inventory': ('in_progress', 'The active operator API exposes bounded PID pagination, and five bounded pages plus an independent later PID probe found the exact known A1 PIDs absent. The installed binary/source identity behind the active API has not been established; the original30-second complete inventory/ownership gate is not closed.', 'root-current-resource-observations.json'),
        'pty_metadata': ('in_progress', 'Actual operator PTY readbacks retain session ID, boot ID, owner PID, child PID, creation time, archive offsets and actual exit. Full raw output EOF was checked for the later ROG/AI395 probes. Active installed command/source-version provenance still requires exact executable identity and original acceptance.', 'root-current-resource-observations.json'),
        'dispatch_read': ('in_progress', 'A1 native job completed and its original full small records were read. One later read-only dispatch remains launch_unknown with missing status; it was not retried with a new key. Operator PTY recovered complete bounded observations, including AI395 after one same-session read transport error. Stable dispatch/read and installed-source identity remain open.', 'abba-a1-complete-custody.json'),
        'isa_elf_abi_loaded_bytes': ('in_progress', 'F26 original formal run47348539863 passed its bounded final-machine checks and private F26 build/install identities were observed. Existing host entry identity and ABI mutation controls remain retained. This does not prove the complete production checker, ISA, loader, or the actual public loaded image for F28/R9.', 'f26-original-five-complete.json'),
    }
    old_by_id = {row['id']: row for row in previous['gates']}
    assert len(old_by_id) == 32
    for row in data['gates']:
        row['retained_v26_gate_observation'] = copy.deepcopy(old_by_id[row['id']])
        if row['id'] in gate_updates:
            conclusion, detail, report = gate_updates[row['id']]
            row.update(conclusion=conclusion, detail=detail, complete=False, frozen_sha256=None,
                       elapsed_seconds=None, **evidence(report))
            if row.get('original_budget_seconds') is not None:
                row['effective_budget_seconds'] = row['original_budget_seconds']
        assert row['retained_v26_gate_observation'] == old_by_id[row['id']]
    by_id = {row['id']: row for row in data['gates']}
    by_id['native_cold']['elapsed_seconds'] = 180.002674811
    by_id['runtime_collect'].update(
        evidence='https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47357168267',
        evidence_sha256=pin((HERE / 'api-capture.json').read_bytes())['sha256'])
    result = renderer.assess(data)
    assert result['identity_complete'] is False and result['all_blockers_closed'] is False
    assert len(result['requirements']) == 10 and all(row['status'] == 'OPEN' for row in result['requirements'])
    assert all(by_id[name]['original_budget_seconds'] == seconds for name, seconds in renderer.ORIGINAL_SECONDS.items())
    assert data['observations'][len(new_observations):] == previous['observations']
    assert data['retained_prior_ledgers'][:-1] == previous['retained_prior_ledgers']
    assert (ROOT / 'scripts/hia_current_status.py').read_bytes() == renderer_before
    save(HERE / 'input-v27.json', data)
    save(ROOT / 'docs/HIA_CURRENT_STATUS_INPUT.json', data)
    save(HERE / 'HIA_CURRENT_STATUS_RESULT.json', result)
    save(ROOT / 'docs/HIA_CURRENT_STATUS_RESULT.json', result)
    markdown = renderer.render(data, result)
    (HERE / 'HIA_CURRENT_STATUS.md').write_text(markdown)
    (ROOT / 'docs/HIA_CURRENT_STATUS.md').write_text(markdown)
    review = {'schema': 'hepta.current-status.v27.update-review.v1', 'status': 'PASS_LEDGER_CONSISTENCY_ONLY',
        'prior_input': pin(prior_raw), 'renderer_unchanged': pin(renderer_before),
        'full_original_gate_rows_retained': 32, 'full_prior_observations_retained': len(previous['observations']),
        'new_observations': len(new_observations), 'complete_api_responses': 28,
        'api_capture_clock': capture['clock'], 'complete_report_count': len(current_pins),
        'all_five_current_artifact_roles_unknown': all(x is None for x in data['frozen']['artifacts'].values()),
        'all_ten_requirements_open': True, 'original_budget_constants_unchanged': True,
        'original_failures_relabelled': False, 'native_tests_executed_by_update': False,
        'main_merged_or_installed_image_activated': False,
        'input': pin((HERE / 'input-v27.json').read_bytes()), 'result': pin((HERE / 'HIA_CURRENT_STATUS_RESULT.json').read_bytes()),
        'page': pin((HERE / 'HIA_CURRENT_STATUS.md').read_bytes())}
    save(HERE / 'update-review.json', review)
    print(json.dumps(review))

if __name__ == '__main__':
    main()
