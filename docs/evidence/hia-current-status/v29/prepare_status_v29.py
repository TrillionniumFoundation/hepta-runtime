"""Generate the next status ledger from complete retained data only."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json

ROOT = Path(__file__).resolve().parent
BASE = 'c12cc45a3e429e1cf652daa1fa4cff80af995dd9'
F30 = 'cba82f3bfc9b9ca849d48227d4fcc38dedc5f113'
D30 = 'cebadcf62caa95c50ba989751963c5edc82b42de'
R10 = '01ab246fa19ce190db2969c1956d425c265bbbcc'
PREFIX = 'docs/evidence/hia-current-status/v29/'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + '\n')

def main():
    before_raw = (ROOT / 'before/input.json').read_bytes()
    assert pin(before_raw) == {'bytes': 609716,
        'sha256': '5edcdcac87f768adda95cd4732ec787eeff89d7f0dceea5b914309f304735058',
        'git_blob': 'd5d4b2c86ddddd2a040f43a5223aefefb62479f7'}
    renderer_raw = (ROOT / 'before/renderer.py').read_bytes()
    assert pin(renderer_raw)['git_blob'] == '2a29d4fef0a354458e3a42ae0c48a66f4130df94'
    original = json.loads(before_raw)
    capture_raw = (ROOT / 'github-capture-v2.json').read_bytes()
    capture = json.loads(capture_raw)
    captured = {row['path']: row['response'] for row in capture['responses']}
    assert len(captured) == len(capture['responses']) == 20
    used = []
    def captured_fetch(path):
        assert path in captured and path not in used, path
        used.append(path)
        return copy.deepcopy(captured[path])
    spec = importlib.util.spec_from_file_location('retained_status_renderer', ROOT / 'before/renderer.py')
    renderer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(renderer)
    data = copy.deepcopy(original)
    data['frozen']['repositories'] = {'Hepta': F30, 'hepta-runtime': R10}
    assert data['frozen']['artifacts'] == {'compiler': None, 'checker': None,
        'catalog': 'bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26',
        'runtime_image': None, 'worker_sources': None}
    data['github_tracks'] = [{'repository': row['repo'], 'candidate_ref': row['ref'],
                              'run_ids': row['runs']} for row in capture['tracks']]
    data = renderer.refresh_github(data, captured_fetch)
    assert set(used) == set(captured) and len(used) == 20
    data['observed_at'] = capture['end']['current_time'].replace(' UTC', 'Z').replace(' ', 'T')
    assert all(value['complete'] for value in data['github_snapshot'].values())
    for repository, sha in data['frozen']['repositories'].items():
        assert data['github_snapshot'][repository]['candidate_head'] == sha
    assert data['gates'] == original['gates'] and len(data['gates']) == 32
    prior = {'published_commit': BASE, **pin(before_raw),
             'path': PREFIX + 'prior-input-v28.json',
             'scope': 'Complete immutable V28 ledger, all32 original gate records and109 prior observations; no earlier failure is overwritten.'}
    data['retained_prior_ledgers'].append(prior)
    data['retained_status_commits'].append(BASE)
    for track in original['github_tracks']:
        existing = data['retained_additional_workflow_ids'][track['repository']]
        for run in track['run_ids']:
            if run not in existing:
                existing.append(run)
    data['github_snapshot_capture'] = {'clock': capture['end'],
        'capture_started': capture['start'], 'complete_api_response_count': 20,
        'raw_capture': pin(capture_raw),
        'scope': 'Actual complete branch, main, run and original job responses in the recorded capture window. Other original artifacts retain their own source and time.'}
    report_sources = [
        ('f30-original393-complete-readback.json', '/tmp/hia-f30-original393-full-git-readback-v2/readback.json', 'b6e334ab9ca3fbfee9984844512b37e6c0abcfda'),
        ('d30-original-delivery-complete-readback.json', '/tmp/d30-complete-git-readback-v1/readback.json', '744faf6f71a1c67a5470ff50898c7bf33352885d'),
        ('d30-root-independent-delivery-review.json', '/tmp/hia-r10-integration-root-v1/d30-root-review/review.json', '07ba4006f05aa106808aeab2260b48531112b1ac'),
        ('r10-original195-independent-readback.json', '/tmp/hia-r10-integration-root-v1/original195-complete-readback/independent-original195-review.json', '51223f3772a844bc9f4d29d84942fd6f787cb2b6'),
        ('r10-final430-independent-readback.json', '/tmp/runtime-r10-final-430-prepare-v1/independent-complete-readback.json', '34142e9b5cc31cd08cfc3e0b92b12c1d38bc440e'),
        ('r10-official-source-admission-complete-readback.json', '/tmp/runtime-r10-original-ci-watch-v1/admission/complete-readback.json', None),
        ('r10-official-source-admission.json', '/tmp/runtime-r10-original-ci-watch-v1/admission/selected/admission.json', None),
        ('r10-official-source-admission-semantic-summary.json', '/tmp/runtime-r10-original-ci-watch-v1/admission/semantic-summary.json', 'db0ff58201c0fdd8dae02e2533bec0a4eae0ec5f'),
        ('r10-common-original-cold-owner.json', '/tmp/runtime-r10-original-ci-watch-v1/common-failure/owner-decoded.json', None),
        ('r10-common-original-cold-complete-readback.json', '/tmp/runtime-r10-original-ci-watch-v1/common-failure/complete-readback.json', None),
        ('f30-source49-original-failure.json', '/tmp/f30-source49-original-v1/preliminary-failure.json', None),
        ('f30-source49-original-complete-readback.json', '/tmp/f30-source49-original-v1/central-full-read.json', None),
        ('f30-four-original-cold-owner-review.json', '/tmp/hia-f30-original-small-evidence-a0c846c577cc-v1/OWNER-REPORT.json', 'a9cb20ca285c39a732212d538a413bc7e45b9947'),
        ('d30-original-native-owner-review.json', '/tmp/hia-r10-integration-root-v1/d30-original-failures/native-owner-review.json', None),
        ('d30-original-transport-owner-review.json', '/tmp/hia-r10-integration-root-v1/d30-original-failures/transport-owner-review.json', None),
        ('r9-original-rust-complete-jobs.json', '/tmp/hia-r10-integration-root-v1/r9-original-rust-current-jobs-2208.json', None),
        ('r9-original-rust-full-job.log', '/tmp/hia-status-v29-root/r9-original-rust-full-job.log', '594446ac19cde91dc7bb80b15c1b415b1964c329'),
        ('r10-published-ref.json', '/tmp/hia-r10-integration-root-v1/r10-published-ref.json', None),
        ('r10-final-tree-review.json', '/tmp/hia-r10-integration-root-v1/final-tree-review.json', '3abb5e544f237f7b1cb1749fa665611e503659b3'),
        ('r10-original195-custody-published.json', '/tmp/hia-r10-integration-root-v1/original195-custody-v1/PUBLISHED.json', 'c0fe2b572ef62b78fe72e3de668c28d325e2b285'),
    ]
    new_reports = []
    output = ROOT / 'output'
    for name, local, expected in report_sources:
        raw = Path(local).read_bytes()
        p = pin(raw)
        if expected is not None:
            assert p['git_blob'] == expected, name
        target = output / PREFIX / 'reports' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        row = {'repo': 'TrillionniumFoundation/hepta-runtime',
               'path_in_current_status_update': PREFIX + 'reports/' + name,
               **p, 'url': 'https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/' + p['git_blob'],
               'scope': 'Complete report in its recorded source, host and original budget; no qualification is transferred to another candidate.'}
        new_reports.append(row)
    data['new_complete_report_pins'].extend(new_reports)
    new_observations = [
        {'object': 'Published F30 / actual D30 / final R10 source tuple',
         'detail': f'F30 {F30}, actual sole-parent delivery D30 {D30}, and final Runtime {R10} are published on their separate candidate branches. R10 binds144 relation rows,136 original-domain paths,66 native-absent paths and35 reviewed overlays while retaining109 prior rows. The final derivation changes exactly5 files from functional6f27ba1905172d83ccd8153c7b1d848a5938eda3; all29905 other leaves and modes are identical. This is the current source tuple; the following older version observations retain their original historical scope.'},
        {'object': 'R10 original195 passed and complete result is retained',
         'detail': 'Actual pocket4 job1a242ffe57b-e37d-b5fa passed all195 original controls in9 groups,55.164166895 seconds. Author300/module60/cleanup3 limits are unchanged. All314 input sources and9 controls keep their complete bytes and9 identity fields. Runtime63d849b81584d9cfe332c58cdf006a1967c08ae2 retains49 complete actual-result files, the independent full-method reader, full final-source proof and the initial mode0600-versus0644 precheck failure that happened before author/tests. The full original convenienceZIP is not claimed independently read; the separately transferred complete actual-result packet is. No native owner or installed qualification follows from195 source controls.'},
        {'object': 'Final R10 actual430 source controls passed',
         'detail': 'Actual pocket4 job1a24326ae98-e37d-ba6c ran the same final01ab source:376 original controls plus6 public-entry and48 aggregate controls,15 groups/430 total,11.279048773 test seconds and11.311647858 controller seconds. Complete1015069-byte ZIP contains57 members/1482324 decoded bytes; every raw method ID matches its complete source AST. All211 selected source files and199 retained files have identical before/after bytes/modes/9 fields. Original900 CI budget, development300/module60 andcleanup3 are unchanged; all15 owners report PID/start, terminal/reap, ECHILD and final empty membership. These are source controls; the original13/20/39 native business domains are not inferred executed by them.'},
        {'object': 'F30 repairs actual original source admission failures',
         'detail': 'F30 changes exactly the integer div/rem comparison identity admission and the complete current-source packaging inverse. Original393 controls actually passed53.192 seconds in the private original900 envelope. Hepta3e17c9e809827280b86f80d86769162f4cc319e9 preserves41 complete fresh-Git carriers, the full21370781-byte original ZIP and all214 members/52646049 decoded bytes, including both complete identical original result copies and first wrapper/data-reader failures. Both F30 andD30 original source jobs passed the393, qualifier, integer, Source7/Source6 and later gates through48. F30 step49 is FAILURE; its complete8719044-byte ZIP/164 members confirms original3 methods2PASS/1FAIL: derived7574-vm exceeded its actual remaining1660.070377729 seconds inside the original1800 shared wall, terminated at1660.128368716 withSIGTERM/-15 and.050740754/5 cleanup. Progress has4309 complete start/stop pairs and the4310th started; there is no natural complete candidate terminal, so no semantic discrepancy is inferred. Both7574 independent oracles and original248 VM passed. All130 source pins remained stable. D30 step49 is running at the API capture; later F30 source work continues. No private pass replaces unfinished original CI.'},
        {'object': 'D30 complete original delivery is independently retained',
         'detail': 'The actual original seven-stage derivation completed63.379136880/180 seconds with.005869096/3 cleanup,47 tools and4852 nodes. All163 actual calls and887 execveat records are retained; two full frontend builds match and seven initial roots add no new roots. D30 changes only two manifest files among13 original delivery files, keeping11 byte-identical. Heptaa4598affaf3fd703755002f154d4eb148c267e08 preserves112 full fresh-Git carriers, both whole original ZIPs,1020 original members and46 metadata files; the complete root independent reader and all36 input identities are also retained. Whole cold and installed Runtime qualification remain false.'},
        {'object': 'F30 four original cold failures remain failures',
         'detail': 'Verified47425661963,Formal47425661964 and both Core47425662070 native domains exceeded their unchanged180-second cold owners:180.005870791,180.001131721,180.010944626 and180.007504383 seconds. Their distinct original toolchain owners passed. All four native cleanup owners completed within3 with matched PID/start terminal/reap, ECHILD and empty final scans. Hepta2aebec928f9dc9db322b28ea36d1cf126271fbfb retains four full logs, four complete central directories and36 complete small original members; giant whole archive body hashes are not claimed verified. All later skipped gates retain their original outcomes.'},
        {'object': 'D30 native and transport first failures are actual cold180 timeouts',
         'detail': 'Core47429008433/native145377049969 has toolchain50.898656247/180 PASS then cold180.007714557/180 status2/124 and.004942045/3 cleanup. Transport145377049467 has toolchain69.446164532/180 PASS then cold180.008164648/180 status2/124 and.020234460/3 cleanup. All original PID/start identities were reaped with ECHILD and empty final scans. The native660040-byte ZIP and22 members were fully read; the transport314854509-byte archive was read only for its complete2118-member central directory and8 full selected members. Both original full job logs and all selected raw evidence are retained in this status update. Later missing cold outputs are dependent failures.'},
        {'object': 'D30 Formal succeeds while verified is cancelled',
         'detail': 'At the complete live capture, D30 Formal47429008395/job145377049042 is SUCCESS with every original step successful. D30 verified47429008293/job145377048038 is CANCELLED even though original steps7-11, including final ELF/ABI/range/SIMD/negative checks and artifact uploads, are SUCCESS; the API shows post-setup skipped and supplies no cancellation cause. Its cancellation is not relabelled as whole success or timeout. Full bounded formal and loaded-image semantics require their exact original artifacts and do not establish production checker soundness by job colour.'},
        {'object': 'R9 original Rust exact-head CI completed successfully',
         'detail': 'Original R9 run47412595037/job145319798041 completed SUCCESS on exact1159faf8602e7b34fe887af7f87222d88a332eb8. Full1330527-byte raw log594446ac19cde91dc7bb80b15c1b415b1964c329 preserves both feature configurations, checks/clippy and release builds. All-features nextest passed2768 with46 original skips; no-default-features passed2722 with34 original skips. The push prospective-merge job is skipped. These are R9 results, not R10 or a zero-skip whole-chain result.'},
        {'object': 'R10 original CI has progressed beyond source admission',
         'detail': 'All four natural push workflows for01ab are captured with their complete original jobs: explicit47438467517, common47438467651, Rust47438467625 and regular native47438467550. Current source admission145409651724 and original Unix controls145410183193 are SUCCESS. Its original23779-byte artifact15896458076 was fully read:34 members/81056 decoded bytes, all430 source IDs plus12 separate relation controls passed. Admission binds29910 Runtime files and8603 D30 files. The historical public58 original compiler scope remains d3e2c90173cf733e42b299d0c4274df4b593a12f; common is a separate actual F30/D30/R10 domain. The common job145409651663 original step18 failed. Subsequent full304778614-byte original ZIP/2232-member readback confirms cold180.010017337/180 status2 and.019387088/3 cleanup with all4 PID/start identities reaped, ECHILD and an empty final scan; its toolchain76.108319076/180 passed. The outer360 observer did not time out. Dependent original19-22 skipped. Current and regular preparation step9 and Rust nextest remain running in the capture. No historical compiler pass is inherited into the current compiler chain, and no unchanged head was retried or alternate budget substituted.'},
        {'object': 'Current catalog is bound; loaded-image roles still need original installation evidence',
         'detail': 'The current F30/R10 source catalog retains full233965-byte SHA256bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26. Compiler image, checker image, loaded Runtime image and installed Worker source roles remain explicit null values. Neither a source-tree SHA, old installed image nor staged release is promoted into a current loaded-image identity. The unchanged renderer keeps all10 broad requirements OPEN until their complete original gates bind the same frozen artifacts.'},
        {'object': 'Status update preserves all original closure rules and earlier failures',
         'detail': 'The complete renderer21266B/2a29d4fe and both existing test modules are unchanged. The prior complete V28 ledger, all32 gate objects, all109 historical observations and306 prior report references are retained. The new page is generated from20 complete actual API responses and exact full reports, with no native execution, deployment, main merge or changed qualification budget.'},
    ]
    data['observations'] = new_observations + data['observations']
    data['corrections'].append({'corrected_commit': BASE, 'input_sha256': pin(before_raw)['sha256'],
        'observed_at': data['observed_at'], 'object': 'Published F30/D30/R10 and actual original source, cold and Rust outcomes',
        'reason': 'Retain the complete prior ledger and every historical gate and observation. Add current exact-source results without borrowing old successes, raising original budgets or identifying source hashes as loaded image hashes.'})
    result = renderer.assess(data)
    assert result['all_blockers_closed'] is False and result['identity_complete'] is False
    assert len(result['requirements']) == 10 and all(row['status'] == 'OPEN' for row in result['requirements'])
    assert data['gates'] == original['gates']
    assert data['observations'][len(new_observations):] == original['observations']
    assert data['new_complete_report_pins'][:len(original['new_complete_report_pins'])] == original['new_complete_report_pins']
    write_json(output / 'docs/HIA_CURRENT_STATUS_INPUT.json', data)
    write_json(output / 'docs/HIA_CURRENT_STATUS_RESULT.json', result)
    page = output / 'docs/HIA_CURRENT_STATUS.md'
    page.write_text(renderer.render(data, result))
    (output / PREFIX / 'prior-input-v28.json').write_bytes(before_raw)
    (output / PREFIX / 'github-capture.json').write_bytes(capture_raw)
    (output / PREFIX / 'github-capture-223033.json').write_bytes((ROOT / 'github-capture-223033.json').read_bytes())
    for path in sorted((ROOT / 'evidence/d30-original-failures').glob('*')):
        if path.name == 'INDEX.json' or path.suffix == '.base64':
            target = output / PREFIX / 'd30-original-failures' / path.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    for name, source_path in (
        ('strict_original_owner.js', '/tmp/hia-f30-original-small-evidence-a0c846c577cc-v1/readers/strict_owner.js'),
        ('read_original_zip_ranges.py', '/workspace/scratch/a0c846c577cc/source49-hotpath-source-review-v1/f28-verified-original-v1/read_original_zip_ranges.py'),
    ):
        (output / PREFIX / name).write_bytes(Path(source_path).read_bytes())
    (output / PREFIX / 'prepare_status_v29.py').write_bytes(Path(__file__).read_bytes())
    review = {'schema': 'hepta.hia.status-v29.generation-review.v1',
        'base_commit': BASE, 'captured_at': data['observed_at'],
        'frozen': data['frozen'], 'retained_gate_objects': 32,
        'retained_prior_observations': len(original['observations']),
        'new_observations': len(new_observations), 'retained_prior_report_references': len(original['new_complete_report_pins']),
        'new_complete_reports': len(new_reports), 'complete_original_api_responses': len(used),
        'renderer': pin(renderer_raw), 'whole_renderer_unchanged': True,
        'all_closure_requirements_open': True, 'all_blockers_closed': False,
        'native_or_rust_executed': False, 'old_tests_reexecuted': False,
        'verification_scope': 'Data generation with the exact unchanged original renderer and complete captured inputs; previous test results are not represented as reexecuted.',
        'outputs': [{ 'path': str(path.relative_to(output)), **pin(path.read_bytes()) }
                    for path in sorted(output.rglob('*')) if path.is_file()
                    and path != output / PREFIX / 'generation-review.json']}
    write_json(output / PREFIX / 'generation-review.json', review)
    print(json.dumps({'status':'GENERATED_WITH_ORIGINAL_UNCHANGED_RENDERER',
        'observed_at':data['observed_at'],'all_blockers_closed':False,
        'files':len(review['outputs'])+1,'new_observations':len(new_observations),
        'input':pin((output/'docs/HIA_CURRENT_STATUS_INPUT.json').read_bytes()),
        'page':pin(page.read_bytes()),'generation_review':pin((output/PREFIX/'generation-review.json').read_bytes())}))

if __name__ == '__main__':
    main()
