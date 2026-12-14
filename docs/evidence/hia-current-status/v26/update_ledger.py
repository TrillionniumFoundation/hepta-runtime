"""Refresh F26 facts and exact original failures while retaining every historical gate."""
from pathlib import Path
import copy,hashlib,importlib.util,json

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
spec=importlib.util.spec_from_file_location('unchanged_status',ROOT/'scripts/hia_current_status.py')
renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)

def read(path):return json.loads(path.read_bytes())
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),
                   'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}

def main():
    previous_raw=(HERE/'prior-input-v25.json').read_bytes()
    assert pin(previous_raw)['git_blob']=='7182a8d678b7df7203166999ed9177f6b707c0b4'
    assert pin((ROOT/'scripts/hia_current_status.py').read_bytes())['git_blob']=='41b77042ac4960a10e92b256fad896d6796024c7'
    previous=renderer.load(HERE/'prior-input-v25.json')
    data=copy.deepcopy(previous)
    paths=read(HERE/'api/paths.json')
    captures={r['path']:read(HERE/'api'/r['file']) for r in paths}
    data['github_tracks']=read(HERE/'api/tracks.json')
    data=renderer.refresh_github(data,lambda path:copy.deepcopy(captures[path]))
    assert all(r['complete'] for r in data['github_snapshot'].values())
    data['observed_at']=read(HERE/'api/capture-clock.json')['current_time'].replace(' UTC','Z').replace(' ','T')
    data['frozen']['repositories']['Hepta']='3e09c2e943706e049a8bfdc65a85aaa705ce9e6b'
    assert data['frozen']['repositories']['hepta-runtime']=='3b623b54cc5326736f6e23a5ca826f0de7c68326'
    evidence=HERE/'complete-reports'
    author=read(evidence/'f26-author-root.json')
    assert author['status']=='PASS_SOURCE_AUTHORING_SCOPE' and author['after_tree']=='a1e9a0546f6a5a4c5932a4d1535f991f50087266'
    assert author['all266_complete_members_crc_sha_git_and_mode_equal'] and len(author['exact_changed_paths'])==6
    assert author['all8600_reference_nine_field_stamps_unchanged']
    five=read(evidence/'f26-rog-five/result.json');cold=read(evidence/'f26-rog-cold.json')
    assert five['source_head']==data['frozen']['repositories']['Hepta'] and five['source_tree']==author['after_tree']
    assert five['complete'] and five['all_8602_source_files_unchanged'] and five['cold_and_index_unchanged'] and five['source_git_clean']
    assert not five['all_five_frozen_commands_passed'] and [r['returncode'] for r in five['steps']]==[0,0,0,0,1]
    assert cold['status']=='NATIVE_COLD_SELFHOST_REPLAY_PASS' and cold['returncode']==0
    assert cold['nested_wall_elapsed_ns']==95167995270 and cold['cleanup_wall_elapsed_ns']==17415570
    assert cold['qualification_wall_limit_seconds']==180 and cold['cleanup_wall_limit_seconds']==3
    assert len(cold['checks'])==14 and all(cold['checks'].values()) and len(cold['phases'])==60
    assert len(cold['source_manifest'])==1897
    assert cold['source_manifest']['docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json']==data['frozen']['artifacts']['catalog']
    assert 'ModuleNotFoundError: No module named \'jsonschema\'' in (evidence/'f26-rog-five/step-11.stderr').read_text()
    domains=read(evidence/'f26-three-domain-complete-comparison.json')
    assert domains['source_head']==five['source_head']
    assert domains['all_three_complete_1897_source_manifests_byte_equal']
    assert domains['all_three_complete_47_tool_manifests_byte_equal']
    assert domains['domains']['formal']['actual_job_conclusion']=='success'
    assert domains['domains']['native']['actual_job_conclusion']==domains['domains']['verified']['actual_job_conclusion']=='failure'
    source49=read(evidence/'f25-source49-original-pass-read.json')
    assert source49['status']=='ACTUAL_F25_ORIGINAL_SOURCE49_V4_GATE_PASS'
    assert source49['raw_v3_status']=='HOLD' and not source49['original_v1_qualified'] and not source49['whole_stack_qualified']
    source72=read(evidence/'f25-source72-receipt-readback.json')
    raw72=read(evidence/'f25-source72-all-raw-readback.json')
    assert source72['status']=='ORIGINAL_SOURCE72_AND73_RECEIPTS_CROSSCHECK_PASS'
    assert source72['scope']=='SOURCE_AND_VM_ONLY' and not source72['whole_native_stack_qualified']
    assert raw72['decoded_bytes']==3253557844 and len(raw72['members'])==153
    static=read(evidence/'runtime-v2-root-source-review.json')
    assert static['status']=='EXACT_FOUR_PATH_SOURCE_AND_WORKFLOW_REVIEW_PASS'
    assert static['request']=='68c938c834a7d88be8a902d6039ec9de0e5da9ce'
    assert static['all_original_eight_job_objects_preserved_after_pins']
    eight=read(evidence/'runtime-bytes-new8-result.json')
    sixtyfour=read(evidence/'runtime-bytes-original64-readback.json')
    assert eight['returncode']==sixtyfour['returncode']==0 and not eight['timeout'] and not sixtyfour['timeout']
    assert sixtyfour['source_files']==40 and sixtyfour['source_before']==sixtyfour['source_after']
    assert len(sixtyfour['stamp_fields'])==9
    assert read(evidence/'runtime-bytes-first64-layout-failure.json')['returncode']==1
    batch=read(evidence/'runtime-batch-source30-report.json')
    assert batch['status']=='PASS_SOURCE_CONTROLS' and batch['complete_source_before']==batch['complete_source_after']
    base='/repos/TrillionniumFoundation/'
    for run in [47348539922,47348539863,47348539893,47348540012,47348539852,47348539834]:
        assert captures[base+'Hepta/actions/runs/'+str(run)]['head_sha']==five['source_head']
    assert captures[base+'hepta-runtime/actions/runs/47357168267']['head_sha']==static['request']
    additions=[
      ('F26 frozen source and actual authoring',
       'Hepta F26 3e09c2e943706e049a8bfdc65a85aaa705ce9e6b/tree a1e9a0546f6a5a4c5932a4d1535f991f50087266 contains8602 files/563875787 bytes and exactly six paths above F25. Root completely read the266-member author archive,8600-before/8602-after inventory,53 native preseed calls,seven unchanged bootstrap roots and nine prepare calls. Twelve static controls passed. The stale ordinal7 publish_program digest was regenerated from the exact template. Runtime R9 candidate remains3b623b54cc5326736f6e23a5ca826f0de7c68326. Both mains, old integration PRs, ROG worktrees and installed images remain separately identified; final compiler/checker/runtime-image/Worker-source identities remain UNKNOWN.'),
      ('F26 ROG original five: four passes and new exact environment failure',
       'Unique original-five job1a241764f8c-e37d-9f05 completed in711.621825489 seconds, exit1, without outer timeout. Original cold passed95.167995270/180 internally with.017415570/3 cleanup, all60 phases/479882 nodes and14 checks. Whole step7 took171.245157617 seconds; manifest/CNF2.668737866, ledger1.558197129 and SQLite35.392816405 passed. Original package step11 ran499.751117400 seconds and failed at tools/hia_agent_native_qualification.py:132 importing jsonschema. Full result/request/ten streams were read and retained. All8602 files and cold/index bytes stayed unchanged. The F25 packer rc18 location was crossed; later installed Core edit comparisons executed, but the complete package/install gate remains FAIL.'),
      ('F26 original Formal and unchanged CI cold domains',
       'Formal run47348539863/job145094542126 passed its complete original workflow, including final machine-byte checks, fail-closed proof controls and loaded-byte binding. Its nested cold was144.070100907/180, cleanup.005041720/3. Core native145094544509 timed out180.002503772/180, cleanup.043532014/3; verified-kernels145094542236 timed out180.000429486/180, cleanup.048967006/3. All six bootstrap/cold owners were completely reaped, with no remaining children. Three complete1897-source manifests and47-tool manifests match byte-for-byte. All three ZIP containers872042049 bytes were SHA-checked;47 selected original members and full job logs are durably retained. Unselected large journal bodies are not claimed to have been fully decoded. Natural runner variation does not establish an optimization benefit.'),
      ('F26 other original workflows and dependent stages',
       'Original derive run47348539893 completed successfully. Core cold-native-transport job145094543948 passed. All four record Python versions3.11/3.12/3.13/3.14 and privilege encoding passed. Core Source remains active at the captured API snapshot; its unfinished Source gates receive no result from F25. The native and verified-kernels cold failures caused later original stages to skip; retained upload/report-missing failures are not new independent implementation failures.'),
      ('ROG exact private Git reconstruction and retained infrastructure failures',
       'The first F26 prepare exited127 before Python because its old F25 cwd was absent. A read-only Git probe exited128 because the ancestral shared object store path was absent. Both failures remain recorded. The replacement prepare reconstructed a new private F25 object store from8600 exact bytes and canonical commit524da, applied the unchanged F26 Git pack, and materialized8602 F26 files. Full fsck passed; all34404 nine-field source stamps, complete tree identities, true Python3.14.4 environment and original driver were checked. The original shallow boundary is explicit; no complete-history claim is made. Prepare succeeded in12.474145270/180 seconds; the existing authored source and absent old paths were not rewritten.'),
      ('F25 original Source49 now completely passed with its actual scope',
       'F25 original Source job145020535745 is terminal SUCCESS. Source49 original public v4 gate passed all7822 cases per backend, including7574 derived VM cases; the original capture was1649.765137062/1800 seconds and the unittest stream recorded3 tests in1651.980 seconds. All178 original members/684654961 bytes and23466 raw-to-public projections were read. Raw v3 remains HOLD on the two original248-case GC-count leaves, original_v1_qualified=false and whole_stack_qualified=false. Evidence5ce84181edfd20f247acd78d72756b70fb4cc5eb retains the complete original ZIP. This does not transfer to F26.'),
      ('F25 original Source72/73 complete raw custody after workspace recovery',
       'Original eight tests passed in1663.335 seconds; outer1663.606554925/1800 with3-second cleanup. All15830 VM cases executed1358722 entries. All153 original members/3253557844 bytes are recoverable from13 full Git carriers, custody77237e1dd5e7d8c1dc171a0b39c401b0f0f4daeb. Following workspace loss, all carriers were freshly read and every raw member was read again; the new independent reader checked six natural process seals,82 raw file references,586 consistent source pins and four complete760288413-byte observation streams/four6243557-byte terminal streams. The pre-loss full semantic reader file and its serialized report were lost; their actual prior observations are recorded separately. The original ZIP container is not reconstructed. Scope stays SOURCE_AND_VM_ONLY; no F26 or whole-native qualification transfers.'),
      ('R8 exact original batch and bytes failures, then four-path successor',
       'Original continuation47343316296 passed23 transports and two source preflights but batch145079026616 and bytes145079026650 failed; aggregate145090072822 and installed145090073160 were skipped. A fixed read-only Actions reader47349214998 completely read the688538143-byte original batch artifact and all88720 regular tar members. The nested wide stdout/result recorded PASS, but its child exited1 at the complete namespace guard. Independent source-only reproduction then identified CPython warning-registry version initialization as the reproducible cause. Bytes failed when the held view callback reached the original filesystem callback allowlist. Candidate68c938c834a7d88be8a902d6039ec9de0e5da9ce changes only the two bound adapters, their exact manifest pins, and the workflow branch plus two SHA literals with1/4/8 occurrences. All eight original job objects, commands, dependencies and budgets invert exactly to the prior workflow.'),
      ('R8 successor actual source controls and native continuation in progress',
       'Batch30 source controls passed, preserving original semantic comparisons. Bytes new8 controls passed; both unchanged original source modules then passed64 controls, with all40 complete source identities and nine stat fields unchanged. The first64-run diagnostic layout failure is retained: ten setup cases lacked adjacent profile files; restoring six original identical files fixed that layout. The first new8 run has complete result/streams but no retained before-stat snapshot; the40-file nine-field receipt belongs only to the later64 controls. The unique successor workflow47357168267 is queued/in progress at the captured API snapshot. It preserves the original180-second recipes,45-minute group jobs,60-minute aggregate,360-minute installed job and330-minute installed owner. The prior original900 collector and six successful groups are not rerun. Scope remains R8 with historical compilerd3e2 and explicitly separate installed F16/D16, not F26/R9 or current loaded-image qualification.'),
      ('Cold throughput candidate: native measurement still required',
       'The exact45-group/178-write source transform and full inverse passed4626 model cases. Three current source controls passed after explicitly documented source-history wiring; earlier source-control failures remain retained. Current Core source is1045964 bytes, only2612 below its original1MiB limit, so native construction and complete-original qualification are still required. The exact native author6188c68d56242fb6968346fa7b68e5ef9afb0fea was recovered and freshly rooted inb286e61ccf12edd02889abc3d6bc10746feb79db. No native speedup or measured cost reduction is claimed before the unchanged delivery gates and same-domain cold controls run.'),
      ('Remaining full frozen chain and P1 requirements',
       'Current CI cold180 stability, complete original package/install, same-freeze default Worker/state/recovery/public routing and installed source reconstruction remain required. The bounded Formal profile success does not establish production checker soundness for every ISA/ELF/ABI case. Practical loop/call/multi-memory/allocation/FFI/concurrency support, all machine-plan semantics with real task performance, matched-model/information/budget NDU with all costs and independent net benefit, and same-function cold/hot/incremental/RSS/write/install/cache measurements remain open. Staged R9 observability passes and old loaded-host tool failures remain distinct facts until the current image is qualified and installed.')]
    data['observations']=[{'object':a,'detail':b} for a,b in additions]+previous['observations']
    prefix='docs/evidence/hia-current-status/v26'
    data['github_snapshot_capture']={'source':'Complete read-only connector API responses and unchanged original renderer.',
      'paths':paths,'responses_sha256':renderer.digest(captures),'original_generator_git_blob':'41b77042ac4960a10e92b256fad896d6796024c7',
      'contains_credentials':False,'current_capture_path':prefix+'/api','prior_capture':previous['github_snapshot_capture'],
      'actual_observation_utc':data['observed_at']}
    data['retained_prior_ledgers'].append({'repo':'TrillionniumFoundation/hepta-runtime','commit':'685ba874fa9c1ae5c44e8a3acdee21f0d4e0e82f',
      'path':'docs/HIA_CURRENT_STATUS_INPUT.json',**pin(previous_raw),'scope':'Complete previous V25 ledger retained verbatim.'})
    for repo in ['Hepta','hepta-runtime']:
        prior=data['retained_additional_workflow_ids'].setdefault(repo,[])
        runids=[int(p.split('/actions/runs/')[1]) for p in captures if p.startswith(base+repo+'/actions/runs/') and '/jobs?' not in p]
        for run in runids:
            if run not in prior:prior.append(run)
    complete=[]
    for p in sorted(evidence.rglob('*')):
        if p.is_file():
            row={'repo':'TrillionniumFoundation/hepta-runtime','path_in_current_status_update':str(p.relative_to(ROOT)),**pin(p.read_bytes()),
               'scope':'Complete original report or source-control diagnostic; exact limits stated in retained observation.'}
            row['url']='https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/'+row['git_blob']
            complete.append(row)
    data['new_complete_report_pins'].extend(complete)
    data['corrections'].append({'corrected_commit':'685ba874fa9c1ae5c44e8a3acdee21f0d4e0e82f','input_sha256':pin(previous_raw)['sha256'],
      'observed_at':data['observed_at'],'object':'F26 freeze, original scoped pass/failure facts and R8 exact continuation',
      'reason':'Retain all32 historical gate records exactly. Current scoped successors, real failures and unknown whole-image identities remain separate.'})
    assert data['gates']==previous['gates'] and len(data['gates'])==32
    result=renderer.assess(data)
    assert not result['all_blockers_closed'] and not result['identity_complete']
    assert len(result['requirements'])==10 and all(r['status']=='OPEN' for r in result['requirements'])
    review={'schema':'hepta.current-status.v26.root-update-review.v1','original_renderer':pin((ROOT/'scripts/hia_current_status.py').read_bytes()),
      'prior_input':pin(previous_raw),'all32_historical_gate_objects_unchanged':True,'complete_api_responses':len(captures),
      'complete_reports':len(complete),'new_scoped_observations':len(additions),'actual_observation_utc':data['observed_at'],
      'all_blockers_closed':False,'requirements_open':10,'source_or_native_commands_executed_by_update':False}
    outputs={'input-v26.json':data,'HIA_CURRENT_STATUS_RESULT.json':result,'update-review.json':review}
    for name,value in outputs.items():
        (HERE/name).write_text(json.dumps(value,indent=2,ensure_ascii=False,allow_nan=False)+'\n')
    (HERE/'HIA_CURRENT_STATUS.md').write_text(renderer.render(data,result))
    print(json.dumps(review,sort_keys=True))

if __name__=='__main__':main()
