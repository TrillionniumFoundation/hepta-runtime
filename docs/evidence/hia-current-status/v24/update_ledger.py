"""Retain original gate objects while adding exact scoped F23/F24 and R8 observations."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
spec = importlib.util.spec_from_file_location('original_hia_current_status',ROOT/'scripts/hia_current_status.py')
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)

def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def main():
    prior = renderer.load(ROOT/'input-v23.json')
    published = renderer.load(ROOT/'input-v22-published.json')
    retained_fields = lambda rows: [{k:v for k,v in row.items() if k != 'detail'} for row in rows]
    assert retained_fields(prior['gates']) == retained_fields(published['gates']) and len(prior['gates']) == 32
    prior_detail_changes = [a['id'] for a,b in zip(prior['gates'],published['gates']) if a.get('detail') != b.get('detail')]
    data = copy.deepcopy(prior)
    data['frozen']['repositories']['Hepta'] = '19770161b2589ff80457482f96f8006b3da81693'
    assert data['frozen']['repositories']['hepta-runtime'] == '3b623b54cc5326736f6e23a5ca826f0de7c68326'
    assert data['frozen']['artifacts'] == {'compiler':None,'checker':None,
        'catalog':'bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26',
        'runtime_image':None,'worker_sources':None}
    api = ROOT/'api-f24-current'
    paths = json.loads((api/'paths.json').read_bytes())
    captures = {row['path']:json.loads((api/row['file']).read_bytes()) for row in paths}
    data['github_tracks'] = json.loads((api/'tracks.json').read_bytes())
    data = renderer.refresh_github(data,lambda path:copy.deepcopy(captures[path]))
    assert all(row['complete'] for row in data['github_snapshot'].values())
    stamp = json.loads((api/'capture-clock.json').read_bytes())['current_time']
    data['observed_at'] = stamp.replace(' UTC','Z').replace(' ','T')
    data.setdefault('retained_additional_workflow_ids',{}).setdefault('hepta-runtime',[])
    if 47239181793 not in data['retained_additional_workflow_ids']['hepta-runtime']:
        data['retained_additional_workflow_ids']['hepta-runtime'].append(47239181793)
    prior_f23_runs = (47297357679,47297357803,47297357576,47297357579,47316838380,47316838438)
    for run in prior_f23_runs:
        target = data['retained_additional_workflow_ids'].setdefault('Hepta',[])
        if run not in target: target.append(run)
    prefix = 'docs/evidence/hia-current-status/v24'
    data['retained_unpublished_candidate_ledgers'] = [
        {'path':prefix+'/input-v23-unpublished.json',**pin((ROOT/'input-v23.json').read_bytes()),
         'scope':'Complete unpromoted V23 candidate retained; its gate objects remain unchanged.'}]
    data['github_snapshot_capture'] = {
        'source':'Complete read-only connector API responses followed by the unchanged original renderer refresh function.',
        'paths':paths,'responses_sha256':renderer.digest(captures),
        'original_generator_git_blob':'41b77042ac4960a10e92b256fad896d6796024c7',
        'contains_credentials':False,'prior_capture':prior.get('github_snapshot_capture'),
        'current_capture_path':prefix+'/api-f24-current','prior_F23_capture_path':prefix+'/api-current',
        'actual_observation_utc':data['observed_at']}
    observations = [
      ('Parent F23 exact product baseline',
       'Hepta F23 commit9bc700ad066756e89f02071f6796804fd7fb21d9/tree3bec677c931562458f2351f4bb98c9ef02bd0c32 contains8599 files/563683947 bytes and the14 approved changes over F22. The native domain remains1897 files. Source/catalog identity is explicit, while compiler/checker/loaded runtime image/Worker aggregates for the complete final tuple remain UNKNOWN. Runtime staging remains3b623b54cc5326736f6e23a5ca826f0de7c68326; neither candidate is a main merge or installed-image activation.'),
      ('F23 original CI cold failures under original budgets',
       'Original Formal run47297357803/job144920088847 and Core run47297357576/native job144920088277 both failed original step7. Formal native toolchain63.961000296/180 passed, then cold180.009010475/180 timed out; Core toolchain109.331023086/180 passed, then cold180.006354543/180 timed out. Original cleanup3 seconds completed in.033285752 and.039268334 seconds with ECHILD. Full original ZIPs317547603/230456472 bytes were reread and every2158/2072 member CRC/SHA checked; all1897 native-source bytes match F23. Full selected original streams, manifests and owner receipts are preserved atHepta eb43faf56d5e68b5cf1889bd9cc0c93e847843e3. No original180 failure is closed by scoped authoring or later diagnostics.'),
      ('F23 ROG original coordinator rc74 and scoped direct diagnostic',
       'Original ROG job1a24031ebd5-e37d-889a failed step7 at49.405271645 seconds with coordinator rc74, then four dependent original commands were SKIPPED_DEPENDENCY. The inner owner had actually exited0 in32.723097265 seconds. A distinct single-bootstrap diagnostic1a240592ac1-e37d-8ad1 later passed52.788432687 seconds and produced the full128-byte HIATBIK1 receipt, but used a different cwd/stdio/process context. Its success does not close original coordinator rc74. Complete originals, scoped diagnostic and actual postfailure47-tool equality are retained; at-failure metadata and the original inner128 bytes were not captured. No causal fault or quota diagnosis is retroactively inferred.'),
      ('F23 original Source33 error and exact hosted input fix',
       'Original Source33 ran977 tests in2632.695 seconds and failed with one ERROR: declared Slot builder input tests/test_hia_slot_vm_oracle_independence.py was omitted from hosted SOURCE_FILES. The candidate adds only53 bytes to tools/hia_selfhost_contract.py, from8f0af78108cd60446ddc792f0386b074fbae08ed to595bdbb13d10bbdcc4dd0637571683575fde389e. ROG first attempt ran0 tests due actual default /tmp EDQUOT; the explicit private-host-TMPDIR continuation reproduced the original error and passed all12 original contract plus8 boundary tests in5.148 seconds, full wrapper5.253508133 seconds. Both attempts, original14-member CI ZIP,25-member ROG ZIP and root review are retained at98d5519c66cc02d52efb84214d41ec3f637d8f27. The original977 gate remains failed until the same-domain successor run.'),
      ('F24 nine-file candidate actual native source authoring',
       'The approved9-file candidate combines nominal publication error mapping, the11-byte program fixture selection correction, the new independent13-case policy controls, and the53-byte hosted SOURCE_FILES fix. Unique ROG author1a2408df918-e37d-8f29 actually exited0 with original wrappers2.573533269/60,5.529397712/180 and57.954018093/180; all3-second cleanups completed with ECHILD. Actual native producer generated contract9c067466f69dcd79786e6462b083aecc7571e387, SHAcdba1c39ee3a28932c7616194bcd1d0d35f59d8b52a60e8e0cd1c0f96ff3a388. All9 prepare calls passed with1897 sources,60 phases and479882 qualification nodes. Full product candidate is8600 files/563788399 bytes, projected tree2de877afbc69f2f5dd81028499aec3d63f68014c. At this snapshot there is no F24 product freeze or whole cold/installed qualification; full263-member actual evidence readback is proceeding.'),
      ('Complete V5 same-corpus reader result',
       'Runtime V5 run47303459504/job144940483660 completed. Complete original ZIP57483779 bytes/SHA3279710d821518576be704de597d553251c401fb707752a3ac25371cdbcbc6bb has47 members/93326720 decoded bytes, retained in110 carriers. Root independently read all CRC/SHA and complete144 statements/84 semantic values/4 before-after snapshots, which match. Entry time305.471914860 to220.780901501 seconds is84.691013359 seconds lower (27.724648%); full outer339.711 to256.501/600, with original3-second cleanup complete/ECHILD. Parent materialization32.991057299 seconds lies inside both reader admission-to-reap intervals; no CPU-overlap or cache causal claim. Source/data atddf2a3c9150ccfb507c86361d17e5513cc45de9b and successors preserve all bytes. This600-second AB domain does not certify original900.'),
      ('Original900 same-job-clock successor started exactly once',
       'Root reviewed full candidatea02ac3c02af21e49dd51cbb7d577b70fd86a5c38/treef0f8dc929a10de29babba4cc9589e1a7fcb2419d, sole parent855cae987c8d8938091a353a11d08e9dd827341f and8 exact paths. The7-edit workflow inverse preserves original seal/transport argv,15-minute collector, all subsequent eight groups and installation bytes; complete original Owner methods and3-second cleanup are unchanged. Seal, transport and after-upload final check share one actual Actions job clock, with no stage budget reset.21+1 scoped controls passed; no native qualification inferred. Exactly one trigger now corresponds to run47315807199/attempt1 on the exact head; terminal original900 remains pending. Original run47250918343/job144768560732 remains CANCELLED. Root full reviewfb7c4e92adda16e721784d80fcc5e8d1e2715bab is rooted in Runtime datae505dbff405761f1b94990d54eb10e9bafaacad8.'),
      ('F23 later Source49 remains original1800 throughput blocker',
       'The original Source job continued after the Source33 failure. Step49 completed as FAILURE and its evidence upload50 succeeded;51 through57 succeeded and58 was still executing in the fresh API snapshot. Agent full original artifact reading identifies the shared1800-second matrix deadline,3956/7574 derived VM cases completed and the3957th pending; completed derived observations match their original reference bytes. This new failure is distinct from F22 history, and remains OPEN. Original cases, assertions and budgets are not reduced to improve status.'),
      ('Custody recovery and finite evidence limits',
       'A local execution-host restart erased /tmp; /workspace and remote ROG originals remained. F23 original Actions ZIPs were downloaded again and their original full archive identities verified without repeating native commands. The selected111-file/41100143-byte v2 bundle is complete with42 lossless carriers atHepta eb43faf56d5e68b5cf1889bd9cc0c93e847843e3;24 already uploaded v1 carriers and its incomplete state are also retained. Previously unuploaded local-only comparison or assembly bytes are not claimed as retained. Source33 and V5 complete original archives have their own complete custody.'),
      ('Remaining final integration and P1 scope',
       'Final source/compiler/checker/catalog/actually loaded image binding, same-freeze original cold and install, native Worker/state/recovery/routes/rebuild, original900 and finalR9/195 remain open. Checker soundness/ISA/ELF/ABI-to-loaded-byte proof, full verifier loops/calls/multiple memory/allocation/FFI/concurrency coverage, independently checked optimization plans, matched all-cost NDU benefit and same-function footprint measurements remain required. Scoped passing runs do not close these combined requirements.')]
    observations.insert(0,('Current F24 frozen product and original CI',
       'F24 is now exact Hepta19770161b2589ff80457482f96f8006b3da81693/tree2de877afbc69f2f5dd81028499aec3d63f68014c, sole parentF23 and exactly9 product paths,8600 files/563788399 bytes. Root independently read all263 members/45881266 decoded bytes from the actual7327838-byte authoring ZIP, all112 version-pinned transport chunks, full before/after Merkle trees, three original owners and all native generation inputs/outputs; root report805c22e4a39d88eeac8da48e2637f65b1c774fcb. Exactly one private-branch fast-forward started the unchanged original workflows: Core47316838631, Formal47316838329, verified47316838399, derivation47316838318, record47316838380 and privilege47316838438. Complete cold, original977 and7574 domains, installation, default Worker and same-freeze delivery remain pending; the source-authoring result alone does not qualify them.'))
    observations[5] = (observations[5][0],observations[5][1].replace('At this snapshot there is no F24 product freeze or whole cold/installed qualification; full263-member actual evidence readback is proceeding.','The subsequent complete263-member root readback passed and the exact product was frozen as19770161b2589ff80457482f96f8006b3da81693. Whole original cold and installed qualification remain pending.'))
    data['observations'] = [{'object':obj,'detail':detail} for obj,detail in observations] + data['observations']
    additions = [
       ('Hepta','710e8485019dadc81486b36cadc15dd4ecb6c5bc','f24-root/actual-authoring-root-review.json','Root independent complete263-member actual F24 native authoring archive; all112 version-pinned transport reads and full8600-source Merkle tree. Source-authoring scope only, original whole cold and install still required.'),
       ('Hepta','eb43faf56d5e68b5cf1889bd9cc0c93e847843e3','f23-recovery-v2/custody/INDEX.json','111 full selected original failure and diagnostic files in42 complete lossless carriers; full original ZIP verification retained.'),
       ('Hepta','98d5519c66cc02d52efb84214d41ec3f637d8f27','status-v24/root-source33-original-review.json','Root full14-member original977-test failure verification; not a successor gate pass.'),
       ('Hepta','98d5519c66cc02d52efb84214d41ec3f637d8f27','f23-source33-fix-v1/attempt-2/report.json','Actual private-host-temp scoped20 controls and original error reproduction; original977 gate remains open.'),
       ('hepta-runtime','ddf2a3c9150ccfb507c86361d17e5513cc45de9b','runtime-ab-v5-review/root-actual-v5.json','Root full original V5 AB47-member archive,144 statements/84 values and4 equal snapshots;600-second scope only.'),
       ('hepta-runtime','e505dbff405761f1b94990d54eb10e9bafaacad8','runtime-r8-original900-root-review/report.json','Exact original900 candidate source review; actual900 terminal result pending.')]
    for repo,commit,path,scope in additions:
        p = pin((WORK/path).read_bytes())
        data['new_complete_report_pins'].append({'repo':'TrillionniumFoundation/'+repo,'commit':commit,
          **p,'url':'https://api.github.com/repos/TrillionniumFoundation/'+repo+'/git/blobs/'+p['git_blob'],'scope':scope})
    data['corrections'].append({'corrected_commit':'2900f95532618185dc1016f1ca5370929e4659db',
        'input_sha256':pin((ROOT/'input-v22-published.json').read_bytes())['sha256'],
        'observed_at':data['observed_at'],'object':'Bind F23 original failures and F24 source-authoring scope; retain full V5 and start original900 once',
        'reason':'Preserve all32 original gate identities, conclusions, budgets and evidence fields. Retain V23 explanatory details and the complete published V22 and unpublished V23 histories. Add exact new scope/pins and fresh bounded API observations without promoting absent loaded-image identity, partial tests or altered contexts.'})
    assert data['gates'] == prior['gates']
    assert retained_fields(data['gates']) == retained_fields(published['gates'])
    result = renderer.assess(data)
    assert not result['all_blockers_closed'] and not result['identity_complete']
    assert len(result['requirements']) == 10 and all(row['status']=='OPEN' for row in result['requirements'])
    (ROOT/'input-v24.json').write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n')
    report = {'schema':'hepta.current-status.v24.root-update-review.v1',
        'all32_gate_objects_exactly_equal_to_prior_v23':True,
        'all32_gate_identity_conclusion_budget_evidence_fields_equal_to_published_v22':True,
        'prior_v23_explanatory_detail_changes_retained':prior_detail_changes,
        'prior_unpublished_v23_preserved':pin((ROOT/'input-v23.json').read_bytes()),
        'original_renderer':pin((ROOT/'scripts/hia_current_status.py').read_bytes()),
        'input':pin((ROOT/'input-v24.json').read_bytes()),'api_responses':len(captures),
        'api_complete':all(row['complete'] for row in data['github_snapshot'].values()),
        'requirements_open':10,'all_blockers_closed':False,'unknown_artifact_roles':[k for k,v in data['frozen']['artifacts'].items() if v is None],
        'new_scoped_observations':len(observations),'original_gate_or_native_commands_run':False}
    (ROOT/'update-review.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))

if __name__=='__main__':
    main()
