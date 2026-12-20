"""Hash and package a non-executable plan; no scientific modules imported."""
from pathlib import Path
import ast
import hashlib
import json
import zipfile

P = Path(__file__).resolve().parents[1]

def pin(path):
    b = path.read_bytes()
    return {'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()}

def put(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as f:
        json.dump(obj, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write('\n')

def main():
    refs = []
    origins = (
        ('kinetix', 'KINETIX_OFFICIAL_TREE_BLOBS.json', 'FLAIROx/Kinetix', '80ee9c292837c825cafaf9889323fdcc212efd1b'),
        ('author_logs', 'AUTHOR_OFFICIAL_TREE_BLOBS.json', 'RikiyaT/lm_understand-logs', '4d09ba6d6a7e891dd8063974dfe81b3d78e3494f'))
    for folder, tree_file, repo, commit in origins:
        expected = {r['path']: r for r in json.loads((P/'references'/tree_file).read_bytes())}
        for f in sorted((P/'references'/folder).rglob('*')):
            if not f.is_file(): continue
            rel = str(f.relative_to(P/'references'/folder)); data = f.read_bytes()
            blob = hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            assert blob == expected[rel]['git_blob_sha'] and len(data) == expected[rel]['bytes'], rel
            refs.append({'local_relative_path':'references/'+folder+'/'+rel, 'repository':repo,
                'commit':commit, 'upstream_path':rel, **pin(f), 'git_blob_sha':blob,
                'source_url':'https://github.com/'+repo+'/blob/'+commit+'/'+rel})
    put(P/'preparation/REFERENCE_MANIFEST.json', {'files':refs,'all_fixed_commit_Git_blob_identities_verified':True})
    old_path = P/'references/prior_20261104/reproduced/exact_replay_results.json'
    old = json.loads(old_path.read_bytes())
    put(P/'preparation/PRIOR_ROUNDED_F64_WORD_HASHES.json', {'historical_event_only_not_reexecuted':True,
        'source':pin(old_path), 'baseline_tensor_sha256':old['car']['baseline_tensor_sha256'],
        'old_exact_replay_claim_boundary':old['car']['claim_boundary']})
    storage=[]
    for name in ('ppo_final_seed0.npz','edited_actor.npz'):
        path=P/'references/author_logs/exp4_fix_car/networks'/name; headers=[]
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                with z.open(info) as f:
                    pre=f.read(8); assert pre[:6]==b'\x93NUMPY'
                    nsize=2 if pre[6]==1 else 4; n=int.from_bytes(f.read(nsize),'little'); assert 0<=n<=65536
                    headers.append({'name':info.filename,'npy_header':ast.literal_eval(f.read(n).decode().strip()),
                                    'uncompressed_bytes':info.file_size})
        storage.append({'file':name,**pin(path),'headers':headers})
    put(P/'preparation/AUTHOR_STORAGE_HEADER_AUDIT.json', {'operation':'stdlib ZIP/header read only; no numerical array loading',
        'files':storage,'new_weight_construction_or_forward_or_simulation':0})
    sources=[]
    for f in sorted((P/'source').glob('*.py')):
        ast.parse(f.read_bytes(),filename=f.name)
        sources.append({'path':str(f.relative_to(P)),**pin(f),'AST_parsed_not_imported':True})
    put(P/'preparation/SOURCE_MANIFEST.json',{'files':sources,'quality_runtime_execution':0,
        'only_static_import_inventory_and_pure_IO_preparation_scripts_executed':True})
    closure=json.loads((P/'preparation/IMPORT_INVENTORY_R6_COMPLETE.json').read_bytes())
    assert not closure['missing_source_files'] and len(closure['files'])==37
    protocol={
        'schema':'hepta.public_car.independent_three_arm.prepared.v1',
        'status':'PREPARED_NOT_EXECUTABLE_RUNTIME_AND_RELEASE_PENDING','execute_allowed':False,
        'root_release_pin':None,'runtime_lock_pin':None,'runtime_qualification_pin':None,
        'final_F32_candidate_words_pin':None,'master_seed':None,'entropy_acquisitions':0,
        'author_original_1024_episode_replay':False,'author_original_harness_available':False,
        'source_manifest_pin':pin(P/'preparation/SOURCE_MANIFEST.json'),
        'reference_manifest_pin':pin(P/'preparation/REFERENCE_MANIFEST.json'),
        'method_pin':pin(P/'METHOD_ZH.md'),
        'old_baseline_word_pin':pin(P/'preparation/PRIOR_ROUNDED_F64_WORD_HASHES.json'),
        'arms':['raw_ppo','rounded3sig_noedit','edited'],
        'level':'l/h2_car_ramp','observation_dim':679,'action_channel_dims':[3,3,3,3,2,2],
        'episode_decision_horizon':256,'episodes_per_arm_per_configuration':1024,
        'configurations':[{'name':'main','frame_skip':2},{'name':'predeclared_sensitivity','frame_skip':1}],
        'new_common_numeric_contract':{'backend':'cpu','parameter_and_observation_dtype':'F32',
            'jax_enable_x64':False,'jax_default_matmul_precision':'highest',
            'author_private_harness_dtype_equivalence_not_asserted':True},
        'score':{'primary':'main edited_minus_rounded3sig_noedit success fraction',
            'all_three_pairwise_contrasts_in_each_configuration':True,
            'native_shaping_scale':0.1,'counterfactual_same_trajectory_scale':0.2,
            'host_return_summation':'math.fsum of saved per-step F32 rewards',
            'counterfactual_return_not_an_original_harness_replay':True,
            'statistics':['paired win/tie/loss','exact two-sided McNemar on discordants',
                          'marginal Wilson95','paired bounded-difference Hoeffding95'],
            'no_selection_of_better_configuration_or_return_scale':True},
        'seed_rule':{'before_seed':['code','inputs','environment qualification','actual F32 words','root release'],
            'master_seed_domain':'one 32-bit unsigned seed, not yet obtained',
            'rng':'explicit threefry2x32 JAX PRNGKey; fold_in episode0..1023; domains reset0/action1/physics2; then step0..255',
            'same_keys_across_all_arms_and_configurations':True,
            'unknown_original_author_seed_disjointness_not_claimed':True},
        'logical_quality_limits':{'episodes':6144,'actor_apply_and_env_steps_upper_bound_each':1572864,
            'physics_substeps_upper_bound':2359296,'six_channel_categorical_components_upper_bound':9437184,
            'new_optimization_or_training_steps':0},
        'quality_resources_proposed_not_yet_qualified':{'worker_CPU_soft_seconds':480,'worker_CPU_hard_seconds':481,
            'owner_wall_seconds':540,'Colab_timeout_seconds':600,'address_space_bytes':4294967296,
            'RSS_bytes':3221225472,'output_total_bytes':16777216,'individual_output_file_bytes':8388608,
            'minimum_free_bytes':2147483648,'automatic_retry':False},
        'metadata_probe_proposed':{'source':'source/runtime_metadata_probe.py','CPU_seconds':15,'wall_seconds':30,
            'address_space_bytes':1073741824,'output_bytes':524288,'imports_of_frameworks':0,
            'GPU_queries':0,'installs':0,'status':'NOT_EXECUTED'},
        'later_semantic_qualification':{'status':'NOT_IMPLEMENTED_AS_AN_OWNER_AND_NOT_EXECUTED',
            'required':['complete compatible package/image profile','ordinary upstream import including13textures',
                'no parameter init','same F32 parameter identity before seed','original Flax vs actor formula',
                'original environment vs metadata extension bitwise parity',
                'same observation/action layouts, first-substep terminal semantics, finite guard'],
            'no_quality_evaluation_allowed_on_metadata_only_success':True},
        'output_rule':{'all_episode_summaries_and_final_word_hashes':True,'full_step_trace_only_fixed_episode_index':0,
            'keep_failed_and_partial_records':True,'single_file_FSIZE_32MiB_respected':True,
            'no_wheel_split_rejoin_to_evade_FSIZE':True},
        'known_runtime_observation_from_other_task_not_bound_here':{'reported_by_root':True,'new_VM_observation':False,
            'Python':'3.13.18','JAX_JAXlib':'0.11.1','flax':'0.11.2','numpy':'2.4.6',
            'upstream_jax_constraint':'>=0.4.37,<=0.9.0','author_reported_jax':'0.4.38',
            'direct_equivalence_or_compatibility_accepted':False},
        'current_actual_calls':{'JAX_or_Kinetix_import':0,'weight_construction':0,'model_forward':0,
            'environment_reset_or_step':0,'seed_or_RNG':0,'optimizer':0,'dependency_install':0},
        'preserved_prior_work':'2026-11-04 car exact-edit and rollback; not repeated or newly claimed',
    }
    put(P/'preparation/PROTOCOL_DRAFT.json',protocol)
    put(P/'preparation/PREPARED_STATUS.json',{'status':protocol['status'],'protocol':pin(P/'preparation/PROTOCOL_DRAFT.json'),
        'source_count':len(sources),'upstream_files_pinned':len(refs),'static_ordinary_import_source_closure':37,
        'import_time_PNG_assets':13,'module_scope_external_packages':[k for k,v in closure['external_module_scope_imports'].items() if not v['stdlib_in_observed_Python']],
        'all_new_scientific_calls':protocol['current_actual_calls'],'AST_syntax_checks_are_not_runtime_qualification':True})
    archive=Path('/home/agent/wsp_literature_deliveries_20261220/Hepta_WSP_Official_Car_Three_Arm_Prepared_R1_20261220.private.zip')
    archive.parent.mkdir(parents=True,exist_ok=True)
    members={str(f.relative_to(P)):f for f in sorted(P.rglob('*')) if f.is_file() and '__pycache__' not in f.parts}
    manifest={name:pin(f) for name,f in members.items()}
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,f in members.items():z.write(f,'prepared/'+name)
        z.writestr('ARCHIVE_MANIFEST.json',json.dumps({'files':{'prepared/'+k:v for k,v in manifest.items()},'self_excluded':True},indent=2,sort_keys=True)+'\n')
    with zipfile.ZipFile(archive) as z:
        assert len(z.namelist())==len(members)+1
        for name,expected in manifest.items():
            b=z.read('prepared/'+name);assert len(b)==expected['bytes'] and hashlib.sha256(b).hexdigest()==expected['sha256']
    receipt={'path':str(archive),**pin(archive),'members':len(members)+1,'all_member_SHA_verified':True,
        'scientific_calls':0,'protocol':pin(P/'preparation/PROTOCOL_DRAFT.json')}
    put(P/'preparation/PREPARED_ARCHIVE_RECEIPT.json',receipt)
    print(json.dumps(receipt))

if __name__=='__main__':
    main()
