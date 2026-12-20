"""Preparation-only stable reads/metadata freezing; never call scientific routines."""
from pathlib import Path
import datetime, fractions, gzip, json, os, sys, zipfile
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'source'))
from saved_contract import (ARMS,PAIRS,SCIENCE,RESOURCES,EVENT,EXPECTED_MODELS,
    need,sha,canonical,pin_of,read_pin,read_json,write_json)

def main():
    oldprep=Path('/workspace/scratch/4e1fca64878e/fresh5_q147_quantized_lp_preparation_20261220_r1')
    accepted=Path('/home/agent/wsp_literature_deliveries_20261220/fresh5_q147_fixed_candidate_validation_execution_r1')
    failed=Path('/home/agent/wsp_literature_deliveries_20261220/fresh5_q147_quantized_lp_execution_r1')
    previousclaim=Path('/workspace/scratch/4e1fca64878e/fresh5_q147_fixed_candidate_validation_preparation_20261220_r1/claim')
    out=Path('/home/agent/wsp_literature_deliveries_20261220/fixed939b_all49_convex_law_execution_r1')
    p=ROOT/'preparation';need(not (p/'PROTOCOL_DRAFT.json').exists(),'no overwrite of frozen draft')
    need(not out.exists() or not list(out.iterdir()),'output parent absent or empty after preparation-only rejection');out.mkdir(exist_ok=True)
    claim=ROOT/'claim';need(not claim.exists() or not list(claim.iterdir()),'claim has no scientific launch');claim.mkdir(exist_ok=True)
    oldmanifest_pin=pin_of(oldprep/'preparation/INPUT_MANIFEST.private.json')
    oldcatalog_pin=pin_of(oldprep/'preparation/INPUT_CATALOG.private.json')
    need(oldmanifest_pin['sha256']=='00c877a42c8cd9fdaa769aa0d819ca650c7137a52468a533ddf9a87f9f695e7b'
         and oldcatalog_pin['sha256']=='96663bdc58acb0640ec37a5884bd79dbceb95d21ca7bc4298c2cafc5f9e0cd70',
         'original accepted input manifests retain their published identities')
    oldmanifest=read_json(oldmanifest_pin)['files'];oldcat=read_json(oldcatalog_pin)
    inputs={'original_input_manifest':oldmanifest_pin,'original_input_catalog':oldcatalog_pin}
    inherited={};archived={}
    def direct(role,path,member=None):
        need(role not in inputs,'unique role');inputs[role]=pin_of(path)
        if member is not None:archived[role]=member
        return role
    def inherit(role,original):
        need(role not in inputs,'unique inherited role');pin=oldmanifest[original]
        read_pin(pin);inputs[role]=pin;inherited[role]=original;return role
    direct('original_failed_result',failed/'run/RESULT.json')
    direct('validation_result',accepted/'run/RESULT.json','event/run/RESULT.json')
    direct('validation_complete',accepted/'run/COMPLETE.json','event/run/COMPLETE.json')
    direct('validation_owner',previousclaim/'OWNER_RESULT.json')
    need(inputs['original_failed_result']['sha256']=='91d95e7eeccc4f7b7ff4a315715a4f3fcebb941656a374de6383e86765a52482'
         and inputs['validation_result']['sha256']=='c3ad3fa852973c3be3fabed3b5119a9a57c2c9c18a08546e590f7d147167712d',
         'original false and independent true terminals remain fixed')
    direct('accepted_world_summaries',accepted/'run/private/COMPLETE_ACTOR_VALUE_RESULT.private.json.gz',
           'event/run/private/COMPLETE_ACTOR_VALUE_RESULT.private.json.gz')
    receipt=read_json(pin_of(accepted/'COMPLETED_ARCHIVE_RECEIPT.json'))
    need(receipt['sha256']=='2acc6df8fdbd2964ee9fd3a6afc7630c5fde32c88f0bfacbd49cf96ee54a0b65'
         and receipt['all_member_SHA_readback_passed'] is True,'original completed archive identity')
    direct('accepted_complete_archive',receipt['path'])
    need(inputs['accepted_complete_archive']['sha256']==receipt['sha256'],'complete private packet bytes')
    model_roles={'candidate_939b':direct('model/candidate_939b',failed/'run/private/CANDIDATE_FROZEN.private.json.gz'),
        'r3':inherit('model/r3','modelR3'),'f32_576':inherit('model/f32_576','model576')}
    for arm,role in model_roles.items():need(inputs[role]['sha256']==EXPECTED_MODELS[arm],'sole fixed model identity')
    summaries=read_json(inputs['accepted_world_summaries'])['world_summaries'];need(len(summaries)==49,'saved all49 summaries')
    records=[]
    for index,rec in enumerate(oldcat['old_worlds']+oldcat['fresh_worlds']):
        old=index<33;local=index if old else index-33
        name=rec['name'] if old else 'fresh5_'+format(local,'02d');pre='world/'+format(index,'02d')
        summary=summaries[index]
        need(summary['world']==local and summary['domain']==('old33' if old else 'fresh5_exposed16'),
             'original accepted summary ordering')
        phase=rec['phase'] if old else rec['split']
        need(summary['split_or_phase']==phase,'original phase/split metadata')
        world_role=inherit(pre+'/world',rec['world'] if old else rec['world_input'])
        action_roles={'candidate_939b':direct(pre+'/candidate_actions',accepted/'run/private/replay'/(name+'_forward.private.npz'),
                         'event/run/private/replay/'+name+'_forward.private.npz'),
                      'r3':inherit(pre+'/r3_actions',rec['r3_forward']),
                      'f32_576':inherit(pre+'/f32_actions',rec['f32_forward'])}
        values_role=direct(pre+'/values',accepted/'run/private/replay'/(name+'_ALL_EXACT_VALUES.private.json.gz'),
                          'event/run/private/replay/'+name+'_ALL_EXACT_VALUES.private.json.gz')
        # Header inventory is pure I/O. Do not execute a model or parse any scientific polynomial.
        forward_schema={a:('legacy_six_world_masks' if old and a!='candidate_939b' else 'seven_with_masks') for a in ARMS}
        for arm,role in action_roles.items():
            with zipfile.ZipFile(inputs[role]['path']) as z:
                names={'q.npy','actions.npy','belief.npy','logit.npy','mass.npy','bank.npy'}
                if forward_schema[arm]=='seven_with_masks':names.add('legal_masks.npy')
                need(len(z.namelist())==len(names) and set(z.namelist())==names,'declared original saved forward schema')
        records.append({'name':name,'domain':'old33' if old else 'fresh5_exposed','local_index':local,
            'stratum':('old33/' if old else 'fresh5_exposed/')+phase,'states':summary['states'],'root':summary['root'],
            'world_role':world_role,'values_role':values_role,'action_roles':action_roles,'forward_schema':forward_schema})
    need(sum(r['states'] for r in records)==20592,'saved complete state counts')
    with zipfile.ZipFile(inputs['accepted_complete_archive']['path']) as z:
        candidates=[n for n in z.namelist() if n.endswith('/OWNER_RESULT.json')]
        need(len(candidates)==1,'unique accepted owner member');archived['validation_owner']=candidates[0]
        for role,member in archived.items():
            b=z.read(member);need(len(b)==inputs[role]['bytes'] and sha(b)==inputs[role]['sha256'],'archive subset byte identity')
    catalog={'schema':'fixed939b-all49-continuum-catalog-v1','worlds':records,'model_roles':model_roles,
        'accepted_archive_members':archived,'inherited_manifest_roles':inherited,
        'all_worlds_already_exposed':True,'scientific_calls_during_preparation':0}
    catalog_pin=write_json(p/'INPUT_CATALOG.private.json',catalog)
    input_pin=write_json(p/'INPUT_MANIFEST.private.json',{'schema':'immutable-theta-inputs-v1',
        'files':inputs,'roles':len(inputs),'unique_files':len({v['path'] for v in inputs.values()}),
        'preparation_was_only_saved_input_IO':True})
    runtime={'captured_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'python_version':sys.version,
        'python_executable':pin_of(Path(sys.executable).resolve()),'fractions_module':pin_of(Path(fractions.__file__).resolve()),
        'observed_available_affinity':sorted(os.sched_getaffinity(0)),
        'scope':'Named interpreter/version and exact Fraction implementation only; not complete OS/ELF identity. No NumPy, BLAS, Torch or SciPy execution.'}
    runtime_pin=write_json(p/'PYTHON_PROFILE.json',runtime)
    sources={f.name:pin_of(f) for f in sorted((ROOT/'source').glob('*.py'))}
    sources['prepare_inputs.py']=pin_of(__file__)
    source_pin=write_json(p/'SOURCE_MANIFEST.json',{'files':sources,'executable_source_count':len(sources),
        'original_mathematical_modules_retained_exactly':['polynomial_core.py','fixed_value_core.py']})
    protocol={'schema':'fixed939b-all49-theta-protocol-v1','event_key':EVENT,'status':'PREPARED_NOT_RELEASED',
        'automatic_retry':False,'root_release_pin':None,'science':SCIENCE,'resources':RESOURCES,
        'arms':list(ARMS),'contrasts':[list(x) for x in PAIRS],'theta_endpoints':{'0':'learned','1':'independent'},
        'python_entry':runtime['python_executable']['path'],'source_manifest_pin':source_pin,
        'input_manifest_pin':input_pin,'catalog_pin':catalog_pin,'runtime_profile_pin':runtime_pin,
        'method_pin':pin_of(ROOT/'METHOD_ZH.md'),
        'artificial_test_pin':pin_of(p/'ARTIFICIAL_CONTRACT_TEST_R2_RESULT.json'),
        'retained_math_qualification_pin':pin_of(ROOT/'retained_prior/ARTIFICIAL_TEST_RESULT.json'),
        'origin_receipt_pin':pin_of(p/'ORIGIN_RECEIPT.json'),'persistent_claim_root':str(claim),
        'output_root':str(out/'run'),'all_data_already_exposed':True,'new_quality_admission':False,
        'environment_decision':'Local isolated stdlib exact-integer event; reuse fixed named interpreter/Fraction profile; no new cloud route, no accelerator.',
        'new_uniform_strict_root_certificate_rule':'Only PROVEN_NONNEGATIVE with a positive complete Bernstein partition lower bound; zero lower bound means not proved strict.',
        'preserve':['every world and state','negative exact dyadic witness','unresolved depth12','all zero roots',
                    'resource/integrity failure','original failed construction and successful separate validation']}
    final=write_json(p/'PROTOCOL_DRAFT.json',protocol)
    unique={v['path']:v for v in inputs.values()}
    observation={'prepared_only':True,'real_world_DP_Actor_RNG_calls':0,'source_files':len(sources),
        'input_roles':len(inputs),'unique_input_files':len(unique),'unique_input_bytes':sum(v['bytes'] for v in unique.values()),
        'accepted_archive_subset_members':len(archived),'inherited_manifest_roles':len(inherited),
        'output_parent_free_bytes':os.statvfs(out).f_bavail*os.statvfs(out).f_frsize,
        'no_scientific_marker_present':not (out/'run').exists() and not list(claim.iterdir()),'protocol':final}
    write_json(p/'PREPARATION_RESULT.json',observation);print(json.dumps(observation,sort_keys=True))

if __name__=='__main__':main()
