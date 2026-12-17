# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Run every substantive current HEAD CI step in a new, exact public checkout.

This is one AI395 source qualification. It does not claim a GitHub workflow,
prospective merge, six-host release, service installation or model improvement.
The declared Cargo profiles are unchanged, both nextest modes are isolated, and
all source bytes are checked before and after every original workflow step.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import stat
import sys
import time
import traceback

ROOT=Path('/home/qq/wsp22_p1_full_ci_ef7f2d66edc9_v2')
CONTROLS=ROOT/'controls'
OUT=ROOT/'qualification_attempt_v1'
SOURCE=ROOT/'source'
TEMP=Path('/home/qq/w5p1')
TOOLS=Path('/home/qq/wsp_f64_ci_tools_20261215_5177_v1')
PRODUCT=Path('/home/qq/wsp_f64_product_20261215_5177_v3/qualification_attempt_v1')
PRODUCT_RESULT={'bytes':1152824,'sha256':'0daa639299e9ff8b9adeaad395caaa21946d032ef24229413e8b90a951a63390'}
PRODUCT_SNAPSHOT={'bytes':2095203,'sha256':'3868477fe15ffbf4cd4bde38f93a92325e25303ddcaf722e876a73dea6ed4ca0'}
HEAD='711deab7dcbec77a1a750d7b28c5b074aad649e0'
TREE='f7d2998344340c596d44c984496e4340ee52ac50'
COMMON_SHA='22804432703727c566367842f26d56897e3da2586568fad2f0e9c6b7ad956074'
ADMISSION={'path':'/home/qq/wsp22_p1_full_ci_ef7f2d66edc9_v2/source_prepare_attempt_v1/RESULTS.json',
           'bytes':8618,'sha256':'0d1a1fdba8eedde7917faede82e8a1fd2525113ac15f1248f1d0f0ccf6675c61'}

PATCHES={'src/mcp/rea_evidence_file_tests.rs': {'after': {'bytes': 38050,
                                                  'git_blob': '8063ae47c21e52c88fbff4cff3c7159585c48668',
                                                  'sha256': '943cfcd29ef492285ebfba2ea1cd508eab1ecd35b0238375cfb349825a7c9ad3'},
                                        'before': {'bytes': 38056,
                                                   'sha256': '5b769db0f4cc3701fd38dcc03d6ac35c06236286309363e2678b9a2ef5e76a4c'}},
 'src/mcp/runtime/effect_owner_fence_tests.rs': {'after': {'bytes': 39332,
                                                           'git_blob': 'db190d91ad6d21ea2eb9e57ede08c30a71e7355a',
                                                           'sha256': 'bb55ab3b422f9ce38ca6255142b7032354ccdf0fba6fb8e31d7f2ec58a4b1880'},
                                                 'before': {'bytes': 34699,
                                                            'sha256': '596333a5e959b3bb5245a27a66bf6b41d6de3279e45325611d035e716f4766fc'}},
 'src/mcp/runtime/ssh_observation_initial_terminal.rs': {'after': {'bytes': 2653,
                                                                   'git_blob': 'c6af83d795cb936762b380252d2be94c1a90d77e',
                                                                   'sha256': 'e66e46d884a5a555dea2fd75ee864596aca6c9dcd35daf6a8135d42cd91666f9'},
                                                         'before': None},
 'src/mcp/runtime/ssh_observation_initial_terminal_tests.rs': {'after': {'bytes': 10741,
                                                                         'git_blob': 'bfa1a3f50ed53d1bcb7b978223603cf69aca1163',
                                                                         'sha256': '147e074cbb024a526b135586f2f3a242dfc985aa14fdbec2058ba05a24a14ba9'},
                                                               'before': None},
 'src/mcp/runtime/ssh_observation_pool.rs': {'after': {'bytes': 58655,
                                                       'git_blob': '93a83a10d10a417c35c85f6c35df935ce3860f72',
                                                       'sha256': '87e0dc36154b3ed2dd4320421dfdd0aeaf5da7df01fd91ae3997fb7f009b7287'},
                                             'before': {'bytes': 56508,
                                                        'sha256': 'fab63645d6d05bda5367671dbf61dfdee0599e1893b2d0fd4dc9c3c19c5dd4ec'}}}
SOURCE_TOOLS={
    'cargo':{'bytes':42185192,'sha256':'841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66'},
    'rustc':{'bytes':644784,'sha256':'bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6'},
    'cargo-clippy':{'bytes':1263912,'sha256':'b71b1263063707608daa1e9b231ad9d87507c11d6aa178ede2b01d8372d5effb'},
    'clippy-driver':{'bytes':20339280,'sha256':'81bd985ee50d78e9d8c5810f6ca836614d1bf95e0e8142f1ec5f42eb250ed729'},
    'cargo-fmt':{'bytes':3715584,'sha256':'cd554fed0211e007995a6a540a7fd67bf22354986ae64960c752bb943d8e1184'},
    'rustfmt':{'bytes':5295560,'sha256':'56b31ad3ec8fe0277a2884a189e243b8f04e9b48e5fd22e547c1516c5f8fd34c'}}
TOOLCHAIN=Path('/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin')
EXPECTED_ASSETS={'cargo-nextest':'d5a7d2e76a19b65006939e296eb19d776f820cfaa19514c01cf70a5185a885b8',
                 'rg':'1c9297be4a084eea7ecaedf93eb03d058d6faae29bbc57ecdaf5063921491599'}


def need(ok,label):
    if not ok:raise RuntimeError(label)


def load_common():
    path=CONTROLS/'ci_control_common.py'
    need(hashlib.sha256(path.read_bytes()).hexdigest()==COMMON_SHA,'reviewed_bounded_CI_process_owner')
    spec=importlib.util.spec_from_file_location('full_ci_common',path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def main():
    need(all(len(value)==40 and all(c in '0123456789abcdef' for c in value) for value in (HEAD,TREE)),
         'actual_published_source_pins_required_no_placeholder_dispatch')
    need(len(sys.argv)==3 and all(len(x)==64 and all(c in '0123456789abcdef' for c in x) for x in sys.argv[1:]),'actual_control_seal_and_installed_tools_receipt_SHA')
    need(Path(__file__).resolve().parent==CONTROLS and os.uname().nodename=='ai395' and os.geteuid()==1000
         and os.environ.get('HOME')=='/home/qq','fixed_actual_AI395_CI_owner')
    C=load_common();sealraw=C.identity(CONTROLS/'SEAL.json',131072,{'sha256':sys.argv[1]},True)[1];seal=C.parse(sealraw)
    need(seal['schema']=='wsp-source-full-CI-controls.v2','exact_CI_control_schema')
    for name,wanted in seal['files'].items():C.identity(CONTROLS/C.safe_relative(name),131072,wanted)
    gates=C.parse(C.identity(CONTROLS/'GATES.json',65536,seal['files']['GATES.json'],True)[1])
    need(gates['source_commit']==HEAD and gates['source_tree']==TREE and len(gates['steps'])==19,'all_fixed_current_HEAD_CI_steps')
    for step in gates['steps']:C.identity(CONTROLS/step['path'],65536,step)
    sys.path.insert(0,str(CONTROLS))
    need(TEMP.parent.resolve(strict=True)==TEMP.parent and len(str(TEMP).encode())<=16
         and not TEMP.exists() and not TEMP.is_symlink(),'new_short_owned_CI_temp_namespace')
    os.umask(0o077);OUT.mkdir(mode=0o700,exist_ok=False);TEMP.mkdir(mode=0o700)
    cpu=min(os.sched_getaffinity(0));C.initialize_owner(cpu,600,9000,1073741824,17179869184)
    def deadline(_sig,_frame):raise TimeoutError('bounded_150_minute_source_CI_owner')
    signal.signal(signal.SIGALRM,deadline);signal.alarm(9000)
    start=time.monotonic();runner=None;old_expected=None;c6_failure_checked=False
    report={'schema':'wsp22-p1-actual-source-full-CI.v1','status':'RUNNING','complete':False,'source_commit':HEAD,'source_tree':TREE,
        'host':'ai395','source_seal_sha256':sys.argv[1],'tools_install_receipt_sha256':sys.argv[2],
        'workflow_sha256':gates['workflow_sha256'],'gates_required':19,'gates_completed':0,'completed_gates':[],
        'GitHub_workflow_run_claimed':False,'prospective_merge_qualification':False,'six_host_qualification':False,
        'service_installation':False,'model_quality_conclusion':False,'live_checkpoint_modified':False,
        'original_product_source_written':False,'original_product_target_written':False,'copied_target_cache':False,
        'Cargo_profile_overrides':False,'CARGO_BUILD_JOBS':'1','CARGO_INCREMENTAL':'0','test_umask':'022','live_step_free_disk_floor_bytes':2147483648,
        'short_owned_TMPDIR':str(TEMP),'owner_and_child_RLIMIT_FSIZE_bytes':C.LOGICAL_FILE_LIMIT_BYTES,
        'sparse_test_logical_requirement_bytes':68719476737,'global_tmp_cleanup':False,
        'nextest_version':'0.9.137','ripgrep_version':'15.1.0','platform_capability_skips_remain_skips':True,
        'automatic_retry':False,'errors':[],'runs':[]}
    def save():
        temp=OUT/('RESULTS.pending-'+str(os.getpid())+'.json')
        C.save(OUT,temp.name,C.canonical(report));os.replace(temp,OUT/'RESULTS.json');C.syncdir(OUT)
    def admission(minimum_disk=4294967296,minimum_memory=8589934592):
        free=shutil.disk_usage(OUT).free;memory=C.memory_available()
        need(free>=minimum_disk,'free_disk_admission_without_removing_originals')
        need(memory>=minimum_memory,'available_memory_admission')
        return {'free_disk_bytes':free,'available_memory_bytes':memory}
    try:
        report['initial_resource_admission']=admission(30064771072,12884901888)
        report['disk_unit_correction']='original 30064771072 bytes is 28 GiB, not the previous summary 30 GiB'
        report['source_prepared_before_CI']=True
        report['source_preparation_is_not_CI_qualification']=True
        prior_root=Path('/home/qq/wsp_f64_full_ci_20261215_5177_v2/qualification_attempt_v1')
        prior_raw=C.identity(prior_root/'RESULTS.json',32768,{'bytes':20034,'sha256':'fcc9e3b596ce4d3e85ab0eac1e4863a4d06b2d738b001440f51bf4f614a8e345'},True)[1]
        prior=C.parse(prior_raw)
        prior_completion_raw=C.identity(prior_root/'COMPLETE.json',4096,{'bytes':320,'sha256':'d64c238f296dd07839c9d2fa18c6720babc3791b4feca12fb7859605e7741c5b'},True)[1]
        prior_completion=C.parse(prior_completion_raw)
        need(prior['complete'] is False and prior['gates_completed']==6 and prior['all_descendants_reaped'] is True
             and prior_completion['complete'] is False and prior_completion['all_descendants_reaped'] is True
             and prior['source_commit']=='20f09089f4a1587a05044f0d58088ff5f924fa37'
             and next(row for row in prior['runs'] if row['label']=='GATE_07')['returncode']==100,
             'actual_failed_public_full_CI_preserved_not_relabelled')
        report['prior_public_CI_failure']=C.save(OUT,'PREVIOUS_RESULT.original.json',prior_raw)
        report['prior_public_CI_completion']=C.save(OUT,'PREVIOUS_COMPLETE.original.json',prior_completion_raw)
        admission_raw=C.identity(Path(ADMISSION['path']),65536,ADMISSION,True)[1]
        admitted=C.parse(admission_raw)
        need(admitted['status']=='COMPLETE_711_SOURCE_AND_SHORT_FILESYSTEM_ADMISSION_NO_CI'
             and admitted['schema']=='wsp22-p1-complete-source-prepare.v2' and admitted['complete'] is True
             and admitted['errors']==[] and admitted['finish_errors']==[] and admitted['finish_ok'] is True
             and admitted['all_descendants_reaped'] is True and admitted['temporary_probe_removed'] is True
             and admitted['original_source_modified'] is False and admitted['original_failure_modified'] is False
             and admitted['source_commit']==HEAD and admitted['source_tree']==TREE
             and admitted['full_source_not_partial_build_closure'] is True
             and admitted['independent_object_store']['alternates'] is False
             and admitted['independent_object_store']['hard_links'] is False
             and admitted['CI_gates_run']==0 and admitted['builds_run']==0 and admitted['model_calls']==0
             and admitted['future_short_TMPDIR']==str(TEMP)
             and admitted['short_parent_write_probe']['bytes_written']==16777216
             and admitted['sparse_probe']['logical_bytes']==68719476737
             and admitted['sparse_probe']['allocated_bytes']<=1048576
             and admitted['sparse_probe']['file_limit_bytes']==C.LOGICAL_FILE_LIMIT_BYTES
             and admitted['socket_probe']['control_bytes']==90
             and admitted['socket_probe']['publication_bytes']==107
             and admitted['socket_probe']['actual_bind_and_listen'] is True,
             'actual_complete_711_source_and_new_short_filesystem_admission')
        # Source preparation may finish while the large CI disk gate is false.
        # It does not waive the original actual-CI admission immediately above.
        report['source_and_filesystem_admission']=C.save(OUT,'SOURCE_PREPARATION_RESULT.original.json',admission_raw)
        report['prior_admission_did_not_reserve_current_resources']=True
        report['source_correction']='Two original cfg(test) deltas retained; owned initial-terminal SSH recovery and two reviewed helpers added'
        c6_root=Path('/home/qq/wsp_f64_full_ci_20261216_5177_v3/qualification_attempt_v1')
        c6_result=C.identity(c6_root/'RESULTS.json',32768,{'bytes':21583,'sha256':'f6ae56785316dc64f847f478c5f697ea452fe215cc19cb17dfd1ffd5d9cf34d6'},True)[1]
        c6_complete=C.identity(c6_root/'COMPLETE.json',4096,{'bytes':320,'sha256':'baf895270d713e49291e52e5521990550ba16779d6a43993668e70f7536fec87'},True)[1]
        c6=C.parse(c6_result);c6_completion=C.parse(c6_complete)
        need(c6['source_commit']=='c6e41dde28bf828823ee10dca7d09a13af836209'
             and c6['gates_completed']==6 and c6['complete'] is False and c6['all_descendants_reaped'] is True
             and c6_completion['complete'] is False and c6_completion['all_descendants_reaped'] is True,
             'original_c6_CI_failure_preserved_without_relabeling')
        report['prior_c6_CI_failure']=C.save(OUT,'C6_RESULT.original.json',c6_result)
        report['prior_c6_CI_completion']=C.save(OUT,'C6_COMPLETE.original.json',c6_complete)
        c6_failure_checked=True
        # Default Cargo home may contain caches; unreviewed global build/profile
        # configuration may not silently alter the repository's declared gates.
        for path in (Path('/home/qq/.cargo/config'),Path('/home/qq/.cargo/config.toml')):
            need(not path.exists() and not path.is_symlink(),'no_unreviewed_global_Cargo_config')
        installed_raw=C.identity(TOOLS/'TOOLS_RESULT.json',131072,{'sha256':sys.argv[2]},True)[1]
        installed=C.parse(installed_raw)
        need(installed['complete'] is True and installed['status']=='PRIVATE_PINNED_CI_TOOLS_READY'
             and installed['errors']==[] and len(installed['assets'])==2 and installed['old_tool_overwritten'] is False,
             'actual_isolated_official_tool_install')
        C.save(OUT,'TOOLS_RESULT.original.json',installed_raw)
        active_tools={}
        for row in installed['assets']:
            name=row['source']['tool'];need(name in EXPECTED_ASSETS and row['source']['sha256']==EXPECTED_ASSETS[name],'pinned_official_tool_archive')
            need(row['binary']['path']==str(TOOLS/'bin'/name),'new_private_executable_path')
            C.identity(Path(row['binary']['path']),134217728,row['binary']);active_tools[name]=row['binary']
        need(set(active_tools)==set(EXPECTED_ASSETS),'both_exact_CI_tools_ready')
        for name,wanted in SOURCE_TOOLS.items():C.identity(TOOLCHAIN/name,67108864,wanted)
        old=C.bounded_json({'path':str(PRODUCT/'RESULTS.json'),**PRODUCT_RESULT},2097152)
        need(old['status']=='PASS_NEW_PRODUCT_BUILD_FMT_STRICT_CLIPPY_ELEVEN_BOUNDARY_TESTS' and old['all_descendants_reaped'] is True,'same_actual_V3_build')
        old_expected=C.source_table(C.bounded_json({'path':str(PRODUCT/'SOURCE_SNAPSHOT.json'),**PRODUCT_SNAPSHOT},4194304))
        report['original_product_source_before']=C.inventory(PRODUCT/'source',old_expected)
        C.identity(Path(old['MCP_binary']['path']),134217728,old['MCP_binary'])
        env={k:os.environ[k] for k in ('HOME','USER','LOGNAME','LANG','LC_ALL') if k in os.environ}
        env.update(PATH=str(TOOLCHAIN)+':'+str(TOOLS/'bin')+':/usr/bin:/bin',
            GIT_CONFIG_GLOBAL='/dev/null',GIT_CONFIG_NOSYSTEM='1',GIT_NO_REPLACE_OBJECTS='1',GIT_TERMINAL_PROMPT='0',
            CARGO_NET_OFFLINE='true',CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',
            RUSTC=str(TOOLCHAIN/'rustc'),CARGO=str(TOOLCHAIN/'cargo'),RUSTFMT=str(TOOLCHAIN/'rustfmt'),
            RUSTUP_TOOLCHAIN='1.95.0',RUSTUP_SKIP_UPDATE_CHECK='1',RUST_BACKTRACE='0',
            PYTHONDONTWRITEBYTECODE='1',NO_COLOR='1',RUNNER_TEMP=str(TEMP),TMPDIR=str(TEMP),TMP=str(TEMP),TEMP=str(TEMP))
        need(not any(name.startswith('CARGO_PROFILE_') for name in env)
             and not any(name in env for name in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTDOCFLAGS','CARGO_TARGET_DIR')),
             'declared_Cargo_profiles_and_original_target_paths_preserved')
        runner=C.Runner(OUT,cpu,start+8700,env)
        # The independently prepared Git checkout has no alternates or hardlinks.
        # Its source manifest was recorded before any CI gate and is re-read here.
        # There is no target-cache copy and no network fetch inside this CI owner.
        import check_checkout
        need(not (SOURCE/'target').exists() and not (SOURCE/'target').is_symlink(),
             'fresh_target_directory_no_reused_or_copied_build_cache')
        initial=check_checkout.inspect(SOURCE)
        need({k:initial[k] for k in admitted['public_source']}==admitted['public_source'],
             'complete_prepared_711_source_manifest_unchanged')
        C.identity(Path(admitted['public_source_manifest']['path']),4194304,admitted['public_source_manifest'])
        source_manifest=C.save(OUT,'PUBLIC_SOURCE_MANIFEST.original.json',C.canonical(initial))
        source_identity={k:initial[k] for k in ('source_commit','source_tree','files','bytes','manifest_sha256')}
        report['public_source']=source_identity;report['public_source_manifest']=source_manifest
        actual_files={x['path']:x for x in initial['tracked_files']}
        def compiled_scope(name):
            return name.startswith('src/') or name in ('Cargo.toml','Cargo.lock','build.rs','.cargo/config.toml','.cargo/config')
        compiled_names=sorted(name for name in set(old_expected)|set(actual_files) if compiled_scope(name))
        need(len(compiled_names)==534,'complete_compiled_native_source_inventory_including_two_new_helpers')
        differences=[name for name in compiled_names if name not in old_expected or name not in actual_files
            or {k:actual_files[name][k] for k in ('bytes','sha256')}!={k:old_expected[name][k] for k in ('bytes','sha256')}]
        need(set(differences)==set(PATCHES),'exact_five_reviewed_compiled_file_deltas_from_prior_product_build')
        for name,patch in PATCHES.items():
            before={k:old_expected[name][k] for k in ('bytes','sha256')} if name in old_expected else None
            need(before==patch['before']
                 and {k:actual_files[name][k] for k in ('bytes','sha256','git_blob')}==patch['after'],
                 'complete_reviewed_production_and_test_source_delta')
        report['compiled_dependency_closure']={'compared_paths':len(compiled_names),'differences':differences,
            'scope':'every src file plus Cargo/build/config inputs; union rejects missing or extra inputs',
            'unchanged_paths':len(compiled_names)-len(differences),'reviewed_production_and_test_deltas':PATCHES,
            'compiled_snapshot_sha256':PRODUCT_SNAPSHOT['sha256'],'public_source_manifest_sha256':source_identity['manifest_sha256']}
        need(actual_files[gates['workflow_path']]['sha256']==gates['workflow_sha256'],'same_checked_in_CI_workflow')
        report['exact_actual_compiled_sources_and_configs_matched']=529
        report['carried_original_cfg_test_deltas']=2;report['new_reviewed_SSH_files']=3;save()
        versions=[('VERSION_RUSTC',[str(TOOLCHAIN/'rustc'),'--version'],'rustc 1.95.0 '),
            ('VERSION_CARGO',[str(TOOLCHAIN/'cargo'),'--version'],'cargo 1.95.0 '),
            ('VERSION_NEXTEST',[str(TOOLS/'bin/cargo-nextest'),'--version'],'cargo-nextest 0.9.137 '),
            ('VERSION_RIPGREP',[str(TOOLS/'bin/rg'),'--version'],'ripgrep 15.1.0')]
        for label,argv,prefix in versions:
            row=runner.run(label,argv,SOURCE,15,10,1073741824,True)
            stdout=C.identity(Path(row['stdout']['path']),65536,row['stdout'],True)[1].decode()
            need(stdout.startswith(prefix),'exact_actual_CI_tool_version')
        # CI explicitly uses 022; preserve those permissions for all tests.
        # The containing isolated root remains 0700, and no source is rewritten.
        os.umask(0o022)
        for step in gates['steps']:
            report['current_gate']={'ordinal':step['ordinal'],'name':step['name'],'resource_admission':admission()};save()
            now=check_checkout.inspect(SOURCE)
            need({k:now[k] for k in source_identity}==source_identity,'unchanged_complete_source_before_gate')
            for name,wanted in SOURCE_TOOLS.items():C.identity(TOOLCHAIN/name,67108864,wanted)
            for wanted in active_tools.values():C.identity(Path(wanted['path']),134217728,wanted)
            row=runner.run('GATE_%02d'%step['ordinal'],['/usr/bin/bash','--noprofile','--norc','-euo','pipefail',str(CONTROLS/step['path'])],
                SOURCE,step['wall_seconds'],step['wall_seconds'],17179869184,True)
            now=check_checkout.inspect(SOURCE)
            need({k:now[k] for k in source_identity}==source_identity,'unchanged_complete_source_after_gate')
            report['completed_gates'].append({'ordinal':step['ordinal'],'name':step['name'],'original_script':{k:step[k] for k in ('path','bytes','sha256')},
                'run_label':row['label'],'exit_code':row['returncode'],'source_manifest_sha256':now['manifest_sha256'],
                'stdout':row['stdout'],'stderr':row['stderr']})
            report['gates_completed']=len(report['completed_gates']);report['runs']=runner.rows;save()
            print(json.dumps({'gate_completed':step['ordinal'],'name':step['name'],'exit_code':row['returncode']},sort_keys=True),flush=True)
        need(report['gates_completed']==19,'every_current_HEAD_CI_gate_completed')
        binaries={}
        for name in ('hepta-runtime','hepta-runtime-jobctl'):
            path=SOURCE/'target/release'/name;binaries[name]={'path':str(path),**C.identity(path,4294967296)}
        report['release_binaries']=binaries
        report['original_product_source_after']=C.inventory(PRODUCT/'source',old_expected)
        need(report['original_product_source_after']==report['original_product_source_before'],'original_product_source_unchanged')
        C.identity(Path(old['MCP_binary']['path']),134217728,old['MCP_binary'])
        report['original_MCP_binary_unchanged']=True
        report['final_resource_observation']={'free_disk_bytes':shutil.disk_usage(OUT).free,'memory_available_bytes':C.memory_available()}
        report['status']='PASS_ALL_NINETEEN_CURRENT_HEAD_CI_GATES_ON_AI395';report['complete']=True
    except BaseException as exc:
        report['status']='FAILED_OR_INCOMPLETE_SOURCE_CI_ORIGINALS_RETAINED'
        report['errors'].append({'type':type(exc).__name__,'reason':str(exc)[:500] if isinstance(exc,RuntimeError) else 'bounded_source_CI_failure'})
        C.save(OUT,'FAILURE.private.txt',traceback.format_exc().encode()[:262144])
    finally:
        signal.alarm(0);os.umask(0o077)
        if runner is not None:
            finished=runner.finish();report['runs']=runner.rows;report['finish_errors']=runner.finish_errors
            report['all_descendants_reaped']=runner.reaped;report['adopted_children']=runner.adopted
            report['complete']=report['complete'] and finished and runner.reaped and not runner.finish_errors
        else:report['all_descendants_reaped']=True;report['finish_errors']=[]
        if c6_failure_checked:
            try:
                C.identity(c6_root/'RESULTS.json',32768,{'bytes':21583,'sha256':'f6ae56785316dc64f847f478c5f697ea452fe215cc19cb17dfd1ffd5d9cf34d6'})
                C.identity(c6_root/'COMPLETE.json',4096,{'bytes':320,'sha256':'baf895270d713e49291e52e5521990550ba16779d6a43993668e70f7536fec87'})
                report['original_c6_CI_failure_unchanged_at_exit']=True
            except BaseException as exc:
                report['complete']=False
                report['errors'].append({'type':type(exc).__name__,'reason':'original_c6_CI_failure_final_custody_not_confirmed'})
        if old_expected is not None:
            try:
                report['original_product_source_after']=C.inventory(PRODUCT/'source',old_expected)
                need(report['original_product_source_after']==report['original_product_source_before'],
                     'original_product_source_unchanged_including_failure_exit')
                C.identity(Path(old['MCP_binary']['path']),134217728,old['MCP_binary'])
                report['original_MCP_binary_unchanged']=True
            except BaseException as exc:
                report['complete']=False
                report['errors'].append({'type':type(exc).__name__,'reason':'original_product_final_custody_not_confirmed'})
        if not report['complete'] and report['status'].startswith('PASS_'):report['status']='FAILED_FINAL_PROCESS_CUSTODY'
        report['wall_seconds']=time.monotonic()-start;save()
        result={'path':str(OUT/'RESULTS.json'),**C.identity(OUT/'RESULTS.json',16777216)}
        completion=C.save(OUT,'COMPLETE.json',C.canonical({'status':report['status'],'complete':report['complete'],
            'result':result,'all_descendants_reaped':report['all_descendants_reaped'],'gates_completed':report['gates_completed']}))
        print(json.dumps({'status':report['status'],'complete':report['complete'],'result':result,'completion':completion},sort_keys=True))
    return 0 if report['complete'] else 2


if __name__=='__main__':raise SystemExit(main())
