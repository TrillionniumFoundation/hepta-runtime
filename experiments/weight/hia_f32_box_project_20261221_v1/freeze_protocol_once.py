"""Freeze source, compiler, already computed expectations and execution budget."""
from pathlib import Path
import ast
import datetime
import hashlib
import json
import os
import platform
import sys

ROOT=Path(__file__).resolve().parent
BASE=Path('/workspace/scratch/4f65de059a71/native_f32_box')

def sha(raw):return hashlib.sha256(raw).hexdigest()
def pin(path,root=None):
    raw=path.read_bytes()
    return {'path':str(path.relative_to(root)) if root is not None else str(path),
        'bytes':len(raw),'sha256':sha(raw)}

def main():
    inputs=BASE/'prepared_inputs';manifest=json.loads((inputs/'MANIFEST.json').read_text())
    compiler=json.loads((ROOT/'COMPILER_FROZEN_MANIFEST.json').read_text())
    for item in compiler['files']:
        actual=pin(BASE/'compiler'/item['path'],BASE/'compiler')
        if actual!=item:raise ValueError('restored compiler differs '+item['path'])
    source=[pin(p,ROOT/'source') for p in sorted((ROOT/'source').iterdir()) if p.is_file()]
    drivers=[pin(ROOT/name,ROOT) for name in ['qualify_box.py','launch_once.py','io_support.py',
        'prepare_inputs_once.py','freeze_protocol_once.py','MATH_AND_ABI_ZH.md','UNCHANGED_REUSE.json',
        'COMPILER_FROZEN_MANIFEST.json','COMPILER_RESTORATION.json','LAUNCHER_REUSE.json']]
    for path in list((ROOT/'source').glob('*.py'))+list(ROOT.glob('*.py')):ast.parse(path.read_bytes())
    hostpaths={'python':Path(sys.executable).resolve(),'linker':Path('/usr/bin/x86_64-linux-gnu-ld.bfd').resolve(),
        'timeout':Path('/usr/bin/timeout').resolve(),'libc':Path('/usr/lib/x86_64-linux-gnu/libc.so.6').resolve(),
        'libm':Path('/usr/lib/x86_64-linux-gnu/libm.so.6').resolve(),
        'fenv_header':Path('/usr/include/x86_64-linux-gnu/bits/fenv.h').resolve()}
    host={k:pin(v) for k,v in hostpaths.items()}
    p={'schema':'hepta.f32box.native-execution-protocol.v1',
        'execution_key':'wsp-f32box-native-functional-20261221-4f65-v1',
        'preparation_root':str(ROOT),'execution_root':str(BASE/'native_execution_v1'),
        'compiler_root':str(BASE/'compiler'),'input_root':str(inputs),
        'source_commit':'e3a24edaad72815f5d3e940d4f83590c85373d30',
        'native_export':'hia_f32_box_project_v1','generated_source':pin(ROOT/'source/f32_box_project.hepta',ROOT/'source'),
        'source_files':source,'driver_files':drivers,'compiler_files':compiler['files'],
        'compiler_implementation_sha256':compiler['expected_implementation_sha256'],
        'input_files':[pin(path,inputs) for path in sorted(inputs.iterdir()) if path.is_file()],
        'input_manifest':pin(inputs/'MANIFEST.json',inputs),'host_files':host,
        'cpu':8,'target_call_cap':39,'existing49_stored_words_sha256':manifest['existing49_stored_words_sha256'],
        'resource_limits':{'worker_CPU_seconds':30,'worker_AS_bytes':1<<30,'worker_FSIZE_bytes':8<<20,
            'worker_core_bytes':0,'nice':15,'one_affinity_CPU':8,'sampled_group_CPU_stop_seconds':30,
            'group_wall_seconds':45,'outer_timeout_seconds':55,'parent_death_guard':'SIGKILL worker and linker',
            'launcher_CPU_seconds':10,'launcher_AS_bytes':256<<20,
            'max_live_worker_plus_linker':2,'max_observed_worker_plus_two_linker_identities':3,
            'memory_scope':'per-process limits and sampled RSS; no cgroup aggregate claim'},
        'budget':{'symbolic_generation_already':1,'synthetic_reference_rows_already':1134,
            'existing49_reference_rows_already':49,'host_full196_geometry_checks_already':3,
            'assembly_calls':1,'top_level_emission_calls':1,'wrapper_reemissions':1,
            'compile_wrapper_calls':1,'shared_links':1,'linker_version_calls':1,'target_ELF_loads':1,
            'target_entry_calls':39,'valid_calls':3,'rejection_calls':36,'native_coordinate_outputs':1183,
            'fenv_reads':117,'fenv_restores':39,'model_calls':0,'Actor_calls':0,'DP_calls':0,
            'NDU_calls':0,'training_updates':0,'new_checkpoint_candidates':0,'candidate_search_calls':0},
        'scope':{'box_projection_only':True,'independent_reference_R4_is_separate_host_check':True,
            'native_R4_qualification':False,'existing49_candidate_previously_rejected':True,
            'NDU_quality_admission':False,'production_admission':False,'old_patch_ABI_unchanged':True,
            'blind_inputs_read':False,'real_head_or_body_forward':False},
        'acceptance':{'all39_fixed_calls':'full output equality, excluding only bounded search-counter word29',
            'rejection_output':'complete sentinel unchanged','input_binding_canaries':'unchanged',
            'fenv':'MXCSR and x87 control word same before/after/restored; full snapshots retained',
            'existing49':'L/U/RN/stored expected fields plus stored49 hash match existing rejected result',
            'standalone_generation':'no checkpoint artifact publication or runtime adoption'},
        'route':{'venue':'local executor restored qualified compiler closure',
            'authorization':'root expressly authorized local/ai395 functional gate; desktop excluded',
            'cloud_preference_preserved':'root earlier checked Colab/Kaggle; no training or GPU work in this gate',
            'desktop_resources_used':False},
        'host_observation':{'platform':platform.platform(),'python_version':sys.version,
            'affinity_available':sorted(os.sched_getaffinity(0)),
            'free_bytes':os.statvfs(BASE).f_bavail*os.statvfs(BASE).f_frsize,
            'recorded_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()},
        'failure_policy':{'stop_first_failure':True,'automatic_retry':False,'new_key_to_hide_failure':False,
            'unknown_terminal':'read-only reconcile same execution directory',
            'preserve':'all intents, raw outputs, compiler/linker receipts, counters, usage, failure and protocol'},
        'state_at_freeze':'awaiting independent final review; zero new HIA assembly and native calls'}
    raw=json.dumps(p,sort_keys=True,indent=2,allow_nan=False).encode()+b'\n'
    if len(raw)>131072:raise ValueError('bounded frozen protocol')
    with (ROOT/'PROTOCOL_FROZEN.json').open('xb') as f:f.write(raw)
    request={'schema':'hepta.f32box.native-request-template.v1','execution_key':p['execution_key'],
        'protocol_sha256':sha(raw),'argv':[host['timeout']['path'],'--signal=KILL','55s',host['python']['path'],
            '-I','-S',str(ROOT/'launch_once.py'),str(ROOT/'PROTOCOL_FROZEN.json'),sha(raw),p['execution_root']],
        'independent_review':'must be replaced with an exact final PASS file pin before launch'}
    with (ROOT/'REQUEST_TEMPLATE.json').open('x') as f:json.dump(request,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps({'protocol_sha256':sha(raw),'protocol_bytes':len(raw),'source_files':len(source),
        'compiler_files':len(compiler['files']),'input_files':len(p['input_files']),
        'request_state':'template; independent review required; not executed'},sort_keys=True))

if __name__=='__main__':main()
