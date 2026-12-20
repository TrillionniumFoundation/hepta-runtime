"""Once-approved artificial-input CPU qualification; no fit or captured-row forward."""
from pathlib import Path
import argparse
import inspect
import os
import resource
import sys
import time
from capture_contract import read_pin,read_stable,unique_json
from experiment_support import Evidence,sha,file_sha,load_approved,verify_manifest,verify_runtime,cpu_runtime_boundary
from pinned_parent_death_guard import install
from runtime_bridge import load_bound_context
from storage_and_replay import (raw_f32,price_row_replay,restore_all_factors,
    compile_original_act_tail,bind_act_receiver,replay_act_tail)


def mapped_images():
    paths=set()
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields=line.split(maxsplit=5)
        if len(fields)!=6 or not fields[5].startswith('/'):continue
        if fields[5].endswith(' (deleted)'):raise ValueError('DELETED_LOADED_IMAGE')
        p=Path(fields[5].replace('\\040',' ').replace('\\011','\t')).resolve()
        if '.so' in p.name or p==Path(sys.executable).resolve():paths.add(p)
    return paths


def require_bound_images(profile):
    bound={Path(x['path']).resolve() for x in profile['numeric_images']}
    actual=mapped_images();unbound=sorted(str(p) for p in actual-bound)
    return {'mapped_image_count':len(actual),'unbound_paths':unbound,
            'all_current_ELF_images_present_in_prequalified_inventory':not unbound}


def numeric_profile(np,torch,base):
    modules=(np,torch,np.random._pcg64,np.random._generator,np.random.bit_generator,
             np._core._multiarray_umath,np.linalg._umath_linalg,torch._C)
    paths={Path(x['path']).resolve() for x in base['numeric_images']}
    paths.update(Path(m.__file__).resolve() for m in modules)
    paths.update(Path(inspect.getfile(x)).resolve() for x in (torch.nn.Linear,torch.nn.GELU))
    for name in ('libtorch_cpu.so','libtorch_python.so','libc10.so'):
        p=Path(torch.__file__).resolve().parent/'lib'/name
        if not p.is_file():raise ValueError('REQUIRED_TORCH_CPU_IMAGE:'+name)
        paths.add(p.resolve())
    paths.update(mapped_images())
    images=[{'path':str(p),'bytes':p.stat().st_size,'sha256':file_sha(p)} for p in sorted(paths)]
    return {'schema':'wsp.price_readout.bound_CPU_numeric_images.v2',
        'python_executable':str(Path(sys.executable).resolve()),
        'python_invocation_spelling':sys.executable,'python_version':sys.version,
        'python_sha256':file_sha(Path(sys.executable).resolve()),
        'numpy_version':np.__version__,'torch_version':torch.__version__,
        'torch_threads':torch.get_num_threads(),'torch_interop_threads':torch.get_num_interop_threads(),
        'numeric_images':images,
        'environment':{k:os.environ.get(k) for k in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS',
            'NUMEXPR_NUM_THREADS','HF_HUB_OFFLINE','TRANSFORMERS_OFFLINE','USE_TF','PYTHONDONTWRITEBYTECODE','HIP_VISIBLE_DEVICES','ROCR_VISIBLE_DEVICES')},
        'affinity':sorted(os.sched_getaffinity(0)),'nice':os.nice(0),
        'preserves_every_base_inventory_image':True,
        'scope':'All prequalified import images, current mapped ELF images and declared Python/NumPy/Torch sources; not every transitive Python source, a complete OS, hardware or GPU-equivalence identity.'}


def main(protocol_path,expected_parent):
    p,c,protocol_sha=load_approved(protocol_path,'runtime_qualification')
    limits=c['resources']
    if limits['CPU_seconds']!=30 or limits['wall_seconds']!=45 or limits['output_bytes']!=2*1024**2:
        raise ValueError('QUALIFICATION_RESOURCE_CONTRACT')
    if not 1024**3<=limits['AS_bytes']<=12*1024**3 or not 256*1024**2<=limits['RSS_bytes']<=2*1024**3:
        raise ValueError('QUALIFICATION_MEMORY_REVIEW_REQUIRED')
    resource.setrlimit(resource.RLIMIT_CPU,(30,31))
    resource.setrlimit(resource.RLIMIT_AS,(limits['AS_bytes'],limits['AS_bytes']))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    if os.nice(0)<15:os.nice(15-os.nice(0))
    death=install(expected_parent)
    verify_manifest(c['source_manifest_pin']);verify_manifest(c['input_manifest_pin'])
    base_profile=verify_runtime(c['base_numeric_profile_pin'])
    for k in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):
        if os.environ.get(k)!='1':raise ValueError('CPU_THREADS')
    spec=unique_json(read_pin(c['runtime_spec_pin']['path'],c['runtime_spec_pin']['sha256']))
    vfs=os.statvfs(Path(c['output_directory']).parent)
    if vfs.f_bavail*vfs.f_frsize<c['minimum_free_bytes']:raise ValueError('MINIMUM_FREE_SPACE')
    out=Evidence(c['output_directory'],limits['output_bytes']-256*1024)
    out.json('INTENT.json',{'event_key':c['event_key'],'protocol_sha256':protocol_sha,
        'parent_death_guard':death,'synthetic_cases':5,'real_training_fit_calls':0,
        'real_captured_row_forwards':0,'encoder_calls':0,'native_owner_calls':0,
        'private_inputs_read_for_identity_and_original_constructor_only':True})
    started=time.monotonic();cpu=time.process_time()
    import numpy as np
    import torch
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    rng_before=sha(torch.get_rng_state().numpy().tobytes())
    torch.random.default_generator.manual_seed(2026122010)
    rng_seeded=sha(torch.get_rng_state().numpy().tobytes())
    cpu_runtime_boundary(out,'CPU_STATE_BEFORE_CONSTRUCTOR.json',torch,c['base_numeric_profile_pin'])
    ct=time.monotonic();cc=time.process_time()
    bound=load_bound_context(spec)
    ctx=bound['context'];restore_all_factors(ctx,bound['original_adapter'])
    out.json('CONSTRUCTOR_ACCOUNTING.json',{
        'CPU_default_generator_seed':2026122010,'manual_seed_calls':1,
        'before_seed_sha256':rng_before,'after_seed_sha256':rng_seeded,
        'after_constructor_sha256':sha(torch.get_rng_state().numpy().tobytes()),
        'CPU_rng_operator_counts':None,'dynamic_native_rng_operator_counts_observed':False,
        'diagnostic_torch_profiler_initialized':False,
        'constructor_count_basis':'Pinned original source and returned adapter count; no dynamic native operator tracing.',
        'wall_seconds':time.monotonic()-ct,'CPU_seconds':time.process_time()-cc,
        'original_nn_Linear_base_instances':len(ctx['adapters']),
        'local_torch_Generator_instances_from_pinned_source':3,
        'local_torch_Generator_seeds_from_pinned_source':[20261007,20261008,2026100801],
        'wrapper_classes':[type(x).__name__ for x in ctx['adapters'].values()],
        'random_initializers_overwritten_before_forward':True,'encoder_initialized':False})
    tail,tail_sha=compile_original_act_tail(bound['common'],spec['common_source']['sha256'])
    receiver=bind_act_receiver(ctx,bound['act0']['act_head.0.weight'],bound['act0']['act_head.0.bias'])
    before_cases=require_bound_images(base_profile)
    out.json('MAPPED_IMAGES_BEFORE_CASES.json',before_cases)
    if before_cases['unbound_paths']:raise ValueError('UNBOUND_IMAGES_BEFORE_SYNTHETIC_CASES')
    cpu_runtime_boundary(out,'CPU_STATE_AFTER_CONSTRUCTOR_AND_TAIL_BINDING.json',torch,c['base_numeric_profile_pin'])
    cases=[]
    with torch.no_grad():
        for i,scale in enumerate((0.,1/64,1/8,1.,8.)):
            x=(torch.arange(7*768,dtype=torch.float32).reshape(1,7,768)%17-8)*scale
            pooled=(torch.arange(768,dtype=torch.float32).reshape(1,768)%13-6)*scale
            act_input=torch.cat((pooled,torch.zeros((1,4))),-1)
            observed=price_row_replay(ctx,raw_f32(x));w=ctx['adapters']['scorer.3']
            manual=torch.nn.functional.linear(x,w.base.weight,w.base.bias).index_add(
                -1,w.row_index,torch.nn.functional.linear(torch.nn.functional.linear(x,w.A),w.B)).squeeze(-1).float()
            if raw_f32(manual)!=observed['unmerged']:raise ValueError('SYNTHETIC_PRICE_WORD_PARITY')
            actual=replay_act_tail(ctx,tail,receiver,raw_f32(act_input),observed['unmerged'])
            logits=manual
            prob=torch.softmax(logits.detach(),-1)
            mask=torch.ones((1,7),dtype=torch.bool)
            k=mask.sum(-1).clamp(min=2).float()
            ent=-(prob*torch.log(prob.clamp_min(1e-9))).sum(-1)/torch.log(k)
            top=prob.topk(2,-1).values
            feats=torch.stack((top[:,0],top[:,0]-top[:,1],ent,k/255.0),-1)
            z=torch.cat((pooled.float(),feats),-1).to(receiver.act_head[0].weight.dtype)
            h=torch.nn.functional.gelu(torch.nn.functional.linear(z,receiver.act_head[0].weight,receiver.act_head[0].bias),approximate='none')
            a=ctx['adapters']['act_head.2']
            manual_act=torch.nn.functional.linear(h,a.base.weight,a.base.bias)+torch.nn.functional.linear(
                torch.nn.functional.linear(h.index_select(-1,a.col_index),a.A),a.B)
            if raw_f32(manual_act)!=actual['action_logits']:raise ValueError('SYNTHETIC_ACT_TAIL_WORD_PARITY')
            cases.append({'case':i,'scale':scale,'unmerged_PRICE_original_manual_word_equal':True,
                'ACT_tail_original_manual_word_equal':True,
                'merged_unmerged_PRICE_word_equal':observed['merged']==observed['unmerged'],
                'synthetic_PRICE_sha256':sha(observed['unmerged']),
                'synthetic_ACT_sha256':sha(actual['action_logits'])})
            binding=require_bound_images(base_profile)
            out.json('cases/'+str(i)+'.json',dict(cases[-1],image_binding=binding))
            if binding['unbound_paths']:raise ValueError('UNBOUND_IMAGES_AFTER_SYNTHETIC_CASE')
    profile=numeric_profile(np,torch,base_profile)
    profile_record=out.json('NUMERIC_PROFILE.json',profile)
    verify_runtime({'path':str(out.root/'NUMERIC_PROFILE.json'),'sha256':profile_record['sha256']},loaded=True)
    verify_runtime(c['base_numeric_profile_pin'])
    verify_manifest(c['source_manifest_pin']);verify_manifest(c['input_manifest_pin'])
    if sha(read_stable(protocol_path))!=protocol_sha:raise ValueError('PROTOCOL_CHANGED')
    result={'status':'ARTIFICIAL_TORCH_HEAD_QUALIFICATION_PASSED','protocol_sha256':protocol_sha,
        'original_ACT_tail_AST_sha256':tail_sha,'cases':cases,
        'synthetic_original_PRICE_pairs':5,'synthetic_original_ACT_tail_calls':5,
        'manual_PRICE_comparison_calls':5,'manual_ACT_comparison_calls':5,
        'original_norm_calls':0,'real_training_fit_calls':0,'real_captured_row_forwards':0,
        'new480_output_reads':0,'encoder_calls':0,'native_owner_calls':0,
        'worker_wall_before_final_receipts':time.monotonic()-started,
        'worker_CPU_before_final_receipts':time.process_time()-cpu,
        'peak_RSS_bytes':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
        'observed_virtual_memory_kB':[x for x in Path('/proc/self/status').read_text().splitlines() if x.startswith(('VmPeak:','VmSize:'))],
        'qualification_scope':'Synthetic CPU head and original-tail graph equivalence plus listed runtime identity. Captured GPU compatibility and real candidate quality remain untested.',
        'quality_admission':False}
    out.json('RESULT.json',result);out.finish()
    return 0


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--protocol',required=True);a.add_argument('--expected-parent',required=True,type=int)
    args=a.parse_args();sys.exit(main(args.protocol,args.expected_parent))
