"""Independent fixed32 CPU diagnostic. No scientific run on import."""
import base64,hashlib,importlib.metadata,io,json,math,os,platform,re,resource
import signal,struct,sys,time,traceback,zlib
from pathlib import Path

INPUT_KEYS=('input_ids','attention_mask','marker_pos','marker_mask','qtype')
HOOKS={'scorer1_input':('scorer.1',(1,7,768)),
       'scorer3_input':('scorer.3',(1,7,768)),
       'act_input':('act_head',(1,772)),'act2_input':('act_head.2',(1,256))}
SHAPES={**{k:v[1] for k,v in HOOKS.items()},'price_logits':(1,7),
        'action_logits':(1,2),'raw_price_probs':(1,7)}


def need(value,reason):
    if not value:raise ValueError(reason)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def canonical(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def stamp():return time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())


def save(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_name(path.name+'.writing')
    with temporary.open('wb') as f:f.write(canonical(value));f.flush();os.fsync(f.fileno())
    temporary.replace(path)


def unique_json(raw):
    def unique(items):
        d={}
        for k,v in items:need(k not in d,'Duplicate JSON key');d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Nonfinite JSON')))


def decode_payload(blob,protocol):
    compressed=base64.b64decode(blob,validate=True)
    need(len(compressed)==protocol['payload_compressed_bytes'] and sha(compressed)==protocol['payload_compressed_sha256'],'Compressed payload identity')
    z=zlib.decompressobj();raw=z.decompress(compressed,protocol['payload_json_bytes']+1)
    need(z.eof and not z.unconsumed_tail and not z.unused_data and len(raw)==protocol['payload_json_bytes']
         and sha(raw)==protocol['payload_json_sha256'],'Bounded payload identity')
    return unique_json(raw),raw,compressed


def checked_sources(payload,protocol):
    need(set(payload['model_sources'])==set(protocol['source_files']),'Exact seven source files')
    for name,item in payload['model_sources'].items():
        need(name in protocol['source_files'] and not Path(name).is_absolute() and '..' not in Path(name).parts,'Source path')
        raw=item['text'].encode();need(sha(raw)==item['sha256']==protocol['source_files'][name],'Unchanged source bytes')


def safetensors_words(raw):
    need(8<len(raw)<=16384,'Adapter file cap')
    n=struct.unpack_from('<Q',raw)[0];need(0<n<=8192 and 8+n<=len(raw),'Safetensors header cap')
    header=unique_json(raw[8:8+n]);data=raw[8+n:];out={};ranges=[]
    for name,entry in header.items():
        if name=='__metadata__':continue
        need(entry['dtype']=='F32' and all(type(x)is int and 0<x<=768 for x in entry['shape']),'Adapter F32 shape')
        size=4*math.prod(entry['shape']);lo,hi=entry['data_offsets']
        need(type(lo)is int and type(hi)is int and 0<=lo<=hi<=len(data) and hi-lo==size,'Adapter span')
        value=data[lo:hi];need(all(math.isfinite(x[0]) for x in struct.iter_unpack('<f',value)),'Finite adapter')
        out[name]={'shape':entry['shape'],'bytes':size,'sha256':sha(value),'dtype':'float32'};ranges.append((lo,hi))
    ranges.sort();need(ranges and ranges[0][0]==0 and ranges[-1][1]==len(data)
        and all(a[1]==b[0] for a,b in zip(ranges,ranges[1:])),'Complete disjoint adapter storage')
    return out


def validate_payload(payload,protocol,source_dir):
    checked_sources(payload,protocol)
    need(payload['schema']==protocol['input_payload_schema'] and payload['binding']==protocol['binding'],'Frozen input identity')
    current=base64.b64decode(payload['adapter_b64'],validate=True)
    parent=base64.b64decode(payload['parent_b64'],validate=True)
    need(sha(current)==protocol['binding']['adapter_sha256'] and sha(parent)==protocol['parent_adapter_sha256'],'Exact existing adapters')
    need(safetensors_words(current)==protocol['binding']['factor_words'],'All six raw F32 factors')
    parent_words=safetensors_words(parent)
    need(set(parent_words)=={k for k in protocol['binding']['factor_words'] if '.scorer.' in k},'Original scorer-only parent')
    sys.path.insert(0,str(source_dir))
    from cycle_layout import cycle_input_blobs,INPUT_KEYS as ORIGINAL_KEYS
    need(tuple(ORIGINAL_KEYS)==INPUT_KEYS,'Original input order')
    rows=payload['rows'];need(len(rows)==32 and len({r['row_id'] for r in rows})==32,'Exactly original32')
    for i,row in enumerate(rows):
        need(row['original_index']==i and type(row['target_class']) is int and 0<=row['target_class']<7,'Original row index/label')
        raw={k:base64.b64decode(row['noop_inputs'][k],validate=True) for k in INPUT_KEYS}
        cycle,proof=cycle_input_blobs(raw)
        need(proof==row['layout_proof'],'Original layout proof')
        need(all(cycle[k]==base64.b64decode(row['cycle_inputs'][k],validate=True) for k in INPUT_KEYS),'Exact retained cycle bytes')
    return {'rows':32,'model_forwards':0,'tokenization_calls':0,'factor_count':6,
            'parent_factor_count':len(parent_words),'passed':True}


def remaining(deadline,reserve=0):
    value=deadline-time.monotonic()-reserve;need(value>0,'Fixed wall budget exhausted');return value


"""CPU epoch support; no model import, allocation, or execution at import time."""

def device_observation(torch_module=None):
    """Observation only. An open ROCm FD is not represented as CPU-only proof."""
    fds=[]
    entries=list(Path('/proc/self/fd').iterdir())
    need(len(entries)<=8192,'Bounded own fd inventory')
    for item in entries:
        try:target=os.readlink(item)
        except FileNotFoundError:continue
        if target=='/dev/kfd' or target.startswith(('/dev/dri/','/dev/accel/')):
            fds.append({'fd':int(item.name),'target':target})
    return {'gpu_device_fds':sorted(fds,key=lambda x:x['fd']),
            'torch_cuda_initialized':None if torch_module is None else torch_module.cuda.is_initialized(),
            'cuda_availability_or_device_count_queried':False,
            'strict_CPU_only_device_access_claimed':False}


def enter_worker_sandbox(control,protocol,work,evidence):
    """Use exact original Landlock/seccomp boundary, with task-owned writes only."""
    pin=protocol['sandbox_source'];path=work/'source'/'sandbox.py'
    raw=path.read_bytes();need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'Original sandbox source')
    import importlib.util
    spec=importlib.util.spec_from_file_location('hepta_cpu_epoch_sandbox',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    profile=protocol['cpu_runtime']
    config={'output_dir':str(work),'period_path':str(work/'PROTOCOL.json'),
            'legacy_capture':str(work/'PROTOCOL.json'),'oms_path':str(work/'PROTOCOL.json'),
            'export_dir':str(work/'source'),'read_only_paths':[profile['venv'],profile['base_directory']]}
    report=module.enter(config)
    report.update(original_sandbox_sha256=pin['sha256'],task_owned_write_root=str(work),
                  reused_ROCm_device_allowlist=True,strict_CPU_only_device_access_claimed=False,
                  no_production_write_path_added=True,model_loaded_before_boundary=False)
    save(evidence/'SANDBOX_ENTERED.json',report)


def configure_cpu_epoch(torch,versions,provider_version,protocol,evidence):
    profile=protocol['cpu_runtime']
    need(versions==protocol['private_packages'],'Existing CPU epoch packages')
    need(provider_version==profile['torch_distribution_version'],'Existing Torch distribution')
    need(str(torch.__version__)==profile['torch_runtime_version'],'Existing Torch runtime')
    need(torch.version.hip==profile['torch_hip_version'] and torch.version.cuda is None,'Pinned ROCm build on CPU')
    need(str(Path(torch.__file__).resolve())==profile['torch_origin'],'Existing Torch origin')
    need(list(sys.version_info[:3])==profile['python_version'],'Existing Python version')
    need(Path(sys.prefix).resolve()==Path(profile['venv']).resolve(),'Existing immutable environment')
    torch.set_num_threads(2);torch.set_num_interop_threads(1)
    torch.set_float32_matmul_precision('highest')
    torch.use_deterministic_algorithms(True,warn_only=False)
    torch.backends.mkldnn.enabled=False
    torch.backends.mha.set_fastpath_enabled(False)
    torch.backends.cuda.enable_flash_sdp(False);torch.backends.cuda.enable_mem_efficient_sdp(False)
    torch.backends.cuda.enable_math_sdp(True)
    if hasattr(torch.backends.cuda,'enable_cudnn_sdp'):torch.backends.cuda.enable_cudnn_sdp(False)
    need(torch.get_num_threads()==2 and torch.get_num_interop_threads()==1,'Fixed CPU thread counts')
    need(torch.get_float32_matmul_precision()=='highest' and not torch.backends.mkldnn.enabled,'FP32 CPU policy')
    runtime={'python':sys.version,'executable':sys.executable,'platform':platform.platform(),
             'torch':str(torch.__version__),'torch_distribution_version':provider_version,
             'torch_origin':str(Path(torch.__file__).resolve()),'hip':torch.version.hip,'cuda':torch.version.cuda,
             'packages':versions,'tensor_device':'cpu','cpu_threads':torch.get_num_threads(),
             'cpu_interop_threads':torch.get_num_interop_threads(),'float32_matmul_precision':torch.get_float32_matmul_precision(),
             'mkldnn_enabled':torch.backends.mkldnn.enabled,'mha_fastpath_enabled':False,'sdpa_backends':['MATH'],
             'deterministic_algorithms':torch.are_deterministic_algorithms_enabled(),'autocast':False,
             'forwards_before_record':0,'new_epoch_not_original_ROCm':True,
             'T4_or_RTX4060_equivalence_claimed':False,'strict_CPU_only_device_access_claimed':False,
             'gpu_rng_policy':'Snapshot all CUDA RNG only if already initialized; never initialize to observe; initialization flag must remain unchanged after baseline',
             'device_observation':device_observation(torch)}
    save(evidence/'NUMERIC_PROFILE.json',runtime)
    return runtime


def worker_main(control_path):
    control=unique_json(Path(control_path).read_bytes());work=Path(control['work']);evidence=work/'evidence'
    protocol=unique_json((work/'PROTOCOL.json').read_bytes());payload=unique_json((work/'PAYLOAD.json').read_bytes())
    need(not any(k in sys.modules for k in ('torch','numpy','transformers','laya')),'Fresh scientific interpreter')
    sys.path[:0]=[str(work/'source')]
    status={'schema':protocol['schema'],'status':'RUNNING','epoch':'NEW_POCKET4_CPU_FP32_DIAGNOSTIC',
        'started_utc':stamp(),'model_forwards_started':0,'model_forwards_returned':0,
        'complete_forward_receipts':0,'optimization_steps':0,'new_weight_edits':0,
        'tokenization_calls':0,'retries':0,'ROCm_equivalence_claimed':False,
        'new_holdout':False,'ACT_truth':None,'ACT_quality_claimed':False,'passed':False}
    cell=None;baseline=None;saved_rows=[];failure=None;costs=[]
    cpu,wall=time.process_time_ns(),time.monotonic()
    def progress(phase,**extra):
        status.update(phase=phase,**extra);save(evidence/'WORKER_STATUS.private.json',status)
    def stage(name,started,cpu_start):
        costs.append({'phase':name,'wall_seconds':time.monotonic()-started,'cpu_seconds':time.process_time()-cpu_start})
        save(evidence/'WORKER_COSTS.json',costs)
    def timeout(_signum,_frame):raise TimeoutError('Scientific worker deadline; no retry')
    signal.signal(signal.SIGALRM,timeout)
    signal.setitimer(signal.ITIMER_REAL,max(1,remaining(control['deadline'],20)))
    try:
        enter_worker_sandbox(control,protocol,work,evidence)
        save(evidence/'DEVICE_BEFORE_NUMERIC_IMPORT.json',device_observation())
        progress('IMPORT_AND_PROFILE')
        import numpy as np
        import torch,transformers,tokenizers,huggingface_hub,safetensors,laya
        from safetensors.torch import load_file
        from torch.nn.attention import sdpa_kernel,SDPBackend
        versions={'numpy':np.__version__,'transformers':transformers.__version__,
            'tokenizers':tokenizers.__version__,'huggingface-hub':huggingface_hub.__version__,
            'safetensors':safetensors.__version__,'laya':laya.__version__}
        need(versions==protocol['private_packages'],'All private numerical/package versions')
        provider_distribution_version=importlib.metadata.version('torch')
        need(provider_distribution_version==control['provider_torch']['version'] and
            str(Path(torch.__file__).resolve())==control['provider_torch']['origin'],'Provider Torch retained')
        runtime=configure_cpu_epoch(torch,versions,provider_distribution_version,protocol,evidence)
        package_root=Path(laya.__file__).resolve().parent
        need(package_root.is_relative_to(Path(protocol['cpu_runtime']['venv']).resolve()),'Existing fixed Laya installation')
        for name,pin in protocol['laya_package_sources'].items():
            raw=(package_root/name).read_bytes()
            need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'Unchanged pinned Laya source: '+name)
        from laya_cell.model import load_verified_laya
        from laya_cell.resident_model import ResidentDecisionCell
        from cycle_metrics import summarize
        validate_payload(payload,protocol,work/'source')
        def raw_tensor(t):return t.detach().cpu().contiguous().reshape(-1).view(torch.uint8).numpy().tobytes()
        def factor_hashes():
            result={}
            for name,t in cell.named_parameters():
                if t.requires_grad:
                    raw=raw_tensor(t);result[name]={'shape':list(t.shape),'bytes':len(raw),'sha256':sha(raw),'dtype':str(t.dtype).removeprefix('torch.')}
            return result
        def buffers():
            return {n:{'shape':list(t.shape),'dtype':str(t.dtype),'sha256':sha(raw_tensor(t))} for n,t in cell.named_buffers()}
        def rng():
            import random
            n=np.random.get_state()
            return {'torch_cpu':sha(raw_tensor(torch.get_rng_state())),
                'torch_cuda_initialized':torch.cuda.is_initialized(),
                'torch_cuda_all_if_initialized':([sha(raw_tensor(s)) for s in torch.cuda.get_rng_state_all()] if torch.cuda.is_initialized() else None),
                'python':sha(repr(random.getstate()).encode()),
                'numpy':sha(n[0].encode()+n[1].tobytes()+repr(n[2:]).encode())}
        progress('LOAD_UNCHANGED_CPU_PATH')
        start,cstart=time.monotonic(),time.process_time()
        model,tokenizer,base_id=load_verified_laya(Path(protocol['cpu_runtime']['base_directory']),payload['base_manifest'],enforce_gpu=False)
        need(base_id==protocol['binding']['base_id'],'Full base manifest identity')
        need(all(p.device.type=='cpu' and (not p.is_floating_point() or p.dtype==torch.float32) for p in model.parameters()),'Original supported CPU FP32 loader')
        del tokenizer
        model=model.eval()
        save(evidence/'DEVICE_AFTER_CPU_LOAD.json',device_observation(torch))
        cell=ResidentDecisionCell(model,base_id)
        parent=load_file(str(work/'parent.safetensors'),device='cpu')
        latest=load_file(str(work/'adapter.safetensors'),device='cpu')
        cell.restore_parent(parent,allow_scorer_only=True);cell.restore_trainable(latest);cell.train(False)
        del parent,latest
        norm=cell.norm_report();save(evidence/'ORIGINAL_NORM_GATE.json',norm)
        need(norm['within_profile'],'Unchanged original relative-norm gate')
        need(factor_hashes()==protocol['binding']['factor_words'],'Loaded exact six current factor words')
        need(not any(m.training for m in cell.modules()),'All modules in eval mode')
        need(all(p.grad is None for p in cell.parameters()),'No preexisting parameter gradients')
        need(all(t.device.type=='cpu' for t in list(cell.parameters())+list(cell.buffers())),'Every model tensor on CPU')
        save(evidence/'DEVICE_BEFORE_FORWARDS.json',device_observation(torch))
        cell.assert_frozen();baseline={'factors':factor_hashes(),'frozen_parameters':dict(cell._frozen),'buffers':buffers(),'rng':rng()}
        save(evidence/'STATE_BEFORE.json',baseline)
        stage('LOAD_AND_INITIAL_FULL_STATE_CHECK',start,cstart)
        progress('FORWARDS',existing_adapter_restorations=2)
        first={};repeat_results=[]
        schedule=[('NOOP',i,False) for i in range(32)]+[('CYCLE',i,False) for i in range(32)]+[('NOOP',0,True),('CYCLE',0,True)]
        with sdpa_kernel(backends=[SDPBackend.MATH]):
            for ordinal,(arm,index,is_repeat) in enumerate(schedule):
                remaining(control['deadline'],25)
                row=payload['rows'][index];kind='noop_inputs' if arm=='NOOP' else 'cycle_inputs'
                n=row['layout_proof']['token_count'];input_shapes={'input_ids':(1,n),'attention_mask':(1,n),'marker_pos':(1,7),'marker_mask':(1,7),'qtype':(1,)}
                batch={};input_pins={}
                for name in INPUT_KEYS:
                    raw=base64.b64decode(row[kind][name],validate=True)
                    dtype=torch.bool if name=='marker_mask' else torch.int64
                    batch[name]=torch.frombuffer(bytearray(raw),dtype=dtype).clone().reshape(input_shapes[name])
                    need(raw_tensor(batch[name])==raw,'Exact CPU input words')
                    input_pins[name]={'bytes':len(raw),'sha256':sha(raw),'shape':list(input_shapes[name])}
                captures={};handles=[]
                intent={'ordinal':ordinal,'kind':arm,'original_index':index,'repeat':is_repeat,
                    'row_id':row['row_id'],'input_id':row['input_id'],'target_class':row['target_class'],'inputs':input_pins}
                save(evidence/('forward_%03d.intent.json'%ordinal),intent)
                try:
                    for name,(path,shape) in HOOKS.items():
                        module=cell.model.get_submodule(path)
                        need(not module._forward_pre_hooks and not module._forward_hooks,'No preexisting observation hooks')
                        def hook(_module,args,name=name,shape=shape):
                            need(name not in captures and len(args)==1,'Single original hook invocation')
                            t=args[0];need(tuple(t.shape)==shape and t.dtype==torch.float32 and t.device.type=='cpu','CPU FP32 hook shape')
                            captures[name]=t.detach().clone()
                        handles.append(module.register_forward_pre_hook(hook))
                    start,cstart=time.monotonic(),time.process_time()
                    status['model_forwards_started']+=1;progress('FORWARDS',current_forward=ordinal)
                    with torch.no_grad(),torch.autocast(device_type='cpu',enabled=False):
                        need(not torch.is_grad_enabled(),'No gradient path')
                        price,action=cell(**batch);status['model_forwards_returned']+=1
                        tensors={**captures,'price_logits':price,'action_logits':action,'raw_price_probs':price.softmax(-1)}
                    elapsed={'wall_seconds':time.monotonic()-start,'cpu_seconds':time.process_time()-cstart}
                finally:
                    for handle in handles:handle.remove()
                need(set(tensors)==set(SHAPES),'Exactly seven captured F32 fields')
                values={};raw_values={};pins={}
                for name,shape in SHAPES.items():
                    t=tensors[name];need(tuple(t.shape)==shape and t.dtype==torch.float32 and t.device.type=='cpu','Seven CPU FP32 shapes')
                    need(bool(torch.isfinite(t).all()),'Finite captured field')
                    raw=raw_tensor(t);raw_values[name]=raw
                    values[name]=np.frombuffer(raw,dtype='<f4').reshape(shape).copy()
                    pins[name]={'shape':list(shape),'dtype':'F32','bytes':len(raw),'sha256':sha(raw)}
                output=evidence/('forward_%03d.npz'%ordinal);np.savez_compressed(output,**values)
                receipt={**intent,'fields':pins,'npz':{'bytes':output.stat().st_size,'sha256':sha(output.read_bytes())},
                    'timing':elapsed,'synchronous_CPU_execution':True,'mode':'EVAL_NO_GRAD_FP32','old_ROCm_gate_applied':False}
                if is_repeat:
                    comparison={name:raw_values[name]==first[arm][name] for name in SHAPES}
                    receipt['repeat_bitwise_equal_by_field']=comparison
                    repeat_results.append({'arm':arm,'all_equal':all(comparison.values()),'fields':comparison})
                else:
                    saved_rows.append({'kind':arm,'row_id':row['row_id'],'input_id':row['input_id'],'target_class':row['target_class'],'tensors':raw_values})
                    if index==0:first[arm]=raw_values
                save(evidence/('forward_%03d.receipt.json'%ordinal),receipt)
                status['complete_forward_receipts']+=1;progress('FORWARDS',current_forward=ordinal)
                del tensors,captures,batch,values
        save(evidence/'REPEAT_CONTROLS.json',repeat_results)
        need(len(repeat_results)==2 and all(r['all_equal'] for r in repeat_results),'Repeat controls require every F32 byte equal')
        need(status['model_forwards_started']==status['model_forwards_returned']==status['complete_forward_receipts']==66,'Exact 66 forwards')
        save(evidence/'PAIRED_METRICS.private.json',summarize(saved_rows))
        status['capture_completed']=True
    except BaseException as error:
        failure={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
        status['failure']=failure
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        if cell is not None and baseline is not None:
            try:
                start,cstart=time.monotonic(),time.process_time()
                cell.assert_frozen();after={'factors':factor_hashes(),'frozen_parameters':dict(cell._frozen),'buffers':buffers(),'rng':rng(),
                    'all_gradients_none':all(p.grad is None for p in cell.parameters()),'all_modules_eval':not any(m.training for m in cell.modules())}
                save(evidence/'STATE_AFTER.json',after)
                need(all(after[k]==baseline[k] for k in baseline) and after['all_gradients_none'] and after['all_modules_eval'],'Full frozen/factors/buffers/RNG unchanged')
                status['full_state_unchanged']=True;stage('FINAL_FULL_STATE_CHECK',start,cstart)
            except BaseException as error:
                status['post_state_error']={'type':type(error).__name__,'message':str(error)}
        status['passed']=failure is None and status.get('capture_completed',False) and status.get('full_state_unchanged',False)
        status.update(status='COMPLETE_DESCRIPTIVE_ONLY' if status['passed'] else 'FAILED_NO_RETRY',
            finished_utc=stamp(),worker_cpu_seconds=(time.process_time_ns()-cpu)/1e9,
            worker_wall_seconds=time.monotonic()-wall,max_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024)
        if 'torch' in locals():save(evidence/'DEVICE_AFTER_FORWARDS_OR_FAILURE.json',device_observation(torch))
        budget=protocol['resource_budget']
        status['resource_budget_passed']=status['max_rss_bytes']<=budget['worker_rss_max_bytes']
        status['strict_CPU_only_device_access_claimed']=False
        if not status['resource_budget_passed']:
            status.update(passed=False,status='FAILED_NO_RETRY',resource_budget_error='Fixed local memory budget exceeded')
        save(evidence/'WORKER_STATUS.private.json',status)
    need(status['passed'],'Scientific worker failed; all available evidence retained')


if __name__=="__main__":
    worker_main(sys.argv[1])
