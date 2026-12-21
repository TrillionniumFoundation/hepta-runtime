"""Independent CUDA FP32 fixed32 diagnostic. No scientific run on import."""
import base64,hashlib,importlib.metadata,io,json,math,os,platform,re,resource
import signal,struct,subprocess,sys,time,traceback,urllib.request,zipfile,zlib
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


def child_stage(command,env,evidence,name,deadline):
    log=evidence/(name+'.log');start=time.monotonic();cpu=resource.getrusage(resource.RUSAGE_CHILDREN)
    record={'command':command,'started_utc':stamp(),'returncode':None,'automatic_retries':0}
    save(evidence/(name+'.intent.json'),record)
    with log.open('wb') as stream:
        proc=subprocess.Popen(command,stdout=stream,stderr=subprocess.STDOUT,env=env,start_new_session=True)
        try:
            while proc.poll() is None:
                need(time.monotonic()<deadline,'Child stage deadline')
                need(log.stat().st_size<=1024*1024,'Child log cap')
                time.sleep(0.2)
            record['returncode']=proc.returncode
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGTERM)
                try:proc.wait(timeout=2)
                except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=2)
            now=resource.getrusage(resource.RUSAGE_CHILDREN)
            record.update(returncode=proc.returncode,wall_seconds=time.monotonic()-start,
                child_cpu_seconds=now.ru_utime+now.ru_stime-cpu.ru_utime-cpu.ru_stime,
                log_bytes=log.stat().st_size,log_sha256=sha(log.read_bytes()))
            save(evidence/(name+'.result.json'),record)
    need(record['returncode']==0,'Child stage failed: '+name)


def install_private(protocol,work,evidence,deadline):
    deps=work/'deps';deps.mkdir();env=os.environ.copy()
    env.update(PIP_DISABLE_PIP_VERSION_CHECK='1',PIP_NO_INPUT='1')
    top=[k+'=='+v for k,v in protocol['private_packages'].items() if k!='laya']
    common=[sys.executable,'-m','pip','install','--index-url','https://pypi.org/simple',
        '--disable-pip-version-check','--no-input','--no-cache-dir','--only-binary=:all:',
        '--retries','0','--timeout','30','--quiet']
    for name,wanted,nodeps in [('dependencies',top,False),('laya',['laya=='+protocol['private_packages']['laya']],True)]:
        plan=evidence/(name+'_pip_plan.json')
        cmd=common+['--dry-run','--ignore-installed','--report',str(plan)]+(['--no-deps'] if nodeps else [])+wanted
        child_stage(cmd,env,evidence,name+'_resolve',deadline)
        p=unique_json(plan.read_bytes());items=p['install'];need(items,'Nonempty pinned install plan')
        lines=[];resolved={}
        for item in items:
            package=item['metadata']['name'].lower().replace('_','-');version=item['metadata']['version']
            need(package not in {'torch','torchvision','torchaudio','triton','tensorflow','jax','jaxlib'}
                and not package.startswith('nvidia-'),'Provider Torch/CUDA must not be installed or replaced')
            h=item['download_info']['archive_info']['hashes']['sha256'];need(re.fullmatch('[0-9a-f]{64}',h),'Wheel SHA')
            resolved[package]=version;lines.append(package+'=='+version+' --hash=sha256:'+h)
        for spec in wanted:
            package,version=spec.split('==');need(resolved.get(package)==version,'Exact requested dependency resolution')
        lock=evidence/(name+'_requirements.txt');lock.write_text('\n'.join(sorted(lines))+'\n')
        child_stage(common+['--no-deps','--require-hashes','--target',str(deps),'-r',str(lock)],env,evidence,name+'_install',deadline)
    need(not (deps/'torch').exists(),'No private Torch package')
    return deps


def download_base(payload,work,evidence,deadline):
    manifest=payload['base_manifest'];base=work/'base';base.mkdir();records=[]
    need(set(manifest['files'])=={'model.safetensors','rl_agent_config.json','encoder/config.json',
        'tokenizer/tokenizer.json','tokenizer/tokenizer_config.json'},'Pinned full five-file base')
    for name,entry in sorted(manifest['files'].items()):
        start=time.monotonic();target=base/name;target.parent.mkdir(parents=True,exist_ok=True)
        url='https://huggingface.co/'+manifest['repository']+'/resolve/'+manifest['revision']+'/'+name
        count=0;digest=hashlib.sha256();receipt={'name':name,'expected_bytes':entry['size'],'complete':False}
        try:
            request=urllib.request.Request(url,headers={'User-Agent':'Hepta-fixed32-research/1'})
            with urllib.request.urlopen(request,timeout=min(60,remaining(deadline,30))) as response,target.open('xb') as stream:
                length=response.headers.get('Content-Length')
                if length is not None:need(int(length)==entry['size'],'Pinned Content-Length')
                while True:
                    remaining(deadline,30);chunk=response.read(min(1024*1024,entry['size']-count+1))
                    if not chunk:break
                    need(count+len(chunk)<=entry['size'],'Pinned download byte cap')
                    need(stream.write(chunk)==len(chunk),'Complete download chunk write');stream.flush()
                    count+=len(chunk);digest.update(chunk)
                    with (evidence/'BASE_DOWNLOAD_PROGRESS.jsonl').open('ab') as progress:
                        progress.write(canonical({'name':name,'prefix_bytes':count,'prefix_sha256':digest.hexdigest(),
                            'complete_file_claimed':False,'utc':stamp()}));progress.flush();os.fsync(progress.fileno())
                stream.flush();os.fsync(stream.fileno())
            need(count==entry['size'] and digest.hexdigest()==entry['sha256'],'Pinned full download SHA/length')
            target.chmod(0o400);receipt['complete']=True
        finally:
            receipt.update(actual_bytes=count,sha256=digest.hexdigest(),wall_seconds=time.monotonic()-start,automatic_retries=0)
            records.append(receipt);save(evidence/'BASE_DOWNLOADS.json',records)
    return base


def download_main(control_path):
    """A supervised stdlib-only process; no Torch import or model work."""
    control=unique_json(Path(control_path).read_bytes());work=Path(control['work']);evidence=work/'evidence'
    payload=unique_json((work/'PAYLOAD.json').read_bytes())
    start,cpu=time.monotonic(),time.process_time();result={'complete':False,'Torch_imported':False,'automatic_retries':0}
    def stop(_signum,_frame):raise TimeoutError('Supervised base download deadline/termination')
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGALRM,stop)
    signal.setitimer(signal.ITIMER_REAL,max(1,remaining(control['deadline'],3)))
    try:
        download_base(payload,work,evidence,control['deadline']);result['complete']=True
    except BaseException as error:
        result['failure']={'type':type(error).__name__,'message':str(error)};raise
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        result.update(Torch_imported='torch' in sys.modules,wall_seconds=time.monotonic()-start,cpu_seconds=time.process_time()-cpu)
        save(evidence/'DOWNLOAD_WORKER_STATUS.json',result)


def worker_main(control_path):
    control=unique_json(Path(control_path).read_bytes());work=Path(control['work']);evidence=work/'evidence'
    protocol=unique_json((work/'PROTOCOL.json').read_bytes());payload=unique_json((work/'PAYLOAD.json').read_bytes())
    need(not any(k in sys.modules for k in ('torch','numpy','transformers','laya')),'Fresh scientific interpreter')
    sys.path[:0]=[str(work/'source'),str(work/'deps')]
    status={'schema':protocol['schema'],'status':'RUNNING','epoch':'NEW_CUDA_FP32_DIAGNOSTIC',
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
        need(torch.version.cuda and not torch.version.hip and torch.cuda.is_available() and torch.cuda.device_count()==1,'One NVIDIA CUDA device')
        properties=torch.cuda.get_device_properties(0)
        need('T4' in properties.name and torch.cuda.get_device_capability(0)==(7,5),'Admitted Colab T4 profile')
        torch.set_num_threads(2);torch.set_num_interop_threads(1)
        torch.set_float32_matmul_precision('highest')
        torch.backends.cuda.matmul.allow_tf32=False;torch.backends.cudnn.allow_tf32=False
        torch.backends.cudnn.benchmark=False;torch.backends.cudnn.deterministic=True
        torch.use_deterministic_algorithms(True,warn_only=False)
        torch.backends.cuda.enable_flash_sdp(False);torch.backends.cuda.enable_mem_efficient_sdp(False)
        torch.backends.cuda.enable_math_sdp(True)
        if hasattr(torch.backends.cuda,'enable_cudnn_sdp'):torch.backends.cuda.enable_cudnn_sdp(False)
        torch.backends.mha.set_fastpath_enabled(False)
        need(not torch.backends.cuda.matmul.allow_tf32 and not torch.backends.cudnn.allow_tf32,'No TF32')
        need(not torch.backends.cuda.flash_sdp_enabled() and not torch.backends.cuda.mem_efficient_sdp_enabled()
            and torch.backends.cuda.math_sdp_enabled(),'Only SDPA math enabled')
        if hasattr(torch.backends.cuda,'cudnn_sdp_enabled'):need(not torch.backends.cuda.cudnn_sdp_enabled(),'No CuDNN SDP')
        package_root=Path(laya.__file__).resolve().parent
        need(package_root.is_relative_to(work/'deps'),'Private Laya installation')
        for name,pin in protocol['laya_package_sources'].items():
            raw=(package_root/name).read_bytes()
            need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'Unchanged pinned Laya source: '+name)
        runtime={'python':sys.version,'executable':sys.executable,'platform':platform.platform(),
            'torch':str(torch.__version__),'torch_origin':str(Path(torch.__file__).resolve()),
            'torch_distribution_version':provider_distribution_version,
            'cuda':torch.version.cuda,'cudnn':torch.backends.cudnn.version(),'packages':versions,
            'device_name':properties.name,'capability':[7,5],'gpu_total_bytes':properties.total_memory,
            'float32_matmul_precision':torch.get_float32_matmul_precision(),
            'allow_tf32':False,'sdpa_backends':['MATH'],'mha_fastpath_enabled':False,
            'deterministic_algorithms':torch.are_deterministic_algorithms_enabled(),
            'autocast':False,'torch_compile_disabled_by_environment':os.environ.get('TORCH_COMPILE_DISABLE'),
            'CUBLAS_WORKSPACE_CONFIG':os.environ.get('CUBLAS_WORKSPACE_CONFIG'),
            'forwards_before_record':0,'new_epoch_not_original_ROCm':True}
        save(evidence/'NUMERIC_PROFILE.json',runtime)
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
                'torch_cuda_all':[sha(raw_tensor(s)) for s in torch.cuda.get_rng_state_all()],
                'python':sha(repr(random.getstate()).encode()),
                'numpy':sha(n[0].encode()+n[1].tobytes()+repr(n[2:]).encode())}
        progress('LOAD_UNCHANGED_CPU_PATH')
        start,cstart=time.monotonic(),time.process_time()
        model,tokenizer,base_id=load_verified_laya(work/'base',payload['base_manifest'],enforce_gpu=False)
        need(base_id==protocol['binding']['base_id'],'Full base manifest identity')
        need(all(p.device.type=='cpu' and (not p.is_floating_point() or p.dtype==torch.float32) for p in model.parameters()),'Original supported CPU FP32 loader')
        del tokenizer
        model=model.to(torch.device('cuda:0')).eval();torch.cuda.synchronize()
        need(all(p.device.type=='cuda' and (not p.is_floating_point() or p.dtype==torch.float32) for p in model.parameters()),'Ordinary CUDA FP32 transfer')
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
                    batch[name]=torch.frombuffer(bytearray(raw),dtype=dtype).clone().reshape(input_shapes[name]).to('cuda:0')
                    need(raw_tensor(batch[name])==raw,'Exact GPU input word transfer')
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
                            t=args[0];need(tuple(t.shape)==shape and t.dtype==torch.float32 and t.device.type=='cuda','CUDA FP32 hook shape')
                            captures[name]=t.detach().clone()
                        handles.append(module.register_forward_pre_hook(hook))
                    torch.cuda.synchronize();start,cstart=time.monotonic(),time.process_time()
                    status['model_forwards_started']+=1;progress('FORWARDS',current_forward=ordinal)
                    with torch.no_grad(),torch.autocast(device_type='cuda',enabled=False):
                        need(not torch.is_grad_enabled(),'No gradient path')
                        price,action=cell(**batch);status['model_forwards_returned']+=1
                        tensors={**captures,'price_logits':price,'action_logits':action,'raw_price_probs':price.softmax(-1)}
                    torch.cuda.synchronize()
                    elapsed={'wall_seconds':time.monotonic()-start,'cpu_seconds':time.process_time()-cstart}
                finally:
                    for handle in handles:handle.remove()
                need(set(tensors)==set(SHAPES),'Exactly seven captured F32 fields')
                values={};raw_values={};pins={}
                for name,shape in SHAPES.items():
                    t=tensors[name];need(tuple(t.shape)==shape and t.dtype==torch.float32 and t.device.type=='cuda','Seven CUDA FP32 shapes')
                    need(bool(torch.isfinite(t).all()),'Finite captured field')
                    raw=raw_tensor(t);raw_values[name]=raw
                    values[name]=np.frombuffer(raw,dtype='<f4').reshape(shape).copy()
                    pins[name]={'shape':list(shape),'dtype':'F32','bytes':len(raw),'sha256':sha(raw)}
                output=evidence/('forward_%03d.npz'%ordinal);np.savez_compressed(output,**values)
                receipt={**intent,'fields':pins,'npz':{'bytes':output.stat().st_size,'sha256':sha(output.read_bytes())},
                    'timing':elapsed,'cuda_synchronized':True,'mode':'EVAL_NO_GRAD_FP32','old_ROCm_gate_applied':False}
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
        if 'torch' in locals() and torch.cuda.is_initialized():
            status['cuda_max_memory_allocated_bytes']=torch.cuda.max_memory_allocated()
            status['cuda_max_memory_reserved_bytes']=torch.cuda.max_memory_reserved()
        save(evidence/'WORKER_STATUS.private.json',status)
    need(status['passed'],'Scientific worker failed; all available evidence retained')


"""Pure input-size admission check. Does not change any resource limit."""
BASE_NAMES = frozenset(("model.safetensors", "rl_agent_config.json", "encoder/config.json",
                        "tokenizer/tokenizer.json", "tokenizer/tokenizer_config.json"))
ARTIFACT_CAP = 32 * 1024 * 1024


def resource_file_preflight(base_files, artifact_cap, limits, infinity=-1):
    if not isinstance(base_files, dict) or set(base_files) != BASE_NAMES:
        raise ValueError("Exact five-file base declaration required")
    if type(artifact_cap) is not int or artifact_cap != ARTIFACT_CAP:
        raise ValueError("Evidence artifact cap remains 32 MiB")
    if type(infinity) is not int or infinity >= 0:
        raise ValueError("Explicit platform infinity sentinel required")
    if not isinstance(limits, (tuple, list)) or len(limits) != 2:
        raise ValueError("Observed soft and hard file limits required")
    for value in limits:
        if type(value) is not int or (value < 0 and value != infinity):
            raise ValueError("Invalid observed file limit")
    soft, hard = limits
    if hard != infinity and (soft == infinity or soft > hard):
        raise ValueError("Inconsistent observed soft/hard limits")
    sizes = {}
    for name, entry in base_files.items():
        if not isinstance(entry, dict) or type(entry.get("size")) is not int or entry["size"] <= 0:
            raise ValueError("Positive exact base file size required")
        sizes[name] = entry["size"]
    required = max([artifact_cap, *sizes.values()])
    blocked = sorted(name for name, size in sizes.items()
                     if (soft != infinity and size > soft) or (hard != infinity and size > hard))
    artifact_blocked = ((soft != infinity and artifact_cap > soft)
                        or (hard != infinity and artifact_cap > hard))
    return {"schema": "hepta.laya.file-resource-preflight.v1",
            "observed_rlimit_fsize_soft": soft, "observed_rlimit_fsize_hard": hard,
            "infinity_sentinel": infinity, "required_single_file_bytes": required,
            "declared_base_file_bytes": sizes, "artifact_cap_bytes": artifact_cap,
            "blocked_base_files": blocked, "artifact_cap_blocked": artifact_blocked,
            "eligible_for_file_sizes": not blocked and not artifact_blocked,
            "resource_limits_modified": False,
            "file_bytes_downloaded": 0, "model_forwards": 0,
            "separate_router_policy_approval_still_required": True}


def cloud_main(protocol,payload_b64,program_source):
    """One driver, one fresh worker; finally preserve partial evidence on failure."""
    start,cpu=time.monotonic(),time.process_time();cwd=Path.cwd().resolve()
    work=cwd/'Laya_CUDA_Fixed32_Work';artifact=cwd/protocol['artifact_name'];status_path=cwd/protocol['status_name']
    need(not work.exists() and not artifact.exists() and not status_path.exists(),'Single-attempt output locations must be new')
    work.mkdir(mode=0o700);evidence=work/'evidence';evidence.mkdir()
    deadline=start+protocol['compute_deadline_seconds']
    result={'schema':protocol['schema'],'status':'STARTED','passed':False,'started_utc':stamp(),
        'new_cuda_epoch':True,'production_modified':False,'automatic_retries':0,
        'max_wall_seconds':protocol['max_wall_seconds'],'source_body_sha256':sha(program_source.encode())}
    try:
        need(result['source_body_sha256']==protocol['program_body_sha256'],'Frozen program body')
        payload,raw,compressed=decode_payload(payload_b64,protocol)
        checked_sources(payload,protocol)
        (work/'PAYLOAD.json').write_bytes(raw);(evidence/'INPUT_PAYLOAD.private.zlib').write_bytes(compressed)
        save(work/'PROTOCOL.json',protocol);save(evidence/'PROTOCOL.json',protocol)
        (evidence/'cloud_program.py').write_text(program_source)
        source=work/'source';source.mkdir()
        for name,item in payload['model_sources'].items():
            path=source/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(item['text'].encode())
        result['pure_input_check']=validate_payload(payload,protocol,source)
        for key,name in [('adapter_b64','adapter.safetensors'),('parent_b64','parent.safetensors')]:
            data=base64.b64decode(payload[key],validate=True);(work/name).write_bytes(data);(evidence/name).write_bytes(data)
        dist=importlib.metadata.distribution('torch')
        provider={'version':dist.version,'origin':str(Path(dist.locate_file('torch/__init__.py')).resolve())}
        need(Path(provider['origin']).is_file(),'Existing provider Torch required')
        save(evidence/'PROVIDER_TORCH_BEFORE.json',provider)
        worker=work/'worker.py';worker.write_text(program_source+'\nif __name__ == "__main__":\n    (download_main if sys.argv[1] == "download" else worker_main)(sys.argv[2])\n')
        control={'work':str(work),'deadline':deadline,'provider_torch':provider}
        save(work/'WORKER_CONTROL.json',control)
        resource_check=resource_file_preflight(payload['base_manifest']['files'],
            protocol['artifact_cap_bytes'],resource.getrlimit(resource.RLIMIT_FSIZE),resource.RLIM_INFINITY)
        save(evidence/'RESOURCE_PREFLIGHT.json',resource_check)
        need(resource_check['eligible_for_file_sizes'],'Inherited file limit cannot admit exact pinned base files')
        install_private(protocol,work,evidence,deadline)
        download_env=os.environ.copy();download_env.pop('PYTHONPATH',None)
        download_env.update(PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1')
        try:
            child_stage([sys.executable,str(worker),'download',str(work/'WORKER_CONTROL.json')],download_env,evidence,'base_download_worker',deadline)
        finally:
            partial=[{'name':str(p.relative_to(work/'base')),'observed_bytes':p.stat().st_size,
                'hash_not_recomputed_by_driver':True} for p in sorted((work/'base').rglob('*')) if p.is_file()]
            save(evidence/'BASE_FILES_AFTER_DOWNLOAD_PROCESS.json',partial)
        remaining(deadline,30)
        env=os.environ.copy();env.update(PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1',
            CUBLAS_WORKSPACE_CONFIG=':4096:8',NVIDIA_TF32_OVERRIDE='0',TORCH_COMPILE_DISABLE='1',
            OMP_NUM_THREADS='2',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='2',NUMEXPR_NUM_THREADS='1',
            USE_TF='0',USE_FLAX='0',TOKENIZERS_PARALLELISM='false',HF_HUB_OFFLINE='1',
            TRANSFORMERS_OFFLINE='1',HF_HUB_DISABLE_TELEMETRY='1',HF_HOME=str(work/'hf_offline'))
        env.pop('PYTHONPATH',None)
        child_stage([sys.executable,str(worker),'science',str(work/'WORKER_CONTROL.json')],env,evidence,'scientific_worker',deadline)
        worker_result=unique_json((evidence/'WORKER_STATUS.private.json').read_bytes())
        need(worker_result['passed'],'Worker complete invariants')
        result['passed']=True;result['status']='COMPLETE_DESCRIPTIVE_ONLY'
        result['forward_counts']={k:worker_result[k] for k in ('model_forwards_started','model_forwards_returned','complete_forward_receipts')}
    except BaseException as error:
        result.update(status='FAILED_NO_RETRY',failure={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()})
    finally:
        result.update(finished_utc=stamp(),driver_cpu_seconds=time.process_time()-cpu,driver_wall_seconds=time.monotonic()-start)
        save(evidence/'DRIVER_STATUS.private.json',result)
        try:
            files=[p for p in sorted(evidence.rglob('*')) if p.is_file()]
            need(sum(p.stat().st_size for p in files)<=protocol['artifact_cap_bytes'],'Evidence uncompressed byte cap')
            manifest=[{'path':str(p.relative_to(evidence)),'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in files]
            save(evidence/'ARTIFACT_MANIFEST.json',{'schema':'hepta.laya.cuda-fixed32.artifact-manifest.v1','files':manifest})
            files.append(evidence/'ARTIFACT_MANIFEST.json')
            need(sum(p.stat().st_size for p in files)<=protocol['artifact_cap_bytes'],'Final uncompressed evidence cap')
            with zipfile.ZipFile(artifact,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
                for path in files:z.write(path,str(path.relative_to(evidence)))
            need(artifact.stat().st_size<=protocol['artifact_cap_bytes'],'Zip byte cap')
            with zipfile.ZipFile(artifact) as z:need(z.testzip() is None,'Archive CRC')
            result['artifact']={'path':str(artifact),'bytes':artifact.stat().st_size,'sha256':sha(artifact.read_bytes()),'files':len(files)}
        except BaseException as error:
            result.update(passed=False,status='FINALIZATION_FAILED',finalization_error={'type':type(error).__name__,'message':str(error)})
        save(status_path,result)
        print(json.dumps({'passed':result['passed'],'status':result['status'],'status_file':str(status_path),'artifact':result.get('artifact'),
            'wall_seconds':time.monotonic()-start}),flush=True)
    need(result['passed'],'Independent CUDA diagnostic incomplete; preserve artifacts, do not automatically retry')
