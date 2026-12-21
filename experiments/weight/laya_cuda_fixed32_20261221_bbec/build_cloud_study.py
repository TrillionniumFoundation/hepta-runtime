"""Build and qualify immutable inputs; never install packages or launch CUDA."""
import argparse,ast,base64,copy,hashlib,importlib.util,json,sys,time,zlib
from pathlib import Path
sys.dont_write_bytecode=True


def sha(raw):return hashlib.sha256(raw).hexdigest()
def need(value,reason):
    if not value:raise ValueError(reason)
def raw_json(value):return (json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def save(path,value):Path(path).write_bytes(raw_json(value))
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


def main(output_name):
    start,cpu=time.monotonic(),time.process_time();root=Path(__file__).resolve().parent
    need(output_name in ('prepared_v1','prepared_v2','prepared_v3'),'Explicit bounded preparation directory')
    out=root/output_name;out.mkdir(exist_ok=False)
    original=(root/'PAYLOAD.private.json').read_bytes();payload=json.loads(original)
    need(zlib.decompress(base64.b64decode((root/'PAYLOAD.private.b64').read_bytes()))==original,'Original compressed payload identity')
    for name,item in payload['model_sources'].items():
        raw=(root/'original_model'/name).read_bytes()
        need(item['text'].encode()==raw and item['sha256']==sha(raw),'Exact unchanged model source')
    for name in ('cycle_layout.py','cycle_metrics.py'):
        raw=(root/'original_v2/source'/name).read_bytes()
        payload['model_sources'][name]={'text':raw.decode(),'sha256':sha(raw)}
    body=(root/'cloud_program.py').read_bytes();ast.parse(body)
    code=module('independent_laya_cloud_program',root/'cloud_program.py')
    sources=out/'payload_sources';sources.mkdir()
    for name,item in payload['model_sources'].items():
        path=sources/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(item['text'].encode())
    original_layout=module('_original_retained_layout',root/'original_v2/source/cycle_layout.py')
    reads=[]
    def checked(path,h,n):
        raw=Path(path).read_bytes();need(sha(raw)==h and (n is None or len(raw)==n),'Original32 retained byte identity')
        reads.append({'name':Path(path).name,'bytes':len(raw),'sha256':h});return raw
    rows,binding=original_layout.load_original32(root/'original_v2/inputs/original32',checked)
    for key,value in payload['binding'].items():need(binding[key]==value,'Original full capture binding')
    for a,b in zip(rows,payload['rows']):
        for key in ('original_index','row_id','input_id','target_class','layout_proof','original_receipt_sha256'):
            need(a[key]==b[key],'Original32 row metadata')
        for arm in ('noop_inputs','cycle_inputs'):
            need({k:base64.b64decode(v) for k,v in b[arm].items()}==a[arm],'Original exact token input bytes')
        need(b['reference_sha256']=={k:sha(v) for k,v in a['references'].items()},'Old ROCm references retained by hash only')
    manifest=payload['base_manifest']
    need(sha(json.dumps(manifest,sort_keys=True,separators=(',',':'),allow_nan=False).encode())==payload['binding']['base_id'],'Original full base id')
    p_raw=raw_json(payload);p_compressed=zlib.compress(p_raw,9);p_b64=base64.b64encode(p_compressed).decode()
    package_sources={}
    for name in ('common.py','revisions.py','__init__.py'):
        raw=(root/'original_model/laya'/name).read_bytes()
        package_sources[name]={'bytes':len(raw),'sha256':sha(raw),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
    protocol={'schema':'hepta.laya.cuda-fixed32.diagnostic.v1','scientific_owner':'NEW_INDEPENDENT_CUDA_EPOCH',
        'original_ROCm_owner_or_protocol_modified':False,'original_ROCm_equivalence_gate_applied':False,
        'provider':'HeptaRuntime Colab','account_profile':'sunfo','gpu':'NVIDIA T4, compute capability 7.5',
        'max_wall_seconds':600,'compute_deadline_seconds':540,'finalization_reserve_seconds':60,
        'source_cap_bytes':262144,'artifact_cap_bytes':32*1024*1024,
        'artifact_name':'Laya_CUDA_Fixed32_Results.private.zip','status_name':'Laya_CUDA_Fixed32_Status.private.json',
        'fixed_forward_plan':{'NOOP':32,'CYCLE':32,'repeat_first_NOOP':1,'repeat_first_CYCLE':1,'total':66},
        'forward_order':'32 NOOP, 32 CYCLE, first NOOP repeat, first CYCLE repeat; no warmup',
        'repeat_gate':'All bytes of all seven F32 fields must match their first capture; preserve failure',
        'metric_source':'Unchanged cycle_metrics.py; first original slot then canonical mapping, including ties',
        'data_scope':'EXPOSED_ORIGINAL32_TRAINING_PRICE_ROWS; no new holdout, no ACT correctness target',
        'tokenization_calls':0,'training_steps':0,'new_weight_edits':0,'automatic_retries':0,
        'existing_adapter_restoration_order':['original scorer parent, allow_scorer_only=True','current exact six-factor adapter'],
        'model_loader':'Unchanged load_verified_laya(...,enforce_gpu=False), ordinary model.to(cuda), unchanged ResidentDecisionCell',
        'norm_gate':'Original norm_report within_profile required, no threshold change',
        'post_forward_checks':['six F32 factor bytes','all frozen model parameters','all named buffers','Torch CPU/all CUDA RNG','NumPy/Python RNG','all grads None','eval state'],
        'numeric_profile':{'dtype':'float32','autocast':False,'TF32':False,'SDPA':'MATH_ONLY',
            'mha_fastpath':False,'deterministic_algorithms':'error_on_nondeterminism',
            'CUBLAS_WORKSPACE_CONFIG':':4096:8','TORCH_COMPILE_DISABLE':'1',
            'torch':'Retain provider distribution; record version/origin before any forward; isolated fresh worker',
            'cpu_threads':2,'cpu_interop_threads':1},
        'private_packages':{'transformers':'5.20.2','tokenizers':'0.23.1','numpy':'2.3.5',
            'huggingface-hub':'1.31.0','safetensors':'0.8.0','laya':'0.3.28'},
        'dependency_policy':'Private target; resolver wheel hashes locked before install; no-deps hash install; prohibit Torch/CUDA replacement; laya no-deps',
        'base_acquisition':'Supervised stdlib child under the same driver deadline; single download attempt per exact five-file HF revision; prefix receipts and SHA/length caps; unchanged loader re-verifies full snapshot',
        'provider_torch_identity':'Same distribution.version API before/after and exact module origin; runtime torch.__version__ recorded independently',
        'input_payload_schema':payload['schema'],'binding':payload['binding'],
        'parent_adapter_sha256':sha(base64.b64decode(payload['parent_b64'])),
        'original_payload_sha256':sha(original),'payload_json_bytes':len(p_raw),'payload_json_sha256':sha(p_raw),
        'payload_compressed_bytes':len(p_compressed),'payload_compressed_sha256':sha(p_compressed),
        'source_files':{k:v['sha256'] for k,v in payload['model_sources'].items()},
        'laya_package_sources':package_sources,'program_body_sha256':sha(body),
        'build_script_sha256':sha(Path(__file__).read_bytes()),
        'local_qualification_scope':'Pure input identity, integer cycle, factor words, tie mapping and Python syntax only; no Torch/model import or GPU run'}
    decoded,again,_=code.decode_payload(p_b64,protocol);need(again==p_raw,'Prepared compressed roundtrip')
    qualification=code.validate_payload(decoded,protocol,sources)
    import cycle_metrics
    need(cycle_metrics.original_slot_prediction((1.0,)*7,'NOOP')==(0,0),'NOOP exact-tie first slot')
    need(cycle_metrics.original_slot_prediction((1.0,)*7,'CYCLE')==(0,1),'CYCLE exact-tie first slot before inverse mapping')
    wrong=copy.deepcopy(decoded);wrong['rows'][0]['cycle_inputs']['input_ids']=wrong['rows'][0]['noop_inputs']['input_ids']
    try:code.validate_payload(wrong,protocol,sources)
    except ValueError:pass
    else:raise ValueError('Malformed cycle accepted')
    wrong=copy.deepcopy(decoded);key=next(iter(wrong['model_sources']));wrong['model_sources'][key]['text']+='\n'
    try:code.validate_payload(wrong,protocol,sources)
    except ValueError:pass
    else:raise ValueError('Changed original source accepted')
    qualification.update(original_files_read_and_hash_checked=len(reads),
        original_bytes_read=sum(x['bytes'] for x in reads),original_read_receipts_sha256=sha(raw_json(reads)),
        exact_tie_tests=2,malformed_input_rejections=2,CUDA_runs=0,Torch_imported='torch' in sys.modules,
        wall_seconds=time.monotonic()-start,cpu_seconds=time.process_time()-cpu)
    need(qualification['Torch_imported'] is False,'No local model/Torch qualification')
    save(out/'PURE_INPUT_QUALIFICATION.json',qualification);save(out/'ORIGINAL_READ_RECEIPTS.private.json',reads)
    protocol['pure_input_qualification_sha256']=sha((out/'PURE_INPUT_QUALIFICATION.json').read_bytes())
    save(out/'PROTOCOL_FROZEN.json',protocol)
    (out/'PAYLOAD_PREPARED.private.json').write_bytes(p_raw);(out/'PAYLOAD_PREPARED.private.b64').write_text(p_b64)
    compressed_body=base64.b64encode(zlib.compress(body,9)).decode()
    assembled=("# Frozen independent CUDA diagnostic; private tokens/adapters embedded.\n"
        "import base64,json,zlib\n"+"_program_source=zlib.decompress(base64.b64decode("+repr(compressed_body)+")).decode()\n"
        +"_protocol=json.loads("+repr(raw_json(protocol).decode())+")\n"
        +"_private_payload="+repr(p_b64)+"\n"
        +"exec(compile(_program_source,'cloud_program.py','exec'),globals())\n"
        +"cloud_main(_protocol,_private_payload,_program_source)\n").encode()
    need(len(assembled)<=protocol['source_cap_bytes'],'Complete private assembled source cap');ast.parse(assembled)
    (out/'cloud_study.private.py').write_bytes(assembled)
    receipt={'schema':'hepta.laya.cuda-fixed32.assembly.v1','program_body_sha256':sha(body),
        'protocol_sha256':sha((out/'PROTOCOL_FROZEN.json').read_bytes()),'assembled_source_bytes':len(assembled),
        'assembled_source_sha256':sha(assembled),'source_cap_bytes':protocol['source_cap_bytes'],
        'private_payload_b64_bytes':len(p_b64),'local_model_forwards':0,'cloud_launched':False}
    save(out/'ASSEMBLY_RECEIPT.json',receipt)
    frozen_source=out/'source_at_freeze';frozen_source.mkdir()
    (frozen_source/'cloud_program.py').write_bytes(body)
    (frozen_source/'build_cloud_study.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps({'prepared':True,'output':str(out),'assembly':receipt,'qualification':qualification}),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output-name',default='prepared_v1')
    main(parser.parse_args().output_name)
