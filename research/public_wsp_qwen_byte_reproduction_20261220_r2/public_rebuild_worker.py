"""Bounded reconstruction of two public BF16 WSP tensors; no model execution."""
from pathlib import Path
import argparse, ctypes, hashlib, importlib.util, io, json, os, resource, signal, struct, sys, time, traceback, zipfile
import urllib.parse, urllib.request

EVENT='wsp4e1f-public-qwen-p50c-byte-rebuild-20261220-v2'
SOURCE_COMMIT='4d09ba6d6a7e891dd8063974dfe81b3d78e3494f'
BASE_COMMIT='2fc06364715b967f1860aea9cf38778875588b17'
EDITED_COMMIT='d1671a178705bcab7644806d23c535517f35723b'
MODEL_FILE='model.safetensors-00001-of-00001.safetensors'
NAMES=tuple(f'model.language_model.layers.{n}.mlp.down_proj.weight' for n in (15,19))
SHAPE=[1024,3584];TENSOR_BYTES=1024*3584*2;PREFIX_BYTES=262152
BODY_CAP=32*1024**2;FILE_CAP=32*1024**2;EXPANDED_CAP=48*1024**2;OUTPUT_CAP=96*1024**2
RESOURCE_INSTALLATION=[]
C={'HTTP_started':0,'HTTP_completed':0,'HTTP_redirects':0,'HTTP_body_bytes_read':0,
   'original_rebuild_started':0,'original_rebuild_completed':0,'independent_sparse_rebuilds':0,
   'numpy_import_started':0,'numpy_import_completed':0,'model_loads':0,'model_forward_calls':0,
   'generated_tokens':0,'gradient_steps':0,'optimizer_steps':0}
def need(x,m):
    if not x: raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def save(p,b):
    need(len(b)<=FILE_CAP,'FILE_CAP')
    with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def jsave(p,x):save(p,enc(x))
def sample():
    u=resource.getrusage(resource.RUSAGE_SELF)
    return {'CPU_seconds':u.ru_utime+u.ru_stime,'max_RSS_bytes':u.ru_maxrss*1024,
            'affinity':sorted(os.sched_getaffinity(0)),'nice':os.nice(0),
            'limits':{k:list(resource.getrlimit(getattr(resource,'RLIMIT_'+k))) for k in ('CPU','AS','FSIZE','NOFILE','CORE')}}
def setup(parent):
    need(sys.flags.isolated and sys.dont_write_bytecode,'ISOLATED_ENTRY')
    need(parent>1 and os.getppid()==parent,'PARENT_IDENTITY')
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:raise OSError(ctypes.get_errno(),'PDEATHSIG')
    need(os.getppid()==parent,'PARENT_CHANGED')
    for kind,limits in [('CPU',(60,61)),('AS',(2*1024**3,2*1024**3)),('FSIZE',(FILE_CAP,FILE_CAP)),('NOFILE',(128,128)),('CORE',(0,0))]:
        key=getattr(resource,'RLIMIT_'+kind);before=resource.getrlimit(key)
        installed=tuple(min(want,old) if old!=resource.RLIM_INFINITY else want for want,old in zip(limits,before))
        installed=(min(installed),installed[1])
        resource.setrlimit(key,installed)
        RESOURCE_INSTALLATION.append({'resource':kind,'inherited':list(before),'requested':list(limits),'installed':list(resource.getrlimit(key))})
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    if os.nice(0)<15:os.nice(15-os.nice(0))
    for k in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):need(os.environ.get(k)=='1','THREAD_ENV')
def timeout(signum,frame):raise TimeoutError('WORKER_WALL_240_SECONDS')
class Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections=5
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urllib.parse.urlsplit(newurl)
        need(u.scheme=='https' and not u.username and not u.password,'HTTPS_REDIRECT_REQUIRED')
        C['HTTP_redirects']+=1
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def download(url,path,size,ordinal,span=None):
    need(size<=BODY_CAP-C['HTTP_body_bytes_read'],'BODY_BUDGET')
    h={'Accept-Encoding':'identity','User-Agent':'Hepta-WSP-public-reproduction/1'}
    if span is not None:h['Range']=f'bytes={span[0]}-{span[1]}'
    r={'ordinal':ordinal,'public_url':url,'expected_bytes':size,'range':span,'automatic_retries':0}
    jsave(path.with_suffix(path.suffix+'.intent.json'),r);C['HTTP_started']+=1
    total=None;complete=False;error=None;parts=[]
    try:
        with urllib.request.build_opener(Redirects()).open(urllib.request.Request(url,headers=h),timeout=35) as f:
            r.update(status=f.status,final_public_host=urllib.parse.urlsplit(f.geturl()).hostname,
                     content_length=f.headers.get('Content-Length'),content_range=f.headers.get('Content-Range'),
                     content_encoding=f.headers.get('Content-Encoding'))
            need(r['content_encoding'] in (None,'identity'),'ENCODING')
            need(int(r['content_length'])==size,'DECLARED_EXTENT')
            if span is not None:
                need(f.status==206,'RANGE_REQUIRED_NO_FULL_DOWNLOAD')
                prefix=f'bytes {span[0]}-{span[1]}/'
                need(r['content_range'] and r['content_range'].startswith(prefix),'CONTENT_RANGE')
                total=int(r['content_range'][len(prefix):]);need(total>span[1],'TOTAL_EXTENT')
            else:need(f.status==200,'PUBLIC_DIFF_HTTP_STATUS')
            remaining=size
            while remaining:
                b=f.read(min(65536,remaining));need(bool(b),'TRUNCATED_INPUT')
                parts.append(b);remaining-=len(b);C['HTTP_body_bytes_read']+=len(b)
                need(C['HTTP_body_bytes_read']<=BODY_CAP,'BODY_BUDGET')
        raw=b''.join(parts);need(len(raw)==size,'INPUT_EXTENT');save(path,raw)
        complete=True;C['HTTP_completed']+=1
    except BaseException as exc:
        error=type(exc).__name__+':'+str(exc)
        partial=b''.join(parts)
        if partial and not path.exists():save(path.with_suffix(path.suffix+'.partial'),partial)
        raise
    finally:
        r.update(complete=complete,error=error,read_bytes=sum(map(len,parts)),source_total_bytes=total,
                 cumulative_body_bytes=C['HTTP_body_bytes_read'])
        jsave(path.with_suffix(path.suffix+'.return.json'),r)
    return raw,total
def header(raw,total):
    n=struct.unpack('<Q',raw[:8])[0];need(2<=n<=262144 and n+8<=len(raw),'HEADER_LIMIT')
    def unique(pairs):
        d={}
        for k,v in pairs:need(k not in d,'DUPLICATE_HEADER_KEY');d[k]=v
        return d
    h=json.loads(raw[8:n+8],object_pairs_hook=unique);need(isinstance(h,dict),'HEADER_OBJECT')
    for name in NAMES:
        t=h[name];need(t['dtype']=='BF16' and t['shape']==SHAPE,'TENSOR_LAYOUT')
        a,b=t['data_offsets'];need(type(a) is type(b) is int,'INTEGER_OFFSETS')
        need(0<=a<b and b-a==TENSOR_BYTES and n+8+b<=total,'TENSOR_EXTENT')
    return h,n+8
def independent(base,idx,val):
    C['independent_sparse_rebuilds']+=1;r=bytearray(base)
    for i,v in zip(idx.tolist(),val.tolist()):struct.pack_into('<H',r,int(i)*2,int(v))
    return bytes(r)
def main(root,protocol_path,expected,parent):
    start=time.monotonic();setup(parent);signal.signal(signal.SIGALRM,timeout);signal.alarm(240)
    root=Path(root).resolve();pb=Path(protocol_path).read_bytes();need(sha(pb)==expected,'PROTOCOL_SHA')
    p=json.loads(pb);need(p['event_key']==EVENT and p['approval']=='FROZEN_PUBLIC_TWO_TENSOR_REBUILD','RELEASE')
    need(sha(Path(__file__).read_bytes())==p['sources']['public_rebuild_worker.py']['sha256'],'WORKER_SHA')
    out=root/'outputs';out.mkdir(mode=0o700,exist_ok=False)
    jsave(out/'STARTED.json',{'event_key':EVENT,'protocol_sha256':expected,'counts':dict(C),'resources':sample(),'resource_installation':RESOURCE_INSTALLATION})
    rows=[];error=None
    try:
        for name,pin in p['sources'].items():
            raw=(root/name).read_bytes();need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'SOURCE_PIN_'+name)
        m=json.loads((root/'p50c_manifest.json').read_bytes())
        need(m['changed_tensors']==2 and tuple(t['name'] for t in m['tensors'])==NAMES,'FIXED_TENSORS')
        need([t['form'] for t in m['tensors']]==['sparse','sparse'],'FIXED_SPARSE_EDIT')
        bu=f'https://huggingface.co/Qwen/Qwen3.5-0.8B/resolve/{BASE_COMMIT}/{MODEL_FILE}'
        eu=f'https://huggingface.co/RikiyaT/Qwen3.5-0.8B-weight-space-programming/resolve/{EDITED_COMMIT}/{MODEL_FILE}'
        du=f'https://raw.githubusercontent.com/RikiyaT/lm_understand-logs/{SOURCE_COMMIT}/exp8_math/runs/p50c/edit/edit.npz'
        delta,_=download(du,out/'edit.npz',387619,1)
        need(hashlib.sha1(b'blob '+str(len(delta)).encode()+b'\0'+delta).hexdigest()=='f79a64f0be403a092a949f08e2a1c850e995e0e8','GIT_BLOB_IDENTITY')
        bp,bt=download(bu,out/'base_header_prefix.bin',PREFIX_BYTES,2,(0,PREFIX_BYTES-1))
        ep,et=download(eu,out/'edited_header_prefix.bin',PREFIX_BYTES,3,(0,PREFIX_BYTES-1))
        bh,bo=header(bp,bt);eh,eo=header(ep,et)
        jsave(out/'SOURCE_HEADERS.json',{'base_total_bytes':bt,'edited_total_bytes':et,'base_data_start':bo,'edited_data_start':eo,
              'base_selected':{n:bh[n] for n in NAMES},'edited_selected':{n:eh[n] for n in NAMES},'whole_checkpoint_hashed':False})
        C['numpy_import_started']+=1
        import numpy as np
        C['numpy_import_completed']+=1;need(sys.byteorder=='little','LITTLE_ENDIAN')
        spec=importlib.util.spec_from_file_location('official_apply_edit',root/'apply_edit.py')
        original=importlib.util.module_from_spec(spec);spec.loader.exec_module(original)
        need(Path(original.__file__).resolve()==root/'apply_edit.py' and Path(original.S.__file__).resolve()==root/'st_numpy.py','ORIGINAL_MODULE_ORIGIN')
        need(not any(n=='torch' or n.startswith('torch.') for n in sys.modules),'NO_TORCH_IMPORT')
        with zipfile.ZipFile(io.BytesIO(delta)) as zi:
            need(set(zi.namelist())=={'t0_idx.npy','t0_val.npy','t1_idx.npy','t1_val.npy'},'NPZ_MEMBERS')
            need(sum(i.file_size for i in zi.infolist())<=2*1024**2,'NPZ_EXPANSION_LIMIT')
        with np.load(io.BytesIO(delta),allow_pickle=False) as z:
            for i,t in enumerate(m['tensors']):
                name=t['name'];a,b=bh[name]['data_offsets'];e,f=eh[name]['data_offsets']
                base,total=download(bu,out/f'tensor{i}.base.bf16',TENSOR_BYTES,4+2*i,(bo+a,bo+b-1))
                release,rtotal=download(eu,out/f'tensor{i}.published.bf16',TENSOR_BYTES,5+2*i,(eo+e,eo+f-1))
                need(total==bt and rtotal==et,'SOURCE_TOTAL_CHANGED')
                need(sha(base)==t['base_sha256'] and sha(release)==t['edited_sha256'],'RAW_TENSOR_PINS')
                idx=z[f't{i}_idx'];val=z[f't{i}_val']
                need(idx.dtype==np.dtype('int32') and val.dtype==np.dtype('uint16'),'SPARSE_DTYPES')
                need(idx.ndim==val.ndim==1 and len(idx)==len(val)==t['changed_entries'],'SPARSE_EXTENTS')
                need(bool(np.all(idx>=0)) and bool(np.all(idx<1024*3584)) and len(np.unique(idx))==len(idx),'UNIQUE_INDEX_DOMAIN')
                bits=np.frombuffer(base,dtype=np.uint16).reshape(SHAPE)
                jsave(out/f'tensor{i}.rebuild.intent.json',{'tensor':name,'source_sha256':p['sources']['apply_edit.py']['sha256'],
                      'base_sha256':sha(base),'diff_sha256':sha(delta),'dtype':'BF16 raw uint16','shape':SHAPE})
                C['original_rebuild_started']+=1
                rebuilt=original.rebuild(bits,t,z,i)
                C['original_rebuild_completed']+=1
                raw=np.ascontiguousarray(rebuilt).tobytes();save(out/f'tensor{i}.rebuilt.bf16',raw)
                need(raw==independent(base,idx,val)==release,'THREE_WAY_EXACT_BYTES')
                changed=np.flatnonzero(bits.reshape(-1)!=rebuilt.reshape(-1))
                need(np.array_equal(np.sort(idx),changed),'EXACT_CHANGED_ENTRIES')
                r={'tensor':name,'bytes':len(raw),'base_sha256':sha(base),'rebuilt_sha256':sha(raw),'published_sha256':sha(release),
                   'changed_entries':len(changed),'changed_rows':len(np.unique(changed//3584)),'changed_columns':len(np.unique(changed%3584)),
                   'original_equals_independent_scatter':True,'equals_published_checkpoint_tensor':True}
                need(r['changed_rows']==t['changed_rows'] and r['changed_columns']==t['changed_columns'],'SUPPORT_COUNTS')
                rows.append(r);jsave(out/f'tensor{i}.rebuild.return.json',r)
        need(sum(r['changed_entries'] for r in rows)==130188,'TOTAL_CHANGED')
        need(C['HTTP_started']==C['HTTP_completed']==7 and C['original_rebuild_started']==C['original_rebuild_completed']==2,'COMPLETE_COUNTS')
        for name,pin in p['sources'].items():need(sha((root/name).read_bytes())==pin['sha256'],'FINAL_SOURCE_PIN')
    except BaseException as exc:
        error=type(exc).__name__+':'+str(exc);save(out/'ERROR.txt',traceback.format_exc().encode())
    finally:signal.alarm(0)
    result={'schema':'hepta.public-wsp.p50c-two-tensor-byte-rebuild.v1','status':'PASS_TWO_TENSOR_BYTE_RECONSTRUCTION' if error is None else 'FAILED_NO_RETRY',
            'error':error,'event_key':EVENT,'protocol_sha256':expected,'source_commit':SOURCE_COMMIT,'base_commit':BASE_COMMIT,'edited_commit':EDITED_COMMIT,
            'tensor_results':rows,'counts':dict(C),'numpy_version':getattr(sys.modules.get('numpy'),'__version__',None),'python_version':sys.version,
            'resource_before_packaging':sample(),'wall_before_packaging':time.monotonic()-start,
            'whole_checkpoint_verified':False,'full_agent_search_reproduced':False,'accuracy_benchmark_run':False,
            'gradient_training_run':False,'private_Hepta_inputs_uploaded':False,'automatic_retry':False,'wire_transfer_bytes_not_measured':True,
            'scope':'Only two named BF16 tensors; unchanged published sparse-edit function and independent scatter compared with published edited tensor bytes.'}
    jsave(out/'RESULT.json',result)
    members=[]
    for q in sorted(root.rglob('*')):
        if q.is_file() and q.name not in ('REBUILD_BUNDLE.zip','OWNER_TERMINAL.json'):
            b=q.read_bytes();members.append({'path':str(q.relative_to(root)),'bytes':len(b),'sha256':sha(b)})
    need(sum(r['bytes'] for r in members)<EXPANDED_CAP,'COMPLETE_FILES_LIMIT')
    jsave(out/'MANIFEST.json',{'files':members,'scientific_success':error is None,
          'expanded_file_bytes':sum(r['bytes'] for r in members),
          'packaging_owner':'Parent stores complete non-rebuilt files and all rebuilt BF16 files in two separate bounded archives; no tensor bytes omitted.'})
    need(sum(q.stat().st_size for q in root.rglob('*') if q.is_file())<=OUTPUT_CAP,'TOTAL_OUTPUT_LIMIT')
    jsave(root/'OWNER_TERMINAL.json',{'event_key':EVENT,'worker_status':result['status'],'resource_including_manifest':sample(),
          'wall_including_manifest':time.monotonic()-start,'counts':dict(C),
          'archive_created_by_worker':False,'parent_owns_two_bounded_complete_archives':True})
    print(json.dumps({'status':result['status'],'counts':C},sort_keys=True),flush=True)
    return 0 if error is None else 1
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--root',required=True);a.add_argument('--protocol',required=True)
    a.add_argument('--protocol-sha256',required=True);a.add_argument('--expected-parent',type=int,required=True)
    x=a.parse_args();sys.exit(main(x.root,x.protocol,x.protocol_sha256,x.expected_parent))
