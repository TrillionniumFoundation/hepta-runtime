"""One bounded segmented cache of one immutable public model; no model imports."""
from pathlib import Path
import argparse, concurrent.futures as cf, ctypes, hashlib, http.client, json, os, resource, signal, ssl, stat, struct, sys, threading, time, traceback, urllib.error, urllib.parse, urllib.request

def need(value, reason):
    if not value: raise ValueError(reason)
def encode(value): return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def save(path,value):
    with path.open('xb') as f: f.write(encode(value)); f.flush(); os.fsync(f.fileno())
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        while True:
            b=f.read(1048576)
            if not b: break
            h.update(b)
    return h.hexdigest()
def lower(kind,value):
    old=resource.getrlimit(kind); need(all(o==resource.RLIM_INFINITY or n<=o for n,o in zip(value,old)),'NO_LIMIT_RAISE'); resource.setrlimit(kind,value)

def main(protocol_path,expected):
    started=time.monotonic(); initial_cpu=time.process_time()
    raw=Path(protocol_path).read_bytes(); need(hashlib.sha256(raw).hexdigest()==expected,'PROTOCOL_IDENTITY'); p=json.loads(raw)
    need(p['status']=='FROZEN_ONCE' and p['event_key']=='wsp4e1f-qwen-public-base-cache-20261221-r3','FROZEN_EVENT')
    need(file_sha(__file__)==p['source_sha256'],'SOURCE_IDENTITY')
    need(str(Path(sys.executable).resolve())==p['python']['path'] and file_sha(sys.executable)==p['python']['sha256'],'PYTHON_IDENTITY')
    need(sys.flags.isolated and sys.dont_write_bytecode,'ISOLATED_NO_BYTECODE')
    parent=os.getppid(); libc=ctypes.CDLL(None,use_errno=True); need(parent>1 and libc.prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==parent,'PARENT_GUARD')
    for kind,value in [(resource.RLIMIT_CPU,(180,181)),(resource.RLIMIT_AS,(536870912,536870912)),(resource.RLIMIT_FSIZE,(2147483648,2147483648)),(resource.RLIMIT_NOFILE,(128,128)),(resource.RLIMIT_CORE,(0,0))]: lower(kind,value)
    root=Path(p['root']); need(root.is_absolute() and not root.exists(),'CREATE_ONLY_ROOT')
    v=os.statvfs(root.parent); need(v.f_bavail*v.f_frsize>=8589934592,'INITIAL_DISK_8GIB')
    root.mkdir(mode=0o700); segments=root/'segments';segments.mkdir()
    save(root/'PROTOCOL.json',p); (root/'SOURCE.py').open('xb').write(Path(__file__).read_bytes())
    model=p['model']; size=model['bytes']; chunk=8388608; parts=[(i,a,min(a+chunk,size)-1) for i,a in enumerate(range(0,size,chunk))]
    need(len(parts)==209 and size==1746942600,'FIXED_209_SEGMENTS')
    reuse_pin=p['reuse_manifest']; reuse_raw=Path(reuse_pin['path']).read_bytes()
    need(len(reuse_raw)==reuse_pin['bytes'] and hashlib.sha256(reuse_raw).hexdigest()==reuse_pin['sha256'],'REUSE_MANIFEST')
    reuse=json.loads(reuse_raw);need(reuse['complete_count']==54 and reuse['complete_bytes']==452984832,'EXACT_54_REUSED_SEGMENTS')
    old_results=reuse['original_failures']; need(len(old_results)==2,'TWO_ORIGINAL_FAILURES')
    for old_result in old_results: need(file_sha(old_result['path'])==old_result['sha256'],'ORIGINAL_FAILURE_UNCHANGED')
    reused={}
    for row in reuse['complete_segments']:
        i=row['ordinal']; first=i*chunk; last=min(first+chunk,size)-1; pin=row['pin']; s=Path(pin['path']).lstat()
        need(type(i) is int and 0<=i<209 and i not in reused and row['first']==first and row['last']==last,'REUSE_INTERVAL')
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==pin['bytes']==last-first+1 and file_sha(pin['path'])==pin['sha256'],'REUSE_EXACT_BYTES')
        outcome=row['completed_attempt']['pin']; need(file_sha(outcome['path'])==outcome['sha256'],'REUSE_SUCCESS_RECEIPT')
        reused[i]={'ordinal':i,'first':first,'last':last,'bytes':pin['bytes'],'sha256':pin['sha256'],'path':pin['path'],'reused_prior_complete':True}
    remaining=[part for part in parts if part[0] not in reused];need(len(remaining)==155,'FIXED_155_REMAINING')
    ssl_context=ssl.create_default_context()
    lock=threading.Lock(); stopped=threading.Event()
    counts={'requests_started':0,'requests_completed':0,'HTTP_redirects':0,'body_bytes':0,'transport_failed_attempts':0,'segments_completed':0,'model_loads':0,'tensor_deserializations':0,'model_forwards':0,'optimizer_steps':0,'reused_complete_segments':54,'reused_complete_bytes':452984832,'attempts_failed':0}
    def check():
        need(not stopped.is_set(),'EVENT_STOPPED')
        if time.monotonic()-started>=9000: raise TimeoutError('EVENT_9000_SECONDS')
        v=os.statvfs(root); need(v.f_bavail*v.f_frsize>=2147483648,'REMAINING_DISK_2GIB')
    def body(n):
        with lock:
            counts['body_bytes']+=n; need(counts['body_bytes']<=3*(size-452984832)+465,'BODY_BUDGET')
    def segment(item):
        ordinal,first,last=item; expected_bytes=last-first+1; completed=segments/f'{ordinal:04d}.bin'
        for attempt in (1,2,3):
            check(); base=segments/f'{ordinal:04d}.attempt{attempt}'; partial=base.with_suffix(base.suffix+'.partial')
            begin=time.monotonic(); deadline=min(started+9000,begin+300); digest=hashlib.sha256(); received=0; error=None; reply={}; redirects=0
            save(base.with_suffix(base.suffix+'.intent.json'),{'segment':ordinal,'attempt':attempt,'first':first,'last':last,'bytes':expected_bytes,'per_attempt_wall_seconds':300})
            class Redirects(urllib.request.HTTPRedirectHandler):
                max_redirections=5
                def redirect_request(self,req,fp,code,msg,headers,newurl):
                    nonlocal redirects
                    u=urllib.parse.urlsplit(newurl); need(u.scheme=='https' and not u.username and not u.password,'HTTPS_REDIRECT')
                    redirects+=1; need(redirects<=5,'REDIRECT_CAP')
                    with lock: counts['HTTP_redirects']+=1
                    return super().redirect_request(req,fp,code,msg,headers,newurl)
            try:
                with lock:
                    counts['requests_started']+=1; need(counts['requests_started']<=465,'TOP_LEVEL_REQUEST_CAP')
                request=urllib.request.Request(model['url'],headers={'Range':f'bytes={first}-{last}','Accept-Encoding':'identity','User-Agent':'Hepta-Qwen-immutable-range-cache/1'})
                with urllib.request.build_opener(Redirects(),urllib.request.HTTPSHandler(context=ssl_context)).open(request,timeout=60) as response:
                    reply={'status':response.status,'final_host':urllib.parse.urlsplit(response.geturl()).hostname,'content_length':response.headers.get('Content-Length'),'content_range':response.headers.get('Content-Range'),'content_encoding':response.headers.get('Content-Encoding')}
                    need(response.status==206 and reply['content_range']==f'bytes {first}-{last}/{size}','EXACT_PARTIAL_RANGE_REQUIRED')
                    need(reply['content_length'] is not None and int(reply['content_length'])==expected_bytes and reply['content_encoding'] in (None,'identity'),'PARTIAL_LENGTH_ENCODING')
                    with partial.open('xb') as out:
                        while received<expected_bytes:
                            check()
                            if time.monotonic()>=deadline: raise TimeoutError('SEGMENT_300_SECONDS')
                            b=response.read(min(262144,expected_bytes-received))
                            if not b: raise EOFError('TRUNCATED_SEGMENT_AFTER_VALID_RANGE_HEADER')
                            out.write(b); digest.update(b); received+=len(b); body(len(b))
                        extra=response.read(1); body(len(extra)); need(not extra,'EXCESS_SEGMENT')
                        out.flush(); os.fsync(out.fileno())
                if time.monotonic()>deadline: raise TimeoutError('SEGMENT_FINISHED_LATE')
                need(not completed.exists(),'SEGMENT_CREATE_ONLY'); os.rename(partial,completed)
                with lock: counts['requests_completed']+=1; counts['segments_completed']+=1
                return {'ordinal':ordinal,'first':first,'last':last,'bytes':received,'sha256':digest.hexdigest(),'path':str(completed),'attempt':attempt}
            except urllib.error.HTTPError as exc:
                eligible=exc.code in (408,429,500,502,503,504)
                error={'type':type(exc).__name__,'message':str(exc),'transport_retry_eligible':eligible,'status':exc.code}
                with lock: counts['transport_failed_attempts']+=1
                if not eligible: raise
                if attempt==3: return {'ordinal':ordinal,'failed_transport':True,'error':error,'attempts':3}
            except (urllib.error.URLError,TimeoutError,ConnectionError,EOFError,http.client.IncompleteRead) as exc:
                error={'type':type(exc).__name__,'message':str(exc),'transport_retry_eligible':True}
                with lock: counts['transport_failed_attempts']+=1
                if attempt==3: return {'ordinal':ordinal,'failed_transport':True,'error':error,'attempts':3}
            except BaseException as exc:
                error={'type':type(exc).__name__,'message':str(exc),'transport_retry_eligible':False}; raise
            finally:
                if error is not None:
                    with lock: counts['attempts_failed']+=1
                save(base.with_suffix(base.suffix+'.return.json'),{'segment':ordinal,'attempt':attempt,'first':first,'last':last,'received_bytes':received,'received_prefix_sha256':digest.hexdigest(),'redirects':redirects,'wall_seconds':time.monotonic()-begin,'headers':reply,'error':error,'complete':error is None})
        raise RuntimeError('EXHAUSTED_SEGMENT_ATTEMPTS')
    result={'schema':'hepta.qwen.public.immutable.segment.cache.v3','event_key':p['event_key'],'protocol_sha256':expected,'accepted':False,'error':None,'scientific_calls':0}; pool=None; futures=[]; records=list(reused.values()); failed_segments=[]
    try:
        pool=cf.ThreadPoolExecutor(max_workers=8); futures=[pool.submit(segment,item) for item in remaining]
        for future in cf.as_completed(futures,timeout=max(1,9000-(time.monotonic()-started))):
            record=future.result()
            if record.get('failed_transport'): failed_segments.append(record)
            else: records.append(record)
        pool.shutdown(wait=True); pool=None
        save(root/'EXHAUSTED_TRANSPORT_SEGMENTS.json',{'segments':failed_segments,'continued_other_fixed_segments':True})
        need(not failed_segments and len(records)==209,'COMPLETE_FIXED_SEGMENT_SET'); records.sort(key=lambda r:r['ordinal']); save(root/'SEGMENT_MANIFEST.json',{'files':records,'reconstructible_from_final_file':True})
        assembled=root/(model['filename']+'.assembling'); digest=hashlib.sha256(); total=0
        with assembled.open('xb') as out:
            for record in records:
                check(); h=hashlib.sha256(); n=0
                with Path(record['path']).open('rb') as source:
                    while True:
                        b=source.read(1048576)
                        if not b: break
                        out.write(b);digest.update(b);h.update(b);total+=len(b);n+=len(b)
                need(n==record['bytes'] and h.hexdigest()==record['sha256'],'SEGMENT_CHANGED_BEFORE_ASSEMBLY')
            out.flush();os.fsync(out.fileno())
        need(total==size and digest.hexdigest()==model['sha256'],'FULL_MODEL_ORIGINAL_SHA')
        with assembled.open('rb') as f:
            n=struct.unpack('<Q',f.read(8))[0];need(2<=n<=1048576,'HEADER_EXTENT'); header=json.loads(f.read(n))
        dtype_counts={}
        for name,t in header.items():
            if name=='__metadata__':continue
            words=1
            for d in t['shape']:words*=d
            dtype_counts[t['dtype']]=dtype_counts.get(t['dtype'],0)+words
        need(dtype_counts=={'BF16':873436192,'F32':2592},'SOURCE_STORAGE_DTYPE_COUNTS')
        final=root/model['filename'];need(not final.exists(),'FINAL_CREATE_ONLY');os.rename(assembled,final)
        removed=[]
        for record in records:
            if record.get('reused_prior_complete'): continue
            Path(record['path']).unlink();removed.append({'ordinal':record['ordinal'],'sha256':record['sha256'],'reason':'Identical bytes retained at the exact recorded interval in the verified final model.'})
        save(root/'RECONSTRUCTIBLE_SEGMENTS_REMOVED.json',{'files':removed,'failed_attempt_partials_preserved':True,'all_prior_event_complete_segments_preserved':True})
        result.update(accepted=True,cache_file=str(final),bytes=size,sha256=digest.hexdigest(),stored_parameter_counts=dtype_counts,segments=209,only_one_complete_model_copy=True)
    except BaseException as error:
        stopped.set();result['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
    finally:
        stopped.set()
        for future in futures:future.cancel()
        if pool is not None:pool.shutdown(wait=True,cancel_futures=True)
        elapsed=time.monotonic()-started;used=time.process_time()-initial_cpu
        result.update(wall_seconds=elapsed,CPU_seconds=used,max_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,counts=dict(counts),event_automatic_retry=False,transport_attempts_per_segment_cap=3,reused_prior_complete_segments=54,new_segments_required=155,concurrency=8,exhausted_transport_segments=failed_segments)
        if elapsed>9000 or used>180: result['accepted']=False;result['final_resource_failure']=True
        need(not any(n in sys.modules for n in ('torch','numpy','transformers','safetensors')),'NO_NUMERIC_FRAMEWORKS')
        for row in reuse['complete_segments']:
            if file_sha(row['pin']['path'])!=row['pin']['sha256']: result['accepted']=False;result['prior_segment_identity_failure']=True
        for old_result in old_results:
            if file_sha(old_result['path'])!=old_result['sha256']: result['accepted']=False;result['prior_failure_identity_failure']=True
        save(root/'CACHE_RESULT.json',result);print(json.dumps(result),flush=True)
    return 0 if result['accepted'] else 1
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',required=True);parser.add_argument('--sha256',required=True);args=parser.parse_args();sys.exit(main(args.protocol,args.sha256))

