"""Capture fixed R3 H49 from saved mass/bank; count the new tail computations.
The original two MatMult expressions keep their operands/order. A temporary
name exposes the already computed tanh activation. No represent() is rerun.
"""
from pathlib import Path
import ast, copy, gzip, hashlib, io, json, os, resource, signal, sys, time

ROOT=Path(__file__).resolve().parent
C={'tail_calls_started':0,'tail_calls_completed':0,'new_hidden_evaluations':0,
   'new_head_evaluations':0,'new_matmul_expressions':0,'new_public_feature_evaluations':0,
   'whole_Actor_predict_calls':0,'upstream_represent_calls':0,'candidate_edits':0,
   'optimizer_calls':0,'backward_calls':0,'new_value_DP':0,'scientific_random_draws':0,
   'model_output_words_checked':0}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def read_pin(pin):
    fd=os.open(pin['path'],os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(a.st_size==pin['bytes']<=16*1024**2,'bounded input')
        with os.fdopen(fd,'rb',closefd=False) as f:b=f.read(pin['bytes']+1)
        z=os.fstat(fd)
        need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),'stable input')
    finally:os.close(fd)
    need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'input SHA');return b
def one_function(raw,name,ns):
    nodes=[x for x in ast.parse(raw).body if isinstance(x,ast.FunctionDef) and x.name==name]
    need(len(nodes)==1 and not nodes[0].decorator_list,'one original function')
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'<pinned-original-feature>','exec'),ns)
    return ns[name]
def instrument(raw,np,features):
    tree=ast.parse(raw);classes=[x for x in tree.body if isinstance(x,ast.ClassDef) and x.name=='NumpyPolicy']
    need(len(classes)==1,'one original class');cl=copy.deepcopy(classes[0])
    pred=next(x for x in cl.body if isinstance(x,ast.FunctionDef) and x.name=='predict')
    need(len(pred.body)==5 and sum(isinstance(x,ast.MatMult) for x in ast.walk(pred))==2,'original two-matmul tail')
    out=pred.body[2];need(isinstance(out,ast.Assign) and ast.unparse(out.targets[0])=='out','original out assignment')
    expr=out.value
    need(isinstance(expr,ast.BinOp) and isinstance(expr.op,ast.Add) and isinstance(expr.left,ast.BinOp)
         and isinstance(expr.left.op,ast.MatMult) and isinstance(expr.left.right,ast.Call)
         and ast.unparse(expr.left.right.func)=='np.tanh','original tanh placement')
    original_tanh=copy.deepcopy(expr.left.right)
    need(sum(isinstance(x,ast.MatMult) for x in ast.walk(original_tanh))==1,'one hidden matmul')
    hidden=ast.Assign(targets=[ast.Name(id='_captured_h',ctx=ast.Store())],value=original_tanh)
    expr.left.right=ast.Name(id='_captured_h',ctx=ast.Load())
    keep=ast.Assign(targets=[ast.Attribute(value=ast.Name(id='self',ctx=ast.Load()),attr='_captured_h',ctx=ast.Store())],value=ast.Name(id='_captured_h',ctx=ast.Load()))
    pred.body[2:3]=[hidden,out,keep]
    modified=ast.fix_missing_locations(ast.Module(body=[cl],type_ignores=[]))
    need(sum(isinstance(x,ast.MatMult) for x in ast.walk(pred))==2,'no added or removed tail matmul')
    namespace={'np':np,'public_features':features};exec(compile(modified,'<instrumented-original-tail>','exec'),namespace)
    return namespace['NumpyPolicy'],ast.unparse(modified).encode()+b'\n'
def main():
    t=time.monotonic();os.umask(0o077)
    raw=(ROOT/'PROTOCOL_FROZEN.json').read_bytes();need(len(sys.argv)==2 and sha(raw)==sys.argv[1],'protocol SHA')
    p=json.loads(raw);need(sha(Path(__file__).read_bytes())==p['source_sha256'],'source SHA')
    resource.setrlimit(resource.RLIMIT_CPU,(60,61));resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024**2,)*2);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def alarm(*_):raise TimeoutError('90 second wall cap')
    signal.signal(signal.SIGALRM,alarm);signal.alarm(90)
    out=ROOT/'run';out.mkdir(mode=0o700)
    def save(name,b):
        need(len(b)<=32*1024**2,'output size cap')
        with (out/name).open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
        need((out/name).read_bytes()==b,'output readback')
        return {'name':name,'bytes':len(b),'sha256':sha(b)}
    save('STARTED.json',canonical({'protocol_sha256':sha(raw),'counts':C,'automatic_retry':False}))
    try:
        b={k:read_pin(v) for k,v in p['inputs'].items()}
        expected=json.loads(b['numeric_profile'])
        need(set(expected['affinity']).issubset(os.sched_getaffinity(0)),'original affinity available')
        os.sched_setaffinity(0,set(expected['affinity']))
        for key,value in expected['thread_env'].items():need(os.environ.get(key)==value,'original thread environment')
        sys.path.insert(0,str(Path(p['inputs']['numeric_observer']['path']).parent))
        import numpy as np
        import scipy
        from scipy.linalg import expm
        from pinned_numeric_profile import RoundingGuard
        from fresh16_profile import observe_profile
        guard=RoundingGuard();observed=observe_profile(np,scipy,guard)
        save('OBSERVED_NUMERIC_PROFILE.json',canonical(observed))
        need(observed==expected,'exact original numerical profile before tail')
        original_protocol=json.loads(b['original_protocol'])
        need(original_protocol['models']['r3']['sha256']==sha(b['model'])=='90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff','original R3 model')
        manifest=json.loads(b['manifest'])
        for name,value in b.items():
            if name.startswith('private/'):need(manifest['files'][name]=={'bytes':len(value),'sha256':sha(value)},'original output manifest')
        old=one_function(b['legacy_task'],'public_features',{'np':np})
        features=one_function(b['joint_task'],'public_features',{'np':np,'legacy_public_features':old})
        Policy,transformed=instrument(b['joint_deploy'],np,features)
        tp=save('INSTRUMENTED_ORIGINAL_CLASS.py',transformed)
        model=json.loads(gzip.decompress(b['model']))
        actor=object.__new__(Policy)
        actor.network={k:np.asarray(v) for k,v in model['network'].items()}
        need(actor.network['w1'].shape==(48,85) and actor.network['w2'].shape==(4,48),'original network dimensions')
        hidden=[];offsets=[0];worlds=[];all_masks=[]
        for wi in range(16):
            prefix=f'private/world_{wi:02d}/';data=json.loads(gzip.decompress(b[prefix+'INPUTS.json.gz']))
            with np.load(io.BytesIO(b[prefix+'r3_ORIGINAL_FORWARD.npz']),allow_pickle=False) as f:
                arrays={k:f[k].copy() for k in f.files}
            n=len(data['states']);need(arrays['mass'].shape==(n,33) and arrays['bank'].shape==(n,9),'saved representation extent')
            need(all(v.dtype==np.float64 for k,v in arrays.items() if k not in ('actions','legal_masks')),'original F64 words')
            save(f'WORLD_{wi:02d}_BEFORE.json',canonical({'world':wi,'states':n,'counts':C}))
            for i,state in enumerate(data['states']):
                C['tail_calls_started']+=1;need(C['tail_calls_started']<=7140,'fixed tail call cap')
                pub=features(data['public'],state);C['new_public_feature_evaluations']+=1
                need(pub.shape==(43,),'public43')
                actor.represent=lambda public,s:(arrays['mass'][i],arrays['bank'][i],pub)
                pred=actor.predict(data['public'],state)
                C['new_hidden_evaluations']+=1;C['new_head_evaluations']+=1;C['new_matmul_expressions']+=2
                for key,width in (('q',6),('belief',1),('logit',1)):
                    actual=np.asarray(pred[key],dtype=np.float64)
                    wanted=np.asarray(arrays[key][i],dtype=np.float64)
                    if actual.shape!=wanted.shape or actual.tobytes()!=wanted.tobytes():
                        save('FIRST_MISMATCH.private.json',canonical({'world':wi,'state':i,'key':key,'actual_hex':actual.tobytes().hex(),'saved_hex':wanted.tobytes().hex(),'counts':C}))
                        raise ValueError('SAVED_ORIGINAL_TAIL_WORD_MISMATCH')
                    C['model_output_words_checked']+=width
                h=actor._captured_h
                need(h.shape==(48,) and h.dtype==np.float64 and np.isfinite(h).all(),'captured exact H48')
                hidden.append(np.r_[h,1.]);all_masks.append(data['masks'][i]);C['tail_calls_completed']+=1
                guard.check()
            offsets.append(len(hidden));worlds.append({'world':wi,'states':n,'offset_begin':offsets[-2],'offset_end':offsets[-1],'all_original_q_belief_logit_words_equal':True})
            save(f'WORLD_{wi:02d}_COMPLETE.json',canonical({'world':wi,'states':n,'counts':C}))
        need(C['tail_calls_completed']==7140 and C['model_output_words_checked']==57120,'complete fixed domain')
        H=np.asarray(hidden,dtype=np.float64);need(H.shape==(7140,49) and np.all(H[:,-1]==1),'H49 complete')
        target=io.BytesIO();np.savez_compressed(target,H=H,masks=np.asarray(all_masks,dtype=bool),world_offsets=np.asarray(offsets,dtype=np.int64))
        hp=save('FRESH5_R3_H49.private.npz',target.getvalue())
        need(observe_profile(np,scipy,guard)==expected,'same numerical profile at terminal')
        for name,pin in p['inputs'].items():need(sha(read_pin(pin))==pin['sha256'],'terminal source closure')
        result={'schema':'wsp.fresh5.saved-representation-tail-capture.v1','status':'COMPLETE','protocol_sha256':sha(raw),
                'model_sha256':sha(b['model']),'numeric_profile_sha256':sha(b['numeric_profile']),
                'worlds':worlds,'counts':C,'H49':hp,'instrumented_source':tp,
                'scope':'New hidden/head computations from original saved mass/bank; exact original q/belief/logit parity. No upstream represent replay or new edit.',
                'quality_gain_claimed':False,'wall_seconds':time.monotonic()-t,'CPU_seconds':time.process_time(),
                'max_RSS_bytes':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
        rp=save('RESULT.json',canonical(result));save('COMPLETE.json',canonical({'status':'COMPLETE','result':rp,'automatic_retry':False}))
        print(json.dumps({'status':'COMPLETE','result':rp,'H49':hp,'counts':C,'wall_seconds':result['wall_seconds'],'CPU_seconds':result['CPU_seconds']},sort_keys=True),flush=True)
    except BaseException as error:
        save('FAILURE.json',canonical({'status':'INCOMPLETE_NO_RETRY','error':repr(error),'counts':C,'wall_seconds':time.monotonic()-t,'CPU_seconds':time.process_time()}));raise
    finally:signal.alarm(0)
if __name__=='__main__':main()
