"""Posthoc numerical spectrum of fixed public BF16 edits; no model execution."""
from pathlib import Path
import ctypes, hashlib, io, json, os, resource, signal, sys, time, traceback, zipfile
R=Path(__file__).resolve().parent
P_SHA='55ce3fa1688d9908c220d46ddb5edc6052713bde90b8652c7844cff43b7a7148'
def sha(b):return hashlib.sha256(b).hexdigest()
def save(n,v):
    with (R/'actual'/n).open('x') as f:json.dump(v,f,sort_keys=True,indent=2,allow_nan=False);f.write('\n')
def timeout(_s,_f):raise TimeoutError('fixed CPU/wall budget')
def main():
    start=time.monotonic();raw=(R/'PROTOCOL.json').read_bytes();assert sha(raw)==P_SHA;p=json.loads(raw)
    parent=int(sys.argv[1]);assert parent>1 and os.getppid()==parent
    assert ctypes.CDLL(None).prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==parent
    for name,want in [('CPU',(29,30)),('AS',(2147483648,2147483648))]:
        k=getattr(resource,'RLIMIT_'+name);old=resource.getrlimit(k)
        lim=tuple(min(a,b) if b!=resource.RLIM_INFINITY else a for a,b in zip(want,old))
        resource.setrlimit(k,(min(lim),lim[1]))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    signal.signal(signal.SIGALRM,timeout);signal.signal(signal.SIGXCPU,timeout);signal.alarm(45)
    c={'SVD_started':0,'SVD_completed':0,'scalar_fits':0,'model_loads':0,'model_forwards':0,'gradients':0,'new_checkpoints':0,'network_requests':0}
    result={'event':p['event'],'protocol_sha256':P_SHA,'status':'STARTED','counts':c,'tensors':[],
            'scope':'Approximate F64 spectral consistency only; no exact rank, causal direction, or model quality proof.'}
    save('STARTED.json',{'pid':os.getpid(),'parent':parent,'protocol_sha256':P_SHA})
    try:
        data=Path(p['input']['path']).read_bytes();assert len(data)==p['input']['bytes'] and sha(data)==p['input']['sha256']
        import numpy as np
        assert sys.byteorder=='little'
        result['runtime']={'python':sys.version,'numpy':np.__version__,'numpy_origin':np.__file__,'affinity':sorted(os.sched_getaffinity(0))}
        directions={}
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in (0,1):
                bb=z.read(f'payload/outputs/tensor{i}.base.bf16');eb=z.read(f'payload/outputs/tensor{i}.published.bf16')
                assert sha(bb)==p['fixed_base_sha256'][i] and sha(eb)==p['fixed_edited_sha256'][i]
                b=np.frombuffer(bb,dtype='<u2').reshape(1024,3584);e=np.frombuffer(eb,dtype='<u2').reshape(1024,3584)
                cols=np.flatnonzero(np.any(b!=e,axis=0));assert len(cols)==64
                base=(b.astype(np.uint32)<<16).view(np.float32).astype(np.float64)
                edit=(e.astype(np.uint32)<<16).view(np.float32).astype(np.float64)
                assert np.isfinite(base).all() and np.isfinite(edit).all()
                d=edit[:,cols]-base[:,cols];assert d.shape==(1024,64)
                c['SVD_started']+=1;u,s,vt=np.linalg.svd(d,full_matrices=False);c['SVD_completed']+=1
                v=u[:,0];q=v@base[:,cols];projection=np.outer(v,q)
                scale=-float(np.sum(d*projection)/np.sum(projection*projection));c['scalar_fits']+=1
                dn=float(np.linalg.norm(d));bn=float(np.linalg.norm(base));energy=s*s
                tol=float(np.finfo(np.float64).eps*1024*s[0])
                result['tensors'].append({'layer':(15,19)[i],'changed_words':int(np.count_nonzero(b!=e)),
                    'changed_columns':list(map(int,cols)),'delta_Frobenius':dn,'base_Frobenius':bn,'relative_delta_Frobenius':dn/bn,
                    'leading_singular_energy_fraction':float(energy[0]/sum(energy)),
                    'rank_one_relative_residual':float(np.sqrt(sum(energy[1:])/sum(energy))),
                    'numerical_rank':int(np.count_nonzero(s>tol)),'numerical_rank_tolerance':tol,
                    'singular_values':list(map(float,s)),
                    'right_alignment_with_uT_base':abs(float(vt[0]@q)/float(np.linalg.norm(q))),
                    'fitted_projection_scale':scale,'fitted_projection_relative_residual':float(np.linalg.norm(d+scale*projection))/dn,
                    'author_scale_6_relative_residual':float(np.linalg.norm(d+6*projection))/dn})
                directions[f'layer{(15,19)[i]}_u']=v;directions[f'layer{(15,19)[i]}_columns']=cols
        np.savez(R/'actual/DIRECTIONS.npz',**directions)
        assert c['SVD_completed']==c['scalar_fits']==2
        assert sha(Path(p['input']['path']).read_bytes())==p['input']['sha256']
        result['status']='COMPLETE_NUMERICAL_DESCRIPTION'
    except BaseException as e:
        result['status']='FAILED_NO_RETRY';result['error']={'type':type(e).__name__,'message':str(e),'traceback':traceback.format_exc()}
    finally:
        u=resource.getrusage(resource.RUSAGE_SELF)
        result['cost_before_final_receipt']={'CPU_seconds':u.ru_utime+u.ru_stime,'wall_seconds':time.monotonic()-start,'max_RSS_bytes':u.ru_maxrss*1024}
        save('RESULT.json',result)
        assert sum(x.stat().st_size for x in (R/'actual').iterdir() if x.is_file())<=131072
    return 0 if result['status']=='COMPLETE_NUMERICAL_DESCRIPTION' else 1
if __name__=='__main__':raise SystemExit(main())
