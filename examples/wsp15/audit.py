"""Offline verification against pinned data. No target weights are saved or returned."""
import hashlib, os, json, subprocess, tempfile, sys, struct, time, shutil, re, argparse
from pathlib import Path

os.environ.update(OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1",MKL_NUM_THREADS="1")
ROOT = Path(__file__).resolve().parent
HEADS = [("act_head.2",2,64,1,0),("scorer.1",4,768,2,66),("scorer.3",1,768,1,1610)]
POOL = "d517757b61a54e5f14d6ab4c5db306dfc18fb933a611381f09558231fbee2bd1"
HASH = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
def digest(data): return hashlib.sha256(data).hexdigest()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)

def build_example(src,stage,work,cached=None):
    env={**os.environ,'CARGO_TARGET_DIR':str(work/'target'),'CARGO_BUILD_JOBS':'1',
         'CARGO_INCREMENTAL':'0','CARGO_PROFILE_DEV_DEBUG':'0','LIBRARY_PATH':str(stage),
         'LD_LIBRARY_PATH':str(stage)}
    source=work/'wsp15_merge.rs'
    source.write_bytes(src.read_bytes())
    if cached is not None:
        deps=cached/'src/target/debug/deps'
        require(digest((cached/'reeval14/src/mcp/weight_program.rs').read_bytes())=='59d497e7e248b44ca9122b4c5b2859766cb52120d30d6646fcca0c18ef6b81f5','R14 API pin')
        require(digest((cached/'reeval14/Cargo.lock').read_bytes())=='1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631','lock')
        for lib in sorted(deps.glob('libhepta_runtime*.rlib'),key=lambda q:q.stat().st_mtime_ns,reverse=True):
            d=lib.with_name(lib.name[3:-5]+'.d')
            if not d.is_file() or 'mcp/weight_program.rs' not in d.read_text(): continue
            if digest(lib.read_bytes())!='b3a22c7c8f1082b1ab55b619672bf247ecfb8736a889843fab2b855e1348becd': continue
            program=work/'wsp15'
            result=subprocess.run(['rustc','--edition','2021','--cfg','runtime_host','--cfg','offline_oracle',
                         '-C','link-arg=-Wl,--threads=1','-C','debuginfo=0','--extern',f'hepta_runtime={lib}','-L',f'dependency={deps}',
                         '-L',f'native={stage}',str(source),'-o',str(program)],env=env,cwd=work,capture_output=True)
            if result.returncode==0:
                return program,env,dict(mode='hepta-runtime-rlib',dependency=lib.name,
                    dependency_sha256=digest(lib.read_bytes()),program_sha256=digest(program.read_bytes()))
            print(result.stderr.decode()[-1400:],file=sys.stderr)
        raise RuntimeError('cached R14 dependency unavailable')
    (work/'Cargo.toml').write_text("""[package]
name = "wsp15"
version = "0.1.0"
edition = "2021"
[[bin]]
name = "wsp15"
path = "wsp15_merge.rs"
[dependencies]
sha2 = "=0.11.1"
[lints.rust]
unexpected_cfgs = {level = "warn", check-cfg = ["cfg(runtime_host)", "cfg(offline_oracle)"]}
""")
    env['RUSTFLAGS']='--cfg offline_oracle -C link-arg=-Wl,--threads=1'
    run=subprocess.run(['cargo','build','--offline','--quiet'],cwd=work,env=env,capture_output=True)
    require(run.returncode==0,run.stderr.decode()[-2500:])
    program=work/'target/debug/wsp15'
    return program,env,dict(mode='standalone-cargo-offline',program_sha256=digest(program.read_bytes()))

def load_pool(folder):
    files=sorted(folder.glob('*/artifact/adapter.safetensors'),key=lambda p:p.stat().st_mtime_ns)
    data=b''.join(p.read_bytes() for p in files)
    require(len(files)==114 and digest(data)==POOL,'pool binding')
    require(digest(data[-9988:])==HASH,'latest')
    return data

def run(program,env,data):
    start=time.perf_counter()
    result=subprocess.run([program],input=data,capture_output=True,env=env,timeout=12)
    elapsed=time.perf_counter()-start
    require(result.returncode==0,result.stderr.decode()[-2000:])
    native=json.loads(result.stderr)
    require(len(result.stdout)==9988 and digest(result.stdout)==native['candidate_sha256'],'candidate binding')
    require(result.stdout[:472]==data[:472],'protected header')
    native['wall_ms_process_and_private_pipe']=elapsed*1000
    stale=bytearray(data);stale[-1]^=1
    denied=subprocess.run([program],input=stale,capture_output=True,env=env,timeout=12)
    require(denied.returncode!=0 and not denied.stdout and b'pool binding' in denied.stderr,'stale cohort')
    native['stale_pool_rejection']=True
    return result.stdout,native

def oracle(data,candidate,record):
    import numpy as np
    raw=np.asarray([np.frombuffer(data[i+472:i+9988],dtype='<f4')for i in range(0,len(data),9988)],np.float64)
    test=np.asarray(np.frombuffer(candidate[472:],dtype='<f4'),np.float64)
    def exact(y):
        return np.rint(y*2.**55).astype(np.int64).astype(object)
    totals=[];scores={}
    norm=np.linalg.norm
    for q,(name,m,d,r,k) in enumerate(HEADS):
        def view(v):
            return (v[...,k:k+r*d].reshape(*v.shape[:-1],r,d),v[...,k+r*d:k+r*d+m*r].reshape(*v.shape[:-1],m,r))
        a,b=view(raw);x,y=view(test)
        exact_sum=(exact(b)@exact(a)).sum(axis=0)
        totals.extend(exact_sum.flat)
        mean=np.array(exact_sum,np.float64)*2.**-110/len(raw)
        u,s,v=np.linalg.svd(mean,full_matrices=False)
        optimum=(u[:,:r]*s[:r])@v[:r,:]
        effective=y@x
        rel=lambda w:float(norm(w-mean)/norm(mean))
        naive=b.mean(axis=0)@a.mean(axis=0)
        aa=a.copy();bb=b.copy()
        for j in range(len(raw)):
            for t in range(r):
                dst=(t+j)%r;scale=[-2.,0.5,1.,-1.][(j+t)%4]
                aa[j,dst]=a[j,t]*scale
                bb[j,:,dst]=b[j,:,t]/scale
        gauge=bb.mean(axis=0)@aa.mean(axis=0)
        require(np.array_equal(b@a,bb@aa),'gauge inputs')
        loc=record["heads"][q]
        gap=abs(mean-b[-1]@a[-1])
        require(abs(gap[loc['row'],loc['col']]-gap.max())<=2e-17,'location')
        require(rel(effective)<=rel(optimum)+1e-6,'excess error')
        scores[name]=dict(SVD_tail_relative=rel(optimum),native_relative=rel(effective),
                   native_minus_SVD_over_mean=float(norm(effective-optimum)/norm(mean)),
                   factor_average_relative=rel(naive),gauge_factor_average_relative=rel(gauge),
                   raw_singular_values=s.tolist(),max_coordinate_shift=float(gap.max()))
    ref=digest(b''.join(int(x).to_bytes(16,'little',signed=True)for x in totals))
    require(ref==record['sum_sha256'],'integer reference')
    return {'integer_equivalence':len(totals),'metrics':scores}

def verify(stage,folder,cached=None,extra=None):
    build=json.loads((stage/'build.json').read_bytes())
    for name,spec in build.items():
        require(digest((stage/f"libwsp15_{name}.so").read_bytes())==spec["artifact_sha256"],'native pin')
    data=load_pool(folder)
    with tempfile.TemporaryDirectory(prefix="wsp15-audit-") as tmp:
        program,env,built=build_example(ROOT/'wsp15_merge.rs',stage,Path(tmp),cached)
        candidate,record=run(program,env,data)
        report=dict(rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),
                    source_sha256=digest((ROOT/'wsp15_merge.rs').read_bytes()),build=built,
                    native=record,oracle=oracle(data,candidate,record))
        if extra:report["replay"]=extra(candidate)
        require(load_pool(folder)==data,'originals changed')
        report["all_inputs_unchanged"]=True
        return report

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("stage",type=Path)
    p.add_argument("candidates",type=Path)
    p.add_argument("--cached-runtime",type=Path)
    a=p.parse_args()
    print(json.dumps(verify(a.stage.resolve(),a.candidates,a.cached_runtime),sort_keys=True,allow_nan=False))
