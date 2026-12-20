"""Saved-array descriptive diagnostics only; no head, encoder, fit, edit or RNG call."""
import argparse, hashlib, json, math, os, resource, stat, sys, time
from pathlib import Path

def sha(b): return hashlib.sha256(b).hexdigest()
def read(path, cap=4*1024**2):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_size>cap: raise ValueError("INPUT_FILE_BOUND")
        chunks=[];total=0
        while total<=cap:
            q=os.read(fd,min(65536,cap+1-total))
            if not q: break
            chunks.append(q);total+=len(q)
        b=b"".join(chunks)
        z=os.fstat(fd)
        if len(b)!=a.st_size or (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns):
            raise ValueError("INPUT_CHANGED")
        return b
    finally: os.close(fd)
def pinned(path,p):
    b=read(path,p.get("bytes",4*1024**2))
    if len(b)!=p["bytes"] or sha(b)!=p["sha256"]: raise ValueError("PIN_CHANGED:"+str(path))
    return b
def json_write(path,doc):
    raw=(json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    if len(raw)>1024**2: raise ValueError("OUTPUT_FILE_BOUND")
    with Path(path).open("xb") as f: f.write(raw);f.flush();os.fsync(f.fileno())
def files(root,m):
    out={}
    for f in m["files"]:
        rel=Path(f["relative_path"])
        if rel.is_absolute() or ".." in rel.parts: raise ValueError("RELATIVE_INPUT")
        out[rel.as_posix()]=pinned(root/rel,f)
    return out
def named_images(profile):
    for q in profile["images"]: pinned(Path(q["path"]),q)
def active_profile(np,profile):
    import ctypes, platform, threadpoolctl
    import numpy.linalg._umath_linalg as la
    import numpy._core._multiarray_umath as core
    if (np.__version__!=profile["numpy_expected"] or sys.version!=profile["python_expected"]
        or sys.byteorder!="little" or platform.machine()!=profile["machine"]
        or str(Path(sys.executable).resolve())!=str(Path(profile["python_executable"]).resolve())
        or core.__file__!=profile["numPy_core_path"] or la.__file__!=profile["numpy_linalg_path"]):
        raise ValueError("NUMERIC_IDENTITY")
    for k,v in profile["thread_env"].items():
        if os.environ.get(k)!=v: raise ValueError("THREAD_ENV")
    lib=ctypes.CDLL("libm.so.6");lib.fegetround.restype=ctypes.c_int
    rounding=lib.fegetround()
    pools=threadpoolctl.threadpool_info()
    if rounding!=0 or len(pools)!=1 or any(x["num_threads"]!=1 or x["filepath"]!=profile["numpy_blas_path"] or x.get("architecture")!=profile["numpy_blas_architecture"] for x in pools):
        raise ValueError("FENV_OR_BLAS")
    return {"python":sys.version,"numpy":np.__version__,"affinity":sorted(os.sched_getaffinity(0)),"fenv":rounding,"threadpools":pools}
def decompose(np,u):
    mu=u.mean(axis=(0,1));a=u.mean(axis=1)-mu;b=u.mean(axis=0)-mu
    r=u-mu-a[:,None,:]-b[None,:,:];c=u-u.mean(axis=1,keepdims=True)
    ss=float(np.sum((u-mu)**2));parts={"sample_common":float(u.shape[1]*np.sum(a*a)),"option_fixed":float(u.shape[0]*np.sum(b*b)),"interaction":float(np.sum(r*r))}
    err=abs(ss-sum(parts.values()));tol=4096*np.finfo(np.float64).eps*max(1.,ss)
    if err>tol or not all(math.isfinite(x) for x in [ss,err,*parts.values()]): raise ValueError("DECOMPOSITION_CLOSURE")
    return {"total_centered_energy":ss,"components":parts,"fractions":{k:v/ss if ss else 0. for k,v in parts.items()},"closure_error":err,"closure_tolerance":tol},c,b,r
def main(a):
    root=Path(a.root);out=root/"run"
    pb=read(root/"PROTOCOL_FROZEN.json");p=json.loads(pb)
    if sha(pb)!=a.protocol_sha256 or p["approval"]!="ROOT_APPROVED_SAVED_ARRAY_DESCRIPTION_ONLY": raise ValueError("PROTOCOL_NOT_RELEASED")
    release=json.loads(pinned(root/p["release_pin"]["relative_path"],p["release_pin"]))
    if release["event_key"]!=p["event_key"] or release["contract_sha256"]!=p["contract_pin"]["sha256"] or release["execution_authorized"] is not True: raise ValueError("RELEASE_BINDING")
    contract=json.loads(pinned(root/p["contract_pin"]["relative_path"],p["contract_pin"]))
    if contract["resources"]!={"CPU_seconds":45,"wall_seconds":60,"AS_bytes":1073741824,"RSS_bytes":536870912,"output_bytes":2097152,"threads":1}: raise ValueError("RESOURCE_CONTRACT")
    resource.setrlimit(resource.RLIMIT_CPU,(45,46));resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    if os.getppid()!=a.expected_parent or libc.prctl(1,9,0,0,0)!=0 or os.getppid()!=a.expected_parent:
        raise ValueError("PARENT_DEATH_GUARD")
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    if os.nice(0)<15: os.nice(15-os.nice(0))
    started=time.monotonic();counts={"SVD_started":0,"SVD_completed":0,"decompositions":0,"PRICE_label_arrangements":0,"feature_alignment_summaries":0,"logit_label_summaries":0,"framework_imports":0,"head_forwards":0,"encoder_forwards":0,"fits":0,"explicit_RNG_calls":0,"weights_written":0}
    result={"status":"INCOMPLETE","counts":counts,"groups":{},"quality_admission":False}
    stage="IDENTITY"
    def journal(event):
        line=(json.dumps({"event":event,"stage":stage,"counts":counts},sort_keys=True)+"\n").encode()
        with (out/"JOURNAL.jsonl").open("ab") as f:f.write(line);f.flush();os.fsync(f.fileno())
        if time.monotonic()-started>60 or resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024>536870912: raise ValueError("RESOURCE_OBSERVATION_LIMIT")
    try:
        sm=json.loads(pinned(root/contract["source_manifest_pin"]["relative_path"],contract["source_manifest_pin"]));files(root,sm)
        im=json.loads(pinned(root/contract["input_manifest_pin"]["relative_path"],contract["input_manifest_pin"]));raw=files(root,im)
        profile=json.loads(pinned(root/contract["numeric_profile_pin"]["relative_path"],contract["numeric_profile_pin"]));named_images(profile)
        stage="NUMPY_IMPORT";import numpy as np;counts["framework_imports"]+=1
        result["profile_before"]=active_profile(np,profile)
        stage="LOAD_SAVED_ARRAYS"
        x=[];h=[];l=[];y=[]
        for i in range(72):
            q=json.loads(raw[f"inputs/original72/{i:03d}_receipt.json"])
            if q["index"]!=i or q["kind"]!=("PRICE" if i<32 else "ACT"): raise ValueError("ROW_ORDER")
            y.append(q["target_class"])
            for key,shape,dst in [("scorer1_input",(7,768),x),("scorer3_input",(7,768),h),("price_logits",(7,),l)]:
                desc=q["tensors"][key];b=raw["inputs/original72/"+desc["name"]]
                if desc["shape"]!=[1,*shape] or desc["dtype"]!="torch.float32" or desc["byte_order"]!="little": raise ValueError("SAVED_SHAPE")
                ar=np.frombuffer(b,dtype="<f4").reshape(shape).astype(np.float64)
                if not np.isfinite(ar).all(): raise ValueError("NONFINITE_INPUT")
                dst.append(ar)
            if raw["inputs/original72/"+q["tensors"]["input_marker_mask"]["name"]]!=b"\1"*7: raise ValueError("MASK")
        x=np.stack(x);h=np.stack(h);l=np.stack(l);labels=np.asarray(y[:32],dtype=np.int64)
        if not ((labels>=0)&(labels<7)).all(): raise ValueError("LABEL_DOMAIN")
        arrangements=[labels[(np.arange(32)+shift)%32] for shift in range(32)]
        counts["PRICE_label_arrangements"]=len(arrangements)
        def spectrum(m):
            counts["SVD_started"]+=1;journal("BEFORE_SVD")
            s=np.linalg.svd(m,compute_uv=False,full_matrices=False)
            counts["SVD_completed"]+=1;journal("AFTER_SVD")
            if not np.isfinite(s).all() or (s<0).any(): raise ValueError("SVD_NONFINITE")
            top=float(s[0]) if len(s) else 0.
            return {"shape":list(m.shape),"singular_values":s.tolist(),"relative_ranks":{str(t):int(np.sum(s>top*t)) if top else 0 for t in (1e-3,1e-5,1e-7)},"machine_tolerance_rank":int(np.sum(s>max(m.shape)*np.finfo(np.float64).eps*top)) if top else 0,"stable_rank":float(np.sum(s*s)/(top*top)) if top else 0.,"not_exact_algebraic_rank":True}
        for group,sl in [("PRICE32",slice(0,32)),("ACT40",slice(32,72))]:
            stage="DESCRIBE_"+group;g={"rows":32 if group=="PRICE32" else 40,"independent_sample_claim":False,"features":{}}
            result["groups"][group]=g
            for name,u in [("X",x[sl]),("H",h[sl])]:
                d,c,b,r=decompose(np,u);counts["decompositions"]+=1
                d["spectra"]={"within_row_contrasts":spectrum(c.reshape(-1,768)),"sample_option_interaction":spectrum(r.reshape(-1,768)),"option_fixed":spectrum(b)}
                if group=="PRICE32":
                    d["label_alignment_controls"]=[]
                    for shift,yp in enumerate(arrangements):
                        v=r[np.arange(32),yp,:].mean(axis=0)
                        d["label_alignment_controls"].append({"cyclic_shift":shift,"mean_residual_label_vector_norm_squared":float(v@v)})
                        counts["feature_alignment_summaries"]+=1
                g["features"][name]=d
                json_write(out/(group+"_"+name+"_COMPLETE.json"),d)
            z=l[sl];d,c,b,r=decompose(np,z[:,:,None]);counts["decompositions"]+=1
            d["option_fixed_logits"]=b[:,0].tolist();d["raw_argmax_counts"]=np.bincount(np.argmax(z,axis=1),minlength=7).tolist()
            d["explanation"]="Actual saved raw score decomposition after one shared scorer3 row; no refitted readout, no new head call."
            if group=="PRICE32":
                d["raw_correct"]=int(np.sum(np.argmax(z,axis=1)==labels))
                shifted=z-z.max(axis=1,keepdims=True);lse=np.log(np.exp(shifted).sum(axis=1))
                d["raw_CE_from_saved_logits_F64_arithmetic"]=float(np.mean(lse-shifted[np.arange(32),labels]))
                d["label_controls"]=[]
                for shift,yp in enumerate(arrangements):
                    d["label_controls"].append({"cyclic_shift":shift,"template_true_vs_option_mean":float(b[yp,0].mean()),"residual_true_vs_option_mean":float(r[np.arange(32),yp,0].mean()),"total_true_vs_option_mean":float(c[np.arange(32),yp,0].mean())})
                    counts["logit_label_summaries"]+=1
            g["saved_raw_logits"]=d;json_write(out/(group+"_LOGITS_COMPLETE.json"),d)
        if counts["SVD_completed"]!=12 or counts["decompositions"]!=6 or counts["feature_alignment_summaries"]!=64 or counts["logit_label_summaries"]!=32: raise ValueError("OPERATION_COUNTS")
        stage="TERMINAL_IDENTITY";files(root,sm);files(root,im);named_images(profile)
        result["profile_after"]=active_profile(np,profile)
        if read(root/"PROTOCOL_FROZEN.json")!=pb: raise ValueError("PROTOCOL_CHANGED")
        journal("COMPUTATION_COMPLETE")
        result["status"]="DESCRIPTIVE_DIAGNOSTIC_COMPLETE"
    except Exception as e:
        result["failure"]={"stage":stage,"type":type(e).__name__,"message":str(e)}
        result["status"]="FAILED_NO_RETRY"
    result.update(worker_CPU_seconds=time.process_time(),worker_wall_seconds_before_terminal=time.monotonic()-started,worker_peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,cyclic_controls_are_randomization_test=False,option_position_and_text_separable=False)
    json_write(out/"RESULT.private.json",result)
    print(json.dumps({"status":result["status"],"counts":counts,"failure":result.get("failure")},sort_keys=True))
    return 0 if result["status"]=="DESCRIPTIVE_DIAGNOSTIC_COMPLETE" else 1
if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--root",required=True);ap.add_argument("--protocol-sha256",required=True);ap.add_argument("--expected-parent",required=True,type=int)
    args=ap.parse_args();sys.exit(main(args))

