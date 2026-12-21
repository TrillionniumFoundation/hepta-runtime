"""One fixed old32/ACT40 geometry audit. No model, GELU, labels, fit or 480 read."""
from pathlib import Path
import argparse,ast,ctypes,hashlib,json,os,resource,struct,sys,time,traceback
COUNTS={"actual_SVD_started":0,"actual_SVD_completed":0,"synthetic_SVD_started":0,"synthetic_SVD_completed":0,
        "synthetic_cases_completed":0,"geometry_families_completed":0,"runtime_full_hash_passes_completed":0,
        "runtime_file_body_bytes_hashed":0,"input_body_bytes_hashed":0,"explicit_algorithmic_RNG_calls":0,
        "model_forward_calls":0,"encoder_calls":0,"GELU_calls":0,"label_optimization_calls":0,
        "gradient_updates":0,"candidate_weight_artifact_writes":0,"other480_reads":0}
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def need(v,msg):
    if not v:raise ValueError(msg)
def safe_read(p,expected=None,size=None):
    p=Path(p);need(p.is_file() and not p.is_symlink(),"REGULAR_FILE")
    st=p.stat();b=p.read_bytes();after=p.stat()
    need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),"FILE_CHANGED")
    need(expected is None or sha(b)==expected,"SHA:"+str(p))
    need(size is None or len(b)==size,"SIZE:"+str(p))
    return b
def save(p,x):
    b=encoded(x)
    with Path(p).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def checked_manifest(root,p,h):
    m=json.loads(safe_read(root/p,h))
    for x in m["files"]:
        q=root/x["path"];need(q.resolve().is_relative_to(root.resolve()),"INPUT_ESCAPE")
        safe_read(q,x["sha256"],x["bytes"])
        if x["path"].startswith("inputs/"):COUNTS["input_body_bytes_hashed"]+=x["bytes"]
    return m
def hash_runtime(profile):
    for p in profile["images"]:
        safe_read(p["path"],p["sha256"],p["bytes"]);COUNTS["runtime_file_body_bytes_hashed"]+=p["bytes"]
    COUNTS["runtime_full_hash_passes_completed"]+=1
def runtime_state(np,profile):
    import threadpoolctl
    need(str(Path(sys.executable).resolve())==profile["python_executable"] and sys.version==profile["python_version"],"PYTHON_PROFILE")
    need(np.__version__==profile["numpy_version"] and sys.byteorder=="little","NUMPY_PROFILE")
    need(float(np.finfo(np.float64).eps)==2.0**-52,"BINARY64")
    need(len(os.sched_getaffinity(0))==1,"SINGLE_AFFINITY")
    for k,v in profile["thread_env"].items():need(os.environ.get(k)==v,"THREAD_ENV:"+k)
    need("torch" not in sys.modules,"UNEXPECTED_TORCH")
    libm=ctypes.CDLL(profile["libm_path"]);libm.fegetround.restype=ctypes.c_int
    rounding=int(libm.fegetround());need(rounding==0,"FE_TONEAREST")
    known={str(Path(x["path"]).resolve()):x for x in profile["images"]}
    pools=threadpoolctl.threadpool_info()
    for p in pools:
        need(p["num_threads"]==1 and str(Path(p["filepath"]).resolve()) in known,"BOUND_SINGLE_THREAD_POOL")
    need(len(pools)>0,"BLAS_POOL_NOT_OBSERVED")
    maps=[]
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields=line.split(None,5)
        if len(fields)!=6 or not fields[5].startswith("/"):continue
        path=fields[5]
        if "/numpy/" in path or "/numpy.libs/" in path:
            need(not path.endswith(" (deleted)") and str(Path(path).resolve()) in known,"UNBOUND_NUMPY_MAPPING")
            maps.append(str(Path(path).resolve()))
    gpu=[]
    for fd in Path("/proc/self/fd").iterdir():
        try:t=os.readlink(fd)
        except OSError:continue
        if t.startswith("/dev/kfd") or t.startswith("/dev/dri/"):gpu.append(t)
    need(not gpu,"GPU_DESCRIPTOR")
    return {"python":sys.version,"numpy":np.__version__,"affinity":sorted(os.sched_getaffinity(0)),
            "rounding":rounding,"threadpools":pools,"numpy_native_mapped_images":sorted(set(maps)),
            "GPU_descriptor_targets":gpu,"snapshot_atomic":False,
            "native_RNG_in_import_initializers_not_instrumented":True}
def f64(np,b,shape):
    need(len(b)==4*__import__("math").prod(shape),"F32_EXTENT")
    x=np.frombuffer(b,dtype="<f4").astype(np.float64).reshape(shape)
    need(bool(np.isfinite(x).all()),"F32_FINITE");return x
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--contract",required=True);ap.add_argument("--contract-sha256",required=True);ap.add_argument("--output",required=True);a=ap.parse_args()
    root=Path(a.contract).parent;out=Path(a.output);need(out==root/"run","OUTPUT_ROOT")
    contract=json.loads(safe_read(a.contract,a.contract_sha256));r=contract["resources"]
    resource.setrlimit(resource.RLIMIT_FSIZE,(r["per_file_bytes"],r["per_file_bytes"]))
    started=time.monotonic();cpu_started=time.process_time();phase="VERIFY_INPUTS";failure=None;findings=None;arrays=None
    result={"schema":"wsp.price.upstream.geometry.audit.v1","event_key":contract["event_key"],"contract_sha256":a.contract_sha256,
            "scope":"Old32 and ACT40 PRICE X geometry only; two fixed research families, zero head scoring.",
            "production_admission":False,"exact_feasibility_proof":False,"selected_alpha":None}
    try:
        checked_manifest(root,contract["source_manifest"]["path"],contract["source_manifest"]["sha256"])
        checked_manifest(root,contract["input_manifest"]["path"],contract["input_manifest"]["sha256"])
        profile=json.loads(safe_read(root/contract["runtime"]["profile"]["path"],contract["runtime"]["profile"]["sha256"]))
        hash_runtime(profile)
        save(out/"STARTED.json",{"event_key":contract["event_key"],"phase":phase,"counts":dict(COUNTS)})
        phase="NUMPY_IMPORT_AND_RUNTIME"
        import numpy as np
        import numpy.linalg._umath_linalg
        before=runtime_state(np,profile);save(out/"RUNTIME_BEFORE.json",before)
        sys.path.insert(0,str(root/"source"))
        import geometry_core as core
        need(str(Path(core.__file__).resolve())==str((root/"source/geometry_core.py").resolve()),"CORE_PATH")
        phase="SYNTHETIC_GEOMETRY_QUALIFICATION"
        cases=core.qualify(np,COUNTS,contract["svd"]["threshold_factor"])
        COUNTS["synthetic_cases_completed"]=len(cases)
        save(out/"SYNTHETIC_QUALIFICATION.json",{"cases":cases,"counts":dict(COUNTS)})
        save(out/"RUNTIME_BEFORE_ACTUAL_GEOMETRY.json",runtime_state(np,profile))
        phase="LOAD_OLD72_X"
        idx=json.loads((root/"inputs/ROW_INDEX.json").read_bytes());price=[];act=[]
        for row in idx["rows"]:
            receipt=json.loads((root/row["receipt"]).read_bytes())
            need(receipt["index"]==row["index"] and receipt["kind"]==row["kind"] and receipt["row_id"]==row["row_id"],"ROW_IDENTITY")
            # target_class and parent_correct are deliberately not consumed.
            x=f64(np,safe_read(root/row["X"],row["X_sha256"]),(7,768))
            if row["kind"]=="PRICE":price.append(x)
            elif row["kind"]=="ACT":act.append(x)
            else:raise ValueError("ROW_KIND")
        need(len(price)==32 and len(act)==40,"ROW_COUNTS")
        mu=np.mean(np.stack(price,axis=0),axis=0,dtype=np.float64).T
        mu_bar=np.mean(mu,axis=1,dtype=np.float64)
        C=mu-mu_bar[:,None]
        protect=np.stack(act,axis=0).reshape(280,768).T
        protection_A=np.column_stack([protect,mu_bar])
        base=f64(np,(root/"inputs/W1_BASE.f32le").read_bytes(),(768,768))
        parent=f64(np,(root/"inputs/W1_PARENT_REFERENCE.f32le").read_bytes(),(768,768))
        adapter=(root/"inputs/ORIGINAL_LATEST.safetensors").read_bytes();hlen=struct.unpack("<Q",adapter[:8])[0]
        header=json.loads(adapter[8:8+hlen]);offset=8+hlen
        def factor(name,shape):
            t=header[name];need(t["dtype"]=="F32" and t["shape"]==list(shape),"FACTOR_SCHEMA")
            lo,hi=t["data_offsets"];return f64(np,adapter[offset+lo:offset+hi],shape)
        lora_A=factor("model.scorer.1.A",(2,768));lora_B=factor("model.scorer.1.B",(4,2))
        K=np.zeros((768,2),dtype=np.float64);K[:4]=lora_B # original scale is exactly one
        W=base+core.mm(np,K,lora_A,COUNTS,"actual")
        need(protection_A.shape==(768,281) and C.shape==(768,7),"GEOMETRY_DIMENSIONS")
        phase="ACTUAL_GEOMETRY"
        findings,arrays=core.analyze(np,W,K,protection_A,C,parent,COUNTS,"actual",contract["svd"]["threshold_factor"])
        COUNTS["geometry_families_completed"]=2
        encoded(findings) # reject nonfinite scalar diagnostics before final result writing
        arrays.update({"mu":mu,"mu_bar":mu_bar})
        need(COUNTS["actual_SVD_started"]==COUNTS["actual_SVD_completed"]==4,"ACTUAL_SVD_COUNT")
        need(COUNTS["synthetic_SVD_started"]==COUNTS["synthetic_SVD_completed"]==16,"SYNTHETIC_SVD_COUNT")
        phase="REVERIFY_NUMERIC_AND_FILES"
        after=runtime_state(np,profile);save(out/"RUNTIME_AFTER.json",after)
        hash_runtime(profile)
        checked_manifest(root,contract["source_manifest"]["path"],contract["source_manifest"]["sha256"])
        checked_manifest(root,contract["input_manifest"]["path"],contract["input_manifest"]["sha256"])
        safe_read(a.contract,a.contract_sha256)
        phase="WRITE_GEOMETRY_DIRECTIONS_NOT_CHECKPOINT"
        with (out/"GEOMETRY_DIRECTIONS.private.npz").open("xb") as f:np.savez_compressed(f,**arrays)
        result.update({"status":"COMPLETE_GEOMETRY_AUDIT_ONLY","findings":findings,"synthetic_cases":cases,
            "semantic_notes":{"ACT_protection_uses_280_PRICE_scorer1_X_columns":True,"ACT0_input_not_used_as_protection_X":True,
                "current_W1":"Original F32 base and A/B lifted to F64; explicit ideal BA construction, not observed merged F32 word substitution.",
                "labels_optimized":False,"other480_data_used":False,"F32_original_norm_gate_executed":False,
                "F64_direction_artifact_is_not_a_candidate_model":True,"bias_fixed_cancels_option_contrast_in_real_math":True},
            "original_profile_reference":json.loads((root/"inputs/REFERENCE_METADATA.json").read_bytes())})
    except BaseException as e:
        failure={"phase":phase,"type":type(e).__name__,"error":str(e),"traceback":traceback.format_exc()}
        result.update({"status":"FAILED_NO_AUTOMATIC_RETRY","failure":failure})
    result.update({"last_phase":phase,"counts":dict(COUNTS),"worker_CPU_to_result_sample":time.process_time()-cpu_started,
                   "worker_wall_to_result_sample":time.monotonic()-started,"peak_RSS_ru_maxrss_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
                   "timing_excludes_final_result_complete_and_process_exit":True})
    save(out/"RESULT.json",result)
    if failure is None:
        need(sum(p.stat().st_size for p in out.rglob("*") if p.is_file())<=r["output_bytes"],"OUTPUT_CAP")
        save(out/"COMPLETE.json",{"status":"COMPLETE","result":{"bytes":(out/"RESULT.json").stat().st_size,"sha256":sha((out/"RESULT.json").read_bytes())}})
    print(json.dumps({"status":result["status"],"counts":COUNTS,"failure":failure},sort_keys=True))
    return 0 if failure is None else 1
if __name__=="__main__":raise SystemExit(main())
