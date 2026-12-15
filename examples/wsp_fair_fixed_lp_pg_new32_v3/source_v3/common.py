"""Bounded, crash-durable evidence helpers; no numerical imports."""
from pathlib import Path,PurePosixPath
import hashlib,json,os,platform,sys,time
from fractions import Fraction as F

MAX_FILE=16*1024*1024
def need(ok,message):
    if not ok:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(value):return sha(canonical(value).encode())
def default(value):
    if isinstance(value,F):return str(value)
    if hasattr(value,"tolist"):return value.tolist()
    if hasattr(value,"item"):return value.item()
    raise TypeError("unsupported evidence type")
def encode(value):return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False,default=default)+"\n").encode()
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def ensure_dir(path):
    path=Path(path)
    if path.is_dir():return
    ensure_dir(path.parent)
    path.mkdir(exist_ok=False);syncdir(path.parent);syncdir(path)
def write(path,raw,replace=False):
    path=Path(path);need(len(raw)<=MAX_FILE,"bounded evidence file")
    ensure_dir(path.parent)
    if replace:
        tmp=path.with_name(path.name+".pending")
        with tmp.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        os.replace(tmp,path)
    else:
        with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    syncdir(path.parent)
    return {"bytes":len(raw),"sha256":sha(raw)}
def save(path,value,replace=False):return write(path,encode(value),replace)
def verify_sources(here):
    here=Path(here);seal=json.loads((here/"SOURCE_SEAL.json").read_text())
    for name,record in seal["files"].items():
        p=PurePosixPath(name)
        need(not p.is_absolute() and ".." not in p.parts and str(p)==name,"source relative name")
        data=(here/name).read_bytes()
        need(len(data)==record["bytes"] and sha(data)==record["sha256"],"source identity: "+name)
    return {"seal_sha256":sha((here/"SOURCE_SEAL.json").read_bytes()),"verified_files":len(seal["files"])}
def verify_research(root,protocol):
    root=Path(root);binding=protocol["source_binding"];count=0
    for prefix,key in (("","research_files"),("fit53_historical/value_edit/","historical_files")):
        for name,expected in binding[key].items():
            need(sha((root/(prefix+name)).read_bytes())==expected,"original fetched source identity: "+prefix+name)
            count+=1
    extra=protocol["prior_fresh32"]
    raw=(root/"prior_fresh32.json").read_bytes()
    need(len(raw)==extra["bytes"] and sha(raw)==extra["sha256"],"old32 exclusion identity")
    return count+1
def numeric_profile(np,scipy):
    libraries=[]
    path=Path("/proc/self/maps")
    if path.exists():
        names=sorted(set(line.split()[-1] for line in path.read_text().splitlines()
                         if "/" in line and ".so" in line.split()[-1]))
        for name in names:
            p=Path(name)
            if p.is_file() and p.stat().st_size<=64*1024*1024:
                libraries.append({"path":name,"bytes":p.stat().st_size,"sha256":sha(p.read_bytes())})
    return {"python":sys.version,"python_major_minor":list(sys.version_info[:2]),
        "numpy":np.__version__,"scipy":scipy.__version__,"platform":platform.platform(),
        "affinity":sorted(os.sched_getaffinity(0)) if hasattr(os,"sched_getaffinity") else None,
        "thread_env":{k:os.environ.get(k) for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS")},
        "loaded_libraries":libraries,"profile_is_new_additional_validation":True,
        "old_WSP28_or_same_H_identity_claim":False}
def fresh_progress():
    return {"source_verifications":0,"schedule_generator_calls":0,"new_schedules_frozen":0,
        "world_enumerations":0,"states_enumerated":0,"actual_predict_calls":0,
        "law_graph_calls":0,"worlds_completed":0,
        "exact_normalized_value_world_passes":0,"exact_raw_words_value_world_passes":0,
        "original_binary64_DP_world_passes":0,"exact_normalized_root_occupancy_world_passes":0,
        "risk_distribution_passes":0,"risk_mixture_terms":0,
        "old_world_evaluations":0,"independent_hidden_audit_forwards":0,
        "LP_QP_calls":0,"gradient_updates":0,"native_calls":0,"parameter_or_scale_search":0}
def paired_summary(values):
    need(bool(values),"nonempty paired set")
    return {"count":len(values),"mean_exact":str(sum(values,F(0))/len(values)),
        "minimum_exact":str(min(values)),"maximum_exact":str(max(values)),
        "negative":sum(v<0 for v in values),"zero":sum(v==0 for v in values),
        "positive":sum(v>0 for v in values),"exact_vector_sha256":digest(list(map(str,values)))}
