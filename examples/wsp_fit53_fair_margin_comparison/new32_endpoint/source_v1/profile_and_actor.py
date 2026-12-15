"""Reuse the actual ROG Python/dependencies and the original complete Actor source."""
from pathlib import Path
import importlib,importlib.metadata,os,sys
from common import need,numeric_profile,sha
from io_contract import raw_read
THREADS=("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS",
         "VECLIB_MAXIMUM_THREADS","NUMEXPR_NUM_THREADS","BLIS_NUM_THREADS")
def configure(preflight):
    need(all(os.environ.get(k)=="1" for k in THREADS),"six frozen thread envs")
    need(os.environ.get("PYTHONPATH")==preflight["dependency_root"],"exact original dependency root")
    need(not os.environ.get("PYTHONHOME"),"no alternate Python home")
    os.sched_setaffinity(0,{0})
    need(sorted(os.sched_getaffinity(0))==[0],"fixed original CPU0")
def capture(original,preflight,c,check_disk=False):
    import numpy as np
    import scipy
    native=importlib.import_module("numpy._core._multiarray_umath")
    need(list(sys.version_info[:3])==preflight["python_version"]
         and np.__version__==preflight["numpy"] and scipy.__version__==preflight["scipy"],
         "original ROG versions")
    for label,path in (("python_executable",Path(sys.executable)),("numpy_core",Path(native.__file__))):
        c["profile_file_hash_reads"]+=1
        raw_read(path.resolve(),preflight["identities"][label],64*1024**2)
    meta=importlib.metadata.distribution("scipy").read_text("METADATA")
    need(meta is not None and sha(meta.encode())==preflight["scipy_metadata_sha256"],"SciPy metadata identity")
    dep=Path(preflight["dependency_root"]).resolve()
    need(all(Path(mod.__file__).resolve().is_relative_to(dep) for mod in (np,scipy,native)),
         "actual numerical modules use fixed deps")
    actual=numeric_profile(np,scipy)
    for key in ("python","python_major_minor","numpy","scipy","platform","affinity","thread_env"):
        need(actual[key]==original[key],"original profile key: "+key)
    expected={r["path"]:r for r in original["loaded_libraries"]}
    observed={r["path"]:r for r in actual["loaded_libraries"]}
    basenames={Path(k).name:v["sha256"] for k,v in expected.items()}
    for path,row in observed.items():
        if path in expected:need(row==expected[path],"same loaded binary identity")
        if Path(path).name in basenames:
            need(row["sha256"]==basenames[Path(path).name],"no conflicting same-name binary")
    required={path for path in expected if "/numpy" in path or "/scipy" in path}
    need(required<=set(observed),"all prior recorded numerical libraries loaded")
    if check_disk:
        for path,row in expected.items():
            c["profile_file_hash_reads"]+=1;raw_read(Path(path),row,64*1024**2)
    return {"actual":actual,"original_recorded_profile_fields_match":True,
        "all_original_recorded_numerical_binaries_loaded_exactly":True,
        "extra_loaded_libraries":[v for k,v in observed.items() if k not in expected],
        "whole_runtime_or_CPU_dispatch_attestation":False,
        "original_unreturned_H_independent_identity_proof":False}
def bootstrap(research,stage,c):
    root=Path(research)
    entries=[row for row in stage["files"] if row["path"].startswith("research/")]
    need(len(entries)==33,"original33 research dependency identities")
    for row in entries:
        c["source_file_hash_reads"]+=1
        raw_read(root/row["path"].removeprefix("research/"),row,2*1024**2)
    sys.path.insert(0,str(root/"guard_weight_compile"))
    import run_compile as original
    audit=original.audit
    c["context_initializations_started"]+=1
    ctx=audit.p.load_context(audit.SOURCE/"vendor/frozen_joint")
    Actor=original.actual_policy_class(ctx)
    c["context_initializations_completed"]+=1
    # The unchanged load_context lazily opens its pinned truth NPZ container.
    # No Oracle, TableLaw.transition, graph generator or NPZ member is requested here.
    need(hasattr(ctx,"truth_tables") and hasattr(ctx.truth_tables,"close"),"original context truth carrier")
    return ctx,Actor,{"original_research_files_hashed":33,
        "original_actual_policy_class_called":1,"original_load_context_called":1,
        "pinned_truth_NPZ_container_opened_by_original_context":1,
        "truth_NPZ_member_reads_requested_by_this_harness":0,
        "graph_generation_or_Oracle_instantiation":0}
