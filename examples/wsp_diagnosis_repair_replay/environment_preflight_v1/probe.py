"""Metadata-only preflight for one public numerical replay; no models or arrays."""
import hashlib, importlib, json, os, platform, resource, sys, time
from pathlib import Path
started=time.monotonic()
result={"schema":"wsp-public-numerical-environment-probe-v1","python":sys.version,
        "executable":sys.executable,"platform":platform.platform(),
        "processor":platform.processor(),"affinity":sorted(os.sched_getaffinity(0)),
        "rlimit_fsize":list(resource.getrlimit(resource.RLIMIT_FSIZE)),
        "source_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "packages":{},"imports_attempted":[],"new_model_forward_calls":0,
        "checkpoint_reads":0,"tensor_constructions":0,"solver_calls":0,
        "optimizer_steps":0,"dataset_downloads":0,"package_installations":0}
for name in ("numpy","scipy","torch"):
    result["imports_attempted"].append(name)
    try:
        module=importlib.import_module(name)
        result["packages"][name]={"version":module.__version__,"file":module.__file__}
        if name=="torch":
            result["torch_build"]=module.__config__.show()
            result["torch_threads"]=module.get_num_threads()
            result["torch_interop_threads"]=module.get_num_interop_threads()
    except Exception as error:
        result["packages"][name]={"error_type":type(error).__name__,"error":str(error)[:1000]}
result["wall_seconds"]=time.monotonic()-started
result["all_numerical_packages_available"]=all("version" in v for v in result["packages"].values())
raw=(json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
with Path("environment.json").open("xb") as f:
    f.write(raw);f.flush();os.fsync(f.fileno())
fd=os.open(".",os.O_RDONLY|os.O_DIRECTORY)
try:os.fsync(fd)
finally:os.close(fd)
print(json.dumps({"artifact":"environment.json","bytes":len(raw),
 "sha256":hashlib.sha256(raw).hexdigest(),"all_numerical_packages_available":result["all_numerical_packages_available"],
 "model_solver_training_calls":0},sort_keys=True),flush=True)
