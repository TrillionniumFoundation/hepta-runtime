"""Pinned proposal execution profile; no model imports."""
import os,resource,sys,platform,importlib.metadata
from pathlib import Path
from capture_io import need,file_pin
def environment(plan,expected):
    available=sorted(os.sched_getaffinity(0));need(available,"available CPU")
    os.sched_setaffinity(0,{available[0]})
    for k in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS",
              "VECLIB_MAXIMUM_THREADS"):os.environ[k]="1"
    limits=plan["limits"]
    resource.setrlimit(resource.RLIMIT_AS,(limits["address_space_bytes"],)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(limits["CPU_seconds"],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,)*2)
    need(file_pin(Path(sys.executable).resolve())==expected["python_elf"],
         "frozen proposal Python ELF")
    need(sys.version==expected["python"] and platform.machine()==expected["machine"]=="x86_64"
         and sys.byteorder=="little" and list(platform.libc_ver())==expected["libc"],
         "frozen proposal profile")
    for name,version in expected["package_versions"].items():
        need(importlib.metadata.version(name)==version,"frozen package version")
    for f in expected["native_files"]:
        need(file_pin(f["path"])=={"bytes":f["bytes"],"sha256":f["sha256"]},
             "frozen native library bytes")
    return {"python":sys.version,"libc":list(platform.libc_ver()),"CPU_affinity":[available[0]],
            "numeric_proposal_profile_only":True,"original_model_executed":False,
            "same_ROG_hidden_identity_claim":False}
