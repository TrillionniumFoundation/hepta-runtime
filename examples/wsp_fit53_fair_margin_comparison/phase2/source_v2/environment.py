"""Small common optimizer-environment fingerprint; not a full forward proof."""
import importlib
import importlib.metadata
import os
from pathlib import Path
import sys
from common import Refusal, identity, regular_bytes, sha, thread_env, digest_string

KEYS = {"python_executable_sha256","numpy_core_sha256","scipy_metadata_sha256",
        "runtime_identity","python_dependency_root"}

def configure_import_path(expected):
    if set(expected) != KEYS:
        raise Refusal("optimizer expected-environment keys")
    for key in KEYS - {"python_dependency_root","runtime_identity"}:
        digest_string(expected[key])
    runtime = expected["runtime_identity"]
    if not isinstance(runtime,dict) or set(runtime)!={"kind","sha256"}:
        raise Refusal("tagged runtime identity schema")
    if runtime["kind"] not in ("heptacompute_image","root_observed_runtime_manifest"):
        raise Refusal("tagged runtime identity kind")
    digest_string(runtime["sha256"])
    dependency = expected["python_dependency_root"]
    if dependency is not None:
        if not isinstance(dependency,str):
            raise Refusal("registered dependency root type")
        root = Path(dependency)
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise Refusal("registered dependency root unavailable")
        sys.path.insert(0, str(root))
    # No pip, fallback environment, discovery, or installation is attempted.
    return dependency

def capture(expected):
    dependency = configure_import_path(expected)
    import numpy as np
    import scipy
    import scipy.optimize
    if set(expected) != KEYS:
        raise Refusal("optimizer expected-environment keys")
    if list(sys.version_info[:2]) != [3,12] or np.__version__ != "2.3.5" or scipy.__version__ != "1.17.0":
        raise Refusal("frozen optimizer version")
    if any(os.environ.get(k) != v for k,v in thread_env().items()):
        raise Refusal("single-thread environment")
    if len(os.sched_getaffinity(0)) != 1:
        raise Refusal("single CPU affinity")
    exe = regular_bytes(Path(sys.executable).absolute(), 64*1024*1024)
    native = importlib.import_module("numpy._core._multiarray_umath")
    core = regular_bytes(Path(native.__file__).absolute(), 64*1024*1024)
    meta = importlib.metadata.distribution("scipy").read_text("METADATA")
    if meta is None:
        raise Refusal("SciPy distribution metadata")
    if dependency is not None:
        registered = Path(dependency).resolve()
        for module in (np, scipy, native):
            if not Path(module.__file__).resolve().is_relative_to(registered):
                raise Refusal("numeric module escaped registered dependency root")
    actual = {"python_executable_sha256":sha(exe),"numpy_core_sha256":sha(core),
              "scipy_metadata_sha256":sha(meta.encode("utf-8"))}
    for key,value in actual.items():
        if expected[key] != value:
            raise Refusal("optimizer binary/metadata identity: "+key)
    runtime = expected["runtime_identity"]
    scope = {
        "heptacompute_image":"Externally registered HeptaCompute image digest; not independently image-attested by this harness.",
        "root_observed_runtime_manifest":"Root-frozen observation-manifest digest for the actually observed local runtime. Not an OCI image, whole filesystem, or complete runtime attestation."
    }[runtime["kind"]]
    return {
        **actual, "python":sys.version.split()[0], "numpy":np.__version__, "scipy":scipy.__version__,
        "CPU_affinity":sorted(os.sched_getaffinity(0)),
        "thread_environment":thread_env(), "registered_python_dependency_root":dependency,
        "declared_runtime_identity":dict(runtime),
        "runtime_identity_scope":scope,
        "runtime_identity_owner":"External root-reviewed binding; only executable/core/SciPy metadata are independently read and hashed here.",
        "whole_runtime_or_image_independently_attested":False,
        "fingerprint_is_not_a_full_forward_or_GEMV_error_model_proof":True
    }
