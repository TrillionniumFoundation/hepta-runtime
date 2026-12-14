"""Read-only numerical runtime provenance; no environment-variable inventory."""
from pathlib import Path
import contextlib
import hashlib
import io
import json
import os
import platform
import sys
import numpy as np
import scipy

def sha(raw):return hashlib.sha256(raw).hexdigest()

def file_identity(path):
    p=Path(path)
    try:
        if not p.is_file():return dict(name=p.name,status="not_regular_file")
        return dict(name=p.name,bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
    except OSError as error:return dict(name=p.name,status=type(error).__name__)

def capture(function):
    stream=io.StringIO()
    try:
        with contextlib.redirect_stdout(stream):value=function()
        return dict(status="available",value=value,stdout=stream.getvalue())
    except Exception as error:
        return dict(status="unavailable",exception=type(error).__name__)

def loaded_libraries():
    if not Path("/proc/self/maps").exists():return dict(status="unavailable",files=[])
    selected=set()
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields=line.split(maxsplit=5)
        if len(fields)<6 or not fields[5].startswith("/"):continue
        path=fields[5]
        if path.endswith(" (deleted)"):continue
        name=Path(path).name
        known=name.startswith(("libc.so","libm.so","libpython","libopenblas",
            "libscipy_openblas","libgfortran","libquadmath"))
        scientific=("/numpy/" in path or "/scipy/" in path) and ".so" in name
        if known or scientific:selected.add(path)
    return dict(status="available",files=sorted((file_identity(p) for p in selected),
        key=lambda x:(x["name"],x.get("sha256",""))))

def profile():
    runtime=capture(np.show_runtime)
    # NumPy's own display includes uname.node and library paths. The full display
    # is private; additionally redact this machine's node before serialization.
    node=platform.node()
    if node:runtime={k:(v.replace(node,"<node-redacted>") if isinstance(v,str) else v)
        for k,v in runtime.items()}
    numpy_config=capture(lambda:np.show_config(mode="dicts"))
    scipy_config=capture(lambda:scipy.show_config(mode="dicts"))
    dispatch=capture(lambda:np.lib.introspect.opt_func_info())
    try:
        import threadpoolctl
        pools=dict(status="available",version=threadpoolctl.__version__,
            libraries=threadpoolctl.threadpool_info())
    except ImportError:pools=dict(status="unavailable",reason="not installed; not installed by this diagnostic")
    except Exception as error:pools=dict(status="unavailable",exception=type(error).__name__)
    cpu={}
    if Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            key,separator,value=line.partition(":")
            key=key.strip()
            if separator and key in ("vendor_id","model name","flags") and key not in cpu:
                cpu[key]=value.strip().split() if key=="flags" else value.strip()
    try:gnu_libc=os.confstr("CS_GNU_LIBC_VERSION")
    except (ValueError,OSError):gnu_libc=None
    modules={}
    for name in ("numpy._core._multiarray_umath","scipy.linalg._fblas",
        "scipy.linalg._flapack","scipy.linalg._matfuncs_expm","scipy.special._ufuncs"):
        module=sys.modules.get(name)
        modules[name]=(dict(status="not_loaded") if module is None or not getattr(module,"__file__",None)
                       else file_identity(module.__file__))
    private=dict(schema="wsp30-private-readonly-runtime-profile-v1",
        numpy_show_runtime=runtime,numpy_show_config=numpy_config,scipy_show_config=scipy_config,
        numpy_opt_func_info=dispatch,threadpoolctl=pools,
        environment_variable_inventory=False,no_runtime_settings_changed=True)
    public=dict(python=platform.python_version(),numpy=np.__version__,scipy=scipy.__version__,
        python_executable=file_identity(sys.executable),machine=platform.machine(),
        kernel_release=platform.release(),byteorder=sys.byteorder,
        libc_version=platform.libc_ver(),gnu_libc_version=gnu_libc,cpu=cpu,
        cpu_affinity_count=len(os.sched_getaffinity(0)),
        loaded_libraries=loaded_libraries(),selected_python_native_modules=modules,
        numpy_show_runtime_status=runtime["status"],numpy_config_status=numpy_config["status"],
        scipy_config_status=scipy_config["status"],numpy_dispatch_status=dispatch["status"],
        dispatch_info_is_not_per_call_blas_trace=True,
        threadpoolctl_status=pools["status"],threadpools=[],
        environment_variable_inventory=False,no_simd_blas_or_thread_settings_changed=True,
        version_equality_is_not_bitwise_equality_proof=True)
    for item in pools.get("libraries",[]):
        allowed={k:item[k] for k in ("user_api","internal_api","prefix","version","num_threads",
            "threading_layer","architecture") if k in item}
        if item.get("filepath"):allowed["library_identity"]=file_identity(item["filepath"])
        public["threadpools"].append(allowed)
    return public,private

