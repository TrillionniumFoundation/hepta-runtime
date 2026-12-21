"""Exact source/platform bytes and bounded metadata; never executes pinned files."""
from pathlib import Path
import ctypes
import os
import resource
import sys
from io_support import need, read_pin

KEY = "wsp601614-hia-midpoint-cut-aggregate40-retained-elf-20261221-v2"


def check_inputs(p):
    checked = []
    for pin in p["inputs"]:
        read_pin(pin)
        checked.append({"role":pin["role"], "path":pin["resolved"],
                        "bytes":pin["bytes"], "sha256":pin["sha256"]})
    return checked


def check_imports(p):
    allowed = {pin["resolved"]:pin for pin in p["inputs"]}
    roots = {Path(pin["resolved"]).stem for pin in p["inputs"]
             if pin["role"] in ("source", "driver") and pin["resolved"].endswith(".py")}
    rows = []
    for name, module in sorted(sys.modules.items()):
        need(not (name == "hepta" or name.startswith("hepta.")),
             "no compiler-package import in retained-ELF qualification")
        need(not (name in {"numpy","scipy","torch","jax","tensorflow"} or
                  name.startswith(("numpy.","scipy.","torch.","jax.","tensorflow."))),
             "no scientific-framework imports")
        if name == "hepta" or name.startswith("hepta.") or name in roots or name in p["pinned_platform_modules"]:
            path = str(Path(module.__file__).resolve())
            need(path in allowed, "closed imported source: " + name)
            read_pin(allowed[path])
            rows.append({"module":name,"path":path,"sha256":allowed[path]["sha256"]})
    return rows


def require_host(p, root, output):
    need(p["key"] == KEY and str(root) == p["preparation_root"] and
         str(output) == p["worker_root"], "fixed new 24+16 key and paths")
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64" and
         sys.byteorder == "little", "frozen little-endian Linux x86_64")
    need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) ==
         ctypes.sizeof(ctypes.c_size_t) == 8, "LP64 ABI")
    need(sys.flags.isolated == sys.flags.no_site == 1 and sys.dont_write_bytecode,
         "isolated no-site no-pyc interpreter")
    need(str(Path(sys.executable).resolve()) == p["host"]["python"], "actual platform interpreter")
    need(os.sched_getaffinity(0) == {p["cpu"]} and os.getpriority(os.PRIO_PROCESS,0) == 15,
         "one frozen CPU, nice15")
    need(resource.getrlimit(resource.RLIMIT_CPU) == (30,31) and
         resource.getrlimit(resource.RLIMIT_AS) == (1<<30,1<<30) and
         resource.getrlimit(resource.RLIMIT_FSIZE) == (4<<20,4<<20) and
         resource.getrlimit(resource.RLIMIT_CORE) == (0,0) and
         resource.getrlimit(resource.RLIMIT_NOFILE) == (64,64), "worker resource profile")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "no backend overrides")
    return {"uname":list(os.uname()),"python":sys.version,"byteorder":sys.byteorder,
            "affinity":sorted(os.sched_getaffinity(0)),"uid":os.geteuid(),
            "platform_file_metadata_is_separately_pinned":True}
