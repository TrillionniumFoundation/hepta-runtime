"""New real319 ordinary host binding; no numerical work on import."""
from pathlib import Path
import ctypes
import os
import resource
import sys
from io_support import need, read_pin

KEY = "wsp601614-hia-fixed-q147-rows-real319-saved-composition-20261221-v2"
FORBIDDEN = {"numpy","scipy","torch","jax","tensorflow","hepta",
             "exact_rounding","row_reference","row_cases","shared147_inverse",
             "software_backend","f32_direct_projection","saved_inverse_adapter"}

def check_inputs(p):
    need(type(p["inputs"]) is list and 1 <= len(p["inputs"]) <= 256,
         "bounded complete source/platform/data closure")
    need(len({pin["resolved"] for pin in p["inputs"]}) == len(p["inputs"]),
         "one exact pin per physical input path")
    rows=[]
    for pin in p["inputs"]:
        read_pin(pin)
        rows.append({"role":pin["role"],"path":pin["resolved"],
                     "bytes":pin["bytes"],"sha256":pin["sha256"]})
    return rows

def check_imports(p):
    allowed={pin["resolved"]:pin for pin in p["inputs"]}
    roots={Path(pin["resolved"]).stem for pin in p["inputs"]
           if pin["role"] in ("source","driver") and pin["resolved"].endswith(".py")}
    rows=[]
    for name,module in sorted(sys.modules.items()):
        need(name.split(".",1)[0] not in FORBIDDEN,
             "no scientific/reference/compiler imports: "+name)
        if name in roots:
            path=str(Path(module.__file__).resolve())
            need(path in allowed,"closed imported source: "+name)
            read_pin(allowed[path])
            rows.append({"module":name,"path":path,"sha256":allowed[path]["sha256"]})
    return rows

def require_host(p,root,output):
    need(p["key"] == KEY and str(root) == p["preparation_root"] and
         str(output) == p["worker_root"],"new real319 identity and actual paths")
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64" and
         sys.byteorder == "little","frozen little-endian Linux x86_64")
    need(ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) ==
         ctypes.sizeof(ctypes.c_size_t) == 8,"LP64 six-u64/pointer interface")
    need(sys.flags.isolated == sys.flags.no_site == 1 and sys.dont_write_bytecode,
         "isolated no-site no-bytecode interpreter")
    need(str(Path(sys.executable).resolve()) == p["host"]["python"],
         "actual separately pinned platform interpreter")
    need(os.sched_getaffinity(0) == {p["cpu"]} and os.getpriority(os.PRIO_PROCESS,0) == 15,
         "one pinned CPU and ordinary nice15")
    need(resource.getrlimit(resource.RLIMIT_CPU) == (45,46) and
         resource.getrlimit(resource.RLIMIT_AS) == (1<<30,1<<30) and
         resource.getrlimit(resource.RLIMIT_FSIZE) == (4<<20,4<<20) and
         resource.getrlimit(resource.RLIMIT_CORE) == (0,0),"unchanged bounded worker limits")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"no backend overrides")
    return {"uname":list(os.uname()),"python":sys.version,"byteorder":sys.byteorder,
            "affinity":sorted(os.sched_getaffinity(0)),"uid":os.geteuid(),
            "platform_file_metadata_separately_pinned":True}
