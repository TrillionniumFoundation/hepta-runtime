"""Bounded evidence for the prepared, independent CPU grader."""
import hashlib
import json
import os
from pathlib import Path
import resource
import sys

sys.dont_write_bytecode = True

def sha(body):
    return hashlib.sha256(body).hexdigest()

def read(path, limit=4 << 20):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("REGULAR_FILE_REQUIRED: " + str(path))
    a = path.stat()
    if a.st_size > limit:
        raise RuntimeError("FILE_LIMIT")
    with path.open("rb") as f:
        body = f.read(limit + 1)
    b = path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if len(body) != a.st_size or any(getattr(a, k) != getattr(b, k) for k in fields):
        raise RuntimeError("UNSTABLE_FILE")
    return body

def pin(path, limit=4 << 20):
    body = read(path, limit)
    return {"path": str(Path(path)), "bytes": len(body), "sha256": sha(body)}

def check_pin(rec, limit=4 << 20):
    if not isinstance(rec, dict) or set(rec) != {"path", "bytes", "sha256"}:
        raise RuntimeError("PIN_SCHEMA")
    body = read(rec["path"], limit)
    if len(body) != rec["bytes"] or sha(body) != rec["sha256"]:
        raise RuntimeError("PIN_MISMATCH: " + rec["path"])
    return body

def js(rec):
    return json.loads(check_pin(rec))

def write_json(path, value):
    body = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    with Path(path).open("xb") as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())
    return pin(path)

def check_manifest(rec):
    value = js(rec)
    if len(value["files"]) > 8192:
        raise RuntimeError("MANIFEST_LIMIT")
    for item in value["files"]:
        check_pin(item, 64 << 20)
    return {"files": len(value["files"]), "bytes": sum(x["bytes"] for x in value["files"]),
            "manifest_sha256": rec["sha256"]}

def runtime_check(rec, include_pip=False):
    p = js(rec)
    if sys.version != p["python_version"] or str(Path(sys.executable).resolve()) != p["executable"]["path"]:
        raise RuntimeError("PYTHON_IDENTITY")
    check_pin(p["executable"], 128 << 20)
    if not (sys.flags.isolated and sys.flags.ignore_environment and sys.dont_write_bytecode):
        raise RuntimeError("REQUIRE_I_B")
    for item in p["stdlib_sources"].values():
        check_pin(item)
    for item in p["existing_dependency_files"]:
        check_pin(item, 64 << 20)
    if include_pip:
        for item in p["pip_python_sources"]:
            check_pin(item)
    if os.environ.get("SYMPY_GROUND_TYPES") != p["sympy_ground_types"]:
        raise RuntimeError("SYMPY_BACKEND_ENVIRONMENT")
    return {"python": sys.version, "executable": str(Path(sys.executable).resolve()),
            "isolated": sys.flags.isolated, "ignore_environment": sys.flags.ignore_environment,
            "dont_write_bytecode": sys.dont_write_bytecode,
            "hash_randomization_observed": sys.flags.hash_randomization,
            "fixed_hash_seed_claim": False}

def limits(b):
    for name, pair in ((resource.RLIMIT_CPU, (b["cpu_seconds"], b["cpu_seconds"] + 1)),
                       (resource.RLIMIT_AS, (b["address_space_bytes"],) * 2),
                       (resource.RLIMIT_FSIZE, (b["single_output_bytes"],) * 2),
                       (resource.RLIMIT_NOFILE, (128, 128))):
        old = resource.getrlimit(name)
        hard = pair[1] if old[1] == resource.RLIM_INFINITY else min(pair[1], old[1])
        resource.setrlimit(name, (min(pair[0], hard), hard))

def cpu_only():
    modules = sorted(n for n in sys.modules if n in ("torch", "jax") or n.startswith(("torch.", "jax.")))
    fds = []
    for p in Path("/proc/self/fd").iterdir():
        try:
            target = os.readlink(p)
        except OSError:
            continue
        if target.startswith(("/dev/nvidia", "/dev/dri/", "/dev/kfd")):
            fds.append(target)
    if modules or fds:
        raise RuntimeError("CPU_BOUNDARY_FAILED")
    return {"framework_modules": modules, "gpu_fds": fds}

def target_check(rec, target):
    m = js(rec)
    root = Path(target)
    if m["status"] != "INSTALLED_PRIVATE_TARGET_ONLY" or m["target"] != str(root):
        raise RuntimeError("TARGET_IDENTITY")
    expected = {x["path"] for x in m["files"]}
    observed = {str(p) for p in root.rglob("*") if p.is_file()}
    if expected != observed or any(p.is_symlink() for p in root.rglob("*")):
        raise RuntimeError("TARGET_FILESET")
    for item in m["files"]:
        check_pin(item)
    return {"files": len(expected), "bytes": sum(x["bytes"] for x in m["files"])}

def tree_size(root):
    total = 0
    for p in Path(root).rglob("*"):
        if p.is_symlink():
            raise RuntimeError("OUTPUT_SYMLINK")
        if p.is_file():
            total += p.stat().st_size
    return total

