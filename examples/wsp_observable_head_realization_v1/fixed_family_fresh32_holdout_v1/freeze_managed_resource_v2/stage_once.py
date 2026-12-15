# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only byte preparation, not FREEZE/QUALIFY or any provider execution."""
from pathlib import Path
import argparse, hashlib, json, os, resource, runpy, signal, stat, sys, time, traceback

PYTHON = "/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12"
PYTHON_PIN = {"bytes": 21233840, "sha256": "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"}
ROOT = Path("/home/qian-qi/wsp_fresh32_freeze_managed_20261215_5177_v2")
def need(ok, m):
    if not ok:
        raise ValueError(m)
def ident(b):
    return {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}
def canonical(x):
    return (json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
def parse(b):
    def pairs(xs):
        d = {}
        for k, v in xs:
            need(k not in d, "duplicate key")
            d[k] = v
        return d
    def bad(_):
        raise ValueError("nonfinite JSON")
    return json.loads(b, object_pairs_hook=pairs, parse_constant=bad)
def syncdir(p):
    f = os.open(p, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(f)
    finally:
        os.close(f)
def read(p, cap, pin):
    p = Path(p)
    for a in [*reversed(p.parents), p]:
        need(not a.is_symlink(), "no symlink")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_size <= cap, "regular bounded input")
        with os.fdopen(os.dup(fd), "rb") as f:
            b = f.read(cap + 1)
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(stamp(a) == stamp(os.fstat(fd)) == stamp(p.lstat()) and ident(b) == pin, "exact stable original bytes")
        return b
    finally:
        os.close(fd)
def put(p, raw):
    with p.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    syncdir(p.parent)
def main():
    begin = time.monotonic()
    p = argparse.ArgumentParser()
    p.add_argument("--carrier", required=True)
    p.add_argument("--bytes", type=int, required=True)
    p.add_argument("--sha256", required=True)
    a = p.parse_args()
    need(tuple(sys.version_info[:3]) == (3, 12, 16)
         and Path(sys.executable).resolve() == Path(PYTHON).resolve(), "known builder interpreter")
    read(PYTHON, 32 * 1024**2, PYTHON_PIN)
    need(0 in os.sched_getaffinity(0), "bound CPU0")
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 21))
    def alarm(*_):
        raise TimeoutError("byte-stage alarm")
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(25)
    raw = read(a.carrier, 1024**2, {"bytes": a.bytes, "sha256": a.sha256})
    carrier = parse(raw)
    need(carrier["schema"] == "fresh-freeze-create-only-stage-carrier-v1"
         and carrier["stage_root"] == str(ROOT)
         and len(carrier["files"]) == 8, "frozen stage closure")
    files = {}
    for row in carrier["files"]:
        n = row["path"]
        need(type(n) is str and "/" not in n and "\\" not in n and n not in ("", ".", "..")
             and n not in files and set(row) == {"path", "content", "bytes", "sha256"}, "flat fixed source entry")
        b = row["content"].encode()
        need(ident(b) == {k: row[k] for k in ("bytes", "sha256")}, "complete staged source identity")
        files[n] = b
    seal = parse(files["TRANSPORT_SOURCE_SEAL.json"])
    need(set(files) == set(seal["files"]) | {"TRANSPORT_SOURCE_SEAL.json"}, "exact prepared file set")
    for n, pin in seal["files"].items():
        need(ident(files[n]) == pin, "source seal agrees with full raw closure")
    need(parse(files["INPUT_SPEC.json"])["stage_root"] == str(ROOT), "bound builder output root")
    need(not ROOT.exists(), "exclusive task claim")
    ROOT.mkdir(mode=0o700, parents=False, exist_ok=False)
    syncdir(ROOT.parent)
    syncdir(ROOT)
    put(ROOT / "STAGE_STARTED.json", canonical({"schema": carrier["schema"], "carrier": ident(raw),
        "stage_root": str(ROOT), "source_seal": ident(files["TRANSPORT_SOURCE_SEAL.json"]),
        "new_phase_provider_model_DP_native_entropy_calls": 0, "no_retry": True}))
    try:
        source = ROOT / "source"
        source.mkdir(mode=0o700, exist_ok=False)
        syncdir(ROOT)
        for n, b in sorted(files.items()):
            put(source / n, b)
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(source))
        runpy.run_path(str(source / "build_inputs.py"), run_name="__main__")
        need(time.monotonic() - begin <= 25, "byte-stage acceptance budget")
        put(ROOT / "STAGE_COMPLETE.json", canonical({
            "status": "COMPLETE_BYTE_PREPARATION_NO_DISPATCH", "carrier": ident(raw),
            "build_result": ident((ROOT / "products/BUILD_RESULT.json").read_bytes()),
            "elapsed_seconds": time.monotonic() - begin, "provider_calls": 0,
            "FREEZE_QUALIFY_ENTROPY_EVALUATE_calls": 0, "original_models_decoded": 0}))
    except BaseException as exc:
        put(ROOT / "STAGE_FAILURE.json", canonical({"status": "FAILED_BYTE_STAGE_NO_RETRY",
            "type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc(limit=16),
            "all_created_files_retained": True, "provider_calls": 0, "science_calls": 0}))
        raise
    finally:
        signal.alarm(0)
if __name__ == "__main__":
    main()
