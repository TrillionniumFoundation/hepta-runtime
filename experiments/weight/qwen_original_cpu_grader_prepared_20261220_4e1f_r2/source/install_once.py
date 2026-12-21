"""Offline private-target install. This script never imports a grader."""
import ctypes
import importlib.metadata
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import traceback
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grader_io import (check_manifest, cpu_only, limits, pin, runtime_check,
                       tree_size, write_json)

def main():
    p = json.loads(Path(sys.argv[1]).read_bytes())
    out, target = Path(p["output"]), Path(p["private_target"])
    limits(p["budget"])
    start, cpu = time.monotonic(), time.process_time()
    r = {"status": "FAILED", "stage": "install", "pip_calls": 0, "grader_imports": 0,
         "grading_calls": 0, "model_calls": 0, "network_allowed": False}
    try:
        r["source_before"] = check_manifest(p["source_manifest_pin"])
        r["inputs_before"] = check_manifest(p["input_manifest_pin"])
        r["runtime_before"] = runtime_check(p["python_profile_pin"], include_pip=True)
        r["cpu_before"] = cpu_only()
        if target.exists():
            raise RuntimeError("TARGET_ALREADY_EXISTS")
        argv = [sys.executable, "-I", "-B", "-m", "pip", "install", "--target", str(target),
                "--no-index", "--find-links", p["wheel_directory"], "--no-deps",
                "--only-binary=:all:", "--require-hashes", "--no-compile", "--no-cache-dir",
                "--disable-pip-version-check", "--no-input", "-r", p["requirements_pin"]["path"]]
        write_json(out / "PIP_INTENT.json", {"argv": argv, "new_private_target": str(target)})
        parent = os.getpid()
        def parent_guard():
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
                os._exit(125)
        r["pip_calls"] = 1
        with (out / "pip.stdout").open("xb") as so, (out / "pip.stderr").open("xb") as se:
            child = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=so, stderr=se,
                                   preexec_fn=parent_guard, timeout=p["budget"]["pip_wall_seconds"])
        r["pip_returncode"] = child.returncode
        if child.returncode:
            raise RuntimeError("PIP_FAILED")
        observed = {d.metadata["Name"].lower().replace("_", "-"): d.version
                    for d in importlib.metadata.distributions(path=[str(target)])}
        if observed != {"math-verify": "0.9.0", "latex2sympy2-extended": "1.11.0",
                        "antlr4-python3-runtime": "4.13.2"}:
            raise RuntimeError("INSTALLED_DISTRIBUTIONS")
        files = []
        for item in sorted(target.rglob("*")):
            if item.is_symlink() or item.suffix == ".pyc":
                raise RuntimeError("UNEXPECTED_SYMLINK_OR_BYTECODE")
            if item.is_file():
                files.append(pin(item))
        if sum(x["bytes"] for x in files) > p["budget"]["target_bytes"]:
            raise RuntimeError("TARGET_SIZE")
        manifest = {"schema": "private-target-manifest-v1", "status": "INSTALLED_PRIVATE_TARGET_ONLY",
                    "target": str(target), "files": files, "versions": observed,
                    "source_wheel_inputs_sha256": p["input_manifest_pin"]["sha256"],
                    "functional_qualification": False}
        r["installed_manifest_pin"] = write_json(out / "INSTALLED_MANIFEST.json", manifest)
        r["source_after"] = check_manifest(p["source_manifest_pin"])
        r["inputs_after"] = check_manifest(p["input_manifest_pin"])
        r["runtime_after"] = runtime_check(p["python_profile_pin"], include_pip=True)
        r["cpu_after"] = cpu_only()
        if tree_size(out) > p["budget"]["output_bytes"]:
            raise RuntimeError("OUTPUT_LIMIT")
        r["status"] = "INSTALLED_PRIVATE_TARGET_ONLY"
    except BaseException as exc:
        r["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    r["worker_wall_sample_seconds"] = time.monotonic() - start
    r["worker_cpu_sample_seconds"] = time.process_time() - cpu
    r["sample_precedes_result_write"] = True
    write_json(out / "RESULT.json", r)
    return 0 if r["status"] == "INSTALLED_PRIVATE_TARGET_ONLY" else 1

if __name__ == "__main__":
    raise SystemExit(main())

