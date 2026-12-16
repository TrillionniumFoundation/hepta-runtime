# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One bounded, create-only local control qualification; no provider or science."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import resource
import signal
import stat
import subprocess
import sys
import time

ROOT = Path("/home/qq/wsp_fresh32_large_output_qualification_ai395_20261215_5177_v2")
PYTHON = Path("/usr/bin/python3.14")
PYTHON_SHA = "52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"
PYTHON_BYTES = 7477160
PYTHON_VERSION = (3, 14, 4)
QUALIFICATION_HOME = Path("/home/qq")


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stable(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def read(path, cap):
    need(not path.is_symlink(), "no source symlink")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and a.st_size <= cap,
             "bounded regular source")
        out = bytearray()
        while len(out) < a.st_size:
            block = os.read(fd, min(262144, a.st_size - len(out)))
            need(block, "full source")
            out.extend(block)
        need(not os.read(fd, 1) and stable(a) == stable(os.fstat(fd)) == stable(path.lstat()),
             "stable original source")
        return bytes(out)
    finally:
        os.close(fd)


def parse(raw):
    def pairs(rows):
        out = {}
        for k, v in rows:
            need(k not in out, "unique JSON keys")
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    need(len(raw) <= 2 * 1024**2, "bounded control receipt")
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)
    return {"bytes": len(raw), "sha256": sha(raw)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-seal-sha256", required=True)
    args = parser.parse_args()
    begin = time.monotonic()
    here = Path(__file__).resolve().parent
    need(here == ROOT / "source", "fixed qualification source root")
    python_raw = read(PYTHON.resolve(), PYTHON_BYTES)
    need(Path(sys.executable).resolve() == PYTHON.resolve()
         and tuple(sys.version_info[:3]) == PYTHON_VERSION
         and len(python_raw) == PYTHON_BYTES and sha(python_raw) == PYTHON_SHA
         and Path.home() == QUALIFICATION_HOME, "exact AI395 control interpreter and home")
    qualification_profile = {"configured_H_host": "ai395", "home": str(Path.home()),
        "python_path": str(PYTHON), "python_version": list(sys.version_info[:3]),
        "python_image": {"bytes": len(python_raw), "sha256": sha(python_raw)},
        "scope": "pure control qualification only; not the qiqian Colab scientific profile"}
    seal_raw = read(here / "SOURCE_SEAL.json", 1024**2)
    need(sha(seal_raw) == args.source_seal_sha256, "exact reviewed source seal")
    seal = parse(seal_raw)
    need(set(p.name for p in here.iterdir()) == set(seal["files"]) | {"SOURCE_SEAL.json"},
             "complete source closure")
    for name, pin in seal["files"].items():
        need("/" not in name and name not in (".", ".."), "flat frozen source")
        data = read(here / name, 4 * 1024**2)
        need({"bytes": len(data), "sha256": sha(data)} == pin, "source exact bytes")
    need(0 in os.sched_getaffinity(0), "fixed CPU0 available")
    os.sched_setaffinity(0, {0})
    # This is the pure-control test process, never the future EVALUATE runtime.
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 21))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2, 8 * 1024**2))
    attempt = ROOT / "control_qualification_attempt_v1"
    attempt.mkdir(mode=0o700, exist_ok=False)
    fd = os.open(attempt.parent, os.O_DIRECTORY | os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)
    corpus = parse(read(here / "SCIENTIFIC_SOURCE_CORPUS.json", 1024**2))
    need(corpus["source_seal"]["sha256"] ==
         "924a11da410b183bed5f2469725df76e6740a4156ee9466165dda81e1c7c0085"
         and len(corpus["files"]) == 31, "original31 public source text fixture")
    science = attempt / "science_text_only"; science.mkdir(mode=0o700)
    for row in corpus["files"]:
        name = row["path"]
        need("/" not in name and name not in (".", ".."), "flat original source name")
        raw = row["content"].encode()
        need({"bytes": len(raw), "sha256": sha(raw)} ==
             {k: row[k] for k in ("bytes", "sha256")}, "exact original public source text")
        with (science / name).open("xb") as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
    put(attempt / "INTENT.json", {"source_seal": {"bytes": len(seal_raw), "sha256": sha(seal_raw)},
        "qualification_profile": qualification_profile,
        "maximum_test_children": 1, "launch_attempt_upper_bound": 1,
        "provider_or_science_calls": 0, "new_seed": False, "no_retry": True})
    child = None
    result = {"status": "UNKNOWN", "child_started": False, "child_reaped": False,
        "child_exit_code": None, "source_seal_sha256": sha(seal_raw),
        "qualification_profile": qualification_profile,
        "tests_are_synthetic_control_only": True, "scientific_qualification_rerun": False,
        "program_provider_model_DP_solver_native_calls": 0, "no_retry": True}
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    boot = ("import sys;sys.path.insert(0,sys.argv[1]);"
            "sys.argv=['qualify_transport','--science-source',sys.argv[2],'--result',sys.argv[3]];"
            "import qualify_transport;qualify_transport.main()")
    try:
        with (attempt / "stdout").open("xb") as out, (attempt / "stderr").open("xb") as err:
            child = subprocess.Popen([str(PYTHON), "-I", "-B", "-c", boot, str(here),
                str(science), str(attempt / "RESULT.json")], cwd=attempt, env=env,
                stdout=out, stderr=err, start_new_session=True)
            result["child_started"] = True
            put(attempt / "CHILD_STARTED.json", {"pid": child.pid, "exact_bootstrap": boot})
            try:
                code = child.wait(timeout=max(0.0, begin + 30 - time.monotonic()))
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                code = child.wait(timeout=2)
                result["deadline_failure"] = True
            out.flush(); err.flush(); os.fsync(out.fileno()); os.fsync(err.fileno())
        result.update(child_reaped=child.poll() is not None, child_exit_code=code)
        rr = read(attempt / "RESULT.json", 2 * 1024**2)
        parsed = parse(rr)
        result["test_result"] = {"bytes": len(rr), "sha256": sha(rr)}
        need(code == 0 and parsed["status"] == "PASS_CONTROL_FIXTURES_ONLY"
             and parsed["expected_checks"] == parsed["passed"] == len(parsed["checks"]) == 55
             and all(x["status"] == "PASS" for x in parsed["checks"])
             and parsed["source_before"] == parsed["source_after"]
             and not result.get("deadline_failure")
             and time.monotonic() - begin <= 32, "all fixed control checks and bounded actual completion")
        result["status"] = "PASS_CONTROL_QUALIFICATION_ONLY"
    except BaseException as exc:
        result["error_type"] = type(exc).__name__
        result["error"] = str(exc)
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            try: child.wait(timeout=2)
            except BaseException: pass
        if child is not None:
            result.update(child_reaped=child.poll() is not None, child_exit_code=child.poll())
        result["status"] = "FAIL_OR_UNKNOWN_CONTROL_QUALIFICATION"
    result["wall_seconds"] = time.monotonic() - begin
    put(attempt / "OWNER_RESULT.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    if result["status"] != "PASS_CONTROL_QUALIFICATION_ONLY":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
