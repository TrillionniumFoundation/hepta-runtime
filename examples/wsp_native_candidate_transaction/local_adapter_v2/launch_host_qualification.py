"""One bounded host-only qualification process; never runs adapter effects."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time


def sha(b):
    return hashlib.sha256(b).hexdigest()


def bound(path, spec):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576:
        raise ValueError("bounded regular input required")
    raw = path.read_bytes()
    if len(raw) != spec["bytes"] or sha(raw) != spec["sha256"]:
        raise ValueError("sealed input identity differs")
    return raw


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--request", type=Path, required=True)
    ap.add_argument("--request-sha256", required=True)
    a = ap.parse_args()
    raw = a.request.read_bytes()
    if len(raw) > 65536 or sha(raw) != a.request_sha256:
        raise ValueError("exact authorized request required")
    r = json.loads(raw)
    if set(r) != {"schema", "source_root", "source_protocol", "python", "attempt", "child_output",
                  "idempotency_key", "cpu", "budgets", "qualification_entry", "requires_published_source_and_root_go"}:
        raise ValueError("strict host qualification request")
    if r["schema"] != "wsp-local-hia-finalization-host-request-v2" or r["requires_published_source_and_root_go"] is not True:
        raise ValueError("root publication and GO required")
    if r["budgets"] != {"processes": 1, "cpu_seconds": 30, "wall_seconds": 60,
        "address_space_bytes": 268435456, "checks": 8, "native_calls": 0, "model_solver_DP_calls": 0, "retry": 0}:
        raise ValueError("frozen host-only budget")
    source = Path(r["source_root"])
    if not source.is_absolute() or source.is_symlink():
        raise ValueError("absolute regular source directory")
    protocol = json.loads(bound(source / "SOURCE_PROTOCOL.json", r["source_protocol"]))
    if protocol["schema"] != "wsp-local-hia-adapter-source-protocol-v1":
        raise ValueError("adapter source protocol")
    for name, spec in protocol["files"].items():
        if Path(name).name != name:
            raise ValueError("flat source identity")
        bound(source / name, spec)
    if r["qualification_entry"] != {"name": "qualify_finalization_host.py", **protocol["files"]["qualify_finalization_host.py"]}:
        raise ValueError("only host qualification entry may run")
    executable = Path(r["python"]["path"])
    if not executable.is_absolute() or executable.is_symlink() or sha(executable.read_bytes()) != r["python"]["sha256"]:
        raise ValueError("fixed actual Python executable")
    if type(r["cpu"]) is not int or r["cpu"] not in os.sched_getaffinity(0):
        raise ValueError("one allowed CPU")
    attempt, child_output = Path(r["attempt"]), Path(r["child_output"])
    if not attempt.is_absolute() or child_output != attempt / "host_control":
        raise ValueError("isolated output layout")
    os.umask(0o077)
    attempt.mkdir(mode=0o700, parents=False, exist_ok=False)
    parent_fd = os.open(attempt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(parent_fd)
    finally: os.close(parent_fd)
    write(attempt / "CLAIM.json", {"idempotency_key": r["idempotency_key"],
        "request_sha256": a.request_sha256, "retry_permitted": False, "native_calls": 0})
    # The create-only attempt is the sole claim. Unknown transport status is
    # reconciled by reading it; never reissue a new invocation automatically.
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    env.update(PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1", OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1")
    def limits():
        os.sched_setaffinity(0, {r["cpu"]})
        resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
        resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    started, proc, timeout = time.monotonic(), None, False
    error = None
    try:
        with (attempt / "stdout.log").open("xb") as out, (attempt / "stderr.log").open("xb") as err:
            proc = subprocess.Popen([str(executable), "-B", str(source / "qualify_finalization_host.py"),
                "--output", str(child_output)], cwd=attempt, env=env, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, preexec_fn=limits, start_new_session=True)
            write(attempt / "STARTED.json", {"pid": proc.pid, "request_sha256": a.request_sha256,
                "source_protocol_sha256": r["source_protocol"]["sha256"], "native_calls": 0})
            try:
                proc.wait(timeout=max(0.001, 60 - (time.monotonic() - started)))
            except subprocess.TimeoutExpired:
                timeout = True
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            out.flush(); os.fsync(out.fileno()); err.flush(); os.fsync(err.fileno())
    except BaseException as e:
        error = {"type": type(e).__name__, "message": str(e)[:2048]}
        if proc is not None and proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL); proc.wait()
    result = {"schema": "wsp-local-hia-finalization-host-transport-v2", "request_sha256": a.request_sha256,
        "child_return_code": None if proc is None else proc.returncode, "timed_out": timeout,
        "failure": error, "wall_seconds": time.monotonic() - started,
        "native_calls": 0, "retry_permitted": False, "scientific_efficacy_claim": False}
    write(attempt / "TRANSPORT_RECEIPT.json", result)
    print(json.dumps(result, sort_keys=True))
    if error is not None or timeout or proc is None or proc.returncode != 0:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
