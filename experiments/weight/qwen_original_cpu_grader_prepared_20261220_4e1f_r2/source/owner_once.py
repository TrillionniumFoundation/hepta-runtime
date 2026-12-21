"""One released subprocess; process-wall timeout is outside the grader alarm."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
import traceback
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grader_io import (check_manifest, check_pin, js, pin, read, sha, tree_size, write_json)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--protocol", required=True)
    ap.add_argument("--sha256", required=True)
    args = ap.parse_args()
    raw = read(args.protocol, 1 << 20)
    if sha(raw) != args.sha256:
        raise RuntimeError("PROTOCOL_SHA")
    p = json.loads(raw)
    if p["status"] != "APPROVED_ONCE" or p["stage"] not in ("install", "fixtures"):
        raise RuntimeError("NO_EXECUTION_RELEASE")
    release = js(p["root_release_pin"])
    if (release["status"] != "APPROVED_ONCE" or release["stage"] != p["stage"]
            or release["draft_sha256"] != p["draft_pin"]["sha256"]):
        raise RuntimeError("RELEASE_SCOPE")
    expected = dict(js(p["draft_pin"]))
    expected.update(status="APPROVED_ONCE", root_release_pin=p["root_release_pin"], draft_pin=p["draft_pin"])
    if expected != p:
        raise RuntimeError("UNDECLARED_DRAFT_CHANGE")
    saved = json.loads(read(Path(args.protocol).parent / ("PRELAUNCH_SAVED_" + p["stage"] + ".json")))
    if saved["protocol_sha256"] != args.sha256:
        raise RuntimeError("PRELAUNCH_PROTOCOL")
    check_pin(saved["archive_pin"], 32 << 20)
    if os.getxattr(saved["archive_pin"]["path"], "user.library-file-id").decode() != saved["library_file_id"]:
        raise RuntimeError("LIBRARY_ID")
    if int(os.getxattr(saved["archive_pin"]["path"], "user.library-file-version").decode()) != saved["library_version"]:
        raise RuntimeError("LIBRARY_VERSION")
    check_manifest(p["source_manifest_pin"])
    check_manifest(p["input_manifest_pin"])
    if p["stage"] == "fixtures" and p["installed_target_manifest_pin"] is None:
        raise RuntimeError("INSTALL_IDENTITY_PENDING")
    parent = os.getppid()
    if parent <= 1:
        raise RuntimeError("OWNER_REQUIRES_LIVE_PARENT")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        raise RuntimeError("OWNER_PARENT_GUARD")
    out = Path(p["output"])
    claim = Path(p["claim"])
    if out.exists() or claim.exists():
        raise RuntimeError("EXISTING_CLAIM_OR_OUTPUT")
    ancestor = out.parent
    while not ancestor.exists():
        ancestor = ancestor.parent
    space = os.statvfs(ancestor)
    if space.f_bavail * space.f_frsize < p["budget"]["free_bytes"]:
        raise RuntimeError("FREE_SPACE")
    claim.parent.mkdir(parents=True, exist_ok=True)
    write_json(claim, {"event_key": p["event_key"], "protocol_sha256": args.sha256,
                       "status": "CLAIMED_BEFORE_CHILD", "pid": os.getpid()})
    out.mkdir(parents=True, exist_ok=False)
    check_pin(p["worker_pin"])
    argv = [p["python_executable"], "-I", "-B", p["worker_pin"]["path"], str(Path(args.protocol).resolve())]
    write_json(out / "OWNER_INTENT.json", {"argv": argv, "event_key": p["event_key"],
                                          "protocol_sha256": args.sha256, "uses_signal_alarm": False})
    owner_pid = os.getpid()
    def child_guard():
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != owner_pid:
            os._exit(125)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu0, t0 = time.process_time(), time.monotonic()
    r = {"status": "FAILED", "stage": p["stage"], "event_key": p["event_key"],
         "protocol_sha256": args.sha256, "child_launches": 0, "model_calls": 0}
    child = None
    try:
        with (out / "worker.stdout").open("xb") as so, (out / "worker.stderr").open("xb") as se:
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=so, stderr=se,
                                     start_new_session=True, preexec_fn=child_guard)
            r["child_launches"] = 1
            try:
                r["returncode"] = child.wait(timeout=p["budget"]["wall_seconds"])
            except subprocess.TimeoutExpired:
                r["timeout"] = True
                os.killpg(child.pid, signal.SIGKILL)
                r["returncode"] = child.wait()
        r["full_child_wall_seconds"] = time.monotonic() - t0
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        r["complete_child_cpu_seconds"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        r["owner_cpu_seconds"] = time.process_time() - cpu0
        r["combined_cpu_seconds"] = r["complete_child_cpu_seconds"] + r["owner_cpu_seconds"]
        r["peak_child_rss_bytes"] = after.ru_maxrss * 1024
        r["result_pin"] = pin(out / "RESULT.json") if (out / "RESULT.json").is_file() else None
        r["source_closure"] = check_manifest(p["source_manifest_pin"])
        r["input_closure"] = check_manifest(p["input_manifest_pin"])
        r["output_bytes"] = tree_size(out)
        passed = (r.get("returncode") == 0 and not r.get("timeout") and r["result_pin"] is not None
                  and r["full_child_wall_seconds"] <= p["budget"]["wall_seconds"]
                  and r["combined_cpu_seconds"] <= p["budget"]["cpu_seconds"]
                  and r["peak_child_rss_bytes"] <= p["budget"]["rss_bytes"]
                  and r["output_bytes"] <= p["budget"]["output_bytes"])
        r["status"] = "COMPLETE" if passed else "FAILED"
    except BaseException as exc:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        r["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    r["owner_wall_before_final_receipt_seconds"] = time.monotonic() - t0
    write_json(out / "OWNER_RECEIPT.json", r)
    write_json(str(claim) + ".terminal.json", {"event_key": p["event_key"], "status": r["status"],
               "owner_receipt_pin": pin(out / "OWNER_RECEIPT.json")})
    return 0 if r["status"] == "COMPLETE" else 1

if __name__ == "__main__":
    raise SystemExit(main())

