#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise exact embedded production helpers with subprocesses and real flock."""
import argparse, hashlib, json, os, pathlib, re, shutil, stat, subprocess, sys, tempfile, time, traceback

parser = argparse.ArgumentParser()
parser.add_argument("--patched", required=True)
parser.add_argument("--legacy", required=True)
parser.add_argument("--output", required=True)
parser.add_argument("--root", required=True)
args = parser.parse_args()
root = pathlib.Path(args.root).resolve()
root.mkdir(mode=0o700, parents=False, exist_ok=False)
patched = pathlib.Path(args.patched).read_text()
legacy = pathlib.Path(args.legacy).read_text()
report = {"schema": "hepta.prelaunch-fence-races.v1", "python": sys.version,
          "platform": sys.platform, "patched_jobs_sha256": hashlib.sha256(patched.encode()).hexdigest(),
          "legacy_jobs_sha256": hashlib.sha256(legacy.encode()).hexdigest(),
          "production_constants_executed": True, "deployed_runtime_modified": False,
          "qualification_scope": "embedded Python helpers only; Rust integration gates separate",
          "tests": [], "all_passed": False}
begin = time.perf_counter()

def const(source, name):
    match = re.search(r"const " + re.escape(name) + r': &str = r#"(.*?)"#;', source, re.S)
    assert match, name
    return match.group(1)

def assemble(source, kind):
    private = const(source, "PRIVATE_DIRECTORY_CODE")
    code = "REMOTE_DIRECTORY_SOURCE = " + repr(private) + "\nexec(REMOTE_DIRECTORY_SOURCE)\n"
    if source == patched:
        code += const(source, "PRELAUNCH_FENCE_CODE") + "\n"
        if kind in ("cancel", "status"):
            code += "_prelaunch_cancel = " + repr(kind == "cancel") + "\n"
            code += const(source, "PRELAUNCH_OBSERVATION_CODE") + "\n"
    if kind in ("cancel", "status"):
        code += const(source, "BOUND_OBSERVATION_CODE") + "\n"
    return code + const(source, kind.upper() + "_CODE")

report["production_constant_sha256"] = {name: hashlib.sha256(const(patched,name).encode()).hexdigest() for name in ("PRIVATE_DIRECTORY_CODE","PRELAUNCH_FENCE_CODE","PRELAUNCH_OBSERVATION_CODE","BOUND_OBSERVATION_CODE","START_CODE","STATUS_CODE","CANCEL_CODE")}
sources = {}
for label, source in (("patched", patched), ("legacy", legacy)):
    for kind in ("start", "cancel", "status"):
        if label == "legacy" and kind != "start": continue
        path = root / (label + "_" + kind + ".py")
        code = assemble(source, kind)
        compile(code, str(path), "exec")
        path.write_text(code)
        sources[(label, kind)] = path

def fixture(name):
    case = root / name
    case.mkdir(mode=0o700)
    (case / "state").mkdir(mode=0o700)
    (case / "state" / "jobs").mkdir(mode=0o700)
    job = case / "state" / "jobs" / name
    marker = case / "workload-marker"
    request = {"job_id": name, "job_dir": str(job), "unit": "hepta-runtime-job-" + name,
               "request_digest": "a" * 64, "request_fingerprint": "a" * 64,
               "platform": "macos", "execution_mode": "operator",
               "executable": sys.executable,
               "args": ["-I", "-S", "-c",
                        "import pathlib; pathlib.Path(" + repr(str(marker)) + ").write_text('executed')"],
               "cwd": str(case), "allowed_cwd_prefixes": [str(case)],
               "env": {}, "stdin": None, "timeout_seconds": 5, "nice": 0,
               "cpu_quota_percent": None, "memory_max_bytes": None,
               "allow_job_network": False, "allow_detached_fallback": True}
    return case, job, marker, request

def query(request):
    return {k: request[k] for k in ("job_id", "job_dir", "unit", "request_digest")}

def run(kind, request, label="patched", timeout=12):
    proc = subprocess.run([sys.executable, "-I", "-S", str(sources[(label, kind)])],
                          input=json.dumps(request), text=True, capture_output=True, timeout=timeout)
    value = None
    if proc.returncode == 0:
        value = json.loads(proc.stdout)
    return proc, value

def start_gated(kind, request, label, needle, case):
    source = sources[(label, kind)]
    text = source.read_text()
    line = next(i for i, value in enumerate(text.splitlines(), 1) if needle in value)
    entered, release = case / "entered", case / "release"
    driver = case / "trace_driver.py"
    driver.write_text(
        "import pathlib,sys,time\n"
        "source=" + repr(str(source)) + "\n"
        "entered=pathlib.Path(" + repr(str(entered)) + ")\n"
        "release=pathlib.Path(" + repr(str(release)) + ")\n"
        "def tracer(frame,event,arg):\n"
        "    if event=='line' and frame.f_code.co_filename==source and frame.f_lineno==" + str(line) + ":\n"
        "        sys.settrace(None)\n"
        "        entered.write_text('at-production-line')\n"
        "        until=time.monotonic()+10\n"
        "        while not release.exists():\n"
        "            if time.monotonic()>until: raise RuntimeError('test barrier expired')\n"
        "            time.sleep(.01)\n"
        "    return tracer\n"
        "sys.settrace(tracer)\n"
        "exec(compile(pathlib.Path(source).read_text(),source,'exec'))\n"
    )
    child = subprocess.Popen([sys.executable, "-I", "-S", str(driver)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    child.stdin.write(json.dumps(request)); child.stdin.close(); child.stdin = None
    until = time.monotonic() + 5
    while not entered.exists():
        if child.poll() is not None:
            out, err = child.communicate()
            raise AssertionError("production gate not reached: " + repr((child.returncode, out, err)))
        assert time.monotonic() < until, "production gate timeout"
        time.sleep(.01)
    return child, release

def finish(child):
    out, err = child.communicate(timeout=12)
    value = json.loads(out) if child.returncode == 0 else None
    return child.returncode, out, err, value

def wait_exit(job, allow_cancelled=False):
    until = time.monotonic() + 10
    while time.monotonic() < until:
        if (job / "exit.json").exists():
            result = json.loads((job / "exit.json").read_text())
            assert result.get("exit_code") == 0 or (allow_cancelled and result.get("cancelled") is True), result
            return result
        time.sleep(.02)
    raise AssertionError("production runner did not publish exit")

def assert_terminal(value):
    assert value["result"] == "cancelled_before_launch", value
    assert value["state"] == "cancelled" and value["workload_submitted"] is False
    assert value["automatic_retry"] is False and value["termination_confirmed"] is True
    assert len(value["fence_nonce"]) == 32

def record(name, test):
    start = time.perf_counter()
    try:
        detail = test()
        report["tests"].append({"name": name, "passed": True, "seconds": time.perf_counter()-start,
                                "details": detail})
    except BaseException as exc:
        report["tests"].append({"name": name, "passed": False, "seconds": time.perf_counter()-start,
                                "error_type": type(exc).__name__, "error": str(exc),
                                "traceback": traceback.format_exc()})
    pathlib.Path(args.output).write_text(json.dumps(report, indent=2) + "\n")

def delayed_start_cancel_wins(label):
    case, job, marker, req = fixture("cancel-wins-" + label)
    child, release = start_gated("start", req, label,
                                'job = private_job_directory(req["job_dir"], create=True)', case)
    proc, cancellation = run("cancel", query(req))
    assert proc.returncode == 0, proc.stderr
    assert_terminal(cancellation)
    release.write_text("continue")
    code, out, err, value = finish(child)
    if label == "patched":
        assert code == 0, err
        assert_terminal(value)
        assert value["backend"] == "cancelled_before_launch"
    else:
        assert code != 0 and "prior or uncertain job artifacts" in err, (code, out, err)
    assert not marker.exists()
    assert set(p.name for p in job.iterdir()) == {"launch.lock", "owner-intent.json"}
    assert not (job / "exit.json").exists()
    proc, observed = run("status", query(req))
    assert proc.returncode == 0, proc.stderr
    assert_terminal(observed)
    assert observed["fence_nonce"] == cancellation["fence_nonce"]
    return {"marker_exists": False, "legacy_start_rc": code if label == "legacy" else None,
            "fence_nonce": observed["fence_nonce"]}

def start_wins(name, needle, expect_marker_at_gate):
    case, job, marker, req = fixture(name)
    starter, release = start_gated("start", req, "legacy", needle, case)
    if expect_marker_at_gate:
        until = time.monotonic() + 5
        while not marker.exists():
            assert time.monotonic() < until, "workload marker absent after production spawn"
            time.sleep(.01)
        assert (job / "request.json").exists(), "production submitted before request publication"
        wait_exit(job)
    canceller = subprocess.Popen([sys.executable, "-I", "-S", str(sources[("patched", "cancel")])],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
    canceller.stdin.write(json.dumps(query(req))); canceller.stdin.close(); canceller.stdin=None
    time.sleep(.2)
    if not expect_marker_at_gate:
        assert canceller.poll() is None, "cancel crossed the actual START launch.lock"
    else:
        until = time.monotonic()+3
        while canceller.poll() is None and time.monotonic()<until: time.sleep(.01)
        assert canceller.poll() is not None, "bound cancellation blocked behind in-flight launcher"
    release.write_text("continue")
    code, out, err, value = finish(starter)
    assert code == 0, (out, err)
    terminal = wait_exit(job, allow_cancelled=not expect_marker_at_gate)
    cc, co, ce, cv = finish(canceller)
    assert not (cv and cv.get("result") == "cancelled_before_launch"), (cc, co, ce)
    assert (job / "request.json").exists()
    assert value.get("backend") == "detached" and value.get("launcher_pid",0) > 1
    if expect_marker_at_gate: assert marker.exists()
    # A terminal fast workload and an owner-not-yet-published response are both
    # acceptable; neither is a prelaunch certificate.
    return {"marker_exists": marker.exists(), "child_cancelled": terminal.get("cancelled"), "cancel_rc": cc,
            "cancel_result": None if cv is None else cv.get("result"),
            "request_before_spawn": True if expect_marker_at_gate else None}

def repeated_cancel_and_wrong_binding():
    case, job, marker, req = fixture("repeat-and-binding")
    _, first = run("cancel", query(req)); assert_terminal(first)
    fence = job / "owner-intent.json"
    digest = hashlib.sha256(fence.read_bytes()).hexdigest()
    _, second = run("cancel", query(req)); assert_terminal(second)
    assert second["fence_nonce"] == first["fence_nonce"]
    rejected = []
    for key, bad in (("request_digest","b"*64), ("job_id","other"), ("unit","other")):
        changed = query(req); changed[key] = bad
        proc, value = run("cancel", changed)
        assert proc.returncode != 0 and value is None, key
        assert hashlib.sha256(fence.read_bytes()).hexdigest() == digest
        rejected.append(key)
    # Pointing at a substituted alias is rejected by descriptor-anchored traversal.
    alias_state = case / "alias-state"
    alias_state.mkdir(mode=0o700)
    alias = alias_state / "jobs"
    alias.symlink_to(job.parent, target_is_directory=True)
    changed = query(req); changed["job_dir"] = str(alias / req["job_id"])
    proc, _ = run("cancel", changed)
    assert proc.returncode != 0
    assert hashlib.sha256(fence.read_bytes()).hexdigest() == digest
    return {"same_nonce": True, "wrong_bindings_rejected": rejected + ["symlink_path"]}

def lost_ack_recovery():
    case, job, marker, req = fixture("lost-ack")
    child, release = start_gated("cancel", query(req), "patched",
                                'print(json.dumps(_prelaunch_terminal, sort_keys=True))', case)
    before = json.loads((job / "owner-intent.json").read_text())
    child.kill(); child.communicate(timeout=5)
    proc, value = run("status", query(req))
    assert proc.returncode == 0, proc.stderr
    assert_terminal(value)
    assert value["fence_nonce"] == before["fence_nonce"]
    proc, _ = run("start", req, "legacy")
    assert proc.returncode != 0 and not marker.exists()
    return {"ack_lost": True, "same_fence_recovered": True, "legacy_launch_prevented": True}

def partial_case(name, artifact, payload=b"partial"):
    case, job, marker, req = fixture(name)
    job.mkdir(mode=0o700)
    (job / artifact).write_bytes(payload); os.chmod(job / artifact, 0o600)
    proc, value = run("cancel", query(req))
    assert proc.returncode != 0 and value is None
    assert (job / artifact).read_bytes() == payload
    if artifact != "unrecognized.tmp":
        proc, started = run("start", req)
        assert proc.returncode != 0 and started is None and not marker.exists()
    return {"artifact_preserved": artifact, "not_started_not_certified": True}

def unsafe_inode(kind):
    case, job, marker, req = fixture("unsafe-" + kind)
    job.mkdir(mode=0o700)
    target = case / "outside"
    target.write_text("outside-unchanged")
    item = job / "owner-intent.json"
    if kind == "symlink": item.symlink_to(target)
    elif kind == "hardlink": os.link(target, item)
    elif kind == "fifo": os.mkfifo(item, 0o600)
    elif kind == "mode":
        item.write_text("{}"); os.chmod(item, 0o666)
    proc, value = run("cancel", query(req), timeout=5)
    assert proc.returncode != 0 and value is None
    assert target.read_text() == "outside-unchanged"
    assert not marker.exists()
    return {"unsafe_inode_rejected": kind, "outside_target_unchanged": True}

def unsafe_lock():
    case, job, marker, req = fixture("unsafe-lock")
    job.mkdir(mode=0o700)
    target=case/"outside"; target.write_text("unchanged")
    (job/"launch.lock").symlink_to(target)
    proc, value = run("cancel", query(req), timeout=5)
    assert proc.returncode != 0 and value is None
    assert target.read_text()=="unchanged"
    return {"symlink_lock_rejected": True}

def absent_status_is_not_terminal():
    case, job, marker, req = fixture("absent-status")
    proc, value = run("status", query(req))
    assert proc.returncode != 0 and value is None and not job.exists()
    return {"directory_absence_not_certified": True}

def existing_request_blocks_certificate():
    case, job, marker, req = fixture("request-only")
    job.mkdir(mode=0o700)
    (job/"request.json").write_text(json.dumps(req))
    os.chmod(job/"request.json",0o600)
    proc, value = run("cancel", query(req))
    assert proc.returncode != 0 and value is None
    assert not (job/"owner-intent.json").exists()
    return {"existing_request_never_certified": True}

record("inflight_new_start_cancel_wins", lambda: delayed_start_cancel_wins("patched"))
record("inflight_legacy_start_cancel_wins", lambda: delayed_start_cancel_wins("legacy"))
record("legacy_start_lock_wins_before_request",
       lambda: start_wins("start-before-request",'req["launch_nonce"] = os.urandom(16).hex()',False))
record("legacy_start_lock_wins_after_actual_spawn",
       lambda: start_wins("start-after-spawn",'atomic("launch.json", launch)',True))
record("idempotent_fence_and_full_binding", repeated_cancel_and_wrong_binding)
record("death_after_durable_fence_before_ack", lost_ack_recovery)
record("torn_fence", lambda: partial_case("torn-fence","owner-intent.json",b'{"schema":'))
for artifact in ("stdin.bin", "runner.py", "started.json", "launch.json", "exit.json",
                 "exit.witness.json.tmp", "unrecognized.tmp"):
    record("partial_"+artifact.replace(".","_"),
           lambda a=artifact: partial_case("partial-"+a.replace(".","-"),a))
for kind in ("symlink","hardlink","fifo","mode"):
    record("unsafe_"+kind,lambda k=kind: unsafe_inode(k))
record("unsafe_launch_lock",unsafe_lock)
record("absent_directory_status",absent_status_is_not_terminal)
record("existing_request_without_owner",existing_request_blocks_certificate)
report["all_passed"] = all(row["passed"] for row in report["tests"])
report["passed_count"] = sum(row["passed"] for row in report["tests"])
report["test_count"] = len(report["tests"])
report["wall_seconds"] = time.perf_counter()-begin
pathlib.Path(args.output).write_text(json.dumps(report,indent=2)+"\n")
print(json.dumps(report,indent=2),flush=True)
raise SystemExit(0 if report["all_passed"] else 1)
