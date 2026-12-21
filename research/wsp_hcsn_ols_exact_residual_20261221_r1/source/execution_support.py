"""Bounded one-shot owner adapted from the completed Q23 stability owner."""
from pathlib import Path
import hashlib,json,os,resource,signal,subprocess,sys,time

def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(path):
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def put(path, obj):
    with path.open("x") as stream:
        json.dump(obj, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def read_pinned(root, protocol, name):
    matches = [p for p in protocol["pins"] if p["path"] == name]
    need(len(matches) == 1, "unique input pin: " + name)
    p = matches[0]
    data = (root / name).read_bytes()
    need(len(data) == p["bytes"] and hashlib.sha256(data).hexdigest() == p["sha256"],
         "used byte identity: " + name)
    return data


def verify_pins(root, protocol):
    checks = []
    for pin in protocol["pins"]:
        path = Path(pin["path"])
        if not path.is_absolute():
            path = root / path
        expected = {k: pin[k] for k in ("bytes", "sha256")}
        need(identity(path) == expected, "input/source/runtime identity: " + str(path))
        checks.append({"path": pin["path"], "passed": True})
    return checks


def load_protocol(protocol_path, expected_sha):
    raw = protocol_path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == expected_sha, "protocol SHA")
    p = json.loads(raw)
    need(p["authorized"] is True and p["event_key"] == "wsp4e1f-hcsn-ols-exact-residual-20261221-r1",
         "one fixed released event")
    root = Path(p["root"])
    need(Path(sys.executable).resolve() == Path(p["python_path"]).resolve(), "fixed Python executable")
    need(sum(x["bytes"] for x in p["pins"] if x["path"].startswith("inputs/")) <= 24*1024*1024,
         "complete input byte budget")
    return root, p


def owner(protocol_path, expected_sha):
    start, cpu = time.monotonic(), time.process_time()
    root, protocol = load_protocol(protocol_path, expected_sha)
    out = root / "owner"
    out.mkdir()
    verify_pins(root, protocol)
    available = sorted(os.sched_getaffinity(0))
    need(bool(available), "inherited CPU affinity is nonempty")

    def lower(which, soft, hard):
        before = resource.getrlimit(which)
        need(all(v == resource.RLIM_INFINITY or v >= n for v, n in zip(before, (soft, hard))),
             "inherited resource limit cannot be raised")
        resource.setrlimit(which, (soft, hard))

    def limits():
        os.setsid()
        os.sched_setaffinity(0, {available[0]})
        lower(resource.RLIMIT_CPU, 60, 61)
        lower(resource.RLIMIT_AS, 512*1024*1024, 512*1024*1024)
        lower(resource.RLIMIT_FSIZE, 1024*1024, 1024*1024)
        lower(resource.RLIMIT_CORE, 0, 0)

    args = [protocol["python_path"], "-I", "-B", str(root / "source/execute_once.py"),
            "--worker", str(protocol_path), expected_sha]
    record = {"event_key": protocol["event_key"], "argv": args, "attempts": 1,
              "protocol_sha256": expected_sha, "automatic_retry": False}
    put(out / "STARTED.json", record)
    process = None
    child_started = None
    try:
        with (out / "stdout.log").open("xb") as stdout, (out / "stderr.log").open("xb") as stderr:
            child_started = time.monotonic()
            process = subprocess.Popen(args, stdout=stdout, stderr=stderr, preexec_fn=limits,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            lower(resource.RLIMIT_CPU, 10, 11)
            lower(resource.RLIMIT_AS, 256*1024*1024, 256*1024*1024)
            remaining = 90 - (time.monotonic() - child_started)
            need(remaining > 0, "child deadline already exhausted before wait")
            code = process.wait(timeout=remaining)
            record["child_wall_seconds_spawn_through_reap"] = time.monotonic() - child_started
            need(record["child_wall_seconds_spawn_through_reap"] <= 90, "actual child wall gate")
        record["returncode"] = code
        result_path = root / "run/RESULT.json"
        if result_path.is_file():
            result = json.loads(result_path.read_bytes())
            record["scientific_result"] = identity(result_path)
            record["worker_status"] = result["status"]
        record["status"] = "COMPLETE" if code == 0 and record.get("worker_status") == "COMPLETE" else "FAILED"
    except BaseException as error:
        record.update(status="FAILED", error=repr(error))
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
            record["owned_process_group_killed_and_reaped"] = True
            record["child_wall_seconds_spawn_through_reap"] = time.monotonic() - child_started
    finally:
        try:
            record["final_identity_checks"] = verify_pins(root, protocol)
        except BaseException as error:
            record.update(status="FAILED", final_identity_error=repr(error))
        sizes = {str(p.relative_to(root)): p.stat().st_size for d in [root/"owner",root/"run"]
                 if d.exists() for p in d.rglob("*") if p.is_file()}
        record["owner_CPU_seconds"] = time.process_time()-cpu
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        record["children_CPU_seconds"] = r.ru_utime+r.ru_stime
        record["wall_seconds"] = time.monotonic()-start
        record["cost_scope"] = "owner entry through final hashes and size enumeration; children nested, no wall-time sum"
        record["missing_worker_counts_policy"] = "missing/terminated worker prefix is unknown, never zero"
        record["final_resource_acceptance"] = (record["owner_CPU_seconds"] <= 10
            and record["children_CPU_seconds"] <= 60 and record["wall_seconds"] <= 110
            and record.get("child_wall_seconds_spawn_through_reap", float("inf")) <= 90
            and sum(sizes.values()) <= 8*1024*1024
            and all(n <= 1024*1024 for n in sizes.values()))
        if not record["final_resource_acceptance"]:
            record["status"] = "FAILED_RESOURCE_LIMIT"
        put(out / "OWNER_RESULT.json", record)
        print(json.dumps({"status":record["status"],"wall_seconds":record["wall_seconds"]}))
    return 0 if record["status"] == "COMPLETE" else 1

