"""Frozen input/source binding, bounded read-only arithmetic, create-only evidence."""
from pathlib import Path
import argparse, datetime, gzip, hashlib, io, json, os, resource, signal, stat, sys, time, traceback

def need(ok, message):
    if not ok: raise ValueError(message)

def identity(b):
    return {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def parse(b):
    def pairs(items):
        out = {}
        for k, v in items:
            need(k not in out, "duplicate JSON key")
            out[k] = v
        return out
    def bad(x): raise ValueError("nonfinite JSON constant")
    return json.loads(b, object_pairs_hook=pairs, parse_constant=bad)

def stat_key(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def read(path, pin, cap):
    p = Path(path)
    need(p.is_absolute(), "absolute frozen input")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and a.st_size == pin["bytes"] <= cap,
             "bounded regular frozen file")
        with os.fdopen(os.dup(fd), "rb") as f: b = f.read(cap + 1)
        need(stat_key(a) == stat_key(os.fstat(fd)) == stat_key(p.lstat()), "stable original bytes")
        need(identity(b) == pin, "complete SHA256 and byte identity")
        return b
    finally: os.close(fd)

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

class Evidence:
    def __init__(self, path):
        self.path = Path(path)
        self.path.mkdir(mode=0o700, parents=False, exist_ok=False)
        syncdir(self.path.parent)
        self.files = {}
        self.total = 0
    def raw(self, name, b):
        need(not Path(name).is_absolute() and ".." not in Path(name).parts, "owned relative output")
        need(name not in self.files and len(b) <= 4 * 1024 * 1024
             and self.total + len(b) <= 16 * 1024 * 1024, "bounded output")
        p = self.path / name
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with p.open("xb") as f:
            f.write(b); f.flush(); os.fsync(f.fileno())
        syncdir(p.parent)
        self.files[name] = identity(b)
        self.total += len(b)
        return self.files[name]
    def save(self, name, obj):
        return self.raw(name, canonical(obj) + b"\n")

def bind_sources(here, request):
    seal_raw = read(str(here / "SOURCE_SEAL.json"), request["source_seal"], 1024 * 1024)
    seal = parse(seal_raw)
    need({p.name for p in here.iterdir()} == set(seal["files"]) | {"SOURCE_SEAL.json"},
         "exact sealed source directory")
    for name, pin in seal["files"].items():
        read(str(here / name), pin, 1024 * 1024)
    return identity(seal_raw)

def bind_authorities(data, pins):
    def pin(k): return pins[k]["identity"]
    am, ac = data["actual_manifest"], data["actual_complete"]
    need(ac["status"] == data["actual_results"]["status"] == "COMPLETE_ACTUAL_AXIS_PROPOSALS"
         and ac["manifest"] == pin("actual_manifest") and ac["results"] == pin("actual_results")
         and am["files"]["RESULTS.json"] == pin("actual_results"), "actual complete source result")
    need(ac["counts"]["actual_predict_returned"] == 45198 and ac["counts"]["candidate_value_passes"] == 128,
         "inherited old complete physical evaluation")
    for role, name in (("actual_world", "worlds/iid_09.json"),
                       ("actual_forward", "private/iid_09/ACTUAL_FORWARD.json.gz"),
                       ("actual_values_learned", "private/iid_09/learned_ACTUAL_VALUES_RISK.json.gz"),
                       ("actual_values_independent", "private/iid_09/independent_ACTUAL_VALUES_RISK.json.gz")):
        need(am["files"][name] == pin(role), "actual exact original member link")
    rm, rc = data["reference_manifest"], data["reference_complete"]
    need(rc["status"] == "COMPLETE_REFERENCE_PRIMARY_AXIS_UNION_OPTIMUM"
         and rc["manifest"] == pin("reference_manifest"), "original completed reference")
    need(rm["files"]["private/SELECTED_POINTS.json"] == pin("selected_points")
         and rm["files"]["private/SELECTED_REFERENCE_ACTIONS.json.gz"] == pin("selected_reference_actions"),
         "original selected point and label artifacts")
    need(data["prepared_complete"]["manifest"] == pin("prepared_manifest")
         and data["prepared_complete"]["status"] == "COMPLETE_FIXED_POOL_REFERENCE"
         and data["prepared_manifest"]["files"]["private/prepared/iid_09.json.gz"] == pin("prepared"),
         "original prepared score/normalized law authority")
    need(data["event_complete"]["manifest"] == pin("event_manifest")
         and data["event_complete"]["status"] == "COMPLETE_EVENT_COST_ONLY_NO_VALUE_SWEEP"
         and data["event_manifest"]["files"]["private/events/iid_09.json.gz"] == pin("events")
         and data["events"]["source_spool"] == pin("prepared"), "original crossing authority")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--request", required=True)
    ap.add_argument("--request-bytes", type=int, required=True)
    ap.add_argument("--request-sha256", required=True)
    args = ap.parse_args()
    rb = read(args.request, {"bytes": args.request_bytes, "sha256": args.request_sha256}, 1024 * 1024)
    request = parse(rb)
    need(request["schema"] == "retained-axis-divergence-request-v1", "new independent diagnosis request")
    os.umask(0o077)
    need(sys.version_info[:3] == (3, 12, 16) and sys.executable == request["python"]["path"], "frozen ROG interpreter")
    read(request["python"]["path"], request["python"]["identity"], 32 * 1024 * 1024)
    need({0} <= os.sched_getaffinity(0), "CPU0 available")
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024,) * 2)
    def alarm(*_): raise TimeoutError("25 second diagnostic finalization alarm")
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(25)
    start, cpu = time.monotonic(), time.process_time()
    counts = dict(input_reads_started=0, input_reads_completed=0, input_bytes=0,
                  logical_gzip_bytes=0, action_pair_comparisons=0,
                  structural_continuation_rows=0, structural_edge_checks=0,
                  reference_rational_score_words=0, recorded_binary64_score_words=0,
                  local_action_value_substitutions=0, local_terminal_reward_substitutions=0,
                  fraction_edge_substitutions=0, local_Bellman_difference_blocks=0,
                  implied_reach_quotients=0, retained_root_difference_terms=0,
                  model_forwards=0, H_captures=0, value_DP_passes=0, occupancy_DP_passes=0,
                  risk_DP_passes=0, solver_calls=0, checkpoint_edits=0, training_steps=0)
    def check():
        need(time.monotonic() - start <= 20, "20 second diagnostic acceptance deadline")
    here = Path(__file__).resolve().parent
    evidence = Evidence(request["evidence_directory"])
    try:
        seal_pin = bind_sources(here, request)
        protocol_raw = (here / "PROTOCOL_FROZEN.json").read_bytes()
        need(identity(protocol_raw) == request["protocol"], "frozen exact protocol")
        protocol = parse(protocol_raw)
        pins_raw = (here / "INPUT_PINS.json").read_bytes()
        need(identity(pins_raw) == protocol["input_pins"], "frozen exact role pins")
        pins = parse(pins_raw)
        need(request["role_paths"] == {k: v["path"] for k, v in pins["roles"].items()},
             "no replacement original paths")
        st = os.statvfs(evidence.path)
        need(st.f_bavail * st.f_frsize >= 32 * 1024 * 1024, "32MiB retained-output admission")
        evidence.save("STARTED.json", {"request": identity(rb), "source_seal": seal_pin,
                      "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "pid": os.getpid(),
                      "python": request["python"], "affinity": sorted(os.sched_getaffinity(0)),
                      "limits": protocol["limits"], "counts": dict(counts)})
        evidence.raw("REQUEST.original.json", rb)
        data = {}
        input_audit = {}
        for role, entry in pins["roles"].items():
            check()
            counts["input_reads_started"] += 1
            b = read(entry["path"], entry["identity"], 4 * 1024 * 1024)
            counts["input_reads_completed"] += 1
            counts["input_bytes"] += len(b)
            evidence.raw("private/originals/" + role + (".json.gz" if entry["gzip"] else ".json"), b)
            raw = b
            if entry["gzip"]:
                with gzip.GzipFile(fileobj=io.BytesIO(b)) as f:
                    raw = f.read(8 * 1024 * 1024 + 1)
                need(len(raw) <= 8 * 1024 * 1024, "single gzip logical cap")
                counts["logical_gzip_bytes"] += len(raw)
                need(counts["logical_gzip_bytes"] <= 32 * 1024 * 1024, "all logical gzip cap")
            data[role] = parse(raw)
            input_audit[role] = {"path": entry["path"], **entry["identity"], "logical_bytes": len(raw)}
        need(counts["input_reads_completed"] == pins["summary"]["roles"]
             and counts["input_bytes"] == pins["summary"]["bytes"], "whole fixed input coverage")
        evidence.save("INPUT_AUDIT.json", input_audit)
        bind_authorities(data, pins["roles"])
        sys.path.insert(0, str(here))
        from diagnose import diagnose
        result, witness = diagnose(data, counts, check)
        check()
        result.update(source_seal=seal_pin, input_pins=identity(pins_raw), request=identity(rb),
                      diagnostic_wall_seconds=time.monotonic() - start,
                      diagnostic_CPU_seconds=time.process_time() - cpu)
        evidence.save("private/WITNESSES.json", witness)
        rr = evidence.save("RESULTS.json", result)
        mm = evidence.save("MANIFEST.json", {"files": dict(evidence.files), "stored_bytes": evidence.total})
        evidence.save("COMPLETE.json", {"status": result["status"], "results": rr, "manifest": mm,
                      "counts": dict(counts), "source_seal": seal_pin})
        print(json.dumps({"status": result["status"], "RESULTS": rr,
                          "COMPLETE": evidence.files["COMPLETE.json"]}), flush=True)
    except BaseException as exc:
        try:
            evidence.save("FAILURE.json", {"error": type(exc).__name__, "message": str(exc),
                          "traceback": traceback.format_exc(), "counts": counts,
                          "elapsed": time.monotonic() - start, "partial_files": dict(evidence.files),
                          "retry_authorized": False})
        except BaseException:
            pass
        raise
    finally:
        signal.alarm(0)

if __name__ == "__main__":
    main()
