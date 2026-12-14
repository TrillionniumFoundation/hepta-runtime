"""Explicit WSP35 transport amendment; no numerical code is imported here."""
from pathlib import Path
import argparse, datetime, hashlib, json, os, re, stat, subprocess, sys, time

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def bound(path, expected):
    p = Path(path)
    if not p.is_absolute() or p.is_symlink() or not stat.S_ISREG(p.stat().st_mode):
        raise ValueError("absolute regular input required")
    raw = p.read_bytes()
    if sha(raw) != expected:
        raise ValueError("sealed input SHA: " + p.name)
    return raw

def write(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")

def identity(path):
    s = Path(path).stat(follow_symlinks=False)
    return {"device": s.st_dev, "inode": s.st_ino, "uid": s.st_uid}

def absent(path):
    try:
        Path(path).lstat()
    except FileNotFoundError:
        return
    raise ValueError("exclusive scientific claim already exists")

def check_fence(p):
    old = p["original_job"]
    raw = bound(old["retirement_fence_path"], old["retirement_fence_sha256"])
    if len(raw) != old["retirement_fence_bytes"]:
        raise ValueError("fence extent")
    v = json.loads(raw)
    expected = {
        "schema": "hepta.remote-launch-retirement.v1",
        "backend": "retired_unobserved",
        "job_id": old["id"],
        "request_digest": old["request_digest"],
        "historical_execution_outcome": "unknown",
        "original_request_must_not_be_replayed": True,
        "current_process_quiescence_verified": False,
        "business_effects_reverted": False,
        "unit": old["unit"],
    }
    if any(v.get(k) != value for k, value in expected.items()):
        raise ValueError("retirement fence scope")
    d = Path(old["retirement_fence_path"]).parent
    if str(d) != v["job_dir"] or identity(d) != v["directory_identity"]:
        raise ValueError("original job directory identity")
    if identity(d / "launch.lock") != v["launch_lock_identity"]:
        raise ValueError("original launch-lock identity")
    return {
        "sha256": sha(raw), "bytes": len(raw),
        "future_original_launch_fenced": True,
        "historical_execution_outcome": "unknown",
        "retirement_does_not_verify_quiescence": True,
        "directory_identity": identity(d),
        "launch_lock_identity": identity(d / "launch.lock"),
    }

def unit_probe(unit):
    result = []
    expected = {
        "LoadState": "not-found", "ActiveState": "inactive",
        "SubState": "dead", "MainPID": "0", "InvocationID": "",
    }
    for scope in ("system", "user"):
        cp = subprocess.run(
            ["/usr/bin/systemctl", "--" + scope, "--no-pager", "show",
             unit + ".service",
             "--property=LoadState,ActiveState,SubState,MainPID,InvocationID"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5.0,
            check=False,
        )
        if len(cp.stdout) > 4096 or len(cp.stderr) > 4096:
            raise ValueError("unit probe output extent")
        lines = cp.stdout.decode("utf-8", errors="strict").splitlines()
        pairs = [line.split("=", 1) for line in lines if "=" in line]
        if any(len(pair) != 2 for pair in pairs):
            raise ValueError("unit properties")
        got = dict(pairs)
        if cp.returncode != 0 or got != expected or len(pairs) != len(expected):
            raise ValueError("original unit not demonstrably absent: " + scope)
        result.append({"scope": scope, "returncode": cp.returncode, "properties": got})
    return result

def proc_identity(directory):
    raw = (directory / "stat").read_text(encoding="ascii")
    tail = raw[raw.rfind(")") + 2:].split()
    return {"uid": directory.stat().st_uid, "start_ticks": int(tail[19])}

def known_pid_probe(item, p):
    result = {"pid": item["pid"], "known_start_ticks": item["start_ticks"]}
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if boot != item["boot_id"]:
        result["status"] = "known_identity_not_current_boot"
        return result
    directory = Path("/proc") / str(item["pid"])
    try:
        before = proc_identity(directory)
    except FileNotFoundError:
        result["status"] = "known_pid_absent"
        return result
    if before != {"uid": item["uid"], "start_ticks": item["start_ticks"]}:
        result["status"] = "pid_reused_not_original_identity"
        result["current_identity"] = before
        return result
    try:
        with (directory / "cmdline").open("rb") as f:
            cmd = f.read(32769)
        with (directory / "cgroup").open("rb") as f:
            cg = f.read(32769)
        after = proc_identity(directory)
    except FileNotFoundError:
        result["status"] = "known_pid_exited_during_read"
        return result
    if after != before or len(cmd) > 32768 or len(cg) > 32768:
        raise ValueError("known candidate identity or output extent changed")
    source = p["recovery"]["source_dir"]
    targets = [source + "/" + n for n in
               ("host_launcher.py", "run_capacity.py", "lp_worker.py")]
    targets.append(p["recovery"]["shared_scientific_claim_dir"])
    matching = [x for x in targets if x.encode() in cmd]
    old_unit = (p["original_job"]["unit"] + ".service").encode()
    old_cgroup = old_unit in cg
    metadata = [x for x in p["known_metadata_jobs"]
                if ("hepta-runtime-job-" + x + ".service").encode() in cg]
    result.update({
        "status": "current_known_identity",
        "identity": before,
        "cmdline_sha256": sha(cmd), "cgroup_sha256": sha(cg),
        "original_entrypoint_or_claim_matches": matching,
        "original_unit_cgroup_match": old_cgroup,
        "known_metadata_cgroup_matches": metadata,
        "raw_cmdline_and_cgroup_not_published": True,
    })
    if matching or old_cgroup or len(metadata) != 1:
        raise ValueError("known current candidate not established as unrelated metadata")
    result["status"] = "known_unrelated_metadata_cgroup"
    return result

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--recovery-protocol", type=Path, required=True)
    ap.add_argument("--recovery-protocol-sha256", required=True)
    ap.add_argument("--publication-commit", required=True)
    args = ap.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.publication_commit):
        raise ValueError("recovery publication commit syntax")
    p = json.loads(bound(args.recovery_protocol, args.recovery_protocol_sha256))
    if p["schema"] != "wsp35-transparent-transport-recovery-v1":
        raise ValueError("recovery protocol scope")
    bound(Path(__file__).absolute(), p["recovery_gate_sha256"])
    r = p["recovery"]
    if (r["runtime_key"] == p["original_job"]["runtime_key"]
            or p["aggregate_cost"]["total_possible_lp_calls_max"] != 2
            or p["original_job"]["possible_lp_calls_max"] != 1
            or r["new_independent_lp_calls_max"] != 1):
        raise ValueError("distinct transport and historical cost accounting")
    context = Path(r["context_dir"])
    os.umask(0o077)
    context.mkdir(mode=0o700, parents=False, exist_ok=False)
    started = time.monotonic()
    exec_requested = False
    try:
        write(context / "RECOVERY_STARTED.json", {
            "schema": "wsp35-recovery-start-v1",
            "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "new_runtime_key": r["runtime_key"],
            "recovery_protocol_sha256": args.recovery_protocol_sha256,
            "recovery_publication_commit": args.publication_commit,
            "original_job_id": p["original_job"]["id"],
            "original_outcome": "unknown", "historical_possible_lp_calls_max": 1,
            "new_possible_lp_calls_max_before_exec": 0,
        })
        f1 = check_fence(p)
        absent(r["shared_scientific_claim_dir"])
        units_before = unit_probe(p["original_job"]["unit"])
        candidates = [known_pid_probe(x, p) for x in p["known_candidate_checks"]]
        units_after = unit_probe(p["original_job"]["unit"])
        absent(r["shared_scientific_claim_dir"])
        f2 = check_fence(p)
        if f1 != f2:
            raise ValueError("retirement identity changed during probes")
        bound(r["python"], r["python_sha256"])
        source = Path(r["source_dir"])
        original_protocol = source / "PROTOCOL_FROZEN.json"
        q = json.loads(bound(original_protocol, r["scientific_protocol_sha256"]))
        for name, expected in q["source_sha256"].items():
            bound(source / name, expected)
        bound(source / "QUALIFICATION.json", q["qualification_sha256"])
        bound(source / "INDEPENDENT_STATIC_REVIEW_V2.json",
              p["scientific_review_sha256"])
        launcher = source / "host_launcher.py"
        bound(launcher, r["launcher_sha256"])
        snapshot = bound(r["snapshot"], q["snapshot"]["archive_sha256"])
        baseline = bound(r["baseline"], q["baseline_gzip_sha256"])
        if (len(snapshot) != q["snapshot"]["archive_bytes"]
                or len(baseline) != q["baseline_gzip_bytes"]):
            raise ValueError("unchanged scientific input extent")
        if time.monotonic() - started > 25.0:
            raise TimeoutError("recovery preflight window exceeded")
        absent(r["shared_scientific_claim_dir"])
        write(context / "RECOVERY_ADMISSION.json", {
            "schema": "wsp35-recovery-admission-v1",
            "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "new_runtime_key": r["runtime_key"],
            "recovery_publication_commit": args.publication_commit,
            "recovery_protocol_sha256": args.recovery_protocol_sha256,
            "original_job_id": p["original_job"]["id"],
            "original_historical_outcome": "unknown",
            "fence": f2, "original_units_before": units_before,
            "original_units_after": units_after, "known_candidate_checks": candidates,
            "observations_are_not_atomic_global_quiescence_proof": True,
            "no_current_original_science_observed_in_bounded_checks": True,
            "shared_science_claim_absent_observed": True,
            "unchanged_launcher_owns_atomic_science_claim": True,
            "historical_possible_lp_calls_max": 1,
            "recovery_possible_lp_calls_max": 1,
            "campaign_possible_lp_calls_max": 2,
            "all_scientific_inputs_and_rules_unchanged": True,
            "publication_identity_verified_externally_by_root": True,
        })
        exec_requested = True
        os.execv(r["python"], [
            r["python"], "-I", "-S", "-B", str(launcher),
            "--protocol", str(original_protocol),
            "--protocol-sha256", r["scientific_protocol_sha256"],
            "--publication-commit", args.publication_commit,
            "--snapshot", r["snapshot"], "--baseline", r["baseline"],
            "--attempt", r["shared_scientific_claim_dir"],
            "--attempt-key", r["shared_scientific_claim_key"],
        ])
    except Exception as error:
        write(context / "RECOVERY_GATE_FAILURE.json", {
            "schema": "wsp35-recovery-gate-failure-v1",
            "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "exception": type(error).__name__, "message": str(error),
            "original_outcome": "unknown",
            "historical_possible_lp_calls_max": 1,
            "new_possible_lp_calls_max": int(exec_requested),
            "campaign_possible_lp_calls_max": 1 + int(exec_requested),
            "no_retry": True,
        })
        raise

if __name__ == "__main__":
    main()
