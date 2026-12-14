"""Create one new immutable release closure; never switch any live entrypoint.

The caller supplies the reviewed, hash-pinned archive on stdin. Existing release
directories are always refused, including partial prior attempts. Unknown task
outcomes must be reconciled by original native job identity, not replayed here.
"""
from __future__ import annotations
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import subprocess
import sys
import time
import types

EXPECTED_ARCHIVE_SHA256 = "a723e09f85bd4b3d583595741244222c3faf5b11032663edef8026a403d33bfa"
EXPECTED_HOME = Path("/home/qian-qi")
DISPATCHER_PATH = EXPECTED_HOME / ".hepta-colab-releases/20261201-manage-control-dispatch-v2/release_dispatcher.py"
DISPATCHER_SHA256 = "6c94197c4da9211201fbbac3a748804eb37619f7ddf24c475230bc1d95cc4800"
DESTINATIONS = {
    "colab": EXPECTED_HOME / ".hepta-colab-releases/20261214-work-file-d5be5529",
    "control": EXPECTED_HOME / ".hepta-colab-releases/20261214-work-file-control-d5be5529",
    "router": EXPECTED_HOME / ".hepta-kaggle-adoption-releases/v13-colab-work-file-d5be5529",
}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result

def decode_package(request):
    if set(request) != {"archive_base64", "archive_sha256"}:
        raise ValueError("Invalid package envelope")
    archive = base64.b64decode(request["archive_base64"], validate=True)
    if sha(archive) != EXPECTED_ARCHIVE_SHA256 or request["archive_sha256"] != EXPECTED_ARCHIVE_SHA256:
        raise ValueError("Frozen release archive mismatch")
    raw = gzip.decompress(archive)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Release archive too large")
    package = json.loads(raw, object_pairs_hook=unique)
    files = package["files"]
    manifest = json.loads(package["bundle_manifest"], object_pairs_hook=unique)
    if len(files) != 44 or set(files) != set(manifest["files"]):
        raise ValueError("Release closure mismatch")
    counts = {name: 0 for name in DESTINATIONS}
    for name, content in files.items():
        relative = PurePosixPath(name)
        if (relative.is_absolute() or str(relative) != name or "\\" in name
                or any(part in ("", ".", "..") for part in relative.parts)
                or len(relative.parts) < 2 or relative.parts[0] not in DESTINATIONS):
            raise ValueError("Invalid release path")
        data = content.encode()
        entry = manifest["files"][name]
        if len(data) != entry["bytes"] or sha(data) != entry["sha256"] or entry["mode"] != "0600":
            raise ValueError("Release file bytes mismatch")
        if relative.suffix == ".py":
            compile(data, name, "exec")
        counts[relative.parts[0]] += 1
    if counts != {"colab": 20, "control": 7, "router": 17}:
        raise ValueError("Release component counts mismatch")
    if sha(package["dispatcher_source"].encode()) != DISPATCHER_SHA256:
        raise ValueError("Dispatcher source mismatch")
    return package, manifest

def load_dispatcher(source):
    module = types.ModuleType("reviewed_stage_dispatcher")
    sys.modules[module.__name__] = module
    exec(compile(source, "<hash-pinned-current-dispatcher>", "exec"), module.__dict__)
    return module

def validate_proposals(package, dispatch):
    old = json.loads(package["baseline_registry"], object_pairs_hook=unique)
    proposals = {name: json.loads(package["proposals"][name], object_pairs_hook=unique)
                 for name in ("stage-registry.json", "activate-registry.json", "rollback-registry.json")}
    for mapping in (old, *proposals.values()):
        dispatch._routing_map(mapping)
    stage, active, rollback = [proposals[name] for name in
        ("stage-registry.json", "activate-registry.json", "rollback-registry.json")]
    label = "research-work-file-d5be5529-20261214"
    old_jobs = old["job_registry"]["releases"]
    if (stage["job_registry"]["current"] != old["job_registry"]["current"]
            or stage["control"] != old["control"] or rollback != stage
            or set(stage["job_registry"]["releases"]) != set(old_jobs) | {label}
            or any(stage["job_registry"]["releases"][name] != value for name, value in old_jobs.items())
            or active["job_registry"]["releases"] != stage["job_registry"]["releases"]
            or active["job_registry"]["current"] != label):
        raise ValueError("Historical release preservation mismatch")
    if (Path(active["job_registry"]["releases"][label]["directory"]) != DESTINATIONS["colab"]
            or Path(active["control"]["directory"]) != DESTINATIONS["control"]):
        raise ValueError("Release destination mismatch")
    return old, stage, active

def require_live_baseline(package, dispatch):
    pre = package["preconditions"]
    checks = (
        (EXPECTED_HOME / ".config/hepta-colab/release-map.json", pre["observed_release_map_sha256"], True),
        (EXPECTED_HOME / ".local/bin/hepta-compute", pre["observed_router_entrypoint_sha256"], False),
        (EXPECTED_HOME / ".local/bin/hepta-colab-account", pre["unchanged_colab_entrypoint_sha256"], False),
        (DISPATCHER_PATH, DISPATCHER_SHA256, False),
    )
    observed = []
    for path, expected, private in checks:
        data = dispatch._read_file(path, private=private, limit=262144)
        if sha(data) != expected:
            raise ValueError("Live baseline changed before staging")
        observed.append({"path": str(path), "sha256": sha(data), "bytes": len(data)})
    return observed

def create_private_directory(path, dispatch):
    with dispatch._parent(path, private=True) as (parent, name):
        os.mkdir(name, mode=0o700, dir_fd=parent)
        os.fsync(parent)

def create_file(path, data, dispatch):
    with dispatch._parent(path, private=True) as (parent, name):
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(parent)

def main():
    os.umask(0o077)
    if Path(pwd.getpwuid(os.geteuid()).pw_dir) != EXPECTED_HOME:
        raise ValueError("Configured operator home mismatch")
    package, manifest = decode_package(json.load(sys.stdin, object_pairs_hook=unique))
    dispatch = load_dispatcher(package["dispatcher_source"])
    old, stage, active = validate_proposals(package, dispatch)
    before = require_live_baseline(package, dispatch)
    # Fail before creating any release directory if any destination already exists.
    for path in DESTINATIONS.values():
        with dispatch._parent(path, private=True) as (parent, name):
            try:
                os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError("Immutable release destination already exists")
    # Actual interpreter/path/source guards of the current selected job and control.
    dispatch._verify_release(old["job_registry"]["releases"][old["job_registry"]["current"]])
    dispatch._verify_release(old["control"])
    task = EXPECTED_HOME / "HeptaRuntimeTasks" / ("pft-r7-release-stage-" + EXPECTED_ARCHIVE_SHA256[:16])
    create_private_directory(task, dispatch)
    report = {"schema": "pft.r7.immutable-release-stage.v1", "archive_sha256": EXPECTED_ARCHIVE_SHA256,
              "source_commit": package["preconditions"]["source_commit"], "started_unix": time.time(),
              "live_baseline_before": before, "events": [], "active_files_modified": False,
              "old_releases_modified": False, "provider_calls": False}
    def event(name, **fields):
        value = {"event": name, "at_unix": time.time(), **fields}
        report["events"].append(value)
        body = (json.dumps(value, sort_keys=True) + "\n").encode()
        fd = os.open(task / "stage.events.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, body)
            os.fsync(fd)
        finally:
            os.close(fd)
        print(json.dumps(value), flush=True)
    try:
        for component, directory in DESTINATIONS.items():
            create_private_directory(directory, dispatch)
            event("new_directory_created", component=component, path=str(directory))
            paths = [name for name in package["files"] if name.startswith(component + "/")]
            created = {directory}
            for name in sorted(paths):
                relative = PurePosixPath(name)
                path = directory.joinpath(*relative.parts[1:])
                for parent in reversed(path.parents):
                    if directory in parent.parents and parent not in created:
                        create_private_directory(parent, dispatch)
                        created.add(parent)
                create_file(path, package["files"][name].encode(), dispatch)
            event("component_written", component=component, files=len(paths))
        label = active["job_registry"]["current"]
        dispatch._verify_release(active["job_registry"]["releases"][label])
        dispatch._verify_release(active["control"])
        for name, entry in manifest["files"].items():
            relative = PurePosixPath(name)
            path = DESTINATIONS[relative.parts[0]].joinpath(*relative.parts[1:])
            body = dispatch._read_file(path, private=True, limit=2 * 1024 * 1024)
            if sha(body) != entry["sha256"] or len(body) != entry["bytes"]:
                raise ValueError("Staged source verification failed")
        event("all_44_files_and_new_dispatch_closures_verified")
        interpreter = EXPECTED_HOME / ".hepta-kaggle-adoption-releases/sdk-20261109-v1/venv/bin/python"
        environment = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "DYLD_"))
            and k not in {"LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "__PYVENV_LAUNCHER__"}}
        result = subprocess.run([str(interpreter), "-I", "-B", str(DESTINATIONS["router"] / "bootstrap_fixed.py"),
                                 "compute", "plan", "--help"], capture_output=True, text=True, env=environment, timeout=30)
        report["isolated_bootstrap_help"] = {"exit_code": result.returncode, "stdout": result.stdout,
            "stderr": result.stderr, "stdout_sha256": sha(result.stdout.encode()), "stderr_sha256": sha(result.stderr.encode())}
        if result.returncode != 0 or "--colab-resource-profile" not in result.stdout:
            raise ValueError("Actual isolated router bootstrap failed")
        event("actual_isolated_router_bootstrap_verified")
        report["live_baseline_after"] = require_live_baseline(package, dispatch)
        report["staged_files"] = manifest["files"]
        report["status"] = "staged_verified"
    except BaseException as exc:
        report["status"] = "failed"
        report["error_type"] = type(exc).__name__
        event("stage_failed", error_type=type(exc).__name__)
        raise
    finally:
        report["completed_unix"] = time.time()
        data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        create_file(task / "stage.receipt.json", data, dispatch)
        print(json.dumps({"status": report["status"], "receipt_path": str(task / "stage.receipt.json"),
                          "receipt_sha256": sha(data), "receipt_bytes": len(data)}), flush=True)

def verify_active():
    if Path(pwd.getpwuid(os.geteuid()).pw_dir) != EXPECTED_HOME:
        raise ValueError("Configured operator home mismatch")
    package, manifest = decode_package(json.load(sys.stdin, object_pairs_hook=unique))
    dispatch = load_dispatcher(package["dispatcher_source"])
    _, _, active = validate_proposals(package, dispatch)
    checks = (
        (EXPECTED_HOME / ".config/hepta-colab/release-map.json", sha(package["proposals"]["activate-registry.json"].encode()), True),
        (EXPECTED_HOME / ".local/bin/hepta-compute", sha(package["proposals"]["hepta-compute.entrypoint"].encode()), False),
        (EXPECTED_HOME / ".local/bin/hepta-colab-account", package["preconditions"]["unchanged_colab_entrypoint_sha256"], False),
        (DISPATCHER_PATH, DISPATCHER_SHA256, False),
    )
    for path, expected, private in checks:
        if sha(dispatch._read_file(path, private=private, limit=262144)) != expected:
            raise ValueError("Active release file mismatch")
    for name, entry in manifest["files"].items():
        relative = PurePosixPath(name)
        path = DESTINATIONS[relative.parts[0]].joinpath(*relative.parts[1:])
        data = dispatch._read_file(path, private=True, limit=2 * 1024 * 1024)
        if sha(data) != entry["sha256"] or len(data) != entry["bytes"]:
            raise ValueError("Active source closure mismatch")
    dispatch._verify_release(active["job_registry"]["releases"][active["job_registry"]["current"]])
    dispatch._verify_release(active["control"])
    # Build the actual account dispatch plan only. Do not execute it or call a provider.
    plan = dispatch.make_plan(["qiqian", "manage", "readiness"])
    if plan.release != active["control"]["label"] or plan.reason != "current_manage_control":
        raise ValueError("Actual manage dispatch selected the wrong closure")
    environment = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "DYLD_"))
        and k not in {"LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "__PYVENV_LAUNCHER__"}}
    result = subprocess.run([str(EXPECTED_HOME / ".local/bin/hepta-compute"), "plan", "--help"],
                            capture_output=True, text=True, env=environment, timeout=30)
    if result.returncode != 0 or "--colab-resource-profile" not in result.stdout:
        raise ValueError("Active compute entrypoint verification failed")
    print(json.dumps({"schema": "pft.r7.active-release-verification.v1", "status": "verified",
        "archive_sha256": EXPECTED_ARCHIVE_SHA256, "files_verified": len(manifest["files"]),
        "current_job_release": active["job_registry"]["current"], "current_control_release": plan.release,
        "dispatch_reason": plan.reason, "provider_calls": False, "new_cloud_jobs": False,
        "actual_entrypoint_help_exit_code": result.returncode,
        "actual_entrypoint_help_sha256": sha(result.stdout.encode()), "observed_unix": time.time()}), flush=True)

if __name__ == "__main__":
    if sys.argv[1:] == ["--verify-active"]:
        verify_active()
    elif not sys.argv[1:]:
        main()
    else:
        raise ValueError("Unsupported installer mode")
