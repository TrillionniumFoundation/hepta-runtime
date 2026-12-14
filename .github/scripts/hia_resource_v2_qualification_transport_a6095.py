"""Disabled same-job transport for the reviewed public resource-v2 method."""
from __future__ import annotations
import argparse
from hashlib import sha1, sha256
from importlib import metadata
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

POLICY_SCHEMA = "hepta.audit.resource-v2-qualification-transport-policy.v1"
RESULT_SCHEMA = "hepta.audit.resource-v2-qualification-transport-result.v1"
OWNER_SCHEMA = "hepta.audit.resource-v2-qualification-transport-owner.v1"
SOURCE_COMMIT = "96c2c0279c2390e3c3d67d52ac36b7d648a289d6"
SOURCE_TREE = "839cfc87b7d5bbc8f28bfb975df7167ac28e6626"
CONTROLLER_PARENT = "a79dc48109635937960245ea94a4e00dd1bc9b57"
ENVIRONMENT_CONTROLLER = CONTROLLER_PARENT
BRANCH = "refs/heads/qualification/hia-resource-v2-a6095"
ORIGINAL_METHOD = {"bytes": 63702, "git_blob": "693fd0959ea57ecf9d7e38550a0a8baced3ca417",
                   "sha256": "6787a04ea496861d281088a047c9aa5d760bde9f27ed88cd4ccbc20d58a3aff7"}
METHOD_ENABLED_PIN = {"bytes": 63701, "git_blob": "4e5cc55242a3fc809e9d43ca8193c977cfdc2f5c",
                      "sha256": "9eb9119ba3a8177eaf843ea30919b11f61710a2672e429f97905f128d3d943a8"}
DISABLED_TRANSPORT_OWNER = {"bytes":23873,"sha256":"5997408210df1ff181b3f6ca774ff5b73f605959d7fc35d4b8415d9378c6d451","git_blob":"21dee6520adb76713e5c9cf02ea8522fb38e0a85"}
ENABLED_TRANSPORT_OWNER = {"bytes":23872,"sha256":"0567407a21018e3cbaa7b105e83428dab3642359df5e3ab44664b73cb8ea74ef","git_blob":"9429e5dde8e903e4754b11d3cbf762a18ad9cc72"}
SOURCE_MAP = {"bytes": 933808, "git_blob": "11742e6fabe09e783180b2aea02b45e4c47c326a",
              "sha256": "8c96074c0874864f5e2d15998989aed2803495acdc813b14a9d244ed65910dae"}
PRODUCT_OWNER = {"bytes": 17601, "git_blob": "6f600ab75894859b9840c0311cc8891a67b6c53a",
                 "sha256": "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"}
PHASE_SECONDS = {"compile": 480, "owned": 120}
OUTER_LIMITS = {"compile_seconds": 480, "owned_seconds": 120, "cleanup_seconds": 3,
                "preflight_seconds": 60, "post_readback_seconds": 30,
                "query_seconds": 5, "query_cleanup_seconds": 3,
                "query_stream_bytes": 65536, "result_bytes": 4194304,
                "phase_stream_bytes": 16777216, "supervisor_stream_bytes": 1048576,
                "observed_file_bytes": 67108864, "aggregate_identity_bytes": 268435456,
                "workflow_minutes": 20}
INNER_LIMITS = {"cold_qualification_seconds": 180, "owner_build_seconds": 180,
                "compiler_child_seconds": 20, "target_qualification_seconds": 2,
                "cleanup_seconds": 3, "per_region_bytes": 1048576,
                "aggregate_region_bytes": 2097152, "loadable_image_bytes": 1048576,
                "compile_phase_admission_seconds": 420, "post_readback_seconds": 30}
ENV_KEYS = {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}
TOOLS = ("git", "ld", "readelf", "objdump", "cc")
PACKAGES = ("jsonschema", "attrs", "jsonschema-specifications", "referencing", "rpds-py")
METADATA_FILES = {"METADATA", "WHEEL", "RECORD"}
METHOD_BASENAME = "qualify_resource_v2_public_a6095.py"
OWNER_BASENAME = "hia_resource_v2_transport_owner_a6095.py"
COMPILE_SCHEMA = "hepta.audit.resource-v2-public-compile-result.v1"
COMPILE_STATUS = "PUBLIC_COMPILE_AND_LINK_PASS_TARGET_UNEXECUTED"
OWNED_SCHEMA = "hepta.audit.resource-v2-public-owned-result.v1"
OWNED_STATUS = "TWO_FIXED_INPUTS_COMPILED_UNDER_OWNED_RWW"

class Hold(RuntimeError):
    pass

class FileRefusal(Hold):
    def __init__(self, message, observation):
        super().__init__(message)
        self.observation = observation

def require(value, message):
    if not value:
        raise Hold(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def wire(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()

def signature(info):
    return tuple(getattr(info, "st_" + name) for name in
                 ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns"))

def valid_pin(value):
    return (type(value) is dict and set(value) == {"bytes", "sha256", "git_blob"}
            and type(value["bytes"]) is int and 0 <= value["bytes"] <= 268435456
            and type(value["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", value["sha256"]) is not None
            and type(value["git_blob"]) is str and re.fullmatch("[0-9a-f]{40}", value["git_blob"]) is not None)

def read_regular(path, maximum, expected=None, *, private=False):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical ordinary file required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        reasons = []
        if not stat.S_ISREG(before.st_mode): reasons.append("not_regular")
        if before.st_nlink != 1: reasons.append("not_single_link")
        if before.st_uid not in ((os.geteuid(),) if private else (0, os.geteuid())): reasons.append("unexpected_owner")
        if before.st_mode & 0o022: reasons.append("group_or_other_writable")
        if not 0 <= before.st_size <= maximum: reasons.append("extent_outside_bound")
        if reasons:
            raise FileRefusal("file custody or extent differs",
                {"path": str(path), "mode": before.st_mode, "nlink": before.st_nlink,
                 "uid": before.st_uid, "gid": before.st_gid, "bytes": before.st_size,
                 "maximum": maximum, "failed_conditions": reasons,
                 "identity_accepted": False, "file_body_read": False, "accepted_sha256": None})
        chunks, length = [], 0
        while True:
            part = os.read(fd, min(65536, maximum + 1 - length))
            if not part:
                break
            chunks.append(part); length += len(part)
            require(length <= maximum, "bounded file read exceeded")
        raw = b"".join(chunks)
        after = os.fstat(fd)
        require(signature(before) == signature(after) == signature(path.stat(follow_symlinks=False))
                and length == after.st_size and (expected is None or pin(raw) == expected),
                "same-FD identity or complete bytes changed")
        return raw, {"dev": after.st_dev, "ino": after.st_ino, "mode": after.st_mode,
                     "uid": after.st_uid, "gid": after.st_gid, "nlink": after.st_nlink,
                     "bytes": after.st_size, "mtime_ns": after.st_mtime_ns, "ctime_ns": after.st_ctime_ns}
    finally:
        os.close(fd)

def write_new(path, raw, maximum=4194304):
    require(type(raw) is bytes and len(raw) <= maximum, "evidence extent exceeds its fixed bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            require(count > 0, "short evidence write")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)

def save(path, value):
    return write_new(path, wire(value))

def check_time(deadline):
    if time.monotonic() >= deadline:
        raise Hold("fixed transport observation/publication deadline exceeded")

def finish(path, value, deadline):
    check_time(deadline)
    result = save(path, value)
    check_time(deadline)
    print(json.dumps({"schema": RESULT_SCHEMA, "status": value["status"],
                      "result": result, "all_input_equivalence_proved": False}, sort_keys=True), flush=True)
    check_time(deadline)
    return result

def private_directory(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical private directory required")
    info = path.stat(follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "private directory custody differs")
    return {"dev": info.st_dev, "ino": info.st_ino, "mode": info.st_mode,
            "uid": info.st_uid, "gid": info.st_gid}

def clean_environment():
    require(set(os.environ) == ENV_KEYS, "ambient tokens, HIA overrides or other environment keys are forbidden")
    environment = dict(os.environ)
    require(environment["PATH"] == "/usr/bin:/bin"
            and environment["LANG"] == environment["LC_ALL"] == "C.UTF-8"
            and environment["PYTHONDONTWRITEBYTECODE"] == "1", "fixed clean environment differs")
    for name in ("HOME", "TMPDIR"):
        private_directory(Path(environment[name]))
    return environment

def require_policy(policy, *, execution=True):
    require(type(policy) is dict and set(policy) == {
        "schema", "enabled", "source_commit", "source_tree", "source_map", "source_file_count",
        "source_bytes", "source_authority_files_including_contract", "controller_parent", "branch",
        "original_method", "method", "method_plan", "transport_owner", "product_owner",
        "outer_limits", "inner_limits", "approved_environment", "automatic_retry",
        "installed_qualification", "mcp_qualification", "all_input_equivalence_proved"},
        "closed qualification transport policy required")
    require(policy["schema"] == POLICY_SCHEMA and type(policy["enabled"]) is bool
            and policy["source_commit"] == SOURCE_COMMIT and policy["source_tree"] == SOURCE_TREE
            and policy["source_map"] == SOURCE_MAP and policy["source_file_count"] == 3377
            and type(policy["source_file_count"]) is int
            and policy["source_bytes"] == 91439731 and type(policy["source_bytes"]) is int
            and policy["source_authority_files_including_contract"] == 1179
            and type(policy["source_authority_files_including_contract"]) is int
            and policy["controller_parent"] == CONTROLLER_PARENT and policy["branch"] == BRANCH
            and policy["original_method"] == ORIGINAL_METHOD and policy["product_owner"] == PRODUCT_OWNER,
            "fixed source/controller/original-method identity differs")
    require(policy["outer_limits"] == OUTER_LIMITS and policy["inner_limits"] == INNER_LIMITS
            and all(type(value) is int for value in policy["outer_limits"].values())
            and all(type(value) is int for value in policy["inner_limits"].values()),
            "outer or original inner limits differ")
    require(all(policy[key] is False for key in ("automatic_retry", "installed_qualification",
            "mcp_qualification", "all_input_equivalence_proved")), "unsupported scope escalation")
    require(all(valid_pin(policy[key]) for key in ("method", "method_plan", "transport_owner", "source_map", "original_method", "product_owner")),
            "complete frozen method/plan/transport pins required")
    if execution:
        require(policy["enabled"] is True, "qualification transport is disabled")
        require(policy["method"] == METHOD_ENABLED_PIN and policy["transport_owner"] == ENABLED_TRANSPORT_OWNER,
                "only the reviewed method and outer-owner booleans may be activated")
        require_approved_environment(policy["approved_environment"])
    else:
        require(policy["approved_environment"] is None or type(policy["approved_environment"]) is dict,
                "disabled environment approval must be null or a complete later candidate")
    return policy

def require_approved_environment(approved):
    require(type(approved) is dict and set(approved) == {
        "schema", "environment_controller", "observation", "root_review", "original_run_id", "original_job_id",
        "python", "platform", "tools", "prerequisite_files", "packages",
        "observation_did_not_run_hia", "complete_runtime_tcb_hashed"},
        "explicit separately reviewed environment approval required")
    require(approved["schema"] == "hepta.audit.resource-v2-approved-environment.v1"
            and approved["environment_controller"] == ENVIRONMENT_CONTROLLER
            and valid_pin(approved["observation"]) and valid_pin(approved["root_review"])
            and all(type(approved[key]) is int and approved[key] > 0 for key in ("original_run_id", "original_job_id"))
            and approved["observation_did_not_run_hia"] is True
            and approved["complete_runtime_tcb_hashed"] is False, "environment approval provenance or scope differs")
    python = approved["python"]
    require(type(python) is dict and set(python) == {"version", "executable", "jsonschema_version"}
            and python["version"] == "3.14.10" and python["jsonschema_version"] == "4.26.0"
            and type(python["executable"]) is dict and set(python["executable"]) == {"bytes", "sha256"}
            and type(python["executable"]["bytes"]) is int and 0 < python["executable"]["bytes"] <= 67108864
            and re.fullmatch("[0-9a-f]{64}", python["executable"]["sha256"] or "") is not None,
            "preapproved actual hosted Python identity required")
    require(approved["platform"] == {"system": "linux", "machine": "x86_64", "byteorder": "little", "pointer_bits": 64}
            and type(approved["platform"]["pointer_bits"]) is int,
            "fixed Linux x86-64 platform required")
    require(type(approved["tools"]) is dict and set(approved["tools"]) == set(TOOLS),
            "all five actually observed host tools must be frozen")
    for name, row in approved["tools"].items():
        require(type(row) is dict and set(row) == {"requested_path", "canonical_path", "bytes", "sha256", "mode", "nlink"}
                and row["requested_path"] == "/usr/bin/" + name, "fixed tool role/path differs")
        require_observed_file_policy(row)
    require(type(approved["prerequisite_files"]) is dict
            and set(approved["prerequisite_files"]) == {"libc.so.6", "crt1.o", "stdio.h", "stdlib.h", "os-release"},
            "complete original prerequisite observation required")
    for row in approved["prerequisite_files"].values():
        require(type(row) is dict and set(row) == {"requested_path", "canonical_path", "bytes", "sha256", "mode", "nlink"},
                "closed prerequisite file record required")
        require_observed_file_policy(row)
    require(type(approved["packages"]) is dict and set(approved["packages"]) == set(PACKAGES),
            "all five observed dependency distributions required")
    for name, package in approved["packages"].items():
        require(type(package) is dict and set(package) == {"version", "metadata"}
                and type(package["version"]) is str and package["version"]
                and type(package["metadata"]) is dict and set(package["metadata"]) == METADATA_FILES,
                "closed package version/metadata triplet required")
        require(name != "jsonschema" or package["version"] == "4.26.0", "fixed jsonschema version differs")
        for row in package["metadata"].values():
            require(type(row) is dict and set(row) == {"bytes", "sha256"}
                    and type(row["bytes"]) is int and 0 < row["bytes"] <= 1048576
                    and re.fullmatch("[0-9a-f]{64}", row["sha256"] or "") is not None,
                    "preapproved package metadata digest required")
    return approved

def require_observed_file_policy(row):
    require(all(type(row[key]) is str and Path(row[key]).is_absolute()
                and str(Path(row[key])) == row[key] and ".." not in Path(row[key]).parts
                for key in ("requested_path", "canonical_path"))
            and type(row["bytes"]) is int and 0 <= row["bytes"] <= 67108864
            and type(row["mode"]) is int and 0 <= row["mode"] <= 0o7777 and not row["mode"] & 0o022
            and type(row["nlink"]) is int and row["nlink"] == 1
            and re.fullmatch("[0-9a-f]{64}", row["sha256"] or "") is not None,
            "approved ordinary file policy differs")

def observed_file(row):
    requested = Path(row["requested_path"])
    named = requested.lstat()
    canonical = requested.resolve(strict=True)
    require(str(canonical) == row["canonical_path"], "approved canonical tool/prerequisite path differs")
    raw, identity = read_regular(canonical, row["bytes"])
    require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"]
            and stat.S_IMODE(identity["mode"]) == row["mode"] and identity["nlink"] == row["nlink"]
            and signature(requested.lstat()) == signature(named)
            and requested.resolve(strict=True) == canonical, "approved file bytes or named binding differ")
    return {"requested_path": str(requested), "canonical_path": str(canonical),
            "pin": pin(raw), "identity": identity, "requested_identity": list(signature(named))}

def environment_identity(approved, progress=None):
    require_approved_environment(approved)
    result = {"python": None, "tools": {}, "prerequisite_files": {}, "packages": {}}
    if progress is not None:
        progress.update(result)
        result = progress
    result["observing_file"] = "python"
    require(sys.implementation.name == "cpython" and platform.python_version() == "3.14.10"
            and sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64")
            and sys.byteorder == "little" and sys.maxsize == (1 << 63) - 1
            and sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "actual interpreter/platform differs from the reviewed hosted environment")
    executable = Path(sys.executable).resolve(strict=True)
    raw, identity = read_regular(executable, 16 << 20)
    require({"bytes": len(raw), "sha256": sha256(raw).hexdigest()} == approved["python"]["executable"],
            "actual interpreter is not the preapproved body")
    result["python"] = {"version": platform.python_version(), "pin": pin(raw), "identity": identity,
                        "canonical_path": str(executable)}
    total = len(raw)
    for name, row in approved["tools"].items():
        result["observing_file"] = name
        require(shutil.which(name, path="/usr/bin:/bin") == row["requested_path"], "tool selection differs")
        result["tools"][name] = observed_file(row); total += row["bytes"]
    for name, row in approved["prerequisite_files"].items():
        result["observing_file"] = name
        result["prerequisite_files"][name] = observed_file(row); total += row["bytes"]
    for name in PACKAGES:
        result["observing_file"] = name
        package = approved["packages"][name]
        dist = metadata.distribution(name)
        require(dist.version == package["version"], "actual dependency version differs")
        files = list(dist.files or ())
        require(len(files) <= 4096, "distribution metadata inventory exceeds its bound")
        selected = {}
        for relative in files:
            if relative.name not in METADATA_FILES or not any(x.endswith(".dist-info") for x in relative.parts):
                continue
            require(relative.name not in selected, "ambiguous distribution metadata")
            expected = package["metadata"][relative.name]
            path = Path(dist.locate_file(relative)).absolute()
            raw, identity = read_regular(path, 1048576)
            require({"bytes": len(raw), "sha256": sha256(raw).hexdigest()} == expected,
                    "actual dependency metadata differs from separately approved bytes")
            selected[relative.name] = {"pin": pin(raw), "identity": identity, "path": str(path)}
            total += len(raw)
        require(set(selected) == METADATA_FILES, "complete actual metadata triplet required")
        result["packages"][name] = {"version": dist.version, "metadata": selected}
    require(total <= OUTER_LIMITS["aggregate_identity_bytes"], "aggregate tool identity observation exceeds its bound")
    del result["observing_file"]
    result["observed_file_bytes"] = total
    result["complete_runtime_tcb_hashed"] = False
    return result

def query_limits():
    import resource
    resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def observe_git_query(process, deadline):
    """Keep the child waitable until its original process group is terminated.

    The final signal-zero check is only a conservative current numeric-group
    absence observation. It is never permission to signal a possibly reused
    group, nor an ECHILD proof for arbitrary descendants.
    """
    record = {"schema": "hepta.audit.fixed-git-query-lifecycle.v1",
              "timed_out": False, "exit_observed_before_deadline": False,
              "leader_waitable_at_group_signal": False, "group_termination_attempted": False,
              "group_signal_sent": False, "leader_reaped": False,
              "numeric_group_absent_after_reap": False, "cleanup_confirmed": False,
              "cleanup_late": False, "errors": []}
    held_for_signal = False
    try:
        require(process.returncode is None, "query leader was already reaped")
        require(sys.platform == "linux" and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
                and all(hasattr(os, name) for name in
                        ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT")),
                "fixed query requires Linux non-reaping waitid and default SIGCHLD")
        while True:
            info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            require(info is None or info.si_pid == process.pid, "query wait names another child")
            now = time.monotonic()
            if now >= deadline:
                record["timed_out"] = True
                break
            if info is not None:
                record["exit_observed_before_deadline"] = True
                break
            time.sleep(min(0.01, deadline-now))
    except BaseException as error:
        record["errors"].append(type(error).__name__ + ": " + str(error)[:256])
    finally:
        cleanup_started = time.monotonic()
        cleanup_deadline = cleanup_started + OUTER_LIMITS["query_cleanup_seconds"]
        try:
            # A WNOWAIT observation still owns this child. Do not use poll(),
            # wait() or a previously saved numeric PGID before the group signal.
            require(process.returncode is None, "query leader identity was released before cleanup")
            info = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            require(info is None or info.si_pid == process.pid, "cleanup wait names another child")
            require(os.getpgid(process.pid) == process.pid and os.getsid(process.pid) == process.pid,
                    "query is no longer the exact new-session group leader")
            require(time.monotonic() < cleanup_deadline, "query cleanup admission was late")
            held_for_signal = True
            record["leader_waitable_at_group_signal"] = True
            record["group_termination_attempted"] = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
                record["group_signal_sent"] = True
            except ProcessLookupError:
                # No group exists at this instant while the leader remains
                # waitable. Still reap that exact child and check the receipt.
                pass
        except BaseException as error:
            record["errors"].append(type(error).__name__ + ": " + str(error)[:256])
        if held_for_signal:
            try:
                remaining = cleanup_deadline-time.monotonic()
                require(remaining > 0, "query cleanup elapsed before leader reap")
                process.wait(timeout=remaining)
                record["leader_reaped"] = process.returncode is not None
                # This is non-mutating. If the number has already been reused,
                # the query is conservatively unconfirmed, with no second kill.
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    record["numeric_group_absent_after_reap"] = True
            except BaseException as error:
                record["errors"].append(type(error).__name__ + ": " + str(error)[:256])
        record["cleanup_elapsed_seconds"] = time.monotonic()-cleanup_started
        record["cleanup_late"] = time.monotonic() >= cleanup_deadline
        record["cleanup_confirmed"] = (
            held_for_signal and record["leader_reaped"]
            and record["numeric_group_absent_after_reap"]
            and not record["cleanup_late"] and not record["errors"])
    return record

def git_queries(git, controller, source, controller_commit, folder, environment, deadline, *, after=False):
    suffix = "-after" if after else ""
    queries = {
        "controller-head": (controller, ["rev-parse", "HEAD"]),
        "controller-parent": (controller, ["rev-list", "--parents", "-n", "1", "HEAD"]),
        "product-head": (source, ["rev-parse", "HEAD"]),
        "product-tree": (source, ["rev-parse", "HEAD^{tree}"]),
        "product-clean": (source, ["status", "--porcelain=v1", "--untracked-files=all"]),
    }
    outputs, records = {}, {}
    for name, (directory, argv) in queries.items():
        check_time(deadline)
        label = name + suffix
        stdout_path, stderr_path = folder / (label + ".stdout"), folder / (label + ".stderr")
        write_new(stdout_path, b""); write_new(stderr_path, b"")
        command = [str(git), "--no-optional-locks", "--no-pager", "-c", "core.fsmonitor=false",
                   "-C", str(directory), *argv]
        require(sys.platform == "linux" and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
                and all(hasattr(os, name) for name in
                        ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT")),
                "fixed Git queries require non-reaping waitid before process launch")
        started = time.monotonic()
        with stdout_path.open("ab", buffering=0) as out, stderr_path.open("ab", buffering=0) as err:
            process = subprocess.Popen(command, env=environment, cwd=folder, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, close_fds=True, start_new_session=True, preexec_fn=query_limits)
            lifecycle = observe_git_query(
                process, min(deadline, started+OUTER_LIMITS["query_seconds"]))
        timed_out = lifecycle["timed_out"]
        cleanup_confirmed = lifecycle["cleanup_confirmed"]
        stdout, _ = read_regular(stdout_path, OUTER_LIMITS["query_stream_bytes"], private=True)
        stderr, _ = read_regular(stderr_path, OUTER_LIMITS["query_stream_bytes"], private=True)
        elapsed = time.monotonic()-started
        record = {"argv": command, "returncode": process.returncode, "timed_out": timed_out,
                  "elapsed_seconds": elapsed, "process_group_absent": lifecycle["numeric_group_absent_after_reap"],
                  "lifecycle": lifecycle,
                  "cleanup_scope": "fixed read-only Git query; not an HIA ECHILD owner receipt",
                  "stdout": pin(stdout), "stderr": pin(stderr)}
        save(folder / (label + ".json"), record)
        records[label] = record; outputs[name] = stdout
        require(process.returncode == 0 and lifecycle["exit_observed_before_deadline"]
                and not timed_out and cleanup_confirmed and not stderr
                and elapsed < OUTER_LIMITS["query_seconds"] + OUTER_LIMITS["query_cleanup_seconds"],
                "fixed read-only Git query did not complete cleanly")
        check_time(deadline)
    require(outputs["controller-head"] == (controller_commit+"\n").encode()
            and outputs["controller-parent"] == (controller_commit+" "+CONTROLLER_PARENT+"\n").encode()
            and outputs["product-head"] == (SOURCE_COMMIT+"\n").encode()
            and outputs["product-tree"] == (SOURCE_TREE+"\n").encode()
            and outputs["product-clean"] == b"", "actual controller/source HEAD, parent, tree or cleanliness differs")
    return records

def accept_owner(report, phase):
    seconds = PHASE_SECONDS.get(phase)
    require(seconds is not None and type(report) is dict
            and report.get("schema") == OWNER_SCHEMA and report.get("phase") == phase
            and report.get("status") == "TRANSPORT_PROCESS_COMPLETED"
            and type(report.get("transport_seconds")) is int and report["transport_seconds"] == seconds
            and type(report.get("cleanup_seconds")) is int and report["cleanup_seconds"] == 3
            and report.get("subreaper_enabled") is True and report.get("transport_started") is True
            and type(report.get("returncode")) is int and report["returncode"] == 0
            and type(report.get("supervisor_returncode")) is int and report["supervisor_returncode"] == 0
            and report.get("exit_observed_before_deadline") is True
            and report.get("timed_out") is False and report.get("interrupted_signals") == []
            and report.get("event_overflow") is False and "owner_error" not in report
            and report.get("client_interrupted") is False and report.get("client_completion_late") is False
            and type(report.get("client_elapsed_ns")) is int
            and 0 <= report["client_elapsed_ns"] < (seconds + 3 + 2) * 1000000000,
            "outer owner did not report timely final success")
    cleanup = report.get("cleanup")
    require(type(cleanup) is dict and cleanup.get("attempted") is True
            and cleanup.get("complete") is True and cleanup.get("observed_echild") is True
            and cleanup.get("leader_reaped") is True and cleanup.get("deadline_exceeded") is False
            and cleanup.get("errors") == [] and cleanup.get("remaining_direct_children") == []
            and type(cleanup.get("elapsed_ns")) is int and 0 <= cleanup["elapsed_ns"] < 3000000000,
            "outer owner has no complete bounded ECHILD cleanup")
    return report

def same_task(expected, actual):
    require(type(expected) is dict and expected == actual
            and set(expected) == {"dev", "ino", "mode", "uid", "gid"}
            and all(type(value) is int for value in expected.values())
            and all(type(value) is int for value in actual.values())
            and stat.S_ISDIR(expected["mode"]) and stat.S_IMODE(expected["mode"]) == 0o700,
            "compile and owned phases are not the same private task inode")

def validate_compile_result(raw, expected, owner, *, failure_present):
    accept_owner(owner, "compile")
    require(failure_present is False, "compile failure record forbids owned execution even if a result exists")
    require(type(raw) is bytes and len(raw) <= 4194304, "complete bounded compile result required")
    value = json.loads(raw)
    require(type(value) is dict and value.get("schema") == COMPILE_SCHEMA
            and value.get("status") == COMPILE_STATUS
            and value.get("product_commit") == SOURCE_COMMIT and value.get("product_tree") == SOURCE_TREE
            and valid_pin(value.get("method")) and valid_pin(value.get("plan")) and valid_pin(value.get("source_map"))
            and value.get("method") == expected["method"] and value.get("plan") == expected["plan"]
            and value.get("source_map") == SOURCE_MAP
            and value.get("source_manifest") == expected["source_manifest"]
            and value.get("target_executed") is False and value.get("owned_qualification") == "PENDING"
            and value.get("all_input_equivalence_proved") is False
            and valid_pin(value.get("build_child")), "compile result identity or scope differs")
    child = value.get("child_result")
    require(type(child) is dict and child.get("schema") == "hepta.audit.resource-v2-public-build-child.v1"
            and child.get("status") == "PUBLIC_V2_LINKED_UNEXECUTED"
            and child.get("product_commit") == SOURCE_COMMIT and child.get("product_tree") == SOURCE_TREE
            and child.get("source_manifest") == expected["source_manifest"]
            and child.get("actual_public_entries") ==
                {"graph": 1, "module_frontend": 1, "module_object": 1, "resource_linker": 1}
            and all(type(value) is int for value in child["actual_public_entries"].values())
            and all(child.get(key) is False for key in
                    ("target_executed", "full_f0_native_execution_pass", "installed_pass", "mcp_pass")),
            "public builder child identity/counts/unexecuted scope differs")
    return value, pin(raw)

def validate_owned_result(raw, expected, owner, *, failure_present):
    accept_owner(owner, "owned")
    require(failure_present is False, "owned failure record forbids success")
    require(type(raw) is bytes and len(raw) <= 4194304, "complete bounded owned result required")
    value = json.loads(raw)
    require(type(value) is dict and value.get("schema") == OWNED_SCHEMA
            and value.get("status") == OWNED_STATUS
            and value.get("product_commit") == SOURCE_COMMIT and value.get("product_tree") == SOURCE_TREE
            and valid_pin(value.get("method")) and valid_pin(value.get("plan")) and valid_pin(value.get("source_map"))
            and value.get("method") == expected["method"] and value.get("plan") == expected["plan"]
            and value.get("source_map") == SOURCE_MAP
            and all(value.get(key) is False for key in
                    ("full_input_replaced_by_small_input", "all_input_equivalence_proved",
                     "three_generation_v2_bootstrap", "installed_pass", "mcp_pass", "absolute_safety")),
            "owned result source or finite qualification scope differs")
    state = value.get("state", {})
    cases = state.get("cases")
    require(type(cases) is list and [row.get("case") for row in cases] == ["small-bytesum", "full-selfhost"]
            and all(row.get("target_outcome") == "FINITE_INPUT_COMPILATION_PASS" for row in cases)
            and type(state.get("native_entry_count")) is int and state["native_entry_count"] == 2
            and state.get("compile_result") == expected["compile_result"]
            and state.get("automatic_retry") is False,
            "both original distinct inputs must have complete successful observations")
    return value, pin(raw)

def failure_status(value):
    if (type(value) is dict and value.get("schema") == "hepta.audit.resource-v2-public-failure.v1"
            and value.get("status") == "HOLD" and value.get("native_qualification") is False
            and value.get("automatic_retry") is False):
        cases = value.get("completed", {}).get("cases")
        if type(cases) is list and any(type(row) is dict and row.get("target_outcome") == "CAPACITY_HOLD"
                                     for row in cases):
            return "CAPACITY_HOLD"
    return "FAILED_OR_UNCONFIRMED"

def exact_command(phase, args, plan_sha, compile_sha=None):
    require(phase in PHASE_SECONDS and (phase == "owned") == (compile_sha is not None),
            "closed phase command requires its exact predecessor result")
    result = [sys.executable, "-I", "-B", str(args.method), "--phase", phase,
              "--source", str(args.source), "--task", str(args.task_root / "product-task"),
              "--plan", str(args.method_plan), "--plan-sha256", plan_sha,
              "--source-map", str(args.source_map)]
    if phase == "owned":
        require(re.fullmatch("[0-9a-f]{64}", compile_sha or "") is not None, "complete compile result digest required")
        result.extend(["--compile-result-sha256", compile_sha])
    return result

def load_reviewed_python(path, expected, module_name):
    raw, _ = read_regular(path, 1048576, expected)
    spec = importlib.util.spec_from_file_location(module_name, str(path))
    require(spec is not None and spec.loader is not None, "reviewed Python source has no loader")
    module = importlib.util.module_from_spec(spec)
    # Executing these pinned Python definitions is not native image loading.
    # The original method main and the transport owner main are not called here.
    spec.loader.exec_module(module)
    require(read_regular(path, 1048576, expected)[0] == raw, "reviewed Python source changed while loading definitions")
    return module

def source_authority(source, source_inventory):
    name = "docs/HIA_SELFHOST_CORE_SUPPORT.json"
    raw, _ = read_regular(source / name, 1048576, source_inventory[name])
    support = json.loads(raw)
    sources = dict(support["source_identity"]["files"])
    require(name not in sources, "source support cannot contain its own recursive hash")
    sources[name] = sha256(raw).hexdigest()
    require(len(sources) == 1179 and all(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
                                       for value in sources.values())
            and all(source_inventory[path]["sha256"] == value for path, value in sources.items())
            and sources["tools/hia_selfhost_process_owner.py"] == PRODUCT_OWNER["sha256"],
            "complete registered source authority differs from full bound source")
    return sources

def read_phase_originals(folder, phase, owner_module, returned, command, environment, owner_pin, method_pin):
    records = {}
    for suffix, maximum in ((".stdout", 16777216), (".stderr", 16777216),
                            (".owner.json", 4194304), (".owner.json.request.json", 262144),
                            (".owner.json.stdout.log", 1048576), (".owner.json.stderr.log", 1048576)):
        raw, _ = read_regular(folder / (phase + suffix), maximum, private=True)
        records[suffix] = {"pin": pin(raw), "raw": raw}
    request_raw = records[".owner.json.request.json"]["raw"]
    receipt_raw = records[".owner.json"]["raw"]
    request, receipt = json.loads(request_raw), json.loads(receipt_raw)
    owner_module.validate_request(request, owner_pin["sha256"], execution=False)
    require(request["command"] == command and request["env"] == environment
            and request["cwd"] == str(folder) and request["parent_pid"] == os.getpid()
            and request["method_sha256"] == method_pin["sha256"],
            "original phase request differs from the reviewed same-process command")
    require(receipt.get("schema") == OWNER_SCHEMA and receipt.get("phase") == phase
            and receipt.get("request_sha256") == pin(request_raw)["sha256"]
            and receipt.get("implementation_sha256") == owner_pin["sha256"]
            and receipt.get("parent_pid") == os.getpid()
            and receipt.get("scope") == "fixed-method outer lifecycle only"
            and receipt.get("original_product_owner_unchanged") == PRODUCT_OWNER["git_blob"]
            and returned.get("receipt_sha256") == pin(receipt_raw)["sha256"]
            and returned.get("supervisor_pid") == receipt.get("supervisor_pid")
            and all(returned.get(key) == value for key, value in receipt.items() if key != "status"),
            "original owner request/receipt/return identity join differs")
    if returned.get("status") == "TRANSPORT_PROCESS_COMPLETED":
        require(receipt.get("status") == "TRANSPORT_PROCESS_COMPLETED", "raw owner receipt was not successful")
    return {suffix: item["pin"] for suffix, item in records.items()}

def read_failure(task, phase):
    path = task / (phase + "-failure.json")
    if not path.exists():
        return None
    raw, _ = read_regular(path, 4194304, private=True)
    return {"pin": pin(raw), "record": json.loads(raw)}

def validate_method_plan(plan, policy):
    require(type(plan) is dict and plan.get("execution_enabled") is True
            and plan.get("method") == policy["method"]
            and plan.get("product_commit") == SOURCE_COMMIT and plan.get("product_tree") == SOURCE_TREE
            and plan.get("source_map") == SOURCE_MAP and plan.get("bounds") == INNER_LIMITS
            and all(type(value) is int for value in plan["bounds"].values()),
            "method plan is not the reviewed source/budget activation")
    approved_python = policy["approved_environment"]["python"]
    require(plan["python"]["version"] == approved_python["version"]
            and plan["python"]["jsonschema_version"] == approved_python["jsonschema_version"]
            and plan["python"]["executable"] == approved_python["executable"]
            and type(plan["python"]["executable"]["bytes"]) is int,
            "method must consume separately frozen hosted Python, not old 3.14.4 or self-observed hashes")
    return plan

def read_compile_gate(task, expected, returned):
    raw, _ = read_regular(task / "compile-result.json", 4194304, private=True)
    compilation, complete_pin = validate_compile_result(raw, expected, returned,
        failure_present=os.path.lexists(task / "compile-failure.json"))
    child_raw, _ = read_regular(task / "build-child-result.json", 4194304,
                               compilation["build_child"], private=True)
    require(json.loads(child_raw) == compilation["child_result"], "complete original child result differs")
    return compilation, complete_pin

def prepare(args, policy, policy_raw):
    require_policy(policy)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "isolated source-bound interpreter required")
    require(re.fullmatch("[0-9a-f]{40}", args.controller_commit or "") is not None
            and re.fullmatch("[1-9][0-9]*", args.run_id or "") is not None
            and args.run_attempt == 1 and args.ref == BRANCH, "fixed original workflow context required")
    implementation = Path(__file__).resolve(strict=True)
    transport_raw, _ = read_regular(implementation, 1048576)
    require(re.fullmatch("[0-9a-f]{64}", args.transport_sha256 or "") is not None
            and pin(transport_raw)["sha256"] == args.transport_sha256, "transport source differs from workflow pin")
    controller = implementation.parents[2]
    require(args.source.is_absolute() and args.source.resolve(strict=True) == args.source
            and args.source.is_dir() and args.source != controller, "separate canonical product checkout required")
    require(args.task_root.is_absolute() and not args.task_root.exists()
            and args.task_root.parent.resolve(strict=True) == args.task_root.parent,
            "a new task directory is required; no resume or retry")
    private_directory(args.task_root.parent)
    require(controller not in args.task_root.parents and args.source not in args.task_root.parents
            and args.task_root != controller and args.task_root != args.source, "task evidence must stay outside both checkouts")
    environment = clean_environment()
    for name in ("HOME", "TMPDIR"):
        path = Path(environment[name])
        require(args.source != path and controller != path
                and args.source not in path.parents and controller not in path.parents,
                "private HOME/TMPDIR must be outside both checkouts")
    require(args.method.name == METHOD_BASENAME and args.transport_owner.name == OWNER_BASENAME,
            "fixed reviewed method/transport owner filenames required")
    files = {"policy": (args.policy, pin(policy_raw)),
             "method": (args.method, policy["method"]),
             "method-plan": (args.method_plan, policy["method_plan"]),
             "source-map": (args.source_map, SOURCE_MAP),
             "transport-owner": (args.transport_owner, policy["transport_owner"]),
             "transport": (implementation, pin(transport_raw))}
    originals = {}
    for name, (path, expected) in files.items():
        require(path != args.source and args.source not in path.parents,
                "controller and inputs must remain outside product source")
        originals[name] = read_regular(path, 2097152, expected)[0]
    normalized = originals["method"].replace(b"EXECUTION_ENABLED = True\n", b"EXECUTION_ENABLED = False\n")
    require(originals["method"].count(b"EXECUTION_ENABLED = True\n") == 1 and pin(normalized) == ORIGINAL_METHOD,
            "method body or original guards differ beyond the reviewed activation boolean")
    plan = json.loads(originals["method-plan"])
    validate_method_plan(plan, policy)
    return controller, environment, plan, files, originals

def observe_after(args, policy, method, files, source_before, environment_before, controller, environment):
    deadline = time.monotonic() + OUTER_LIMITS["post_readback_seconds"]
    state = {"source_equal": False, "environment_equal": False, "controller_inputs_equal": False}
    try:
        source_after = method.source_binding(args.source, json.loads(read_regular(
            args.method_plan, 1048576, policy["method_plan"])[0]), args.source_map)
        state["source_after"] = save(args.task_root / "source-after.json", source_after)
        require(source_after == source_before, "complete product source changed")
        state["source_equal"] = True
        check_time(deadline)
        state["environment_after_partial"] = {}
        environment_after = environment_identity(policy["approved_environment"], state["environment_after_partial"])
        state["environment_after"] = save(args.task_root / "environment-after.json", environment_after)
        require(environment_after == environment_before, "reviewed tools/interpreter/dependency identities changed")
        state["environment_equal"] = True
        for path, expected in files.values():
            read_regular(path, 2097152, expected)
        state["controller_inputs_equal"] = True
        state["git"] = git_queries(Path(policy["approved_environment"]["tools"]["git"]["requested_path"]),
            controller, args.source, args.controller_commit, args.task_root / "queries",
            environment, deadline, after=True)
        check_time(deadline)
        return state, deadline
    except BaseException as exc:
        state["error"] = {"type": type(exc).__name__, "message": str(exc), "observed_refusal": getattr(exc, "observation", None)}
        save(args.task_root / "post-readback-failure.json", state)
        raise

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("policy", "source", "task-root", "method", "method-plan", "source-map", "transport-owner"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("policy-sha256", "transport-sha256", "controller-commit", "run-id", "ref"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    args = parser.parse_args(argv)
    policy_raw, _ = read_regular(args.policy, 1048576)
    require(re.fullmatch("[0-9a-f]{64}", args.policy_sha256 or "") is not None
            and sha256(policy_raw).hexdigest() == args.policy_sha256, "policy differs from the reviewed workflow")
    policy = json.loads(policy_raw)
    require_policy(policy)
    started = time.monotonic()
    preflight_deadline = started + OUTER_LIMITS["preflight_seconds"]
    state = {"compile": {"status": "NOT_RUN"}, "owned": {"status": "NOT_RUN"},
             "automatic_retry": False, "qualification_accepted": False,
             "context": {"controller_commit": args.controller_commit, "run_id": args.run_id,
                         "run_attempt": args.run_attempt, "ref": args.ref},
             "context_arguments_are_not_original_actions_api_proof": True}
    phase, created, post_attempted = "preflight", False, False
    method = owner_module = None
    source_before = environment_before = None
    files = {}
    try:
        controller, environment, plan, files, originals = prepare(args, policy, policy_raw)
        args.task_root.mkdir(mode=0o700)
        created = True
        task_root_identity = private_directory(args.task_root)
        for name in ("inputs", "transport", "queries"):
            (args.task_root / name).mkdir(mode=0o700)
        for name, raw in originals.items():
            write_new(args.task_root / "inputs" / (name + ".original"), raw)
        state["inputs"] = {name: pin(raw) for name, raw in originals.items()}
        state["task_root_identity"] = task_root_identity
        state["environment_before_partial"] = {}
        environment_before = environment_identity(policy["approved_environment"], state["environment_before_partial"])
        state["environment_before"] = save(args.task_root / "environment-before.json", environment_before)
        method = load_reviewed_python(args.method, policy["method"], "reviewed_public_resource_v2_method")
        method.require_plan(plan, execution=True)
        method.runtime_identity(plan)
        source_before = method.source_binding(args.source, plan, args.source_map)
        sources = source_authority(args.source, source_before)
        state["source_before"] = save(args.task_root / "source-before.json", source_before)
        state["source_authority"] = save(args.task_root / "source-authority.json", sources)
        read_regular(args.source / "tools/hia_selfhost_process_owner.py", 1048576, PRODUCT_OWNER)
        state["git_before"] = git_queries(Path(policy["approved_environment"]["tools"]["git"]["requested_path"]),
            controller, args.source, args.controller_commit, args.task_root / "queries", environment, preflight_deadline)
        owner_module = load_reviewed_python(args.transport_owner, policy["transport_owner"], "reviewed_resource_v2_transport_owner")
        require(owner_module.TRANSPORT_ENABLED is True and owner_module.SCHEMA == OWNER_SCHEMA
                and owner_module.PHASE_SECONDS == PHASE_SECONDS and owner_module.CLEANUP_SECONDS == 3
                and owner_module.ORIGINAL_OWNER_BLOB == PRODUCT_OWNER["git_blob"],
                "new transport owner schema/phase limits or original owner provenance differ")
        check_time(preflight_deadline)
        expected = {"method": policy["method"], "plan": policy["method_plan"], "source_manifest": sources}
        product_task = args.task_root / "product-task"

        phase = "compile"
        folder = args.task_root / "transport" / phase
        folder.mkdir(mode=0o700)
        command = exact_command(phase, args, policy["method_plan"]["sha256"])
        state[phase] = {"status": "REQUESTED", "argv": command, "native_target_phase": "NOT_RUN"}
        returned = owner_module.run_transport_owned(phase, command, cwd=folder, env=environment,
                                                    method_sha256=policy["method"]["sha256"])
        gate_deadline = time.monotonic() + OUTER_LIMITS["post_readback_seconds"]
        state[phase]["owner_return"] = save(folder / "owner-return.json", returned)
        state[phase]["report"] = returned
        state[phase]["originals"] = read_phase_originals(folder, phase, owner_module, returned,
            command, environment, policy["transport_owner"], policy["method"])
        state[phase]["method_failure"] = read_failure(product_task, phase)
        accept_owner(returned, phase)
        compilation, compile_pin = read_compile_gate(product_task, expected, returned)
        task_identity = private_directory(product_task)
        same_task(task_root_identity, private_directory(args.task_root))
        state[phase].update(status="FINAL_COMPILE_ACCEPTED_TARGET_UNEXECUTED", result=compile_pin,
                            task_identity=task_identity)
        check_time(gate_deadline)
        save(args.task_root / "compile-gate.json", {
            "schema": "hepta.audit.resource-v2-compile-to-owned-gate.v1",
            "compile_result": compile_pin, "method": policy["method"], "plan": policy["method_plan"],
            "source_commit": SOURCE_COMMIT, "source_tree": SOURCE_TREE, "source_map": SOURCE_MAP,
            "transport_owner_return": state[phase]["owner_return"], "task_identity": task_identity,
            "compile_final_returncode": 0, "cleanup_echild": True, "compile_failure_absent": True,
            "same_job_conditional_authorization": True, "target_started": False})
        check_time(gate_deadline)
        same_task(task_identity, private_directory(product_task))
        read_regular(product_task / "compile-result.json", 4194304, compile_pin, private=True)
        require(not os.path.lexists(product_task / "compile-failure.json")
                and not os.path.lexists(product_task / "owned-start.json"),
                "failed or previously attempted method cannot enter owned execution")
        check_time(gate_deadline)

        phase = "owned"
        folder = args.task_root / "transport" / phase
        folder.mkdir(mode=0o700)
        command = exact_command(phase, args, policy["method_plan"]["sha256"], compile_pin["sha256"])
        state[phase] = {"status": "REQUESTED", "argv": command, "compile_result": compile_pin}
        returned = owner_module.run_transport_owned(phase, command, cwd=folder, env=environment,
                                                    method_sha256=policy["method"]["sha256"])
        state[phase]["owner_return"] = save(folder / "owner-return.json", returned)
        state[phase]["report"] = returned
        state[phase]["originals"] = read_phase_originals(folder, phase, owner_module, returned,
            command, environment, policy["transport_owner"], policy["method"])
        state[phase]["method_failure"] = read_failure(product_task, phase)
        accept_owner(returned, phase)
        same_task(task_identity, private_directory(product_task))
        expected["compile_result"] = compile_pin
        owned_raw, _ = read_regular(product_task / "owned-result.json", 4194304, private=True)
        owned, owned_pin = validate_owned_result(owned_raw, expected, returned,
            failure_present=os.path.lexists(product_task / "owned-failure.json"))
        state[phase].update(status="FINAL_TWO_FIXED_INPUTS_ACCEPTED", result=owned_pin)
        phase = "post-readback"
        post_attempted = True
        state["post_readback"], deadline = observe_after(args, policy, method, files, source_before,
                                                        environment_before, controller, environment)
        same_task(task_root_identity, private_directory(args.task_root))
        same_task(task_identity, private_directory(product_task))
        state["qualification_accepted"] = True
        state["elapsed_seconds_before_publication"] = time.monotonic() - started
        result = {"schema": RESULT_SCHEMA, "status": "FINITE_PUBLIC_V2_METHOD_COMPLETED",
                  "state": state, "product_commit": SOURCE_COMMIT, "product_tree": SOURCE_TREE,
                  "method": policy["method"], "plan": policy["method_plan"], "source_map": SOURCE_MAP,
                  "policy": pin(policy_raw), "original_inner_limits": INNER_LIMITS,
                  "outer_transport_limits": OUTER_LIMITS,
                  "installed_qualification": False, "mcp_qualification": False,
                  "three_generation_v2_bootstrap": False, "all_input_equivalence_proved": False,
                  "absolute_safety": False, "automatic_retry": False}
        finish(args.task_root / "transport-result.json", result, deadline)
        return 0
    except BaseException as exc:
        state["qualification_accepted"] = False
        if created:
            if not post_attempted and source_before is not None and environment_before is not None:
                post_attempted = True
                try:
                    state["post_readback"], _ = observe_after(args, policy, method, files, source_before,
                        environment_before, controller, environment)
                except BaseException as after:
                    state["post_readback_error"] = {"type": type(after).__name__, "message": str(after)}
            method_failure = state.get("owned", {}).get("method_failure")
            reported = failure_status(method_failure["record"]) if method_failure else None
            failure = {"schema": RESULT_SCHEMA, "status": "FAILED_OR_UNCONFIRMED",
                       "method_reported_status": reported, "phase": phase,
                       "exception_type": type(exc).__name__, "message": str(exc), "state": state,
                       "observed_refusal": getattr(exc, "observation", None),
                       "qualification_accepted": False, "product_commit": SOURCE_COMMIT,
                       "product_tree": SOURCE_TREE, "policy": pin(policy_raw),
                       "original_inner_limits": INNER_LIMITS, "outer_transport_limits": OUTER_LIMITS,
                       "already_written_records_retained": True, "automatic_retry": False,
                       "all_input_equivalence_proved": False, "installed_qualification": False,
                       "mcp_qualification": False}
            save(args.task_root / "transport-failure.json", failure)
        raise

if __name__ == "__main__":
    raise SystemExit(main())
