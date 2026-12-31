#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Hosted-Linux qualification of the original Worker custody route.

Reuses only the existing same-UID systemd user manager. The fixed development
compiler and policies are rebuilt from source. Business programs and controller
authority are explicit fixtures; a pass does not qualify the full HIA Worker.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import failure_evidence
import source_profiles

HEPTA_COMMIT = source_profiles.selected()["core"]
COMPILER_SOURCE = source_profiles.selected()["compiler_source_sha256"]
COMPILER_IMAGE = source_profiles.selected()["compiler_image_sha256"]
LEDGER_SOURCE = "699fc626434ab5420a938e6565a05e8c71f2add1697e2c970908b331b48eb46d"
LEDGER_IMAGE = "b8c912b75456ed0858f71c770cca7b4f1355d7f5236c7175080552602290d1c3"
TERMINAL_SOURCE = "a39f539add17763fe3be21beab2402c70929ba93e47eeeaf9ccd07fe99960f08"
TERMINAL_IMAGE = "65e07083bb99c4466ba8e939f1467345e1d8e66a54749ee6799d0c7be35fda8d"
CASES = ("failed", "cancelled", "timed_out", "live_descendant",
         "incomplete_cleanup", "lost_keeper", "pending_intent", "unknown_launch")


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    temporary = path.with_suffix(".tmp")
    with temporary.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def manager_properties(returncode, stdout):
    require(type(returncode) is int and returncode == 0,
            "existing same-user systemd manager query failed")
    values = {}
    for line in stdout.decode("utf-8").splitlines():
        key, value = line.split("=", 1)
        require(key not in values, "duplicate manager property")
        values[key] = value
    require(set(values) == {"Version", "SystemState"} and values["Version"]
            and values["SystemState"] in {"running", "degraded"},
            "existing same-user manager is not ready")
    return values


def environment_probe():
    result = {
        "schema": "hepta.runtime.worker-hosted-environment.v1",
        "status": "ENVIRONMENT_UNAVAILABLE",
        "uid": os.getuid(), "euid": os.geteuid(), "kernel": os.uname().release,
        "machine": os.uname().machine, "commands": [],
        "python": {"executable": sys.executable, "version": sys.version},
        "runner_image": {name: os.environ.get(name) for name in
                         ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH")},
        "security_policy_changed": False, "user_manager_started": False,
        "other_identity_selected": False, "sealed_worker_execution_proved": False,
    }
    try:
        require(sys.platform == "linux" and os.uname().machine == "x86_64",
                "Linux x86-64 is required")
        require(sys.version_info >= (3, 11), "the fixed Hepta source requires Python 3.11 or later")
        require(os.getuid() == os.geteuid() and os.geteuid() != 0,
                "an existing unprivileged runner identity is required")
        require(hasattr(os, "memfd_create") and hasattr(os, "pidfd_open"),
                "original memfd and pidfd mechanisms are unavailable")
        runtime = Path("/run/user") / str(os.geteuid())
        runtime_stat = runtime.lstat()
        require(stat.S_ISDIR(runtime_stat.st_mode) and runtime_stat.st_uid == os.geteuid()
                and stat.S_IMODE(runtime_stat.st_mode) == 0o700
                and runtime.resolve(strict=True) == runtime,
                "same-UID private runtime directory is unavailable")
        bus = runtime / "bus"
        bus_stat = bus.lstat()
        require(stat.S_ISSOCK(bus_stat.st_mode) and bus_stat.st_uid == os.geteuid(),
                "existing same-UID user bus is unavailable")
        require(Path("/sys/fs/cgroup/cgroup.controllers").is_file(),
                "unified cgroup v2 is unavailable")
        result["runtime_directory"] = {"path": str(runtime), "device": runtime_stat.st_dev,
                                       "inode": runtime_stat.st_ino, "uid": runtime_stat.st_uid}
        result["user_bus"] = {"path": str(bus), "device": bus_stat.st_dev,
                             "inode": bus_stat.st_ino, "uid": bus_stat.st_uid}
        environment = dict(os.environ, LC_ALL="C", XDG_RUNTIME_DIR=str(runtime),
                           DBUS_SESSION_BUS_ADDRESS="unix:path=" + str(bus))
        command = ["/usr/bin/systemctl", "--user", "show", "--no-pager",
                   "--property=Version,SystemState"]
        done = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        require(len(done.stdout) <= 16384 and len(done.stderr) <= 4096,
                "manager observation exceeds its bound")
        result["commands"].append({"argv": command, "exit": done.returncode,
                                   "stdout": done.stdout.decode(errors="replace"),
                                   "stderr": done.stderr.decode(errors="replace")})
        result["manager"] = manager_properties(done.returncode, done.stdout)
        for name, path in (
            ("apparmor", Path("/proc/self/attr/current")),
            ("memfd_noexec", Path("/proc/sys/vm/memfd_noexec")),
            ("self_cgroup", Path("/proc/self/cgroup")),
        ):
            try:
                raw = path.read_bytes()
                require(len(raw) <= 65536, "kernel observation exceeds its bound")
                result[name] = {"text": raw.decode(errors="replace"), "sha256": digest(raw)}
            except OSError as exc:
                result[name] = {"read_errno": exc.errno}
        result["status"] = "EXISTING_USER_MANAGER_READY"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result["error"] = type(exc).__name__ + ": " + str(exc)
    return result


def wait_existing_system_manager(environment, report):
    """Observe the existing manager once; this grants no execution authority."""
    record = {"schema": "hepta.runtime.worker-system-manager-readiness.v1",
        "status": "WAITING", "observation_limit_seconds": 60, "automatic_retry": False,
        "manager_started": False, "security_policy_changed": False,
        "worker_execution_qualified": False}
    report["system_manager_readiness"] = record
    command = ["/usr/bin/systemctl", "--system", "--no-ask-password",
               "is-system-running", "--wait"]
    try:
        done = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        receipt = {"argv": command, "exit": done.returncode, "timeout_seconds": 60}
        report["commands"].append(receipt)
        record["command"] = receipt
        stdout, stderr = done.stdout, done.stderr
        require(len(stdout) <= 16384 and len(stderr) <= 4096,
            "existing manager readiness observation exceeds its bound")
        receipt["stdout_hex"] = record["stdout_hex"] = stdout.hex()
        receipt["stderr_hex"] = record["stderr_hex"] = stderr.hex()
        code = done.returncode
        require(type(code) is int and not stderr
            and ((code == 0 and stdout == b"running\n")
                 or (0 < code < 256 and stdout == b"degraded\n")),
            "existing system manager did not reach an original ready state")
        record["observed_state"] = stdout.decode("ascii").strip()
        record["status"] = "READY_FOR_ORIGINAL_QUALIFICATION"
    except BaseException as error:
        record["status"] = "UNAVAILABLE"
        record["error"] = type(error).__name__ + ": " + str(error)
        raise


def manager_environment_probe(runtime, source_profile, manager_installation=None):
    """Read existing authority inputs; the first owned parent tests control."""
    result = {"schema": "hepta.runtime.worker-system-manager-environment.v1",
        "status": "ENVIRONMENT_UNAVAILABLE", "source_profile": source_profile,
        "manager_scope": source_profiles.manager_scope(source_profile),
        "uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(), "egid": os.getegid(),
        "kernel": os.uname().release, "machine": os.uname().machine,
        "python": {"executable": sys.executable, "version": sys.version}, "commands": [],
        "security_policy_changed": False, "user_manager_started": False,
        "other_identity_selected": False, "sealed_worker_execution_proved": False,
        "management_authority_verified": False,
        "first_owned_parent_start_checks_existing_control": True}
    try:
        require(result["manager_scope"] is not None, "explicit system-manager source profile required")
        require(sys.platform == "linux" and os.uname().machine == "x86_64"
                and sys.version_info >= (3, 11), "fixed Linux x86-64 interpreter is unavailable")
        require(os.getuid() == os.geteuid() > 0 and os.getgid() == os.getegid() > 0,
                "existing nonroot Worker UID/GID required")
        require(hasattr(os, "memfd_create") and hasattr(os, "pidfd_open")
                and Path("/sys/fs/cgroup/cgroup.controllers").is_file(),
                "original sealed image, pidfd or unified cgroup mechanism is unavailable")
        import qualify_worker as worker
        sources, _ = worker.source_closure(runtime, source_profile)
        manager = worker.manager_namespace(sources["manager"])
        result["source_sha256"] = {key: digest(value.encode()) for key, value in sources.items()}
        result["source_closure_sha256"] = digest(manager.canonical(sources))
        if result["manager_scope"] in (manager.SUDO_SCOPE,manager.INSTALLED_SCOPE):
            result["sudo_executable"] = manager.sudo_identity(time.monotonic() + 5)
        if result["manager_scope"] == manager.INSTALLED_SCOPE:
            result["installed_authority"] = manager.installed_configuration(manager_installation,time.monotonic()+5)
            installed=result["installed_authority"]["configuration"]
            require(installed["policy"]["sha256"]==digest((runtime/"deploy/worker-manager-gateway/gateway.py").read_bytes()),
                "installed root policy is not the current selected Runtime source")
        else:
            require(manager_installation is None,"installed authority cannot replace an old manager profile")
        wait_existing_system_manager(manager.environment(), result)
        command = ["/usr/bin/systemctl", "--system", "--no-ask-password", "show",
                   "--no-pager", "--property=Version,SystemState"]
        done = subprocess.run(command, env=manager.environment(), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        require(len(done.stdout) <= 16384 and len(done.stderr) <= 4096,
                "existing manager observation exceeds its bound")
        result["commands"].append({"argv": command, "exit": done.returncode,
            "stdout_hex": done.stdout.hex(), "stderr_hex": done.stderr.hex()})
        result["manager"] = manager_properties(done.returncode, done.stdout)
        for name, path in (("apparmor", Path("/proc/self/attr/current")),
            ("memfd_noexec", Path("/proc/sys/vm/memfd_noexec")),
            ("self_cgroup", Path("/proc/self/cgroup"))):
            try:
                raw = path.read_bytes()
                require(len(raw) <= 65536, "kernel policy observation exceeds its bound")
                result[name] = {"text": raw.decode(errors="replace"), "sha256": digest(raw)}
            except OSError as error:
                result[name] = {"read_errno": error.errno}
        result["status"] = "EXISTING_SYSTEM_MANAGER_OBSERVATION_READY"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result["error"] = type(error).__name__ + ": " + str(error)
    return result


def checkout(path, expected):
    require(type(expected) is str and re.fullmatch("[0-9a-f]{40}", expected) is not None,
            "complete Git identity required")
    git = ["git", "--no-replace-objects", "-C", str(path)]
    require(subprocess.check_output(git + ["rev-parse", "--show-toplevel"], text=True).strip()
            == str(path), "source checkout root differs")
    actual = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    require(actual == expected, "original source checkout differs")
    subprocess.run(git + ["diff", "--no-ext-diff", "--no-textconv", "--exit-code", "HEAD", "--"],
                   check=True, stdout=subprocess.PIPE)
    require(not subprocess.check_output(git + ["ls-files", "--others"]),
        "untracked checkout inputs are not admitted")
    # Index flags and stat caches can hide changed tracked bytes from git diff.
    # Read the original commit's ordinary blobs independently, without filters.
    inventory = subprocess.check_output(git + ["ls-tree", "-r", "-l", "-z", "--full-tree", expected])
    checked_files = checked_bytes = 0
    for row in inventory.split(b"\0"):
        if not row:
            continue
        metadata, relative = row.split(b"\t", 1)
        mode, kind, original, size_wire = metadata.split()
        require(kind == b"blob" and mode in (b"100644", b"100755"),
                "qualification requires an ordinary source-file checkout")
        size = int(size_wire)
        relative_path = Path(os.fsdecode(relative))
        require(not relative_path.is_absolute() and ".." not in relative_path.parts,
                "Git source path escapes its checkout")
        descriptor = os.open(path / relative_path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_size == size
                    and bool(before.st_mode & 0o100) == (mode == b"100755"),
                    "actual source file kind, extent or executable mode differs")
            actual_blob = hashlib.sha1(b"blob " + str(size).encode() + b"\0")
            seen = 0
            while seen <= size:
                raw = stream.read(min(65536, size + 1 - seen))
                if not raw:
                    break
                seen += len(raw)
                actual_blob.update(raw)
            after = os.fstat(stream.fileno())
            fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
            require(seen == size and actual_blob.hexdigest().encode() == original
                    and all(getattr(before, key) == getattr(after, key) for key in fields),
                    "actual source bytes differ from the original Git blob")
        checked_files += 1
        checked_bytes += size
    require(checked_files > 0, "empty source checkout cannot qualify")
    return {"commit": actual, "tree": subprocess.check_output(
        git + ["rev-parse", "HEAD^{tree}"], text=True).strip(),
        "actual_git_blobs_checked": checked_files, "actual_source_bytes_checked": checked_bytes}


def bridge_sources(hepta):
    """Capture the exact helper API closure before any original keeper starts."""
    path = hepta / "docs/HIA_INSTALLED_RELEASE_SOURCE_RESTORATION_A205.json"
    raw = path.read_bytes()
    manifest = json.loads(raw)
    rows = {}
    for relative in source_profiles.BRIDGE_PATHS:
        original = (hepta / relative).read_bytes()
        declared = manifest["files"][relative]
        require(type(declared["bytes"]) is int and len(original) == declared["bytes"]
                and digest(original) == declared["sha256"],
                "complete restored capture closure differs: " + relative)
        rows[relative] = {"bytes": len(original), "sha256": digest(original)}
    return {"manifest_sha256": digest(raw), "files": rows,
            "execution_qualified": False}


def development_bootstrap(hepta, output, source_profile=source_profiles.CURRENT):
    selected = source_profiles.selected(source_profile)
    compiler_source = selected["compiler_source_sha256"]
    compiler_image = selected["compiler_image_sha256"]
    output.mkdir(mode=0o700)
    sys.path.insert(0, str(hepta))
    from tools import qualify_hia_selfhost as compiler
    before = compiler.source_manifest()
    source = compiler.SOURCE.read_bytes()
    require(len(source) == selected["compiler_source_bytes"] and digest(source) == compiler_source,
            "complete fixed development compiler source differs")
    previous, _ = compiler.build_seed(output, source)
    images = []
    for label in ("B1", "B2", "B3"):
        previous, _ = compiler.compile_stage(
            output, label, previous, source,
            image_format="seed-shared" if label == "B1" else "flat-x86-64",
            workspace_fill=0x5a if label == "B3" else 0,
        )
        raw = previous.read_bytes()
        require(len(raw) == selected["compiler_image_bytes"] and digest(raw) == compiler_image,
                "fixed development compiler image differs: " + label)
        images.append(raw)
    require(images[0] == images[1] == images[2], "development fixed point differs")
    require(compiler.source_manifest() == before, "complete compiler sources changed")
    save(output / "DEVELOPMENT.json", {
        "schema": "hepta.runtime.worker-terminal-development-bootstrap.v1",
        "status": "PASS", "source_sha256": compiler_source, "image_sha256": compiler_image,
        "source_profile": source_profile, "core": selected["core"],
        "source_manifest": before, "fixed_point": True, "foreign_B0_trust_boundary": True,
        "cold_qualified": False, "full_hia_business_worker_qualified": False,
    })
    return previous


def assess_formal(report):
    require(type(report) is dict and report.get("status") == "PASS",
            "formal Worker controls did not pass")
    rows = report.get("cases")
    require(type(rows) is list and len(rows) == len(CASES)
            and all(type(row) is dict for row in rows)
            and [row.get("case") for row in rows] == list(CASES),
            "complete original ordered controls are required")
    require(report.get("expected_exec_refusal_cases") == [],
            "exec refusal controls cannot substitute for actual Worker execution")
    for row in rows:
        require(row.get("status") == "PASS"
                and row.get("actual_production_start_source") is True
                and row.get("actual_sealed_entry_capture") is True
                and row.get("actual_sealed_worker_exec") is True
                and row.get("fixture_worker_business_program") is True,
                "original sealed Worker exec is missing: " + row["case"])
        entry = row["entry"]
        require(type(entry["image_seals"]) is int and entry["image_seals"] == 15
                and type(entry["stdin_seals"]) is int and entry["stdin_seals"] == 15,
                "original complete image or stdin seals differ")
        required_properties = (
            ("NoNewPrivileges", "yes"), ("ProtectControlGroups", "yes"),
            ("Delegate", "no"), ("KillMode", "control-group"),
            ("Restart", "no"), ("RemainAfterExit", "yes"),
        )
        loaded = row["unit_loaded"]
        origin = row["origin"]
        require(loaded.get("schema") == "hepta.runtime.original-loaded-worker-unit.v1"
                and loaded.get("original_binding_rechecked") is True
                and loaded.get("lease_release_authorized") is False
                and loaded.get("origin") == origin
                and origin["unit"] == row["unit"]
                and all(origin[field] == entry[field] for field in (
                    "job_id", "request_digest", "subject_sha256")),
                "original loaded unit source binding differs")
        unit = loaded["properties"]
        require(unit.get("LoadState") == "loaded"
                and type(origin["invocation_id"]) is str
                and re.fullmatch("[0-9a-f]{32}", origin["invocation_id"]) is not None
                and unit.get("InvocationID") == origin["invocation_id"]
                and unit.get("Description") == "Hepta Runtime job " + origin["job_id"]
                    + " " + origin["launch_nonce"],
                "original loaded unit invocation differs")
        for key, value in required_properties:
            require(unit.get(key) == value, "original loaded unit constraint differs: " + key)
        after = row["unit_after"]
        if after.get("LoadState") == "not-found":
            terminal = row["terminal"]
            require(row["case"] == "incomplete_cleanup"
                    and after.get("MainPID") == "0" and after.get("InvocationID") == ""
                    and after.get("ActiveState") == "inactive"
                    and terminal.get("child_spawned") is True
                    and terminal.get("output_complete") is False
                    and terminal.get("status_authoritative") is False
                    and row["cleanup"].get("unit_absent") is True
                    and row["cleanup"].get("no_replacement_cleanup") is True,
                    "missing unit is not the original incomplete-cleanup control")
        else:
            require(after.get("LoadState") == "loaded"
                    and after.get("InvocationID") == origin["invocation_id"],
                    "terminal observation lost the original loaded unit")
            for key, value in required_properties:
                require(after.get(key) == value, "original unit constraint differs: " + key)
        if row["case"] in CASES[:3]:
            released, repeated = row["release"], row["same_owner_readback"]
            proof = released["proof_sha256"]
            require(released["changed"] is True and repeated["changed"] is False
                    and type(proof) is str and re.fullmatch("[0-9a-f]{64}", proof) is not None
                    and proof == repeated["proof_sha256"]
                    and type(released["retained_lease"]["state"]) is int
                    and released["retained_lease"]["state"] == 3
                    and type(row["recovery_transport"]["exit"]) is int
                    and row["recovery_transport"]["exit"] == 0
                    and row["recovery_transport"]["fresh_process"] is True,
                    "same-original-keeper recovery or exact replay differs")
            outcome = released["terminal_decision"]["outcome"]
            require(type(outcome) is int and outcome == CASES.index(row["case"]) + 1,
                    "original terminal policy outcome differs")
        else:
            require(row.get("original_bound_state_unchanged") is True
                    and row["recovery_transport"]["fresh_process"] is True
                    and type(row["recovery_transport"]["exit"]) is int
                    and row["recovery_transport"]["exit"] != 0,
                    "negative control did not retain its original bound lease")
    require(report.get("full_hia_business_worker_qualified") is False
            and report.get("cold_qualified") is False
            and report.get("default_route_enabled") is False,
            "development qualification scope was broadened")
    return {"actual_sealed_fixture_worker_exec_cases": len(rows),
            "same_original_keeper_terminal_releases": 3, "retained_negative_leases": 5,
            "full_hia_business_worker_qualified": False}


def assess_connected_formal(report, expected_selection):
    import qualify_worker as worker
    require(report.get("execution_protocol")=="connected-exec-v2"
        and report.get("execution_selection")==expected_selection,
        "explicit compiled connected execution selection differs")
    require(type(report) is dict and report.get("status") == "PASS",
            "formal Worker controls did not pass")
    rows = report.get("cases")
    require(type(rows) is list and len(rows) == len(CASES)
            and all(type(row) is dict for row in rows)
            and [row.get("case") for row in rows] == list(CASES),
            "complete original ordered controls are required")
    require(report.get("expected_exec_refusal_cases") == [],
            "exec refusal controls cannot substitute for actual Worker execution")
    for row in rows:
        require(row.get("status") == "PASS"
                and row.get("actual_production_start_source") is True
                and row.get("actual_sealed_entry_capture") is True
                and row.get("actual_connected_worker_exec") is True
                and worker.assess_connected_capture(row,expected_selection) is True
                and row.get("fixture_worker_business_program") is True,
                "original connected Worker exec is missing: " + row["case"])
        entry = row["entry"]
        require(type(entry["image_seals"]) is int and entry["image_seals"] == 15
                and type(entry["stdin_seals"]) is int and entry["stdin_seals"] == 15,
                "original complete image or stdin seals differ")
        required_properties = (
            ("NoNewPrivileges", "yes"), ("ProtectControlGroups", "yes"),
            ("Delegate", "no"), ("KillMode", "control-group"),
            ("Restart", "no"), ("RemainAfterExit", "yes"),
        )
        loaded = row["unit_loaded"]
        origin = row["origin"]
        require(loaded.get("schema") == "hepta.runtime.original-loaded-worker-unit.v1"
                and loaded.get("original_binding_rechecked") is True
                and loaded.get("lease_release_authorized") is False
                and loaded.get("origin") == origin
                and origin["unit"] == row["unit"]
                and all(origin[field] == entry[field] for field in (
                    "job_id", "request_digest", "subject_sha256")),
                "original loaded unit source binding differs")
        unit = loaded["properties"]
        require(unit.get("LoadState") == "loaded"
                and type(origin["invocation_id"]) is str
                and re.fullmatch("[0-9a-f]{32}", origin["invocation_id"]) is not None
                and unit.get("InvocationID") == origin["invocation_id"]
                and unit.get("Description") == "Hepta Runtime job " + origin["job_id"]
                    + " " + origin["launch_nonce"],
                "original loaded unit invocation differs")
        for key, value in required_properties:
            require(unit.get(key) == value, "original loaded unit constraint differs: " + key)
        after = row["unit_after"]
        if after.get("LoadState") == "not-found":
            terminal = row["terminal"]
            require(row["case"] == "incomplete_cleanup"
                    and after.get("MainPID") == "0" and after.get("InvocationID") == ""
                    and after.get("ActiveState") == "inactive"
                    and terminal.get("child_spawned") is True
                    and terminal.get("output_complete") is False
                    and terminal.get("status_authoritative") is False
                    and row["cleanup"].get("unit_absent") is True
                    and row["cleanup"].get("no_replacement_cleanup") is True,
                    "missing unit is not the original incomplete-cleanup control")
        else:
            require(after.get("LoadState") == "loaded"
                    and after.get("InvocationID") == origin["invocation_id"],
                    "terminal observation lost the original loaded unit")
            for key, value in required_properties:
                require(after.get(key) == value, "original unit constraint differs: " + key)
        if row["case"] in CASES[:3]:
            released, repeated = row["release"], row["same_owner_readback"]
            proof = released["proof_sha256"]
            require(released["changed"] is True and repeated["changed"] is False
                    and type(proof) is str and re.fullmatch("[0-9a-f]{64}", proof) is not None
                    and proof == repeated["proof_sha256"]
                    and type(released["retained_lease"]["state"]) is int
                    and released["retained_lease"]["state"] == 3
                    and type(row["recovery_transport"]["exit"]) is int
                    and row["recovery_transport"]["exit"] == 0
                    and row["recovery_transport"]["fresh_process"] is True,
                    "same-original-keeper recovery or exact replay differs")
            outcome = released["terminal_decision"]["outcome"]
            require(type(outcome) is int and outcome == CASES.index(row["case"]) + 1,
                    "original terminal policy outcome differs")
        else:
            require(row.get("original_bound_state_unchanged") is True
                    and row["recovery_transport"]["fresh_process"] is True
                    and type(row["recovery_transport"]["exit"]) is int
                    and row["recovery_transport"]["exit"] != 0,
                    "negative control did not retain its original bound lease")
    require(report.get("full_hia_business_worker_qualified") is False
            and report.get("cold_qualified") is False
            and report.get("default_route_enabled") is False,
            "development qualification scope was broadened")
    return {"actual_connected_fixture_worker_exec_cases": len(rows),
            "same_original_keeper_terminal_releases": 3, "retained_negative_leases": 5,
            "full_hia_business_worker_qualified": False}


def assess_manager_formal(report, scope):
    value = assess_formal(report)
    require(scope in ("system-manager-owned-parent-v1", "system-manager-owned-parent-sudo-n-v1", "system-manager-installed-gateway-v1")
        and report.get("manager_scope") == scope, "exact original manager qualification scope differs")
    identity_fields = ("device", "inode", "mode", "mount_id")
    for row in report["cases"]:
        owner, created = row["manager_owner"], row["original_parent_created"]
        require(row.get("manager_scope") == scope and owner["scope"] == scope
            and type(owner["uid"]) is int and owner["uid"] > 0
            and type(owner["gid"]) is int and owner["gid"] > 0
            and owner["uid"] == row["origin"]["supervisor_uid"]
            and created["manager"]["Id"] == owner["parent_unit"]
            and row["cleanup"].get("lease_release_authorized") is False,
            "original manager owner, parent or teardown scope differs")
        if scope in ("system-manager-owned-parent-sudo-n-v1","system-manager-installed-gateway-v1"):
            authority = owner["authority"]
            sudo = authority["sudo"]
            expected_schema="hepta.hia.worker-existing-sudo-authority.v1" if scope.endswith("sudo-n-v1") else "hepta.hia.worker-installed-manager-authority.v1"
            require(authority["schema"] == expected_schema
                and authority["manager_source_sha256"] == report["source_sha256"]["manager"]
                and authority["source_closure_sha256"] == report["source_closure_sha256"]
                and sudo["path"] == "/usr/bin/sudo" and sudo["uid"] == sudo["gid"] == 0
                and type(sudo["uid"]) is int and type(sudo["gid"]) is int
                and sudo["mode"] == 0o4755 and type(sudo["bytes"]) is int and sudo["bytes"] > 0,
                "original fixed existing sudo authority differs")
            if scope=="system-manager-installed-gateway-v1":
                installed=authority["configuration"]
                installed_raw=(json.dumps(installed,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False)+"\n").encode()
                require(installed["profile"]=="same-boot-system-manager-installed-gateway-development-v1"
                    and (installed["operator_uid"],installed["operator_gid"])==(owner["uid"],owner["gid"])
                    and authority["installation"]["path"]==report["manager_installation"]["path"]
                    and authority["installation"]["sha256"]==report["manager_installation"]["sha256"]
                    and authority["installation"]["sha256"]==digest(installed_raw),
                    "original installed authority or operator binding differs")
        if row["case"] not in CASES[:3]:
            require(row.get("retained_after_test_teardown") is True
                and row["cleanup"].get("test_teardown_confirmed") is True
                and row["cleanup"].get("held_descriptor_removal_proved") is False,
                "negative fixture teardown cannot supply RELEASE evidence")
            continue
        release, repeat = row["release"], row["same_owner_readback"]
        raw = release["proof_json"].encode()
        proof = json.loads(raw)
        require((json.dumps(proof,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False)+"\n").encode() == raw
            and digest(raw) == release["proof_sha256"]
            and release["proof_json"] == repeat["proof_json"]
            and release["manager_scope"] == repeat["manager_scope"] == proof["manager_scope"] == scope,
            "same original manager proof bytes or authority changed")
        cleanup = release["owned_parent_cleanup"]
        require(cleanup == repeat["owned_parent_cleanup"] == proof["owned_parent_cleanup"]
            and cleanup["schema"] == "hepta.hia.worker-owned-parent-cleanup.v1"
            and cleanup["manager_scope"] == scope and cleanup["cleanup_complete"] is True
            and cleanup["cleanup_errors"] == [] and cleanup["parent_unit"] == owner["parent_unit"]
            and cleanup["parent_invocation"] == created["manager"]["InvocationID"]
            and cleanup["unit_invocation"] == row["origin"]["invocation_id"]
            and cleanup["initial"] == created["initial"]
            and row["cleanup"].get("test_teardown_performed") is False,
            "original parent cleanup did not precede release publication")
        zeros = cleanup["terminal_zero"]
        require(type(zeros) is list and len(zeros) == 2,
            "both original terminal zero observations are required")
        for observed in [*zeros, cleanup["before_cleanup_zero"]]:
            require(observed["manager"]["InvocationID"] == cleanup["parent_invocation"]
                and observed["kernel"]["state"] == "retained_empty_original"
                and observed["kernel"]["events"]["populated"] == "0"
                and all(observed["kernel"][part][field] == cleanup["initial"][part][field]
                    for part in ("directory", "events_fd") for field in identity_fields),
                "all three actual population reads must use the original held objects")
        removed = cleanup["removed"]["kernel"]
        require(removed["state"] == "removed_original_kernel_object"
            and removed["events_read_errno"] == 19 and removed["original_path_errno"] == 2
            and all(removed[part][field] == cleanup["initial"][part][field]
                for part in ("directory", "events_fd") for field in identity_fields)
            and removed["directory"]["link"] == cleanup["initial"]["directory"]["link"] + " (deleted)",
            "original descriptor removal proof is incomplete")
    return {**value, "manager_scope": scope, "owned_parent_cleanup_before_release_cases": 3}


def execute_stage(output, report, name, command, *, timeout=600):
    row = {"name": name, "argv": command, "status": "RUNNING",
           "timeout_seconds": timeout}
    report["steps"].append(row)
    save(output / "REPORT.json", report)
    started = time.monotonic()
    log = output / (name + ".log")
    try:
        with log.open("wb") as stream:
            done = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
                                  timeout=timeout)
        row.update(exit=done.returncode, status="PASS" if done.returncode == 0 else "FAILED")
    except subprocess.TimeoutExpired:
        row.update(exit=None, status="TIMED_OUT", cleanup_qualified=False)
        raise
    except OSError as exc:
        row.update(exit=None, status="LAUNCH_FAILED", errno=exc.errno)
        raise
    finally:
        row["seconds"] = time.monotonic() - started
        if log.is_file():
            row["log_sha256"] = digest(log.read_bytes())
        if name == "formal-worker" and row["status"] != "PASS":
            row["failure_evidence"] = failure_evidence.formal_index(output)
        save(output / "REPORT.json", report)
    require(done.returncode == 0, "actual qualification step failed: " + name)


def assess_verity_formal(report, expected_selection):
    import qualify_worker as worker
    require(report.get("execution_protocol")=="connected-fsverity-v1"
        and report.get("execution_selection")==expected_selection,
        "explicit compiled connected execution selection differs")
    require(type(report) is dict and report.get("status") == "PASS",
            "formal Worker controls did not pass")
    rows = report.get("cases")
    require(type(rows) is list and len(rows) == len(CASES)
            and all(type(row) is dict for row in rows)
            and [row.get("case") for row in rows] == list(CASES),
            "complete original ordered controls are required")
    require(report.get("expected_exec_refusal_cases") == [],
            "exec refusal controls cannot substitute for actual Worker execution")
    for row in rows:
        require(row.get("status") == "PASS"
                and row.get("actual_production_start_source") is True
                and row.get("actual_sealed_entry_capture") is True
                and row.get("actual_connected_verity_worker_exec") is True
                and worker.assess_verity_capture(row,expected_selection) is True
                and row.get("fixture_worker_business_program") is True,
                "original connected Worker exec is missing: " + row["case"])
        entry = row["entry"]
        require(type(entry["image_seals"]) is int and entry["image_seals"] == 15
                and type(entry["stdin_seals"]) is int and entry["stdin_seals"] == 15,
                "original complete image or stdin seals differ")
        required_properties = (
            ("NoNewPrivileges", "yes"), ("ProtectControlGroups", "yes"),
            ("Delegate", "no"), ("KillMode", "control-group"),
            ("Restart", "no"), ("RemainAfterExit", "yes"),
        )
        loaded = row["unit_loaded"]
        origin = row["origin"]
        require(loaded.get("schema") == "hepta.runtime.original-loaded-worker-unit.v1"
                and loaded.get("original_binding_rechecked") is True
                and loaded.get("lease_release_authorized") is False
                and loaded.get("origin") == origin
                and origin["unit"] == row["unit"]
                and all(origin[field] == entry[field] for field in (
                    "job_id", "request_digest", "subject_sha256")),
                "original loaded unit source binding differs")
        unit = loaded["properties"]
        require(unit.get("LoadState") == "loaded"
                and type(origin["invocation_id"]) is str
                and re.fullmatch("[0-9a-f]{32}", origin["invocation_id"]) is not None
                and unit.get("InvocationID") == origin["invocation_id"]
                and unit.get("Description") == "Hepta Runtime job " + origin["job_id"]
                    + " " + origin["launch_nonce"],
                "original loaded unit invocation differs")
        for key, value in required_properties:
            require(unit.get(key) == value, "original loaded unit constraint differs: " + key)
        after = row["unit_after"]
        if after.get("LoadState") == "not-found":
            terminal = row["terminal"]
            require(row["case"] == "incomplete_cleanup"
                    and after.get("MainPID") == "0" and after.get("InvocationID") == ""
                    and after.get("ActiveState") == "inactive"
                    and terminal.get("child_spawned") is True
                    and terminal.get("output_complete") is False
                    and terminal.get("status_authoritative") is False
                    and row["cleanup"].get("unit_absent") is True
                    and row["cleanup"].get("no_replacement_cleanup") is True,
                    "missing unit is not the original incomplete-cleanup control")
        else:
            require(after.get("LoadState") == "loaded"
                    and after.get("InvocationID") == origin["invocation_id"],
                    "terminal observation lost the original loaded unit")
            for key, value in required_properties:
                require(after.get(key) == value, "original unit constraint differs: " + key)
        if row["case"] in CASES[:3]:
            released, repeated = row["release"], row["same_owner_readback"]
            proof = released["proof_sha256"]
            require(released["changed"] is True and repeated["changed"] is False
                    and type(proof) is str and re.fullmatch("[0-9a-f]{64}", proof) is not None
                    and proof == repeated["proof_sha256"]
                    and type(released["retained_lease"]["state"]) is int
                    and released["retained_lease"]["state"] == 3
                    and type(row["recovery_transport"]["exit"]) is int
                    and row["recovery_transport"]["exit"] == 0
                    and row["recovery_transport"]["fresh_process"] is True,
                    "same-original-keeper recovery or exact replay differs")
            outcome = released["terminal_decision"]["outcome"]
            require(type(outcome) is int and outcome == CASES.index(row["case"]) + 1,
                    "original terminal policy outcome differs")
        else:
            require(row.get("original_bound_state_unchanged") is True
                    and row["recovery_transport"]["fresh_process"] is True
                    and type(row["recovery_transport"]["exit"]) is int
                    and row["recovery_transport"]["exit"] != 0,
                    "negative control did not retain its original bound lease")
    require(report.get("full_hia_business_worker_qualified") is False
            and report.get("cold_qualified") is False
            and report.get("default_route_enabled") is False,
            "development qualification scope was broadened")
    return {"actual_connected_verity_fixture_worker_exec_cases": len(rows),
            "same_original_keeper_terminal_releases": 3, "retained_negative_leases": 5,
            "full_hia_business_worker_qualified": False}


def verity_preflight(runtime, installation, output, report, phase):
    require(phase in ("before","after"),"immutable preflight phase differs")
    name="connected-verity-preflight-"+phase
    path=Path(installation["path"])
    require(re.fullmatch(r"/etc/hepta-worker-connected-verity/[a-z][a-z0-9-]{0,63}/manifest.json",
                        installation["path"]),"root installation path differs")
    command=[sys.executable,"-I","-B",str(path.parent/"preflight.py"),
             "--manifest",installation["path"],"--manifest-sha256",installation["sha256"],
             "--require-active-manager"]
    execute_stage(output,report,name,command,timeout=20)
    raw=(output/(name+".log")).read_bytes()
    value=json.loads(raw)
    require(value.get("schema")=="hepta.hia.worker-connected-fsverity.preflight.v1"
        and value.get("status")=="PASS_EXPLICIT_IMMUTABLE_IMAGE_PREFLIGHT"
        and value.get("mode")=="connected-fsverity-v1"
        and value.get("closure_errors")==[]
        and value.get("preflight_seconds")==20
        and value.get("elapsed_seconds",21)<=20
        and value.get("policy_changes") is False
        and value.get("native_execution") is False and value.get("worker_qualified") is False,
        "complete immutable installation preflight failed")
    capture=value["installation_before"]
    require(capture["path"]==installation["path"] and capture["sha256"]==installation["sha256"],
            "immutable preflight selected another installation")
    manager=value["manager"]
    suffix=manager["proc_stat"].rsplit(") ",1)[1].split()
    stable={"installation":capture,"support":value["installed_support_before"],
            "platform":value["original_os_before"],"packages":value["packages"],
            "manager":{"pid":manager["pid"],"parent":suffix[1],"process_group":suffix[2],
                       "start_ticks":suffix[19],"profile":manager["profile"],
                       "query":manager["query"]}}
    report[name]={"log_sha256":digest(raw),"observation":stable,"execution_qualified":False}
    return stable


def sealed_apparmor_selection(source_profile, protocol, manifest, manifest_sha256):
    selected = source_profile == source_profiles.SEALED_APPARMOR
    paired = manifest is not None and manifest_sha256 is not None
    require(selected == paired
            and (selected or manifest is None and manifest_sha256 is None),
            "sealed AppArmor authority requires its explicit profile and both manifest pins")
    if not selected:
        return None
    require(protocol == "sealed-v1",
            "sealed AppArmor installation cannot select another execution protocol")
    require(isinstance(manifest, Path) and manifest.is_absolute()
            and type(manifest_sha256) is str
            and re.fullmatch("[0-9a-f]{64}", manifest_sha256),
            "canonical complete sealed AppArmor installation selection required")
    return {"path": str(manifest), "sha256": manifest_sha256}


def assess_sealed_apparmor_preflight(value, runtime, expected_runtime, tree, installation):
    require(type(value) is dict
            and value.get("schema") == "hepta.worker.sealed-apparmor-preflight.v1"
            and value.get("status") == "PASS_EXPLICIT_INSTALLATION_PREFLIGHT"
            and value.get("selection") == "administrator-installed-sealed-user-manager-v1"
            and value.get("manifest_sha256") == installation["sha256"]
            and value.get("runtime") == {"root": str(runtime), "commit": expected_runtime, "tree": tree},
            "sealed AppArmor preflight does not bind the selected Runtime and manifest")
    require(value.get("closure_errors") == []
            and value.get("preflight_seconds") == 20
            and type(value.get("elapsed_seconds")) in (int, float)
            and 0 <= value["elapsed_seconds"] <= 20
            and all(value.get(field) is False for field in (
                "native_execution_performed", "original_eight_cases_qualified",
                "whole_worker_qualified", "policy_changes_performed")),
            "installation preflight cannot grant execution or qualification authority")
    for field in ("inputs_before", "os_before", "installed_before", "package_observation"):
        require(type(value.get(field)) is dict and value[field],
                "complete sealed AppArmor preflight observation missing: " + field)
    manager = value.get("manager")
    require(type(manager) is dict and type(manager.get("pid")) is int
            and manager["pid"] > 1
            and type(value.get("profile_name")) is str
            and re.fullmatch("hepta-sealed-[a-z][a-z0-9-]{7,47}", value["profile_name"])
            and manager.get("profile") == value["profile_name"] + " (enforce)"
            and type(manager.get("proc_stat")) is str,
            "the actual named enforcing user manager is required")
    raw = manager["proc_stat"]
    suffix = raw[raw.rfind(")") + 2:].split()
    require(raw.split(" ", 1)[0] == str(manager["pid"]) and len(suffix) >= 20
            and all(re.fullmatch("[0-9]+", suffix[index]) for index in (1, 2, 19)),
            "actual manager PID birth observation is malformed")
    return {field: value[field] for field in (
        "manifest_sha256", "runtime", "profile_name", "inputs_before", "os_before",
        "installed_before", "package_observation")} | {
        "manager_identity": {"pid": manager["pid"], "ppid": suffix[1],
                             "pgid": suffix[2], "start_ticks": suffix[19],
                             "profile": manager["profile"]}}


def sealed_apparmor_preflight(runtime, expected_runtime, tree, installation, output, report, phase):
    require(phase in ("before", "after"), "unknown sealed AppArmor preflight phase")
    name = "sealed-apparmor-preflight-" + phase
    command = [sys.executable, "-I", "-B",
        str(runtime / "deploy/worker-sealed-apparmor/preflight.py"),
        "--manifest", installation["path"], "--manifest-sha256", installation["sha256"],
        "--require-active-manager"]
    execute_stage(output, report, name, command, timeout=20)
    raw = (output / (name + ".log")).read_bytes()
    value = json.loads(raw)
    observed = assess_sealed_apparmor_preflight(
        value, runtime, expected_runtime, tree, installation)
    report[name] = {"log_sha256": digest(raw), "installation": installation,
                   "observation": observed, "execution_qualified": False}
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--hepta", type=Path)
    parser.add_argument("--expected-runtime", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--probe-only", action="store_true")
    parser.add_argument("--worker-execution-protocol", choices=("sealed-v1", "connected-exec-v2", "connected-fsverity-v1"),
                        default="sealed-v1")
    parser.add_argument("--source-profile", choices=tuple(source_profiles.SOURCE_PROFILES),
                        default=source_profiles.CURRENT)
    parser.add_argument("--manager-installation", type=Path)
    parser.add_argument("--manager-installation-sha256")
    parser.add_argument("--verity-installation", type=Path)
    parser.add_argument("--verity-installation-sha256")
    parser.add_argument("--sealed-apparmor-installation", type=Path)
    parser.add_argument("--sealed-apparmor-installation-sha256")
    args = parser.parse_args()
    import qualify_worker as worker
    verity_installation=worker.explicit_verity_installation(args.source_profile,
        args.worker_execution_protocol,args.verity_installation,args.verity_installation_sha256)
    selected = source_profiles.selected(args.source_profile)
    sealed_installation = sealed_apparmor_selection(args.source_profile,
        args.worker_execution_protocol, args.sealed_apparmor_installation,
        args.sealed_apparmor_installation_sha256)
    installed=args.source_profile==source_profiles.SYSTEM_MANAGER_INSTALLED
    require(installed==(args.manager_installation is not None and args.manager_installation_sha256 is not None)
        and (installed or args.manager_installation is None and args.manager_installation_sha256 is None),
        "installed authority requires its exact explicit profile and both original pins")
    installation=None
    if installed:
        require(args.manager_installation.is_absolute() and re.fullmatch("[0-9a-f]{64}",args.manager_installation_sha256),
            "canonical complete installed authority selection required")
        installation={"path":str(args.manager_installation),"sha256":args.manager_installation_sha256}
    require(not sys.flags.optimize and sys.dont_write_bytecode,
            "unoptimized, bytecode-free qualification is required")
    runtime = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {
        "schema": "hepta.runtime.worker-hosted-qualification.v1", "status": "RUNNING",
        "steps": [], "cold_qualified": False, "default_route_enabled": False,
        "full_hia_business_worker_qualified": False, "cross_boot_qualified": False,
        "installed_production_lease_consumed": False, "whole_stack_closure": False,
        "source_profile": args.source_profile,
    }
    verity_before = None
    sealed_before = None
    def stage(name, command):
        execute_stage(output, report, name, command)
    try:
        report["runtime"] = checkout(runtime, args.expected_runtime)
        if verity_installation is not None:
            verity_before=verity_preflight(runtime,verity_installation,output,report,"before")
            execution_selection=worker.verity_execution(runtime,verity_installation)["selection"]
            report["worker_execution_protocol"]=args.worker_execution_protocol
            report["execution_selection"]=execution_selection
        if sealed_installation is not None:
            sealed_before = sealed_apparmor_preflight(runtime, args.expected_runtime,
                report["runtime"]["tree"], sealed_installation, output, report, "before")
        scope = source_profiles.manager_scope(args.source_profile)
        require(args.worker_execution_protocol=="sealed-v1" or scope is None,
                "connected execution requires the original default manager profile")
        if args.worker_execution_protocol=="connected-exec-v2":
            import qualify_worker as worker
            execution_selection=worker.connected_execution(runtime)["selection"]
            report["worker_execution_protocol"]=args.worker_execution_protocol
            report["execution_selection"]=execution_selection
        probe = environment_probe() if scope is None else (
            manager_environment_probe(runtime,args.source_profile,installation) if installed
            else manager_environment_probe(runtime,args.source_profile))
        save(output / "ENVIRONMENT.json", probe)
        report["environment_sha256"] = digest((output / "ENVIRONMENT.json").read_bytes())
        ready = "EXISTING_USER_MANAGER_READY" if scope is None else "EXISTING_SYSTEM_MANAGER_OBSERVATION_READY"
        if probe["status"] != ready:
            report["status"] = "ENVIRONMENT_UNAVAILABLE"
            return 78
        if installed:
            configuration=probe["installed_authority"]["configuration"]
            require(configuration["runtime_commit"]==args.expected_runtime
                and configuration["runtime_tree"]==report["runtime"]["tree"]
                and configuration["core_commit"]==selected["core"],
                "installed authority is not the exact selected Core/Runtime source pair")
            report["manager_installation"]=installation
        if args.probe_only:
            report["status"] = "ENVIRONMENT_READY_ONLY"
            return 0
        require(args.hepta is not None, "fixed Hepta source checkout required")
        hepta = args.hepta.resolve(strict=True)
        report["hepta"] = checkout(hepta, selected["core"])
        report["bridge_sources"] = bridge_sources(hepta)
        compiler_image = development_bootstrap(hepta, output / "bootstrap", args.source_profile)
        authoring = runtime / "hia/authoring/worker_terminal_failure_v1"
        terminal = output / "terminal"
        stage("terminal-build", [sys.executable, "-B", str(authoring / "support.py"),
              "--runtime", str(runtime), "--hepta", str(hepta),
              "--bootstrap", str(output / "bootstrap"), "--output", str(terminal),
              "--source-profile", args.source_profile])
        require(digest((terminal / "source.hepta").read_bytes()) == TERMINAL_SOURCE
                and digest((terminal / "policy.image.bin").read_bytes()) == TERMINAL_IMAGE,
                "selected original terminal policy differs")
        ledger = output / "ledger"
        stage("ledger-build", [sys.executable, "-B",
              str(hepta / "tools/build_hia_installed_release_ledger_candidate.py"),
              "--compiler", str(compiler_image), "--compiler-sha256", selected["compiler_image_sha256"],
              "--source", str(hepta / "examples/hia_bootstrap/installed_release_ledger.hepta"),
              "--source-sha256", LEDGER_SOURCE, "--output", str(ledger)])
        ledger_image = ledger / "installed-release-ledger.image.bin"
        require(digest(ledger_image.read_bytes()) == LEDGER_IMAGE,
                "selected original installed-release policy differs")
        formal_command = [sys.executable, "-I", "-S", "-B",
              str(authoring / "qualify_worker.py"), "--runtime", str(runtime),
              "--hepta", str(hepta), "--terminal-candidate", str(terminal),
              "--ledger-image", str(ledger_image), "--output", str(output / "formal")]
        if args.worker_execution_protocol=="connected-exec-v2":
            formal_command += ["--execution-protocol","connected-exec-v2"]
        if args.worker_execution_protocol=="connected-fsverity-v1":
            formal_command += ["--execution-protocol","connected-fsverity-v1",
                "--source-profile",args.source_profile,"--verity-installation",verity_installation["path"],
                "--verity-installation-sha256",verity_installation["sha256"]]
        if scope is not None:formal_command += ["--source-profile",args.source_profile]
        if installed:formal_command += ["--manager-installation",installation["path"],
            "--manager-installation-sha256",installation["sha256"]]
        stage("formal-worker", formal_command)
        formal_raw = (output / "formal/REPORT.json").read_bytes()
        report["formal_report_sha256"] = digest(formal_raw)
        if args.worker_execution_protocol=="connected-exec-v2":
            report["qualification"]=assess_connected_formal(json.loads(formal_raw),execution_selection)
        elif args.worker_execution_protocol=="connected-fsverity-v1":
            report["qualification"]=assess_verity_formal(json.loads(formal_raw),execution_selection)
        else:
            report["qualification"] = assess_formal(json.loads(formal_raw)) if scope is None else assess_manager_formal(json.loads(formal_raw),scope)
        if scope is not None:
            formal = json.loads(formal_raw)
            require(formal["source_sha256"] == probe["source_sha256"]
                and formal["source_closure_sha256"] == probe["source_closure_sha256"],
                "actual production manager closure differs from the pinned environment")
            after_probe = manager_environment_probe(runtime,args.source_profile,installation) if installed else manager_environment_probe(runtime,args.source_profile)
            save(output / "ENVIRONMENT_AFTER.json",after_probe)
            report["environment_after_sha256"] = digest((output / "ENVIRONMENT_AFTER.json").read_bytes())
            require(after_probe["status"] == ready and all(after_probe.get(field) == probe.get(field)
                for field in ("uid","euid","gid","egid","source_sha256","source_closure_sha256","sudo_executable",
                    "apparmor","memfd_noexec","self_cgroup","installed_authority")),
                "original manager sources, executable, identity or host policy changed")
        require(checkout(runtime, args.expected_runtime) == report["runtime"]
                and checkout(hepta, selected["core"]) == report["hepta"]
                and bridge_sources(hepta) == report["bridge_sources"],
                "original complete source tree changed")
        report["status"] = "PASS"
        return 0
    except BaseException as exc:
        report["status"] = "FAILED"
        report["error"] = type(exc).__name__ + ": " + str(exc)
        raise
    finally:
        original_error = sys.exc_info()[1]
        closure_error = None
        if verity_before is not None:
            try:
                after=verity_preflight(runtime,verity_installation,output,report,"after")
                require(after==verity_before,"immutable installation or manager incarnation changed")
            except BaseException as error:
                closure_error=error
                report["status"]="FAILED"
                report.setdefault("error",type(error).__name__+": "+str(error))
                report.setdefault("closure_errors",[]).append(
                    {"scope":"connected-verity-installation","error":repr(error)})
        if sealed_before is not None:
            try:
                sealed_after = sealed_apparmor_preflight(runtime, args.expected_runtime,
                    report["runtime"]["tree"], sealed_installation, output, report, "after")
                require(sealed_after == sealed_before,
                        "sealed AppArmor installation, inputs or manager birth changed")
            except BaseException as exc:
                if closure_error is None:
                    closure_error = exc
                report["status"] = "FAILED"
                report.setdefault("error", type(exc).__name__ + ": " + str(exc))
                report.setdefault("closure_errors", []).append(
                    {"scope": "sealed-apparmor-installation", "error": repr(exc)})
        save(output / "REPORT.json", report)
        print(json.dumps(report, sort_keys=True), flush=True)
        if closure_error is not None and original_error is None:
            raise closure_error


if __name__ == "__main__":
    raise SystemExit(main())
