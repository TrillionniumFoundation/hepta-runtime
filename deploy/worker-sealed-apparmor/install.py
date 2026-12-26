#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Explicit create-only administrator installation for one inactive user manager."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import policy
import preflight

def pin_bytes(path, raw):
    return {"path": str(path), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}

def trusted_directory(path, create=False, mode=0o755):
    p = Path(path)
    if create:
        os.mkdir(p, 0o700)
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
    info = p.lstat()
    policy.require(p.resolve(strict=True) == p and stat.S_ISDIR(info.st_mode)
                   and info.st_uid == 0 and stat.S_IMODE(info.st_mode) & 0o022 == 0,
                   "root-owned non-writable directory required")
    return policy.physical(info)

def create_file(path, raw, mode):
    trusted_directory(Path(path).parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            policy.require(count > 0, "short output write")
            offset += count
        os.fsync(fd)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    return policy.capture(path, pin_bytes(path, raw), owner=0, trusted_tree=True)

def plan(manifest, manifest_raw, manifest_hash):
    policy.validate(manifest)
    loc = policy.locations(manifest)
    return {"schema": "hepta.worker.sealed-apparmor-install-plan.v1",
            "selection": policy.SELECTION, "runtime": manifest["runtime"],
            "locations": loc, "manifest_sha256": manifest_hash,
            "profile": policy.render_profile(manifest, manifest_hash).decode(),
            "dropin": policy.render_dropin(manifest, manifest_hash).decode(),
            "manager_will_be_started": False, "old_policy_will_be_changed": False,
            "automatic_downgrade": False, "native_execution_performed": False,
            "whole_worker_qualified": False, "installation_seconds": 300}

def bounded_command(argv, deadline):
    seconds = min(20, deadline - time.monotonic() - 3)
    policy.require(seconds > 0, "installation command deadline expired")
    row = {"argv": argv, "timeout_seconds": seconds, "cleanup_seconds": 3,
           "status": "FAIL", "signals": [], "errors": [], "timed_out": False}
    child = None
    started = time.monotonic()
    try:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin",
                                 "LANG": "C", "LC_ALL": "C"}, start_new_session=True)
        row["pid"] = child.pid
        row["original_stat"] = preflight.os_text("/proc/" + str(child.pid) + "/stat")
        suffix = row["original_stat"][row["original_stat"].rfind(")") + 2:].split()
        policy.require(int(suffix[1]) == os.getpid() and int(suffix[2]) == child.pid,
                       "original command parent/group differs")
        out, err = child.communicate(timeout=seconds)
        row.update(returncode=child.returncode, stdout=out.decode("utf-8", "strict"),
                   stderr=err.decode("utf-8", "strict"))
    except BaseException as exc:
        row["errors"].append(repr(exc))
        row["timed_out"] = isinstance(exc, subprocess.TimeoutExpired)
    finally:
        cleanup_deadline = min(deadline, time.monotonic() + 3)
        if child is not None and child.returncode is None:
            try:
                # WNOWAIT establishes that this is still our unreaped child;
                # its PID cannot be reused before we consume its terminal state.
                owned = os.waitid(os.P_PID, child.pid,
                                  os.WEXITED | os.WNOHANG | os.WNOWAIT)
                policy.require(owned is None or owned.si_pid == child.pid,
                               "original child ownership differs")
                policy.require(os.getpgid(child.pid) == child.pid,
                               "original command group differs")
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                    row["signals"].append("SIGKILL_ORIGINAL_UNREAPED_GROUP")
                except ProcessLookupError:
                    row["signals"].append("ORIGINAL_GROUP_ALREADY_ABSENT")
                out, err = child.communicate(timeout=max(0, cleanup_deadline-time.monotonic()))
                row.update(returncode=child.returncode, stdout=out.decode("utf-8", "strict"),
                           stderr=err.decode("utf-8", "strict"))
            except BaseException as exc:
                row["errors"].append("cleanup: " + repr(exc))
        if child is not None:
            try:
                os.waitpid(child.pid, os.WNOHANG)
                row["errors"].append("original child was not observed ECHILD")
            except ChildProcessError:
                row["observed_echild"] = True
            try:
                os.killpg(child.pid, 0)
                row["errors"].append("original process group still exists")
            except ProcessLookupError:
                row["process_group_absent"] = True
            except OSError as exc:
                row["errors"].append(repr(exc))
        if time.monotonic() > cleanup_deadline:
            row["errors"].append("cleanup deadline exceeded")
        row["elapsed_seconds"] = time.monotonic() - started
        if row.get("returncode") == 0 and not row["timed_out"] and not row["errors"]:
            row["status"] = "PASS"
    return row

def manager_must_be_inactive(manifest, run):
    loc = policy.locations(manifest)
    row = run([manifest["tools"]["systemctl"]["path"], "show", loc["manager_unit"],
               "--property=LoadState,ActiveState,MainPID,ControlGroup", "--no-pager"])
    policy.require(row["status"] == "PASS", "cannot establish user manager state")
    values = dict(line.split("=", 1) for line in row["stdout"].splitlines() if "=" in line)
    policy.require(values.get("LoadState") == "loaded"
                   and values.get("ActiveState") == "inactive"
                   and values.get("MainPID") == "0",
                   "administrator must first stop the empty dedicated user manager")
    group = values.get("ControlGroup", "")
    if group:
        policy.safe_path(group, "manager cgroup")
        path = Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.events"
        if path.exists():
            events = dict(line.split() for line in preflight.os_text(str(path)).splitlines())
            policy.require(events.get("populated") == "0", "manager cgroup still populated")
    return row

def apply_installation(manifest_raw, manifest_hash):
    policy.require(os.geteuid() == 0, "explicit administrator execution required")
    policy.require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
                   "administrator child ownership policy differs")
    manifest = policy.load_manifest(manifest_raw, manifest_hash)
    preflight.account_matches(manifest)
    loc = policy.locations(manifest)
    started = time.monotonic()
    deadline = started + 300
    report = plan(manifest, manifest_raw, manifest_hash)
    report.update(status="FAIL", commands=[], created_files=[], created_directories=[])
    before, os_before, profiles_before = None, None, None
    installer_inputs = {}
    def run(argv):
        row = bounded_command(argv, deadline)
        report["commands"].append(row)
        policy.require(row["status"] == "PASS", "administrator command failed")
        return row
    try:
        os_before = preflight.system_observation()
        policy.require(os_before["boot_id"] == manifest["boot_id"]
                       and os_before["kernel"] == manifest["distribution"]["kernel"],
                       "original boot/kernel differs")
        policy.require(os_before["apparmor_enabled"] == "Y"
                       and os_before["unprivileged_userns"] == "1"
                       and os_before["restricted_userns"] == "1",
                       "original enforcing namespace policy differs")
        before = preflight.capture_inputs(manifest)
        packages = run([manifest["tools"]["dpkg_query"]["path"], "-W",
                        "-f=$"+"{Package}\t$"+"{Version}\n", "systemd", "apparmor"])
        versions = dict(line.split("\t", 1) for line in packages["stdout"].splitlines())
        policy.require(versions == {k: manifest["distribution"][k]
                                   for k in ("systemd", "apparmor")},
                       "actual package versions differ")
        report["manager_before"] = manager_must_be_inactive(manifest, run)
        profiles_before = preflight.os_text("/sys/kernel/security/apparmor/profiles", 1<<20)
        policy.require(not any(line.startswith(loc["profile_name"]+" ")
                               for line in profiles_before.splitlines()),
                       "selected policy is already loaded")
        for key in ("root", "disconnected", "profile", "dropin_dir"):
            policy.require(not os.path.lexists(loc[key]), "installation target already exists")
        policy.require(not os.path.lexists(str(Path(loc["disconnected"]).parent)),
                       "reserved disconnected parent already exists")
        for parent in ("/opt", "/run", "/etc/apparmor.d", "/etc/systemd/system"):
            trusted_directory(parent)
        for parent in ("/opt/hepta-worker-sealed", "/run/hepta-worker-sealed"):
            trusted_directory(parent, create=not os.path.exists(parent))
        for directory in (loc["root"], str(Path(loc["disconnected"]).parent), loc["dropin_dir"]):
            report["created_directories"].append(
                {"path": directory, "physical": trusted_directory(directory, create=True)})
        report["created_directories"].append(
            {"path": loc["disconnected"],
             "physical": trusted_directory(loc["disconnected"], create=True, mode=0)})
        files = [(loc["manifest"], manifest_raw, 0o444)]
        here = Path(__file__).resolve(strict=True).parent
        for name in ("policy.py", "preflight.py"):
            source = here/name
            raw = source.read_bytes()
            pin = pin_bytes(source, raw)
            held_source, closed_raw = policy.capture(source, pin, keep_bytes=True)
            installer_inputs[str(source)] = held_source
            files.append((str(Path(loc["root"])/name), closed_raw, 0o444))
        profile = policy.render_profile(manifest, manifest_hash)
        candidate = str(Path(loc["root"])/"POLICY.apparmor")
        files.append((candidate, profile, 0o444))
        for path, raw, mode in files:
            report["created_files"].append(create_file(path, raw, mode))
        parser = manifest["tools"]["apparmor_parser"]["path"]
        run([parser, "--skip-kernel-load", "--skip-cache", "--add", candidate])
        report["created_files"].append(create_file(loc["profile"], profile, 0o444))
        run([parser, "--skip-cache", "--add", loc["profile"]])
        report["created_files"].append(create_file(
            loc["dropin"], policy.render_dropin(manifest, manifest_hash), 0o444))
        run([manifest["tools"]["systemctl"]["path"], "daemon-reload"])
        profiles_after = preflight.os_text("/sys/kernel/security/apparmor/profiles", 1<<20)
        policy.require(sorted(profiles_after.splitlines()) ==
                       sorted(profiles_before.splitlines()+[loc["profile_name"]+" (enforce)"]),
                       "loaded profile set changed beyond the one named installation")
        report["profiles_before"] = profiles_before
        report["profiles_after"] = profiles_after
        report["status"] = "PASS_EXPLICIT_INSTALLATION_NOT_QUALIFICATION"
    except BaseException as exc:
        report["error"] = repr(exc)
    finally:
        errors = []
        if before is not None:
            try:
                policy.require(preflight.capture_inputs(manifest) == before,
                               "original source/tool inputs changed")
            except BaseException as exc:
                errors.append({"scope": "original-inputs", "error": repr(exc)})
        if os_before is not None:
            try:
                policy.require(preflight.system_observation() == os_before,
                               "original namespace settings changed")
            except BaseException as exc:
                errors.append({"scope": "operating-system", "error": repr(exc)})
        for source, held_source in installer_inputs.items():
            try:
                policy.require(policy.capture(source, held_source) == held_source,
                               "installer source changed")
            except BaseException as exc:
                errors.append({"scope": source, "error": repr(exc)})
        for row in report["created_files"]:
            try:
                policy.require(policy.capture(row["path"], row, owner=0, trusted_tree=True)
                               == row, "installed file changed")
            except BaseException as exc:
                errors.append({"scope": row["path"], "error": repr(exc)})
        directory_after = []
        for entry in report["created_directories"]:
            try:
                path = Path(entry["path"])
                current = trusted_directory(path)
                stable = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode")
                policy.require(all(current[k] == entry["physical"][k] for k in stable),
                               "installation directory identity changed")
                wanted = {Path(row["path"]).name for row in report["created_files"]
                          if Path(row["path"]).parent == path}
                wanted.update(Path(row["path"]).name for row in report["created_directories"]
                              if Path(row["path"]).parent == path)
                actual = {p.name for p in path.iterdir()}
                policy.require(actual == wanted, "installation directory members differ")
                directory_after.append({"path": str(path), "physical": current,
                                        "members": sorted(actual)})
            except BaseException as exc:
                errors.append({"scope": entry["path"], "error": repr(exc)})
        report["directories_after"] = directory_after
        if time.monotonic() > deadline:
            errors.append({"scope": "deadline", "error": "installation300 exceeded"})
        if errors:
            report["status"] = "FAIL"
        report.update(inputs_before=before, original_os_before=os_before,
                      closure_errors=errors, elapsed_seconds=time.monotonic()-started)
        # A partial installation remains explicit. Do not remove an unknown
        # profile/unit or start/stop/retry a manager as error recovery.
        report["automatic_cleanup_performed"] = False
    return report

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    path = Path(args.manifest)
    size = path.lstat().st_size
    policy.require(0 < size <= policy.MAX_INPUT, "manifest size invalid")
    _, raw = policy.capture(path, {"bytes": size, "sha256": args.manifest_sha256},
                            keep_bytes=True)
    manifest = policy.load_manifest(raw, args.manifest_sha256)
    if args.apply:
        result = apply_installation(raw, args.manifest_sha256)
    else:
        result = plan(manifest, raw, args.manifest_sha256)
        result["status"] = "PLAN_ONLY_NO_POLICY_CHANGE"
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] in (
        "PASS_EXPLICIT_INSTALLATION_NOT_QUALIFICATION", "PLAN_ONLY_NO_POLICY_CHANGE") else 1

if __name__ == "__main__":
    raise SystemExit(main())
