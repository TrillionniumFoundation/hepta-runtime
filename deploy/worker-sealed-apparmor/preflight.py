#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read-only preflight for an explicit sealed Worker AppArmor installation."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import pwd
import stat
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import policy

def os_text(path, limit=16384):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw = os.read(fd, limit + 1)
        policy.require(len(raw) <= limit, "operating-system observation exceeds bound")
        return raw.decode("utf-8", "strict")
    finally:
        os.close(fd)

def system_observation():
    return {
        "boot_id": os_text("/proc/sys/kernel/random/boot_id").strip(),
        "apparmor_enabled": os_text("/sys/module/apparmor/parameters/enabled").strip(),
        "unprivileged_userns": os_text("/proc/sys/kernel/unprivileged_userns_clone").strip(),
        "restricted_userns": os_text("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").strip(),
        "kernel": platform.release(),
        "os_release": os_text("/usr/lib/os-release"),
    }

def command(argv, deadline):
    remaining = deadline - time.monotonic()
    policy.require(remaining > 0, "preflight deadline expired")
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin",
                            "LANG": "C", "LC_ALL": "C"}, timeout=remaining, check=False)
    policy.require(result.returncode == 0, "read-only command failed: " + repr(argv))
    policy.require(time.monotonic() <= deadline, "preflight command exceeded deadline")
    return {"argv": argv, "returncode": result.returncode,
            "stdout": result.stdout.decode("utf-8", "strict"),
            "stderr": result.stderr.decode("utf-8", "strict")}

def account_matches(manifest):
    account = manifest["account"]
    actual = pwd.getpwnam(account["name"])
    policy.require((actual.pw_uid, actual.pw_gid) == (account["uid"], account["gid"]),
                   "selected dedicated account differs")
    policy.require(os.geteuid() in (0, account["uid"]), "wrong observer account")

def capture_inputs(manifest):
    result = {}
    for role, pin in manifest["tools"].items():
        row = policy.capture(pin["path"], pin, owner=0, trusted_tree=True)
        policy.require(stat.S_IMODE(row["physical"]["st_mode"]) & 0o111,
                       "tool role is not executable")
        result["tool:" + role] = row
    for name in ("original_policy", "manager_template"):
        pin = manifest[name]
        result[name] = policy.capture(pin["path"], pin, owner=0, trusted_tree=True)
    for relative, pin in manifest["sources"].items():
        result["source:" + relative] = policy.capture(
            pin["path"], pin, owner=manifest["account"]["uid"])
    for index, pin in enumerate(manifest["images"]):
        result["image:" + str(index)] = policy.capture(
            pin["path"], pin, owner=manifest["account"]["uid"])
    return result

def installed_files(manifest, manifest_raw, manifest_hash):
    loc = policy.locations(manifest)
    expected = {loc["manifest"]: manifest_raw,
                loc["profile"]: policy.render_profile(manifest, manifest_hash),
                loc["dropin"]: policy.render_dropin(manifest, manifest_hash)}
    result = {}
    for path, raw in expected.items():
        pin = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        result[path] = policy.capture(path, pin, owner=0, trusted_tree=True)
    unreachable = Path(loc["disconnected"])
    info = unreachable.lstat()
    policy.require(unreachable.resolve(strict=True) == unreachable
                   and stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                   and stat.S_IMODE(info.st_mode) == 0 and info.st_nlink == 2,
                   "reserved disconnected prefix identity differs")
    if os.geteuid() == 0:
        policy.require(list(unreachable.iterdir()) == [],
                       "reserved disconnected prefix is not empty")
    result["disconnected"] = policy.physical(info)
    return result

def manager_observation(manifest, loc, deadline):
    show = command([manifest["tools"]["systemctl"]["path"], "show",
                    loc["manager_unit"], "--property=ActiveState,MainPID,AppArmorProfile",
                    "--no-pager"], deadline)
    values = dict(line.split("=", 1) for line in show["stdout"].splitlines() if "=" in line)
    policy.require(values.get("ActiveState") == "active"
                   and values.get("AppArmorProfile") == loc["profile_name"],
                   "selected user manager is not active with the exact profile")
    pid = int(values["MainPID"])
    policy.require(pid > 1, "active manager PID invalid")
    proc = Path("/proc") / str(pid)
    original_stat = os_text(str(proc / "stat"))
    original_status = os_text(str(proc / "status"))
    label = os_text(str(proc / "attr/current")).strip()
    policy.require(label == loc["profile_name"] + " (enforce)",
                   "actual manager confinement differs")
    uid_row = next(line for line in original_status.splitlines() if line.startswith("Uid:"))
    policy.require(all(int(v) == manifest["account"]["uid"]
                       for v in uid_row.split()[1:]), "actual manager uid differs")
    final_stat = os_text(str(proc / "stat"))
    def identity(raw):
        suffix = raw[raw.rfind(")") + 2:].split()
        return (raw.split(" ", 1)[0], suffix[1], suffix[2], suffix[19])
    policy.require(identity(original_stat) == identity(final_stat),
                   "manager PID birth changed during observation")
    return {"query": show, "pid": pid, "proc_stat": original_stat,
            "proc_status": original_status, "profile": label}

def observe(manifest_raw, manifest_hash, before_manager=False, require_active=False):
    started = time.monotonic()
    deadline = started + 20
    manifest = policy.load_manifest(manifest_raw, manifest_hash)
    account_matches(manifest)
    loc = policy.locations(manifest)
    report = {"schema": "hepta.worker.sealed-apparmor-preflight.v1",
              "status": "FAIL", "selection": policy.SELECTION,
              "manifest_sha256": manifest_hash, "runtime": manifest["runtime"],
              "profile_name": loc["profile_name"], "native_execution_performed": False,
              "original_eight_cases_qualified": False, "whole_worker_qualified": False,
              "policy_changes_performed": False, "preflight_seconds": 20}
    before, os_before, install_before = None, None, None
    try:
        os_before = system_observation()
        policy.require(os_before["boot_id"] == manifest["boot_id"], "boot changed")
        policy.require(os_before["apparmor_enabled"] == "Y"
                       and os_before["restricted_userns"] == "1"
                       and os_before["unprivileged_userns"] == "1",
                       "original enforcing user namespace settings differ")
        policy.require(os_before["kernel"] == manifest["distribution"]["kernel"],
                       "kernel package identity differs")
        release = dict(line.split("=", 1) for line in os_before["os_release"].splitlines()
                       if "=" in line and not line.startswith("#"))
        policy.require(release.get("ID", "").strip('"') == "ubuntu"
                       and release.get("VERSION_ID", "").strip('"') == "24.04",
                       "actual distribution differs")
        before = capture_inputs(manifest)
        packages = command([manifest["tools"]["dpkg_query"]["path"], "-W",
                            "-f=$"+"{Package}\t$"+"{Version}\n",
                            "systemd", "apparmor"], deadline)
        versions = dict(line.split("\t", 1) for line in packages["stdout"].splitlines())
        policy.require(versions == {k: manifest["distribution"][k]
                                   for k in ("systemd", "apparmor")},
                       "actual package versions differ")
        install_before = installed_files(manifest, manifest_raw, manifest_hash)
        report["package_observation"] = packages
        if before_manager:
            current = os_text("/proc/self/attr/current").strip()
            policy.require(current == loc["profile_name"] + " (enforce)",
                           "pre-start process lacks the named enforcing profile")
            report["pre_start_profile"] = current
        if require_active:
            report["manager"] = manager_observation(manifest, loc, deadline)
        report["status"] = "PASS_EXPLICIT_INSTALLATION_PREFLIGHT"
    except BaseException as exc:
        report["error"] = repr(exc)
    finally:
        errors = []
        if before is not None:
            try:
                policy.require(capture_inputs(manifest) == before, "bound inputs changed")
            except BaseException as exc:
                errors.append({"scope": "inputs", "error": repr(exc)})
        if os_before is not None:
            try:
                policy.require(system_observation() == os_before,
                               "operating-system settings changed")
            except BaseException as exc:
                errors.append({"scope": "operating-system", "error": repr(exc)})
        if install_before is not None:
            try:
                policy.require(installed_files(manifest, manifest_raw, manifest_hash)
                               == install_before, "installed files changed")
            except BaseException as exc:
                errors.append({"scope": "installation", "error": repr(exc)})
        if time.monotonic() > deadline:
            errors.append({"scope": "deadline", "error": "preflight20 exceeded"})
        if errors:
            report["status"] = "FAIL"
        report.update(inputs_before=before, os_before=os_before,
                      installed_before=install_before, closure_errors=errors,
                      elapsed_seconds=time.monotonic() - started)
    return report

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--before-manager", action="store_true")
    mode.add_argument("--require-active-manager", action="store_true")
    args = parser.parse_args()
    path = Path(args.manifest)
    size = path.lstat().st_size
    policy.require(0 < size <= policy.MAX_INPUT, "manifest is too large")
    _, raw = policy.capture(path, {"bytes": size, "sha256": args.manifest_sha256},
                            owner=0, trusted_tree=True, keep_bytes=True)
    result = observe(raw, args.manifest_sha256, args.before_manager,
                     args.require_active_manager)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS_EXPLICIT_INSTALLATION_PREFLIGHT" else 1

if __name__ == "__main__":
    raise SystemExit(main())
