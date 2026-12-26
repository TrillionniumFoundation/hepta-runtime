#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read-only preflight for one explicit root-installed immutable Worker image set."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
import types
from pathlib import Path

FIELDS = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")

def require(value, message):
    if not value:
        raise ValueError("connected fs-verity preflight: " + message)

def os_text(path, limit=16384):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw = os.read(fd, limit + 1)
        require(len(raw) <= limit and not os.read(fd, 1), "kernel field exceeds bound")
        return raw.decode("utf-8", "strict")
    finally:
        os.close(fd)

def system_observation():
    return {"boot_id": os_text("/proc/sys/kernel/random/boot_id").strip(),
            "apparmor_enabled": os_text("/sys/module/apparmor/parameters/enabled").strip(),
            "restricted_userns": os_text("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").strip(),
            "unprivileged_userns": os_text("/proc/sys/kernel/unprivileged_userns_clone").strip(),
            "kernel": os.uname().release, "os_release": os_text("/usr/lib/os-release")}

def root_file(path, limit, deadline):
    require(path.is_absolute() and path == Path(os.path.normpath(path)), "canonical support path required")
    fds = []
    try:
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        fds.append(descriptor)
        for i, name in enumerate(path.parts[1:]):
            require(time.monotonic() < deadline, "preflight20 expired")
            info = os.fstat(descriptor)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                    and not stat.S_IMODE(info.st_mode) & 0o022, "support ancestor is not root protected")
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            if i < len(path.parts) - 2:
                flags |= os.O_DIRECTORY
            descriptor = os.open(name, flags, dir_fd=descriptor)
            fds.append(descriptor)
        before = {k: getattr(os.fstat(descriptor), k) for k in FIELDS}
        require(stat.S_ISREG(before["st_mode"]) and before["st_uid"] == before["st_gid"] == 0
                and stat.S_IMODE(before["st_mode"]) == 0o444 and before["st_nlink"] == 1
                and 0 < before["st_size"] <= limit, "root support file identity differs")
        parts = []
        remain = before["st_size"]
        while remain:
            require(time.monotonic() < deadline, "preflight20 expired")
            raw = os.read(descriptor, min(remain, 65536))
            require(raw, "root support file shortened")
            parts.append(raw)
            remain -= len(raw)
        require(not os.read(descriptor, 1), "root support file grew")
        require({k: getattr(os.fstat(descriptor), k) for k in FIELDS} == before,
                "root support file changed while held")
        for i, name in enumerate(path.parts[1:]):
            named = os.stat(name, dir_fd=fds[i], follow_symlinks=False)
            held = os.fstat(fds[i + 1])
            require((named.st_dev, named.st_ino, named.st_uid, named.st_gid, named.st_mode)
                    == (held.st_dev, held.st_ino, held.st_uid, held.st_gid, held.st_mode),
                    "root support name changed")
        return b"".join(parts), before
    finally:
        for descriptor in reversed(fds):
            os.close(descriptor)

def command(argv, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "preflight20 expired")
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                          timeout=remaining, check=False)
    require(time.monotonic() < deadline and done.returncode == 0, "read-only platform query failed")
    return {"argv": argv, "returncode": done.returncode,
            "stdout": done.stdout.decode("utf-8", "strict"), "stderr": done.stderr.decode("utf-8", "strict")}

def manager_observation(manifest, deadline):
    properties = ["ActiveState", "MainPID", "AppArmorProfile", "ProtectControlGroups",
                  "NoNewPrivileges", "Delegate", "Restart", "KillMode"]
    result = command([manifest["tools"]["systemctl"]["path"], "show",
                      "user@" + str(manifest["uid"]) + ".service", "--no-pager",
                      "--property=" + ",".join(properties)], deadline)
    values = dict(line.split("=", 1) for line in result["stdout"].splitlines() if "=" in line)
    require(set(values) == set(properties), "manager property set differs")
    require(values["ActiveState"] == "active" and values["AppArmorProfile"] == manifest["profile"],
            "explicit user manager is not active with its named profile")
    for key, wanted in {"ProtectControlGroups": "yes", "NoNewPrivileges": "yes",
                        "Delegate": "no", "Restart": "no", "KillMode": "control-group"}.items():
        require(values[key] == wanted, "original manager isolation differs")
    pid = int(values["MainPID"])
    require(pid > 1, "manager PID is invalid")
    prefix = "/proc/" + str(pid)
    before = os_text(prefix + "/stat")
    status = os_text(prefix + "/status")
    label = os_text(prefix + "/attr/current").strip()
    require(label == manifest["profile"] + " (enforce)", "actual manager label differs")
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    require(fields["Uid"].split() == [str(manifest["uid"])] * 4
            and fields["Gid"].split() == [str(manifest["gid"])] * 4
            and fields["NoNewPrivs"].strip() == "1", "original manager identity differs")
    after = os_text(prefix + "/stat")
    def identity(raw):
        tail = raw[raw.rfind(")") + 2:].split()
        return raw.split(" ", 1)[0], tail[1], tail[2], tail[19]
    require(identity(before) == identity(after), "manager incarnation changed")
    return {"query": result, "pid": pid, "proc_stat": before, "proc_status": status, "profile": label}

def observe(manifest_path, manifest_sha256, before_manager=False, require_active=False):
    started = time.monotonic()
    deadline = started + 20
    report = {"schema": "hepta.hia.worker-connected-fsverity.preflight.v1",
              "status": "FAIL", "mode": "connected-fsverity-v1", "preflight_seconds": 20,
              "policy_changes": False, "native_execution": False, "worker_qualified": False}
    contract = before = os_before = support_before = None
    try:
        require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
                "isolated unoptimized preflight required")
        manifest_path = Path(manifest_path)
        raw, raw_info = root_file(manifest_path, 65536, deadline)
        observed_sha = hashlib.sha256(raw).hexdigest()
        require(before_manager or manifest_sha256 is not None, "explicit manifest digest required")
        require(manifest_sha256 is None or manifest_sha256 == observed_sha, "manifest digest differs")
        module_raw, module_info = root_file(manifest_path.parent / "image_contract.py", 1 << 20, deadline)
        contract = types.ModuleType("_root_installed_verity_contract")
        exec(compile(module_raw, "<root-installed:verity-image-v1>", "exec",
                     dont_inherit=True, optimize=0), contract.__dict__)
        manifest = contract.validate_manifest(contract.parse(raw))
        require(raw == contract.canonical(manifest), "canonical manifest differs")
        expected_module = manifest["installed_support"]["image_contract"]
        require(expected_module["bytes"] == len(module_raw)
                and expected_module["sha256"] == hashlib.sha256(module_raw).hexdigest(),
                "installed contract differs from the manifest")
        here_raw, here_info = root_file(Path(__file__), 1 << 20, deadline)
        expected_here = manifest["installed_support"]["preflight"]
        require(str(Path(__file__)) == expected_here["path"]
                and expected_here["bytes"] == len(here_raw)
                and expected_here["sha256"] == hashlib.sha256(here_raw).hexdigest(),
                "installed preflight differs from the manifest")
        support_before = {"manifest": raw_info, "contract": module_info, "preflight": here_info}
        os_before = system_observation()
        require(os_before["apparmor_enabled"] == "Y" and os_before["restricted_userns"] == "1"
                and os_before["unprivileged_userns"] == "1", "original enforcing settings differ")
        release = dict(line.split("=", 1) for line in os_before["os_release"].splitlines()
                       if "=" in line and not line.startswith("#"))
        require(release.get("ID", "").strip('"') == "ubuntu"
                and release.get("VERSION_ID", "").strip('"') == "24.04", "distribution differs")
        before = contract.capture_installation(str(manifest_path), observed_sha, deadline)
        packages = command([manifest["tools"]["dpkg_query"]["path"], "-W",
                            "-f=$"+"{Package}\t$"+"{Version}\n", "systemd", "apparmor"], deadline)
        versions = dict(line.split("\t", 1) for line in packages["stdout"].splitlines())
        require(versions == {key: manifest["distribution"][key] for key in ("systemd", "apparmor")},
                "actual package versions differ")
        report["packages"] = packages
        if before_manager:
            profile = os_text("/proc/self/attr/current").strip()
            require(profile == manifest["profile"] + " (enforce)",
                    "manager pre-start did not inherit the explicit profile")
            report["pre_start_profile"] = profile
        if require_active:
            report["manager"] = manager_observation(manifest, deadline)
        report["status"] = "PASS_EXPLICIT_IMMUTABLE_IMAGE_PREFLIGHT"
    except BaseException as error:
        report["error"] = repr(error)
    finally:
        errors = []
        if before is not None:
            try:
                require(contract.capture_installation(before["path"], before["sha256"], deadline) == before,
                        "installation changed during preflight")
            except BaseException as error:
                errors.append({"scope": "installation", "error": repr(error)})
        if os_before is not None:
            try:
                require(system_observation() == os_before, "original platform settings changed")
            except BaseException as error:
                errors.append({"scope": "platform", "error": repr(error)})
        if time.monotonic() > deadline:
            errors.append({"scope": "deadline", "error": "preflight20 exceeded"})
        if errors:
            report["status"] = "FAIL"
        report.update(installation_before=before, installed_support_before=support_before,
                      original_os_before=os_before, closure_errors=errors,
                      elapsed_seconds=time.monotonic() - started)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--before-manager", action="store_true")
    modes.add_argument("--require-active-manager", action="store_true")
    args = parser.parse_args()
    report = observe(args.manifest, args.manifest_sha256, args.before_manager, args.require_active_manager)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "PASS_EXPLICIT_IMMUTABLE_IMAGE_PREFLIGHT" else 1

if __name__ == "__main__":
    raise SystemExit(main())
