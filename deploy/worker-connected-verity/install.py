#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only administrator staging and installation; never format or mount.

Stage images on an explicitly provisioned writable fs-verity filesystem, then
have the administrator remount it read-only/nosuid/nodev before installation.
Each operation has its own 300-second bound. Neither operation runs a Worker.
"""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import json
import os
import pwd
import signal
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import policy
import preflight

def pin_bytes(filename, raw):
    return {"path": str(filename), "bytes": len(raw), "sha256": policy.sha(raw)}

def root_directory(filename, deadline, create=False):
    policy.path(str(filename))
    if create:
        parent = Path(filename).parent
        root_directory(parent, deadline)
        os.mkdir(filename, 0o700)
        descriptor = os.open(filename, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fchmod(descriptor, 0o755)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    fds = []
    try:
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        fds.append(descriptor)
        for name in Path(filename).parts[1:]:
            policy.guard(deadline)
            descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=descriptor)
            fds.append(descriptor)
            info = os.fstat(descriptor)
            policy.require(info.st_uid == info.st_gid == 0 and not stat.S_IMODE(info.st_mode) & 0o022,
                           "administrator directory identity differs")
        return policy.physical(os.fstat(descriptor))
    finally:
        for descriptor in reversed(fds):
            os.close(descriptor)

def create_file(filename, raw, mode, deadline):
    root_directory(Path(filename).parent, deadline)
    descriptor = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            policy.guard(deadline)
            count = os.write(descriptor, raw[offset:])
            policy.require(count > 0, "short administrator output write")
            offset += count
        os.fsync(descriptor)
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    parent = os.open(Path(filename).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return policy.capture(str(filename), pin_bytes(filename, raw), 0, deadline, trusted=True)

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


def manager_inactive(value, run):
    unit = policy.locations(value)["manager_unit"]
    row = run([value["tools"]["systemctl"]["path"], "show", unit, "--no-pager",
               "--property=ActiveState,SubState,MainPID,ProtectControlGroups,NoNewPrivileges,Delegate,Restart,KillMode"])
    fields = dict(line.split("=", 1) for line in row["stdout"].splitlines() if "=" in line)
    policy.require(fields.get("ActiveState") == "inactive" and fields.get("MainPID") == "0"
                   and fields.get("SubState") == "dead", "dedicated user manager is not inactive")
    for key, wanted in policy.PROPERTIES.items():
        policy.require(fields.get(key) == wanted, "original manager isolation differs")
    return {"query": row, "properties": fields}

def mount_input(value, deadline, readonly):
    loc = policy.locations(value)
    info = root_directory(loc["mount"], deadline)
    parent = root_directory(Path(loc["mount"]).parent, deadline)
    policy.require(info["st_dev"] != parent["st_dev"], "dedicated filesystem mount required")
    records = []
    raw = preflight.os_text("/proc/self/mountinfo", 1 << 20)
    for line in raw.splitlines():
        left, separator, right = line.partition(" - ")
        if separator and len(left.split()) >= 6 and left.split()[4] == loc["mount"]:
            records.append((left.split(), right.split(), line))
    policy.require(len(records) == 1 and records[0][1][0] == "ext4",
                   "exact ext4 image mount required")
    options = set(records[0][0][5].split(","))
    policy.require({"nosuid", "nodev"} <= options and "noexec" not in options
                   and ("ro" in options) == readonly and ("rw" in options) != readonly,
                   "explicit image mount options differ")
    descriptor = os.open(loc["mount"], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        filesystem = os.fstatvfs(descriptor)
        policy.require(filesystem.f_bsize == 4096 and filesystem.f_frsize == 4096,
                       "fs-verity image filesystem must use 4096-byte blocks")
        flags = filesystem.f_flag
        policy.require(bool(flags & os.ST_RDONLY) == readonly
                       and flags & os.ST_NOSUID and flags & os.ST_NODEV
                       and not flags & os.ST_NOEXEC, "actual mount flags differ")
    finally:
        os.close(descriptor)
    return {"physical": info, "mountinfo": records[0][2], "read_only": readonly}

def stage_images(value, original_sha, contract, report, deadline):
    loc = policy.locations(value)
    mounted = mount_input(value, deadline, False)
    initial = sorted(os.listdir(loc["mount"]))
    policy.require(initial in ([], ["lost+found"]), "image mount contains undeclared members")
    if initial:
        root_directory(Path(loc["mount"]) / "lost+found", deadline)
    policy.require(not os.path.lexists(loc["images"]) and not os.path.lexists(loc["stage"]),
                   "image installation already has staged state")
    root_directory(loc["images"], deadline, create=True)
    rows = []
    for expected in value["images"]:
        original, raw = policy.capture(expected["path"], expected, value["account"]["uid"],
                                       deadline, keep_bytes=True)
        policy.require(raw[:4] == b"\x7fELF", "selected immutable image is not an ELF file")
        filename = loc["images"] + "/" + expected["sha256"] + ".elf"
        report["creation_intents"].append(filename)
        create_file(filename, raw, 0o555, deadline)
        descriptor = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            # No writable descriptor remains when enabling verity.
            argument = struct.pack("<IIIIQIIQ11Q", 1, 1, 4096, 0, 0, 0, 0, 0, *([0] * 11))
            policy.require(len(argument) == 128, "fs-verity enable ABI differs")
            fcntl.ioctl(descriptor, contract.FS_IOC_ENABLE_VERITY, argument)
            verity = contract.measure(descriptor, deadline)
            data, physical = contract.read_exact(descriptor, 1 << 20, deadline)
            policy.require(data == raw and contract.digest(data) == expected["sha256"],
                           "enabled immutable image bytes differ")
        finally:
            os.close(descriptor)
        attempts = []
        for flags in (os.O_WRONLY, os.O_RDWR, os.O_WRONLY | os.O_TRUNC):
            try:
                writable = os.open(filename, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError as error:
                attempts.append({"flags": flags, "errno": error.errno})
                policy.require(error.errno == 1, "kernel did not refuse root writes with EPERM")
            else:
                os.close(writable)
                raise ValueError("kernel allowed a writable or truncating immutable image open")
        now = policy.capture(filename, expected, 0, deadline, trusted=True)
        policy.require(now["physical"] == physical, "immutable image changed after refused writes")
        report["created_files"].append(now)
        rows.append({"path": filename, "bytes": len(raw), "sha256": expected["sha256"],
                     "physical": physical, "verity": verity})
        report["images"].append({"source": original, "installed": rows[-1], "root_write_refusals": attempts})
    context = contract.kernel_context(deadline)
    stage = {"schema": policy.STAGE_SCHEMA, "mode": policy.MODE,
             "provision_sha256": original_sha, "deployment": value["deployment"],
             "boot_id": context["boot_id"], "initial_user_namespace": context["user_namespace"],
             "mount": mounted["physical"], "original_mount_members": initial,
             "images": rows, "worker_executed": False, "qualification_inherited": False}
    report["created_files"].append(create_file(loc["stage"], policy.canonical(stage), 0o444, deadline))
    policy.require(sorted(os.listdir(loc["images"])) == sorted(Path(row["path"]).name for row in rows),
                   "staged image inventory differs")
    report["stage"] = stage
    report["status"] = "PASS_STAGED_IMMUTABLE_IMAGES_NOT_QUALIFICATION"

def install_policy(value, original_sha, stage_sha, contract, contract_raw, report, run, deadline):
    loc = policy.locations(value)
    mounted = mount_input(value, deadline, True)
    info = os.lstat(loc["stage"])
    stage_pin = {"path": loc["stage"], "bytes": info.st_size, "sha256": stage_sha}
    stage_observed, stage_raw = policy.capture(loc["stage"], stage_pin, 0, deadline,
                                               trusted=True, keep_bytes=True)
    stage = policy.parse(stage_raw)
    policy.require(type(stage) is dict and set(stage) == {
        "schema", "mode", "provision_sha256", "deployment", "boot_id",
        "initial_user_namespace", "mount", "original_mount_members", "images",
        "worker_executed", "qualification_inherited"}, "staged image fields differ")
    context = contract.kernel_context(deadline)
    policy.require(stage["schema"] == policy.STAGE_SCHEMA and stage["mode"] == policy.MODE
                   and stage["provision_sha256"] == original_sha and stage["deployment"] == value["deployment"]
                   and stage["worker_executed"] is False and stage["qualification_inherited"] is False
                   and stage["boot_id"] == context["boot_id"]
                   and stage["initial_user_namespace"] == context["user_namespace"]
                   and stage_raw == policy.canonical(stage), "frozen staging identity differs")
    for key in ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode"):
        policy.require(stage["mount"][key] == mounted["physical"][key], "image mount identity changed")
    policy.require(stage["original_mount_members"] in ([], ["lost+found"]),
                   "staged mount baseline differs")
    policy.require(sorted(os.listdir(loc["mount"])) == sorted(stage["original_mount_members"]
                   + ["images", "STAGED.json"]), "immutable mount members differ")
    rows = stage["images"]
    policy.require(type(rows) is list and len(rows) == len(value["images"]), "staged image count differs")
    for row, expected in zip(rows, value["images"]):
        policy.require(row["sha256"] == expected["sha256"] and row["bytes"] == expected["bytes"]
                       and row["path"] == loc["images"] + "/" + expected["sha256"] + ".elf",
                       "staged image does not match its explicit input")
    policy.require(sorted(os.listdir(loc["images"])) == sorted(Path(row["path"]).name for row in rows),
                   "immutable image pool has undeclared names")
    for key in ("configuration", "profile", "dropin_dir"):
        policy.require(not os.path.lexists(loc[key]), "administrator installation target already exists")
    parent = Path(loc["configuration"]).parent
    root_directory(parent, deadline, create=not os.path.lexists(parent))
    root_directory(loc["configuration"], deadline, create=True)
    root_directory(loc["dropin_dir"], deadline, create=True)
    preflight_source = Path(__file__).resolve(strict=True).parent / "preflight.py"
    raw = preflight_source.read_bytes()
    source_pin = pin_bytes(preflight_source, raw)
    source_observed, preflight_raw = policy.capture(str(preflight_source), source_pin,
        value["account"]["uid"], deadline, keep_bytes=True)
    report["installer_support"]["preflight"] = source_observed
    profile_raw = policy.render_profile(value)
    dropin_raw = policy.render_dropin(value)
    manifest = {"schema": contract.MANIFEST_SCHEMA, "mode": policy.MODE,
        "deployment": value["deployment"], "uid": value["account"]["uid"], "gid": value["account"]["gid"],
        "boot_id": context["boot_id"], "initial_user_namespace": context["user_namespace"],
        "profile": loc["profile_name"], "image_root": loc["images"], "images": rows,
        "runtime_sources": {name: {"bytes": row["bytes"], "sha256": row["sha256"]}
                            for name, row in value["runtime_sources"].items()},
        "tools": value["tools"], "distribution": value["distribution"],
        "original_policy": value["original_policy"], "manager_template": value["manager_template"],
        "policy": pin_bytes(loc["profile"], profile_raw), "dropin": pin_bytes(loc["dropin"], dropin_raw),
        "installed_support": {"image_contract": pin_bytes(loc["image_contract"], contract_raw),
                              "preflight": pin_bytes(loc["preflight"], preflight_raw)}}
    contract.validate_manifest(manifest)
    for row in rows:
        with contract.open_root_path(row["path"], 0, 0, deadline) as descriptor:
            contract.capture_image(descriptor, row, (0, 0), deadline)
    # Syntax validation precedes kernel load. Both are additive and named.
    candidate = str(Path(loc["configuration"]) / "POLICY.apparmor")
    for filename, content, mode in (
        (loc["image_contract"], contract_raw, 0o444), (loc["preflight"], preflight_raw, 0o444),
        (candidate, profile_raw, 0o444)):
        report["created_files"].append(create_file(filename, content, mode, deadline))
    parser = value["tools"]["apparmor_parser"]["path"]
    run([parser, "--skip-kernel-load", "--skip-cache", "--add", candidate])
    report["manager_before_load"] = manager_inactive(value, run)
    report["created_files"].append(create_file(loc["profile"], profile_raw, 0o644, deadline))
    run([parser, "--skip-cache", "--add", loc["profile"]])
    report["created_files"].append(create_file(loc["dropin"], dropin_raw, 0o644, deadline))
    manifest_raw = contract.canonical(manifest)
    report["created_files"].append(create_file(loc["manifest"], manifest_raw, 0o444, deadline))
    run([value["tools"]["systemctl"]["path"], "daemon-reload"])
    report["manager_after_install"] = manager_inactive(value, run)
    report["staged_input"] = stage_observed
    report["installation"] = {"manifest": pin_bytes(loc["manifest"], manifest_raw),
        "configuration": {"mode": policy.MODE, "manifest": loc["manifest"],
                          "manifest_sha256": contract.digest(manifest_raw)},
        "source_manifest": manifest}
    report["status"] = "PASS_EXPLICIT_IMMUTABLE_INSTALLATION_NOT_QUALIFICATION"

def apply(value, original_raw, original_sha, phase, stage_sha=None):
    started = time.monotonic()
    deadline = started + 300
    report = {"schema": "hepta.hia.worker-connected-fsverity.installation-operation.v1",
        "status": "FAIL", "phase": phase, "mode": policy.MODE, "operation_seconds": 300,
        "provision_sha256": original_sha, "created_files": [], "creation_intents": [],
        "images": [], "commands": [], "installer_support": {}, "native_execution": False,
        "manager_started_or_stopped": False, "filesystem_formatted_or_mounted": False,
        "original_policy_changed": False, "worker_qualified": False, "automatic_cleanup": False}
    before = os_before = profiles_before = None
    contract = None
    def run(argv):
        row = bounded_command(argv, deadline)
        report["commands"].append(row)
        policy.require(row["status"] == "PASS", "bounded administrator command failed")
        return row
    try:
        policy.require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
                       "isolated unoptimized administrator command required")
        policy.require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0,
                       "explicit administrator installation requires real root identity")
        policy.require(phase in ("stage", "install")
                       and (phase == "install") == (stage_sha is not None),
                       "explicit stage or pinned install phase required")
        actual = pwd.getpwnam(value["account"]["name"])
        policy.require((actual.pw_uid, actual.pw_gid) == (value["account"]["uid"], value["account"]["gid"]),
                       "dedicated account identity differs")
        os_before = preflight.system_observation()
        policy.require(os_before["apparmor_enabled"] == "Y" and os_before["restricted_userns"] == "1"
                       and os_before["unprivileged_userns"] == "1"
                       and os_before["kernel"] == value["distribution"]["kernel"],
                       "original enforcing platform settings differ")
        release = dict(line.split("=", 1) for line in os_before["os_release"].splitlines()
                       if "=" in line and not line.startswith("#"))
        policy.require(release.get("ID", "").strip('"') == "ubuntu"
                       and release.get("VERSION_ID", "").strip('"') == "24.04", "distribution differs")
        before = policy.capture_inputs(value, deadline)
        contract, contract_raw = policy.contract(value, deadline)
        context = contract.kernel_context(deadline)
        policy.require(context["uid_map"].split() == ["0", "0", "4294967295"]
                       and context["gid_map"].split() == ["0", "0", "4294967295"],
                       "administrator must be in the original user namespace")
        packages = run([value["tools"]["dpkg_query"]["path"], "-W",
                        "-f=$"+"{Package}\t$"+"{Version}\n", "systemd", "apparmor"])
        versions = dict(line.split("\t", 1) for line in packages["stdout"].splitlines())
        policy.require(versions == {key: value["distribution"][key] for key in ("systemd", "apparmor")},
                       "actual package versions differ")
        report["manager_before"] = manager_inactive(value, run)
        profiles_before = preflight.os_text("/sys/kernel/security/apparmor/profiles", 1 << 20)
        name = policy.locations(value)["profile_name"]
        policy.require(not any(line.startswith(name + " ") for line in profiles_before.splitlines()),
                       "named profile already exists")
        if phase == "stage":
            stage_images(value, original_sha, contract, report, deadline)
        else:
            policy.digest(stage_sha)
            install_policy(value, original_sha, stage_sha, contract, contract_raw, report, run, deadline)
    except BaseException as error:
        report["error"] = repr(error)
    finally:
        errors = []
        if before is not None:
            try:
                policy.require(policy.capture_inputs(value, deadline) == before, "complete inputs changed")
            except BaseException as error:
                errors.append({"scope": "inputs", "error": repr(error)})
        if os_before is not None:
            try:
                policy.require(preflight.system_observation() == os_before, "original platform settings changed")
            except BaseException as error:
                errors.append({"scope": "platform", "error": repr(error)})
        for row in report["created_files"] + list(report["installer_support"].values()):
            try:
                owner = row["physical"]["st_uid"]
                policy.require(policy.capture(row["path"], row, owner, deadline, trusted=owner == 0) == row,
                               "installed or support file changed")
            except BaseException as error:
                errors.append({"scope": row["path"], "error": repr(error)})
        if profiles_before is not None:
            try:
                profiles_after = preflight.os_text("/sys/kernel/security/apparmor/profiles", 1 << 20)
                expected = profiles_before.splitlines()
                if report["status"] == "PASS_EXPLICIT_IMMUTABLE_INSTALLATION_NOT_QUALIFICATION":
                    expected += [policy.locations(value)["profile_name"] + " (enforce)"]
                policy.require(sorted(profiles_after.splitlines()) == sorted(expected),
                               "loaded profile set changed beyond the successful named installation")
                report.update(profiles_before=profiles_before, profiles_after=profiles_after)
            except BaseException as error:
                errors.append({"scope": "profiles", "error": repr(error)})
        if time.monotonic() > deadline:
            errors.append({"scope": "deadline", "error": "administrator operation300 exceeded"})
        if errors:
            report["status"] = "FAIL"
        report.update(inputs_before=before, original_os_before=os_before, closure_errors=errors,
                      elapsed_seconds=time.monotonic() - started)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--input-sha256", required=True)
    parser.add_argument("--phase", required=True, choices=("stage", "install"))
    parser.add_argument("--stage-sha256")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    path = Path(args.input)
    info = path.lstat()
    policy.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                   and 0 < info.st_size <= policy.MAX_INPUT, "bounded provisioning input required")
    _, raw = policy.capture(str(path), {"bytes": info.st_size, "sha256": args.input_sha256},
                            info.st_uid, time.monotonic() + 20, keep_bytes=True)
    value = policy.load(raw, args.input_sha256)
    if args.apply:
        report = apply(value, raw, args.input_sha256, args.phase, args.stage_sha256)
    else:
        report = {"schema": "hepta.hia.worker-connected-fsverity.installation-plan.v1",
                  "status": "PLAN_ONLY_NO_MUTATION", "mode": policy.MODE, "phase": args.phase,
                  "locations": policy.locations(value), "profile": policy.render_profile(value).decode(),
                  "dropin": policy.render_dropin(value).decode(), "operation_seconds": 300,
                  "filesystem_provisioning": "explicit administrator prerequisite",
                  "manager_lifecycle": "explicit inactive dedicated-account session",
                  "worker_qualified": False}
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"].startswith("PASS_") or report["status"] == "PLAN_ONLY_NO_MUTATION" else 1

if __name__ == "__main__":
    raise SystemExit(main())
