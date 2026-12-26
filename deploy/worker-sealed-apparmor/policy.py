#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Closed administrator input and named AppArmor policy for sealed Worker launch.

This policy grants execution by a fixed memfd name inside one selected account's
manager. Image content authority remains with the original captured-byte custody
implementation; an AppArmor path rule is not an executable hash check.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

SCHEMA = "hepta.worker.sealed-apparmor-install.v1"
SELECTION = "administrator-installed-sealed-user-manager-v1"
SOURCE_PATHS = (
    "src/mcp/runtime/jobs.rs",
    "src/mcp/runtime/hia_worker_entry.py",
    "src/mcp/runtime/hia_worker_terminal.py",
    "src/mcp/runtime/hia_worker_terminal_native.py",
    "src/mcp/runtime/hia_worker_terminal_custody.py",
    "src/mcp/runtime/hia_release_terminal.py",
    "src/mcp/runtime/hia_release_ledger_transport.py",
    "hia/authoring/worker_terminal_failure_v1/protocol.py",
)
TOOL_ROLES = ("python", "systemd", "executor", "systemctl", "systemd_run",
              "apparmor_parser", "dpkg_query", "dbus")
EXECUTABLE_ROLES = ("python", "systemd", "executor", "systemctl", "systemd_run", "dbus", "dpkg_query")
MAX_INPUT = 1 << 20
MAX_MEMBER = 1 << 30
MANAGER_PROPERTIES = {
    "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "Delegate": "no",
    "Restart": "no", "KillMode": "control-group",
}
PHYSICAL_KEYS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                 "st_size", "st_mtime_ns", "st_ctime_ns")


class Refused(ValueError):
    """The explicit installation or observation contract is not satisfied."""


def require(value, message):
    if not value:
        raise Refused(message)


def closed(value, keys, name):
    require(type(value) is dict and set(value) == set(keys), name + " fields differ")
    return value


def exact_integer(value, low, high, name):
    require(type(value) is int and low <= value <= high, name + " is out of range")
    return value


def safe_path(value, name):
    require(type(value) is str and len(value) <= 4096, name + " is not a path")
    require(re.fullmatch(r"/[A-Za-z0-9_./:+@-]+", value) is not None,
            name + " contains policy or unit syntax")
    require(str(Path(value)) == value and "//" not in value
            and all(p not in (".", "..") for p in value.split("/")[1:]),
            name + " is not an absolute normalized path")
    return value


def pin(value, name):
    closed(value, ("path", "bytes", "sha256"), name)
    safe_path(value["path"], name)
    exact_integer(value["bytes"], 1, MAX_MEMBER, name + " bytes")
    require(type(value["sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None,
            name + " digest is invalid")
    return value


def duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise Refused("non-finite JSON number: " + value)


def load_manifest(raw, expected_sha256):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT, "manifest size invalid")
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha256 or "") is not None,
            "explicit manifest digest required")
    require(hashlib.sha256(raw).hexdigest() == expected_sha256,
            "administrator manifest digest differs")
    try:
        value = json.loads(raw, object_pairs_hook=duplicates, parse_constant=reject_constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise Refused("invalid administrator JSON") from exc
    return validate(value)


def validate(value):
    closed(value, ("schema", "selection", "task_id", "boot_id", "account", "runtime",
                   "tools", "sources", "images", "distribution", "original_policy",
                   "manager_template"), "manifest")
    require(value["schema"] == SCHEMA and value["selection"] == SELECTION,
            "explicit supported installation selection required")
    require(type(value["task_id"]) is str
            and re.fullmatch(r"[a-z][a-z0-9-]{7,47}", value["task_id"]) is not None,
            "task identifier invalid")
    require(type(value["boot_id"]) is str
            and re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",
                             value["boot_id"]) is not None, "boot identity invalid")
    account = closed(value["account"], ("uid", "gid", "name"), "account")
    exact_integer(account["uid"], 1000, 60000, "dedicated non-root uid")
    exact_integer(account["gid"], 1000, 60000, "dedicated non-root gid")
    require(type(account["name"]) is str
            and re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", account["name"]) is not None,
            "account name invalid")
    runtime = closed(value["runtime"], ("root", "commit", "tree"), "runtime")
    safe_path(runtime["root"], "runtime root")
    for field in ("commit", "tree"):
        require(type(runtime[field]) is str
                and re.fullmatch(r"[0-9a-f]{40}", runtime[field]) is not None,
                "runtime " + field + " invalid")
    closed(value["tools"], TOOL_ROLES, "tool roles")
    for role, item in value["tools"].items():
        pin(item, role)
    require(len({x["path"] for x in value["tools"].values()}) == len(TOOL_ROLES),
            "tool roles alias one another")
    require(value["tools"]["systemd"]["path"] == "/usr/lib/systemd/systemd"
            and value["tools"]["executor"]["path"] == "/usr/lib/systemd/systemd-executor",
            "unsupported systemd executable placement")
    require(value["tools"]["apparmor_parser"]["path"] == "/usr/sbin/apparmor_parser",
            "unsupported policy parser placement")
    closed(value["sources"], SOURCE_PATHS, "original compiled source bindings")
    for relative, item in value["sources"].items():
        pin(item, relative)
        require(item["path"] == runtime["root"] + "/" + relative,
                "source is outside selected normal Runtime")
    require(type(value["images"]) is list and 1 <= len(value["images"]) <= 16,
            "bounded selected image list required")
    image_paths, image_hashes = set(), set()
    for item in value["images"]:
        pin(item, "selected image")
        require(item["path"] not in image_paths and item["sha256"] not in image_hashes,
                "duplicate selected image")
        image_paths.add(item["path"])
        image_hashes.add(item["sha256"])
    distribution = closed(value["distribution"], ("id", "version_id", "systemd",
                                                   "apparmor", "kernel"), "distribution")
    require(distribution["id"] == "ubuntu" and distribution["version_id"] == "24.04",
            "this installation profile selects Ubuntu 24.04")
    for field in ("systemd", "apparmor", "kernel"):
        require(type(distribution[field]) is str and 1 <= len(distribution[field]) <= 128
                and re.fullmatch(r"[A-Za-z0-9_.:+~-]+", distribution[field]) is not None,
                "distribution version invalid")
    pin(value["original_policy"], "original enforcing policy")
    require(value["original_policy"]["path"] == "/etc/apparmor.d/unprivileged_userns",
            "original user namespace policy path differs")
    pin(value["manager_template"], "original user manager template")
    require(value["manager_template"]["path"] == "/usr/lib/systemd/system/user@.service",
            "original user manager template path differs")
    return value


def locations(manifest):
    validate(manifest)
    task = manifest["task_id"]
    name = "hepta-sealed-" + task
    root = "/opt/hepta-worker-sealed/" + task
    return {
        "profile_name": name,
        "profile": "/etc/apparmor.d/" + name,
        "root": root,
        "manifest": root + "/MANIFEST.json",
        "policy_module": root + "/policy.py",
        "preflight": root + "/preflight.py",
        "disconnected": "/run/hepta-worker-sealed/" + task + "/disconnected",
        "dropin_dir": "/etc/systemd/system/user@"
                      + str(manifest["account"]["uid"]) + ".service.d",
        "dropin": "/etc/systemd/system/user@" + str(manifest["account"]["uid"])
                  + ".service.d/90-" + name + ".conf",
        "manager_unit": "user@" + str(manifest["account"]["uid"]) + ".service",
    }


def render_profile(manifest, manifest_sha256):
    loc = locations(manifest)
    require(re.fullmatch(r"[0-9a-f]{64}", manifest_sha256 or "") is not None,
            "manifest digest required")
    # No attachment to a shared Python or systemd path. The administrator selects
    # this named profile only for the dedicated user@UID.service instance.
    lines = [
        "# Explicit sealed Worker installation; original policy is unchanged.",
        "# Administrator manifest SHA256: " + manifest_sha256,
        "abi <abi/4.0>,",
        "profile " + loc["profile_name"] + " flags=(attach_disconnected.path="
        + loc["disconnected"] + "/) {",
        # systemd writes setgroups in its owned user namespace before the ID maps.
        # This LSM permission does not grant capabilities in the initial namespace.
        "  audit capability sys_admin,",
        "  audit deny change_profile,",
        "  allow network,",
        "  allow signal,",
        "  allow dbus,",
        '  "/" r,',
        "  allow file rwlkm /**,",
        "  allow unix,",
        "  allow mqueue,",
        "  allow ptrace,",
        "  allow userns,",
    ]
    for path in sorted({manifest["tools"][r]["path"] for r in EXECUTABLE_ROLES}):
        lines.append('  "' + path + '" ix,')
    lines.append('  "' + loc["disconnected"] + '/memfd:hepta-selected-worker-entry" ix,')
    lines.extend(("}", ""))
    return "\n".join(lines).encode()


def render_dropin(manifest, manifest_sha256):
    loc = locations(manifest)
    python = manifest["tools"]["python"]["path"]
    return (
        "[Service]\n"
        "AppArmorProfile=" + loc["profile_name"] + "\n"
        "ExecStartPre=" + python + " -I -B " + loc["preflight"]
        + " --manifest " + loc["manifest"] + " --manifest-sha256 " + manifest_sha256
        + " --before-manager\n"
    ).encode()


def physical(value):
    return {key: getattr(value, key) for key in PHYSICAL_KEYS}


def open_regular(path, expected, owner=None, trusted_tree=False):
    """Open every component with NOFOLLOW and retain the bound final descriptor."""
    safe_path(str(path), "input")
    components = Path(path).parts[1:]
    current = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in components[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY
                            | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current)
            os.close(current)
            current = child
            if trusted_tree:
                info = os.fstat(current)
                require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) & 0o022 == 0,
                        "root-owned immutable ancestor required")
        fd = os.open(components[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=current)
    finally:
        os.close(current)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "single-link regular input required")
        require(owner is None or info.st_uid == owner, "input owner differs")
        require(stat.S_IMODE(info.st_mode) & 0o022 == 0, "input is group/world writable")
        require(info.st_size == expected["bytes"], "input length differs")
        return fd, physical(info)
    except BaseException:
        os.close(fd)
        raise


def capture(path, expected, owner=None, trusted_tree=False, keep_bytes=False):
    fd, before = open_regular(path, expected, owner, trusted_tree)
    parts = [] if keep_bytes else None
    digest = hashlib.sha256()
    count = 0
    try:
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            count += len(block)
            require(count <= expected["bytes"], "input grew")
            digest.update(block)
            if parts is not None:
                parts.append(block)
        require(count == expected["bytes"] and digest.hexdigest() == expected["sha256"],
                "input bytes differ")
        require(physical(os.fstat(fd)) == before, "input changed while held")
        require(physical(Path(path).lstat()) == before, "input name no longer identifies held file")
    finally:
        os.close(fd)
    result = {"path": str(path), "bytes": count, "sha256": digest.hexdigest(),
              "physical": before}
    return (result, b"".join(parts)) if keep_bytes else result
