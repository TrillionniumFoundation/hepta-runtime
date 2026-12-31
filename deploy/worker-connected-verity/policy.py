#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Explicit installation inputs and policy for connected-fsverity-v1.

This module renders one named account profile. It grants no executable wildcard
and does not change the distribution policy, mount a filesystem, or change a
manager lifecycle. The administrator supplies an already provisioned filesystem.
"""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
import re
import stat
import time
from pathlib import Path

SOURCE_PATHS = (
    "src/mcp/runtime/hia_worker_entry.py",
    "src/mcp/runtime/hia_worker_connected_exec_v2.py",
    "src/mcp/runtime/hia_worker_verity_image_v1.py",
    "src/mcp/runtime/hia_worker_verity_exec_v1.py",
    "src/mcp/runtime/hia_worker_terminal.py",
    "src/mcp/runtime/hia_worker_terminal_custody.py",
    "src/mcp/runtime/hia_worker_terminal_native.py",
    "src/mcp/runtime/hia_release_terminal.py",
    "src/mcp/runtime/hia_release_ledger_transport.py",
)
SCHEMA = "hepta.hia.worker-connected-fsverity.provision.v1"
MODE = "connected-fsverity-v1"
STAGE_SCHEMA = "hepta.hia.worker-connected-fsverity.staged-images.v1"
ROLES = ("python", "systemd", "executor", "systemctl", "systemd_run",
         "apparmor_parser", "dpkg_query", "dbus")
EXEC_ROLES = ("python", "systemd", "executor", "systemctl", "systemd_run", "dbus", "dpkg_query")
# These are the pinned Noble user-manager daemon properties. The original
# Worker job-unit sandbox properties are a separate, unchanged admission.
PROPERTIES = {"ProtectControlGroups": "no", "NoNewPrivileges": "no",
              "Delegate": "yes", "Restart": "no", "KillMode": "mixed"}
FIELDS = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
MAX_INPUT = 1 << 20

def require(value, message):
    if not value:
        raise ValueError("connected fs-verity installation: " + message)

def guard(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("connected fs-verity installation deadline expired")

def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()

def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "non-finite JSON"))

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
            and value != "0" * 64, "complete SHA256 required")
    return value

def integer(value, low, high):
    require(type(value) is int and low <= value <= high, "bounded integer required")
    return value

def path(value):
    require(type(value) is str and 0 < len(value) <= 4096
            and re.fullmatch("/[A-Za-z0-9_./:+@-]+", value)
            and not value.endswith("/") and "//" not in value
            and all(x not in ("", ".", "..") for x in value.split("/")[1:]),
            "canonical absolute path required")
    return value

def pin(value, limit=1 << 30):
    require(type(value) is dict and set(value) == {"path", "bytes", "sha256"},
            "complete file pin required")
    path(value["path"])
    integer(value["bytes"], 1, limit)
    digest(value["sha256"])
    return value

def physical(info):
    return {key: getattr(info, key) for key in FIELDS}

def validate(value):
    require(type(value) is dict and set(value) == {
        "schema", "mode", "deployment", "account", "runtime", "runtime_sources",
        "images", "tools", "distribution", "original_policy", "manager_template"},
        "provisioning fields differ")
    require(value["schema"] == SCHEMA and value["mode"] == MODE,
            "explicit connected-fsverity-v1 provisioning required")
    require(type(value["deployment"]) is str
            and re.fullmatch("[a-z][a-z0-9-]{0,63}", value["deployment"]),
            "deployment name differs")
    account = value["account"]
    require(type(account) is dict and set(account) == {"uid", "gid", "name"},
            "dedicated account fields differ")
    integer(account["uid"], 1000, 60000)
    integer(account["gid"], 1000, 60000)
    require(type(account["name"]) is str
            and re.fullmatch("[a-z_][a-z0-9_-]{0,30}", account["name"]),
            "dedicated account name differs")
    runtime = value["runtime"]
    require(type(runtime) is dict and set(runtime) == {"root", "commit", "tree"},
            "normal Runtime identity required")
    path(runtime["root"])
    for key in ("commit", "tree"):
        require(type(runtime[key]) is str and re.fullmatch("[0-9a-f]{40}", runtime[key])
                and runtime[key] != "0" * 40, "normal Git identity differs")
    require(type(value["runtime_sources"]) is dict
            and set(value["runtime_sources"]) == set(SOURCE_PATHS),
            "complete compiled source closure required")
    for relative, row in value["runtime_sources"].items():
        pin(row, 1 << 20)
        require(row["path"] == runtime["root"] + "/" + relative,
                "compiled source is outside the selected normal Runtime")
    images = value["images"]
    require(type(images) is list and 1 <= len(images) <= 16,
            "bounded administrator image inventory required")
    hashes, paths = [], set()
    for row in images:
        pin(row, 1 << 20)
        integer(row["bytes"], 184, 1 << 20)
        hashes.append(row["sha256"])
        require(row["path"] not in paths, "duplicate image input")
        paths.add(row["path"])
    require(hashes == sorted(set(hashes)), "images must have unique sorted hashes")
    require(type(value["tools"]) is dict and set(value["tools"]) == set(ROLES),
            "all eight fixed platform tools required")
    for row in value["tools"].values():
        pin(row)
    require(len({row["path"] for row in value["tools"].values()}) == len(ROLES),
            "platform roles alias")
    for role, expected in (("systemd", "/usr/lib/systemd/systemd"),
                           ("executor", "/usr/lib/systemd/systemd-executor"),
                           ("apparmor_parser", "/usr/sbin/apparmor_parser")):
        require(value["tools"][role]["path"] == expected, "platform tool placement differs")
    distribution = value["distribution"]
    require(type(distribution) is dict
            and set(distribution) == {"id", "version_id", "kernel", "systemd", "apparmor"}
            and distribution["id"] == "ubuntu" and distribution["version_id"] == "24.04",
            "Ubuntu 24.04 installation required")
    for role in ("kernel", "systemd", "apparmor"):
        require(type(distribution[role]) is str
                and re.fullmatch("[A-Za-z0-9_.:+~-]{1,128}", distribution[role]),
                "actual package and kernel versions required")
    for role, expected in (("original_policy", "/etc/apparmor.d/unprivileged_userns"),
                           ("manager_template", "/usr/lib/systemd/system/user@.service")):
        pin(value[role], 1 << 20)
        require(value[role]["path"] == expected, "original isolation input differs")
    return value

def load(raw, expected):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT, "provisioning input is too large")
    digest(expected)
    require(sha(raw) == expected, "provisioning input bytes differ")
    value = validate(parse(raw))
    require(raw == canonical(value), "canonical provisioning input required")
    return value

def locations(value):
    validate(value)
    deployment = value["deployment"]
    uid = value["account"]["uid"]
    configuration = "/etc/hepta-worker-connected-verity/" + deployment
    mount = "/opt/hepta-worker-connected-verity/" + deployment
    name = "hepta-connected-verity-" + deployment
    return {"configuration": configuration, "mount": mount, "images": mount + "/images",
            "manifest": configuration + "/manifest.json", "stage": mount + "/STAGED.json",
            "image_contract": configuration + "/image_contract.py",
            "preflight": configuration + "/preflight.py",
            "profile_name": name, "profile": "/etc/apparmor.d/" + name,
            "dropin_dir": "/etc/systemd/system/user@" + str(uid) + ".service.d",
            "dropin": "/etc/systemd/system/user@" + str(uid)
                       + ".service.d/70-hepta-connected-verity-" + deployment + ".conf",
            "manager_unit": "user@" + str(uid) + ".service"}

def render_profile(value):
    loc = locations(value)
    lines = [
        "# Explicit connected-fsverity-v1; the distribution profile is unchanged.",
        "# Runtime pins and image digests are in the root-owned canonical manifest.",
        "abi <abi/4.0>,",
        "profile " + loc["profile_name"] + " {",
        "  capability sys_admin,",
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
    # AppArmor capability permission does not grant a process a kernel capability.
    # Only sys_admin was necessary for the original private uid/gid mapping.
    for executable in sorted({value["tools"][role]["path"] for role in EXEC_ROLES}):
        lines.append('  "' + executable + '" ix,')
    for row in value["images"]:
        lines.append('  "' + loc["images"] + "/" + row["sha256"] + '.elf" ix,')
    lines += ["}", ""]
    return "\n".join(lines).encode()

def render_dropin(value):
    loc = locations(value)
    # No manifest self-hash cycle: the root file is authenticated by ownership
    # during manager pre-start. Runtime admission additionally requires its SHA.
    return ("[Service]\nAppArmorProfile=" + loc["profile_name"]
            + "\nExecStartPre=" + value["tools"]["python"]["path"]
            + " -I -B " + loc["preflight"] + " --manifest " + loc["manifest"]
            + " --before-manager\n").encode()

def open_input(filename, expected, owner, deadline, *, trusted=False):
    path(filename)
    pin({"path": filename, "bytes": expected["bytes"], "sha256": expected["sha256"]})
    opened = []
    try:
        current = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        opened.append(current)
        components = filename.split("/")[1:]
        for index, name in enumerate(components):
            guard(deadline)
            info = os.fstat(current)
            require(stat.S_ISDIR(info.st_mode), "input ancestor is not a directory")
            if trusted:
                require(info.st_uid == info.st_gid == 0 and not stat.S_IMODE(info.st_mode) & 0o022,
                        "input ancestor is not administrator protected")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            if index < len(components) - 1:
                flags |= os.O_DIRECTORY
            current = os.open(name, flags, dir_fd=current)
            opened.append(current)
        before = physical(os.fstat(current))
        require(stat.S_ISREG(before["st_mode"]) and before["st_nlink"] == 1
                and before["st_uid"] == owner and before["st_size"] == expected["bytes"]
                and not stat.S_IMODE(before["st_mode"]) & 0o022,
                "input type, owner, extent, links or write permission differs")
        return current, before, opened
    except BaseException:
        for descriptor in reversed(opened):
            os.close(descriptor)
        raise

def capture(filename, expected, owner, deadline, *, trusted=False, keep_bytes=False):
    fd, before, opened = open_input(filename, expected, owner, deadline, trusted=trusted)
    parts = [] if keep_bytes else None
    state = hashlib.sha256()
    count = 0
    primary = None
    try:
        while count < before["st_size"]:
            guard(deadline)
            chunk = os.read(fd, min(1 << 20, before["st_size"] - count))
            require(chunk, "input ended before its original extent")
            count += len(chunk)
            state.update(chunk)
            if parts is not None:
                parts.append(chunk)
        require(not os.read(fd, 1) and state.hexdigest() == expected["sha256"],
                "complete input bytes differ")
        row = {"path": filename, "bytes": count, "sha256": state.hexdigest(), "physical": before}
        return (row, b"".join(parts)) if keep_bytes else row
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            guard(deadline)
            require(physical(os.fstat(fd)) == before, "input changed while held")
            for index, name in enumerate(filename.split("/")[1:]):
                named = os.stat(name, dir_fd=opened[index], follow_symlinks=False)
                held = os.fstat(opened[index + 1])
                require((named.st_dev, named.st_ino, named.st_uid, named.st_gid, named.st_mode)
                        == (held.st_dev, held.st_ino, held.st_uid, held.st_gid, held.st_mode),
                        "input name changed while held")
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("input closure: " + repr(error))
        finally:
            for descriptor in reversed(opened):
                os.close(descriptor)

def capture_inputs(value, deadline):
    result = {}
    for role, row in value["tools"].items():
        actual = capture(row["path"], row, 0, deadline, trusted=True)
        require(stat.S_IMODE(actual["physical"]["st_mode"]) & 0o111, "platform tool is not executable")
        result["tool:" + role] = actual
    for key in ("original_policy", "manager_template"):
        row = value[key]
        result[key] = capture(row["path"], row, 0, deadline, trusted=True)
    for relative, row in value["runtime_sources"].items():
        result["source:" + relative] = capture(row["path"], row, value["account"]["uid"], deadline)
    for index, row in enumerate(value["images"]):
        result["image:" + str(index)] = capture(row["path"], row, value["account"]["uid"], deadline)
    return result

def contract(value, deadline):
    relative = "src/mcp/runtime/hia_worker_verity_image_v1.py"
    expected = value["runtime_sources"][relative]
    _, raw = capture(expected["path"], expected, value["account"]["uid"], deadline, keep_bytes=True)
    spec = importlib.util.spec_from_loader("_installed_verity_contract", loader=None)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, "<pinned-runtime:verity-image-v1>", "exec", dont_inherit=True, optimize=0),
         module.__dict__)
    require(module.MODE == MODE, "compiled image contract mode differs")
    return module, raw
