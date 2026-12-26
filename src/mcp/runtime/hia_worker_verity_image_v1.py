# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Closed root-installed fs-verity image contract for an explicit Worker mode.

This module never formats or mounts a filesystem, loads policy, changes
credentials, creates an image, or enables a fallback. Installation is a
separate administrator operation. Every execution uses a held, verified inode.
"""
import contextlib
import fcntl
import hashlib
import json
import math
import os
import re
import stat
import struct
import time

MANIFEST_SCHEMA = "hepta.hia.worker-connected-fsverity.installation.v1"
MODE = "connected-fsverity-v1"
MAX_MANIFEST = 65536
MAX_IMAGE = 1 << 20
FS_IOC_ENABLE_VERITY = 0x40806685
FS_IOC_MEASURE_VERITY = 0xc0046686
FS_IOC_GETFLAGS = 0x80086601
FS_VERITY_FL = 0x00100000
FIELDS = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
MANIFEST_KEYS = {"schema", "mode", "deployment", "uid", "gid", "boot_id",
                 "initial_user_namespace", "profile", "image_root", "images",
                 "runtime_sources", "tools", "distribution", "original_policy",
                 "manager_template", "policy", "dropin", "installed_support"}
IMAGE_KEYS = {"path", "bytes", "sha256", "physical", "verity"}

def require(value, message):
    if not value:
        raise ValueError("connected fs-verity Worker: " + message)

def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")

def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "non-finite JSON"))

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def sha(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
            and value != "0" * 64, "complete SHA256 identity required")
    return value

def integer(value, minimum=0, maximum=(1 << 64) - 1):
    require(type(value) is int and minimum <= value <= maximum,
            "bounded integer required")
    return value

def absolute(path):
    require(type(path) is str and 0 < len(path) <= 4096
            and re.fullmatch("/[A-Za-z0-9_./:+@-]+", path)
            and not path.endswith("/") and "//" not in path,
            "canonical absolute installation path required")
    require(all(part not in ("", ".", "..") for part in path.split("/")[1:]),
            "installation path components differ")
    return path

def guard(deadline, cancelled=lambda: False):
    require(type(deadline) in (int, float) and math.isfinite(deadline) and deadline > 0, "finite original deadline required")
    if cancelled():
        raise RuntimeError("connected fs-verity Worker: original cancellation")
    if time.monotonic() >= deadline:
        raise TimeoutError("connected fs-verity Worker: original deadline expired")

def physical(info):
    return {key: getattr(info, key) for key in FIELDS}

def physical_value(value):
    require(type(value) is dict and set(value) == set(FIELDS),
            "complete physical identity required")
    for key in FIELDS:
        integer(value[key])
    return value

def _text(path, maximum, deadline):
    guard(deadline)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        raw = os.read(fd, maximum + 1)
        require(len(raw) <= maximum and not os.read(fd, 1), "kernel field exceeds bound")
        return raw.decode("ascii", errors="strict")
    finally:
        os.close(fd)

def kernel_context(deadline):
    boot = _text("/proc/sys/kernel/random/boot_id", 64, deadline).strip()
    require(re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot),
            "kernel boot identity differs")
    guard(deadline)
    namespace = os.readlink("/proc/self/ns/user")
    require(re.fullmatch(r"user:\[[0-9]+\]", namespace), "user namespace unavailable")
    uid_map = _text("/proc/self/uid_map", 4096, deadline)
    gid_map = _text("/proc/self/gid_map", 4096, deadline)
    return {"boot_id": boot, "user_namespace": namespace,
            "uid_map": uid_map, "gid_map": gid_map}

def _id_in_view(identifier, mapping, overflow, deadline):
    rows = []
    for line in mapping.splitlines():
        parts = line.split()
        require(len(parts) == 3 and all(re.fullmatch("[0-9]+", x) for x in parts),
                "kernel ID mapping differs")
        inside, outside, count = map(int, parts)
        require(count > 0 and inside + count <= 1 << 32
                and outside + count <= 1 << 32, "kernel ID extent differs")
        rows.append((inside, outside, count))
    require(rows, "empty kernel ID map")
    matches = [inside + identifier - outside for inside, outside, count in rows
               if outside <= identifier < outside + count]
    require(len(matches) <= 1, "overlapping kernel ID map")
    if matches:
        return matches[0]
    value = _text("/proc/sys/kernel/" + overflow, 32, deadline).strip()
    require(re.fullmatch("[0-9]+", value), "kernel overflow ID unavailable")
    return integer(int(value), 1, (1 << 32) - 1)

def _view_ids(manifest, context, deadline, original_namespace=False):
    require(context["boot_id"] == manifest["boot_id"],
            "installation belongs to another boot")
    if context["user_namespace"] == manifest["initial_user_namespace"]:
        require(context["uid_map"].split() == ["0", "0", "4294967295"]
                and context["gid_map"].split() == ["0", "0", "4294967295"],
                "administrator capture is not in the initial user namespace")
        return 0, 0
    require(not original_namespace, "administrator capture requires its initial namespace")
    require(context["uid_map"].split() == [str(manifest["uid"]), str(manifest["uid"]), "1"]
            and context["gid_map"].split() == [str(manifest["gid"]), str(manifest["gid"]), "1"],
            "original private user mapping differs")
    return (_id_in_view(0, context["uid_map"], "overflowuid", deadline),
            _id_in_view(0, context["gid_map"], "overflowgid", deadline))

def validate_manifest(value):
    require(type(value) is dict and set(value) == MANIFEST_KEYS,
            "installation fields differ")
    require(value["schema"] == MANIFEST_SCHEMA and value["mode"] == MODE,
            "explicit immutable-image installation mode required")
    deployment = value["deployment"]
    require(type(deployment) is str and re.fullmatch("[a-z][a-z0-9-]{0,63}", deployment),
            "deployment name differs")
    integer(value["uid"], 1, (1 << 32) - 2)
    integer(value["gid"], 1, (1 << 32) - 2)
    require(type(value["boot_id"]) is str
            and re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value["boot_id"]),
            "installation boot identity differs")
    require(type(value["initial_user_namespace"]) is str
            and re.fullmatch(r"user:\[[0-9]+\]", value["initial_user_namespace"]),
            "initial user namespace identity differs")
    require(value["profile"] == "hepta-connected-verity-" + deployment,
            "named administrator profile differs")
    root = "/opt/hepta-worker-connected-verity/" + deployment + "/images"
    require(value["image_root"] == root, "fixed administrator image root differs")
    rows = value["images"]
    require(type(rows) is list and 1 <= len(rows) <= 16, "bounded image inventory required")
    digests = []
    for row in rows:
        require(type(row) is dict and set(row) == IMAGE_KEYS, "image row fields differ")
        pin = sha(row["sha256"])
        integer(row["bytes"], 184, MAX_IMAGE)
        require(row["path"] == root + "/" + pin + ".elf", "content-named image path differs")
        info = physical_value(row["physical"])
        require(info["st_dev"] > 0 and info["st_ino"] > 0 and info["st_uid"] == 0
                and info["st_gid"] == 0 and stat.S_ISREG(info["st_mode"])
                and stat.S_IMODE(info["st_mode"]) == 0o555 and info["st_nlink"] == 1
                and info["st_size"] == row["bytes"], "root image identity differs")
        verity = row["verity"]
        require(type(verity) is dict and set(verity) == {"algorithm", "digest", "block_size"}
                and type(verity["algorithm"]) is int and verity["algorithm"] == 1
                and type(verity["block_size"]) is int and verity["block_size"] == 4096,
                "supported fs-verity descriptor required")
        sha(verity["digest"])
        digests.append(pin)
    require(digests == sorted(set(digests)), "canonical unique image inventory required")
    sources = value["runtime_sources"]
    require(type(sources) is dict and sources, "compiled Runtime source closure required")
    for path, row in sources.items():
        require(type(path) is str and path.startswith("src/mcp/runtime/")
                and re.fullmatch("[A-Za-z0-9_./-]+", path)
                and ".." not in path.split("/"), "Runtime source member differs")
        require(type(row) is dict and set(row) == {"bytes", "sha256"},
                "Runtime source pin fields differ")
        integer(row["bytes"], 1, 1 << 20)
        sha(row["sha256"])
    for key, path in (("policy", "/etc/apparmor.d/" + value["profile"]),
                      ("dropin", "/etc/systemd/system/user@" + str(value["uid"])
                       + ".service.d/70-hepta-connected-verity-" + deployment + ".conf")):
        row = value[key]
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256"},
                "administrator policy pin fields differ")
        require(row["path"] == path, "administrator policy path differs")
        integer(row["bytes"], 1, 65536)
        sha(row["sha256"])
    support = value["installed_support"]
    require(type(support) is dict and set(support) == {"image_contract", "preflight"},
            "complete installed preflight source pins required")
    for role, filename in (("image_contract", "image_contract.py"), ("preflight", "preflight.py")):
        row = support[role]
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256"}
                and row["path"] == "/etc/hepta-worker-connected-verity/" + deployment + "/" + filename,
                "installed preflight path differs")
        integer(row["bytes"], 1, 1 << 20)
        sha(row["sha256"])
    require(support["image_contract"]["sha256"]
            == sources["src/mcp/runtime/hia_worker_verity_image_v1.py"]["sha256"]
            and support["image_contract"]["bytes"]
            == sources["src/mcp/runtime/hia_worker_verity_image_v1.py"]["bytes"],
            "installed preflight image contract differs from the compiled source")
    tools = value["tools"]
    roles = {"python", "systemd", "executor", "systemctl", "systemd_run",
             "apparmor_parser", "dpkg_query", "dbus"}
    require(type(tools) is dict and set(tools) == roles, "complete fixed tool roles required")
    paths = set()
    for name, row in tools.items():
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256"},
                "fixed tool row differs")
        absolute(row["path"])
        integer(row["bytes"], 1, 1 << 30)
        sha(row["sha256"])
        require(row["path"] not in paths, "tool role aliases another role")
        paths.add(row["path"])
    for name, path in (("systemd", "/usr/lib/systemd/systemd"),
                       ("executor", "/usr/lib/systemd/systemd-executor"),
                       ("apparmor_parser", "/usr/sbin/apparmor_parser")):
        require(tools[name]["path"] == path, "fixed platform tool path differs")
    distribution = value["distribution"]
    require(type(distribution) is dict
            and set(distribution) == {"id", "version_id", "kernel", "systemd", "apparmor"}
            and distribution["id"] == "ubuntu" and distribution["version_id"] == "24.04",
            "explicit Ubuntu 24.04 platform required")
    for name in ("kernel", "systemd", "apparmor"):
        require(type(distribution[name]) is str
                and re.fullmatch("[A-Za-z0-9_.:+~-]{1,128}", distribution[name]),
                "exact platform version required")
    for name, path in (("original_policy", "/etc/apparmor.d/unprivileged_userns"),
                       ("manager_template", "/usr/lib/systemd/system/user@.service")):
        row = value[name]
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256"}
                and row["path"] == path, "original isolation input differs")
        integer(row["bytes"], 1, 1 << 20)
        sha(row["sha256"])
    return value

@contextlib.contextmanager
def open_root_path(path, uid, gid, deadline, *, directory=False):
    absolute(path)
    opened = []
    try:
        parent = os.open("/", os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW)
        opened.append(parent)
        components = path.split("/")[1:]
        for index, component in enumerate(components):
            guard(deadline)
            info = os.fstat(parent)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == gid
                    and stat.S_IMODE(info.st_mode) & 0o022 == 0,
                    "installation ancestor is not administrator protected")
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            if index < len(components) - 1 or directory:
                flags |= os.O_DIRECTORY
            child = os.open(component, flags, dir_fd=parent)
            opened.append(child)
            parent = child
        primary = None
        try:
            yield parent
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                guard(deadline)
                # Check held names on both successful and exceptional exits.
                for index, component in enumerate(components):
                    named = os.stat(component, dir_fd=opened[index], follow_symlinks=False)
                    held = os.fstat(opened[index + 1])
                    require((named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid)
                            == (held.st_dev, held.st_ino, held.st_mode, held.st_uid, held.st_gid),
                            "installation name changed while held")
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note("held installation closure: " + repr(error))
    finally:
        for fd in reversed(opened):
            os.close(fd)

def read_exact(fd, maximum, deadline, cancelled=lambda: False):
    guard(deadline, cancelled)
    before = physical(os.fstat(fd))
    require(stat.S_ISREG(before["st_mode"]) and 0 < before["st_size"] <= maximum
            and before["st_nlink"] == 1, "bounded single-link regular input required")
    parts = []
    offset = 0
    while offset < before["st_size"]:
        guard(deadline, cancelled)
        chunk = os.pread(fd, min(65536, before["st_size"] - offset), offset)
        require(chunk, "input ended before its admitted extent")
        parts.append(chunk)
        offset += len(chunk)
    require(not os.pread(fd, 1, offset) and physical(os.fstat(fd)) == before,
            "input changed while held")
    guard(deadline, cancelled)
    return b"".join(parts), before

def measure(fd, deadline, cancelled=lambda: False):
    guard(deadline, cancelled)
    raw = bytearray(struct.pack("<HH", 0, 32) + bytes(32))
    fcntl.ioctl(fd, FS_IOC_MEASURE_VERITY, raw, True)
    algorithm, size = struct.unpack("<HH", raw[:4])
    flags = bytearray(8)
    fcntl.ioctl(fd, FS_IOC_GETFLAGS, flags, True)
    require(algorithm == 1 and size == 32
            and struct.unpack("<Q", flags)[0] & FS_VERITY_FL,
            "kernel did not establish SHA256 fs-verity")
    guard(deadline, cancelled)
    return {"algorithm": algorithm, "digest": raw[4:].hex(), "block_size": 4096}

def expected_physical(row, ids):
    expected = dict(row)
    expected["st_uid"], expected["st_gid"] = ids
    return expected

def capture_image(fd, row, ids, deadline, cancelled=lambda: False):
    expected = expected_physical(row["physical"], ids)
    require(physical(os.fstat(fd)) == expected, "installed image inode differs")
    require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
            "image descriptor is not read-only")
    flags = os.fstatvfs(fd).f_flag
    require(flags & os.ST_RDONLY and flags & os.ST_NOSUID and flags & os.ST_NODEV
            and not flags & os.ST_NOEXEC, "explicit read-only nosuid nodev image mount required")
    before = measure(fd, deadline, cancelled)
    require(before == row["verity"], "kernel verity identity differs")
    raw, actual = read_exact(fd, MAX_IMAGE, deadline, cancelled)
    require(len(raw) == row["bytes"] and digest(raw) == row["sha256"]
            and actual == expected and measure(fd, deadline, cancelled) == before,
            "complete immutable image changed")
    return raw, actual

def capture_installation(path, expected_sha256, deadline):
    """First admission only: establish root authority before entering userns."""
    sha(expected_sha256)
    context = kernel_context(deadline)
    require(context["uid_map"].split() == ["0", "0", "4294967295"]
            and context["gid_map"].split() == ["0", "0", "4294967295"],
            "initial user namespace required for administrator admission")
    with open_root_path(path, 0, 0, deadline) as fd:
        raw, info = read_exact(fd, MAX_MANIFEST, deadline)
        require(info["st_uid"] == info["st_gid"] == 0
                and stat.S_IMODE(info["st_mode"]) == 0o444,
                "administrator manifest is not a root-owned read-only file")
        require(digest(raw) == expected_sha256, "administrator manifest bytes differ")
        value = validate_manifest(parse(raw))
        require(raw == canonical(value)
                and path == "/etc/hepta-worker-connected-verity/" + value["deployment"] + "/manifest.json",
                "canonical administrator manifest path or bytes differ")
        ids = _view_ids(value, context, deadline, original_namespace=True)
        require(os.getuid() == os.geteuid() == value["uid"]
                and os.getgid() == os.getegid() == value["gid"],
                "configured operator identity differs")
        status = _text("/proc/self/status", 16384, deadline)
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            require(key in fields and re.fullmatch("[0-9a-fA-F]+", fields[key].strip())
                    and int(fields[key], 16) == 0,
                    "operator carries a capability in the initial user namespace")
        require(fields.get("Uid", "").split() == [str(value["uid"])] * 4
                and fields.get("Gid", "").split() == [str(value["gid"])] * 4,
                "kernel operator credential tuple differs")
        for row in value["images"]:
            with open_root_path(row["path"], *ids, deadline) as image:
                capture_image(image, row, ids, deadline)
        require(os.uname().release == value["distribution"]["kernel"],
                "installed kernel version differs")
        for row in list(value["tools"].values()) + [value["original_policy"], value["manager_template"]]:
            with open_root_path(row["path"], *ids, deadline) as tool:
                data, observed = read_exact(tool, 1 << 30, deadline)
                require(observed["st_uid"] == observed["st_gid"] == 0
                        and not stat.S_IMODE(observed["st_mode"]) & 0o022
                        and len(data) == row["bytes"] and digest(data) == row["sha256"],
                        "installed platform tool or original isolation input changed")
        support_rows = [(value[key], 0o644) for key in ("policy", "dropin")]
        support_rows += [(row, 0o444) for row in value["installed_support"].values()]
        for row, mode in support_rows:
            with open_root_path(row["path"], *ids, deadline) as policy:
                data, observed = read_exact(policy, 1 << 20, deadline)
                require(observed["st_uid"] == observed["st_gid"] == 0
                        and stat.S_IMODE(observed["st_mode"]) == mode
                        and len(data) == row["bytes"] and digest(data) == row["sha256"],
                        "installed administrator policy or preflight source differs")
        require(physical(os.fstat(fd)) == info, "manifest changed during admission")
    return {"path": path, "bytes": len(raw), "sha256": expected_sha256,
            "physical": info, "manifest_json": raw.decode("utf-8")}

def validate_capture(value):
    require(type(value) is dict
            and set(value) == {"path", "bytes", "sha256", "physical", "manifest_json"},
            "frozen administrator capture fields differ")
    sha(value["sha256"])
    integer(value["bytes"], 1, MAX_MANIFEST)
    info = physical_value(value["physical"])
    require(type(value["manifest_json"]) is str, "frozen manifest text required")
    raw = value["manifest_json"].encode("utf-8")
    require(len(raw) == value["bytes"] == info["st_size"]
            and digest(raw) == value["sha256"] and stat.S_ISREG(info["st_mode"])
            and stat.S_IMODE(info["st_mode"]) == 0o444
            and info["st_uid"] == info["st_gid"] == 0 and info["st_nlink"] == 1,
            "frozen root manifest identity differs")
    manifest = validate_manifest(parse(raw))
    require(raw == canonical(manifest)
            and value["path"] == "/etc/hepta-worker-connected-verity/"
                + manifest["deployment"] + "/manifest.json",
            "frozen canonical manifest differs")
    return manifest

@contextlib.contextmanager
def selected_image(capture, entry_sha256, entry_bytes, deadline, cancelled=lambda: False):
    """Open only the frozen root-installed inode; this path creates no image."""
    manifest = validate_capture(capture)
    context = kernel_context(deadline)
    ids = _view_ids(manifest, context, deadline)
    require(os.getuid() == os.geteuid() == manifest["uid"]
            and os.getgid() == os.getegid() == manifest["gid"],
            "original selected operator mapping differs")
    current = _text("/proc/self/attr/current", 4096, deadline).strip()
    require(current == manifest["profile"] + " (enforce)",
            "explicit enforcing administrator profile is absent")
    rows = [row for row in manifest["images"]
            if row["sha256"] == entry_sha256 and row["bytes"] == entry_bytes]
    require(len(rows) == 1, "captured Worker image is not installed by the administrator")
    row = rows[0]
    with open_root_path(capture["path"], *ids, deadline) as descriptor:
        raw, physical_now = read_exact(descriptor, MAX_MANIFEST, deadline, cancelled)
        require(raw == capture["manifest_json"].encode("utf-8")
                and physical_now == expected_physical(capture["physical"], ids),
                "frozen installation manifest was replaced")
        with open_root_path(row["path"], *ids, deadline) as image:
            raw_image, image_info = capture_image(image, row, ids, deadline, cancelled)
            primary = None
            try:
                yield image, raw_image, image_info, row, manifest
            except BaseException as error:
                primary = error
                raise
            finally:
                try:
                    require(physical(os.fstat(descriptor)) == physical_now,
                            "administrator manifest changed during execution admission")
                    capture_image(image, row, ids, deadline, cancelled)
                except BaseException as error:
                    if primary is None:
                        raise
                    primary.add_note("selected immutable image closure: " + repr(error))
