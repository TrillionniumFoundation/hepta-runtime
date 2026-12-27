#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Install an explicit current hosted Worker subject for the ordinary typed MCP route.

The installed launcher implements the existing Python-worker argument protocol.
It does not select native HIASET01, synthesize a native receipt, change an
AppArmor profile, or claim that the Python service executes through fs-verity.
"""
from __future__ import annotations
import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import time
import types

SCHEMA = "hepta.hia.current-hosted-worker-subject.v1"
PROFILE = "linux-current-hosted-python-worker-v1"
ENTRY = "deploy/worker-current-hosted.py"
PLATFORM_ENTRY = "deploy/worker-connected-verity/platform.py"
SUBJECT_LIMIT = 16 * 1024 * 1024
REPORT_LIMIT = 512 * 1024
FIELDS = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
OPERATOR_FIELDS = {
    "host", "uid", "gid", "groups", "state_root", "artifact_roots",
    "timeout_seconds", "memory_max_bytes",
}
SCOPE = {
    "transport": "ordinary-runtime-typed-mcp-and-existing-durable-process-owner",
    "worker": "installed-current-hepta.hia_agent_worker-reference-service",
    "request_schema": "hia-agent-worker-request-v1",
    "report_schema": "hia-agent-worker-report-v1",
    "package_schema": "hepta-runtime-release-manifest-v2",
    "native_hiaset01": False,
    "native_receipt": False,
    "native_hia_worker_qualified": False,
    "fsverity_typed_worker_qualified": False,
    "default_memfd_qualified": False,
    "installed_typed_mcp_qualified": False,
    "automatic_fallback": False,
    "unknown_key_action": "observe-original-only",
    "cross_boot_execution": False,
}
PACKAGE_LOADERS = (
    "deploy/release_package.py", "deploy/release_package_v2.py",
    "deploy/mcp_tool_contract.py", "deploy/hia_mcp_catalog.py",
)

def require(value, message):
    if not value:
        raise ValueError("Current hosted Worker: " + message)

def guard(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("current hosted Worker original deadline expired")

def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()

def parse(raw):
    def unique(pairs):
        result = {}
        for name, value in pairs:
            require(name not in result, "duplicate JSON member")
            result[name] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "non-finite JSON"))

def sha(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
            and value != "0" * 64, "complete nonzero SHA256 required")
    return value

def absolute(value):
    require(type(value) is str and re.fullmatch("/[A-Za-z0-9_./:+@-]+", value)
            and value != "/" and not value.endswith("/") and "//" not in value
            and all(p not in ("", ".", "..") for p in value.split("/")[1:]),
            "canonical absolute path required")
    return value

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def physical(info):
    return {key: getattr(info, key) for key in FIELDS}

def beneath(path, root):
    path, root = Path(absolute(path)), Path("/") if root == "/" else Path(absolute(root))
    return path == root or root in path.parents

def module(raw, name, filename):
    value = types.ModuleType(name)
    value.__file__ = str(filename)
    exec(compile(raw, str(filename), "exec", dont_inherit=True, optimize=0), value.__dict__)
    return value

def descriptor():
    return {"schema": SCHEMA, "profile": PROFILE, "entry": ENTRY,
            "runtime_field": "hia_worker",
            "executable_field": "python_executable",
            "scope": copy.deepcopy(SCOPE)}

class Inputs:
    """Retain exact input descriptors and check names/bytes on every exit."""
    def __init__(self, deadline):
        self.deadline = deadline
        self.items = []
        self.allowed_uids = {0, os.geteuid()}

    def read(self, filename, expected_sha256, *, maximum=1 << 20,
             root_readonly=False):
        filename = absolute(str(filename))
        sha(expected_sha256)
        opened = []
        try:
            parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            opened.append(parent)
            parts = filename.split("/")[1:]
            for index, name in enumerate(parts):
                guard(self.deadline)
                ancestor = os.fstat(parent)
                require(stat.S_ISDIR(ancestor.st_mode), "input ancestor is not a directory")
                if root_readonly:
                    require(ancestor.st_uid == ancestor.st_gid == 0
                            and not stat.S_IMODE(ancestor.st_mode) & 0o022,
                            "administrator input ancestor is not protected")
                flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
                if index + 1 < len(parts):
                    flags |= os.O_DIRECTORY
                parent = os.open(name, flags, dir_fd=parent)
                opened.append(parent)
            before = physical(os.fstat(parent))
            require(stat.S_ISREG(before["st_mode"]) and before["st_nlink"] == 1
                    and 0 < before["st_size"] <= maximum
                    and before["st_uid"] in self.allowed_uids
                    and not stat.S_IMODE(before["st_mode"]) & 0o022,
                    "input type, owner, mode, extent or link count differs")
            if root_readonly:
                require(before["st_uid"] == before["st_gid"] == 0
                        and stat.S_IMODE(before["st_mode"]) == 0o444,
                        "administrator input is not root-owned mode0444")
            record = {"path": filename, "fd": parent, "opened": opened,
                      "parts": parts, "physical": before}
            raw = self._bytes(record)
            require(pin(raw)["sha256"] == expected_sha256, "input digest differs")
            record["raw"] = raw
            self.items.append(record)
            opened = []
            return raw
        finally:
            for fd in reversed(opened):
                os.close(fd)

    def _bytes(self, record):
        guard(self.deadline)
        require(physical(os.fstat(record["fd"])) == record["physical"],
                "input changed while held")
        chunks, offset = [], 0
        while offset < record["physical"]["st_size"]:
            guard(self.deadline)
            data = os.pread(record["fd"], min(1 << 20, record["physical"]["st_size"] - offset), offset)
            require(data, "input ended before its admitted extent")
            chunks.append(data)
            offset += len(data)
        require(not os.pread(record["fd"], 1, offset)
                and physical(os.fstat(record["fd"])) == record["physical"],
                "input changed while read")
        for index, name in enumerate(record["parts"]):
            held = os.fstat(record["opened"][index + 1])
            named = os.stat(name, dir_fd=record["opened"][index], follow_symlinks=False)
            require(physical(held) == physical(named), "input name was replaced")
        return b"".join(chunks)

    def check(self):
        for item in self.items:
            require(self._bytes(item) == item["raw"], "input bytes changed while held")
        guard(self.deadline)

    def close(self):
        try:
            self.check()
        finally:
            for item in reversed(self.items):
                for fd in reversed(item["opened"]):
                    os.close(fd)
            self.items = []


def protected_path(path, *, directory=False):
    """Check a root-controlled no-follow chain; never repair permissions."""
    parts = absolute(str(path)).split("/")[1:]
    opened = [os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)]
    try:
        for index, name in enumerate(parts):
            info = os.fstat(opened[-1])
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                    and not stat.S_IMODE(info.st_mode) & 0o022,
                    "installation ancestor is not administrator controlled")
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            if index + 1 < len(parts) or directory:
                flags |= os.O_DIRECTORY
            child = os.open(name, flags, dir_fd=opened[-1])
            require(physical(os.fstat(child)) ==
                    physical(os.stat(name, dir_fd=opened[-1], follow_symlinks=False)),
                    "administrator input name changed")
            opened.append(child)
        info = os.fstat(opened[-1])
        require(info.st_uid == info.st_gid == 0
                and not stat.S_IMODE(info.st_mode) & 0o022
                and (stat.S_ISDIR(info.st_mode) if directory
                     else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
                "administrator input owner, type, mode or links differ")
        return physical(info)
    finally:
        for fd in reversed(opened):
            os.close(fd)

def current_namespace():
    user = os.stat("/proc/self/ns/user")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot),
            "kernel boot identity differs")
    return {"boot_id": boot, "user_namespace": [user.st_dev, user.st_ino]}

def namespace():
    environment = current_namespace()
    initial = os.stat("/proc/1/ns/user")
    require(environment["user_namespace"] == [initial.st_dev, initial.st_ino],
            "initial user namespace required")
    return environment

def operator_selection(value):
    require(type(value) is dict and set(value) == OPERATOR_FIELDS,
            "closed explicit operator selection required")
    require(type(value["host"]) is str and re.fullmatch("[A-Za-z0-9_-]{1,64}", value["host"]),
            "configured host alias required")
    require(type(value["uid"]) is int and value["uid"] > 0
            and type(value["gid"]) is int and value["gid"] > 0
            and type(value["groups"]) is list
            and value["groups"] == sorted(set(value["groups"]))
            and all(type(g) is int and g >= 0 for g in value["groups"]),
            "non-root operator credentials required")
    account = pwd.getpwuid(value["uid"])
    require(account.pw_gid == value["gid"]
            and set(value["groups"]) <= set(os.getgrouplist(account.pw_name, account.pw_gid)),
            "operator account and group selection differ")
    absolute(value["state_root"])
    require(type(value["artifact_roots"]) is list
            and len(value["artifact_roots"]) <= 32
            and len(set(value["artifact_roots"])) == len(value["artifact_roots"]),
            "bounded distinct artifact roots required")
    for root in value["artifact_roots"]:
        absolute(root)
    require(type(value["timeout_seconds"]) is int and value["timeout_seconds"] == 120
            and type(value["memory_max_bytes"]) is int
            and value["memory_max_bytes"] == 1024 * 1024 * 1024,
            "existing default Worker120/1GiB contract required")
    return copy.deepcopy(value)

def fresh(path):
    path = Path(absolute(str(path)))
    require(not os.path.lexists(path), "existing namespace or output cannot be converted")
    parent = path.parent
    while not parent.exists():
        parent = parent.parent
    require(parent.resolve(strict=True) == parent and parent.is_dir(),
            "new namespace contains an alias")
    return str(path)

def package_admission(root, wanted, held):
    """Admit the original v2 package; Core is a separate explicit input."""
    root = Path(absolute(str(root)))
    require(Path(__file__).absolute() == root / ENTRY,
            "installer must run from the selected installed package")
    protected_path(root, directory=True)
    manifest_raw = held.read(root / "manifest.json", wanted, maximum=SUBJECT_LIMIT)
    manifest = parse(manifest_raw)
    require(type(manifest) is dict and manifest.get("schema") == SCOPE["package_schema"]
            and type(manifest.get("files")) is dict, "explicit current-hosted v2 release package required")
    files = manifest["files"]
    captured = {}
    for name in (*PACKAGE_LOADERS, PLATFORM_ENTRY, ENTRY, "config/hia-source-pair.json"):
        require(name in files, "installed current-hosted source closure is missing")
        row = files[name]
        require(type(row) is dict and set(row) == {"bytes", "sha256", "mode"}
                and row["mode"] == "0644" and type(row["bytes"]) is int
                and 0 < row["bytes"] <= 1 << 20, "installed source descriptor differs")
        protected_path(root / name)
        raw = held.read(root / name, row["sha256"])
        require(len(raw) == row["bytes"], "installed source extent differs")
        captured[name] = raw
    consumer = module(captured["deploy/release_package.py"], "_current_hosted_package",
                      root / "deploy/release_package.py")
    selected = consumer.verify_release(root, root / "manifest.json", wanted,
                                       root / "bin/hepta-runtime")
    require(selected["schema"] == "hepta.runtime.selected-private-release.v1",
            "original release selection required")
    pair = parse(captured["config/hia-source-pair.json"])
    require(pair.get("schema") == "hepta.runtime.source-pair.v1"
            and type(pair.get("hepta_source_sha")) is str
            and re.fullmatch("[0-9a-f]{40}", pair["hepta_source_sha"]),
            "selected package has no exact Core source pair")
    return consumer, manifest, selected, pair, captured

def core_record(rows_raw, commit_raw, expected_commit):
    """Bind actual Git-format bytes; this does not attest a publisher or build."""
    rows = parse(rows_raw)
    require(type(rows) is dict and 0 < len(rows) <= 20000, "complete Core row map required")
    require(type(expected_commit) is str and re.fullmatch("[0-9a-f]{40}", expected_commit),
            "selected Core commit required")
    actual = hashlib.sha1(b"commit " + str(len(commit_raw)).encode() + b"\0" + commit_raw,
                          usedforsecurity=False).hexdigest()
    require(actual == expected_commit, "actual raw Core commit differs from selected pair")
    raw_text = commit_raw.decode("utf-8")
    first = raw_text.split("\n", 1)[0]
    require(re.fullmatch("tree [0-9a-f]{40}", first), "actual raw Core tree header differs")
    for name, row in rows.items():
        require(type(name) is str and type(row) is dict
                and set(row) == {"bytes", "sha256", "blob", "mode"}
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= 256 * 1024 * 1024
                and row["mode"] in ("100644", "100755")
                and type(row["blob"]) is str and re.fullmatch("[0-9a-f]{40}", row["blob"]),
                "complete Core row shape differs")
        sha(row["sha256"])
    return {"schema": "hepta.hia.current-hosted-installed-core.v1",
            "commit": actual, "tree": first[5:], "commit_raw": raw_text, "files": rows,
            "source_rows": pin(canonical(rows)), "raw_commit": pin(commit_raw),
            "publisher_authenticated": False, "execution_qualified": False}

def admit_core(consumer, root, record, expected_commit, deadline):
    """All installed source files and directories, original byte and Git rows."""
    root = Path(absolute(str(root)))
    require(type(record) is dict and set(record) == {
            "schema", "commit", "tree", "commit_raw", "files", "source_rows", "raw_commit",
            "publisher_authenticated", "execution_qualified"}
            and record["schema"] == "hepta.hia.current-hosted-installed-core.v1"
            and record["publisher_authenticated"] is False and record["execution_qualified"] is False,
            "closed installed Core record required")
    commit_raw = record["commit_raw"].encode()
    require(pin(commit_raw) == record["raw_commit"], "original Core raw pin differs")
    checked = core_record(canonical(record["files"]), commit_raw, expected_commit)
    require(checked["tree"] == record["tree"] and checked["commit"] == record["commit"]
            and checked["source_rows"] == record["source_rows"],
            "installed Core raw identity differs")
    rows = record["files"]
    normalized = {name: {**row, "path": name, "git_blob": row["blob"]} for name, row in rows.items()}
    require(consumer.git_tree(normalized) == record["tree"], "complete Core Git tree differs")
    before = consumer.inventory(root)
    require(set(before["files"]) == set(rows), "installed Core full member set differs")
    directories = {""}
    for name in rows:
        parts = consumer.relative_name(name)
        directories.update("/".join(parts[:i]) for i in range(1, len(parts)))
    require(set(before["directories"]) == directories, "installed Core directory set differs")
    for name in sorted(directories):
        guard(deadline)
        protected_path(root / name, directory=True)
    for name, row in sorted(rows.items()):
        guard(deadline)
        protected_path(root / name)
        actual, _ = consumer.read_member(root, name, retain=False, limit=256 * 1024 * 1024)
        require({key: actual[key] for key in ("bytes", "sha256", "git_blob", "mode")} == {
            "bytes": row["bytes"], "sha256": row["sha256"], "git_blob": row["blob"],
            "mode": "0755" if row["mode"] == "100755" else "0644"},
            "installed Core file differs: " + name)
        require(actual["identity"] == before["files"][name], "installed Core changed while reading")
    after = consumer.inventory(root)
    require(before == after, "installed Core source changed during admission")
    return before

@contextlib.contextmanager
def current_core(root):
    root = Path(absolute(str(root)))
    require(not any(name == "hepta" or name.startswith("hepta.") for name in sys.modules),
            "Core was imported before source admission")
    original = list(sys.path)
    sys.path.insert(0, str(root))
    try:
        yield
        for name, value in list(sys.modules.items()):
            if name == "hepta" or name.startswith("hepta."):
                filename = getattr(value, "__file__", None)
                require(filename is not None and beneath(str(Path(filename).absolute()), str(root)),
                        "loaded Core module lies outside installed source")
    finally:
        for name in list(sys.modules):
            if name == "hepta" or name.startswith("hepta."):
                del sys.modules[name]
        sys.path[:] = original

def identities(root):
    with current_core(root):
        from hepta.hia_agent_contract import installation_manifest
        value = installation_manifest()
    require(type(value) is dict
            and all(name + "_sha256" in value for name in ("worker", "backend", "catalog"))
            and "native_helpers_sha256" not in value,
            "current hosted identities differ")
    for name in ("worker", "backend", "catalog"):
        sha(value[name + "_sha256"])
    return value

def interpreter(held):
    path = absolute(sys.executable)
    protected_path(path)
    raw = Path(path).read_bytes()
    require(0 < len(raw) < 256 * 1024 * 1024, "interpreter extent differs")
    selected = {"path": path, **pin(raw), "version": sys.version,
                "prefix": absolute(sys.prefix), "base_prefix": absolute(sys.base_prefix)}
    held.read(path, selected["sha256"], maximum=256 * 1024 * 1024)
    return selected

def configuration(base, operator, root, subject_sha256, identity):
    require(type(base) is dict, "ordinary Runtime base object required")
    conflicts = ("hia_worker", "hia_worker_terminal", "hia_worker_connected_verity",
                 "hia_legacy_observation", "hia_native_read", "android_scalar")
    require(all(base.get(name) is None for name in conflicts)
            and all(value is None for name, value in base.items() if name.startswith("hia_")) ,
            "another Worker or execution entry is already selected")
    hosts = base.get("hosts")
    require(type(hosts) is dict and operator["host"] in hosts
            and type(hosts[operator["host"]]) is dict, "existing operator host required")
    host = hosts[operator["host"]]
    require(host.get("platform", "linux") == "linux"
            and host.get("execution_mode", "isolated") == "operator"
            and host.get("allow_execute") is True and host.get("allow_write") is True
            and host.get("allow_job_network") is True
            and host.get("allow_detached_fallback", False) is False,
            "durable writable Linux operator authority required")
    roots = [absolute(base.get("state_dir")), operator["state_root"],
             absolute(host.get("remote_state_dir"))]
    require(not any(beneath(a, b) for i, a in enumerate(roots)
                    for j, b in enumerate(roots) if i != j),
            "controller, Worker and transport namespaces must be distinct")
    immutable = (str(root), identity["source_root"], identity["package_root"])
    for name in roots + operator["artifact_roots"]:
        require(not any(beneath(name, item) or beneath(item, name) for item in immutable),
                "mutable namespace overlaps installed subject or package")
    read_roots = host.get("allowed_read_path_prefixes", [])
    write_roots = host.get("allowed_write_path_prefixes", [])
    protected = host.get("protected_path_prefixes", [])
    require(type(read_roots) is list and type(write_roots) is list and type(protected) is list,
            "original host path policy required")
    for path in [str(Path(root) / ("worker-" + sha(subject_sha256))), identity["source_root"],
                 operator["state_root"], *operator["artifact_roots"]]:
        require(any(beneath(path, item) for item in read_roots)
                and not any(beneath(path, item) for item in protected),
                "Worker profile exceeds original host read policy")
    require(any(beneath(operator["state_root"], item) for item in write_roots),
            "Worker state exceeds original host write policy")
    result = copy.deepcopy(base)
    result["hia_worker"] = {
        "host": operator["host"],
        "python_executable": str(Path(root) / ("worker-" + sha(subject_sha256))),
        "working_directory": identity["source_root"],
        "state_root": operator["state_root"],
        "artifact_roots": list(operator["artifact_roots"]),
        "worker_sha256": identity["worker_sha256"],
        "backend_sha256": identity["backend_sha256"],
        "catalog_sha256": identity["catalog_sha256"],
        "timeout_seconds": operator["timeout_seconds"],
        "memory_max_bytes": operator["memory_max_bytes"],
    }
    check = copy.deepcopy(result)
    if "hia_worker" in base:
        check["hia_worker"] = base["hia_worker"]
    else:
        del check["hia_worker"]
    require(check == base, "configuration changed another authority field")
    return result, roots

def launcher(subject_path, subject_sha256, source_path, source_sha256, python):
    for path in (subject_path, source_path, python):
        absolute(path)
    sha(subject_sha256)
    sha(source_sha256)
    # This is an explicitly declared adapter, not a Python option forwarding
    # shell. The called implementation admits exactly the original Worker argv.
    return ("#!" + python + " -I\n"
        "import hashlib,os,stat,sys,types\n"
        "sys.dont_write_bytecode=True\n"
        "p=" + repr(source_path) + "\n"
        "fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "try:\n"
        " s=os.fstat(fd)\n"
        " if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or s.st_mode&0o022:raise ValueError('installed adapter protection differs')\n"
        " with os.fdopen(os.dup(fd),'rb') as f:r=f.read(1048577)\n"
        " if len(r)>1048576 or hashlib.sha256(r).hexdigest()!=" + repr(source_sha256) + ":raise ValueError('installed adapter pin differs')\n"
        " q=lambda v:(v.st_dev,v.st_ino,v.st_uid,v.st_gid,v.st_mode,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)\n"
        " if q(os.fstat(fd))!=q(s) or q(os.lstat(p))!=q(s):raise ValueError('installed adapter changed')\n"
        "finally:os.close(fd)\n"
        "m=types.ModuleType('_installed_current_hosted');m.__file__=p\n"
        "exec(compile(r,p,'exec',dont_inherit=True,optimize=0),m.__dict__)\n"
        "raise SystemExit(m.run_subject(" + repr(subject_path) + "," +
        repr(subject_sha256) + ",sys.argv[1:]))\n").encode()

def publish(root, files, uid, gid, deadline):
    """Create only; retained partial results never imply successful installation."""
    root = Path(absolute(str(root)))
    protected_path(root.parent, directory=True)
    parent = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    child = None
    try:
        guard(deadline)
        os.mkdir(root.name, 0o755, dir_fd=parent)
        child = os.open(root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                        dir_fd=parent)
        os.fchmod(child, 0o755)
        for name, (raw, mode, owner_uid, owner_gid) in sorted(files.items()):
            guard(deadline)
            require("/" not in name and name not in ("", ".", ".."), "output member differs")
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                         mode, dir_fd=child)
            try:
                os.fchmod(fd, mode)
                os.fchown(fd, owner_uid, owner_gid)
                offset = 0
                while offset < len(raw):
                    guard(deadline)
                    count = os.write(fd, raw[offset:])
                    require(count > 0, "output write stopped")
                    offset += count
                os.fsync(fd)
                require(os.fstat(fd).st_size == len(raw) and os.fstat(fd).st_nlink == 1,
                        "output extent or link count differs")
            finally:
                os.close(fd)
        os.fsync(child)
        os.fsync(parent)
        require(physical(os.fstat(child)) ==
                physical(os.stat(root.name, dir_fd=parent, follow_symlinks=False)),
                "installation output was replaced")
    finally:
        if child is not None:
            os.close(child)
        os.close(parent)

def install(*, package_root, package_sha256, core_root, core_rows, core_rows_sha256,
            core_commit_raw, core_commit_raw_sha256, operator_file, operator_sha256,
            base_file, base_sha256, output):
    started = time.monotonic()
    deadline = started + 300
    require(os.geteuid() == os.getuid() == os.getegid() == os.getgid() == 0,
            "explicit administrator installation required")
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated unoptimized Python with bytecode disabled required")
    held = Inputs(deadline)
    report = {"schema": SCHEMA + ".installation", "status": "FAIL", "profile": PROFILE,
              "scope": copy.deepcopy(SCOPE), "closure_errors": [], "worker_jobs_created": 0,
              "policy_changes": False, "configuration_seconds": 300}
    consumer = selected = None
    primary = None
    try:
        environment = namespace()
        operator_raw = held.read(operator_file, operator_sha256)
        operator = operator_selection(parse(operator_raw))
        held.allowed_uids.add(operator["uid"])
        base_raw = held.read(base_file, base_sha256)
        base = parse(base_raw)
        consumer, manifest, selected, pair, captured = package_admission(
            package_root, package_sha256, held)
        runtime_catalog = manifest["files"]["src/mcp/hia_tool_catalog.json"]["sha256"]
        core_root = Path(absolute(str(core_root)))
        rows_raw = held.read(core_rows, core_rows_sha256, maximum=SUBJECT_LIMIT)
        raw_commit = held.read(core_commit_raw, core_commit_raw_sha256, maximum=1 << 20)
        source = core_record(rows_raw, raw_commit, pair["hepta_source_sha"])
        source_before = admit_core(consumer, core_root, source, pair["hepta_source_sha"], deadline)
        identity = identities(core_root)
        require(identity["catalog_sha256"] == runtime_catalog,
                "installed Core catalog differs from Runtime typed catalog")
        python = interpreter(held)
        output = fresh(output)
        for path in [operator["state_root"], *operator["artifact_roots"]]:
            require(not beneath(path, str(package_root)) and not beneath(str(package_root), path),
                    "mutable namespace overlaps package")
        subject = {
            "schema": SCHEMA, "profile": PROFILE, "scope": copy.deepcopy(SCOPE),
            "environment": environment, "operator": operator, "python": python,
            "package": {"root": str(Path(package_root)), "manifest_sha256": package_sha256,
                        "runtime_commit": selected["source_commit"], "runtime_tree": selected["source_tree"],
                        "core_commit": pair["hepta_source_sha"]},
            "core_root": str(core_root), "core_source": source,
            "identities": identity,
            "adapter": {"path": str(Path(package_root) / ENTRY), **pin(captured[ENTRY])},
            "installation_root": output,
        }
        subject_raw = canonical(subject)
        subject_sha = pin(subject_raw)["sha256"]
        config, fresh_roots = configuration(
            base, operator, output, subject_sha, {**identity, "source_root": str(core_root), "package_root": str(Path(package_root))})
        for path in fresh_roots:
            fresh(path)
        held.check()
        require(admit_core(consumer, core_root, source, pair["hepta_source_sha"], deadline) == source_before,
                "Core changed during subject construction")
        require(consumer.verify_release(Path(package_root), Path(package_root) / "manifest.json",
                    package_sha256, Path(package_root) / "bin/hepta-runtime") == selected,
                "package changed during subject construction")
        report.update(
            status="INPUTS_VERIFIED", subject=pin(subject_raw), package=selected,
            core_inputs={"root": str(core_root),
                         "rows": {"path": str(core_rows), **pin(rows_raw)},
                         "raw_commit": {"path": str(core_commit_raw), **pin(raw_commit)}},
            base_config={"path": str(base_file), **pin(base_raw)},
            operator_input={"path": str(operator_file), **pin(operator_raw)},
            runtime_configuration=pin(canonical(config)),
            launcher_path=str(Path(output) / ("worker-" + subject_sha)),
            original_namespaces=fresh_roots,
            inherited_native_subject=False, native_receipt_created=False,
        )
        launch_raw = launcher(str(Path(output) / "subject.json"), subject_sha,
                              subject["adapter"]["path"], subject["adapter"]["sha256"],
                              python["path"])
        report["launcher"] = pin(launch_raw)
        held.check()
        for path in fresh_roots:
            fresh(path)
        files = {
            "subject.json": (subject_raw, 0o444, 0, 0),
            "worker-" + subject_sha: (launch_raw, 0o555, 0, 0),
            "runtime.json": (canonical(config), 0o600, operator["uid"], operator["gid"]),
            "INSTALLATION.json": (canonical(report), 0o444, 0, 0),
        }
        publish(output, files, operator["uid"], operator["gid"], deadline)
    except BaseException as error:
        primary = error
        report["error"] = repr(error)
    finally:
        try:
            held.close()
        except BaseException as error:
            report["closure_errors"].append(repr(error))
            primary = primary or error
        if time.monotonic() >= deadline:
            report["closure_errors"].append("installation300 expired")
        report["elapsed_seconds"] = time.monotonic() - started
        report["published_output_may_exist"] = os.path.lexists(output)
    if primary is None and not report["closure_errors"]:
        report["status"] = "PASS_CURRENT_HOSTED_SUBJECT_INSTALLATION"
    else:
        report["status"] = "FAIL"
    return report

def validate_subject(value):
    required = {"schema", "profile", "scope", "environment", "operator", "python",
                "package", "core_root", "core_source", "identities", "adapter", "installation_root"}
    require(type(value) is dict and set(value) == required
            and value["schema"] == SCHEMA and value["profile"] == PROFILE
            and value["scope"] == SCOPE, "closed current hosted subject required")
    operator_selection(value["operator"])
    require(type(value["environment"]) is dict
            and set(value["environment"]) == {"boot_id", "user_namespace"},
            "subject environment differs")
    require(type(value["package"]) is dict
            and set(value["package"]) == {"root", "manifest_sha256", "runtime_commit", "runtime_tree", "core_commit"},
            "subject package binding differs")
    absolute(value["package"]["root"])
    sha(value["package"]["manifest_sha256"])
    absolute(value["installation_root"])
    absolute(value["core_root"])
    require(value["adapter"]["path"] == value["package"]["root"] + "/" + ENTRY,
            "adapter lies outside installed package")
    require(set(value["adapter"]) == {"path", "bytes", "sha256"}
            and 0 < value["adapter"]["bytes"] <= 1 << 20, "adapter pin differs")
    sha(value["adapter"]["sha256"])
    require(type(value["python"]) is dict
            and set(value["python"]) == {"path", "bytes", "sha256", "version", "prefix", "base_prefix"},
            "interpreter binding differs")
    for field in ("path", "prefix", "base_prefix"):
        absolute(value["python"][field])
    sha(value["python"]["sha256"])
    for field in ("worker", "backend", "catalog"):
        sha(value["identities"][field + "_sha256"])
    return value

def worker_arguments(subject, argv):
    operator, identity = subject["operator"], subject["identities"]
    expected = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                "--state-root", operator["state_root"],
                "--expected-worker-sha256", identity["worker_sha256"],
                "--expected-backend-sha256", identity["backend_sha256"],
                "--expected-catalog-sha256", identity["catalog_sha256"]]
    for root in operator["artifact_roots"]:
        expected.extend(("--artifact-root", root))
    expected.append("--request-json-stdin")
    require(argv == expected, "only the exact configured ordinary Worker argv is admitted")
    return expected[5:]

def require_zero_capabilities():
    fields = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        if ":" in line:
            name, value = line.split(":", 1)
            fields[name] = value.strip()
    names = ("CapEff", "CapPrm", "CapInh", "CapAmb")
    require(all(name in fields and re.fullmatch("[0-9a-fA-F]{16}", fields[name])
                and int(fields[name], 16) == 0 for name in names),
            "ordinary hosted Worker requires zero effective/permitted/inheritable/ambient capabilities")

def read_request(stream):
    # Drain the existing bounded stdin before expensive source admission. This
    # changes no bytes and performs no service/store work.
    raw = stream.read(REPORT_LIMIT + 1)
    require(type(raw) is bytes and len(raw) <= REPORT_LIMIT,
            "ordinary Worker request exceeds its transport limit")
    return raw

@contextlib.contextmanager
def request_stream(raw):
    original = sys.stdin
    selected = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
    sys.stdin = selected
    try:
        yield
    finally:
        sys.stdin = original
        selected.close()

class Output:
    """Delay the ordinary report until complete source custody is checked."""
    def __init__(self):
        self.raw = bytearray()
        self.buffer = self
    def write(self, value):
        raw = value.encode() if type(value) is str else value
        require(type(raw) is bytes and len(self.raw) + len(raw) <= REPORT_LIMIT,
                "ordinary Worker report exceeds its transport limit")
        self.raw.extend(raw)
        return len(value)
    def flush(self):
        return None
    def isatty(self):
        return False

def run_subject(filename, expected_sha256, argv):
    started = time.monotonic()
    deadline = started + 120
    held = Inputs(deadline)
    output = Output()
    consumer = selected = None
    primary = None
    code = 2
    try:
        require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
                "installed isolated interpreter required")
        protected_path(filename)
        raw = held.read(filename, expected_sha256, maximum=SUBJECT_LIMIT, root_readonly=True)
        subject = validate_subject(parse(raw))
        require(raw == canonical(subject)
                and filename == subject["installation_root"] + "/subject.json",
                "subject canonical form or placement differs")
        op = subject["operator"]
        require(os.getuid() == os.geteuid() == op["uid"]
                and os.getgid() == os.getegid() == op["gid"]
                and sorted(os.getgroups()) == op["groups"],
                "installed operator credentials differ")
        # The root-owned subject binds the initial namespace observed at installation.
        # Unprivileged service must not need ptrace access to PID 1's namespace.
        require(current_namespace() == subject["environment"],
                "same boot and initial user namespace required")
        require_zero_capabilities()
        require(not any(key.startswith("HEPTA_HIA_") for key in os.environ),
                "implicit helper or execution environment selection refused")
        worker_argv = worker_arguments(subject, argv)
        request = read_request(sys.stdin.buffer)
        root = Path(subject["package"]["root"])
        require(Path.cwd() == Path(subject["core_root"]), "configured installed working directory differs")
        require(interpreter(held) == subject["python"], "installed interpreter differs")
        consumer, manifest, selected, pair, _ = package_admission(
            root, subject["package"]["manifest_sha256"], held)
        require(selected["source_commit"] == subject["package"]["runtime_commit"]
                and selected["source_tree"] == subject["package"]["runtime_tree"]
                and pair["hepta_source_sha"] == subject["package"]["core_commit"],
                "installed Runtime source pair differs")
        source_before = admit_core(consumer, subject["core_root"], subject["core_source"],
                                   pair["hepta_source_sha"], deadline)
        require(identities(subject["core_root"]) == subject["identities"],
                "current Worker/backend/catalog identity differs before service")
        held.check()
        with current_core(subject["core_root"]):
            from hepta.hia_agent_worker import main as worker_main
            with request_stream(request), contextlib.redirect_stdout(output):
                code = worker_main(worker_argv)
        require(type(code) is int and code in (0, 2), "ordinary Worker exit contract differs")
        require(admit_core(consumer, subject["core_root"], subject["core_source"],
                           pair["hepta_source_sha"], deadline) == source_before,
                "complete Core changed after service; observe original key")
        require(identities(subject["core_root"]) == subject["identities"],
                "current source changed after service; observe original key")
        require(consumer.verify_release(root, root / "manifest.json",
                    subject["package"]["manifest_sha256"], root / "bin/hepta-runtime") == selected,
                "installed package changed after service; observe original key")
    except BaseException as error:
        primary = error
    finally:
        try:
            held.close()
        except BaseException as error:
            primary = primary or error
    if primary is not None:
        sys.stderr.write(str(primary)[:4096] + "\n")
        return 2
    sys.stdout.buffer.write(bytes(output.raw))
    sys.stdout.buffer.flush()
    return code

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("describe", "install"))
    parser.add_argument("--profile", required=True, choices=(PROFILE,))
    parser.add_argument("--package-root")
    parser.add_argument("--package-manifest-sha256")
    parser.add_argument("--core-root")
    parser.add_argument("--core-rows")
    parser.add_argument("--core-rows-sha256")
    parser.add_argument("--core-commit-raw")
    parser.add_argument("--core-commit-raw-sha256")
    parser.add_argument("--operator-file")
    parser.add_argument("--operator-sha256")
    parser.add_argument("--base-config")
    parser.add_argument("--base-config-sha256")
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    fields = ("package_root", "package_manifest_sha256", "core_root", "core_rows",
              "core_rows_sha256", "core_commit_raw", "core_commit_raw_sha256", "operator_file",
              "operator_sha256", "base_config", "base_config_sha256", "output")
    if args.action == "describe":
        require(all(getattr(args, name) is None for name in fields),
                "describe accepts no installation inputs")
        sys.stdout.buffer.write(canonical(descriptor()))
        return 0
    require(all(getattr(args, name) is not None for name in fields), "complete explicit installation inputs required")
    result = install(package_root=args.package_root, package_sha256=args.package_manifest_sha256,
                     core_root=args.core_root, core_rows=args.core_rows,
                     core_rows_sha256=args.core_rows_sha256, core_commit_raw=args.core_commit_raw,
                     core_commit_raw_sha256=args.core_commit_raw_sha256, operator_file=args.operator_file, operator_sha256=args.operator_sha256,
                     base_file=args.base_config, base_sha256=args.base_config_sha256,
                     output=args.output)
    sys.stdout.buffer.write(canonical(result))
    return 0 if result["status"] == "PASS_CURRENT_HOSTED_SUBJECT_INSTALLATION" else 1

if __name__ == "__main__":
    raise SystemExit(main())
