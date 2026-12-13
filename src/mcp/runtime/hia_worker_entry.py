# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Internal selected-Worker capture, embedded in the ordinary job supervisor."""
import contextlib as _hr_contextlib
import fcntl as _hr_fcntl
import hashlib as _hr_hashlib
import json as _hr_json
import os as _hr_os
import stat as _hr_stat
import struct as _hr_struct
import time as _hr_time

def _hr_reject(message):
    raise ValueError("pinned Worker entry: " + message)

def _hr_encode(value, lf=False):
    raw = _hr_json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return raw + b"\n" if lf else raw

def _hr_json_value(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                _hr_reject("duplicate JSON field")
            value[key] = item
        return value
    return _hr_json.loads(raw, object_pairs_hook=unique,
                          parse_constant=lambda _: _hr_reject("non-finite JSON"))

def _hr_keys(value, names):
    if type(value) is not dict or set(value) != set(names):
        _hr_reject("closed subject fields differ")

def _hr_sha(raw):
    return _hr_hashlib.sha256(raw).hexdigest()

def _hr_pin(value):
    if (type(value) is not str or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        _hr_reject("invalid exact digest")

def _hr_remaining(deadline):
    if _hr_time.monotonic() >= deadline:
        raise TimeoutError("pinned Worker entry capture used its original job budget")

def _hr_relative(value, root=False):
    if (type(value) is not str or (not value and not root)
            or value.startswith("/") or "\0" in value
            or len(value.encode("utf-8")) > 4095
            or (value and any(p in ("", ".", "..") for p in value.split("/")))):
        _hr_reject("noncanonical installation path")

def _hr_absolute(value):
    if type(value) is not str or not value.startswith("/") or value == "/":
        _hr_reject("noncanonical absolute locator")
    _hr_relative(value[1:])

def _hr_stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)

def _hr_owned(value, directory=False):
    kind = _hr_stat.S_ISDIR if directory else _hr_stat.S_ISREG
    if not kind(value.st_mode) or value.st_uid not in (0, _hr_os.geteuid()) or value.st_mode & 0o022:
        _hr_reject("input is not an owned ordinary non-writable object")

@_hr_contextlib.contextmanager
def _hr_root(path):
    _hr_absolute(path)
    fd = _hr_os.open("/", _hr_os.O_RDONLY | _hr_os.O_DIRECTORY | _hr_os.O_CLOEXEC)
    try:
        for name in path.split("/")[1:]:
            child = _hr_os.open(name, _hr_os.O_RDONLY | _hr_os.O_DIRECTORY
                                | _hr_os.O_NOFOLLOW | _hr_os.O_CLOEXEC, dir_fd=fd)
            _hr_os.close(fd)
            fd = child
        _hr_owned(_hr_os.fstat(fd), directory=True)
        yield fd
    finally:
        _hr_os.close(fd)

def _hr_open(root, path):
    _hr_relative(path)
    parent = _hr_os.dup(root)
    try:
        names = path.split("/")
        for name in names[:-1]:
            child = _hr_os.open(name, _hr_os.O_RDONLY | _hr_os.O_DIRECTORY
                                | _hr_os.O_NOFOLLOW | _hr_os.O_CLOEXEC, dir_fd=parent)
            _hr_os.close(parent)
            parent = child
            _hr_owned(_hr_os.fstat(parent), directory=True)
        fd = _hr_os.open(names[-1], _hr_os.O_RDONLY | _hr_os.O_NONBLOCK
                         | _hr_os.O_NOFOLLOW | _hr_os.O_CLOEXEC, dir_fd=parent)
        try:
            _hr_owned(_hr_os.fstat(fd))
        except BaseException:
            _hr_os.close(fd)
            raise
        return fd
    finally:
        _hr_os.close(parent)

def _hr_capture(fd, bound, deadline, retain=False):
    before = _hr_os.fstat(fd)
    _hr_owned(before)
    if before.st_size > bound:
        _hr_reject("input exceeds its original bound")
    digest, chunks, offset = _hr_hashlib.sha256(), [], 0
    while offset < before.st_size:
        _hr_remaining(deadline)
        raw = _hr_os.pread(fd, min(1 << 20, before.st_size - offset), offset)
        if not raw:
            _hr_reject("input truncated during capture")
        offset += len(raw)
        digest.update(raw)
        if retain:
            chunks.append(raw)
    if _hr_os.pread(fd, 1, offset) or _hr_stamp(_hr_os.fstat(fd)) != _hr_stamp(before):
        _hr_reject("input changed during capture")
    return {"bytes": offset, "mode": _hr_stat.S_IMODE(before.st_mode),
            "sha256": digest.hexdigest()}, b"".join(chunks) if retain else None

def _hr_inventory(root, deadline):
    files, directories = [], []
    def visit(fd, prefix):
        _hr_remaining(deadline)
        before = _hr_os.fstat(fd)
        _hr_owned(before, directory=True)
        names = sorted(_hr_os.listdir(fd), key=_hr_os.fsencode)
        if len(names) > 768 or len(directories) >= 768:
            _hr_reject("directory inventory exceeds its original bound")
        directories.append({"path": prefix, "mode": _hr_stat.S_IMODE(before.st_mode)})
        for name in names:
            path = name if not prefix else prefix + "/" + name
            _hr_relative(path)
            info = _hr_os.stat(name, dir_fd=fd, follow_symlinks=False)
            if _hr_stat.S_ISDIR(info.st_mode):
                child = _hr_os.open(name, _hr_os.O_RDONLY | _hr_os.O_DIRECTORY
                                    | _hr_os.O_NOFOLLOW | _hr_os.O_CLOEXEC, dir_fd=fd)
                try:
                    if _hr_stamp(_hr_os.fstat(child)) != _hr_stamp(info):
                        _hr_reject("directory replaced before capture")
                    visit(child, path)
                finally:
                    _hr_os.close(child)
            elif _hr_stat.S_ISREG(info.st_mode):
                if len(files) >= 768:
                    _hr_reject("file inventory exceeds its original bound")
                child = _hr_open(fd, name)
                try:
                    if _hr_stamp(_hr_os.fstat(child)) != _hr_stamp(info):
                        _hr_reject("file replaced before capture")
                    bound = 512 << 20 if name.endswith(".hiapack") else 64 << 20
                    row, _ = _hr_capture(child, bound, deadline)
                finally:
                    _hr_os.close(child)
                files.append({"path": path, **row})
            else:
                _hr_reject("symlink or special object in installation")
        if _hr_stamp(_hr_os.fstat(fd)) != _hr_stamp(before) or names != sorted(_hr_os.listdir(fd), key=_hr_os.fsencode):
            _hr_reject("directory changed during capture")
    visit(root, "")
    return {"files": sorted(files, key=lambda row: row["path"]),
            "directories": sorted(directories, key=lambda row: row["path"])}

def _hr_entry_sections(raw):
    if len(raw) < 184 or len(raw) > 1 << 20 or raw[:8] != b"\x7fELF\x02\x01\x01\x00":
        _hr_reject("bounded native Worker ELF required")
    header = _hr_struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    if header != (2, 62, 1, 0x4000b0, 64, 0, 0, 64, 56, 2, 0, 0, 0):
        _hr_reject("native Worker ELF header differs")
    load = _hr_struct.unpack_from("<IIQQQQQQ", raw, 64)
    stack = _hr_struct.unpack_from("<IIQQQQQQ", raw, 120)
    if (load != (1, 5, 0, 0x400000, 0x400000, len(raw), len(raw), 4096)
            or stack != (0x6474e551, 6, 0, 0, 0, 0, 0, 16)):
        _hr_reject("native Worker image is not its complete fixed RX load")
    size, = _hr_struct.unpack_from("<Q", raw, len(raw) - 8)
    if not 104 <= size <= len(raw) - 184:
        _hr_reject("native Worker configuration extent differs")
    config = raw[-8-size:-8]
    if config[:8] != b"HIAWEC01" or _hr_struct.unpack_from("<Q", config, 8)[0] != len(config):
        _hr_reject("native Worker configuration header differs")
    at, parts = 104, []
    for index in range(11):
        offset, = _hr_struct.unpack_from("<Q", config, 16 + 8 * index)
        if offset != at or len(config) - at < 8:
            _hr_reject("native Worker configuration sections differ")
        count, = _hr_struct.unpack_from("<Q", config, at)
        at += 8
        if count > len(config) - at:
            _hr_reject("native Worker configuration truncated")
        parts.append(config[at:at+count])
        at += count
    if at != len(config):
        _hr_reject("native Worker configuration has trailing bytes")
    return config, parts

def _hr_capsule_roots(raw):
    if len(raw) < 56 or raw[:8] != b"HIANCP01":
        _hr_reject("native evaluate-full capsule required")
    _, version, count, dossier, base, docs, artifact = _hr_struct.unpack_from("<8s6Q", raw)
    start = 56 + 48 * count + dossier + base + docs
    if (version != 1 or not 1 <= count <= 768 or start > len(raw)
            or artifact != len(raw) - start or artifact < 88
            or raw[start:start+8] != b"HIARAC01"):
        _hr_reject("native artifact scope differs")
    size, count = _hr_struct.unpack_from("<2Q", raw, start + 72)
    at = start + 88 + size
    if count > 32 or at > len(raw):
        _hr_reject("native artifact roots exceed their original bound")
    roots = []
    for _ in range(count):
        if len(raw) - at < 8:
            _hr_reject("artifact root truncated")
        size, = _hr_struct.unpack_from("<Q", raw, at)
        at += 8
        if size == 0 or size > 4095 or size > len(raw) - at:
            _hr_reject("artifact root extent differs")
        value = raw[at:at+size].decode("utf-8")
        _hr_absolute(value)
        roots.append(value)
        at += size
    if at != len(raw):
        _hr_reject("artifact scope has trailing bytes")
    return roots

def _hr_seal(raw):
    fd = _hr_os.memfd_create("hepta-selected-worker-entry",
                             _hr_os.MFD_CLOEXEC | _hr_os.MFD_ALLOW_SEALING)
    try:
        _hr_os.fchmod(fd, 0o500)
        offset = 0
        while offset < len(raw):
            count = _hr_os.write(fd, raw[offset:])
            if count <= 0:
                _hr_reject("entry image write incomplete")
            offset += count
        seals = (_hr_fcntl.F_SEAL_SEAL | _hr_fcntl.F_SEAL_WRITE
                 | _hr_fcntl.F_SEAL_GROW | _hr_fcntl.F_SEAL_SHRINK)
        _hr_fcntl.fcntl(fd, _hr_fcntl.F_ADD_SEALS, seals)
        if _hr_fcntl.fcntl(fd, _hr_fcntl.F_GET_SEALS) != seals or _hr_os.pread(fd, len(raw) + 1, 0) != raw:
            _hr_reject("entry image seal or full readback differs")
        return fd
    except BaseException:
        _hr_os.close(fd)
        raise

class HiaCapturedWorkerEntry:
    def __init__(self, image, anchor, subject_sha256, entry_sha256, deadline):
        self.image = image
        self.anchor = anchor
        self.subject_sha256 = subject_sha256
        self.entry_sha256 = entry_sha256
        self.deadline = deadline

    @property
    def executable(self):
        return "/proc/self/fd/" + str(self.image)

    @property
    def inherited(self):
        return (self.image, self.anchor)

    def close(self):
        for name in ("image", "anchor"):
            fd = getattr(self, name)
            if fd is not None:
                setattr(self, name, None)
                _hr_os.close(fd)

def prepare_hia_worker_entry(request, environment):
    selection = request.get("hia_worker_release")
    if selection is None:
        return None
    started = _hr_time.monotonic()
    timeout = request.get("timeout_seconds")
    if type(timeout) is not int or not 0 < timeout <= 86400:
        _hr_reject("original finite job deadline required")
    deadline = started + timeout
    if request.get("platform") != "linux" or request.get("execution_mode") != "operator":
        _hr_reject("this lane does not provide selected Worker image capture")
    _hr_keys(selection, ("subject_json", "subject_sha256", "profile_json"))
    raw = selection["subject_json"].encode("utf-8")
    _hr_pin(selection["subject_sha256"])
    if not 0 < len(raw) <= 1 << 20 or _hr_sha(raw) != selection["subject_sha256"]:
        _hr_reject("subject bytes differ from their exact operator identity")
    subject = _hr_json_value(raw)
    if _hr_encode(subject, True) != raw:
        _hr_reject("subject is not canonical")
    _hr_keys(subject, ("schema", "profile", "selection_kind", "collection", "worker",
                       "identity", "artifact_roots", "profile_overrides",
                       "installation_receipt", "native_read_only_observations"))
    if (subject["schema"] != "hepta.hia.worker-release-subject.v1"
            or subject["profile"] != "linux-x86_64-native-worker-operator-snapshot-v1"
            or subject["selection_kind"] != "operator-pinned-manifest-v1"):
        _hr_reject("unsupported subject")
    profile_raw = selection["profile_json"].encode("utf-8")
    profile = _hr_json_value(profile_raw)
    if _hr_encode(profile) != profile_raw or profile.get("worker_release_sha256") != selection["subject_sha256"]:
        _hr_reject("frozen original profile differs from subject")
    worker = _hr_json_value(request["stdin"])
    if (worker.get("schema") != "hia-agent-worker-request-v1"
            or worker.get("profile_sha256") != _hr_sha(profile_raw)
            or worker.get("catalog_sha256") != subject["identity"]["catalog_sha256"]):
        _hr_reject("original worker request profile binding differs")
    body = {name: worker[name] for name in ("schema", "tool", "arguments",
                                           "profile_sha256", "catalog_sha256")}
    if worker.get("request_sha256") != _hr_sha(_hr_encode(body)):
        _hr_reject("original worker request digest differs")
    overrides = subject["profile_overrides"]
    if any(profile.get(name) != value for name, value in overrides.items()):
        _hr_reject("selected profile does not match its pinned Worker")
    if profile.get("artifact_roots", []) != subject["artifact_roots"]:
        _hr_reject("selected artifact scope differs")
    args = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--state-root", profile["state_root"],
            "--expected-worker-sha256", profile["worker_sha256"],
            "--expected-backend-sha256", profile["backend_sha256"],
            "--expected-catalog-sha256", profile["catalog_sha256"]]
    for root in subject["artifact_roots"]:
        args.extend(("--artifact-root", root))
    args.extend(("--native-helpers-manifest", profile["native_helpers_manifest"],
                 "--expected-native-helpers-sha256", profile["native_helpers_sha256"],
                 "--request-json-stdin"))
    if request.get("executable") != overrides["python_executable"] or request.get("args") != args:
        _hr_reject("selected native Worker argv differs from its fixed original profile")
    installed = subject["worker"]
    inventory = installed["inventory"]
    if _hr_sha(_hr_encode(inventory, True)) != installed["inventory_sha256"]:
        _hr_reject("complete inventory identity differs")
    root_path = installed["installation_root"]
    if request["executable"] != root_path + "/hia-agent-worker":
        _hr_reject("entry locator differs")
    anchor = image = None
    try:
        with _hr_root(root_path) as root:
            before = _hr_inventory(root, deadline)
            if before != inventory:
                _hr_reject("actual complete installation differs from admitted inventory")
            table = {row["path"]: row for row in inventory["files"]}
            captures = {}
            for key, name, maximum in (
                    ("entry", "hia-agent-worker", 1 << 20),
                    ("profile", "worker.json", 1 << 20),
                    ("descriptor", "evaluate-full-worker.json", 1 << 20),
                    ("capsule", "evaluate-full-worker-capsule.bin", 2 << 20),
                    ("launcher", "store/" + subject["collection"]["sha256"] + "/hia-agent-evaluate-full-launcher", 1 << 20)):
                selected = installed[key]
                if selected["path"] != name or selected != table.get(name):
                    _hr_reject("critical file is not in complete inventory")
                fd = _hr_open(root, name)
                try:
                    if key == "entry" and _hr_os.fstat(fd).st_nlink != 1:
                        _hr_reject("ordinary entry anchor must have one link")
                    row, data = _hr_capture(fd, maximum, deadline, True)
                    if {"path": name, **row} != selected or not data:
                        _hr_reject("critical captured file differs")
                    captures[key] = data
                    if key == "entry":
                        anchor, fd = fd, None
                finally:
                    if fd is not None:
                        _hr_os.close(fd)
            configuration, sections = _hr_entry_sections(captures["entry"])
            release = "store/" + subject["collection"]["sha256"]
            if (_hr_sha(configuration) != installed["entry_configuration_sha256"]
                    or sections[0] != b"worker.json\0" or sections[1] != captures["profile"]
                    or sections[2] != release.encode("ascii") + b"\0"
                    or sections[3] != b"evaluate-full-worker-capsule.bin\0" + installed["capsule"]["sha256"].encode("ascii") + b"\0"
                    or sections[4] != captures["launcher"]
                    or _hr_json_value(sections[5]) != subject["identity"]
                    or _hr_capsule_roots(captures["capsule"]) != subject["artifact_roots"]):
                _hr_reject("entry closure differs from immutable Worker subject")
            if _hr_inventory(root, deadline) != inventory or _hr_capture(anchor, 1 << 20, deadline, True)[1] != captures["entry"]:
                _hr_reject("installed Worker changed before execution")
            image = _hr_seal(captures["entry"])
        _hr_remaining(deadline)
        environment["HEPTA_RUNTIME_WORKER_ENTRY_FD"] = str(anchor)
        result = HiaCapturedWorkerEntry(image, anchor, selection["subject_sha256"],
                                       installed["entry"]["sha256"], deadline)
        image = anchor = None
        return result
    finally:
        for fd in (image, anchor):
            if fd is not None:
                _hr_os.close(fd)
