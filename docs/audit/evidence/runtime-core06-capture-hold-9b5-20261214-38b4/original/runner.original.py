
import os, pathlib, stat, sys
_hepta_directory_pins = []
def private_job_directory(raw, create=False):
    if not isinstance(raw, str) or not raw.startswith("/") or any(p in (".", "..") for p in raw.split("/")):
        raise SystemExit("unsafe remote job path")
    parts = [p for p in raw.split("/") if p]
    if len(parts) < 3 or parts[-2] != "jobs":
        raise SystemExit("remote job path must name a dedicated state/jobs/job directory")
    shared_access = getattr(os, "O_PATH", os.O_RDONLY) if sys.platform == "linux" else os.O_RDONLY
    path_only_shared = shared_access != os.O_RDONLY
    directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", shared_access | directory_flags)
    _hepta_directory_pins.append(fd)
    for offset, part in enumerate(parts):
        private = offset >= len(parts) - 3
        if create and private and not path_only_shared:
            try:
                os.mkdir(part, mode=0o700, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError:
                pass
        access = os.O_RDONLY if private else shared_access
        try:
            child = os.open(part, access | directory_flags, dir_fd=fd)
        except FileNotFoundError:
            if not (create and private and path_only_shared):
                raise
            # O_PATH traverses an existing searchable ancestor without reading it.
            # A new child still needs its parent's original durability barrier:
            # acquire a readable handle before mkdir, or refuse without creating.
            sync_parent = os.open(".", os.O_RDONLY | directory_flags, dir_fd=fd)
            _hepta_directory_pins.append(sync_parent)
            pinned = os.fstat(fd)
            readable = os.fstat(sync_parent)
            if (pinned.st_dev, pinned.st_ino) != (readable.st_dev, readable.st_ino):
                raise SystemExit("remote parent directory identity changed; no directory created")
            try:
                os.mkdir(part, mode=0o700, dir_fd=sync_parent)
            except FileExistsError:
                pass
            else:
                os.fsync(sync_parent)
            child = os.open(part, os.O_RDONLY | directory_flags, dir_fd=sync_parent)
        _hepta_directory_pins.append(child)
        info = os.fstat(child)
        if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise SystemExit("unsafe remote state/jobs/job directory; existing permissions are never repaired")
        fd = child
    os.fchdir(fd)
    return pathlib.Path(".")

def private_bound_job_directory(raw, expected):
    job = private_job_directory(raw)
    info = os.fstat(_hepta_directory_pins[-1])
    if (info.st_dev, info.st_ino) != (expected["device"], expected["inode"]):
        raise SystemExit("remote job directory identity changed; no workload submitted")
    return job

def private_open_job_file(name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=_hepta_directory_pins[-1])
    except FileNotFoundError:
        return None
    except OSError as error:
        raise SystemExit("unsafe remote job file " + name) from error
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022):
        os.close(fd)
        raise SystemExit("unsafe remote job file " + name + ": non-regular or linked inode")
    return fd

def private_read_json(name):
    import json
    fd = private_open_job_file(name)
    if fd is None: return None
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if before.st_size > 4 * 1024 * 1024:
            raise SystemExit("unsafe remote job file " + name + ": linked or oversized inode")
        encoded = stream.read(4 * 1024 * 1024 + 1)
        after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if len(encoded) > 4 * 1024 * 1024 or stamp(before) != stamp(after) or stamp(after) != stamp(current):
        raise SystemExit("unsafe remote job file " + name + ": changed while reading")
    try:
        value = json.loads(encoded)
        if not isinstance(value, dict): raise ValueError("not an object")
        return value
    except (ValueError, UnicodeError) as error:
        raise SystemExit("corrupt remote job file " + name) from error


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

def _hr_seal(raw, name="hepta-selected-worker-entry", mode=0o500):
    fd = _hr_os.memfd_create(name,
                             _hr_os.MFD_CLOEXEC | _hr_os.MFD_ALLOW_SEALING)
    try:
        _hr_os.fchmod(fd, mode)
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
        if _hr_os.lseek(fd, 0, _hr_os.SEEK_SET) != 0:
            _hr_reject("sealed capture position differs")
        return fd
    except BaseException:
        _hr_os.close(fd)
        raise

class HiaCapturedWorkerEntry:
    def __init__(self, image, anchor, stdin, subject_sha256, entry_sha256, stdin_sha256, deadline):
        self.image = image
        self.anchor = anchor
        self.stdin = stdin
        self.stdin_sha256 = stdin_sha256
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
        for name in ("image", "anchor", "stdin"):
            fd = getattr(self, name)
            if fd is not None:
                setattr(self, name, None)
                _hr_os.close(fd)

def _hr_original_stdin(request, profile, stdin_handle, deadline):
    # START_CODE has already durably staged the exact admitted UTF-8 bytes and
    # removed its inline stdin member. Use that open file, never rebuild input
    # from the decoded Worker JSON or reopen a caller-selected substitute.
    if stdin_handle is None or not hasattr(stdin_handle, "fileno"):
        _hr_reject("original opened stdin is required")
    if "stdin" in request:
        _hr_reject("selected Worker stdin was not durably staged")
    fd = stdin_handle.fileno()
    before = _hr_os.fstat(fd)
    if (not _hr_stat.S_ISREG(before.st_mode)
            or before.st_uid != _hr_os.geteuid() or before.st_nlink != 1
            or _hr_stat.S_IMODE(before.st_mode) != 0o600
            or (_hr_fcntl.fcntl(fd, _hr_fcntl.F_GETFL) & _hr_os.O_ACCMODE) != _hr_os.O_RDONLY
            or _hr_os.lseek(fd, 0, _hr_os.SEEK_CUR) != 0):
        _hr_reject("original stdin descriptor identity or initial position differs")
    job_dir = request.get("job_dir")
    _hr_absolute(job_dir)
    if request.get("stdin_path") != job_dir + "/stdin.bin":
        _hr_reject("original staged stdin locator differs")
    try:
        _hr_remaining(deadline)
        with _hr_root(job_dir) as root:
            named = _hr_open(root, "stdin.bin")
            try:
                if _hr_stamp(_hr_os.fstat(named)) != _hr_stamp(before):
                    _hr_reject("opened stdin is not the original staged file")
                _, raw = _hr_capture(fd, 512 << 10, deadline, True)
                if (not raw or _hr_stamp(_hr_os.fstat(named)) != _hr_stamp(before)
                        or _hr_os.lseek(fd, 0, _hr_os.SEEK_CUR) != 0):
                    _hr_reject("original stdin changed during capture")
            finally:
                _hr_os.close(named)
        # This is a verification projection of jobs::RequestBinding, including
        # its original string whitespace and LF. The child consumes a sealed
        # copy of raw; these decoded/encoded verification bytes never replace it.
        original_text = raw.decode("utf-8")
        binding = {name: request[name] for name in (
            "args", "cpu_quota_percent", "cwd", "env", "executable",
            "memory_max_bytes", "nice", "timeout_seconds")}
        binding["host"] = profile["host"]
        binding["stdin"] = original_text
        _hr_pin(request.get("request_digest"))
        if _hr_sha(_hr_encode(binding)) != request["request_digest"]:
            _hr_reject("original process request digest differs")
        _hr_remaining(deadline)
        return raw
    finally:
        # pread does not advance the descriptor. Explicitly restore/check the
        # exact origin of the original handle. Popen will receive a sealed
        # copy of raw rather than this mutable staging file.
        if stdin_handle.seek(0, _hr_os.SEEK_SET) != 0:
            _hr_reject("original stdin position could not be restored")

def prepare_hia_worker_entry(request, environment, stdin_handle=None):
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
    original_stdin = _hr_original_stdin(request, profile, stdin_handle, deadline)
    worker = _hr_json_value(original_stdin)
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
    anchor = image = stdin_image = None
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
            # A path/descriptor alone cannot freeze mutable file contents. The
            # exact verified input snapshot, not a JSON reserialization, is the
            # sole child stdin; parent/child no longer consult the staged file.
            stdin_image = _hr_seal(original_stdin, "hepta-selected-worker-stdin", 0o400)
        _hr_remaining(deadline)
        environment["HEPTA_RUNTIME_WORKER_ENTRY_FD"] = str(anchor)
        result = HiaCapturedWorkerEntry(image, anchor, stdin_image, selection["subject_sha256"],
                                       installed["entry"]["sha256"], _hr_sha(original_stdin), deadline)
        image = anchor = stdin_image = None
        return result
    finally:
        for fd in (image, anchor, stdin_image):
            if fd is not None:
                _hr_os.close(fd)

# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private Linux evidence for an already bound HIA Worker.

The supervisor captures its actual cgroup before the sole Worker spawn.
An observer checks that original unit, complete terminal bytes and cgroup.
This module does not start, signal, stop, release, recover or delete work.
The trusted boundary includes the pinned observer, supervisor, systemd,
kernel and host operator. This is not hostile same-UID containment.
"""
import ctypes
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import time

_ORIGIN_SCHEMA = "hepta.hia.worker-cgroup-origin.v1"
_ORIGIN_FIELDS = frozenset((
    "schema", "job_id", "launch_nonce", "unit", "request_digest",
    "subject_sha256", "invocation_id", "boot_id", "cgroup_path",
    "cgroup_device", "cgroup_inode", "cgroup_namespace",
    "supervisor_pid", "supervisor_uid", "supervisor_start_ticks",
))
_WITNESS_FIELDS = frozenset((
    "terminal_publication_protocol", "job_id", "launch_nonce", "exit_sha256",
))
_PROPERTIES = (
    "LoadState", "ActiveState", "SubState", "Result", "MainPID",
    "ExecMainPID", "InvocationID", "Description", "ControlGroup",
    "RemainAfterExit", "Restart", "KillMode", "ProtectControlGroups",
    "NoNewPrivileges", "Delegate",
)

class HiaCgroupObservationError(ValueError):
    """Missing or mismatched evidence leaves the original lease held."""

def _require(value, message):
    if not value:
        raise HiaCgroupObservationError(message)

def _remaining(deadline):
    _require(type(deadline) in (int, float) and math.isfinite(deadline),
             "original observation deadline is invalid")
    remaining = deadline - time.monotonic()
    _require(remaining > 0, "original observation deadline expired")
    return remaining

def _hex(value, length):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None

def _integer(value, minimum=0):
    return type(value) is int and minimum <= value <= (1 << 64) - 1

def _kernel_read(path, limit=16384):
    with open(path, "rb", buffering=0) as stream:
        raw = stream.read(limit + 1)
    _require(len(raw) <= limit, "kernel observation exceeds its fixed bound")
    return raw

def _boot_id():
    value = _kernel_read("/proc/sys/kernel/random/boot_id", 64).decode("ascii").strip()
    _require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value) is not None,
             "kernel boot identity is unavailable")
    return value

def _namespace():
    value = os.readlink("/proc/self/ns/cgroup")
    _require(re.fullmatch(r"cgroup:\[[0-9]+\]", value) is not None,
             "kernel cgroup namespace identity is unavailable")
    return value

def _path(value):
    _require(type(value) is str and value.startswith("/") and len(value) <= 4095
             and "\0" not in value and "\n" not in value and "\r" not in value
             and all(p not in ("", ".", "..") for p in value.split("/")[1:]),
             "cgroup path is not canonical")
    return value

def _unit(request):
    job_id = request.get("job_id")
    _require(type(job_id) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,96}", job_id) is not None,
             "original job identity is invalid")
    expected = "hepta-runtime-job-" + job_id
    _require(request.get("unit") in (expected, expected + ".service"),
             "unit is not the original job unit")
    return expected + ".service"

def _binding(request, owner, expected_digest, expected_subject):
    _require(type(request) is dict and type(owner) is dict, "original binding is missing")
    unit = _unit(request)
    nonce = request.get("launch_nonce")
    _require(_hex(nonce, 32) and owner.get("job_id") == request["job_id"]
             and owner.get("launch_nonce") == nonce, "original supervisor identity differs")
    _require(_hex(expected_digest, 64) and request.get("request_digest") == expected_digest,
             "original request digest differs")
    selection = request.get("hia_worker_release")
    _require(type(selection) is dict and _hex(expected_subject, 64)
             and selection.get("subject_sha256") == expected_subject,
             "original installed Worker subject differs")
    _require(_hex(owner.get("invocation_id"), 32)
             and _integer(owner.get("supervisor_pid"), 2)
             and owner["supervisor_pid"] <= 2147483647
             and _integer(owner.get("supervisor_uid"))
             and owner["supervisor_uid"] == os.geteuid(),
             "original supervisor incarnation is unavailable")
    identity = owner.get("supervisor_identity")
    _require(type(identity) is dict and identity.get("kind") == "proc_start_ticks"
             and type(identity.get("value")) is str
             and re.fullmatch(r"[0-9a-f-]{36}:[0-9]+", identity["value"]) is not None,
             "original supervisor start identity is unavailable")
    return unit

def _cgroup_fd(path):
    _path(path)
    fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        for part in path.split("/")[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                            dir_fd=fd)
            os.close(fd)
            fd = child
        _require(stat.S_ISDIR(os.fstat(fd).st_mode), "original cgroup is not a directory")
        # Linux x86-64 statfs begins with long f_type. The oversized aligned
        # buffer does not depend on the remaining libc structure layout.
        buffer = (ctypes.c_long * 32)()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
        libc.fstatfs.restype = ctypes.c_int
        if libc.fstatfs(fd, ctypes.byref(buffer)) != 0:
            raise OSError(ctypes.get_errno(), "original cgroup filesystem observation failed")
        _require(buffer[0] == 0x63677270, "original path is not a kernel cgroup v2 filesystem")
        return fd
    except BaseException:
        os.close(fd)
        raise

def _events(fd, deadline):
    _remaining(deadline)
    stream = os.open("cgroup.events", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
    try:
        raw = os.read(stream, 4097)
    finally:
        os.close(stream)
    _require(len(raw) <= 4096, "cgroup event snapshot exceeds its fixed bound")
    value = {}
    for line in raw.decode("ascii").splitlines():
        fields = line.split(" ")
        _require(len(fields) == 2 and fields[0] not in value
                 and re.fullmatch(r"[a-z_]+", fields[0]) is not None
                 and re.fullmatch(r"[0-9]+", fields[1]) is not None,
                 "kernel cgroup event snapshot is malformed")
        value[fields[0]] = fields[1]
    _require(value.get("populated") in ("0", "1"), "kernel populated observation is unavailable")
    _remaining(deadline)
    return raw, value

def capture_hia_worker_cgroup(request, owner, launch_backend, deadline):
    """Run in the original supervisor before Worker spawn; caller fsyncs result."""
    _remaining(deadline)
    _require(sys.platform == "linux" and os.uname().machine == "x86_64"
             and launch_backend == "systemd", "capture requires Linux x86-64 systemd")
    expected_digest = request.get("request_digest")
    selection = request.get("hia_worker_release")
    expected_subject = selection.get("subject_sha256") if type(selection) is dict else None
    unit = _binding(request, owner, expected_digest, expected_subject)
    _require(owner["supervisor_pid"] == os.getpid()
             and owner["invocation_id"] == os.environ.get("INVOCATION_ID"),
             "capture is not executing in the original supervisor")
    boot = _boot_id()
    ticks = _kernel_read("/proc/self/stat").rsplit(b")", 1)[1].split()[19].decode("ascii")
    _require(owner["supervisor_identity"]["value"] == boot + ":" + ticks,
             "actual supervisor start identity differs")
    rows = _kernel_read("/proc/self/cgroup").decode("ascii").splitlines()
    unified = [row[3:] for row in rows if row.startswith("0::")]
    _require(len(unified) == 1, "actual supervisor cgroup v2 membership is unavailable")
    path = _path(unified[0])
    _require(path.rsplit("/", 1)[-1] == unit, "supervisor is outside its original unit cgroup")
    fd = _cgroup_fd(path)
    try:
        info = os.fstat(fd)
        _, events = _events(fd, deadline)
        _require(events["populated"] == "1", "supervisor cgroup is unexpectedly empty")
        origin = {
            "schema": _ORIGIN_SCHEMA, "job_id": request["job_id"],
            "launch_nonce": request["launch_nonce"], "unit": unit,
            "request_digest": expected_digest, "subject_sha256": expected_subject,
            "invocation_id": owner["invocation_id"], "boot_id": boot,
            "cgroup_path": path, "cgroup_device": info.st_dev,
            "cgroup_inode": info.st_ino, "cgroup_namespace": _namespace(),
            "supervisor_pid": owner["supervisor_pid"],
            "supervisor_uid": owner["supervisor_uid"], "supervisor_start_ticks": ticks,
        }
        _require(frozenset(origin) == _ORIGIN_FIELDS, "incomplete original cgroup capture")
        _remaining(deadline)
        return origin
    finally:
        os.close(fd)

def _object(raw, maximum):
    _require(type(raw) is bytes and 0 < len(raw) <= maximum, "original evidence byte bound differs")
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, "duplicate original evidence field")
            result[key] = value
        return result
    def reject_constant(value):
        raise HiaCgroupObservationError("non-finite original evidence constant")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject_constant)
    _require(type(value) is dict, "original evidence is not a complete object")
    return value

def _show(unit, deadline):
    remaining = _remaining(deadline)
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["XDG_RUNTIME_DIR"] = "/run/user/" + str(os.geteuid())
    env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + env["XDG_RUNTIME_DIR"] + "/bus"
    result = subprocess.run(
        ["/usr/bin/systemctl", "--user", "show", unit, "--no-pager",
         "--property=" + ",".join(_PROPERTIES)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, timeout=min(3.0, remaining), check=False)
    _remaining(deadline)
    _require(result.returncode == 0 and len(result.stdout) <= 16384
             and len(result.stderr) <= 4096, "original systemd observation is unavailable")
    props = {}
    for row in result.stdout.decode("utf-8").splitlines():
        fields = row.split("=", 1)
        _require(len(fields) == 2 and fields[0] not in props,
                 "systemd observation is not a complete unique property set")
        props[fields[0]] = fields[1]
    _require(frozenset(props) == frozenset(_PROPERTIES), "systemd property set differs")
    return props

def _check_unit(props, origin):
    expected = {
        "LoadState": "loaded", "ActiveState": "active", "SubState": "exited",
        "Result": "success", "MainPID": "0", "InvocationID": origin["invocation_id"],
        "ExecMainPID": str(origin["supervisor_pid"]),
        "Description": "Hepta Runtime job " + origin["job_id"] + " " + origin["launch_nonce"],
        "ControlGroup": origin["cgroup_path"], "RemainAfterExit": "yes",
        "Restart": "no", "KillMode": "control-group",
        "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "Delegate": "no",
    }
    _require(all(props.get(k) == value for k, value in expected.items()),
             "original retained unit incarnation or lifecycle policy differs")

def observe_hia_worker_quiescence(request, owner, origin_raw, exit_raw, witness_raw,
                                  expected_digest, expected_subject, deadline):
    """Read-only component; missing origin or live descendants refuse.

    Original bytes must come from the descriptor-relative private job reader,
    under its original request/owner binding. Expected digests come from the
    retained FrozenOwner and JobRecord, never MCP arguments. This first profile
    observes retained successful supervisor units; all other units stay held.
    """
    _remaining(deadline)
    _require(sys.platform == "linux" and os.uname().machine == "x86_64",
             "observation requires Linux x86-64")
    unit = _binding(request, owner, expected_digest, expected_subject)
    origin = _object(origin_raw, 16384)
    _require(frozenset(origin) == _ORIGIN_FIELDS and origin.get("schema") == _ORIGIN_SCHEMA,
             "closed original cgroup capture differs")
    for name, value in (
        ("job_id", request["job_id"]), ("launch_nonce", request["launch_nonce"]),
        ("unit", unit), ("request_digest", expected_digest), ("subject_sha256", expected_subject),
        ("invocation_id", owner["invocation_id"]), ("supervisor_pid", owner["supervisor_pid"]),
        ("supervisor_uid", owner["supervisor_uid"]),
    ):
        _require(type(origin.get(name)) is type(value) and origin[name] == value,
                 "original cgroup capture binding differs: " + name)
    _require(_integer(origin.get("cgroup_device")) and _integer(origin.get("cgroup_inode"), 1)
             and type(origin.get("supervisor_start_ticks")) is str
             and re.fullmatch(r"[0-9]+", origin["supervisor_start_ticks"]) is not None,
             "original cgroup physical identity is invalid")
    _require(origin.get("boot_id") == _boot_id() and origin.get("cgroup_namespace") == _namespace()
             and owner["supervisor_identity"]["value"] == origin["boot_id"] + ":" + origin["supervisor_start_ticks"],
             "original boot, namespace or supervisor lifetime differs")
    path = _path(origin.get("cgroup_path"))
    _require(path.rsplit("/", 1)[-1] == unit, "original cgroup is outside its named unit")
    terminal, witness = _object(exit_raw, 1 << 20), _object(witness_raw, 4096)
    _require(frozenset(witness) == _WITNESS_FIELDS, "terminal witness fields differ")
    for value in (terminal, witness):
        _require(type(value.get("terminal_publication_protocol")) is int
                 and value["terminal_publication_protocol"] == 1
                 and value.get("job_id") == request["job_id"]
                 and value.get("launch_nonce") == request["launch_nonce"],
                 "complete terminal publication identity differs")
    _require(witness["exit_sha256"] == hashlib.sha256(exit_raw).hexdigest(),
             "terminal witness does not bind complete original exit bytes")
    _require(type(terminal.get("exit_code")) is int and terminal["exit_code"] == 0
             and terminal.get("timed_out") is False and terminal.get("cancelled") is False
             and terminal.get("output_complete") is True and terminal.get("output_durable") is True
             and terminal.get("status_authoritative") is not False
             and terminal.get("effect_outcome") != "unknown",
             "original terminal outcome or durable publication is unconfirmed")
    before = _show(unit, deadline)
    _check_unit(before, origin)
    fd = _cgroup_fd(path)
    try:
        info = os.fstat(fd)
        _require((info.st_dev, info.st_ino) == (origin["cgroup_device"], origin["cgroup_inode"]),
                 "original physical cgroup was replaced")
        first_raw, first = _events(fd, deadline)
        _require(first["populated"] == "0", "original cgroup still has live descendants")
        after = _show(unit, deadline)
        _check_unit(after, origin)
        second_raw, second = _events(fd, deadline)
        _require(second["populated"] == "0", "original cgroup became populated during observation")
        current = _cgroup_fd(path)
        try:
            now = os.fstat(current)
            _require((now.st_dev, now.st_ino) == (info.st_dev, info.st_ino),
                     "original cgroup pathname changed during observation")
        finally:
            os.close(current)
        _require(_boot_id() == origin["boot_id"] and _namespace() == origin["cgroup_namespace"],
                 "kernel observation authority changed")
        _remaining(deadline)
        return {
            "schema": "hepta.hia.worker-cgroup-observation.v1", "job_id": origin["job_id"],
            "launch_nonce": origin["launch_nonce"], "unit": unit,
            "invocation_id": origin["invocation_id"], "request_digest": expected_digest,
            "subject_sha256": expected_subject,
            "origin_sha256": hashlib.sha256(origin_raw).hexdigest(),
            "exit_sha256": hashlib.sha256(exit_raw).hexdigest(),
            "witness_sha256": hashlib.sha256(witness_raw).hexdigest(),
            "original_cgroup": {
                "boot_id": origin["boot_id"], "namespace": origin["cgroup_namespace"],
                "path": path, "device": info.st_dev, "inode": info.st_ino,
            },
            "events_before": first_raw.decode("ascii"), "events_after": second_raw.decode("ascii"),
            "unit_before": before, "unit_after": after, "kernel_cgroup_empty": True,
            "observation_monotonic_ns": time.monotonic_ns(),
            "lease_release_authorized": False, "installed_release_deletion_authorized": False,
            "business_effect_success_claimed": False, "hostile_operator_containment_claimed": False,
        }
    finally:
        os.close(fd)

#!/usr/bin/env python3
import errno, fcntl, hashlib, json, os, pathlib, select, shutil, signal, stat, subprocess, sys, threading, time
# Only the trusted launcher chooses this argv marker, never request metadata.
# A legacy unmarked runner retains the original detached nice adjustment.
if len(sys.argv) not in (3, 4):
    raise SystemExit("invalid supervisor launch backend; no workload submitted")
launch_backend = sys.argv[3] if len(sys.argv) == 4 else "detached"
if launch_backend not in ("systemd", "detached"):
    raise SystemExit("invalid supervisor launch backend; no workload submitted")
binding = json.loads(sys.argv[2])
job = private_bound_job_directory(sys.argv[1], binding)
req = private_read_json("request.json")
if (req.get("job_id"), req.get("launch_nonce"), req.get("request_fingerprint")) != (binding["job_id"], binding["launch_nonce"], binding["request_fingerprint"]):
    raise SystemExit("remote launch identity changed; no workload submitted")

def atomic(name, value):
    target = job / name
    tmp = job / (name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    encoded = (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")
    with os.fdopen(fd, "wb") as stream:
        stream.write(encoded)
        stream.flush(); os.fsync(stream.fileno())
    os.replace(tmp, target)
    os.fsync(_hepta_directory_pins[-1])
    return encoded

# Embedded only in the existing original-job supervisor, before any workload.
engine_scratch = None

def prepare_engine_scratch():
    if req.get("engine_scratch_protocol") != 1:
        return None
    if sys.platform != "linux":
        raise RuntimeError("managed static scratch requires Linux original-group observation")
    parent = _hepta_directory_pins[-1]
    os.mkdir("engine-scratch", 0o700, dir_fd=parent)
    fd = os.open("engine-scratch", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=parent)
    info = os.fstat(fd)
    binding = {"schema": "hepta.rea.engine-scratch-owner.v1", "job_id": req["job_id"],
               "launch_nonce": req["launch_nonce"], "path": req["job_dir"] + "/engine-scratch",
               "device": info.st_dev, "inode": info.st_ino}
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(fd)
        raise RuntimeError("managed engine directory is not private")
    os.fsync(fd)
    atomic("engine-scratch.json", binding)
    return {"fd": fd, "binding": binding}

def engine_group_members(group, deadline):
    members = []
    for count, entry in enumerate(os.scandir("/proc")):
        if count > 100000 or time.monotonic() >= deadline:
            raise RuntimeError("engine original-group observation budget exceeded")
        if not entry.name.isdigit():
            continue
        try:
            with open(entry.path + "/stat", "rb") as stream:
                raw = stream.read(16385)
        except (FileNotFoundError, ProcessLookupError):
            continue
        if len(raw) > 16384:
            raise RuntimeError("engine process identity exceeds its bound")
        fields = raw.rsplit(b")", 1)[1].split()
        if int(fields[2]) == group and fields[0] not in (b"Z", b"X"):
            members.append(int(entry.name))
    return members

def stop_engine_group_before_reap(child):
    # A held, unreaped leader reserves the original PGID. No saved numeric
    # group is ever signalled after the wait boundary or after ECHILD.
    with open("/proc/self/mountinfo", "rb") as source:
        mounts = source.read(1048577)
    if len(mounts) > 1048576:
        raise RuntimeError("engine process visibility exceeds its bound")
    for line in mounts.decode().splitlines():
        parts = line.split()
        if len(parts) > 5 and parts[4] == "/proc":
            for option in ",".join(parts[5:]).split(","):
                if option.startswith("hidepid=") and option not in ("hidepid=0", "hidepid=off"):
                    raise RuntimeError("engine original-group visibility is restricted")
    deadline = time.monotonic() + 2
    while True:
        exited = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if exited is None or exited.si_pid != child.pid:
            raise RuntimeError("engine original child exit is unconfirmed; scratch retained")
        if not engine_group_members(child.pid, deadline):
            return True
        # Static Java children deliberately inherit this original group. A
        # crashed worker cannot leave its native decompiler writing scratch.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("engine original process group has not stopped")
        time.sleep(.01)

def engine_mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as source:
        raw = source.read(16385)
    if len(raw) > 16384:
        raise RuntimeError("engine mount identity exceeds its bound")
    return next(int(line.split(b":", 1)[1]) for line in raw.splitlines() if line.startswith(b"mnt_id:"))

def clear_engine_directory(fd, count, depth, deadline):
    if depth > 32:
        raise RuntimeError("engine cleanup depth exceeded")
    with os.scandir(fd) as entries:
        for entry in entries:
            count[0] += 1
            if count[0] > 100000 or time.monotonic() >= deadline:
                raise RuntimeError("engine cleanup budget exceeded")
            if entry.is_dir(follow_symlinks=False):
                child_fd = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                   dir_fd=fd)
                try:
                    if engine_mount_id(fd) != engine_mount_id(child_fd):
                        raise RuntimeError("engine cleanup refuses a mounted descendant")
                    original = os.fstat(child_fd)
                    clear_engine_directory(child_fd, count, depth + 1, deadline)
                    current = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                    if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino):
                        raise RuntimeError("engine cleanup descendant identity changed")
                    os.rmdir(entry.name, dir_fd=fd)
                finally:
                    os.close(child_fd)
            else:
                os.unlink(entry.name, dir_fd=fd)

def finish_engine_scratch(group_stopped, child_reaped, error=None):
    binding = engine_scratch["binding"]
    result = {"schema": "hepta.rea.engine-scratch-cleanup.v1", "job_id": req["job_id"],
              "launch_nonce": req["launch_nonce"], "directory": "engine-scratch",
              "device": binding["device"], "inode": binding["inode"],
              "state": "retained", "removed": False, "durable": False, "worker_adopted": False,
              "original_process_group_stopped": group_stopped, "original_child_reaped": child_reaped}
    if not (group_stopped and child_reaped):
        result["error"] = error or "original child/group outcome unconfirmed; no cleanup submitted"
        return result
    fd = engine_scratch["fd"]
    parent = _hepta_directory_pins[-1]
    def verify():
        current = os.stat("engine-scratch", dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.geteuid() or
                stat.S_IMODE(current.st_mode) != 0o700 or
                (current.st_dev, current.st_ino) != (binding["device"], binding["inode"])):
            raise RuntimeError("engine directory identity changed; original and replacement retained")
    try:
        verify()
        try:
            claim_fd = os.open("claim.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                               dir_fd=fd)
            with os.fdopen(claim_fd, "rb") as claim_file:
                meta = os.fstat(claim_file.fileno())
                if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_size > 16384:
                    raise ValueError("invalid worker adoption file")
                claim = json.loads(claim_file.read(16385))
            result["worker_adopted"] = (claim.get("schema") == "hepta.rea.engine-scratch-claim.v1" and
                                        claim.get("owner") == binding and claim.get("worker_pid") == child.pid and
                                        claim.get("engine") in ("ghidra", "jadx"))
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        result["state"] = "incomplete"
        clear_engine_directory(fd, [0], 0, time.monotonic() + 3)
        verify()
        os.rmdir("engine-scratch", dir_fd=parent)
        result["removed"] = True
        os.fsync(parent)
        result.update(state="removed", durable=True)
    except Exception as exc:
        result["error"] = type(exc).__name__ + ": " + str(exc)
    return result

def publish_terminal(value):
    if engine_scratch is not None and "scratch_cleanup" not in value:
        value = {**value, "scratch_cleanup": finish_engine_scratch(False, False)}
    value = {**value, "terminal_publication_protocol": 1,
             "job_id": req["job_id"], "launch_nonce": req["launch_nonce"]}
    encoded = atomic("exit.json", value)
    # A visible witness proves that the preceding exit file and directory
    # barriers returned. Losing the witness only makes status unconfirmed;
    # its presence does not claim its own final directory fsync survived loss.
    atomic("exit.witness.json", {
        "terminal_publication_protocol": 1,
        "job_id": req["job_id"],
        "launch_nonce": req["launch_nonce"],
        "exit_sha256": hashlib.sha256(encoded).hexdigest(),
    })

def reap_original_child(child, timeout):
    # Finish every original-group signal before entering this bounded wait.
    # Popen.wait maps ECHILD to a successful-looking zero; only an actual
    # waitpid return for this original child can prove a reap and exit code.
    wait_deadline = time.monotonic() + timeout
    while True:
        waited_pid, status = os.waitpid(child.pid, os.WNOHANG)
        if waited_pid == child.pid:
            child.returncode = os.waitstatus_to_exitcode(status)
            return child.returncode
        if waited_pid != 0:
            raise RuntimeError("wait returned an unexpected child identity")
        remaining = wait_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("original child wait deadline exceeded")
        time.sleep(min(0.01, remaining))

def process_identity(pid):
    if sys.platform == "linux":
        try:
            ticks = int(pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
            boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            return {"kind": "proc_start_ticks", "value": boot + ":" + str(ticks)} if boot else None
        except Exception:
            return None
    try:
        value = subprocess.check_output(["ps", "-p", str(pid), "-o", "lstart="], text=True, timeout=3).strip()
        return {"kind": "ps_lstart", "value": value} if value else None
    except Exception:
        return None

os.umask(0o077)
owner_fd = os.open(job / "owner.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
owner_stat = os.fstat(owner_fd)
if not stat.S_ISREG(owner_stat.st_mode) or owner_stat.st_uid != os.geteuid() or owner_stat.st_nlink != 1 or owner_stat.st_mode & 0o077:
    raise SystemExit("unsafe supervisor lifetime lock")
fcntl.flock(owner_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
if any(os.path.lexists(job / name) for name in ("owner-intent.json","started.json","exit.json","exit.witness.json","exit.witness.json.tmp")):
    raise SystemExit("prior supervisor intent or binding exists; workload must not be replayed")
if sys.platform == "linux":
    if not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT"):
        raise SystemExit("non-reaping child identity observation unavailable; no workload submitted")
elif not all(hasattr(select, name) for name in ("kqueue","kevent","KQ_FILTER_PROC","KQ_NOTE_EXIT")):
    raise SystemExit("non-reaping child exit observation unavailable; no workload submitted")
owner_identity = process_identity(os.getpid())
if not owner_identity:
    raise SystemExit("supervisor start identity unavailable; no workload submitted")
owner_binding = {"at_unix_ms":int(time.time()*1000),"job_id":req["job_id"],
    "launch_nonce":req["launch_nonce"],"supervisor_pid":os.getpid(),
    "supervisor_uid":os.geteuid(),"supervisor_identity":owner_identity,
    "invocation_id":os.environ.get("INVOCATION_ID")}
def stage_owner(name):
    fd = os.open(job / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(owner_binding, stream, sort_keys=True); stream.flush(); os.fsync(stream.fileno())
# Both files must be synced and closed before one barrier publishes their names.
# Surviving partial creates remain tombstones; no workload precedes this barrier.
stage_owner("owner-intent.json")
stage_owner("started.json")
os.fsync(_hepta_directory_pins[-1])
child = None
cancel_requested = False

def stop_handler(signum, _frame):
    global cancel_requested
    cancel_requested = True

signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)
# systemd has already applied Nice=; only the detached path needs an adjustment.
if launch_backend == "detached" and req.get("nice"):
    try:
        os.nice(int(req["nice"]))
    except OSError:
        pass
out = open(job / "stdout.log", "ab", buffering=0)
err = open(job / "stderr.log", "ab", buffering=0)
stdin_handle = subprocess.DEVNULL
if req.get("stdin_path"):
    stdin_handle = open(job / "stdin.bin", "rb", buffering=0)
env = os.environ.copy()
env.update(req.get("env", {}))
env["HEPTA_RUNTIME_JOB_ID"] = req["job_id"]
# The launcher alone chooses this binding, overriding caller or inherited env.
env.pop("HEPTA_RUNTIME_ENGINE_SCRATCH", None)

def pin_workload_cwd():
    # Keep the supervisor in its descriptor-pinned job directory: all receipt
    # paths below are relative to that owner, never the workload directory.
    roots = req.get("allowed_cwd_prefixes", [])
    if not isinstance(roots, list) or any(
        not isinstance(root, str) or not os.path.isabs(root) for root in roots
    ):
        raise PermissionError("invalid remote cwd policy")
    if roots and not req.get("cwd"):
        raise PermissionError("cwd required by remote execution policy")
    cwd = req.get("cwd") or req.get("default_cwd") or "."
    access = getattr(os, "O_PATH", os.O_RDONLY) if sys.platform == "linux" else getattr(os, "O_SEARCH", os.O_RDONLY)
    owner = os.open(cwd, access | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        physical_roots = [os.path.realpath(root) for root in roots]
        os.fchdir(owner)
        actual_cwd = os.getcwd()
        if physical_roots and not any(
            os.path.commonpath([actual_cwd, root]) == root for root in physical_roots
        ):
            raise PermissionError("cwd resolves outside allowed execution roots")
    except BaseException:
        os.close(owner)
        raise
    finally:
        os.fchdir(_hepta_directory_pins[-1])
    return owner

cwd_owner = None
selected_worker = None
selected_worker_deadline = None
try:
    cwd_owner = pin_workload_cwd()
    # No capture threads exist at this point. These two descriptor syscalls
    # run only in the new child, before exec and before any workload effect.
    def inherit_workload_cwd():
        os.fchdir(cwd_owner)
        os.close(cwd_owner)
        if selected_worker is not None:
            # The fixed ELF has no interpreter. Resolve its sealed FD at exec,
            # then close that FD; the native entry consumes the ordinary anchor.
            fcntl.fcntl(selected_worker.image, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
    engine_scratch = prepare_engine_scratch()
    if engine_scratch is not None:
        env["HEPTA_RUNTIME_ENGINE_SCRATCH"] = json.dumps(engine_scratch["binding"], sort_keys=True)
    if req.get("hia_worker_release") is not None:
        selected_worker = prepare_hia_worker_entry(req, env, stdin_handle)
        selected_worker_deadline = selected_worker.deadline
        if type(req.get("hia_worker_cgroup_protocol")) is not int or req["hia_worker_cgroup_protocol"] != 1:
            raise RuntimeError("selected Worker cgroup protocol is unavailable before exec")
        atomic("worker-release-cgroup.json", capture_hia_worker_cgroup(
            req, owner_binding, launch_backend, selected_worker_deadline))
        atomic("worker-release-entry.json", {
            "schema": "hepta.hia.worker-release-entry-capture.v1",
            "job_id": req["job_id"], "request_digest": req["request_digest"],
            "subject_sha256": selected_worker.subject_sha256,
            "entry_sha256": selected_worker.entry_sha256,
            "image_bytes": os.fstat(selected_worker.image).st_size,
            "image_mode": stat.S_IMODE(os.fstat(selected_worker.image).st_mode),
            "image_seals": fcntl.fcntl(selected_worker.image, fcntl.F_GET_SEALS),
            "stdin_sha256": selected_worker.stdin_sha256,
            "stdin_bytes": os.fstat(selected_worker.stdin).st_size,
            "stdin_mode": stat.S_IMODE(os.fstat(selected_worker.stdin).st_mode),
            "stdin_seals": fcntl.fcntl(selected_worker.stdin, fcntl.F_GET_SEALS),
            "capture_complete_monotonic": time.monotonic(),
            "original_deadline_monotonic": selected_worker.deadline,
        })
        if cancel_requested:
            raise RuntimeError("original selected Worker was cancelled before exec")
    # Receipt fsync is part of the original finite budget. Never cross the
    # physical exec boundary after persistence has consumed that deadline.
    if selected_worker_deadline is not None and time.monotonic() >= selected_worker_deadline:
        raise TimeoutError("original selected Worker deadline expired before exec")
    child = subprocess.Popen(
        [selected_worker.executable if selected_worker is not None else req["executable"], *req.get("args", [])],
        cwd=None,
        preexec_fn=inherit_workload_cwd,
        pass_fds=(cwd_owner,) + (selected_worker.inherited if selected_worker is not None else ()),
        env=env,
        stdin=selected_worker.stdin if selected_worker is not None else stdin_handle,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    atomic("child.json", {
        "pid": child.pid,
        "identity": process_identity(child.pid),
    })
except Exception as exc:
    if child is not None:
        # Popen crossed the effect boundary. Keep the original child unreaped
        # until every group signal is sent, and never report a prelaunch error.
        group_signal = "submitted"
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            group_signal = "already_absent"
        except OSError:
            group_signal = "failed"
        child_reaped = False
        try:
            reap_original_child(child, 2)
            child_reaped = True
        except Exception:
            pass
        publish_terminal({
            "at_unix_ms": int(time.time() * 1000),
            "exit_code": 125,
            "supervisor_error": "child receipt publication failed after spawn",
            "effect_outcome": "unknown",
            "status_authoritative": False,
            "automatic_retry": False,
            "child_spawned": True,
            "child_pid": child.pid,
            "child_group_signal": group_signal,
            "child_reaped": child_reaped,
            "child_exit_code": child.returncode if child_reaped else None,
            "output_complete": False,
            "output_durable": False,
            "cancelled": False,
            "timed_out": False,
        })
        raise SystemExit(125)
    # A failed exec still owns two retained streams. Publish their exact
    # counts and barriers before the terminal witness, just as for a child
    # which ran; otherwise native observers cannot authenticate this failure.
    diagnostic = (str(exc) + "\n").encode("utf-8", errors="replace")
    log_errors = {"stdout": None, "stderr": None}
    log_bytes = {"stdout": {"seen": 0, "stored": 0},
                 "stderr": {"seen": len(diagnostic), "stored": 0}}
    log_synced = {"stdout": False, "stderr": False}
    try:
        while log_bytes["stderr"]["stored"] < len(diagnostic):
            stored = err.write(diagnostic[log_bytes["stderr"]["stored"]:])
            if stored is None or stored <= 0:
                raise OSError("launch diagnostic write made no progress")
            log_bytes["stderr"]["stored"] += stored
    except Exception as output_error:
        log_errors["stderr"] = "write: " + str(output_error)
    for label, sink in (("stdout", out), ("stderr", err)):
        try:
            sink.flush()
            os.fsync(sink.fileno())
            log_synced[label] = True
        except Exception as sync_error:
            log_errors[label] = log_errors[label] or "sync: " + str(sync_error)
    output_complete = not any(log_errors.values())
    publish_terminal({
        "at_unix_ms": int(time.time() * 1000),
        "exit_code": 127,
        "launch_error": str(exc),
        "cancelled": False,
        "timed_out": False,
        "log_truncated": {"stdout": False, "stderr": False},
        "log_errors": log_errors,
        "log_bytes": log_bytes,
        "log_synced": log_synced,
        "output_complete": output_complete,
        "output_durable": output_complete and all(log_synced.values()),
    })
    raise SystemExit(127)
finally:
    if selected_worker is not None:
        selected_worker.close()
    if cwd_owner is not None:
        os.close(cwd_owner)

# Operator archives retain every byte; isolated compatibility remains bounded.
# Disk failures are explicit capture errors, never silent tail eviction.
log_truncated = {"stdout": False, "stderr": False}
log_errors = {"stdout": None, "stderr": None}
log_eof = {"stdout": False, "stderr": False}
log_drain_finished = {"stdout": None, "stderr": None}
log_bytes = {"stdout": {"seen": 0, "stored": 0}, "stderr": {"seen": 0, "stored": 0}}
def drain(stream, sink, label):
    stored = 0
    try:
        while True:
            chunk = stream.read1(65536)
            if not chunk:
                log_eof[label] = True
                break
            log_bytes[label]["seen"] += len(chunk)
            keep = chunk if req.get("execution_mode") == "operator" else chunk[:max(0, 16 * 1024 * 1024 - stored)]
            if len(keep) != len(chunk):
                log_truncated[label] = True
            if log_errors[label] is None:
                try:
                    pending = memoryview(keep)
                    while pending:
                        written = sink.write(pending)
                        if written is None or written <= 0 or written > len(pending):
                            raise OSError("log write made invalid progress")
                        stored += written
                        log_bytes[label]["stored"] = stored
                        pending = pending[written:]
                except Exception as exc:
                    # Continue draining after storage failure; never deadlock the
                    # producer or publish silent success for lost output.
                    log_errors[label] = "write: " + str(exc)
    except Exception as exc:
        log_errors[label] = "read: " + str(exc)
    finally:
        try:
            stream.close()
        except Exception as exc:
            if log_errors[label] is None:
                log_errors[label] = "close: " + str(exc)
        log_drain_finished[label] = time.monotonic()

readers = None
try:
    readers = [threading.Thread(target=drain, args=(child.stdout, out, "stdout"), daemon=True),
               threading.Thread(target=drain, args=(child.stderr, err, "stderr"), daemon=True)]
    for reader in readers:
        reader.start()
except Exception as exc:
    # Reader startup is after Popen and the durable child receipt. Keep the
    # original child unreaped until the last group signal, just as for a
    # post-spawn receipt failure; this must never become a prelaunch error.
    primary_error = type(exc).__name__ + ": " + str(exc)
    cleanup_errors = []
    group_signal = "submitted"
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        group_signal = "already_absent"
    except Exception as cleanup:
        group_signal = "failed"
        cleanup_errors.append("signal: " + str(cleanup))
    child_reaped = False
    try:
        reap_original_child(child, 2)
        child_reaped = True
    except Exception as cleanup:
        cleanup_errors.append("wait: " + str(cleanup))
    for index, (label, stream) in enumerate((("stdout", child.stdout), ("stderr", child.stderr))):
        reader = readers[index] if readers is not None else None
        # ident remains set after a thread exits. Join every reader whose
        # startup is observable; do not join one without an observed ident.
        try:
            if reader is not None and reader.ident is not None:
                reader.join(timeout=2)
                if reader.is_alive():
                    cleanup_errors.append(label + ": output reader did not stop")
            else:
                stream.close()
        except Exception as cleanup:
            cleanup_errors.append(label + ": " + str(cleanup))
    try:
        publish_terminal({
            "at_unix_ms": int(time.time() * 1000),
            "exit_code": 125,
            "supervisor_error": "output reader startup failed after spawn: " + primary_error,
            "supervisor_cleanup_errors": cleanup_errors,
            "effect_outcome": "unknown",
            "status_authoritative": False,
            "automatic_retry": False,
            "child_spawned": True,
            "child_pid": child.pid,
            "child_group_signal": group_signal,
            "child_reaped": child_reaped,
            "child_exit_code": child.returncode if child_reaped else None,
            "output_complete": False,
            "output_durable": False,
            "cancelled": False,
            "timed_out": False,
        })
    except Exception as publication_error:
        # A failed error receipt must not replace the original startup error.
        raise exc from publication_error
    raise SystemExit(125)
timed_out = False
timeout = req.get("timeout_seconds")
deadline = selected_worker_deadline if selected_worker_deadline is not None else time.monotonic() + float(timeout) if timeout else None
stop_deadline, kill_submitted = None, False
# Preserve both original join budgets while the leader remains unreaped:
# stdout gets two seconds, then stderr gets two seconds after stdout finishes.
# The absolute four-second cap also bounds any cleanup after a failed join.
leader_drain_until, leader_reader_deadline = None, None
leader_reader_index, leader_reader_expired = 0, False
leader_drain_error, leader_group_signal = None, "not_submitted"
leader_group_signal_number = None
leader_kill_submitted, leader_cancel_signalled = False, False
leader_cleanup_errors = []
exit_queue, exit_seen = None, False
def exit_observation_failed(exc):
    # A failed observer does not establish that the submitted child stopped.
    # Except for ECHILD, this owner has never reaped its original child: finish
    # every group signal before its bounded wait. ECHILD expressly removes
    # that custody; neither a saved PID nor Popen's ECHILD compatibility result
    # may then authorize signalling or be presented as a known child exit.
    primary_error = type(exc).__name__ + ": " + str(exc)
    cleanup_errors = []
    custody_retained = not isinstance(exc, ChildProcessError) and getattr(exc, "errno", None) != errno.ECHILD
    group_signal, group_signal_number, child_reaped = "not_submitted", None, False
    if custody_retained:
        group_signal, group_signal_number = "submitted", int(signal.SIGKILL)
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            group_signal = "already_absent"
        except Exception as cleanup:
            group_signal = "failed"
            cleanup_errors.append("signal: " + str(cleanup))
        try:
            reap_original_child(child, 2)
            child_reaped = True
        except Exception as cleanup:
            if isinstance(cleanup, ChildProcessError) or getattr(cleanup, "errno", None) == errno.ECHILD:
                custody_retained = False
            cleanup_errors.append("wait: " + str(cleanup))
    else:
        cleanup_errors.append("wait: original child custody unavailable; no signal or wait submitted")
    # This is a separate failure cleanup budget, never a new workload timeout
    # or a retry. One absolute join budget covers both already-started readers.
    join_deadline = time.monotonic() + 2
    for label, reader in zip(("stdout", "stderr"), readers):
        try:
            reader.join(timeout=max(0, join_deadline - time.monotonic()))
            if reader.is_alive():
                cleanup_errors.append(label + ": output reader did not stop")
        except Exception as cleanup:
            cleanup_errors.append(label + ": " + str(cleanup))
    if exit_queue is not None:
        try:
            exit_queue.close()
        except Exception as cleanup:
            cleanup_errors.append("observer close: " + str(cleanup))
    try:
        publish_terminal({
            "at_unix_ms": int(time.time() * 1000),
            "exit_code": 125,
            "supervisor_error": "child exit observation failed after spawn: " + primary_error,
            "supervisor_cleanup_errors": cleanup_errors,
            "effect_outcome": "unknown",
            "status_authoritative": False,
            "automatic_retry": False,
            "child_spawned": True,
            "child_pid": child.pid,
            "child_custody_retained": custody_retained,
            "child_group_signal": group_signal,
            "child_group_signal_number": group_signal_number,
            "child_reaped": child_reaped,
            "child_exit_code": child.returncode if child_reaped else None,
            "output_complete": False,
            "output_durable": False,
            "cancelled": bool(cancel_requested),
            "timed_out": bool(timed_out),
        })
    except Exception as publication_error:
        raise exc from publication_error
    raise SystemExit(125)

if sys.platform != "linux":
    try:
        exit_queue = select.kqueue()
        try:
            exit_queue.control([select.kevent(child.pid, filter=select.KQ_FILTER_PROC,
                flags=select.KQ_EV_ADD | select.KQ_EV_ENABLE, fflags=select.KQ_NOTE_EXIT)], 0, 0)
        except ProcessLookupError:
            exit_seen = True
    except Exception as exc:
        exit_observation_failed(exc)
while True:
    # waitid(WNOWAIT) / kqueue observes exit without reaping. The original
    # leader holds its PID/PGID until this one path completes all group signals.
    try:
        if sys.platform == "linux":
            exited = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        else:
            exit_seen = exit_seen or bool(exit_queue.control([], 1, 0))
            exited = True if exit_seen else None
    except Exception as exc:
        exit_observation_failed(exc)
    now = time.monotonic()
    if exited is None and deadline is not None and now >= deadline:
        timed_out = True
    stopping = timed_out or cancel_requested
    if exited is not None and not stopping and leader_drain_until is None:
        leader_reader_deadline, leader_drain_until = now + 2, now + 4
    if leader_drain_until is not None:
        if not leader_kill_submitted:
            while leader_reader_index < len(readers):
                label = ("stdout", "stderr")[leader_reader_index]
                finished = log_drain_finished[label]
                # Natural completion requires EOF and an ended thread: a read
                # failure also ends drain without releasing inherited writers.
                # A completion timestamp later than this reader's deadline
                # cannot turn an expired join into success.
                if (log_eof[label] and not readers[leader_reader_index].is_alive() and finished is not None
                        and finished <= leader_reader_deadline):
                    leader_reader_index += 1
                    if leader_reader_index < len(readers):
                        leader_reader_deadline = min(leader_drain_until, now + 2)
                    continue
                if now >= leader_reader_deadline:
                    leader_reader_expired = True
                break
            if leader_reader_index == len(readers):
                break
        elif not any(reader.is_alive() for reader in readers):
            break
        # Cancellation during this existing drain window must not renew it
        # with a fresh eight-second cancellation grace period.
        if cancel_requested and not leader_cancel_signalled and not leader_kill_submitted:
            leader_cancel_signalled = True
            # SIGTERM can close the inherited pipes immediately. Record the
            # interrupted capture before signalling, not only on escalation.
            leader_drain_error = "output drain cancelled after leader exit"
            for label in log_errors:
                if not log_eof[label]:
                    log_errors[label] = log_errors[label] or leader_drain_error
            leader_group_signal, leader_group_signal_number = "submitted", int(signal.SIGTERM)
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                leader_group_signal = "already_absent"
            except Exception as cleanup:
                leader_group_signal = "failed"
                leader_cleanup_errors.append("signal: " + str(cleanup))
        if leader_reader_expired and not leader_kill_submitted:
            leader_kill_submitted = True
            leader_drain_error = leader_drain_error or "output drain deadline exceeded after leader exit"
            expired_label = ("stdout", "stderr")[leader_reader_index]
            log_errors[expired_label] = log_errors[expired_label] or leader_drain_error
            for label in log_errors:
                if not log_eof[label]:
                    log_errors[label] = log_errors[label] or leader_drain_error
            leader_group_signal, leader_group_signal_number = "submitted", int(signal.SIGKILL)
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                leader_group_signal = "already_absent"
            except Exception as cleanup:
                leader_group_signal = "failed"
                leader_cleanup_errors.append("signal: " + str(cleanup))
        if now >= leader_drain_until:
            # A late stderr timeout may leave no join time. Signal while the
            # original leader is still held, then report any undrained reader;
            # never grant another interval or claim cleanup completed.
            break
    elif stopping:
        if stop_deadline is None:
            stop_deadline = now + 8
            try: os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError: pass
        elif now >= stop_deadline and not kill_submitted:
            kill_submitted = True
            try: os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        if exited is not None and (all(log_eof.values()) or now >= stop_deadline):
            break
    time.sleep(.05)
engine_group_stopped, engine_group_error = False, None
if engine_scratch is not None:
    try:
        engine_group_stopped = stop_engine_group_before_reap(child)
    except Exception as exc:
        engine_group_error = type(exc).__name__ + ": " + str(exc)
try:
    # Every loop exit already observed the original leader's exit. Consume its
    # actual status once, without creating another child-wait interval.
    reap_original_child(child, 0)
except Exception as exc:
    # This is after the final reap boundary, unlike observer failures above.
    # A failed final wait grants no further signal or wait authority: ECHILD
    # may mean the original identity is already gone. Never rescue by old PGID.
    cleanup_errors = list(leader_cleanup_errors)
    # An existing leader drain deadline also bounds this error path, including
    # the zero remaining time after expiry; do not grant another two seconds.
    join_deadline = leader_drain_until if leader_drain_until is not None else time.monotonic() + 2
    for label, reader in zip(("stdout", "stderr"), readers):
        try:
            reader.join(timeout=max(0, join_deadline - time.monotonic()))
            if reader.is_alive():
                cleanup_errors.append(label + ": output reader did not stop")
        except Exception as cleanup:
            cleanup_errors.append(label + ": " + str(cleanup))
    if exit_queue is not None:
        try:
            exit_queue.close()
        except Exception as cleanup:
            cleanup_errors.append("observer close: " + str(cleanup))
    terminal = {
        "at_unix_ms": int(time.time() * 1000),
        "exit_code": 125,
        "supervisor_error": "final child wait failed after exit observation: " + type(exc).__name__ + ": " + str(exc),
        "supervisor_cleanup_errors": cleanup_errors,
        "effect_outcome": "unknown",
        "status_authoritative": False,
        "automatic_retry": False,
        "child_spawned": True,
        "child_pid": child.pid,
        "child_reaped": False,
        "child_exit_code": None,
        "output_complete": False,
        "output_durable": False,
        "log_truncated": log_truncated,
        "log_errors": log_errors,
        "log_bytes": log_bytes,
        "log_synced": {"stdout": False, "stderr": False},
        "cancelled": bool(cancel_requested),
        "timed_out": bool(timed_out),
    }
    if leader_drain_error is not None:
        terminal.update({
            "prior_output_drain_error": leader_drain_error,
            "child_group_signal": leader_group_signal,
            "child_group_signal_number": leader_group_signal_number,
        })
    try:
        publish_terminal(terminal)
    except Exception as publication_error:
        raise exc from publication_error
    raise SystemExit(125)
if exit_queue is not None: exit_queue.close()
rc = 124 if timed_out else child.returncode
log_synced = {"stdout": False, "stderr": False}
for label, reader, sink in zip(("stdout", "stderr"), readers, (out, err)):
    remaining = max(0, leader_drain_until - time.monotonic()) if leader_drain_until is not None else 2
    reader.join(timeout=remaining)
    if reader.is_alive():
        log_errors[label] = log_errors[label] or "output drain deadline exceeded"
        if leader_drain_error is not None:
            leader_cleanup_errors.append(label + ": output reader did not stop")
        continue
    try:
        # One barrier per completed stream, never per chunk. A durable exit
        # receipt must not precede the output bytes whose completion it claims.
        sink.flush()
        os.fsync(sink.fileno())
        log_synced[label] = True
    except Exception as exc:
        log_errors[label] = log_errors[label] or "sync: " + str(exc)
output_complete = leader_drain_error is None and all(log_eof.values()) and not any(log_errors.values()) and not any(log_truncated.values())
output_durable = output_complete and all(log_synced.values())
terminal = {
    "at_unix_ms": int(time.time() * 1000),
    "exit_code": int(rc),
    "cancelled": bool(cancel_requested),
    "timed_out": bool(timed_out),
    "log_truncated": log_truncated,
    "log_errors": log_errors,
    "log_bytes": log_bytes,
    "output_complete": output_complete,
    "output_durable": output_durable,
    "log_synced": log_synced,
}
if leader_drain_error is not None:
    # EOF after terminating an inherited writer cannot restore successful
    # capture or establish which external effects that writer performed.
    terminal.update({
        "exit_code": 125,
        "supervisor_error": leader_drain_error,
        "supervisor_cleanup_errors": leader_cleanup_errors,
        "effect_outcome": "unknown",
        "status_authoritative": False,
        "automatic_retry": False,
        "child_spawned": True,
        "child_pid": child.pid,
        "child_group_signal": leader_group_signal,
        "child_group_signal_number": leader_group_signal_number,
        "child_reaped": True,
        "child_exit_code": child.returncode,
    })
if engine_scratch is not None:
    # The actual waitpid above consumed the retained original child only after
    # its complete group was observed stopped. Unknown paths never reach here.
    terminal["scratch_cleanup"] = finish_engine_scratch(engine_group_stopped, True, engine_group_error)
publish_terminal(terminal)
supervisor_rc = 125 if leader_drain_error is not None else rc if output_durable or rc != 0 else 74
raise SystemExit(int(supervisor_rc) if 0 <= int(supervisor_rc) <= 255 else 1)
