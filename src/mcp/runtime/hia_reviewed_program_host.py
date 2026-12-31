# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Hosted, operator-selected reviewed-program entry.

Public HIA tools and the legacy Worker subject remain unchanged. This entry
projects the original process supervisor at explicit resource selection points.
The original process owner retains launch, output, reap and terminal semantics.
It does not claim native Worker-ledger release or whole business Worker support.
"""
from __future__ import annotations
import ast
import base64
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import types

SCHEMA = "hepta.hia.reviewed-program-operator.v1"
NAMESPACE_SCHEMA = "hepta.hia.reviewed-program-namespace.v1"
SELECTION_SCHEMA = "hepta.hia.reviewed-program-selection.v1"
CAPTURE_SCHEMA = "hepta.hia.reviewed-program-entry-capture.v1"
MODE = "complete-pipeline-reviewed-program-connected-fsverity-v1"
ROLE = "hosted-reviewed-program"
NATIVE_SECONDS = 5
LAUNCH_SECONDS = 25
OBSERVE_SECONDS = 15
CLEANUP_SECONDS = 3
PHASE_SECONDS = 600
FIELDS = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
VERITY_SOURCES = (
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
SOURCE_PATHS = VERITY_SOURCES + (
    "src/mcp/runtime/jobs.rs", "src/mcp/runtime/hia_reviewed_program.py",
    "src/mcp/runtime/hia_reviewed_program_host.py",
    "deploy/worker-connected-verity/reviewed_program.py",
)

def require(value, message):
    if not value:
        raise ValueError("E_HIA_REVIEWED_PROGRAM_HOST: " + message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def decode(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def invalid(_):
        raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def guard(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("original reviewed-program phase deadline expired")


def stamp(info):
    return tuple(getattr(info, field) for field in FIELDS)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}


def absolute(value):
    require(type(value) is str and value.startswith("/") and "//" not in value
            and all(part not in ("", ".", "..") for part in value.split("/")[1:]),
            "canonical absolute path required")
    return value


def bounded_pin(value, maximum=16 << 20):
    require(type(value) is dict and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and 0 <= value["bytes"] <= maximum
            and type(value["sha256"]) is str
            and re.fullmatch("[0-9a-f]{64}", value["sha256"]),
            "complete bounded file pin required")
    return value


@contextlib.contextmanager
def capture(path, expected, deadline, *, root_owned=False, private=False):
    """Hold the whole name chain and FD; never follow a symlink or split a link."""
    absolute(str(path)); bounded_pin(expected, 1 << 30)
    descriptors = []
    chain = []
    fd = None
    primary = None
    try:
        directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        descriptors.append(directory)
        parts = str(path).split("/")[1:]
        for part in parts[:-1]:
            guard(deadline)
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            info = os.fstat(child)
            if root_owned:
                require(info.st_uid == 0 and not info.st_mode & 0o022,
                        "root-owned authority has a writable ancestor")
            chain.append((directory, part, child, (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
                                                   info.st_mode)))
            directory = child
            descriptors.append(child)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=directory)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_size == expected["bytes"], "complete regular single-link input required")
        if root_owned:
            require(info.st_uid == 0 and info.st_gid == 0
                    and stat.S_IMODE(info.st_mode) == 0o444, "administrator authority is not immutable")
        if private:
            require(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                    "retained owner input is not private")
        before = stamp(info)
        raw = bytearray()
        while len(raw) < info.st_size:
            guard(deadline)
            chunk = os.pread(fd, min(65536, info.st_size - len(raw)), len(raw))
            require(bool(chunk), "input ended early")
            raw.extend(chunk)
        raw = bytes(raw)
        require(pin(raw) == expected and not os.pread(fd, 1, len(raw)),
                "complete input bytes differ")
        try:
            yield raw
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                guard(deadline)
                require(os.pread(fd, len(raw) + 1, 0) == raw and stamp(os.fstat(fd)) == before
                        and stamp(os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)) == before,
                        "input changed while held")
                for parent, name, child, old in chain:
                    now = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    current = os.fstat(child)
                    require((now.st_dev, now.st_ino, now.st_uid, now.st_gid, now.st_mode) == old
                            == (current.st_dev, current.st_ino, current.st_uid, current.st_gid, current.st_mode),
                            "input ancestor changed")
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note("complete held input closure: " + repr(error))
    except BaseException as error:
        primary = error
        raise
    finally:
        for item in ([fd] if fd is not None else []) + descriptors[::-1]:
            try:
                os.close(item)
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note("input descriptor close: " + repr(error))


def compile_module(raw, name):
    value = types.ModuleType(name)
    value.__file__ = "<reviewed-source:" + name + ">"
    # dataclasses resolve their own declared module during class creation.
    require(name not in sys.modules, "selected module was already loaded")
    sys.modules[name] = value
    try:
        exec(compile(raw, value.__file__, "exec", dont_inherit=True, optimize=0), value.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    return value


def extract(jobs, name):
    values = re.findall(r'const ' + re.escape(name) + r': &str = r#"(.*?)"#;', jobs, re.S)
    require(len(values) == 1, "one original process source is required: " + name)
    ast.parse(values[0])
    return values[0]


def project_start(original, adapter):
    """Exact reversible additions; old launch/capture branches remain byte-identical."""
    changed = adapter.project_hia_connected_verity_start(original)
    fsverity = changed
    pairs = []
    before = '    if req.get("hia_worker_release") is not None:\n        selected_worker = prepare_hia_worker_entry(req, env, stdin_handle)'
    after = '''    if req.get("hia_reviewed_program") is not None:
        selected_worker, program_capture = _hrp_capture(req, env, stdin_handle)
        selected_worker_deadline = selected_worker.deadline
        atomic("reviewed-program-cgroup.json", _hrp_cgroup(
            req, owner_binding, launch_backend, selected_worker_deadline))
        program_capture.update(job_id=req["job_id"], request_digest=req["request_digest"],
            capture_complete_monotonic=time.monotonic())
        atomic("reviewed-program-entry.json", program_capture)
        if cancel_requested:
            raise RuntimeError("original reviewed program was cancelled before exec")
    elif req.get("hia_worker_release") is not None:
        selected_worker = prepare_hia_worker_entry(req, env, stdin_handle)'''
    pairs.append((before, after))
    before = '''        child = prepare_hia_connected_verity_worker(
            selected_worker, req, env, cwd_owner, inherit_workload_cwd,
            _hepta_directory_pins[-1], atomic, lambda: cancel_requested)'''
    after = '''        if req.get("hia_reviewed_program") is not None:
            child = prepare_hia_connected_verity_worker(
                selected_worker, req, env, cwd_owner, inherit_workload_cwd,
                _hepta_directory_pins[-1], atomic, lambda: cancel_requested,
                entry_capture_schema="hepta.hia.reviewed-program-entry-capture.v1")
        else:
            child = prepare_hia_connected_verity_worker(
                selected_worker, req, env, cwd_owner, inherit_workload_cwd,
                _hepta_directory_pins[-1], atomic, lambda: cancel_requested)'''
    pairs.append((before, after))
    for line in (
        'if req.get("hia_worker_release") is not None:\n    runner = HIA_WORKER_ENTRY_SOURCE',
        'if req.get("hia_worker_release") is not None:\n    cmd += ["--property", "RemainAfterExit=yes"',
    ):
        pairs.append((line, line.replace('if req.get("hia_worker_release") is not None:',
            'if req.get("hia_worker_release") is not None or req.get("hia_reviewed_program") is not None:')))
    before = '    if req.get("hia_worker_release") is not None or not req.get("allow_detached_fallback", False):'
    after = '    if req.get("hia_worker_release") is not None or req.get("hia_reviewed_program") is not None or not req.get("allow_detached_fallback", False):'
    pairs.append((before, after))
    for before, after in pairs:
        require(changed.count(before) == 1 and after not in changed,
                "original program selection boundary differs")
        changed = changed.replace(before, after, 1)
    inverse = changed
    for before, after in reversed(pairs):
        require(inverse.count(after) == 1, "program projection inverse is ambiguous")
        inverse = inverse.replace(after, before, 1)
    require(inverse == fsverity, "program projection inverse differs")
    ast.parse(changed)
    return changed, pairs


# This code is embedded by the trusted host alongside a closed, captured operator
# selection. It is not loaded from a public request or mutable environment.
RESOURCE_WRAPPER = r'''
def _hrp_capture(request, environment, stdin_handle):
    _HRP.require(request.get("hia_reviewed_program") == _HRP_FIXED
        and request.get("request_digest") == _HRP_DIGEST
        and request.get("job_id") == _HRP_JOB
        and request.get("args") == [] and request.get("env") == {}
        and request.get("timeout_seconds") == 5
        and request.get("cpu_quota_percent") == 100
        and request.get("memory_max_bytes") == 268435456
        and request.get("nice") == 10
        and stdin_handle == -3 and "stdin_path" not in request
        and "hia_worker_release" not in request
        and "hia_worker_terminal" not in request,
        "frozen operator resource selection or original limits differ")
    bound = {key: request[key] for key in ("executable", "args", "cwd", "env",
        "timeout_seconds", "cpu_quota_percent", "memory_max_bytes", "nice",
        "hia_reviewed_program", "hia_worker_verity_protocol")}
    _HRP.require(_HRP.digest(_HRP.canonical(bound) + b"\n") == _HRP_DIGEST,
                 "complete original program request differs")
    deadline = _hc_time.monotonic() + request["timeout_seconds"]
    descriptor = _HRP_FIXED["descriptor_json"].encode("utf-8")
    value = _HRP.decode(descriptor)
    selection = _hv_selection(request)
    with _HV_IMAGES.selected_image(selection["installation"],
            value["image"]["sha256"], value["image"]["bytes"], deadline) as item:
        _fd, image, _physical, _row, _manifest = item
        _HRP.require(_HRP.pin(image) == value["image"], "installed program differs")
    program = _HRP.Program(value["entry"], value["expected_exit"], image, descriptor,
        tuple(value["source_pair"].items()), _hc_os.getpid(), _hc_threading.get_ident(),
        _HRP._TOKEN)
    resource, receipt = _HRP.prepare_entry(program, installation=selection["installation"],
        runtime_sources=_HV_SOURCE_PINS, images=_HV_IMAGES,
        entry_api=_HRP_ENTRY_API, deadline=deadline)
    return resource, receipt

def _hrp_cgroup(request, owner, backend, deadline):
    _HRP.require(request.get("hia_reviewed_program") == _HRP_FIXED
        and "hia_worker_release" not in request and "hia_worker_terminal" not in request,
        "reviewed program cannot acquire legacy Worker authority")
    # The original observer uses only this digest to bind a physical cgroup.
    # This explicit data adapter supplies no legacy subject, Worker parser or
    # native ledger. It grants no release/delete action.
    observation_request = dict(request)
    observation_request["hia_worker_release"] = {
        "subject_sha256": _HRP_FIXED["subject_sha256"]}
    result = capture_hia_worker_cgroup(observation_request, owner, backend, deadline)
    result["schema"] = "hepta.hia.reviewed-program-cgroup-origin.v1"
    result["legacy_worker_subject_used"] = False
    result["native_worker_ledger_release_authorized"] = False
    return result
'''


def bundle(sources, installation, frozen, parameters, job_id):
    """Build a source-bound original START adapter without global replacement."""
    require(set(sources) == set(SOURCE_PATHS), "complete hosted source set required")
    jobs = sources["src/mcp/runtime/jobs.rs"].decode()
    original = extract(jobs, "START_CODE")
    directory = extract(jobs, "PRIVATE_DIRECTORY_CODE")
    status = extract(jobs, "STATUS_CODE")
    image_raw = sources["src/mcp/runtime/hia_worker_verity_image_v1.py"]
    images = compile_module(image_raw, "_reviewed_program_images_" + job_id)
    connected = sources["src/mcp/runtime/hia_worker_connected_exec_v2.py"]
    execution = sources["src/mcp/runtime/hia_worker_verity_exec_v1.py"]
    adapter = compile_module(connected + b"\n" + execution, "_reviewed_program_adapter_" + job_id)
    require(sha(sources["src/mcp/runtime/hia_worker_entry.py"]) == adapter._HC_ORIGINAL_ENTRY_SHA256,
            "original sealed resource class changed")
    projected, changes = project_start(original, adapter)
    source_pins = {name: pin(sources[name]) for name in VERITY_SOURCES}
    capture_value = images.validate_capture(installation)
    require(capture_value["runtime_sources"] == source_pins,
            "installed administrator Runtime sources differ")
    selection = {"schema": adapter._HV_PROTOCOL, "protocol": 1,
        "source_pins": source_pins, "projected_start_sha256": sha(projected.encode()),
        "original_start_sha256": adapter._HC_ORIGINAL_START_SHA256,
        "installation": installation}
    request_digest = sha(canonical({**parameters, "hia_reviewed_program": frozen,
                                    "hia_worker_verity_protocol": selection}))
    resource = sources["src/mcp/runtime/hia_reviewed_program.py"]
    prefix = ('\nimport types as _hrp_types,sys as _hrp_sys\n'
        '_HRP_IMAGES=_hrp_types.ModuleType("_compiled_reviewed_program_images")\n'
        'exec(compile(' + repr(image_raw) + ',"<compiled-runtime:verity-images>","exec",dont_inherit=True,optimize=0),_HRP_IMAGES.__dict__)\n'
        '_HRP=_hrp_types.ModuleType("_compiled_reviewed_program")\n'
        '_HRP.__file__="<compiled-runtime:reviewed-program>"\n'
        '_hrp_sys.modules[_HRP.__name__]=_HRP\n'
        'exec(compile(' + repr(resource) + ',_HRP.__file__,"exec",dont_inherit=True,optimize=0),_HRP.__dict__)\n'
        '_HRP_ENTRY_API=_hrp_types.SimpleNamespace(_hr_seal=_hr_seal,HiaCapturedWorkerEntry=HiaCapturedWorkerEntry)\n'
        '_HRP_FIXED=' + repr(frozen) + '\n_HRP_DIGEST=' + repr(request_digest)
        + '\n_HRP_JOB=' + repr(job_id) + '\n'
        'bind_hia_connected_verity(_HRP_IMAGES,' + repr(source_pins) + ','
        + repr(sha(projected.encode())) + ')\n' + RESOURCE_WRAPPER)
    entry = sources["src/mcp/runtime/hia_worker_entry.py"].decode() + "\n"
    entry += connected.decode() + "\n" + execution.decode() + prefix
    terminal = sources["src/mcp/runtime/hia_worker_terminal.py"].decode()
    launch = ("REMOTE_DIRECTORY_SOURCE=" + repr(directory)
        + "\nHIA_WORKER_ENTRY_SOURCE=" + repr(entry)
        + "\nHIA_WORKER_TERMINAL_SOURCE=" + repr(terminal)
        + "\n" + directory + "\n" + projected)
    launch = adapter.pack_hia_connected_launch_source(launch)
    ast.parse(launch)
    return {"launch": launch, "status": directory + "\n" + status,
            "selection": selection, "request_digest": request_digest, "changes": changes,
            "original_start": pin(original.encode()), "projected_start": pin(projected.encode())}


def validate_operator(value, resource):
    require(type(value) is dict and set(value) == {
        "schema", "mode", "source_pair", "runtime_binary_sha256", "runtime_root",
        "source_pins", "installation", "namespace", "programs", "python"},
        "closed administrator operator fields required")
    require(value["schema"] == SCHEMA and value["mode"] == MODE,
            "explicit reviewed-program operator mode required")
    require(type(value["source_pair"]) is dict
            and set(value["source_pair"]) == {"runtime", "hepta"},
            "both final sources required")
    for identity in value["source_pair"].values():
        resource.identity(identity)
    require(re.fullmatch("[0-9a-f]{64}", value["runtime_binary_sha256"])
            and value["runtime_binary_sha256"] != "0" * 64,
            "actual producer Runtime binary required")
    absolute(value["runtime_root"])
    require(type(value["source_pins"]) is dict
            and set(value["source_pins"]) == set(SOURCE_PATHS),
            "complete hosted source closure required")
    for row in value["source_pins"].values():
        bounded_pin(row, 1 << 20)
    for name in ("installation", "python"):
        selected = value[name]
        require(type(selected) is dict and set(selected) == {"path", "bytes", "sha256"},
                "complete administrator " + name + " pin required")
        absolute(selected["path"])
        bounded_pin({key: selected[key] for key in ("bytes", "sha256")}, 1 << 30)
    ns = value["namespace"]
    require(type(ns) is dict and set(ns) == {"path", "owner", "uid", "gid"},
            "fixed operator namespace fields required")
    absolute(ns["path"])
    require(type(ns["owner"]) is str and re.fullmatch("[a-zA-Z0-9_-]{1,64}", ns["owner"])
            and type(ns["uid"]) is int and 1000 <= ns["uid"] <= 60000
            and type(ns["gid"]) is int and 1000 <= ns["gid"] <= 60000,
            "explicit unprivileged namespace identity required")
    programs = value["programs"]
    require(type(programs) is dict and set(programs) == {row[0] for row in resource.CASES},
            "exact three reviewed programs required")
    keys = []
    for name, _count, expected in resource.CASES:
        selected = programs[name]
        require(type(selected) is dict and set(selected) == {"key", "descriptor_json"}
                and type(selected["key"]) is str
                and re.fullmatch("[A-Za-z0-9_.-]{1,96}", selected["key"]),
                "fixed operator invocation key required")
        raw = selected["descriptor_json"].encode("utf-8")
        document = resource.decode(raw)
        require(resource.canonical(document) == raw
                and document["source_pair"] == value["source_pair"]
                and document["runtime_binary_sha256"] == value["runtime_binary_sha256"]
                and document["entry"] == name and type(document["expected_exit"]) is int
                and document["expected_exit"] == expected
                and document["profile"] == MODE and document["schema"] == resource.SCHEMA
                and document["execution_authority"] == "separate_root_installed_image_required"
                and document["connected_fsverity_execution_qualified"] is False
                and document["execution_consumer_recovery_qualified"] is False
                and document["whole_business_worker_qualified"] is False,
                "operator did not select the exact admitted finite program")
        bounded_pin(document["image"], 1 << 20)
        require(184 <= document["image"]["bytes"] <= 1 << 20,
                "finite program image extent differs")
        keys.append(selected["key"])
    require(len(set(keys)) == len(keys), "operator invocation keys alias")
    return value


def job_id(owner, key):
    return "hia-program-" + sha(canonical({"owner": owner, "key": key}))


def boot_id():
    raw = Path("/proc/sys/kernel/random/boot_id").read_bytes()
    require(len(raw) == 37 and re.fullmatch(rb"[0-9a-f-]{36}\n", raw),
            "actual kernel boot identity unavailable")
    return raw.decode().strip()


def create_file(directory, name, raw, mode=0o400):
    require("/" not in name and name not in ("", ".", ".."), "single owned filename required")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 mode, dir_fd=directory)
    try:
        position = 0
        while position < len(raw):
            position += os.write(fd, raw[position:])
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory)


def read_private(directory, name, maximum, deadline):
    require("/" not in name and name not in ("", ".", ".."), "single owned filename required")
    guard(deadline)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.geteuid() and not before.st_mode & 0o077
                and 0 <= before.st_size <= maximum, "private original file differs")
        raw = bytearray()
        while len(raw) < before.st_size:
            guard(deadline)
            data = os.pread(fd, min(65536, before.st_size-len(raw)), len(raw))
            require(bool(data), "private original file ended early")
            raw.extend(data)
        require(not os.pread(fd, 1, len(raw))
                and stamp(os.fstat(fd)) == stamp(before)
                == stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)),
                "private original file changed")
        return bytes(raw)
    finally:
        os.close(fd)


@contextlib.contextmanager
def namespace(path, *, create, deadline):
    """A fixed task namespace; recovery never creates a directory or lock."""
    absolute(path)
    descriptors = []
    try:
        parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        descriptors.append(parent)
        parts = path.split("/")[1:]
        for index, name in enumerate(parts):
            guard(deadline)
            if create and index == len(parts)-1:
                try:
                    os.mkdir(name, 0o700, dir_fd=parent)
                    os.fsync(parent)
                except FileExistsError:
                    pass
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent)
            descriptors.append(fd)
            parent = fd
        info = os.fstat(parent)
        require(info.st_uid == os.geteuid() and info.st_gid == os.getegid()
                and stat.S_IMODE(info.st_mode) == 0o700, "private namespace owner/mode differs")
        lock_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        if create:
            lock_flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        lock = os.open("owner.lock", lock_flags, 0o600, dir_fd=parent)
        descriptors.append(lock)
        held = os.fstat(lock)
        require(stat.S_ISREG(held.st_mode) and held.st_nlink == 1
                and held.st_uid == os.geteuid() and stat.S_IMODE(held.st_mode) == 0o600,
                "original namespace lock differs")
        fcntl.flock(lock, (fcntl.LOCK_EX if create else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        primary = None
        try:
            yield parent
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                current = os.stat(path, follow_symlinks=False)
                require((current.st_dev, current.st_ino, current.st_uid, current.st_gid, current.st_mode)
                        == (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode),
                        "owned namespace pathname changed")
            except BaseException as error:
                if primary is None:
                    raise
                primary.add_note("owned namespace closure: " + repr(error))
    finally:
        for fd in descriptors[::-1]:
            os.close(fd)


def source_snapshot(sources):
    return {name: {"pin": pin(raw), "base64": base64.b64encode(raw).decode("ascii")}
            for name, raw in sorted(sources.items())}


def restore_sources(value, expected):
    require(type(value) is dict and set(value) == set(SOURCE_PATHS),
            "complete frozen source set required")
    restored = {}
    for name in SOURCE_PATHS:
        row = value[name]
        require(type(row) is dict and set(row) == {"pin", "base64"}
                and row["pin"] == expected[name], "frozen source pin differs")
        raw = base64.b64decode(row["base64"], validate=True)
        require(pin(raw) == row["pin"], "complete frozen source bytes differ")
        restored[name] = raw
    return restored


def process_identity(pid):
    raw = Path("/proc", str(pid), "stat").read_bytes()
    tail = raw.rsplit(b") ", 1)[1].split()
    return {"pid": pid, "parent": int(tail[1]), "group": int(tail[2]),
            "start_ticks": tail[19].decode(), "boot_id": boot_id()}


def command(argv, stdin, deadline, limit, *, cwd):
    """Bounded direct owner; no numeric PID is signalled after reap."""
    guard(deadline)
    remaining = min(limit, deadline-time.monotonic())
    require(remaining > 0, "original command window unavailable")
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True, cwd=cwd, env=os.environ.copy())
    original = None
    primary = None
    stdout = stderr = b""
    receipt = {"argv": argv, "limit_seconds": limit, "signals": [], "errors": []}
    try:
        original = process_identity(child.pid)
        require(original["parent"] == os.getpid() and original["group"] == child.pid,
                "direct command identity differs")
        receipt["original"] = original
        stdout, stderr = child.communicate(stdin, timeout=remaining)
    except BaseException as error:
        primary = error
        receipt["errors"].append({"type": type(error).__name__, "message": str(error)})
    finally:
        if child.returncode is None:
            try:
                observed = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                require(observed is None or observed.si_pid == child.pid,
                        "original child was not retained")
                require(original is not None and process_identity(child.pid) == original,
                        "original command identity was not retained")
                os.killpg(child.pid, signal.SIGKILL)
                receipt["signals"].append("SIGKILL_ORIGINAL_UNREAPED_GROUP")
                stdout, stderr = child.communicate(timeout=CLEANUP_SECONDS)
            except BaseException as error:
                receipt["errors"].append({"scope": "cleanup", "error": repr(error)})
        try:
            os.waitpid(child.pid, os.WNOHANG)
            receipt["errors"].append({"scope": "reap", "error": "child is not ECHILD"})
        except ChildProcessError:
            receipt["observed_echild"] = True
        receipt.update(returncode=child.returncode, stdout=pin(stdout), stderr=pin(stderr))
    if primary is not None or receipt["errors"]:
        error = RuntimeError("original command failed or is unconfirmed")
        error.receipt, error.stdout, error.stderr = receipt, stdout, stderr
        raise error from primary
    guard(deadline)
    return receipt, stdout, stderr


def parameters(config):
    return {"executable": config["python"]["path"], "args": [],
        "cwd": config["namespace"]["path"], "env": {},
        "timeout_seconds": NATIVE_SECONDS, "cpu_quota_percent": 100,
        "memory_max_bytes": 268435456, "nice": 10}


def frozen_selection(config, program, operator_sha256):
    raw = config["programs"][program]["descriptor_json"]
    return {"schema": SELECTION_SCHEMA, "profile": MODE,
            "subject_sha256": sha(raw.encode()), "descriptor_json": raw,
            "operator_sha256": operator_sha256,
            "owner": config["namespace"]["owner"],
            "key": config["programs"][program]["key"]}


def initial_namespace(directory, config_raw, config, sources, deadline):
    names = set(os.listdir(directory))
    if names == {"owner.lock"}:
        snapshot = canonical(source_snapshot(sources))
        create_file(directory, "operator.json", config_raw)
        create_file(directory, "sources.json", snapshot)
        record = {"schema": NAMESPACE_SCHEMA, "owner": config["namespace"]["owner"],
            "uid": os.geteuid(), "gid": os.getegid(), "boot_id": boot_id(),
            "operator": pin(config_raw), "sources": pin(snapshot),
            "source_pair": config["source_pair"]}
        create_file(directory, "namespace.json", canonical(record))
    else:
        record = decode(read_private(directory, "namespace.json", 16384, deadline))
        require(record["schema"] == NAMESPACE_SCHEMA
                and record["owner"] == config["namespace"]["owner"]
                and record["uid"] == os.geteuid() and record["gid"] == os.getegid()
                and record["boot_id"] == boot_id() and record["operator"] == pin(config_raw)
                and record["source_pair"] == config["source_pair"],
                "existing namespace belongs to another scope or boot")
        require(read_private(directory, "operator.json", 1 << 20, deadline) == config_raw
                and read_private(directory, "sources.json", 4 << 20, deadline)
                    == canonical(source_snapshot(sources)),
                "existing frozen authority or sources differ")
    return record


def observe_original(config, intent, sources, deadline):
    """Original STATUS only; no START call and no current manifest/image access."""
    job = Path(intent["request"]["job_dir"])
    if not job.exists():
        return {"state": "effect_unknown", "status_authoritative": False,
            "automatic_retry": False, "process_launch_authorized": False,
            "job_id": intent["job_id"], "reason": "original intent has no confirmed job metadata"}
    directory = extract(sources["src/mcp/runtime/jobs.rs"].decode(), "PRIVATE_DIRECTORY_CODE")
    status_source = extract(sources["src/mcp/runtime/jobs.rs"].decode(), "STATUS_CODE")
    query = {key: intent["request"][key] for key in ("job_id", "job_dir", "unit")}
    query["wait_seconds"] = min(OBSERVE_SECONDS, max(0, deadline-time.monotonic()-3))
    receipt, stdout, stderr = command(
        [config["python"]["path"], "-I", "-S", "-B", "-c", directory+"\n"+status_source],
        canonical(query), deadline, OBSERVE_SECONDS, cwd=config["namespace"]["path"])
    require(receipt["returncode"] == 0 and stderr == b"", "original STATUS failed")
    result = decode(stdout)
    require(type(result) is dict and result.get("job_id") == intent["job_id"],
            "original STATUS returned another job")
    result["observation_command"] = receipt
    result["process_launch_authorized"] = False
    result["native_worker_ledger_release_authorized"] = False
    return result


def recover(namespace_path, owner, key, operator_sha256, resource, deadline):
    """Read only the frozen original owner and sources; never reconstruct a launch."""
    with namespace(namespace_path, create=False, deadline=deadline) as directory:
        record = decode(read_private(directory, "namespace.json", 16384, deadline))
        require(record["schema"] == NAMESPACE_SCHEMA and record["owner"] == owner
                and record["uid"] == os.geteuid() and record["gid"] == os.getegid()
                and record["boot_id"] == boot_id()
                and record["operator"]["sha256"] == operator_sha256,
                "recovery scope, owner or boot differs")
        raw = read_private(directory, "operator.json", 1 << 20, deadline)
        require(pin(raw) == record["operator"], "frozen operator bytes differ")
        config = validate_operator(decode(raw), resource)
        require(config["namespace"]["path"] == namespace_path
                and config["namespace"]["owner"] == owner,
                "frozen operator namespace differs")
        source_raw = read_private(directory, "sources.json", 4 << 20, deadline)
        require(pin(source_raw) == record["sources"], "frozen source archive differs")
        sources = restore_sources(decode(source_raw), config["source_pins"])
        identifier = job_id(owner, key)
        intent_raw = read_private(directory, "intent-"+identifier+".json", 1 << 20, deadline)
        intent = decode(intent_raw)
        validate_intent(intent, config, key, operator_sha256)
        with capture(config["python"]["path"],
                     {k:config["python"][k] for k in ("bytes", "sha256")}, deadline):
            result = observe_original(config, intent, sources, deadline)
        require(read_private(directory, "intent-"+identifier+".json", 1 << 20, deadline) == intent_raw
                and read_private(directory, "operator.json", 1 << 20, deadline) == raw
                and read_private(directory, "sources.json", 4 << 20, deadline) == source_raw,
                "recovery mutated retained original inputs")
        return result


def validate_intent(intent, config, key, operator_sha256):
    require(type(intent) is dict and set(intent) ==
            {"schema", "job_id", "key", "owner", "operator_sha256", "program",
             "request", "request_digest", "source_pair"},
            "closed original intent required")
    require(intent["schema"] == "hepta.hia.reviewed-program-intent.v1"
            and intent["owner"] == config["namespace"]["owner"]
            and intent["key"] == key and intent["operator_sha256"] == operator_sha256
            and intent["source_pair"] == config["source_pair"]
            and intent["job_id"] == job_id(intent["owner"], key),
            "original intent binding differs")
    name = intent["program"]
    require(name in config["programs"] and config["programs"][name]["key"] == key,
            "original program or invocation key differs")
    request = intent["request"]
    selected = frozen_selection(config, name, operator_sha256)
    require(request["hia_reviewed_program"] == selected
            and request["job_id"] == intent["job_id"]
            and request["job_dir"] == config["namespace"]["path"]+"/jobs/"+intent["job_id"]
            and request["unit"] == "hepta-runtime-job-"+intent["job_id"]
            and request["request_digest"] == intent["request_digest"]
            == request["request_fingerprint"]
            and all(request[k] == v for k,v in parameters(config).items()),
            "original exact process request differs")
    bound = {**parameters(config), "hia_reviewed_program": selected,
             "hia_worker_verity_protocol": request["hia_worker_verity_protocol"]}
    require(sha(canonical(bound)) == intent["request_digest"],
            "complete original request digest differs")


def start(config_path, config_pin, program, resource, deadline):
    """One operator-authorized key. A persisted intent never launches again."""
    with contextlib.ExitStack() as held:
        raw = held.enter_context(capture(config_path, config_pin, deadline, root_owned=True))
        config = validate_operator(decode(raw), resource)
        require(config["namespace"]["uid"] == os.getuid() == os.geteuid()
                and config["namespace"]["gid"] == os.getgid() == os.getegid()
                and program in config["programs"], "operator account or program differs")
        key = config["programs"][program]["key"]
        identifier = job_id(config["namespace"]["owner"], key)
        sources = {name: held.enter_context(capture(
            config["runtime_root"]+"/"+name, expected, deadline))
            for name, expected in config["source_pins"].items()}
        held.enter_context(capture(config["python"]["path"],
            {k:config["python"][k] for k in ("bytes","sha256")}, deadline))
        with namespace(config["namespace"]["path"], create=True, deadline=deadline) as directory:
            initial_namespace(directory, raw, config, sources, deadline)
            intent_name = "intent-"+identifier+".json"
            if intent_name in os.listdir(directory):
                intent = decode(read_private(directory, intent_name, 1 << 20, deadline))
                validate_intent(intent, config, key, sha(raw))
                return observe_original(config, intent, sources, deadline)
            images = compile_module(sources["src/mcp/runtime/hia_worker_verity_image_v1.py"],
                                    "_reviewed_program_initial_images_"+identifier)
            installation = images.capture_installation(config["installation"]["path"],
                config["installation"]["sha256"], deadline)
            require(installation["bytes"] == config["installation"]["bytes"],
                    "administrator manifest extent differs")
            frozen = frozen_selection(config, program, sha(raw))
            prepared = bundle(sources, installation, frozen, parameters(config), identifier)
            request = {**parameters(config),
                "job_id":identifier, "job_dir":config["namespace"]["path"]+"/jobs/"+identifier,
                "unit":"hepta-runtime-job-"+identifier,
                "request_digest":prepared["request_digest"],
                "request_fingerprint":prepared["request_digest"],
                "platform":"linux", "execution_mode":"operator",
                "allowed_cwd_prefixes":[config["namespace"]["path"]],
                "allow_job_network":True, "allow_detached_fallback":False,
                "hia_reviewed_program":frozen,
                "hia_worker_verity_protocol":prepared["selection"]}
            intent = {"schema":"hepta.hia.reviewed-program-intent.v1", "job_id":identifier,
                "key":key, "owner":config["namespace"]["owner"], "operator_sha256":sha(raw),
                "program":program, "request":request,
                "request_digest":prepared["request_digest"], "source_pair":config["source_pair"]}
            validate_intent(intent,config,key,sha(raw))
            create_file(directory, intent_name, canonical(intent))
            # This durable intent is the irreversible launch reservation. Unknown
            # START acknowledgement is observed later, never submitted again.
            try:
                receipt, stdout, stderr = command(
                    [config["python"]["path"], "-I", "-S", "-B", "-c", prepared["launch"]],
                    canonical(request), deadline, LAUNCH_SECONDS, cwd=config["namespace"]["path"])
            except BaseException as error:
                if hasattr(error,"receipt"):
                    create_file(directory, "launch-"+identifier+".json", canonical(error.receipt))
                    create_file(directory, "launch-"+identifier+".stdout", error.stdout)
                    create_file(directory, "launch-"+identifier+".stderr", error.stderr)
                raise
            create_file(directory, "launch-"+identifier+".json", canonical(receipt))
            create_file(directory, "launch-"+identifier+".stdout", stdout)
            create_file(directory, "launch-"+identifier+".stderr", stderr)
            require(receipt["returncode"] == 0 and stderr == b"",
                    "original START did not acknowledge; original intent remains")
            acknowledged = decode(stdout)
            require(acknowledged.get("ok") is True and acknowledged.get("backend") == "systemd"
                    and acknowledged.get("unit") == request["unit"],
                    "original START acknowledged another backend or unit")
            return observe_original(config, intent, sources, deadline)
