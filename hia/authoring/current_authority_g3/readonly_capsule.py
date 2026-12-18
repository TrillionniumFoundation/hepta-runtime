"""Explicitly sealed data for the unchanged read-only semantic validators.

The collector must first perform live source/compiler/producer admission.
This module only copies and checks actual data. It never compiles, maps,
executes, imports a captured program, or substitutes a PASS label for a
semantic reader. SOURCE's digest is supplied independently of CAPTURE.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import threading

SOURCE, ARTIFACTS, ORIGINS, CAPTURE = (
    "SOURCE.json", "ARTIFACTS.json", "PHYSICAL_ORIGINS.json", "CAPTURE.json")
RESERVED = frozenset((SOURCE, ARTIFACTS, ORIGINS, CAPTURE))
SCHEMA = "hepta.runtime.current-g3-authority-capsule.v1"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode()


def unique(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate capsule JSON key")
        result[key] = value
    return result


def document(raw):
    return json.loads(raw, object_pairs_hook=unique)


def relative(name):
    require(type(name) is str and name and "\\" not in name and "\0" not in name,
            "capsule file name must be a canonical relative path")
    path = PurePosixPath(name)
    require(path.parts and not path.is_absolute() and path.as_posix() == name
            and all(part not in (".", "..", "") for part in path.parts),
            "capsule path escaped its captured root")
    return name


def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)


def regular(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "aliased capsule source path")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and not stat.S_IMODE(before.st_mode) & 0o7000,
                "single-link regular capsule file required")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
        stamp = identity(before)
        require(len(raw) == before.st_size and stamp == identity(os.fstat(fd))
                == identity(os.lstat(path)), "capsule file changed while reading")
        return raw, stamp
    finally:
        os.close(fd)


def file_row(raw, stamp):
    return {**pin(raw), "mode": stat.S_IMODE(stamp[2])}


def membership(root):
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root and root.is_dir(),
            "canonical capsule root required")
    files = []
    for path in sorted(root.rglob("*")):
        require(path.resolve(strict=True) == path, "capsule member is aliased")
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        require(stat.S_ISREG(mode), "capsule contains a special file")
        files.append(relative(path.relative_to(root).as_posix()))
    return tuple(sorted(files))


def publish(path, raw, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    require(path.parent.resolve(strict=True) == path.parent,
            "capsule destination parent is aliased")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            require(count > 0, "capsule file write did not progress")
            view = view[count:]
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    actual, stamp = regular(path)
    require(actual == raw and stat.S_IMODE(stamp[2]) == mode,
            "complete capsule publication readback differs")
    return stamp


class Collector:
    """One fresh copy domain, with live original identities retained to finish."""

    def __init__(self, root):
        self.thread = threading.get_ident()
        self.closed = False
        self.root = Path(root).absolute()
        require(self.root.parent.resolve(strict=True) == self.root.parent,
                "canonical capsule destination parent required")
        self.root.mkdir(mode=0o700, exist_ok=False)
        self.files, self.origins, self.copy_stamps, self.source_paths = {}, {}, {}, {}
        self.seal_raw = None
        self.capsule = None

    def check(self):
        require(not self.closed and threading.get_ident() == self.thread,
                "capsule collector is closed or belongs to another thread")

    def add(self, source, name):
        self.check()
        require(self.seal_raw is None, "sealed capsule cannot accept new artifacts")
        name = relative(name)
        require(name not in RESERVED, "reserved capsule metadata is not an artifact")
        source = Path(source).absolute()
        require(not source.is_relative_to(self.root), "capsule cannot cite itself as origin")
        raw, stamp = regular(source)
        row = file_row(raw, stamp)
        source_key = str(source)
        origin = {"path": source_key, "identity": list(stamp), **row}
        require(source_key not in self.origins or self.origins[source_key] == origin,
                "physical origin changed between copy requests")
        target = self.root / name
        if name in self.files:
            actual, target_stamp = regular(target)
            require(self.files[name] == row and actual == raw
                    and target_stamp == self.copy_stamps[name],
                    "colliding destinations differ from admitted bytes")
        else:
            target_stamp = publish(target, raw, row["mode"])
            self.files[name], self.copy_stamps[name] = row, target_stamp
        require(target_stamp[:2] != stamp[:2], "capsule copy shares its origin inode")
        self.origins[source_key] = origin
        self.source_paths.setdefault(name, set()).add(source_key)
        return row

    def recheck(self):
        self.check()
        for name, expected in self.origins.items():
            raw, stamp = regular(name)
            require(list(stamp) == expected["identity"]
                    and file_row(raw, stamp) == {key: expected[key] for key in ("bytes", "sha256", "mode")},
                    "live physical origin changed after complete capture")
        for name, expected in self.files.items():
            raw, stamp = regular(self.root / name)
            require(file_row(raw, stamp) == expected and stamp == self.copy_stamps[name],
                    "admitted capsule copy changed after publication")
        if self.seal_raw is not None:
            require(self.capsule is not None, "capsule seal was not completed")
            self.capsule.recheck()

    def finish(self):
        self.check()
        try:
            self.recheck()
        finally:
            self.closed = True

    def seal(self, metadata):
        self.check()
        require(self.seal_raw is None and type(metadata) is dict,
                "one explicit capsule source seal required")
        self.recheck()
        require(membership(self.root) == tuple(sorted(self.files)),
                "unclaimed file in the copy domain")
        artifacts = encode({"schema": SCHEMA + ".artifacts", "files": self.files})
        origins = encode({"schema": SCHEMA + ".physical-origins", "files": self.origins,
                          "copies": {name: sorted(paths) for name, paths in self.source_paths.items()},
                          "original_physical_identities_claimed_for_copies": False})
        self.seal_raw = encode({"schema": SCHEMA + ".source", "artifact_inventory": pin(artifacts),
                                "physical_origins": pin(origins), "metadata": metadata,
                                "live_admission_must_be_performed_by_collector": True,
                                "offline_capsule_does_not_grant_execution": True})
        for name, raw in ((ARTIFACTS, artifacts), (ORIGINS, origins), (SOURCE, self.seal_raw)):
            publish(self.root / name, raw, 0o600)
        rows = {}
        for name in membership(self.root):
            raw, stamp = regular(self.root / name)
            rows[name] = file_row(raw, stamp)
        container = encode({"schema": SCHEMA, "source_contract_sha256": pin(self.seal_raw)["sha256"],
                            "files": rows})
        publish(self.root / CAPTURE, container, 0o600)
        self.capsule = Capsule(self.root, pin(self.seal_raw)["sha256"])
        self.recheck()
        return {"source": pin(self.seal_raw), "capture": pin(container),
                "artifacts": len(self.files), "physical_origins": len(self.origins),
                "native_or_rust_executions": 0}


class Capsule:
    """Data-only reader under the guard; no original path is opened here."""

    def __init__(self, root, source_sha256):
        require(type(source_sha256) is str and len(source_sha256) == 64
                and all(c in "0123456789abcdef" for c in source_sha256),
                "independently captured complete SOURCE digest required")
        self.root = Path(root).absolute()
        self.thread = threading.get_ident()
        self.files, self.stamps = {}, {}
        self.names = membership(self.root)
        require(RESERVED <= set(self.names), "complete explicit capsule metadata required")
        source_raw = self.read(SOURCE)
        require(pin(source_raw)["sha256"] == source_sha256, "fixed external SOURCE seal differs")
        self.source = document(source_raw)
        require(self.source["schema"] == SCHEMA + ".source"
                and self.source["live_admission_must_be_performed_by_collector"] is True
                and self.source["offline_capsule_does_not_grant_execution"] is True,
                "explicit offline source scope differs")
        artifacts_raw, origins_raw = self.read(ARTIFACTS), self.read(ORIGINS)
        require(pin(artifacts_raw) == self.source["artifact_inventory"]
                and pin(origins_raw) == self.source["physical_origins"],
                "inner producer or physical-origin inventory changed")
        artifacts, origins = document(artifacts_raw), document(origins_raw)
        require(artifacts["schema"] == SCHEMA + ".artifacts"
                and origins["schema"] == SCHEMA + ".physical-origins"
                and origins["original_physical_identities_claimed_for_copies"] is False,
                "explicit copied-artifact provenance scope differs")
        self.artifacts, self.origins = artifacts["files"], origins["files"]
        require(type(self.artifacts) is dict and type(self.origins) is dict
                and set(self.names) == set(self.artifacts) | RESERVED,
                "complete copied artifact domain differs")
        copies = origins["copies"]
        require(type(copies) is dict and set(copies) == set(self.artifacts),
                "complete artifact-to-origin mapping differs")
        used = set()
        for name, paths in copies.items():
            require(type(paths) is list and paths and all(type(p) is str for p in paths)
                    and paths == sorted(set(paths)), "canonical origin alias list required")
            for path in paths:
                require(path in self.origins and PurePosixPath(path).is_absolute()
                        and PurePosixPath(path).as_posix() == path
                        and ".." not in PurePosixPath(path).parts, "invalid captured original path")
                origin = self.origins[path]
                stamp = origin["identity"]
                require(origin["path"] == path and type(stamp) is list and len(stamp) == 9
                        and all(type(n) is int and n >= 0 for n in stamp)
                        and stat.S_ISREG(stamp[2]) and stamp[3] == 1
                        and not stat.S_IMODE(stamp[2]) & 0o7000
                        and stat.S_IMODE(stamp[2]) == origin["mode"] and stamp[6] == origin["bytes"]
                        and {key: origin[key] for key in ("bytes", "sha256", "mode")} == self.artifacts[name],
                        "copy differs from its captured original")
                used.add(path)
        require(used == set(self.origins), "unclaimed physical origin")
        for name, expected in self.artifacts.items():
            require(name not in RESERVED, "artifact inventory contains reserved metadata")
            raw = self.read(name)
            require(file_row(raw, self.stamps[name]) == expected,
                    "inner complete producer/source/raw bytes differ: " + name)
        container = document(self.read(CAPTURE))
        require(container["schema"] == SCHEMA and container["source_contract_sha256"] == source_sha256
                and container["files"] == {name: self.files[name] for name in self.names if name != CAPTURE},
                "outer complete capture container differs")
        self.recheck()

    def read(self, name):
        require(threading.get_ident() == self.thread, "capsule reader belongs to another thread")
        name = relative(name)
        require(name in self.names, "file is outside the capsule")
        raw, stamp = regular(self.root / name)
        row = file_row(raw, stamp)
        require(name not in self.files or (self.files[name] == row and self.stamps[name] == stamp),
                "captured capsule bytes or physical identity changed")
        self.files[name], self.stamps[name] = row, stamp
        return raw

    def recheck(self):
        require(threading.get_ident() == self.thread, "capsule reader belongs to another thread")
        require(membership(self.root) == self.names, "capsule directory membership changed")
        for name in self.names:
            self.read(name)


class _SemanticView:
    """Read actual copied data between a fixed seal and complete final admission.

    This object grants no execution authority. A trusted, already captured
    semantic callback must perform the original data relationships. Fixed
    metadata is checked before that callback; every artifact and every byte
    actually read is checked again before a successful return.
    """

    def __init__(self, root, source_sha256):
        require(type(source_sha256) is str and len(source_sha256) == 64
                and all(c in "0123456789abcdef" for c in source_sha256),
                "independently captured complete SOURCE digest required")
        self.root = Path(root).absolute()
        self.thread = threading.get_ident()
        self.active, self.semantic = True, False
        self.files, self.stamps, self.raw, self.semantic_reads = {}, {}, {}, {}
        self.names = membership(self.root)
        require(RESERVED <= set(self.names), "complete explicit capsule metadata required")
        source_raw = self.read(SOURCE)
        require(pin(source_raw)["sha256"] == source_sha256, "fixed external SOURCE seal differs")
        self.source = document(source_raw)
        require(self.source["schema"] == SCHEMA + ".source"
                and self.source["live_admission_must_be_performed_by_collector"] is True
                and self.source["offline_capsule_does_not_grant_execution"] is True,
                "explicit offline source scope differs")
        artifacts_raw, origins_raw = self.read(ARTIFACTS), self.read(ORIGINS)
        require(pin(artifacts_raw) == self.source["artifact_inventory"]
                and pin(origins_raw) == self.source["physical_origins"],
                "inner producer or physical-origin inventory changed")
        artifacts, origins = document(artifacts_raw), document(origins_raw)
        require(artifacts["schema"] == SCHEMA + ".artifacts"
                and origins["schema"] == SCHEMA + ".physical-origins"
                and origins["original_physical_identities_claimed_for_copies"] is False,
                "explicit copied-artifact provenance scope differs")
        self.artifacts, self.origins = artifacts["files"], origins["files"]
        require(type(self.artifacts) is dict and type(self.origins) is dict
                and set(self.names) == set(self.artifacts) | RESERVED,
                "complete copied artifact domain differs")
        container = document(self.read(CAPTURE))
        require(container["schema"] == SCHEMA
                and container["source_contract_sha256"] == source_sha256,
                "outer capture source selection differs")
        self.semantic = True

    def check(self):
        require(self.active and threading.get_ident() == self.thread,
                "semantic capsule is closed or belongs to another thread")

    def read(self, name):
        self.check()
        name = relative(name)
        require(name in self.names, "file is outside the capsule")
        raw, stamp = regular(self.root / name)
        row = file_row(raw, stamp)
        require(name not in self.files or (self.files[name] == row
                and self.stamps[name] == stamp and self.raw[name] == raw),
                "semantic capsule bytes or physical identity changed")
        self.files[name], self.stamps[name], self.raw[name] = row, stamp, raw
        if self.semantic:
            self.semantic_reads[name] = self.semantic_reads.get(name, 0) + 1
        return raw

    def read_path(self, path):
        self.check()
        path = Path(path).absolute()
        require(path.is_relative_to(self.root), "semantic read escaped the capsule")
        return self.read(path.relative_to(self.root).as_posix())

    def finish(self, complete):
        self.check()
        require(type(complete) is Capsule and complete.root == self.root
                and complete.names == self.names, "complete final capsule differs")
        for name, raw in self.raw.items():
            require(complete.read(name) == raw and complete.stamps[name] == self.stamps[name],
                    "semantic inputs changed before complete final admission")
        complete.recheck()

    def observation(self):
        return {"actual_semantic_reads": dict(self.semantic_reads),
                "actual_semantic_artifact_reads": sum(count for name, count
                    in self.semantic_reads.items() if name not in RESERVED),
                "retained_actual_read_bytes": sum(len(raw) for raw in self.raw.values())}


def read_semantics(root, source_sha256, action, *, observation):
    """Run a captured pure reader and return only after complete byte admission.

    The original reader exception is propagated unchanged. A refusal records
    which layer actually refused, rather than treating a seal failure as a
    demonstration that the original semantic invariant was reached.
    """
    require(type(observation) is dict and not observation and callable(action),
            "fresh semantic observation and a captured reader callback required")
    view, layer = None, "fixed-metadata"
    observation.update(status="INCOMPLETE", execution_authority_granted=False,
                       callback_semantics_qualified_by_this_helper=False)
    try:
        view = _SemanticView(root, source_sha256)
        observation["fixed_metadata_admitted"] = True
        layer = "semantic-reader"
        result = action(view)
        require(any(name not in RESERVED for name in view.semantic_reads),
                "semantic reader did not read an actual artifact")
        observation["semantic_callback_completed"] = True
        layer = "complete-capsule"
        complete = Capsule(root, source_sha256)
        layer = "semantic-input-readback"
        view.finish(complete)
        observation.update(status="PASS", complete_capsule_admitted=True,
                           complete_actual_semantic_inputs_rechecked=True,
                           **view.observation())
        return result
    except BaseException as exception:
        observation.update(status="REFUSED", refusal_layer=layer,
                           exception_type=type(exception).__name__)
        if view is not None:
            observation.update(view.observation())
        raise
    finally:
        if view is not None:
            view.active = False
