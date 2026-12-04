"""Restore the exact R8 cancelled collector inputs for a separate phase diagnosis.

Copyright (c) 2026 Muvon Un Limited.
No original result, input, limit, source or success predicate is changed.
This restoration is not an execution of the original fifteen-minute job.
"""
from __future__ import annotations
import argparse
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import sys
import tarfile
import time
import types
import zipfile

REPO = "TrillionniumFoundation/hepta-runtime"
HEAD = "855cae987c8d8938091a353a11d08e9dd827341f"
TREE = "f38a82328d85382104360463582097eb79b38e3a"
RUN = 47250918343
JOB = 144768560732
SECONDS = 1200
LIMIT = 16 << 30
CHUNK = 1 << 20
INVENTORY = {"bytes": 9848809, "sha256": "9859cc43f9b38740170194c527e10403f27b2419c92f4249a77d35bf68829b9f"}
INVENTORY_RAW = {"bytes": 54429445, "sha256": "c5f957bcb5d23016e619bb7d184d32b14fae031bf6d62f8113465aa00696e4b4"}
DECODED = {"bytes": 7676624896, "sha256": "6bdcf57336b8de0d94768217e5f92f63fe25304580c914b21e25308221c0f54a"}
PAYLOAD = {"bytes": 768578721, "sha256": "c92830e2fc3160c6d482e4e0b20ab41e2832a52b21332cff04661d5fcf1fd46b"}
RECEIPT = {"bytes": 19277, "sha256": "a5f65d4d6545fa854a5569cad733725877d9ea8ba1c5f0aed2c9edbd320503c1"}
ARTIFACTS = (
    {'role': 'source', 'id': 15791366845, 'run': 47239181793, 'head': '6f91f697f1025281f428267b1a871d46bc71fdec', 'bytes': 136917420, 'sha256': 'ededbd4e9fa079394c41486756d39940267e0e57f9a7bcff788d09a154e2f7c4', 'name': 'hia-native-prepared-source-6f91f697f1025281f428267b1a871d46bc71fdec-47239181793-1'},
    {'role': 'toolchain', 'id': 15791800879, 'run': 47239181793, 'head': '6f91f697f1025281f428267b1a871d46bc71fdec', 'bytes': 4363139, 'sha256': '153f5c93e1392acc6e5ec525aec5d143255ead90be73e829e1ca89110fcaca82', 'name': 'hia-native-toolchain-6f91f697f1025281f428267b1a871d46bc71fdec-47239181793-1'},
    {'role': 'failure', 'id': 15802082770, 'run': 47250918343, 'head': '855cae987c8d8938091a353a11d08e9dd827341f', 'bytes': 640942695, 'sha256': '49b41518e8242e85874f0d7af9e7a32beb0058c528b1d252534ae3c82418dc43', 'name': 'hia-native-diagnostics-6f91f697f1025281f428267b1a871d46bc71fdec-1-native-collect'},
    {'role': 'inventory', 'id': 15803413458, 'run': 47254907093, 'head': 'cf08815e7d0dc4e0e014d0473c887dca2c453cac', 'bytes': 46160150, 'sha256': 'ae887ffec6352bbca2099ac22a0856a9cb0bf70bb37e711b2ae910fd1a4374d6', 'name': 'hia-r8-continuation-collector-complete-readback'},
)
FROZEN = {"read_hia_native_artifact.py": (28599, "92507df915f6da06e689c2f2a9e35ab887fb58ef3f756a49ad047853d15c25ce"),
          "read_hia_filesystem_failure_artifact.py": (51406, "1df3f15e71d7d5289b16ed4c924eb2fdfdcad0f2884d67d6e9bf81f64a079674"),
          "read_r8_continuation_collector.py": (28165, "0731e40cdf3c0ad95aacebdbf14d8dd3a6bbcba94013969600608591e814efbf")}

def require(value, message):
    if not value:
        raise ValueError(message)

def remaining(deadline):
    value = deadline - time.monotonic()
    require(value > 0, "same absolute restoration deadline exhausted")
    return value

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def pairs(items):
    result = {}
    for name, value in items:
        require(name not in result, "duplicate JSON key")
        result[name] = value
    return result

def strict(raw):
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))

def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

@contextlib.contextmanager
def parent_chain(path, anchor=None):
    """Hold every absolute ancestor and verify its named binding on exit."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts and path.name not in ("", ".", ".."), "absolute ordinary leaf required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fds, links = [os.open("/", flags)], []
    current = Path("/")
    try:
        for name in path.parts[1:-1]:
            parent = fds[-1]
            fd = os.open(name, flags, dir_fd=parent)
            info = os.fstat(fd)
            current /= name
            if anchor is not None and current == anchor[0]:
                require((info.st_dev, info.st_ino) == anchor[1], "owned restoration root was replaced")
            links.append((parent, name, fd, (info.st_dev, info.st_ino, info.st_mode, info.st_uid)))
            fds.append(fd)
        yield fds[-1], path.name
        for parent, name, fd, expected in links:
            held, named = os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)
            require((held.st_dev, held.st_ino, held.st_mode, held.st_uid) == expected
                    == (named.st_dev, named.st_ino, named.st_mode, named.st_uid),
                    "held parent directory was replaced or changed")
    finally:
        for fd in reversed(fds):
            os.close(fd)

class HeldFile:
    def __init__(self, stream, chain, parent, leaf, stamp):
        self.stream, self.chain, self.parent, self.leaf, self.stamp = stream, chain, parent, leaf, stamp
        self.finished = False
    def __getattr__(self, name):
        return getattr(self.stream, name)
    def close(self):
        if self.finished:
            return
        self.finished = True
        try:
            require(identity(os.fstat(self.stream.fileno())) == self.stamp
                    == identity(os.stat(self.leaf, dir_fd=self.parent, follow_symlinks=False)),
                    "held file changed before final close")
        finally:
            self.stream.close()
            self.chain.__exit__(None, None, None)
    def __enter__(self):
        return self
    def __exit__(self, *ignored):
        self.close()

def same_file(path, expected):
    chain = parent_chain(path)
    parent, leaf = chain.__enter__()
    stream = None
    try:
        before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.getuid(),
                "single-link owned regular input required")
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        stream = os.fdopen(fd, "rb")
        require(identity(os.fstat(fd)) == identity(before), "input changed before open")
        h, size = hashlib.sha256(), 0
        for chunk in iter(lambda: stream.read(CHUNK), b""):
            size += len(chunk)
            require(size <= expected["bytes"], "input exceeds complete expected bytes")
            h.update(chunk)
        require({"bytes": size, "sha256": h.hexdigest()} == expected, "complete input bytes differ")
        require(identity(os.fstat(fd)) == identity(before)
                == identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                "input identity changed during full read")
        stream.seek(0)
        return HeldFile(stream, chain, parent, leaf, identity(before)), identity(before)
    except BaseException:
        if stream is not None:
            stream.close()
        chain.__exit__(None, None, None)
        raise

def make_directory(path, anchor=None, *, exclusive=False):
    with parent_chain(path, anchor) as (parent, leaf):
        try:
            os.mkdir(leaf, 0o700, dir_fd=parent)
        except FileExistsError:
            require(not exclusive, "restored directory must be create-only")
        fd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            info = os.fstat(fd)
            named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                    and (info.st_dev, info.st_ino, info.st_mode) == (named.st_dev, named.st_ino, named.st_mode),
                    "new ordinary directory binding differs")
            if anchor is not None and Path(path) == anchor[0]:
                require((info.st_dev, info.st_ino) == anchor[1], "owned restoration root changed")
            return (Path(path), (info.st_dev, info.st_ino))
        finally:
            os.close(fd)

def ensure_directory(root, relative, anchor):
    current = root
    if relative in ("", "."):
        return
    for name in PurePosixPath(relative).parts:
        require(name not in ("", ".", ".."), "ordinary relative directory required")
        current /= name
        make_directory(current, anchor)

@contextlib.contextmanager
def new_file(path, anchor, mode=0o600):
    with parent_chain(path, anchor) as (parent, leaf):
        descriptor = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=parent)
        with os.fdopen(descriptor, "wb") as stream:
            initial = os.fstat(stream.fileno())
            require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and initial.st_uid == os.getuid(),
                    "new owned single-link regular file required")
            yield stream
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            held, named = os.fstat(stream.fileno()), os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            require(identity(held) == identity(named) and held.st_ino == initial.st_ino
                    and held.st_dev == initial.st_dev and stat.S_IMODE(held.st_mode) == mode,
                    "new file changed before publication close")

def chmod_directory(path, mode, anchor):
    with parent_chain(path, anchor) as (parent, leaf):
        fd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if Path(path) == anchor[0]:
                require((before.st_dev, before.st_ino) == anchor[1], "root replaced before chmod")
            os.fchmod(fd, mode)
            held, named = os.fstat(fd), os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            require((held.st_dev, held.st_ino) == (before.st_dev, before.st_ino)
                    and identity(held) == identity(named) and stat.S_IMODE(held.st_mode) == mode,
                    "directory replaced during held fchmod")
        finally:
            os.close(fd)


def load_frozen():
    root = Path(__file__).absolute().parent
    raws = {}
    for name, (size, digest) in FROZEN.items():
        stream, _ = same_file(root / name, {"bytes": size, "sha256": digest})
        with stream:
            raws[name] = stream.read()
    def module(name, filename):
        result = types.ModuleType(name)
        result.__file__ = str(root / filename)
        exec(compile(raws[filename], result.__file__, "exec", dont_inherit=True, optimize=0), result.__dict__)
        return result
    fixed = module("same_fd_r8_cancelled_reader", "read_r8_continuation_collector.py")
    core = module("same_fd_frozen_unix_scanner", "read_hia_filesystem_failure_artifact.py")
    reader = module("same_fd_original_zip_reader", "read_hia_native_artifact.py")
    require(reader.ijson.__version__ == reader.PARSER_VERSION == "3.6.0"
            and reader.PARSER_BACKEND == "python"
            and reader.REPORT_LIMIT == 64 << 20 and reader.BUNDLE_LIMIT == 128 << 20
            and reader.ZIP_LOGICAL_LIMIT == LIMIT, "complete original reader/parser domain differs")
    return fixed, core, reader

def durable(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    with parent_chain(path) as (parent, leaf):
        temporary = leaf + ".tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=parent)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, leaf, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    return pin(raw)

def safe_name(name, directory=False):
    require(type(name) is str and "\0" not in name and not name.startswith("/"), "unsafe member name")
    if name.startswith("./"):
        name = name[2:]
    if directory:
        name = name.rstrip("/")
    if name in ("", "."):
        require(directory, "root is not a directory")
        return "."
    require(all(part not in ("", ".", "..") for part in name.split("/")), "noncanonical member")
    return name

def verify_artifact(meta, run, expected):
    require((meta.get("id"), meta.get("size_in_bytes"), meta.get("digest"), meta.get("expired"), meta.get("name"))
            == (expected["id"], expected["bytes"], "sha256:" + expected["sha256"], False, expected["name"]),
            "original artifact full metadata differs")
    bound = meta.get("workflow_run", {})
    require((bound.get("id"), bound.get("head_sha"), bound.get("repository_id"), bound.get("head_repository_id"))
            == (expected["run"], expected["head"], 1400900949, 1400900949), "artifact source identity differs")
    require(run.get("id") == expected["run"] and run.get("head_sha") == expected["head"]
            and run.get("run_attempt") == 1 and run.get("repository", {}).get("full_name") == REPO
            and run.get("status") == "completed"
            and run.get("conclusion") == ("success" if expected["role"] == "inventory" else "cancelled"),
            "run terminal/source identity differs")

class DownloadTarget:
    """Keep the frozen downloader's Path open/chmod interface descriptor-relative."""
    def __init__(self, path, anchor):
        self.path, self.anchor = path, anchor
    def open(self, mode):
        require(mode == "xb", "fixed downloader create-only mode required")
        return new_file(self.path, self.anchor, 0o400)
    def chmod(self, mode):
        require(mode == 0o400, "fixed downloaded artifact mode required")
        with parent_chain(self.path, self.anchor) as (parent, leaf):
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            try:
                before = os.fstat(fd)
                require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.getuid(),
                        "downloaded artifact is not owned ordinary data")
                os.fchmod(fd, mode)
                held = os.fstat(fd)
                require(identity(held) == identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False))
                        and (held.st_dev, held.st_ino) == (before.st_dev, before.st_ino),
                        "downloaded artifact changed during held chmod")
            finally:
                os.close(fd)

def download(reader, expected, directory, deadline, token):
    remaining(deadline)
    meta = reader.api_json("/actions/artifacts/" + str(expected["id"]), token)
    run = reader.api_json("/actions/runs/" + str(expected["run"]), token)
    verify_artifact(meta, run, expected)
    original = (reader.ARTIFACT_ID, reader.ARTIFACT_SIZE, reader.ARTIFACT_SHA256)
    try:
        reader.ARTIFACT_ID, reader.ARTIFACT_SIZE, reader.ARTIFACT_SHA256 = expected["id"], expected["bytes"], expected["sha256"]
        path = directory / (expected["role"] + ".zip")
        anchor = make_directory(directory)
        got = reader.download_archive(DownloadTarget(path, anchor), token)
    finally:
        reader.ARTIFACT_ID, reader.ARTIFACT_SIZE, reader.ARTIFACT_SHA256 = original
    remaining(deadline)
    require(got == {k: expected[k] for k in ("bytes", "sha256")}, "fixed official ZIP differs")
    return path, {"artifact": meta, "run": {"id": run["id"], "head_sha": run["head_sha"],
                    "conclusion": run["conclusion"]}, "zip": got}

def read_zip(path, expected, role, directory, deadline):
    held, before = same_file(path, {k: expected[k] for k in ("bytes", "sha256")})
    records, seen, logical, selected = [], set(), 0, {}
    anchor = make_directory(directory)
    extract = directory / ("source" if role == "source" else "toolchain") if role in ("source", "toolchain") else None
    if extract:
        make_directory(extract, anchor, exclusive=True)
    try:
        with zipfile.ZipFile(held) as archive:
            for item in archive.infolist():
                remaining(deadline)
                name = safe_name(item.filename, item.is_dir())
                require(name not in seen, "duplicate ZIP member")
                seen.add(name)
                mode = item.external_attr >> 16
                require(not stat.S_ISLNK(mode), "ZIP symlink refused")
                require(item.is_dir() or stat.S_IFMT(mode) in (0, stat.S_IFREG), "nonordinary ZIP member")
                logical += item.file_size
                require(logical <= LIMIT and len(records) < 200000, "original ZIP limits exceeded")
                destination = None
                if extract:
                    destination = extract / name
                    relative = destination.relative_to(directory)
                    ensure_directory(directory, str(relative if item.is_dir() else relative.parent), anchor)
                elif role == "failure" and name.endswith(".tar.zst"):
                    require("payload" not in selected and not item.is_dir(), "single archive payload required")
                    destination = directory / "failure-evidence.tar.zst"
                    selected["payload"] = destination
                elif role == "inventory" and PurePosixPath(name).name in ("tar-members.jsonl.gz", "collector-readback.json"):
                    leaf = PurePosixPath(name).name
                    require(leaf not in selected, "ambiguous pinned inventory member")
                    destination = directory / leaf
                    selected[leaf] = destination
                digest, size = hashlib.sha256(), 0
                with contextlib.ExitStack() as owners:
                    writer = owners.enter_context(new_file(destination, anchor)) if destination is not None and not item.is_dir() else None
                    with archive.open(item) as source:
                        for chunk in iter(lambda: source.read(CHUNK), b""):
                            remaining(deadline)
                            size += len(chunk)
                            digest.update(chunk)
                            if writer:
                                writer.write(chunk)
                    require(size == item.file_size, "ZIP member complete length differs")
                    if writer:
                        writer.flush()
                        os.fsync(writer.fileno())
                if writer:
                    actual, _ = same_file(destination, {"bytes": size, "sha256": digest.hexdigest()})
                    actual.close()
                records.append({"name": name, "bytes": size, "sha256": digest.hexdigest(),
                                "mode": mode, "crc32": item.CRC, "directory": item.is_dir(),
                                "restored_bytes_fully_reread": bool(writer)})
        require(identity(os.fstat(held.fileno())) == before == identity(path.lstat()), "held ZIP changed")
    finally:
        held.close()
    if role == "failure":
        require(len(records) == 488 and logical == 833465868 and "payload" in selected,
                "fixed complete failed ZIP domain differs")
        stream, _ = same_file(selected["payload"], PAYLOAD)
        stream.close()
    if role == "source":
        require(len(records) == 3 and logical == 136917016, "fixed source ZIP domain differs")
    if role == "inventory":
        require(set(selected) == {"tar-members.jsonl.gz", "collector-readback.json"}, "complete prior inventory missing")
        for name, expected_pin in (("tar-members.jsonl.gz", INVENTORY), ("collector-readback.json", RECEIPT)):
            stream, _ = same_file(selected[name], expected_pin)
            stream.close()
        stream, _ = same_file(selected["collector-readback.json"], RECEIPT)
        with stream:
            receipt = strict(stream.read())
        require(receipt["original_head"] == HEAD and receipt["original_run"] == RUN
                and receipt["original_job"] == JOB and receipt["original_collector_status"] == "cancelled"
                and receipt["seal_presence"] == {"original-native-report.json": {"present": False},
                                                "original-native.json": {"present": False}},
                "prior whole readback identity differs")
    return {"members": records, "logical_bytes": logical, "all_crc_sha256": True}

class Counted:
    def __init__(self, stream, deadline, limit=LIMIT):
        self.stream, self.deadline, self.limit = stream, deadline, limit
        self.size, self.digest = 0, hashlib.sha256()
    def read(self, size=-1):
        remaining(self.deadline)
        data = self.stream.read(CHUNK if size < 0 else size)
        self.size += len(data)
        require(self.size <= self.limit, "decoded stream exceeds original logical limit")
        self.digest.update(data)
        return data
    def pin(self):
        return {"bytes": self.size, "sha256": self.digest.hexdigest()}

def inventory_rows(path):
    encoded, stamp = same_file(path, INVENTORY)
    raw = hashlib.sha256()
    size = 0
    rows = []
    try:
        with gzip.GzipFile(fileobj=encoded) as stream:
            for line in stream:
                size += len(line)
                require(size <= INVENTORY_RAW["bytes"] and len(line) <= 64 << 20, "inventory exceeds fixed byte domain")
                raw.update(line)
                rows.append(strict(line))
                require(len(rows) <= 101287, "inventory exceeds fixed member domain")
        require({"bytes": size, "sha256": raw.hexdigest()} == INVENTORY_RAW and len(rows) == 101287,
                "complete raw inventory differs")
        require(identity(os.fstat(encoded.fileno())) == stamp == identity(path.lstat()), "inventory identity changed")
    finally:
        encoded.close()
    return rows

def verify_restored(output, rows, anchor, deadline):
    """Reopen every written object by held directory FDs and read all bytes."""
    expected = {row["member"]: row for row in rows}
    require(len(expected) == len(rows) and "." in expected and expected["."]["directory"],
            "complete exact Unix namespace with an explicit root required")
    seen, count, total = set(), 0, 0
    def visit(descriptor, relative):
        nonlocal count, total
        remaining(deadline)
        before = os.fstat(descriptor)
        row = expected.get(relative)
        require(row is not None and row["directory"] and stat.S_ISDIR(before.st_mode)
                and stat.S_IMODE(before.st_mode) == row["mode"] and before.st_uid == os.getuid(),
                "actual restored directory differs")
        seen.add(relative)
        for name in sorted(os.listdir(descriptor)):
            remaining(deadline)
            path = name if relative == "." else relative + "/" + name
            require(path in expected and path not in seen, "actual restored namespace differs")
            row = expected[path]
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if row["directory"]:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=descriptor)
                try:
                    require(identity(os.fstat(child)) == identity(info), "directory changed before held verification")
                    visit(child, path)
                    require(identity(os.fstat(child)) == identity(os.stat(name, dir_fd=descriptor, follow_symlinks=False)),
                            "actual restored directory replaced after reading")
                finally:
                    os.close(child)
            else:
                require(row["regular"] and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                        and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == row["mode"],
                        "actual restored regular type/link/mode differs")
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=descriptor)
                try:
                    require(identity(os.fstat(child)) == identity(info), "file changed before actual output read")
                    sha, size = hashlib.sha256(), 0
                    while chunk := os.read(child, CHUNK):
                        remaining(deadline)
                        sha.update(chunk)
                        size += len(chunk)
                        require(size <= row["size"], "actual restored output grew")
                    require(size == row["size"] and sha.hexdigest() == row["sha256"]
                            and identity(os.fstat(child)) == identity(info)
                            == identity(os.stat(name, dir_fd=descriptor, follow_symlinks=False)),
                            "actual restored full bytes or held identity differ")
                    count += 1
                    total += size
                finally:
                    os.close(child)
                seen.add(path)
        require(identity(os.fstat(descriptor)) == identity(before), "directory changed during complete output traversal")
    with parent_chain(output) as (parent, leaf):
        root = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            initial = os.fstat(root)
            require((initial.st_dev, initial.st_ino) == anchor[1], "original restoration root no longer named")
            visit(root, ".")
            require(identity(os.fstat(root)) == identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                    "root changed after complete output read")
        finally:
            os.close(root)
    require(seen == set(expected), "actual restored member set incomplete")
    return {"all_written_bytes_reread": True, "all_directories_and_exact_namespace_verified": True,
            "regular_members": count, "regular_bytes": total, "members": len(seen)}

def restore_tar(decoded, rows, output, deadline):
    anchor = make_directory(output, exclusive=True)
    seen, directories, count, regular_bytes = set(), [], 0, 0
    with tarfile.open(fileobj=decoded, mode="r|") as archive:
        for entry in archive:
            remaining(deadline)
            require(count < len(rows), "unrecorded Unix member")
            row = rows[count]
            name = safe_name(entry.name, entry.isdir())
            require(name not in seen and name == row["member"] and row["index"] == count,
                    "complete ordered Unix inventory differs")
            seen.add(name)
            require(entry.isdir() or entry.isfile(), "special Unix members must not be followed or extracted")
            require(entry.type.hex() == row["type_hex"] and entry.mode == row["mode"]
                    and entry.size == row["size"] and entry.linkname == row["linkname"]
                    and bool(entry.isdir()) == row["directory"] and bool(entry.isfile()) == row["regular"],
                    "original Unix metadata differs")
            target = output if name == "." else output / name
            if entry.isdir():
                ensure_directory(output, name, anchor)
                directories.append((target, entry.mode))
            else:
                ensure_directory(output, str(PurePosixPath(name).parent), anchor)
                digest, size = hashlib.sha256(), 0
                with new_file(target, anchor, entry.mode) as writer, archive.extractfile(entry) as source:
                    for chunk in iter(lambda: source.read(CHUNK), b""):
                        remaining(deadline)
                        writer.write(chunk)
                        digest.update(chunk)
                        size += len(chunk)
                    require(size == row["size"] and digest.hexdigest() == row["sha256"] and row["full_content_read"] is True,
                            "complete original regular content differs")
                regular_bytes += size
            count += 1
    for chunk in iter(lambda: decoded.read(CHUNK), b""):
        require(not chunk.strip(b"\0"), "unexpected nonzero trailing decoded bytes")
    require(count == len(rows), "Unix member inventory is incomplete")
    for path, mode in reversed(directories):
        chmod_directory(path, mode, anchor)
    actual = verify_restored(output, rows, anchor, deadline)
    return {"members": count, "regular_bytes": regular_bytes,
            "regular_members": sum(row["regular"] for row in rows), "directories": len(directories),
            "skipped_members": 0, "links_followed": False, "actual_output": actual}

def main():
    import compression.zstd
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.absolute()
    make_directory(output, exclusive=True)
    start = time.monotonic()
    deadline = start + SECONDS
    report = {"schema": "hepta.runtime.r8-seal-probe-input-restore.v1", "status": "HOLD",
              "original_run": RUN, "original_job": JOB, "original_head": HEAD,
              "executed_runtime_head": "6f91f697f1025281f428267b1a871d46bc71fdec", "original_invocation": "47239181793-1",
              "original_collector_whole_job_seconds": 900, "restoration_observer_seconds": SECONDS,
              "original_collector_qualified": False, "native_workloads_reexecuted": False, "artifacts": {}}
    completed = False
    def expired(signum, frame):
        raise TimeoutError("same absolute restoration deadline exhausted")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
    try:
        fixed, core, reader = load_frozen()
        token = os.environ["GITHUB_TOKEN"]
        require(bool(token) and "\n" not in token and "\r" not in token, "existing API identity required")
        for artifact in ARTIFACTS:
            then = time.monotonic()
            path, receipt = download(reader, artifact, output, deadline, token)
            receipt["full_readback"] = read_zip(path, artifact, artifact["role"], output, deadline)
            receipt["seconds"] = time.monotonic() - then
            report["artifacts"][artifact["role"]] = receipt
        original_run = reader.api_json("/actions/runs/" + str(RUN), token)
        original_job = reader.api_json("/actions/jobs/" + str(JOB), token)
        fixed.verify_api(report["artifacts"]["failure"]["artifact"], original_run, original_job, fixed.ARTIFACTS[0])
        rows = inventory_rows(output / "tar-members.jsonl.gz")
        payload, stamp = same_file(output / "failure-evidence.tar.zst", PAYLOAD)
        then = time.monotonic()
        try:
            with compression.zstd.ZstdFile(payload, "rb") as stream:
                counted = Counted(stream, deadline)
                report["restored"] = restore_tar(counted, rows, Path(os.environ["RUNNER_TEMP"]) / "hia-runtime-native", deadline)
                require(counted.pin() == DECODED, "entire decoded Unix stream differs from prior complete physical scan")
            require(identity(os.fstat(payload.fileno())) == stamp
                    == identity((output / "failure-evidence.tar.zst").lstat()), "held archive payload changed")
        finally:
            payload.close()
        require(report["restored"]["regular_members"] == 87337
                and report["restored"]["regular_bytes"] == 7495058819, "complete restoration domain differs")
        report["restore_seconds"] = time.monotonic() - then
        report["decoded"] = DECODED
        report["status"] = "EXACT_ORIGINAL_DATA_RESTORED_FOR_DIAGNOSIS"
        remaining(deadline)
    except BaseException as error:
        report["status"], report["error"] = "HOLD", {"type": type(error).__name__, "message": str(error)}
    finally:
        report["elapsed_before_final_save"] = time.monotonic() - start
        try:
            first = durable(output / "restoration.json", report)
            remaining(deadline)
            print(json.dumps({"status": report["status"], "receipt": first,
                              "original_qualification": False}, sort_keys=True), flush=True)
            remaining(deadline)
            completed = report["status"] == "EXACT_ORIGINAL_DATA_RESTORED_FOR_DIAGNOSIS"
        except BaseException as error:
            completed = False
            signal.setitimer(signal.ITIMER_REAL, 0)
            durable(output / "terminal-hold.json", {"status": "HOLD", "error": type(error).__name__,
                "first_report": pin((output / "restoration.json").read_bytes()) if (output / "restoration.json").exists() else None})
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if completed else 1

if __name__ == "__main__":
    raise SystemExit(main())
