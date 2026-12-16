# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Streaming raw USTAR custody. No numerical/model/graph operations.

The caller supplies a frozen disjoint root allowlist after its original owner
is reaped or proves no child was dispatched. Input/dependency setup artifacts
are categorized explicitly. Nothing is silently excluded or truncated.
"""
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import fresh32_output_contract as policy

MIB = 1024 * 1024
MAX_FILES = 4096
MAX_FILE = 32 * MIB
BUCKET_CAPS = {"evidence": 1600 * MIB, "inputs": 24 * MIB,
               "logs": 128 * MIB, "control": 128 * MIB}
RAW_CAP = sum(BUCKET_CAPS.values())
MANIFEST_CAP = 4 * MIB
RECEIPT_CAP = MIB
READ_CHUNK = 256 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode()


def parse(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate metadata key")
            out[key] = value
        return out
    def bad(_):
        raise ValueError("nonfinite metadata")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def name_ok(name):
    need(isinstance(name, str) and name.isascii() and 0 < len(name) <= 255
         and "\\" not in name and "\0" not in name, "bounded ASCII archive name")
    path = PurePosixPath(name)
    need(not path.is_absolute() and str(path) == name
         and all(x not in ("", ".", "..") for x in path.parts), "safe relative archive path")
    return name


def stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def no_links(path):
    p = Path(path)
    need(p.is_absolute() and str(p) == os.path.normpath(str(p)), "absolute normalized path")
    for q in [*reversed(p.parents), p]:
        need(not q.is_symlink(), "no symlink ancestor or leaf")
    return p


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create(path, raw, cap):
    need(len(raw) <= cap, "metadata byte cap")
    p = no_links(path)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    syncdir(p.parent)
    return identity(raw)


def bucket_for(scope_bucket, relative):
    if scope_bucket != "owner":
        need(scope_bucket in BUCKET_CAPS, "known custody bucket")
        return scope_bucket
    # Original owner.py writes exactly three control files, two streams and
    # its evidence tree. Unknown output is refused, never silently omitted.
    if relative.parts[0] == "evidence" and len(relative.parts) > 1:
        return "evidence"
    if relative.as_posix() in ("science.stdout", "science.stderr"):
        return "logs"
    need(relative.as_posix() in ("OWNER_INTENT.json", "CHILD_STARTED.json",
                                "OWNER_RESULT.json"), "unknown original owner file")
    return "control"


def scan(scopes):
    """Metadata snapshot only. Every regular file in each allowed tree is kept."""
    need(isinstance(scopes, list) and 1 <= len(scopes) <= 16, "bounded explicit scopes")
    rows, inodes, roots = {}, set(), []
    totals = {key: 0 for key in BUCKET_CAPS}
    for scope in scopes:
        need(set(scope) == {"root", "prefix", "bucket"}, "exact scope schema")
        root = no_links(scope["root"])
        prefix, bucket = name_ok(scope["prefix"]), scope["bucket"]
        need(bucket in {*BUCKET_CAPS, "owner"} and root.is_dir(), "known bucket directory")
        need(all(not root.is_relative_to(r) and not r.is_relative_to(root)
                 for r in roots), "disjoint roots, no selective nested exclusions")
        roots.append(root)
        for base, directories, files in os.walk(root, topdown=True, followlinks=False):
            directories.sort()
            files.sort()
            for sub in directories:
                q = Path(base) / sub
                need(not q.is_symlink() and q.is_dir(), "regular directory tree")
            for leaf in files:
                q = no_links(Path(base) / leaf)
                s = q.lstat()
                relative = q.relative_to(root)
                name = name_ok(prefix + "/" + relative.as_posix())
                actual_bucket = bucket_for(bucket, relative)
                need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1
                     and 0 <= s.st_size <= MAX_FILE, "bounded unique regular original")
                need(name not in rows and (s.st_dev, s.st_ino) not in inodes,
                     "no duplicate original name or hardlink")
                inodes.add((s.st_dev, s.st_ino))
                totals[actual_bucket] += s.st_size
                need(totals[actual_bucket] <= BUCKET_CAPS[actual_bucket], "complete bucket byte bound")
                rows[name] = {"path": str(q), "bytes": s.st_size, "stamp": stamp(s),
                              "bucket": actual_bucket}
                need(len(rows) <= MAX_FILES, "complete original member bound")
    need(sum(totals.values()) <= RAW_CAP, "complete raw originals bound")
    need(sum(row["bucket"] == "evidence" for row in rows.values()) <= 887,
         "fixed scientific output-file proof")
    need(sum(row["bucket"] == "logs" for row in rows.values()) <= 4,
         "at most four complete log files")
    # Encoding is checked before opening the first volume. No GNU/PAX fallback.
    for name, row in rows.items():
        header(name, row["bytes"])
    return rows, totals


def header(name, size):
    name_ok(name)
    need(type(size) is int and 0 <= size <= MAX_FILE, "bounded USTAR member size")
    info = tarfile.TarInfo(name)
    info.size = size
    info.uid = info.gid = info.mtime = 0
    info.uname = info.gname = ""
    info.mode = 0o600
    info.type = tarfile.REGTYPE
    out = info.tobuf(format=tarfile.USTAR_FORMAT, encoding="ascii", errors="strict")
    need(len(out) == 512 and out[257:263] == b"ustar\0", "one exact USTAR header")
    return out


def tar_length(sizes):
    raw = sum(512 + ((size + 511) // 512) * 512 for size in sizes) + 1024
    return ((raw + 10239) // 10240) * 10240


class Volumes:
    def __init__(self, directory, part_names=policy.PARTS, part_bytes=policy.PART_BYTES):
        self.root = no_links(directory)
        need(self.root.is_dir(), "existing isolated output directory")
        need(type(part_bytes) is int and 0 < part_bytes <= policy.PART_BYTES,
             "volume bound cannot exceed frozen production bound")
        need(1 <= len(part_names) <= policy.PART_COUNT, "bounded volume count")
        self.names = tuple(name_ok(x) for x in part_names)
        need(len(set(self.names)) == len(self.names), "unique volume names")
        self.limit = part_bytes
        self.streams = []
        self.hashes = []
        self.sizes = []
        self.whole = hashlib.sha256()
        self.total = 0
        self.index = 0
        try:
            for name in self.names:
                need("/" not in name, "flat regular output volume")
                fd = os.open(self.root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW, 0o600)
                self.streams.append(os.fdopen(fd, "wb"))
                self.hashes.append(hashlib.sha256())
                self.sizes.append(0)
            syncdir(self.root)
        except BaseException:
            for stream in self.streams:
                stream.close()
            # Existing/partial files remain; no replace, unlink or retry.
            raise

    def write(self, raw):
        view = memoryview(raw)
        while view:
            while self.index < len(self.names) and self.sizes[self.index] == self.limit:
                self.index += 1
            need(self.index < len(self.names), "all bytes must fit declared volume capacity")
            count = min(len(view), self.limit - self.sizes[self.index])
            chunk = view[:count]
            self.streams[self.index].write(chunk)
            self.hashes[self.index].update(chunk)
            self.whole.update(chunk)
            self.sizes[self.index] += count
            self.total += count
            view = view[count:]

    def close(self):
        errors = []
        for stream in self.streams:
            if stream.closed:
                continue
            try:
                stream.flush()
                os.fsync(stream.fileno())
            except BaseException as exc:
                errors.append(exc)
            try:
                stream.close()
            except BaseException as exc:
                errors.append(exc)
        try:
            syncdir(self.root)
        except BaseException as exc:
            errors.append(exc)
        if errors:
            raise errors[0]

    def result(self):
        need(all(x.closed for x in self.streams), "all volumes durably closed")
        return {"bytes": self.total, "sha256": self.whole.hexdigest(),
                "parts": [{"name": name, "bytes": count, "sha256": h.hexdigest()}
                          for name, count, h in zip(self.names, self.sizes, self.hashes, strict=True)]}


def bind_ok(binding):
    need(isinstance(binding, dict) and binding.get("request_id") == policy.REQUEST_ID
         and binding.get("phase") == "EVALUATE"
         and binding.get("source_seal_sha256") == policy.SCIENCE_SEAL
         and binding.get("protocol_sha256") == policy.SCIENCE_PROTOCOL,
         "frozen research source and task scope")
    need(binding.get("original_owner_state") in
         {"NOT_DISPATCHED", "REAPED_SUCCEEDED", "REAPED_FAILED"},
         "no streaming or release while original scientific owner is unresolved")
    need(binding.get("new_seed_retry_allowed") is False
         and binding.get("production_adoption") is False,
         "custody does not authorize reseeding or adoption")


def pack(scopes, directory, binding, check=lambda: None):
    bind_ok(binding)
    rows, totals = scan(scopes)
    need(rows, "nonempty complete originals")
    length = tar_length(row["bytes"] for row in rows.values())
    need(length <= policy.PART_COUNT * policy.PART_BYTES, "proved complete raw USTAR capacity")
    out = no_links(directory)
    for scope in scopes:
        r = no_links(scope["root"])
        need(not out.is_relative_to(r),
             "archive output cannot be inside captured source tree")
    volumes = Volumes(out)
    members = []
    try:
        for name, row in sorted(rows.items()):
            check()
            path = no_links(row["path"])
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                before = os.fstat(fd)
                need(stamp(before) == tuple(row["stamp"]), "original stable before stream")
                volumes.write(header(name, row["bytes"]))
                digest = hashlib.sha256()
                remaining = row["bytes"]
                while remaining:
                    check()
                    block = os.read(fd, min(READ_CHUNK, remaining))
                    need(block, "complete original content")
                    volumes.write(block)
                    digest.update(block)
                    remaining -= len(block)
                need(os.read(fd, 1) == b"" and stamp(os.fstat(fd)) == stamp(before)
                     == stamp(path.lstat()), "original unchanged during stream")
                volumes.write(b"\0" * ((-row["bytes"]) % 512))
                members.append({"name": name, "bucket": row["bucket"], "bytes": row["bytes"],
                                "sha256": digest.hexdigest()})
            finally:
                os.close(fd)
        volumes.write(b"\0" * 1024)
        volumes.write(b"\0" * ((-volumes.total) % 10240))
        need(volumes.total == length, "exact standard USTAR framing")
    finally:
        volumes.close()
    after, totals_after = scan(scopes)
    need(after == rows and totals_after == totals, "no omitted or replaced original after stream")
    manifest = {"schema": "fresh32-originals-raw-ustar61-v1", "binding": binding,
                "format": "USTAR", "compression": "none", "member_count": len(members),
                "members": members, "raw_bytes": sum(totals.values()), "bucket_bytes": totals,
                "tar": volumes.result(), "complete_originals": True,
                "failed_and_partial_originals_included": True,
                "original_bytes_reencoded": False, "truncated_files": 0}
    raw = canonical(manifest)
    pin = create(out / policy.MANIFEST, raw, MANIFEST_CAP)
    return manifest, pin


class Concat:
    """Read volumes as one stream without creating a >32MiB local file."""
    def __init__(self, directory, parts):
        self.root = no_links(directory)
        self.parts = parts
        self.index = 0
        self.fd = None
        self.remaining = 0
        self.part_hash = None
        self.part_before = None
        self.whole = hashlib.sha256()
        self.total = 0

    def close_part(self):
        if self.fd is None:
            return
        row = self.parts[self.index]
        path = self.root / row["name"]
        need(self.remaining == 0 and os.read(self.fd, 1) == b""
             and self.part_hash.hexdigest() == row["sha256"]
             and stamp(os.fstat(self.fd)) == self.part_before == stamp(path.lstat()),
             "whole volume SHA/length/version")
        os.close(self.fd)
        self.fd = None
        self.index += 1

    def open_part(self):
        row = self.parts[self.index]
        path = no_links(self.root / row["name"])
        self.fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        s = os.fstat(self.fd)
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size == row["bytes"],
             "exact regular retained volume")
        self.part_before = stamp(s)
        self.remaining = row["bytes"]
        self.part_hash = hashlib.sha256()

    def read(self, count):
        need(type(count) is int and 0 <= count <= READ_CHUNK, "bounded stream read")
        result = bytearray()
        while len(result) < count and self.index < len(self.parts):
            if self.fd is None:
                self.open_part()
            if self.remaining == 0:
                self.close_part()
                continue
            block = os.read(self.fd, min(count - len(result), self.remaining))
            need(block, "non-truncated volume")
            result.extend(block)
            self.remaining -= len(block)
            self.part_hash.update(block)
            self.whole.update(block)
            self.total += len(block)
        return bytes(result)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def metadata(path, cap):
    p = no_links(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 <= s.st_size <= cap,
             "bounded regular metadata")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(cap + 1)
        need(len(raw) == s.st_size and stamp(s) == stamp(os.fstat(fd)) == stamp(p.lstat()),
             "stable complete metadata")
        return raw
    finally:
        os.close(fd)


def verify(directory, expected_binding=None, check=lambda: None, capture=()):
    out = no_links(directory)
    raw = metadata(out / policy.MANIFEST, MANIFEST_CAP)
    manifest = parse(raw)
    need(manifest.get("schema") == "fresh32-originals-raw-ustar61-v1"
         and manifest.get("format") == "USTAR" and manifest.get("compression") == "none"
         and manifest.get("complete_originals") is True
         and manifest.get("failed_and_partial_originals_included") is True
         and manifest.get("truncated_files") == 0
         and manifest.get("original_bytes_reencoded") is False, "complete raw originals manifest")
    bind_ok(manifest.get("binding"))
    if expected_binding is not None:
        need(manifest["binding"] == expected_binding, "exact frozen caller binding")
    rows, parts = manifest["members"], manifest["tar"]["parts"]
    need(isinstance(rows, list) and 0 < len(rows) <= MAX_FILES
         and manifest["member_count"] == len(rows), "exact original count")
    need(isinstance(parts, list) and len(parts) == policy.PART_COUNT
         and [p["name"] for p in parts] == list(policy.PARTS), "all61 fixed volume names and order")
    for row in parts:
        need(set(row) == {"name", "bytes", "sha256"}
             and type(row["bytes"]) is int and 0 <= row["bytes"] <= policy.PART_BYTES
             and isinstance(row["sha256"], str) and HEX.fullmatch(row["sha256"]),
             "bounded whole volume identity")
    need(all(p["bytes"] == policy.PART_BYTES for p in parts[:next(
         (i for i, p in enumerate(parts) if p["bytes"] < policy.PART_BYTES), len(parts))]),
         "full prefix volumes")
    end = next((i for i, p in enumerate(parts) if p["bytes"] < policy.PART_BYTES), len(parts))
    need(all(p["bytes"] == 0 for p in parts[end+1:]), "empty unused tail volumes")
    names, totals = [], {key: 0 for key in BUCKET_CAPS}
    for row in rows:
        need(set(row) == {"name", "bucket", "bytes", "sha256"}, "exact original row schema")
        names.append(name_ok(row["name"]))
        need(row["bucket"] in totals and type(row["bytes"]) is int
             and 0 <= row["bytes"] <= MAX_FILE
             and isinstance(row["sha256"], str) and HEX.fullmatch(row["sha256"]),
             "bounded raw original identity")
        totals[row["bucket"]] += row["bytes"]
    need(names == sorted(set(names)), "unique sorted complete original names")
    need(all(totals[k] <= BUCKET_CAPS[k] for k in totals)
         and totals == manifest["bucket_bytes"]
         and sum(totals.values()) == manifest["raw_bytes"], "exact category byte accounting")
    need(sum(r["bucket"] == "evidence" for r in rows) <= 887
         and sum(r["bucket"] == "logs" for r in rows) <= 4, "fixed original count scopes")
    total = tar_length(r["bytes"] for r in rows)
    need(total == manifest["tar"]["bytes"] == sum(p["bytes"] for p in parts)
         and total <= policy.PART_COUNT * policy.PART_BYTES, "exact full stream length")
    capture = set(capture)
    need(len(capture) <= 12 and capture <= set(names), "bounded original metadata selection")
    captured = {}
    stream = Concat(out, parts)
    try:
        for row in rows:
            check()
            need(stream.read(512) == header(row["name"], row["bytes"]),
                 "canonical USTAR header; no links PAX GNU directories or path substitution")
            sha = hashlib.sha256()
            wanted = row["name"] in capture
            need(not wanted or row["bytes"] <= 2 * MIB, "retained metadata capture cap")
            original = bytearray() if wanted else None
            remaining = row["bytes"]
            while remaining:
                check()
                block = stream.read(min(READ_CHUNK, remaining))
                need(block, "full retained original")
                sha.update(block)
                if wanted:
                    original.extend(block)
                remaining -= len(block)
            need(sha.hexdigest() == row["sha256"], "complete original SHA")
            if wanted:
                captured[row["name"]] = bytes(original)
            need(stream.read((-row["bytes"]) % 512) == b"\0" * ((-row["bytes"]) % 512),
                 "zero original alignment padding")
        tail = total - stream.total
        need(tail >= 1024, "two terminal USTAR blocks")
        while tail:
            block = stream.read(min(READ_CHUNK, tail))
            need(block and block == b"\0" * len(block), "zero terminal USTAR padding only")
            tail -= len(block)
        need(stream.read(1) == b"" and stream.total == total
             and stream.whole.hexdigest() == manifest["tar"]["sha256"],
             "whole raw stream SHA and exact EOF")
    finally:
        stream.close()
    result = {"schema": "fresh32-retained-originals-custody-verification-v1",
            "manifest": identity(raw), "tar": {k: manifest["tar"][k] for k in ("bytes", "sha256")},
            "members": len(rows), "raw_bytes": manifest["raw_bytes"],
            "bucket_bytes": totals, "all_original_and_volume_SHA_verified": True,
            "binding": manifest["binding"], "new_scientific_execution": False}
    return (result, captured) if capture else result
