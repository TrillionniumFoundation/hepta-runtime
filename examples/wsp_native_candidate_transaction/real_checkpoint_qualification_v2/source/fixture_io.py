"""Bounded stdlib identity checks for retained execution evidence.

This module never imports a model or deserializes numerical evidence arrays.
ZIP inflation is byte authentication, not evaluation of the stored NPZ/graphs.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import zipfile

MAX_FILE = 16 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 64
MAX_ARCHIVE_INFLATED = 16 * 1024 * 1024

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      allow_nan=False, ensure_ascii=False).encode()

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate evidence JSON key")
        result[key] = value
    return result

def load_json(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_FILE:
        raise ValueError("bounded evidence JSON required")
    return json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda x: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def need(condition, message):
    if not condition:
        raise ValueError(message)

def exact_bytes(raw, identity):
    need(isinstance(raw, bytes) and len(raw) == identity["bytes"], "file size differs")
    need(sha(raw) == identity["sha256"], "whole file SHA differs")
    return raw

def read_bound(path, identity, ledger=None):
    path = Path(path)
    need(path.is_absolute(), "absolute input path required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
             "regular singly linked input required")
        need(before.st_size <= MAX_FILE, "input bound exceeded")
        raw = f.read(MAX_FILE + 1)
        after = os.fstat(f.fileno())
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(fields(before) == fields(after), "input changed during bounded read")
    exact_bytes(raw, identity)
    if ledger is not None:
        ledger.append({"path": str(path), "bytes_read": len(raw),
                       "sha256": sha(raw), "read_identity": list(fields(after))})
    return raw

def sealed_zip(raw, identity, expected_members):
    exact_bytes(raw, identity)
    need(len(expected_members) <= MAX_ARCHIVE_MEMBERS, "archive member bound")
    data = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        items = z.infolist()
        need(len(items) == len(expected_members), "exact ZIP member count differs")
        need(len({i.filename for i in items}) == len(items), "duplicate ZIP member")
        need({i.filename for i in items} == set(expected_members), "ZIP member set differs")
        need(sum(i.file_size for i in items) <= MAX_ARCHIVE_INFLATED, "ZIP expansion bound")
        for info in items:
            name = info.filename
            path = Path(name)
            mode = (info.external_attr >> 16) & 0o170000
            need(not path.is_absolute() and ".." not in path.parts and not info.is_dir(),
                 "regular relative ZIP member required")
            need(mode in (0, stat.S_IFREG), "ZIP special/symlink member refused")
            need(info.file_size <= MAX_FILE, "ZIP member size bound")
            member = z.read(info)  # zipfile checks each retained member CRC.
            exact_bytes(member, expected_members[name])
            data[name] = member
    return data

def manifest_links(members, complete_name, public_prefix):
    complete = load_json(members[complete_name])
    pub_name = public_prefix + "MANIFEST.json"
    private_name = "private/MANIFEST.json"
    need(sha(members[pub_name]) == complete["public_manifest_sha256"], "public manifest link")
    need(sha(members[private_name]) == complete["private_manifest_sha256"], "private manifest link")
    for prefix, key in ((public_prefix, pub_name), ("private/", private_name)):
        record = load_json(members[key])
        table = record.get("files", record)
        # The old WSP32 manifest is itself the bare filename table.
        need(isinstance(table, dict), "manifest file table")
        for name, entry in table.items():
            if not isinstance(entry, dict) or "bytes" not in entry or "sha256" not in entry:
                continue
            exact_bytes(members[prefix + name], entry)
    return complete

def write_new(path, raw):
    path = Path(path)
    need(isinstance(raw, bytes) and len(raw) <= MAX_FILE, "bounded output bytes")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return {"bytes": len(raw), "sha256": sha(raw)}
