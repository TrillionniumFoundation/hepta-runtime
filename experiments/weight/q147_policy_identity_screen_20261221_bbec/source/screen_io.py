"""Byte-bound, append-only IO for the postfreeze policy identity screen."""
import gzip
import hashlib
import json
import os
from pathlib import Path


def need(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def checked(path, expected):
    raw = Path(path).read_bytes()
    need(pin(raw) == {k: expected[k] for k in ("bytes", "sha256")},
         "input byte identity: " + str(path))
    return raw


def obj(raw):
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return json.loads(raw)


def read_obj(path):
    return obj(Path(path).read_bytes())


def write_once(path, raw):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    return {"relative_path": path.name, **pin(raw)}


def save(path, value):
    return write_once(path, canonical(value))


def local_path(root, relative):
    root = Path(root).resolve()
    path = (root / relative).resolve()
    need(path.is_relative_to(root), "local input path boundary")
    return path


def read_bound(root, record):
    return checked(local_path(root, record["relative_path"]), record)


def same_bytes(left, right, name):
    need(left == right, "exact bytes differ: " + name)
