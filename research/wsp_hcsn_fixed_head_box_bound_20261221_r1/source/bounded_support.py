"""Small, lower-only local event support; no model, network or publication operations."""
from pathlib import Path
import hashlib
import json
import os
import resource
import stat
import sys

EVENT = "wsp-hcsn-head-box-dominance-20261221-r1"
FILE_LIMIT = 2 * 1024 * 1024
DIRECTORY_LIMIT = 8 * 1024 * 1024
OWNER_RESERVE = 65536


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def stable_bytes(path, maximum):
    p = Path(path)
    need(p.is_absolute() and p.resolve(strict=True) == p, "absolute canonical input file")
    before = p.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, "bounded regular input")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), "same opened inode")
        chunks = []
        count = 0
        while True:
            chunk = os.read(fd, min(65536, maximum + 1 - count))
            if not chunk:
                break
            chunks.append(chunk)
            count += len(chunk)
            need(count <= maximum, "bounded input read")
        after_fd = os.fstat(fd)
    finally:
        os.close(fd)
    after = p.lstat()
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(stamp(before) == stamp(opened) == stamp(after_fd) == stamp(after), "stable complete read")
    raw = b"".join(chunks)
    need(len(raw) == before.st_size, "complete bounded input")
    return raw


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_pin(pin, maximum=FILE_LIMIT):
    need(type(pin) is dict and type(pin.get("bytes")) is int and 0 <= pin["bytes"] <= maximum,
         "bounded identity declaration")
    raw = stable_bytes(pin["path"], maximum)
    need(identity(raw) == {k: pin[k] for k in ("bytes", "sha256")}, "exact input/source SHA: " + pin["path"])
    return raw


def strict_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate JSON key")
            out[key] = value
        return out
    def bad_constant(value):
        raise ValueError("nonfinite JSON constant: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def tree_size(root):
    total = 0
    for p in Path(root).rglob("*"):
        s = p.lstat()
        need(not stat.S_ISLNK(s.st_mode), "output symlink forbidden")
        if stat.S_ISREG(s.st_mode):
            need(s.st_size <= FILE_LIMIT, "output single-file cap")
            total += s.st_size
        else:
            need(stat.S_ISDIR(s.st_mode), "ordinary output members only")
    return total


def put(root, name, value, maximum=FILE_LIMIT):
    need(Path(name).name == name, "one output leaf")
    raw = json_bytes(value)
    need(len(raw) <= maximum <= FILE_LIMIT, "bounded serialized JSON")
    need(tree_size(root) + len(raw) + OWNER_RESERVE <= DIRECTORY_LIMIT, "total output plus terminal reserve")
    p = Path(root) / name
    with p.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return identity(raw)


def lower(which, soft, hard):
    old = resource.getrlimit(which)
    need(all(value == resource.RLIM_INFINITY or value >= requested for value, requested in zip(old, (soft, hard))),
         "inherited resource limit would be raised")
    resource.setrlimit(which, (soft, hard))


def check_sources(protocol):
    pins = protocol["source_pins"]
    manifest = strict_json(read_pin(protocol["source_manifest_pin"]))
    need(manifest.get("files") == pins, "source manifest and bootstrap pins agree")
    expected = {"head_box_core.py", "head_input_contract.py", "bounded_support.py", "worker_once.py", "owner_once.py"}
    need(type(pins) is list and len(pins) == 5 and {Path(x["path"]).name for x in pins} == expected,
         "exact five frozen source members")
    actual = [{"path": p["path"], **identity(read_pin(p, 131072))} for p in pins]
    refs = protocol["reference_pins"]
    need(type(refs) is list and len(refs) == 3 and
         {Path(x["path"]).name for x in refs} == {"hcsn_qvi.rs", "ORIGINAL_MODEL_PROTOCOL.private.json", "METHOD_ZH.md"},
         "three exact interpretation and provenance references")
    actual.extend({"path": p["path"], **identity(read_pin(p, 65536))} for p in refs)
    return actual


def check_runtime(protocol):
    import fractions
    import math
    profile = strict_json(read_pin(protocol["runtime_profile_pin"]))
    need(str(Path(sys.executable).resolve()) == profile["executable"] and sys.version == profile["sys_version"],
         "exact Python executable and version")
    need(sys.implementation.name == "cpython" and sys.flags.isolated == 1 and sys.flags.dont_write_bytecode == 1,
         "isolated CPython with bytecode disabled")
    origins = {m.__name__: str(Path(m.__file__).resolve()) for m in (fractions, json, math, resource)}
    need(origins == profile["module_origins"], "actual arithmetic/parser module origins")
    files = profile["files"]
    need(len(files) <= 32 and sum(x["bytes"] for x in files) <= 128 * 1024 * 1024, "bounded runtime image list")
    actual = [{"path": p["path"], **identity(read_pin(p, 64 * 1024 * 1024))} for p in files]
    return {"profile": identity(read_pin(protocol["runtime_profile_pin"])), "files": actual,
            "scope": profile["scope"], "isolated": sys.flags.isolated,
            "dont_write_bytecode": sys.flags.dont_write_bytecode,
            "hash_randomization": sys.flags.hash_randomization}


def check_inputs(protocol):
    inputs = protocol["inputs"]
    expected = {
        "raw": "143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299",
        "aligned_teacher": "cb17a50eafffad41c2d691807d0d231c18ba6d5045ca8d8ca18cab7d4623f1be",
    }
    need(type(inputs) is dict and set(inputs) == set(expected), "exact two original models")
    need(len({x["path"] for x in inputs.values()}) == 2, "two distinct input paths")
    for role, pin in inputs.items():
        need(pin.get("bytes") == 1526 and pin.get("sha256") == expected[role], "original fixed model identity")
    return {role: read_pin(pin, 1526) for role, pin in inputs.items()}


def validate_protocol(p):
    need(p.get("schema") == "hcsn.head_box.protocol.v1" and p.get("event_key") == EVENT,
         "fixed event and protocol schema")
    need(p.get("status") == "APPROVED_ONCE" and p.get("scientific_execution_authorized") is True,
         "prepared-only protocol cannot execute")
    need(p.get("feature_box_absolute_bound") == 2 and
         p.get("head_combinations") == ["raw_W_raw_b", "raw_W_teacher_b", "teacher_W_raw_b", "teacher_W_teacher_b"],
         "fixed B=2 and all four head combinations")
    need(p.get("label_or_feature_input") is False and p.get("F64_execution_certificate") is False,
         "exact ideal-real head bound only")
    expected = {"CPU_seconds": 10, "wall_seconds": 20, "address_space_bytes": 268435456,
                "single_output_file_bytes": 2097152, "total_output_bytes": 8388608,
                "worker_CPU_soft_seconds": 9, "worker_CPU_hard_seconds": 10,
                "worker_wall_seconds": 17}
    need(p.get("limits") == expected, "fixed upper and reserved-tail resource budgets")
    draft = read_pin(p["draft_pin"])
    release = strict_json(read_pin(p["root_release_pin"]))
    need(release.get("authorized") is True and release.get("event_key") == EVENT
         and release.get("draft_sha256") == identity(draft)["sha256"], "root release binds actual ready draft")
    original = strict_json(draft)
    allowed = {"status", "scientific_execution_authorized", "draft_pin", "root_release_pin"}
    need({k: v for k, v in p.items() if k not in allowed} == {k: v for k, v in original.items() if k not in allowed},
         "final protocol changes only four permitted release fields")
