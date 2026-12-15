"""Bounded retained-input IO and create-only capture evidence; no numeric imports."""
from pathlib import Path, PurePosixPath
import gzip
import hashlib
import json
import os
import stat
import zipfile

MAX_FILE = 16 * 1024 * 1024
MAX_OUTPUT = 16 * 1024 * 1024

def need(ok, message):
    if not ok:
        raise ValueError(message)

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def record(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}

def parse(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    def nonfinite(_):
        raise ValueError("nonfinite JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)

def stable(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns

def read_exact(path, pin, cap=MAX_FILE):
    path = Path(path)
    need(path.is_absolute(), "absolute pinned path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"]
             and before.st_size <= cap, "regular pinned input extent")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(cap + 1)
        need(stable(before) == stable(os.fstat(fd)), "input changed during read")
        need(record(raw) == pin, "complete input identity")
        return raw
    finally:
        os.close(fd)

def file_pin(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= 64 * 1024 * 1024,
             "bounded native dependency")
        h = hashlib.sha256()
        with os.fdopen(os.dup(fd), "rb") as f:
            while True:
                b = f.read(1024 * 1024)
                if not b:
                    break
                h.update(b)
        need(stable(before) == stable(os.fstat(fd)), "dependency changed")
        return {"bytes": before.st_size, "sha256": h.hexdigest()}
    finally:
        os.close(fd)

def source_seal(here, expected):
    raw = (here / "SOURCE_SEAL.json").read_bytes()
    need(sha(raw) == expected, "external source-seal binding")
    seal = parse(raw)
    for name, pin in seal["files"].items():
        p = PurePosixPath(name)
        need(not p.is_absolute() and ".." not in p.parts and str(p) == name,
             "safe source path")
        read_exact(here / name, pin)
    return {"sha256": sha(raw), "files": len(seal["files"])}

def load_pinned_inputs(plan, pins, counts, check):
    """All166 selected byte identities pass before safe-set arithmetic; no Actor construction.

    Each original INPUTS JSON includes two raw graphs. Later json.loads decodes
    those objects; the new safety module evaluates original normalized advantages only.
    """
    mraw = read_exact(plan["paths"]["original_manifest"], pins["original_manifest"])
    manifest = parse(mraw)
    need(len(manifest["files"]) == 232, "original 232-member role manifest")
    need(manifest["archives"]["PRIVATE_ORIGINALS.zip"] == pins["private_zip"],
         "whole original archive binding")
    selected = pins["selected_files"]
    need(len(selected) == 166 and
         all(manifest["files"].get(k) == v for k, v in selected.items()),
         "166 selected original identities")
    private_names = {k for k in manifest["files"] if k.startswith("private/")}
    need(len(private_names) == 192, "original private member count")
    path = Path(plan["paths"]["private_zip"])
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    payload = {}
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size == pins["private_zip"]["bytes"],
             "original ZIP regular extent")
        hh = hashlib.sha256()
        counts["whole_ZIP_hashes_started"] += 1
        with os.fdopen(os.dup(fd), "rb") as f:
            while True:
                check()
                b = f.read(1024 * 1024)
                if not b:
                    break
                hh.update(b)
                counts["whole_ZIP_bytes_hashed"] += len(b)
        need(hh.hexdigest() == pins["private_zip"]["sha256"], "whole original ZIP SHA")
        counts["whole_ZIP_hashes_completed"] += 1
        with os.fdopen(os.dup(fd), "rb") as f:
            f.seek(0)
            with zipfile.ZipFile(f) as zf:
                infos = zf.infolist()
                need(len(infos) == 192 and len({z.filename for z in infos}) == 192,
                     "exact unique private central directory")
                need({z.filename for z in infos} == private_names, "original private member names")
                for z in infos:
                    p = PurePosixPath(z.filename)
                    need(not p.is_absolute() and ".." not in p.parts and str(p) == z.filename
                         and not z.is_dir() and not z.flag_bits & 1 and z.compress_type in (0, 8)
                         and stat.S_IFMT(z.external_attr >> 16) in (0, stat.S_IFREG),
                         "regular unencrypted private member")
                    need(z.file_size == manifest["files"][z.filename]["bytes"],
                         "private member central extent")
                for name in selected:
                    check()
                    pin = selected[name]
                    need(pin["bytes"] <= MAX_FILE, "selected payload cap")
                    counts["selected_byte_reads_started"] += 1
                    if name.startswith("private/"):
                        with zf.open(name, "r") as member:
                            raw = member.read(pin["bytes"] + 1)
                        counts["selected_private_decompressions"] += 1
                    else:
                        raw = read_exact(Path(plan["paths"]["public_root"]) / name, pin)
                    need(record(raw) == pin, "selected full input identity")
                    payload[name] = raw
                    counts["selected_byte_reads_completed"] += 1
                    counts["selected_payload_bytes"] += len(raw)
        need(stable(before) == stable(os.fstat(fd)), "original ZIP changed")
    finally:
        os.close(fd)
    need(len(payload) == 166 and counts["selected_private_decompressions"] == 128
         and counts["selected_payload_bytes"] == 41092689, "complete selected input budget")
    araw = read_exact(plan["paths"]["parent_gzip"], pins["parent_gzip"])
    counts["checkpoint_gzip_decodes_started"] += 1
    with gzip.GzipFile(fileobj=__import__("io").BytesIO(araw)) as f:
        unpacked = f.read(2 * 1024 * 1024 + 1)
    need(len(unpacked) <= 2 * 1024 * 1024, "bounded parent decompression")
    parent = parse(unpacked)
    need(record(canonical(parent).encode()) == pins["parent_canonical"], "A full canonical identity")
    counts["checkpoint_gzip_decodes_completed"] += 1
    wraw = read_exact(plan["paths"]["witness"], pins["witness"])
    witness = parse(wraw)
    need(witness["schema"] == "single-antichain-value-witness-v1"
         and witness["head_or_machine_realization_proven"] is False, "fixed witness role")
    return payload, parent, witness

class Output:
    def __init__(self, root):
        self.root = Path(root)
        need(self.root.is_absolute(), "absolute unique capture output")
        self.root.mkdir(exist_ok=False)
        (self.root / "private").mkdir(exist_ok=False)
        self.files = {}
        self.total = 0
    def write(self, name, raw):
        p = PurePosixPath(name)
        need(not p.is_absolute() and ".." not in p.parts and str(p) == name,
             "safe evidence path")
        need(name not in self.files and len(raw) <= MAX_FILE
             and self.total + len(raw) <= MAX_OUTPUT, "bounded create-only output")
        path = self.root / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(os.dup(fd), "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
        finally:
            os.close(fd)
        self.files[name] = record(raw)
        self.total += len(raw)
        return self.files[name]
    def save(self, name, value):
        return self.write(name, (canonical(value) + "\n").encode())
