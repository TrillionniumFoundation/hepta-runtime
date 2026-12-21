"""Operator-installed research authority and bounded durable file helpers."""
from contextlib import contextmanager
from pathlib import Path
import fcntl
import hashlib
import importlib
import json
import os
import re
import stat
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent
PREPARATION = SOURCE.parent
MAX_RECORD = 8 * 1024 * 1024


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def decode(raw):
    need(type(raw) is bytes and len(raw) <= MAX_RECORD, "bounded JSON record")
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def read_regular(path, cap=MAX_RECORD):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= cap, "bounded regular file")
        parts, remaining = [], cap + 1
        while remaining:
            block = os.read(fd, min(65536, remaining))
            if not block:
                break
            parts.append(block)
            remaining -= len(block)
        raw = b"".join(parts)
        after = os.fstat(fd)
        need(len(raw) == before.st_size == after.st_size and before.st_ino == after.st_ino,
             "complete stable fd read")
        return raw
    finally:
        os.close(fd)


def checked(pin):
    raw = read_regular(pin["path"], pin["bytes"])
    need(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"], "installed file identity")
    return raw


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_mkdir(path, must_create=False):
    """Publish each new directory only after its parent chain is durable."""
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        need(path.parent != path, "directory root exists")
        durable_mkdir(path.parent)
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            need(not must_create, "directory already exists")
        info = path.lstat()
    else:
        need(not must_create, "create-only directory already exists")
    need(stat.S_ISDIR(info.st_mode), "non-symlink directory required")
    fsync_dir(path)
    if path.parent != path:
        fsync_dir(path.parent)


def write_once(path, raw):
    path = Path(path)
    need(type(raw) is bytes and len(raw) <= MAX_RECORD, "bounded immutable bytes required")
    durable_mkdir(path.parent)
    if path.exists():
        need(read_regular(path, max(MAX_RECORD, len(raw))) == raw, "immutable record conflict")
        return False
    fd, temporary = tempfile.mkstemp(prefix=".stage_", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
            created = True
        except FileExistsError:
            need(read_regular(path, max(MAX_RECORD, len(raw))) == raw, "immutable record race")
            created = False
        fsync_dir(path.parent)
        return created
    finally:
        os.unlink(temporary)
        fsync_dir(path.parent)


def atomic_state(root, value, suffix, hook=lambda point: None):
    need(re.fullmatch(r"[a-z0-9_]{1,96}", suffix) is not None, "state transition id")
    raw = canonical(value)
    pending = Path(root) / (".state_" + suffix + ".pending")
    write_once(pending, raw)
    hook("before_state_rename")
    os.replace(pending, Path(root) / "state.json")
    hook("after_state_rename")
    fsync_dir(root)
    hook("after_state_fsync")
    need(read_regular(Path(root) / "state.json") == raw, "complete state readback")


@contextmanager
def owner_lock(root):
    fd = os.open(Path(root) / "owner.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        need(stat.S_ISREG(os.fstat(fd).st_mode), "regular owner lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def valid_id(value):
    return type(value) is str and re.fullmatch(r"[a-z0-9_]{1,64}", value) is not None


class InstalledProfile:
    """Loaded by the owner, never supplied as submit fields."""
    def __init__(self, config):
        self.config = config
        self.mode = config["mode"]
        need(self.mode in ("trusted177", "fixture_transaction"), "installed mode")
        self.raw = checked(config["profile_pin"])
        self.spec = decode(self.raw)
        self.digest = sha(self.raw)
        frozen = decode(checked(config["source_freeze_pin"]))
        for item in frozen["files"]:
            checked({"path": str(PREPARATION / item["relative_path"]),
                     "bytes": item["bytes"], "sha256": item["sha256"]})
        self.source_digest = config["source_freeze_pin"]["sha256"]
        for pin in self.spec["core_sources"].values():
            checked(pin)
        checked(self.spec["native_elf"])
        checked(self.spec["native_profile"])
        checked(self.spec["numeric_profile"])
        for pin in self.spec["actor_identity"]["sources"].values():
            checked(pin)
        self.core = self.load_original_modules()
        self.actor_identity = self.spec["actor_identity"]
        self.scope_id = sha(canonical({"profile": self.digest, "source": self.source_digest,
                                      "mode": self.mode}))

    def load_original_modules(self):
        paths = [str(Path(p["path"]).parent) for p in self.spec["core_sources"].values()]
        for path in dict.fromkeys(paths):
            if path not in sys.path:
                sys.path.insert(0, path)
        modules = {}
        for name, pin in self.spec["core_sources"].items():
            module = importlib.import_module(name)
            need(Path(module.__file__).resolve() == Path(pin["path"]).resolve(),
                 "installed module origin")
            need(sha(read_regular(module.__file__)) == pin["sha256"], "installed module bytes")
            modules[name] = module
        return modules

    def artifact_bytes(self, name):
        need(name in self.spec["models"], "unregistered candidate")
        return checked(self.spec["models"][name])


def load_installed_profile(owner_dir):
    config = decode(read_regular(Path(owner_dir) / "installed.json"))
    need(config["schema"] == "hepta.research-f64-owner.installation.v1", "installation schema")
    return InstalledProfile(config)
