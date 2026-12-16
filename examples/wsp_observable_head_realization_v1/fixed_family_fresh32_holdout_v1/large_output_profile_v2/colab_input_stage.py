# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Private staging through an already bound, bounded ContentsClient.

One durable intent per original PUT; unknown writes are only observed. No auth,
allocation, kernel execution, deletion, or retry. Create-only writes assume an
exclusive task namespace and no external writer; no atomic HTTP PUT is claimed.
"""
from contextlib import contextmanager
import base64, fcntl, hashlib, json, os, re, stat, time, uuid
from pathlib import Path

MAX_TOTAL = 32 * 1024 * 1024
MAX_MANIFEST, MAX_STATE, MAX_FILES = 131072, 262144, 32
HEX = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\Z")

class StageError(Exception):
    """Only fixed credential-free codes leave this module."""

def need(ok, code):
    if not ok:
        raise StageError(code)


READBACK_ERROR_CODES = frozenset({
    "INPUT_REMOTE_NOT_FILE", "INPUT_REMOTE_ENCODING",
    "INPUT_REMOTE_ENCODING_SIZE", "INPUT_REMOTE_NONCANONICAL_BASE64",
    "INPUT_REMOTE_BYTES_MISMATCH",
})

def decode_readback_base64(content, size):
    """Accept canonical Base64 with only bounded ASCII LF or CRLF folding.

    Jupyter FileContentsManager uses base64.encodebytes (76-column LF).
    Removing only LF/CRLF is not permissive whitespace/character decoding.
    The declared raw size bounds encoded storage before any decoding.
    """
    need(type(content) is str and type(size) is int and 0 <= size <= MAX_TOTAL,
         "INPUT_REMOTE_ENCODING")
    encoded_size = 4 * ((size + 2) // 3)
    # A terminal line break is allowed, including a short final line.
    # At most the overhead of standard 76-column CRLF folding is accepted.
    max_chars = encoded_size + 2 * ((encoded_size + 75) // 76)
    need(len(content) <= max_chars, "INPUT_REMOTE_ENCODING_SIZE")
    try:
        encoded = content.encode("ascii")
    except UnicodeError:
        raise StageError("INPUT_REMOTE_ENCODING") from None
    unfolded = encoded.replace(b"\r\n", b"\n")
    need(b"\r" not in unfolded, "INPUT_REMOTE_ENCODING")
    compact = unfolded.replace(b"\n", b"")
    need(len(compact) == encoded_size, "INPUT_REMOTE_ENCODING_SIZE")
    try:
        raw = base64.b64decode(compact, validate=True)
    except (ValueError, TypeError):
        raise StageError("INPUT_REMOTE_ENCODING") from None
    need(base64.b64encode(raw) == compact,
         "INPUT_REMOTE_NONCANONICAL_BASE64")
    return raw

def readback_metadata(value, size):
    """Credential-free facts from an already returned Contents JSON model."""
    is_map = isinstance(value, dict)
    content = value.get("content") if is_map else None
    fmt = value.get("format") if is_map else None
    kind = value.get("type") if is_map else None
    result = {
        "layer": "returned_contents_json",
        "expected_bytes": size,
        "model_type": kind if kind in ("file", "directory") else "other",
        "format": fmt if fmt in ("text", "base64") else "other",
        "content_type": "str" if type(content) is str else "other",
        "http_status": None,
        "wire_response_bytes": None,
    }
    if type(content) is str:
        result.update(content_characters=len(content),
                      LF_count=content.count("\n"), CR_count=content.count("\r"))
    return result

def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, "INPUT_DUPLICATE_JSON_KEY")
        out[k] = v
    return out

def parse(raw):
    def nonfinite(_):
        raise StageError("INPUT_NONFINITE_JSON")
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)
    except (ValueError, TypeError, UnicodeError):
        raise StageError("INPUT_INVALID_JSON") from None

def stable(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def safe_path(path):
    p = Path(path)
    need(p.is_absolute() and p.resolve() == p, "INPUT_LOCAL_PATH_UNSAFE")
    return p

def read_regular(path, cap):
    p = safe_path(path)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1
             and a.st_uid == os.geteuid() and not a.st_mode & 0o077,
             "INPUT_LOCAL_FILE_UNSAFE")
        need(0 <= a.st_size <= cap, "INPUT_LOCAL_FILE_TOO_LARGE")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(cap + 1)
        need(len(raw) == a.st_size and stable(a) == stable(os.fstat(fd))
             == stable(p.lstat()), "INPUT_LOCAL_FILE_CHANGED")
        return raw
    finally:
        os.close(fd)

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def private_dir(path, create=False):
    p = safe_path(path)
    if create:
        p.mkdir(mode=0o700)
        syncdir(p.parent)
    a = p.lstat()
    need(stat.S_ISDIR(a.st_mode) and a.st_uid == os.geteuid()
         and not a.st_mode & 0o077, "INPUT_STATE_DIRECTORY_UNSAFE")
    return p

def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(raw)
            f.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    syncdir(Path(path).parent)

def save_state(path, value):
    raw = canonical(value) + b"\n"
    need(len(raw) <= MAX_STATE, "INPUT_STATE_TOO_LARGE")
    tmp = path.parent / (".state-" + uuid.uuid4().hex)
    write_new(tmp, raw)
    os.replace(tmp, path)
    syncdir(path.parent)

def read_manifest(path, expected_sha, task):
    raw = read_regular(path, MAX_MANIFEST)
    need(isinstance(expected_sha, str) and HEX.fullmatch(expected_sha)
         and digest(raw) == expected_sha, "INPUT_MANIFEST_HASH")
    m = parse(raw)
    need(isinstance(m, dict) and set(m) == {
        "schema", "owning_task", "is_private", "license_name", "total_bytes", "files"
    }, "INPUT_MANIFEST_SCHEMA")
    need(m["schema"] == "hepta-private-input-manifest-v1"
         and m["owning_task"] == task and m["is_private"] is True,
         "INPUT_MANIFEST_OWNER")
    need(isinstance(m["license_name"], str)
         and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", m["license_name"]),
         "INPUT_MANIFEST_LICENSE")
    need(isinstance(m["files"], list) and 1 <= len(m["files"]) <= MAX_FILES,
         "INPUT_MANIFEST_COUNT")
    names, total = set(), 0
    for r in m["files"]:
        need(isinstance(r, dict) and set(r) == {"name", "path", "bytes", "sha256"},
             "INPUT_MANIFEST_ROW")
        n = r["name"]
        need(isinstance(n, str) and NAME.fullmatch(n) and n not in names
             and n not in {"OWNER.json", "MANIFEST.json", "STATE.json"},
             "INPUT_MANIFEST_NAME")
        names.add(n)
        need(type(r["bytes"]) is int and 0 < r["bytes"] <= MAX_TOTAL,
             "INPUT_MANIFEST_SIZE")
        need(isinstance(r["sha256"], str) and HEX.fullmatch(r["sha256"]),
             "INPUT_MANIFEST_SHA")
        safe_path(r["path"])
        total += r["bytes"]
    need(type(m["total_bytes"]) is int and m["total_bytes"] == total
         and total <= MAX_TOTAL, "INPUT_MANIFEST_TOTAL")
    return raw, m

def remote_root(task, manifest_sha):
    need(isinstance(task, str) and ID.fullmatch(task), "INPUT_TASK_ID")
    need(isinstance(manifest_sha, str) and HEX.fullmatch(manifest_sha),
         "INPUT_MANIFEST_SHA")
    return "/content/hepta_inputs_" + digest(canonical([task, manifest_sha]))[:40]

def check_context(c, job, profile, manifest_sha):
    keys = {"schema", "task_id", "provider_request_id", "provision_key",
            "account_identity_sha256", "task_intent_sha256", "manifest_sha256",
            "job_id", "code_sha256", "payload_sha256", "profile_hash",
            "endpoint", "kernel_id", "session_id", "router_account_lock"}
    need(isinstance(c, dict) and set(c) == keys
         and c["schema"] == "hepta-colab-private-input-context-v1",
         "INPUT_CONTEXT_SCHEMA")
    for k in ("task_id", "provider_request_id", "provision_key", "job_id"):
        need(isinstance(c[k], str) and ID.fullmatch(c[k]), "INPUT_CONTEXT_ID")
    for k in ("account_identity_sha256", "task_intent_sha256", "manifest_sha256",
              "code_sha256", "payload_sha256", "profile_hash"):
        need(isinstance(c[k], str) and HEX.fullmatch(c[k]), "INPUT_CONTEXT_SHA")
    need(c["manifest_sha256"] == manifest_sha, "INPUT_CONTEXT_MANIFEST")
    need(job["idempotency_key"] == c["provider_request_id"]
         and job["state"] == "queued" and job["submit_attempts"] == 0,
         "INPUT_JOB_NOT_UNSTARTED")
    for k in ("job_id", "code_sha256", "payload_sha256", "profile_hash",
              "endpoint", "kernel_id", "session_id"):
        need(job[k] == c[k], "INPUT_CONTEXT_JOB_MISMATCH")
    need(profile.fingerprint == c["profile_hash"], "INPUT_PROFILE_HASH")
    for k in ("endpoint", "kernel_id", "session_id"):
        need(getattr(profile, k) == c[k], "INPUT_PROFILE_IDENTITY")
    email = getattr(profile, "expected_account_email", None)
    need(isinstance(email, str) and email.strip()
         and digest(("colab:" + email.strip().casefold()).encode())
         == c["account_identity_sha256"], "INPUT_ACCOUNT_IDENTITY")
    lock = c["router_account_lock"]
    need(isinstance(lock, dict) and set(lock) == {"path", "device", "inode"},
         "INPUT_ACCOUNT_LOCK_SCHEMA")
    safe_path(lock["path"])
    need(type(lock["device"]) is int and type(lock["inode"]) is int,
         "INPUT_ACCOUNT_LOCK_IDENTITY")

def require_router_lease(c, fd):
    need(type(fd) is int and fd >= 3, "INPUT_ROUTER_LEASE_FD")
    lock = c["router_account_lock"]
    wanted = (lock["device"], lock["inode"])
    st = os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
         and st.st_uid == os.geteuid() and not st.st_mode & 0o077
         and (st.st_dev, st.st_ino) == wanted, "INPUT_ROUTER_LEASE_UNSAFE")
    probe = os.open(lock["path"], os.O_RDONLY | os.O_NOFOLLOW)
    try:
        ps = os.fstat(probe)
        need((ps.st_dev, ps.st_ino) == wanted, "INPUT_ROUTER_LEASE_PATH")
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            fcntl.flock(probe, fcntl.LOCK_UN)
            raise StageError("INPUT_ROUTER_LEASE_NOT_HELD")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StageError("INPUT_ROUTER_LEASE_NOT_OWNED") from None
    finally:
        os.close(probe)

class Stage:
    def __init__(self, root, context, manifest_raw, manifest, contents):
        self.root, self.c = Path(root), context
        self.raw, self.m, self.contents = manifest_raw, manifest, contents
        self.remote = remote_root(context["task_id"], digest(manifest_raw))
        self.path = self.root / "STATE.json"
        self.owner = canonical({
            "schema": "hepta-colab-private-remote-owner-v1",
            "context": {k: v for k, v in context.items() if k != "router_account_lock"},
            "remote_root": self.remote,
            "files": [{k: r[k] for k in ("name", "bytes", "sha256")}
                      for r in manifest["files"]],
        }) + b"\n"

    @contextmanager
    def locked(self, observe_only):
        parent = private_dir(self.root.parent)
        fd = os.open(parent / (self.root.name + ".lock"),
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            st = os.fstat(fd)
            need(st.st_nlink == 1 and st.st_uid == os.geteuid()
                 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077,
                 "INPUT_STAGE_LOCK_UNSAFE")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StageError("INPUT_STAGE_BUSY") from None
            if not self.root.exists():
                need(not observe_only, "INPUT_STAGE_NOT_PREPARED")
                private_dir(self.root, create=True)
            private_dir(self.root)
            yield
        finally:
            os.close(fd)

    def initialize(self, observe_only):
        if self.path.exists():
            s = parse(read_regular(self.path, MAX_STATE))
            need(isinstance(s, dict) and s.get("schema") == "hepta-colab-stage-v1"
                 and s.get("context") == self.c
                 and s.get("manifest_sha256") == digest(self.raw)
                 and s.get("owner_sha256") == digest(self.owner)
                 and s.get("remote_root") == self.remote, "INPUT_STAGE_CHANGED")
            expected = {"__directory__", "OWNER.json"} | {
                r["name"] for r in self.m["files"]}
            need(isinstance(s.get("effects"), dict)
                 and set(s["effects"]) <= expected
                 and isinstance(s.get("events"), list), "INPUT_STATE_SCHEMA")
            for e in s["effects"].values():
                need(isinstance(e, dict) and e.get("write_attempts") == 1
                     and e.get("status") in {"started", "unknown", "confirmed"},
                     "INPUT_STATE_EFFECT")
            return s
        need(not observe_only, "INPUT_STAGE_NOT_PREPARED")
        need(not list(self.root.iterdir()), "INPUT_PARTIAL_LOCAL_PREPARATION")
        write_new(self.root / "MANIFEST.json", self.raw)
        write_new(self.root / "OWNER.json", self.owner)
        for r in self.m["files"]:
            raw = read_regular(r["path"], r["bytes"])
            need(len(raw) == r["bytes"] and digest(raw) == r["sha256"],
                 "INPUT_SOURCE_MISMATCH")
            write_new(self.root / r["name"], raw)
        s = {"schema": "hepta-colab-stage-v1", "context": self.c,
             "manifest_sha256": digest(self.raw), "owner_sha256": digest(self.owner),
             "remote_root": self.remote, "status": "LOCAL_SNAPSHOT_READY",
             "effects": {}, "events": []}
        save_state(self.path, s)
        return s

    def save(self, s, event, name=None):
        s["events"].append({"event": event, "name": name, "time": time.monotonic()})
        need(len(s["events"]) <= 512, "INPUT_EVENT_LIMIT")
        save_state(self.path, s)

    def metadata(self, path):
        try:
            v = self.contents.list_dir(path)
        except FileNotFoundError:
            return None
        need(isinstance(v, dict), "INPUT_REMOTE_METADATA_SCHEMA")
        return v

    def readback(self, name, size, expected_sha):
        v = self.contents._request("GET", self.remote + "/" + name,
                                   params={"content": "1"})
        details = readback_metadata(v, size)
        try:
            need(isinstance(v, dict) and v.get("type") == "file",
                 "INPUT_REMOTE_NOT_FILE")
            if v.get("format") == "base64":
                raw = decode_readback_base64(v.get("content"), size)
            elif v.get("format") == "text" and type(v.get("content")) is str:
                need(len(v["content"]) <= size, "INPUT_REMOTE_ENCODING_SIZE")
                try:
                    raw = v["content"].encode("utf-8")
                except UnicodeError:
                    raise StageError("INPUT_REMOTE_ENCODING") from None
            else:
                raise StageError("INPUT_REMOTE_ENCODING")
            details.update(decoded_bytes=len(raw), decoded_sha256=digest(raw))
            need(len(raw) == size and details["decoded_sha256"] == expected_sha,
                 "INPUT_REMOTE_BYTES_MISMATCH")
            return {"bytes": size, "sha256": expected_sha}
        except StageError as exc:
            exc.readback_metadata = details
            raise

    def directory(self, complete=False):
        v = self.metadata(self.remote)
        need(v is not None and v.get("type") == "directory"
             and isinstance(v.get("content"), list), "INPUT_REMOTE_DIRECTORY_MISSING")
        expected = {"OWNER.json"} | {r["name"] for r in self.m["files"]}
        names = []
        for r in v["content"]:
            need(isinstance(r, dict) and r.get("type") == "file"
                 and r.get("name") in expected, "INPUT_REMOTE_UNEXPECTED_ENTRY")
            names.append(r["name"])
        need(len(names) == len(set(names)), "INPUT_REMOTE_DUPLICATE_ENTRY")
        if complete:
            need(set(names) == expected, "INPUT_REMOTE_DIRECTORY_INCOMPLETE")

    def observe_effect(self, s, name):
        e = s["effects"][name]
        if e["status"] == "confirmed":
            return True
        try:
            if name == "__directory__":
                self.directory()
                seen = {"type": "directory"}
            elif name == "OWNER.json":
                seen = self.readback(name, len(self.owner), digest(self.owner))
            else:
                r = next(r for r in self.m["files"] if r["name"] == name)
                seen = self.readback(name, r["bytes"], r["sha256"])
        except Exception as exc:
            e["status"], e["error_type"] = "unknown", type(exc).__name__
            code = exc.args[0] if isinstance(exc, StageError) and len(exc.args) == 1 else None
            e["error_code"] = code if type(code) is str and code in READBACK_ERROR_CODES else "INPUT_READBACK_UNCLASSIFIED"
            if isinstance(exc, StageError) and hasattr(exc, "readback_metadata"):
                e["readback_metadata"] = exc.readback_metadata
            s["status"] = "RECONCILIATION_REQUIRED"
            self.save(s, "original_write_not_confirmed", name)
            return False
        e["status"], e["observation"] = "confirmed", seen
        self.save(s, "original_write_observed", name)
        return True

    def effect(self, s, name, operation):
        if name in s["effects"]:
            return self.observe_effect(s, name)
        target = self.remote if name == "__directory__" else self.remote + "/" + name
        need(self.metadata(target) is None, "INPUT_REMOTE_TARGET_ALREADY_EXISTS")
        s["effects"][name] = {"status": "started", "write_attempts": 1}
        s["status"] = "WRITE_PENDING"
        self.save(s, "write_intent_durable", name)
        try:
            operation()
        except BaseException as exc:
            s["effects"][name].update(status="unknown", error_type=type(exc).__name__)
            s["status"] = "RECONCILIATION_REQUIRED"
            self.save(s, "write_outcome_unknown", name)
            return False
        return self.observe_effect(s, name)

    def receipt(self, s):
        return {
            "schema": "hepta-colab-private-input-receipt-v1",
            "status": s["status"], "context": self.c, "remote_root": self.remote,
            "manifest_sha256": digest(self.raw),
            "files": [{k: r[k] for k in ("name", "bytes", "sha256")}
                      for r in self.m["files"]], "total_bytes": self.m["total_bytes"],
            "effects": s["effects"],
            "remote_effect_unknown": any(e["status"] != "confirmed"
                                         for e in s["effects"].values()),
            "no_kernel_execution": True, "no_remote_delete": True,
            "namespace_precondition": "exclusive task runtime; no external writer",
            "atomic_conditional_PUT_claimed": False,
        }

    def advance(self, observe_only=False):
        with self.locked(observe_only):
            s = self.initialize(observe_only)
            if observe_only:
                for name in list(s["effects"]):
                    self.observe_effect(s, name)
            else:
                if not self.effect(s, "__directory__", lambda:
                        self.contents._request("PUT", self.remote,
                                               json_data={"type": "directory"})):
                    return self.receipt(s)
                self.directory()
                if not self.effect(s, "OWNER.json", lambda:
                        self.contents.upload(str(self.root / "OWNER.json"),
                                             self.remote + "/OWNER.json")):
                    return self.receipt(s)
                for r in self.m["files"]:
                    raw = read_regular(self.root / r["name"], r["bytes"])
                    need(len(raw) == r["bytes"] and digest(raw) == r["sha256"],
                         "INPUT_SNAPSHOT_CHANGED")
                    if not self.effect(s, r["name"], lambda row=r:
                            self.contents.upload(str(self.root / row["name"]),
                                                 self.remote + "/" + row["name"])):
                        return self.receipt(s)
            expected = {"__directory__", "OWNER.json"} | {
                r["name"] for r in self.m["files"]}
            if (set(s["effects"]) == expected
                    and all(e["status"] == "confirmed" for e in s["effects"].values())):
                self.directory(complete=True)
                self.readback("OWNER.json", len(self.owner), digest(self.owner))
                s["status"] = "READY_FOR_EXECUTION"
                self.save(s, "all_original_bytes_verified")
            return self.receipt(s)

