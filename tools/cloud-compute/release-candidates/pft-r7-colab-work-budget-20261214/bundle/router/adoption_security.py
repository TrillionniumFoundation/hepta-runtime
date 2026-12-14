"""Private evidence I/O and dedicated controller authorization for adoption.

The deployment's fixed private authority registration is the trust anchor.
Same-uid/root compromise is outside this file-ownership trust boundary. No
caller-supplied public key, authorization boolean or arbitrary evidence path
is an authority. All signing uses a new dedicated Mac key, never SSH keys.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import threading

from kaggle_transport import AdapterError

AUTHORITY_SCHEMA = "hepta-kaggle-adoption-authority-v1"
GRANT_SCHEMA = "hepta-kaggle-adoption-authorization-v1"
CONTROLLER_ID = "gui/501/org.trillionnium.hepta.runtime-controller"
MAC_CONFIG = "/Users/qianqi/.config/hepta-runtime-mac/runtime.json"
MAC_STATE = "/Users/qianqi/.local/state/hepta-runtime-mac"
MAC_CONFIG_SHA256 = "0e74611087fd297c5f1e4631656573242107b3d9d38e924762cc97e6b2e6ff2d"
MAX_GRANT_BYTES = 65536
_AUTHORITY_SEAL = object()
_HELD_LOCKS = threading.local()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def valid_id(value, limit=80):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0," + str(limit - 1) + "}", value) is not None


def unix_now():
    return int(dt.datetime.now(dt.timezone.utc).timestamp())


def failure(code):
    raise AdapterError(code, "Adoption evidence or authorization did not satisfy the fixed protocol.")


def strict_json(body):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value
    def constant(value):
        raise ValueError("nonfinite JSON number")
    try:
        return json.loads(body, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError):
        failure("ADOPTION_EVIDENCE_INVALID_JSON")


def _absolute(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or str(path) != os.path.normpath(str(path)):
        failure("ADOPTION_PATH_UNSAFE")
    return path


def private_directory(path, *, create=False, private=True):
    """Open every component without following links; check the private root."""
    path = _absolute(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        root_info = os.fstat(fd)
        if root_info.st_uid not in (0, os.geteuid()) or root_info.st_mode & 0o022:
            failure("ADOPTION_ANCESTOR_UNSAFE")
        for i, part in enumerate(path.parts[1:]):
            last = i == len(path.parts[1:]) - 1
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not (create and last):
                    failure("ADOPTION_PRIVATE_DIRECTORY_MISSING")
                os.mkdir(part, 0o700, dir_fd=fd)
                os.fsync(fd)
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
            ancestor = os.fstat(fd)
            if ancestor.st_uid not in (0, os.geteuid()) or ancestor.st_mode & 0o022:
                failure("ADOPTION_ANCESTOR_UNSAFE")
        info = os.fstat(fd)
        if (info.st_uid not in ((os.geteuid(),) if private else (0, os.geteuid())) or
                info.st_mode & (0o077 if private else 0o022)):
            failure("ADOPTION_PRIVATE_DIRECTORY_UNSAFE")
        return fd
    except OSError:
        os.close(fd)
        failure("ADOPTION_DIRECTORY_OPEN_UNSAFE")
    except BaseException:
        os.close(fd)
        raise


def read_private(path, *, limit=1024 * 1024):
    path = _absolute(path)
    parent = private_directory(path.parent)
    fd = None
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > limit):
            failure("ADOPTION_PRIVATE_FILE_UNSAFE")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(limit + 1)
        if len(body) > limit:
            failure("ADOPTION_EVIDENCE_BUDGET")
        return body
    except FileNotFoundError:
        failure("ADOPTION_ORIGINAL_EVIDENCE_MISSING")
    except OSError:
        failure("ADOPTION_PRIVATE_FILE_OPEN_UNSAFE")
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def read_trusted_code(path, expected_sha256, *, limit=1024 * 1024):
    """Read a fixed reviewed source through safe ancestors once, then hash it.

    Code may be 0644/0755 under safe 0755 directories. Private evidence has
    the stricter separate 0600/0700 policy. Callers compile these exact bytes.
    """
    path = _absolute(path)
    parent = private_directory(path.parent, private=False)
    fd = None
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or
                info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > limit):
            failure("ADOPTION_TRUSTED_CODE_UNSAFE")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(limit + 1)
        if len(body) > limit or sha(body) != expected_sha256:
            failure("ADOPTION_TRUSTED_CODE_CHANGED")
        return body
    finally:
        if fd is not None: os.close(fd)
        os.close(parent)


def json_private(path, *, limit=1024 * 1024):
    body = read_private(path, limit=limit)
    obj = strict_json(body)
    if not isinstance(obj, dict):
        failure("ADOPTION_EVIDENCE_INVALID_JSON")
    return obj, sha(body)


def create_private(path, body):
    """Create-only and fsync the file and its existing private directory."""
    path = _absolute(path)
    parent = private_directory(path.parent)
    fd = None
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(fd)
        os.fsync(parent)
    except FileExistsError:
        failure("ADOPTION_CREATE_ONLY_CONFLICT")
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def mkdir_private(path):
    fd = private_directory(path, create=True)
    os.close(fd)


@contextlib.contextmanager
def coordinated_lock(path, *, create=False):
    """Same-process nesting shares the original live lock; other processes block.

    The bridge and coordinator use this same helper. No CLI flag can assert
    that an external process already owns a lock.
    """
    path = _absolute(path)
    key = (os.getpid(), str(path))
    held = getattr(_HELD_LOCKS, "value", None)
    if held is None:
        held = _HELD_LOCKS.value = {}
    if key in held:
        os.fstat(held[key])
        yield
        return
    parent = private_directory(path.parent)
    fd = None
    try:
        flags = os.O_RDWR | os.O_NOFOLLOW
        if create:
            flags |= os.O_CREAT
        fd = os.open(path.name, flags, 0o600, dir_fd=parent)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.geteuid() or info.st_mode & 0o077):
            failure("ADOPTION_LOCK_UNSAFE")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            failure("ADOPTION_ACCOUNT_OR_TARGET_BUSY")
        held[key] = fd
        try:
            yield
        finally:
            held.pop(key, None)
            fcntl.flock(fd, fcntl.LOCK_UN)
    except FileNotFoundError:
        failure("ADOPTION_COORDINATION_LOCK_MISSING")
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


@dataclass(frozen=True)
class Authority:
    raw: bytes
    record_sha256: str
    _seal: object = None

    @property
    def data(self):
        return strict_json(self.raw)

    @property
    def controller_id(self):
        return self.data["controller_id"]

    @property
    def public_key_sha256(self):
        return sha(bytes.fromhex(self.data["public_key_hex"]))


def load_authority(path):
    data, record_sha = json_private(path, limit=16384)
    if (set(data) != {"schema", "controller_id", "public_key_hex", "mac_config_path",
                      "mac_config_sha256", "mac_state_path", "purpose"} or
            data.get("schema") != AUTHORITY_SCHEMA or
            data.get("controller_id") != CONTROLLER_ID or
            data.get("mac_config_path") != MAC_CONFIG or
            data.get("mac_config_sha256") != MAC_CONFIG_SHA256 or
            data.get("mac_state_path") != MAC_STATE or
            data.get("purpose") != "single-request-completed-test-target-adoption" or
            not isinstance(data.get("public_key_hex"), str) or
            not re.fullmatch(r"[0-9a-f]{64}", data["public_key_hex"])):
        failure("ADOPTION_AUTHORITY_UNREGISTERED")
    return Authority(canonical(data), record_sha, _AUTHORITY_SEAL)


def is_authority(value):
    return isinstance(value, Authority) and value._seal is _AUTHORITY_SEAL


def verify_signed_grant(envelope, authority, *, now=None, allow_expired=False):
    if not is_authority(authority):
        failure("ADOPTION_AUTHORITY_REQUIRED")
    if (not isinstance(envelope, dict) or set(envelope) != {"payload", "signature_hex"} or
            not isinstance(envelope["payload"], dict) or
            not isinstance(envelope["signature_hex"], str) or
            not re.fullmatch(r"[0-9a-f]{128}", envelope["signature_hex"])):
        failure("ADOPTION_SIGNATURE_REQUIRED")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        failure("ADOPTION_SIGNATURE_DEPENDENCY_MISSING")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(authority.data["public_key_hex"])).verify(
            bytes.fromhex(envelope["signature_hex"]), canonical(envelope["payload"]))
    except (ValueError, InvalidSignature):
        failure("ADOPTION_SIGNATURE_INVALID")
    grant = envelope["payload"]
    if (set(grant) != {"schema", "controller_id", "authority_sha256", "purpose", "grant_id",
                       "request_id", "issued_unix", "expires_unix", "target", "intent", "router_binding"} or
            grant.get("schema") != GRANT_SCHEMA or grant.get("controller_id") != authority.controller_id or
            grant.get("authority_sha256") != authority.record_sha256 or
            grant.get("purpose") != "adopt-one-completed-hepta-test-target-for-one-frozen-request"):
        failure("ADOPTION_AUTHORIZATION_SCOPE_MISMATCH")
    for key in ("grant_id", "request_id"):
        if not valid_id(grant.get(key)):
            failure("ADOPTION_AUTHORIZATION_ID_INVALID")
    observed = unix_now() if now is None else int(now)
    issued, expires = grant.get("issued_unix"), grant.get("expires_unix")
    if (type(issued) is not int or type(expires) is not int or expires <= issued or
            expires - issued > 3600 or issued > observed + 30):
        failure("ADOPTION_AUTHORIZATION_TIME_INVALID")
    if not allow_expired and observed >= expires:
        failure("ADOPTION_AUTHORIZATION_EXPIRED")
    return grant
