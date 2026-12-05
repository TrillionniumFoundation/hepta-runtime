"""Native artifact byte custody for the independent workspace profile.

Only the installed artifact image computes payload hashes and publishes/gets
payloads. Code hashes, transport evidence, JSON selection and loading remain
host responsibilities. This module cannot qualify an installed parent.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha1, sha256
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import time
import types

MAX_PAYLOAD = 64 << 20
NATIVE_SECONDS = 20
CLEANUP_SECONDS = 3
CPU_SECONDS = 10
MEMORY_BYTES = 256 << 20
OWNER_SHA256 = "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"
PROTOCOL_BLOB = "2f450cb977a3f80be4e86acd1129f509d3c04084"
OWNER_SCHEMA = "hepta.hia.selfhost-process-owner.v1"
_OPERATIONS = {"store-put": 4, "store-get": 5, "store-hash": 6}


class UnknownArtifact(RuntimeError):
    """An invocation may have run; its original identity must not be replayed."""


class NativeRefusal(RuntimeError):
    """The original HIA acknowledgement explicitly reports a settled refusal."""
    def __init__(self, result, acknowledgement):
        super().__init__("native artifact refused; the original call is retained")
        self.result = result
        self.acknowledgement = acknowledgement


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def exact_json(raw):
    require(type(raw) is bytes, "JSON bytes required")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def digest(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None,
            "exact lower hexadecimal digest required")
    return value


def full_stat(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink, value.st_uid,
            value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def absolute(value):
    require(isinstance(value, (str, Path)), "absolute path required")
    value = os.fspath(value)
    require(value.startswith("/") and "\0" not in value
            and all(part not in (".", "..") for part in value.split("/")),
            "unambiguous absolute path required")
    return Path(value)


def pin(raw):
    require(type(raw) is bytes, "complete bytes required")
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def load_protocol(path, captures):
    """Load only the exact original pure transport parser, never a payload verifier."""
    path = absolute(path)
    raw = captures.file(path, maximum=1 << 20, mode=0o644, raw=True)
    require(sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == PROTOCOL_BLOB,
            "original artifact transport parser differs")
    name = "_hia_workspace_artifact_protocol_" + PROTOCOL_BLOB
    require(name not in sys.modules, "protocol module already selected")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        require(captures.file(path, maximum=1 << 20, mode=0o644, raw=True) == raw,
                "artifact protocol changed during import")
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def native_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))


def create(path, raw, mode=0o400):
    """Private command/evidence output, not the content-addressed payload store."""
    require(type(raw) is bytes, "private evidence bytes required")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        view = memoryview(raw)
        while view:
            size = os.write(fd, view)
            require(size > 0, "short private evidence write")
            view = view[size:]
        os.fsync(fd)
    finally:
        os.close(fd)


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def owner_interval(raw, *, now_ns, maximum_seconds):
    request = exact_json(raw)
    require(type(request) is dict and request.get("schema") == OWNER_SCHEMA,
            "original owner request absent")
    start, end = request.get("started_ns"), request.get("deadline_ns")
    seconds = request.get("qualification_seconds")
    require(type(now_ns) is int and type(start) is int and type(end) is int
            and 0 <= start <= now_ns < end
            and type(maximum_seconds) is int and maximum_seconds in (20, 1800)
            and type(seconds) in (int, float) and not isinstance(seconds, bool)
            and 0 < seconds <= maximum_seconds
            and 0 < end - start <= maximum_seconds * 1_000_000_000
            and seconds == (end - start) / 1e9
            and type(request.get("cleanup_seconds")) is int
            and request["cleanup_seconds"] == CLEANUP_SECONDS
            and request.get("implementation_sha256") == OWNER_SHA256,
            "original owner interval or implementation differs")
    return request


class LiveOwner:
    """The current direct parent must be the exact already-running original owner."""
    def __init__(self, owner_path, request_path, request_sha256, captures, *, maximum_seconds=1800):
        self.owner_path, self.request_path = absolute(owner_path), absolute(request_path)
        self.captures = captures
        self.request_sha256 = digest(request_sha256)
        self.maximum_seconds = maximum_seconds
        self.boot = boot_id()
        self.pid, self.ppid = os.getpid(), os.getppid()
        raw = captures.file(self.request_path, maximum=262144, raw=True)
        require(pin(raw)["sha256"] == self.request_sha256, "original owner request bytes differ")
        self.request_raw = raw
        self.request = owner_interval(raw, now_ns=time.monotonic_ns(), maximum_seconds=maximum_seconds)
        require(pin(captures.file(self.owner_path, maximum=1 << 20, raw=True))["sha256"] == OWNER_SHA256,
                "original owner full source differs")
        self.command = Path("/proc/" + str(self.ppid) + "/cmdline").read_bytes()
        parts = self.command.rstrip(b"\0").split(b"\0")
        wanted = [os.fsencode(self.owner_path), b"--request", os.fsencode(self.request_path),
                  b"--request-sha256", self.request_sha256.encode()]
        require(parts[-5:] == wanted and parts[1:4] == [b"-I", b"-S", b"-B"],
                "current direct parent is not this original supervisor")
        self.parent_stat = Path("/proc/" + str(self.ppid) + "/stat").read_bytes()
        self.parent_start = self.parent_stat.rsplit(b")", 1)[1].split()[19]
        self.check()

    def check(self):
        require(os.getpid() == self.pid and os.getppid() == self.ppid and boot_id() == self.boot,
                "original owner process or clock domain changed")
        require(Path("/proc/" + str(self.ppid) + "/cmdline").read_bytes() == self.command,
                "original supervisor command changed")
        observed = Path("/proc/" + str(self.ppid) + "/stat").read_bytes()
        require(observed.rsplit(b")", 1)[1].split()[19] == self.parent_start,
                "original supervisor identity changed")
        require(self.captures.file(self.request_path, maximum=262144, raw=True) == self.request_raw,
                "original absolute deadline request changed")
        owner_interval(self.request_raw, now_ns=time.monotonic_ns(), maximum_seconds=self.maximum_seconds)
        return self.request["deadline_ns"]


@dataclass(frozen=True)
class NativeResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    record: dict


def closed_owner(result, request, request_raw, supervisor_pid, supervisor_returncode):
    """Only actual complete owner output can close a bounded command."""
    require(type(result) is dict, "owner result unavailable")
    cleanup = result.get("cleanup", {})
    require(result.get("schema") == OWNER_SCHEMA
            and result.get("request_sha256") == pin(request_raw)["sha256"]
            and result.get("implementation_sha256") == OWNER_SHA256
            and type(result.get("supervisor_pid")) is int
            and result["supervisor_pid"] == supervisor_pid
            and type(supervisor_returncode) is int
            and supervisor_returncode in (0, 1)
            and result.get("qualification_started") is True
            and result.get("subreaper_enabled") is True
            and result.get("exit_observed_before_deadline") is True
            and result.get("timed_out") is False
            and result.get("event_overflow") is False
            and result.get("interrupted_signals") == []
            and "owner_error" not in result
            and type(result.get("returncode")) is int
            and result["status"] == ("OWNED_PROCESS_COMPLETED" if result["returncode"] == 0 else "QUALIFICATION_FAILED")
            and supervisor_returncode == (0 if result["returncode"] == 0 else 1)
            and cleanup.get("complete") is True and cleanup.get("observed_echild") is True
            and cleanup.get("leader_reaped") is True and cleanup.get("deadline_exceeded") is False
            and cleanup.get("remaining_direct_children") == [] and cleanup.get("errors") == []
            and result.get("qualification_seconds") == request["qualification_seconds"]
            and result.get("cleanup_seconds") == CLEANUP_SECONDS,
            "original native owner/exit/cleanup is incomplete")
    exit_rows = [row for row in result.get("events", [])
                 if row.get("kind") == "qualification_exit_observed"]
    require(len(exit_rows) == 1 and type(exit_rows[0].get("monotonic_ns")) is int
            and request["started_ns"] <= exit_rows[0]["monotonic_ns"] < request["deadline_ns"],
            "native exit was not observed in the original work interval")


# The fixed shim transports already-bound code and stdin to one native exec.
# It never hashes, decodes, copies to a persistent CAS name, or interprets a payload.
NATIVE_SHIM = r'''
import fcntl,hashlib,json,os,resource,stat,sys
manifest_path,expected=sys.argv[1:]
raw=open(manifest_path,'rb').read()
if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('shim request changed')
record=json.loads(raw)
def stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def opened(name,wanted):
 fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 if stamp(os.fstat(fd))!=wanted:os.close(fd);raise ValueError('private input physical bytes changed')
 return fd
image=opened(record['image'],record['image_physical'])
source=b''
while True:
 chunk=os.read(image,65536)
 if not chunk:break
 source+=chunk
if stamp(os.fstat(image))!=record['image_physical']:raise ValueError('image changed')
os.close(image)
if hashlib.sha256(source).hexdigest()!=record['image_sha256']:raise ValueError('image full bytes changed')
fd=os.memfd_create('hia-workspace-bound-code',os.MFD_ALLOW_SEALING)
view=memoryview(source)
while view:
 n=os.write(fd,view)
 if n<=0:raise ValueError('short code write')
 view=view[n:]
fcntl.fcntl(fd,1033,15)
if fcntl.fcntl(fd,1034)&15!=15 or os.pread(fd,len(source)+1,0)!=source:raise ValueError('code seal differs')
stdin=opened(record['stdin'],record['stdin_physical'])
os.dup2(stdin,0);os.close(stdin)
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_CPU,(10,10))
resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
os.set_inheritable(fd,True)
target='/proc/self/fd/'+str(fd)
argv=[target]+record['arguments']
if record['trace'] is not None:
 tracer,trace=record['trace']
 argv=[tracer,'-f','-e','trace=execve,execveat,open,openat,openat2,clone,clone3,fork,vfork','-o',trace]+argv
 target=tracer
os.execve(target,argv,{'PATH':''})
'''


class OwnedCalls:
    """New 20-second commands spend the existing aggregate's remaining interval."""
    def __init__(self, live_owner, output, captures):
        require(type(live_owner) is LiveOwner and live_owner.maximum_seconds == 1800,
                "already-running aggregate owner required")
        self.live, self.captures = live_owner, captures
        self.output = absolute(output)
        self.output.mkdir(mode=0o700)
        self.rows = []
        self.unknown = False
        self.shim = self.output / "native-shim.py"
        create(self.shim, NATIVE_SHIM.encode())
        self.captures.file(self.shim, maximum=1 << 20, mode=0o400, raw=True)

    def _owned(self, directory, command, started_ns):
        limit = min(self.live.check(), started_ns + NATIVE_SECONDS * 1_000_000_000)
        require(time.monotonic_ns() < limit, "original native work interval exhausted before dispatch")
        request = {"schema": OWNER_SCHEMA, "command": command, "cwd": str(directory), "env": {"PATH": ""},
            "stdout_path": str(directory / "stdout"), "stderr_path": str(directory / "stderr"),
            "receipt_path": str(directory / "owner.json"), "parent_pid": os.getpid(),
            "started_ns": started_ns, "deadline_ns": limit,
            "qualification_seconds": (limit - started_ns) / 1e9, "cleanup_seconds": CLEANUP_SECONDS,
            "implementation_sha256": OWNER_SHA256}
        raw = encoded(request)
        request_path = directory / "owner.json.request.json"
        create(request_path, raw)
        for name in ("stdout", "stderr", "owner.stdout", "owner.stderr"):
            create(directory / name, b"", 0o600)
        row = {"index": len(self.rows), "directory": str(directory), "request": pin(raw),
               "original_absolute_deadline_ns": self.live.request["deadline_ns"],
               "started_ns": started_ns, "deadline_ns": limit, "status": "UNKNOWN"}
        self.rows.append(row)  # Preserve the original identity before the possible handoff.
        try:
            with (directory / "owner.stdout").open("ab", buffering=0) as out, \
                    (directory / "owner.stderr").open("ab", buffering=0) as err:
                process = subprocess.Popen([sys.executable, "-I", "-S", "-B", str(self.live.owner_path),
                    "--request", str(request_path), "--request-sha256", pin(raw)["sha256"]],
                    stdin=subprocess.DEVNULL, stdout=out, stderr=err, close_fds=True, start_new_session=True)
            row["supervisor_pid"] = process.pid
            remaining = (limit + CLEANUP_SECONDS * 1_000_000_000 - time.monotonic_ns()) / 1e9
            if remaining <= 0:
                raise subprocess.TimeoutExpired(process.args, 0)
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                process.send_signal(signal.SIGTERM)
                raise UnknownArtifact("original owner still unconfirmed; no replay or renewed cleanup wait")
            owner_raw = self.captures.file(directory / "owner.json", maximum=4 << 20, raw=True)
            owner = exact_json(owner_raw)
            closed_owner(owner, request, raw, process.pid, process.returncode)
            require(self.captures.file(request_path, maximum=262144, raw=True) == raw,
                    "native original request changed")
            stdout = self.captures.file(directory / "stdout", maximum=MAX_PAYLOAD + 4096, raw=True)
            stderr = self.captures.file(directory / "stderr", maximum=1 << 20, raw=True)
            for name in ("owner.stdout", "owner.stderr"):
                require(self.captures.file(directory / name, maximum=1 << 20, raw=True) == b"",
                        "native supervisor emitted unexpected bytes")
            self.live.check()
            row.update(status="CLOSED", returncode=owner["returncode"], owner=pin(owner_raw),
                       stdout=pin(stdout), stderr=pin(stderr), cleanup=owner["cleanup"])
            return NativeResult(owner["returncode"], stdout, stderr, row)
        except BaseException as error:
            self.unknown = True
            row["error"] = {"type": type(error).__name__, "message": str(error)}
            raise UnknownArtifact("native invocation remains UNKNOWN; original row retained") from error

    def native(self, code, arguments, payload, *, trace=None):
        require(not self.unknown, "unknown original invocation blocks further commands")
        require(type(code) is bytes and 64 <= len(code) <= MAX_PAYLOAD
                and type(payload) is bytes and len(payload) <= MAX_PAYLOAD + 16
                and type(arguments) is list
                and all(type(x) is str and "\0" not in x for x in arguments),
                "bounded native invocation required")
        started = time.monotonic_ns()
        self.live.check()
        directory = self.output / ("call-%04d" % len(self.rows))
        directory.mkdir(mode=0o700)
        image, stdin = directory / "image", directory / "stdin"
        create(image, code)
        create(stdin, payload)
        self.captures.file(image, maximum=MAX_PAYLOAD, mode=0o400, raw=True)
        self.captures.file(stdin, maximum=MAX_PAYLOAD + 16, mode=0o400, raw=True)
        if trace is not None:
            trace = [str(absolute(trace)), str(directory / "trace")]
        request = {"image": str(image), "image_sha256": pin(code)["sha256"],
                   "image_physical": list(full_stat(image.stat(follow_symlinks=False))),
                   "stdin": str(stdin), "stdin_physical": list(full_stat(stdin.stat(follow_symlinks=False))),
                   "arguments": arguments, "trace": trace}
        raw = encoded(request)
        manifest = directory / "shim.json"
        create(manifest, raw)
        result = self._owned(directory, [sys.executable, "-I", "-S", "-B", str(self.shim),
                             str(manifest), pin(raw)["sha256"]], started)
        try:
            require(self.captures.file(image, maximum=MAX_PAYLOAD, raw=True) == code
                    and self.captures.file(stdin, maximum=MAX_PAYLOAD + 16, raw=True) == payload
                    and self.captures.file(manifest, maximum=1 << 20, raw=True) == raw,
                    "native code or original payload evidence changed")
            if trace is not None:
                trace_raw = self.captures.file(trace[1], maximum=8 << 20, raw=True)
                require(trace_raw.count(b"execve(") == 1
                        and all(x not in trace_raw for x in (b"execveat(", b"open(", b"openat(", b"openat2(",
                                                          b"clone(", b"clone3(", b"fork(", b"vfork(")),
                        "native compiler/linker used a hosted file or child")
                result.record["trace"] = {"path": trace[1], **pin(trace_raw)}
            return result
        except BaseException as error:
            self.unknown = True
            result.record["status"] = "UNKNOWN"
            result.record["terminal_readback_error"] = {"type": type(error).__name__, "message": str(error)}
            raise UnknownArtifact("native terminal readback incomplete; no replay") from error

    def python(self, script, value):
        """One fresh replay process; its store-get and loading share this same 20s."""
        require(not self.unknown and type(script) is str and 0 < len(script) <= 32768,
                "bounded fresh replay source required")
        started = time.monotonic_ns()
        self.live.check()
        directory = self.output / ("call-%04d" % len(self.rows))
        directory.mkdir(mode=0o700)
        raw = encoded(value)
        require(len(raw) <= 8 << 20, "replay input envelope exceeds fixed source/metadata bound")
        manifest = directory / "replay.json"
        create(manifest, raw)
        self.captures.file(manifest, maximum=8 << 20, mode=0o400, raw=True)
        result = self._owned(directory, [sys.executable, "-I", "-S", "-B", "-c", script,
            str(manifest), pin(raw)["sha256"], str(directory / "owner.json.request.json")], started)
        try:
            require(self.captures.file(manifest, maximum=8 << 20, raw=True) == raw,
                    "fresh replay complete original input changed")
            return result
        except BaseException as error:
            self.unknown = True
            result.record["status"] = "UNKNOWN"
            result.record["terminal_readback_error"] = {"type": type(error).__name__, "message": str(error)}
            raise UnknownArtifact("fresh replay input changed; no replay") from error


class NativeArtifactStore:
    """One fixed installed image, original nonce ACK, original 64-MiB domain."""
    def __init__(self, code, root, protocol, calls):
        require(type(code) is bytes, "complete installed artifact bytes required")
        protocol.control_descriptor(code)
        self.code, self.private = code, protocol.private_executable(code)
        self.root, self.protocol, self.calls = absolute(root), protocol, calls
        self.unknown = False
        self.rows = []

    def _call(self, operation, data=b"", key="-"):
        require(not self.unknown, "unconfirmed artifact call blocks later calls")
        require(operation in _OPERATIONS and type(data) is bytes and len(data) <= MAX_PAYLOAD,
                "original artifact operation/quota differs")
        if operation == "store-get":
            digest(key)
            require(data == b"", "store-get does not consume a supplied payload")
        else:
            require(key == "-", "store-put/hash uses only the original dash destination")
        nonce = os.urandom(16)
        row = {"operation": operation, "key": key, "input_bytes": len(data), "status": "UNKNOWN"}
        self.rows.append(row)
        try:
            result = self.calls.native(self.private, [operation, str(self.root), key], nonce + data)
            require(type(result) is NativeResult and type(result.returncode) is int
                    and type(result.stdout) is bytes and type(result.stderr) is bytes,
                    "original native result missing")
            acknowledgement = self.protocol.acknowledgement(result.stderr, nonce, result.returncode, result.stdout)
            require(acknowledgement.operation in (0, _OPERATIONS[operation])
                    and (acknowledgement.outcome != self.protocol.RETURNED or acknowledgement.operation != 0),
                    "artifact acknowledgement operation differs")
            row.update(native=result.record, acknowledgement=dict(vars(acknowledgement)))
            if acknowledgement.outcome == self.protocol.REFUSED:
                row["status"] = "REFUSED"
                raise NativeRefusal(result, acknowledgement)
            require(acknowledgement.outcome == self.protocol.RETURNED,
                    "artifact delivery explicitly remains unconfirmed")
            expected_bytes = len(result.stdout) if operation == "store-get" else len(data)
            require(acknowledgement.input_bytes == expected_bytes,
                    "native acknowledgement payload length differs")
            if operation == "store-get":
                require(len(result.stdout) <= MAX_PAYLOAD, "native store-get exceeded original quota")
                value = result.stdout
            else:
                value = exact_json(result.stdout)
                require(type(value) is dict and set(value) == {"sha256", "bytes"}
                        and type(value["bytes"]) is int and value["bytes"] == len(data),
                        "native artifact public receipt differs")
                digest(value["sha256"])
            row["status"] = "RETURNED"
            return value
        except NativeRefusal:
            raise
        except BaseException as error:
            self.unknown = True
            row["error"] = {"type": type(error).__name__, "message": str(error)}
            raise UnknownArtifact("artifact effect/receipt UNKNOWN; no automatic retry") from error

    def hash(self, data):
        return self._call("store-hash", data)

    def put(self, data):
        return self._call("store-put", data)

    def get(self, key):
        return self._call("store-get", key=key)
