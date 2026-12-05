#!/usr/bin/env python3
"""Consume the current native distribution, installed Worker and MCP owner.

This profile uses the committed seven-root/derived-frontend product contract.
It does not reinterpret the historical source-F/distribution-D relationship.
The original public default/false build gate executes before any installation
is consumed. The native HIA endpoint has its own catalog and fourteen routes;
the general Runtime catalog and historical protocol oracle remain separate.
"""
from __future__ import annotations

import argparse
from collections import Counter
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback


NATIVE_STAGES = (("bootstrap", 360), ("cold", 360), ("post-bootstrap", 360),
                 ("ordinary-release", 1830), ("install", 360), ("verify", 360),
                 ("installed-rebuild", 1830), ("wheel", 3600))
AUDIT_TOOLS = {"request_history", "request_archive", "usage_stats"}
HOST = "public_native"
# Some supported Python builds omit the names for these unchanged Linux ABI
# operations. The current native profile and the kernel operations remain Linux-only.
NATIVE_F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
NATIVE_F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1034)
NATIVE_SEALS = (getattr(fcntl, "F_SEAL_SEAL", 1) | getattr(fcntl, "F_SEAL_SHRINK", 2)
                | getattr(fcntl, "F_SEAL_GROW", 4) | getattr(fcntl, "F_SEAL_WRITE", 8))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_json(raw):
    def fields(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON field: " + key)
            value[key] = item
        return value
    def constant(value):
        raise ValueError("nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def content(row):
    require(type(row) is dict and type(row.get("bytes")) is int and row["bytes"] >= 0
            and type(row.get("sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "invalid complete byte identity")
    return {name: row[name] for name in ("bytes", "sha256")}


def isolated_module_command(source, module, cache, arguments):
    """Run the unchanged selected entry with a private, empty import cache."""
    require(re.fullmatch(r"tools\.[a-z_]+", module) is not None,
            "qualification module must be from the admitted tools namespace")
    code = """import importlib.machinery, importlib.util, runpy, sys
from pathlib import Path
root, module, cache = sys.argv[1:4]
sys.pycache_prefix = cache
sys.path.insert(0, root)
spec = importlib.machinery.PathFinder.find_spec('tools', [root])
assert spec is not None
assert list(spec.submodule_search_locations or []) == [str(Path(root) / 'tools')]
sys.modules['tools'] = importlib.util.module_from_spec(spec)
if spec.loader is not None:
    spec.loader.exec_module(sys.modules['tools'])
sys.argv = [module, *sys.argv[4:]]
runpy.run_module(module, run_name='__main__', alter_sys=True)
"""
    return [sys.executable, "-I", "-B", "-c", code, str(source), module,
            str(cache), *map(str, arguments)]


def job_query(record, config, installation, target):
    """Admit only original native jobs in this fresh same-host campaign."""
    require(type(record) is dict and type(record.get("id")) is str
            and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", record["id"]), "invalid durable native job identity")
    identifier = record["id"]
    remote = Path(config["hosts"][HOST]["remote_state_dir"]) / "jobs" / identifier
    require(record.get("host") == HOST and record.get("ssh_target") == target
            and record.get("execution_mode") == "operator" and record.get("system_jobctl") is False
            and record.get("executable") == str(installation / "hia-agent-worker")
            and record.get("cwd") == str(installation)
            and record.get("remote_job_dir") == str(remote)
            and record.get("unit") == "hepta-runtime-job-" + identifier
            and type(record.get("idempotency_key")) is str
            and re.fullmatch(r"hia-agent-[0-9a-f]{64}", record["idempotency_key"])
            and type(record.get("request_digest")) is str
            and re.fullmatch(r"[0-9a-f]{64}", record["request_digest"]),
            "durable native job is outside this campaign's exact authority")
    return {"job_dir": str(remote), "job_id": identifier, "unit": record["unit"],
            "request_digest": record["request_digest"]}


def observation_frame(query):
    parts = [query[name].encode() for name in ("job_dir", "job_id", "unit", "request_digest")]
    return struct.pack("<8s9Q", b"HIAJOBQ1", 1, 0, 0, 16384, *map(len, parts), 63) + b"".join(parts)


def cancellation_frame(query, authority, writer):
    require(all(64 <= len(raw) <= 1048576 and raw[:7] == b"\x7fELF\x02\x01\x01"
                for raw in (authority, writer)), "native cancel requires the complete bound role images")
    parts = [query[name].encode() for name in ("job_dir", "job_id", "unit", "request_digest")]
    return (struct.pack("<8s9Q", b"HIAJCQ02", 1000000000, len(authority), len(writer),
                        0, *map(len, parts), 0) + b"".join(parts)
            + bytes.fromhex(digest(authority)) + bytes.fromhex(digest(writer)) + authority + writer)


def same_json_value(left, right):
    """Keep JSON booleans, integers and floating values distinct, as serde does."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return (left.keys() == right.keys()
                and all(same_json_value(value, right[name]) for name, value in left.items()))
    if type(left) is list:
        return len(left) == len(right) and all(map(lambda pair: same_json_value(*pair), zip(left, right)))
    if type(left) is float:
        return left == right and abs(left) != float("inf")
    return type(left) in (str, int, bool, type(None)) and left == right


def project_native_terminal(value, job_id, run_filter):
    """Project the current native envelope through both installed HIA owners.

    This is the witness-required, raw-receipt branch of Runtime jobs.rs.
    Python checks framing and transports complete bytes; the existing Worker
    prepare and terminal-receipt programs decide witness and terminal state.
    Neither a raw receipt nor a pre-populated public status is an authority.
    """
    require(type(value) is dict and value.get("job_id") == job_id,
            "native observation selected another job")
    if "_hia_terminal" not in value:
        require(value.get("terminal_publication_confirmed") is not True,
                "native observation bypassed its terminal witness envelope")
        return value
    envelope = value["_hia_terminal"]
    require(set(value) == {"_hia_terminal", "job_id"} and type(envelope) is dict
            and set(envelope) == {"receipt", "confirmed", "witness"}
            and envelope["confirmed"] is False and type(envelope["receipt"]) is dict,
            "native terminal envelope is not the current unconfirmed witnessed form")
    receipt, witness = envelope["receipt"], envelope["witness"]
    require(type(witness) is dict
            and set(witness) == {"protocol", "raw", "job", "request_nonce", "nonce", "digest"},
            "native terminal witness fields differ")
    protocols = witness["protocol"]
    require(type(protocols) is list and len(protocols) == 3
            and all(type(version) is int and 0 <= version <= 3 for version in protocols),
            "native terminal witness protocols are not exact bounded integers")
    encoded = witness["raw"]
    require(type(encoded) is str and len(encoded) <= 2 << 20 and len(encoded) % 2 == 0
            and re.fullmatch(r"[0-9a-f]*", encoded) is not None,
            "native terminal witness omitted its complete lowercase receipt bytes")
    raw = bytes.fromhex(encoded)
    require(same_json_value(read_json(raw), receipt),
            "native terminal receipt differs from its complete witnessed JSON value")

    def field(part):
        # Keep the production Rust fallback for non-string/oversized fields.
        return part.encode() if type(part) is str and len(part.encode()) <= 128 else b""

    parts = [job_id.encode(), field(receipt.get("job_id")), field(witness["job"]),
             field(witness["request_nonce"]), field(receipt.get("launch_nonce")),
             field(witness["nonce"]), field(witness["digest"]), raw]
    require(len(parts[0]) <= 128 and len(raw) <= 1 << 20,
            "native terminal witness frame exceeds its original complete bounds")
    packet = (struct.pack("<8s11Q", b"HIAJWC01", *protocols, *map(len, parts))
              + b"".join(parts))
    answer = run_filter("hia-worker-prepare", packet)
    require(type(answer) is bytes and len(answer) == 16 and answer[:8] == b"HIAJWR01",
            "installed witness owner returned an invalid complete frame")
    decision = struct.unpack_from("<Q", answer, 8)[0]
    reasons = (None, "terminal publication protocol is missing or unsupported",
               "terminal receipt identity does not match the original request",
               "terminal publication witness does not match the original receipt",
               "terminal publication witness or receipt is unavailable or invalid")
    require(decision < len(reasons), "installed witness owner returned an unknown decision")

    def pending(reason):
        return {"job_id": job_id, "state": "finalizing", "outcome": "unknown", "reason": reason,
                "terminal_publication_confirmed": False, "status_authoritative": False,
                "automatic_retry": False}

    if decision:
        return pending(reasons[decision])
    require(2 <= len(raw) <= 1 << 20, "witnessed receipt exceeds its original classifier bounds")
    answer = run_filter("hia-agent-job-terminal-receipt", raw)
    require(type(answer) is bytes and len(answer) >= 8,
            "installed receipt owner omitted its extent")
    extent = struct.unpack_from("<Q", answer)[0]
    if len(answer) == 8 and (extent == 0xfffffff0 or 0xfffffffc <= extent <= 0xffffffff):
        return pending(reasons[4])
    require(len(answer) == 24 and extent == 16 and answer[8:16] == b"HIAJTV01",
            "installed receipt owner returned an invalid complete frame")
    code = struct.unpack_from("<Q", answer, 16)[0]
    states = (None, "effect_unknown", "timed_out", "cancelled", "failed", "succeeded")
    require(code < len(states), "installed receipt owner returned an unknown terminal state")
    if code == 0:
        return pending(reasons[4])
    return {**receipt, "state": states[code], "job_id": job_id,
            "terminal_publication_confirmed": True, "automatic_retry": False}


def remaining_native_control(deadline_ns, maximum=15):
    remaining = (deadline_ns - time.monotonic_ns()) / 1000000000
    require(remaining > 0, "native control exceeded its original fifteen-second deadline")
    return min(maximum, remaining)


def capture_native_terminal(value, job_id, *, public, binding, output, label, cwd, env,
                            deadline_ns, retain):
    """Keep raw input/output for each bound owner inside the same control window."""
    directory = Path(binding["controller_directory"])

    def run_filter(role, packet):
        require(role in {"hia-worker-prepare", "hia-agent-job-terminal-receipt"},
                "unexpected terminal projection authority")
        binary = directory / role
        raw = public.ordinary(binary, 1 << 20, mode=0o500)
        require(pin(raw) == binding["roles"][role], "native terminal projection role changed before use")
        selected = label + "-" + role
        try:
            row = capture_owned([binary], output, selected, cwd=cwd, env=env,
                timeout=remaining_native_control(deadline_ns, 5), packet=packet, native_filter_image=raw)
        finally:
            path = output / (selected + ".command.json")
            if path.exists():
                retain({"role": role, "job_id": job_id, "authority": pin(raw),
                        "command": read_json(public.ordinary(path, 1 << 20))})
        require(row["stderr"]["bytes"] == 0, "native terminal projection emitted stderr")
        answer = public.ordinary(output / (selected + ".stdout"), 24)
        require(pin(answer) == row["stdout"]
                and public.ordinary(output / (selected + ".stderr"), 1) == b"",
                "native terminal projection capture changed")
        require(public.ordinary(binary, 1 << 20, mode=0o500) == raw,
                "native terminal projection role changed after use")
        remaining_native_control(deadline_ns)
        return answer

    result = project_native_terminal(value, job_id, run_filter)
    remaining_native_control(deadline_ns)
    return result


def native_sealed_identity(fd, raw, mode):
    require(sys.platform == "linux", "native filter sealing requires the original Linux kernel profile")
    seals = fcntl.fcntl(fd, NATIVE_F_GET_SEALS)
    current = os.fstat(fd)
    require(seals & NATIVE_SEALS == NATIVE_SEALS and current.st_mode & 0o7777 == mode
            and current.st_size == len(raw) and os.pread(fd, len(raw) + 1, 0) == raw,
            "actual native filter memfd lost its complete sealed bytes or mode")
    return {**pin(raw), "mode": mode, "seals": seals,
            "physical": [getattr(current, key) for key in ("st_dev", "st_ino", "st_mode", "st_uid",
                         "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")]}


def sealed_native_bytes(name, raw, mode):
    """Use the original hia_helper_process image/stdin custody contract."""
    require(sys.platform == "linux" and hasattr(os, "memfd_create"),
            "native filter sealing requires the original Linux kernel profile")
    require(type(raw) is bytes and 0 < len(raw) <= 8 << 20 and mode in (0o400, 0o500),
            "native filter memfd input is outside its complete bound")
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            require(count > 0, "native filter memfd write was incomplete")
            offset += count
        os.fchmod(fd, mode)
        fcntl.fcntl(fd, NATIVE_F_ADD_SEALS, NATIVE_SEALS)
        identity = native_sealed_identity(fd, raw, mode)
        require(os.lseek(fd, 0, os.SEEK_SET) == 0, "native filter input was not rewound")
        return fd, identity
    except BaseException:
        os.close(fd)
        raise


def capture_diagnostic_streams(child, destinations, deadline_ns, limit, row):
    """Retain bounded diagnostic bytes; this branch never carries a native frame."""
    used = {name: 0 for name in destinations}
    row["diagnostic_output_complete"] = False
    with selectors.DefaultSelector() as selector:
        for name in destinations:
            pipe = getattr(child, name)
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        try:
            while selector.get_map():
                remaining = (deadline_ns - time.monotonic_ns()) / 1000000000
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(row["argv"], row["timeout_seconds"])
                for key, _ in selector.select(min(remaining, 0.05)):
                    name = key.data
                    available = limit - used[name]
                    try:
                        chunk = os.read(key.fileobj.fileno(), min(65536, available + 1))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    retained = chunk[:available]
                    destinations[name].write(retained)
                    used[name] += len(retained)
                    if len(chunk) > available:
                        row["diagnostic_truncated_stream"] = name
                        raise ValueError("diagnostic output budget exceeded; retained prefix is incomplete")
            remaining = (deadline_ns - time.monotonic_ns()) / 1000000000
            if remaining <= 0:
                raise subprocess.TimeoutExpired(row["argv"], row["timeout_seconds"])
            child.wait(timeout=remaining)
            row["diagnostic_output_complete"] = True
        finally:
            child.stdout.close()
            child.stderr.close()


def capture_owned(command, output, label, *, cwd, env, timeout, packet=None, native_filter_image=None,
                  diagnostic_limit=None):
    """Keep a single invocation and reap it on timeout or interruption."""
    row = {"argv": list(map(str, command)), "timeout_seconds": timeout,
           "automatic_retry": False, "timed_out": False}
    started = time.monotonic_ns()
    out, err = output / (label + ".stdout"), output / (label + ".stderr")
    child = None
    caught = None
    sealed = []
    try:
        if diagnostic_limit is not None:
            require(type(diagnostic_limit) is int and 1 <= diagnostic_limit <= 1048576
                    and packet is None and native_filter_image is None,
                    "bounded diagnostics cannot change native frame or image custody")
            row["diagnostic_limit_per_stream"] = diagnostic_limit
        with out.open("xb") as stdout, err.open("xb") as stderr:
            if packet is not None:
                (output / (label + ".stdin")).write_bytes(packet)
                row["stdin"] = pin(packet)
            selected_stdin = subprocess.PIPE if packet is not None else subprocess.DEVNULL
            invocation = {}
            if native_filter_image is not None:
                require(len(row["argv"]) == 1 and type(packet) is bytes
                        and type(native_filter_image) is bytes and len(native_filter_image) >= 64
                        and native_filter_image[:7] == b"\x7fELF\x02\x01\x01",
                        "native filter execution requires a complete admitted ELF and frame")
                image_fd, image_identity = sealed_native_bytes("hia-native-projection-image", native_filter_image, 0o500)
                sealed.append(("image", image_fd, native_filter_image, 0o500, image_identity))
                input_fd, input_identity = sealed_native_bytes("hia-native-projection-input", packet, 0o400)
                sealed.append(("input", input_fd, packet, 0o400, input_identity))
                selected_stdin = input_fd
                invocation = {"executable": "/proc/self/fd/" + str(image_fd), "pass_fds": (image_fd,)}
                row["native_filter"] = {"executable": invocation["executable"],
                    "image": image_identity, "input": input_identity,
                    "initial_input_offset": os.lseek(input_fd, 0, os.SEEK_CUR),
                    "deadline_ns": started + int(timeout * 1000000000)}
                require(row["native_filter"]["initial_input_offset"] == 0,
                        "native filter did not receive the original frame at offset zero")
            child = subprocess.Popen(row["argv"], cwd=cwd, env=env,
                stdin=selected_stdin,
                stdout=stdout if diagnostic_limit is None else subprocess.PIPE,
                stderr=stderr if diagnostic_limit is None else subprocess.PIPE,
                start_new_session=True, **invocation)
            row["pid"] = child.pid
            remaining = timeout
            if native_filter_image is not None:
                remaining = (row["native_filter"]["deadline_ns"] - time.monotonic_ns()) / 1000000000
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(row["argv"], timeout)
            if diagnostic_limit is None:
                child.communicate(packet if native_filter_image is None else None, timeout=remaining)
            else:
                capture_diagnostic_streams(child, {"stdout": stdout, "stderr": stderr},
                    started + int(timeout * 1000000000), diagnostic_limit, row)
            if native_filter_image is not None and time.monotonic_ns() >= row["native_filter"]["deadline_ns"]:
                raise subprocess.TimeoutExpired(row["argv"], timeout)
    except BaseException as exc:
        caught = exc
        row["error"] = {"type": type(exc).__name__, "message": str(exc)}
        row["timed_out"] = isinstance(exc, subprocess.TimeoutExpired)
    finally:
        if child is not None:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait(timeout=10)
            if child.stdin is not None and not child.stdin.closed:
                child.stdin.close()
            row["exit_code"] = child.returncode
        for name, fd, raw, mode, identity in sealed:
            try:
                current = native_sealed_identity(fd, raw, mode)
                require(current == identity, "actual native filter memfd physical custody changed")
                row.setdefault("native_filter_terminal", {})[name] = current
                if name == "input":
                    row["native_filter_terminal"]["final_input_offset"] = os.lseek(fd, 0, os.SEEK_CUR)
            except BaseException as exc:
                row.setdefault("native_filter_custody_errors", []).append(str(exc))
                caught = caught or exc
            finally:
                os.close(fd)
        row["elapsed_ns"] = time.monotonic_ns() - started
        for name, path in (("stdout", out), ("stderr", err)):
            if path.exists():
                row[name] = pin(path.read_bytes())
        (output / (label + ".command.json")).write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
    if caught is not None:
        raise caught
    require(row["exit_code"] == 0, label + " failed; original captures are retained")
    return row


def capture_recorded(command, output, label, *, retain, **options):
    """A failed original invocation still belongs in the report's control ledger."""
    caught = None
    try:
        return capture_owned(command, output, label, **options)
    except BaseException as exc:
        caught = exc
        raise
    finally:
        try:
            path = output / (label + ".command.json")
            if path.is_file():
                retain(read_json(path.read_bytes()))
        except BaseException as exc:
            if caught is None:
                raise
            caught.add_note("original control record could not be retained: " + str(exc))


def diagnostic_error(stage, error):
    """Do not copy parser input, environment values or arbitrary exception text."""
    result = {"stage": stage, "type": type(error).__name__}
    if isinstance(error, OSError) and type(error.errno) is int:
        result["errno"] = error.errno
    return result


def diagnostic_budget(deadline_ns):
    if time.monotonic_ns() >= deadline_ns:
        raise TimeoutError("original diagnostic deadline exhausted")


def diagnostic_physical(info):
    return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
            "gid": info.st_gid, "type": stat.S_IFMT(info.st_mode),
            "mode": stat.S_IMODE(info.st_mode), "links": info.st_nlink,
            "bytes": info.st_size, "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def diagnostic_parents(directory, deadline_ns):
    result = {}
    for name, path in (("owner_state", directory.parent.parent),
                       ("jobs", directory.parent), ("job", directory)):
        try:
            diagnostic_budget(deadline_ns)
            info = path.lstat()
            result[name] = {"path": str(path), "exists": True, **diagnostic_physical(info),
                            "canonical": not stat.S_ISLNK(info.st_mode)
                            and path.parent.resolve(strict=True) == path.parent}
        except FileNotFoundError:
            result[name] = {"path": str(path), "exists": False}
        except Exception as exc:
            result[name] = {"path": str(path), "available": False,
                            "error": diagnostic_error("parent-metadata", exc)}
    return result


def diagnostic_environment(value, *, present=True):
    """Only names and counts; absence is not an observed empty environment."""
    if not present:
        return {"present": False}
    if type(value) is not dict or len(value) > 4096:
        return {"present": True, "available": False}
    names = [name for name in value if type(name) is str
             and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,255}", name)]
    return {"present": True, "available": True, "count": len(value),
            "names": sorted(names), "omitted_names": len(value) - len(names)}


def diagnostic_read_proc(directory_fd, name, limit, deadline_ns):
    """Read a bounded proc file through a held directory, never an executable."""
    diagnostic_budget(deadline_ns)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                 dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "diagnostic proc member is not regular")
        parts, size = [], 0
        while True:
            diagnostic_budget(deadline_ns)
            part = os.read(fd, min(4096, limit + 1 - size))
            if not part:
                break
            parts.append(part)
            size += len(part)
            require(size <= limit, "diagnostic proc member exceeds its bound")
        after = os.fstat(fd)
        require((before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid)
                == (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid),
                "diagnostic proc member identity changed")
        diagnostic_budget(deadline_ns)
        return b"".join(parts)
    finally:
        os.close(fd)


def diagnostic_proc_identity(raw, pid, boot):
    # The comm field can contain spaces and parentheses; field 22 follows the last ") ".
    end = raw.rfind(b") ")
    require(end >= 0 and raw.split(b" ", 1)[0] == str(pid).encode(),
            "diagnostic stat PID differs")
    fields = raw[end + 2:].split()
    require(len(fields) >= 20 and re.fullmatch(rb"[1-9][0-9]{0,19}", fields[19])
            and re.fullmatch(rb"[0-9]{1,10}", fields[1]), "diagnostic stat identity is absent")
    return boot + ":" + fields[19].decode("ascii"), int(fields[1])


def diagnostic_proc_status(raw, pid):
    wanted = {"Pid", "Uid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs"}
    fields = {}
    for line in raw.splitlines():
        key, separator, value = line.partition(b":")
        name = key.decode("ascii", errors="replace")
        if separator and name in wanted:
            require(name not in fields, "diagnostic status repeats a field")
            fields[name] = value.strip()
    require(set(fields) == wanted and fields["Pid"] == str(pid).encode(),
            "diagnostic status fields or PID differ")
    uid = fields["Uid"].split()
    require(len(uid) == 4 and all(re.fullmatch(rb"[0-9]{1,10}", value) for value in uid),
            "diagnostic status UID vector differs")
    require(fields["NoNewPrivs"] in {b"0", b"1"}, "diagnostic NoNewPrivs is invalid")
    result = {"Pid": pid, "Uid": list(map(int, uid)), "NoNewPrivs": int(fields["NoNewPrivs"])}
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        require(re.fullmatch(rb"[0-9a-fA-F]{1,16}", fields[name]) is not None,
                "diagnostic capability mask is invalid")
        result[name] = fields[name].decode("ascii").lower()
    return result


def diagnostic_process(pid, identity, uid, deadline_ns, *, parent_pid=None, observer=False):
    """Observe only this process or a publication-bound original owner/child."""
    require(type(pid) is int and 0 < pid <= 2147483647 and type(uid) is int,
            "invalid diagnostic process identity")
    require((observer and pid == os.getpid() and identity is None)
            or (not observer and type(identity) is str
                and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:[1-9][0-9]{0,19}", identity)),
            "diagnostic process has no complete original identity")
    stage, proc_fd = "open-original-process", None
    try:
        diagnostic_budget(deadline_ns)
        path = Path("/proc") / str(pid)
        require(path.parent.resolve(strict=True) == path.parent,
                "diagnostic proc root is not canonical")
        proc_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        physical = os.fstat(proc_fd)
        stage = "initial-identity"
        boot = diagnostic_read_proc(None, "/proc/sys/kernel/random/boot_id", 64, deadline_ns).strip()
        require(re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) is not None,
                "diagnostic boot identity is invalid")
        observed, ppid = diagnostic_proc_identity(
            diagnostic_read_proc(proc_fd, "stat", 65536, deadline_ns), pid, boot.decode("ascii"))
        require(observer or observed == identity, "diagnostic process start identity differs")
        require(parent_pid is None or ppid == parent_pid, "diagnostic child parent differs")
        stage = "initial-uid"
        status = diagnostic_proc_status(diagnostic_read_proc(proc_fd, "status", 65536, deadline_ns), pid)
        require(status["Uid"][1] == uid and (observer or status["Uid"] == [uid] * 4),
                "diagnostic process UID differs")
        environment = None
        if not observer:
            stage = "environment-names"
            raw = diagnostic_read_proc(proc_fd, "environ", 131072, deadline_ns)
            require(not raw or raw.endswith(b"\0"), "diagnostic environment is incomplete")
            entries = raw[:-1].split(b"\0") if raw else []
            require(len(entries) <= 4096 and all(b"=" in item for item in entries),
                    "diagnostic environment records are invalid")
            names = [item.split(b"=", 1)[0].decode("ascii", errors="replace") for item in entries]
            selected = [name for name in names if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,255}", name)]
            environment = {"available": True, "count": len(entries), "names": sorted(set(selected)),
                           "omitted_names": len(names) - len(selected)}
            # Never hash, serialize or retain the raw environment or its values.
            del raw, entries
        stage = "final-identity-and-uid"
        final_identity, final_ppid = diagnostic_proc_identity(
            diagnostic_read_proc(proc_fd, "stat", 65536, deadline_ns), pid, boot.decode("ascii"))
        final_status = diagnostic_proc_status(
            diagnostic_read_proc(proc_fd, "status", 65536, deadline_ns), pid)
        final_physical = os.fstat(proc_fd)
        current = path.lstat()
        require(final_identity == observed and final_ppid == ppid
                and final_status["Uid"] == status["Uid"]
                and (physical.st_dev, physical.st_ino) == (final_physical.st_dev, final_physical.st_ino)
                == (current.st_dev, current.st_ino), "diagnostic process changed during capture")
        diagnostic_budget(deadline_ns)
        result = {"available": True, "pid": pid, "identity": observed, "parent_pid": ppid,
                  "atomic_snapshot": False, "status_before": status, "status_after": final_status}
        if environment is not None:
            result["environment_names"] = environment
        return result
    except Exception as exc:
        return {"available": False, "pid": pid, "error": diagnostic_error(stage, exc)}
    finally:
        if proc_fd is not None:
            os.close(proc_fd)


def diagnostic_owner_bindings(values, files, query):
    request = values.get("request.json")
    require(type(request) is dict and all(request.get(key) == value for key, value in query.items()),
            "diagnostic request does not match the original query")
    nonce = request.get("launch_nonce")
    require(type(nonce) is str and re.fullmatch(r"[0-9a-f]{32}", nonce),
            "diagnostic request nonce is absent")
    owners = []
    names = ["request.json"]
    for name in ("owner-intent.json", "started.json"):
        if files.get(name, {}).get("exists") is False:
            continue
        value = values.get(name)
        require(type(value) is dict and value.get("job_id") == query["job_id"]
                and value.get("launch_nonce") == nonce
                and type(value.get("supervisor_pid")) is int
                and 0 < value["supervisor_pid"] <= 2147483647
                and type(value.get("supervisor_uid")) is int
                and value["supervisor_uid"] == os.geteuid(),
                "diagnostic owner publication binding differs")
        identity = value.get("supervisor_identity")
        require(type(identity) is dict and set(identity) == {"kind", "value"}
                and identity["kind"] == "proc_start_ticks" and type(identity["value"]) is str
                and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:[1-9][0-9]{0,19}", identity["value"]),
                "diagnostic owner start identity is absent")
        invocation = value.get("invocation_id")
        require("invocation_id" in value and (invocation is None or (type(invocation) is str
                and re.fullmatch(r"[0-9a-f]{32}", invocation))),
                "diagnostic owner invocation identity is invalid")
        owners.append({"pid": value["supervisor_pid"], "uid": value["supervisor_uid"],
                       "identity": identity["value"], "invocation_id": invocation})
        names.append(name)
    require(owners and all(value == owners[0] for value in owners),
            "diagnostic owner publications are missing or disagree")
    result = {"supervisor": owners[0], "publication_names": names}
    if files.get("child.json", {}).get("exists") is not False:
        value = values.get("child.json")
        require(type(value) is dict and type(value.get("pid")) is int
                and 0 < value["pid"] <= 2147483647
                and value["pid"] != owners[0]["pid"], "diagnostic child PID differs")
        identity = value.get("identity")
        require(type(identity) is dict and set(identity) == {"kind", "value"}
                and identity["kind"] == "proc_start_ticks" and type(identity["value"]) is str
                and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:[1-9][0-9]{0,19}", identity["value"]),
                "diagnostic child start identity is absent")
        result["child"] = {"pid": value["pid"], "uid": owners[0]["uid"],
                           "identity": identity["value"], "parent_pid": owners[0]["pid"]}
        names.append("child.json")
    return result


def original_owner_diagnostics(record, config, installation, target, *, public, output, cwd, env,
                               deadline_ns):
    """Observe one admitted campaign job before teardown, without granting authority."""
    query = job_query(record, config, installation, target)
    destination = output / ("owner-diagnostics-" + query["job_id"])
    destination.mkdir(mode=0o700)
    result = {"schema": "hepta.runtime.original-owner-diagnostics.v1", "query": query,
              "observed_unix_ns": time.time_ns(), "atomic_snapshot": False,
              "execution_or_terminal_authority": False, "original_job_mutated": False,
              "journal_scope": "last 64 entries of this exact original user unit; not a complete journal",
              "unit_security_scope": "configured unit properties; not a departed process measurement",
              "files": {}, "commands": {}}
    directory = Path(query["job_dir"])
    result["parents_before"] = diagnostic_parents(directory, deadline_ns)
    values, originals = {}, {}
    try:
        diagnostic_budget(deadline_ns)
        before = directory.lstat()
        require(directory.resolve(strict=True) == directory and stat.S_ISDIR(before.st_mode)
                and before.st_uid == os.geteuid(), "original job directory is not canonical and owned")
        result["directory"] = {"exists": True, "device": before.st_dev, "inode": before.st_ino,
                               "uid": before.st_uid, "mode": stat.S_IMODE(before.st_mode)}
        safe_fields = {"schema", "job_id", "launch_nonce", "request_digest", "pid", "uid",
            "process_identity_kind", "process_identity", "systemd_invocation_id", "exit_code",
            "timed_out", "cancelled", "at_unix_ms", "terminal_publication_protocol",
            "output_complete", "output_durable", "exit_sha256", "exit_bytes"}
        members = (("request.json", 4 << 20), ("launch.json", 4 << 20),
                   ("exit.json", 4 << 20), ("exit.witness.json", 4 << 20),
                   ("owner-intent.json", 16384), ("started.json", 16384),
                   ("child.json", 16384), ("native-exit.bin", 128))
        limits = dict(members)
        for name, limit in members:
            try:
                diagnostic_budget(deadline_ns)
                physical = (directory / name).lstat()
                result["files"][name] = {"exists": True, "physical": diagnostic_physical(physical)}
                raw = public.ordinary(directory / name, limit, mode=0o600)
                result["files"][name].update(pin(raw))
                diagnostic_budget(deadline_ns)
                require(diagnostic_physical(physical) == diagnostic_physical((directory / name).lstat()),
                        "original publication metadata changed")
                if name == "native-exit.bin":
                    require(len(raw) == 128 and raw[:8] == b"HIASBR01",
                            "original native receipt has an unknown layout")
                    names = ("exit_code", "stop_reason", "wait_status", "pid",
                             "stdout_seen", "stdout_stored", "stderr_seen", "stderr_stored",
                             "stdout_truncated", "stderr_truncated", "exec_errno",
                             "output_complete", "output_durable", "elapsed_ns", "reaped")
                    numbers = list(struct.unpack("<15Q", raw[8:]))
                    numbers[0] = struct.unpack_from("<q", raw, 8)[0]
                    result["files"][name]["receipt_projection"] = {
                        "layout": "HIASBR01", "raw_hex": raw.hex(), "fields": dict(zip(names, numbers)),
                        "execution_or_terminal_authority": False}
                    continue
                value = read_json(raw)
                require(type(value) is dict, "original publication is not a JSON object")
                projection = {key: item for key, item in value.items()
                    if key in safe_fields and (item is None or type(item) in (bool, int)
                        or (type(item) is str and len(item) <= 256))}
                for key in ("supervisor_pid", "supervisor_uid"):
                    if type(value.get(key)) is int and 0 <= value[key] <= 4294967295:
                        projection[key] = value[key]
                invocation = value.get("invocation_id")
                if "invocation_id" in value and (invocation is None or (type(invocation) is str
                        and re.fullmatch(r"[0-9a-f]{32}", invocation))):
                    projection["invocation_id"] = invocation
                for key in ("supervisor_identity", "identity"):
                    item = value.get(key)
                    if (type(item) is dict and set(item) == {"kind", "value"}
                            and item["kind"] == "proc_start_ticks" and type(item["value"]) is str
                            and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:[1-9][0-9]{0,19}",
                                             item["value"])):
                        projection[key] = dict(item)
                result["files"][name]["identity_projection"] = projection
                if name == "request.json":
                    result["files"][name]["declared_environment_names"] = diagnostic_environment(
                        value.get("env"), present="env" in value)
                values[name], originals[name] = value, raw
            except FileNotFoundError as exc:
                if name in result["files"]:
                    result["files"][name].update({"available": False, "vanished_during_capture": True,
                        "error": diagnostic_error("publication", exc)})
                else:
                    result["files"][name] = {"exists": False}
            except Exception as exc:
                result["files"].setdefault(name, {}).update({"available": False,
                    "error": diagnostic_error("publication", exc)})
        after = directory.lstat()
        result["directory"]["same_inode_after_files"] = (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
        result["parents_after_files"] = diagnostic_parents(directory, deadline_ns)
        try:
            binding = diagnostic_owner_bindings(values, result["files"], query)
            def stable_publications():
                for name in binding["publication_names"]:
                    diagnostic_budget(deadline_ns)
                    require(public.ordinary(directory / name, limits[name], mode=0o600) == originals[name]
                            and diagnostic_physical((directory / name).lstat()) == result["files"][name]["physical"],
                            "bound original publication changed")
                current = diagnostic_parents(directory, deadline_ns)
                result.setdefault("parent_binding_readbacks", []).append(current)
                identity_fields = ("device", "inode", "uid", "gid", "type", "mode", "canonical")
                for name, prior in result["parents_before"].items():
                    require(prior.get("exists") is True and prior.get("canonical") is True
                            and all(current[name].get(key) == prior.get(key) for key in identity_fields),
                            "original parent identity changed")
            stable_publications()
            safe_owner_fields = {"at_unix_ms", "invocation_id", "job_id", "launch_nonce",
                                 "supervisor_identity", "supervisor_pid", "supervisor_uid"}
            for name in binding["publication_names"]:
                if name == "request.json":
                    continue
                value = values[name]
                safe_complete = ((name == "child.json" and set(value) == {"pid", "identity"})
                    or (name in {"owner-intent.json", "started.json"} and set(value) == safe_owner_fields
                        and type(value["at_unix_ms"]) is int and 0 <= value["at_unix_ms"] < 1 << 64))
                if safe_complete:
                    result["files"][name].update({"safe_complete_raw_hex": originals[name].hex(),
                        "initial_publication_binding_valid": True,
                        "final_publication_binding_valid": False})
                else:
                    result["files"][name]["safe_complete_raw_retained"] = False
            owner = binding["supervisor"]
            observed = {"binding": {"job_id": query["job_id"], "unit": query["unit"],
                        "request_digest": query["request_digest"],
                        "launch_nonce": values["request.json"]["launch_nonce"], **owner},
                        "supervisor": diagnostic_process(owner["pid"], owner["identity"], owner["uid"],
                                                          deadline_ns)}
            child = binding.get("child")
            if child is not None:
                if observed["supervisor"]["available"]:
                    observed["child"] = diagnostic_process(child["pid"], child["identity"], child["uid"],
                        deadline_ns, parent_pid=child["parent_pid"])
                else:
                    observed["child"] = {"attempted": False, "reason": "original live supervisor is unconfirmed"}
            stable_publications()
            for name in binding["publication_names"]:
                if "safe_complete_raw_hex" in result["files"][name]:
                    result["files"][name]["final_publication_binding_valid"] = True
            result["original_processes"] = observed
        except Exception as exc:
            result["original_processes"] = {"available": False,
                "error": diagnostic_error("original-process-binding", exc)}
    except FileNotFoundError as exc:
        if "directory" in result:
            result["directory"].update({"available": False, "vanished_during_capture": True,
                "error": diagnostic_error("job-directory", exc)})
        else:
            result["directory"] = {"exists": False}
    except Exception as exc:
        result["directory"] = {"available": False, "error": diagnostic_error("job-directory", exc)}
    result["observer_context"] = {
        "scope": "this acceptance observer; not the original owner or its executed environment",
        "process": diagnostic_process(os.getpid(), None, os.geteuid(), deadline_ns, observer=True),
        "command_environment_names": diagnostic_environment(env)}
    unit = query["unit"] + ".service"
    commands = (
        ("unit", ["/usr/bin/systemctl", "--user", "show", "--no-pager",
            "--property=LoadState,ActiveState,SubState,Result,ExecMainPID,ExecMainCode,ExecMainStatus,InvocationID,StatusErrno,User,Group,NoNewPrivileges,CapabilityBoundingSet,AmbientCapabilities,ControlGroup",
            unit]),
        ("journal", ["/usr/bin/journalctl", "--user", "--no-pager", "--unit=" + unit,
            "--lines=64", "--output=json",
            "--output-fields=__REALTIME_TIMESTAMP,_SYSTEMD_INVOCATION_ID,_SYSTEMD_USER_UNIT,PRIORITY,MESSAGE,ERRNO"]),
    )
    for name, command in commands:
        remaining = (deadline_ns - time.monotonic_ns()) / 1000000000
        if remaining <= 0:
            result["commands"][name] = {"attempted": False, "reason": "diagnostic deadline exhausted"}
            continue
        try:
            capture_recorded(command, destination, name,
                retain=lambda row, name=name: result["commands"].update({name: row}),
                cwd=cwd, env=env, timeout=min(5, remaining), diagnostic_limit=65536)
        except Exception as exc:
            result["commands"].setdefault(name, {})["error"] = diagnostic_error("diagnostic-command", exc)
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    with (destination / "diagnostics.json").open("xb") as retained:
        retained.write(raw)
    return {"path": str(destination / "diagnostics.json"), **pin(raw), "observation": result}


def validate_default_report(report, source_head):
    require(type(report) is dict
            and report.get("schema") == "hepta.hia.native-default-pep517-install-qualification.v1"
            and report.get("scope") == "ACTUAL_PUBLIC_PEP517_DEFAULT_AND_FALSE_NATIVE_BUILDS"
            and report.get("source_head") == source_head and report.get("passed") is True
            and report.get("public_default_calls") == 2 and report.get("actual_native_builds") == 2
            and report.get("reference_build_called") is False
            and report.get("terminal_source_unchanged") is True,
            "both actual current-source public native builds are required")
    cases = report.get("cases")
    require(type(cases) is list and len(cases) == 2, "public native build cases are incomplete")
    for row, name, explicit in zip(cases, ("omitted", "explicit-false"), (False, True)):
        require(row.get("name") == name and row.get("config_settings_supplied") is explicit
                and row.get("config_settings") == ({"hia.reference-wheel": "false"} if explicit else None)
                and row.get("qualified_first_cold_reused") is explicit,
                "public invocation identity or declared cold reuse differs")
        calls = row.get("actual_native_adapter_calls")
        require(type(calls) is list and len(calls) == 1 and calls[0].get("returned") is True
                and row.get("observed_reference_calls") == [], "public default substituted another builder")
        installed = row.get("artifact_gate", {})
        require(installed.get("passed") is True
                and installed.get("scope") == "COMPLETE_NATIVE_WHEEL_PIP_INSTALL_AND_ORIGINAL_7_CLI"
                and installed.get("all_installed_native_members_identical") is True
                and installed.get("no_hosted_runtime_files") is True
                and installed.get("terminal_inputs_unchanged") is True
                and installed.get("original_cli_cases") == 7
                and type(installed.get("cli")) is list and len(installed["cli"]) == 7
                and all(item.get("equal") is True for item in installed["cli"]),
                "complete native pip installation or original seven CLI cases did not pass")
        require(row.get("ordinary_installation", {}).get("returncode") == 0
                and row["ordinary_installation"].get("stderr", {}).get("bytes") == 0,
                "ordinary native installation did not terminate successfully")
    require(content(cases[0]["actual_cold"]) == content(cases[1]["actual_cold"])
            and content(cases[0]["actual_compiler"]) == content(cases[1]["actual_compiler"]),
            "explicit false did not re-admit the same complete cold inputs")
    return cases


def validate_distribution_receipt(value, source, root):
    require(type(value) is dict and value.get("schema") == "hepta.hia.native-distribution-build.v1"
            and value.get("passed") is True and value.get("scope") == "distribution"
            and value.get("source") == str(source) and value.get("output") == str(root)
            and value.get("cold_fresh") is False
            and value.get("native_distribution_qualified") is True
            and value.get("source_and_inputs_unchanged") is True
            and value.get("installed_rebuild_equal") is True
            and value.get("installed_verify_passed") is True
            and value.get("whole_worker_or_public_qualification_claimed") is False,
            "native owner omitted the matching complete distribution/install/rebuild scope")
    stages = value.get("stages")
    require(type(stages) is list and len(stages) == len(NATIVE_STAGES), "native stage inventory differs")
    for actual, (name, seconds) in zip(stages, NATIVE_STAGES):
        require(actual.get("name") == name and actual.get("wall_limit_seconds") == seconds
                and actual.get("cleanup_wall_limit_seconds") == 3
                and actual.get("executed") is (name != "cold"),
                "native stage identity, original budget or cold reuse changed: " + name)
    return stages


def validate_audit(history, archive, usage):
    rows = []
    identifiers = set()
    hot_rows = []
    for name, pages in (("request_history", history), ("request_archive", archive)):
        cursor = None
        selected = []
        local_ids = set()
        for number, page in enumerate(pages):
            require(type(page) is dict and page.get("automatic_operation_retry") is False
                    and page.get("history_is_live") is True and type(page.get("requests")) is list
                    and len(page["requests"]) <= 32, "invalid bounded native metadata page: " + name)
            if name == "request_archive":
                require(page.get("contains_parameters_or_output") is False
                        and page.get("archive_retention") == "no_automatic_metadata_eviction",
                        "archive lost its metadata-only retention contract")
            else:
                require(page.get("cross_session_resume") is False
                        and page.get("session_scope") == "native_mcp_session_only",
                        "history crossed its native session boundary")
            for row in page["requests"]:
                require(type(row) is dict and set(row) == {
                    "accepted_unix_ms", "elapsed_ms", "request_id", "state", "tool_name"}
                    and type(row["request_id"]) is str and row["request_id"] not in local_ids
                    and row["state"] in {"accepted", "completed", "failed", "unknown"}
                    and type(row["accepted_unix_ms"]) is int and row["accepted_unix_ms"] >= 0
                    and type(row["tool_name"]) is str,
                    "metadata row repeats an identity or exposes non-metadata content")
                local_ids.add(row["request_id"])
                selected.append(row)
            following = page.get("next_after_id")
            require(following is None or (page["requests"] and following == page["requests"][-1]["request_id"]
                    and following != cursor), "native metadata cursor is not advancing")
            require((number == len(pages) - 1) is (following is None), "metadata pagination is incomplete")
            cursor = following
        require(pages, "metadata route did not execute")
        if name == "request_archive":
            rows, identifiers = selected, local_ids
            require(all(page.get("total") == len(rows) for page in pages), "archive total differs from complete pages")
        else:
            hot_rows = selected
    archived = {row["request_id"]: row for row in rows}
    require(all(archived.get(row["request_id"]) == row for row in hot_rows),
            "native hot history differs from the same complete archive read")
    counts = Counter(row["state"] for row in rows)
    require(type(usage) is dict and usage.get("schema") == "hepta-private-usage-v1"
            and usage.get("contains_parameters_or_output") is False
            and usage.get("scope") == "same_verified_credential_or_native_session"
            and usage.get("total_requests") == len(rows)
            and usage.get("tool_counts") == dict(Counter(row["tool_name"] for row in rows))
            and all(type(usage.get(name)) is int and usage[name] == counts[state]
                for name, state in (("active", "accepted"), ("completed", "completed"),
                                    ("failed", "failed"), ("unknown", "unknown")))
            and usage.get("first_accepted_unix_ms") == min((row["accepted_unix_ms"] for row in rows), default=None)
            and usage.get("last_accepted_unix_ms") == max((row["accepted_unix_ms"] for row in rows), default=None),
            "native usage differs from the complete independent archive page read")
    require(rows and identifiers, "native business campaign left no retained dispatch metadata")
    return {"retained_requests": len(rows), "tool_counts": dict(Counter(row["tool_name"] for row in rows))}


def load_runtime(root, name):
    path = root / "tests" / name
    expected = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                       "show", "HEAD:tests/" + name])
    require(path.read_bytes() == expected, "consumer dependency differs from exact Runtime source: " + name)
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    connection = parser.add_mutually_exclusive_group(required=True)
    connection.add_argument("--ssh-target")
    connection.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "current native acceptance requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "current native acceptance requires a non-root Linux x86-64 operator")
    if args.allow_disposable_sshd:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
                "disposable sshd is restricted to the selected GitHub-hosted runner")
    else:
        require(args.ssh_target and not args.ssh_target.startswith("-")
                and not any(ord(ch) < 32 for ch in args.ssh_target), "invalid existing SSH endpoint")
    os.umask(0o077)
    runtime, source, output = (path.resolve() for path in (args.runtime_source, args.hepta, args.output))
    require(not output.is_relative_to(runtime) and not output.is_relative_to(source),
            "acceptance output must not modify either source tree")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-native-installed-consumer.v1", "status": "HOLD",
              "profile": "committed_seven_roots_and_derived_native_frontend",
              "checks": {}, "transport_sessions": [], "commands": [],
              "required_scope": {"actual_public_default_and_false_builds": True,
                  "native_worker_installation": True, "native_hia_and_metadata_routes": True},
              "claims": {
                  "legacy_F_D_profile_qualified": False, "historical_1146_protocol_qualified": False,
                  "general_runtime_136_handlers_replaced": False, "whole_worker_qualified": False,
                  "production_activated": False}}
    started = time.monotonic_ns()
    common = public = transport = ssh = config = installation = binding = None
    target = None
    native_control_sequence = 0
    cleanup_errors = []
    journal = (output / "calls.jsonl").open("xb")

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - started
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def unchanged():
        for root, expected in ((runtime, args.expected_runtime_source), (source, args.expected_hepta_source)):
            require(common.source_identity(root, expected) == report["sources"]["runtime" if root == runtime else "hepta"],
                    "selected source identity changed during execution")
        require([common.source_import_inventory(root) for root in (source, runtime)] == report["source_imports"],
                "qualification Python imports changed during execution")

    def run(label, command, timeout, *, env=None):
        unchanged()
        try:
            return capture_owned(command, output, label, cwd=source,
                                 env=environment if env is None else env, timeout=timeout)
        finally:
            retained = output / (label + ".command.json")
            if retained.exists():
                report["commands"].append(read_json(retained.read_bytes()))
            save()
            unchanged()

    def close_transport():
        nonlocal transport
        if transport is not None:
            selected = transport
            transport = None
            session = {"initialize": selected.initialized, "protocol": selected.protocol_records}
            descriptor = os.dup(selected.stderr_file.fileno())
            try:
                selected.close()
                extent = os.fstat(descriptor).st_size
                require(extent <= 64 << 20, "native MCP stderr exceeded its capture bound")
                raw = os.pread(descriptor, extent + 1, 0)
                require(len(raw) == extent, "native MCP stderr capture was incomplete")
                session["stderr"] = raw.decode("utf-8", errors="replace")
                session["stderr_identity"] = pin(raw)
                session["returncode"] = selected.process.returncode
            finally:
                os.close(descriptor)
                report["transport_sessions"].append(session)
                save()
            require(session["returncode"] == 0 and session["stderr_identity"]["bytes"] == 0,
                    "native MCP process did not close successfully")

    def native_control(role, query, *, cancelling=False):
        nonlocal native_control_sequence
        deadline_ns = time.monotonic_ns() + 15000000000
        directory = Path(binding["controller_directory"])
        binary = directory / role
        raw = public.ordinary(binary, 2 << 20)
        require(pin(raw) == binding["roles"][role], "native control role changed before use")
        packet = observation_frame(query)
        if cancelling:
            images = []
            for name in ("hia-worker-prepare", "hia-job-receipt"):
                image = public.ordinary(directory / name, 1 << 20)
                require(pin(image) == binding["roles"][name], "cancel authority or writer changed")
                images.append(image)
            packet = cancellation_frame(query, *images)
        native_control_sequence += 1
        label = "native-control-" + str(native_control_sequence)
        selected_env = {**environment, "PATH": "", "LANG": "C", "LC_ALL": "C"}
        def retain_control(row):
            report.setdefault("native_job_controls", []).append({"role": role, "query": query, "command": row})
            save()
        row = capture_recorded([binary], output, label, retain=retain_control, cwd=private,
            env=selected_env, timeout=remaining_native_control(deadline_ns), packet=packet)
        require(row["stderr"]["bytes"] == 0, "native job control emitted stderr")
        value = read_json(public.ordinary(output / (label + ".stdout"), 8 << 20))
        require(value.get("job_id") == query["job_id"], "native job control observed another identity")
        save()
        if not cancelling:
            def retain(projection):
                report.setdefault("native_terminal_projections", []).append(projection)
                save()
            value = capture_native_terminal(value, query["job_id"], public=public, binding=binding,
                output=output, label=label, cwd=private, env=selected_env,
                deadline_ns=deadline_ns, retain=retain)
        remaining_native_control(deadline_ns)
        return value

    def job_records():
        folder = Path(config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.is_dir() and not folder.is_symlink(), "native owner changed its durable job namespace")
        files = sorted(folder.glob("*.json"))
        require(len(files) <= 4096, "fresh campaign exceeded the complete native job inventory bound")
        records = {}
        for path in files:
            raw = public.ordinary(path, 4 << 20, mode=0o600)
            value = read_json(raw)
            query = job_query(value, config, installation, target)
            require(path.name == query["job_id"] + ".json", "durable file name differs from its job")
            records[path.name] = {"pin": pin(raw), "record": value, "query": query}
        return records

    def reconcile_jobs(*, cancel_unconfirmed):
        records = job_records()
        for name, row in records.items():
            try:
                query = row["query"]
                try:
                    observed = native_control("hia-job-observation", query)
                except Exception as exc:
                    if not cancel_unconfirmed:
                        raise
                    row["initial_observation_error"] = str(exc)
                    observed = {}
                if observed.get("terminal_publication_confirmed") is not True and cancel_unconfirmed:
                    row["cancellation"] = native_control("hia-job-cancel", query, cancelling=True)
                    deadline = time.monotonic() + 30
                    while observed.get("terminal_publication_confirmed") is not True:
                        require(time.monotonic() < deadline, "original job terminal remains unconfirmed")
                        time.sleep(0.05)
                        observed = native_control("hia-job-observation", query)
                public.validate_observation(observed, query["job_id"])
                remote = Path(query["job_dir"])
                request = read_json(public.ordinary(remote / "request.json", 4 << 20, mode=0o600))
                require(all(request.get(key) == value for key, value in query.items()),
                        "native remote request differs from the original durable binding")
                terminal_raw = public.ordinary(remote / "exit.json", 4 << 20, mode=0o600)
                witness = read_json(public.ordinary(remote / "exit.witness.json", 4 << 20, mode=0o600))
                terminal = public.validate_witness(request, terminal_raw, witness, query["job_id"])
                require(terminal["exit_code"] == observed["exit_code"], "native observation and witnessed exit differ")
                row.update(observed=observed, terminal=pin(terminal_raw), witness=witness)
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                if not cancel_unconfirmed:
                    raise
                cleanup_errors.append("original native job " + name + ": " + str(exc))
            finally:
                report["original_native_jobs"] = records
                save()
        return records

    try:
        save()
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py")
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py")
        require(Path(__file__).resolve() == runtime / "tests/hia_current_native_acceptance.py"
                and Path(__file__).read_bytes() == subprocess.check_output([
                    "git", "--no-replace-objects", "-C", str(runtime), "show",
                    args.expected_runtime_source + ":tests/hia_current_native_acceptance.py"]),
                "current acceptance driver is not from the exact Runtime source")
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["source_imports"] = common.prepare_source_imports(
            [source, runtime], private / "qualification-import-cache")
        sys.path.insert(0, str(source))
        from tools import build_hia_native_distribution as adapter
        from tools import qualify_hia_native_default_distribution as defaults
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_native_cold_chain import collection_members
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        from tools.hia_agent_native_transport import MCPStdio
        require(tuple(adapter.NATIVE_STAGES) == NATIVE_STAGES, "current native stage budgets changed")
        frontend_inputs = {}
        frontend = adapter._frontend_inputs(source, source / adapter.NATIVE_BOOTSTRAP,
            source / adapter.NATIVE_FRONTEND, args.expected_hepta_source, frontend_inputs)
        report["native_profile_admission"] = {"frontend_manifest": frontend,
            "seven_original_roots": list(adapter.NATIVE_ROOT_NAMES),
            "physical_inputs": {path: content(row) for path, row in frontend_inputs.items()},
            "construction_is_not_cold_or_distribution_qualification": True}
        environment = {key: value for key, value in common.clean_environment().items()
                       if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        current = output / "default-distribution"
        # These are the existing observer bounds for one fresh cold and two
        # provided-cold distribution calls, plus the original install/CLI calls.
        default_deadline = (adapter.native_distribution_observer_timeout(cold_only=True)
            + 2 * adapter.native_distribution_observer_timeout(reuse_cold=True) + 2 * (60 + 60 + 14 * 60))
        run("public-default-and-false", isolated_module_command(source,
            "tools.qualify_hia_native_default_distribution", private / "default-import-cache",
            ["--source", source, "--output", current, "--build-default", "--reuse-cold-for-false"]),
            default_deadline)
        report["public_default_report"] = pin((current / "result.json").read_bytes())
        cases = validate_default_report(read_json((current / "result.json").read_bytes()), args.expected_hepta_source)
        physical = []
        for case in cases:
            folder = current / case["name"]
            construction = folder / "work-0/release"
            receipt = read_json((construction / "distribution.json").read_bytes())
            stages = validate_distribution_receipt(receipt, source, construction)
            require(pin(public.ordinary(construction / "build.json", 64 << 20))
                    == content(case["native_build_report"]), "public native builder report changed")
            for row in stages:
                if row["executed"]:
                    for field in ("stdout", "stderr", "receipt"):
                        path = Path(row[field]["path"])
                        require(path.is_relative_to(construction) and pin(public.ordinary(path, 512 << 20)) == content(row[field]),
                                "native stage capture changed or escaped its invocation")
                    require(row["stderr"]["bytes"] == 0, "native stage emitted stderr")
            cold = current / "omitted/work-0/cold.json"
            inputs = read_cold_build_inputs(cold)
            require(inputs.source_head == args.expected_hepta_source, "public cold belongs to another source")
            wheel = Path(case["actual_native_adapter_calls"][0]["wheel"])
            producer_path = construction / "wheel/build.json"
            require(pin(public.ordinary(producer_path, 64 << 20)) == content(case["native_wheel_report"]),
                    "public wheel producer report changed")
            producer, dispatch, archive, _ = defaults.producer_inputs(
                source, wheel, producer_path, inputs.compiler, cold)
            require(archive["wheel"] == content(case["actual_native_adapter_calls"][0]["wheel_pin"]),
                    "public builder returned another complete wheel")
            require(pin(cold.read_bytes()) == content(case["actual_cold"])
                    and pin(inputs.compiler.read_bytes()) == content(case["actual_compiler"]),
                    "public build cold/compiler identity differs from its physical inputs")
            package = Path(receipt["package"]["path"])
            require(package == construction / "release/store.hiapack", "native package path differs")
            raw = common.ordinary_bytes(package, 512 << 20, single_link=False)
            require(pin(raw) == content(receipt["package"]) == content(producer["package"]),
                    "complete Store package differs from native distribution and wheel")
            members, _ = collection_members(raw, digest(raw))
            depot = folder / "ordinary-depot" / digest(raw)
            require({path.name for path in depot.iterdir()} == set(members), "ordinary installed inventory differs")
            for name, row in members.items():
                installed = public.ordinary(depot / name, 512 << 20, mode=row["mode"])
                require(pin(installed) == content(row), "ordinary installed member changed: " + name)
            rebuilt = construction / "installed-rebuild/store.hiapack"
            require(common.ordinary_bytes(rebuilt, 512 << 20, single_link=False) == raw,
                    "installed-source rebuild bytes differ")
            inputs.unchanged()
            physical.append({"depot": str(depot), "package": str(package), "package_sha256": digest(raw),
                "compiler": str(inputs.compiler), "cold_report": str(cold),
                "native_receipt": pin((construction / "distribution.json").read_bytes()),
                "wheel": archive["wheel"], "members": {name: content(row) for name, row in members.items()}})
        report["distribution_inputs"] = physical
        report["checks"]["both_public_builds_installs_and_full_source_rebuilds"] = True
        save()

        selected = physical[0]
        depot = Path(selected["depot"])
        native_installer, service = depot / "hia-worker-install", depot / "hia-mcp-service"
        for executable in (native_installer, service):
            require(public.ordinary(executable, 64 << 20, mode=0o500)[:7] == b"\x7fELF\x02\x01\x01",
                    "installed current entry is not a native ELF")
        if args.allow_disposable_sshd:
            ssh = common.DisposableSSH(private, output, environment)
            ssh.start()
            target, environment = ssh.target, ssh.env
        else:
            target = args.ssh_target
        sentinel = private / "same-host-sentinel"
        sentinel.write_bytes(os.urandom(32))
        info = sentinel.stat()
        probe = run("same-host", ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", target,
            "/usr/bin/stat -c '%d:%i:%u:%a' -- " + shlex.quote(str(sentinel))], 15)
        require((output / "same-host.stdout").read_bytes().strip() ==
                f"{info.st_dev}:{info.st_ino}:{os.geteuid()}:600".encode(), "SSH is not the selected same-host filesystem")
        run("same-kernel", ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", target,
            "/usr/bin/cat -- /proc/sys/kernel/random/boot_id " + shlex.quote(str(sentinel))], 15)
        require((output / "same-kernel.stdout").read_bytes() ==
                Path("/proc/sys/kernel/random/boot_id").read_bytes() + sentinel.read_bytes(), "SSH kernel/nonce differs")
        inputs = private / "inputs"
        inputs.mkdir(mode=0o700)
        installation = private / "native-installation"
        base = {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
            "hosts": {HOST: {"execution_mode": "operator", "ssh_target": target, "platform": "linux",
                "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
                "allow_job_network": True, "allow_detached_fallback": False, "allowed_cwd_prefixes": [str(private)],
                "allowed_read_path_prefixes": [str(private), str(source), "/usr/bin", "/bin"],
                "allowed_write_path_prefixes": [str(private)]}},
            "hia_worker": {"host": HOST, "python_executable": "/unbound/native-worker",
                "working_directory": str(installation), "state_root": str(private / "worker-state"),
                "artifact_roots": [str(inputs)], "worker_sha256": "0" * 64, "backend_sha256": "0" * 64,
                "catalog_sha256": "0" * 64, "native_helpers_sha256": "0" * 64,
                "native_helpers_manifest": "/unbound/worker.json", "timeout_seconds": 120,
                "memory_max_bytes": 1073741824}}
        base_path = private / "input-runtime-config.json"
        public.write_json(base_path, base)
        run("native-worker-install", ["/usr/bin/strace", "-f", "-qq", "-s", "4096", "-e",
            "trace=execve,execveat", "-o", output / "native-worker-install.exec.trace", native_installer,
            "--source", source, "--output", installation, "--compiler", selected["compiler"],
            "--cold-report", selected["cold_report"], "--package", selected["package"],
            "--package-sha256", selected["package_sha256"], "--runtime-config", base_path,
            "--artifact-root", inputs, "--timeout-seconds", "3600"], 3630,
            env={"PATH": "", "LANG": "C", "LC_ALL": "C"})
        report["worker_install_receipt"] = public.install_receipt(
            (output / "native-worker-install.stdout").read_bytes(), selected["package_sha256"])
        report["worker_install_trace"] = public.trace_native_install(output / "native-worker-install.exec.trace", native_installer)
        catalog = public.ordinary(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        config_path, config, manifest_path, binding = public.installed_binding(installation, base, catalog)
        report["installed_binding"] = binding
        report["native_catalog_sha256"] = digest(catalog)
        report["legacy_runtime_catalog_sha256"] = digest((runtime / "src/mcp/hia_tool_catalog.json").read_bytes())
        report["legacy_runtime_catalog_identical"] = report["native_catalog_sha256"] == report["legacy_runtime_catalog_sha256"]
        report["checks"]["ordinary_native_worker_install_and_nineteen_roles"] = True
        command = [str(service), str(config_path), binding["runtime_config_sha256"],
                   str(manifest_path), binding["controller_manifest_sha256"]]

        def open_transport():
            unchanged()
            require(public.installed_binding(installation, base, catalog)[3] == binding,
                    "installed native identity drifted before service launch")
            return MCPStdio(command, cwd=source, env=environment, timeout=180)

        transport = open_transport()
        listing = transport.list_tools()
        tool_names = {row["name"] for row in listing}
        expected_hia = {row["name"] for row in read_json(catalog)["tools"]}
        require(len(expected_hia) == 11 and expected_hia | AUDIT_TOOLS <= tool_names,
                "current native service omitted its HIA or metadata routes")
        report["tools_list"] = listing
        client = ToolClient(transport.call, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                            journal=lambda row: common.record(journal, row))
        campaign = campaign_binding("current-native-" + args.expected_runtime_source[:12] + "-" + args.expected_hepta_source[:12])
        report["campaign"] = campaign
        scenario = scripted_loop(Session(client, prefix=campaign["request_prefix"]), target_slot=campaign["target_slot"])
        report["scenario"], report["calls"] = scenario, client.records
        require({row["tool"] for row in client.records} == expected_hia, "scripted campaign did not execute all eleven tools")

        def pages(name):
            result, cursor, seen = [], None, set()
            while True:
                value = common.generic_call(transport, name, {"limit": 32, "after_id": cursor}, journal)
                result.append(value)
                following = value.get("next_after_id")
                if following is None:
                    return result
                require(type(following) is str and following not in seen, "native metadata cursor repeated")
                seen.add(following)
                cursor = following

        history, archive = pages("request_history"), pages("request_archive")
        usage = common.generic_call(transport, "usage_stats", {}, journal)
        report["metadata_routes"] = {"history": history, "archive": archive, "usage": usage,
                                      "readback": validate_audit(history, archive, usage)}
        report["checks"]["all_eleven_hia_tools_and_three_metadata_routes"] = True
        original = next(row for row in client.records
                        if row["tool"] == "hia_artifact" and row.get("response", {}).get("status") == "completed")
        before = {name: row["pin"] for name, row in reconcile_jobs(cancel_unconfirmed=False).items()}
        require(before, "native campaign retained no durable jobs")
        close_transport()
        transport = open_transport()
        replay = transport.call(original["tool"], original["arguments"])
        require(replay == original["response"]
                and {name: row["pin"] for name, row in job_records().items()} == before,
                "native restart replay changed original response or created/rewrote a durable job")
        report["restart_replay"] = {"original_call": original, "response": replay, "jobs_before_and_after": before}
        close_transport()
        report["checks"]["native_restart_exact_response_without_new_job"] = True
        owner = output / "native-owner-controls"
        run("native-owner-controls", isolated_module_command(source,
            "tools.qualify_hia_mcp_service_owner", private / "owner-import-cache",
            ["--service", service, "--config", config_path, "--manifest", manifest_path, "--output", owner]), 3600)
        owner_report = read_json((owner / "qualification.json").read_bytes())
        require(owner_report.get("passed") is True
                and owner_report.get("service_sha256") == selected["members"]["hia-mcp-service"]["sha256"]
                and {"pending-ping-and-cancellation", "concurrent-64-rejections-and-fd-release"}
                    <= {row["name"] for row in owner_report.get("cases", [])},
                "original native custody/cancellation/concurrency suite did not complete")
        report["owner_controls"] = owner_report
        report["checks"]["native_owner_original_custody_pending_cancel_and_descriptor_recovery"] = True
        require(public.installed_binding(installation, base, catalog)[3] == binding,
                "native installation changed during acceptance")
        unchanged()
        report["checks"]["final_source_and_installed_bytes_retained"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        try:
            if report["status"] != "PASS" and binding is not None:
                # Preserve pre-teardown observations. They never authorize replay,
                # cancellation or a terminal result and cannot replace the HOLD.
                diagnostics_deadline = time.monotonic_ns() + 30000000000
                original_records = job_records()
                report["pre_teardown_original_jobs"] = {
                    name: {"pin": row["pin"], "query": row["query"],
                           "launch_state": row["record"].get("launch_state")}
                    for name, row in original_records.items()}
                report["original_failure_diagnostics"] = {}
                save()
                for name, row in original_records.items():
                    if time.monotonic_ns() >= diagnostics_deadline:
                        report["original_failure_diagnostics"][name] = {
                            "attempted": False, "reason": "diagnostic deadline exhausted"}
                    else:
                        try:
                            report["original_failure_diagnostics"][name] = original_owner_diagnostics(
                                row["record"], config, installation, target, public=public,
                                output=output, cwd=private, env=environment, deadline_ns=diagnostics_deadline)
                        except Exception as exc:
                            report["original_failure_diagnostics"][name] = {"available": False,
                                "error": {"type": type(exc).__name__, "message": str(exc)}}
                    save()
        except BaseException as exc:
            # An interrupted observer or failed report write cannot prevent the
            # original cleanup. Preserve its error without another fallible save.
            report["original_failure_diagnostics_error"] = {
                "type": type(exc).__name__, "message": str(exc)}
        finally:
            try:
                close_transport()
            except BaseException as exc:
                cleanup_errors.append(str(exc))
            if report["status"] != "PASS" and binding is not None:
                try:
                    reconcile_jobs(cancel_unconfirmed=True)
                except BaseException as exc:
                    cleanup_errors.append("native job inventory reconciliation: " + str(exc))
            if ssh is not None:
                try:
                    cleanup_errors.extend(ssh.close())
                except BaseException as exc:
                    cleanup_errors.append(str(exc))
            report["cleanup_errors"] = cleanup_errors
            if cleanup_errors:
                report["status"] = "HOLD"
            journal.close()
            save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
