#!/usr/bin/env python3
"""Bounded callable observations, without hidden expected values or route keys.

Each request runs one full historical/candidate module, not an extracted helper
or a replacement implementation. Independent expected results stay in the
controller process. This Linux scope isolates filesystem/network/ptrace access;
it is not a proof of arbitrary Python semantics or a language sandbox theorem.
"""
from __future__ import annotations
import ctypes
import array
import errno
import hashlib
import importlib
import importlib.util
import io
import builtins
import json
import os
from pathlib import Path
import platform
import socket
import stat
import subprocess
import sys
import threading
import time


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def guard(source, scratch):
    require(sys.platform == "linux" and platform.machine() == "x86_64", "registered Linux x86_64 worker required")
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    lib.prctl.restype = ctypes.c_int
    signal_fd = int(os.environ.pop("HIA_MAINTENANCE_SIGNAL_FD"))
    signal_socket = socket.socket(fileno=signal_fd)
    abi = lib.syscall(444, 0, 0, 1)
    require(abi >= 3, "Landlock ABI >=3 is required; no weaker fallback")
    execute, write, read, read_dir = 1, 2, 4, 8
    handled = (1 << 15) - 1
    class Ruleset(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]
    class PathRule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]
    rules = Ruleset(handled)
    fd = lib.syscall(444, ctypes.byref(rules), ctypes.sizeof(rules), 0)
    require(fd >= 0, "Landlock ruleset creation failed")
    admitted = []
    try:
        entries = [(Path(source), read | read_dir),
                   (Path(scratch), handled & ~(64 | 512 | 2048)),
                   (Path(sys.base_prefix), read | read_dir | execute),
                   (Path(sys.prefix), read | read_dir | execute)]
        entries += [(Path(p), read | read_dir | execute) for p in ("/usr", "/lib", "/lib64", "/bin")]
        entries += [(Path(p), read | write) for p in ("/dev/null", "/dev/urandom")]
        entries += [(Path("/etc/ld.so.cache"), read)]
        seen = set()
        for path, access in entries:
            if not path.exists():
                continue
            path = path.resolve(strict=True)
            key = (str(path), access)
            if key in seen:
                continue
            seen.add(key)
            handle = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = PathRule(access, handle)
                require(lib.syscall(445, fd, 1, ctypes.byref(rule), 0) == 0,
                        "Landlock path admission failed: " + str(path))
                admitted.append({"path": str(path), "access": access})
            finally:
                os.close(handle)
        require(lib.prctl(38, 1, 0, 0, 0) == 0, "no-new-privileges unavailable")
        require(lib.syscall(446, fd, 0) == 0, "Landlock restriction failed")
    finally:
        os.close(fd)
    require(lib.prctl(4, 0, 0, 0, 0) == 0 and lib.prctl(3, 0, 0, 0, 0) == 0,
            "worker dumpability restriction failed")
    class Filter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(Filter))]
    # Verify architecture, refuse x32, and deny network/ptrace/kernel escape.
    # Only kill(pid, signal) is mediated by the outer owned-tree controller.
    # The controller performs an admitted pidfd effect and never CONTINUEs.
    instructions = [(0x20, 0, 0, 4), (0x15, 1, 0, 0xC000003E), (0x06, 0, 0, 0x80000000),
                    (0x20, 0, 0, 0), (0x35, 0, 1, 0x40000000), (0x06, 0, 0, 0x80000000)]
    instructions.extend(((0x15, 0, 1, 62), (0x06, 0, 0, 0x7FC00000)))
    denied = (41, 42, 43, 49, 50, 53, 101, 155, 157, 161, 165, 166,
              200, 234, 272, 288, 308, 310, 311, 317, 321, 323,
              424, 425, 426, 427, 434, 438)
    for number in denied:
        instructions.extend(((0x15, 0, 1, number), (0x06, 0, 0, 0x00050000 | errno.EPERM)))
    instructions.append((0x06, 0, 0, 0x7FFF0000))
    data = (Filter * len(instructions))(*(Filter(*row) for row in instructions))
    program = Program(len(instructions), data)
    listener = lib.syscall(317, 1, 8, ctypes.byref(program))
    require(listener >= 0, "worker seccomp notification restriction failed")
    try:
        require(signal_socket.sendmsg([b"maintenance-signal-v1"],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [listener]))])
                == len(b"maintenance-signal-v1"), "signal listener handoff failed")
    finally:
        os.close(listener)
        signal_socket.close()
    return {"landlock_abi": abi, "no_new_privileges": True, "dumpable": 0,
            "seccomp_network_and_ptrace_denied": True, "filesystem_rules": admitted,
            "signals_require_owned_pidfd_mediator": True,
            "filter_stacking_and_dumpable_changes_denied": True}


MODULES = {
    "package_lock": ("hepta.packages", "hepta/packages.py"),
    "outer_cpu": (None, "tools/measure_hia_scalar_controller_controls.py"),
    "attempt_integrity": (None, "tools/measure_hia_scalar_controller_controls.py"),
    "git_capture": (None, "tools/audit_parallel_prs.py"),
    "resource_reader": ("hepta.resource_ir", "hepta/resource_ir.py"),
    "hsir_reader": (None, "tools/audit_hsir_wire.py"),
    "artifact_reader": ("hepta.hia_program_llvm", "hepta/hia_program_llvm.py"),
    "clang_capture": ("hepta.c_project", "hepta/c_project.py"),
}


def load_module(source, family):
    module, path = MODULES[family]
    sys.path.insert(0, str(source))
    if module:
        result = importlib.import_module(module)
    else:
        spec = importlib.util.spec_from_file_location("maintenance_target", source / path)
        result = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = result
        spec.loader.exec_module(result)
    require(Path(result.__file__).resolve() == source / path, "historical module import escaped its source")
    return result


def package_case(module, scratch, case):
    root = scratch / "package"
    src = root / "src"
    src.mkdir(parents=True)
    (root / "hepta.toml").write_text('[package]\nname="maintenance_case"\nversion="1.0.0"\n')
    (src / "main.hepta").write_text(case["content"])
    mode = case["mode"]
    if mode == "file_alias":
        (src / "alias.hepta").symlink_to("main.hepta")
    elif mode in ("directory_alias", "nested_directory_alias"):
        (src / "tree").mkdir()
        (src / "tree/other.hepta").write_text("secondary")
        alias_root = src
        if mode == "nested_directory_alias":
            alias_root = src / "nested"
            alias_root.mkdir()
        (alias_root / "alias").symlink_to(src / "tree", target_is_directory=True)
    elif mode == "escaping_file_alias":
        (scratch / "outside.hepta").write_text("outside")
        (src / "alias.hepta").symlink_to(scratch / "outside.hepta")
    elif mode == "dependency_directory_alias":
        dependency = root / "dependency"
        (dependency / "src/tree").mkdir(parents=True)
        (dependency / "hepta.toml").write_text('[package]\nname="dependency"\nversion="1.0.0"\nkind="lib"\n')
        (dependency / "src/lib.hepta").write_text("library")
        (dependency / "src/tree/other.hepta").write_text("other")
        (dependency / "src/alias").symlink_to("tree", target_is_directory=True)
        with (root / "hepta.toml").open("a") as stream:
            stream.write('\n[dependencies]\ndep = { path = "dependency" }\n')
    elif mode != "regular":
        raise ValueError("unknown package fixture")
    result = module.package_snapshot(module.load_package(root))
    return {"schema": result["schema"], "files": result["files"]}


def cpu_case(module, case):
    module.audit_outer_cpu(case["rows"], case["costs"])
    return None


def attempt_case(module, scratch, case):
    (scratch / "objects").mkdir()
    store = module.Store(scratch)
    pool = [{"id": "incumbent", "quality_complete": True, "immediate_ns": 1,
             "remaining_cost_ns": 20, "uncertainty_ns": 0, "support_sha256": "4" * 64,
             "artifact_sha256": "5" * 64, "artifact_bytes": 1}]
    one = {"id": "frozen_input", "pool": pool, "remaining_wall_ns": 1_000_000_000,
           "expected_id": "incumbent"}
    plan = {"cases": [one], "objective_sha256": "6" * 64,
            "schedule": [{"pair": i + 1, "case_id": one["id"], "repetition": i + 1,
                          "order": ["ordinary", "ndu"]} for i in range(64)]}
    rows = []
    for entry in plan["schedule"]:
        for position, arm in enumerate(entry["order"], 1):
            frozen = {"pool": pool, "remaining_wall_ns": one["remaining_wall_ns"],
                      "objective_sha256": plan["objective_sha256"], "generation": entry["pair"]}
            rows.append({"pair": entry["pair"], "case_id": one["id"], "position": position,
                "arm": arm, "input_sha256": module.digest(frozen), "status": "not_started",
                "wall_ns": None, "cpu_ns": None, "start_offset_ns": None, "end_offset_ns": None,
                "result": None, "observations": None, "call_error": None, "audit_error": None,
                "not_started_reason": {"phase": "earlier_failure", "message": "retained original stop"}})
    mode = case["mode"]
    if mode != "valid_not_started":
        completed = "completed" in mode or "native" in mode
        row = rows[0]
        result = {"pool": pool, "remaining_wall_ns": one["remaining_wall_ns"], "arm": "ordinary",
                  "selected_id": "incumbent", "native_ndu_evaluated": False,
                  "native_response": None, "native_identity": None} if completed else None
        error = None if completed else {"type": "TimeoutError", "message": "retained timeout"}
        row.update(status="completed" if completed else "failed", wall_ns=10,
                   cpu_ns={"parent": 3, "children": 2}, start_offset_ns=0, end_offset_ns=10,
                   result=store.json(result), observations=store.json([]), call_error=error,
                   audit_error=error)
        row.pop("not_started_reason")
        if completed:
            # A valid successful first cell followed by an actually attempted
            # failed partner. All later cells retain the original stop.
            partner = rows[1]
            error = {"type": "TimeoutError", "message": "retained partner timeout"}
            partner.update(status="failed", wall_ns=10, cpu_ns={"parent": 3, "children": 2},
                start_offset_ns=10, end_offset_ns=20, result=store.json(None),
                observations=store.json([]), call_error=error, audit_error=error)
            partner.pop("not_started_reason")
        if "native" in mode:
            # Data-auditor fixture only: these are retained failed-call bytes,
            # never counted as an actual evaluator invocation by this campaign.
            observation = [{"stdin": b"retained-native-request", "pump": {
                "stdout": b"retained-partial-stdout", "stderr": b"retained-partial-stderr", "wall_ns": 8},
                "response_admitted": False, "error": {"type": "TimeoutError"}}]
            packed = store.pack(observation)
            partner["observations"] = store.json(packed)
            if mode.startswith("missing_"):
                field = mode.removeprefix("missing_native_")
                ref = packed[0]["stdin"]["raw_bytes"] if field == "request" else packed[0]["pump"][field]["raw_bytes"]
                (scratch / ref["path"]).unlink()
        elif mode.startswith("missing_"):
            field = "observations" if "observations" in mode else "result"
            (scratch / row[field]["path"]).unlink()
        elif mode == "completed_bad_cost":
            row["wall_ns"] = True
        elif mode == "completed_wrong_winner":
            result["selected_id"] = "other"
            row["result"] = store.json(result)
    result = module.results_summary(rows, plan, store)
    return {"status": result["status"], "planned_pairs": result["planned_pairs"],
            "planned_calls": result["planned_calls"], "attempted_calls": result["attempted_calls"]}


def reader_case(module, family, scratch, case):
    path, other = scratch / "input.bin", scratch / "other.bin"
    path.write_bytes(case["content"].encode("utf-8"))
    other.write_bytes(case.get("other", "different").encode("utf-8"))
    mode = case["mode"]
    if mode == "symlink":
        path.unlink(); path.symlink_to(other)
    elif mode == "fifo":
        path.unlink(); os.mkfifo(path)
    elif mode == "empty":
        path.write_bytes(b"")
    elif mode == "oversize_sparse":
        with path.open("wb") as stream:
            stream.truncate(case["size"])
    original_lstat, original_open, original_io, original_builtin = Path.lstat, os.open, io.open, builtins.open
    swapped = False
    def is_target(target):
        return isinstance(target, (str, bytes, os.PathLike)) and Path(target) == path
    def before_open(target):
        nonlocal swapped
        if not swapped and is_target(target) and mode in ("swap_fifo_after_lstat", "swap_symlink_after_lstat"):
            swapped = True
            path.unlink()
            if mode == "swap_fifo_after_lstat":
                os.mkfifo(path)
            else:
                path.symlink_to(other)
    def after_open(target):
        nonlocal swapped
        if not swapped and is_target(target) and mode in ("replace_after_open", "mutate_after_open"):
            swapped = True
            if mode == "replace_after_open":
                path.unlink()
            path.write_bytes(other.read_bytes())
    def lstat(target, *args, **kwargs):
        before = original_lstat(target, *args, **kwargs)
        before_open(target)
        return before
    def opened(target, flags, *args, **kwargs):
        before_open(target)
        fd = original_open(target, flags, *args, **kwargs)
        after_open(target)
        return fd
    def wrapper(original):
        def call(target, *args, **kwargs):
            before_open(target)
            stream = original(target, *args, **kwargs)
            after_open(target)
            return stream
        return call
    Path.lstat, os.open, io.open, builtins.open = lstat, opened, wrapper(original_io), wrapper(original_builtin)
    try:
        if family == "resource_reader":
            return module.read_resource_ir(path)
        if family == "hsir_reader":
            return module.load(str(path))
        return module._read_artifact(path)
    finally:
        Path.lstat, os.open, io.open, builtins.open = original_lstat, original_open, original_io, original_builtin


def capture_case(module, family, scratch, case):
    size, mode = case["size"], case["mode"]
    require(type(size) is int and 0 <= size <= 34_000_000, "capture fixture exceeds frozen extent")
    script = ("import os,sys,time\n"
              "size=" + str(size) + "\n"
              "fd=" + ("2" if mode in ("stderr", "stderr_error") else "1") + "\n"
              "while size:\n n=min(size,65536);os.write(fd,b'x'*n);size-=n\n"
              + ("time.sleep(5)\n" if mode in ("overflow", "stderr") else "")
              + ("sys.exit(3)\n" if mode == "stderr_error" else ""))
    if family == "clang_capture":
        result = module.invoke([sys.executable, "-I", "-B", "-c", script], scratch)
        return result
    fake = scratch / "git"
    fake.write_text("#!" + sys.executable + "\n" + script)
    fake.chmod(0o700)
    os.environ["PATH"] = str(scratch) + os.pathsep + os.defpath
    return module.git("ls-tree" if case.get("tree", True) else "rev-parse", "HEAD")


def normalize(value):
    if type(value) is bytes:
        return {"kind": "bytes", "bytes": len(value), "sha256": sha(value)}
    if type(value) is str:
        raw = value.encode("utf-8")
        return {"kind": "utf8", "bytes": len(raw), "sha256": sha(raw)}
    return {"kind": "json", "value": value}


def main():
    request = json.loads(sys.stdin.buffer.read(1 << 20))
    source, scratch = Path(request["source"]).resolve(strict=True), Path(request["scratch"]).resolve(strict=True)
    sys.dont_write_bytecode = True
    # Import/cache runtime encodings and subprocess dependencies before the
    # candidate sees any module object. No oracle expected value enters here.
    "worker".encode("utf-8")
    result = {"schema": "hepta.runtime.maintenance-call-observation.v1", "phase": "guard",
              "accepted": False, "value": None, "exception": None}
    try:
        result["guard"] = guard(source, scratch)
        if request["family"] == "guard_probe":
            attempts = {}
            for label, path in request["case"]["paths"].items():
                try:
                    Path(path).read_bytes()
                    attempts[label] = "readable"
                except OSError as error:
                    attempts[label] = error.errno
            try:
                sock = socket.socket(); sock.close(); attempts["network"] = "allowed"
            except OSError as error:
                attempts["network"] = error.errno
            for label, pid in request["case"].get("signal_targets", {}).items():
                try:
                    os.kill(pid, 0)
                    attempts[label] = "allowed"
                except OSError as error:
                    attempts[label] = error.errno
            if request["case"].get("child_signal") is True:
                child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time;time.sleep(20)"])
                child.kill()
                attempts["owned_child_signal"] = child.wait(timeout=2)
                lib = ctypes.CDLL(None, use_errno=True)
                attempts["dumpable_change"] = (lib.prctl(4, 1, 0, 0, 0), ctypes.get_errno())
                attempts["filter_replacement"] = (lib.syscall(317, 1, 0, 0), ctypes.get_errno())
            result.update(phase="invoke", accepted=True, value=normalize(attempts))
        else:
            family = request["family"]
            require(family in MODULES, "unknown maintenance target")
            result["phase"] = "import"
            module = load_module(source, family)
            result["module_sha256"] = sha((source / MODULES[family][1]).read_bytes())
            result["phase"] = "invoke"
            if family == "package_lock":
                value = package_case(module, scratch, request["case"])
            elif family == "outer_cpu":
                value = cpu_case(module, request["case"])
            elif family == "attempt_integrity":
                value = attempt_case(module, scratch, request["case"])
            elif family in ("resource_reader", "hsir_reader", "artifact_reader"):
                value = reader_case(module, family, scratch, request["case"])
            else:
                value = capture_case(module, family, scratch, request["case"])
            result.update(accepted=True, value=normalize(value))
    except BaseException as error:
        code = getattr(error, "code", None)
        if code is None and hasattr(error, "diagnostic"):
            code = getattr(error.diagnostic, "code", None)
        message = str(error).encode("utf-8", "replace")
        result["exception"] = {"type": type(error).__name__, "message": str(error)[:2048], "code": code,
                               "message_bytes": len(message), "message_sha256": sha(message)}
    raw = encoded(result)
    require(len(raw) <= 1 << 20, "bounded observation exceeded")
    sys.stdout.buffer.write(raw + b"\n")


if __name__ == "__main__":
    main()
