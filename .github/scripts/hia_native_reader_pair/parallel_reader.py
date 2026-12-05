"""Explicit two-process execution of complete, frozen read-only evidence groups.

Copyright (c) 2026 Muvon Un Limited.
The original admission, materialization closure, and final statements stay in
the parent. No reader result is cached; all physical readers and assertions run.
This candidate has no CLI and grants no original collector qualification.
"""
from __future__ import annotations

import ast
import copy
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import sys
import threading
import time
import traceback
import types
from contextlib import contextmanager

ORIGINAL_GIT = "ece45fb8dc961397c394270e1f3328618e51f328"
ORIGINAL_BYTES = 199224
PLAN_GIT = "fe70609007ce198d24ba023a87e72f9f96fb04d8"
PLAN_BYTES = 267296
OWNER_GIT = "921f73913d8682f033e16c64faf5b6943b3b0c65"
OWNER_BYTES = 73634
GROUPS = ("readers_a", "readers_b")
MAX_RESULT_BYTES = 64 << 20
MAX_PAIR_BYTES = 128 << 20
OBSERVED_NAMES = frozenset({
    "batch_params_native", "batch_params_original", "batch_input_native",
    "batch_input_original", "batch_diff_native", "batch_diff_original",
    "span_native", "span_retired", "span_original", "checked_view_original",
    "inspect", "evidence", "retained_filesystem_parity", "filesystem_public_original",
    "retained_config_original", "retained_execution_original", "original_fixture_transport",
    "sources", "check_original_sources", "validate_cold_evidence", "verify_pipeline_receipts",
    "verify_collected_receipts", "check_compiled_modules",
})

def require(value, message):
    if not value:
        raise ValueError(message)

def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def remaining(deadline):
    left = deadline - time.monotonic()
    require(left > 0, "original absolute reader deadline exhausted")
    return left

def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def directory_identity(info):
    # Creating our evidence changes directory size/timestamps. Named identity,
    # ownership and mode remain fixed and are checked through every held parent.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


class Directory:
    """Hold every ancestor and verify named reachability before and after I/O."""
    def __init__(self, path, *, create=False):
        self.path = Path(os.path.abspath(path))
        self.chain = []
        self.closed = False
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            descriptor = os.open("/", flags)
            self.chain.append((None, "/", descriptor, directory_identity(os.fstat(descriptor))))
            parts = self.path.parts[1:]
            require(parts, "dedicated non-root evidence directory required")
            for index, name in enumerate(parts):
                parent = self.chain[-1][2]
                if create and index == len(parts) - 1:
                    os.mkdir(name, mode=0o700, dir_fd=parent)
                before = os.stat(name, dir_fd=parent, follow_symlinks=False)
                require(stat.S_ISDIR(before.st_mode), "ordinary named ancestor required")
                descriptor = os.open(name, flags, dir_fd=parent)
                self.chain.append((parent, name, descriptor, directory_identity(os.fstat(descriptor))))
                require(directory_identity(before) == self.chain[-1][3], "ancestor changed while opening")
            if create:
                require(stat.S_IMODE(os.fstat(self.fd).st_mode) == 0o700,
                        "owned evidence directory mode differs")
            self.verify()
        except BaseException:
            self.close(verify=False)
            raise

    @property
    def fd(self):
        require(not self.closed, "owned directory already closed")
        return self.chain[-1][2]

    def verify(self):
        require(not self.closed, "owned directory already closed")
        for parent, name, descriptor, before in self.chain:
            require(directory_identity(os.fstat(descriptor)) == before,
                    "held evidence directory identity changed")
            named = (os.stat("/", follow_symlinks=False) if parent is None
                     else os.stat(name, dir_fd=parent, follow_symlinks=False))
            require(directory_identity(named) == before, "named evidence ancestor was replaced")

    @staticmethod
    def name(value):
        require(type(value) is str and value not in ("", ".", "..")
                and "/" not in value and "\0" not in value, "one ordinary evidence leaf required")
        return value

    def mkdir(self, name):
        self.verify()
        os.mkdir(self.name(name), mode=0o700, dir_fd=self.fd)
        self.verify()
        return Directory(self.path / name)

    def create(self, name):
        self.verify()
        descriptor = os.open(self.name(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
        try:
            info = os.fstat(descriptor)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600, "owned ordinary evidence file required")
            self.verify()
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    def save(self, name, raw):
        descriptor = self.create(name)
        try:
            view = memoryview(raw)
            while view:
                written = os.write(descriptor, view)
                require(written > 0, "short evidence write")
                view = view[written:]
            os.fsync(descriptor)
            actual = os.fstat(descriptor)
            require(actual.st_size == len(raw)
                    and identity(os.stat(name, dir_fd=self.fd, follow_symlinks=False)) == identity(actual),
                    "owned evidence changed while saving")
            self.verify()
        finally:
            os.close(descriptor)
        os.fsync(self.fd)
        require(self.read(name, limit=len(raw)) == raw, "durable evidence complete readback differs")

    def read(self, name, *, limit):
        self.verify()
        descriptor = os.open(self.name(name), os.O_RDONLY | os.O_CLOEXEC
                             | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size <= limit, "complete bounded ordinary reader input required")
            chunks, size = [], 0
            while block := os.read(descriptor, min(1 << 20, limit + 1 - size)):
                size += len(block)
                require(size <= limit, "reader input grew outside the original bound")
                chunks.append(block)
            require(size == before.st_size and identity(os.fstat(descriptor)) == identity(before)
                    and identity(os.stat(name, dir_fd=self.fd, follow_symlinks=False)) == identity(before),
                    "reader input changed during complete read")
            self.verify()
            return b"".join(chunks)
        finally:
            os.close(descriptor)

    def close(self, *, verify=True):
        if self.closed:
            return
        try:
            if verify and self.chain:
                self.verify()
        finally:
            self.closed = True
            errors = []
            for _, _, descriptor, _ in reversed(self.chain):
                try:
                    os.close(descriptor)
                except OSError as error:
                    errors.append(error)
            if errors:
                raise errors[0]


def read_regular(path, *, limit):
    path = Path(os.path.abspath(path))
    directory = Directory(path.parent)
    try:
        return directory.read(path.name, limit=limit)
    finally:
        directory.close()

def process_identity(pid):
    raw = Path("/proc", str(pid), "stat").read_text()
    fields = raw[raw.rfind(")") + 2:].split()
    return {"pid": pid, "parent_pid": int(fields[1]), "group": int(fields[2]),
            "session": int(fields[3]), "start_ticks": int(fields[19])}

def descendants():
    children = set()
    for folder in Path("/proc").iterdir():
        if not folder.name.isdigit():
            continue
        try:
            row = process_identity(int(folder.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
        if row["parent_pid"] == os.getpid():
            children.add(row["pid"])
    return children

def json_domain(value):
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        encoded(value)
        return
    if type(value) is list:
        for child in value:
            json_domain(child)
        return
    if type(value) is dict and all(type(key) is str for key in value):
        for child in value.values():
            json_domain(child)
        return
    raise TypeError("complete reader result is outside its persisted JSON domain")

def full_ast(node):
    return ast.dump(node, annotate_fields=True, include_attributes=False)


def code_identity(code):
    """All executable/code-location fields, independent of marshal memo flags."""
    def constant(value):
        if type(value) is types.CodeType:
            return {"code": code_identity(value)}
        if value is Ellipsis:
            return {"ellipsis": True}
        if type(value) in (type(None), bool, int, str):
            return {"type": type(value).__name__, "value": value}
        if type(value) is bytes:
            return {"bytes_hex": value.hex()}
        if type(value) is float:
            return {"float_hex": value.hex()}
        if type(value) is complex:
            return {"complex_hex": [value.real.hex(), value.imag.hex()]}
        if type(value) is tuple:
            return {"tuple": [constant(item) for item in value]}
        if type(value) is frozenset:
            return {"frozenset": sorted((constant(item) for item in value), key=encoded)}
        raise TypeError("unrecognized frozen code constant")
    fields = ("co_argcount", "co_posonlyargcount", "co_kwonlyargcount", "co_nlocals",
              "co_stacksize", "co_flags", "co_code", "co_consts", "co_names", "co_varnames",
              "co_filename", "co_name", "co_qualname", "co_firstlineno", "co_linetable",
              "co_exceptiontable", "co_freevars", "co_cellvars")
    return {name: constant(getattr(code, name)) for name in fields}

class ObservedCalls(ast.NodeTransformer):
    def __init__(self, statement):
        self.statement, self.sequence = statement, 0
        self.descriptors = []
    def visit_Call(self, node):
        # Visit argument calls first, retaining the original Python evaluation order.
        original = copy.deepcopy(node)
        node = self.generic_visit(node)
        name = (original.func.id if isinstance(original.func, ast.Name)
                else original.func.attr if isinstance(original.func, ast.Attribute) else "")
        observed = (name in OBSERVED_NAMES or name.endswith("_evidence")
                    or name.endswith("_retirement") or name in ("retained_original", "original_evidence")
                    or name.startswith("compare_") or name.startswith("check_") and "receipts" in name)
        if not observed:
            return node
        label = str(self.statement) + ":" + str(self.sequence)
        self.sequence += 1
        self.descriptors.append({"id": label, "statement": self.statement,
                                 "call": ast.unparse(original.func), "source": ast.unparse(original)})
        return ast.copy_location(ast.Call(
            func=ast.Name(id="_observed_reader_call", ctx=ast.Load()),
            args=[ast.Constant(label), node.func, *node.args], keywords=node.keywords), node)

class Unobserve(ast.NodeTransformer):
    def visit_Call(self, node):
        node = self.generic_visit(node)
        if isinstance(node.func, ast.Name) and node.func.id == "_observed_reader_call":
            require(len(node.args) >= 2 and isinstance(node.args[0], ast.Constant),
                    "generated reader call shape differs")
            return ast.copy_location(ast.Call(func=node.args[1], args=node.args[2:],
                                             keywords=node.keywords), node)
        return node

class Program:
    """Preserve every original statement and the original loaded import graph."""
    def __init__(self, original, source_raw, plan_raw):
        require(type(original) is types.FunctionType, "actual original function required")
        source_pin, plan_pin = pin(source_raw), pin(plan_raw)
        require(source_pin["git_blob"] == ORIGINAL_GIT and source_pin["bytes"] == ORIGINAL_BYTES,
                "complete original checker source differs")
        require(plan_pin["git_blob"] == PLAN_GIT and plan_pin["bytes"] == PLAN_BYTES,
                "frozen complete statement plan differs")
        code = compile(source_raw, original.__code__.co_filename, "exec",
                       dont_inherit=True, optimize=0)
        declared = [item for item in code.co_consts
                    if type(item) is types.CodeType and item.co_name == "check_input_pins"]
        require(len(declared) == 1 and code_identity(declared[0]) == code_identity(original.__code__),
                "actual executed original checker code differs")
        self.original, self.source_pin, self.plan_pin = original, source_pin, plan_pin
        self.source_raw, self.plan_raw = source_raw, plan_raw
        self.plan = json.loads(plan_raw)["check_input_pins"]
        tree = ast.parse(source_raw)
        self.function = next(node for node in tree.body
                             if isinstance(node, ast.FunctionDef) and node.name == "check_input_pins")
        require(len(self.function.body) == 144
                and hashlib.sha256(full_ast(self.function).encode()).hexdigest()
                    == self.plan["original_function_ast_sha256"], "complete original function AST differs")
        flattened = sorted(index for rows in self.plan["groups"].values() for index in rows)
        require(flattened == list(range(144)) and not self.plan["cross_domain_dependencies"]
                and not self.plan["parent_values_required_by_workers"], "complete dependency partition differs")
        groups = self.plan["groups"]
        require(set(groups) == {"serial_admission", "serial_materialization", *GROUPS, "serial_final"}
                and all(rows == sorted(set(rows)) and all(type(index) is int for index in rows)
                        for rows in groups.values()), "explicit group namespace or statement order differs")
        owners = {index: group for group, rows in groups.items() for index in rows}
        require(all(owners[edge["producer"]] == owners[edge["consumer"]]
                    and edge["producer"] < edge["consumer"] for edge in self.plan["dependencies"]),
                "original dependency order or group-local lifetime differs")
        closure = {76, 77, 120, 134}
        while True:
            previous = set(closure)
            for edge in self.plan["dependencies"]:
                pair = {edge["producer"], edge["consumer"]}
                if closure & pair:
                    closure.update(pair)
            if closure == previous:
                break
        require(groups["serial_materialization"] == sorted(closure)
                and groups["serial_admission"] == list(range(11))
                and groups["serial_final"] == list(range(139, 144))
                and {key: len(rows) for key, rows in groups.items()} == {
                    "serial_admission": 11, "serial_materialization": 22,
                    "readers_a": 26, "readers_b": 80, "serial_final": 5},
                "complete parent materialization closure or original boundaries differ")
        for index, node in enumerate(self.function.body):
            row = self.plan["statements"][index]
            require(row["index"] == index and row["owner"] == owners[index]
                    and hashlib.sha256(full_ast(node).encode()).hexdigest() == row["ast_sha256"],
                    "individual original statement differs")
        self.before_code = code_identity(original.__code__)
        # These are value access/conversion/raise expressions, rather than a
        # reader whose complete semantic return must be transported.
        ignored = {"Path", "ValueError", "any", "capture_gate.exact", "executable",
                   "report.get", "row.get", "rustc.with_name", "str",
                   "result_qualification.KEYS.items", "storage_pipeline.KEYS.items"}
        for index in range(11, 139):
            transformed = ObservedCalls(index)
            transformed.visit(copy.deepcopy(self.function.body[index]))
            selected = {row["call"] for row in transformed.descriptors}
            actual = {ast.unparse(node.func) for node in ast.walk(self.function.body[index])
                      if isinstance(node, ast.Call)}
            require(actual <= ignored | selected,
                    "a semantic reader lacks complete result transport: " + repr(actual - ignored - selected))

    def indexes(self, group):
        return (sorted(self.plan["groups"][GROUPS[0]] + self.plan["groups"][GROUPS[1]])
                if group == "readers_serial" else self.plan["groups"][group])

    def compile_group(self, group, begin, end, observed):
        indexes = self.indexes(group)
        body, descriptors = [], []
        for index in indexes:
            original = self.function.body[index]
            transformer = ObservedCalls(index)
            current = transformer.visit(copy.deepcopy(original))
            require(full_ast(Unobserve().visit(copy.deepcopy(current))) == full_ast(original),
                    "whole original statement inverse differs")
            descriptors.extend(transformer.descriptors)
            body.append(ast.Expr(value=ast.Call(func=ast.Name(id="_begin_reader_statement", ctx=ast.Load()),
                                                args=[ast.Constant(index)], keywords=[])))
            body.append(current)
            body.append(ast.Expr(value=ast.Call(func=ast.Name(id="_end_reader_statement", ctx=ast.Load()),
                                                args=[ast.Constant(index)], keywords=[])))
        fn = copy.deepcopy(self.function)
        fn.name = "_fixed_" + group
        fn.body = body
        module = ast.Module(body=[ast.ImportFrom(module="__future__",
                names=[ast.alias(name="annotations")], level=0), fn], type_ignores=[])
        ast.fix_missing_locations(module)
        globals_copy = dict(self.original.__globals__)
        globals_copy["_begin_reader_statement"] = begin
        globals_copy["_end_reader_statement"] = end
        globals_copy["_observed_reader_call"] = observed
        exec(compile(module, self.original.__code__.co_filename, "exec",
                     dont_inherit=True, optimize=0), globals_copy)
        return globals_copy[fn.name], {"call_descriptors": descriptors,
                "generated_source": ast.unparse(module) + "\n",
                "generated_ast_sha256": hashlib.sha256(full_ast(module).encode()).hexdigest(),
                "original_statement_indices": indexes,
                "all_original_statement_bodies_inverse_equal": True}
    def verify_loaded(self):
        require(code_identity(self.original.__code__) == self.before_code,
                "original checker code changed during selected execution")

class Recording:
    def __init__(self, directory, group, indexes, deadline):
        self.directory, self.group, self.indexes, self.deadline = directory, group, indexes, deadline
        self.current, self.entered, self.completed, self.records, self.bytes = None, [], [], 0, 0
        self.occurrences = {}
        self.stream = os.fdopen(directory.create("readers.jsonl"), "wb")
    def append(self, value):
        raw = encoded(value)
        require(self.bytes + len(raw) <= MAX_RESULT_BYTES, "complete reader result bound exceeded")
        self.stream.write(raw)
        self.stream.flush()
        self.bytes += len(raw)
    def begin(self, index):
        remaining(self.deadline)
        require(self.current is None and index == self.indexes[len(self.completed)],
                "original statement execution order differs")
        self.current = index
        self.append({"event": "statement_begin", "index": index})
        self.entered.append(index)
    def end(self, index):
        require(self.current == index, "original statement completion order differs")
        remaining(self.deadline)
        self.append({"event": "statement_complete", "index": index})
        self.completed.append(index)
        self.current = None
    def call(self, label, function, *args, **kwargs):
        occurrence = self.occurrences.get(label, 0)
        self.occurrences[label] = occurrence + 1
        self.append({"event": "reader_begin", "id": label, "occurrence": occurrence})
        try:
            value = function(*args, **kwargs)
            json_domain(value)
        except BaseException as error:
            self.append({"event": "reader_error", "id": label, "occurrence": occurrence,
                         "error": {"type": type(error).__name__, "message": str(error)}})
            raise
        self.append({"event": "reader_result", "id": label, "occurrence": occurrence, "value": value})
        self.records += 1
        return value
    def close(self):
        try:
            self.stream.flush()
            os.fsync(self.stream.fileno())
        finally:
            self.stream.close()

class ReadOnlyCalls:
    """Reject Python filesystem writes while an original reader is running.

    This is a scoped fail-closed audit, not an OS sandbox. The frozen subprocess
    readers and the original complete before/after source/output guards remain
    necessary. Relative/dirfd writes are refused too; no path exemption exists.
    Our evidence descriptors are created before entering this scope.
    """
    def __init__(self):
        self.active = False
        sys.addaudithook(self.audit)
    @staticmethod
    def _anonymous_pipe_fd(descriptor):
        # io.open(fd, "wb") wraps Popen's existing anonymous stdin pipe; it
        # neither opens a pathname nor writes to a filesystem object here.
        # Named FIFOs, regular/memfd files, sockets, devices and path aliases
        # remain refused. Check the same live descriptor on both sides of the
        # kernel procfs link read so descriptor replacement cannot qualify.
        if type(descriptor) is not int or descriptor < 0:
            return False
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISFIFO(before.st_mode):
                return False
            target = os.readlink("/proc/self/fd/" + str(descriptor))
            after = os.fstat(descriptor)
        except OSError:
            return False
        return (target == "pipe:[" + str(before.st_ino) + "]"
                and identity(before) == identity(after))
    def audit(self, event, args):
        if not self.active:
            return
        if event == "open" and len(args) >= 3:
            mode, flags = args[1], args[2]
            writing = (isinstance(mode, str) and any(x in mode for x in "wax+")) or (
                isinstance(flags, int) and flags & (
                    os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            require(not writing or self._anonymous_pipe_fd(args[0]),
                    "read-only original reader attempted a filesystem write")
        require(event not in {"os.remove", "os.rmdir", "os.mkdir", "os.chmod", "os.chown",
                              "os.truncate", "os.utime", "os.rename", "os.link", "os.symlink"},
                "read-only original reader attempted a filesystem mutation")
    def __enter__(self):
        self.active = True
        return self
    def __exit__(self, *_):
        self.active = False


def failure(error):
    return {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}


def original_owner(owner_type, owner_raw, *, expected_owner=None):
    if expected_owner is None:
        require(pin(owner_raw)["git_blob"] == OWNER_GIT and len(owner_raw) == OWNER_BYTES,
                "complete original owner source differs")
    else:
        require(type(expected_owner) is dict and set(expected_owner) == {"bytes", "sha256", "git_blob"}
                and pin(owner_raw) == expected_owner, "complete Git-admitted Owner source differs")
        segments = {
            "Owner": (6623, "d5a688c6a48b9fb20ce7119917834dcb0e37792f6222d25986ab3b958f67a947"),
            "proc_table": (427, "c8263fbca518b69990d251cca7ec700b1220dc7744bda140a6d8cf770ed2cfe3"),
            "require": (86, "3fdec831bc6a8b34347d709354ae8fde3c062ad2c902f070ba93171e01685951")}
        text = owner_raw.decode()
        declared_segments = {node.name: ast.get_source_segment(text, node).encode()
                             for node in ast.parse(text).body
                             if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in segments}
        require(set(declared_segments) == set(segments) and all(
            (len(raw), hashlib.sha256(raw).hexdigest()) == segments[name]
            for name, raw in declared_segments.items()), "fixed whole original Owner or proc table differs")
    actual = {name: value for name, value in vars(owner_type).items()
              if type(value) is types.FunctionType}
    require(actual, "actual original owner class required")
    filename = actual["__init__"].__code__.co_filename
    compiled = compile(owner_raw, filename, "exec", dont_inherit=True, optimize=0)
    classes = [node for node in compiled.co_consts
               if type(node) is types.CodeType and node.co_name == "Owner"]
    require(len(classes) == 1, "unique original owner class required")
    declared = {node.co_name: node for node in classes[0].co_consts if type(node) is types.CodeType}
    require(set(actual) == set(declared) and all(
        code_identity(actual[name].__code__) == code_identity(declared[name]) for name in actual),
        "an original owner method was changed")
    expected_proc = next(node for node in compiled.co_consts
                         if type(node) is types.CodeType and node.co_name == "proc_table")
    proc = actual["observe"].__globals__["proc_table"]
    require(code_identity(proc.__code__) == code_identity(expected_proc),
            "original descendant table reader differs")
    return {"source": pin(owner_raw), "class_methods": sorted(actual), "all_method_code_equal": True}


@contextmanager
def work_budget(owner, deadline):
    require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
            "reader cannot replace another owner's active timer")
    saved = {signum: signal.getsignal(signum) for signum in (signal.SIGALRM, signal.SIGINT, signal.SIGTERM)}
    def expire(signum, frame):
        if signum in (signal.SIGINT, signal.SIGTERM):
            owner.on_signal(signum, frame)
            raise InterruptedError("original reader owner was cancelled")
        raise TimeoutError("same inherited reader deadline expired")
    for signum in saved:
        signal.signal(signum, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
        yield
        remaining(deadline)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for signum, handler in saved.items():
            signal.signal(signum, handler)


def execute_group(program, group, output, report, directory, deadline, *, boundary_check=None, failure_started=None):
    record = Recording(directory, group, program.indexes(group), deadline)
    result = {"schema": "hepta.runtime.original-reader-group.v1", "status": "HOLD",
              "group": group, "identity": process_identity(os.getpid()),
              "source": program.source_pin, "plan": program.plan_pin,
              "deadline_monotonic": deadline, "input_report": pin(encoded(report))}
    first = None
    try:
        begin, end = record.begin, record.end
        if boundary_check is not None:
            require(group == "serial_materialization", "child-exit check is parent-materialization-only")
            def begin(index):
                boundary_check()
                record.begin(index)
            def end(index):
                record.end(index)
                boundary_check()
        function, generated = program.compile_group(group, begin, end, record.call)
        result["generated"] = generated
        if group in (*GROUPS, "readers_serial"):
            with ReadOnlyCalls():
                function(output, report)
        else:
            function(output, report)
        require(record.completed == program.indexes(group), "original statement group is incomplete")
        require(pin(encoded(report)) == result["input_report"], "reader changed the actual input report")
        program.verify_loaded()
        remaining(deadline)
    except BaseException as error:
        first = error
        if failure_started is not None:
            failure_started(first)
        result["error"] = {**failure(error), "statement": record.current}
    finally:
        try:
            record.close()
            result.update(entered_statements=record.entered, completed_statements=record.completed,
                          completed_reader_results=record.records,
                          results=pin(directory.read("readers.jsonl", limit=MAX_RESULT_BYTES)))
            directory.verify()
            remaining(deadline)
        except BaseException as error:
            result.setdefault("additional_errors", []).append(failure(error))
            if first is None:
                first = error
                if failure_started is not None:
                    failure_started(first)
        if first is None:
            result["status"] = "COMPLETE_ORIGINAL_READER_GROUP"
        raw = encoded(result)
        try:
            directory.save("terminal.json", raw)
            remaining(deadline)
        except BaseException as error:
            # Never replace the first complete terminal. A late durable write
            # cannot leave a successful exit code for the parent to accept.
            if first is None:
                first = error
                if failure_started is not None:
                    failure_started(first)
            directory.save("terminal-hold.json", encoded({"status": "HOLD", "first_terminal": pin(raw),
                                                          "error": failure(error)}))
    if first is not None:
        raise first
    return result


class MaterializationInputs:
    """Hold the existing constructor directories; never create or repair them.

    The original admission has completed before this guard is constructed.
    Only the original later constructor's existing-directory branch is
    admissible during overlap. Every complete file is physically reopened;
    these pins are guards, never reader return-value caches.
    """
    def __init__(self, output, report, deadline, record):
        self.deadline, self.directories, self.record = deadline, {}, record
        self.record.update(schema="hepta.runtime.original-materialization-existing-inputs.v1",
                           directories={}, files={}, complete_before=False)
        try:
            for name in ("", "build", "build/bootstrap"):
                remaining(deadline)
                directory = Directory(Path(output) / name)
                self.directories[name] = directory
                stamp = list(identity(os.fstat(directory.fd)))
                require(stat.S_ISDIR(stamp[2]), "existing constructor input is not a directory")
                self.record["directories"][name] = stamp
            for name in ("bootstrap.json", "B1.image.bin", "B2.image.bin", "B3.image.bin"):
                expected = report.get("compiler_bootstrap_sha256" if name == "bootstrap.json"
                                      else "compiler_image_sha256")
                require(type(expected) is str and len(expected) == 64
                        and all(letter in "0123456789abcdef" for letter in expected),
                        "original admitted bootstrap digest is required")
                row = self.file(name)
                require(row["pin"]["sha256"] == expected,
                        "existing constructor input differs from original admission")
                self.record["files"][name] = row
            self.verify()
            self.record["complete_before"] = True
        except BaseException:
            try:
                self.close()
            except BaseException as error:
                self.record.setdefault("additional_errors", []).append(failure(error))
            raise

    def file(self, name):
        remaining(self.deadline)
        directory = self.directories["build/bootstrap"]
        before = identity(os.stat(name, dir_fd=directory.fd, follow_symlinks=False))
        raw = directory.read(name, limit=1 << 20)
        require(identity(os.stat(name, dir_fd=directory.fd, follow_symlinks=False)) == before,
                "existing bootstrap file changed around its complete read")
        return {"identity": list(before), "pin": pin(raw)}

    def verify(self):
        remaining(self.deadline)
        for name, directory in self.directories.items():
            directory.verify()
            require(list(identity(os.fstat(directory.fd))) == self.record["directories"][name]
                    and list(identity(os.stat(directory.path, follow_symlinks=False)))
                        == self.record["directories"][name],
                    "existing constructor directory changed during overlap")
        for name, expected in self.record["files"].items():
            require(self.file(name) == expected,
                    "complete constructor input bytes or identity changed during overlap")
        remaining(self.deadline)

    def close(self):
        errors = []
        for directory in reversed(list(self.directories.values())):
            try:
                directory.close()
            except BaseException as error:
                errors.append(error)
        if errors:
            raise errors[0]


class ReaderExitFailure(BaseException):
    """An owned worker failure must not look like a recoverable file OSError."""


@contextmanager
def reader_exit_during_materialization(owner, children):
    """Notice only these pidfd-owned readers while the parent performs work.

    WNOWAIT is deliberate: original NativeBuild validation runs Git children,
    whose Popen waiters retain their own exit status. This handler neither
    reaps those children nor replaces any of the eight original Owner methods.
    A failed reader raises at Python signal dispatch; the enclosing original
    helper immediately enters its single shared cleanup on unwinding.
    """
    require(hasattr(os, "P_PIDFD") and hasattr(os, "WNOWAIT"),
            "overlap requires non-reaping pidfd exit observation")
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
    previous = signal.getsignal(signal.SIGCHLD)
    installed, first = False, None
    observed, checking, pending, failed = set(), False, False, None
    parent_failure = None

    def parent_failed(error):
        nonlocal parent_failure
        if parent_failure is None:
            parent_failure = error

    def check(signum=None, frame=None):
        nonlocal checking, pending, failed
        if failed is not None:
            # A second SIGCHLD must not interrupt the original temporary-file
            # cleanup already unwinding from the first failed reader. Explicit
            # boundary checks still re-raise if a caller swallowed that error.
            if signum is None:
                raise parent_failure if parent_failure is not None else failed
            return
        if checking:
            pending = True
            return
        checking = True
        try:
            while True:
                pending = False
                for group, child in children.items():
                    descriptor = owner.direct_pidfds[child.pid]
                    result = os.waitid(os.P_PIDFD, descriptor, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if result is None:
                        continue
                    require(result.si_pid == child.pid, "pidfd exit observer returned another process")
                    if child.pid not in observed:
                        owner.events.append({"kind": "reader_exit_observed_without_reaping",
                                             "reader_group": group, "pid": child.pid,
                                             "si_code": result.si_code, "si_status": result.si_status,
                                             "at_ns": time.monotonic_ns()})
                        observed.add(child.pid)
                    if result.si_code != os.CLD_EXITED or result.si_status != 0:
                        failed = ReaderExitFailure("reader " + group + " failed during parent materialization: "
                                                   + str(result.si_code) + ":" + str(result.si_status))
                        active = parent_failure if parent_failure is not None else sys.exception()
                        if signum is not None and active is not None:
                            # Preserve a parent exception already being saved or
                            # unwound. If its caller handles it, the next exact
                            # statement boundary still refuses the failed child.
                            owner.events.append({"kind": "reader_exit_deferred_for_active_parent_exception",
                                                 "reader_group": group, "pid": child.pid,
                                                 "parent_error_type": type(active).__name__,
                                                 "parent_error_message": str(active),
                                                 "at_ns": time.monotonic_ns()})
                            return
                        raise failed
                if not pending:
                    break
        finally:
            checking = False

    try:
        require(previous == signal.SIG_DFL and signal.SIGCHLD not in blocked,
                "overlap cannot replace another child observer or blocked SIGCHLD")
        signal.signal(signal.SIGCHLD, check)
        installed = True
        signal.pthread_sigmask(signal.SIG_SETMASK, blocked)
        check()
        yield check, parent_failed
        check()
    except BaseException as error:
        first = error
        raise
    finally:
        # Close the install/restore signal windows, including a failed check()
        # before the caller's body is entered. Retain the first original error.
        restoration_errors = []
        actions = [("block_restore_window", lambda: signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD}))]
        if installed:
            actions.append(("restore_handler", lambda: signal.signal(signal.SIGCHLD, previous)))
        actions.append(("restore_mask", lambda: signal.pthread_sigmask(signal.SIG_SETMASK, blocked)))
        for boundary, action in actions:
            try:
                action()
            except BaseException as error:
                restoration_errors.append(error)
                owner.events.append({"kind": "additional_child_handler_restore_error",
                                     "boundary": boundary, **failure(error)})
        if first is None and restoration_errors:
            raise restoration_errors[0]


class ForkChild:
    def __init__(self, pid):
        self.pid, self.returncode = pid, None


def read_ready(descriptor, deadline, owner):
    raw = bytearray()
    while not raw.endswith(b"\n"):
        owner.tick()
        require(not owner.interrupted, "original reader owner was cancelled")
        readable, _, _ = select.select([descriptor], [], [], min(0.02, remaining(deadline)))
        if not readable:
            continue
        block = os.read(descriptor, 4096 - len(raw))
        require(block and len(raw) + len(block) < 4096, "incomplete or oversized child readiness")
        raw.extend(block)
    return json.loads(raw)


def run_children(program, groups, output, report, directories, deadline, owner, outcome, *, during_readers=None):
    children, readiness, descriptors = {}, {}, set()
    def owned_pipe():
        pair = os.pipe2(os.O_CLOEXEC)
        descriptors.update(pair)
        return pair
    def close(descriptor):
        if descriptor in descriptors:
            descriptors.remove(descriptor)
            os.close(descriptor)
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        for group in groups:
            remaining(deadline)
            ready_r, ready_w = owned_pipe()
            go_r, go_w = owned_pipe()
            stdout = directories[group].create("stdout")
            descriptors.add(stdout)
            stderr = directories[group].create("stderr")
            descriptors.add(stderr)
            # A just-forked child must never run a parent's raising cancellation
            # handler before entering its own exit envelope. Keep the parent's
            # original mask until the actual child is registered for cleanup.
            birth_signals = {signal.SIGINT, signal.SIGTERM, signal.SIGALRM}
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, birth_signals)
            try:
                child = os.fork()
            except BaseException:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                raise
            if child == 0:
                code = 1
                try:
                    os.setsid()
                    os.dup2(stdout, 1); os.dup2(stderr, 2)
                    # Cancellation is an actual child signal termination. It
                    # cannot unwind into the parent caller or its teardown;
                    # the unchanged parent Owner records exit and reaps it.
                    for signum in birth_signals:
                        signal.signal(signum, signal.SIG_DFL)
                    null = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
                    try:
                        os.dup2(null, 0)
                    finally:
                        os.close(null)
                    for descriptor in list(descriptors):
                        if descriptor not in (ready_w, go_r):
                            close(descriptor)
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                    row = process_identity(os.getpid())
                    require(os.write(ready_w, encoded(row)) == len(encoded(row)), "short child identity write")
                    close(ready_w)
                    require(os.read(go_r, 1) == b"G", "parent did not admit this child's actual identity")
                    close(go_r)
                    # Timers are not inherited across fork; this is the same
                    # absolute parent deadline, not a new per-worker allowance.
                    signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
                    execute_group(program, group, output, report, directories[group], deadline)
                    remaining(deadline)
                    code = 0
                except BaseException as error:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    try:
                        directories[group].save("worker-error.json", encoded(failure(error)))
                    except BaseException:
                        # The parent observes nonzero exit and an incomplete
                        # artifact set; no missing error file can grant success.
                        pass
                finally:
                    signal.pthread_sigmask(signal.SIG_BLOCK, birth_signals)
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    try:
                        os.fsync(1); os.fsync(2)
                    except BaseException:
                        code = 1
                    os._exit(code)
            # The child exists from this point. Register it before closing or
            # reading anything that can fail, so original cleanup owns it.
            try:
                children[group] = ForkChild(child)
                owner.processes[child] = children[group]
                owner.observed_echild = False
                owner.direct_pidfds[child] = os.pidfd_open(child)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
            close(ready_w); close(go_r); close(stdout); close(stderr)
            readiness[group] = (ready_r, go_w)
            row = read_ready(ready_r, deadline, owner)
            actual = process_identity(child)
            require(row == actual and row["parent_pid"] == os.getpid()
                    and row["group"] == child and row["session"] == child,
                    "actual reader PID/starttime/session identity differs")
            outcome["children"][group] = row
            owner.events.append({"kind": "reader_fork_admitted", "group": group, **row,
                                 "at_ns": time.monotonic_ns(), "executed_via_fork": True})
            close(ready_r)
        for _, go_w in readiness.values():
            require(os.write(go_w, b"G") == 1, "child was not released")
            close(go_w)
        if during_readers is not None:
            with reader_exit_during_materialization(owner, children) as child_checks:
                during_readers(*child_checks)
            remaining(deadline)
        while any(child.returncode is None for child in children.values()):
            remaining(deadline)
            owner.tick()
            require(not owner.interrupted, "original reader owner was cancelled")
            require(all(child.returncode in (0, None) for child in children.values()),
                    "an original reader group failed")
            time.sleep(min(0.02, remaining(deadline)))
        require(all(child.returncode == 0 for child in children.values()), "an original reader group failed")
        return children
    finally:
        outcome["direct_children"] = {group: child.pid for group, child in children.items()}
        for descriptor in list(descriptors):
            close(descriptor)


def load_result(directory, group, indexes, before, program, expected_identity=None):
    terminal_raw = directory.read("terminal.json", limit=MAX_RESULT_BYTES)
    terminal = json.loads(terminal_raw)
    raw = directory.read("readers.jsonl", limit=MAX_RESULT_BYTES)
    require(terminal["status"] == "COMPLETE_ORIGINAL_READER_GROUP"
            and terminal["group"] == group and terminal["input_report"] == before
            and terminal["source"] == program.source_pin and terminal["plan"] == program.plan_pin
            and terminal["completed_statements"] == indexes
            and terminal["entered_statements"] == indexes and terminal["results"] == pin(raw),
            "actual complete reader result binding differs")
    if expected_identity is not None:
        require(terminal["identity"] == expected_identity, "worker terminal identity differs")
    rows = [json.loads(line) for line in raw.splitlines()]
    require([row["index"] for row in rows if row["event"] == "statement_complete"] == indexes,
            "complete raw statement receipt differs")
    begins = [(row["id"], row["occurrence"]) for row in rows if row["event"] == "reader_begin"]
    results = [row for row in rows if row["event"] == "reader_result"]
    require(len(begins) == len(results) == terminal["completed_reader_results"]
            and set(begins) == {(row["id"], row["occurrence"]) for row in results}
            and len(set(begins)) == len(begins)
            and not any(row["event"] == "reader_error" for row in rows),
            "a full semantic reader result is missing or repeated")
    return {"terminal": pin(terminal_raw), "readers": pin(raw),
            "reader_records": len(results), "transport_bytes": len(terminal_raw) + len(raw)}


def subreaper():
    libc = ctypes.CDLL(None, use_errno=True)
    value = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(value), 0, 0, 0) == 0, "cannot inspect existing child subreaper")
    return value.value


def run(program, output, report, evidence, deadline, owner_type, owner_raw, *, mode, parent_overlap=False, expected_owner=None):
    """Original admission -> parent materialization -> readers -> final checks.

    The caller supplies its already-running absolute deadline. The original
    stage's report generation, whole-output inventory, seal publication, and
    complete source rereads remain outside this helper, in their original order.
    """
    remaining(deadline)
    require(type(parent_overlap) is bool and (not parent_overlap or mode == "parallel"),
            "parent overlap requires the explicit two-reader profile")
    require(type(program) is Program and mode in {"serial", "parallel"}, "explicit fixed reader profile required")
    require(sys.platform == "linux" and threading.active_count() == 1
            and len(list(Path("/proc/self/task").iterdir())) == 1 and not descendants(),
            "reader owner requires an otherwise quiescent single-threaded parent")
    require(sys.gettrace() is None and sys.getprofile() is None, "unqualified tracing state before reader fork")
    if hasattr(sys, "monitoring"):
        require(all(sys.monitoring.get_tool(i) is None for i in range(6)),
                "reader fork cannot share a monitoring stream")
    owner_binding = original_owner(owner_type, owner_raw, expected_owner=expected_owner)
    groups = GROUPS if mode == "parallel" else ("readers_serial",)
    all_groups = ("serial_admission", "serial_materialization", *groups, "serial_final")
    root = Directory(evidence, create=True)
    directories, owner, first, original_subreaper = {}, None, None, subreaper()
    materialization_inputs = None
    outcome = {"schema": "hepta.runtime.original-readers.selected-processes.v1", "status": "HOLD",
               "mode": mode, "absolute_deadline_monotonic": deadline, "cleanup_seconds": 3,
               "identity": process_identity(os.getpid()),
               "evidence_directory": [[name, list(stamp)] for _, name, _, stamp in root.chain],
               "input_report": pin(encoded(report)), "children": {}, "source": program.source_pin,
               "plan": program.plan_pin, "owner_binding": owner_binding,
               "complete_results": {}, "original_stage_qualification": False}
    def note(error, label):
        nonlocal first
        row = {"boundary": label, **failure(error)}
        if first is None:
            first = error
            outcome["error"] = row
        else:
            outcome.setdefault("additional_errors", []).append(row)
    try:
        for group in all_groups:
            directories[group] = root.mkdir(group)
        owner = owner_type()
        with work_budget(owner, deadline):
            execute_group(program, "serial_admission", output, report, directories["serial_admission"], deadline)
            if parent_overlap:
                outcome["parent_schedule"] = "after_reader_release_before_join"
                outcome["materialization_inputs"] = {}
                materialization_inputs = MaterializationInputs(
                    output, report, deadline, outcome["materialization_inputs"])
                def materialize(child_exit_check, parent_failed):
                    completed = False
                    owner.events.append({"kind": "parent_materialization_started",
                                         "at_ns": time.monotonic_ns()})
                    try:
                        materialization_inputs.verify()
                        execute_group(program, "serial_materialization", output, report,
                                      directories["serial_materialization"], deadline,
                                      boundary_check=child_exit_check, failure_started=parent_failed)
                        materialization_inputs.verify()
                        completed = True
                    finally:
                        owner.events.append({"kind": "parent_materialization_finished",
                                             "complete": completed, "at_ns": time.monotonic_ns()})
                run_children(program, groups, output, report, directories, deadline, owner, outcome,
                             during_readers=materialize)
                materialization_inputs.verify()
            else:
                execute_group(program, "serial_materialization", output, report,
                              directories["serial_materialization"], deadline)
                run_children(program, groups, output, report, directories, deadline, owner, outcome)
            # This barrier precedes every original final statement. A surviving
            # adopted descendant is a failure, never a completed reader result.
            owner.tick()
            require(owner.observed_echild and not owner.observe(), "reader descendant survived its successful group")
            for group in groups:
                outcome["complete_results"][group] = load_result(
                    directories[group], group, program.indexes(group), outcome["input_report"], program,
                    outcome["children"][group])
            execute_group(program, "serial_final", output, report, directories["serial_final"], deadline)
            require(pin(encoded(report)) == outcome["input_report"], "parent report changed during original readers")
            program.verify_loaded()
            remaining(deadline)
    except BaseException as error:
        note(error, "original_admission_readers_or_final")
    finally:
        if owner is not None:
            try:
                # Exactly one original cleanup covers both groups and all their
                # descendants. No worker gets a separate three-second window.
                cleanup = owner.cleanup()
                outcome["cleanup"] = cleanup
                outcome["events"] = owner.events
                outcome["exit_codes"] = {str(pid): child.returncode for pid, child in owner.processes.items()}
                require(cleanup["complete"] is True and cleanup["observed_echild"] is True
                        and cleanup["remaining_children"] == [] and cleanup["errors"] == [],
                        "original owner did not completely reap the reader descendants")
                require(0 <= cleanup["elapsed_seconds"] <= 3,
                        "original shared cleanup exceeded its three-second boundary")
            except BaseException as error:
                note(error, "original_shared_cleanup")
            finally:
                try:
                    owner.close()
                except BaseException as error:
                    note(error, "owned_descriptor_close")
                try:
                    libc = ctypes.CDLL(None, use_errno=True)
                    require(libc.prctl(36, original_subreaper, 0, 0, 0) == 0,
                            "cannot restore the parent's original subreaper state")
                except BaseException as error:
                    note(error, "original_subreaper_restore")
        if materialization_inputs is not None:
            try:
                materialization_inputs.verify()
                outcome["materialization_inputs"]["complete_after"] = True
            except BaseException as error:
                note(error, "overlapped_materialization_input_recheck")
            finally:
                try:
                    materialization_inputs.close()
                except BaseException as error:
                    note(error, "overlapped_materialization_input_close")
        # Preserve partial group streams and their original failures as well as
        # all successful values. Every retained file is completely reopened.
        total = 0
        for group, directory in directories.items():
            try:
                names = sorted(os.listdir(directory.fd))
                inventory = {}
                for name in names:
                    raw = directory.read(name, limit=MAX_RESULT_BYTES)
                    inventory[name] = pin(raw)
                    total += len(raw)
                    require(total <= MAX_PAIR_BYTES, "complete retained result domain exceeded")
                outcome.setdefault("group_files", {})[group] = inventory
                if first is None:
                    required = {"readers.jsonl", "terminal.json"}
                    if group in groups:
                        required |= {"stdout", "stderr"}
                    require(set(names) == required, "successful reader evidence namespace differs")
                    outcome["complete_results"][group] = load_result(
                        directory, group, program.indexes(group), outcome["input_report"], program,
                        outcome["children"].get(group))
                directory.verify()
            except BaseException as error:
                note(error, "complete_group_readback:" + group)
        try:
            root.verify()
            require(pin(encoded(report)) == outcome["input_report"], "final actual input report differs")
            program.verify_loaded()
            remaining(deadline)
        except BaseException as error:
            note(error, "final_binding_or_absolute_deadline")
        if first is None:
            outcome["status"] = "COMPLETE_ORIGINAL_READER_STATEMENTS"
        raw = encoded(outcome)
        try:
            root.save("owner.json", raw)
            for directory in directories.values():
                directory.verify()
            root.verify()
            remaining(deadline)
        except BaseException as error:
            note(error, "durable_outcome_deadline")
            try:
                root.save("terminal-hold.json", encoded({"status": "HOLD", "first_owner": pin(raw),
                                                         "error": failure(error)}))
            except BaseException:
                pass
        finally:
            for directory in reversed(list(directories.values())):
                try:
                    directory.close()
                except BaseException as error:
                    note(error, "final_directory_close")
            try:
                root.close()
            except BaseException as error:
                note(error, "final_root_close")
    try:
        remaining(deadline)
    except BaseException as error:
        note(error, "after_owned_directory_close_deadline")
    if first is not None:
        # Also cover a close failure after owner.json was durably written.
        # Reopen only the same held/named directory chain; an alias cannot
        # redirect this additional failure record to an unrelated directory.
        try:
            failed_root = Directory(evidence)
            try:
                require([[name, list(stamp)] for _, name, _, stamp in failed_root.chain]
                        == outcome["evidence_directory"], "failure-record directory identity changed")
                if "terminal-hold.json" not in os.listdir(failed_root.fd):
                    failed_root.save("terminal-hold.json", encoded({
                        "status": "HOLD", "first_owner": pin(raw), "error": outcome["error"]}))
            finally:
                failed_root.close()
        except BaseException:
            pass
        raise first
    return outcome


def semantic_results(evidence):
    """Complete transported values; useful for exact serial/parallel comparison."""
    root = Directory(evidence)
    try:
        owner = json.loads(root.read("owner.json", limit=MAX_PAIR_BYTES))
        require(owner["status"] == "COMPLETE_ORIGINAL_READER_STATEMENTS"
                and owner["schema"] == "hepta.runtime.original-readers.selected-processes.v1",
                "only complete original statement results can be compared")
        require([[name, list(stamp)] for _, name, _, stamp in root.chain] == owner["evidence_directory"],
                "original complete result directory identity differs")
        require(owner["mode"] in ("serial", "parallel"), "explicit completed reader mode required")
        groups = GROUPS if owner["mode"] == "parallel" else ("readers_serial",)
        all_groups = ("serial_admission", "serial_materialization", *groups, "serial_final")
        require(set(os.listdir(root.fd)) == {"owner.json", *all_groups}
                and set(owner["complete_results"]) == set(all_groups)
                and set(owner["group_files"]) == set(all_groups),
                "late HOLD or additional owner evidence refuses semantic success")
        cleanup = owner["cleanup"]
        require(cleanup["complete"] is True and cleanup["observed_echild"] is True
                and cleanup["errors"] == [] and cleanup["remaining_children"] == []
                and cleanup["cleanup_seconds"] == 3 and 0 <= cleanup["elapsed_seconds"] <= 3,
                "successful original shared cleanup is required")
        require(set(owner["children"]) == set(groups)
                and set(owner["exit_codes"]) == {str(row["pid"]) for row in owner["children"].values()}
                and all(type(code) is int and code == 0 for code in owner["exit_codes"].values()),
                "every actual direct reader must have exited zero")
        require(all(row["parent_pid"] == owner["identity"]["pid"]
                    and row["pid"] == row["group"] == row["session"] and row["start_ticks"] > 0
                    for row in owner["children"].values()), "full actual child identity differs")
        values, statements, total = {}, [], 0
        for group in all_groups:
            directory = Directory(root.path / group)
            try:
                required = {"readers.jsonl", "terminal.json"}
                if group in groups:
                    required |= {"stdout", "stderr"}
                require(set(os.listdir(directory.fd)) == required
                        and set(owner["group_files"][group]) == required,
                        "worker error, late HOLD, or additional group evidence refuses semantic success")
                retained = {}
                for name in sorted(required):
                    content = directory.read(name, limit=MAX_RESULT_BYTES)
                    total += len(content)
                    require(total <= MAX_PAIR_BYTES, "complete result transport limit exceeded")
                    require(pin(content) == owner["group_files"][group][name],
                            "complete retained original reader file differs")
                    retained[name] = content
                terminal = json.loads(retained["terminal.json"])
                expected = owner["complete_results"][group]
                require(pin(retained["terminal.json"]) == expected["terminal"]
                        and pin(retained["readers.jsonl"]) == expected["readers"]
                        and terminal["status"] == "COMPLETE_ORIGINAL_READER_GROUP"
                        and terminal["input_report"] == owner["input_report"]
                        and terminal["source"] == owner["source"] and terminal["plan"] == owner["plan"],
                        "complete group terminal or full JSON stream differs")
                if group in groups:
                    require(terminal["identity"] == owner["children"][group],
                            "completed worker terminal differs from admitted identity")
                for row in map(json.loads, retained["readers.jsonl"].splitlines()):
                    if row["event"] == "statement_complete":
                        statements.append(row["index"])
                    elif row["event"] == "reader_result":
                        key = row["id"] + ":" + str(row["occurrence"])
                        require(key not in values, "duplicate complete semantic result")
                        values[key] = row["value"]
            finally:
                directory.close()
        require(sorted(statements) == list(range(144)), "the complete original statement domain differs")
        root.verify()
        return {"source": owner["source"], "plan": owner["plan"], "input_report": owner["input_report"],
                "completed_statements": sorted(statements), "complete_reader_values": values}
    finally:
        root.close()
