# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit continuation of the frozen batch recipe with separate CI identities.

This adapter preserves all physical historical files and all old predicates.
Five private function bodies are mechanically derived below; every change is
recorded and invertible. Actual commands name private wrappers and the complete
selection digest. No legacy reader result gains extra fields or a PASS label.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import types

IDENTITY_PIN = {'bytes': 22066, 'sha256': 'd78d7b4372a2d4cffabb1a6e301693ed0f6ae010f4c29e45a5db87d15b630874', 'git_blob': '2868e7c86311b0399777405ca8df10fe5a509f5e'}
FOLDER = "batch-continuation-v1"
SELECTION = "selection.json"
MEMBERS = {
    "hia_native_batch_write_qualification": "scripts/hia_native_batch_write_qualification.py",
    "compare_batch_write_wide_retained": "tests/hia_native/compare_batch_write_wide_retained.py",
    "compare_batch_write_original": "tests/hia_native/compare_batch_write_original.py",
    "test_batch_write_retained_wide": "tests/hia_native/test_batch_write_retained_wide.py",
    "hia_native_batch_write_pipeline": "scripts/hia_native_batch_write_pipeline.py",
}
ROLES = {
    "original": ("compare_batch_write_original", "run-original.py"),
    "wide": ("compare_batch_write_wide_retained", "run-wide.py"),
    "wide-admission-controls": ("test_batch_write_retained_wide", "run-controls.py"),
}
LATE = {role: "completed-" + role + ".json" for role in ROLES}
# Full original functions remain immutable inputs. These edits have one exact
# occurrence in their named function, rather than global token substitution.
EDITS = (
    ("compare_batch_write_wide_retained", "create_admission",
     "invocation = context['invocation']; current_invocation(invocation)",
     "invocation = context['invocation']; continuation_admit(invocation)"),
    ("compare_batch_write_wide_retained", "admit_native",
     "if execution: current_invocation(invocation)",
     "if execution: continuation_admit(invocation)"),
    ("hia_native_batch_write_pipeline", "admit_current_wide",
     "invocation = report['original_shard']['invocation']; current_invocation(invocation)",
     "invocation = report['original_shard']['invocation']; continuation_admit(invocation)"),
    ("compare_batch_write_original", "compare",
     "    def execute(name, command, cwd=None):\n",
     "    def execute(name, command, cwd=None):\n        command = continuation_command(name, command)\n"),
    ("hia_native_batch_write_qualification", "original_evidence",
     "    names=['rustc-version','body-format','render-format','cargo-build','render-build','render-replay','files','kernel','concurrency','wide','wide-admission-controls']",
     "    commands = {name: continuation_command(name, command) for name, command in commands.items()}\n"
     "    names=['rustc-version','body-format','render-format','cargo-build','render-build','render-replay','files','kernel','concurrency','wide','wide-admission-controls']"),
)


def fail(message):
    raise ValueError("batch explicit profile: " + message)


def require(value, message):
    if not value:
        fail(message)


def code_identity(code):
    """All code fields without marshal's incidental string-intern flags."""
    fields = ("co_argcount", "co_posonlyargcount", "co_kwonlyargcount", "co_nlocals",
              "co_stacksize", "co_flags", "co_code", "co_consts", "co_names", "co_varnames",
              "co_filename", "co_name", "co_qualname", "co_firstlineno", "co_linetable",
              "co_exceptiontable", "co_freevars", "co_cellvars")
    def value(item):
        if type(item) is types.CodeType:
            return ["code", {name: value(getattr(item, name)) for name in fields}]
        if type(item) is bytes:
            return ["bytes", item.hex()]
        if type(item) is tuple:
            return ["tuple", [value(x) for x in item]]
        if type(item) is frozenset:
            return ["frozenset", sorted((value(x) for x in item), key=lambda x: json.dumps(x))]
        if item is Ellipsis:
            return ["ellipsis"]
        require(type(item) in (str, int, float, bool, type(None)), "unknown code constant type")
        return [type(item).__name__, item]
    raw = json.dumps(value(code), sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def source_function(raw, name):
    text = raw.decode("utf-8")
    nodes = [n for n in ast.parse(text).body
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
    require(len(nodes) == 1 and not nodes[0].decorator_list, "original function is ambiguous")
    node = nodes[0]
    lines = text.splitlines(keepends=True)
    return "".join(lines[node.lineno - 1:node.end_lineno]).encode()


def derive_functions(originals):
    result, deltas = {}, []
    for module, name, before, after in EDITS:
        raw = source_function(originals[module], name)
        require(raw.count(before.encode()) == 1, "exact original function edit missing: " + name)
        new = raw.replace(before.encode(), after.encode())
        require(new.count(after.encode()) == 1 and new.replace(after.encode(), before.encode()) == raw,
                "private function inverse differs")
        old_tree, new_tree = ast.parse(raw), ast.parse(new)
        require(len(old_tree.body) == len(new_tree.body) == 1, "private function scope expanded")
        key = module + "--" + name + ".py"
        result[key] = new
        deltas.append({"module": module, "function": name, "member": key,
                       "before": before, "after": after,
                       "original_function_sha256": hashlib.sha256(raw).hexdigest(),
                       "successor_function_sha256": hashlib.sha256(new).hexdigest(),
                       "whole_inverse_equal": True})
    return result, deltas


def load_identity(path):
    """Compile the same completely read held bytes, never reopen for execution."""
    path = Path(path)
    # Bootstrap identity is fixed above; the caller binds this profile's own
    # complete source independently through its approved checkout or wrapper.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size == IDENTITY_PIN["bytes"], "identity source kind/size")
        chunks = []
        while True:
            value = os.read(fd, 1 << 16)
            if not value:
                break
            chunks.append(value)
        raw = b"".join(chunks)
        require(hashlib.sha256(raw).hexdigest() == IDENTITY_PIN["sha256"],
                "identity source complete digest")
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        wanted = tuple(getattr(before, k) for k in fields)
        require(tuple(getattr(os.fstat(fd), k) for k in fields) == wanted
                and tuple(getattr(os.stat(path, follow_symlinks=False), k) for k in fields) == wanted,
                "identity source changed")
        module = types.ModuleType("_explicit_batch_continuation_identity")
        module.__file__ = str(path)
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        # Re-read through the now available complete parent-chain reader.
        module.held_read(path, IDENTITY_PIN)
        return module
    finally:
        os.close(fd)


@contextmanager
def held_directory(path):
    """No path-based chmod/create after ancestor validation."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "absolute directory required")
    owned, edges = [], []
    error = None
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")
    stamp = lambda s: tuple(getattr(s, k) for k in fields)
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        owned.append(fd)
        for part in path.parts[1:]:
            before = os.stat(part, dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISDIR(before.st_mode), "output ancestor is not an ordinary directory")
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            owned.append(child)
            require(stamp(os.fstat(child)) == stamp(before), "output ancestor changed on open")
            edges.append((fd, part, child, stamp(before)))
            fd = child
        yield fd
    except BaseException as caught:
        error = caught
        raise
    finally:
        failures = []
        for parent, part, child, before in reversed(edges):
            try:
                require(stamp(os.fstat(child)) == before
                        and stamp(os.stat(part, dir_fd=parent, follow_symlinks=False)) == before,
                        "output ancestor no longer reachable")
            except BaseException as caught:
                failures.append(caught)
        for fd in reversed(owned):
            try:
                os.close(fd)
            except BaseException as caught:
                failures.append(caught)
        if failures and error is None:
            raise failures[0]


def write_member(folder_fd, name, raw):
    require(type(name) is str and Path(name).name == name and name not in ("", ".", ".."),
            "flat private namespace only")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=folder_fd)
    try:
        initial = os.fstat(fd)
        require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1, "new file identity")
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            require(count > 0, "short private write")
            view = view[count:]
        os.fchmod(fd, 0o400)
        os.fsync(fd)
        final = os.fstat(fd)
        named = os.stat(name, dir_fd=folder_fd, follow_symlinks=False)
        require((final.st_dev, final.st_ino, final.st_mode, final.st_nlink, final.st_size)
                == (named.st_dev, named.st_ino, named.st_mode, named.st_nlink, named.st_size)
                and final.st_size == len(raw) and stat.S_IMODE(final.st_mode) == 0o400,
                "private written file changed")
    finally:
        os.close(fd)


def bootstrap(role, profile_pin):
    """Actual wrapper argv includes the selection path and its complete digest."""
    return ("""# Explicit batch continuation wrapper; no archived input is executable.
import hashlib, os, stat, sys, types
from pathlib import Path
path = Path(__file__).absolute().parent / 'batch_continuation_profile.py'
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size != %d:
        raise ValueError('continuation wrapper profile file kind/size')
    chunks = []
    while True:
        part = os.read(fd, 65536)
        if not part: break
        chunks.append(part)
    raw = b''.join(chunks)
    fields = ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    expected = tuple(getattr(before, k) for k in fields)
    if (hashlib.sha256(raw).hexdigest() != %r or
        tuple(getattr(os.fstat(fd), k) for k in fields) != expected or
        tuple(getattr(os.stat(path, follow_symlinks=False), k) for k in fields) != expected):
        raise ValueError('continuation wrapper profile full identity')
    module = types.ModuleType('_explicit_batch_profile')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
finally:
    os.close(fd)
module.child_main(%r, list(sys.argv))
""" % (profile_pin["bytes"], profile_pin["sha256"], role)).encode()


class Selection:
    """A new caller must supply actual current API provenance, never old env."""
    def __init__(self, source, output, *, identity_path, authority_path, proof_paths,
                 current, current_api, expected_job_name, observed_checkout):
        self.source, self.output = Path(source), Path(output)
        self.private = self.output / FOLDER
        self.c = load_identity(identity_path)
        self.authority, self.authority_pin = self.c.load_authority(authority_path)
        self.identity_raw = self.c.held_read(Path(identity_path), IDENTITY_PIN)
        self.authority_raw = self.c.held_read(Path(authority_path), self.authority_pin)
        require(set(proof_paths) == set(self.authority["proof_files"]), "complete fixed proof inputs")
        self.proof = {name: self.c.held_read(Path(proof_paths[name]), expected)
                      for name, expected in self.authority["proof_files"].items()}
        self.origin = self.c.verify_origin(self.authority, self.proof)
        self.current, self.current_api = current, current_api
        require(current["execution_qualified"] is False
                and current["complete_jobs_api"] == self.c.pin(current_api), "current raw API binding")
        self.c.exact(self.c.verify_current_api(self.c.unique(current_api), dict(os.environ),
                     observed_checkout, expected_job_name),
                     current["identity"], "actual current execution identity")
        self.expected_job_name = expected_job_name
        self.execution = True
        self.ready = False
        self.active_bindings = 0
        self.calls = []
        self.selection = None
        self.selection_pin = None
        self.originals = self.read_originals()
        self.profile_raw = self.c.held_read(Path(__file__).absolute())
        self.profile_pin = self.c.pin(self.profile_raw)

    def read_originals(self):
        by_path = {r["path"]: r for r in self.authority["original_sources"]}
        return {name: self.c.held_read(self.source / path,
                    {k: by_path[path][k] for k in ("bytes", "sha256")})
                for name, path in MEMBERS.items()}

    def physical(self):
        return self.c.verify_physical_inputs(self.authority, self.source, self.output)

    def document(self, physical):
        """Regenerate the exact complete namespace; never trust a listed subset."""
        functions, deltas = derive_functions(self.originals)
        values = {"continuation_identity.py": self.identity_raw,
                  "authority.json": self.authority_raw,
                  "batch_continuation_profile.py": self.profile_raw,
                  "current-job.json": self.c.encoded(self.current),
                  "current-jobs-api.json": self.current_api, **functions}
        for name, raw in self.proof.items():
            values["proof--" + name] = raw
        for role, (_, wrapper) in ROLES.items():
            values[wrapper] = bootstrap(role, self.profile_pin)
        selection = {"schema": self.c.PROFILE, "source": str(self.source), "output": str(self.output),
                     "native_invocation": self.origin["native_invocation"],
                     "current": self.current, "job_name": self.expected_job_name,
                     "authority": self.authority_pin, "origin": self.origin,
                     "physical_inputs": physical, "function_successors": deltas,
                     "original_sources": {name: self.c.pin(raw) for name, raw in self.originals.items()},
                     "members": {name: self.c.pin(raw) for name, raw in values.items()},
                     "native_gate_reexecuted": False, "original_recipe_success_inherited": False,
                     "original_recipe_budget_seconds": 180,
                     "old_same_run_consumer_claimed_pass": False}
        return selection, values

    def ensure(self):
        if self.ready:
            self.verify()
            return
        require(self.execution, "readonly selection cannot create a missing private closure")
        selection, values = self.document(self.physical())
        raw = self.c.encoded(selection)
        # The original pipeline's exact native namespace admission has already
        # returned before this lazy guard is called. No extra old seal members
        # are manufactured, and the historical native files stay byte-identical.
        with held_directory(self.output) as out:
            os.mkdir(FOLDER, 0o700, dir_fd=out)
            fd = os.open(FOLDER, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=out)
            try:
                before = os.fstat(fd)
                require(stat.S_IMODE(before.st_mode) == 0o700, "new private directory mode")
                for name, value in values.items():
                    write_member(fd, name, value)
                write_member(fd, SELECTION, raw)
                os.fsync(fd)
                named = os.stat(FOLDER, dir_fd=out, follow_symlinks=False)
                require((named.st_dev, named.st_ino) == (before.st_dev, before.st_ino),
                        "private directory replaced")
            finally:
                os.close(fd)
            os.fsync(out)
        self.selection, self.selection_pin = selection, self.c.pin(raw)
        self.ready = True
        self.verify()

    @classmethod
    def reopen(cls, path, expected_sha, *, execution):
        path = Path(path)
        require(path.name == SELECTION and path.parent.name == FOLDER,
                "exact private selection location")
        c = load_identity(path.parent / "continuation_identity.py")
        raw = c.held_read(path)
        require(hashlib.sha256(raw).hexdigest() == expected_sha, "selected complete selection digest")
        selection = c.unique(raw)
        require(selection.get("schema") == c.PROFILE, "explicit selection schema")
        self = cls.__new__(cls)
        self.c, self.selection, self.selection_pin = c, selection, c.pin(raw)
        self.source, self.output = Path(selection["source"]), Path(selection["output"])
        self.private = self.output / FOLDER
        c.exact(path, self.private / SELECTION, "same physical selected output")
        self.authority, self.authority_pin = c.load_authority(self.private / "authority.json")
        self.identity_raw = c.held_read(self.private / "continuation_identity.py", IDENTITY_PIN)
        self.authority_raw = c.held_read(self.private / "authority.json", self.authority_pin)
        self.proof = {name: c.held_read(self.private / ("proof--" + name), pin)
                      for name, pin in self.authority["proof_files"].items()}
        self.origin = c.verify_origin(self.authority, self.proof)
        c.exact(self.origin, selection["origin"], "complete fixed proof rebound")
        self.current = c.unique(c.held_read(self.private / "current-job.json",
                             selection["members"]["current-job.json"]))
        self.current_api = c.held_read(self.private / "current-jobs-api.json",
                                      selection["members"]["current-jobs-api.json"])
        c.exact(self.current, selection["current"], "actual job capsule unchanged")
        c.exact(self.current["complete_jobs_api"], c.pin(self.current_api), "whole current API")
        self.expected_job_name = selection["job_name"]
        self.execution, self.calls, self.ready, self.active_bindings = execution, [], True, 0
        self.originals = self.read_originals()
        self.profile_raw = c.held_read(self.private / "batch_continuation_profile.py",
                                      selection["members"]["batch_continuation_profile.py"])
        c.exact(self.profile_raw, c.held_read(Path(__file__).absolute()),
                "reopened profile is not the explicitly loaded complete implementation")
        self.profile_pin = c.pin(self.profile_raw)
        # Reopen is useful in the later aggregate job. That reader has its own
        # current environment and may not execute a recipe under the old job.
        if execution:
            c.exact(c.verify_current_api(c.unique(self.current_api), dict(os.environ),
                       self.current["identity"]["head"], self.expected_job_name),
                       self.current["identity"], "actual execution must equal selected batch job")
        self.verify()
        return self

    def verify(self):
        require(self.ready, "selection is not materialized")
        c = self.c
        raw = c.held_read(self.private / SELECTION, self.selection_pin)
        c.exact(c.unique(raw), self.selection, "selection whole contents")
        for name, expected in self.selection["members"].items():
            c.held_read(self.private / name, expected)
        with held_directory(self.private) as fd:
            names = set(os.listdir(fd))
            require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700, "private directory mode changed")
            for name in names:
                observed = os.stat(name, dir_fd=fd, follow_symlinks=False)
                require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1
                        and stat.S_IMODE(observed.st_mode) == 0o400,
                        "private closure member is not a single-link readonly regular file")
        expected_names = set(self.selection["members"]) | {SELECTION}
        require(expected_names <= names <= expected_names | set(LATE.values()),
                "unknown or missing private closure member")
        c.exact(self.read_originals(), self.originals, "original full sources changed")
        physical = self.physical()
        c.exact(physical, self.selection["physical_inputs"], "both original seals changed")
        expected_document, expected_members = self.document(physical)
        c.exact(self.selection, expected_document, "complete independently regenerated selection")
        c.exact(set(self.selection["members"]), set(expected_members), "complete private member domain")
        generated, deltas = derive_functions(self.originals)
        c.exact(deltas, self.selection["function_successors"], "five exact function inverses")
        for name, content in generated.items():
            c.exact(c.held_read(self.private / name), content, "actual private function source")
        for role, (_, name) in ROLES.items():
            c.exact(c.held_read(self.private / name), bootstrap(role, self.profile_pin),
                    "actual private wrapper source")
        return True

    def admit(self, invocation, legacy):
        require(self.execution, "readonly aggregate cannot authorize execution")
        require(self.active_bindings == 1, "invocation guard escaped its explicit binding")
        self.ensure()
        result = self.c.admit_source_invocation(invocation, self.current, self.origin,
                                                self.physical(), legacy)
        self.calls.append({"kind": "producer-to-current-invocation",
                           "producer_invocation": result["producer_invocation"],
                           "execution_invocation": result["execution_invocation"]})
        return result

    def command(self, role, command, *, record=True):
        if role not in ROLES:
            return command
        self.ensure()
        c = self.c
        module, wrapper = ROLES[role]
        require(type(command) is list and len(command) > 4
                and command[1:3] == ["-I", "-B"]
                and Path(command[0]).is_absolute(), "original Python invocation prefix")
        c.exact(command[3], str(self.source / MEMBERS[module]), "original script selected")
        wanted_flags = {"original": ("--wide-invocation",),
                        "wide": ("--invocation",), "wide-admission-controls": ("--invocation",)}[role]
        for flag in wanted_flags:
            c.exact(command.count(flag), 1, "exact original producer option")
            at = command.index(flag)
            require(at + 1 < len(command), "missing original producer option value")
            c.exact(command[at + 1], self.origin["native_invocation"], "original producer option retained")
        result = [*command[:3], str(self.private / wrapper), "--continuation",
                  str(self.private / SELECTION), "--continuation-sha256",
                  self.selection_pin["sha256"], "--", *command[4:]]
        if record:
            self.calls.append({"kind": "explicit-command", "role": role,
                               "original": list(command), "actual": result})
        return result

    def expected_code_inventory(self):
        result = {}
        for name, raw in self.originals.items():
            code = compile(raw, str(self.source / MEMBERS[name]), "exec", dont_inherit=True)
            functions = {n.name for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef)}
            result[name] = {c.co_name: code_identity(c) for c in code.co_consts
                            if type(c) is types.CodeType and c.co_name in functions}
        generated, _ = derive_functions(self.originals)
        for module, name, _, _ in EDITS:
            flags = compile(self.originals[module], str(self.source / MEMBERS[module]),
                            "exec", dont_inherit=True).co_flags
            code = compile(generated[module + "--" + name + ".py"],
                           str(self.private / (module + "--" + name + ".py")),
                           "exec", flags=flags, dont_inherit=True)
            result[module][name] = code_identity(next(c for c in code.co_consts if type(c) is types.CodeType))
        helper = compile(self.profile_raw, str(self.private / "batch_continuation_profile.py"),
                         "exec", dont_inherit=True)
        binding = next(c for c in helper.co_consts if type(c) is types.CodeType and c.co_name == "bind")
        command = next(c for c in binding.co_consts if type(c) is types.CodeType and c.co_name == "command")
        result["hia_native_batch_write_pipeline"]["original_command"] = code_identity(command)
        return result

    def check_call_records(self, records):
        require(type(records) is list and bool(records), "complete actual continuation call records")
        for row in records:
            if row.get("kind") == "producer-to-current-invocation":
                self.c.exact(set(row), {"kind", "producer_invocation", "execution_invocation"},
                             "actual guard call fields")
                self.c.exact(row["producer_invocation"], self.origin["native_invocation"], "actual guard producer")
                self.c.exact(row["execution_invocation"], self.current["identity"]["invocation"], "actual guard run")
            else:
                self.c.exact(set(row), {"kind", "role", "original", "actual"}, "actual command record fields")
                self.c.exact(row["kind"], "explicit-command", "actual command record kind")
                require(row["role"] in ROLES, "unknown actual private role")
                self.c.exact(row["actual"], self.command(row["role"], row["original"], record=False),
                             "complete actual private command")

    def receipt(self):
        self.verify()
        completed = {}
        for role, name in LATE.items():
            path = self.private / name
            raw = self.c.held_read(path)
            value = self.c.unique(raw)
            self.c.exact(value["status"], "COMPLETE_ORIGINAL_ENTRY", "actual wrapper did not complete")
            self.c.exact(value["role"], role, "actual wrapper role")
            self.c.exact(value["selection"], self.selection_pin, "actual wrapper selection")
            self.c.exact(value["execution_identity"], self.current["identity"], "actual wrapper execution")
            self.c.exact(value["actual_code"], self.expected_code_inventory(), "all executed original/private code")
            self.c.exact(value["implementation"], self.profile_pin, "executed wrapper observer source")
            self.c.exact(value["original_recipe_budget_seconds"], 180, "actual wrapper original budget")
            require(value["primary_error"] is None and value["verification_error"] is None,
                    "actual wrapper retained a failure")
            original = [value["python"], "-I", "-B", *value["original_program_arguments"]]
            self.c.exact(self.command(role, original, record=False),
                         [value["python"], "-I", "-B", *value["actual_argv"]], "completed child full argv")
            self.check_call_records(value["guard_calls"])
            completed[name] = {"pin": self.c.pin(raw), "value": value}
        return {"schema": "hepta.runtime.batch-original-continuation-completed.v1",
                "selection": self.selection_pin, "implementation": self.profile_pin,
                "origin": self.origin, "execution": self.current,
                "completed_wrappers": completed, "controller_calls": self.calls,
                "original_reader_values_modified": False,
                "old_same_run_consumer_claimed_pass": False,
                "original_recipe_success_inherited": False,
                "native_gate_reexecuted": False}

    def verify_saved_receipt(self, raw):
        value = self.c.unique(raw)
        self.check_call_records(value["controller_calls"])
        expected = self.receipt()
        expected["controller_calls"] = value["controller_calls"]
        self.c.exact(expected, value, "complete retained execution profile receipt")
        return value


def verified_original_module(selection, name):
    path = selection.source / MEMBERS[name]
    raw = selection.originals[name]
    existing = sys.modules.get(name)
    if existing is None:
        # Only the five approved source files are executed by this adapter.
        # Their unchanged imports continue to use the admitted historical root.
        module = types.ModuleType(name)
        module.__file__ = str(path)
        sys.modules[name] = module
        try:
            exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        except BaseException:
            if sys.modules.get(name) is module:
                del sys.modules[name]
            raise
    else:
        module = existing
    require(Path(module.__file__) == path, "unknown module origin: " + name)
    selection.c.exact(selection.c.held_read(path), raw, "actual original module complete source")
    # Top-level code is compiled for comparison only, not re-executed.
    compiled = compile(raw, str(path), "exec", dont_inherit=True)
    expected = {code.co_name: code for code in compiled.co_consts if isinstance(code, types.CodeType)}
    definitions = {n.name: n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef)}
    def default(node):
        if isinstance(node, ast.Constant):
            return node.value
        require(isinstance(node, ast.Name) and node.id == "ROOT", "unknown original default expression")
        require(module.ROOT == selection.source, "original default ROOT differs")
        return selection.source
    for fname, code in expected.items():
        if fname == "<module>" or fname.startswith("<"):
            continue
        fn = getattr(module, fname, None)
        require(isinstance(fn, types.FunctionType)
                and code_identity(fn.__code__) == code_identity(code)
                and fn.__globals__ is module.__dict__ and fn.__closure__ is None,
                "unknown original function code: " + name + "." + fname)
        arguments = definitions[fname].args
        defaults = tuple(default(n) for n in arguments.defaults) or None
        keyword = {arg.arg: default(n) for arg, n in zip(arguments.kwonlyargs, arguments.kw_defaults)
                   if n is not None} or None
        require(fn.__defaults__ == defaults and fn.__kwdefaults__ == keyword
                and fn.__annotations__ == {}, "unknown original function defaults: " + name + "." + fname)
    return module


def clone_module(original):
    selected = types.ModuleType(original.__name__)
    selected.__dict__.update(original.__dict__)
    # CPython creates this cache when a completed pipe object is finalized.
    # Own a fresh registry before the exact namespace snapshot; never share
    # the original module's cache. Only the ignored-warning version marker
    # may be retained, and its identity and shape are checked at context exit.
    selected.__dict__["__warningregistry__"] = {}
    for name, value in list(selected.__dict__.items()):
        if isinstance(value, types.FunctionType) and value.__globals__ is original.__dict__:
            fn = types.FunctionType(value.__code__, selected.__dict__, value.__name__,
                                    value.__defaults__, value.__closure__)
            fn.__kwdefaults__ = value.__kwdefaults__
            fn.__annotations__ = dict(value.__annotations__)
            fn.__dict__.update(value.__dict__)
            selected.__dict__[name] = fn
    return selected


@contextmanager
def bind(selection, entry=None):
    """Install only owned five aliases and the explicitly checked r alias."""
    previous_path = list(sys.path)
    saved = {name: sys.modules.get(name) for name in MEMBERS}
    base, selected, aliases, error = {}, {}, [], None
    installed, namespaces, functions = {}, {}, {}
    try:
        require(selection.active_bindings == 0, "selection binding is not reentrant")
        require(selection.ready, "private sources must exist after exact native admission before binding")
        selection.verify()
        for folder in (selection.source / "scripts", selection.source / "tests/hia_native"):
            value = str(folder)
            if value not in sys.path:
                sys.path.insert(0, value)
        for name in MEMBERS:
            base[name] = verified_original_module(selection, name)
        selected = {name: clone_module(module) for name, module in base.items()}
        for target in selected.values():
            for key, value in list(target.__dict__.items()):
                for name, original in base.items():
                    if value is original:
                        target.__dict__[key] = selected[name]
        legacy = base["compare_batch_write_wide_retained"].current_invocation
        for module in selected.values():
            module.continuation_admit = lambda invocation: selection.admit(invocation, legacy)
            module.continuation_command = selection.command
        generated, _ = derive_functions(selection.originals)
        for module_name, fname, _, _ in EDITS:
            filename = str(selection.private / (module_name + "--" + fname + ".py"))
            private_raw = selection.c.held_read(Path(filename))
            selection.c.exact(private_raw, generated[module_name + "--" + fname + ".py"],
                              "actual private source before compilation")
            flags = compile(selection.originals[module_name], str(selection.source / MEMBERS[module_name]),
                            "exec", dont_inherit=True).co_flags
            code = compile(private_raw, filename, "exec",
                           flags=flags, dont_inherit=True)
            exec(code, selected[module_name].__dict__)
        original_command = selected["hia_native_batch_write_pipeline"].original_command
        def command(*args, **kwargs):
            return selection.command("original", original_command(*args, **kwargs))
        command.__wrapped__ = original_command
        selected["hia_native_batch_write_pipeline"].original_command = command
        for name, module in selected.items():
            sys.modules[name] = module
            installed[name] = module
        if entry is not None:
            require(hasattr(entry, "r") and hasattr(entry.r, "batch_write_pipeline"),
                    "original shard/aggregate batch alias is absent")
            require(entry.r.batch_write_pipeline is base["hia_native_batch_write_pipeline"],
                    "unknown original comparison alias")
            aliases.append((entry.r, "batch_write_pipeline", entry.r.batch_write_pipeline))
            entry.r.batch_write_pipeline = selected["hia_native_batch_write_pipeline"]
        selection.active_bindings = 1
        for name, module in selected.items():
            namespaces[name] = dict(module.__dict__)
            functions[name] = {
                key: (value, code_identity(value.__code__), value.__defaults__,
                      dict(value.__kwdefaults__) if value.__kwdefaults__ is not None else None,
                      dict(value.__annotations__))
                for key, value in module.__dict__.items() if type(value) is types.FunctionType
            }
        yield selected
    except BaseException as caught:
        error = caught
        raise
    finally:
        failures = []
        for name, namespace in namespaces.items():
            try:
                module = selected[name]
                require(set(module.__dict__) == set(namespace)
                        and all(module.__dict__[key] is value for key, value in namespace.items()),
                        "selected module namespace changed: " + name)
                registry = module.__dict__["__warningregistry__"]
                require(type(registry) is dict and (not registry or
                        (set(registry) == {"version"} and type(registry["version"]) is int
                         and registry["version"] >= 0)),
                        "selected warning registry changed: " + name)
                for key, (fn, code, defaults, keyword, annotations) in functions[name].items():
                    require(code_identity(fn.__code__) == code and fn.__defaults__ == defaults
                            and fn.__kwdefaults__ == keyword and fn.__annotations__ == annotations,
                            "selected function identity changed: " + name + "." + key)
            except BaseException as caught:
                failures.append(caught)
        for obj, name, old in reversed(aliases):
            try:
                require(getattr(obj, name) is selected["hia_native_batch_write_pipeline"],
                        "owned comparison alias changed")
            except BaseException as caught:
                failures.append(caught)
            finally:
                setattr(obj, name, old)
        for name, module in reversed(list(installed.items())):
            try:
                require(sys.modules.get(name) is module, "owned module alias changed: " + name)
            except BaseException as caught:
                failures.append(caught)
            finally:
                if saved[name] is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = saved[name]
        # Clean up modules installed during early original imports as well.
        for name in MEMBERS:
            if name not in installed:
                if saved[name] is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = saved[name]
        selection.active_bindings = 0
        # Only these import paths are owned here. Preserve any other owner's
        # entries created while the explicit context was active.
        for value in (str(selection.source / "scripts"), str(selection.source / "tests/hia_native")):
            extra = max(0, sys.path.count(value) - previous_path.count(value))
            for _ in range(extra):
                sys.path.remove(value)
        if failures:
            if error is None:
                raise failures[0]
            if hasattr(error, "add_note"):
                for failure in failures:
                    BaseException.add_note(error, "continuation restoration also refused: " + str(failure))


def child_main(role, actual_argv):
    """Run the unchanged original CLI body with selected explicit functions."""
    require(role in ROLES and len(actual_argv) >= 7
            and actual_argv[1] == "--continuation"
            and actual_argv[3] == "--continuation-sha256"
            and actual_argv[5] == "--", "explicit child profile arguments")
    selection = Selection.reopen(actual_argv[2], actual_argv[4], execution=True)
    module_name, wrapper = ROLES[role]
    selection.c.exact(actual_argv[0], str(selection.private / wrapper), "actual private child executable")
    original_argv = [str(selection.source / MEMBERS[module_name]), *actual_argv[6:]]
    selection.c.exact(selection.command(role, [sys.executable, "-I", "-B", *original_argv]),
                      [sys.executable, "-I", "-B", *actual_argv], "actual wrapper argv complete binding")
    receipt = {"schema": "hepta.runtime.batch-explicit-original-entry.v1", "status": "HOLD",
               "role": role, "selection": selection.selection_pin,
               "execution_identity": selection.current["identity"],
               "actual_argv": list(actual_argv), "original_program_arguments": list(original_argv),
               "python": sys.executable, "implementation": selection.profile_pin, "actual_code": {},
               "original_recipe_budget_seconds": 180, "native_gate_reexecuted": False,
               "primary_error": None, "verification_error": None}
    saved_argv = sys.argv
    primary = None
    try:
        with bind(selection) as modules:
            receipt["actual_code"] = {
                name: {n.name: code_identity(getattr(modules[name], n.name).__code__)
                       for n in ast.parse(selection.originals[name]).body if isinstance(n, ast.FunctionDef)}
                for name in MEMBERS}
            selection.c.exact(receipt["actual_code"], selection.expected_code_inventory(),
                              "actual execution code identity including source positions")
            module = modules[module_name]
            raw = selection.originals[module_name]
            nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.If)
                     and ast.dump(node.test, include_attributes=False) == ast.dump(
                         ast.parse("__name__ == '__main__'", mode="eval").body, include_attributes=False)]
            require(len(nodes) == 1, "exact original CLI block missing")
            sys.argv = [str(selection.private / wrapper), *actual_argv[6:]]
            program = ast.Module(body=nodes[0].body, type_ignores=[])
            # The original CLI block has local parser/args assignments at module
            # scope. Execute it in a separate dictionary with the exact selected
            # functions; each function keeps its admitted module globals.
            cli = dict(module.__dict__, __name__="__main__")
            exec(compile(program, str(selection.source / MEMBERS[module_name]), "exec"), cli)
        selection.verify()
        receipt["status"] = "COMPLETE_ORIGINAL_ENTRY"
    except BaseException as caught:
        primary = caught
        receipt["primary_error"] = {"type": type(caught).__name__, "message": str(caught)}
        raise
    finally:
        sys.argv = saved_argv
        try:
            selection.verify()
        except BaseException as caught:
            receipt["status"] = "HOLD"
            receipt["verification_error"] = {"type": type(caught).__name__, "message": str(caught)}
            if primary is None:
                primary = caught
        receipt["guard_calls"] = selection.calls
        try:
            with held_directory(selection.private) as fd:
                write_member(fd, LATE[role], selection.c.encoded(receipt))
                os.fsync(fd)
        except BaseException as caught:
            if primary is None:
                primary = caught
            elif hasattr(primary, "add_note"):
                BaseException.add_note(primary, "independent continuation receipt also failed: " + str(caught))
        if primary is not None and receipt["primary_error"] is None:
            raise primary
