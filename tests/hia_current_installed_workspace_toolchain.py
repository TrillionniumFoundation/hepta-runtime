#!/usr/bin/env python3
"""Run the unchanged workspace gate and a separately recorded native artifact case.

This independent observer does not build a distribution, install a Worker,
start MCP, or qualify its supplied parent. The caller must provide the complete
original PASS acceptance report and its externally selected SHA256. The complete Hepta
sources, selected Runtime execution and release inputs, cold generations, all
package members, and nineteen installed roles are read again before the original
tests can execute. Complete Runtime Git metadata is recorded separately; no
whole Runtime worktree observation is claimed.

This separate profile binds the normal setup's compiler and shared-linker
bytes to the same installed package. Its source F is the exact reviewed 87a3cdc42a8d
commit. After all original 45 methods, one separate native artifact case spends
only this same owner\'s remaining interval; its 26 original command receipts and
the complete caller terminal readback are both required. The caller must freeze an external full-byte pair contract naming the
actual delivery D and Runtime R; both committed selectors and the complete
thirteen-member distribution reader must admit those same identities. No old
c379/0a report or ancestor relation can authorize a different installed pair.

The historical workspace aggregate is 1800 seconds. Its existing per-native
limits remain in the unchanged tests. A separate, fixed three-second subreaper
cleanup now makes descendant termination explicit. The cold wrapper's 180
second bound and implementation are not edited or reclassified.
"""
from __future__ import annotations

import argparse
import ast
from hashlib import sha1, sha256
import importlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import traceback
import types
import unittest


SCHEMA = "hepta.runtime.current-installed-workspace-native-artifact.v1"
PROFILE = "current-87a3cdc42a8d-installed-workspace-native-artifact-scoped-runtime-v1"
PAIR_SCHEMA = "hepta.runtime.installed-workspace-pair.v1"
DISTRIBUTION_PROFILE = "committed-seven-roots-thirteen-delivery-v1"
SOURCE_F = ("87a3cdc42a8dcefefa2f2ccfb1ed28b7126f5cb2", "44d1bb1819ee4655756edbfec3c11e6885897c8a")
CATALOG_SHA256 = "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"
AGGREGATE_SECONDS = 1800
CLEANUP_SECONDS = 3
OWNER_SHA256 = "36946082b3345f45ee2b28f1f810a22936d182a586cd0404154dfb01b3bd53a2"
OWNER_PATH = "tools/hia_selfhost_process_owner.py"
INSTALLED_TOOLS = (("executable", "hia-workspace-compile"),
                   ("shared_executable", "hia-elf-link-direct-shared"))
TESTS = (
    ("tests.test_hia_core_workspace_json_native", 16, "ca3488a9d5de8820388dca84474ff3d32aa74cc0"),
    ("tests.test_hia_core_workspace_json_cli", 8, "a353be9a87b7ed37d52b309298931846ae44ee58"),
    ("tests.test_hia_core_workspace_pipeline", 21, "93a0439633e0e034fe8fdb41efb4086a75ec0510"),
)
MAX_FILE = 512 << 20
MAX_JSON = 64 << 20
RUNTIME_MODULES = {
    "common": "hia_native_helper_mcp_integration.py",
    "consumer": "hia_current_native_acceptance.py",
    "public": "hia_installed_public_jobs_integration.py",
    "campaign": "hia_current_native_campaign.py",
    "lifecycle": "hia_current_native_lifecycle.py",
}
# These are exact reviewed executable reader bodies, not arbitrary scripts
# admitted merely because a caller supplied another Runtime commit.
RUNTIME_READER_SHA256 = {
    "common": "776672041617fc64198997cad7ff0d269a3cbd694051afc4be31025acdf13dc7",
    "consumer": "be166a86017618ebf3aec74f1132618cfb46a513050af0a6404e4cae62dd0570",
    "public": "bdbe61b7f7a5c427d0cef140582a9e6c04b857031909d3086d4fe6757301abec",
    "campaign": "4821157fc21a7ca1d532cc9fe7b1be008028d94851b6ef1d242eeae7100dc5e5",
    "lifecycle": "d5bb06a4888988da55413b31c48a84b3aa76d724e38ddcfc5f0b8ec5413c68ad"
}
RUNTIME_SCOPE_READER = "tests/hia_current_runtime_source_scope.py"
RUNTIME_SCOPE_READER_SHA256 = "2e3fe4b71339a4a4f7be7f6d746fb406015840ff1844f6ae6ded05935a58794d"
DISTRIBUTION_READER = "tests/hia_current_bootstrap_distribution.py"
DISTRIBUTION_READER_SHA256 = "186a5f7d95b61c67028177a28e79d9557017842b8748b5a0694121cf8cfad338"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def parse(raw):
    def fields(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=fields,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def exact_sha(value, length=64):
    require(type(value) is str and re.fullmatch("[0-9a-f]{%d}" % length, value) is not None,
            "complete lowercase source/content identity required")
    return value


def absolute(value):
    require(type(value) in (str, Path) or isinstance(value, Path), "path has the wrong type")
    path = Path(value)
    require(path.is_absolute() and ".." not in path.parts and "\0" not in str(path),
            "absolute nontraversing path required")
    return path


def full_stat(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def directory_identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid)


def parent_fd(path):
    """Walk each physical ancestor without resolving a symbolic link."""
    path = absolute(path)
    descriptor = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    identities = [(path.anchor, directory_identity(os.fstat(descriptor)))]
    try:
        current = Path(path.anchor)
        for name in path.parts[1:-1]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            current /= name
            identities.append((str(current), directory_identity(os.fstat(descriptor))))
        return descriptor, identities
    except BaseException:
        os.close(descriptor)
        raise


class Captures:
    """Full byte/physical readback with sticky failures, not a JSON authority."""
    def __init__(self):
        self.files = {}
        self.directories = {}
        self.poisoned = False

    def file(self, path, *, maximum=MAX_FILE, mode=None, multiple_links=False, raw=False):
        require(not self.poisoned, "physical readback previously failed")
        path = absolute(path)
        parent = descriptor = None
        try:
            require(type(maximum) is int and 0 < maximum <= MAX_FILE, "invalid file read bound")
            parent, chain = parent_fd(path)
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                 dir_fd=parent)
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum,
                    "input is not a bounded regular file")
            require(before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o022,
                    "input owner or writable mode differs")
            require(before.st_nlink >= 1 if multiple_links else before.st_nlink == 1,
                    "input hardlink contract differs")
            if mode is not None:
                require(type(mode) is int and stat.S_IMODE(before.st_mode) == mode,
                        "input mode differs")
            digest = sha256()
            blob = sha1(b"blob " + str(before.st_size).encode() + b"\0")
            count, chunks = 0, []
            while True:
                chunk = os.read(descriptor, 1 << 20)
                if not chunk:
                    break
                count += len(chunk)
                require(count <= maximum, "input grew beyond its original bound")
                digest.update(chunk); blob.update(chunk)
                if raw:
                    chunks.append(chunk)
            after = os.fstat(descriptor)
            current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            require(count == before.st_size and full_stat(before) == full_stat(after) == full_stat(current),
                    "input changed during full read")
            check_parent, terminal_chain = parent_fd(path)
            try:
                require(chain == terminal_chain and directory_identity(os.fstat(parent)) ==
                        directory_identity(os.fstat(check_parent)), "input ancestor changed")
            finally:
                os.close(check_parent)
            row = {"path": str(path), "bytes": count, "sha256": digest.hexdigest(),
                   "git_blob": blob.hexdigest(), "mode": stat.S_IMODE(before.st_mode),
                   "physical": list(full_stat(before)), "ancestors": chain,
                   "multiple_links": multiple_links, "maximum": maximum}
            previous = self.files.get(str(path))
            if previous is not None:
                # A narrower later read bound is not a physical mutation. Keep
                # the first bounded capture policy for final full readback.
                row["maximum"] = previous["maximum"]
            require(previous is None or previous == row, "captured input changed after admission")
            self.files[str(path)] = row
            return b"".join(chunks) if raw else row
        except BaseException:
            self.poisoned = True
            raise
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if parent is not None:
                os.close(parent)

    def directory(self, path, names):
        require(not self.poisoned, "physical readback previously failed")
        path = absolute(path)
        parent = descriptor = None
        try:
            require(type(names) in (list, tuple, set) and all(type(x) is str and x not in ("", ".", "..")
                    and "/" not in x for x in names), "invalid exact directory inventory")
            require(len(names) == len(set(names)), "duplicate directory name")
            parent, chain = parent_fd(path)
            descriptor = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=parent)
            before = os.fstat(descriptor)
            actual = sorted(os.listdir(descriptor))
            require(actual == sorted(names), "installed depot inventory differs")
            require(full_stat(before) == full_stat(os.fstat(descriptor)) ==
                    full_stat(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    "directory changed during inventory read")
            row = {"path": str(path), "names": actual, "physical": list(full_stat(before)),
                   "ancestors": chain}
            old = self.directories.get(str(path))
            require(old is None or old == row, "directory changed after admission")
            self.directories[str(path)] = row
            return row
        except BaseException:
            self.poisoned = True
            raise
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if parent is not None:
                os.close(parent)

    def unchanged(self):
        require(not self.poisoned, "physical readback previously failed")
        for row in list(self.directories.values()):
            self.directory(Path(row["path"]), row["names"])
        for row in list(self.files.values()):
            self.file(Path(row["path"]), maximum=row["maximum"], mode=row["mode"],
                      multiple_links=row["multiple_links"])
        for row in list(self.directories.values()):
            self.directory(Path(row["path"]), row["names"])
        return {"files": len(self.files), "bytes": sum(r["bytes"] for r in self.files.values()),
                "directories": len(self.directories), "full_bytes_and_physical_unchanged": True}


def git(root, *arguments):
    result = subprocess.run(["/usr/bin/git", "--no-replace-objects", "-C", str(root), *arguments],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    require(result.returncode == 0 and not result.stderr, "original Git source identity unavailable")
    return result.stdout


def source_inventory(root, expected, captures):
    root = absolute(root)
    head, tree = expected
    require(git(root, "rev-parse", "HEAD").decode().strip() == head and
            git(root, "rev-parse", "HEAD^{tree}").decode().strip() == tree,
            "selected source head/tree differs")
    require(not git(root, "status", "--porcelain", "--untracked-files=no"), "tracked source is dirty")
    table = git(root, "ls-tree", "-rz", "--full-tree", "HEAD")
    rows = []
    for entry in table.split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, kind, identity = metadata.decode().split()
        name = name.decode("utf-8", "strict")
        require(mode in ("100644", "100755") and kind == "blob" and
                Path(name).as_posix() == name and not Path(name).is_absolute() and
                all(part not in ("", ".", "..") for part in name.split("/")),
                "source contains an unsupported or redirected entry")
        row = captures.file(root / name, mode=int(mode[-3:], 8))
        require(row["git_blob"] == identity, "tracked source full bytes differ: " + name)
        rows.append({"path": name, "mode": mode, "git_blob": identity,
                     "bytes": row["bytes"], "sha256": row["sha256"]})
    require(rows and len({r["path"] for r in rows}) == len(rows), "source inventory incomplete")
    return {"commit": head, "tree": tree, "files": rows, "ls_tree": pin(table)}


def checked_module(root, relative, captures, name):
    raw = captures.file(root / relative, maximum=MAX_JSON, raw=True)
    namespace = types.ModuleType(name)
    namespace.__file__ = str(root / relative)
    namespace.__package__ = ""
    sys.modules[name] = namespace
    exec(compile(raw, namespace.__file__, "exec"), namespace.__dict__)
    return namespace


def pair_contract(raw):
    """An externally pinned exact pair, not an inference from a PASS report."""
    value = parse(raw)
    require(type(value) is dict and set(value) == {
        "schema", "profile", "source", "distribution", "runtime", "catalog_sha256"}
        and value["schema"] == PAIR_SCHEMA and value["profile"] == DISTRIBUTION_PROFILE,
        "explicit current pair contract shape/profile differs")
    for key in ("source", "distribution", "runtime"):
        identity = value[key]
        require(type(identity) is dict and set(identity) == {"commit", "tree"},
                "complete pair commit/tree required")
        for item in identity.values():
            exact_sha(item, 40)
            require(item != "0" * 40, "unresolved source identity is not an input")
    require(value["source"] == dict(zip(("commit", "tree"), SOURCE_F)),
            "this observer requires the exact reviewed source F")
    require(len({value[name]["commit"] for name in ("source", "distribution", "runtime")}) == 3,
            "source F, delivery D and Runtime require three distinct commits")
    require(value["catalog_sha256"] == CATALOG_SHA256,
            "the complete reviewed catalog differs")
    return value


def read_pair(path, expected_sha, captures):
    raw = captures.file(absolute(path), maximum=1 << 20, raw=True)
    require(pin(raw)["sha256"] == exact_sha(expected_sha), "external pair contract changed")
    return pair_contract(raw), raw


def captured_runtime_scope_module(runtime, expected, captures):
    raw = captures.file(runtime / RUNTIME_SCOPE_READER, maximum=MAX_JSON, mode=0o644, raw=True)
    require(pin(raw)["sha256"] == RUNTIME_SCOPE_READER_SHA256,
            "reviewed Runtime execution-scope reader differs")
    require(git(runtime, "show", expected[0] + ":" + RUNTIME_SCOPE_READER) == raw,
            "Runtime execution-scope reader is not from the selected commit")
    require("workspace_runtime_scope" not in sys.modules,
            "foreign Runtime scope module was loaded before admission")
    module = types.ModuleType("workspace_runtime_scope")
    module.__file__ = str(runtime / RUNTIME_SCOPE_READER)
    module.__package__ = ""
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def captured_runtime_scope(runtime, expected, captures):
    module = captured_runtime_scope_module(runtime, expected, captures)
    selected = module.SourceScope.capture(runtime, expected[0])
    require(selected.identity == dict(zip(("commit", "tree"), expected)),
            "selected Runtime metadata differs from the external pair")
    return selected


def checked_source_roots(runtime, source, hepta, pair, captures):
    """Use the same reviewed root guard before reading an installed owner."""
    expected = tuple(pair["runtime"][name] for name in ("commit", "tree"))
    module = captured_runtime_scope_module(runtime, expected, captures)
    before = module.source_root_boundary(runtime, (source, hepta))
    identity, entries, listing = module.metadata(runtime, expected[0])
    require(identity == pair["runtime"], "Runtime root metadata differs from the pair")
    after = module.source_root_boundary(runtime, (source, hepta), entries)
    require(before == after, "input root identities changed during admission")
    return {"schema": "hepta.runtime.workspace-source-root-boundary.v1",
            "runtime_source": identity, "runtime_tree_listing": listing,
            "roots": after, "runtime_tracked_names_excluded": True}


def checked_parent_runtime_scope(parent, runtime_scope):
    current = runtime_scope.verify()
    require(type(parent) is dict and parent.get("runtime_source_scope") == current,
            "parent acceptance belongs to another physical Runtime execution scope")
    return current


def checked_runtime_modules(runtime, hepta, captures, cache, runtime_scope):
    # Runtime modules execute only from the fixed captured dependency closure.
    # The original complete import-domain admission remains Hepta-only.
    for key, name in RUNTIME_MODULES.items():
        raw = captures.file(runtime / "tests" / name, maximum=MAX_JSON, mode=0o644, raw=True)
        require(pin(raw)["sha256"] == RUNTIME_READER_SHA256[key],
                "current Runtime executable reader differs: " + key)
    raw = captures.file(runtime / DISTRIBUTION_READER, maximum=MAX_JSON, mode=0o644, raw=True)
    require(pin(raw)["sha256"] == DISTRIBUTION_READER_SHA256,
            "current distribution executable reader differs")
    common = runtime_scope.load(RUNTIME_MODULES["common"])
    inventories = common.prepare_source_imports([hepta], cache)
    modules = {"common": common}
    for key, name in RUNTIME_MODULES.items():
        if key != "common":
            modules[key] = runtime_scope.load(name)
    reader = runtime_scope.load(Path(DISTRIBUTION_READER).name)
    return modules, reader, inventories

def admitted_pair(source, hepta, runtime, pair, reader):
    binding, sources = reader.admit_distribution(
        source, hepta, SOURCE_F[0], pair["distribution"]["commit"],
        runtime_source=runtime, expected_runtime_source=pair["runtime"]["commit"])
    require(binding["profile"] == DISTRIBUTION_PROFILE
            and binding["source"] == pair["source"]
            and binding["distribution"] == pair["distribution"]
            and binding["runtime"] == pair["runtime"]
            and binding["qualification_executed"] is False
            and binding["fresh_native_cold_qualified"] is False
            and binding["whole_native_qualified"] is False,
            "physical F/D and both committed selectors differ from the external pair")
    require(type(sources) is dict and bool(sources), "complete current native source domain is absent")
    return binding, sources


def original_test_ids(root, captures):
    all_ids, rows = [], []
    for module, count, expected_blob in TESTS:
        relative = module.replace(".", "/") + ".py"
        raw = captures.file(root / relative, maximum=MAX_JSON, mode=0o644, raw=True)
        require(sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == expected_blob,
                "retained test module was changed")
        parsed = ast.parse(raw)
        ids = sorted(module + "." + cls.name + "." + method.name
                     for cls in parsed.body if isinstance(cls, ast.ClassDef)
                     for method in cls.body if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and method.name.startswith("test_"))
        require(len(ids) == count, "retained module test count differs")
        all_ids.extend(ids)
        rows.append({"module": module, "source": pin(raw), "git_blob": expected_blob, "ids": ids})
    require(len(all_ids) == 45 and len(set(all_ids)) == 45, "retained test inventory differs")
    return tuple(sorted(all_ids)), rows


def bind_pipeline_class(cls, installed, captures, bindings):
    """Bind both normal outputs to one installed depot before the first case.

    Complete package/parent admission remains in child(), not this helper.
    No selected class attribute or success row is changed until both complete
    original files and their installed counterparts have passed reread.
    """
    installed = absolute(installed)
    require(installed.name == INSTALLED_TOOLS[0][1], "installed compiler member name differs")
    require("setUpClass" in cls.__dict__, "original class setup is absent")
    descriptor = cls.__dict__["setUpClass"]
    require(type(descriptor) is classmethod, "original class setup has another type")
    original = descriptor.__func__
    def setup(selected):
        original(selected)
        pending = []
        for attribute, member in INSTALLED_TOOLS:
            require(hasattr(selected, attribute), "normal setup omitted a required tool")
            generated_path = absolute(getattr(selected, attribute))
            installed_path = installed.parent / member
            generated = captures.file(generated_path, maximum=64 << 20, mode=0o700, raw=True)
            actual = captures.file(installed_path, maximum=64 << 20, mode=0o500, raw=True)
            require(generated == actual, "normal " + member + " differs from installed member")
            require(len(actual) >= 64 and actual[:7] == b"\x7fELF\x02\x01\x01",
                    "installed " + member + " is not the native ELF")
            pending.append((attribute, generated_path, installed_path, actual))
        # Catch a tool changed while the other member was being read, before
        # mutating either class selection. Captures preserves sticky failures.
        for _, generated_path, installed_path, raw in pending:
            require(captures.file(generated_path, maximum=64 << 20, mode=0o700, raw=True) == raw
                    and captures.file(installed_path, maximum=64 << 20, mode=0o500, raw=True) == raw,
                    "workspace tool pair changed before binding")
        tools = [{"attribute": attribute, "normal_generated": str(generated_path),
                  "installed": str(installed_path), "image": pin(raw)}
                 for attribute, generated_path, installed_path, raw in pending]
        for attribute, _, installed_path, _ in pending:
            setattr(selected, attribute, installed_path)
        bindings.append({"installed_depot": str(installed.parent), "tools": tools,
                         "before_first_native_case": True,
                         "original_setup_body_called_unchanged": True})
    cls.setUpClass = classmethod(setup)
    return descriptor


def closed_suite_result(result, planned):
    require(type(planned) is int and planned == 45, "original suite size differs")
    return (result.testsRun == planned and result.wasSuccessful() and not
            (result.errors or result.failures or result.skipped or
             result.expectedFailures or result.unexpectedSuccesses))


def write_new(path, raw, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def scope():
    return {"original_three_test_modules": True, "native_artifact_payload_case_required": True,
            "new_host_responsibility_replacement_requires_case_and_terminal_readback": True,
            "requires_installed_compiler_and_shared_linker": True,
            "host_loader_and_filesystem_request_custody_remain": True,
            "explicit_current_F_D_and_Runtime_required": True,
            "python_active_selection_install_copies_and_saved_request_custody_remain": True,
            "parent_acceptance_is_external_prerequisite_not_requalified": True,
            "new_MCP_or_model_calls": 0, "whole_native_delivery_qualified": False,
            "untracked_nonimport_sidecars_not_promoted_to_source": True,
            "runtime_physical_scope": "selected_execution_and_release_inputs_only",
            "whole_runtime_physical_inventory": False}


def original_workspace_owner_request(captures, output, invocation_path, invocation_raw, observer):
    """Link the extra case to the original live 1800+3 request and child argv."""
    path = output.parent / "owner.json.request.json"
    raw = captures.file(path, maximum=262144, mode=0o600, raw=True)
    value = parse(raw)
    require(type(value) is dict and set(value) == {
        "schema", "command", "cwd", "env", "stdout_path", "stderr_path", "receipt_path",
        "parent_pid", "started_ns", "deadline_ns", "qualification_seconds", "cleanup_seconds",
        "implementation_sha256"}, "original workspace owner request shape differs")
    require(value["schema"] == "hepta.hia.selfhost-process-owner.v1"
            and value["implementation_sha256"] == OWNER_SHA256
            and all(type(value[name]) is int for name in (
                "parent_pid", "started_ns", "deadline_ns", "qualification_seconds", "cleanup_seconds"))
            and value["parent_pid"] > 0
            and value["qualification_seconds"] == AGGREGATE_SECONDS
            and value["cleanup_seconds"] == CLEANUP_SECONDS
            and value["deadline_ns"] - value["started_ns"] == AGGREGATE_SECONDS * 1_000_000_000
            and value["started_ns"] <= time.monotonic_ns() < value["deadline_ns"],
            "the extra case cannot start a new or expired aggregate interval")
    require(value["command"] == [sys.executable, "-I", "-B", str(observer), "--child",
                str(invocation_path), "--invocation-sha256", pin(invocation_raw)["sha256"]]
            and value["cwd"] == str(output.parent)
            and value["stdout_path"] == str(output.parent / "stdout")
            and value["stderr_path"] == str(output.parent / "stderr")
            and value["receipt_path"] == str(output.parent / "owner.json")
            and type(value["env"]) is dict
            and all(type(k) is str and type(v) is str for k, v in value["env"].items()),
            "extra case is not linked to this exact original child invocation")
    return path, raw, value


def run_native_artifact_case(*, runtime_scope, hepta, pair, installed_depot, members,
                             captures, bindings, original_result, original_module,
                             invocation_path, invocation_raw, observer, output, record):
    """Consume actual live 45-case objects; issue no parent qualification."""
    require(type(record) is dict and not record, "additional case record was already used")
    record.update(status="NOT_STARTED", automatic_retry=False,
                  original_45_rerun=False, whole_native_delivery_qualified=False)
    require(closed_suite_result(original_result, 45) and len(bindings) == 1,
            "the additional case requires the actual anomaly-free original 45 result")
    request_path, request_raw, request = original_workspace_owner_request(
        captures, output, invocation_path, invocation_raw, observer)
    record["original_owner_request"] = {"path": str(request_path), **pin(request_raw),
                                      "deadline_ns": request["deadline_ns"]}
    case_output = output / "native-artifact-case"
    namespace = runtime_scope.load("hia_workspace_artifact_namespace.py")
    try:
        with namespace.load_workspace_profile(runtime_scope, captures, pair["runtime"],
                hepta_source=hepta, hepta_commit=pair["distribution"]["commit"]) as capability:
            record["namespace"] = capability.binding
            # Once the exact helper entry is entered, an absent original effect
            # receipt remains UNKNOWN. A complete failed prefix may be settled
            # only after the caller's original terminal readback also succeeds.
            record["status"] = "UNKNOWN"
            case = capability.run(hepta=hepta, installed_depot=installed_depot,
                members=members, captures=captures, bindings=bindings,
                original_result=original_result, original_module=original_module,
                owner_path=hepta / OWNER_PATH, outer_request_path=request_path,
                outer_request_sha256=pin(request_raw)["sha256"], output=case_output)
            require(case.get("status") == "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK"
                    and case.get("original_45_pass_required") is True
                    and case.get("original_45_rerun") is False
                    and type(case.get("native_calls")) is list and len(case["native_calls"]) == 26
                    and all(type(row) is dict and row.get("status") == "CLOSED"
                            for row in case["native_calls"])
                    and case.get("same_parent_qualification_issued_by_this_helper") is False
                    and case.get("whole_native_delivery_qualified") is False,
                    "additional fixed case did not close its complete original denominator")
            record["case"] = case
            record["namespace_terminal"] = capability.check_files()
        record["status"] = "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK"
        return case
    except BaseException as error:
        if record["status"] != "NOT_STARTED":
            record["status"] = "UNKNOWN"
        failure_path = case_output / "FAILURE.json"
        try:
            failure_path.lstat()
        except FileNotFoundError:
            pass
        else:
            try:
                raw = captures.file(failure_path, maximum=MAX_JSON, mode=0o600, raw=True)
                record["failure_original"] = {"path": str(failure_path), **pin(raw)}
                failure = parse(raw)
                record["failure"] = failure
                if (type(failure) is dict
                        and failure.get("schema") == "hepta.hia.workspace-native-artifact-case.v1"
                        and failure.get("profile") == "installed-workspace-native-artifact-byte-custody-v1"
                        and failure.get("status") == "FAILED"
                        and failure.get("whole_native_delivery_qualified") is False
                        and type(failure.get("native_calls")) is list
                        and all(type(row) is dict and row.get("status") == "CLOSED"
                                for row in failure["native_calls"])):
                    record["status"] = "FAILED"
            except BaseException as readback_error:
                record["status"] = "UNKNOWN"
                record["failure_readback_error"] = {"type": type(readback_error).__name__,
                                                    "message": str(readback_error)}
        record["error"] = {"type": type(error).__name__, "message": str(error),
                           "traceback": traceback.format_exc()}
        raise


def child(invocation_path, expected_sha):
    started = time.monotonic_ns()
    captures = Captures()
    original_raw = captures.file(invocation_path, maximum=1 << 20, mode=0o600, raw=True)
    require(pin(original_raw)["sha256"] == exact_sha(expected_sha), "invocation full bytes differ")
    request = parse(original_raw)
    require(type(request) is dict and set(request) == {"schema", "profile", "observer", "hepta", "runtime",
            "hepta_source", "pair_contract", "pair_contract_sha256",
            "parent_report", "parent_report_sha256", "output", "aggregate_seconds", "cleanup_seconds"}
            and request["schema"] == SCHEMA and request["profile"] == PROFILE
            and type(request["aggregate_seconds"]) is int and request["aggregate_seconds"] == AGGREGATE_SECONDS
            and type(request["cleanup_seconds"]) is int and request["cleanup_seconds"] == CLEANUP_SECONDS,
            "fixed workspace invocation changed")
    require(sys.flags.isolated and sys.dont_write_bytecode, "isolated bytecode-free observer required")
    output, hepta, runtime = (absolute(request[name]) for name in ("output", "hepta", "runtime"))
    source = absolute(request["hepta_source"])
    pair, pair_raw = read_pair(request["pair_contract"], request["pair_contract_sha256"], captures)
    selected_hepta = tuple(pair["distribution"][name] for name in ("commit", "tree"))
    selected_runtime = tuple(pair["runtime"][name] for name in ("commit", "tree"))
    parent_path = absolute(request["parent_report"])
    own = absolute(request["observer"]["path"])
    require(own == Path(__file__).absolute(), "child observer path differs")
    require(pin(captures.file(own, maximum=1 << 20, raw=True)) ==
            {k: request["observer"][k] for k in ("bytes", "sha256")}, "child observer bytes differ")
    report = {"schema": SCHEMA, "profile": PROFILE, "status": "UNKNOWN", "scope": scope(),
              "invocation": {"path": str(invocation_path), **pin(original_raw)}, "started_ns": started}
    inputs = None
    try:
        root_boundary = checked_source_roots(runtime, source, hepta, pair, captures)
        runtime_scope = captured_runtime_scope(runtime, selected_runtime, captures)
        hepta_boundaries = {
            "source": runtime_scope.admit_hepta(source, pair["source"]["commit"]),
            "distribution": runtime_scope.admit_hepta(hepta, pair["distribution"]["commit"])}
        report["source_root_boundary"] = root_boundary
        report["hepta_source_root_boundaries"] = hepta_boundaries
        source_before = {"hepta": source_inventory(hepta, selected_hepta, captures),
                         "runtime": runtime_scope.binding,
                         "hepta_source": source_inventory(source, SOURCE_F, captures)}
        write_new(output / "SOURCE-BEFORE.json", encoded(source_before))
        modules, distribution_reader, imports = checked_runtime_modules(
            runtime, hepta, captures, output / "import-cache", runtime_scope)
        common, consumer, public, campaign, lifecycle = (modules[key] for key in RUNTIME_MODULES)
        identities = {"hepta": pair["distribution"], "runtime": pair["runtime"]}
        require(common.source_identity(hepta, selected_hepta[0]) == identities["hepta"],
                "original Hepta source reader differs")
        require(runtime_scope.identity == identities["runtime"], "Runtime metadata identity differs")
        report["runtime_source_scope"] = runtime_scope.binding
        report["hepta_source_imports"] = imports
        pair_binding, pair_sources = admitted_pair(source, hepta, runtime, pair, distribution_reader)
        report["pair_contract"] = {"path": request["pair_contract"], **pin(pair_raw), "selection": pair}
        report["current_distribution"] = pair_binding
        sys.path.insert(0, str(hepta))
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_native_cold_chain import collection_members
        from tools.run_hia_unittest_gate import load_declared_suite
        report["sources"] = identities
        parent_raw = captures.file(parent_path, maximum=MAX_JSON, raw=True)
        require(pin(parent_raw)["sha256"] == exact_sha(request["parent_report_sha256"]),
                "externally selected parent report changed")
        parent = lifecycle.validate_parent(parse(parent_raw), selected_runtime[0], selected_hepta[0])
        checked_parent_runtime_scope(parent, runtime_scope)
        catalog = captures.file(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", maximum=1 << 20, raw=True)
        campaign.acceptance_parent(parent, identities, pin(catalog)["sha256"])
        selected_candidate = campaign.candidate(parse(captures.file(runtime / campaign.PIN_PATH,
                                                                   maximum=1 << 20, raw=True)))
        require((selected_candidate["commit"], selected_candidate["tree"]) == selected_hepta,
                "runtime selector names another complete Hepta tree")
        report["catalogs"] = campaign.catalogs(selected_candidate, catalog,
            captures.file(runtime / "src/mcp/hia_tool_catalog.json", maximum=1 << 20, raw=True),
            captures.file(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json", maximum=1 << 20, raw=True))
        selected = parent["distribution_inputs"][0]
        package = captures.file(absolute(selected["package"]), multiple_links=True, raw=True)
        require(pin(package)["sha256"] == exact_sha(selected["package_sha256"]), "package identity differs")
        members, _ = collection_members(package, selected["package_sha256"])
        require({name: consumer.content(row) for name, row in members.items()} == selected["members"],
                "complete package member binding differs")
        require(len(members) == 369 and all(member in members for _, member in INSTALLED_TOOLS),
                "selected fixed candidate package member domain differs")
        depot = absolute(selected["depot"])
        captures.directory(depot, set(members))
        for name, row in members.items():
            actual = captures.file(depot / name, mode=row["mode"])
            require({key: actual[key] for key in ("bytes", "sha256")} == consumer.content(row),
                    "installed package member bytes differ: " + name)
        captures.directory(depot, set(members))
        del package
        inputs = read_cold_build_inputs(absolute(selected["cold_report"]))
        require(inputs.native is True and inputs.source_head == selected_hepta[0]
                and inputs.compiler == absolute(selected["compiler"]), "original native cold source/physical compiler differs")
        for path, raw in inputs.files:
            require(captures.file(path, maximum=MAX_JSON, raw=True) == raw, "cold report/index/generation changed")
        base = parse(captures.file(parent_path.parent / "private/input-runtime-config.json", mode=0o600, raw=True))
        installation = parent_path.parent / "private/native-installation"
        _, config, manifest, binding = public.installed_binding(installation, base, catalog)
        require(binding == parent["installed_binding"], "installed nineteen-role binding differs")
        for name, expected in binding["roles"].items():
            raw = captures.file(absolute(binding["controller_directory"]) / name,
                                maximum=public.ROLE_LIMITS.get(name, 1 << 20), raw=True)
            require(pin(raw) == expected, "installed role complete bytes differ")
        for name in ("runtime-config.json", "worker.json", "hia-agent-worker"):
            captures.file(installation / name, maximum=64 << 20)
        captures.file(manifest, maximum=1 << 20)
        installed_depot = installation / "store" / selected["package_sha256"]
        captures.directory(installed_depot, set(members))
        for name, row in members.items():
            actual = captures.file(installed_depot / name, mode=row["mode"])
            require({key: actual[key] for key in ("bytes", "sha256")} == consumer.content(row),
                    "Worker-installed complete package member differs: " + name)
        captures.directory(installed_depot, set(members))
        expected_ids, source_tests = original_test_ids(hepta, captures)
        report.update(parent={"path": str(parent_path), **pin(parent_raw)},
            package={"path": selected["package"], "sha256": selected["package_sha256"],
                     "depot": str(depot), "worker_installed_depot": str(installed_depot),
                     "members": selected["members"]},
            cold={"report": str(inputs.report_path), "index": str(inputs.location_path),
                  "compiler": str(inputs.compiler), "compiler_bytes": pin(inputs.compiler_bytes)},
            installed_binding=binding, original_test_sources=source_tests)
        original_environment = dict(os.environ)
        os.environ.update(HEPTA_HIA_CORE_MODULE_GRAPH_COLD_REPORT=str(inputs.report_path),
            HEPTA_HIA_WORKSPACE_PIPELINE_EVIDENCE=str(output / "pipeline"),
            HEPTA_HIA_CORE_WORKSPACE_CLI_OBSERVATIONS=str(output / "workspace-cli"),
            TMPDIR=str(output / "tmp"), PYTHONDONTWRITEBYTECODE="1")
        (output / "tmp").mkdir(mode=0o700)
        bindings = []
        selected_class = original_setup = None
        try:
            suite, ids = load_declared_suite([row[0] for row in TESTS])
            require(tuple(sorted(ids)) == expected_ids and suite.countTestCases() == 45,
                    "actual discovery omitted or replaced an original test")
            module = sys.modules[TESTS[2][0]]
            selected_class = module.CoreWorkspacePipelineNativeTests
            original_setup = bind_pipeline_class(selected_class, installed_depot / "hia-workspace-compile", captures, bindings)
            result = unittest.TextTestRunner(verbosity=2).run(suite)
        finally:
            if selected_class is not None and original_setup is not None:
                selected_class.setUpClass = original_setup
            os.environ.clear(); os.environ.update(original_environment)
        report["tests"] = {"planned_ids": list(expected_ids), "tests_run": result.testsRun,
            "failures": [(str(case), error) for case, error in result.failures],
            "errors": [(str(case), error) for case, error in result.errors],
            "skipped": [(str(case), reason) for case, reason in result.skipped],
            "expected_failures": [(str(case), error) for case, error in result.expectedFailures],
            "unexpected_successes": [str(case) for case in result.unexpectedSuccesses]}
        report["installed_toolchain_before_cases"] = bindings
        require(closed_suite_result(result, 45) and len(bindings) == 1,
                "original workspace tests did not all finish anomaly-free")
        replay = output / "pipeline/sha256-multimodule/actual-replay.json"
        replay_raw = captures.file(replay, maximum=MAX_JSON, raw=True)
        replay_document = parse(replay_raw)
        require(len(replay_document["builds"]) == 2 and len(replay_document["replays"]) == 5
                and replay_document["host_payload_decoder_materializer_renderer_checker_codegen_disabled"] is True
                and replay_document["native_shared_linker_empty_PATH_one_exec_no_open_or_child"] is True
                and replay_document["mismatched_image_refused"] is True
                and replay_document["host_loader_and_filesystem_request_custody_remain"] is True
                and replay_document["whole_native_delivery_qualified"] is False,
                "original multi-module replay report is incomplete")
        report["original_replay"] = {"path": str(replay), **pin(replay_raw)}
        artifact_error = None
        report["native_artifact_case"] = {}
        try:
            run_native_artifact_case(runtime_scope=runtime_scope, hepta=hepta, pair=pair,
                installed_depot=installed_depot, members=members, captures=captures,
                bindings=bindings, original_result=result, original_module=module,
                invocation_path=invocation_path, invocation_raw=original_raw, observer=own,
                output=output, record=report["native_artifact_case"])
        except BaseException as error:
            artifact_error = error
        inputs.unchanged()
        require(checked_source_roots(runtime, source, hepta, pair, captures) == root_boundary
                and runtime_scope.admit_hepta(source, pair["source"]["commit"]) == hepta_boundaries["source"]
                and runtime_scope.admit_hepta(hepta, pair["distribution"]["commit"]) == hepta_boundaries["distribution"],
                "source root boundary changed during the original gate")
        require(runtime_scope.verify() == source_before["runtime"] and
                source_inventory(hepta, selected_hepta, captures) == source_before["hepta"] and
                source_inventory(source, SOURCE_F, captures) == source_before["hepta_source"],
                "complete Hepta source or selected Runtime execution inputs changed during original gate")
        following_binding, following_sources = admitted_pair(source, hepta, runtime, pair, distribution_reader)
        require(following_binding == pair_binding and following_sources == pair_sources,
                "current F/D source or complete delivery changed during the original gate")
        require([common.source_import_inventory(hepta)] == report["hepta_source_imports"],
                "importable source or cache shadows changed during original gate")
        report["terminal_readback"] = captures.unchanged()
        write_new(output / "INPUTS.json", encoded({"files": captures.files, "directories": captures.directories}))
        report["post_case_terminal_readback_complete"] = True
        if artifact_error is not None:
            raise artifact_error
        require(report["native_artifact_case"]["status"] ==
                "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK",
                "the additional case lacks its complete original result")
        report["native_artifact_case_terminal_readback_completed"] = True
        report["status"] = "PASS"
    except BaseException as error:
        case_state = report.get("native_artifact_case", {}).get("status")
        unsettled = (case_state == "UNKNOWN" or
                     (case_state not in (None, "NOT_STARTED") and
                      report.get("post_case_terminal_readback_complete") is not True))
        report["status"] = "UNKNOWN" if unsettled else "FAILED"
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    finally:
        report["elapsed_ns"] = time.monotonic_ns() - started
        write_new(output / "RESULT.json", encoded(report))
    return 0 if report["status"] == "PASS" else 1


def checked_owner_result(result, request_raw, supervisor_pid, supervisor_returncode):
    request = parse(request_raw)
    require(type(result) is dict and result.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and result.get("request_sha256") == sha256(request_raw).hexdigest()
            and result.get("implementation_sha256") == OWNER_SHA256
            and type(result.get("supervisor_pid")) is int and result["supervisor_pid"] == supervisor_pid,
            "original owner identity differs")
    require(type(request.get("qualification_seconds")) is int and request["qualification_seconds"] == AGGREGATE_SECONDS
            and type(request.get("cleanup_seconds")) is int and request["cleanup_seconds"] == CLEANUP_SECONDS
            and type(request.get("started_ns")) is int and type(request.get("deadline_ns")) is int
            and request["deadline_ns"] - request["started_ns"] == AGGREGATE_SECONDS * 1_000_000_000,
            "workspace owner budget differs")
    require(type(result.get("qualification_seconds")) is int and result["qualification_seconds"] == AGGREGATE_SECONDS
            and type(result.get("cleanup_seconds")) is int and result["cleanup_seconds"] == CLEANUP_SECONDS,
            "workspace owner result budget differs")
    return (type(supervisor_returncode) is int and supervisor_returncode == 0
        and result.get("status") == "OWNED_PROCESS_COMPLETED"
        and type(result.get("returncode")) is int and result["returncode"] == 0
        and result.get("timed_out") is False and result.get("exit_observed_before_deadline") is True
        and owner_cleanup_closed(result))


def owner_cleanup_closed(result):
    if type(result) is not dict:
        return False
    cleanup = result.get("cleanup", {})
    return (type(cleanup) is dict and result.get("subreaper_enabled") is True and result.get("event_overflow") is False
        and cleanup.get("complete") is True and cleanup.get("observed_echild") is True
        and cleanup.get("deadline_exceeded") is False and cleanup.get("leader_reaped") is True
        and cleanup.get("errors") == [] and cleanup.get("remaining_direct_children") == []
        and type(cleanup.get("elapsed_ns")) is int and 0 <= cleanup["elapsed_ns"] <= CLEANUP_SECONDS * 1_000_000_000)


def workspace_environment():
    # The retained gate uses no provider, SSH or network credential. Preserve
    # the actual interpreter library path and ordinary tool lookup explicitly;
    # unrelated controller/provider environment never enters its owner request.
    result = {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "LD_LIBRARY_PATH", "TZ")
              if key in os.environ}
    result["PYTHONDONTWRITEBYTECODE"] = "1"
    return result


def launch(args):
    require(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode,
            "Linux isolated bytecode-free observer required")
    hepta, runtime, parent, output = map(absolute, (args.hepta, args.runtime_source, args.parent_report, args.output))
    source, pair_path = map(absolute, (args.hepta_source, args.pair_contract))
    for previous in (hepta, runtime, source, parent.parent, pair_path.parent):
        require(not output.is_relative_to(previous) and not previous.is_relative_to(output),
                "observer output overlaps immutable inputs")
    physical = Captures()
    pair, pair_raw = read_pair(pair_path, args.pair_contract_sha256, physical)
    root_boundary = checked_source_roots(runtime, source, hepta, pair, physical)
    own_path = Path(__file__).absolute()
    own = physical.file(own_path, maximum=1 << 20, raw=True)
    require(pin(own)["sha256"] == exact_sha(args.observer_sha256), "observer source pin differs")
    owner_path = hepta / OWNER_PATH
    owner_raw = physical.file(owner_path, maximum=1 << 20, raw=True)
    require(pin(owner_raw)["sha256"] == OWNER_SHA256 and
            owner_raw == git(hepta, "show", pair["distribution"]["commit"] + ":" + OWNER_PATH),
            "original supervisor source changed")
    output.mkdir(mode=0o700)
    child_output = output / "qualification"
    child_output.mkdir(mode=0o700)
    invocation = {"schema": SCHEMA, "profile": PROFILE, "observer": {"path": str(own_path), **pin(own)},
        "hepta": str(hepta), "runtime": str(runtime), "parent_report": str(parent),
        "hepta_source": str(source), "pair_contract": str(pair_path),
        "pair_contract_sha256": pin(pair_raw)["sha256"],
        "parent_report_sha256": exact_sha(args.parent_report_sha256), "output": str(child_output),
        "aggregate_seconds": AGGREGATE_SECONDS, "cleanup_seconds": CLEANUP_SECONDS}
    invocation_raw = encoded(invocation)
    invocation_path = output / "INVOCATION.json"
    write_new(invocation_path, invocation_raw)
    stdout, stderr, receipt = (output / name for name in ("stdout", "stderr", "owner.json"))
    for path in (stdout, stderr, output / "owner.stdout", output / "owner.stderr"):
        write_new(path, b"")
    # This request is a separate workspace-test domain, not run_owned's cold domain.
    started = time.monotonic_ns()
    command = [sys.executable, "-I", "-B", str(own_path), "--child", str(invocation_path),
               "--invocation-sha256", sha256(invocation_raw).hexdigest()]
    environment = workspace_environment()
    request = {"schema": "hepta.hia.selfhost-process-owner.v1", "command": command, "cwd": str(output),
        "env": environment, "stdout_path": str(stdout), "stderr_path": str(stderr),
        "receipt_path": str(receipt), "parent_pid": os.getpid(), "started_ns": started,
        "deadline_ns": started + AGGREGATE_SECONDS * 1_000_000_000,
        "qualification_seconds": AGGREGATE_SECONDS, "cleanup_seconds": CLEANUP_SECONDS,
        "implementation_sha256": OWNER_SHA256}
    request_raw = encoded(request)
    request_path = output / "owner.json.request.json"
    write_new(request_path, request_raw)
    report = {"schema": SCHEMA + ".outer", "status": "UNKNOWN", "scope": scope(),
              "invocation": pin(invocation_raw), "original_owner_request": pin(request_raw),
              "observer": pin(own), "owner": pin(owner_raw), "original_budget_seconds": AGGREGATE_SECONDS,
              "cleanup_seconds": CLEANUP_SECONDS, "automatic_retry": False,
              "pair_contract": {"path": str(pair_path), **pin(pair_raw), "selection": pair},
              "source_root_boundary": root_boundary}
    process = None
    try:
        with (output / "owner.stdout").open("ab", buffering=0) as out, (output / "owner.stderr").open("ab", buffering=0) as err:
            process = subprocess.Popen([sys.executable, "-I", "-S", "-B", str(owner_path),
                "--request", str(request_path), "--request-sha256", sha256(request_raw).hexdigest()],
                stdin=subprocess.DEVNULL, stdout=out, stderr=err, close_fds=True, start_new_session=True)
        try:
            process.wait(timeout=max(.001, AGGREGATE_SECONDS + CLEANUP_SECONDS + 2 -
                                     (time.monotonic_ns() - started) / 1e9))
        except subprocess.TimeoutExpired:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=CLEANUP_SECONDS)
            except subprocess.TimeoutExpired:
                report["supervisor_terminal_unknown"] = True
                return 1
        report["supervisor_pid"] = process.pid
        report["supervisor_returncode"] = process.returncode
        owner_result = parse(physical.file(receipt, maximum=4 << 20, mode=0o600, raw=True))
        report["owner_result"] = owner_result
        owner_ok = checked_owner_result(owner_result, request_raw, process.pid, process.returncode)
        for name in ("stdout", "stderr", "owner.stdout", "owner.stderr", "INVOCATION.json", "owner.json.request.json"):
            row = physical.file(output / name, maximum=MAX_JSON, mode=0o600)
            report.setdefault("originals", {})[name] = {k: row[k] for k in ("bytes", "sha256", "physical")}
        terminal = parse(physical.file(child_output / "RESULT.json", maximum=MAX_JSON, mode=0o600, raw=True))
        report["qualification_result"] = terminal
        require(checked_source_roots(runtime, source, hepta, pair, physical) == root_boundary,
                "input root boundary changed before outer terminal")
        physical.unchanged()
        require(type(terminal) is dict and terminal.get("schema") == SCHEMA and terminal.get("profile") == PROFILE,
                "qualification result has another scope")
        require(type(terminal.get("status")) is str and terminal["status"] in ("PASS", "FAILED", "UNKNOWN"),
                "qualification result lacks a typed terminal status")
        report["status"] = ("PASS" if owner_ok and terminal.get("status") == "PASS" else
                            "UNKNOWN" if terminal.get("status") == "UNKNOWN" else
                            "FAILED" if owner_cleanup_closed(owner_result) else "UNKNOWN")
        return 0 if report["status"] == "PASS" else 1
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
        # A reader exception leaves the child result or its terminal custody
        # unauthenticated. Supervisor cleanup alone does not settle business effects.
        # Keep the original child/owner records, but never downgrade UNKNOWN here.
        report["status"] = "UNKNOWN"
        return 1
    finally:
        report["outer_elapsed_ns"] = time.monotonic_ns() - started
        write_new(output / "SUMMARY.json", encoded(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child", type=Path)
    parser.add_argument("--invocation-sha256")
    parser.add_argument("--hepta", type=Path)
    parser.add_argument("--runtime-source", type=Path)
    parser.add_argument("--hepta-source", type=Path)
    parser.add_argument("--pair-contract", type=Path)
    parser.add_argument("--pair-contract-sha256")
    parser.add_argument("--parent-report", type=Path)
    parser.add_argument("--parent-report-sha256")
    parser.add_argument("--observer-sha256")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    selected_fields = ("hepta", "runtime_source", "hepta_source", "pair_contract",
                       "pair_contract_sha256", "parent_report", "parent_report_sha256", "observer_sha256", "output")
    if args.child is not None:
        require(args.invocation_sha256 is not None and all(getattr(args, name) is None
            for name in selected_fields), "child invocation must use only its original complete request")
        return child(args.child, args.invocation_sha256)
    require(args.invocation_sha256 is None and all(getattr(args, name) is not None
        for name in selected_fields), "complete installed-pair invocation required")
    return launch(args)


if __name__ == "__main__":
    raise SystemExit(main())
