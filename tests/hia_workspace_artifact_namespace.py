"""Load the fixed workspace observer into an isolated, captured namespace.

The Runtime caller owns parent/source admission and the existing 1800+3 owner.
This module grants no package, test, native, or parent qualification. It cannot
add files to SourceScope: all three paths must already be captured by the exact
new Runtime profile before this loader can run.
"""
from __future__ import annotations

from hashlib import sha1, sha256
import importlib.machinery
import json
import os
from pathlib import Path
import re
import sys
import types

NAMESPACE = "_hia_workspace_native_artifact_observer"
SCOPE_SCHEMA = "hepta.runtime.current-runtime-source-scope.v1"
SELF_PATH = "tests/hia_workspace_artifact_namespace.py"
SOURCES = (
    ("hia_workspace_artifact_transport", "tests/hia_workspace_artifact_transport.py",
     24681, "e954b008907ae3822a130b8a32ba449d1a2f1510"),
    ("hia_workspace_artifact_profile", "tests/hia_workspace_artifact_profile.py",
     28107, "d9b20cd51cfb58e77e9cb4f034d46807c6fb9c94"),
)
REQUIRED_PATHS = (SELF_PATH, *(row[1] for row in SOURCES))
_ENTRY = "run_retained_payload_case"
_MISSING = object()


class NamespaceError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise NamespaceError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def pin(raw):
    require(type(raw) is bytes, "complete source bytes required")
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def scope_stamp(value):
    # Exact order used by the admitted Runtime SourceScope reader.
    return [value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns]


def _runtime_identity(value):
    require(type(value) is dict and set(value) == {"commit", "tree"},
            "explicit complete Runtime identity required")
    for item in value.values():
        require(type(item) is str and re.fullmatch("[0-9a-f]{40}", item) is not None
                and item != "0" * 40, "unresolved Runtime identity")
    return dict(value)


def _tool_namespace():
    package = sys.modules.get("tools", _MISSING)
    if package is _MISSING:
        return package, None, None, None, None, None
    require(type(package) is types.ModuleType, "foreign tools package")
    spec = getattr(package, "__spec__", None)
    search = None if spec is None else spec.submodule_search_locations
    return (package, spec, getattr(package, "__loader__", None),
            None if spec is None else spec.loader, tuple(getattr(package, "__path__", ())),
            None if search is None else tuple(search))


def _namespace_names():
    return {name for name in sys.modules
            if name == NAMESPACE or name.startswith(NAMESPACE + ".")}


def _hepta_admission(scope, root, expected, source, commit, original=None):
    require(type(commit) is str and re.fullmatch("[0-9a-f]{40}", commit) is not None
            and commit != "0" * 40 and commit != expected["commit"],
            "explicit distinct complete Hepta commit required")
    require(isinstance(source, (str, Path)), "explicit Hepta source root required")
    hepta = Path(source)
    require(str(source) == str(hepta) and hepta.is_absolute()
            and hepta.resolve(strict=True) == hepta,
            "Hepta source root is not canonical")
    require(hepta != root and not root.is_relative_to(hepta),
            "Hepta source root must not equal or contain Runtime")
    require(callable(getattr(scope, "admit_hepta", None)),
            "Runtime scope lacks explicit Hepta root admission")
    admitted = scope.admit_hepta(hepta, commit)
    require(type(admitted) is dict
            and admitted.get("schema") == "hepta.runtime.hepta-source-root-boundary.v1"
            and admitted.get("runtime_source") == expected
            and admitted.get("hepta_commit") == commit
            and admitted.get("runtime_tracked_names_excluded") is True,
            "Hepta root admission differs from this exact Runtime")
    roots = admitted.get("roots")
    require(type(roots) is dict and type(roots.get("runtime")) is dict
            and roots["runtime"].get("path") == str(root)
            and type(roots.get("hepta")) is list and len(roots["hepta"]) == 1
            and type(roots["hepta"][0]) is dict
            and roots["hepta"][0].get("path") == str(hepta),
            "Hepta admission names another source root")
    require(original is None or admitted == original,
            "Hepta source root admission changed after namespace capture")
    for entry in sys.path:
        if entry:
            require(type(entry) is str, "non-string interpreter search path")
            path = Path(entry).absolute()
            resolved = path.resolve(strict=False)
            if (path.is_relative_to(root) or resolved.is_relative_to(root)
                    or path.is_relative_to(hepta) or resolved.is_relative_to(hepta)):
                require(entry == str(hepta) and path == hepta and resolved == hepta,
                        "unadmitted Runtime import root or Hepta path alias")
    return hepta, admitted


def _read_sources(scope, captures, expected, hepta_source, hepta_commit,
                  original_binding=None, original_hepta=None):
    require(not isinstance(scope, (dict, list, str, bytes))
            and callable(getattr(scope, "verify", None)), "live Runtime SourceScope required")
    binding = scope.verify()
    require(type(binding) is dict and binding.get("schema") == SCOPE_SCHEMA
            and binding.get("identity") == expected and scope.identity == expected
            and binding.get("physical_scope") == "selected_execution_and_release_inputs_only"
            and binding.get("whole_runtime_physical_inventory") is False,
            "wrong exact Runtime capture")
    require(original_binding is None or binding == original_binding,
            "Runtime scope changed after namespace admission")
    inventory = scope.inventory
    require(type(inventory) is dict and inventory == binding.get("files")
            and set(REQUIRED_PATHS).issubset(inventory),
            "new observer sources were not captured by this Runtime scope")
    root = Path(scope.root)
    require(root.is_absolute() and root.resolve(strict=True) == root,
            "Runtime source root is not canonical")
    require(Path(__file__).absolute() == root / SELF_PATH,
            "namespace loader did not execute from its captured Runtime path")
    hepta, admitted = _hepta_admission(
        scope, root, expected, hepta_source, hepta_commit, original_hepta)
    sources, rows = {}, {}
    for relative in REQUIRED_PATHS:
        row = inventory[relative]
        require(type(row) is dict and set(row) == {
                    "bytes", "sha256", "git_blob", "mode", "physical",
                    "device", "inode", "mtime_ns", "ctime_ns"}
                and type(row["bytes"]) is int and 0 < row["bytes"] <= 1 << 20
                and type(row["mode"]) is int and row["mode"] == 0o644
                and type(row["physical"]) is list and len(row["physical"]) == 9
                and all(type(item) is int for item in row["physical"])
                and all(type(row[name]) is int for name in ("device", "inode", "mtime_ns", "ctime_ns")),
                "captured observer source record differs")
        path = root / relative
        raw = captures.file(path, maximum=1 << 20, mode=0o644, raw=True)
        require(pin(raw) == {name: row[name] for name in ("bytes", "sha256", "git_blob")}
                and scope_stamp(os.stat(path, follow_symlinks=False)) == row["physical"]
                and [row[name] for name in ("device", "inode", "mtime_ns", "ctime_ns")]
                    == [row["physical"][index] for index in (0, 1, 7, 8)],
                "captured source bytes or physical identity differ")
        sources[relative], rows[relative] = raw, row
    for _, relative, size, blob in SOURCES:
        require(len(sources[relative]) == size and rows[relative]["git_blob"] == blob,
                "workspace helper differs from the fixed reviewed source")
    require(scope.verify() == binding, "Runtime source changed while reading namespace closure")
    _hepta_admission(scope, root, expected, hepta, hepta_commit, admitted)
    return binding, root, sources, rows, hepta, admitted


def _remove_owned(owned):
    changed = []
    for name, module in reversed(tuple(owned.items())):
        actual = sys.modules.get(name, _MISSING)
        if actual is module:
            del sys.modules[name]
        elif actual is not _MISSING:
            changed.append(name)
    return changed


class CapturedWorkspaceProfile:
    """One use of the captured observer; never an installed-parent capability."""
    def __init__(self, scope, captures, expected, binding, root, sources, rows,
                 owned, tool_namespace, search_path, hepta, hepta_commit, hepta_binding):
        self._scope, self._captures, self._expected = scope, captures, expected
        self._hepta, self._hepta_commit, self._hepta_binding = hepta, hepta_commit, hepta_binding
        self._scope_binding, self._root = binding, root
        self._sources, self._rows, self._owned = sources, rows, owned
        self._tool_namespace, self._search_path = tool_namespace, search_path
        self._used = False
        self._closed = False
        self._poisoned = False
        self._profile = owned[NAMESPACE + ".hia_workspace_artifact_profile"]
        self._entry = getattr(self._profile, _ENTRY)
        self._entry_code = self._entry.__code__
        transport = owned[NAMESPACE + ".hia_workspace_artifact_transport"]
        self._transport_types = {name: getattr(transport, name) for name in (
            "LiveOwner", "OwnedCalls", "NativeArtifactStore", "NativeResult",
            "NativeRefusal", "UnknownArtifact")}
        self._transport_methods = {
            (name, method): getattr(self._transport_types[name], method).__code__
            for name, methods in (
                ("LiveOwner", ("__init__", "check")),
                ("OwnedCalls", ("_owned", "native", "python")),
                ("NativeArtifactStore", ("_call", "hash", "put", "get")))
            for method in methods
        }

    @property
    def binding(self):
        return {"schema": "hepta.runtime.workspace-artifact-namespace.v1",
                "runtime": dict(self._expected),
                "hepta_source": str(self._hepta),
                "hepta_commit": self._hepta_commit,
                "hepta_root_admission": json.loads(encoded(self._hepta_binding)),
                "scope_binding_sha256": sha256(encoded(self._scope_binding)).hexdigest(),
                "namespace": NAMESPACE,
                "sources": json.loads(encoded(self._rows)),
                "source_namespace_only": True,
                "same_parent_qualification_issued": False,
                "whole_native_delivery_qualified": False}

    def _modules_unchanged(self):
        require(_namespace_names() == set(self._owned), "private observer namespace acquired another module")
        require(all(sys.modules.get(name) is value for name, value in self._owned.items()),
                "captured observer module was replaced")
        package = self._owned[NAMESPACE]
        require(package.__package__ == NAMESPACE and package.__path__ == []
                and package.__spec__.submodule_search_locations == [],
                "private observer package acquired an import search path")
        for stem, relative, _, _ in SOURCES:
            module = self._owned[NAMESPACE + "." + stem]
            require(module.__name__ == NAMESPACE + "." + stem
                    and module.__package__ == NAMESPACE
                    and module.__file__ == str(self._root / relative)
                    and getattr(package, stem, None) is module,
                    "captured observer module identity changed")
        require(getattr(self._profile, _ENTRY) is self._entry
                and self._entry.__code__ is self._entry_code,
                "captured workspace entry was replaced")
        transport = self._owned[NAMESPACE + ".hia_workspace_artifact_transport"]
        require(all(getattr(transport, name) is value for name, value in self._transport_types.items()),
                "captured transport class was replaced")
        require(all(getattr(self._transport_types[name], method).__code__ is code
                    for (name, method), code in self._transport_methods.items()),
                "captured transport implementation was replaced")
        require(_tool_namespace() == self._tool_namespace and tuple(sys.path) == self._search_path,
                "product tools namespace or interpreter search path changed")

    def check_files(self):
        require(not self._closed and not self._poisoned, "observer namespace is closed or poisoned")
        try:
            self._modules_unchanged()
            binding, root, sources, rows, hepta, admitted = _read_sources(
                self._scope, self._captures, self._expected, self._hepta, self._hepta_commit,
                self._scope_binding, self._hepta_binding)
            require(root == self._root and sources == self._sources and rows == self._rows
                    and hepta == self._hepta and admitted == self._hepta_binding,
                    "captured observer inputs changed")
            self._modules_unchanged()
            return self.binding
        except BaseException:
            self._poisoned = True
            raise

    def run(self, **arguments):
        require(not self._used, "this exact additional case was already attempted")
        self._used = True
        self.check_files()
        if "hepta" in arguments:
            require(isinstance(arguments["hepta"], (str, Path))
                    and Path(arguments["hepta"]) == self._hepta
                    and str(arguments["hepta"]) == str(self._hepta),
                    "workspace call selected another Hepta source root")
        try:
            result = self._entry(**arguments)
        except BaseException as error:
            try:
                self.check_files()
            except BaseException as readback_error:
                error.add_note("observer source terminal readback failed: " + type(readback_error).__name__)
            raise
        self.check_files()
        require(type(result) is dict
                and result.get("status") == "CASE_COMPLETED_AWAITING_CALLER_TERMINAL_READBACK"
                and result.get("same_parent_qualification_issued_by_this_helper") is False
                and result.get("whole_native_delivery_qualified") is False,
                "workspace helper cannot award parent qualification")
        return result

    def close(self):
        if self._closed:
            return
        failure = None
        try:
            self.check_files()
        except BaseException as error:
            failure = error
        changed = _remove_owned(self._owned)
        self._closed = True
        if changed:
            self._poisoned = True
            if failure is None:
                failure = NamespaceError("foreign replacement retained during namespace release")
            else:
                failure.add_note("foreign replacement retained during namespace release")
        if failure is not None:
            raise failure

    def __enter__(self):
        self.check_files()
        return self

    def __exit__(self, kind, error, traceback):
        try:
            self.close()
        except BaseException as close_error:
            if error is None:
                raise
            error.add_note("observer namespace release failed: " + type(close_error).__name__)
        return False


def load_workspace_profile(scope, captures, expected_runtime, *,
                           hepta_source=None, hepta_commit=None):
    """Load only the explicitly enrolled three-file Runtime observer closure.

    The old SourceScope cannot satisfy REQUIRED_PATHS and is refused. The future
    Runtime profile must enroll these exact files and their reviewed dynamic
    loader/import exceptions before its parent is qualified. This function
    never mutates SourceScope or the admitted product tools namespace.
    The caller must explicitly supply the same admitted product root and commit.
    Only that exact canonical Hepta sys.path entry may lie inside Runtime.
    """
    expected = _runtime_identity(expected_runtime)
    require(not _namespace_names(), "private observer namespace was already present")
    tools_before, search_before = _tool_namespace(), tuple(sys.path)
    binding, root, sources, rows, hepta, admitted = _read_sources(
        scope, captures, expected, hepta_source, hepta_commit)
    require(_tool_namespace() == tools_before and tuple(sys.path) == search_before,
            "source admission changed the product import namespace")
    owned = {}
    try:
        package = types.ModuleType(NAMESPACE)
        package.__package__ = NAMESPACE
        package.__path__ = []
        package.__spec__ = importlib.machinery.ModuleSpec(NAMESPACE, loader=None, is_package=True)
        package.__spec__.submodule_search_locations = []
        sys.modules[NAMESPACE] = package
        owned[NAMESPACE] = package
        for stem, relative, _, _ in SOURCES:
            name = NAMESPACE + "." + stem
            require(name not in sys.modules, "captured observer module already exists")
            module = types.ModuleType(name)
            module.__file__ = str(root / relative)
            module.__package__ = NAMESPACE
            module.__spec__ = importlib.machinery.ModuleSpec(name, loader=None, origin=module.__file__)
            sys.modules[name] = module
            owned[name] = module
            setattr(package, stem, module)
            exec(compile(sources[relative], module.__file__, "exec", dont_inherit=True), module.__dict__)
        value = CapturedWorkspaceProfile(scope, captures, expected, binding, root, sources, rows,
                                         owned, tools_before, search_before,
                                         hepta, hepta_commit, admitted)
        value.check_files()
        return value
    except BaseException:
        _remove_owned(owned)
        raise
