"""Independently pinned Core/Runtime inputs for the declared Read author package.

The outer owner admits both complete source domains before this entry is run.
This module preserves that binding in isolated children. It grants no native,
installation, public-provider or release authority.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha1, sha256
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
from types import MappingProxyType

PACKAGE_SCHEMA = "hepta.hia.native-read-runtime-package-source.v1"
INDEPENDENT_PACKAGE_SCHEMA = "hepta.hia.native-read-runtime-package-source.v2"
LEGACY_MODULE_PREFIX = "experiments.hia_native_worker_read_declared_v1"
INDEPENDENT_MODULE_PREFIX = "hia_native_worker_read_declared_v1"
AUTHOR_PATH = "hia/authoring/native_read_declared_v1/"
REPOSITORY_PATH = AUTHOR_PATH + "package/"
LOGICAL_PREFIX = "experiments/hia_native_worker_read_declared_v1/"
BOOTSTRAP_FILES = (AUTHOR_PATH + "package_context.py", AUTHOR_PATH + "run_package.py")

PHASE_SCHEMA = "hepta.hia.native-read-package-phase-inputs.v1"
PHASE_SLOT_SCHEMA = "hepta.hia.native-read-phase-input-slot.v1"
PHASE_SLOT_NAMES = tuple(["GENERATED_PROGRAMS.json","CURRENT_INVENTORY_INPUTS.json","READ_SET_INPUTS.json","CAPSULE_SOURCE_PINS.json","WORD_LAUNCHER_INSTALL_FIXTURES.json","WORD_READ_SET_INPUTS.json","WORD_CAPSULE_INPUTS.json","WORD_READ_WORKER_INPUTS.json","WORD_READ_WORKER_ORIGINAL_FIXTURES.json"])
PHASE_INPUTS = {
  "request": [
    "GENERATED_PROGRAMS.json"
  ],
  "business": [
    "GENERATED_PROGRAMS.json"
  ],
  "store": [
    "GENERATED_PROGRAMS.json"
  ],
  "artifact": [
    "GENERATED_PROGRAMS.json"
  ],
  "carrier": [
    "GENERATED_PROGRAMS.json"
  ],
  "collection": [
    "GENERATED_PROGRAMS.json"
  ],
  "launcher": [
    "GENERATED_PROGRAMS.json"
  ],
  "inventory": [
    "GENERATED_PROGRAMS.json",
    "CURRENT_INVENTORY_INPUTS.json"
  ],
  "install": [
    "GENERATED_PROGRAMS.json",
    "CURRENT_INVENTORY_INPUTS.json",
    "READ_SET_INPUTS.json"
  ],
  "capsule": [
    "GENERATED_PROGRAMS.json",
    "CURRENT_INVENTORY_INPUTS.json",
    "READ_SET_INPUTS.json",
    "CAPSULE_SOURCE_PINS.json"
  ],
  "word_launcher": [
    "GENERATED_PROGRAMS.json",
    "CURRENT_INVENTORY_INPUTS.json",
    "READ_SET_INPUTS.json",
    "CAPSULE_SOURCE_PINS.json"
  ],
  "word_install": [
    "GENERATED_PROGRAMS.json",
    "CURRENT_INVENTORY_INPUTS.json",
    "READ_SET_INPUTS.json",
    "CAPSULE_SOURCE_PINS.json",
    "WORD_LAUNCHER_INSTALL_FIXTURES.json",
    "WORD_READ_SET_INPUTS.json"
  ],
  "word_capsule": [
    "GENERATED_PROGRAMS.json",
    "CURRENT_INVENTORY_INPUTS.json",
    "READ_SET_INPUTS.json",
    "CAPSULE_SOURCE_PINS.json",
    "WORD_LAUNCHER_INSTALL_FIXTURES.json",
    "WORD_READ_SET_INPUTS.json",
    "WORD_CAPSULE_INPUTS.json"
  ],
  "ordinary": [
    "GENERATED_PROGRAMS.json",
    "CURRENT_INVENTORY_INPUTS.json",
    "READ_SET_INPUTS.json",
    "CAPSULE_SOURCE_PINS.json",
    "WORD_LAUNCHER_INSTALL_FIXTURES.json",
    "WORD_READ_SET_INPUTS.json",
    "WORD_CAPSULE_INPUTS.json",
    "WORD_READ_WORKER_INPUTS.json",
    "WORD_READ_WORKER_ORIGINAL_FIXTURES.json"
  ]
}
PHASE_GLOBALS = {
  "schema_contract.py": {
    "SOURCE_REPLAY": "GENERATED_PROGRAMS.json"
  },
  "current_inventory.py": {
    "MANIFEST_PIN": "CURRENT_INVENTORY_INPUTS.json"
  },
  "install_current_read_set.py": {
    "MANIFEST_PIN": "READ_SET_INPUTS.json"
  },
  "build_current_capsule.py": {
    "MANIFEST_PIN": "CAPSULE_SOURCE_PINS.json"
  },
  "install_word_read_set.py": {
    "MANIFEST_PIN": "WORD_READ_SET_INPUTS.json"
  },
  "build_word_capsule.py": {
    "MANIFEST_PIN": "WORD_CAPSULE_INPUTS.json",
    "BASELINE_MANIFEST_PIN": "CAPSULE_SOURCE_PINS.json",
    "WORD_FIXTURE_PIN": "WORD_LAUNCHER_INSTALL_FIXTURES.json"
  },
  "qualify_word_read_worker.py": {
    "MANIFEST_PIN": "WORD_READ_WORKER_INPUTS.json"
  },
  "test_word_read_set_source.py": {
    "WORD_FIXTURE_PIN": "WORD_LAUNCHER_INSTALL_FIXTURES.json"
  },
  "test_word_read_worker_source.py": {
    "FIXTURE_PIN": "WORD_READ_WORKER_ORIGINAL_FIXTURES.json"
  }
}

MAX_MANIFEST_BYTES = 16 << 20
MAX_SOURCE_BYTES = 64 << 20
MAX_SOURCE_FILES = 100000
_ACTIVE = None


class SourceBindingError(ValueError):
    """An input differs from its independently admitted source."""


def require(value, message):
    if not value:
        raise SourceBindingError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate source field: " + key)
        result[key] = value
    return result


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def digest(value, length):
    return (type(value) is str and len(value) == length and value != "0" * length
            and all(character in "0123456789abcdef" for character in value))


def parts(name):
    require(type(name) is str and name and not name.startswith("/")
            and "\\" not in name and "\x00" not in name, "relative source path required")
    items = name.split("/")
    require(all(item not in ("", ".", "..") for item in items),
            "source path has an empty or relative component")
    return items


def blob(raw):
    return sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def regular(path, limit=MAX_SOURCE_BYTES):
    """Capture a regular input and reject changes and same-byte replacement."""
    path = Path(path)
    require(path.is_absolute() and path == path.absolute(), "absolute input path required")
    require(path.parent.resolve(strict=True) == path.parent, "source parent is not its original directory")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= limit, "bounded single-link regular input required")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 65536))
            require(chunk, "source truncated during capture")
            chunks.append(chunk)
            remaining -= len(chunk)
        require(not os.read(fd, 1), "source grew during capture")
        observed = _stamp(before)
        require(observed == _stamp(os.fstat(fd))
                == _stamp(os.stat(path, follow_symlinks=False)), "source custody changed")
        return b"".join(chunks), observed
    finally:
        os.close(fd)


def _nonfinite(unused):
    raise SourceBindingError("nonfinite source JSON")


def pinned_json(path, expected, *, canonical_required=False):
    require(digest(expected, 64), "independent source SHA256 is required")
    raw, stamp = regular(path, MAX_MANIFEST_BYTES)
    require(sha256(raw).hexdigest() == expected, "independent source input pin differs")
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=_nonfinite)
    if canonical_required:
        require(canonical(value) == raw, "source mapping is not canonical")
    return value, raw, stamp


def source_rows(value):
    """Decode the two retained full-row encodings under an independent raw pin."""
    if type(value) is list:
        require(all(type(row) is dict
                    and set(row) == {"path", "bytes", "blob", "mode", "sha256"} for row in value),
                "closed complete source row list required")
        names = [row["path"] for row in value]
        require(all(type(name) is str for name in names) and names == sorted(set(names)),
                "complete source rows are not sorted and unique")
        value = {row["path"]: {key: row[key] for key in ("bytes", "blob", "mode", "sha256")}
                 for row in value}
    require(type(value) is dict and 0 < len(value) <= MAX_SOURCE_FILES
            and list(value) == sorted(value), "complete sorted source map required")
    result = {}
    for name, row in value.items():
        parts(name)
        require(type(row) is dict and set(row) == {"bytes", "blob", "mode", "sha256"}
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_SOURCE_BYTES
                and row["mode"] in ("100644", "100755")
                and digest(row["blob"], 40) and digest(row["sha256"], 64),
                "invalid complete source row: " + name)
        result[name] = dict(row)
    return result


def git_tree(rows):
    nodes = {}
    for name, row in rows.items():
        path = parts(name)
        node = nodes
        for item in path[:-1]:
            require(item not in node or type(node[item]) is dict, "source directory collision")
            node = node.setdefault(item, {})
        require(path[-1] not in node, "source path collision")
        node[path[-1]] = (row["mode"], row["blob"])

    def emit(node):
        chunks = []
        for name, value in sorted(node.items(), key=lambda pair:
                                  (pair[0] + ("/" if type(pair[1]) is dict else "")).encode()):
            mode, object_id = ("40000", emit(value)) if type(value) is dict else value
            chunks.append(mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(object_id))
        raw = b"".join(chunks)
        return sha1(b"tree " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

    return emit(nodes)

MEMBER_NAMES = (
    "CAPSULE_SOURCE_PINS.json",
    "CARRIER_SOURCE_PINS.json",
    "CURRENT_CORE_PINS.json",
    "CURRENT_INVENTORY_INPUTS.json",
    "CURRENT_REQUEST_SOURCE_PINS.json",
    "GENERATED_PROGRAMS.json",
    "LAUNCHER_SOURCE_PINS.json",
    "README.md",
    "READ_SET_INPUTS.json",
    "RETAINED_SOURCE_PINS.json",
    "WORD_CAPSULE_INPUTS.json",
    "WORD_LAUNCHER_INSTALL_FIXTURES.json",
    "WORD_READ_SET_INPUTS.json",
    "WORD_READ_WORKER_INPUTS.json",
    "WORD_READ_WORKER_ORIGINAL_FIXTURES.json",
    "__init__.py",
    "artifact_host_build.py",
    "build_artifact.py",
    "build_business.py",
    "build_carrier.py",
    "build_current_capsule.py",
    "build_current_collection.py",
    "build_current_launcher.py",
    "build_request.py",
    "build_store.py",
    "build_word_capsule.py",
    "build_word_launcher.py",
    "current_business_author.py",
    "current_inventory.py",
    "current_profile.py",
    "current_request_author.py",
    "derive_launcher_word_io.py",
    "install_current_read_set.py",
    "install_word_read_set.py",
    "qualify_word_read_worker.py",
    "refresh_sources.py",
    "request_controls.py",
    "request_imports.py",
    "schema_contract.py",
    "schema_modules.py",
    "test_artifact_source.py",
    "test_business_source.py",
    "test_carrier_source.py",
    "test_current_capsule_source.py",
    "test_current_collection_source.py",
    "test_current_inventory_source.py",
    "test_current_launcher_source.py",
    "test_current_read_set_source.py",
    "test_launcher_word_io_source.py",
    "test_request_build_source.py",
    "test_request_evidence_source.py",
    "test_request_import_source.py",
    "test_schema_source.py",
    "test_source.py",
    "test_store_source.py",
    "test_word_capsule_source.py",
    "test_word_read_set_source.py",
    "test_word_read_worker_source.py"
)



def _validate_mapping_v1(value, runtime_rows, runtime_rows_raw, expected_runtime):
    require(type(expected_runtime) is dict and set(expected_runtime) == {"commit", "tree"}
            and all(digest(expected_runtime[key], 40) for key in ("commit", "tree")),
            "independent actual Runtime commit/tree required")
    require(type(value) is dict and set(value) == {
        "schema", "repository_path", "logical_root", "logical_prefix", "runtime", "files"},
        "closed package source mapping required")
    require(value["schema"] == PACKAGE_SCHEMA
            and value["repository_path"] == REPOSITORY_PATH
            and value["logical_root"] == "." and value["logical_prefix"] == LOGICAL_PREFIX,
            "fixed Runtime package mapping differs")
    runtime = value["runtime"]
    require(type(runtime) is dict and set(runtime) == {
        "commit", "tree", "source_files", "source_bytes", "source_rows"},
        "closed Runtime source identity required")
    require({key: runtime[key] for key in ("commit", "tree")} == expected_runtime
            and type(runtime["source_files"]) is int and runtime["source_files"] == len(runtime_rows)
            and type(runtime["source_bytes"]) is int
            and runtime["source_bytes"] == sum(row["bytes"] for row in runtime_rows.values())
            and runtime["source_rows"] == pin(runtime_rows_raw)
            and git_tree(runtime_rows) == expected_runtime["tree"],
            "mapping differs from independent complete Runtime source")
    mapped = value["files"]
    expected_names = [LOGICAL_PREFIX + name for name in MEMBER_NAMES]
    require(type(mapped) is dict and list(mapped) == expected_names,
            "exact 58 package source members required")
    for name, row in mapped.items():
        require(type(row) is dict and set(row) == {
            "repository_path", "bytes", "blob", "mode", "sha256"},
            "closed package member row required")
        target = REPOSITORY_PATH + name
        require(row["repository_path"] == target and target in runtime_rows
                and {key: row[key] for key in ("bytes", "blob", "mode", "sha256")}
                    == runtime_rows[target],
                "package member differs from its complete Runtime source row: " + name)
    actual_members = {name for name in runtime_rows if name.startswith(REPOSITORY_PATH)}
    require(actual_members == {REPOSITORY_PATH + name for name in expected_names},
            "Runtime package contains missing or additional source members")
    require(all(name in runtime_rows for name in BOOTSTRAP_FILES),
            "fixed Runtime source bootstrap is absent")
    return {name: dict(row) for name, row in mapped.items()}


def independent_module_projection(mapped):
    """The complete fixed logical-path to execution-name projection."""
    return {name: (INDEPENDENT_MODULE_PREFIX if name == LOGICAL_PREFIX + "__init__.py"
                   else INDEPENDENT_MODULE_PREFIX + "." + name[len(LOGICAL_PREFIX):-3])
            for name in mapped if name.endswith(".py")}


def validate_mapping(value, runtime_rows, runtime_rows_raw, expected_runtime):
    if type(value) is dict and value.get("schema") == PACKAGE_SCHEMA:
        return _validate_mapping_v1(value, runtime_rows, runtime_rows_raw, expected_runtime)
    require(type(expected_runtime) is dict and set(expected_runtime) == {"commit", "tree"}
            and all(digest(expected_runtime[key], 40) for key in ("commit", "tree")),
            "independent actual Runtime commit/tree required")
    require(type(value) is dict and set(value) == {
        "schema", "repository_path", "logical_root", "logical_prefix",
        "module_prefix", "module_projection", "runtime", "files"},
        "closed independent package source mapping required")
    require(value["schema"] == INDEPENDENT_PACKAGE_SCHEMA
            and value["repository_path"] == REPOSITORY_PATH
            and value["logical_root"] == "." and value["logical_prefix"] == LOGICAL_PREFIX
            and value["module_prefix"] == INDEPENDENT_MODULE_PREFIX,
            "fixed independent Runtime package mapping differs")
    runtime = value["runtime"]
    require(type(runtime) is dict and set(runtime) == {
        "commit", "tree", "source_files", "source_bytes", "source_rows"},
        "closed Runtime source identity required")
    require({key: runtime[key] for key in ("commit", "tree")} == expected_runtime
            and type(runtime["source_files"]) is int and runtime["source_files"] == len(runtime_rows)
            and type(runtime["source_bytes"]) is int
            and runtime["source_bytes"] == sum(row["bytes"] for row in runtime_rows.values())
            and runtime["source_rows"] == pin(runtime_rows_raw)
            and git_tree(runtime_rows) == expected_runtime["tree"],
            "mapping differs from independent complete Runtime source")
    mapped = value["files"]
    expected_names = [LOGICAL_PREFIX + name for name in MEMBER_NAMES]
    require(type(mapped) is dict and list(mapped) == expected_names,
            "exact 58 package source members required")
    for name, row in mapped.items():
        require(type(row) is dict and set(row) == {
            "repository_path", "bytes", "blob", "mode", "sha256"},
            "closed package member row required")
        target = REPOSITORY_PATH + name
        require(row["repository_path"] == target and target in runtime_rows
                and {key: row[key] for key in ("bytes", "blob", "mode", "sha256")}
                    == runtime_rows[target],
                "package member differs from its complete Runtime source row: " + name)
    actual_members = {name for name in runtime_rows if name.startswith(REPOSITORY_PATH)}
    require(actual_members == {REPOSITORY_PATH + name for name in expected_names},
            "Runtime package contains missing or additional source members")
    require(all(name in runtime_rows for name in BOOTSTRAP_FILES),
            "fixed Runtime source bootstrap is absent")
    require(type(value["module_projection"]) is dict
            and value["module_projection"] == independent_module_projection(mapped),
            "complete independent execution module projection differs")
    return {name: dict(row) for name, row in mapped.items()}


def tree_names(root, *, ignore_git):
    root = Path(root)
    found = []
    pending = [(root, "")]
    while pending:
        parent, prefix = pending.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                name = prefix + entry.name
                info = entry.stat(follow_symlinks=False)
                if not prefix and entry.name == ".git" and ignore_git:
                    require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                            "foreign Git metadata link")
                    continue
                require(not stat.S_ISLNK(info.st_mode), "source symlink: " + name)
                require(entry.name != "__pycache__" and not entry.name.endswith((".pyc", ".pyo")),
                        "project bytecode is not an admitted source")
                if stat.S_ISDIR(info.st_mode):
                    pending.append((Path(entry.path), name + "/"))
                else:
                    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                            "source member is not a single-link regular file: " + name)
                    found.append(name)
    return sorted(found)


def source_file(path, row):
    raw, custody = regular(path)
    require(pin(raw) == {key: row[key] for key in ("bytes", "sha256")}
            and blob(raw) == row["blob"]
            and bool(custody[2] & 0o111) == (row["mode"] == "100755"),
            "actual source bytes/blob/mode differ: " + str(path))
    return raw, custody


def capture_complete_source(root, rows):
    """Outer qualification fence, never inserted into the native 3s window."""
    require(tree_names(root, ignore_git=True) == list(rows), "complete source membership differs")
    result = {}
    for name, row in rows.items():
        raw, custody = source_file(Path(root) / name, row)
        result[name] = {**row, "custody": list(custody)}
    require(tree_names(root, ignore_git=True) == list(rows), "source membership changed during capture")
    return result


@dataclass(frozen=True)
class Inputs:
    core_root: Path
    runtime_root: Path
    core_source_rows: Path
    core_source_rows_sha256: str
    expected_core_commit: str
    expected_core_tree: str
    runtime_source_rows: Path
    runtime_source_rows_sha256: str
    expected_runtime_commit: str
    expected_runtime_tree: str
    package_map: Path
    package_map_sha256: str
    phase_inputs: Path | None = None
    phase_inputs_sha256: str | None = None

    def argv(self):
        result = []
        for name in self.__dataclass_fields__:
            if getattr(self, name) is not None:
                result.extend(("--" + name.replace("_", "-"), str(getattr(self, name))))
        return result



class PackageContext:
    def __init__(self, inputs):
        require(type(inputs) is Inputs, "closed package input fields required")
        require(sys.flags.isolated and sys.dont_write_bytecode, "isolated no-bytecode package entry required")
        require(not os.environ.get("PYTHONPYCACHEPREFIX"), "ambient bytecode prefix is not admitted")
        self.inputs = inputs
        self.core_root = self._root(inputs.core_root)
        self.runtime_root = self._root(inputs.runtime_root)
        require(not self.core_root.is_relative_to(self.runtime_root)
                and not self.runtime_root.is_relative_to(self.core_root),
                "official Core and Runtime roots must be physically separate")
        self.package_root = self.runtime_root / REPOSITORY_PATH
        self.package_directory = self.package_root / LOGICAL_PREFIX
        require(self._root(self.package_root) == self.package_root
                and self._root(self.package_directory) == self.package_directory,
                "original package directory required")
        self.core = {"commit": inputs.expected_core_commit, "tree": inputs.expected_core_tree}
        self.runtime = {"commit": inputs.expected_runtime_commit, "tree": inputs.expected_runtime_tree}
        require(all(digest(value, 40) for value in (*self.core.values(), *self.runtime.values())),
                "actual independent Core and Runtime Git identities required")
        self._inputs = {}
        core_value, core_raw = self._json(inputs.core_source_rows, inputs.core_source_rows_sha256)
        runtime_value, runtime_raw = self._json(inputs.runtime_source_rows, inputs.runtime_source_rows_sha256)
        mapping, mapping_raw = self._json(inputs.package_map, inputs.package_map_sha256, canonical_required=True)
        require(len(mapping_raw) <= 1 << 20, "package mapping exceeds its closed bound")
        core_rows = source_rows(core_value)
        runtime_rows = source_rows(runtime_value)
        require(git_tree(core_rows) == self.core["tree"], "complete Core source tree differs")
        mapped = validate_mapping(mapping, runtime_rows, runtime_raw, self.runtime)
        independent = mapping["schema"] == INDEPENDENT_PACKAGE_SCHEMA
        self._module_binding = MappingProxyType({
            "schema": mapping["schema"],
            "prefix": INDEPENDENT_MODULE_PREFIX if independent else LEGACY_MODULE_PREFIX})
        projected = (dict(mapping["module_projection"]) if independent else
            {name: name.removesuffix("/__init__.py").removesuffix(".py").replace("/", ".")
             for name in mapped if name.endswith(".py")})
        self.module_projection = MappingProxyType(projected)
        self._module_sources = MappingProxyType({module: name for name, module in projected.items()})
        require(len(self._module_sources) == len(projected), "execution module aliases are forbidden")
        if independent:
            require(INDEPENDENT_MODULE_PREFIX + ".py" not in core_rows
                    and not any(name == INDEPENDENT_MODULE_PREFIX or name.startswith(INDEPENDENT_MODULE_PREFIX + "/")
                                for name in core_rows),
                    "independent Runtime namespace is shadowed by Core")
        require("experiments/__init__.py" not in core_rows
                and LOGICAL_PREFIX.rstrip("/") not in core_rows
                and not any(name.startswith(LOGICAL_PREFIX) for name in core_rows),
                "declared author package cannot be counted as official Core")
        self.core_rows = MappingProxyType({name: MappingProxyType(row) for name, row in core_rows.items()})
        self.runtime_rows = MappingProxyType({name: MappingProxyType(row) for name, row in runtime_rows.items()})
        self.package_rows = MappingProxyType({name: MappingProxyType(row) for name, row in mapped.items()})
        self._source_custody = {}
        require(tree_names(self.core_root, ignore_git=True) == list(core_rows),
                "official Core contains extra or missing source members")
        require(tree_names(self.package_root, ignore_git=False) == list(mapped),
                "physical Runtime package membership differs")
        for row in mapped.values():
            self._capture(self.runtime_root / row["repository_path"], row)
        for name in BOOTSTRAP_FILES:
            self._capture(self.runtime_root / name, runtime_rows[name])
        self._root_identity = {str(root): _stamp(root.stat())[:6]
                               for root in (self.core_root, self.runtime_root, self.package_root, self.package_directory)}
        self.reference = {
            "schema": "hepta.hia.native-read-author-source-binding.v1",
            "core": dict(self.core), "runtime": dict(self.runtime),
            "core_source_files": len(core_rows), "runtime_source_files": len(runtime_rows),
            "core_source_rows": pin(core_raw), "runtime_source_rows": pin(runtime_raw),
            "package_map": pin(mapping_raw), "package_members": len(mapped),
            "native_authority": False, "release_authority": False,
        }

        self.bind_phase()

    @property
    def package_schema(self):
        return self._module_binding["schema"]

    @property
    def module_prefix(self):
        return self._module_binding["prefix"]

    def module_name(self, logical):
        require(type(logical) is str and logical in self.module_projection,
                "closed mapped Python source required")
        return self.module_projection[logical]

    def module_source(self, module):
        require(type(module) is str and module in self._module_sources,
                "closed mapped module selection required")
        return self._module_sources[module]

    def import_roots(self):
        roots = [str(self.core_root)]
        if self.package_schema == PACKAGE_SCHEMA:
            roots.append(str(self.package_root))
        return roots

    def bind_phase(self):
        self.phase = None
        self._phase_rows = {}
        self._phase_custody = {}
        path, expected = self.inputs.phase_inputs, self.inputs.phase_inputs_sha256
        require((path is None) == (expected is None), "both independent phase input fields are required")
        if path is None:
            return
        self.output_path(path)
        value, raw = self._json(path, expected, canonical_required=True)
        require(type(value) is dict and set(value) == {"schema", "phase", "core", "runtime", "package_map", "files"}
                and value["schema"] == PHASE_SCHEMA and type(value["phase"]) is str
                and value["phase"] in PHASE_INPUTS, "closed known phase input manifest required")
        require(value["core"] == self.core and value["runtime"] == self.runtime
                and value["package_map"] == self.reference["package_map"],
                "phase inputs differ from independently captured source authorities")
        require(len(raw) <= 65536, "bounded phase input manifest required")
        needed = PHASE_INPUTS[value["phase"]]
        require(type(value["files"]) is dict and set(value["files"]) == set(needed),
                "phase has missing or additional predecessor data")
        identities, paths = set(), set()
        for name in needed:
            declaration_raw = self.capture_source(LOGICAL_PREFIX + name)
            require(declaration_raw == canonical(phase_slot_declaration(name)),
                    "immutable phase-input declaration differs")
            row = value["files"][name]
            require(type(row) is dict and set(row) == {"path", "bytes", "sha256", "blob", "mode"}
                    and type(row["path"]) is str and type(row["bytes"]) is int
                    and 0 < row["bytes"] <= MAX_SOURCE_BYTES and row["mode"] == "100644"
                    and digest(row["sha256"], 64) and digest(row["blob"], 40),
                    "closed bounded predecessor data row required")
            target = self.output_path(Path(row["path"]))
            require(target.resolve(strict=True) == target and target not in paths
                    and target not in self._inputs, "phase input path aliases another captured input")
            data, custody = source_file(target, row)
            require(custody[:2] not in identities, "phase inputs alias the same file")
            # Preserve each original consumer's own canonical format and schema
            # validation. Here only reject ambiguous JSON before it is consumed.
            require(type(json.loads(data, object_pairs_hook=unique, parse_constant=_nonfinite)) is dict,
                    "predecessor data must be an unambiguous JSON object")
            identities.add(custody[:2]); paths.add(target)
            self._phase_rows[name] = dict(row)
            self._phase_custody[target] = (dict(row), custody)
        self.phase = value["phase"]
        self.reference["phase_inputs"] = {"phase": self.phase, **pin(raw)}

    def phase_path(self, name):
        require(type(name) is str and name in PHASE_SLOT_NAMES,
                "unknown external predecessor data name")
        require(name in self._phase_rows, "original predecessor data has not been independently bound")
        return Path(self._phase_rows[name]["path"])

    def phase_pin(self, name):
        self.phase_path(name)
        return {key: self._phase_rows[name][key] for key in ("bytes", "sha256")}

    def bound_value(self, module, field):
        require(type(module) is str and type(field) is str
                and module in PHASE_GLOBALS and field in PHASE_GLOBALS[module],
                "unknown phase-bound metadata field")
        name = PHASE_GLOBALS[module][field]
        self.phase_path(name)
        if (module, field) == ("schema_contract.py", "SOURCE_REPLAY"):
            row = self._phase_rows[name]
            return {**self.runtime, "path": LOGICAL_PREFIX + name,
                    "pin": {"bytes": row["bytes"], "git_blob": row["blob"], "mode": row["mode"]}}
        return self.phase_pin(name)

    def input_path(self, relative):
        name = str(relative)
        parts(name)
        if name.startswith(LOGICAL_PREFIX):
            leaf = name.removeprefix(LOGICAL_PREFIX)
            if leaf in PHASE_SLOT_NAMES:
                return self.phase_path(leaf)
        return self.source_path(name)

    def capture_input(self, relative, expected):
        name = str(relative)
        if name.startswith(LOGICAL_PREFIX) and name.removeprefix(LOGICAL_PREFIX) in PHASE_SLOT_NAMES:
            leaf = name.removeprefix(LOGICAL_PREFIX)
            target = self.phase_path(leaf)
            row = self._phase_rows[leaf]
            require(type(expected) is dict and expected ==
                    {"bytes": row["bytes"], "git_blob": row["blob"], "mode": row["mode"]},
                    "predecessor file pin differs from independent phase input")
            raw, custody = source_file(target, row)
            require(self._phase_custody[target] == (row, custody),
                    "predecessor custody changed after admission")
            return raw
        return self.capture_source(name, expected)

    @staticmethod
    def _root(value):
        root = Path(value)
        require(root.is_absolute() and root.resolve(strict=True) == root
                and root.is_dir(), "absolute original source root required")
        return root

    def _json(self, path, expected, *, canonical_required=False):
        value, raw, custody = pinned_json(path, expected, canonical_required=canonical_required)
        self._inputs[Path(path)] = (pin(raw), custody)
        return value, raw

    def _capture(self, path, row):
        raw, custody = source_file(path, row)
        previous = self._source_custody.get(Path(path))
        require(previous is None or previous == (dict(row), custody), "source custody changed since admission")
        self._source_custody[Path(path)] = (dict(row), custody)
        return raw

    def source_path(self, relative):
        require(type(relative) is str or isinstance(relative, PurePosixPath), "relative logical source name required")
        name = str(relative)
        parts(name)
        if name.startswith(LOGICAL_PREFIX):
            require(name in self.package_rows, "unmapped declared package member")
            return self.runtime_root / self.package_rows[name]["repository_path"]
        require(name in self.core_rows or any(key.startswith(name + "/") for key in self.core_rows),
                "source path is outside complete Core and exact package")
        return self.core_root / name

    def source_name(self, absolute):
        path = Path(absolute)
        require(path.is_absolute() and path.resolve(strict=True) == path, "foreign or aliased source origin")
        if path.is_relative_to(self.package_root):
            name = path.relative_to(self.package_root).as_posix()
            require(name in self.package_rows
                    and path == self.runtime_root / self.package_rows[name]["repository_path"],
                    "foreign package source origin")
            return name
        require(path.is_relative_to(self.core_root), "source origin is outside admitted repositories")
        name = path.relative_to(self.core_root).as_posix()
        require(name in self.core_rows, "source origin is outside complete official Core")
        return name

    def relative_source_path(self, absolute):
        return PurePosixPath(self.source_name(absolute))

    def contains_source(self, absolute):
        try:
            self.source_name(absolute)
        except (SourceBindingError, OSError):
            return False
        return True

    def capture_source(self, relative, expected=None):
        name = str(relative)
        path = self.source_path(name)
        row = self.package_rows[name] if name in self.package_rows else self.core_rows[name]
        raw = self._capture(path, row)
        if expected is not None:
            require(type(expected) is dict and set(expected) == {"bytes", "git_blob", "mode"}
                    and expected == {"bytes": row["bytes"], "git_blob": row["blob"], "mode": row["mode"]},
                    "original source pin differs from complete admitted source")
        return raw



    def output_path(self, path):
        result = Path(path)
        require(result.is_absolute() and result.resolve(strict=False) == result
                and result.parent.resolve(strict=True) == result.parent,
                "absolute original output parent required")
        require(not result.is_relative_to(self.core_root)
                and not self.core_root.is_relative_to(result)
                and not result.is_relative_to(self.runtime_root)
                and not self.runtime_root.is_relative_to(result),
                "output overlaps an immutable source tree")
        for captured in (*self._inputs, *getattr(self, "_phase_custody", {})):
            require(result != captured and not captured.is_relative_to(result),
                    "output overlaps an admitted input")
        return result

    def python_argv(self, module_or_path, arguments=()):
        if isinstance(module_or_path, (Path, PurePosixPath)) or "/" in str(module_or_path):
            name = self.source_name(Path(module_or_path))
            require(name.startswith(LOGICAL_PREFIX) and name.endswith(".py"),
                    "child entry must be an exact package Python member")
            module = self.module_name(name)
        else:
            module = str(module_or_path)
            name = self.module_source(module)
        require(name in self.package_rows and name.endswith(".py")
                and not name.endswith("/__init__.py"), "closed package child module required")
        require(all(type(arg) is str for arg in arguments), "child arguments must be original strings")
        return [sys.executable, "-I", "-B", str(self.runtime_root / BOOTSTRAP_FILES[1]),
                *self.inputs.argv(), "--module", module, "--", *arguments]


    def forward_python(self, original_argv):
        """Retain the original module arguments under the same source binding."""
        require(type(original_argv) is list and all(type(value) is str for value in original_argv)
                and original_argv and original_argv[0] == sys.executable,
                "the original interpreter and string argv are required")
        require(len(original_argv) >= 4, "incomplete original Python entry")
        if original_argv[1:3] == ["-I", "-B"]:
            require(original_argv[3] not in ("-c", "-m")
                    and Path(original_argv[3]).is_absolute(),
                    "original child is not an exact package script")
            target = Path(original_argv[3])
        elif original_argv[1:3] == ["-B", "-m"]:
            target = original_argv[3]
        else:
            raise SourceBindingError("unreviewed original Python entry flags")
        return self.python_argv(target, original_argv[4:])

    def test_python_argv(self, original_argv):
        """Bootstrap an unchanged, captured source-control snippet.

        Production authors use forward_python's mapped-module entry. This
        helper is only used by the retained test modules' existing -c controls;
        it adds the same independent source context without changing their
        body, arguments, deadlines, subprocess options, or native claims.
        """
        require(type(original_argv) is list and len(original_argv) >= 5
                and all(type(value) is str for value in original_argv)
                and original_argv[:4] == [sys.executable, "-I", "-B", "-c"],
                "exact retained isolated source-control argv required")
        body = original_argv[4]
        require(0 < len(body.encode()) <= 1 << 20, "bounded original source-control body required")
        inputs = {name: None if getattr(self.inputs, name) is None else str(getattr(self.inputs, name))
                  for name in self.inputs.__dataclass_fields__}
        context_path = self.runtime_root / BOOTSTRAP_FILES[0]
        context_pin = {key: self.runtime_rows[BOOTSTRAP_FILES[0]][key] for key in ("bytes", "sha256")}
        prefix = """from pathlib import Path
import hashlib,importlib.util,os,stat,sys
_source_context_path=Path(__CONTEXT_PATH__)
_source_context_pin=__CONTEXT_PIN__
_fd=os.open(_source_context_path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
try:
    _before=os.fstat(_fd)
    if not stat.S_ISREG(_before.st_mode) or _before.st_nlink!=1:
        raise ValueError('original regular context source required')
    if _before.st_size!=_source_context_pin['bytes']:
        raise ValueError('original context source extent differs')
    _raw=b''
    while len(_raw)<_before.st_size:
        _chunk=os.read(_fd,_before.st_size-len(_raw))
        if not _chunk:raise ValueError('context source truncated')
        _raw+=_chunk
    _stamp=lambda item:(item.st_dev,item.st_ino,item.st_mode,item.st_uid,item.st_gid,item.st_nlink,item.st_size,item.st_mtime_ns,item.st_ctime_ns)
    if os.read(_fd,1) or _stamp(_before)!=_stamp(os.fstat(_fd)) or _stamp(_before)!=_stamp(os.lstat(_source_context_path)):
        raise ValueError('original context source custody differs')
    if hashlib.sha256(_raw).hexdigest()!=_source_context_pin['sha256']:
        raise ValueError('independent original context source pin differs')
finally:
    os.close(_fd)
_name='hia_native_read_package_context'
_spec=importlib.util.spec_from_file_location(_name,_source_context_path)
_source_module=importlib.util.module_from_spec(_spec)
sys.modules[_name]=_source_module
exec(compile(_raw,str(_source_context_path),'exec',dont_inherit=True),_source_module.__dict__)
_values=__INPUTS__
_paths={'core_root','runtime_root','core_source_rows','runtime_source_rows','package_map','phase_inputs'}
_source_context=_source_module.PackageContext(_source_module.Inputs(**{key:Path(value) if key in _paths and value is not None else value for key,value in _values.items()}))
_source_module.activate(_source_context)
if _stamp(_before)!=_stamp(os.lstat(_source_context_path)):
    raise ValueError('original context source changed after compilation')
_source_finder=_source_module.CapturedPackageFinder(_source_context)
sys.meta_path.insert(0,_source_finder)
# Legacy controls retain their original two roots. The explicit v2 namespace
# uses only Core in sys.path and the captured finder for its Runtime modules.
if _source_context.package_schema == _source_module.PACKAGE_SCHEMA:
    sys.path.insert(0,str(_source_context.package_root))
else:
    sys.path.insert(0,str(_source_context.core_root))
_source_primary=None
try:
    exec(compile(__BODY__,'<retained-isolated-source-control>','exec',dont_inherit=True),globals())
except BaseException as _error:
    _source_primary=_error
_source_errors=[]
for _label,_action in (('loaded-source',_source_context.admit_loaded_package_sources),('source-recheck',_source_context.recheck)):
    try:_action()
    except BaseException as _error:_source_errors.append((_label,_error))
if not sys.meta_path or sys.meta_path[0] is not _source_finder:
    _source_errors.append(('source-finder',ValueError('captured source finder changed')))
if _source_errors:
    if _source_primary is None or isinstance(_source_primary,SystemExit) and _source_primary.code in (None,0):
        _source_primary=_source_errors[0][1]
    _source_primary.add_note('; '.join(_label+': '+repr(_error) for _label,_error in _source_errors))
if _source_primary is not None:raise _source_primary
"""
        for token, value in (("__CONTEXT_PATH__", str(context_path)), ("__CONTEXT_PIN__", context_pin),
                             ("__INPUTS__", inputs), ("__BODY__", body)):
            require(prefix.count(token) == 1, "closed source-control bootstrap token differs")
            prefix = prefix.replace(token, repr(value))
        return [*original_argv[:4], prefix, *original_argv[5:]]

    def recheck(self):
        require(not os.environ.get("PYTHONPYCACHEPREFIX"), "project bytecode prefix is not admitted")
        for path, (expected, custody) in self._inputs.items():
            raw, now = regular(path, MAX_MANIFEST_BYTES)
            require(pin(raw) == expected and now == custody, "independent input changed after capture")
        require(tree_names(self.core_root, ignore_git=True) == list(self.core_rows),
                "official Core source membership changed")
        require(tree_names(self.package_root, ignore_git=False) == list(self.package_rows),
                "Runtime package source membership changed")
        for path, (row, custody) in tuple(self._source_custody.items()):
            raw, now = source_file(path, row)
            require(now == custody, "source custody changed after capture")
        for path, (row, custody) in self._phase_custody.items():
            raw, now = source_file(path, row)
            require(now == custody, "predecessor input custody changed after capture")
        for path, expected in self._root_identity.items():
            require(_stamp(Path(path).stat())[:6] == expected, "source root identity changed")

    def admit_loaded_package_sources(self):
        """Preserve package origin; original Core/captured-author guards remain.

        Original source authors deliberately load private CapturedAuthors
        materializations. Their existing exact-source guards remain the Core
        authority; this new boundary validates the additional Runtime package.
        """
        observed = {}
        prefix = self.module_prefix
        unselected = (LEGACY_MODULE_PREFIX if self.package_schema == INDEPENDENT_PACKAGE_SCHEMA
                      else INDEPENDENT_MODULE_PREFIX)
        for name, module in tuple(sys.modules.items()):
            require(name != unselected and not name.startswith(unselected + "."),
                    "unselected execution namespace is loaded")
            filename = getattr(module, "__file__", None)
            if name == "experiments" and filename is None:
                expected = [str(self.core_root / "experiments")]
                if self.package_schema == PACKAGE_SCHEMA:
                    expected.append(str(self.package_root / "experiments"))
                origins = list(getattr(module, "__path__", ()))
                # Original Core generators may prepend the exact same root again.
                # Keep both admitted origins and their order; no new path or alias.
                require(all(type(origin) is str for origin in origins)
                        and list(dict.fromkeys(origins)) == expected,
                        "package parent namespace origin differs")
                continue
            relevant = name == prefix or name.startswith(prefix + ".")
            if filename is None:
                require(not relevant, "package module lacks its real source origin")
                continue
            path = Path(filename)
            if path.is_absolute() and path.is_relative_to(self.package_root):
                relative = self.source_name(path)
                expected = (self.module_name(relative) if self.package_schema == INDEPENDENT_PACKAGE_SCHEMA
                            else relative.removesuffix("/__init__.py").removesuffix(".py").replace("/", "."))
                require(name == expected or name == "__main__", "package module alias differs")
                observed[relative] = pin(self.capture_source(relative))
            elif relevant:
                raise SourceBindingError("package source is outside admitted repositories")
            elif path.is_absolute() and path.is_relative_to(self.runtime_root):
                relative = path.relative_to(self.runtime_root).as_posix()
                require((relative == BOOTSTRAP_FILES[0] and name == "hia_native_read_package_context")
                        or (relative == BOOTSTRAP_FILES[1] and name == "__main__"),
                        "unmapped Runtime bootstrap module origin")
                observed["runtime:" + relative] = pin(self._capture(path, self.runtime_rows[relative]))
        own = sys.modules.get("hia_native_read_package_context")
        require(own is sys.modules.get(__name__)
                and getattr(own, "__file__", None) == str(self.runtime_root / BOOTSTRAP_FILES[0]),
                "package context came from a foreign Runtime source")
        return observed


def activate(context):
    global _ACTIVE
    require(type(context) is PackageContext and _ACTIVE is None, "package context already selected")
    _ACTIVE = context


def current():
    require(type(_ACTIVE) is PackageContext, "explicit independently admitted package context required")
    return _ACTIVE


def source_path(relative):
    return current().source_path(relative)



def official_core(root):
    context = current()
    selected = Path(root)
    require(selected.is_absolute() and selected == context.core_root
            and selected.resolve(strict=True) == selected,
            "the independently captured official Core root is required")
    return selected


def mapped_source(root, *components):
    official_core(root)
    require(components and all(type(value) is str or isinstance(value, PurePosixPath)
                               for value in components), "explicit relative source components required")
    name = "/".join(str(value) for value in components)
    parts(name)
    return current().source_path(name)


def mapped_name(path, root):
    official_core(root)
    return current().source_name(path)


def contains_mapped_source(path, root):
    official_core(root)
    return current().contains_source(path)


def overlaps_sources(path, root):
    official_core(root)
    path = Path(path)
    return any(path.is_relative_to(source) or source.is_relative_to(path)
               for source in (current().core_root, current().runtime_root))


def capture_mapped_source(root, name, expected):
    official_core(root)
    return current().capture_source(name, expected)



def phase_slot_declaration(name):
    require(name in PHASE_SLOT_NAMES, "unknown immutable phase declaration")
    return {"schema": PHASE_SLOT_SCHEMA, "name": name,
            "repository_path": REPOSITORY_PATH + LOGICAL_PREFIX + name,
            "data_is_external": True, "independent_phase_pin_required": True,
            "native_authority": False, "release_authority": False}


def mapped_input(root, *components):
    official_core(root)
    require(components and all(type(value) is str or isinstance(value, PurePosixPath)
                               for value in components), "explicit relative source components required")
    name = "/".join(str(value) for value in components)
    parts(name)
    return current().input_path(name)


def package_input(here, *components):
    require(components and all(type(value) is str or isinstance(value, PurePosixPath)
                               for value in components), "explicit relative package input components required")
    name = "/".join(str(value) for value in components)
    parts(name)
    if name in PHASE_SLOT_NAMES:
        require(Path(here) == current().package_directory, "foreign phase input origin")
        return current().phase_path(name)
    return Path(here).joinpath(*components)


def capture_mapped_input(root, name, expected):
    official_core(root)
    return current().capture_input(name, expected)


class CapturedPackageLoader:
    """Compile captured bytes without pyc or foreign-origin fallback."""
    def __init__(self, context, fullname, logical, is_package):
        self.context, self.fullname, self.logical = context, fullname, logical
        self.package = is_package

    def create_module(self, spec):
        return None

    def get_filename(self, fullname):
        require(fullname == self.fullname, "loader module identity differs")
        return str(self.context.source_path(self.logical))

    def get_code(self, fullname):
        filename = self.get_filename(fullname)
        return compile(self.context.capture_source(self.logical), filename, "exec", dont_inherit=True)

    def get_source(self, fullname):
        self.get_filename(fullname)
        return self.context.capture_source(self.logical).decode("utf-8")

    def is_package(self, fullname):
        self.get_filename(fullname)
        return self.package

    def exec_module(self, module):
        require(module.__name__ == self.fullname
                and module.__file__ == self.get_filename(self.fullname),
                "captured package module origin differs")
        exec(self.get_code(self.fullname), module.__dict__)


class CapturedPackageFinder:
    def __init__(self, context):
        self.context = context

    def find_spec(self, fullname, path=None, target=None):
        from importlib.util import spec_from_file_location
        prefix = self.context.module_prefix
        if fullname != prefix and not fullname.startswith(prefix + "."):
            return None
        if self.context.package_schema == PACKAGE_SCHEMA:
            stem = fullname.replace(".", "/")
            logical = stem + ("/__init__.py" if fullname == prefix else ".py")
        else:
            require(fullname in self.context._module_sources, "unknown package module; fallback refused")
            logical = self.context.module_source(fullname)
        require(logical in self.context.package_rows, "unknown package module; fallback refused")
        actual = self.context.source_path(logical)
        package = fullname == prefix
        loader = CapturedPackageLoader(self.context, fullname, logical, package)
        return spec_from_file_location(fullname, actual, loader=loader,
                                       submodule_search_locations=[str(actual.parent)] if package else None)
