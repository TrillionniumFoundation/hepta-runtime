# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile public flat members with the fully admitted current cold compiler.

The exact historical build view and loader remain unchanged. This named bridge preserves
all seven original capacity profiles, the original complete native compilation,
and every original loader/guard/sealing check. It does not claim qualification
of the public graph, nested build owners, standalone transports, or behavior.
"""
from __future__ import annotations
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
import time
import types

SELF = "scripts/public_current_member_compiler.py"
BINDING = "native/runtime_mcp_sources.json"
CURRENT = "scripts/public_hia_service_compiler.py"
CURRENT_G3 = "scripts/public_hia_service_g3.py"
COMPILER_PROFILE = "native/public_hia_service_compiler.json"
LEGACY_BUILD = "scripts/hia_native_build.py"
LEGACY_LOADER = "scripts/hia_native_loader.py"
SOURCE_RELATION = ".github/scripts/hia_runtime_public_source_relation.json"
LEGACY_BUILD_FIXTURE = "authoring/public_hia_worker_v1/public_base/" + LEGACY_BUILD
LEGACY_COMMIT = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
LEGACY_PINS = {
    LEGACY_BUILD: {"bytes": 16538, "sha256": "839a1eb7aed16df369a4ae80291680b2754c6794dac3c3029027a5df4f4e8f3f"},
    LEGACY_LOADER: {"bytes": 12849, "sha256": "367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96"},
}
BUFFER_PROFILES = {
    "standard": (8 << 20, 8 << 20, 32 << 20),
    "view-render.v1": (16 << 20, 16 << 20, 256 << 20),
    "serde-json.v1": (16 << 20, 64 << 20, 256 << 20),
    "sdk-message-target.v1": (32 << 20, 64 << 20, 256 << 20),
    "batch-plan.v1": (512 << 20, 1024 << 20, 1152 << 20),
    "batch-write.v1": (512 << 20, 2048 << 20, 3072 << 20),
    "history.v1": (128 << 20, 128 << 20, 256 << 20),
}
CAPACITIES = ("input_capacity", "output_capacity", "workspace_capacity")
ABI = "hepta.runtime.borrowed-bytes.linux-x86_64.v1"
CURRENT_MODE = "cold-b3-and-recursive-bool-g3.v1"
CURRENT_QUALIFICATION = "same-source-cold-and-complete-current-G3-producer-admission"
CURRENT_SUPPORT = (
    CURRENT_G3,
    "scripts/service_current_g3/current_consumer_admission.py",
    "scripts/service_current_g3/run_current_consumer.py",
    "scripts/service_current_g3/run_current_source_slot_bridge.py",
    "scripts/service_current_g3/test_current_consumer_bindings.py",
    "scripts/service_word64/project_word64_workspace.py",
    "scripts/service_word64/project_word64_v1.py",
    "scripts/service_bulk/project_buffer_fill_range.py",
)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    out = {}
    for name, value in pairs:
        require(name not in out, "duplicate JSON key: " + name)
        out[name] = value
    return out


def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, "canonical ordinary input required: " + str(path))
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = lambda info: tuple(getattr(info, name) for name in fields)
    # Bind reads to the checked inode without following a raced symlink or
    # blocking on a FIFO substituted after the metadata check.
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before), "input changed before reading")
        remaining, chunks = before.st_size + 1, []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size
                and stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "input changed while reading")
        return raw
    finally:
        os.close(descriptor)


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def write(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)


def source_module(name, path, raw):
    require(name not in sys.modules, "captured module name is already loaded")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def rebase_loader(raw, current_commit):
    """Change only the literal compiler identity, after full cold admission."""
    require(pin(raw) == LEGACY_PINS[LEGACY_LOADER], "complete original loader differs")
    require(type(current_commit) is str and re.fullmatch("[0-9a-f]{40}", current_commit)
            and current_commit != LEGACY_COMMIT, "an explicit current compiler identity is required")
    old = 'COMPILER_COMMIT = "' + LEGACY_COMMIT + '"'
    new = 'COMPILER_COMMIT = "' + current_commit + '"'
    text = raw.decode("utf-8")
    require(text.count(old) == 1, "original loader compiler assignment differs")
    changed = text.replace(old, new, 1)
    require(changed.count(new) == 1 and changed.replace(new, old, 1).encode() == raw,
            "whole original loader inverse differs")
    # The full AST must differ only at that top-level literal.
    before, after = ast.parse(text), ast.parse(changed)
    replaced = 0
    for node in after.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "COMPILER_COMMIT" for t in node.targets):
            require(isinstance(node.value, ast.Constant) and node.value.value == current_commit,
                    "current loader identity AST differs")
            node.value.value = LEGACY_COMMIT
            replaced += 1
    require(replaced == 1 and ast.dump(before, include_attributes=False) ==
            ast.dump(after, include_attributes=False), "original loader program changed")
    return changed.encode(), {
        "original": pin(raw), "current": pin(changed.encode()),
        "original_compiler_commit": LEGACY_COMMIT, "current_compiler_commit": current_commit,
        "complete_original_loader_inverse_exact": True,
        "all_original_capacity_source_image_sealing_and_guard_checks_retained": True,
    }


def restore_builder(current, original, replacement):
    """Restore the fixed original program; the current builder keeps its checks."""
    require(pin(original) == LEGACY_PINS[LEGACY_BUILD], "complete original builder differs")
    require(type(replacement) is dict
            and set(replacement) == {"prior", "current", "fixture", "changes"}
            and replacement["prior"] == LEGACY_PINS[LEGACY_BUILD]
            and replacement["fixture"] == LEGACY_BUILD_FIXTURE
            and replacement["current"] == pin(current),
            "complete current builder source relation differs")
    changes = replacement["changes"]
    require(type(changes) is list and changes, "current builder transformation is missing")
    derived = original.decode("utf-8")
    for change in changes:
        require(type(change) is list and len(change) == 2
                and all(type(part) is str and part for part in change),
                "current builder transform entry differs")
        old, new = change
        require(derived.count(old) == 1, "current builder transform anchor differs")
        derived = derived.replace(old, new, 1)
    require(derived.encode() == current, "complete current builder derivation differs")
    inverse = derived
    for old, new in reversed(changes):
        require(inverse.count(new) == 1, "current builder inverse anchor differs")
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == original, "complete original builder inverse differs")
    return original


def rebase_current_loader(raw, current_commit):
    """Derive an explicit v2 loader while retaining the complete native program.

    A callback owned by this admitted build checks the real multi-owner custody
    and producer records before any memfd or RX mapping is created.  No single
    compiler image digest is substituted for the multi-owner descriptor.
    """
    current, identity_proof = rebase_loader(raw, current_commit)
    changes = (
        ('metadata.get("schema") != "hepta.runtime.native-module.v1"',
         'metadata.get("schema") != "hepta.runtime.native-module.v2"'),
        ('for name in ("source_sha256", "image_sha256", "compiler_sha256"):',
         'for name in ("source_sha256", "image_sha256"):') ,
        ('        self.metadata = metadata\n',
         '        _admit_current_custody(path, raw, metadata)\n'
         '        self.metadata = metadata\n'),
    )
    changed = current.decode("utf-8")
    for before, after in changes:
        require(changed.count(before) == 1 and after not in changed,
                "original v2 loader transition anchor differs")
        changed = changed.replace(before, after, 1)
    inverse = changed
    for before, after in reversed(changes):
        require(inverse.count(after) == 1, "v2 loader inverse anchor differs")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == current,
            "complete preceding single-compiler loader inverse differs")
    return changed.encode(), {
        **identity_proof, "current": pin(changed.encode()),
        "schema_transition": "explicit-native-module-v2",
        "custody_admission_before_mapping": True,
        "multi_owner_custody_represented_as_single_image": False,
        "changes": [list(pair) for pair in changes],
        "complete_rebased_loader_inverse_exact": True,
    }


def read_pinned_record(record):
    """Read exactly one captured physical producer or custody record."""
    require(type(record) is dict and set(record) == {"path", "bytes", "sha256"}
            and type(record["path"]) is str
            and type(record["bytes"]) is int and record["bytes"] > 0
            and type(record["sha256"]) is str
            and re.fullmatch("[0-9a-f]{64}", record["sha256"]),
            "current producer record identity differs")
    path = Path(record["path"])
    require(path.is_absolute(), "current producer record must be absolute")
    raw = read(path)
    require(pin(raw) == {key: record[key] for key in ("bytes", "sha256")},
            "current producer record bytes changed")
    return raw


def admit_current_manifest(original, descriptor, expected_source, expected_manifest):
    """Bind a complete real v2 receipt to an already admitted compiler context.

    The caller must run the original context recheck before and after this
    bounded outer validation.  Record summaries never replace the original
    cold, sixteen-stage/160-call, complete owner, and mutable-file admission.
    """
    require(type(original) is dict
            and original.get("schema") == "hepta.runtime.native-module.v2"
            and original.get("abi") == ABI and original.get("target") == "linux-x86_64"
            and original.get("qualification") == CURRENT_QUALIFICATION
            and original.get("standalone") is None
            and type(original.get("entry_offset")) is int and original["entry_offset"] == 0
            and "compiler_sha256" not in original,
            "complete current multi-owner manifest differs")
    require(type(descriptor) is dict
            and set(descriptor) == {"schema", "record", "pin"}
            and descriptor["schema"] == "hepta.runtime.current-service-compiler-bootstrap.v2"
            and type(descriptor["pin"]) is dict
            and set(descriptor["pin"]) == {"bytes", "sha256"}
            and original.get("compiler_custody") == descriptor
            and original.get("compiler_custody_sha256") == descriptor["pin"]["sha256"]
            and original.get("compiler_commit") == expected_source["commit"],
            "current compiler custody descriptor differs")
    raw = read_pinned_record({"path": descriptor["record"], **descriptor["pin"]})
    custody = json.loads(raw, object_pairs_hook=unique)
    require(type(custody) is dict
            and custody.get("schema") == "hepta.runtime.current-service-compiler-custody.v2"
            and custody.get("mode") == CURRENT_MODE
            and custody.get("source_identity") == expected_source
            and type(expected_manifest) is dict and expected_manifest
            and custody.get("source_manifest") == expected_manifest,
            "same-source current compiler custody differs")
    route = original.get("producer_path")
    wanted = ({"compilation"} if route == "cold-b3" else
              {"compilation", "projection", "bridge"} if route == "recursive-bool-g3" else None)
    records = original.get("producer_receipts")
    require(wanted is not None and type(records) is dict and set(records) == wanted,
            "current native producer record domain differs")
    actual = {name: pin(read_pinned_record(row)) for name, row in records.items()}
    return {"compiler_custody": descriptor, "custody": pin(raw),
            "producer_path": route, "producer_receipts": actual}


def project_manifest(original, buffer_profile):
    """Declare an original buffer profile; native compilation already occurred."""
    require(type(buffer_profile) is str and buffer_profile in BUFFER_PROFILES,
            "unknown original public buffer profile")
    require(type(original) is dict, "native compilation declaration must be an object")
    current = original.get("schema") == "hepta.runtime.native-module.v2"
    require(original.get("schema") in ("hepta.runtime.native-module.v1", "hepta.runtime.native-module.v2")
            and original.get("abi") == ABI and original.get("target") == "linux-x86_64"
            and original.get("qualification") == (CURRENT_QUALIFICATION if current else
                                                   "original_native_cold_admission")
            and original.get("standalone") is None
            and original.get("buffer_profile") == "history.v1"
            and tuple(original.get(k) for k in CAPACITIES) == BUFFER_PROFILES["history.v1"],
            "complete original current compilation declaration differs")
    if current:
        require(type(original.get("entry_offset")) is int and original["entry_offset"] == 0
                and "compiler_sha256" not in original,
                "current multi-owner entry or compiler declaration differs")
    projected = copy.deepcopy(original)
    projected["buffer_profile"] = buffer_profile
    projected.update(zip(CAPACITIES, BUFFER_PROFILES[buffer_profile]))
    inverse = copy.deepcopy(projected)
    inverse["buffer_profile"] = "history.v1"
    inverse.update(zip(CAPACITIES, BUFFER_PROFILES["history.v1"]))
    require(inverse == original, "native compilation manifest inverse differs")
    return projected


class CurrentPublicCompiler:
    """One real cold admission, then original compilation of flat public members."""

    def __init__(self, runtime, hepta, cold, area, *, expected_runtime_commit,
                 expected_runtime_tree, expected_hepta_commit, expected_hepta_tree,
                 compiler_profile=COMPILER_PROFILE, g3_baseline=None, g3_generations=None):
        self.runtime, self.area = Path(runtime).absolute(), Path(area).absolute()
        require(self.runtime.resolve(strict=True) == self.runtime
                and self.area.parent.resolve(strict=True) == self.area.parent
                and not self.area.exists() and not self.area.is_relative_to(self.runtime)
                and not self.area.is_relative_to(Path(hepta).absolute()),
                "fresh current member compiler area required")
        self.expected_runtime = {"commit": expected_runtime_commit, "tree": expected_runtime_tree}
        self.expected_hepta = {"commit": expected_hepta_commit, "tree": expected_hepta_tree}
        require(all(type(value) is str and re.fullmatch("[0-9a-f]{40}", value)
                    for identity in (self.expected_runtime, self.expected_hepta)
                    for value in identity.values()), "exact Runtime and Hepta tuples required")
        require(type(compiler_profile) is str
                and re.fullmatch(r"native/[a-z][a-z0-9_]{0,127}\.json", compiler_profile) is not None,
                "compiler profile must be a named native source file")
        selected_raw = read(self.runtime / compiler_profile)
        selected = json.loads(selected_raw, object_pairs_hook=unique)
        require(type(selected) is dict and selected.get("schema") in (
            "hepta.runtime.public-hia-service-compiler.v1",
            "hepta.runtime.public-hia-service-compiler.v2"),
            "an explicit original or multi-owner compiler profile is required")
        self._v2 = selected["schema"] == "hepta.runtime.public-hia-service-compiler.v2"
        require((g3_baseline is None) == (g3_generations is None)
                and self._v2 == (g3_baseline is not None),
                "multi-owner public compilation requires both original G3 lineage directories")
        self.binding_raw = read(self.runtime / BINDING)
        self.binding = json.loads(self.binding_raw, object_pairs_hook=unique)
        require(self.binding.get("schema") == "hepta.runtime.public-source-closure.v2"
                and type(self.binding.get("sources")) is dict
                and {SELF, CURRENT, compiler_profile, LEGACY_BUILD, LEGACY_LOADER, SOURCE_RELATION,
                     LEGACY_BUILD_FIXTURE} <= self.binding["sources"].keys(),
                "current member bridge or original source is absent from the full source binding")
        if self._v2:
            require(set(CURRENT_SUPPORT) <= self.binding["sources"].keys(),
                    "current multi-owner adapters are absent from the complete Runtime binding")
        self.runtime_tuple = self.check_runtime()
        self.captured = {name: read(self.runtime / name)
                         for name in (SELF, CURRENT, compiler_profile, LEGACY_BUILD, LEGACY_LOADER,
                                      SOURCE_RELATION, LEGACY_BUILD_FIXTURE,
                                      *(CURRENT_SUPPORT if self._v2 else ()))}
        require(self.captured[compiler_profile] == selected_raw,
                "selected compiler profile changed during source admission")
        source_relation = json.loads(self.captured[SOURCE_RELATION], object_pairs_hook=unique)
        original_build = restore_builder(self.captured[LEGACY_BUILD],
            self.captured[LEGACY_BUILD_FIXTURE], source_relation["replacement_files"][LEGACY_BUILD])
        originals = {LEGACY_BUILD: original_build, LEGACY_LOADER: self.captured[LEGACY_LOADER]}
        for name, expected in LEGACY_PINS.items():
            require(pin(originals[name]) == expected, "complete historical source differs: " + name)
        self.area.mkdir(mode=0o700)
        token = hashlib.sha256(str(self.area).encode()).hexdigest()[:16]
        old = source_module("_original_public_capacity_" + token,
                            self.runtime / LEGACY_BUILD_FIXTURE, original_build)
        require(old.HEPTA_COMMIT == LEGACY_COMMIT and old.BUFFER_PROFILES == BUFFER_PROFILES,
                "original compiler capacity profiles changed")
        module = source_module("_current_public_compiler_owner_" + token,
                               self.runtime / CURRENT, self.captured[CURRENT])
        if self._v2:
            g3 = source_module("_current_public_g3_owner_" + token,
                               self.runtime / CURRENT_G3, self.captured[CURRENT_G3])
            self._core = g3.compiler_type(module.compiler_api())(
                self.runtime, hepta, cold, self.area, compiler_profile=compiler_profile,
                g3_baseline=g3_baseline, g3_generations=g3_generations)
        else:
            self._core = module.CurrentServiceCompiler(
                self.runtime, hepta, cold, self.area, compiler_profile=compiler_profile)
        self.identity, self.hepta, self.root = self._core.identity, self._core.hepta, self._core.root
        require({key: self.identity[key] for key in ("commit", "tree")} == self.expected_hepta,
                "current member compiler differs from the selected current source")
        derive = rebase_current_loader if self._v2 else rebase_loader
        derived, proof = derive(self.captured[LEGACY_LOADER], self.identity["commit"])
        self._loader = source_module("_current_public_native_loader_" + token,
                                     self.runtime / LEGACY_LOADER, derived)
        require(self._loader.BUFFER_PROFILES == old.BUFFER_PROFILES == BUFFER_PROFILES,
                "all seven original loader capacity profiles must agree")
        self.manifests = {}
        if self._v2:
            self._loader._admit_current_custody = self._admit_current_loader
            self._native_type = self._loader.NativeModule
            self._native_init = self._native_type.__init__
            self._native_close = self._native_type.close
            # The core captures complete immutable producer directory membership.
            # Keep projections outside it; never invalidate or extend that capture.
            self.public_root = self.area / "public-members"
            self.public_root.mkdir(mode=0o700)
        self.loader_relation = {
            "schema": ("hepta.runtime.current-public-loader-relation.v2" if self._v2 else
                       "hepta.runtime.current-public-loader-relation.v1"),
            **proof, "compiler_dependency": self.identity,
            "runtime_source": self.runtime_tuple, "source_binding": pin(self.binding_raw),
            "original_builder_source": pin(original_build),
            "current_builder_source": pin(self.captured[LEGACY_BUILD]),
            "complete_original_builder_inverse_exact": True,
            "runtime_native_loader_source_changed": False, "public_behavior_qualified": False,
        }
        if self._v2:
            self.loader_relation["compiler_custody"] = self._core.bootstrap()
        else:
            self.loader_relation["cold_admission"] = pin(read(self.area / "COMPILER_ADMISSION.json"))
        if compiler_profile != COMPILER_PROFILE:
            self.loader_relation["selected_compiler_profile"] = {
                "path": compiler_profile, **pin(self.captured[compiler_profile])}
        write(self.area / "CURRENT_LOADER_RELATION.json", encode(self.loader_relation))
        self._recheck()

    def check_runtime(self):
        def git(*args):
            return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C",
                str(self.runtime), *args], env=dict(os.environ, GIT_NO_LAZY_FETCH="1",
                GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0"), timeout=30)
        actual = {"commit": git("rev-parse", "HEAD").decode().strip(),
                  "tree": git("rev-parse", "HEAD^{tree}").decode().strip()}
        require(actual == self.expected_runtime and
                not git("status", "--porcelain=v1", "--untracked-files=all"),
                "current Runtime source tuple or clean state differs")
        names = set(self.binding["sources"]) | {BINDING}
        git_rows = git("ls-tree", "-rz", "HEAD", "--", *(":(literal)" + n for n in sorted(names)))
        git_files = {}
        for row in git_rows.split(b"\0"):
            if not row:
                continue
            meta, raw_name = row.split(b"\t", 1)
            mode, kind, blob = meta.split()
            name = raw_name.decode()
            require(name in names and kind == b"blob" and mode in (b"100644", b"100755"),
                    "Runtime Git source domain differs")
            git_files[name] = (mode, blob)
        require(set(git_files) == names, "Runtime Git tree omits a bound source")
        for name in sorted(names):
            path = Path(name)
            require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == name,
                    "invalid complete Runtime source path")
            raw = read(self.runtime / name)
            mode, blob = git_files[name]
            expected_mode = 0o755 if mode == b"100755" else 0o644
            require(stat.S_IMODE((self.runtime / name).stat().st_mode) == expected_mode
                    and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                    == blob.decode(), "Runtime physical source differs from Git: " + name)
            if name != BINDING:
                require(pin(raw) == self.binding["sources"][name],
                        "complete Runtime source binding differs: " + name)
        require(read(self.runtime / BINDING) == self.binding_raw, "Runtime source binding changed")
        return actual

    @property
    def compiler(self):
        require(not getattr(self, "_v2", False),
                "multi-owner compiler identity is the explicit bootstrap descriptor")
        return self._core.compiler

    @property
    def compiler_sha256(self):
        require(not getattr(self, "_v2", False),
                "multi-owner compiler custody cannot be represented as one image SHA256")
        return self._core.compiler_sha256

    def bootstrap(self):
        return self._core.bootstrap()

    def _recheck(self):
        self._core._recheck()
        require(self.check_runtime() == self.runtime_tuple and
                all(read(self.runtime / name) == raw for name, raw in self.captured.items()),
                "current public compiler source custody changed")

    def compile(self, name, source_path, *, standalone=None, buffer_profile="standard"):
        require(standalone is None, "current public bridge admits flat images only")
        require(type(buffer_profile) is str and buffer_profile in BUFFER_PROFILES,
                "unknown original public buffer profile")
        source_path = Path(source_path).resolve(strict=True)
        source_raw = read(source_path)
        require(source_path.is_relative_to(self.runtime), "public member source is outside Runtime")
        relative = source_path.relative_to(self.runtime).as_posix()
        require(relative in self.binding["sources"] and
                pin(source_raw) == self.binding["sources"][relative],
                "public native member is not in the complete bound source graph")
        return self._compile_admitted(name, source_path, source_raw, buffer_profile)

    def compile_linker(self, name):
        """Compile only the fixed linker already captured by cold source admission."""
        relative = "examples/hia_bootstrap/elf_static_linker.hepta"
        source_path = self.hepta / relative
        source_raw = read(source_path)
        expected = self._core.sources.get(relative)
        require(expected is not None
                and pin(source_raw) == {key: expected[key] for key in ("bytes", "sha256")},
                "fixed linker is absent from the admitted compiler source")
        return self._compile_admitted(name, source_path, source_raw, "standard")

    def compile_sha256(self, name):
        """Compile the fixed SHA owner captured by the same complete cold admission.

        The process controller and release ABI require real SHA-256. This
        dedicated entry preserves the original observation history profile and
        admits no other external source or caller-selected path.
        """
        relative = "examples/hia_bootstrap/sha256.hepta"
        source_path = self.hepta / relative
        source_raw = read(source_path)
        expected = self._core.sources.get(relative)
        require(expected is not None
                and pin(source_raw) == {key: expected[key] for key in ("bytes", "sha256")},
                "fixed SHA owner is absent from the admitted compiler source")
        return self._compile_admitted(name, source_path, source_raw, "history.v1")

    def authority_sources(self, output):
        """Open the fixed source-bound current authority derivation domain."""
        require(type(self) is CurrentPublicCompiler and getattr(self, "_v2", False) is True,
                "current authority source registry requires an actual v2 public owner")
        self._recheck()
        relative = "authoring/current_authority_g3/authority_sources.py"
        path = self.runtime / relative
        raw = read(path)
        require(self.binding["sources"].get(relative) == pin(raw),
                "current authority registry source is not bound")
        module = types.ModuleType("_captured_current_authority_sources")
        module.__file__ = str(path)
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        require(module.SELF == relative and module.SOURCE_BYTES == raw and read(path) == raw,
                "executed current authority registry source differs")
        self._recheck()
        result = module.AuthoritySources(self, output)
        self._recheck()
        return result

    def _compile_admitted(self, name, source_path, source_raw, buffer_profile):
        self._recheck()
        # compile_stage receives source bytes only; capacity declarations are not
        # compiler inputs. Preserve its complete original history-profile receipt.
        public_source = {"_public_b3_source": True} if getattr(self, "_v2", False) else {}
        original_path = self._core.compile(name, source_path, standalone=None,
                                          buffer_profile="history.v1", **public_source)
        target = self._publish_compilation(name, source_path, source_raw, buffer_profile,
                                           original_path, self._admit_compilation)
        self._recheck()
        return target

    def _publish_compilation(self, name, source_path, source_raw, buffer_profile,
                             original_path, admit_producer):
        """Preserve the original receipt and capacity projection inside admission.

        The ordinary caller supplies its independently rechecked producer reader.
        The bounded batch supplies a local reader between full live checks. No
        instance flag can suppress any other operation's admission.
        """
        original_raw = read(original_path)
        original = json.loads(original_raw, object_pairs_hook=unique)
        require(original["compiler_commit"] == self.identity["commit"]
                and original["source_sha256"] == pin(source_raw)["sha256"],
                "actual current native compilation identity differs")
        current = getattr(self, "_v2", False)
        if current:
            producer = admit_producer(original)
        else:
            require(original["compiler_sha256"] == self.compiler_sha256,
                    "actual single-compiler native compilation identity differs")
        projected = project_manifest(original, buffer_profile)
        parent = original_path.parent
        if current:
            parent = self.public_root / name
            parent.mkdir(mode=0o700)
            for key in ("source", "image"):
                filename = projected[key]
                require(type(filename) is str and re.fullmatch(
                    "[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", filename),
                    "current projected member requires a plain basename")
                original_bytes = read(original_path.parent / filename)
                require(pin(original_bytes)["sha256"] == projected[key + "_sha256"],
                        "current projected member copy differs")
                write(parent / filename, original_bytes)
        target = parent / "current-public.manifest.json"
        write(target, encode(projected))
        record = {
            "schema": ("hepta.runtime.current-public-member.v2" if current else
                       "hepta.runtime.current-public-member.v1"), "name": name,
            "runtime_source": self.runtime_tuple, "compiler_dependency": self.identity,
            "original_native_manifest": {"path": str(original_path), **pin(original_raw)},
            "public_manifest": {"path": str(target), **pin(read(target))},
            "original_build_receipt": pin(read(original_path.parent / "build.json")),
            "source": pin(read(parent / projected["source"])),
            "image": pin(read(parent / projected["image"])),
            "buffer_profile": buffer_profile, "all_seven_original_profiles_preserved": True,
            "complete_original_compilation_manifest_inverse_exact": True,
            "native_compilation_executed": True, "native_behavior_executed": False,
            "public_behavior_qualified": False, "whole_public_graph_current": False,
        }
        if current:
            record.update(producer_admission=producer,
                original_build_receipt_path=str(original_path.parent / "build.json"),
                complete_original_producer_directory_preserved=True)
        require(read(source_path) == source_raw and record["source"] == pin(source_raw)
                and record["image"]["sha256"] == projected["image_sha256"],
                "native member source or image changed")
        write(parent / "CURRENT_PUBLIC_MEMBER.json", encode(record))
        self.manifests[str(target)] = record
        return target

    def compile_members(self, requests):
        """Compile a bounded explicit source batch without weakening core calls.

        Every underlying compile still executes its complete original source,
        producer, budget and before/after checks. Only the redundant public
        wrapper checks share this synchronous boundary. No manifest is returned
        before every physical source and complete member relation is rechecked.
        Returned seconds measure each real compile and capacity publication;
        the caller's existing deadline includes the whole batch admission too.
        """
        require(type(self) is CurrentPublicCompiler and getattr(self, "_v2", False) is True
                and type(requests) in (list, tuple) and 0 < len(requests) <= 256,
                "a bounded explicit current compilation batch is required")
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        def physical(path):
            info = path.lstat()
            return tuple(getattr(info, field) for field in fields)
        prepared = []
        labels = set()
        for request in requests:
            require(type(request) in (list, tuple) and len(request) == 3,
                    "current compilation batch entry differs")
            name, source_path, profile = request
            require(type(name) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,79}", name)
                    and name not in labels and type(profile) is str and profile in BUFFER_PROFILES,
                    "current compilation batch name or original capacity profile differs")
            labels.add(name)
            source_path = Path(source_path).resolve(strict=True)
            source_identity = physical(source_path)
            source_raw = read(source_path)
            require(source_path.is_relative_to(self.runtime), "public member source is outside Runtime")
            relative = source_path.relative_to(self.runtime).as_posix()
            require(relative in self.binding["sources"]
                    and pin(source_raw) == self.binding["sources"][relative]
                    and physical(source_path) == source_identity
                    and not (self.public_root / name).exists()
                    and not (self._core.root / name).exists(),
                    "current compilation batch requires fresh bound sources and outputs")
            prepared.append((name, source_path, source_raw, profile, source_identity))
        self._recheck()
        descriptor = copy.deepcopy(self._core.descriptor)
        prior = copy.deepcopy(self.manifests)
        names = sorted(set(self.binding["sources"]) | {BINDING})
        identities = tuple((name, physical(self.runtime / name)) for name in names)
        thread, active = threading.get_ident(), True
        def admit_producer(original):
            require(active and threading.get_ident() == thread,
                    "compilation admission escaped its synchronous operation")
            return admit_current_manifest(original, descriptor, self.expected_hepta, self._core.sources)
        try:
            completed = []
            expected = dict(prior)
            outputs = {}
            for name, path, raw, profile, identity in prepared:
                require(self._core.descriptor == descriptor and read(path) == raw
                        and physical(path) == identity, "current compilation input changed before execution")
                started = time.monotonic()
                original_path = self._core.compile(name, path, standalone=None,
                    buffer_profile="history.v1", _public_b3_source=True)
                target = self._publish_compilation(name, path, raw, profile, original_path, admit_producer)
                elapsed = time.monotonic() - started
                public_raw = read(target)
                metadata = self._registered_checks(target, public_raw, admit_producer)
                expected[str(target)] = copy.deepcopy(self.manifests[str(target)])
                for filename in (target.name, "CURRENT_PUBLIC_MEMBER.json", metadata["source"], metadata["image"]):
                    output = target.parent / filename
                    stamp = physical(output)
                    contents = read(output)
                    require(physical(output) == stamp, "current public output changed while capturing")
                    outputs[output] = (stamp, contents)
                completed.append((target, elapsed, public_raw, metadata))
            self._recheck()
            require(threading.get_ident() == thread and self._core.descriptor == descriptor
                    and self.manifests == expected
                    and tuple((name, physical(self.runtime / name)) for name in names) == identities
                    and all(read(path) == raw and physical(path) == identity
                            for _, path, raw, _, identity in prepared)
                    and all(physical(path) == identity and read(path) == raw and physical(path) == identity
                            for path, (identity, raw) in outputs.items())
                    and all(read(path) == raw and self._registered_checks(path, raw, admit_producer) == metadata
                            for path, _, raw, metadata in completed),
                    "current compilation custody changed before returning complete batch")
            return tuple((path, elapsed) for path, elapsed, _, _ in completed)
        finally:
            active = False

    def _admit_compilation(self, original):
        self._core._recheck()
        result = admit_current_manifest(original, self._core.bootstrap(), self.expected_hepta,
                                         self._core.sources)
        self._core._recheck()
        return result

    def _admit_registered(self, path, raw):
        return self._registered_checks(path, raw, self._admit_compilation)

    def _registered_checks(self, path, raw, admit_producer):
        """Read the complete member relation with an explicit producer reader.

        The normal entry uses independently rechecked custody. A synchronous
        open supplies its private reader between two complete live rechecks;
        no state on this owner changes the behavior of another operation.
        """
        require(str(path) in self.manifests, "manifest was not produced by this current compiler")
        record = self.manifests[str(path)]
        require(pin(raw) == {k: record["public_manifest"][k] for k in ("bytes", "sha256")},
                "current member manifest changed")
        original_path = Path(record["original_native_manifest"]["path"])
        original_raw = read(original_path)
        require(pin(original_raw) == {k: record["original_native_manifest"][k]
                                      for k in ("bytes", "sha256")}
                and pin(read(original_path.parent / "build.json")) == record["original_build_receipt"],
                "original native compile receipt changed")
        metadata = json.loads(raw, object_pairs_hook=unique)
        original = json.loads(original_raw, object_pairs_hook=unique)
        require(metadata == project_manifest(original, record["buffer_profile"])
                and metadata["compiler_commit"] == self.identity["commit"]
                and pin(read(path.parent / metadata["source"])) == record["source"]
                and pin(read(path.parent / metadata["image"])) == record["image"],
                "current public member source/image relation differs")
        if getattr(self, "_v2", False):
            require(record["schema"] == "hepta.runtime.current-public-member.v2"
                    and path.parent.parent == self.public_root
                    and original_path.parent.parent == self._core.root
                    and record["original_build_receipt_path"] == str(original_path.parent / "build.json")
                    and record["complete_original_producer_directory_preserved"] is True
                    and admit_producer(original) == record["producer_admission"]
                    and json.loads(read(path.parent / "CURRENT_PUBLIC_MEMBER.json"),
                                   object_pairs_hook=unique) == record,
                    "current public producer ownership or immutable projection changed")
        else:
            require(metadata["compiler_sha256"] == self.compiler_sha256,
                    "current public single-compiler identity differs")
        return metadata

    def _admit_current_loader(self, path, raw, metadata):
        """The derived native loader calls this before its original RX admission."""
        require(getattr(self, "_v2", False), "current custody callback is not selected")
        self._recheck()
        require(read(path) == raw and self._admit_registered(path, raw) == metadata,
                "loader input differs from the actual admitted current member")
        self._recheck()

    def admit_member(self, manifest_path):
        """Return metadata after complete live source, producer and member checks."""
        self._recheck()
        path = Path(manifest_path).absolute()
        raw = read(path)
        metadata = self._admit_registered(path, raw)
        self._recheck()
        return metadata

    def admit_members(self, manifest_paths):
        """Read one complete metadata batch between two independent full checks.

        No code is mapped. The descriptor and source identities are confined to
        this synchronous call; another batch or the ordinary single admission
        cannot inherit them. Every original member/producer relation is checked
        twice, and all native producer directories remain in both full checks.
        """
        require(type(self) is CurrentPublicCompiler and getattr(self, "_v2", False) is True
                and type(manifest_paths) in (list, tuple) and len(manifest_paths) <= 256,
                "a bounded explicit current metadata batch is required")
        paths = tuple(Path(path).absolute() for path in manifest_paths)
        require(len(set(paths)) == len(paths), "duplicate current member in metadata batch")
        self._recheck()
        descriptor = copy.deepcopy(self._core.descriptor)
        names = sorted(set(self.binding["sources"]) | {BINDING})
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        def runtime_identity():
            return tuple((name, *(getattr(info, field) for field in fields))
                         for name in names for info in [(self.runtime / name).lstat()])
        identities = runtime_identity()
        thread = threading.get_ident()
        def admit_producer(original):
            require(threading.get_ident() == thread, "metadata admission escaped its synchronous thread")
            return admit_current_manifest(original, descriptor, self.expected_hepta, self._core.sources)
        observations = []
        for path in paths:
            raw = read(path)
            observations.append((path, raw, self._registered_checks(path, raw, admit_producer)))
        self._recheck()
        require(threading.get_ident() == thread and self._core.descriptor == descriptor
                and runtime_identity() == identities
                and all(read(path) == raw and self._registered_checks(path, raw, admit_producer) == metadata
                        for path, raw, metadata in observations),
                "current metadata custody changed before returning complete batch")
        return tuple(metadata for _, _, metadata in observations)

    def open_module(self, manifest_path):
        """Load only an actually compiled member of this admitted current build."""
        if getattr(self, "_v2", False):
            return self._open_current_module(manifest_path)
        self._recheck()
        path = Path(manifest_path).absolute()
        raw = read(path)
        self._admit_registered(path, raw)
        # This executes the original complete sealing/mapping/source/ABI checks;
        # v2 separately admits its complete producer custody before mapping.
        return self._loader.NativeModule(path, manifest_sha256=pin(raw)["sha256"])

    def _open_current_module(self, manifest_path):
        return self.open_modules((manifest_path,))[0]

    def open_modules(self, manifest_paths):
        """One synchronous admission, retaining all original loader instructions.

        Both complete checks bracket this complete batch. Every member/producer
        record is read before mapping and on return. All callbacks and the
        descriptor exist only in these stack frames: no other operation borrows
        them. No module is returned before the entire batch passes. This method
        executes no target entry and never moves work outside its caller.
        """
        require(type(self) is CurrentPublicCompiler and getattr(self, "_v2", False) is True
                and type(manifest_paths) in (list, tuple) and 0 < len(manifest_paths) <= 256,
                "a bounded explicit current member batch is required")
        paths = tuple(Path(path).absolute() for path in manifest_paths)
        require(len(set(paths)) == len(paths), "duplicate current member in loading batch")
        self._recheck()
        descriptor = copy.deepcopy(self._core.descriptor)
        names = sorted(set(self.binding["sources"]) | {BINDING})
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        def runtime_identity():
            return tuple((name, *(getattr(info, field) for field in fields))
                         for name in names for info in [(self.runtime / name).lstat()])
        identities = runtime_identity()
        native_type, original_init, original_close = self._native_type, self._native_init, self._native_close
        require(self._loader.NativeModule is native_type
                and native_type.__init__ is original_init and native_type.close is original_close
                and native_type.__new__ is object.__new__
                and type(original_init) is types.FunctionType and original_init.__closure__ is None,
                "captured native loader constructor changed")
        def admit_producer(original):
            return admit_current_manifest(original, descriptor, self.expected_hepta, self._core.sources)
        requests = []
        for path in paths:
            raw = read(path)
            requests.append((path, raw, self._registered_checks(path, raw, admit_producer)))
        thread = threading.get_ident()
        allocated = []
        def construct(path, raw, metadata):
            active, callbacks = True, 0
            def admit_loader(actual_path, actual_raw, actual_metadata):
                nonlocal callbacks
                require(active and threading.get_ident() == thread and callbacks == 0,
                        "current native loading callback escaped its synchronous operation")
                require(actual_path == path and actual_raw == raw and actual_metadata == metadata
                        and read(path) == raw
                        and self._registered_checks(path, raw, admit_producer) == metadata,
                        "loader input differs from the actual admitted current member")
                callbacks += 1
            # Keep the original class, exceptions, constructor code and mapping
            # program. Only this per-member globals copy changes its callback.
            namespace = dict(original_init.__globals__, _admit_current_custody=admit_loader)
            constructor = types.FunctionType(original_init.__code__, namespace,
                                             original_init.__name__, original_init.__defaults__)
            constructor.__kwdefaults__ = original_init.__kwdefaults__
            result = object.__new__(native_type)
            allocated.append(result)
            try:
                constructor(result, path, manifest_sha256=pin(raw)["sha256"])
                require(callbacks == 1, "original loader did not admit exactly one current member")
            finally:
                active = False
        try:
            for request in requests:
                construct(*request)
            self._recheck()
            require(self._core.descriptor == descriptor and runtime_identity() == identities
                    and all(read(path) == raw and self._registered_checks(path, raw, admit_producer) == metadata
                            for path, raw, metadata in requests),
                    "current member custody changed before returning mapped code")
            return tuple(allocated)
        except BaseException as failure:
            cleanup_errors = []
            for result in reversed(allocated):
                if getattr(result, "_address", None) is not None:
                    try:
                        original_close(result)
                    except BaseException as error:
                        cleanup_errors.append(error)
            if cleanup_errors:
                raise BaseExceptionGroup("current loading failed and mappings could not all close",
                                         [failure, *cleanup_errors]) from failure
            raise
