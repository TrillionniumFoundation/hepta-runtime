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
import types

SELF = "scripts/public_current_member_compiler.py"
BINDING = "native/runtime_mcp_sources.json"
CURRENT = "scripts/public_hia_service_compiler.py"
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


def project_manifest(original, buffer_profile):
    """Declare an original buffer profile; native compilation already occurred."""
    require(type(buffer_profile) is str and buffer_profile in BUFFER_PROFILES,
            "unknown original public buffer profile")
    require(original.get("schema") == "hepta.runtime.native-module.v1"
            and original.get("abi") == ABI and original.get("target") == "linux-x86_64"
            and original.get("qualification") == "original_native_cold_admission"
            and original.get("standalone") is None
            and original.get("buffer_profile") == "history.v1"
            and tuple(original.get(k) for k in CAPACITIES) == BUFFER_PROFILES["history.v1"],
            "complete original current compilation declaration differs")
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
                 compiler_profile=COMPILER_PROFILE):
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
        self.binding_raw = read(self.runtime / BINDING)
        self.binding = json.loads(self.binding_raw, object_pairs_hook=unique)
        require(self.binding.get("schema") == "hepta.runtime.public-source-closure.v2"
                and type(self.binding.get("sources")) is dict
                and {SELF, CURRENT, compiler_profile, LEGACY_BUILD, LEGACY_LOADER, SOURCE_RELATION,
                     LEGACY_BUILD_FIXTURE} <= self.binding["sources"].keys(),
                "current member bridge or original source is absent from the full source binding")
        self.runtime_tuple = self.check_runtime()
        self.captured = {name: read(self.runtime / name)
                         for name in (SELF, CURRENT, compiler_profile, LEGACY_BUILD, LEGACY_LOADER,
                                      SOURCE_RELATION, LEGACY_BUILD_FIXTURE)}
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
        self._core = module.CurrentServiceCompiler(
            self.runtime, hepta, cold, self.area, compiler_profile=compiler_profile)
        self.identity, self.hepta, self.root = self._core.identity, self._core.hepta, self._core.root
        require({key: self.identity[key] for key in ("commit", "tree")} == self.expected_hepta,
                "current member compiler differs from the selected current source")
        derived, proof = rebase_loader(self.captured[LEGACY_LOADER], self.identity["commit"])
        self._loader = source_module("_current_public_native_loader_" + token,
                                     self.runtime / LEGACY_LOADER, derived)
        require(self._loader.BUFFER_PROFILES == old.BUFFER_PROFILES == BUFFER_PROFILES,
                "all seven original loader capacity profiles must agree")
        self.manifests = {}
        self.loader_relation = {
            "schema": "hepta.runtime.current-public-loader-relation.v1",
            **proof, "compiler_dependency": self.identity,
            "cold_admission": pin(read(self.area / "COMPILER_ADMISSION.json")),
            "runtime_source": self.runtime_tuple, "source_binding": pin(self.binding_raw),
            "original_builder_source": pin(original_build),
            "current_builder_source": pin(self.captured[LEGACY_BUILD]),
            "complete_original_builder_inverse_exact": True,
            "runtime_native_loader_source_changed": False, "public_behavior_qualified": False,
        }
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
        return self._core.compiler

    @property
    def compiler_sha256(self):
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

    def _compile_admitted(self, name, source_path, source_raw, buffer_profile):
        self._recheck()
        # compile_stage receives source bytes only; capacity declarations are not
        # compiler inputs. Preserve its complete original history-profile receipt.
        original_path = self._core.compile(name, source_path, standalone=None,
                                          buffer_profile="history.v1")
        original_raw = read(original_path)
        original = json.loads(original_raw, object_pairs_hook=unique)
        require(original["compiler_commit"] == self.identity["commit"]
                and original["compiler_sha256"] == self.compiler_sha256
                and original["source_sha256"] == pin(source_raw)["sha256"],
                "actual current native compilation identity differs")
        projected = project_manifest(original, buffer_profile)
        target = original_path.parent / "current-public.manifest.json"
        write(target, encode(projected))
        record = {
            "schema": "hepta.runtime.current-public-member.v1", "name": name,
            "runtime_source": self.runtime_tuple, "compiler_dependency": self.identity,
            "original_native_manifest": {"path": str(original_path), **pin(original_raw)},
            "public_manifest": {"path": str(target), **pin(read(target))},
            "original_build_receipt": pin(read(original_path.parent / "build.json")),
            "source": pin(read(original_path.parent / projected["source"])),
            "image": pin(read(original_path.parent / projected["image"])),
            "buffer_profile": buffer_profile, "all_seven_original_profiles_preserved": True,
            "complete_original_compilation_manifest_inverse_exact": True,
            "native_compilation_executed": True, "native_behavior_executed": False,
            "public_behavior_qualified": False, "whole_public_graph_current": False,
        }
        require(read(source_path) == source_raw and record["source"] == pin(source_raw)
                and record["image"]["sha256"] == projected["image_sha256"],
                "native member source or image changed")
        write(original_path.parent / "CURRENT_PUBLIC_MEMBER.json", encode(record))
        self.manifests[str(target)] = record
        self._recheck()
        return target

    def open_module(self, manifest_path):
        """Load only an actually compiled member of this admitted current build."""
        self._recheck()
        path = Path(manifest_path).absolute()
        require(str(path) in self.manifests, "manifest was not produced by this current compiler")
        record = self.manifests[str(path)]
        raw = read(path)
        require(pin(raw) == {k: record["public_manifest"][k] for k in ("bytes", "sha256")},
                "current member manifest changed")
        original_path = Path(record["original_native_manifest"]["path"])
        original_raw = read(original_path)
        require(pin(original_raw) == {k: record["original_native_manifest"][k]
                                      for k in ("bytes", "sha256")}
                and pin(read(path.parent / "build.json")) == record["original_build_receipt"],
                "original native compile receipt changed")
        metadata = json.loads(raw, object_pairs_hook=unique)
        original = json.loads(original_raw, object_pairs_hook=unique)
        require(metadata == project_manifest(original, record["buffer_profile"])
                and metadata["compiler_commit"] == self.identity["commit"]
                and metadata["compiler_sha256"] == self.compiler_sha256
                and pin(read(path.parent / metadata["source"])) == record["source"]
                and pin(read(path.parent / metadata["image"])) == record["image"],
                "current public member source/image relation differs")
        # This executes the original complete sealing/mapping/source/ABI checks;
        # only its literal compiler identity was rebound after complete cold admission.
        return self._loader.NativeModule(path, manifest_sha256=pin(raw)["sha256"])
