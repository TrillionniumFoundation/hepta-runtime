# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep the complete preceding public graph behind an exact source relation.

New public modules have a separate, complete byte/mode tuple.  The old readers
still see all 1,554 current-catalog sources, and their original nested reader
still sees all 1,539 inode sources.  This relation admits source inputs only;
it does not transfer any old native, install, or public qualification to them.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile


SELF = "scripts/hia_native_public_source.py"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
# Replaced only by the author after the complete HIA + service tuple is fixed.
MAP_PIN = {'bytes': 1033535, 'sha256': '012e6c8652e83169fff570282d62dcdde8a244bd53b8716002d743d60da71916'}
BINDING = "native/runtime_mcp_sources.json"
BUILDER = "scripts/public_nine_build.py"
REPLACEMENTS = ("scripts/hia_native_runtime_mcp_build.py", "src/mcp/hia_tool_catalog.json",
                "scripts/hia_native_build.py")
REGISTRY_CHECK = "scripts/hia_native_compact_dispatch_registry.py"
CATALOG_PRIOR = "authoring/public_hia_worker_v1/public_base/src/mcp/hia_tool_catalog.json"
PRIOR_ROOT = "authoring/public_hia_worker_v1/public_base/"
PRIOR_BINDING_PIN = {"bytes": 327818,
    "sha256": "15e70039a539089dcce04b6b4ffe84a2ba9d53d450c435b1ba88ed5cc88f4ebc"}
PRIOR_BUILDER_PIN = {"bytes": 44684,
    "sha256": "d86a9ecfe1c5d343d367c1a41cb8128306b1fb7e057380908fd1cbf32597f337"}
PRIOR_COUNT = 1554
INODE_PROFILE = "tests/hia_native/historical_public58/INODE_PROJECTION.json"
INODE_PROFILE_PIN = {"bytes": 162623,
    "sha256": "0552a7f6896d6eb65ae6fae89f0a40e2b9a9e47dd2d61c39b93e9abf1d12f139"}
PROFILE = "hepta.runtime.public-hia-service-source-relation.v1"
DATA_SUFFIXES = frozenset({".json", ".md", ".txt", ".pseudo"})


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pin(raw, mode):
    return {**identity(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), "mode": mode}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def checked(root, name, expected=None, mode=None):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts
            and relative.as_posix() == name, "public source path escaped")
    path = root / relative
    for parent in (path, *path.parents):
        if parent == root.parent:
            break
        require(not parent.is_symlink(), "public source path is a symlink: " + name)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), "public source is not a regular file: " + name)
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                       s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    # A regular pathname can become a FIFO or symlink after metadata capture.
    # Bind every read to the checked descriptor and retain the original stamp.
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before),
                "public source changed before read: " + name)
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
                and stamp(path.lstat()) == stamp(before),
                "public source changed during read: " + name)
    finally:
        os.close(descriptor)
    actual_mode = stat.S_IMODE(before.st_mode)
    if expected is not None:
        actual = pin(raw, actual_mode)
        require(all(actual.get(key) == value for key, value in expected.items()),
                "complete public source identity differs: " + name)
    if mode is not None:
        require(actual_mode == mode, "public source mode differs: " + name)
    return raw, actual_mode


def relation(root):
    raw, _ = checked(root, MAP, MAP_PIN, 0o644)
    value = json.loads(raw)
    require(value.get("schema") == PROFILE, "complete public source profile differs")
    require(value.get("prior_binding") == PRIOR_BINDING_PIN
            and value.get("prior_builder") == PRIOR_BUILDER_PIN
            and value.get("prior_source_count") == PRIOR_COUNT,
            "complete prior public domain changed")
    require(value.get("historical_admission_only") is True
            and all(value.get(key) is False for key in (
                "current_product_qualified", "historical_pass_relabelled",
                "whole_runtime_replaced", "old_stack_removal_qualified", "production_activated")),
            "source admission was relabelled as product qualification")
    require(type(value.get("additions")) is dict and value["additions"],
            "complete added source tuple is missing")
    require(type(value.get("builder_changes")) is list and value["builder_changes"],
            "exact default builder source transformation is missing")
    replacements = value.get("replacement_files")
    require(type(replacements) is dict and set(replacements) == set(REPLACEMENTS),
            "complete explicit entrypoint replacement domain differs")
    for name, replacement in replacements.items():
        require(type(replacement) is dict
                and set(replacement) == {"prior", "current", "fixture", "changes"}
                and replacement["fixture"] == (CATALOG_PRIOR if name == "src/mcp/hia_tool_catalog.json"
                                                else PRIOR_ROOT + name)
                and type(replacement["changes"]) is list and replacement["changes"],
                "complete explicit entrypoint relation differs: " + name)
        require(replacement["fixture"] in value["additions"],
                "complete retained entrypoint fixture is missing: " + name)
    require(set(value["additions"]).isdisjoint({SELF, MAP, BINDING, BUILDER, *REPLACEMENTS}),
            "source relation includes a recursive or replacement member")
    return value


def source_paths(root):
    return [SELF, MAP, *sorted(relation(Path(root).resolve(strict=True))["additions"])]


def derive_builder(original, mapping):
    require(identity(original) == PRIOR_BUILDER_PIN, "complete prior builder differs")
    current = original.decode()
    changes = mapping["builder_changes"]
    for change in changes:
        require(type(change) is list and len(change) == 2
                and all(type(part) is str and part for part in change),
                "default builder transform entry differs")
        old, new = change
        require(current.count(old) == 1, "default builder transform anchor differs")
        current = current.replace(old, new, 1)
    inverse = current
    for old, new in reversed(changes):
        require(inverse.count(new) == 1, "default builder inverse anchor differs")
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == original, "complete default builder inverse differs")
    require(identity(current.encode()) == mapping["current_builder"],
            "complete current default builder differs")
    return current.encode()


def derive_replacement(original, replacement, name):
    require(identity(original) == replacement["prior"],
            "complete prior entrypoint differs: " + name)
    current = original.decode()
    changes = replacement["changes"]
    for change in changes:
        require(type(change) is list and len(change) == 2
                and all(type(part) is str and part for part in change),
                "entrypoint transform entry differs: " + name)
        old, new = change
        require(current.count(old) == 1, "entrypoint transform anchor differs: " + name)
        current = current.replace(old, new, 1)
    inverse = current
    for old, new in reversed(changes):
        require(inverse.count(new) == 1, "entrypoint inverse anchor differs: " + name)
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == original, "complete entrypoint inverse differs: " + name)
    require(identity(current.encode()) == replacement["current"],
            "complete current entrypoint differs: " + name)
    return current.encode()


def prior_path(name, mapping):
    if name == BUILDER:
        return PRIOR_ROOT + name
    replacement = mapping["replacement_files"].get(name)
    return replacement["fixture"] if replacement is not None else name


def preflight_source_metadata(root, mapping, original, modes):
    """Reject impossible inputs before the unchanged complete capture passes.

    This is only a refusal filter: every accepted source still goes through all
    original descriptor captures, byte identities, and complete derivations.
    No metadata observation or source bytes are cached for those captures.
    """
    def required(name, expected=None, mode=None):
        observed = (root / name).lstat()
        require(stat.S_ISREG(observed.st_mode),
                "public source is not a regular file: " + name)
        if expected is not None and "bytes" in expected:
            require(observed.st_size == expected["bytes"],
                    "complete public source size differs: " + name)
        if expected is not None and "mode" in expected:
            require(stat.S_IMODE(observed.st_mode) == expected["mode"],
                    "public source mode differs: " + name)
        if mode is not None:
            require(stat.S_IMODE(observed.st_mode) == mode,
                    "public source mode differs: " + name)

    for name, expected in mapping["additions"].items():
        required(name, expected)
    for name, expected in original["sources"].items():
        required(prior_path(name, mapping), expected, modes[name])
    for name, replacement in mapping["replacement_files"].items():
        required(name, replacement["current"], modes[name])
    for name in (SELF, MAP):
        required(name, mode=0o644)


def inspected(root):
    root = Path(root).resolve(strict=True)
    mapping = relation(root)
    original_raw, _ = checked(root, PRIOR_ROOT + BINDING, PRIOR_BINDING_PIN, 0o644)
    original = json.loads(original_raw)
    require(original.get("schema") == "hepta.runtime.public-source-closure.v2"
            and type(original.get("sources")) is dict
            and len(original["sources"]) == PRIOR_COUNT,
            "complete prior public source manifest differs")
    require(not (set(mapping["additions"]) & set(original["sources"])),
            "added public source replaced an original input")
    old_builder, _ = checked(root, PRIOR_ROOT + BUILDER, PRIOR_BUILDER_PIN, 0o644)
    expected_builder = derive_builder(old_builder, mapping)
    current_builder, _ = checked(root, BUILDER, mapping["current_builder"], 0o644)
    require(current_builder == expected_builder, "complete builder derivation differs")
    inode_raw, _ = checked(root, INODE_PROFILE, INODE_PROFILE_PIN, 0o644)
    inode = json.loads(inode_raw)
    require(len(inode["current_bound_modes"]) == 1539
            and len(inode["current_native_sources"]) == 296,
            "original inode source/mode domain differs")
    modes = {name: inode["current_bound_modes"].get(name, 0o644)
             for name in original["sources"]}
    preflight_source_metadata(root, mapping, original, modes)
    observed = {}
    for name, replacement in mapping["replacement_files"].items():
        require(name in original["sources"]
                and original["sources"][name] == replacement["prior"],
                "entrypoint prior identity is not its original source pin: " + name)
        retained, _ = checked(root, replacement["fixture"], replacement["prior"], modes[name])
        current, mode = checked(root, name, replacement["current"], modes[name])
        require(current == derive_replacement(retained, replacement, name),
                "complete entrypoint derivation differs: " + name)
        observed[name] = pin(current, mode)
    for name, expected in mapping["additions"].items():
        require(set(expected) == {"bytes", "sha256", "git_blob", "mode"},
                "complete added source pin is missing: " + name)
        raw, mode = checked(root, name, expected)
        observed[name] = pin(raw, mode)
    for name, expected in original["sources"].items():
        selected = prior_path(name, mapping)
        raw, mode = checked(root, selected, expected, modes[name])
        observed[selected] = pin(raw, mode)
    for name in (SELF, MAP):
        raw, mode = checked(root, name, mode=0o644)
        observed[name] = pin(raw, mode)
    native = sorted(name for name in mapping["additions"]
                    if name.startswith("native/") and Path(name).suffix not in DATA_SUFFIXES)
    require(native == mapping.get("native_implementation_additions"),
            "complete added native implementation domain differs")
    require(set(mapping["additions"]) >= {PRIOR_ROOT + BUILDER, PRIOR_ROOT + BINDING},
            "complete preceding source fixtures are missing from the new domain")
    return mapping, original, modes, observed


def registry_module(root, mapping):
    require(REGISTRY_CHECK in mapping["additions"], "current source registry checker is unbound")
    raw, _ = checked(root, REGISTRY_CHECK, mapping["additions"][REGISTRY_CHECK])
    path = root / REGISTRY_CHECK
    spec = importlib.util.spec_from_file_location("current_native_source_registry", path)
    module = importlib.util.module_from_spec(spec)
    # A matching timestamp/size .pyc is not part of the admitted source tuple.
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def bind_sources(root):
    root = Path(root).resolve(strict=True)
    mapping, original, _, _ = inspected(root)
    value = copy.deepcopy(original)
    names = set(original["sources"]) | set(mapping["additions"]) | {SELF, MAP}
    value["sources"] = {name: identity(checked(root, name)[0]) for name in sorted(names)}
    # Derive the current registration from selected frontend and build tables;
    # the retained source manifest describes only its own preceding graph.
    checker = registry_module(root, mapping)
    registration = checker.source_registry(root)
    value["source_registration"] = registration
    value["current_layout"] = checker.current_layout(root, value["current_layout"], registration)
    value["current_catalog_validator"] = checker.verify_current_validator(root)
    value["public_hia_service_extension"] = {
        "schema": PROFILE, "source_relation": MAP_PIN,
        "retained_public_source_binding": PRIOR_BINDING_PIN,
        "retained_public_source_count": PRIOR_COUNT,
        "whole_original_builder_inverse_exact": True,
        "whole_original_entrypoint_inverses_exact": sorted(name for name in mapping["replacement_files"] if name.endswith(".py")),
        "whole_original_file_inverses_exact": sorted(mapping["replacement_files"]),
        "new_native_implementation_sources": mapping["native_implementation_additions"],
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "whole_runtime_replaced": False,
        "old_stack_removal_qualified": False, "production_activated": False}
    return encoded(value)


def verify_current(root):
    root = Path(root).resolve(strict=True)
    expected = bind_sources(root)
    actual, _ = checked(root, BINDING, mode=0o644)
    require(actual == expected, "complete current public source binding replay differs")
    return {"schema": PROFILE, "source_relation": MAP_PIN,
            "current_binding": identity(actual), "prior_source_count": PRIOR_COUNT,
            "whole_original_builder_inverse_exact": True,
            "historical_admission_only": True, "current_product_qualified": False}


def materialize_prior(root, view):
    root = Path(root).resolve(strict=True)
    verify_current(root)
    mapping, original, modes, observed = inspected(root)
    view = Path(view).resolve(strict=True)
    require(not any(view.iterdir()), "preceding public source view must be empty")
    for name, expected in original["sources"].items():
        selected = prior_path(name, mapping)
        raw, mode = checked(root, selected, expected, modes[name])
        path = view / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(mode)
    path = view / BINDING
    path.write_bytes(checked(root, PRIOR_ROOT + BINDING, PRIOR_BINDING_PIN, 0o644)[0])
    path.chmod(0o644)
    return original["sources"], modes, observed, mapping


def recheck(root, view, snapshot):
    sources, modes, observed, _ = snapshot
    for name, expected in sources.items():
        checked(view, name, expected, modes[name])
    checked(view, BINDING, PRIOR_BINDING_PIN, 0o644)
    for name, expected in observed.items():
        checked(root, name, expected)
    verify_current(root)


def verify_prior(root, original_verifier):
    root = Path(root).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="hia-public-prior-") as temporary:
        view = Path(temporary).resolve()
        snapshot = materialize_prior(root, view)
        result = original_verifier(view)
        recheck(root, view, snapshot)
    return result


def build_prior_dependencies(root, build, folder, original_builder, original_verifier):
    root = Path(root).resolve(strict=True)
    view = folder / "public-hia-service-prior-public-source"
    view.mkdir(parents=True, exist_ok=False)
    snapshot = materialize_prior(root, view)
    original_verifier(view)
    result = original_builder(view, build, folder)
    recheck(root, view, snapshot)
    return result


def historical_projection(root, original_reader):
    """Run the unchanged catalog/SSH admission on a complete physical old view."""
    root = Path(root).resolve(strict=True)
    current_raw, current_mode = checked(root, BINDING, mode=0o644)
    with tempfile.TemporaryDirectory(prefix="hia-public-historical-input-") as temporary:
        view = Path(temporary).resolve()
        snapshot = materialize_prior(root, view)
        _, _, _, mapping = snapshot
        added_native = set(mapping["native_implementation_additions"])
        additional_observed = {}
        # Keep every other native input, including unknown non-HIA suffixes,
        # for the original exhaustive SSH/domain check.  No suffix is hidden.
        native_files = [path for path in (root / "native").rglob("*") if not path.is_dir()]
        for path in native_files:
            name = path.relative_to(root).as_posix()
            if name in added_native or name == BINDING or (view / name).exists():
                continue
            raw, mode = checked(root, name)
            destination = view / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
            destination.chmod(mode)
            additional_observed[name] = pin(raw, mode)
        raw, mode = checked(root, INODE_PROFILE, INODE_PROFILE_PIN, 0o644)
        destination = view / INODE_PROFILE
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        destination.chmod(mode)
        restored, excluded, report = original_reader(view)
        # The nested original reader sees the retained entrypoint already.
        # Restore that physical file in the final outer historical projection,
        # while preserving every older builder/binding restoration it returned.
        for name, replacement in mapping["replacement_files"].items():
            raw, _ = checked(root, replacement["fixture"], replacement["prior"])
            require(name not in restored or restored[name] == raw,
                    "entrypoint restoration collided with preceding relation: " + name)
            restored[name] = raw
        for name in added_native:
            raw, mode = checked(root, name, mapping["additions"][name])
            require(name not in excluded, "added native member collided with preceding exclusion")
            excluded[name] = pin(raw, mode)
        recheck(root, view, snapshot)
        for name, expected in additional_observed.items():
            checked(root, name, expected)
            checked(view, name, expected)
    report = {**report, "public_extension_prior_binding": report["current_binding"],
              "current_binding": pin(current_raw, current_mode),
              "source_profile": "current-public-hia-service-v1",
              "public_extension_source_relation": {**MAP_PIN, "mode": 0o644},
              "public_extension_prior_source_count": PRIOR_COUNT,
              "excluded_current_native_files": dict(sorted(excluded.items())),
              "current_native_sources": len([name for name in native_files if name.suffix == ".hepta"]),
              "current_non_hia_implementation_sources": len([
                  name for name in native_files if name.suffix not in DATA_SUFFIXES | {".hepta"}])}
    return restored, excluded, report
