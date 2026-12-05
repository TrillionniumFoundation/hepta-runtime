"""Schedule unchanged native qualification work after the original cold owner.

The workflow inverse below supplies historical admission inputs only. It does
not qualify this launcher or the current workflows: their controls and actual
CI execution are separate evidence. No frozen reader, deadline or assertion is
replaced. Scheduling logs live outside the native build's sealed inventory.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time


SELF = ".github/scripts/hia_native_prepare.py"
MAP = ".github/scripts/hia_native_prepare_projection.json"
PRODUCT_MAP = ".github/scripts/hia_runtime_product_source_relation.json"
PRODUCT_MAP_PIN = {"bytes": 5936, "sha256": "2b2976f8432aa2decaecf689c88102b8c7662da1510695cb4daf244447c1734f",
                   "git_blob": "673eb83b014825cd818c06dd900974c3c1a8fe57"}
HELPER_PRODUCT_MAP = ".github/scripts/hia_runtime_helper_source_relation.json"
HELPER_PRODUCT_MAP_PIN = {'bytes': 7546, 'sha256': '6d0a611d4a43b20762509f9c68654d7342d6c81cd99dbbff258193517733ce17', 'git_blob': 'a0b04e5036de3061498d6b2a7504e903173b983b'}
UNION_MAP = '.github/scripts/hia_native_prepare_current_source_relation.json'
UNION_MAP_PIN = {'bytes': 232614, 'sha256': 'a2f9b69bbf4c8142a53093083c73fdca22aee671c9131628c052cb157dd46bf7', 'git_blob': '9a0e90f1e8e58be5488797b99c76f1f20970f644', 'mode': 420}

FUSION_PRODUCT_MAP = ".github/scripts/hia_runtime_fusion_source_relation.json"
FUSION_PRODUCT_MAP_PIN = {"bytes": 33637, "sha256": "863f28f5001455db801ca6e824ed253decd7017a99250e19248094e1513f4330",
                          "git_blob": "ad85ea974c21177208d5b8aa763ed128c976d733"}
SCOPED_PROOF_MAP = ".github/scripts/hia_runtime_scoped_proof_source_relation.json"
SCOPED_PROOF_MAP_PIN = {'bytes': 7687, 'sha256': 'b3ab27f2c455cc4faa514f5043a8a0816db89b02a7902884947cd0c6f337b05c', 'git_blob': '591670f2886907261fbfb94612f56dc67b03556f'}
CATALOG = "src/mcp/hia_tool_catalog.json"
CATALOG_REFERENCE = "tests/fixtures/hia_protocol_reference_catalog_d022649.json"
CATALOG_CURRENT_PIN = {"bytes": 233965, "sha256": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26",
                       "git_blob": "9e9df0c266e0d7d5e2c16ad30938b4eb55cbffe5", "mode": 0o644}
CATALOG_REFERENCE_PIN = {"bytes": 233965, "sha256": "b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd",
                         "git_blob": "2cb355307a6a8fcd0b95bf3f42147ae5a9be5857", "mode": 0o644}
CATALOG_TESTS = "src/mcp/hia_contract_tests.rs"
CATALOG_TESTS_REFERENCE = "tests/fixtures/hia_contract_tests_reference_491884.rs"
CATALOG_TESTS_CURRENT_PIN = {"bytes": 11847, "sha256": "88dd6477e6f2b86180781596aa73fb3723959888e6c24c49de0e20e9ca17025b",
                             "git_blob": "ae26f785a84587a9f6e5b1303ead438e7b068c12", "mode": 0o644}
CATALOG_TESTS_REFERENCE_PIN = {"bytes": 10387, "sha256": "0b20969043674adef9aabfb7c32de9b50a3ff37b9548379724eeb5aaad517bbc",
                               "git_blob": "32c0f791934f6f38bf6b76e541b9e94706c36000", "mode": 0o644}
JOINT_PRODUCT_MAP = ".github/scripts/hia_runtime_joint_source_relation.json"
JOINT_PRODUCT_MAP_PIN = {"bytes": 62849, "sha256": "cd25d41d777cd7073090593ced6d08fc9225a588e21a2c853614df070367cfb7",
                         "git_blob": "bf293e77b2f182c216f93f4d559fb5d2ca56760c"}
JOINT_EXTRA_INPUTS = {"src/main.rs", "src/mcp/runtime/config.rs", "src/mcp/hia_provider.rs",
                      "src/mcp/hia_tool_catalog.json"}
PREFIX = "tests/hia_native/historical_public58/"
DIRECTORIES = ("native", "asm", "scripts", "src", "tests", ".github", "authoring",
               "vendor", "runtime_support", "qualification")
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md")
CONTROL_NAMES = (
    "test_migration_target.py", "test_evidence_snapshot.py", "test_native_pipeline.py",
    "test_public_routes_projection.py", "test_batch_recipe_routing.py",
    "test_shell_process_spawn_capture.py",
    "test_batch_public_source.py", "test_batch_input_source_union.py",
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "ordinary relative source path required")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "ordinary source file required: " + str(name))
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)


def file_names(root):
    names = set()
    for name in DIRECTORIES:
        folder = root / name
        if not folder.exists():
            continue
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory required")
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            require(not path.is_symlink(), "source mapping refuses symbolic links")
            if not path.is_dir():
                names.add(path.relative_to(root).as_posix())
    names.update(name for name in ROOT_FILES if (root / name).exists())
    return sorted(names)


def snapshot(root):
    """Hash every original selected byte through retained directory descriptors.

    Each scan is fresh. Directory-relative no-follow opens avoid resolving the
    same ancestor chain for every file; nothing is admitted by a cached digest,
    timestamp alone, or a previous snapshot. The result has the original exact
    name/byte/mode domain and still refuses a changed or redirected source.
    """
    root = root.absolute()
    require(root.resolve(strict=True) == root and root.is_dir(), "ordinary source root required")
    result = {}
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW

    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    def read_file(parent, leaf, name):
        descriptor = os.open(leaf, flags | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "ordinary source file required: " + name)
            sha256 = hashlib.sha256()
            blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
            size = 0
            while chunk := stream.read(1 << 20):
                size += len(chunk)
                sha256.update(chunk)
                blob.update(chunk)
            require(stamp(os.fstat(stream.fileno())) == stamp(before) and size == before.st_size,
                    "source file changed while reading: " + name)
            require(stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "source file replaced while reading: " + name)
        result[name] = {"bytes": size, "sha256": sha256.hexdigest(),
                        "git_blob": blob.hexdigest(), "mode": stat.S_IMODE(before.st_mode)}

    def walk(parent, leaf, prefix):
        descriptor = os.open(leaf, flags | os.O_DIRECTORY, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            with os.scandir(descriptor) as entries:
                names = sorted(entry.name for entry in entries)
            for name in names:
                if name == "__pycache__":
                    continue
                info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                relative = prefix + "/" + name
                if stat.S_ISDIR(info.st_mode):
                    walk(descriptor, name, relative)
                elif Path(name).suffix != ".pyc":
                    require(not stat.S_ISLNK(info.st_mode), "source mapping refuses symbolic links")
                    read_file(descriptor, name, relative)
            require(stamp(os.fstat(descriptor)) == stamp(before)
                    and stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "source directory changed during scan: " + prefix)
        finally:
            os.close(descriptor)

    descriptor = os.open(root, flags | os.O_DIRECTORY)
    try:
        before = os.fstat(descriptor)
        for name in DIRECTORIES:
            folder = root / name
            if folder.exists():
                require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory required")
                if "__pycache__" not in root.parts:
                    walk(descriptor, name, name)
        for name in ROOT_FILES:
            if (root / name).exists():
                read_file(descriptor, name, name)
        require(stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(root.stat()) == stamp(before), "source root changed during scan")
    finally:
        os.close(descriptor)
    return dict(sorted(result.items()))


def write_json(path, value, *, exclusive=True):
    with path.open("x" if exclusive else "w") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def _union_stat_identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _union_identity(path):
    return _union_stat_identity(path.lstat())


def _union_verify_directories(opened):
    for path, (descriptor, identity) in opened.items():
        require(_union_stat_identity(os.fstat(descriptor)) == identity
                and _union_identity(path) == identity
                and path.resolve(strict=True) == path,
                "union input parent changed during complete admission")


def _union_open_directories(source, names, opened):
    paths = {source}
    for name in names:
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts,
                "ordinary relative union source path required")
        path = (source / relative).parent
        while path != source:
            require(path.is_relative_to(source), "union directory escaped source")
            paths.add(path)
            path = path.parent
    _union_verify_directories(opened)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    for path in sorted(paths, key=lambda p: (len(p.parts), str(p))):
        if path in opened:
            continue
        before = _union_identity(path)
        require(path.resolve(strict=True) == path and stat.S_ISDIR(before[2]),
                "union input directory is redirected")
        if path == source:
            descriptor = os.open(path, flags)
        else:
            require(path.parent in opened, "union parent descriptor is absent")
            descriptor = os.open(path.name, flags, dir_fd=opened[path.parent][0])
        try:
            require(_union_stat_identity(os.fstat(descriptor)) == before
                    and _union_identity(path) == before,
                    "union opened directory identity differs")
        except BaseException:
            os.close(descriptor)
            raise
        opened[path] = (descriptor, before)
    _union_verify_directories(opened)


def _union_regular(source, name, opened):
    """Bind complete bytes to the actual descriptor beneath retained parents."""
    path = source / name
    require(path.parent in opened, "union input parent descriptor is absent")
    _union_verify_directories(opened)
    before = _union_identity(path)
    require(path.resolve(strict=True) == path and stat.S_ISREG(before[2]),
            "ordinary union source file required: " + name)
    descriptor = os.open(path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=opened[path.parent][0])
    with os.fdopen(descriptor, "rb") as stream:
        actual = _union_stat_identity(os.fstat(stream.fileno()))
        require(actual == before, "union opened file identity differs: " + name)
        raw = stream.read()
        require(_union_stat_identity(os.fstat(stream.fileno())) == actual
                and len(raw) == actual[6] and _union_identity(path) == actual,
                "union opened file changed while reading: " + name)
    _union_verify_directories(opened)
    return raw, stat.S_IMODE(actual[2]), actual


def _union_inverse(current, row, *, base=False):
    target = row["source_base"] if base else row["historical_input"]
    edits = row["base_edits"] if base else row["edits"]
    require(type(edits) is list, "union edits must be an exact sequence")
    decoded, previous_end, shift = [], 0, 0
    for item in edits:
        require(type(item) is dict and set(item) == {"offset", "before", "after"}
                and type(item["offset"]) is int and item["offset"] >= previous_end,
                "union edit order or fields differ")
        try:
            before = base64.b64decode(item["before"], validate=True)
            after = base64.b64decode(item["after"], validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError("union edit encoding differs") from error
        require(before != after and item["offset"] + len(before) <= target["bytes"],
                "union edit exceeds its complete original")
        location = item["offset"] + shift
        require(location >= 0 and current[location:location + len(after)] == after,
                "union inverse segment differs")
        decoded.append((item["offset"], location, before, after))
        previous_end = item["offset"] + len(before)
        shift += len(after) - len(before)
    previous, cursor = bytearray(), 0
    for _, location, before, after in decoded:
        require(location >= cursor, "union current segments overlap")
        previous.extend(current[cursor:location])
        previous.extend(before)
        cursor = location + len(after)
    previous.extend(current[cursor:])
    previous = bytes(previous)
    require(pin(previous) == {name: target[name] for name in ("bytes", "sha256", "git_blob")},
            "union complete original input differs")
    replay, cursor = bytearray(), 0
    for location, _, before, after in decoded:
        require(previous[location:location + len(before)] == before,
                "union forward segment differs")
        replay.extend(previous[cursor:location])
        replay.extend(after)
        cursor = location + len(before)
    replay.extend(previous[cursor:])
    require(bytes(replay) == current and pin(current) ==
            {name: row["current"][name] for name in ("bytes", "sha256", "git_blob")},
            "union complete current forward replay differs")
    return previous


COMPLETE_SOURCE_READER = '.github/scripts/hia_native_prepare_complete_source.py'
COMPLETE_SOURCE_MAP = '.github/scripts/hia_native_prepare_complete_source_relation.json'
COMPLETE_SOURCE_READER_PIN = {'bytes': 20880, 'sha256': 'c343dfdaff67fbd307a8fca7fcba0c1fc49f3c55ddb9f5244cb535c4b31ccf00', 'git_blob': '8f3cb0764f82336c268ef68e879e14f05f7bfcc8', 'mode': 420}


def _complete_source_inputs(source):
    """Load the fixed complete reader only from its descriptor-verified bytes."""
    source = source.absolute()
    path = source / COMPLETE_SOURCE_MAP
    if not path.exists() and not path.is_symlink():
        return None
    opened = {}
    try:
        _union_open_directories(source, {COMPLETE_SOURCE_MAP, COMPLETE_SOURCE_READER}, opened)
        raw, mode, initial = _union_regular(source, COMPLETE_SOURCE_READER, opened)
        require(initial[3] == 1 and len(raw) <= 65536
                and {**pin(raw), "mode": mode} == COMPLETE_SOURCE_READER_PIN,
                "complete source reader fixed identity differs")
        import importlib.util
        spec = importlib.util.spec_from_file_location("hia_complete_source_reader", source / COMPLETE_SOURCE_READER)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(source / COMPLETE_SOURCE_READER), "exec"), module.__dict__)
        restored, relation, evidence = module.capture(source)
        require(_union_identity(source / COMPLETE_SOURCE_READER) == initial,
                "complete source reader changed during admission")
        _union_verify_directories(opened)
        evidence["executing_source_reader"] = {**pin(raw), "mode": mode}
        evidence["executing_source_reader_identity"] = list(initial)
        evidence["executing_source_reader_parents"] = {str(p): list(v) for p, (_, v) in sorted(opened.items())}
        return restored, relation, evidence
    finally:
        for descriptor, _ in opened.values():
            os.close(descriptor)


def _union_source_inputs(source):
    """Admit one fixed complete current tuple; old relations stay independently fixed."""
    complete = _complete_source_inputs(source)
    if complete is not None:
        return complete
    source = source.absolute()
    path = source / UNION_MAP
    if not path.exists() and not path.is_symlink():
        return None
    opened = {}
    try:
        _union_open_directories(source, {UNION_MAP}, opened)
        raw, mode, initial = _union_regular(source, UNION_MAP, opened)
        require({**pin(raw), "mode": mode} == UNION_MAP_PIN,
                "complete frozen union input relation changed")
        def unique(pairs):
            value = {}
            for name, item in pairs:
                require(name not in value, "duplicate union relation field")
                value[name] = item
            return value
        relation = json.loads(raw, object_pairs_hook=unique)
        require(set(relation) == {"schema", "source_base_commit", "source_base_tree",
            "current_product_source_commit", "historical_input_commit", "retained_authorities",
            "files", "scope"}
            and relation["schema"] == "hepta.runtime.current-source-historical-input-relation.v1"
            and relation["scope"] == {"historical_admission_only": True,
                "current_product_qualified": False, "current_workflow_qualified": False,
                "historical_pass_relabelled": False, "production_activated": False},
            "union input relation scope changed")
        authorities = relation["retained_authorities"]
        require(set(authorities) == {MAP, PRODUCT_MAP, HELPER_PRODUCT_MAP, FUSION_PRODUCT_MAP},
                "union retained authority inventory differs")
        require(authorities[FUSION_PRODUCT_MAP] == {**FUSION_PRODUCT_MAP_PIN, "mode": 0o644},
                "union frozen fusion authority differs")
        names = set(relation["files"]) | set(authorities) | {UNION_MAP}
        _union_open_directories(source, names, opened)
        identities = {UNION_MAP: initial}
        authority_values = {}
        for name, expected in authorities.items():
            payload, actual_mode, identities[name] = _union_regular(source, name, opened)
            require({**pin(payload), "mode": actual_mode} == expected,
                    "complete retained union authority changed: " + name)
            authority_values[name] = json.loads(payload, object_pairs_hook=unique)
        workflow = authority_values[MAP]
        helper = authority_values[HELPER_PRODUCT_MAP]
        expected_products = {"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"}
        require(set(helper["files"]) == expected_products and
                relation["historical_input_commit"] == helper["historical_input_commit"] and
                set(relation["files"]) == expected_products | set(workflow["files"]),
                "union complete source tuple inventory differs")
        actual, restored = {}, {}
        for name, row in relation["files"].items():
            require(set(row) == {"domain", "current", "historical_input", "source_base",
                                  "edits", "base_edits"}, "union file relation fields differ")
            expected = (helper["files"][name]["historical_input"] if name in expected_products else
                        {**workflow["files"][name]["historical_input"], "mode": 0o644})
            require(row["historical_input"] == expected and row["domain"] ==
                    ("product" if name in expected_products else "workflow"),
                    "union original input does not match its unchanged retained authority")
            current, actual_mode, identities[name] = _union_regular(source, name, opened)
            actual[name] = {**pin(current), "mode": actual_mode}
            require(actual[name] == row["current"] and
                    actual_mode == row["historical_input"]["mode"] == row["source_base"]["mode"],
                    "current union source tuple differs: " + name)
            restored[name] = _union_inverse(current, row)
            _union_inverse(current, row, base=True)
        for name, identity in identities.items():
            require(_union_identity(source / name) == identity,
                    "union input changed during complete admission: " + name)
        _union_verify_directories(opened)
        return restored, relation, {"relation": pin(raw), "complete_source_tuple": actual,
                                   "relation_mode": mode}


    finally:
        for descriptor, _ in opened.values():
            os.close(descriptor)


def historical_workflows(source):
    current = _union_source_inputs(source)
    if current is not None:
        restored, relation, _ = current
        return {name: raw for name, raw in restored.items()
                if relation["files"][name]["domain"] == "workflow"}
    raw, _ = regular(source, MAP)
    mapping = json.loads(raw)
    require(mapping["schema"] == "hepta.runtime.native-preparation-historical-input-map.v1"
            and mapping["historical_pass_relabelled"] is False
            and mapping["current_workflow_qualified"] is False, "historical-input mapping scope changed")
    restored = {}
    for name, record in mapping["files"].items():
        require(name.startswith(".github/workflows/") and name.endswith(".yml"),
                "only declared current workflow inputs may be mapped")
        current, _ = regular(source, name)
        previous = current
        for edit in reversed(record["edits"]):
            old, new = edit["old"].encode(), edit["current"].encode()
            require(new and previous.count(new) == edit["count"] and edit["count"] > 0,
                    "current workflow edit differs: " + name)
            previous = previous.replace(new, old)
        require(pin(previous) == record["historical_input"], "complete historical workflow input differs: " + name)
        replay = previous
        for edit in record["edits"]:
            old, new = edit["old"].encode(), edit["current"].encode()
            require(old and replay.count(old) == edit["count"], "ambiguous workflow forward edit: " + name)
            replay = replay.replace(old, new)
        require(replay == current, "current workflow forward replay differs: " + name)
        restored[name] = previous
    require(".github/workflows/hia-runtime-native.yml" in restored, "native workflow mapping is missing")
    return restored


# Retain the complete 39-member source relation as a distinct fixed domain.
COMPLETE_FUSION_PRODUCT_MAP = ".github/scripts/hia_runtime_complete_fusion_source_relation.json"
COMPLETE_FUSION_PRODUCT_MAP_PIN = {
    "bytes": 295552,
    "sha256": "f6520549726d1836ac8b698ba1b2401c0aa87d20972aaa8b6ce7ad3b84cf9f3a",
    "git_blob": "602fbe355312dbec61656184695b59045918a5f1"
}
FUSION_DOCS = (
    "docs/PERSISTENT_TERMINALS.md",
    "docs/PTY_AUDIT_EXECUTOR.md",
    "docs/REQUEST_AUDIT_DIAGNOSTIC_WRITER.md",
    "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json",
)
FUSION_CORE = {"src/mcp/runtime/jobs.rs", "src/mcp/server.rs"}


def fusion_regular(root, name):
    """Read one frozen relation member through held, fenced directory FDs.

    Absence is returned only after fencing the retained parent and the missing
    entry. A symlink, hard link, redirected ancestor or changed member refuses.
    This is a fresh full byte read, never a metadata-only content admission.
    """
    relative = Path(name)
    require(not relative.is_absolute() and relative.parts
            and all(part not in (".", "..") for part in relative.parts),
            "ordinary fusion relative path required")
    root = root.absolute()
    require(root.resolve(strict=True) == root and root.is_dir(), "ordinary fusion source root required")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW

    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    first = os.open(root, flags | os.O_DIRECTORY)
    retained = [(first, None, None, os.fstat(first))]
    missing = None
    result = None
    try:
        parent = first
        for component in relative.parts[:-1]:
            try:
                descriptor = os.open(component, flags | os.O_DIRECTORY, dir_fd=parent)
            except FileNotFoundError:
                missing = (parent, component)
                break
            retained.append((descriptor, parent, component, os.fstat(descriptor)))
            parent = descriptor
        else:
            leaf = relative.parts[-1]
            try:
                descriptor = os.open(leaf, flags | os.O_NONBLOCK, dir_fd=parent)
            except FileNotFoundError:
                missing = (parent, leaf)
            else:
                with os.fdopen(descriptor, "rb") as stream:
                    before = os.fstat(stream.fileno())
                    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                            and before.st_size <= 1 << 20, "ordinary bounded fusion member required: " + name)
                    raw = stream.read((1 << 20) + 1)
                    require(len(raw) == before.st_size
                            and stamp(os.fstat(stream.fileno())) == stamp(before)
                            and stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                            "fusion member changed during complete read: " + name)
                    result = (raw, stat.S_IMODE(before.st_mode))
        if missing is not None:
            try:
                os.stat(missing[1], dir_fd=missing[0], follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError("missing fusion member appeared during observation: " + name)
        for descriptor, parent, leaf, before in reversed(retained):
            require(stamp(os.fstat(descriptor)) == stamp(before), "fusion ancestor changed during read: " + name)
            named = os.stat(root, follow_symlinks=False) if parent is None else os.stat(
                leaf, dir_fd=parent, follow_symlinks=False)
            require(stamp(named) == stamp(before), "fusion ancestor binding changed during read: " + name)
        return result
    finally:
        for descriptor, _parent, _leaf, _before in reversed(retained):
            os.close(descriptor)


def fusion_replay(raw, edits, *, reverse):
    source, target = ("current", "native") if reverse else ("native", "current")
    lines = raw.decode("utf-8", "strict").splitlines(keepends=True)
    output, cursor = [], 0
    for edit in edits:
        begin, end = edit[source + "_lines"]
        require(type(begin) is int and type(end) is int and cursor <= begin <= end <= len(lines),
                "fusion line relation is not an ordered complete edit")
        expected = edit[source + "_text"].splitlines(keepends=True)
        require(lines[begin:end] == expected and end - begin == len(expected),
                "fusion complete edit preimage differs")
        output.extend(lines[cursor:begin])
        output.append(edit[target + "_text"])
        cursor = end
    output.extend(lines[cursor:])
    return "".join(output).encode("utf-8")


def fusion_projection(source):
    """Admit the full frozen product layer before the original native inverse.

    Full checkouts prove all 39 changed paths. The original reader's sparse
    domain proves all 35 selected paths and the explicit absence of its four
    excluded documentation paths. Neither profile is a runtime qualification.
    """
    observed = fusion_regular(source, COMPLETE_FUSION_PRODUCT_MAP)
    if observed is None:
        return {}, None
    raw, mode = observed
    require(pin(raw) == COMPLETE_FUSION_PRODUCT_MAP_PIN and mode == 0o644,
            "complete frozen fusion relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.fusion-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "c304650beee3e2544c3dde3e991adafd5a418bc5"
            and relation["current_product_source_tree"] == "d73da09d467039dd152f966e919635e26e869655"
            and relation["native_input_commit"] == "491884d89956953e6d1cc279d14c2794f6056669"
            and relation["native_input_tree"] == "8b90da0e6331d50e43175bccceff96da5ce7f915"
            and relation["historical_admission_only"] is True
            and all(relation[key] is False for key in ("current_product_qualified", "current_workflow_qualified",
                                                        "historical_pass_relabelled", "production_activated")),
            "fusion relation source boundary or scope changed")
    files = relation["files"]
    selected = {name: row for name, row in files.items() if row["selected_by_original_historical_domain"]}
    excluded = sorted(set(files) - set(selected))
    require(len(files) == 39 and len(selected) == 35 and excluded == sorted(FUSION_DOCS)
            and all((name in ROOT_FILES or name.split("/", 1)[0] in DIRECTORIES)
                    == row["selected_by_original_historical_domain"] for name, row in files.items()),
            "fusion relation changes the original reader domain")
    inputs = {name: fusion_regular(source, name) for name in files}
    actual = {name: {**pin(value[0]), "mode": value[1]} if value is not None else None
              for name, value in inputs.items()}
    documentation_present = [inputs[name] is not None for name in FUSION_DOCS]
    require(all(documentation_present) or not any(documentation_present),
            "fusion source has only part of its excluded documentation tuple")
    current = all(actual[name] == row["current"] for name, row in selected.items())
    if current:
        observed_names = sorted(files if all(documentation_present) else selected)
        require(all(actual[name] == files[name]["current"] for name in observed_names),
                "fusion documentation bytes or mode differ")
        inverse = {}
        for name in observed_names:
            row = files[name]
            previous = fusion_replay(inputs[name][0], row["native_to_current_edits"], reverse=True)
            require(({**pin(previous), "mode": inputs[name][1]} == row["native"]
                     if row["native"] is not None else previous == b""),
                    "complete native boundary inverse differs: " + name)
            require(fusion_replay(previous, row["native_to_current_edits"], reverse=False) == inputs[name][0],
                    "complete fusion forward replay differs: " + name)
            if name in selected:
                inverse[name] = previous if row["native"] is not None else None
        profile = "complete-fusion-39" if all(documentation_present) else "original-domain-fusion-35"
    else:
        # A private normalized root retains this relation but has already had
        # every non-core selected member restored to 491884. The unchanged
        # three-input native relation still admits/refuses the exact core tuple.
        require(not any(documentation_present)
                and all(actual[name] == row["native"] for name, row in selected.items() if name not in FUSION_CORE),
                "fusion source tuple differs from its complete frozen boundary")
        inverse = {}
        observed_names = sorted(selected)
        profile = "already-projected-native-members"
    receipt = {
        "relation": pin(raw), "profile": profile,
        "current_product_source_commit": relation["current_product_source_commit"] if current else None,
        "current_product_source_tree": relation["current_product_source_tree"] if current else None,
        "native_input_commit": relation["native_input_commit"], "native_input_tree": relation["native_input_tree"],
        "observed_members": {name: actual[name] for name in observed_names},
        "observed_member_count": len(observed_names),
        "selected_original_domain": sorted(selected), "excluded_original_domain": excluded,
        "excluded_documentation_observed": all(documentation_present),
        "native_boundary_files": {name: row["native"] for name, row in selected.items()},
        "removed_from_private_projection": sorted(name for name, value in inverse.items() if value is None),
        "complete_forward_and_inverse_checked": current,
        "historical_admission_only": True, "current_product_qualified": False,
        "current_workflow_qualified": False, "historical_pass_relabelled": False, "production_activated": False,
    }
    return inverse, receipt


def native_historical_products(source, inverse=None):
    """Map complete reviewed product tuples without qualifying their behavior.

    The original relation and its fixed identity remain unchanged. The helper
    freeze separately binds all three admission inputs, including mod.rs, so
    neither a mixed tuple nor an unreviewed helper registration can fall back
    to the two-file relation.
    """
    inverse = inverse or {}
    def product_bytes(name):
        original, mode = regular(source, name)
        if name in inverse:
            require(inverse[name] is not None, "native core projection removed an original member")
            return inverse[name], mode
        return original, mode

    raw, _ = regular(source, PRODUCT_MAP)
    require(pin(raw) == PRODUCT_MAP_PIN, "complete frozen production input relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "544f9b8fbea31129151d8503cb3d91e8b0d7ee75"
            and relation["historical_input_commit"] == "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62"
            and relation["historical_admission_only"] is True
            and all(relation[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                        "historical_pass_relabelled", "production_activated"))
            and set(relation["files"]) == {"src/mcp/runtime/jobs.rs", "src/mcp/server.rs"},
            "production input relation scope changed")
    helper_raw, _ = regular(source, HELPER_PRODUCT_MAP)
    require(pin(helper_raw) == HELPER_PRODUCT_MAP_PIN, "complete frozen helper input relation changed")
    helper = json.loads(helper_raw)
    require(helper["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and helper["current_product_source_commit"] == "9d6f0f2ffbe70753aa35a5961c0c0b37350f105c"
            and helper["historical_input_commit"] == relation["historical_input_commit"]
            and helper["historical_admission_only"] is True
            and all(helper[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                      "historical_pass_relabelled", "production_activated"))
            and set(helper["files"]) == {"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"}
            and all(helper["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in relation["files"].items()),
            "helper input relation scope changed")
    complete_actual = {}
    for name in helper["files"]:
        current, mode = product_bytes(name)
        complete_actual[name] = {**pin(current), "mode": mode}
    helper_frozen = all(complete_actual[name] == row["current"] for name, row in helper["files"].items())
    legacy_frozen = (all(complete_actual[name] == row["current"] for name, row in relation["files"].items())
                     and complete_actual["src/mcp/mod.rs"] == helper["files"]["src/mcp/mod.rs"]["historical_input"])
    retained = all(complete_actual[name] == row["historical_input"] for name, row in helper["files"].items())
    require(sum((helper_frozen, legacy_frozen, retained)) == 1,
            "production source tuple differs from complete frozen input relations")
    if helper_frozen:
        relation, raw = helper, helper_raw
    frozen = helper_frozen or legacy_frozen
    restored = {}
    actual = {name: complete_actual[name] for name in relation["files"]}
    for name, row in relation["files"].items():
        current, mode = product_bytes(name)
        require({**pin(current), "mode": mode} == actual[name], "production source changed before inverse")
        previous = current
        if frozen:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and previous.count(after) == edit["count"] and edit["count"] > 0,
                        "production complete inverse differs: " + name)
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": mode} == row["historical_input"],
                "complete historical production input differs: " + name)
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and replay.count(before) == edit["count"] and edit["count"] > 0,
                    "production complete forward relation differs: " + name)
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": mode} == row["current"] and (not frozen or replay == current),
                "complete current production forward replay differs: " + name)
        restored[name] = previous
    return restored, {"relation": pin(raw),
                      "source_pair": "frozen-current-" + relation["current_product_source_commit"][:7]
                      if frozen else "retained-6a4b29a",
                      "current_product_source_commit": relation["current_product_source_commit"] if frozen
                      else relation["historical_input_commit"],
                      "relation_current_product_source_commit": relation["current_product_source_commit"],
                      "historical_input_commit": relation["historical_input_commit"],
                      "current_files": actual,
                      "complete_source_tuple": complete_actual,
                      "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
                      "historical_admission_only": True, "current_product_qualified": False,
                      "historical_pass_relabelled": False, "production_activated": False}


def complete_fusion_historical_products(source):
    inverse, fusion = fusion_projection(source)
    products, native = native_historical_products(source, inverse)
    if fusion is None:
        return products, native
    return products, {
        "relation": fusion["relation"],
        "source_pair": "fusion-c304650-via-native-491884" if inverse else "projected-native-members-via-original-core",
        "current_product_source_commit": fusion["current_product_source_commit"],
        "native_input_commit": fusion["native_input_commit"],
        "historical_input_commit": native["historical_input_commit"],
        "fusion_input_relation": fusion, "native_boundary_relation": native,
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def historical_products(source):
    """Map complete reviewed product tuples without qualifying their behavior.

    The original relation and its fixed identity remain unchanged. The helper
    and fusion freezes bind all three admission inputs, including mod.rs. The
    joint candidate also binds its entry point, config, provider and catalog.
    A mixed tuple cannot fall back to an older or smaller relation.
    """
    raw, _ = regular(source, PRODUCT_MAP)
    require(pin(raw) == PRODUCT_MAP_PIN, "complete frozen production input relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "544f9b8fbea31129151d8503cb3d91e8b0d7ee75"
            and relation["historical_input_commit"] == "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62"
            and relation["historical_admission_only"] is True
            and all(relation[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                        "historical_pass_relabelled", "production_activated"))
            and set(relation["files"]) == {"src/mcp/runtime/jobs.rs", "src/mcp/server.rs"},
            "production input relation scope changed")
    helper_raw, _ = regular(source, HELPER_PRODUCT_MAP)
    require(pin(helper_raw) == HELPER_PRODUCT_MAP_PIN, "complete frozen helper input relation changed")
    helper = json.loads(helper_raw)
    require(helper["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and helper["current_product_source_commit"] == "9d6f0f2ffbe70753aa35a5961c0c0b37350f105c"
            and helper["historical_input_commit"] == relation["historical_input_commit"]
            and helper["historical_admission_only"] is True
            and all(helper[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                      "historical_pass_relabelled", "production_activated"))
            and set(helper["files"]) == {"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"}
            and all(helper["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in relation["files"].items()),
            "helper input relation scope changed")
    current_union = _union_source_inputs(source)
    if current_union is not None:
        restored, union, evidence = current_union
        products = {name: raw for name, raw in restored.items()
                    if union["files"][name]["domain"] == "product"}
        actual = {name: evidence["complete_source_tuple"][name] for name in products}
        return products, {
            "relation": evidence["relation"],
            "source_pair": ("frozen-current-union-" + union["current_product_source_commit"][:7]
                            if evidence.get("current_source_observed", True) else "projected-original-inputs"),
            "current_product_source_commit": (union["current_product_source_commit"]
                                              if evidence.get("current_source_observed", True) else None),
            "relation_current_product_source_commit": union["current_product_source_commit"],
            "historical_input_commit": union["historical_input_commit"],
            "current_files": actual, "complete_source_tuple": actual,
            "historical_input_files": {name: union["files"][name]["historical_input"] for name in products},
            "current_union": evidence, "historical_admission_only": True,
            "current_product_qualified": False, "historical_pass_relabelled": False,
            "production_activated": False}
    fusion_raw, _ = regular(source, FUSION_PRODUCT_MAP)
    require(pin(fusion_raw) == FUSION_PRODUCT_MAP_PIN, "complete frozen fusion input relation changed")
    fusion = json.loads(fusion_raw)
    require(fusion["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and fusion["current_product_source_commit"] == "e842026c51466fbdd19ae55c7a6212119f4a764d"
            and fusion["historical_input_commit"] == relation["historical_input_commit"]
            and fusion["historical_admission_only"] is True
            and all(fusion[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                      "historical_pass_relabelled", "production_activated"))
            and set(fusion["files"]) == set(helper["files"])
            and all(fusion["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in helper["files"].items()),
            "fusion input relation scope changed")
    joint_raw, _ = regular(source, JOINT_PRODUCT_MAP)
    require(pin(joint_raw) == JOINT_PRODUCT_MAP_PIN, "complete frozen joint input relation changed")
    joint = json.loads(joint_raw)
    require(joint["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and joint["current_product_source_commit"] == "482afde69201c7afdaf2a3a6b5313c265cbe1e59"
            and joint["historical_input_commit"] == relation["historical_input_commit"]
            and joint["historical_admission_only"] is True
            and all(joint[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                     "historical_pass_relabelled", "production_activated"))
            and set(joint["files"]) == set(helper["files"]) | JOINT_EXTRA_INPUTS
            and all(joint["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in helper["files"].items()),
            "joint input relation scope changed")
    joint_actual = {}
    for name in joint["files"]:
        current, mode = regular(source, name)
        joint_actual[name] = {**pin(current), "mode": mode}
    joint_frozen = all(joint_actual[name] == row["current"] for name, row in joint["files"].items())
    extra_retained = all(joint_actual[name] == joint["files"][name]["historical_input"]
                         for name in JOINT_EXTRA_INPUTS)
    require(joint_frozen or extra_retained,
            "production source tuple differs from complete frozen input relations")
    complete_actual = {}
    for name in helper["files"]:
        current, mode = regular(source, name)
        complete_actual[name] = {**pin(current), "mode": mode}
    helper_frozen = extra_retained and all(complete_actual[name] == row["current"] for name, row in helper["files"].items())
    fusion_frozen = extra_retained and all(complete_actual[name] == row["current"] for name, row in fusion["files"].items())
    legacy_frozen = (extra_retained and all(complete_actual[name] == row["current"] for name, row in relation["files"].items())
                     and complete_actual["src/mcp/mod.rs"] == helper["files"]["src/mcp/mod.rs"]["historical_input"])
    retained = extra_retained and all(complete_actual[name] == row["historical_input"] for name, row in helper["files"].items())
    require(sum((joint_frozen, fusion_frozen, helper_frozen, legacy_frozen, retained)) == 1,
            "production source tuple differs from complete frozen input relations")
    if joint_frozen:
        relation, raw, complete_actual = joint, joint_raw, joint_actual
    elif fusion_frozen:
        relation, raw = fusion, fusion_raw
    elif helper_frozen:
        relation, raw = helper, helper_raw
    frozen = joint_frozen or fusion_frozen or helper_frozen or legacy_frozen
    restored = {}
    actual = {name: complete_actual[name] for name in relation["files"]}
    for name, row in relation["files"].items():
        current, mode = regular(source, name)
        require({**pin(current), "mode": mode} == actual[name], "production source changed before inverse")
        previous = current
        if frozen:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and previous.count(after) == edit["count"] and edit["count"] > 0,
                        "production complete inverse differs: " + name)
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": mode} == row["historical_input"],
                "complete historical production input differs: " + name)
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and replay.count(before) == edit["count"] and edit["count"] > 0,
                    "production complete forward relation differs: " + name)
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": mode} == row["current"] and (not frozen or replay == current),
                "complete current production forward replay differs: " + name)
        restored[name] = previous
    return restored, {"relation": pin(raw),
                      "source_pair": "frozen-current-" + relation["current_product_source_commit"][:7]
                      if frozen else "retained-6a4b29a",
                      "current_product_source_commit": relation["current_product_source_commit"] if frozen
                      else relation["historical_input_commit"],
                      "relation_current_product_source_commit": relation["current_product_source_commit"],
                      "historical_input_commit": relation["historical_input_commit"],
                      "current_files": actual,
                      "complete_source_tuple": complete_actual,
                      "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
                      "historical_admission_only": True, "current_product_qualified": False,
                      "historical_pass_relabelled": False, "production_activated": False}


def historical_catalog(source):
    """Supply the exact catalog and its controls to the historical source copy.

    Both complete byte identities and their one-field inverse are fixed here.
    The original historical reader, reference profile and restored runtime
    catalog remain unchanged; current production keeps the shared native one.
    """
    previous, previous_mode = regular(source, CATALOG_REFERENCE)
    require({**pin(previous), "mode": previous_mode} == CATALOG_REFERENCE_PIN,
            "complete historical catalog fixture changed")
    old = b"MCP, negotiated by existing hepta-runtime rmcp transport"
    new = b"MCP, negotiated by the native HIA JSON-RPC session owner"
    require(previous.count(old) == 1 and new not in previous,
            "historical catalog transport inverse changed")
    replay = previous.replace(old, new, 1)
    require({**pin(replay), "mode": previous_mode} == CATALOG_CURRENT_PIN,
            "complete current catalog forward relation changed")
    current, mode = regular(source, CATALOG)
    actual = {**pin(current), "mode": mode}
    native = actual == CATALOG_CURRENT_PIN
    retained = actual == CATALOG_REFERENCE_PIN
    require(native != retained and current == (replay if native else previous),
            "catalog source differs from the two exact frozen profiles")
    previous_tests, previous_tests_mode = regular(source, CATALOG_TESTS_REFERENCE)
    require({**pin(previous_tests), "mode": previous_tests_mode} == CATALOG_TESTS_REFERENCE_PIN,
            "complete historical catalog controls fixture changed")
    tests, tests_mode = regular(source, CATALOG_TESTS)
    actual_tests = {**pin(tests), "mode": tests_mode}
    require(actual_tests == (CATALOG_TESTS_CURRENT_PIN if native else CATALOG_TESTS_REFERENCE_PIN)
            and (native or tests == previous_tests), "catalog and control source tuple differs")
    return {CATALOG: previous, CATALOG_TESTS: previous_tests}, {
        "schema": "hepta.runtime.catalog-historical-input-relation.v1",
        "source_profile": "current-native" if native else "historical-reference-d022649",
        "current_catalog": actual, "historical_input_catalog": CATALOG_REFERENCE_PIN,
        "reference_fixture": CATALOG_REFERENCE, "reference_commit": "d022649c64b48fb2a43263faf90103a9a8957b94",
        "current_contract_controls": actual_tests, "historical_contract_controls": CATALOG_TESTS_REFERENCE_PIN,
        "contract_controls_fixture": CATALOG_TESTS_REFERENCE,
        "contract_controls_reference_commit": "491884d89956953e6d1cc279d14c2794f6056669",
        "only_catalog_difference": "/transport/protocol" if native else None,
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }



def historical_scoped_proofs(source):
    """Restore only the reviewed proof-binding tuple for old qualification inputs.

    The current provider keeps its installation-bound checker validation. Exact
    inverse and forward replay supply the previous provider, fixture and tests
    only inside the independently inventoried historical source directory.
    """
    complete = _complete_source_inputs(source)
    if complete is not None:
        restored, union, evidence = complete
        names = {"src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs",
                 "src/mcp/hia_scoped_proof_fixture.json"}
        require(names <= set(restored) and all(restored[n] is not None for n in names),
                "complete scoped-proof original input is absent")
        return {n: restored[n] for n in names}, {
            "schema": "hepta.runtime.complete-scoped-proof-historical-input-relation.v1",
            "relation": union["retained_authorities"][SCOPED_PROOF_MAP],
            "source_profile": evidence["profile"],
            "current_binding_source_commit": evidence["current_product_source_commit"],
            "relation_current_binding_source_commit": "5bd5434015f94ac19bf2860bfc78f625914dc1fe",
            "historical_input_commit": "5171da56e656575880b914be2e50e2716ffd6111",
            "current_files": {n: evidence["complete_source_tuple"][n] for n in names},
            "historical_input_files": {n: union["files"][n]["historical_input"] for n in names},
            "complete_source_relation": evidence,
            "historical_admission_only": True, "current_product_qualified": False,
            "historical_pass_relabelled": False, "production_activated": False,
        }
    raw, _ = regular(source, SCOPED_PROOF_MAP)
    require(pin(raw) == SCOPED_PROOF_MAP_PIN, "complete scoped-proof input relation changed")
    relation = json.loads(raw)
    names = {"src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs",
             "src/mcp/hia_scoped_proof_fixture.json"}
    require(relation["schema"] == "hepta.runtime.scoped-proof-historical-input-relation.v1"
            and relation["current_binding_source_commit"] == "5bd5434015f94ac19bf2860bfc78f625914dc1fe"
            and relation["historical_input_commit"] == "5171da56e656575880b914be2e50e2716ffd6111"
            and relation["historical_admission_only"] is True
            and all(relation[name] is False for name in
                    ("current_product_qualified", "historical_pass_relabelled", "production_activated"))
            and set(relation["files"]) == names, "scoped-proof input relation scope changed")
    actual = {}
    captured = {}
    for name in sorted(names):
        current, mode = regular(source, name)
        captured[name] = current
        actual[name] = {**pin(current), "mode": mode}
    frozen = all(actual[name] == row["current"] for name, row in relation["files"].items())
    retained = all(actual[name] == row["historical_input"] for name, row in relation["files"].items())
    require(frozen != retained, "scoped-proof tuple differs from the two exact frozen profiles")
    restored = {}
    for name, row in relation["files"].items():
        current = captured[name]
        previous = current
        if frozen:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and previous.count(after) == edit["count"] == 1,
                        "scoped-proof complete inverse differs: " + name)
                previous = previous.replace(after, before, 1)
        require({**pin(previous), "mode": actual[name]["mode"]} == row["historical_input"],
                "complete historical scoped-proof input differs: " + name)
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and replay.count(before) == edit["count"] == 1,
                    "scoped-proof complete forward relation differs: " + name)
            replay = replay.replace(before, after, 1)
        require({**pin(replay), "mode": actual[name]["mode"]} == row["current"]
                and (not frozen or replay == current), "complete scoped-proof forward replay differs: " + name)
        restored[name] = previous
    require(all(regular(source, name) == (captured[name], actual[name]["mode"]) for name in names),
            "scoped-proof input changed at terminal readback")
    return restored, {
        "schema": relation["schema"], "relation": pin(raw),
        "source_profile": "installation-bound-current" if frozen else "retained-5171da5",
        "current_binding_source_commit": relation["current_binding_source_commit"] if frozen
            else relation["historical_input_commit"],
        "relation_current_binding_source_commit": relation["current_binding_source_commit"],
        "historical_input_commit": relation["historical_input_commit"],
        "current_files": actual,
        "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def normalize_source(source, output, evidence):
    """Copy all selected bytes; map exact workflow, product, catalog and proof inputs."""
    source, output, evidence = source.absolute(), output.absolute(), evidence.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary current source required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent historical-input root required")
    require(evidence.parent.resolve(strict=True) == evidence.parent and not evidence.exists()
            and not evidence.is_symlink() and not evidence.is_relative_to(source)
            and not evidence.is_relative_to(output), "fresh independent source evidence required")
    require(regular(source, SELF)[0] == Path(__file__).read_bytes(), "executing current launcher differs from source")
    complete = _complete_source_inputs(source)
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    catalogs, catalog_relation = historical_catalog(source)
    proofs, proof_relation = historical_scoped_proofs(source)
    restore = {} if complete is None else dict(complete[0])
    for group in (workflows, products, catalogs, proofs):
        for name, raw in group.items():
            require(name not in restore or restore[name] == raw,
                    "complete historical input domains disagree: " + name)
            restore[name] = raw
    before = snapshot(source)
    expected = dict(before)
    for name, raw in restore.items():
        if raw is None:
            require(name in expected, "removed original input is absent from current inventory")
            del expected[name]
        else:
            expected[name] = {**pin(raw), "mode": before[name]["mode"]}
    output.mkdir(mode=0o700)
    evidence.mkdir(mode=0o700)
    for name, identity in before.items():
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == identity, "current source changed before copy: " + name)
        if name in restore and restore[name] is None:
            continue
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(restore.get(name, raw))
        target.chmod(mode)
    require(snapshot(output) == expected, "complete historical-input source bytes or modes differ")
    require(snapshot(source) == before, "current source changed during historical-input mapping")
    require(historical_workflows(source) == workflows, "workflow inverse changed at terminal readback")
    require(historical_products(source) == (products, product_relation),
            "production input relation changed at terminal readback")
    require(historical_catalog(source) == (catalogs, catalog_relation),
            "catalog input relation changed at terminal readback")
    require(historical_scoped_proofs(source) == (proofs, proof_relation),
            "scoped-proof input relation changed at terminal readback")
    require(_complete_source_inputs(source) == complete,
            "complete current source changed at terminal readback")
    write_json(evidence / "source-files.json", {"current_files": before, "historical_input_files": expected})
    receipt = {
        "schema": "hepta.runtime.native-preparation-source-map.v6",
        "status": "HISTORICAL_ADMISSION_INPUTS_MAPPED",
        "source": str(source), "historical_input": str(output),
        "current_launcher": before[SELF], "current_mapping": before[MAP],
        "current_workflows": {name: before[name] for name in workflows},
        "historical_workflows": {name: expected[name] for name in workflows},
        "complete_source_relation": None if complete is None else complete[2],
        "product_input_relation": product_relation,
        "catalog_input_relation": catalog_relation,
        "scoped_proof_input_relation": proof_relation,
        "source_inventory": pin((evidence / "source-files.json").read_bytes()),
        "source_files": len(before), "complete_input_and_output_bytes_and_modes_checked": True,
        "historical_admission_only": True, "current_workflow_qualified": False,
        "historical_pass_relabelled": False, "native_or_rust_executed": False,
    }
    write_json(evidence / "source-map.json", receipt)
    return receipt


def verify_source_map(source, historical_input, evidence):
    receipt = json.loads((evidence / "source-map.json").read_bytes())
    inventory_raw = (evidence / "source-files.json").read_bytes()
    require(receipt["schema"] == "hepta.runtime.native-preparation-source-map.v6"
            and receipt["status"] == "HISTORICAL_ADMISSION_INPUTS_MAPPED"
            and receipt["source"] == str(source) and receipt["historical_input"] == str(historical_input)
            and receipt["historical_admission_only"] is True
            and all(receipt[key] is False for key in ("current_workflow_qualified", "historical_pass_relabelled",
                                                     "native_or_rust_executed")), "source-map scope or identity differs")
    require(receipt["source_inventory"] == pin(inventory_raw), "source-map inventory bytes changed")
    inventory = json.loads(inventory_raw)
    current = snapshot(source)
    expected = dict(current)
    complete = _complete_source_inputs(source)
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    catalogs, catalog_relation = historical_catalog(source)
    proofs, proof_relation = historical_scoped_proofs(source)
    restore = {} if complete is None else dict(complete[0])
    for group in (workflows, products, catalogs, proofs):
        for name, raw in group.items():
            require(name not in restore or restore[name] == raw,
                    "complete historical input domains disagree: " + name)
            restore[name] = raw
    for name, raw in restore.items():
        if raw is None:
            require(name in expected, "removed original input is absent from current inventory")
            del expected[name]
        else:
            expected[name] = {**pin(raw), "mode": current[name]["mode"]}
    require(inventory == {"current_files": current, "historical_input_files": expected}
            and snapshot(historical_input) == expected, "source-map complete inventory changed")
    require(receipt["source_files"] == len(current) and receipt["current_launcher"] == current[SELF]
            and receipt["current_mapping"] == current[MAP]
            and receipt["current_workflows"] == {name: current[name] for name in workflows}
            and receipt["historical_workflows"] == {name: expected[name] for name in workflows}
            and receipt["complete_source_relation"] == (None if complete is None else complete[2])
            and receipt["product_input_relation"] == product_relation
            and receipt["catalog_input_relation"] == catalog_relation
            and receipt["scoped_proof_input_relation"] == proof_relation,
            "source-map current identity changed")
    return receipt


def proc_table():
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            raw = (path / "stat").read_text()
            tail = raw[raw.rfind(")") + 2:].split()
            result[int(path.name)] = {"ppid": int(tail[1]), "start_ticks": int(tail[19])}
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result


class Owner:
    """Linux subreaper with pidfd-scoped cancellation, including new sessions."""

    def __init__(self):
        require(sys.platform == "linux" and hasattr(os, "pidfd_open")
                and hasattr(signal, "pidfd_send_signal"), "Linux pidfd process ownership is required")
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.prctl(36, 1, 0, 0, 0) == 0, "cannot enable child subreaper")
        self.processes = {}
        self.direct_pidfds = {}
        self.live = {}
        self.events = []
        self.interrupted = None
        self.observed_echild = False
        self.next_observation = 0.0
        self.handlers = {}
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.handlers[signum] = signal.signal(signum, self.on_signal)

    def on_signal(self, signum, _frame):
        if self.interrupted is None:
            self.interrupted = signum
            self.events.append({"kind": "interrupted", "signal": signum, "at_ns": time.monotonic_ns()})

    def launch(self, name, command, evidence, *, cwd=None, env=None):
        require(not self.interrupted, "preparation interrupted before child launch")
        with (evidence / (name + ".stdout")).open("xb") as stdout, (evidence / (name + ".stderr")).open("xb") as stderr:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     start_new_session=True, cwd=cwd, env=env)
        self.processes[child.pid] = child
        # This direct child cannot be reaped or have its PID reused before our
        # first tick. Hold its kernel identity even if /proc observation fails.
        self.direct_pidfds[child.pid] = os.pidfd_open(child.pid)
        self.observed_echild = False
        self.events.append({"kind": "started", "name": name, "pid": child.pid, "command": list(command),
                            "at_ns": time.monotonic_ns()})
        return child

    def observe(self):
        table = proc_table()
        owned = {os.getpid()}
        while True:
            more = {pid for pid, row in table.items() if row["ppid"] in owned} - owned
            if not more:
                break
            owned.update(more)
        owned.discard(os.getpid())
        for key, descriptor in list(self.live.items()):
            if key[0] not in table or table[key[0]]["start_ticks"] != key[1]:
                os.close(descriptor)
                del self.live[key]
        for pid in owned:
            key = (pid, table[pid]["start_ticks"])
            if key in self.live:
                continue
            descriptor = None
            try:
                descriptor = os.pidfd_open(pid)
                raw = (Path("/proc") / str(pid) / "stat").read_text()
                start = int(raw[raw.rfind(")") + 2:].split()[19])
                if start != key[1]:
                    os.close(descriptor)
                    continue
                self.live[key] = descriptor
            except (FileNotFoundError, ProcessLookupError):
                if descriptor is not None:
                    # A pidfd opened immediately before process exit still belongs
                    # to that process; close it without targeting a reused PID.
                    if descriptor not in self.live.values():
                        os.close(descriptor)
        return owned

    def reap(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                self.observed_echild = True
                return
            if pid == 0:
                self.observed_echild = False
                return
            code = os.waitstatus_to_exitcode(status)
            if pid in self.processes:
                self.processes[pid].returncode = code
            self.events.append({"kind": "reaped", "pid": pid, "returncode": code,
                                "at_ns": time.monotonic_ns()})

    def tick(self):
        self.reap()
        if time.monotonic() >= self.next_observation:
            self.observe()
            self.next_observation = time.monotonic() + 0.2

    def cleanup(self):
        started = time.monotonic()
        errors = []
        sent = set()
        remaining = None
        def failed(error):
            message = type(error).__name__ + ": " + str(error)
            if message not in errors:
                errors.append(message)
        while time.monotonic() - started < 3:
            try:
                self.reap()
            except BaseException as error:
                failed(error)
            if self.observed_echild:
                break
            try:
                remaining = sorted(self.observe())
            except BaseException as error:
                failed(error)
                remaining = None
            signum = signal.SIGTERM if time.monotonic() - started < 0.25 else signal.SIGKILL
            known = {(pid, None): fd for pid, fd in self.direct_pidfds.items()}
            known.update(self.live)
            for key, descriptor in list(known.items()):
                if (key, signum) in sent:
                    continue
                try:
                    signal.pidfd_send_signal(descriptor, signum)
                    sent.add((key, signum))
                    self.events.append({"kind": "cleanup_signal", "pid": key[0], "start_ticks": key[1],
                                        "signal": signum, "at_ns": time.monotonic_ns()})
                except ProcessLookupError:
                    pass
                except OSError as error:
                    failed(error)
            time.sleep(0.02)
        try:
            self.reap()
        except BaseException as error:
            failed(error)
        try:
            remaining = sorted(self.observe())
        except BaseException as error:
            failed(error)
            remaining = None
        return {"complete": self.observed_echild and not errors, "observed_echild": self.observed_echild,
                "elapsed_seconds": time.monotonic() - started, "cleanup_seconds": 3,
                "remaining_children": remaining, "errors": errors}

    def close(self):
        try:
            for descriptor in (*self.live.values(), *self.direct_pidfds.values()):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            self.live.clear()
            self.direct_pidfds.clear()
        finally:
            for signum, handler in self.handlers.items():
                signal.signal(signum, handler)


def cold_owner_ready(output):
    """A scheduling barrier only; the unchanged producer still validates cold."""
    report_path = output / "compiler-cold.json"
    owner_path = output / "compiler-cold.cold/process-owner.json"
    try:
        raw, _ = regular(output, report_path.name)
        owner_raw, _ = regular(output, "compiler-cold.cold/process-owner.json")
        report, owner = json.loads(raw), json.loads(owner_raw)
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    embedded = report.get("process_owner", {})
    cleanup = owner.get("cleanup", {})
    if not (report.get("status") == "COLD_SELFHOST_REPLAY_PASS" and report.get("returncode") == 0
            and report.get("qualification_wall_limit_seconds") == 180
            and report.get("cleanup_wall_limit_seconds") == 3
            and embedded.get("receipt_sha256") == hashlib.sha256(owner_raw).hexdigest()
            and embedded.get("supervisor_returncode") == 0
            and {k: v for k, v in embedded.items() if k not in ("receipt_sha256", "supervisor_returncode")} == owner
            and owner.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and owner.get("status") == "OWNED_PROCESS_COMPLETED" and owner.get("returncode") == 0
            and owner.get("qualification_seconds") == 180 and owner.get("cleanup_seconds") == 3
            and owner.get("subreaper_enabled") is True and owner.get("exit_observed_before_deadline") is True
            and owner.get("timed_out") is False and owner.get("event_overflow") is False
            and owner.get("interrupted_signals") == []
            and all(cleanup.get(key) is True for key in ("attempted", "complete", "leader_reaped", "observed_echild"))
            and cleanup.get("deadline_exceeded") is False and cleanup.get("remaining_direct_children") == []
            and cleanup.get("errors") == []):
        return None
    return {"report": pin(raw), "owner": pin(owner_raw), "observed_at_ns": time.monotonic_ns()}


def supervise(prepare_command, guards, barrier, evidence, metadata, *, source_transport=None):
    """Run every guard serially after cold cleanup, overlapping image construction."""
    evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    owner = Owner()
    result = {"schema": "hepta.runtime.native-preparation.v1", "status": "RUNNING", **metadata,
              "prepare_command": list(prepare_command), "guards": [], "cold_barrier": None,
              "source_transport": None,
              "historical_pass_relabelled": False, "started_at_ns": time.monotonic_ns()}
    current = None
    prepare = None
    transport = None
    error = None
    try:
        prepare = owner.launch("prepare", prepare_command, evidence)
        next_guard = 0
        while True:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("current preparation was cancelled")
            if result["cold_barrier"] is None:
                result["cold_barrier"] = barrier()
            # If the producer has failed, the original controls still run in
            # sequence for complete diagnostics. Success never follows this path.
            if result["cold_barrier"] is None and prepare.returncode is not None and next_guard == 0:
                result["failed_producer_cleanup"] = owner.cleanup()
                require(result["failed_producer_cleanup"]["complete"],
                        "failed producer still owns descendants before source controls")
            may_check = result["cold_barrier"] is not None or prepare.returncode is not None
            if current is not None and current.returncode is not None:
                result["guards"][-1]["returncode"] = current.returncode
                result["guards"][-1]["finished_at_ns"] = time.monotonic_ns()
                current = None
            if may_check and current is None and next_guard < len(guards):
                name, command = guards[next_guard]
                current = owner.launch("control-" + str(next_guard + 1), command, evidence)
                result["guards"].append({"name": name, "command": list(command), "pid": current.pid,
                                          "started_at_ns": time.monotonic_ns(), "returncode": None})
                next_guard += 1
            controls_done = current is None and next_guard == len(guards)
            if (source_transport is not None and transport is None and controls_done
                    and result["cold_barrier"] is not None
                    and all(row["returncode"] == 0 for row in result["guards"])
                    and prepare.returncode in (None, 0)):
                transport = owner.launch("source-transport", source_transport, evidence)
                result["source_transport"] = {"command": list(source_transport), "pid": transport.pid,
                    "started_at_ns": time.monotonic_ns(), "returncode": None}
            if transport is not None and transport.returncode is not None and result["source_transport"]["returncode"] is None:
                result["source_transport"].update(returncode=transport.returncode, finished_at_ns=time.monotonic_ns())
            transport_done = source_transport is None or (transport is not None and transport.returncode is not None)
            producer_failed = prepare.returncode not in (None, 0) or any(row["returncode"] not in (None, 0) for row in result["guards"])
            missing_cold = prepare.returncode is not None and result["cold_barrier"] is None
            if prepare.returncode is not None and controls_done and (transport_done or producer_failed or missing_cold):
                break
            time.sleep(0.02)
        require(result["cold_barrier"] is not None, "original complete cold owner did not pass")
        require(prepare.returncode == 0, "original native preparation failed")
        require(all(row["returncode"] == 0 for row in result["guards"]), "original source controls failed")
        require(source_transport is None or (transport is not None and transport.returncode == 0),
                "complete source transport packing failed")
        require(owner.observed_echild, "preparation left an owned descendant after command completion")
    except BaseException as caught:
        error = caught
        result["error"] = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        try:
            result["cleanup"] = owner.cleanup()
            result["interrupted_signal"] = owner.interrupted
            result["prepare_returncode"] = prepare.returncode if prepare else None
            result["events"] = owner.events
            result["finished_at_ns"] = time.monotonic_ns()
            result["status"] = "CURRENT_PREPARATION_PASS" if error is None and result["cleanup"]["complete"] else "FAIL"
            write_json(evidence / "preparation-result.json", result)
        finally:
            owner.close()
    if result["interrupted_signal"]:
        return 128 + result["interrupted_signal"]
    return 0 if result["status"] == "CURRENT_PREPARATION_PASS" else 1


def mapped_paths(output):
    return output.with_name(output.name + ".preparation-input"), output.with_name(output.name + ".preparation-evidence")


def materialize(args):
    source, output = args.source.absolute(), args.output.absolute()
    historical_input, evidence = mapped_paths(output)
    receipt = normalize_source(source, historical_input, evidence)
    script = "materialize.py" if args.action == "materialize" else "workflow_source_projection.py"
    command = [sys.executable, "-I", "-B", str(historical_input / PREFIX / script),
               "--source", str(historical_input), "--output", str(output)]
    owner = Owner()
    child = None
    error = None
    try:
        child = owner.launch("historical-reader", command, evidence)
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("historical input materialization was cancelled")
            time.sleep(0.02)
        require(child.returncode == 0, "unchanged historical reader failed; see historical-reader.stderr")
        require(owner.observed_echild, "historical reader left an owned descendant")
        verify_source_map(source, historical_input, evidence)
    except BaseException as caught:
        error = caught
    finally:
        try:
            cleanup = owner.cleanup()
            write_json(evidence / "historical-reader-result.json", {
                "command": command, "returncode": child.returncode if child else None,
                "cleanup": cleanup, "interrupted_signal": owner.interrupted, "events": owner.events,
                "status": "PASS" if error is None and cleanup["complete"] else "FAIL",
                "current_workflow_qualified": False, "historical_pass_relabelled": False,
                "error": str(error) if error else None,
            })
            interrupted = owner.interrupted
        finally:
            owner.close()
    if interrupted:
        return 128 + interrupted
    require(error is None and cleanup["complete"], "historical materialization failed: " + str(error))
    value = json.loads((evidence / "historical-reader.stdout").read_bytes())
    value["current_preparation_historical_input_mapping"] = receipt
    print(json.dumps(value, sort_keys=True))
    return 0


def prepare(args):
    source, qualification = args.source.absolute(), args.qualification_source.absolute()
    historical_input, source_evidence = mapped_paths(qualification)
    source_map = verify_source_map(source, historical_input, source_evidence)
    head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()
    command = [sys.executable, "-I", "-B", str(qualification / "scripts/hia_native_pipeline.py"), "prepare",
               "--hepta", str(args.hepta.absolute()), "--output", str(args.output.absolute()),
               "--invocation", args.invocation, "--github-output", str(args.github_output.absolute())]
    guards = [(name, [sys.executable, "-I", "-B", str(
        (historical_input if name == "test_public_routes_projection.py" else qualification)
        / "tests/hia_native" / name)]) for name in CONTROL_NAMES]
    metadata = {"current_source_head": head, "invocation": args.invocation,
                "current_launcher": source_map["current_launcher"],
                "current_workflows": source_map["current_workflows"],
                "historical_input_mapping": pin((source_evidence / "source-map.json").read_bytes()),
                "qualification_source": str(qualification),
                "cold_original_seconds": 180, "cold_original_cleanup_seconds": 3,
                "current_workflow_qualified_by_source_mapping": False}
    transport_command = [sys.executable, "-I", "-B", str(source / ".github/scripts/hia_native_prepare_transport.py"),
                         "pack", "--source", str(source), "--qualification-source", str(qualification),
                         "--output", str(args.source_transport.absolute())]
    code = supervise(command, guards, lambda: cold_owner_ready(args.output.absolute()),
                     args.evidence.absolute(), metadata, source_transport=transport_command)
    if code == 0:
        try:
            verify_source_map(source, historical_input, source_evidence)
            terminal_head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                                           stdout=subprocess.PIPE, text=True).stdout.strip()
            require(terminal_head == head, "current source HEAD changed during preparation")
            import importlib.util
            path = source / ".github/scripts/hia_native_prepare_transport.py"
            spec = importlib.util.spec_from_file_location("hia_prepared_source_transport", path)
            transport = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(transport)
            transport.seal(args, sys.modules[__name__], head)
        except BaseException as error:
            receipt = json.loads((args.evidence / "preparation-result.json").read_bytes())
            receipt.update(status="FAIL", terminal_source_error=str(error))
            write_json(args.evidence / "preparation-result.json", receipt, exclusive=False)
            code = 1
    print(json.dumps({"status": "PASS" if code == 0 else "FAIL", "returncode": code,
                      "current_source_head": head, "evidence": str(args.evidence)}, sort_keys=True))
    return code


def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "current preparation requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("materialize", "retained"):
        command = commands.add_parser(name)
        command.add_argument("--source", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
    command = commands.add_parser("prepare")
    for option in ("source", "qualification-source", "hepta", "output", "evidence", "github-output", "source-transport"):
        command.add_argument("--" + option, type=Path, required=True)
    command.add_argument("--invocation", required=True)
    args = parser.parse_args()
    return prepare(args) if args.action == "prepare" else materialize(args)


if __name__ == "__main__":
    raise SystemExit(main())
