"""Schedule unchanged native qualification work after the original cold owner.

The workflow inverse below supplies historical admission inputs only. It does
not qualify this launcher or the current workflows: their controls and actual
CI execution are separate evidence. No frozen reader, deadline or assertion is
replaced. Scheduling logs live outside the native build's sealed inventory.
"""
from __future__ import annotations

import argparse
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
PREFIX = "tests/hia_native/historical_public58/"
DIRECTORIES = ("native", "asm", "scripts", "src", "tests", ".github", "authoring",
               "vendor", "runtime_support", "qualification")
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md")
CONTROL_NAMES = (
    "test_migration_target.py", "test_evidence_snapshot.py", "test_native_pipeline.py",
    "test_public_routes_projection.py", "test_batch_recipe_routing.py",
    "test_shell_process_spawn_capture.py",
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


def historical_workflows(source):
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


FUSION_PRODUCT_MAP = ".github/scripts/hia_runtime_fusion_source_relation.json"
FUSION_PRODUCT_MAP_PIN = {'bytes': 1631, 'sha256': 'f9c425c2b3d2895dd47a8d2ca8b5f66da404939c2d7a01a91042c6d11a82434b', 'git_blob': '38cbda1fa2e6ec45705c9e873b11858f23e33d83'}
FUSION_RELATION_FORMAT = 'hepta.runtime.fusion-historical-input-pages.v2'
FUSION_RELATION_LOGICAL_PIN = {'bytes': 2366921, 'sha256': 'a5076d055de6f2c5db4d23b2b632e239241183c93f2b68f54b061820c9a19850', 'files': 157}
FUSION_RELATION_PAGE_PATHS = ('.github/scripts/hia_runtime_fusion_source_relation.pages/0000.json', '.github/scripts/hia_runtime_fusion_source_relation.pages/0001.json', '.github/scripts/hia_runtime_fusion_source_relation.pages/0002.json')
FUSION_RELATION_READER_PIN = {'bytes': 12174, 'sha256': 'c89a362248a9539ca9ec7f3cda9be1d526107e5a7a85c307ce0dc635ffc55dba', 'git_blob': '7049421517ece18d7f1cecf9b779d5ec20ba6600'}
FUSION_RELATION_READER_SOURCE = '# Copyright 2026 Muvon Un Limited\n# Copyright 2026 TrillionniumFoundation\n# SPDX-License-Identifier: Apache-2.0\n"""Complete versioned relation pages under the original one-MiB member bound.\n\nThis is a transport for one exact logical v1 relation, not a replacement for\nits source tuple, full forward/inverse replay, or qualification predicates.\nThe caller supplies frozen index, logical-map and ordered-page identities.\nAll pages and their namespace are consumed before the original checker runs.\n"""\nfrom __future__ import annotations\n\nfrom contextlib import contextmanager\nimport hashlib\nimport json\nimport os\nfrom pathlib import Path\nimport stat\n\nINDEX_SCHEMA = "hepta.runtime.fusion-historical-input-pages.v2"\nPAGE_SCHEMA = "hepta.runtime.fusion-historical-input-page.v2"\nLOGICAL_SCHEMA = "hepta.runtime.fusion-historical-input-relation.v1"\nPAGE_ROOT = ".github/scripts/hia_runtime_fusion_source_relation.pages"\nMEMBER_BOUND = 1 << 20\nMAX_PAGES = 64\n\n\ndef require(value, message):\n    if not value:\n        raise ValueError(message)\n\n\ndef encoded(value):\n    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),\n                       allow_nan=False) + "\\n").encode("utf-8")\n\n\ndef unique_json(raw):\n    def pairs(items):\n        result = {}\n        for key, value in items:\n            require(key not in result, "duplicate relation page JSON key")\n            result[key] = value\n        return result\n    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,\n                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))\n\n\ndef pin(raw):\n    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}\n\n\ndef valid_pin(value, *, bound):\n    require(type(value) is dict and set(value) == {"bytes", "sha256"}\n            and type(value["bytes"]) is int and 0 < value["bytes"] <= bound\n            and type(value["sha256"]) is str and len(value["sha256"]) == 64\n            and all(c in "0123456789abcdef" for c in value["sha256"]),\n            "complete bounded relation byte identity required")\n\n\ndef page_paths(count):\n    require(type(count) is int and 1 <= count <= MAX_PAGES, "bounded nonempty relation page count required")\n    return tuple(PAGE_ROOT + "/" + format(index, "04d") + ".json" for index in range(count))\n\n\ndef logical_pin(raw, count):\n    valid_pin(pin(raw), bound=MEMBER_BOUND * MAX_PAGES)\n    require(type(count) is int and count > 0, "complete nonempty relation row count required")\n    return dict(pin(raw), files=count)\n\n\ndef paginate(relation):\n    """Author deterministic full-row pages; refuse a row that cannot fit a page."""\n    require(type(relation) is dict and relation.get("schema") == LOGICAL_SCHEMA\n            and type(relation.get("files")) is dict and relation["files"],\n            "one complete logical v1 relation required")\n    logical = encoded(relation)\n    expected_logical = logical_pin(logical, len(relation["files"]))\n    blocks, pending = [], {}\n    for name, row in sorted(relation["files"].items()):\n        require(type(name) is str and name and type(row) is dict, "complete named relation row required")\n        candidate = dict(pending, **{name: row})\n        value = {"schema": PAGE_SCHEMA, "index": len(blocks), "files": candidate}\n        if len(encoded(value)) > MEMBER_BOUND:\n            require(pending, "one complete relation row exceeds the unchanged page member bound")\n            blocks.append(pending)\n            pending = {name: row}\n            require(len(encoded({"schema": PAGE_SCHEMA, "index": len(blocks), "files": pending})) <= MEMBER_BOUND,\n                    "one complete relation row exceeds the unchanged page member bound")\n        else:\n            pending = candidate\n    if pending:\n        blocks.append(pending)\n    paths = page_paths(len(blocks))\n    pages, descriptors = {}, []\n    for index, (path, rows) in enumerate(zip(paths, blocks)):\n        raw = encoded({"schema": PAGE_SCHEMA, "index": index, "files": rows})\n        valid_pin(pin(raw), bound=MEMBER_BOUND)\n        names = sorted(rows)\n        pages[path] = raw\n        descriptors.append(dict(pin(raw), path=path, mode=0o644, index=index,\n                                files=len(rows), first=names[0], last=names[-1]))\n    header = {name: value for name, value in relation.items() if name != "files"}\n    index_raw = encoded({"schema": INDEX_SCHEMA, "header": header,\n                         "logical_relation": expected_logical, "pages": descriptors})\n    valid_pin(pin(index_raw), bound=MEMBER_BOUND)\n    return index_raw, pages, expected_logical\n\n\ndef _stamp(info):\n    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,\n            info.st_mtime_ns, info.st_ctime_ns)\n\n\n@contextmanager\ndef page_namespace(root, paths):\n    """Hold each directory while proving exactly the fixed page members exist."""\n    require(type(paths) is tuple and paths == page_paths(len(paths)),\n            "exact ordered derived page paths required")\n    root = Path(root).absolute()\n    require(root.resolve(strict=True) == root, "relation source root alias refused")\n    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW\n    descriptor = os.open(root, flags)\n    held = [(descriptor, None, None, os.fstat(descriptor))]\n    try:\n        for name in Path(PAGE_ROOT).parts:\n            child = os.open(name, flags, dir_fd=descriptor)\n            held.append((child, descriptor, name, os.fstat(child)))\n            descriptor = child\n        expected = {Path(path).name for path in paths}\n\n        def inspect():\n            with os.scandir(descriptor) as entries:\n                names = {entry.name for entry in entries}\n            require(names == expected, "relation page namespace is omitted, additional or unbound")\n            for name in names:\n                info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)\n                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,\n                        "ordinary unique relation page required")\n        inspect()\n        yield\n        inspect()\n        for current, parent, name, before in reversed(held):\n            named = os.stat(root, follow_symlinks=False) if parent is None else os.stat(\n                name, dir_fd=parent, follow_symlinks=False)\n            require(_stamp(os.fstat(current)) == _stamp(before) == _stamp(named),\n                    "relation page namespace changed during complete observation")\n    finally:\n        for current, _parent, _name, _before in reversed(held):\n            os.close(current)\n\n\ndef read_relation(root, index_path, expected_index, expected_logical, paths, regular):\n    """Return complete canonical logical bytes and a separately scoped v2 receipt.\n\n    regular is the original held-FD fusion_regular reader. It retains its\n    one-MiB bound for the index, every page, and each subsequent source member.\n    """\n    valid_pin(expected_index, bound=MEMBER_BOUND)\n    require(type(expected_logical) is dict and set(expected_logical) == {"bytes", "sha256", "files"}\n            and type(expected_logical["files"]) is int and expected_logical["files"] > 0,\n            "frozen complete logical relation identity required")\n    valid_pin({key: expected_logical[key] for key in ("bytes", "sha256")},\n              bound=MEMBER_BOUND * MAX_PAGES)\n    require(type(index_path) is str and index_path == ".github/scripts/hia_runtime_fusion_source_relation.json",\n            "explicit frozen v2 index location required")\n    require(type(paths) is tuple and paths == page_paths(len(paths)),\n            "explicit frozen ordered page paths required")\n\n    def read(name, expected):\n        observed = regular(Path(root), name)\n        require(observed is not None, "missing complete relation member: " + name)\n        raw, mode = observed\n        require(type(raw) is bytes and len(raw) <= MEMBER_BOUND and type(mode) is int\n                and mode == 0o644 and pin(raw) == expected,\n                "complete relation member bytes or mode differ: " + name)\n        return raw\n\n    raw = read(index_path, expected_index)\n    index = unique_json(raw)\n    require(type(index) is dict and set(index) == {"schema", "header", "logical_relation", "pages"}\n            and index["schema"] == INDEX_SCHEMA and encoded(index) == raw\n            and type(index["header"]) is dict and "files" not in index["header"]\n            and index["header"].get("schema") == LOGICAL_SCHEMA\n            and encoded(index["logical_relation"]) == encoded(expected_logical)\n            and type(index["pages"]) is list and len(index["pages"]) == len(paths),\n            "explicit versioned complete relation index differs")\n    rows, full_pages, page_pins, last = {}, {}, {}, None\n    with page_namespace(root, paths):\n        for ordinal, (name, descriptor) in enumerate(zip(paths, index["pages"])):\n            require(type(descriptor) is dict and set(descriptor) == {\n                "path", "index", "bytes", "sha256", "mode", "files", "first", "last"}\n                and descriptor["path"] == name and type(descriptor["index"]) is int\n                and descriptor["index"] == ordinal and type(descriptor["mode"]) is int\n                and descriptor["mode"] == 0o644 and type(descriptor["files"]) is int\n                and 0 < descriptor["files"] <= expected_logical["files"]\n                and type(descriptor["first"]) is str and type(descriptor["last"]) is str,\n                "frozen relation page order, type or member scope differs")\n            expected = {key: descriptor[key] for key in ("bytes", "sha256")}\n            valid_pin(expected, bound=MEMBER_BOUND)\n            page_raw = read(name, expected)\n            page = unique_json(page_raw)\n            require(type(page) is dict and set(page) == {"schema", "index", "files"}\n                    and page["schema"] == PAGE_SCHEMA and type(page["index"]) is int\n                    and page["index"] == ordinal and type(page["files"]) is dict\n                    and page["files"] and encoded(page) == page_raw,\n                    "complete canonical relation page differs")\n            names = sorted(page["files"])\n            require(all(type(key) is str and key and type(page["files"][key]) is dict for key in names)\n                    and len(names) == descriptor["files"] and names[0] == descriptor["first"]\n                    and names[-1] == descriptor["last"] and (last is None or last < names[0])\n                    and not (set(rows) & set(names)),\n                    "relation page rows overlap, are missing or are reordered")\n            rows.update(page["files"])\n            require(len(rows) <= expected_logical["files"], "relation row count exceeds its frozen complete domain")\n            last = names[-1]\n            full_pages[name], page_pins[name] = page_raw, dict(expected, mode=0o644)\n        relation = dict(index["header"], files=rows)\n        logical = encoded(relation)\n        require(logical_pin(logical, len(rows)) == expected_logical,\n                "reassembled complete logical relation bytes, rows or hash differ")\n        # Reopen every complete physical member after reconstruction, before\n        # letting the existing source tuple and inverse checker consume it.\n        require(read(index_path, expected_index) == raw, "relation index changed at terminal readback")\n        for name in paths:\n            require(read(name, {key: page_pins[name][key] for key in ("bytes", "sha256")}) == full_pages[name],\n                    "relation page changed at terminal complete readback")\n    return logical, {\n        "schema": INDEX_SCHEMA,\n        "index": dict(expected_index, path=index_path, mode=0o644),\n        "ordered_pages": list(paths),\n        "pages": page_pins,\n        "logical_relation": expected_logical,\n        "all_physical_members_fully_read_twice": True,\n        "original_member_bound_bytes": MEMBER_BOUND,\n        "legacy_single_map_qualified": False,\n        "historical_admission_only": True,\n        "current_product_qualified": False,\n        "current_workflow_qualified": False,\n        "historical_pass_relabelled": False,\n        "production_activated": False,\n    }\n'

FUSION_DOCS = (
    ".agents/release.md",
    "docs/PERSISTENT_TERMINALS.md",
    "docs/PTY_AUDIT_EXECUTOR.md",
    "docs/REQUEST_AUDIT_DIAGNOSTIC_WRITER.md",
    "docs/hia-current-native-ci.md",
    "docs/hia-current-native-installed-acceptance.md",
    "docs/hia-current-native-installed-jobs-v1.md",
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


def fusion_relation_members():
    """List only the frozen physical relation members; never discover pages."""
    if FUSION_RELATION_FORMAT == "hepta.runtime.fusion-historical-input-relation.v1":
        return (FUSION_PRODUCT_MAP,)
    require(FUSION_RELATION_FORMAT == "hepta.runtime.fusion-historical-input-pages.v2",
            "unknown complete fusion relation format")
    return (FUSION_PRODUCT_MAP, *FUSION_RELATION_PAGE_PATHS)


def fusion_relation_payload(source):
    """Read complete physical v1/v2 bytes before the unchanged logical checker."""
    observed = fusion_regular(source, FUSION_PRODUCT_MAP)
    if observed is None:
        if FUSION_RELATION_FORMAT == "hepta.runtime.fusion-historical-input-pages.v2":
            for name in FUSION_RELATION_PAGE_PATHS:
                require(fusion_regular(source, name) is None,
                        "relation page exists without its frozen index")
        return None
    raw, mode = observed
    require(pin(raw) == FUSION_PRODUCT_MAP_PIN and mode == 0o644,
            "complete frozen fusion relation changed")
    if FUSION_RELATION_FORMAT == "hepta.runtime.fusion-historical-input-relation.v1":
        return raw, None
    require(FUSION_RELATION_FORMAT == "hepta.runtime.fusion-historical-input-pages.v2",
            "unknown complete fusion relation format")
    reader_raw = FUSION_RELATION_READER_SOURCE.encode("utf-8")
    require(pin(reader_raw) == FUSION_RELATION_READER_PIN,
            "embedded complete relation-page reader changed")
    namespace = {"__name__": "_frozen_hia_fusion_relation_pages_v2"}
    exec(compile(reader_raw, "<frozen-hia-fusion-relation-pages-v2>", "exec"), namespace)
    return namespace["read_relation"](
        source, FUSION_PRODUCT_MAP,
        {key: FUSION_PRODUCT_MAP_PIN[key] for key in ("bytes", "sha256")},
        FUSION_RELATION_LOGICAL_PIN, FUSION_RELATION_PAGE_PATHS, fusion_regular)


def fusion_projected_workflows(source, selected, inputs, actual):
    """Verify one complete native or historical workflow tuple after projection.

    The historical mapping is itself a full native491 member of the frozen
    fusion relation. Its exact native bytes determine all nine workflows and
    both directions of every transformation. Files cannot independently choose
    a native or historical representation inside this projected boundary.
    """
    mapping_input = inputs[MAP]
    require(mapping_input is not None and selected[MAP]["native"] is not None
            and actual[MAP] == selected[MAP]["native"],
            "projected workflow mapping differs from its complete native boundary")
    mapping = json.loads(mapping_input[0])
    require(mapping["schema"] == "hepta.runtime.native-preparation-historical-input-map.v1"
            and mapping["historical_pass_relabelled"] is False
            and mapping["current_workflow_qualified"] is False
            and len(mapping["files"]) == 9
            and ".github/workflows/hia-runtime-native.yml" in mapping["files"],
            "projected workflow mapping scope changed")
    workflow_inputs, native_files, historical_files = {}, {}, {}
    for name, record in mapping["files"].items():
        require(name.startswith(".github/workflows/") and name.endswith(".yml"),
                "only frozen workflow inputs may compose the projected boundary")
        value = inputs[name] if name in inputs else fusion_regular(source, name)
        require(value is not None and value[1] == 0o644,
                "complete ordinary projected workflow required: " + name)
        workflow_inputs[name] = value
        # Reconstruct native bytes from the completely pinned historical input,
        # then verify both whole transformations. Each edit
        # contains its complete preimage; no source text is accepted by prefix.
        previous = value[0]
        if pin(previous) != record["historical_input"]:
            for edit in reversed(record["edits"]):
                old, new = edit["old"].encode(), edit["current"].encode()
                require(new and previous.count(new) == edit["count"] and edit["count"] > 0,
                        "projected native workflow inverse differs: " + name)
                previous = previous.replace(new, old)
        require(pin(previous) == record["historical_input"],
                "complete projected historical workflow differs: " + name)
        replay = previous
        for edit in record["edits"]:
            old, new = edit["old"].encode(), edit["current"].encode()
            require(old and replay.count(old) == edit["count"] and edit["count"] > 0,
                    "projected workflow forward edit differs: " + name)
            replay = replay.replace(old, new)
        reverse = replay
        for edit in reversed(record["edits"]):
            old, new = edit["old"].encode(), edit["current"].encode()
            require(new and reverse.count(new) == edit["count"] and edit["count"] > 0,
                    "projected workflow reverse edit differs: " + name)
            reverse = reverse.replace(new, old)
        require(reverse == previous,
                "complete projected workflow roundtrip differs: " + name)
        native_files[name] = {**pin(replay), "mode": 0o644}
        historical_files[name] = {**pin(previous), "mode": 0o644}
        if name in selected:
            require(native_files[name] == selected[name]["native"],
                    "workflow composition changes the frozen native boundary: " + name)
    observed = {name: {**pin(value[0]), "mode": value[1]}
                for name, value in workflow_inputs.items()}
    native = observed == native_files
    historical = observed == historical_files
    require(sum((native, historical)) == 1,
            "projected workflow tuple is partial or differs from both complete boundaries")
    expected = {name: row["native"] for name, row in selected.items() if name not in FUSION_CORE}
    if historical:
        expected.update({name: row for name, row in historical_files.items() if name in expected})
    require(all(actual[name] == row for name, row in expected.items()),
            "fusion source tuple differs from its complete frozen boundary")
    require(fusion_regular(source, MAP) == mapping_input
            and all(fusion_regular(source, name) == value for name, value in workflow_inputs.items()),
            "projected workflow inputs changed during complete admission")
    return {
        "schema": "hepta.runtime.projected-workflow-boundary.v1",
        "profile": "complete-historical-workflows" if historical else "complete-native-workflows",
        "mapping": actual[MAP], "workflow_count": len(workflow_inputs),
        "observed_workflows": observed, "native_workflows": native_files,
        "historical_workflows": historical_files,
        "complete_workflow_forward_and_inverse_checked": True,
        "current_workflow_qualified": False, "historical_pass_relabelled": False,
        "production_activated": False,
    }


def fusion_projection(source):
    """Admit the full frozen product layer before the original native inverse.

    Full checkouts prove all 157 changed paths. The original reader's sparse
    domain proves all 149 selected paths and the explicit absence of its eight
    excluded documentation paths. Neither profile is a runtime qualification.
    """
    observed = fusion_relation_payload(source)
    if observed is None:
        return {}, None
    raw, relation_transport = observed
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.fusion-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "7b681860eb5421af9257d167b6e6e812c8a63c5b"
            and relation["current_product_source_tree"] == "02ef89c5e9e6e242606f8b3d57df5bfdc4574093"
            and relation["native_input_commit"] == "491884d89956953e6d1cc279d14c2794f6056669"
            and relation["native_input_tree"] == "8b90da0e6331d50e43175bccceff96da5ce7f915"
            and relation["historical_admission_only"] is True
            and all(relation[key] is False for key in ("current_product_qualified", "current_workflow_qualified",
                                                        "historical_pass_relabelled", "production_activated")),
            "fusion relation source boundary or scope changed")
    files = relation["files"]
    selected = {name: row for name, row in files.items() if row["selected_by_original_historical_domain"]}
    excluded = sorted(set(files) - set(selected))
    require(len(files) == 157 and len(selected) == 149 and excluded == sorted(FUSION_DOCS)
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
        profile = "complete-fusion-157" if all(documentation_present) else "original-domain-fusion-149"
    else:
        # A private normalized root retains this relation but has already had
        # every non-core selected member restored to 491884. The unchanged
        # three-input native relation still admits/refuses the exact core tuple.
        require(not any(documentation_present),
                "fusion source tuple differs from its complete frozen boundary")
        projected_workflows = None
        if MAP in selected and ".github/workflows/hia-runtime-native.yml" in selected:
            projected_workflows = fusion_projected_workflows(source, selected, inputs, actual)
        else:
            require(all(actual[name] == row["native"] for name, row in selected.items() if name not in FUSION_CORE),
                    "fusion source tuple differs from its complete frozen boundary")
        inverse = {}
        observed_names = sorted(selected)
        profile = ("already-projected-historical-workflows-v1"
                   if projected_workflows is not None
                   and projected_workflows["profile"] == "complete-historical-workflows"
                   else "already-projected-native-members")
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
    if relation_transport is not None:
        receipt["relation_transport"] = relation_transport
    if not current and projected_workflows is not None:
        receipt["projected_workflow_boundary"] = projected_workflows
    return inverse, receipt


def historical_products(source):
    inverse, fusion = fusion_projection(source)
    products, native = native_historical_products(source, inverse)
    if fusion is None:
        return products, native
    return products, {
        "relation": fusion["relation"],
        "source_pair": "fusion-7b68186-via-native-491884" if inverse
        else ("composed-historical-workflows-via-original-core"
              if fusion["profile"] == "already-projected-historical-workflows-v1"
              else "projected-native-members-via-original-core"),
        "current_product_source_commit": fusion["current_product_source_commit"],
        "native_input_commit": fusion["native_input_commit"],
        "historical_input_commit": native["historical_input_commit"],
        "fusion_input_relation": fusion, "native_boundary_relation": native,
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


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


def normalize_source(source, output, evidence):
    """Copy all selected bytes; map the declared workflow and frozen product inputs."""
    source, output, evidence = source.absolute(), output.absolute(), evidence.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary current source required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent historical-input root required")
    require(evidence.parent.resolve(strict=True) == evidence.parent and not evidence.exists()
            and not evidence.is_symlink() and not evidence.is_relative_to(source)
            and not evidence.is_relative_to(output), "fresh independent source evidence required")
    require(regular(source, SELF)[0] == Path(__file__).read_bytes(), "executing current launcher differs from source")
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    fusion_restore, fusion_relation = fusion_projection(source)
    restore = {**fusion_restore, **workflows, **products}
    before = snapshot(source)
    expected = dict(before)
    for name, raw in restore.items():
        if raw is None:
            expected.pop(name)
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
    require(fusion_projection(source) == (fusion_restore, fusion_relation),
            "complete fusion relation changed at terminal readback")
    write_json(evidence / "source-files.json", {"current_files": before, "historical_input_files": expected})
    receipt = {
        "schema": "hepta.runtime.native-preparation-source-map.v3",
        "status": "HISTORICAL_ADMISSION_INPUTS_MAPPED",
        "source": str(source), "historical_input": str(output),
        "current_launcher": before[SELF], "current_mapping": before[MAP],
        "current_workflows": {name: before[name] for name in workflows},
        "historical_workflows": {name: expected[name] for name in workflows},
        "product_input_relation": product_relation,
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
    require(receipt["schema"] == "hepta.runtime.native-preparation-source-map.v3"
            and receipt["status"] == "HISTORICAL_ADMISSION_INPUTS_MAPPED"
            and receipt["source"] == str(source) and receipt["historical_input"] == str(historical_input)
            and receipt["historical_admission_only"] is True
            and all(receipt[key] is False for key in ("current_workflow_qualified", "historical_pass_relabelled",
                                                     "native_or_rust_executed")), "source-map scope or identity differs")
    require(receipt["source_inventory"] == pin(inventory_raw), "source-map inventory bytes changed")
    inventory = json.loads(inventory_raw)
    current = snapshot(source)
    expected = dict(current)
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    fusion_restore, fusion_relation = fusion_projection(source)
    restore = {**fusion_restore, **workflows, **products}
    for name, raw in restore.items():
        if raw is None:
            expected.pop(name)
        else:
            expected[name] = {**pin(raw), "mode": current[name]["mode"]}
    require(inventory == {"current_files": current, "historical_input_files": expected}
            and snapshot(historical_input) == expected, "source-map complete inventory changed")
    require(receipt["source_files"] == len(current) and receipt["current_launcher"] == current[SELF]
            and receipt["current_mapping"] == current[MAP]
            and receipt["current_workflows"] == {name: current[name] for name in workflows}
            and receipt["historical_workflows"] == {name: expected[name] for name in workflows}
            and receipt["product_input_relation"] == product_relation,
            "source-map current identity changed")
    require(fusion_projection(source) == (fusion_restore, fusion_relation),
            "complete fusion relation changed during source-map verification")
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
    profile = getattr(args, "historical_materializer_profile", "original")
    require(profile in ("original", "single-working-v1"), "unknown historical materializer profile")
    if profile == "single-working-v1":
        require(args.action == "materialize", "single-working profile only materializes the complete historical source")
        command = [sys.executable, "-I", "-B",
                   str(source / ".github/scripts/hia_native_single_working_source.py"),
                   "--profile", profile, "--source", str(historical_input), "--output", str(output)]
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
        command.add_argument("--historical-materializer-profile",
                             choices=("original", "single-working-v1"), default="original")
    command = commands.add_parser("prepare")
    for option in ("source", "qualification-source", "hepta", "output", "evidence", "github-output", "source-transport"):
        command.add_argument("--" + option, type=Path, required=True)
    command.add_argument("--invocation", required=True)
    args = parser.parse_args()
    return prepare(args) if args.action == "prepare" else materialize(args)


if __name__ == "__main__":
    raise SystemExit(main())
