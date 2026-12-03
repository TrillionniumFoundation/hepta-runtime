# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete versioned relation pages under the original one-MiB member bound.

This is a transport for one exact logical v1 relation, not a replacement for
its source tuple, full forward/inverse replay, or qualification predicates.
The caller supplies frozen index, logical-map and ordered-page identities.
All pages and their namespace are consumed before the original checker runs.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat

INDEX_SCHEMA = "hepta.runtime.fusion-historical-input-pages.v2"
PAGE_SCHEMA = "hepta.runtime.fusion-historical-input-page.v2"
LOGICAL_SCHEMA = "hepta.runtime.fusion-historical-input-relation.v1"
PAGE_ROOT = ".github/scripts/hia_runtime_fusion_source_relation.pages"
MEMBER_BOUND = 1 << 20
MAX_PAGES = 64


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def unique_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate relation page JSON key")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def valid_pin(value, *, bound):
    require(type(value) is dict and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and 0 < value["bytes"] <= bound
            and type(value["sha256"]) is str and len(value["sha256"]) == 64
            and all(c in "0123456789abcdef" for c in value["sha256"]),
            "complete bounded relation byte identity required")


def page_paths(count):
    require(type(count) is int and 1 <= count <= MAX_PAGES, "bounded nonempty relation page count required")
    return tuple(PAGE_ROOT + "/" + format(index, "04d") + ".json" for index in range(count))


def logical_pin(raw, count):
    valid_pin(pin(raw), bound=MEMBER_BOUND * MAX_PAGES)
    require(type(count) is int and count > 0, "complete nonempty relation row count required")
    return dict(pin(raw), files=count)


def paginate(relation):
    """Author deterministic full-row pages; refuse a row that cannot fit a page."""
    require(type(relation) is dict and relation.get("schema") == LOGICAL_SCHEMA
            and type(relation.get("files")) is dict and relation["files"],
            "one complete logical v1 relation required")
    logical = encoded(relation)
    expected_logical = logical_pin(logical, len(relation["files"]))
    blocks, pending = [], {}
    for name, row in sorted(relation["files"].items()):
        require(type(name) is str and name and type(row) is dict, "complete named relation row required")
        candidate = dict(pending, **{name: row})
        value = {"schema": PAGE_SCHEMA, "index": len(blocks), "files": candidate}
        if len(encoded(value)) > MEMBER_BOUND:
            require(pending, "one complete relation row exceeds the unchanged page member bound")
            blocks.append(pending)
            pending = {name: row}
            require(len(encoded({"schema": PAGE_SCHEMA, "index": len(blocks), "files": pending})) <= MEMBER_BOUND,
                    "one complete relation row exceeds the unchanged page member bound")
        else:
            pending = candidate
    if pending:
        blocks.append(pending)
    paths = page_paths(len(blocks))
    pages, descriptors = {}, []
    for index, (path, rows) in enumerate(zip(paths, blocks)):
        raw = encoded({"schema": PAGE_SCHEMA, "index": index, "files": rows})
        valid_pin(pin(raw), bound=MEMBER_BOUND)
        names = sorted(rows)
        pages[path] = raw
        descriptors.append(dict(pin(raw), path=path, mode=0o644, index=index,
                                files=len(rows), first=names[0], last=names[-1]))
    header = {name: value for name, value in relation.items() if name != "files"}
    index_raw = encoded({"schema": INDEX_SCHEMA, "header": header,
                         "logical_relation": expected_logical, "pages": descriptors})
    valid_pin(pin(index_raw), bound=MEMBER_BOUND)
    return index_raw, pages, expected_logical


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def page_namespace(root, paths):
    """Hold each directory while proving exactly the fixed page members exist."""
    require(type(paths) is tuple and paths == page_paths(len(paths)),
            "exact ordered derived page paths required")
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root, "relation source root alias refused")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(root, flags)
    held = [(descriptor, None, None, os.fstat(descriptor))]
    try:
        for name in Path(PAGE_ROOT).parts:
            child = os.open(name, flags, dir_fd=descriptor)
            held.append((child, descriptor, name, os.fstat(child)))
            descriptor = child
        expected = {Path(path).name for path in paths}

        def inspect():
            with os.scandir(descriptor) as entries:
                names = {entry.name for entry in entries}
            require(names == expected, "relation page namespace is omitted, additional or unbound")
            for name in names:
                info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                        "ordinary unique relation page required")
        inspect()
        yield
        inspect()
        for current, parent, name, before in reversed(held):
            named = os.stat(root, follow_symlinks=False) if parent is None else os.stat(
                name, dir_fd=parent, follow_symlinks=False)
            require(_stamp(os.fstat(current)) == _stamp(before) == _stamp(named),
                    "relation page namespace changed during complete observation")
    finally:
        for current, _parent, _name, _before in reversed(held):
            os.close(current)


def read_relation(root, index_path, expected_index, expected_logical, paths, regular):
    """Return complete canonical logical bytes and a separately scoped v2 receipt.

    regular is the original held-FD fusion_regular reader. It retains its
    one-MiB bound for the index, every page, and each subsequent source member.
    """
    valid_pin(expected_index, bound=MEMBER_BOUND)
    require(type(expected_logical) is dict and set(expected_logical) == {"bytes", "sha256", "files"}
            and type(expected_logical["files"]) is int and expected_logical["files"] > 0,
            "frozen complete logical relation identity required")
    valid_pin({key: expected_logical[key] for key in ("bytes", "sha256")},
              bound=MEMBER_BOUND * MAX_PAGES)
    require(type(index_path) is str and index_path == ".github/scripts/hia_runtime_fusion_source_relation.json",
            "explicit frozen v2 index location required")
    require(type(paths) is tuple and paths == page_paths(len(paths)),
            "explicit frozen ordered page paths required")

    def read(name, expected):
        observed = regular(Path(root), name)
        require(observed is not None, "missing complete relation member: " + name)
        raw, mode = observed
        require(type(raw) is bytes and len(raw) <= MEMBER_BOUND and type(mode) is int
                and mode == 0o644 and pin(raw) == expected,
                "complete relation member bytes or mode differ: " + name)
        return raw

    raw = read(index_path, expected_index)
    index = unique_json(raw)
    require(type(index) is dict and set(index) == {"schema", "header", "logical_relation", "pages"}
            and index["schema"] == INDEX_SCHEMA and encoded(index) == raw
            and type(index["header"]) is dict and "files" not in index["header"]
            and index["header"].get("schema") == LOGICAL_SCHEMA
            and encoded(index["logical_relation"]) == encoded(expected_logical)
            and type(index["pages"]) is list and len(index["pages"]) == len(paths),
            "explicit versioned complete relation index differs")
    rows, full_pages, page_pins, last = {}, {}, {}, None
    with page_namespace(root, paths):
        for ordinal, (name, descriptor) in enumerate(zip(paths, index["pages"])):
            require(type(descriptor) is dict and set(descriptor) == {
                "path", "index", "bytes", "sha256", "mode", "files", "first", "last"}
                and descriptor["path"] == name and type(descriptor["index"]) is int
                and descriptor["index"] == ordinal and type(descriptor["mode"]) is int
                and descriptor["mode"] == 0o644 and type(descriptor["files"]) is int
                and 0 < descriptor["files"] <= expected_logical["files"]
                and type(descriptor["first"]) is str and type(descriptor["last"]) is str,
                "frozen relation page order, type or member scope differs")
            expected = {key: descriptor[key] for key in ("bytes", "sha256")}
            valid_pin(expected, bound=MEMBER_BOUND)
            page_raw = read(name, expected)
            page = unique_json(page_raw)
            require(type(page) is dict and set(page) == {"schema", "index", "files"}
                    and page["schema"] == PAGE_SCHEMA and type(page["index"]) is int
                    and page["index"] == ordinal and type(page["files"]) is dict
                    and page["files"] and encoded(page) == page_raw,
                    "complete canonical relation page differs")
            names = sorted(page["files"])
            require(all(type(key) is str and key and type(page["files"][key]) is dict for key in names)
                    and len(names) == descriptor["files"] and names[0] == descriptor["first"]
                    and names[-1] == descriptor["last"] and (last is None or last < names[0])
                    and not (set(rows) & set(names)),
                    "relation page rows overlap, are missing or are reordered")
            rows.update(page["files"])
            require(len(rows) <= expected_logical["files"], "relation row count exceeds its frozen complete domain")
            last = names[-1]
            full_pages[name], page_pins[name] = page_raw, dict(expected, mode=0o644)
        relation = dict(index["header"], files=rows)
        logical = encoded(relation)
        require(logical_pin(logical, len(rows)) == expected_logical,
                "reassembled complete logical relation bytes, rows or hash differ")
        # Reopen every complete physical member after reconstruction, before
        # letting the existing source tuple and inverse checker consume it.
        require(read(index_path, expected_index) == raw, "relation index changed at terminal readback")
        for name in paths:
            require(read(name, {key: page_pins[name][key] for key in ("bytes", "sha256")}) == full_pages[name],
                    "relation page changed at terminal complete readback")
    return logical, {
        "schema": INDEX_SCHEMA,
        "index": dict(expected_index, path=index_path, mode=0o644),
        "ordered_pages": list(paths),
        "pages": page_pins,
        "logical_relation": expected_logical,
        "all_physical_members_fully_read_twice": True,
        "original_member_bound_bytes": MEMBER_BOUND,
        "legacy_single_map_qualified": False,
        "historical_admission_only": True,
        "current_product_qualified": False,
        "current_workflow_qualified": False,
        "historical_pass_relabelled": False,
        "production_activated": False,
    }
