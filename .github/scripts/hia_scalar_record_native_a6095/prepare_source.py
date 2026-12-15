"""Read-only full Git-leaf admission and complete SHA256 snapshot.

No product module is imported or executed. The source export must match every
fixed leaf and its independently reconstructed Git tree before the snapshot can
be used by the separate original cold and scalar-record Native1 commands.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import time

SOURCE_COMMIT = "b8bf96c52e1d40d82805f9f76e8496e29f51653d"
SOURCE_PARENT = "72c59f1dce4aa204965647834ec19a74ee8fa04a"
SOURCE_TREE = "4e7145aac646fdb52763293a118702c1b06d8117"
SOURCE_FILES = 3459
SOURCE_BYTES = 94424331
SUPERVISOR_GIT = "edb13a84224a58f2d79bca5b95eba22dd8b19573"
MAP_SCHEMA = "hia.audit.scalar-record-native1-fixed-source.v1"
PREPARED_SCHEMA = "hia.audit.scalar-record-native1-observed-source.v1"
SECONDS = 60.0


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def git_tree(rows):
    root = {}
    for row in rows:
        parts = row["path"].split("/")
        if any(not part or part in (".", "..") or "\0" in part for part in parts):
            raise ValueError("noncanonical source-map path")
        node = root
        for part in parts[:-1]:
            if part not in node:
                node[part] = ("tree", {})
            kind, child = node[part]
            if kind != "tree":
                raise ValueError("source-map file/directory collision")
            node = child
        if parts[-1] in node:
            raise ValueError("duplicate source-map path")
        if row["mode"] not in ("100644", "100755"):
            raise ValueError("only fixed regular source modes are admitted")
        node[parts[-1]] = ("blob", row)

    def digest(node):
        output = bytearray()
        order = sorted(node, key=lambda name: (name + ("/" if node[name][0] == "tree" else "")).encode())
        for name in order:
            kind, value = node[name]
            mode, identity = ("40000", digest(value)) if kind == "tree" else (value["mode"], value["git_blob"])
            if len(identity) != 40 or any(c not in "0123456789abcdef" for c in identity):
                raise ValueError("invalid complete Git source identity")
            output.extend((mode + " " + name).encode() + b"\0" + bytes.fromhex(identity))
        raw = bytes(output)
        return hashlib.sha1(b"tree " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    return digest(root)


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def observe_tool(path):
    """Observe external host bytes; do not chmod or claim sealed-input custody."""
    actual = path.resolve(strict=True)
    descriptor = os.open(actual, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 64 << 20:
            raise ValueError("bounded regular host tool required")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read((64 << 20) + 1)
        if (len(raw) != before.st_size or metadata(before) != metadata(os.fstat(descriptor))
                or metadata(before) != metadata(actual.stat(follow_symlinks=False))
                or path.resolve(strict=True) != actual):
            raise ValueError("host tool changed during observation")
        return {"requested_path": str(path), "actual_path": str(actual), "metadata": list(metadata(before)), **pin(raw)}
    finally:
        os.close(descriptor)


def failure_location(stage, path):
    """Post-failure observation only; it does not identify a historical predicate."""
    value = {"current_stage": stage, "current_path": None if path is None else str(path),
             "stat_timing": "after_failure_not_the_original_read"}
    if path is not None:
        try:
            value["lstat_after_failure"] = list(metadata(path.lstat()))
        except Exception as error:
            value["stat_observation_error"] = {"type": type(error).__name__, "message": str(error)}
    return value


def main():
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("isolated bytecode-free preparation required")
    parser = argparse.ArgumentParser()
    for name in ("source", "author-map", "author-map-sha256", "supervisor",
                 "method-sha256", "output", "result"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    began = time.monotonic()
    deadline = began + SECONDS
    source = Path(args.source)
    output, result_path = Path(args.output), Path(args.result)
    for path in (output, result_path):
        if (not path.is_absolute() or path.exists() or path.is_symlink()
                or path.parent.resolve(strict=True) != path.parent
                or path == source or source in path.parents):
            raise ValueError("new canonical preparation outputs must be outside source")
    if output == result_path or source.resolve(strict=True) != source:
        raise ValueError("preparation root/output identities differ")
    result = {"schema": "hia.audit.scalar-record-native1-source-observation.v1",
              "status": "HOLD", "source_commit": SOURCE_COMMIT, "source_tree": SOURCE_TREE,
              "file_count": SOURCE_FILES, "source_total_bytes": SOURCE_BYTES,
              "seconds_limit": SECONDS, "read_only_source": True,
              "product_imports": False, "Source_execution": False, "Native_execution": False,
              "full_SHA_snapshot_complete": False}
    error = None
    sup = None
    current_stage, current_path = "supervisor-bootstrap", Path(args.supervisor)
    def left():
        if time.monotonic() >= deadline:
            raise TimeoutError("read-only source preparation deadline exhausted")
    try:
        sp = Path(args.supervisor).resolve(strict=True)
        supervisor_raw = sp.read_bytes()
        if pin(supervisor_raw)["git_blob"] != SUPERVISOR_GIT:
            raise ValueError("original source supervisor differs")
        spec = importlib.util.spec_from_file_location("fixed_readonly_source_supervisor", sp)
        sup = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sup)
        current_stage, current_path = "sealed-supervisor", sp
        sup.read_pinned(sp, pin(supervisor_raw), 1 << 20)
        method_path = Path(__file__).resolve(strict=True)
        current_stage, current_path = "sealed-preparer", method_path
        method_raw, _ = sup.read_stable(method_path, 1 << 20)
        if pin(method_raw)["sha256"] != args.method_sha256:
            raise ValueError("fixed read-only preparer differs")
        author_path = Path(args.author_map).resolve(strict=True)
        current_stage, current_path = "sealed-source-map", author_path
        author_raw, _ = sup.read_stable(author_path, 2 << 20)
        if pin(author_raw)["sha256"] != args.author_map_sha256:
            raise ValueError("fixed complete Git-leaf map differs")
        current_stage, current_path = "source-map-admission", author_path
        author = json.loads(author_raw)
        identity = {"schema": MAP_SCHEMA, "source_commit": SOURCE_COMMIT,
                    "base_commit": SOURCE_PARENT, "base_tree": "5d72653039f7f015e1d07e2e82defc72da990cda",
                    "status": "ACTUAL_OFFICIAL_GENERATED_SOURCE", "tree": SOURCE_TREE,
                    "file_count": SOURCE_FILES, "total_bytes": SOURCE_BYTES}
        if (set(author) != set(identity) | {"files"}
                or any(type(author[k]) is not type(v) or author[k] != v for k, v in identity.items())
                or type(author["files"]) is not list or len(author["files"]) != SOURCE_FILES):
            raise ValueError("closed Git-leaf map identity differs")
        rows = author["files"]
        if (any(type(row) is not dict or set(row) != {"path", "mode", "git_blob", "bytes", "sha256"}
                or type(row["path"]) is not str or type(row["bytes"]) is not int
                or not 0 <= row["bytes"] <= 16 << 20 for row in rows)
                or [row["path"] for row in rows] != sorted(row["path"] for row in rows)
                or sum(row["bytes"] for row in rows) != SOURCE_BYTES
                or git_tree(rows) != SOURCE_TREE):
            raise ValueError("complete original Git leaf/tree contract differs")
        expected_paths = {row["path"] for row in rows}
        if len(expected_paths) != SOURCE_FILES:
            raise ValueError("duplicate leaf path")
        current_stage, current_path = "source-path-inventory", source
        actual_paths = set()
        for path in source.rglob("*"):
            left()
            if path.is_symlink():
                raise ValueError("source preparation contains a symlink")
            if path.is_file():
                actual_paths.add(path.relative_to(source).as_posix())
        if actual_paths != expected_paths:
            raise ValueError("complete exported source path set differs")
        python = Path(sys.executable)
        current_stage, current_path = "external-python-before", python
        python_before = observe_tool(python)
        observed = []
        for row in rows:
            left()
            path = source / row["path"]
            current_stage, current_path = "sealed-source-leaf", path
            if path.resolve(strict=True) != path:
                raise ValueError("source leaf is not its canonical path")
            raw, metadata = sup.read_stable(path, 16 << 20)
            actual = {"path": row["path"], "mode": "100755" if metadata.st_mode & 0o111 else "100644", **pin(raw)}
            if any(actual[k] != row[k] for k in row):
                raise ValueError("full source Git leaf identity differs: " + row["path"])
            observed.append(actual)
        current_stage, current_path = "observed-source-tree", source
        if git_tree(observed) != SOURCE_TREE:
            raise ValueError("observed complete source Git tree differs")
        prepared = {**author, "schema": PREPARED_SCHEMA, "files": observed}
        prepared_raw = sup.wire(prepared)
        left()
        current_stage, current_path = "external-python-after", python
        python_after = observe_tool(python)
        if python_after != python_before:
            raise ValueError("host Python identity changed between complete source observations")
        for path, raw, limit in ((sp, supervisor_raw, 1 << 20), (method_path, method_raw, 1 << 20),
                                 (author_path, author_raw, 2 << 20)):
            current_stage, current_path = "sealed-control-after", path
            sup.read_pinned(path, pin(raw), limit)
        current_stage, current_path = "save-complete-source-snapshot", output
        result.update({"source_map": pin(author_raw), "supervisor": pin(supervisor_raw),
                       "preparer": pin(method_raw), "python_version": sys.version,
                       "python_before": python_before, "python_after": python_after,
                       "tool_observation_scope": "Complete external executable bytes and nine metadata fields before/after; host writers, shared libraries and kernel remain trusted. No sealed-input custody is claimed for host tools.",
                       "all_fixed_Git_leaf_fields_equal": True, "actual_tree": SOURCE_TREE,
                       "full_SHA_snapshot": sup.save(output, prepared_raw),
                       "full_SHA_snapshot_complete": True})
        left()
        result["status"] = "READONLY_SOURCE_PREPARATION_COMPLETE"
    except BaseException as caught:
        error = caught
        result["failure"] = {"type": type(caught).__name__, "message": str(caught)}
        result["failure_location"] = failure_location(current_stage, current_path)
    finally:
        result["seconds"] = time.monotonic() - began
        if time.monotonic() >= deadline:
            result["status"] = "HOLD"
            result.setdefault("failure", {"type": "TimeoutError", "message": "read-only preparation exceeded its fixed boundary"})
            if error is None:
                error = TimeoutError("read-only source preparation deadline exhausted")
        raw = json.dumps(result, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        with result_path.open("xb") as stream:
            stream.write(raw)
        result_path.chmod(0o600)
    print(json.dumps({"status": result["status"], "file_count": SOURCE_FILES,
                      "seconds": result["seconds"], "Source_execution": False, "Native_execution": False}), flush=True)
    if error is not None:
        if not isinstance(error, Exception):
            raise error
        print(type(error).__name__ + ": " + str(error), file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
