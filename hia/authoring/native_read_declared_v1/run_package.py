"""Run exactly one mapped author module against an independent official Core.

The ordinary source owner must first capture the full Core and Runtime source
trees and this entry's exact bytes. Every child forwards the same independent
publication inputs. This entry does not choose a native profile or set budgets.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import json
import importlib.util
import os
from pathlib import Path
import runpy
import stat
import sys


_AUTHOR_PATH = "hia/authoring/native_read_declared_v1/"
_INDEPENDENT_MODULE_PREFIX = "hia_native_worker_read_declared_v1"
_BOOTSTRAP_PATHS = (_AUTHOR_PATH + "package_context.py", _AUTHOR_PATH + "run_package.py")
_INPUT_ARGUMENTS = (
    "core_root", "runtime_root", "core_source_rows", "core_source_rows_sha256",
    "expected_core_commit", "expected_core_tree", "runtime_source_rows",
    "runtime_source_rows_sha256", "expected_runtime_commit", "expected_runtime_tree",
    "package_map", "package_map_sha256", "phase_inputs", "phase_inputs_sha256",
)
_PATH_ARGUMENTS = {"core_root", "runtime_root", "core_source_rows", "runtime_source_rows",
                   "package_map", "phase_inputs"}


def _require(value, message):
    if not value:
        raise ValueError(message)


def _digest(value, size):
    return type(value) is str and len(value) == size and value != "0" * size and all(
        letter in "0123456789abcdef" for letter in value)


def _captured_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit,
                 "bounded single-link bootstrap input required")
        raw = b""
        while len(raw) < before.st_size:
            chunk = os.read(fd, min(65536, before.st_size - len(raw)))
            _require(chunk, "bootstrap input truncated")
            raw += chunk
        stamp = lambda value: (value.st_dev, value.st_ino, value.st_uid, value.st_gid,
                               value.st_mode, value.st_nlink, value.st_size,
                               value.st_mtime_ns, value.st_ctime_ns)
        _require(not os.read(fd, 1) and stamp(before) == stamp(os.fstat(fd)) == stamp(os.lstat(path)),
                 "bootstrap input changed")
        return raw, before.st_mode, stamp(before)
    finally:
        os.close(fd)


def bootstrap_source(path):
    return _captured_regular(path, 65536)[0]


def _entry_arguments():
    # Fixed caller-admitted entry; no context code executes to select authority.
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in _INPUT_ARGUMENTS:
        parser.add_argument("--" + name.replace("_", "-"),
                            required=name not in ("phase_inputs", "phase_inputs_sha256"),
                            type=Path if name in _PATH_ARGUMENTS else str)
    parser.add_argument("--module", required=True)
    parser.add_argument("module_arguments", nargs=argparse.REMAINDER)
    result = parser.parse_args()
    if result.module_arguments[:1] != ["--"]:
        parser.error("an explicit -- must precede original module arguments")
    return result


def _unique_fields(pairs):
    value = {}
    for name, item in pairs:
        _require(name not in value, "duplicate Runtime source field")
        value[name] = item
    return value


def _closed_runtime_rows(raw):
    def nonfinite(_):
        raise ValueError("nonfinite Runtime source field")
    value = json.loads(raw, object_pairs_hook=_unique_fields, parse_constant=nonfinite)
    if type(value) is list:
        _require(all(type(row) is dict and set(row) == {"path", "bytes", "blob", "mode", "sha256"}
                     and type(row["path"]) is str for row in value), "closed Runtime source rows required")
        _require(len({row["path"] for row in value}) == len(value), "duplicate Runtime source path")
        value = {row["path"]: {name: row[name] for name in ("bytes", "blob", "mode", "sha256")}
                 for row in value}
    _require(type(value) is dict and 0 < len(value) <= 100000 and list(value) == sorted(value),
             "complete sorted Runtime source rows required")
    for name, row in value.items():
        _require(type(name) is str and name and not name.startswith("/")
                 and "\\" not in name and "\0" not in name
                 and all(part not in ("", ".", "..") for part in name.split("/")),
                 "relative Runtime source path required")
        _require(type(row) is dict and set(row) == {"bytes", "blob", "mode", "sha256"}
                 and type(row["bytes"]) is int and 0 <= row["bytes"] <= 64 << 20
                 and row["mode"] in ("100644", "100755")
                 and _digest(row["blob"], 40) and _digest(row["sha256"], 64),
                 "closed Runtime source row required")
    return value


def _runtime_tree(rows):
    tree = {}
    for path, row in rows.items():
        node = tree
        parts = path.split("/")
        for part in parts[:-1]:
            _require(part not in node or type(node[part]) is dict, "Runtime source path collision")
            node = node.setdefault(part, {})
        _require(parts[-1] not in node, "Runtime source path collision")
        node[parts[-1]] = (row["mode"], row["blob"])
    def emit(node):
        pieces = []
        for name, value in sorted(node.items(), key=lambda item:
                (item[0] + ("/" if type(item[1]) is dict else "")).encode()):
            mode, oid = ("40000", emit(value)) if type(value) is dict else value
            pieces.append(mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid))
        raw = b"".join(pieces)
        return sha1(b"tree " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    return emit(tree)


def _admitted_context_source(here, parsed):
    root, rows_path = parsed.runtime_root, parsed.runtime_source_rows
    _require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir()
             and rows_path.is_absolute() and rows_path.resolve(strict=True) == rows_path,
             "absolute original Runtime authority paths required")
    _require(here == root / _BOOTSTRAP_PATHS[1], "entry came from a different Runtime source")
    _require(_digest(parsed.runtime_source_rows_sha256, 64)
             and _digest(parsed.expected_runtime_commit, 40) and _digest(parsed.expected_runtime_tree, 40),
             "explicit independent Runtime identities required")
    rows_raw = _captured_regular(rows_path, 16 << 20)[0]
    _require(sha256(rows_raw).hexdigest() == parsed.runtime_source_rows_sha256,
             "independent Runtime rows pin differs")
    rows = _closed_runtime_rows(rows_raw)
    _require(_runtime_tree(rows) == parsed.expected_runtime_tree, "independent Runtime tree differs")
    captured = {}
    for name in (_BOOTSTRAP_PATHS[1], _BOOTSTRAP_PATHS[0]):
        path = root / name
        _require(path.resolve(strict=True) == path and name in rows, "fixed original bootstrap source required")
        raw, mode, _ = _captured_regular(path, 65536)
        row = rows[name]
        actual_blob = sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        _require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"]
                 and actual_blob == row["blob"] and bool(mode & 0o111) == (row["mode"] == "100755"),
                 ("context" if name == _BOOTSTRAP_PATHS[0] else "entry")
                 + " source differs from independently pinned Runtime")
        captured[name] = raw
    # Compile these exact bytes, never reopen the checked path.
    return root / _BOOTSTRAP_PATHS[0], captured[_BOOTSTRAP_PATHS[0]]



def load_context_source(parsed=None):
    if not sys.flags.isolated or not sys.dont_write_bytecode or os.environ.get("PYTHONPYCACHEPREFIX"):
        raise ValueError("isolated no-bytecode author entry required")
    name = "hia_native_read_package_context"
    if name in sys.modules or any(key == "hepta" or key.startswith(("hepta.", "tools.", "experiments."))
                                  or key == _INDEPENDENT_MODULE_PREFIX
                                  or key.startswith(_INDEPENDENT_MODULE_PREFIX + ".")
                                  for key in sys.modules):
        raise ValueError("project source was loaded before independent source admission")
    here = Path(__file__).absolute()
    if here.resolve(strict=True) != here:
        raise ValueError("bootstrap entry is not its original file")
    parsed = _entry_arguments() if parsed is None else parsed
    source, admitted_raw = _admitted_context_source(here, parsed)
    spec = importlib.util.spec_from_file_location(name, source)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(admitted_raw, str(source), "exec", dont_inherit=True), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def arguments(module, parsed=None):
    result = _entry_arguments() if parsed is None else parsed
    _require(tuple(module.Inputs.__dataclass_fields__) == _INPUT_ARGUMENTS,
             "fixed independent input fields differ from admitted context")
    inputs = module.Inputs(**{name: getattr(result, name) for name in _INPUT_ARGUMENTS})
    return inputs, result.module, result.module_arguments[1:]


def execute(module, context, selected, argv):
    logical = context.module_source(selected)
    module.require(logical in context.package_rows and logical.endswith(".py")
                   and not logical.endswith("/__init__.py"), "closed mapped module selection required")
    context.recheck()
    module.activate(context)
    original_path, original_argv = list(sys.path), list(sys.argv)
    finder = module.CapturedPackageFinder(context)
    sys.path[:0] = context.import_roots()
    sys.meta_path.insert(0, finder)
    sys.argv[:] = [str(context.source_path(logical)), *argv]
    primary = None
    try:
        context.admit_loaded_package_sources()
        runpy.run_module(selected, run_name="__main__", alter_sys=True)
    except BaseException as error:
        primary = error
    failures = []
    for label, action in (("loaded-source", context.admit_loaded_package_sources),
                          ("source-recheck", context.recheck)):
        try:
            action()
        except BaseException as error:
            failures.append((label, error))
    try:
        module.require(sys.meta_path and sys.meta_path[0] is finder,
                       "captured source finder changed during author execution")
        sys.meta_path.remove(finder)
    except BaseException as error:
        failures.append(("source-finder", error))
    sys.path[:], sys.argv[:] = original_path, original_argv
    if failures:
        description = "; ".join(label + ": " + repr(error) for label, error in failures)
        if primary is None or isinstance(primary, SystemExit) and primary.code in (None, 0):
            primary = failures[0][1]
        primary.add_note(description)
    if primary is not None:
        raise primary


def main():
    parsed = _entry_arguments()
    module = load_context_source(parsed)
    inputs, selected, argv = arguments(module, parsed)
    context = module.PackageContext(inputs)
    module.require(Path(__file__).absolute() == context.runtime_root / module.BOOTSTRAP_FILES[1],
                   "entry came from a different Runtime source")
    execute(module, context, selected, argv)


if __name__ == "__main__":
    main()
