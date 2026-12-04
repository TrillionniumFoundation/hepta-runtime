"""Fresh, complete source snapshots through directory-relative no-follow opens.

This helper is opt-in. It does not import, replace or weaken any historical
reader. A caller must separately bind this source and its explicit current to
retained relation before using the result as a qualification input.

The name/hash/mode result preserves the original single-component selection:
all descendants of selected ordinary directories except __pycache__ subtrees
and files whose final suffix is .pyc, plus present selected root files. An
ordinary directory named x.pyc is traversed; an ignored symlink is not followed.
Missing selected entries, including top-level dangling symlinks, retain the
original exists()-based omission. No digest or directory result survives a call.

Physical closure is deliberately stronger than the original name enumeration:
selected directories (including the source root) keep their complete names and
full physical stamps through the final reopen; even an add/delete ABA is refused.
Ignored file contents remain outside the hash domain. Ancestors outside the
source keep identity/type/permissions/ownership, not sibling-sensitive timestamps.
This is a bounded observation of ordinary files, not an atomic filesystem lock.
"""

import errno
import hashlib
import os
from pathlib import Path
import stat


_DIRECTORY_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
_FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_CHUNK = 1 << 20


class SnapshotError(ValueError):
    """An input, observed physical boundary, or complete byte read was invalid."""


def _require(value, message):
    if not value:
        raise SnapshotError(message)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_uid, info.st_gid, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _ancestor_identity(info):
    # Creating an independent sibling output must not invalidate its source.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _selection(value, label):
    _require(type(value) in (tuple, list), label + " must be an explicit sequence")
    result = tuple(value)
    for name in result:
        _require(type(name) is str and name not in ("", ".", "..")
                 and "/" not in name and "\0" not in name,
                 label + " must contain ordinary single-component names")
    _require(len(result) == len(set(result)), label + " contains duplicate names")
    return result


def _open_root(root):
    """Open the entire lexical path without following an ancestor symlink."""
    descriptor = os.open("/", _DIRECTORY_FLAGS)
    try:
        identities = [_ancestor_identity(os.fstat(descriptor))]
        for component in root.parts[1:]:
            child = os.open(component, _DIRECTORY_FLAGS, dir_fd=descriptor)
            try:
                info = os.fstat(child)
                _require(stat.S_ISDIR(info.st_mode), "ordinary source ancestor required")
                identities.append(_ancestor_identity(info))
            except BaseException:
                os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
        return descriptor, tuple(identities)
    except BaseException:
        os.close(descriptor)
        raise


def _names(descriptor):
    # listdir(fd) reads the retained directory, never a newly resolved alias.
    return tuple(sorted(os.listdir(descriptor)))


def _top_entry(descriptor, name):
    """Preserve the original top-level exists() rule without opening an alias."""
    try:
        info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return None, None
    if stat.S_ISLNK(info.st_mode):
        try:
            # Only the original existence question uses following metadata. No
            # selected file/directory is ever opened or read through this link.
            os.stat(name, dir_fd=descriptor, follow_symlinks=True)
        except OSError as error:
            if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                return None, _stamp(info)
            raise
        raise SnapshotError("selected source entry is a symbolic link: " + name)
    return info, None


def _read_file(parent, leaf, name, expected):
    descriptor = os.open(leaf, _FILE_FLAGS, dir_fd=parent)
    try:
        before = os.fstat(descriptor)
        _require(stat.S_ISREG(before.st_mode) and _stamp(before) == expected,
                 "ordinary unchanged source file required: " + name)
        sha256 = hashlib.sha256()
        blob = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(_CHUNK, remaining))
            _require(bool(chunk), "source file truncated while reading: " + name)
            remaining -= len(chunk)
            sha256.update(chunk)
            blob.update(chunk)
        _require(os.read(descriptor, 1) == b"", "source file grew while reading: " + name)
        _require(_stamp(os.fstat(descriptor)) == expected,
                 "source file changed while reading: " + name)
        _require(_stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == expected,
                 "source file path changed while reading: " + name)
        return {"bytes": before.st_size, "sha256": sha256.hexdigest(),
                "git_blob": blob.hexdigest(), "mode": stat.S_IMODE(before.st_mode)}
    finally:
        os.close(descriptor)


def _directory_record(descriptor):
    info = os.fstat(descriptor)
    _require(stat.S_ISDIR(info.st_mode), "ordinary source directory required")
    return {"stamp": _stamp(info), "names": _names(descriptor),
            "files": {}, "directories": {}}


def _seal_directory(descriptor, record, name):
    _require(_stamp(os.fstat(descriptor)) == record["stamp"]
             and _names(descriptor) == record["names"]
             and _stamp(os.fstat(descriptor)) == record["stamp"],
             "source directory changed during scan: " + name)


def _capture_directory(parent, leaf, name, expected, result, *, excluded=False):
    descriptor = os.open(leaf, _DIRECTORY_FLAGS, dir_fd=parent)
    try:
        _require(_stamp(os.fstat(descriptor)) == expected,
                 "source directory changed before capture: " + name)
        record = _directory_record(descriptor)
        if not excluded:
            for child in record["names"]:
                if child == "__pycache__":
                    continue
                info = os.stat(child, dir_fd=descriptor, follow_symlinks=False)
                relative = name + "/" + child
                if stat.S_ISDIR(info.st_mode):
                    # rglob still visits children of an ordinary x.pyc directory.
                    record["directories"][child] = _capture_directory(
                        descriptor, child, relative, _stamp(info), result)
                elif Path(child).suffix != ".pyc":
                    _require(stat.S_ISREG(info.st_mode),
                             "ordinary source file required: " + relative)
                    record["files"][child] = _stamp(info)
                    result[relative] = _read_file(descriptor, child, relative, _stamp(info))
        _seal_directory(descriptor, record, name)
        _require(_stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == expected,
                 "source directory path changed during capture: " + name)
        return record
    finally:
        os.close(descriptor)


def _terminal_directory(descriptor, record, prefix):
    """Reopen every selected file/directory and compare its original full stamp."""
    _seal_directory(descriptor, record, prefix or ".")
    for leaf, expected in record["files"].items():
        name = prefix + "/" + leaf if prefix else leaf
        current = os.open(leaf, _FILE_FLAGS, dir_fd=descriptor)
        try:
            info = os.fstat(current)
            _require(stat.S_ISREG(info.st_mode) and _stamp(info) == expected,
                     "source file changed at terminal reopen: " + name)
            _require(_stamp(os.stat(leaf, dir_fd=descriptor, follow_symlinks=False)) == expected
                     and _stamp(os.fstat(current)) == expected,
                     "source file path changed at terminal reopen: " + name)
        finally:
            os.close(current)
    for leaf, child_record in record["directories"].items():
        name = prefix + "/" + leaf if prefix else leaf
        current = os.open(leaf, _DIRECTORY_FLAGS, dir_fd=descriptor)
        try:
            _terminal_directory(current, child_record, name)
            _require(_stamp(os.stat(leaf, dir_fd=descriptor, follow_symlinks=False))
                     == child_record["stamp"], "source directory path changed at terminal reopen: " + name)
        finally:
            os.close(current)
    _seal_directory(descriptor, record, prefix or ".")


def snapshot(root, directories, root_files):
    """Return a new exact sorted {name: {bytes, sha256, git_blob, mode}} snapshot.

    Hash every selected file once in this invocation, then reopen all selected
    paths and compare full stamps and directory inventories. At most one file
    and a depth-bounded directory stack are held. No persistent cache is used.
    """
    raw_root = os.fspath(root)
    _require(type(raw_root) is str and raw_root == os.path.abspath(raw_root),
             "source root must be a canonical absolute path")
    root = Path(raw_root)
    _require(root.anchor == "/", "source root must use the ordinary absolute anchor")
    directories = _selection(directories, "directories")
    root_files = _selection(root_files, "root_files")
    _require(not set(directories) & set(root_files), "selected directory/file domains overlap")
    descriptor = None
    try:
        descriptor, ancestors = _open_root(root)
        record = _directory_record(descriptor)
        result = {}
        absent = {}
        for name in directories:
            info, dangling = _top_entry(descriptor, name)
            if info is None:
                absent[name] = dangling
                continue
            _require(stat.S_ISDIR(info.st_mode), "ordinary selected directory required: " + name)
            record["directories"][name] = _capture_directory(
                descriptor, name, name, _stamp(info), result,
                excluded="__pycache__" in root.parts or name == "__pycache__")
        for name in root_files:
            info, dangling = _top_entry(descriptor, name)
            if info is None:
                absent[name] = dangling
                continue
            _require(stat.S_ISREG(info.st_mode), "ordinary selected root file required: " + name)
            record["files"][name] = _stamp(info)
            result[name] = _read_file(descriptor, name, name, _stamp(info))
        _seal_directory(descriptor, record, ".")

        current, current_ancestors = _open_root(root)
        try:
            _require(current_ancestors == ancestors, "original source ancestor identity changed")
            _terminal_directory(current, record, "")
            for name, dangling in absent.items():
                info, now_dangling = _top_entry(current, name)
                _require(info is None and now_dangling == dangling,
                         "originally absent selected entry changed: " + name)
            _seal_directory(current, record, ".")
        finally:
            os.close(current)

        final, final_ancestors = _open_root(root)
        try:
            _require(final_ancestors == ancestors, "original source path changed after terminal scan")
            _seal_directory(final, record, ".")
            _seal_directory(descriptor, record, ".")
        finally:
            os.close(final)
        return {name: result[name] for name in sorted(result)}
    except OSError as error:
        raise SnapshotError("source snapshot filesystem refusal: " + str(error)) from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
