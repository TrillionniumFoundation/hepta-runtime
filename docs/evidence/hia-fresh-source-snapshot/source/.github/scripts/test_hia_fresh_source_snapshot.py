"""Finite real-filesystem controls; no materializer, product native or model runs."""

import hashlib
import errno
import importlib.util
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
HELPER = HERE / "hia_fresh_source_snapshot.py"
spec = importlib.util.spec_from_file_location("fresh_source_snapshot_controls", HELPER)
fresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fresh)

# These are the six complete original pure functions, unchanged, extracted from
# inode_source_projection.py, Git blob 729e85356bfeeda919bba80e278bf900859d16bf
# (whole source SHA256 ab9bcb80d18a9d6a9eba4da46ca26ecdd130ef451dfef2fbfd4a8d68de6c0bfc).
# This is a finite comparison fixture, not a historical qualification receipt.
LEGACY_SOURCE = r'''def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "ordinary relative source path")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "ordinary source file required: " + str(name))
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)

def identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode}

def file_names(root):
    names = set()
    for directory in DIRECTORIES:
        folder = root / directory
        if not folder.exists():
            continue
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory")
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            require(not path.is_symlink(), "source projection refuses symbolic links")
            if not path.is_dir():
                names.add(path.relative_to(root).as_posix())
    for name in ROOT_FILES:
        if (root / name).exists():
            names.add(name)
    return sorted(names)

def snapshot(root):
    return {name: identity(root, name) for name in file_names(root)}
'''
LEGACY_FUNCTIONS_SHA256 = "aa459e87e063770a275e7048681fbe7cb851e83422809fe56c3a7dcdc11013b2"


def legacy(root, directories, root_files):
    namespace = {"Path": Path, "stat": stat, "hashlib": hashlib,
                 "DIRECTORIES": directories, "ROOT_FILES": root_files}
    if hashlib.sha256(LEGACY_SOURCE.encode()).hexdigest() != LEGACY_FUNCTIONS_SHA256:
        raise ValueError("complete original pure function fixture changed")
    exec(compile(LEGACY_SOURCE, "original_inode_pure_functions", "exec"), namespace)
    return namespace["snapshot"](root)


class FreshSourceSnapshotControls(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.TemporaryDirectory(prefix="hia-fresh-source-controls-")
        self.base = Path(self.holder.name).resolve()
        self.root = self.base / "source"
        self.root.mkdir()
        (self.root / "src").mkdir()
        self.file("src/a", b"original source\x00\xff")
        self.file("Cargo.toml", b"[package]\n", 0o640)
        self.directories = ("src", "missing")
        self.root_files = ("Cargo.toml", "missing.txt")

    def tearDown(self):
        self.holder.cleanup()

    def file(self, name, raw, mode=0o644):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def scan(self):
        return fresh.snapshot(self.root, self.directories, self.root_files)

    def compare(self):
        expected = legacy(self.root, self.directories, self.root_files)
        actual = self.scan()
        self.assertEqual(actual, expected)
        self.assertEqual(list(actual), sorted(actual))
        return actual

    def at_read(self, target, mutation, *, accepted=False):
        identity = (target.stat().st_dev, target.stat().st_ino)
        read = os.read
        fired = []

        def intercepted(descriptor, count):
            value = read(descriptor, count)
            info = os.fstat(descriptor)
            if not fired and (info.st_dev, info.st_ino) == identity:
                fired.append(True)
                mutation()
            return value

        before_fds = set(os.listdir("/proc/self/fd"))
        with patch.object(fresh.os, "read", intercepted):
            if accepted:
                value = self.scan()
            else:
                with self.assertRaises(fresh.SnapshotError):
                    self.scan()
                value = None
        self.assertTrue(fired, "the real selected file must have been read")
        self.assertEqual(set(os.listdir("/proc/self/fd")), before_fds,
                         "all opened descriptors must close on success or refusal")
        return value

    def test_complete_ordinary_outputs_match_original(self):
        self.file("src/empty", b"", 0o600)
        self.file("src/executable", b"#!/bin/sh\nexit 0\n", 0o755)
        self.file("src/subdir/汉字.txt", bytes(range(256)))
        os.link(self.root / "src/a", self.root / "src/hardlink")
        result = self.compare()
        self.assertEqual(result["src/empty"]["bytes"], 0)
        self.assertEqual(result["src/executable"]["mode"], 0o755)
        self.assertEqual(result["Cargo.toml"]["mode"], 0o640)

    def test_pyc_directories_keep_non_pyc_descendants(self):
        self.file("src/sub.pyc/included.txt", b"included")
        self.file("src/sub.pyc/ignored.pyc", b"ignored")
        self.file("src/.pyc", b"leading-dot name has no suffix")
        result = self.compare()
        self.assertIn("src/sub.pyc/included.txt", result)
        self.assertIn("src/.pyc", result)
        self.assertNotIn("src/sub.pyc/ignored.pyc", result)

    def test_cache_subtrees_and_ignored_symlinks_match_original(self):
        self.file("src/__pycache__/deep/source.py", b"outside original domain")
        (self.root / "src/ignored.pyc").symlink_to(self.base / "does-not-exist")
        (self.root / "src/__pycache__/bad-link").symlink_to("/dev/null")
        (self.root / "src/alias.pyc").symlink_to(self.root / "src", target_is_directory=True)
        self.compare()

    def test_root_under_cache_still_selects_root_files(self):
        cached = self.base / "__pycache__" / "source"
        cached.parent.mkdir()
        self.root.rename(cached)
        self.root = cached
        result = self.compare()
        self.assertEqual(list(result), ["Cargo.toml"])

    def test_selected_cache_directory_has_empty_descendant_domain(self):
        self.file("__pycache__/bad.py", b"ignored")
        self.directories += ("__pycache__",)
        self.compare()

    def test_root_files_do_not_apply_descendant_cache_filter(self):
        self.file("root.pyc", b"explicit root file")
        self.root_files += ("root.pyc",)
        self.assertIn("root.pyc", self.compare())

    def test_absent_top_level_broken_symlinks_match_original(self):
        (self.root / "missing").symlink_to(self.base / "not-yet-a-directory")
        (self.root / "missing.txt").symlink_to(self.base / "not-yet-a-file")
        self.compare()

    def test_absent_top_level_symlink_loop_matches_original(self):
        (self.root / "missing").symlink_to("missing")
        (self.root / "missing.txt").symlink_to("missing.txt")
        self.compare()

    def test_selected_valid_top_level_symlink_refused(self):
        (self.root / "missing").symlink_to(self.root / "src", target_is_directory=True)
        with self.assertRaises(ValueError):
            legacy(self.root, self.directories, self.root_files)
        with self.assertRaises(fresh.SnapshotError):
            self.scan()

    def test_selected_nested_dangling_symlink_refused(self):
        (self.root / "src/link").symlink_to(self.base / "no-target")
        with self.assertRaises(ValueError):
            legacy(self.root, self.directories, self.root_files)
        with self.assertRaises(fresh.SnapshotError):
            self.scan()

    def test_ordinary_directory_required_for_directory_selection(self):
        self.file("missing", b"not a directory")
        with self.assertRaises(fresh.SnapshotError):
            self.scan()

    def test_ordinary_file_required_for_root_file_selection(self):
        (self.root / "missing.txt").mkdir()
        with self.assertRaises(fresh.SnapshotError):
            self.scan()

    def test_selected_fifo_refused_without_blocking(self):
        fifo = self.root / "src/fifo"
        os.mkfifo(fifo)
        with self.assertRaises(fresh.SnapshotError):
            self.scan()

    def test_ignored_fifo_is_not_opened(self):
        os.mkfifo(self.root / "src/ignored.pyc")
        self.compare()

    def test_source_ancestor_symlink_refused(self):
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(fresh.SnapshotError):
            fresh.snapshot(alias, self.directories, self.root_files)

    def test_noncanonical_or_ambiguous_selection_refused(self):
        for directories, root_files in [("src", ()), (("../src",), ()),
                                        (("src/sub",), ()), (("src", "src"), ()),
                                        ((True,), ()), (("src",), ("src",))]:
            with self.subTest(directories=directories, root_files=root_files):
                with self.assertRaises(fresh.SnapshotError):
                    fresh.snapshot(self.root, directories, root_files)
        with self.assertRaises(fresh.SnapshotError):
            fresh.snapshot("relative", (), ())

    def test_file_replaced_by_identical_bytes_while_held_refused(self):
        target = self.root / "src/a"
        raw = target.read_bytes()
        def replace():
            other = self.base / "replacement"
            other.write_bytes(raw)
            other.chmod(target.stat().st_mode & 0o7777)
            os.replace(other, target)
        self.at_read(target, replace)

    def test_same_inode_write_and_mtime_restoration_refused(self):
        target = self.root / "src/a"
        before = target.stat()
        def alter():
            target.write_bytes(b"X" * before.st_size)
            os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.at_read(target, alter)

    def test_same_inode_full_byte_aba_refused(self):
        target = self.root / "src/a"
        raw, before = target.read_bytes(), target.stat()
        def alter_restore():
            target.write_bytes(b"X" * len(raw))
            target.write_bytes(raw)
            os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.at_read(target, alter_restore)

    def test_source_file_mode_changed_refused(self):
        target = self.root / "src/a"
        self.at_read(target, lambda: target.chmod(0o600))

    def test_file_grows_while_reading_refused(self):
        target = self.root / "src/a"
        def append():
            with target.open("ab") as output:
                output.write(b"extra")
        self.at_read(target, append)

    def test_file_truncated_before_remaining_chunks_refused(self):
        target = self.file("src/a", b"x" * ((1 << 20) + 17))
        self.at_read(target, lambda: target.write_bytes(b"short"))

    def test_previously_hashed_file_changed_before_terminal_refused(self):
        late = self.file("src/z", b"late source")
        self.at_read(late, lambda: (self.root / "src/a").write_bytes(b"changed earlier source"))

    def test_file_rename_aba_refused(self):
        target = self.root / "src/a"
        moved = self.base / "moved"
        def rename_restore():
            target.rename(moved)
            moved.rename(target)
        self.at_read(target, rename_restore)

    def test_added_source_name_refused(self):
        self.at_read(self.root / "src/a", lambda: self.file("src/new", b"new"))

    def test_added_then_deleted_name_refused(self):
        directory = self.root / "src"
        before = directory.stat()
        def add_delete():
            added = self.file("src/transient", b"temporary")
            added.unlink()
            os.utime(directory, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.at_read(self.root / "src/a", add_delete)

    def test_ignored_name_add_delete_is_explicit_stronger_physical_refusal(self):
        def add_delete():
            added = self.file("src/transient.pyc", b"outside hash domain")
            added.unlink()
        self.at_read(self.root / "src/a", add_delete)

    def test_completed_child_directory_replacement_refused(self):
        self.file("src/a-child/inside", b"inside")
        late = self.file("src/z", b"late")
        def replace():
            child = self.root / "src/a-child"
            child.rename(self.base / "retained-child")
            child.mkdir()
            self.file("src/a-child/inside", b"inside")
        self.at_read(late, replace)

    def test_root_replaced_with_same_complete_bytes_refused(self):
        old_root = self.root
        def replace():
            moved = self.base / "retained-root"
            old_root.rename(moved)
            shutil.copytree(moved, old_root)
        self.at_read(self.root / "src/a", replace)

    def test_root_ancestor_redirected_during_read_refused(self):
        container = self.base / "container"
        container.mkdir()
        relocated = container / "source"
        self.root.rename(relocated)
        self.root = relocated
        moved = self.base / "retained-container"
        def redirect():
            container.rename(moved)
            container.symlink_to(moved, target_is_directory=True)
        self.at_read(self.root / "src/a", redirect)

    def test_dangling_top_level_target_appears_elsewhere_refused(self):
        future = self.base / "appears"
        (self.root / "missing.txt").symlink_to(future)
        self.at_read(self.root / "src/a", lambda: future.write_bytes(b"present now"))

    def test_external_sibling_creation_is_permitted(self):
        expected = legacy(self.root, self.directories, self.root_files)
        actual = self.at_read(self.root / "src/a", lambda: (self.base / "independent-output").mkdir(),
                              accepted=True)
        self.assertEqual(actual, expected)

    def test_existing_ignored_file_bytes_are_outside_hash_domain(self):
        ignored = self.file("src/existing.pyc", b"old ignored bytes")
        expected = legacy(self.root, self.directories, self.root_files)
        actual = self.at_read(self.root / "src/a", lambda: ignored.write_bytes(b"new ignored bytes"),
                              accepted=True)
        self.assertEqual(actual, expected)

    def test_fresh_calls_read_all_bytes_and_do_not_cache_hashes(self):
        target = self.file("src/a", bytes(range(256)) * 8193)
        identity = (target.stat().st_dev, target.stat().st_ino)
        actual_read = os.read
        read_bytes = []
        def observe(descriptor, count):
            value = actual_read(descriptor, count)
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino) == identity:
                read_bytes.append(len(value))
            return value
        with patch.object(fresh.os, "read", observe):
            first = self.scan()
            second = self.scan()
        self.assertEqual(first, second)
        self.assertEqual(sum(read_bytes), 2 * target.stat().st_size)
        target.write_bytes(b"a later independent snapshot is a new input")
        third = self.compare()
        self.assertNotEqual(first["src/a"]["sha256"], third["src/a"]["sha256"])

    def test_read_io_failure_refuses_and_closes_real_descriptors(self):
        def fail():
            raise OSError(errno.EIO, "deliberate finite read boundary failure")
        self.at_read(self.root / "src/a", fail)

    def test_initial_root_fstat_failure_closes_original_descriptor(self):
        original = os.fstat
        fired = []
        def fail_once(descriptor):
            if not fired:
                fired.append(True)
                raise OSError(errno.EIO, "deliberate first opened descriptor failure")
            return original(descriptor)
        before = set(os.listdir("/proc/self/fd"))
        with patch.object(fresh.os, "fstat", fail_once):
            with self.assertRaises(fresh.SnapshotError):
                self.scan()
        self.assertTrue(fired)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_descriptor_usage_is_bounded_by_depth_not_file_count(self):
        for index in range(256):
            self.file("src/bulk/%04d" % index, str(index).encode())
        code = """import importlib.util,resource,sys
from pathlib import Path
resource.setrlimit(resource.RLIMIT_NOFILE,(48,48))
spec=importlib.util.spec_from_file_location('actual_fresh',sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
rows=module.snapshot(Path(sys.argv[2]),('src','missing'),('Cargo.toml','missing.txt'))
assert len(rows)==258
print('complete 258 files under 48 descriptors')
"""
        result = subprocess.run([sys.executable, "-I", "-B", "-c", code,
                                 str(HELPER), str(self.root)], capture_output=True,
                                timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b"complete 258 files under 48 descriptors\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
