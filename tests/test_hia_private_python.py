#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Offline prefix-copy/refusal controls; no fixture executable is run."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import package_private_release as admission
import prepare_hia_private_python as prepare


class PrefixFixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hia-private-python-control-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.addCleanup(self.relax)
        self.source, self.destination = self.root / "source", self.root / "private"
        (self.source / "bin").mkdir(parents=True)
        (self.source / "lib/python3.14").mkdir(parents=True)
        for name, raw, mode in (("bin/python3.14", b"NONEXECUTED EXE FIXTURE\n", 0o777),
                                ("lib/libpython3.14.so.1.0", b"NONEXECUTED DSO FIXTURE\n", 0o666),
                                ("lib/python3.14/os.py", b"# SOURCE FIXTURE\n", 0o644)):
            path = self.source / name
            path.write_bytes(raw)
            path.chmod(mode)
        (self.source / "bin/python").symlink_to("python3.14")
        (self.source / "lib/libpython3.14.so").symlink_to("libpython3.14.so.1.0")
        (self.source / "lib64").symlink_to("lib")

    def relax(self):
        for path, dirs, files in os.walk(self.root, topdown=True, followlinks=False):
            Path(path).chmod(0o700)
            for name in dirs:
                selected = Path(path) / name
                if not selected.is_symlink():
                    selected.chmod(0o700)

    def copied(self):
        return prepare.copy_prefix(self.source, self.destination, prepare.Deadline())


class PrefixControls(PrefixFixture, unittest.TestCase):
    def test_all_bytes_relative_links_and_executable_bits_are_preserved(self):
        old, new = self.copied()
        self.assertEqual(set(old), set(new))
        self.assertEqual(old["bin/python3.14"]["sha256"], new["bin/python3.14"]["sha256"])
        self.assertEqual(stat.S_IMODE(new["bin/python3.14"]["identity"]["st_mode"]), 0o555)
        self.assertEqual(stat.S_IMODE(new["lib/libpython3.14.so.1.0"]["identity"]["st_mode"]), 0o444)
        self.assertEqual(stat.S_IMODE(new[""]["identity"]["st_mode"]), 0o500)
        self.assertEqual(os.readlink(self.destination / "bin/python"), "python3.14")
        self.assertEqual(os.readlink(self.destination / "lib64"), "lib")

    def test_original_0777_is_unchanged_and_original_admission_remains_strict(self):
        before = prepare.inventory(self.source, prepare.Deadline())
        with self.assertRaisesRegex(ValueError, "protected_mode"):
            admission.capture(self.source / "bin/python3.14")
        self.copied()
        self.assertEqual(before, prepare.inventory(self.source, prepare.Deadline()))
        self.assertEqual(stat.S_IMODE((self.source / "bin/python3.14").stat().st_mode), 0o777)
        self.assertEqual(admission.capture(self.destination / "bin/python3.14")[1]["mode"], "0555")

    def test_absolute_symlink_is_not_relocated_back_to_shared_prefix(self):
        (self.source / "absolute").symlink_to(self.source / "bin/python3.14")
        with self.assertRaisesRegex(ValueError, "relative and internal"):
            self.copied()

    def test_parent_escape_link_is_rejected(self):
        (self.source / "outside").symlink_to("../unobserved")
        with self.assertRaisesRegex(ValueError, "escapes"):
            self.copied()

    def test_dangling_symlink_is_rejected(self):
        (self.source / "missing").symlink_to("does-not-exist")
        with self.assertRaisesRegex(ValueError, "dangling"):
            self.copied()

    def test_relative_symlink_cycle_is_rejected(self):
        (self.source / "a").symlink_to("b")
        (self.source / "b").symlink_to("a")
        with self.assertRaisesRegex(ValueError, "cycle"):
            self.copied()

    def test_directory_ancestor_cycle_is_rejected(self):
        (self.source / "lib/loop").symlink_to("../lib")
        with self.assertRaisesRegex(ValueError, "ancestor cycle"):
            self.copied()

    def test_link_cannot_traverse_a_regular_file(self):
        (self.source / "bad").symlink_to("bin/python3.14/child")
        with self.assertRaisesRegex(ValueError, "traverses a file"):
            self.copied()

    def test_input_root_symlink_is_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "canonical"):
            prepare.copy_prefix(alias, self.destination, prepare.Deadline())

    def test_output_parent_symlink_is_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "canonical"):
            prepare.copy_prefix(self.source, alias / "destination", prepare.Deadline())

    def test_existing_destination_is_not_overwritten(self):
        self.destination.mkdir()
        marker = self.destination / "prior"
        marker.write_bytes(b"prior task")
        with self.assertRaises(FileExistsError):
            self.copied()
        self.assertEqual(marker.read_bytes(), b"prior task")

    def test_overlapping_source_and_output_are_refused(self):
        for output in (self.source, self.source / "child", self.root):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "disjoint"):
                prepare.copy_prefix(self.source, output, prepare.Deadline())

    def test_special_file_never_blocks_read(self):
        os.mkfifo(self.source / "fifo")
        with self.assertRaisesRegex(ValueError, "non-ordinary"):
            self.copied()

    def test_setuid_setgid_and_sticky_source_entries_are_refused(self):
        path = self.source / "bin/python3.14"
        for mode in (0o4777, 0o2777, 0o1777):
            path.chmod(mode)
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "bounded ordinary"):
                prepare.inventory(self.source, prepare.Deadline())

    def test_special_directory_mode_is_refused(self):
        (self.source / "lib").chmod(0o1755)
        with self.assertRaisesRegex(ValueError, "special mode"):
            prepare.inventory(self.source, prepare.Deadline())

    def test_file_replaced_before_descriptor_open_is_refused(self):
        path = self.source / "bin/python3.14"
        before = path.stat(follow_symlinks=False)
        path.unlink()
        path.write_bytes(b"replacement")
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaisesRegex(ValueError, "changed before open"):
                prepare.read_regular(parent, path.name, before, prepare.Deadline())
        finally:
            os.close(parent)

    def test_same_size_file_mutation_during_read_is_refused(self):
        path = self.source / "bin/python3.14"
        before, original_read = path.stat(follow_symlinks=False), os.read
        changed = False
        def changing(fd, count):
            nonlocal changed
            raw = original_read(fd, count)
            if raw and not changed:
                changed = True
                path.write_bytes(b"X" * before.st_size)
            return raw
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with mock.patch.object(prepare.os, "read", side_effect=changing), self.assertRaisesRegex(ValueError, "changed while read"):
                prepare.read_regular(parent, path.name, before, prepare.Deadline())
        finally:
            os.close(parent)

    def test_source_mutation_after_copy_is_not_hidden_by_matching_destination(self):
        original = prepare.inventory
        source_reads = 0
        def mutate(root, deadline, **kwargs):
            nonlocal source_reads
            if Path(root) == self.source:
                source_reads += 1
                if source_reads == 2:
                    (self.source / "bin/python3.14").write_bytes(b"late changed source")
            return original(root, deadline, **kwargs)
        with mock.patch.object(prepare, "inventory", side_effect=mutate), self.assertRaisesRegex(ValueError, "changed during copying"):
            self.copied()

    def test_copied_hardlink_or_writable_mode_is_refused(self):
        self.copied()
        executable = self.destination / "bin/python3.14"
        executable.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "not protected"):
            prepare.inventory(self.destination, prepare.Deadline(), protected=True)
        executable.chmod(0o555)
        os.link(executable, self.root / "outside-hardlink")
        with self.assertRaisesRegex(ValueError, "not protected"):
            prepare.inventory(self.destination, prepare.Deadline(), protected=True)

    def test_copy_membership_type_bytes_mode_and_link_changes_are_refused(self):
        old, original = self.copied()
        changes = (lambda rows: rows.pop("bin/python"),
                   lambda rows: rows["bin/python3.14"].update(kind="link"),
                   lambda rows: rows["bin/python3.14"].update(sha256="0" * 64),
                   lambda rows: rows["bin/python3.14"]["identity"].update(st_mode=stat.S_IFREG | 0o444),
                   lambda rows: rows["bin/python"].update(target="elsewhere"))
        for change in changes:
            new = copy.deepcopy(original)
            change(new)
            with self.assertRaises(ValueError):
                prepare.compare_copy(old, new)

    def test_file_total_and_entry_bounds_are_not_expandable_from_input(self):
        for name, bound in (("MAX_FILE", 1), ("MAX_BYTES", 1), ("MAX_ENTRIES", 1)):
            with self.subTest(name=name), mock.patch.object(prepare, name, bound), self.assertRaises(ValueError):
                prepare.inventory(self.source, prepare.Deadline())

    def test_expired_preparation_budget_refuses_more_reads(self):
        deadline = prepare.Deadline()
        deadline.started -= 121
        with self.assertRaises(TimeoutError):
            prepare.inventory(self.source, deadline)


class ParentControls(PrefixFixture, unittest.TestCase):
    def test_task_owned_parent_descriptor_retains_identity_across_its_own_child_creation(self):
        binding = prepare.DirectoryBinding(self.root)
        try:
            before = binding.before
            fd = binding.mkdir("owned-child")
            os.close(fd)
            after = binding.check()
            self.assertEqual((before["st_dev"], before["st_ino"]), (after["st_dev"], after["st_ino"]))
            self.assertEqual(after, prepare.identity(self.root.stat()))
            self.assertEqual(stat.S_IMODE((self.root / "owned-child").stat().st_mode), 0o700)
        finally:
            binding.close()

    def test_group_writable_parent_is_refused(self):
        self.root.chmod(0o770)
        with self.assertRaisesRegex(ValueError, "owned and protected"):
            prepare.DirectoryBinding(self.root)

    def test_world_writable_parent_is_refused(self):
        self.root.chmod(0o707)
        with self.assertRaisesRegex(ValueError, "owned and protected"):
            prepare.DirectoryBinding(self.root)

    def test_another_owner_is_refused_without_changing_directory_ownership(self):
        actual = os.getuid()
        with mock.patch.object(prepare.os, "getuid", return_value=actual + 1), self.assertRaisesRegex(ValueError, "owned and protected"):
            prepare.DirectoryBinding(self.root)
        self.assertEqual(self.root.stat().st_uid, actual)

    def test_parent_path_replacement_cannot_retarget_an_open_directory_descriptor(self):
        path = self.root / "bound"
        path.mkdir(mode=0o700)
        binding = prepare.DirectoryBinding(path)
        try:
            path.rename(self.root / "original-object")
            path.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "object changed"):
                binding.mkdir("must-not-be-created")
            self.assertFalse((path / "must-not-be-created").exists())
        finally:
            binding.close()

    def test_parent_mode_change_after_binding_is_refused(self):
        binding = prepare.DirectoryBinding(self.root)
        try:
            self.root.chmod(0o770)
            with self.assertRaisesRegex(ValueError, "owned and protected"):
                binding.check()
        finally:
            binding.close()


class ProbeControls(PrefixFixture, unittest.TestCase):
    def observation(self):
        exe = self.source / "bin/python3.14"
        library = self.source / "lib/libpython3.14.so.1.0"
        def mapped(path):
            observed = path.stat()
            return {"path": str(path), "mapped_path": str(path), "device_major": os.major(observed.st_dev),
                    "device_minor": os.minor(observed.st_dev), "inode": observed.st_ino}
        return {"schema": "hepta.runtime.private-python-probe.v1", "executable": str(exe),
            "proc_self_exe": str(exe), "prefix": str(self.source), "base_prefix": str(self.source),
            "exec_prefix": str(self.source), "base_exec_prefix": str(self.source), "version": "fixture only",
            "shared_libpython": 1, "isolated": 1, "no_site": 1, "dont_write_bytecode": True,
            "environment_overrides": [], "sys_path": [str(self.source / "lib/python3.14")],
            "stdlib_paths": {"stdlib": str(self.source / "lib/python3.14")},
            "modules": {"os": str(self.source / "lib/python3.14/os.py")},
            "mapped_files": [mapped(exe), mapped(library)]}

    def run_observation(self, value, *, returncode=0):
        output = self.root / "probe"
        output.mkdir()
        (output / "empty-cwd").mkdir()
        result = subprocess.CompletedProcess([], returncode, prepare.canonical(value), b"original stderr")
        with mock.patch.object(prepare.subprocess, "run", return_value=result) as invoke:
            observed = prepare.probe(self.source / "bin/python3.14", self.source, output, "fixture", prepare.Deadline())
        return observed, invoke.call_args, output

    def test_probe_retains_exact_isolation_argv_without_loader_or_python_environment(self):
        value, call, output = self.run_observation(self.observation())
        self.assertEqual(call.args[0][1:5], ["-I", "-S", "-B", "-c"])
        self.assertEqual(call.args[0][-1], prepare.PROBE)
        self.assertEqual(set(call.kwargs["env"]), {"PATH", "LANG", "LC_ALL"})
        self.assertLessEqual(call.kwargs["timeout"], 15)
        self.assertEqual((output / "fixture.stderr").read_bytes(), b"original stderr")
        self.assertIn("prefix/lib/libpython3.14.so.1.0", value["mapped_identities"])

    def test_alias_flags_or_new_environment_authority_are_refused(self):
        for key, value in (("isolated", True), ("no_site", 1.0), ("dont_write_bytecode", 1),
                           ("shared_libpython", True), ("environment_overrides", ["LD_LIBRARY_PATH"])):
            with self.subTest(key=key):
                original = self.observation()
                original[key] = value
                path = self.root / "probe"
                if path.exists():
                    for member in path.iterdir():
                        if member.is_file():
                            member.unlink()
                    (path / "empty-cwd").rmdir()
                    path.rmdir()
                with self.assertRaisesRegex(ValueError, "isolation"):
                    self.run_observation(original)

    def test_actual_executable_or_prefix_substitution_is_refused(self):
        original = self.observation()
        original["proc_self_exe"] = "/unobserved/python"
        with self.assertRaisesRegex(ValueError, "executable differs"):
            self.run_observation(original)

    def test_standard_library_outside_selected_prefix_is_refused(self):
        original = self.observation()
        original["modules"]["os"] = "/unobserved/os.py"
        with self.assertRaisesRegex(ValueError, "leaves"):
            self.run_observation(original)

    def test_shared_libpython_outside_selected_prefix_is_refused(self):
        original = self.observation()
        original["mapped_files"] = original["mapped_files"][:1]
        with self.assertRaisesRegex(ValueError, "shared libpython"):
            self.run_observation(original)

    def test_mapped_inode_replacement_is_refused(self):
        original = self.observation()
        original["mapped_files"][0]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "file object was replaced"):
            self.run_observation(original)

    def test_mapped_device_replacement_is_refused(self):
        original = self.observation()
        original["mapped_files"][0]["device_minor"] += 1
        with self.assertRaisesRegex(ValueError, "file object was replaced"):
            self.run_observation(original)

    def test_replaced_path_with_identical_bytes_does_not_match_original_mapping(self):
        original = self.observation()
        path = self.source / "bin/python3.14"
        replacement = self.source / "bin/replacement"
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(0o777)
        replacement.replace(path)
        with self.assertRaisesRegex(ValueError, "file object was replaced"):
            self.run_observation(original)

    def test_deleted_mapping_is_refused_even_if_a_new_path_exists(self):
        original = self.observation()
        original["mapped_files"][0]["mapped_path"] += " (deleted)"
        with self.assertRaisesRegex(ValueError, "deleted identity"):
            self.run_observation(original)

    def test_boolean_mapping_identifier_is_not_an_integer_object_identity(self):
        original = self.observation()
        original["mapped_files"][0]["inode"] = True
        with self.assertRaisesRegex(ValueError, "identity"):
            self.run_observation(original)

    def test_duplicate_mapped_file_observation_is_refused(self):
        original = self.observation()
        original["mapped_files"].append(copy.deepcopy(original["mapped_files"][0]))
        with self.assertRaisesRegex(ValueError, "duplicated"):
            self.run_observation(original)

    def test_actual_executable_cannot_be_omitted_from_mapping_join(self):
        original = self.observation()
        original["mapped_files"] = original["mapped_files"][1:]
        with self.assertRaisesRegex(ValueError, "executable is absent"):
            self.run_observation(original)

    def test_nonzero_probe_keeps_original_stdout_and_stderr(self):
        with self.assertRaisesRegex(ValueError, "probe failed"):
            self.run_observation(self.observation(), returncode=7)
        path = self.root / "probe"
        self.assertEqual((path / "fixture.stderr").read_bytes(), b"original stderr")
        self.assertEqual(json.loads((path / "fixture.process.json").read_bytes())["returncode"], 7)

    def test_timed_out_probe_keeps_original_partial_output(self):
        output = self.root / "probe"
        output.mkdir()
        (output / "empty-cwd").mkdir()
        with mock.patch.object(prepare.subprocess, "run", side_effect=subprocess.TimeoutExpired(
                ["fixture"], 15, output=b"partial stdout", stderr=b"partial stderr")), self.assertRaises(subprocess.TimeoutExpired):
            prepare.probe(self.source / "bin/python3.14", self.source, output, "fixture", prepare.Deadline())
        self.assertEqual((output / "fixture.stdout").read_bytes(), b"partial stdout")
        self.assertEqual((output / "fixture.stderr").read_bytes(), b"partial stderr")
        self.assertIs(json.loads((output / "fixture.process.json").read_bytes())["timeout"], True)

    def test_relocated_probe_has_identical_internal_bytes_and_external_dependency_identity(self):
        source, _, _ = self.run_observation(self.observation())
        destination = copy.deepcopy(source)
        destination["modules"] = {name: str(self.destination / Path(path).relative_to(self.source))
                                  for name, path in source["modules"].items()}
        destination["stdlib_paths"] = {name: str(self.destination / Path(path).relative_to(self.source))
                                       for name, path in source["stdlib_paths"].items()}
        destination["sys_path"] = [str(self.destination / Path(path).relative_to(self.source)) for path in source["sys_path"]]
        external = {"kind": "file", "bytes": 11, "sha256": "a" * 64, "identity": {"st_ino": 42}}
        source["mapped_identities"]["/system/libc.so"] = copy.deepcopy(external)
        destination["mapped_identities"]["/system/libc.so"] = copy.deepcopy(external)
        prepare.compare_probes(source, destination, self.source, self.destination)
        for mutate in (lambda row: row["mapped_identities"].pop("/system/libc.so"),
                       lambda row: row["mapped_identities"]["/system/libc.so"]["identity"].update(st_ino=43),
                       lambda row: row["mapped_identities"]["prefix/lib/libpython3.14.so.1.0"].update(sha256="0" * 64),
                       lambda row: row["modules"].update(extra=str(self.destination / "extra.py")),
                       lambda row: row.update(version="other build")):
            changed = copy.deepcopy(destination)
            mutate(changed)
            with self.assertRaises(ValueError):
                prepare.compare_probes(source, changed, self.source, self.destination)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not result.skipped else 1)
