#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Offline prefix-copy/refusal controls; no fixture executable is run."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import stat
import struct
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
        # Force an observable timestamp change even when successive writes
        # share a filesystem timestamp tick. The file contents still change.
        os.utime(path, ns=(path.stat().st_atime_ns, 1_000_000_000))
        before, original_read = path.stat(follow_symlinks=False), os.read
        replacement = b"X" * before.st_size
        changed = False
        def changing(fd, count):
            nonlocal changed
            raw = original_read(fd, count)
            if raw and not changed:
                changed = True
                path.write_bytes(replacement)
                after = path.stat(follow_symlinks=False)
                self.assertEqual((after.st_dev, after.st_ino, after.st_size),
                                 (before.st_dev, before.st_ino, before.st_size))
                self.assertNotEqual(after.st_mtime_ns, before.st_mtime_ns)
                self.assertNotEqual(raw, replacement)
            return raw
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with mock.patch.object(prepare.os, "read", side_effect=changing), self.assertRaisesRegex(ValueError, "changed while read"):
                prepare.read_regular(parent, path.name, before, prepare.Deadline())
        finally:
            os.close(parent)
        self.assertTrue(changed)
        self.assertEqual(path.read_bytes(), replacement)

    def test_copy_refuses_same_size_source_change_when_timestamps_collide(self):
        path = self.source / "bin/python3.14"
        before = path.stat(follow_symlinks=False)
        original_bytes = path.read_bytes()
        replacement = b"X" * before.st_size
        original_read, original_identity = os.read, prepare.identity
        changed = False
        def same_timestamps(value):
            row = original_identity(value)
            if (value.st_dev, value.st_ino) == (before.st_dev, before.st_ino):
                # Model a timestamp collision for only this source inode;
                # every other identity field and every byte read stays real.
                row["st_mtime_ns"] = before.st_mtime_ns
                row["st_ctime_ns"] = before.st_ctime_ns
            return row
        def changing(fd, count):
            nonlocal changed
            observed = os.fstat(fd)
            raw = original_read(fd, count)
            if raw and not changed and (observed.st_dev, observed.st_ino) == (before.st_dev, before.st_ino):
                changed = True
                path.write_bytes(replacement)
                after = path.stat(follow_symlinks=False)
                self.assertEqual((after.st_dev, after.st_ino, after.st_size),
                                 (before.st_dev, before.st_ino, before.st_size))
            return raw
        with mock.patch.object(prepare, "identity", side_effect=same_timestamps), \
                mock.patch.object(prepare.os, "read", side_effect=changing), \
                self.assertRaisesRegex(ValueError, "source prefix changed during copying"):
            self.copied()
        self.assertTrue(changed)
        self.assertEqual(path.read_bytes(), replacement)
        self.assertEqual((self.destination / "bin/python3.14").read_bytes(), original_bytes)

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


class CopySubphaseControls(PrefixFixture, unittest.TestCase):
    NAMES = ["source_inventory_and_copy", "private_inventory_readback", "compare_copy",
             "source_inventory_revalidation", "compare_source_inventory"]

    def test_subphase_clock_keeps_original_aggregate_failure_and_unknown_counts(self):
        with mock.patch.object(prepare.time, "monotonic", side_effect=[100., 101., 102., 104., 105., 106., 109.]):
            deadline = prepare.Deadline()
            observer = deadline.observation
            observer.phase("copy_and_select_private_prefix")
            with observer.copy_subphase("read"):
                pass
            try:
                with observer.copy_subphase("compare"):
                    raise ValueError("ORIGINAL_REFUSAL")
            except ValueError as error:
                observer.fail(error)
        value = observer.snapshot()
        self.assertEqual(value["schema"], "hepta.runtime.private-python-preparation-observation.v1")
        self.assertEqual(value["origin"], "Deadline.started")
        self.assertEqual(value["deadline_started_monotonic"], 100.)
        self.assertEqual(value["phases"], [{"name": "copy_and_select_private_prefix", "status": "failed",
            "started_seconds": 1., "ended_seconds": 9., "elapsed_seconds": 8.}])
        self.assertEqual(value["failure"], {"phase": "copy_and_select_private_prefix", "at_seconds": 9.,
            "type": "ValueError", "message": "ORIGINAL_REFUSAL"})
        self.assertEqual(value["copy_subphases"], [
            {"name": "read", "parent_phase": "copy_and_select_private_prefix", "status": "completed",
             "started_seconds": 2., "ended_seconds": 4., "elapsed_seconds": 2., "error": None},
            {"name": "compare", "parent_phase": "copy_and_select_private_prefix", "status": "failed",
             "started_seconds": 5., "ended_seconds": 6., "elapsed_seconds": 1.,
             "error": {"type": "ValueError", "message": "ORIGINAL_REFUSAL"}},
        ])
        self.assertTrue(all(count is None for count in value["counts"].values()))
        self.assertTrue(value["unknown_counts_are_null"])
        self.assertTrue(value["incomplete_item_effect_is_not_inferred"])
        self.assertFalse(value["qualification_granted"])
        value["copy_subphases"][0]["name"] = "CALLER_MUTATION"
        value["copy_subphases"][1]["error"]["message"] = "CALLER_MUTATION"
        self.assertEqual(observer.snapshot()["copy_subphases"][0]["name"], "read")
        self.assertEqual(observer.snapshot()["copy_subphases"][1]["error"]["message"], "ORIGINAL_REFUSAL")

    def test_real_copy_records_three_independent_reads_and_two_comparisons_in_order(self):
        deadline = prepare.Deadline()
        deadline.observation.phase("copy_and_select_private_prefix")
        real_inventory, real_read = prepare.inventory, prepare.read_regular
        calls, reads, current = [], [], None

        def inventory(root, actual, **kwargs):
            nonlocal current
            current = len(calls)
            calls.append((Path(root), actual, kwargs))
            return real_inventory(root, actual, **kwargs)

        def read(*args, **kwargs):
            result = real_read(*args, **kwargs)
            reads.append((current, args[1], result["bytes"], result["sha256"]))
            return result

        with mock.patch.object(prepare, "inventory", side_effect=inventory), \
                mock.patch.object(prepare, "read_regular", side_effect=read):
            old, new = prepare.copy_prefix(self.source, self.destination, deadline)
        deadline.observation.phase("source_probe")
        self.assertEqual([(root, kwargs) for root, _, kwargs in calls], [
            (self.source, {"copy_to": self.destination}),
            (self.destination, {"protected": True}), (self.source, {})])
        self.assertTrue(all(actual is deadline for _, actual, _ in calls))
        expected = sorted((Path(name).name, row["bytes"], row["sha256"])
                          for name, row in old.items() if row["kind"] == "file")
        self.assertEqual(len(expected), 3)
        for index in range(3):
            self.assertEqual(sorted(row[1:] for row in reads if row[0] == index), expected)
        prepare.compare_copy(old, new)
        value = deadline.observation.snapshot()
        self.assertEqual([row["name"] for row in value["copy_subphases"]], self.NAMES)
        aggregate = value["phases"][0]
        self.assertEqual(aggregate["name"], "copy_and_select_private_prefix")
        self.assertEqual(aggregate["status"], "completed")
        previous = aggregate["started_seconds"]
        for row in value["copy_subphases"]:
            self.assertEqual(row["parent_phase"], aggregate["name"])
            self.assertEqual(row["status"], "completed")
            self.assertIsNone(row["error"])
            self.assertGreaterEqual(row["started_seconds"], previous)
            self.assertGreaterEqual(row["ended_seconds"], row["started_seconds"])
            self.assertLessEqual(row["ended_seconds"], aggregate["ended_seconds"])
            self.assertAlmostEqual(row["elapsed_seconds"], row["ended_seconds"] - row["started_seconds"])
            previous = row["ended_seconds"]
        self.assertTrue(all(count is None for count in value["counts"].values()))

    def test_each_inventory_failure_retains_effects_and_original_aggregate_refusal(self):
        real_inventory = prepare.inventory
        for failed_index, final_name in enumerate((self.NAMES[0], self.NAMES[1], self.NAMES[3])):
            with self.subTest(failed_index=failed_index):
                destination = self.root / ("failed-inventory-" + str(failed_index))
                deadline = prepare.Deadline()
                deadline.observation.phase("copy_and_select_private_prefix")
                failure = TimeoutError("ORIGINAL_INVENTORY_FAILURE")
                calls = []

                def inventory(*args, **kwargs):
                    calls.append((args, kwargs))
                    result = real_inventory(*args, **kwargs)
                    if len(calls) - 1 == failed_index:
                        raise failure
                    return result

                with mock.patch.object(prepare, "inventory", side_effect=inventory), \
                        self.assertRaises(TimeoutError) as caught:
                    try:
                        prepare.copy_prefix(self.source, destination, deadline)
                    except BaseException as error:
                        deadline.observation.fail(error)
                        raise
                self.assertIs(caught.exception, failure)
                self.assertEqual(len(calls), failed_index + 1)
                self.assertTrue((destination / "bin/python3.14").is_file())
                value = deadline.observation.snapshot()
                self.assertEqual(value["copy_subphases"][-1]["name"], final_name)
                self.assertEqual(value["copy_subphases"][-1]["status"], "failed")
                self.assertEqual(value["copy_subphases"][-1]["error"],
                                 {"type": "TimeoutError", "message": str(failure)})
                self.assertEqual(value["failure"]["phase"], "copy_and_select_private_prefix")
                self.assertEqual(value["failure"]["message"], str(failure))
                self.assertTrue(all(count is None for count in value["counts"].values()))


    def test_original_copy_comparison_refusal_stops_before_third_inventory(self):
        real_inventory = prepare.inventory
        deadline = prepare.Deadline()
        deadline.observation.phase("copy_and_select_private_prefix")
        calls = []

        def inventory(*args, **kwargs):
            calls.append((args, kwargs))
            result = real_inventory(*args, **kwargs)
            if kwargs.get("protected"):
                result["bin/python3.14"]["sha256"] = "0" * 64
            return result

        with mock.patch.object(prepare, "inventory", side_effect=inventory), \
                self.assertRaisesRegex(ValueError, "private prefix bytes differ"):
            try:
                prepare.copy_prefix(self.source, self.destination, deadline)
            except BaseException as error:
                deadline.observation.fail(error)
                raise
        self.assertEqual(len(calls), 2)
        value = deadline.observation.snapshot()
        self.assertEqual([row["name"] for row in value["copy_subphases"]], self.NAMES[:3])
        self.assertEqual(value["copy_subphases"][-1]["status"], "failed")
        self.assertEqual(value["copy_subphases"][-1]["error"]["message"], "private prefix bytes differ")
        self.assertEqual(value["failure"]["phase"], "copy_and_select_private_prefix")
        self.assertTrue(all(count is None for count in value["counts"].values()))

    def test_original_final_source_equality_refusal_keeps_all_three_reads(self):
        real_inventory = prepare.inventory
        deadline = prepare.Deadline()
        deadline.observation.phase("copy_and_select_private_prefix")
        calls = []
        path = self.source / "lib/python3.14/os.py"
        original = path.read_bytes()

        def inventory(*args, **kwargs):
            calls.append((args, kwargs))
            if len(calls) == 3:
                path.write_bytes(original + b"# CHANGED INPUT\n")
            return real_inventory(*args, **kwargs)

        with mock.patch.object(prepare, "inventory", side_effect=inventory), \
                self.assertRaisesRegex(ValueError, "source prefix changed during copying"):
            try:
                prepare.copy_prefix(self.source, self.destination, deadline)
            except BaseException as error:
                deadline.observation.fail(error)
                raise
        self.assertEqual(len(calls), 3)
        value = deadline.observation.snapshot()
        self.assertEqual([row["name"] for row in value["copy_subphases"]], self.NAMES)
        self.assertEqual([row["status"] for row in value["copy_subphases"]], ["completed"] * 4 + ["failed"])
        self.assertEqual(value["copy_subphases"][-1]["error"]["message"], "source prefix changed during copying")
        self.assertEqual((self.destination / "lib/python3.14/os.py").read_bytes(), original)
        self.assertNotEqual(path.read_bytes(), original)
        self.assertTrue(all(count is None for count in value["counts"].values()))

    def test_original_prepare_finally_retains_hold_and_failed_copy_subphase(self):
        real_inventory, real_resolve = prepare.inventory, Path.resolve
        output = self.root / "failed-copy-preparation"
        failure = TimeoutError("COPY_OPERATION_COMPLETED_BEFORE_REFUSAL")

        def source_executable(path, *args, **kwargs):
            if path == Path("/proc/self/exe"):
                return self.source / "bin/python3.14"
            return real_resolve(path, *args, **kwargs)

        def inventory(*args, **kwargs):
            real_inventory(*args, **kwargs)
            raise failure

        with mock.patch.object(prepare.sys, "prefix", str(self.source)), \
                mock.patch.object(prepare.sys, "base_prefix", str(self.source)), \
                mock.patch.object(Path, "resolve", source_executable), \
                mock.patch.object(prepare, "inventory", side_effect=inventory), \
                mock.patch.object(prepare, "probe") as probe, \
                mock.patch.object(prepare.subprocess, "run") as child, \
                self.assertRaises(TimeoutError) as caught:
            prepare.prepare(output)
        self.assertIs(caught.exception, failure)
        probe.assert_not_called()
        child.assert_not_called()
        report = json.loads((output / "preparation.json").read_bytes())
        self.assertEqual(report["schema"], "hepta.runtime.private-python-preparation.v1")
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["budget_seconds"], 120)
        self.assertEqual(report["error"], {"type": "TimeoutError", "message": str(failure)})
        self.assertFalse(report["installed_MCP_verified"])
        self.assertFalse(report["production_activated"])
        value = report["observation"]
        self.assertEqual(value["failure"]["phase"], "copy_and_select_private_prefix")
        self.assertEqual(len(value["copy_subphases"]), 1)
        self.assertEqual(value["copy_subphases"][0]["status"], "failed")
        self.assertEqual(value["copy_subphases"][0]["name"], self.NAMES[0])
        self.assertTrue(all(count is None for count in value["counts"].values()))
        self.assertTrue((output / "prefix/bin/python3.14").is_file())
        self.assertFalse((output / "source-inventory.json").exists())
        self.assertFalse((output / "private-inventory.json").exists())


    def test_legacy_deadline_and_foreign_observer_do_not_gain_a_new_protocol(self):
        class LegacyDeadline:
            def __init__(self):
                self.original = prepare.Deadline()
                self.calls = 0

            def remaining(self):
                self.calls += 1
                return self.original.remaining()

            @property
            def observation(self):
                raise AssertionError("legacy caller must not gain an observation lookup")

        class ForeignObserver:
            @property
            def copy_subphase(self):
                raise AssertionError("foreign observer must not gain a new method call")

        legacy = LegacyDeadline()
        old, new = prepare.copy_prefix(self.source, self.root / "legacy-private", legacy)
        prepare.compare_copy(old, new)
        self.assertGreater(legacy.calls, 0)
        actual = prepare.Deadline()
        actual.observation = ForeignObserver()
        old_again, new_again = prepare.copy_prefix(self.source, self.root / "foreign-private", actual)
        self.assertEqual(old, old_again)
        prepare.compare_copy(old_again, new_again)

    def test_copy_subphases_add_no_filesystem_observations_or_deadline_checks(self):
        names = ("open", "close", "read", "write", "stat", "lstat", "fstat", "listdir",
                 "fchmod", "utime", "mkdir", "readlink", "symlink", "fsync")
        originals = {name: getattr(os, name) for name in names}
        observations, returned = [], []
        for enabled in (False, True):
            deadline = prepare.Deadline()
            if not enabled:
                deadline.observation = object()
            wrapped = {name: mock.Mock(wraps=original) for name, original in originals.items()}
            with mock.patch.multiple(prepare.os, **wrapped), \
                    mock.patch.object(deadline, "remaining", wraps=deadline.remaining) as remaining:
                old, new = prepare.copy_prefix(self.source, self.root / ("private-" + str(enabled)), deadline)
            prepare.compare_copy(old, new)
            returned.append(old)
            observations.append({**{name: call.call_count for name, call in wrapped.items()},
                                 "remaining": remaining.call_count})
            if enabled:
                self.assertEqual(len(deadline.observation.snapshot()["copy_subphases"]), 5)
        self.assertEqual(observations[0], observations[1])
        self.assertEqual(returned[0], returned[1])
        self.assertEqual(observations[0]["read"], 18)
        self.assertGreater(observations[0]["remaining"], 0)


class SnapshotProjectionControls(PrefixFixture, unittest.TestCase):
    def test_native_snapshot_reuses_only_conversion_and_keeps_fresh_reads(self):
        path = self.source / "bin/python3.14"
        raw, before = path.read_bytes(), path.stat()
        self.assertIs(type(before), os.stat_result)
        with self.assertRaises(AttributeError):
            before.st_mtime_ns = 0
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        deadline = prepare.Deadline()
        real_identity = prepare.identity
        projections = []

        def project(value):
            projections.append(value is before)
            return real_identity(value)

        try:
            with mock.patch.object(prepare, "identity", side_effect=project), \
                    mock.patch.object(prepare.os, "open", wraps=os.open) as opened, \
                    mock.patch.object(prepare.os, "close", wraps=os.close) as closed, \
                    mock.patch.object(prepare.os, "fstat", wraps=os.fstat) as fstatted, \
                    mock.patch.object(prepare.os, "stat", wraps=os.stat) as named, \
                    mock.patch.object(prepare.os, "read", wraps=os.read) as read, \
                    mock.patch.object(deadline, "remaining", wraps=deadline.remaining) as remaining:
                value = prepare.read_regular(parent, path.name, before, deadline)
            self.assertEqual(projections, [False, True, False, False])
            self.assertEqual((opened.call_count, closed.call_count, fstatted.call_count,
                              named.call_count, read.call_count, remaining.call_count),
                             (1, 1, 2, 1, 2, 2))
            named.assert_called_once_with(path.name, dir_fd=parent, follow_symlinks=False)
            self.assertEqual(value, {"kind": "file", "identity": real_identity(before),
                                    "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        finally:
            os.close(parent)

    def test_mutable_snapshot_keeps_original_post_read_refusal(self):
        path = self.source / "bin/python3.14"
        raw, original = path.read_bytes(), path.stat()
        before = type("MutableSnapshot", (), prepare.identity(original))()
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        deadline = prepare.Deadline()
        real_read, real_identity, real_open = os.read, prepare.identity, os.open
        projections, child_fds = [], []
        changed = False

        def project(value):
            result = real_identity(value)
            if value is before:
                projections.append(result)
            return result

        def read(fd, size):
            nonlocal changed
            value = real_read(fd, size)
            if value and not changed:
                before.st_mtime_ns += 1
                changed = True
            return value

        def open_child(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            child_fds.append(fd)
            return fd

        try:
            with mock.patch.object(prepare, "identity", side_effect=project), \
                    mock.patch.object(prepare.os, "read", side_effect=read), \
                    mock.patch.object(prepare.os, "open", side_effect=open_child), \
                    self.assertRaisesRegex(ValueError, "prefix file changed while read"):
                prepare.read_regular(parent, path.name, before, deadline)
            self.assertTrue(changed)
            self.assertEqual(len(projections), 2)
            self.assertEqual(projections[0], real_identity(original))
            self.assertEqual(projections[1]["st_mtime_ns"], original.st_mtime_ns + 1)
            self.assertEqual(len(child_fds), 1)
            with self.assertRaises(OSError):
                os.fstat(child_fds[0])
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(real_identity(path.stat()), real_identity(original))
        finally:
            os.close(parent)

    def test_complete_copy_keeps_three_independent_full_byte_inventories(self):
        real_inventory, real_read = prepare.inventory, prepare.read_regular
        passes, reads = [], []
        active = None

        def inventory(root, deadline, **kwargs):
            nonlocal active
            active = len(passes)
            passes.append((Path(root), kwargs, deadline))
            return real_inventory(root, deadline, **kwargs)

        def read(*args, **kwargs):
            value = real_read(*args, **kwargs)
            reads.append((active, args[1], value))
            return value

        with mock.patch.object(prepare, "inventory", side_effect=inventory), \
                mock.patch.object(prepare, "read_regular", side_effect=read):
            old, new = self.copied()
        self.assertEqual([(root, kwargs) for root, kwargs, _ in passes], [
            (self.source, {"copy_to": self.destination}),
            (self.destination, {"protected": True}), (self.source, {})])
        self.assertTrue(all(deadline is passes[0][2] for _, _, deadline in passes))
        expected = sorted((Path(name).name, row["bytes"], row["sha256"])
                          for name, row in old.items() if row["kind"] == "file")
        self.assertEqual(len(expected), 3)
        for index in range(3):
            self.assertEqual(sorted((name, row["bytes"], row["sha256"])
                                    for phase, name, row in reads if phase == index), expected)
        first = next(row for index, name, row in reads if index == 0 and name == "python3.14")
        last = next(row for index, name, row in reads if index == 2 and name == "python3.14")
        self.assertEqual(first, last)
        self.assertIsNot(first["identity"], last["identity"])
        before = dict(last["identity"])
        first["identity"]["st_ino"] = -1
        self.assertEqual(last["identity"], before)
        self.assertEqual(new["bin/python3.14"]["sha256"], last["sha256"])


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


def elf_fixture(prefix="/opt/hostedtoolcache/Python/3.14.10/x64", *, path=None, path_tag=29,
                extra_dynamic=()):
    """Non-executed ELF data with independently specified table offsets."""
    raw = bytearray(0xC00)
    address = 0x400000
    strings, offsets = bytearray(b"\0"), {}
    for key, value in (("python", "libpython3.14.so.1.0"), ("libc", "libc.so.6"),
                       ("symbol", "Py_BytesMain"), ("version", "GLIBC_2.34"),
                       ("path", prefix + "/lib" if path is None else path)):
        offsets[key] = len(strings)
        strings.extend(value.encode("ascii") + b"\0")
    raw[0x500:0x500 + len(strings)] = strings
    interpreter = b"/lib64/ld-linux-x86-64.so.2\0"
    raw[0x200:0x200 + len(interpreter)] = interpreter
    dynamic = [(1, offsets["python"]), (1, offsets["libc"]), (5, address + 0x500),
               (10, len(strings)), (6, address + 0x700), (11, 24), (path_tag, offsets["path"]),
               (0x6FFFFFFE, address + 0x780), (0x6FFFFFFF, 1), *extra_dynamic, (0, 0), (0, 0)]
    for index, row in enumerate(dynamic):
        struct.pack_into("<qQ", raw, 0x300 + index * 16, *row)
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 3, 62, 1, address + 0xB00,
                     64, 0x900, 0, 64, 56, 3, 64, 7, 4)
    programs = ((1, 5, 0, address, address, len(raw), len(raw), 0x1000),
                (3, 4, 0x200, address + 0x200, address + 0x200, len(interpreter), len(interpreter), 1),
                (2, 6, 0x300, address + 0x300, address + 0x300, 16 * len(dynamic), 16 * len(dynamic), 8))
    for index, row in enumerate(programs):
        struct.pack_into("<IIQQQQQQ", raw, 64 + index * 56, *row)
    sections = ((0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                (0, 3, 2, address + 0x500, 0x500, len(strings), 0, 0, 1, 0),
                (0, 6, 3, address + 0x300, 0x300, len(dynamic) * 16, 1, 0, 8, 16),
                (0, 11, 2, address + 0x700, 0x700, 48, 1, 1, 8, 24),
                (0, 3, 0, 0, 0x800, 1, 0, 0, 1, 0),
                (0, 0x6FFFFFFE, 2, address + 0x780, 0x780, 32, 1, 1, 8, 0),
                (0, 1, 6, address + 0xB00, 0xB00, 16, 0, 0, 8, 0))
    for index, row in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", raw, 0x900 + index * 64, *row)
    struct.pack_into("<IBBHQQ", raw, 0x718, offsets["symbol"], 0x12, 0, 0, 0, 0)
    struct.pack_into("<HHIII", raw, 0x780, 1, 1, offsets["libc"], 16, 0)
    struct.pack_into("<IHHII", raw, 0x790, 123, 0, 2, offsets["version"], 0)
    raw[0xB00:0xB10] = b"NOT EXECUTABLE!!"
    return bytes(raw), offsets


class ELFControls(unittest.TestCase):
    def test_only_one_original_string_slot_changes_for_each_supported_tag(self):
        for tag, name in ((15, "DT_RPATH"), (29, "DT_RUNPATH")):
            with self.subTest(tag=tag):
                raw, offsets = elf_fixture(path_tag=tag)
                derived, receipt = prepare.derive_loader_path(raw, "/opt/hostedtoolcache/Python/3.14.10/x64")
                start = 0x500 + offsets["path"]
                old = b"/opt/hostedtoolcache/Python/3.14.10/x64/lib\0"
                new = b"$ORIGIN/../lib" + b"\0" * (len(old) - len(b"$ORIGIN/../lib"))
                self.assertEqual(derived, raw[:start] + new + raw[start + len(old):])
                self.assertEqual(receipt["allowed_difference"], {"offset": start, "bytes": len(old),
                    "original_hex": old.hex(), "derived_hex": new.hex()})
                self.assertEqual(receipt["original_elf"]["path_tag"], name)
                self.assertEqual(receipt["original_elf"]["interpreter"], "/lib64/ld-linux-x86-64.so.2")
                self.assertEqual(receipt["original_elf"]["needed"], ["libpython3.14.so.1.0", "libc.so.6"])
                self.assertEqual(receipt["original_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(receipt["derived_sha256"], hashlib.sha256(derived).hexdigest())
                self.assertFalse(receipt["shared_source_modified"])
                self.assertFalse(receipt["loader_environment_used"])

    def test_source_path_must_match_the_observed_prefix_exactly(self):
        raw, _ = elf_fixture()
        for prefix in ("/another/prefix", "/", "/usr", "relative", "/path/../prefix", "//prefix", "/a:/b", "/$ORIGIN", "/prefix\n"):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                prepare.derive_loader_path(raw, prefix)

    def test_multiple_search_paths_or_environment_substitutions_are_not_rewritten(self):
        for path in ("/opt/hostedtoolcache/Python/3.14.10/x64/lib:/other", "$ORIGIN/../lib", "/other/lib", ""):
            raw, _ = elf_fixture(path=path)
            with self.subTest(path=path), self.assertRaises(ValueError):
                prepare.derive_loader_path(raw, "/opt/hostedtoolcache/Python/3.14.10/x64")

    def test_short_original_storage_does_not_extend_a_segment(self):
        raw, _ = elf_fixture(prefix="/a")
        with self.assertRaisesRegex(ValueError, "insufficient capacity"):
            prepare.derive_loader_path(raw, "/a")

    def test_duplicate_or_mixed_library_path_entries_are_refused(self):
        for tag in (15, 29):
            raw, _ = elf_fixture(extra_dynamic=[(tag, 1)])
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                prepare.inspect_loader(raw)

    def test_duplicate_string_table_and_symbol_metadata_are_refused(self):
        for tag, value in ((5, 0x400500), (10, 7), (6, 0x400700), (11, 24)):
            raw, _ = elf_fixture(extra_dynamic=[(tag, value)])
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "duplicated"):
                prepare.inspect_loader(raw)


    def test_duplicate_or_nonbare_dependencies_are_refused(self):
        raw, offsets = elf_fixture()
        for index in (offsets["python"], offsets["path"]):
            changed = bytearray(raw)
            struct.pack_into("<Q", changed, 0x318, index)
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "distinct bare"):
                prepare.inspect_loader(bytes(changed))

    def test_path_offset_and_dynamic_string_range_are_bounded(self):
        raw, _ = elf_fixture()
        for offset, value in ((0x300 + 6 * 16 + 8, 1 << 32), (0x300 + 2 * 16 + 8, 1 << 48),
                              (0x300 + 3 * 16 + 8, 1 << 40)):
            changed = bytearray(raw)
            struct.pack_into("<Q", changed, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                prepare.inspect_loader(bytes(changed))

    def test_symbol_string_cannot_alias_the_modified_path_or_its_suffix(self):
        raw, offsets = elf_fixture()
        for start in (offsets["path"], offsets["path"] + 5):
            changed = bytearray(raw)
            struct.pack_into("<I", changed, 0x718, start)
            with self.subTest(start=start), self.assertRaisesRegex(ValueError, "aliases"):
                prepare.inspect_loader(bytes(changed))

    def test_needed_string_cannot_alias_the_path_suffix(self):
        raw, offsets = elf_fixture()
        changed = bytearray(raw)
        suffix = offsets["path"] + len("/opt/hostedtoolcache/Python/3.14.10/x64/")
        struct.pack_into("<Q", changed, 0x318, suffix)
        with self.assertRaisesRegex(ValueError, "aliases"):
            prepare.inspect_loader(bytes(changed))

    def test_version_file_and_version_name_cannot_alias_modified_storage(self):
        raw, offsets = elf_fixture()
        for position in (0x784, 0x798):
            changed = bytearray(raw)
            struct.pack_into("<I", changed, position, offsets["path"])
            with self.subTest(position=position), self.assertRaisesRegex(ValueError, "aliases"):
                prepare.inspect_loader(bytes(changed))

    def test_unknown_dynamic_string_users_are_refused(self):
        for tag in (14, 0x6FFFFEFC, 0x7FFFFFFF, 0x6FFFFFFC):
            raw, _ = elf_fixture(extra_dynamic=[(tag, 1)])
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "unsupported dynamic loader"):
                prepare.inspect_loader(raw)
        raw, _ = elf_fixture()
        changed = bytearray(raw)
        struct.pack_into("<I", changed, 0x900 + 6 * 64 + 40, 1)
        with self.assertRaisesRegex(ValueError, "unsupported dynamic-string section"):
            prepare.inspect_loader(bytes(changed))

    def test_other_file_sections_cannot_overlap_the_dynamic_strings(self):
        raw, _ = elf_fixture()
        changed = bytearray(raw)
        struct.pack_into("<Q", changed, 0x900 + 6 * 64 + 24, 0x501)
        with self.assertRaisesRegex(ValueError, "overlap"):
            prepare.inspect_loader(bytes(changed))


    def test_wrong_class_machine_truncation_and_header_offsets_are_refused(self):
        raw, _ = elf_fixture()
        mutations = []
        for offset, value in ((4, 1), (5, 2), (18, 183)):
            changed = bytearray(raw)
            changed[offset] = value
            mutations.append(bytes(changed))
        changed = bytearray(raw)
        struct.pack_into("<Q", changed, 32, 1 << 50)
        mutations.append(bytes(changed))
        mutations.extend((raw[:63], raw[:0x950], raw + b"X" * prepare.ELF_LIMIT))
        for index, changed in enumerate(mutations):
            with self.subTest(index=index), self.assertRaises(ValueError):
                prepare.inspect_loader(changed)

    def test_unterminated_dynamic_data_and_nonzero_after_null_are_refused(self):
        raw, _ = elf_fixture()
        for position in (0x300 + 9 * 16, 0x300 + 10 * 16):
            changed = bytearray(raw)
            struct.pack_into("<qQ", changed, position, 12, 0x400B00)
            with self.subTest(position=position):
                if position == 0x300 + 9 * 16:
                    struct.pack_into("<qQ", changed, position + 16, 13, 0x400B08)
                with self.assertRaises(ValueError):
                    prepare.inspect_loader(bytes(changed))

    def test_version_range_chain_and_count_mutations_are_refused(self):
        raw, _ = elf_fixture()
        for offset, fmt, value in ((0x78C, "I", 8), (0x788, "I", 10000),
                                   (0x79C, "I", 16), (0x300 + 8 * 16 + 8, "Q", 2)):
            changed = bytearray(raw)
            struct.pack_into("<" + fmt, changed, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                prepare.inspect_loader(bytes(changed))


class PrivateDerivationControls(PrefixFixture, unittest.TestCase):
    def prepared_copy(self, *, path=None):
        raw, _ = elf_fixture(prefix=str(self.source), path=path)
        (self.source / "bin/python3.14").write_bytes(raw)
        old, new = self.copied()
        output = self.root / "observations"
        output.mkdir(mode=0o700)
        return raw, old, new, output

    def derive(self, old, new, output):
        return prepare.derive_private_executable(self.source, self.source / "bin/python3.14",
            self.destination, old, new, output, prepare.Deadline())

    def test_task_copy_has_one_bound_derivation_and_original_source_is_unchanged(self):
        raw, old, new, output = self.prepared_copy()
        original_private_inode = new["bin/python3.14"]["identity"]["st_ino"]
        original, derived, receipt = self.derive(old, new, output)
        self.assertEqual(original, raw)
        self.assertEqual((self.destination / "bin/python3.14").read_bytes(), derived)
        self.assertEqual(new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))
        self.assertEqual(old, prepare.inventory(self.source, prepare.Deadline()))
        self.assertEqual(new["bin/python3.14"]["identity"]["st_ino"], original_private_inode)
        self.assertEqual(stat.S_IMODE((self.destination / "bin/python3.14").stat().st_mode), 0o555)
        self.assertEqual(stat.S_IMODE((self.source / "bin/python3.14").stat().st_mode), 0o777)
        self.assertEqual((output / "source-executable.elf").read_bytes(), raw)
        self.assertEqual((output / "private-executable.elf").read_bytes(), derived)
        self.assertEqual(json.loads((output / "loader-derivation.json").read_bytes())["derived_sha256"],
                         receipt["derived_sha256"])

    def failed_write(self, **mock_arguments):
        _, old, new, output = self.prepared_copy()
        with mock.patch.object(prepare.os, "pwrite", **mock_arguments), self.assertRaises((ValueError, OSError)):
            self.derive(old, new, output)
        self.assertEqual(stat.S_IMODE((self.destination / "bin/python3.14").stat().st_mode), 0o555)
        self.assertEqual(old, prepare.inventory(self.source, prepare.Deadline()))
        self.assertFalse((output / "loader-derivation.json").exists())

    def test_failed_private_write_restores_protection(self):
        self.failed_write(side_effect=OSError("controlled write failure"))

    def test_zero_length_private_write_restores_protection(self):
        self.failed_write(return_value=0)

    def test_path_replacement_during_private_write_cannot_receive_a_receipt(self):
        _, old, new, output = self.prepared_copy()
        selected = self.destination / "bin/python3.14"
        original_pwrite = os.pwrite
        def replace(fd, data, offset):
            result = original_pwrite(fd, data, offset)
            selected.parent.chmod(0o700)
            replacement = selected.with_name("replacement")
            replacement.write_bytes(selected.read_bytes())
            replacement.chmod(0o555)
            replacement.replace(selected)
            selected.parent.chmod(0o500)
            return result
        with mock.patch.object(prepare.os, "pwrite", side_effect=replace), self.assertRaisesRegex(ValueError, "beyond"):
            self.derive(old, new, output)
        self.assertFalse((output / "loader-derivation.json").exists())
        self.assertEqual(old, prepare.inventory(self.source, prepare.Deadline()))

    def test_replaced_private_inode_is_refused_before_writing(self):
        raw, old, new, output = self.prepared_copy()
        selected = self.destination / "bin/python3.14"
        selected.parent.chmod(0o700)
        # Allocate while the original inode is still linked; unlink/recreate
        # alone may reuse the same inode and coarse filesystem timestamps.
        replacement = selected.with_name("replacement-inode-control")
        replacement.write_bytes(raw)
        replacement.chmod(0o555)
        replaced = replacement.stat()
        original = new["bin/python3.14"]["identity"]
        self.assertNotEqual((replaced.st_dev, replaced.st_ino),
                            (original["st_dev"], original["st_ino"]))
        replacement.replace(selected)
        selected.parent.chmod(0o500)
        with mock.patch.object(prepare.os, "pwrite", wraps=os.pwrite) as writes:
            with self.assertRaisesRegex(ValueError, "changed before derivation"):
                self.derive(old, new, output)
        writes.assert_not_called()
        self.assertEqual(selected.read_bytes(), raw)
        self.assertFalse((output / "loader-derivation.json").exists())
        self.assertEqual(old, prepare.inventory(self.source, prepare.Deadline()))

    def test_writable_private_interpreter_is_not_admitted_as_original_copy(self):
        _, old, new, output = self.prepared_copy()
        (self.destination / "bin/python3.14").chmod(0o755)
        with self.assertRaisesRegex(ValueError, "changed before derivation"):
            self.derive(old, new, output)

    def test_already_relative_original_needs_no_byte_exception(self):
        raw, old, new, output = self.prepared_copy(path="$ORIGIN/../lib")
        self.assertIsNone(self.derive(old, new, output))
        self.assertEqual((self.destination / "bin/python3.14").read_bytes(), raw)
        self.assertEqual(new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))
        self.assertFalse((output / "loader-derivation.json").exists())


class DerivedProbeControls(unittest.TestCase):
    def observations(self):
        source_root = Path("/opt/hostedtoolcache/Python/3.14.10/x64")
        private_root = Path("/owned/task/prefix")
        original, _ = elf_fixture()
        derived, receipt = prepare.derive_loader_path(original, source_root)
        common = {"version": "fixture only", "shared_libpython": 1,
                  "mapped_identities": {"prefix/bin/python3.14": {"bytes": len(original),
                      "sha256": receipt["original_sha256"]},
                      "prefix/lib/libpython3.14.so.1.0": {"bytes": 17, "sha256": "a" * 64},
                      "/system/libc.so": {"bytes": 29, "sha256": "b" * 64, "identity": {"st_ino": 82}}}}
        source = copy.deepcopy(common)
        destination = copy.deepcopy(common)
        for value, root in ((source, source_root), (destination, private_root)):
            value.update(executable=str(root / "bin/python3.14"), proc_self_exe=str(root / "bin/python3.14"),
                modules={"os": str(root / "lib/python3.14/os.py")},
                stdlib_paths={"stdlib": str(root / "lib/python3.14")}, sys_path=[str(root / "lib/python3.14")])
        destination["mapped_identities"]["prefix/bin/python3.14"]["sha256"] = receipt["derived_sha256"]
        return source, destination, source_root, private_root, (original, derived, receipt)

    def test_only_recomputed_derivation_can_bind_the_changed_actual_interpreter(self):
        values = self.observations()
        prepare.compare_probes(*values)
        with self.assertRaisesRegex(ValueError, "dependency bytes differ"):
            prepare.compare_probes(*values[:-1])

    def test_receipt_offset_length_original_and_derived_hash_cannot_be_caller_claims(self):
        for change in (lambda row: row["allowed_difference"].update(offset=0),
                       lambda row: row["allowed_difference"].update(bytes=999),
                       lambda row: row.update(original_sha256="0" * 64),
                       lambda row: row.update(derived_sha256="0" * 64),
                       lambda row: row.update(loader_environment_used=True)):
            values = list(self.observations())
            original, derived, receipt = values[-1]
            change(receipt)
            values[-1] = original, derived, receipt
            with self.subTest(receipt=receipt), self.assertRaisesRegex(ValueError, "original ELF bytes"):
                prepare.compare_probes(*values)

    def test_extra_derived_byte_or_unrelated_actual_executable_is_refused(self):
        values = list(self.observations())
        original, derived, receipt = values[-1]
        values[-1] = original, derived[:-1] + b"X", receipt
        with self.assertRaisesRegex(ValueError, "original ELF bytes"):
            prepare.compare_probes(*values)
        values = self.observations()
        values[1]["proc_self_exe"] = "/unobserved/python"
        with self.assertRaisesRegex(ValueError, "both actual interpreters"):
            prepare.compare_probes(*values)

    def test_loader_derivation_cannot_excuse_changed_library_or_external_inode(self):
        for key, fields in (("prefix/lib/libpython3.14.so.1.0", {"sha256": "0" * 64}),
                            ("/system/libc.so", {"identity": {"st_ino": 83}}),
                            ("prefix/bin/python3.14", {"sha256": "0" * 64})):
            values = self.observations()
            values[1]["mapped_identities"][key].update(fields)
            with self.subTest(key=key), self.assertRaises(ValueError):
                prepare.compare_probes(*values)

    def test_changed_original_elf_cannot_be_rebound_to_an_observed_other_executable(self):
        values = list(self.observations())
        original = values[-1][0][:-1] + b"X"
        derived, receipt = prepare.derive_loader_path(original, values[2])
        values[-1] = original, derived, receipt
        with self.assertRaisesRegex(ValueError, "exact derived executable"):
            prepare.compare_probes(*values)




class TimestampCacheControls(PrefixFixture, unittest.TestCase):
    SOURCE_MTIME_NS = 1_700_000_000_123_456_789

    def timestamp_fixture(self):
        source = self.source / "lib/python3.14/cache_subject.py"
        source.write_bytes(b'VALUE = "bound timestamp cache"\n')
        os.utime(source, ns=(self.SOURCE_MTIME_NS, self.SOURCE_MTIME_NS))
        cached = Path(py_compile.compile(str(source), doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP, optimize=0))
        magic, flags, seconds, size = struct.unpack("<4sIII", cached.read_bytes()[:16])
        self.assertEqual(magic, importlib.util.MAGIC_NUMBER)
        self.assertEqual(flags, 0)
        self.assertEqual(seconds, (source.stat().st_mtime_ns // 1_000_000_000) & 0xffffffff)
        self.assertEqual(size, source.stat().st_size)
        return source, cached

    def import_without_source_compilation(self, source):
        # A fresh real interpreter must accept the genuine timestamp cache.
        # Refusing the normal source-to-code fallback makes cache use observable
        # without a timing threshold, altered code bytes or an import mock.
        code = r'''
import importlib.machinery, importlib.util, json, pathlib, sys
path = pathlib.Path(sys.argv[1])
class CacheOnlyLoader(importlib.machinery.SourceFileLoader):
    def source_to_code(self, data, path, *, _optimize=-1):
        raise RuntimeError("SOURCE_COMPILATION_DISALLOWED")
loader = CacheOnlyLoader("hia_private_cache_subject", str(path))
spec = importlib.util.spec_from_file_location(loader.name, path, loader=loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
print(json.dumps({"value": module.VALUE, "cached": module.__cached__,
    "isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
    "dont_write_bytecode": sys.dont_write_bytecode}, sort_keys=True))
'''
        return subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(source)],
            cwd=self.root, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8"}, capture_output=True, text=True, timeout=10)

    def test_timestamp_cache_copy_runs_without_source_compilation(self):
        source, cached = self.timestamp_fixture()
        before = prepare.inventory(self.source, prepare.Deadline())
        old, new = self.copied()
        selected = self.destination / source.relative_to(self.source)
        selected_cache = self.destination / cached.relative_to(self.source)
        cache_before = (selected_cache.read_bytes(), prepare.identity(selected_cache.stat()))
        result = self.import_without_source_compilation(selected)
        self.assertEqual(result.returncode, 0, result.stderr)
        observed = json.loads(result.stdout)
        self.assertEqual(observed, {"value": "bound timestamp cache",
            "cached": str(selected_cache), "isolated": 1, "no_site": 1,
            "dont_write_bytecode": True})
        self.assertEqual(selected.stat().st_mtime_ns, source.stat().st_mtime_ns)
        self.assertEqual(cache_before,
            (selected_cache.read_bytes(), prepare.identity(selected_cache.stat())))
        self.assertEqual(before, prepare.inventory(self.source, prepare.Deadline()))
        self.assertEqual(new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))
        prepare.compare_copy(old, new)

    def test_already_stale_timestamp_cache_stays_rejected(self):
        source, cached = self.timestamp_fixture()
        os.utime(source, ns=(self.SOURCE_MTIME_NS, self.SOURCE_MTIME_NS + 3_000_000_000))
        cache_before = cached.read_bytes()
        self.copied()
        selected = self.destination / source.relative_to(self.source)
        selected_cache = self.destination / cached.relative_to(self.source)
        result = self.import_without_source_compilation(selected)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SOURCE_COMPILATION_DISALLOWED", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(selected_cache.read_bytes(), cache_before)

    def test_size_mismatched_timestamp_cache_stays_rejected(self):
        source, cached = self.timestamp_fixture()
        cache_before = cached.read_bytes()
        source.write_bytes(source.read_bytes() + b"# changed source size\n")
        os.utime(source, ns=(self.SOURCE_MTIME_NS, self.SOURCE_MTIME_NS))
        self.copied()
        selected = self.destination / source.relative_to(self.source)
        selected_cache = self.destination / cached.relative_to(self.source)
        result = self.import_without_source_compilation(selected)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SOURCE_COMPILATION_DISALLOWED", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(selected_cache.read_bytes(), cache_before)

    def test_timestamp_preservation_uses_bound_private_file_descriptors(self):
        real_utime, calls = os.utime, []
        def record(path, *args, **kwargs):
            self.assertIs(type(path), int)
            self.assertTrue(stat.S_ISREG(os.fstat(path).st_mode))
            calls.append(path)
            return real_utime(path, *args, **kwargs)
        with mock.patch.object(prepare.os, "utime", side_effect=record):
            old, new = self.copied()
        self.assertEqual(len(calls), sum(row["kind"] == "file" for row in old.values()))
        self.assertGreater(len(calls), 0)
        for name, row in old.items():
            if row["kind"] == "file":
                self.assertEqual(row["identity"]["st_mtime_ns"], new[name]["identity"]["st_mtime_ns"])

    def test_copy_comparison_refuses_nanosecond_metadata_drift(self):
        old, _ = self.copied()
        path = self.destination / "lib/python3.14/os.py"
        before = path.stat()
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1))
        changed = prepare.inventory(self.destination, prepare.Deadline(), protected=True)
        with self.assertRaisesRegex(ValueError, "modification time differs"):
            prepare.compare_copy(old, changed)

    def test_ignored_timestamp_update_is_refused_before_publication(self):
        source = self.source / "lib/python3.14/os.py"
        os.utime(source, ns=(self.SOURCE_MTIME_NS, self.SOURCE_MTIME_NS))
        before = prepare.inventory(self.source, prepare.Deadline())
        with mock.patch.object(prepare.os, "utime", return_value=None):
            with self.assertRaisesRegex(ValueError, "modification time differs"):
                self.copied()
        self.assertEqual(before, prepare.inventory(self.source, prepare.Deadline()))

class AdjacentCopyControls(PrefixFixture, unittest.TestCase):
    """Tiny files and bounded, externally released thread waits; no prefix executable."""

    def flat(self, label, names=("a", "b", "c")):
        source, target = self.root / (label + "-source"), self.root / (label + "-private")
        source.mkdir()
        for index, name in enumerate(names):
            path = source / name
            path.write_bytes(("TINY INERT " + name + "\n").encode())
            path.chmod(0o644)
            os.utime(path, ns=(1_000_000_000 + index, 2_000_000_000 + index))
        return source, target

    def assert_no_copy_threads(self):
        import threading
        self.assertEqual([thread.name for thread in threading.enumerate()
                          if thread.name.startswith("hia-prefix-adjacent-copy")], [])

    def release_later(self, event, seconds=0.05, *, before_release=None):
        import threading
        def release():
            if before_release is not None:
                before_release()
            event.set()
        timer = threading.Timer(seconds, release)
        timer.daemon = False
        timer.start()
        def cleanup():
            event.set()
            timer.join(timeout=1)
            self.assertFalse(timer.is_alive(), "inert releaser did not finish")
        self.addCleanup(cleanup)
        return timer

    def test_unselected_path_stays_serial_and_cli_selection_is_explicit(self):
        deadline = prepare.Deadline()
        with mock.patch.object(prepare, "_AdjacentPrefixCopy", side_effect=AssertionError("UNSELECTED EXECUTOR")):
            old, new = prepare.copy_prefix(self.source, self.destination, deadline)
        self.assertEqual(set(old), set(new))
        self.assertFalse(hasattr(deadline, "_adjacent_prefix_copy_state"))
        observed = {"schema": prepare.SCHEMA, "status": "PREPARED",
                    "selected_executable": "INERT CLI RETURN", "elapsed_seconds": 0}
        path = self.root / "cli-output"
        with mock.patch.object(prepare, "prepare", return_value=observed) as selected, \
                mock.patch("builtins.print"):
            self.assertEqual(prepare.main(["--output", str(path)]), 0)
            selected.assert_called_once_with(path, derive_timestamp_pyc=False)
            selected.reset_mock()
            self.assertEqual(prepare.main(["--output", str(path), "--adjacent-prefix-copy"]), 0)
            selected.assert_called_once_with(path, derive_timestamp_pyc=False, adjacent_prefix_copy=True)
        self.assert_no_copy_threads()

    def test_exact_deadline_copy_only_and_boolean_selection_are_required(self):
        class CustomDeadline:
            def remaining(self, maximum=120):
                return maximum
        source, target = self.flat("custom", ("a",))
        prepare.copy_prefix(source, target, CustomDeadline())
        with self.assertRaisesRegex(ValueError, "exact original Deadline"):
            prepare.copy_prefix(source, self.root / "custom-selected", CustomDeadline(), adjacent_prefix_copy=True)
        self.assertFalse((self.root / "custom-selected").exists())
        with self.assertRaisesRegex(ValueError, "copy destination"):
            prepare.inventory(source, prepare.Deadline(), adjacent_prefix_copy=True)
        for value in (1, "true", None):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "must be boolean"):
                prepare.copy_prefix(source, self.root / "invalid-selected", prepare.Deadline(), adjacent_prefix_copy=value)
        self.assertFalse((self.root / "invalid-selected").exists())
        self.assert_no_copy_threads()

    def test_two_adjacent_leaves_overlap_but_results_and_rows_stay_sorted(self):
        import threading
        source, target = self.flat("overlap", ("a", "b", "c", "d"))
        deadline, lock, b_complete = prepare.Deadline(), threading.Lock(), threading.Event()
        original_read, original_leaf = prepare.read_regular, prepare._AdjacentPrefixCopy.copy_leaf
        active, maximum, read_order = 0, 0, []
        def read(parent, name, before, selected_deadline, destination=None):
            nonlocal active, maximum
            if destination is None:
                return original_read(parent, name, before, selected_deadline, destination)
            with lock:
                active += 1
                maximum = max(maximum, active)
            try:
                if name == "a" and not b_complete.wait(timeout=1):
                    raise AssertionError("second inert leaf did not complete")
                value = original_read(parent, name, before, selected_deadline, destination)
                with lock:
                    read_order.append(name)
                return value
            finally:
                with lock:
                    active -= 1
        def leaf(scope, job):
            value = original_leaf(scope, job)
            if job["name"] == "b":
                b_complete.set()
            return value
        with mock.patch.object(prepare, "read_regular", side_effect=read), \
                mock.patch.object(prepare._AdjacentPrefixCopy, "copy_leaf", leaf):
            old, new = prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        self.assertEqual(maximum, 2)
        self.assertEqual(active, 0)
        self.assertLess(read_order.index("b"), read_order.index("a"))
        self.assertEqual(list(old), ["", "a", "b", "c", "d"])
        self.assertEqual(list(new), list(old))
        state = deadline._adjacent_prefix_copy_state
        self.assertEqual(state["maximum_pending_observed"], 2)
        self.assertEqual(state["completed_leaves"], 4)
        self.assertTrue(state["worker_startup_complete"])
        self.assertTrue(state["all_threads_joined"])
        self.assertEqual(state["status"], "COMPLETE")
        self.assertFalse(state["hard_deadline_join_guaranteed"])
        self.assertFalse(state["serial_partial_effect_order_preserved"])
        self.assert_no_copy_threads()

    def test_nonregular_barriers_restat_after_join_and_keep_parent_fds_live(self):
        import threading
        for kind in ("directory", "link", "fifo"):
            with self.subTest(kind=kind):
                source, target = self.flat("barrier-" + kind, ("a",))
                if kind == "directory":
                    (source / "b").mkdir()
                    (source / "b/z").write_bytes(b"TINY CHILD\n")
                elif kind == "link":
                    (source / "b").symlink_to("a")
                else:
                    os.mkfifo(source / "b")
                deadline, entered, release = prepare.Deadline(), threading.Event(), threading.Event()
                original_read, original_stat, original_close = prepare.read_regular, os.stat, os.close
                original_submit = prepare._AdjacentPrefixCopy.submit
                source_inode = source.stat().st_ino
                borrowed, active, boundary_states = {}, [False], []
                def read(parent, name, before, selected_deadline, destination=None):
                    if destination is None or name != "a":
                        return original_read(parent, name, before, selected_deadline, destination)
                    active[0] = True
                    entered.set()
                    try:
                        if not release.wait(timeout=1):
                            raise AssertionError("barrier did not release the inert file read")
                        return original_read(parent, name, before, selected_deadline, destination)
                    finally:
                        active[0] = False
                def submit(scope, parent, name, observed, output, relative):
                    for descriptor in (parent, output):
                        info = os.fstat(descriptor)
                        borrowed[descriptor] = (info.st_dev, info.st_ino)
                    value = original_submit(scope, parent, name, observed, output, relative)
                    if name == "a" and not entered.wait(timeout=1):
                        raise AssertionError("first inert leaf did not start")
                    return value
                def observed_stat(path, *args, **kwargs):
                    descriptor = kwargs.get("dir_fd")
                    if path == "b" and descriptor is not None and os.fstat(descriptor).st_ino == source_inode:
                        boundary_states.append(active[0])
                        release.set()
                    return original_stat(path, *args, **kwargs)
                def close(descriptor):
                    try:
                        if descriptor in borrowed:
                            info = os.fstat(descriptor)
                            if stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == borrowed[descriptor]:
                                self.assertFalse(active[0], "borrowed parent closed before the read joined")
                    finally:
                        original_close(descriptor)
                try:
                    with mock.patch.object(prepare, "read_regular", side_effect=read), \
                            mock.patch.object(prepare._AdjacentPrefixCopy, "submit", submit), \
                            mock.patch.object(prepare.os, "stat", side_effect=observed_stat), \
                            mock.patch.object(prepare.os, "close", side_effect=close):
                        if kind == "fifo":
                            with self.assertRaisesRegex(ValueError, "non-ordinary"):
                                prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
                        else:
                            prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
                finally:
                    release.set()
                self.assertGreaterEqual(len(boundary_states), 2)
                self.assertEqual(boundary_states[:2], [True, False])
                self.assertTrue(deadline._adjacent_prefix_copy_state["all_threads_joined"])
                self.assert_no_copy_threads()

    def test_pending_entry_and_byte_reservations_are_charged_once(self):
        for field in ("MAX_ENTRIES", "MAX_BYTES"):
            for allowed in (True, False):
                with self.subTest(field=field, allowed=allowed):
                    source, target = self.flat(field + str(allowed), ("a", "b"))
                    total = sum(path.stat().st_size for path in source.iterdir())
                    limit = (3 if allowed else 2) if field == "MAX_ENTRIES" else (total if allowed else total - 1)
                    deadline = prepare.Deadline()
                    with mock.patch.object(prepare, field, limit):
                        if allowed:
                            old, new = prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
                            self.assertEqual(set(old), {"", "a", "b"})
                            self.assertEqual(set(new), set(old))
                        else:
                            with self.assertRaisesRegex(ValueError, "prefix (entry|byte) limit exceeded"):
                                prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
                    state = deadline._adjacent_prefix_copy_state
                    self.assertTrue(state["all_threads_joined"])
                    self.assertEqual(state["submission_attempts"], 2 if allowed else 1)
                    if not allowed:
                        self.assertFalse((target / "b").exists())
                        self.assertEqual(state["status"], "HOLD")
        self.assert_no_copy_threads()

    def test_first_failure_still_reads_second_real_result_and_retains_its_effects(self):
        import threading
        source, target = self.flat("first-fails")
        deadline, second_read = prepare.Deadline(), threading.Event()
        original, failure = prepare.read_regular, ValueError("FIRST_ADJACENT_READ_REFUSED")
        def read(parent, name, before, selected_deadline, destination=None):
            if destination is not None and name == "a":
                if not second_read.wait(timeout=1):
                    raise AssertionError("the second real read was not observed")
                raise failure
            value = original(parent, name, before, selected_deadline, destination)
            if destination is not None and name == "b":
                second_read.set()
            return value
        with mock.patch.object(prepare, "read_regular", side_effect=read), \
                self.assertRaises(ValueError) as caught:
            prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        self.assertIs(caught.exception, failure)
        state = deadline._adjacent_prefix_copy_state
        self.assertEqual(state["status"], "HOLD")
        self.assertTrue(state["all_threads_joined"])
        self.assertEqual(state["submission_attempts"], 2)
        self.assertEqual(state["completed_leaves"], 1)
        self.assertEqual(state["failed_leaves"], 1)
        self.assertEqual([row["relative"] for row in state["last_pair"]], ["a", "b"])
        self.assertIsNone(state["last_pair"][0]["read_result"])
        self.assertTrue(state["last_pair"][1]["completed"])
        self.assertEqual((target / "b").read_bytes(), (source / "b").read_bytes())
        self.assertFalse((target / "c").exists())
        self.assert_no_copy_threads()

    def test_second_failure_preserves_the_completed_first_leaf_and_stops_submission(self):
        import threading
        source, target = self.flat("second-fails")
        deadline, first_read = prepare.Deadline(), threading.Event()
        original, failure = prepare.read_regular, ValueError("SECOND_ADJACENT_READ_REFUSED")
        def read(parent, name, before, selected_deadline, destination=None):
            if destination is not None and name == "b":
                if not first_read.wait(timeout=1):
                    raise AssertionError("the first real read was not observed")
                raise failure
            value = original(parent, name, before, selected_deadline, destination)
            if destination is not None and name == "a":
                first_read.set()
            return value
        with mock.patch.object(prepare, "read_regular", side_effect=read), \
                self.assertRaises(ValueError) as caught:
            prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        self.assertIs(caught.exception, failure)
        state = deadline._adjacent_prefix_copy_state
        self.assertEqual(state["status"], "HOLD")
        self.assertTrue(state["all_threads_joined"])
        self.assertEqual(state["completed_leaves"], 1)
        self.assertTrue(state["last_pair"][0]["completed"])
        self.assertEqual((target / "a").read_bytes(), (source / "a").read_bytes())
        self.assertFalse((target / "c").exists())
        self.assert_no_copy_threads()

    def test_start_submit_and_join_failures_keep_real_effects_and_close_owned_descriptors(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        source, target = self.flat("thread-start-failure", ("a", "b"))
        deadline, descriptors, started = prepare.Deadline(), [], []
        original_start, original_mkdir = threading.Thread.start, prepare.DirectoryBinding.mkdir
        def mkdir(binding, name):
            descriptor = original_mkdir(binding, name)
            descriptors.append(descriptor)
            return descriptor
        def start(thread, *args, **kwargs):
            value = original_start(thread, *args, **kwargs)
            if thread.name.startswith("hia-prefix-adjacent-copy"):
                started.append(thread)
                if len(started) == 2:
                    raise RuntimeError("SECOND_THREAD_START_RETURN_LOST")
            return value
        try:
            with mock.patch.object(threading.Thread, "start", start), \
                    mock.patch.object(prepare.DirectoryBinding, "mkdir", mkdir), \
                    mock.patch.object(prepare, "read_regular", wraps=prepare.read_regular) as read, \
                    self.assertRaisesRegex(RuntimeError, "SECOND_THREAD_START_RETURN_LOST"):
                prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
            read.assert_not_called()
            self.assertEqual(len(descriptors), 1)
            for descriptor in descriptors:
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
            self.assertEqual(list(target.iterdir()), [])
            state = deadline._adjacent_prefix_copy_state
            self.assertEqual(state["status"], "HOLD")
            self.assertFalse(state["worker_startup_complete"])
            self.assertIsNone(state["all_threads_joined"])
        finally:
            # These are the inert control's directly observed startup threads.
            # They never receive a borrowed prefix descriptor or leaf task.
            for thread in started:
                thread.join(timeout=1)
                self.assertFalse(thread.is_alive(), "inert startup thread did not settle")
            for descriptor in descriptors:
                try:
                    os.fstat(descriptor)
                except OSError:
                    continue
                os.close(descriptor)
        self.assert_no_copy_threads()

        source, target = self.flat("second-submit-failure")
        deadline, entered, release = prepare.Deadline(), threading.Event(), threading.Event()
        original_read, original_submit = prepare.read_regular, ThreadPoolExecutor.submit
        original_scope_submit, original_close = prepare._AdjacentPrefixCopy.submit, os.close
        failure, borrowed, first_job = RuntimeError("SECOND_REAL_SUBMIT_RETURN_LOST"), {}, []
        def read(parent, name, before, selected_deadline, destination=None):
            if destination is not None and name == "a":
                entered.set()
                if not release.wait(timeout=1):
                    raise AssertionError("external inert release did not arrive")
                for descriptor, observed in borrowed.items():
                    current = os.fstat(descriptor)
                    self.assertEqual((current.st_dev, current.st_ino), observed)
            return original_read(parent, name, before, selected_deadline, destination)
        def submit(pool, function, *args, **kwargs):
            value = original_submit(pool, function, *args, **kwargs)
            if getattr(function, "__name__", None) == "run_leaf" and args[0]["name"] == "b":
                raise failure
            return value
        def scope_submit(scope, parent, name, observed, output, relative):
            for descriptor in (parent, output):
                current = os.fstat(descriptor)
                borrowed[descriptor] = (current.st_dev, current.st_ino)
            value = original_scope_submit(scope, parent, name, observed, output, relative)
            if name == "a":
                first_job.append(scope.pending[0])
                self.assertTrue(entered.wait(timeout=1), "first inert read never started")
                self.release_later(release)
            return value
        def close(descriptor):
            try:
                if descriptor in borrowed:
                    current = os.fstat(descriptor)
                    if stat.S_ISDIR(current.st_mode) and (current.st_dev, current.st_ino) == borrowed[descriptor]:
                        self.assertTrue(first_job[0]["settled"].is_set(),
                                        "borrowed directory closed before the real first task settled")
            finally:
                original_close(descriptor)
        try:
            with mock.patch.object(prepare, "read_regular", side_effect=read), \
                    mock.patch.object(ThreadPoolExecutor, "submit", submit), \
                    mock.patch.object(prepare._AdjacentPrefixCopy, "submit", scope_submit), \
                    mock.patch.object(prepare.os, "close", side_effect=close), \
                    self.assertRaises(RuntimeError) as caught:
                prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        finally:
            release.set()
        self.assertIs(caught.exception, failure)
        state = deadline._adjacent_prefix_copy_state
        self.assertEqual(state["status"], "HOLD")
        self.assertEqual(state["completed_leaves"], 1)
        self.assertTrue(state["last_pair"][0]["completed"])
        self.assertEqual((target / "a").read_bytes(), (source / "a").read_bytes())
        second = state["last_pair"][1]
        self.assertFalse(second["submission_returned"])
        self.assertEqual(second["submit_error"]["message"], str(failure))
        self.assertTrue(second["not_started_due_to_prior_failure"])
        self.assertFalse(second["output_opened"])
        self.assertFalse((target / "b").exists())
        self.assertFalse((target / "c").exists())
        self.assertTrue(state["all_threads_joined"])
        self.assert_no_copy_threads()

        source, target = self.flat("interrupted-join", ("a", "b"))
        deadline, injected = prepare.Deadline(), []
        original_shutdown = ThreadPoolExecutor.shutdown
        def shutdown(pool, *args, **kwargs):
            value = original_shutdown(pool, *args, **kwargs)
            if not injected:
                injected.append(True)
                raise KeyboardInterrupt("INERT_JOIN_OBSERVATION_INTERRUPTED")
            return value
        with mock.patch.object(ThreadPoolExecutor, "shutdown", shutdown), \
                self.assertRaisesRegex(KeyboardInterrupt, "INERT_JOIN_OBSERVATION_INTERRUPTED"):
            prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        state = deadline._adjacent_prefix_copy_state
        self.assertTrue(state["join_interrupted"])
        self.assertIsNone(state["all_threads_joined"])
        self.assertEqual(state["status"], "HOLD")
        self.assertEqual(state["completed_leaves"], 2)
        self.assert_no_copy_threads()

    def test_selected_mode_keeps_original_leaf_mutation_write_mode_and_timestamp_refusals(self):
        import threading
        scenarios = {
            "inode": "prefix file changed before open",
            "mutation": "prefix file changed while read",
            "short-write": "short private prefix write",
            "chmod": "INERT_MODE_REFUSED",
            "timestamp": "private prefix modification time differs",
            "file-limit": "bounded ordinary file",
            "private-bytes": "private prefix bytes differ",
        }
        for kind, message in scenarios.items():
            with self.subTest(kind=kind):
                source, target = self.flat("leaf-refusal-" + kind)
                deadline, lock, changed = prepare.Deadline(), threading.Lock(), []
                original_read, original_os_read = prepare.read_regular, os.read
                original_write, original_chmod, original_utime = os.write, os.fchmod, os.utime
                selected_source = source / "a"
                source_identity = selected_source.stat()
                replacement = self.root / ("replacement-" + kind)
                replacement.write_bytes(selected_source.read_bytes())
                replacement.chmod(0o644)
                original_utime(replacement, ns=(source_identity.st_atime_ns, source_identity.st_mtime_ns))
                def read(parent, name, before, selected_deadline, destination=None):
                    if destination is not None and name == "a" and kind == "inode":
                        os.replace(replacement, selected_source)
                    value = original_read(parent, name, before, selected_deadline, destination)
                    if destination is not None and name == "a" and kind == "private-bytes":
                        os.lseek(destination, 0, os.SEEK_SET)
                        self.assertEqual(original_write(destination, b"X" * before.st_size), before.st_size)
                    return value
                def os_read(descriptor, length):
                    value = original_os_read(descriptor, length)
                    observed = os.fstat(descriptor)
                    if kind == "mutation" and value and (observed.st_dev, observed.st_ino) == (
                            source_identity.st_dev, source_identity.st_ino):
                        with lock:
                            if not changed:
                                changed.append(True)
                                selected_source.write_bytes(b"X" * source_identity.st_size)
                                original_utime(selected_source, ns=(source_identity.st_atime_ns,
                                    source_identity.st_mtime_ns + 1_000_000_000))
                    return value
                def write(descriptor, value):
                    return 0 if kind == "short-write" else original_write(descriptor, value)
                def chmod(descriptor, mode):
                    if kind == "chmod" and stat.S_ISREG(os.fstat(descriptor).st_mode):
                        raise PermissionError(message)
                    return original_chmod(descriptor, mode)
                def utime(path, *args, **kwargs):
                    if kind == "timestamp" and type(path) is int:
                        return None
                    return original_utime(path, *args, **kwargs)
                limit = source_identity.st_size - 1 if kind == "file-limit" else prepare.MAX_FILE
                with mock.patch.object(prepare, "read_regular", side_effect=read), \
                        mock.patch.object(prepare.os, "read", side_effect=os_read), \
                        mock.patch.object(prepare.os, "write", side_effect=write), \
                        mock.patch.object(prepare.os, "fchmod", side_effect=chmod), \
                        mock.patch.object(prepare.os, "utime", side_effect=utime), \
                        mock.patch.object(prepare, "MAX_FILE", limit), \
                        self.assertRaisesRegex((ValueError, PermissionError), message):
                    prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
                state = deadline._adjacent_prefix_copy_state
                self.assertTrue(state["all_threads_joined"])
                self.assertFalse(state["qualification_granted"])
                self.assertEqual(state["status"], "COMPLETE" if kind == "private-bytes" else "HOLD")
                if kind != "private-bytes":
                    self.assertFalse((target / "c").exists())
                self.assert_no_copy_threads()

    def test_original_deadline_expiry_stops_submission_and_waits_for_both_real_tasks(self):
        import threading
        source, target = self.flat("deadline")
        deadline, lock = prepare.Deadline(), threading.Lock()
        origin, clock = deadline.started, [deadline.started]
        entered, both, release = [], threading.Event(), threading.Event()
        original_read, original_submit = prepare.read_regular, prepare._AdjacentPrefixCopy.submit
        def read(parent, name, before, selected_deadline, destination=None):
            if destination is not None:
                with lock:
                    entered.append(name)
                    if len(entered) == 2:
                        both.set()
                if not release.wait(timeout=1):
                    raise AssertionError("inert deadline release did not arrive")
            return original_read(parent, name, before, selected_deadline, destination)
        def submit(scope, parent, name, observed, output, relative):
            value = original_submit(scope, parent, name, observed, output, relative)
            if name == "b":
                self.assertTrue(both.wait(timeout=1), "both real reads must have started")
                self.release_later(release, before_release=lambda: clock.__setitem__(0, origin + 121))
            return value
        try:
            with mock.patch.object(prepare.time, "monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(prepare, "read_regular", side_effect=read), \
                    mock.patch.object(prepare._AdjacentPrefixCopy, "submit", submit), \
                    self.assertRaisesRegex(TimeoutError, "fixed 120 second Python preparation budget"):
                prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        finally:
            release.set()
        self.assertEqual(deadline.started, origin)
        self.assertEqual(set(entered), {"a", "b"})
        state = deadline._adjacent_prefix_copy_state
        self.assertEqual(state["status"], "HOLD")
        self.assertEqual(state["submission_attempts"], 2)
        self.assertEqual(state["completed_leaves"], 0)
        self.assertEqual(state["failed_leaves"], 2)
        self.assertTrue(state["all_threads_joined"])
        self.assertTrue(all(row["finish_observed"] and row["output_close_observed"]
                            for row in state["last_pair"]))
        self.assertFalse((target / "c").exists())
        self.assertFalse(state["hard_deadline_join_guaranteed"])
        self.assert_no_copy_threads()

    def test_selected_copy_keeps_three_complete_independent_inventories_and_both_comparisons(self):
        import threading
        source, target = self.flat("full-inventories", ("a", "b"))
        deadline, lock, calls, reads = prepare.Deadline(), threading.Lock(), [], []
        original_inventory, original_read = prepare.inventory, prepare.read_regular
        source_id = (source.stat().st_dev, source.stat().st_ino)
        def inventory(path, selected_deadline, **kwargs):
            calls.append((Path(path), selected_deadline, dict(kwargs)))
            return original_inventory(path, selected_deadline, **kwargs)
        def read(parent, name, before, selected_deadline, destination=None):
            observed = os.fstat(parent)
            value = original_read(parent, name, before, selected_deadline, destination)
            with lock:
                reads.append(((observed.st_dev, observed.st_ino) == source_id,
                              destination is not None, name, value["sha256"]))
            return value
        with mock.patch.object(prepare, "inventory", side_effect=inventory), \
                mock.patch.object(prepare, "read_regular", side_effect=read), \
                mock.patch.object(prepare, "compare_copy", wraps=prepare.compare_copy) as compare:
            old, new = prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        self.assertEqual(calls, [(source, deadline, {"copy_to": target, "adjacent_prefix_copy": True}),
                                 (target, deadline, {"protected": True}), (source, deadline, {})])
        compare.assert_called_once_with(old, new)
        self.assertEqual(len(reads), 6)
        for name in ("a", "b"):
            expected = hashlib.sha256((source / name).read_bytes()).hexdigest()
            self.assertCountEqual([row for row in reads if row[2] == name],
                [(True, True, name, expected), (False, False, name, expected), (True, False, name, expected)])
        self.assertEqual([row["name"] for row in deadline.observation.copy_subphases],
            ["source_inventory_and_copy", "private_inventory_readback", "compare_copy",
             "source_inventory_revalidation", "compare_source_inventory"])
        self.assertTrue(all(row["status"] == "completed" for row in deadline.observation.copy_subphases))
        self.assertTrue(all(value is None for value in deadline.observation.counts.values()))
        self.assert_no_copy_threads()

        source, target = self.flat("last-source-inventory", ("a", "b"))
        deadline, calls = prepare.Deadline(), []
        def changed_inventory(path, selected_deadline, **kwargs):
            calls.append((Path(path), dict(kwargs)))
            if len(calls) == 3:
                selected = source / "a"
                before = selected.stat()
                selected.write_bytes(b"X" * before.st_size)
                os.utime(selected, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
            return original_inventory(path, selected_deadline, **kwargs)
        with mock.patch.object(prepare, "inventory", side_effect=changed_inventory), \
                self.assertRaisesRegex(ValueError, "source prefix changed during copying"):
            prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        self.assertEqual(len(calls), 3)
        self.assertEqual(deadline.observation.copy_subphases[-1]["status"], "failed")
        self.assertEqual(deadline.observation.copy_subphases[-1]["name"], "compare_source_inventory")
        self.assertTrue(deadline._adjacent_prefix_copy_state["all_threads_joined"])
        self.assert_no_copy_threads()

    def test_prepare_failure_finally_keeps_hold_actual_effects_and_unknown_original_counts(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        added = self.source / "bin/python3.15"
        added.write_bytes(b"SECOND NONEXECUTED EXE FIXTURE\n")
        added.chmod(0o644)
        real_resolve, original_read, original_shutdown = Path.resolve, prepare.read_regular, ThreadPoolExecutor.shutdown
        def resolve(path, *args, **kwargs):
            if path == Path("/proc/self/exe"):
                return self.source / "bin/python3.14"
            return real_resolve(path, *args, **kwargs)
        for kind in ("read", "join"):
            with self.subTest(kind=kind):
                output = self.root / ("finally-" + kind)
                second_read, injected = threading.Event(), []
                def read(parent, name, before, selected_deadline, destination=None):
                    if kind == "read" and destination is not None and name == "python3.14":
                        if not second_read.wait(timeout=1):
                            raise AssertionError("second fixture read did not arrive")
                        raise ValueError("ADJACENT_PREPARE_READ_REFUSED")
                    value = original_read(parent, name, before, selected_deadline, destination)
                    if destination is not None and name == "python3.15":
                        second_read.set()
                    return value
                def shutdown(pool, *args, **kwargs):
                    value = original_shutdown(pool, *args, **kwargs)
                    if kind == "join" and not injected:
                        injected.append(True)
                        raise KeyboardInterrupt("ADJACENT_PREPARE_JOIN_UNKNOWN")
                    return value
                error_type = ValueError if kind == "read" else KeyboardInterrupt
                message = "ADJACENT_PREPARE_READ_REFUSED" if kind == "read" else "ADJACENT_PREPARE_JOIN_UNKNOWN"
                with mock.patch.object(prepare.sys, "prefix", str(self.source)), \
                        mock.patch.object(prepare.sys, "base_prefix", str(self.source)), \
                        mock.patch.object(Path, "resolve", resolve), \
                        mock.patch.object(prepare, "read_regular", side_effect=read), \
                        mock.patch.object(ThreadPoolExecutor, "shutdown", shutdown), \
                        mock.patch.object(prepare, "probe") as probe, \
                        mock.patch.object(prepare.subprocess, "run") as child, \
                        self.assertRaisesRegex(error_type, message):
                    prepare.prepare(output, adjacent_prefix_copy=True)
                probe.assert_not_called()
                child.assert_not_called()
                report = json.loads((output / "preparation.json").read_bytes())
                self.assertEqual(report["schema"], prepare.SCHEMA)
                self.assertEqual(report["status"], "HOLD")
                self.assertEqual(report["budget_seconds"], 120)
                self.assertEqual(report["error"]["message"], message)
                self.assertFalse(report["installed_MCP_verified"])
                self.assertFalse(report["production_activated"])
                self.assertEqual(report["observation"]["failure"]["phase"], "copy_and_select_private_prefix")
                self.assertTrue(all(value is None for value in report["observation"]["counts"].values()))
                self.assertEqual(report["observation"]["copy_subphases"][0]["status"], "failed")
                observed = report["adjacent_prefix_copy"]
                self.assertIs(observed["selected"], True)
                self.assertEqual(observed["observation"]["status"], "HOLD")
                self.assertEqual((output / "prefix/bin/python3.15").read_bytes(), added.read_bytes())
                if kind == "join":
                    self.assertIsNone(observed["observation"]["all_threads_joined"])
                    self.assertTrue(observed["observation"]["join_interrupted"])
                else:
                    self.assertTrue(observed["observation"]["all_threads_joined"])
                    self.assertEqual(observed["observation"]["completed_leaves"], 1)
                self.assertFalse((output / "source-inventory.json").exists())
                self.assertFalse((output / "private-inventory.json").exists())
                self.assert_no_copy_threads()


class CanonicalDirectoryControls(PrefixFixture, unittest.TestCase):
    def fast_case(self, path):
        return (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
                and type(path) is prepare.PosixPath)

    def test_bound_check_repeats_original_lstat_trace_without_new_descriptors(self):
        path = self.root / "ordinary" / "nested"
        path.mkdir(mode=0o700, parents=True)
        path.parent.chmod(0o700)
        binding = prepare.DirectoryBinding(path)
        self.addCleanup(binding.close)
        original_lstat, original_resolve = os.lstat, Path.resolve
        baseline, observed, resolve_calls = [], [], []
        def original_probe(value, *args, **kwargs):
            baseline.append((os.fspath(value), args, dict(kwargs)))
            return original_lstat(value, *args, **kwargs)
        with mock.patch.object(prepare.os, "lstat", side_effect=original_probe):
            self.assertEqual(original_resolve(path, strict=True), path)
        self.assertTrue(baseline)
        self.assertEqual(len(baseline), len(path.parts) - 1)
        def live_probe(value, *args, **kwargs):
            observed.append((os.fspath(value), args, dict(kwargs)))
            return original_lstat(value, *args, **kwargs)
        def resolve(selected, *, strict=False):
            resolve_calls.append((selected, strict))
            if self.fast_case(path):
                raise AssertionError("ordinary directory used general resolver")
            return original_resolve(selected, strict=strict)
        with mock.patch.object(prepare.os, "lstat", side_effect=live_probe), \
                mock.patch.object(Path, "resolve", resolve), \
                mock.patch.object(prepare.os, "open", side_effect=AssertionError("check opened a new descriptor")):
            first = binding.check()
            second = binding.check()
        self.assertEqual(observed, baseline + baseline)
        self.assertEqual(resolve_calls, [] if self.fast_case(path) else [(path, True)] * 2)
        self.assertEqual(first, second)
        self.assertEqual(first, prepare.identity(path.stat(follow_symlinks=False)))

    def test_live_ancestor_alias_is_refused_even_when_held_and_named_inode_match(self):
        parent, moved = self.root / "parent", self.root / "moved-parent"
        path = parent / "nested"
        path.mkdir(mode=0o700, parents=True)
        parent.chmod(0o700)
        binding = prepare.DirectoryBinding(path)
        self.addCleanup(binding.close)
        original_resolve = Path.resolve
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)
        self.assertEqual(prepare.identity(os.fstat(binding.fd)),
                         prepare.identity(path.stat(follow_symlinks=False)))
        calls = []
        def resolve(selected, *, strict=False):
            calls.append((selected, strict))
            return original_resolve(selected, strict=strict)
        with mock.patch.object(Path, "resolve", resolve), \
                mock.patch.object(prepare.os, "mkdir", side_effect=AssertionError("aliased parent reached mkdir")) as mkdir, \
                self.assertRaisesRegex(ValueError, "path or directory object changed"):
            binding.mkdir("must-not-be-created")
        mkdir.assert_not_called()
        self.assertEqual(calls, [(path, True)])
        self.assertFalse((moved / "nested" / "must-not-be-created").exists())

    def test_symlink_and_regular_leaf_keep_original_resolver_result(self):
        alias = self.root / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        original_resolve = Path.resolve
        for path in (alias, alias / "lib", self.source / "bin/python3.14"):
            with self.subTest(path=str(path)):
                expected = original_resolve(path, strict=True) == path
                calls = []
                def resolve(selected, *, strict=False):
                    calls.append((selected, strict))
                    return original_resolve(selected, strict=strict)
                with mock.patch.object(Path, "resolve", resolve):
                    self.assertEqual(prepare.canonical_directory_path(path), expected)
                self.assertEqual(calls, [(path, True)])

    def test_root_relative_parent_and_double_root_use_original_resolver(self):
        original_resolve = Path.resolve
        paths = (Path("/"), Path("."), self.source / ".." / "source",
                 Path("//" + str(self.source).lstrip("/")))
        for path in paths:
            with self.subTest(path=str(path)):
                expected = original_resolve(path, strict=True) == path
                calls = []
                def resolve(selected, *, strict=False):
                    calls.append((selected, strict))
                    return original_resolve(selected, strict=strict)
                with mock.patch.object(Path, "resolve", resolve):
                    self.assertEqual(prepare.canonical_directory_path(path), expected)
                self.assertEqual(calls, [(path, True)])

    def test_path_subclass_keeps_its_resolver_and_does_not_gain_fast_admission(self):
        calls = []
        class SelectedPath(type(self.root)):
            def resolve(selected, *, strict=False):
                calls.append((selected, strict))
                return Path("/distinct-resolved-subclass")
        path = SelectedPath(self.source)
        with mock.patch.object(prepare.os, "lstat", side_effect=AssertionError("subclass entered fast path")):
            self.assertFalse(prepare.canonical_directory_path(path))
        self.assertEqual(calls, [(path, True)])

    def test_transient_lstat_errors_are_not_retried_or_masked(self):
        binding = prepare.DirectoryBinding(self.root)
        self.addCleanup(binding.close)
        original_lstat, original_resolve = os.lstat, Path.resolve
        for error in (FileNotFoundError("LIVE_MISSING"), PermissionError("LIVE_DENIED"),
                      OSError("LIVE_IO_FAILURE")):
            with self.subTest(error=type(error).__name__):
                reads, calls = [], []
                def transient(value, *args, **kwargs):
                    reads.append(os.fspath(value))
                    if len(reads) == 1:
                        raise error
                    return original_lstat(value, *args, **kwargs)
                def resolve(selected, *, strict=False):
                    calls.append((selected, strict))
                    return original_resolve(selected, strict=strict)
                with mock.patch.object(prepare.os, "lstat", side_effect=transient), \
                        mock.patch.object(Path, "resolve", resolve), \
                        self.assertRaises(type(error)) as caught:
                    binding.check()
                self.assertIs(caught.exception, error)
                self.assertEqual(len(reads), 1)
                self.assertEqual(calls, [] if self.fast_case(self.root) else [(self.root, True)])

    def test_missing_non_directory_and_loop_errors_keep_original_details(self):
        loop = self.root / "loop"
        loop.symlink_to("loop")
        original_resolve = Path.resolve
        paths = (self.root / "absent", self.source / "bin/python3.14" / "child", loop)
        for path in paths:
            with self.subTest(path=str(path)):
                with self.assertRaises(OSError) as original:
                    original_resolve(path, strict=True)
                calls = []
                def resolve(selected, *, strict=False):
                    calls.append((selected, strict))
                    return original_resolve(selected, strict=strict)
                with mock.patch.object(Path, "resolve", resolve), \
                        self.assertRaises(type(original.exception)) as current:
                    prepare.canonical_directory_path(path)
                self.assertEqual((current.exception.errno, current.exception.filename),
                                 (original.exception.errno, original.exception.filename))
                self.assertEqual(calls, [] if self.fast_case(path) and path != loop else [(path, True)])

    def test_transient_non_directory_observation_matches_original_failure(self):
        path = self.root / "parent" / "nested"
        path.mkdir(mode=0o700, parents=True)
        original_lstat, original_resolve = os.lstat, Path.resolve
        def observe(action):
            try:
                return ("returned", action())
            except OSError as error:
                return ("error", type(error), error.errno, error.filename)
        def probe_for(trace):
            changed = []
            def probe(value, *args, **kwargs):
                trace.append(os.fspath(value))
                result = original_lstat(value, *args, **kwargs)
                if os.fspath(value) == str(path.parent) and not changed:
                    changed.append(True)
                    fields = list(result)
                    fields[0] = stat.S_IFREG | 0o600
                    return os.stat_result(fields)
                return result
            return probe
        baseline, observed, calls = [], [], []
        with mock.patch.object(prepare.os, "lstat", side_effect=probe_for(baseline)):
            expected = observe(lambda: original_resolve(path, strict=True) == path)
        def resolve(selected, *, strict=False):
            calls.append((selected, strict))
            return original_resolve(selected, strict=strict)
        with mock.patch.object(prepare.os, "lstat", side_effect=probe_for(observed)), \
                mock.patch.object(Path, "resolve", resolve):
            actual = observe(lambda: prepare.canonical_directory_path(path))
        self.assertEqual(actual, expected)
        self.assertEqual(observed, baseline)
        self.assertEqual(calls, [] if self.fast_case(path) else [(path, True)])
        if self.fast_case(path):
            self.assertEqual(actual[0], "error")
            self.assertEqual(actual[2:], (prepare.errno.ENOTDIR, str(path.parent)))


class AdjacentCopyTimingControls(PrefixFixture, unittest.TestCase):
    """Real tiny copies and bounded failure controls; timings grant no admission."""

    def flat_timing(self, label, names=("a", "b")):
        source, target = self.root / (label + "-source"), self.root / (label + "-private")
        source.mkdir()
        bodies = {}
        for name in names:
            bodies[name] = ("INERT TIMING ORIGINAL " + name + "\n").encode()
            (source / name).write_bytes(bodies[name])
        return source, target, bodies

    def no_timing_workers(self):
        import threading
        self.assertEqual([thread.name for thread in threading.enumerate()
                          if thread.name.startswith("hia-prefix-adjacent-copy")], [])

    def test_completed_copy_keeps_bounded_points_exact_bytes_and_separate_overlap_sums(self):
        source, target, bodies = self.flat_timing("timed", ("a", "b", "c", "d"))
        deadline, jobs = prepare.Deadline(), []
        original_submit = prepare._AdjacentPrefixCopy.submit
        def submit(scope, *args, **kwargs):
            result = original_submit(scope, *args, **kwargs)
            jobs.append(scope.pending[-1])
            return result
        with mock.patch.object(prepare._AdjacentPrefixCopy, "submit", submit):
            old, new = prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        prepare.compare_copy(old, new)
        state = deadline._adjacent_prefix_copy_state
        timing = state["operation_timing"]
        self.assertEqual(state["maximum_pending_observed"], 2)
        self.assertEqual(state["completed_leaves"], 4)
        self.assertEqual(len(state["last_pair"]), 2)
        self.assertEqual(timing["queue_delay"]["samples"], 4)
        self.assertEqual(timing["complete_read_result_leaves"], 4)
        self.assertEqual(timing["complete_read_result_bytes"], sum(map(len, bodies.values())))
        self.assertEqual(timing["completed_copy_bytes"], sum(map(len, bodies.values())))
        self.assertEqual(timing["missing_complete_read_results"], 0)
        self.assertTrue(timing["overlapping_worker_wall_sums"])
        self.assertTrue(timing["incomplete_intervals_are_not_inferred"])
        self.assertTrue(timing["partial_leaf_io_bytes_are_not_inferred"])
        self.assertFalse(timing["qualification_granted"])
        names = ["start", "open", "read_copy", "chmod", "utime", "mtime_fstat", "close"]
        self.assertEqual(set(timing["operations"]), set(names[1:]))
        for value in timing["operations"].values():
            self.assertEqual(value["samples"], 4)
            self.assertIs(type(value["wall_ns"]), int)
            self.assertIs(type(value["worker_cpu_ns"]), int)
            self.assertGreaterEqual(value["wall_ns"], 0)
            self.assertGreaterEqual(value["worker_cpu_ns"], 0)
        for leaf in state["last_pair"]:
            points = leaf["operation_timing"]["points"]
            self.assertEqual([point["name"] for point in points], names)
            self.assertTrue(all(later["wall_ns"] >= earlier["wall_ns"]
                                for earlier, later in zip(points, points[1:])))
            self.assertTrue(leaf["completed"])
        jobs[-1]["timing"]["points"][0]["name"] = "MUTATED TEST JOB"
        self.assertEqual(state["last_pair"][-1]["operation_timing"]["points"][0]["name"], "start")
        self.assertTrue(state["all_threads_joined"])
        self.no_timing_workers()

    def test_diagnostics_add_no_filesystem_observation_io_or_deadline_calls(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        operations = ("open", "read", "write", "fchmod", "utime", "fstat", "stat",
                      "lstat", "fsync", "close", "listdir", "mkdir", "symlink", "readlink")
        results = []
        original_mark = prepare._AdjacentPrefixCopy.mark_operation
        for enabled in (False, True):
            source, target, _ = self.flat_timing("effects-" + str(enabled))
            deadline, lock = prepare.Deadline(), threading.Lock()
            counts = {name: 0 for name in operations}
            originals = {name: getattr(os, name) for name in operations}
            def wrapped(name):
                def call(*args, **kwargs):
                    with lock:
                        counts[name] += 1
                    return originals[name](*args, **kwargs)
                return call
            from contextlib import ExitStack
            with ExitStack() as stack:
                for name in operations:
                    stack.enter_context(mock.patch.object(os, name, side_effect=wrapped(name)))
                stack.enter_context(mock.patch.object(prepare._AdjacentPrefixCopy, "mark_operation",
                    original_mark if enabled else lambda *args: None))
                remaining = stack.enter_context(mock.patch.object(deadline, "remaining", wraps=deadline.remaining))
                prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
                results.append((dict(counts), remaining.call_count))
            self.assertTrue(deadline._adjacent_prefix_copy_state["all_threads_joined"])
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[1][0]["read"], 12)
        self.assertEqual(results[1][0]["write"], 2)
        self.assertEqual(results[1][0]["fsync"], 0)
        self.no_timing_workers()

    def test_original_mode_failure_keeps_complete_read_bytes_but_unknown_failed_intervals(self):
        source, target, bodies = self.flat_timing("failed-mode", ("a",))
        deadline = prepare.Deadline()
        original_chmod = os.fchmod
        original_mark = prepare._AdjacentPrefixCopy.mark_operation
        sentinel = PermissionError("ORIGINAL_TIMED_CHMOD_REFUSED")
        def mark(scope, job, name):
            if name == "close":
                raise AssertionError("CLEANUP_CLOCK_MUST_NOT_MASK_ORIGINAL_FAILURE")
            return original_mark(scope, job, name)
        def chmod(descriptor, mode):
            if stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise sentinel
            return original_chmod(descriptor, mode)
        with mock.patch.object(os, "fchmod", side_effect=chmod), \
                mock.patch.object(prepare._AdjacentPrefixCopy, "mark_operation", mark), \
                self.assertRaises(PermissionError) as caught:
            prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        self.assertIs(caught.exception, sentinel)
        state = deadline._adjacent_prefix_copy_state
        timing = state["operation_timing"]
        self.assertEqual(timing["complete_read_result_bytes"], len(bodies["a"]))
        self.assertEqual(timing["completed_copy_bytes"], 0)
        self.assertEqual(timing["operations"]["open"]["samples"], 1)
        self.assertEqual(timing["operations"]["read_copy"]["samples"], 1)
        for name in ("chmod", "utime", "mtime_fstat", "close"):
            self.assertEqual(timing["operations"][name]["samples"], 0)
        leaf = state["last_pair"][0]
        self.assertEqual([row["name"] for row in leaf["operation_timing"]["points"]],
                         ["start", "open", "read_copy"])
        self.assertTrue(leaf["output_close_observed"])
        self.assertFalse(leaf["completed"])
        self.assertEqual((target / "a").read_bytes(), bodies["a"])
        self.assertTrue(state["all_threads_joined"])
        self.no_timing_workers()

    def test_clock_observation_failures_still_close_effects_and_drain_original_tasks(self):
        original_mark, original_open = prepare._AdjacentPrefixCopy.mark_operation, os.open
        for failed_stage in ("open", "close"):
            with self.subTest(stage=failed_stage):
                source, target, bodies = self.flat_timing("clock-" + failed_stage, ("a",))
                deadline, leaves = prepare.Deadline(), []
                sentinel = OSError("TIMING_CLOCK_OBSERVATION_REFUSED_" + failed_stage)
                def opened(name, *args, **kwargs):
                    descriptor = original_open(name, *args, **kwargs)
                    if name == "a":
                        leaves.append(descriptor)
                    return descriptor
                def mark(scope, job, name):
                    if name == failed_stage:
                        raise sentinel
                    return original_mark(scope, job, name)
                with mock.patch.object(prepare._AdjacentPrefixCopy, "mark_operation", mark), \
                        mock.patch.object(os, "open", side_effect=opened), \
                        self.assertRaises(OSError) as caught:
                    prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
                self.assertIs(caught.exception, sentinel)
                state = deadline._adjacent_prefix_copy_state
                leaf = state["last_pair"][0]
                self.assertEqual(state["status"], "HOLD")
                self.assertTrue(state["all_threads_joined"])
                self.assertTrue(leaf["output_opened"])
                self.assertTrue(leaf["output_close_observed"])
                self.assertTrue(leaf["finish_observed"])
                self.assertFalse(leaf["completed"])
                self.assertEqual(leaf["errors"][0]["message"], str(sentinel))
                self.assertEqual(state["operation_timing"]["completed_copy_bytes"], 0)
                self.assertTrue(leaves)
                for descriptor in leaves:
                    with self.assertRaises(OSError):
                        os.fstat(descriptor)
                self.assertEqual((target / "a").read_bytes(), b"" if failed_stage == "open" else bodies["a"])
                self.no_timing_workers()

    def test_lost_submission_result_does_not_infer_a_worker_start_or_bytes(self):
        from concurrent.futures import ThreadPoolExecutor
        source, target, _ = self.flat_timing("timing-lost-submit", ("a",))
        deadline = prepare.Deadline()
        original_submit = ThreadPoolExecutor.submit
        sentinel = RuntimeError("TIMED_SUBMIT_RETURN_LOST")
        def submit(pool, function, *args, **kwargs):
            future = original_submit(pool, function, *args, **kwargs)
            if getattr(function, "__name__", None) == "run_leaf":
                raise sentinel
            return future
        with mock.patch.object(ThreadPoolExecutor, "submit", submit), \
                mock.patch.object(prepare, "read_regular", wraps=prepare.read_regular) as read, \
                self.assertRaises(RuntimeError) as caught:
            prepare.copy_prefix(source, target, deadline, adjacent_prefix_copy=True)
        self.assertIs(caught.exception, sentinel)
        read.assert_not_called()
        state = deadline._adjacent_prefix_copy_state
        timing = state["operation_timing"]
        self.assertTrue(state["all_threads_joined"])
        self.assertEqual(timing["queue_delay"]["samples"], 0)
        self.assertEqual(timing["complete_read_result_leaves"], 0)
        self.assertEqual(timing["completed_copy_bytes"], 0)
        self.assertEqual(timing["missing_complete_read_results"], 1)
        self.assertTrue(all(row["samples"] == 0 for row in timing["operations"].values()))
        leaf = state["last_pair"][0]
        self.assertFalse(leaf["submission_returned"])
        self.assertTrue(leaf["not_started_due_to_prior_failure"])
        self.assertEqual(leaf["operation_timing"]["points"], [])
        self.assertFalse((target / "a").exists())
        self.no_timing_workers()




if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not result.skipped else 1)
