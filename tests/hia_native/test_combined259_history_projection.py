# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual source inverse and retain all original joined controls."""
from contextlib import contextmanager
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
NAME = "scripts/project_combined259_history.py"


def load():
    spec = importlib.util.spec_from_file_location("combined259_history_under_test", ROOT / NAME)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CombinedHistoryControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reader = load()
        cls.holder = tempfile.TemporaryDirectory(prefix="hia-combined259-history-controls-")
        cls.addClassCleanup(cls.holder.cleanup)
        cls.folder = Path(cls.holder.name)
        cls.source = cls.folder / "source"
        cls.source.mkdir()
        profile, retained, support = cls.reader.authority(ROOT)
        # Keep every declared product input and original control. The workflow's
        # next step independently projects and physically preserves the complete
        # live checkout under the unchanged job budget. Small real, pinned
        # current-only archives exercise its separate inverse directory here.
        binding = json.loads((ROOT / cls.reader.BINDING).read_bytes())
        names = set(binding["sources"]) | set(retained["files"])
        names.update((cls.reader.BINDING, cls.reader.PROFILE, NAME,
                      "tests/hia_native/test_combined259_history_projection.py",
                      "tests/hia_native/test_joined_source_projection.py",
                      "Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md"))
        names.update(profile["external_inputs"])
        for domain in support.profiles(ROOT)["domains"].values():
            names.update(row["physical"] for row in domain["files"].values())
        for prefix in ("native", "asm", "scripts", "src", ".github", "authoring",
                       "vendor", "runtime_support", "tests/hia_native/historical_public58"):
            names.update(path.relative_to(ROOT).as_posix()
                         for path in (ROOT / prefix).rglob("*") if path.is_file()
                         and "__pycache__" not in path.parts and path.suffix != ".pyc")
        joined = json.loads((ROOT / "tests/hia_native/historical_public58/JOINED_SOURCE_PROFILE.json").read_bytes())
        for key in ("original_inputs", "controls", "files", "current_only", "carried_inputs"):
            names.update(joined[key])
        cls.qualification_manifest = json.loads((ROOT / cls.reader.QUALIFICATION_MANIFEST).read_bytes())
        archive_files = cls.qualification_manifest["current_only_files"]
        cls.archives = sorted((name for name, row in archive_files.items() if row["bytes"]),
                              key=lambda name: (archive_files[name]["bytes"], name))[:2]
        names.update(cls.archives)
        for name in sorted(names):
            target = cls.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
            target.chmod((ROOT / name).stat().st_mode & 0o777)
        cls.unknown_archive = "qualification/source-custody-controls/untracked-current-evidence.txt"
        unknown = cls.source / cls.unknown_archive
        unknown.parent.mkdir(parents=True)
        unknown.write_bytes(b"untracked evidence must remain in the historical input view\n")
        unknown.chmod(0o644)
        cls.output = cls.folder / "public249"
        cls.result = cls.reader.project(cls.source, cls.output)
        cls.archive_root = cls.reader.qualification_root(cls.output)
        cls.profile = profile
        cls.receipt = cls.output.with_name(cls.output.name + ".combined259-source.json")

    @contextmanager
    def changed(self, path, raw=None, mode=None):
        original, permissions = path.read_bytes(), path.stat().st_mode & 0o777
        try:
            if raw is not None:
                path.write_bytes(raw)
            if mode is not None:
                path.chmod(mode)
            yield
        finally:
            path.write_bytes(original)
            path.chmod(permissions)

    def refused(self, function, *args):
        with self.assertRaises((ValueError, OSError)):
            function(*args)

    def test_complete_original_source_and_joined_controls_execute(self):
        self.assertEqual(self.result["original_source_check"]["source_count"], 1539)
        command = [sys.executable, "-I", "-B",
                   str(self.output / "tests/hia_native/test_joined_source_projection.py"), "-v"]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
        self.assertIn(b"Ran 25 tests", completed.stderr)
        self.assertTrue(completed.stderr.rstrip().endswith(b"OK"))
        self.assertNotIn(b"skipped=", completed.stderr)
        self.assertEqual(self.reader.verify(self.source, self.output)["status"],
                         "COMPLETE_SOURCE_INVERSE_VERIFIED")

    def test_current_binding_and_native_bytes_are_bound(self):
        for name in (self.reader.BINDING, "native/filebytes_gateway_combined.hepta",
                     "native/public_rea_verify_flow.hepta", "scripts/runtime_rea_verify_worker.S"):
            path = self.source / name
            with self.subTest(name=name), self.changed(path, path.read_bytes() + b"\n"):
                self.refused(self.reader.authority, self.source)

    def test_complete_profile_and_original_reader_are_bound(self):
        for name in (self.reader.PROFILE, self.reader.QUALIFICATION_MANIFEST,
                     self.reader.JOINED, self.reader.INODE):
            path = self.source / name
            with self.subTest(name=name), self.changed(path, path.read_bytes() + b"\n"):
                self.refused(self.reader.authority, self.source)

    def test_original_domain_fixture_bytes_and_mode_are_bound(self):
        path = self.source / "authoring/public_filebytes_combined_v1/current_base/scripts/public_nine_build.py"
        with self.changed(path, path.read_bytes() + b"changed"):
            self.refused(self.reader.authority, self.source)
        with self.changed(path, mode=0o600):
            self.refused(self.reader.authority, self.source)

    def test_current_workflow_and_original_preimage_are_bound(self):
        name, row = next(iter(self.profile["workflows"].items()))
        for selected in (name, row["fixture"]):
            path = self.source / selected
            with self.subTest(name=selected), self.changed(path, path.read_bytes() + b"\n"):
                self.refused(self.reader.authority, self.source)

    def test_undeclared_native_source_is_refused(self):
        path = self.source / "native/undeclared-current-image.hepta"
        try:
            path.write_bytes(b"undeclared image")
            self.refused(self.reader.authority, self.source)
        finally:
            path.unlink()

    def test_complete_preimages_preserve_all_displaced_bytes(self):
        profile, retained, _ = self.reader.authority(self.source)
        changes = self.reader.rows(self.source, profile, retained)
        self.assertEqual(len(changes), 165)
        self.assertEqual(len(profile["relocated_native_sources"]), 146)
        self.assertEqual(len(profile["relocated_inventory_sources"]), 2)
        for name, row in changes.items():
            saved = self.reader.PREIMAGES + "/" + name
            self.assertEqual(self.reader.regular(self.output, saved), self.reader.regular(self.source, name))
            if row["after"] is None:
                self.assertFalse((self.output / name).exists())
            else:
                self.assertEqual(self.reader.identity(self.output, name), row["after"])

    def test_physical_preimage_and_retained_source_tampering_are_refused(self):
        for name in (self.reader.PREIMAGES + "/" + self.reader.BINDING, "scripts/public_nine_build.py"):
            path = self.output / name
            with self.subTest(name=name), self.changed(path, path.read_bytes() + b"changed"):
                self.refused(self.reader.verify, self.source, self.output)

    def test_unrelated_source_bytes_and_modes_are_not_omitted(self):
        path = self.output / "README.md"
        with self.changed(path, path.read_bytes() + b"changed"):
            self.refused(self.reader.verify, self.source, self.output)
        with self.changed(path, mode=0o600):
            self.refused(self.reader.verify, self.source, self.output)

    def test_relocated_image_and_unrelated_output_insertion_are_refused(self):
        for name in ("native/filebytes_gateway_combined.hepta", "scripts/undeclared-output.py"):
            path = self.output / name
            try:
                path.write_bytes(b"unexpected source")
                self.refused(self.reader.verify, self.source, self.output)
            finally:
                path.unlink()

    def test_execution_and_snapshot_receipt_forgery_are_refused(self):
        original = json.loads(self.receipt.read_bytes())
        for flag in self.reader.FALSE_FLAGS:
            value = {**original, flag: True}
            with self.subTest(flag=flag), self.changed(self.receipt, json.dumps(value).encode()):
                self.refused(self.reader.verify, self.source, self.output)
        value = json.loads(self.receipt.read_bytes())
        value["input_files"].pop(next(iter(value["input_files"])))
        with self.changed(self.receipt, json.dumps(value).encode()):
            self.refused(self.reader.verify, self.source, self.output)

    def test_original_dynamic_inventory_check_is_reexecuted(self):
        name = "asm/ssh_direct/undeclared_original_input.S"
        paths = [self.source / name, self.output / name]
        try:
            for path in paths:
                path.write_bytes(b"undeclared original assembly input\n")
            value = json.loads(self.receipt.read_bytes())
            value["input_files"][name] = self.reader.identity(self.source, name)
            value["projected_files"][name] = self.reader.identity(self.output, name)
            with self.changed(self.receipt, json.dumps(value).encode()):
                self.refused(self.reader.verify, self.source, self.output)
        finally:
            for path in paths:
                path.unlink()

    def test_qualification_preimages_prove_absence_and_preserve_physical_bytes(self):
        proof = self.qualification_manifest
        self.assertEqual(self.profile["source_generation"], "public271")
        self.assertEqual(self.profile["current_parent_commit"],
                         "8b426d707634d76d622cb63f4c6ac319da6fcf0b")
        self.assertEqual(self.profile["qualification_origin_commit"],
                         "20027cb6eb0ce1069dd3b5e38a65af5450dad7f8")
        self.assertEqual(proof["current_commit"], self.profile["qualification_origin_commit"])
        self.assertNotIn("current_commit", self.profile)
        self.assertEqual(self.reader.qualification_tree(proof["retained_files"]),
                         proof["retained_qualification_tree"])
        self.assertEqual(self.reader.qualification_tree({**proof["retained_files"],
                                                       **proof["current_only_files"]}),
                         proof["current_qualification_tree"])
        self.assertFalse(set(proof["retained_files"]) & set(proof["current_only_files"]))
        self.assertEqual(self.archive_root.parent, self.output.parent)
        self.assertFalse(self.archive_root.is_relative_to(self.output))
        self.assertEqual(set(self.reader.qualification_snapshot(self.archive_root)), set(self.archives))
        self.assertEqual(self.result["relocated_qualification_files"], len(self.archives))
        for name in self.archives:
            self.assertEqual(self.reader.regular(self.archive_root, name),
                             self.reader.regular(self.source, name))
            self.assertFalse((self.output / name).exists())

    def test_qualification_input_and_preimage_bytes_and_modes_are_bound(self):
        for root in (self.source, self.archive_root):
            path = root / self.archives[0]
            with self.subTest(root=str(root)), self.changed(path, path.read_bytes() + b"changed"):
                self.refused(self.reader.verify, self.source, self.output)
            with self.subTest(root=str(root)), self.changed(path, mode=0o600):
                self.refused(self.reader.verify, self.source, self.output)

    def test_missing_and_extra_qualification_preimages_are_refused(self):
        path = self.archive_root / self.archives[0]
        saved = self.folder / "removed-qualification-preimage"
        try:
            path.rename(saved)
            self.refused(self.reader.verify, self.source, self.output)
        finally:
            saved.rename(path)
        extra = self.archive_root / "undeclared-preimage"
        try:
            extra.write_bytes(b"must not hide extra inputs")
            self.refused(self.reader.verify, self.source, self.output)
        finally:
            extra.unlink()
        empty = self.archive_root / "undeclared-empty-directory"
        try:
            empty.mkdir()
            self.refused(self.reader.verify, self.source, self.output)
        finally:
            empty.rmdir()

    def test_qualification_symlinks_and_hardlinks_are_refused(self):
        path = self.archive_root / self.archives[0]
        saved = self.folder / "original-qualification-preimage"
        path.rename(saved)
        try:
            for kind in ("symbolic", "hard"):
                try:
                    if kind == "symbolic":
                        path.symlink_to(saved)
                    else:
                        os.link(saved, path)
                    with self.subTest(kind=kind):
                        self.refused(self.reader.verify, self.source, self.output)
                finally:
                    path.unlink()
        finally:
            saved.rename(path)

    def test_qualification_directory_and_receipt_rebinding_are_refused(self):
        with self.changed(self.receipt, self.receipt.read_bytes()):
            value = json.loads(self.receipt.read_bytes())
            value["qualification_preimages"]["root"] = str(self.folder / "different-preimages")
            self.receipt.write_text(json.dumps(value))
            self.refused(self.reader.verify, self.source, self.output)
        with self.changed(self.receipt, self.receipt.read_bytes()):
            value = json.loads(self.receipt.read_bytes())
            value["qualification_preimages"]["files"].pop(self.archives[0])
            self.receipt.write_text(json.dumps(value))
            self.refused(self.reader.verify, self.source, self.output)
        saved = self.folder / "redirected-preimages"
        self.archive_root.rename(saved)
        try:
            self.archive_root.symlink_to(saved, target_is_directory=True)
            self.refused(self.reader.verify, self.source, self.output)
        finally:
            self.archive_root.unlink()
            saved.rename(self.archive_root)

    def test_untracked_qualification_input_is_carried_and_cannot_be_forged_away(self):
        name = self.unknown_archive
        self.assertNotIn(name, self.qualification_manifest["current_only_files"])
        self.assertEqual(self.reader.regular(self.source, name), self.reader.regular(self.output, name))
        self.assertFalse((self.archive_root / name).exists())
        path = self.output / name
        saved = self.folder / "removed-untracked-qualification"
        path.rename(saved)
        try:
            value = json.loads(self.receipt.read_bytes())
            value["input_files"].pop(name)
            value["projected_files"].pop(name)
            with self.changed(self.receipt, json.dumps(value).encode()):
                self.refused(self.reader.verify, self.source, self.output)
        finally:
            saved.rename(path)

    def test_qualification_return_to_original_view_is_refused(self):
        name = self.archives[0]
        path = self.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copyfile(self.source / name, path)
            value = json.loads(self.receipt.read_bytes())
            value["projected_files"][name] = self.reader.identity(self.output, name)
            with self.changed(self.receipt, json.dumps(value).encode()):
                self.refused(self.reader.verify, self.source, self.output)
        finally:
            path.unlink()

    def test_qualification_is_rechecked_after_actual_original_source_execution(self):
        original_load = self.reader.load
        calls = []
        path = self.archive_root / self.archives[0]

        def load_then_tamper(root, name, expected):
            module = original_load(root, name, expected)
            if name == self.reader.SUPPORT:
                original_check = module.original_source_check

                def check_then_tamper(*args):
                    result = original_check(*args)
                    calls.append(result)
                    path.write_bytes(path.read_bytes() + b"changed after real original execution")
                    return result

                module.original_source_check = check_then_tamper
            return module

        with self.changed(path, path.read_bytes()), mock.patch.object(self.reader, "load", load_then_tamper):
            self.refused(self.reader.verify, self.source, self.output)
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0]["unchanged_original_source_check_executed"])

    def test_existing_qualification_sibling_is_never_overwritten(self):
        output = self.folder / "fresh-output"
        saved = self.reader.qualification_root(output)
        try:
            saved.write_bytes(b"owned by another operation")
            self.refused(self.reader.project, self.source, output)
            self.assertEqual(saved.read_bytes(), b"owned by another operation")
            self.assertFalse(output.exists())
        finally:
            saved.unlink()

    def test_large_archive_copy_checks_complete_bytes_modes_and_inverse(self):
        with tempfile.TemporaryDirectory(prefix="large-complete-inverse-", dir=self.folder) as temporary:
            root = Path(temporary)
            source, output = root / "source", root / "preimages"
            source.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            contents, rows = {}, {}
            for index in range(4):
                name = "archive-" + str(index)
                raw = bytes([index]) + bytes(range(256)) * 8193
                mode = 0o755 if index % 2 else 0o644
                (source / name).write_bytes(raw)
                (source / name).chmod(mode)
                contents[name] = raw
                rows[name] = dict(bytes=len(raw), mode=mode,
                                 sha256=hashlib.sha256(raw).hexdigest(),
                                 git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
            self.reader.independent_files(source, rows,
                lambda name: self.reader.copy_qualification(source, output, name, rows[name]))
            self.assertEqual(self.reader.qualification_snapshot(output), rows)
            self.reader.independent_files(source, rows,
                lambda name: self.reader.equal_qualification(source, output, name))
            for name, raw in contents.items():
                self.assertEqual((output / name).read_bytes(), raw)
                self.refused(self.reader.copy_qualification, source, output, name, rows[name])
                self.assertEqual((output / name).read_bytes(), raw)
            damaged = output / "archive-1"
            with self.changed(damaged, contents["archive-1"][:-1] + b"X"):
                self.refused(self.reader.independent_files, source, rows,
                             lambda name: self.reader.equal_qualification(source, output, name))
            with self.changed(damaged, mode=0o600):
                self.refused(self.reader.independent_files, source, rows,
                             lambda name: self.reader.equal_qualification(source, output, name))

    def test_large_archive_source_links_and_wrong_pins_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="large-source-refusals-", dir=self.folder) as temporary:
            root = Path(temporary)
            source, output = root / "source", root / "preimages"
            source.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            raw = b"complete actual source" * 100000
            for name in ("first", "second"):
                (source / name).write_bytes(raw)
                (source / name).chmod(0o644)
            rows = {name: self.reader.qualification_identity(source, name) for name in ("first", "second")}
            before_fds = sorted(os.listdir("/proc/self/fd"))
            link = root / "hardlink"
            os.link(source / "second", link)
            try:
                self.refused(self.reader.independent_files, source, rows,
                    lambda name: self.reader.copy_qualification(source, output, name, rows[name]))
            finally:
                link.unlink()
            self.assertEqual(sorted(os.listdir("/proc/self/fd")), before_fds)
            for path in output.iterdir():
                path.unlink()
            with self.changed(source / "second", raw[:-1] + b"X"):
                self.refused(self.reader.independent_files, source, rows,
                    lambda name: self.reader.copy_qualification(source, output, name, rows[name]))
            self.assertEqual(sorted(os.listdir("/proc/self/fd")), before_fds)
            for path in output.iterdir():
                path.unlink()
            saved = root / "saved-source"
            (source / "second").rename(saved)
            try:
                (source / "second").symlink_to(saved)
                self.refused(self.reader.independent_files, source, rows,
                    lambda name: self.reader.copy_qualification(source, output, name, rows[name]))
            finally:
                (source / "second").unlink()
                saved.rename(source / "second")

    def test_existing_nested_and_symlink_outputs_are_refused(self):
        self.refused(self.reader.project, self.source, self.output)
        self.refused(self.reader.project, self.source, self.source / "nested")
        alias = self.folder / "alias"
        try:
            alias.symlink_to(self.source, target_is_directory=True)
            self.refused(self.reader.project, self.source, alias / "nested")
        finally:
            alias.unlink()

    def test_original_budgets_and_all_seven_source_entries_are_preserved(self):
        entries = 0
        for name, row in self.profile["workflows"].items():
            current = (self.source / name).read_text()
            original = (self.source / row["fixture"]).read_text()
            with self.subTest(workflow=name):
                self.assertEqual(re.findall(r"^\s*timeout-minutes:.*$", current, re.M),
                                 re.findall(r"^\s*timeout-minutes:.*$", original, re.M))
                self.assertNotRegex(current, r"python3 -I -B (?:runtime/|candidate/)?tests/hia_native/historical_public58/(?:joined_source_projection|materialize)\.py --source")
                self.assertIn("--output \"$RUNNER_TEMP/hia-retained249\"", current)
                entries += current.count("name: Restore the complete retained public249 source generation")
        self.assertEqual(entries, 7)
        self.assertTrue(all(self.result[k] is False for k in self.reader.FALSE_FLAGS))


if __name__ == "__main__":
    if not sys.flags.isolated or sys.flags.optimize or not sys.dont_write_bytecode:
        raise SystemExit("source controls require -I -B and assertions")
    unittest.main()
