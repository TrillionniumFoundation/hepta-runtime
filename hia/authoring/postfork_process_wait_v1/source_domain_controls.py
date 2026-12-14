#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise complete source fixtures, retained inverses, and physical refusals.

Fixtures have no Git identity and cannot grant actual compiler admission.
The production CLI and provider always require the exact clean Git tuple.
"""
from __future__ import annotations
import copy
import os
from pathlib import Path
import tempfile
import types
import unittest

ROOT = Path(__file__).absolute().parents[2]
NAME = "authoring/postfork_process_wait_v1/source_domain.py"
API = types.ModuleType("complete_postfork_source_controls")
API.__file__ = str(ROOT / NAME)
exec(compile((ROOT / NAME).read_bytes(), API.__file__, "exec", dont_inherit=True), API.__dict__)


class CompleteSourceDomain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="postfork-wait-source-fixture-")
        cls.area = Path(cls.temp.name)
        cls.root = cls.area / "runtime"
        cls.root.mkdir()
        cls.binding_raw = API.read(ROOT, API.BINDING)
        cls.binding = API.decode(cls.binding_raw)
        names = set(cls.binding["sources"]) | {
            API.BINDING, API.PREPARE, API.README, API.MIGRATION, "native/migration_target.json"}
        for name in sorted(names):
            raw, identity = API.physical(ROOT / name)
            API.put(cls.root, name, raw, identity["st_mode"] & 0o777)
        cls.old = API.retained(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.output = self.area / (self._testMethodName + "-views")

    def change(self, name, body):
        path = self.root / name
        old, mode = path.read_bytes(), path.stat().st_mode & 0o777
        path.write_bytes(body)
        def restore():
            if path.is_symlink() or path.exists():
                path.unlink()
            path.write_bytes(old)
            path.chmod(mode)
        self.addCleanup(restore)

    def fixture(self, raw=None):
        return API.SourceDomain(self.root, self.output,
            self.binding_raw if raw is None else raw, fixture_only=True)

    def test_complete_physical_fixture_preserves_every_original_inverse(self):
        admission = self.fixture()
        report = admission.report()
        self.assertEqual(report["status"], "SOURCE_FIXTURE_PASS")
        self.assertFalse(report["current_git_members_verified"])
        self.assertEqual(report["current_source_count"], 2698)
        self.assertEqual([row["source_count"] for row in report["inverse_chain"]],
                         [2684, 2623, 2623, 2617, 2609, 2594])
        self.assertEqual(report["inverse_chain"][-1]["sha256"],
                         "9a4d66c855810023988f4ce9d29916c761cc2bfa2a61719ea12fa2a2db33a148")
        for view, rows in admission.views.items():
            self.assertEqual(API.inventory(view), set(rows))
            self.assertGreater(len(rows), 2623)
        for flag in API.FALSE_FLAGS:
            self.assertIs(report[flag], False)
        old = API.module(admission.exact25_root, API.OLD_PROVIDER)
        self.assertEqual(old._EXECUTED_PATH, admission.exact25_root / API.OLD_PROVIDER)
        self.assertEqual(old.binding_predecessor(admission.exact25_binding), admission.original_binding)
        admission.recheck()

    def test_original_reader_still_refuses_both_new_domains_and_mixed_physical_sources(self):
        old = API.module(self.root, API.OLD_PROVIDER)
        for raw in (self.binding_raw, self.old[API.BINDING]):
            with self.subTest(count=len(API.decode(raw)["sources"])), self.assertRaisesRegex(
                    ValueError, "complete current reader-followup binding domain differs"):
                old.reader_followup_binding_predecessor(raw)
        exact = API.module(self.root, API.WAIT).retained(self.root)[API.BINDING]
        with self.assertRaisesRegex(ValueError, "physically bound"):
            old.reader_followup_binding_predecessor(exact)

    def test_missing_extra_renamed_and_changed_current_records_are_refused(self):
        name = API.ENTRY
        for kind in ("missing", "extra", "renamed", "changed"):
            changed = copy.deepcopy(self.binding)
            if kind == "missing":
                del changed["sources"][name]
            elif kind == "extra":
                changed["sources"][name + ".extra"] = changed["sources"][name]
            elif kind == "renamed":
                changed["sources"][name + ".other"] = changed["sources"].pop(name)
            else:
                changed["sources"][name]["sha256"] = "0" * 64
            raw = API.encode(changed)
            (self.root / API.BINDING).write_bytes(raw)
            try:
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    self.fixture(raw)
            finally:
                (self.root / API.BINDING).write_bytes(self.binding_raw)
            self.assertFalse(self.output.exists())

    def test_changed_old_member_with_consistent_new_record_is_refused(self):
        name = "authoring/ssh_master_async/qualify_postfork.py"
        changed = API.read(self.root, name) + b"\n"
        self.change(name, changed)
        binding = copy.deepcopy(self.binding)
        binding["sources"][name] = API.pin(changed)
        raw = API.encode(binding)
        self.change(API.BINDING, raw)
        with self.assertRaisesRegex(ValueError, "complete 2684 binding or metadata inverse differs"):
            self.fixture(raw)

    def test_an_undeclared_attachment_member_is_refused(self):
        path = self.root / API.HERE / "extra.py"
        path.write_bytes(b"pass\n")
        self.addCleanup(path.unlink)
        with self.assertRaisesRegex(ValueError, "undeclared source"):
            self.fixture()

    def test_consistently_rebound_old_owner_cannot_mix_with_the_current_map(self):
        self.change(API.OWNER, self.old[API.OWNER])
        binding = copy.deepcopy(self.binding)
        binding["sources"][API.OWNER] = API.pin(self.old[API.OWNER])
        raw = API.encode(binding)
        self.change(API.BINDING, raw)
        with self.assertRaisesRegex(ValueError, "current source owner changed outside its map pin"):
            self.fixture(raw)

    def test_symlink_and_shared_inode_source_members_are_refused(self):
        path = self.root / API.MANIFEST
        original = path.read_bytes()
        target = self.area / "manifest-copy"
        target.write_bytes(original)
        self.addCleanup(target.unlink)
        for kind in ("symlink", "hardlink"):
            path.unlink()
            if kind == "symlink":
                path.symlink_to(target)
            else:
                os.link(target, path)
            try:
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "single-link source"):
                    self.fixture()
            finally:
                path.unlink()
                path.write_bytes(original)

    def test_terminal_readback_refuses_retained_physical_source_changes(self):
        admission = self.fixture()
        path = admission.exact25_root / API.OLD_PROVIDER
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "physical predecessor source changed"):
            admission.recheck()

    def test_terminal_readback_refuses_same_bytes_in_a_different_current_inode(self):
        admission = self.fixture()
        name = API.ENTRY
        path = self.root / name
        body = path.read_bytes()
        path.unlink()
        path.write_bytes(body)
        with self.assertRaisesRegex(ValueError, "current physical source changed"):
            admission.recheck()

    def test_provider_and_entry_keep_original_cold_and_guard_domains(self):
        author = API.module(self.root, API.AUTHOR)
        generated, relations = author.programs(self.root)
        for name, body in generated.items():
            row = relations[name]
            text = body.decode()
            if "appended_source" in row:
                tail = row["appended_source"]
                self.assertTrue(text.endswith(tail))
                text = text[:-len(tail)]
            for before, after in reversed(row["changes"]):
                self.assertEqual(text.count(after), 1)
                text = text.replace(after, before, 1)
            original = API.OLD_PROVIDER if name == API.PROVIDER else API.OLD_ENTRY
            self.assertEqual(text.encode(), API.read(self.root, original))
        before = API.module(self.root, API.OLD_PROVIDER)
        after = API.module(self.root, API.PROVIDER)
        self.assertEqual(before.ORIGINAL_LIMIT_SECONDS, after.ORIGINAL_LIMIT_SECONDS)
        self.assertEqual(after.ORIGINAL_LIMIT_SECONDS, 300)
        for profile in (before.PROFILE, before.PROFILE_7D, before.PROFILE_7D_REBUILT):
            self.assertEqual(before.compiler_selection(profile), after.compiler_selection(profile))
        self.assertEqual(before.ORIGINALS, after.ORIGINALS)
        self.assertEqual(before.READERS, after.READERS)
        self.assertEqual(before.READER_FOLLOWUP_PRIOR_BINDING, after.READER_FOLLOWUP_PRIOR_BINDING)
        self.assertEqual(before.IMAGE, after.IMAGE)

    def test_exact_git_admission_cannot_implicitly_become_a_fixture(self):
        with self.assertRaisesRegex(ValueError, "explicitly distinct"):
            API.SourceDomain(self.root, self.output, self.binding_raw)
        with self.assertRaisesRegex(ValueError, "explicitly distinct"):
            API.SourceDomain(self.root, self.output, self.binding_raw, fixture_only=True,
                             expected_runtime={"commit": "a" * 40, "tree": "b" * 40})

    def test_source_work_is_charged_to_the_original_budget(self):
        def expired():
            raise ValueError("original aggregate 300-second limit exhausted")
        with self.assertRaisesRegex(ValueError, "original aggregate 300-second"):
            API.SourceDomain(self.root, self.output, self.binding_raw,
                             fixture_only=True, check_budget=expired)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
