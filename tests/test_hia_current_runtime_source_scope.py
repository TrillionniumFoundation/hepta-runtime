#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite file/loader controls; synthetic Git metadata, no native/MCP campaign."""
from __future__ import annotations

import ast
import builtins
import hashlib
import importlib.util
from importlib._bootstrap_external import _code_to_timestamp_pyc
import io
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
HELPER = HERE / "hia_current_runtime_source_scope.py"
spec = importlib.util.spec_from_file_location("current_scope_controls", HELPER)
scope = importlib.util.module_from_spec(spec)
exec(compile(HELPER.read_bytes(), str(HELPER), "exec"), scope.__dict__)
HEAD, TREE = "1" * 40, "2" * 40


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


class Fixture:
    """Every file is a new owned fixture; Git metadata is explicitly synthetic."""
    def __init__(self, parent):
        self.root = parent / "runtime"
        self.root.mkdir()
        self.entries = {}
        self.source_bytes = {}
        for name in scope.SELECTED_PATHS:
            if name.startswith("tests/"):
                raw = (HERE / name.rsplit("/", 1)[-1]).read_bytes()
            elif name in {"deploy/" + item for item in scope.DEPLOY_MODULES}:
                raw = (REPO / name).read_bytes()
            else:
                raw = b"finite fixture data\n"
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
            self.entries[name] = {"kind": "blob", "mode": "100644", "blob": blob(raw)}
            self.source_bytes[name] = raw
        self.sentinel = "tests/unselected_private_sentinel.py"
        raw = b"raise AssertionError('unselected fixture must never execute')\n"
        (self.root / self.sentinel).write_bytes(raw)
        self.entries[self.sentinel] = {"kind": "blob", "mode": "100644", "blob": blob(raw)}

    def metadata(self, root, expected):
        assert root == self.root and expected == HEAD
        return {"commit": HEAD, "tree": TREE}, dict(self.entries), scope.pin(scope.encoded(self.entries))

    def change_authorized(self, name, raw):
        (self.root / name).write_bytes(raw)
        self.entries[name] = {"kind": "blob", "mode": "100644", "blob": blob(raw)}


class SourceScopeControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-current-scope-control-")
        self.fixture = Fixture(Path(self.temp.name))
        self.metadata_patch = mock.patch.object(scope, "metadata", self.fixture.metadata)
        self.metadata_patch.start()

    def tearDown(self):
        self.metadata_patch.stop()
        self.temp.cleanup()

    def capture(self):
        return scope.SourceScope.capture(self.fixture.root, HEAD)

    def test_complete_selected_capture_and_terminal_revalidation(self):
        value = self.capture()
        self.assertEqual(value.identity, {"commit": HEAD, "tree": TREE})
        self.assertEqual(set(value.inventory), set(scope.SELECTED_PATHS))
        self.assertEqual(len(value.inventory), 130)
        self.assertEqual(value.verify(), value.binding)
        self.assertFalse(value.binding["whole_runtime_physical_inventory"])

    def test_last_metadata_window_same_bytes_replacement_is_rejected(self):
        original = self.fixture.metadata
        calls = []
        def metadata(root, expected):
            result = original(root, expected)
            calls.append(True)
            if len(calls) == 2:
                target = self.fixture.root / "Cargo.lock"
                replacement = self.fixture.root.parent / "same-bytes-cargo"
                replacement.write_bytes(target.read_bytes())
                replacement.chmod(0o644)
                os.replace(replacement, target)
            return result
        with mock.patch.object(scope, "metadata", metadata):
            with self.assertRaisesRegex(scope.ScopeError, "changed"):
                self.capture()
        self.assertEqual(len(calls), 2)

    def test_unselected_content_is_never_opened(self):
        real_os_open, real_io_open = os.open, io.open
        attempted = []
        def refuse(path, *args, **kwargs):
            if not isinstance(path, int) and str(path).endswith(self.fixture.sentinel.rsplit("/", 1)[-1]):
                attempted.append(str(path))
                raise AssertionError("unselected content was opened")
            return real_os_open(path, *args, **kwargs)
        def refuse_io(path, *args, **kwargs):
            if not isinstance(path, int) and str(path).endswith(self.fixture.sentinel.rsplit("/", 1)[-1]):
                attempted.append(str(path))
                raise AssertionError("unselected content was opened")
            return real_io_open(path, *args, **kwargs)
        with mock.patch.object(os, "open", refuse), mock.patch.object(io, "open", refuse_io), \
                mock.patch.object(builtins, "open", refuse_io):
            value = self.capture()
            value.load("hia_current_native_campaign.py")
            value.load_catalog()
            value.verify()
        self.assertEqual(attempted, [])
        self.assertNotIn("tests/hia_current_native_agent_loaded.py", scope.SELECTED_PATHS)

    def test_all_eleven_captured_modules_load_without_running_main(self):
        value = self.capture()
        # The first module is this helper, already executed from captured raw
        # bytes above. The other ten are real module bodies, not AST substitutes.
        loaded = ["hia_current_runtime_source_scope.py"]
        for name in scope.CORE_MODULES:
            if name != Path(scope.SELF).name:
                module = value.load(name)
                self.assertEqual(Path(module.__file__), self.fixture.root / "tests" / name)
                self.assertNotEqual(module.__name__, "__main__")
                loaded.append(name)
        catalog = value.load_catalog()
        self.assertEqual(Path(catalog.__file__), self.fixture.root / "deploy/hia_mcp_catalog.py")
        self.assertEqual(Path(catalog.make_contract.__code__.co_filename),
                         self.fixture.root / "deploy/mcp_tool_contract.py")
        loaded.extend(scope.DEPLOY_MODULES)
        self.assertEqual(len(loaded), 11)
        self.assertNotIn("mcp_tool_contract", sys.modules)
        self.assertNotIn("hia_mcp_catalog", sys.modules)
        value.verify()

    def test_selected_dependency_missing_physically_is_rejected(self):
        (self.fixture.root / "Cargo.lock").unlink()
        with self.assertRaises((scope.ScopeError, OSError)):
            self.capture()

    def test_selected_dependency_missing_from_metadata_is_rejected_before_read(self):
        self.fixture.entries.pop("Cargo.lock")
        with mock.patch.object(scope, "read_selected", side_effect=AssertionError("must not read")):
            with self.assertRaisesRegex(scope.ScopeError, "missing"):
                self.capture()

    def test_extra_deployment_member_requires_new_explicit_profile(self):
        self.fixture.entries["deploy/unselected.py"] = {"mode": "100644", "kind": "blob", "blob": "a" * 40}
        with mock.patch.object(scope, "read_selected", side_effect=AssertionError("must not read")):
            with self.assertRaisesRegex(scope.ScopeError, "deployment"):
                self.capture()

    def test_selected_bytes_tamper_is_rejected(self):
        (self.fixture.root / "Cargo.lock").write_bytes(b"different bytes\n")
        with self.assertRaisesRegex(scope.ScopeError, "immutable Git blob"):
            self.capture()

    def test_selected_mode_tamper_is_rejected(self):
        (self.fixture.root / "Cargo.lock").chmod(0o600)
        with self.assertRaisesRegex(scope.ScopeError, "mode"):
            self.capture()

    def test_selected_symlink_is_rejected_without_opening_target(self):
        target = self.fixture.root / "Cargo.lock"
        target.unlink()
        target.symlink_to(self.fixture.root / self.fixture.sentinel)
        with self.assertRaises((scope.ScopeError, OSError)):
            self.capture()

    def test_selected_fifo_is_rejected_without_blocking(self):
        target = self.fixture.root / "Cargo.lock"
        target.unlink()
        os.mkfifo(target, 0o644)
        with self.assertRaisesRegex(scope.ScopeError, "type"):
            self.capture()

    def test_selected_hardlink_is_rejected(self):
        os.link(self.fixture.root / "Cargo.lock", Path(self.temp.name) / "extra-link")
        with self.assertRaisesRegex(scope.ScopeError, "link"):
            self.capture()

    def test_identical_byte_path_replacement_after_capture_is_rejected(self):
        value = self.capture()
        target = self.fixture.root / "Cargo.lock"
        replacement = Path(self.temp.name) / "replacement"
        replacement.write_bytes(self.fixture.source_bytes["Cargo.lock"])
        replacement.chmod(0o644)
        os.replace(replacement, target)
        with self.assertRaises(scope.ScopeError):
            value.verify()

    def test_write_restore_bytes_and_mtime_after_capture_is_rejected(self):
        value = self.capture()
        target = self.fixture.root / "Cargo.lock"
        previous = target.stat()
        target.write_bytes(b"temporary change\n")
        target.write_bytes(self.fixture.source_bytes["Cargo.lock"])
        os.utime(target, ns=(previous.st_atime_ns, previous.st_mtime_ns))
        with self.assertRaises(scope.ScopeError):
            value.verify()

    def test_root_ancestor_symlink_redirect_is_rejected(self):
        value = self.capture()
        old = self.fixture.root
        moved = old.with_name("moved-runtime")
        old.rename(moved)
        old.symlink_to(moved, target_is_directory=True)
        with self.assertRaises((scope.ScopeError, OSError)):
            value.verify()
        old.unlink()
        moved.rename(old)

    def test_root_ancestor_changes_between_canonical_check_and_open_are_rejected(self):
        real_snapshot = scope._snapshot
        old = self.fixture.root
        moved = old.with_name("redirected-runtime")
        def redirect(root, expected):
            old.rename(moved)
            old.symlink_to(moved, target_is_directory=True)
            return real_snapshot(root, expected)
        try:
            with mock.patch.object(scope, "_snapshot", redirect):
                with self.assertRaises((scope.ScopeError, OSError)):
                    self.capture()
        finally:
            if old.is_symlink():
                old.unlink()
                moved.rename(old)

    def test_selected_parent_rename_aba_is_rejected(self):
        value = self.capture()
        old = self.fixture.root / "tests"
        old.rename(self.fixture.root / "renamed-tests")
        (self.fixture.root / "renamed-tests").rename(old)
        with self.assertRaises(scope.ScopeError):
            value.verify()

    def test_unselected_content_change_does_not_become_a_full_tree_claim(self):
        value = self.capture()
        (self.fixture.root / self.fixture.sentinel).write_bytes(b"unselected bytes changed\n")
        self.assertEqual(value.verify(), value.binding)
        self.assertFalse(value.binding["whole_runtime_physical_inventory"])

    def test_timestamp_valid_pyc_is_never_executed(self):
        target = self.fixture.root / "tests/hia_current_native_campaign.py"
        info = target.stat()
        cached = Path(importlib.util.cache_from_source(str(target)))
        cached.parent.mkdir()
        payload = _code_to_timestamp_pyc(compile("unexpected_cache_executed = True\n", str(target), "exec"),
                                         int(info.st_mtime), info.st_size)
        cached.write_bytes(payload)
        self.assertEqual(struct.unpack("<III", payload[4:16]), (0, int(info.st_mtime) & 0xffffffff, info.st_size))
        value = self.capture()
        module = value.load("hia_current_native_campaign.py")
        self.assertFalse(hasattr(module, "unexpected_cache_executed"))
        value.verify()

    def test_runtime_never_enters_import_search_path(self):
        with mock.patch.object(sys, "path", [str(self.fixture.root), *sys.path]):
            with self.assertRaisesRegex(scope.ScopeError, "sys.path"):
                self.capture()

    def test_unselected_dynamic_module_name_is_refused_before_read(self):
        value = self.capture()
        with mock.patch.object(scope, "metadata", side_effect=AssertionError("must not read metadata")):
            for name in ("unselected_private_sentinel.py", "../unselected.py", "/tmp/module.py"):
                with self.subTest(name=name), self.assertRaises(scope.ScopeError):
                    value.load(name)

    def test_opaque_import_is_refused_even_with_new_matching_git_blob(self):
        name = "tests/hia_current_native_campaign.py"
        self.fixture.change_authorized(name, self.fixture.source_bytes[name] + b"\n__import__('unselected_private_sentinel')\n")
        with self.assertRaisesRegex(scope.ScopeError, "opaque"):
            self.capture()

    def test_alias_import_cannot_extend_the_reviewed_import_table(self):
        name = "tests/hia_current_native_campaign.py"
        self.fixture.change_authorized(name, self.fixture.source_bytes[name] +
            b"\nfrom importlib import import_module as next_import\nnext_import('unselected_private_sentinel')\n")
        with self.assertRaisesRegex(scope.ScopeError, "import"):
            self.capture()

    def test_foreign_catalog_dependency_cannot_be_reused(self):
        value = self.capture()
        foreign = types.ModuleType("mcp_tool_contract")
        with mock.patch.dict(sys.modules, {"mcp_tool_contract": foreign}):
            with self.assertRaisesRegex(scope.ScopeError, "foreign"):
                value.load_catalog()
            self.assertIs(sys.modules["mcp_tool_contract"], foreign)

    def test_legacy_module_body_requires_its_original_whole_pin(self):
        name = "tests/hia_native_helper_mcp_integration.py"
        self.fixture.change_authorized(name, self.fixture.source_bytes[name] + b"\n# changed legacy domain\n")
        with self.assertRaisesRegex(scope.ScopeError, "legacy module changed"):
            self.capture()

    def test_captured_bootstrap_body_is_exact(self):
        name = "tests/hia_current_native_campaign.py"
        raw = self.fixture.source_bytes[name]
        self.assertEqual(raw.count(b'"current Runtime scope helper exceeds its source bound"'), 1)
        self.fixture.change_authorized(name, raw.replace(b'"current Runtime scope helper exceeds its source bound"',
                                                           b'"changed bootstrap body"'))
        with self.assertRaisesRegex(scope.ScopeError, "bootstrap"):
            self.capture()

    def test_current_v2_result_keeps_explicit_scope_and_rejects_legacy_whole_label(self):
        value = self.capture()
        campaign = value.load("hia_current_rust_native_campaign.py")
        sources = {"runtime": value.identity, "hepta": {"commit": "3" * 40, "tree": "4" * 40}}
        parent, release = scope.pin(b"parent"), scope.pin(b"release")
        checks = {name: True for name in (
            "same_sources_private_rust_release_cold_package_and_installation",
            "original_eleven_tool_scenario_with_rollback_after_rust_restart",
            "original_responses_recovered_without_new_or_rewritten_jobs",
            "final_declared_source_scopes_and_installation_unchanged")}
        result = {"schema": "hepta.runtime.current-rust-native-installed-consumer.v2", "status": "PASS",
            "cleanup_errors": [], "sources": sources, "checks": checks,
            "claims": {name: True for name in ("actual_rust_mcp_entry", "all_eleven_native_hia_tools",
                "rollback_after_rust_restart", "original_request_recovery")},
            "parent": parent, "private_rust_release": {"manifest": release}, "runtime_source_scope": value.binding}
        campaign.current_rust_result(result, sources, parent, release)
        for change in ("missing-scope", "whole-label", "v1", "old-profile"):
            bad = json.loads(json.dumps(result))
            if change == "missing-scope":
                del bad["runtime_source_scope"]
            elif change == "whole-label":
                del bad["checks"]["final_declared_source_scopes_and_installation_unchanged"]
                bad["checks"]["final_complete_sources_and_installation_unchanged"] = True
            elif change == "old-profile":
                bad["runtime_source_scope"]["profile"] = "current-native-observer-execution-closure-v1"
            else:
                bad["schema"] = "hepta.runtime.current-rust-native-installed-consumer.v1"
            with self.subTest(change=change), self.assertRaises(ValueError):
                campaign.current_rust_result(bad, sources, parent, release)

    def test_original_v1_result_reader_still_accepts_only_its_old_complete_scope(self):
        value = self.capture()
        campaign = value.load("hia_current_rust_native_campaign.py")
        sources = {"runtime": value.identity, "hepta": {"commit": "3" * 40, "tree": "4" * 40}}
        parent, release = scope.pin(b"parent"), scope.pin(b"release")
        result = {"schema": "hepta.runtime.current-rust-native-installed-consumer.v1", "status": "PASS",
            "cleanup_errors": [], "sources": sources,
            "checks": {name: True for name in (
                "same_sources_private_rust_release_cold_package_and_installation",
                "original_eleven_tool_scenario_with_rollback_after_rust_restart",
                "original_responses_recovered_without_new_or_rewritten_jobs",
                "final_complete_sources_and_installation_unchanged")},
            "claims": {name: True for name in ("actual_rust_mcp_entry", "all_eleven_native_hia_tools",
                "rollback_after_rust_restart", "original_request_recovery")},
            "parent": parent, "private_rust_release": {"manifest": release}}
        campaign.rust_result(result, sources, parent, release)
        with self.assertRaises(ValueError):
            campaign.current_rust_result(result, sources, parent, release)

    def test_failure_and_success_close_all_file_descriptors(self):
        before = set(os.listdir("/proc/self/fd"))
        value = self.capture()
        value.verify()
        (self.fixture.root / "Cargo.lock").write_bytes(b"tamper")
        with self.assertRaises(scope.ScopeError):
            value.verify()
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)


class MetadataAndWiringControls(unittest.TestCase):
    def test_metadata_commands_never_read_worktree_content(self):
        listing = b"100644 blob " + b"a" * 40 + b"\tselected.py\0" + b"100644 blob " + b"b" * 40 + b"\tunselected.py\0"
        with mock.patch.object(scope, "_git", side_effect=[HEAD.encode() + b"\n", TREE.encode() + b"\n", listing]) as git:
            identity, entries, actual = scope.metadata(Path("/synthetic/metadata-only"), HEAD)
        self.assertEqual(identity, {"commit": HEAD, "tree": TREE})
        self.assertEqual(set(entries), {"selected.py", "unselected.py"})
        self.assertEqual(actual, scope.pin(listing))
        self.assertEqual([call.args[1:] for call in git.call_args_list],
                         [("rev-parse", "HEAD"), ("rev-parse", HEAD + "^{tree}"), ("ls-tree", "-r", "-z", HEAD)])

    def test_git_metadata_has_original_bounded_environment(self):
        with mock.patch.object(scope.subprocess, "check_output", return_value=b"metadata") as process:
            scope._git(Path("/synthetic/metadata-only"), "rev-parse", "HEAD")
        self.assertEqual(process.call_args.kwargs["timeout"], 20)
        for key, value in {"GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1"}.items():
            self.assertEqual(process.call_args.kwargs["env"][key], value)

    def test_git_metadata_reader_rejects_worktree_and_arbitrary_blob_operations(self):
        with mock.patch.object(scope.subprocess, "check_output", side_effect=AssertionError("must not dispatch")):
            for arguments in (("status", "--porcelain"), ("diff",), ("show", HEAD + ":unselected.py"),
                              ("ls-tree", "-r", "-z", "HEAD")):
                with self.subTest(arguments=arguments), self.assertRaises(scope.ScopeError):
                    scope._git(Path("/synthetic/metadata-only"), *arguments)

    def test_all_modern_calls_use_only_hepta_for_original_broad_readers(self):
        for name in scope.MODULES:
            if name in {Path(scope.SELF).name, "hia_native_helper_mcp_integration.py",
                        "hia_installed_public_jobs_integration.py", "hia_current_bootstrap_distribution.py"}:
                continue
            tree = ast.parse((HERE / name).read_bytes())
            for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
                target = ast.unparse(call.func)
                if target in {"common.source_identity", "common.source_import_inventory", "checkout_inventory", "rust.checkout_inventory"}:
                    self.assertEqual(ast.unparse(call.args[0]), "source", (name, call.lineno, target))
                if target == "common.prepare_source_imports":
                    self.assertEqual(ast.unparse(call.args[0]), "[source]", (name, call.lineno))
                if target == "sys.path.insert":
                    self.assertEqual(ast.unparse(call.args[1]), "str(source)", (name, call.lineno))

    def test_scoped_reports_cannot_claim_full_runtime_physical_inventory(self):
        for name in ("hia_current_rust_native_campaign.py", "hia_current_rust_native_acceptance.py"):
            raw = (HERE / name).read_text()
            self.assertNotIn('"complete-source-inventory.json"', raw)
            self.assertNotIn('"complete_source_inventory"', raw)
            self.assertIn('"declared-source-scopes.json"', raw)
            self.assertIn('"runtime_selected_scope"', raw)
            self.assertIn('"hepta_complete_inventory"', raw)



class HeptaRootBoundaryControls(unittest.TestCase):
    """Finite physical root observations; no Hepta reader or product runs."""
    setUp = SourceScopeControls.setUp
    tearDown = SourceScopeControls.tearDown
    capture = SourceScopeControls.capture

    def hepta_root(self, name="hepta"):
        path = self.fixture.root.parent / name
        path.mkdir()
        (path / "README.txt").write_bytes(b"synthetic Hepta root, no product\n")
        return path

    def test_original_nested_f_and_d_layout_is_admitted(self):
        f = self.fixture.root / "hia-frozen-source"
        d = self.fixture.root / "hia-source"
        f.mkdir()
        d.mkdir()
        value = self.capture()
        f_bound = value.admit_hepta(f, "3" * 40)
        d_bound = value.admit_hepta(d, "4" * 40)
        self.assertEqual(f_bound["roots"]["hepta"][0]["path"], str(f))
        self.assertEqual(d_bound["roots"]["hepta"][0]["path"], str(d))
        self.assertTrue(f_bound["runtime_tracked_names_excluded"])
        self.assertEqual(value.verify(), value.binding)

    def test_separate_hepta_root_and_distinct_commit_are_admitted(self):
        source = self.hepta_root()
        value = self.capture()
        before = value.admit_hepta(source, "3" * 40)
        self.assertEqual(before, value.admit_hepta(source, "3" * 40))
        self.assertEqual(before["runtime_source"], value.identity)
        self.assertNotEqual(before["roots"]["runtime"]["identity"][:2],
                            before["roots"]["hepta"][0]["identity"][:2])

    def test_runtime_commit_cannot_be_mislabeled_as_hepta(self):
        source = self.hepta_root()
        value = self.capture()
        with mock.patch.object(scope, "metadata", side_effect=AssertionError("metadata must not run")):
            for expected in (HEAD, "0" * 40, "a" * 39, None, 3):
                with self.subTest(expected=expected), self.assertRaises(scope.ScopeError):
                    value.admit_hepta(source, expected)

    def test_runtime_root_or_its_ancestor_is_refused_before_metadata(self):
        value = self.capture()
        with mock.patch.object(scope, "metadata", side_effect=AssertionError("metadata must not run")):
            for source in (self.fixture.root, self.fixture.root.parent):
                with self.subTest(source=source), self.assertRaisesRegex(scope.ScopeError, "contain Runtime"):
                    value.admit_hepta(source, "3" * 40)

    def test_f_and_d_equal_or_nested_are_refused_without_file_reads(self):
        f = self.hepta_root("F")
        nested = f / "D"
        nested.mkdir()
        with mock.patch.object(os, "read", side_effect=AssertionError("file content must not be read")):
            for sources in ((f, f), (f, nested), (nested, f)):
                with self.subTest(sources=sources), self.assertRaisesRegex(scope.ScopeError, "overlap"):
                    scope.source_root_boundary(self.fixture.root, sources)

    def test_runtime_tracked_subtree_is_rejected_using_names_only(self):
        value = self.capture()
        with mock.patch.object(os, "read", side_effect=AssertionError("file content must not be read")), \
                mock.patch.object(builtins, "open", side_effect=AssertionError("file content must not be read")):
            with self.assertRaisesRegex(scope.ScopeError, "tracked Runtime"):
                value.admit_hepta(self.fixture.root / "tests", "3" * 40)

    def test_untracked_nested_checkout_does_not_promote_unselected_content(self):
        source = self.fixture.root / "hia-source"
        source.mkdir()
        value = self.capture()
        with mock.patch.object(os, "read", side_effect=AssertionError("file content must not be read")):
            self.assertEqual(value.admit_hepta(source, "3" * 40)["hepta_commit"], "3" * 40)

    def test_original_hepta_root_symlink_is_rejected(self):
        source = self.hepta_root()
        alias = self.fixture.root.parent / "alias"
        alias.symlink_to(source, target_is_directory=True)
        value = self.capture()
        with self.assertRaisesRegex(scope.ScopeError, "canonical"):
            value.admit_hepta(alias, "3" * 40)

    def test_original_hepta_ancestor_symlink_is_rejected(self):
        parent = self.fixture.root.parent / "real-parent"
        parent.mkdir()
        source = parent / "hepta"
        source.mkdir()
        alias = self.fixture.root.parent / "parent-alias"
        alias.symlink_to(parent, target_is_directory=True)
        value = self.capture()
        with self.assertRaisesRegex(scope.ScopeError, "canonical"):
            value.admit_hepta(alias / "hepta", "3" * 40)

    def test_metadata_window_cannot_redirect_hepta_to_runtime(self):
        source = self.hepta_root()
        value = self.capture()
        actual = self.fixture.metadata
        moved = source.with_name("retained-hepta")
        def redirect(root, expected):
            result = actual(root, expected)
            source.rename(moved)
            source.symlink_to(self.fixture.root, target_is_directory=True)
            return result
        with mock.patch.object(scope, "metadata", redirect):
            with self.assertRaises((scope.ScopeError, OSError)):
                value.admit_hepta(source, "3" * 40)

    def test_metadata_window_same_contents_directory_replacement_is_rejected(self):
        source = self.hepta_root()
        value = self.capture()
        actual = self.fixture.metadata
        moved = source.with_name("retained-hepta")
        def replace(root, expected):
            result = actual(root, expected)
            source.rename(moved)
            shutil.copytree(moved, source)
            return result
        with mock.patch.object(scope, "metadata", replace):
            with self.assertRaisesRegex(scope.ScopeError, "root identity changed"):
                value.admit_hepta(source, "3" * 40)

    def test_source_root_descriptors_close_on_success_and_refusal(self):
        source = self.hepta_root()
        before = set(os.listdir("/proc/self/fd"))
        value = self.capture()
        value.admit_hepta(source, "3" * 40)
        alias = self.fixture.root.parent / "alias"
        alias.symlink_to(source, target_is_directory=True)
        with self.assertRaises(scope.ScopeError):
            value.admit_hepta(alias, "3" * 40)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def entry_nodes(self, name):
        raw = (HERE / name).read_text()
        main = next(node for node in ast.parse(raw).body
                    if isinstance(node, ast.FunctionDef) and node.name == "main")
        initial = [node for node in ast.walk(main) if isinstance(node, ast.Assign)
                   and isinstance(node.value, ast.Call)
                   and ast.unparse(node.value.func) == "runtime_scope.admit_hepta"]
        terminal = [node for node in ast.walk(main) if isinstance(node, ast.Expr)
                    and isinstance(node.value, ast.Call) and ast.unparse(node.value.func) == "require"
                    and any(isinstance(child, ast.Call)
                            and ast.unparse(child.func) == "runtime_scope.admit_hepta"
                            for child in ast.walk(node))]
        self.assertEqual((len(initial), len(terminal)), (1, 1), name)
        legacy = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                  and ast.unparse(node.func) in {"common.source_identity", "common.prepare_source_imports",
                                                "checkout_inventory", "rust.checkout_inventory"}
                  and node.lineno > initial[0].lineno]
        self.assertTrue(legacy, name)
        self.assertLess(initial[0].lineno, min(node.lineno for node in legacy))
        return initial[0], terminal[0]

    def test_five_exact_startup_guard_statements_refuse_runtime_alias(self):
        value = self.capture()
        for name in ("hia_current_native_campaign.py", "hia_current_native_acceptance.py",
                     "hia_current_native_lifecycle.py", "hia_current_rust_native_campaign.py",
                     "hia_current_rust_native_acceptance.py"):
            initial, _ = self.entry_nodes(name)
            namespace = {"runtime_scope": value, "source": self.fixture.root, "report": {},
                         "args": types.SimpleNamespace(expected_hepta_source="3" * 40)}
            with self.subTest(name=name), self.assertRaises(scope.ScopeError):
                exec(compile(ast.Module(body=[initial], type_ignores=[]), name, "exec"), namespace)

    def test_five_exact_terminal_guard_statements_reject_same_bytes_new_root(self):
        source = self.hepta_root()
        value = self.capture()
        first = value.admit_hepta(source, "3" * 40)
        moved = source.with_name("retained-hepta")
        source.rename(moved)
        shutil.copytree(moved, source)
        self.assertEqual((source / "README.txt").read_bytes(), (moved / "README.txt").read_bytes())
        for name in ("hia_current_native_campaign.py", "hia_current_native_acceptance.py",
                     "hia_current_native_lifecycle.py", "hia_current_rust_native_campaign.py",
                     "hia_current_rust_native_acceptance.py"):
            _, terminal = self.entry_nodes(name)
            namespace = {"runtime_scope": value, "source": source, "require": scope.require,
                         "report": {"hepta_source_root_boundary": first},
                         "args": types.SimpleNamespace(expected_hepta_source="3" * 40)}
            with self.subTest(name=name), self.assertRaisesRegex(scope.ScopeError, "boundary changed"):
                exec(compile(ast.Module(body=[terminal], type_ignores=[]), name, "exec"), namespace)

    def test_two_original_resolve_entries_check_raw_source_paths(self):
        for name in ("hia_current_native_acceptance.py", "hia_current_rust_native_acceptance.py"):
            tree = ast.parse((HERE / name).read_bytes())
            main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
            assignments = [node for node in main.body if isinstance(node, ast.Assign)
                           and isinstance(node.targets[0], ast.Tuple)
                           and [item.id for item in node.targets[0].elts if isinstance(item, ast.Name)]
                               == ["runtime", "source"]]
            self.assertEqual(len(assignments), 1, name)
            following = main.body[main.body.index(assignments[0]) + 1]
            self.assertIn("path.absolute()", ast.unparse(assignments[0]))
            self.assertIn("path.resolve(strict=True) == path", ast.unparse(following))
            self.assertIn("original source paths must be canonical", ast.unparse(following))


if __name__ == "__main__":
    unittest.main(verbosity=2)
