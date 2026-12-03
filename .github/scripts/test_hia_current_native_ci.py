"""Refuse mixed tuples, changed original gates and incomplete actual-file custody.

These are source/FD/observer controls. The actual Runtime configuration matrix
and installed native consumers run separately against the selected built image.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ci = load("current_native_ci_controls", ROOT / ".github/scripts/hia_current_native_ci.py")
config = load("current_native_config_controls", ROOT / "tests/check_hia_operator_acceptance_config.py")
summary = load("current_native_summary_controls", ROOT / ".github/scripts/hia_current_native_summary.py")


def selected():
    return ci.resolve_tuple(ci.strict_json((ROOT / ci.TUPLE_PATH).read_bytes()), "1" * 40)


class TupleControls(unittest.TestCase):
    def test_real_thirteen_input_tuple_and_explicit_current_profile(self):
        value = selected()
        self.assertTrue(ci.validate_tuple(value))
        self.assertEqual(value["worker_install_result_profile"], "native-mode8-v1")
        self.assertEqual({row["path"] for row in value["delivery"]}, set(ci.DELIVERY))

    def test_event_head_is_resolved_once_without_foreign_runtime_override(self):
        authored = ci.strict_json((ROOT / ci.TUPLE_PATH).read_bytes())
        self.assertEqual(authored["runtime_source"], "event-head")
        for other in ("main", "2" * 40, None, True):
            bad = copy.deepcopy(authored)
            bad["runtime_source"] = other
            with self.subTest(other=other), self.assertRaises(ValueError):
                ci.resolve_tuple(bad, "1" * 40)

    def test_missing_current_d_is_hold_and_never_a_historical_fallback(self):
        value = selected()
        value.update(state="HOLD_MISSING_DERIVED_DISTRIBUTION", hepta_distribution=None,
                     hepta_distribution_tree=None, delivery=[])
        self.assertFalse(ci.validate_tuple(value, allow_hold=True))
        with self.assertRaises(ValueError):
            ci.validate_tuple(value)
        value["hepta_distribution"] = "3" * 40
        with self.assertRaises(ValueError):
            ci.validate_tuple(value, allow_hold=True)

    def test_delivery_omission_duplicate_extra_and_foreign_mode_refused(self):
        mutations = [lambda v: v["delivery"].pop(),
                     lambda v: v["delivery"].__setitem__(1, v["delivery"][0]),
                     lambda v: v["delivery"][0].__setitem__("path", "native/foreign"),
                     lambda v: v["delivery"][0].__setitem__("git_mode", "100644"),
                     lambda v: v["delivery"][0].__setitem__("bytes", True),
                     lambda v: v["delivery"][0].__setitem__("bytes", float(v["delivery"][0]["bytes"]))]
        for mutation in mutations:
            value = selected()
            mutation(value)
            with self.subTest(value=value["delivery"][0]), self.assertRaises(ValueError):
                ci.validate_tuple(value)

    def test_unbound_commit_tree_catalog_and_scope_refused(self):
        mutations = [lambda v: v.__setitem__("hepta_source", "main"),
                     lambda v: v.__setitem__("hepta_distribution", v["hepta_source"]),
                     lambda v: v.__setitem__("hepta_source_tree", "0" * 40),
                     lambda v: v.__setitem__("hepta_distribution_tree", None),
                     lambda v: v["runtime_catalog"].__setitem__("sha256", "2" * 64),
                     lambda v: v.__setitem__("worker_install_result_profile", "legacy-wrapper-v1"),
                     lambda v: v.__setitem__("catalog_relation", "historical-fallback"),
                     lambda v: v.__setitem__("whole_cold_qualified", True)]
        for mutation in mutations:
            value = selected()
            mutation(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                ci.validate_tuple(value)

    def test_dispatch_all_three_exact_commits_and_no_automatic_override(self):
        value = selected()
        supplied = {key: value[key] for key in ("runtime_source", "hepta_source", "hepta_distribution")}
        ci.validate_requested(value, "workflow_dispatch", supplied)
        ci.validate_requested(value, "push", {key: "" for key in supplied})
        for key in supplied:
            bad = dict(supplied)
            bad[key] = "9" * 40
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.validate_requested(value, "workflow_dispatch", bad)
        with self.assertRaises(ValueError):
            ci.validate_requested(value, "push", supplied)

    def test_duplicate_and_nonfinite_json_are_not_normalized(self):
        for raw in (b'{"state":1,"state":2}', b'{"n":NaN}', b'{"n":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                ci.strict_json(raw)

    def test_distribution_may_refresh_two_manifests_without_rewriting_original_roots(self):
        source, distribution = "1" * 40, "2" * 40
        changes = b"M\0native/bootstrap/linux-x86_64/manifest.json\0M\0native/frontend/linux-x86_64/manifest.json\0"
        with mock.patch.object(ci, "git", side_effect=[(source + "\n").encode(), changes]):
            self.assertEqual(len(ci.validate_distribution_delta(Path("/private"), source, distribution)), 2)
        for parents, delta in ((source + " " + distribution, changes),
                               (distribution, changes),
                               (source, changes + b"M\0tools/source.py\0"),
                               (source, changes.replace(b"M\0", b"D\0", 1)),
                               (source, changes.split(b"M\0native/frontend")[0])):
            with self.subTest(parents=parents, delta=delta), mock.patch.object(ci, "git", side_effect=[(parents + "\n").encode(), delta]), self.assertRaises(ValueError):
                ci.validate_distribution_delta(Path("/private"), source, distribution)

    def test_attempt_specific_inventory_admits_only_its_own_head_and_jobs(self):
        row = {"id": 17, "run_id": 29, "head_sha": "a" * 40}
        summary.validate_job(row, set(), "29", "1", "a" * 40)
        summary.validate_job({**row, "run_attempt": 1}, set(), "29", "1", "a" * 40)
        for change in ({"run_id": 30}, {"head_sha": "b" * 40}, {"run_attempt": 2}, {"id": True}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                summary.validate_job({**row, **change}, set(), "29", "1", "a" * 40)
        with self.assertRaises(ValueError):
            summary.validate_job(row, {17}, "29", "1", "a" * 40)


class OriginalWorkflowControls(unittest.TestCase):
    def test_all_original_jobs_budgets_assertions_and_nested_workflow_are_unchanged(self):
        result = ci.validate_original_wrapper(ROOT, ROOT)
        self.assertEqual((result["prepare_seconds"], result["collect_seconds"]), (900, 900))
        self.assertEqual((result["original_native_partitions"], result["original_rust_groups"]), (11, 8))

    def test_original_timeout_changed_in_wrapper_is_refused(self):
        actual = ci.read_file
        def changed(path, *args, **kwargs):
            pin, raw = actual(path, *args, **kwargs)
            if Path(path).name == "hia-current-native-original-runtime.yml":
                raw = raw.replace(b"timeout-minutes: 15", b"timeout-minutes: 20", 1)
            return pin, raw
        with mock.patch.object(ci, "read_file", side_effect=changed), self.assertRaises(ValueError):
            ci.validate_original_wrapper(ROOT, ROOT)

    def test_original_assertion_or_nested_source_change_is_refused(self):
        actual = ci.read_file
        for target in ("wrapper", "nested"):
            def changed(path, *args, **kwargs):
                pin, raw = actual(path, *args, **kwargs)
                if target == "wrapper" and Path(path).name == "hia-current-native-original-runtime.yml":
                    raw = raw.replace(b"--prepared-sha256", b"--wrong-sha256", 1)
                if target == "nested" and Path(path).name == "hia-runtime-original-shard.yml":
                    pin = {**pin, "git_blob": "8" * 40}
                return pin, raw
            with self.subTest(target=target), mock.patch.object(ci, "read_file", side_effect=changed), self.assertRaises(ValueError):
                ci.validate_original_wrapper(ROOT, ROOT)

    def test_new_lane_keeps_historical_scope_and_same_host_consumers(self):
        raw = (ROOT / ".github/workflows/hia-current-native-integration.yml").read_text()
        self.assertIn("needs: [source_admission, original_runtime]", raw)
        self.assertIn("uses: ./.github/workflows/hia-current-native-original-runtime.yml", raw)
        self.assertNotIn("cancel-in-progress: true", raw)
        self.assertNotIn("continue-on-error", raw)
        self.assertIn("--admission", raw)
        self.assertIn("--parent-report-sha256", (ROOT / ".github/scripts/hia_current_native_run.py").read_text())
        self.assertIn("--retention-source", raw)
        self.assertIn("if: always()", raw)


class ActualFileControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()

    def tearDown(self):
        self.temporary.cleanup()

    def test_complete_fd_pin_and_atomic_report_physical_readback(self):
        value = {"status": "HOLD", "not_qualified": True}
        path = self.root / "report.json"
        saved = ci.save(path, value)
        actual, raw = ci.read_file(path)
        self.assertEqual(saved, actual)
        self.assertEqual(ci.strict_json(raw), value)
        self.assertEqual(actual["git_blob"], ci.blob(raw))

    def test_symlink_hardlink_and_complete_size_bound_are_refused(self):
        path = self.root / "source"
        path.write_bytes(b"full original bytes")
        alias = self.root / "alias"
        alias.symlink_to(path)
        with self.assertRaises(OSError):
            ci.read_file(alias)
        alias.unlink()
        os.link(path, alias)
        with self.assertRaises(ValueError):
            ci.read_file(path)
        alias.unlink()
        with self.assertRaises(ValueError):
            ci.read_file(path, 1)

    def test_parent_swap_during_held_fd_read_is_refused(self):
        original, alternate = self.root / "source", self.root / "alternate"
        original.mkdir()
        alternate.mkdir()
        (original / "input").write_bytes(b"real original")
        (alternate / "input").write_bytes(b"false alternate")
        actual_read, changed = os.read, False
        def swap(fd, size):
            nonlocal changed
            raw = actual_read(fd, size)
            if raw and not changed:
                changed = True
                original.rename(self.root / "held-original")
                alternate.rename(original)
            return raw
        with mock.patch.object(ci.os, "read", side_effect=swap), self.assertRaises(ValueError):
            ci.read_file(original / "input")

    def test_full_git_readback_catches_assume_unchanged_dirty_source(self):
        root = self.root / "actual-git"
        root.mkdir()
        environment = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                       "GIT_AUTHOR_NAME": "private-source-control", "GIT_AUTHOR_EMAIL": "control@invalid",
                       "GIT_COMMITTER_NAME": "private-source-control", "GIT_COMMITTER_EMAIL": "control@invalid"}
        def command(*args, data=None):
            return subprocess.run(["git", "-C", str(root), *args], input=data, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=environment, check=True, timeout=10).stdout
        command("init", "--quiet")
        raw = b"original complete source\n"
        obj = command("hash-object", "-w", "--stdin", data=raw).decode().strip()
        tree = command("mktree", data=("100644 blob " + obj + "\tinput\n").encode()).decode().strip()
        commit = command("commit-tree", tree, data=b"private complete-file control\n").decode().strip()
        command("update-ref", "refs/heads/fixture", commit)
        command("symbolic-ref", "HEAD", "refs/heads/fixture")
        command("read-tree", "--reset", "-u", commit)
        os.chmod(root / "input", 0o644)
        identity, files = ci.complete_source(root, commit)
        self.assertEqual((identity["files"], files["input"]["git_blob"]), (1, obj))
        command("update-index", "--assume-unchanged", "input")
        (root / "input").write_bytes(b"modified complete source\n")
        self.assertEqual(ci.source_identity(root, commit)["commit"], commit)
        with self.assertRaisesRegex(ValueError, "actual source bytes"):
            ci.complete_source(root, commit)


class OperatorSourceControls(unittest.TestCase):
    def test_both_actual_constructor_expressions_keep_read_write_authority(self):
        for name, variable in config.CONSTRUCTORS.items():
            raw = (ROOT / name).read_bytes()
            value, worker = config.extract_configuration(raw, variable, Path("/private/control"), Path("/private/source"), Path("/private/output"))
            host = value["hosts"][config.HOST]
            self.assertEqual(host["allowed_cwd_prefixes"], [])
            self.assertEqual(host["allowed_read_path_prefixes"], ["/private/control", "/private/source", "/usr/bin", "/bin"])
            self.assertEqual(host["allowed_write_path_prefixes"], ["/private/control"])
            self.assertIs(host["allow_execute"], True)
            self.assertIs(host["allow_write"], True)
            self.assertIs(host["allow_detached_fallback"], False)
            self.assertEqual(worker["timeout_seconds"], 120)

    def test_original_invalid_constructor_is_refused_before_actual_control_launch(self):
        for name, variable in config.CONSTRUCTORS.items():
            raw = (ROOT / name).read_bytes().replace(b'"allowed_cwd_prefixes": []', b'"allowed_cwd_prefixes": [str(private)]')
            with self.subTest(name=name), self.assertRaises(ValueError):
                config.extract_configuration(raw, variable, Path("/private/control"), Path("/private/source"), Path("/private/output"))

    def test_configuration_projection_does_not_execute_unexpected_author_code(self):
        raw = (ROOT / "tests/hia_current_native_acceptance.py").read_bytes()
        bad = raw.replace(b'"state_dir": str(private / "controller-state")', b'"state_dir": open("/not-authorized")')
        self.assertNotEqual(raw, bad)
        with self.assertRaises(ValueError):
            config.extract_configuration(bad, "base", Path("/private/control"), Path("/private/source"), Path("/private/output"))

    def test_send_receive_and_final_eof_share_one_absolute_deadline(self):
        source = (ROOT / "tests/check_hia_operator_acceptance_config.py").read_bytes()
        tree = ast.parse(source)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Exchange")
        function = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "remaining")
        namespace = {"time": type("Clock", (), {"monotonic_ns": staticmethod(lambda: 15_000_000_001)})}
        exec(compile(ast.Module(body=[function], type_ignores=[]), "<actual-deadline-control>", "exec"), namespace)
        with self.assertRaises(TimeoutError):
            namespace["remaining"](type("Owner", (), {"deadline": 15_000_000_000})())


if __name__ == "__main__":
    unittest.main()
