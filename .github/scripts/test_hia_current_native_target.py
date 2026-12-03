"""Current source coverage must retain both frozen authorities and real readback."""
from pathlib import Path
from contextlib import redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "hia_current_target_reader", ROOT / ".github/scripts/check_hia_current_native_target.py")
current = importlib.util.module_from_spec(spec)
spec.loader.exec_module(current)
legacy = current.legacy
PRODUCTION_PROFILE_PIN = dict(current.PROFILE_PIN)


class CurrentTargetControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-current-target-")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "candidate"
        self.target = base / "current"
        self.frozen = base / "frozen"
        self.history = base / "historical"
        old = '#[tool(description = "view")]\nasync fn view() {}\n'
        frozen = old + '#[tool(description = "weight")]\nasync fn weight_bellman_plan() {}\n'
        live = frozen + '#[tool(description = "hia")]\nasync fn hia_describe() {}\n'
        for path, body in ((self.history, old), (self.frozen, frozen),
                           (self.target, live), (self.root, live)):
            (path / "src/mcp").mkdir(parents=True)
            (path / "src/mcp/server.rs").write_text(body)
            (path / "src/helper.rs").write_text("pub fn helper() {}\n")
            (path / "Cargo.toml").write_text('[package]\nname = "fixture"\n')
            (path / "Cargo.lock").write_text("version = 4\n")
        for path in (self.history, self.frozen, self.target):
            self.git(path, "init", "-q", "--template=")
            self.git(path, "add", "--", ".")
            self.git(path, "commit", "-qm", "Exact " + path.name + " source fixture")
        identity = lambda root, suffix: self.git(root, "rev-parse", "HEAD" + suffix).decode().strip()
        frozen_files = legacy.actual_sources(self.frozen)
        self.snapshot = {
            "schema": "hepta.runtime.hia-migration-target.v1",
            "repository": "TrillionniumFoundation/hepta-runtime",
            "target_commit": identity(self.frozen, ""),
            "target_tree": identity(self.frozen, "^{tree}"),
            "target_src_tree": legacy.source_tree(frozen_files),
            "historical_comparison_base": identity(self.history, ""),
            "tools": ["view", "weight_bellman_plan"],
            "source_files": list(frozen_files.values()),
        }
        snapshot_raw = (json.dumps(self.snapshot, sort_keys=True) + "\n").encode()
        (self.root / "native").mkdir()
        (self.root / "native/migration_target.json").write_bytes(snapshot_raw)
        self.inventory = {
            "runtime_base_commit": identity(self.history, ""),
            "runtime_base_tree": identity(self.history, "^{tree}"),
            "migration_target": {"path": "native/migration_target.json",
                                 "sha256": hashlib.sha256(snapshot_raw).hexdigest()},
            "legacy_tool_handlers": [{"name": "view", "family": "filesystem_and_control",
                                      "status": "not_ported", "native_owner": None}],
        }
        self.write_inventory()
        for name in current.AUTHORITY_NAMES - {"native/migration_target.json"}:
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, destination)
        target_files = legacy.actual_sources(self.target)
        self.profile = {
            "schema": "hepta.runtime.current-migration-target-profile.v1",
            "repository": "TrillionniumFoundation/hepta-runtime",
            "target_ref": "main",
            "target_commit": identity(self.target, ""),
            "target_tree": identity(self.target, "^{tree}"),
            "target_src_tree": legacy.source_tree(target_files),
            "historical_comparison_base": self.inventory["runtime_base_commit"],
            "frozen_target": {
                "commit": self.snapshot["target_commit"], "tree": self.snapshot["target_tree"],
                "src_tree": self.snapshot["target_src_tree"]},
            "historical_authorities": {
                name: {"mode": "100644", **current.pin((self.root / name).read_bytes())}
                for name in current.AUTHORITY_NAMES},
            "tools": ["view", "weight_bellman_plan", "hia_describe"],
            "source_files": list(target_files.values()),
            "native_production_handler_count": 0,
            **{key: False for key in current.FLAGS},
        }
        (self.root / current.PROFILE).parent.mkdir(parents=True, exist_ok=True)
        original = current.PROFILE_PIN
        self.addCleanup(setattr, current, "PROFILE_PIN", original)
        self.reseal_profile()

    def git(self, root, *arguments):
        return subprocess.run(
            ["git", "--no-replace-objects", "-C", str(root),
             "-c", "user.name=HIA current target fixture",
             "-c", "user.email=hia-current-target-fixture@invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
             *arguments], capture_output=True, check=True).stdout

    def write_inventory(self):
        (self.root / "native/migration.json").write_text(json.dumps(self.inventory) + "\n")

    def reseal_profile(self, raw=None):
        if raw is None:
            raw = (json.dumps(self.profile, sort_keys=True) + "\n").encode()
        (self.root / current.PROFILE).write_bytes(raw)
        current.PROFILE_PIN = current.pin(raw)

    def check(self):
        return current.inspect_current(self.root, self.target, self.frozen, self.history)

    def test_current_and_frozen_checkouts_are_both_verified_without_relabelling_parity(self):
        (self.root / "src/helper.rs").write_text("pub fn candidate_can_advance() {}\n")
        value = self.check()
        for key in ("target_checkout_verified", "target_git_identity_verified",
                    "historical_checkout_verified", "frozen_target_checkout_verified",
                    "complete_terminal_readback"):
            self.assertIs(value[key], True)
        self.assertEqual(value["target_handler_count"], 3)
        self.assertEqual(value["frozen_target_coverage"]["target_handler_count"], 2)
        self.assertEqual(value["historical_handler_count"], 1)
        self.assertEqual(value["candidate_source_drift"]["changed"], ["src/helper.rs"])
        self.assertEqual(value["frozen_target_source_drift"]["changed"], ["src/mcp/server.rs"])
        self.assertEqual(value["target_handlers_missing_from_historical_inventory"],
                         ["hia_describe", "weight_bellman_plan"])
        self.assertEqual(value["native_production_handler_count"], 0)
        for row in (value, value["frozen_target_coverage"]):
            for key in current.FLAGS:
                self.assertIs(row[key], False)

    def test_workflow_relative_checkout_arguments_preserve_full_real_gate(self):
        output = io.StringIO()
        previous = Path.cwd()
        try:
            os.chdir(self.root)
            with redirect_stdout(output):
                code = current.main([
                    "--root", ".", "--target-root", "../current",
                    "--frozen-target-root", "../frozen",
                    "--historical-root", "../historical"])
        finally:
            os.chdir(previous)
        self.assertEqual(code, 0, output.getvalue())
        value = json.loads(output.getvalue())
        self.assertTrue(value["target_git_identity_verified"])
        self.assertTrue(value["complete_terminal_readback"])
        self.assertTrue(value["frozen_target_coverage"]["target_checkout_verified"])

    def test_lexical_parent_normalization_does_not_admit_a_redirected_root(self):
        alias = self.target.with_name("current-alias")
        alias.symlink_to(self.target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "ordinary independent checkout"):
            current.inspect_current(self.root, alias, self.frozen, self.history)

    def test_production_profile_retains_original_authorities_and_exact_current_drift(self):
        with mock.patch.object(current, "PROFILE_PIN", PRODUCTION_PROFILE_PIN):
            value, files, inventory = current.read_profile(ROOT)
        self.assertEqual(value["target_commit"], "0d6496483b0119bc8a55ee08779ac4e4d4ec0366")
        frozen, old = legacy.read_snapshot(ROOT, inventory)
        self.assertEqual(frozen["target_commit"], "d3d75c30719db966b004756f610007a7c723729e")
        self.assertEqual(len(files), 476)
        self.assertEqual(current.drift(files, old, "frozen_target"), {
            "target_only": [], "frozen_target_only": [],
            "changed": ["src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs",
                        "src/mcp/hia_scoped_proof_fixture.json"]})

    def test_current_commit_must_match_even_when_the_entire_tree_is_identical(self):
        self.git(self.target, "commit", "--allow-empty", "-qm", "Different current commit")
        with self.assertRaisesRegex(ValueError, "current target checkout.*commit"):
            self.check()

    def test_current_tree_cannot_be_resealed_independently_of_the_actual_commit(self):
        self.profile["target_tree"] = "0" * 40
        self.reseal_profile()
        with self.assertRaisesRegex(ValueError, "current target checkout.*tree"):
            self.check()

    def test_current_bytes_and_both_dependency_declarations_are_read(self):
        for name in ("src/helper.rs", "Cargo.toml", "Cargo.lock"):
            with self.subTest(path=name):
                path = self.target / name
                before = path.read_bytes()
                path.write_bytes(before + b"\n")
                with self.assertRaisesRegex(ValueError, "current target checkout.*differs"):
                    self.check()
                path.write_bytes(before)

    def test_current_source_closure_rejects_added_missing_and_mode_changed_files(self):
        extra = self.target / "src/extra.rs"
        extra.write_text("pub fn unregistered() {}\n")
        with self.assertRaisesRegex(ValueError, "current target checkout.*extra.rs"):
            self.check()
        extra.unlink()
        path = self.target / "src/helper.rs"
        before = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "current target checkout.*helper.rs"):
            self.check()
        path.write_bytes(before)
        path.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "current target checkout.*helper.rs"):
            self.check()

    def test_symlink_and_special_file_do_not_count_as_current_custody(self):
        path = self.target / "src/helper.rs"
        retained = self.target / "helper-retained.rs"
        path.rename(retained)
        path.symlink_to(retained)
        with self.assertRaisesRegex(ValueError, "current target checkout.*symlink"):
            self.check()
        path.unlink()
        retained.rename(path)
        os.mkfifo(self.target / "src/special")
        with self.assertRaisesRegex(ValueError, "current target checkout.*nonregular"):
            self.check()

    def test_profile_cannot_self_describe_a_new_target_or_change_its_own_bytes(self):
        path = self.root / current.PROFILE
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "profile differs from its fixed identity"):
            self.check()
        self.profile["target_commit"] = "9" * 40
        path.write_text(json.dumps(self.profile))
        with self.assertRaisesRegex(ValueError, "profile differs from its fixed identity"):
            self.check()

    def test_resealed_current_rows_still_require_the_actual_complete_git_tree(self):
        self.profile["source_files"][0]["bytes"] += 1
        self.reseal_profile()
        with self.assertRaisesRegex(ValueError, "complete pinned source"):
            self.check()
        self.profile["source_files"].pop()
        self.reseal_profile()
        with self.assertRaisesRegex(ValueError, "reconstruct"):
            self.check()

    def test_invalid_paths_duplicate_entries_and_non_integer_sizes_are_rejected(self):
        original = copy.deepcopy(self.profile)
        for name in ("../escape", "/src/escape", "src/../escape", "src/./escape", "src//escape"):
            with self.subTest(path=name):
                self.profile = copy.deepcopy(original)
                self.profile["source_files"][0]["path"] = name
                self.reseal_profile()
                with self.assertRaisesRegex(ValueError, "source path"):
                    self.check()
        self.profile = copy.deepcopy(original)
        self.profile["source_files"].append(self.profile["source_files"][0])
        self.reseal_profile()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()
        self.profile = copy.deepcopy(original)
        self.profile["source_files"][0]["bytes"] = True
        self.reseal_profile()
        with self.assertRaisesRegex(ValueError, "source identity"):
            self.check()

    def test_resealed_handler_list_must_still_match_the_current_server(self):
        self.profile["tools"].pop()
        self.reseal_profile()
        with self.assertRaisesRegex(ValueError, "handler list"):
            self.check()

    def test_original_snapshot_and_reader_and_controls_cannot_be_replaced(self):
        for name in sorted(current.AUTHORITY_NAMES):
            with self.subTest(path=name):
                path = self.root / name
                before = path.read_bytes()
                path.write_bytes(before + b"\n")
                if name == "native/migration_target.json":
                    self.inventory["migration_target"]["sha256"] = hashlib.sha256(
                        path.read_bytes()).hexdigest()
                    self.write_inventory()
                with self.assertRaisesRegex(ValueError, "original historical authority changed"):
                    self.check()
                path.write_bytes(before)

    def test_original_handler_admission_is_still_enforced(self):
        self.inventory["legacy_tool_handlers"][0]["status"] = "ported"
        self.write_inventory()
        with self.assertRaisesRegex(ValueError, "unqualified historical handler"):
            self.check()

    def test_historical_working_bytes_and_git_identity_are_required(self):
        path = self.history / "src/helper.rs"
        before = path.read_bytes()
        path.write_bytes(before + b"\n")
        with self.assertRaisesRegex(ValueError, "historical checkout.*differs"):
            self.check()
        path.write_bytes(before)
        self.git(self.history, "commit", "--allow-empty", "-qm", "Different historical commit")
        with self.assertRaisesRegex(ValueError, "historical checkout.*commit"):
            self.check()

    def test_frozen_target_working_bytes_and_git_identity_are_required(self):
        path = self.frozen / "src/helper.rs"
        before = path.read_bytes()
        path.write_bytes(before + b"\n")
        with self.assertRaisesRegex(ValueError, "frozen target checkout.*differs"):
            self.check()
        path.write_bytes(before)
        self.git(self.frozen, "commit", "--allow-empty", "-qm", "Different frozen target commit")
        with self.assertRaisesRegex(ValueError, "frozen target checkout.*commit"):
            self.check()

    def test_all_three_checkouts_are_required_and_must_be_independent(self):
        with self.assertRaisesRegex(ValueError, "all required"):
            current.inspect_current(self.root, self.target, None, self.history)
        with self.assertRaisesRegex(ValueError, "must be independent"):
            current.inspect_current(self.root, self.target, self.target, self.history)
        with self.assertRaisesRegex(ValueError, "must be independent"):
            current.inspect_current(self.root, self.root / "src", self.frozen, self.history)

    def test_replacement_objects_cannot_rebind_current_git_identity(self):
        original = self.profile["target_commit"]
        path = self.target / "src/helper.rs"
        before = path.read_bytes()
        path.write_text("pub fn different_tree() {}\n")
        self.git(self.target, "add", "--", "src/helper.rs")
        self.git(self.target, "commit", "-qm", "Replacement current tree")
        replacement = self.git(self.target, "rev-parse", "HEAD").decode().strip()
        self.git(self.target, "checkout", "--detach", "-q", original)
        self.git(self.target, "replace", original, replacement)
        self.assertEqual(path.read_bytes(), before)
        self.assertTrue(self.check()["target_git_identity_verified"])

    def test_complete_current_source_is_rechecked_at_terminal_readback(self):
        original = legacy.historical_sources
        changed = False
        def drift_after_first_current_read(root, inventory):
            nonlocal changed
            result = original(root, inventory)
            if root == self.target and not changed:
                changed = True
                path = self.target / "src/helper.rs"
                path.write_bytes(path.read_bytes() + b"\n")
            return result
        with mock.patch.object(legacy, "historical_sources", drift_after_first_current_read):
            with self.assertRaisesRegex(ValueError, "current target terminal"):
                self.check()

    def test_profile_is_rechecked_after_all_source_reads(self):
        original = legacy.historical_sources
        changed = False
        def drift_after_current_read(root, inventory):
            nonlocal changed
            result = original(root, inventory)
            if root == self.target and not changed:
                changed = True
                path = self.root / current.PROFILE
                path.write_bytes(path.read_bytes() + b"\n")
            return result
        with mock.patch.object(legacy, "historical_sources", drift_after_current_read):
            with self.assertRaisesRegex(ValueError, "authority changed at terminal"):
                self.check()

    def test_duplicate_profile_json_and_qualification_claims_remain_invalid_when_resealed(self):
        raw = (self.root / current.PROFILE).read_bytes()
        self.reseal_profile(b'{"tools":[], ' + raw[1:])
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            self.check()
        for key in current.FLAGS:
            with self.subTest(flag=key):
                self.profile[key] = True
                self.reseal_profile()
                with self.assertRaisesRegex(ValueError, "cannot qualify native behavior"):
                    self.check()
                self.profile[key] = False
        self.profile["native_production_handler_count"] = 1
        self.reseal_profile()
        with self.assertRaisesRegex(ValueError, "cannot qualify native behavior"):
            self.check()

    def test_require_complete_still_returns_two_for_verified_current_and_frozen_targets(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = current.main([
                "--root", str(self.root), "--target-root", str(self.target),
                "--frozen-target-root", str(self.frozen),
                "--historical-root", str(self.history), "--require-complete"])
        self.assertEqual(code, 2)
        value = json.loads(output.getvalue())
        self.assertEqual(value["completion_check"], "INCOMPLETE")
        self.assertTrue(value["target_checkout_verified"])
        self.assertTrue(value["frozen_target_coverage"]["target_checkout_verified"])


if __name__ == "__main__":
    unittest.main()
