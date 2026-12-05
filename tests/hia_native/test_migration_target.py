"""A newer production tree must not disappear behind historical native parity."""
import copy
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_hia_native_target import actual_sources, inspect_target, source_tree


class MigrationTargetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hia-migration-target-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "historical"
        self.target = Path(self.tmp.name) / "target"
        old = '#[tool(description = "view")]\nasync fn view() {}\n'
        new = old + '#[tool(description = "new")]\nasync fn weight_bellman_plan() {}\n'
        for base, body in ((self.root, old), (self.target, new)):
            (base / "src/mcp").mkdir(parents=True)
            (base / "src/mcp/server.rs").write_text(body)
            (base / "Cargo.toml").write_text('[package]\nname = "fixture"\n')
            (base / "Cargo.lock").write_text("version = 4\n")
        (self.target / "src/mcp/weight_bellman.rs").write_text("pub fn solve() {}\n")
        files = actual_sources(self.target)
        self.snapshot = {
            "schema": "hepta.runtime.hia-migration-target.v1",
            "repository": "TrillionniumFoundation/hepta-runtime",
            "target_commit": "1" * 40, "target_tree": "2" * 40,
            "target_src_tree": source_tree(files),
            "historical_comparison_base": "3" * 40,
            "tools": ["view", "weight_bellman_plan"],
            "source_files": list(files.values()),
        }
        self.inventory = {
            "runtime_base_commit": "3" * 40,
            "legacy_tool_handlers": [{"name": "view", "family": "filesystem_and_control",
                                       "status": "not_ported", "native_owner": None}],
        }
        (self.root / "native").mkdir()
        self.write_snapshot()

    def write_snapshot(self, raw=None):
        if raw is None:
            raw = (json.dumps(self.snapshot, indent=2) + "\n").encode()
        (self.root / "native/migration_target.json").write_bytes(raw)
        self.inventory["migration_target"] = {
            "path": "native/migration_target.json", "sha256": hashlib.sha256(raw).hexdigest()}
        (self.root / "native/migration.json").write_text(json.dumps(self.inventory))

    def check(self):
        return inspect_target(self.root, target_root=self.target)

    def independent_history(self):
        self.history = Path(self.tmp.name) / "independent-historical"
        self.history.mkdir()
        shutil.copytree(self.root / "src", self.history / "src")
        for name in ("Cargo.lock", "Cargo.toml"):
            shutil.copyfile(self.root / name, self.history / name)
        self.history_git("init", "-q", "--template=")
        self.history_git("add", "--", ".")
        self.history_git("commit", "-qm", "Exact original comparison fixture")
        commit = self.history_git("rev-parse", "HEAD").decode().strip()
        tree = self.history_git("rev-parse", "HEAD^{tree}").decode().strip()
        self.inventory["runtime_base_commit"] = commit
        self.inventory["runtime_base_tree"] = tree
        self.snapshot["historical_comparison_base"] = commit
        self.write_snapshot()
        shutil.rmtree(self.root / "src")
        shutil.copytree(self.target / "src", self.root / "src")

    def history_git(self, *arguments):
        process = subprocess.run(
            ["git", "-C", str(self.history), "-c", "user.name=HIA source fixture",
             "-c", "user.email=hia-source-fixture@invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
             *arguments], capture_output=True, check=True)
        return process.stdout

    def check_independent_history(self):
        return inspect_target(self.root, target_root=self.target,
                              historical_root=self.history)

    def test_current_candidate_can_advance_without_changing_historical_authority(self):
        self.independent_history()
        value = self.check_independent_history()
        self.assertTrue(value["historical_checkout_verified"])
        self.assertTrue(value["target_checkout_verified"])
        self.assertEqual((value["historical_handler_count"], value["target_handler_count"]), (1, 2))
        self.assertEqual(value["target_handlers_missing_from_historical_inventory"], ["weight_bellman_plan"])
        self.assertEqual(value["source_drift"]["changed"], ["src/mcp/server.rs"])
        self.assertEqual(value["candidate_source_drift"],
                         {"target_only": [], "candidate_only": [], "changed": []})
        self.assertEqual(value["candidate_source_file_count"], value["target_source_file_count"])
        self.assertEqual(value["native_production_handler_count"], 0)
        for key in ("target_behavior_qualified", "production_activated",
                    "whole_runtime_replaced", "old_stack_removal_qualified"):
            self.assertIs(value[key], False)

    def test_current_candidate_without_independent_history_still_fails_old_authority(self):
        self.independent_history()
        with self.assertRaisesRegex(ValueError, "historical handler inventory"):
            self.check()

    def test_historical_commit_identity_is_required_even_for_identical_tree(self):
        self.independent_history()
        self.history_git("commit", "--allow-empty", "-qm", "Same tree is a different commit")
        with self.assertRaisesRegex(ValueError, "historical checkout commit"):
            self.check_independent_history()

    def test_historical_tree_identity_cannot_be_resealed_independently(self):
        self.independent_history()
        self.inventory["runtime_base_tree"] = "0" * 40
        self.write_snapshot()
        with self.assertRaisesRegex(ValueError, "historical checkout tree"):
            self.check_independent_history()

    def test_pinned_historical_head_does_not_authorize_changed_source_or_dependencies(self):
        self.independent_history()
        for name in ("src/mcp/server.rs", "Cargo.toml", "Cargo.lock"):
            with self.subTest(path=name):
                path = self.history / name
                before = path.read_bytes()
                path.write_bytes(before + b"\n")
                with self.assertRaisesRegex(ValueError, "historical source checkout differs"):
                    self.check_independent_history()
                path.write_bytes(before)

    def test_pinned_historical_head_does_not_authorize_extra_missing_or_mode_changed_sources(self):
        self.independent_history()
        extra = self.history / "src/extra.rs"
        extra.write_text("pub fn unregistered() {}\n")
        with self.assertRaisesRegex(ValueError, "extra.rs"):
            self.check_independent_history()
        extra.unlink()
        path = self.history / "src/mcp/server.rs"
        before = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "server.rs"):
            self.check_independent_history()
        path.write_bytes(before)
        path.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "historical source checkout differs"):
            self.check_independent_history()

    def test_historical_replacement_objects_do_not_rebind_the_original_source(self):
        self.independent_history()
        original = self.inventory["runtime_base_commit"]
        path = self.history / "src/mcp/server.rs"
        before = path.read_bytes()
        path.write_text("// a different source tree\n")
        self.history_git("add", "--", "src/mcp/server.rs")
        self.history_git("commit", "-qm", "Replacement fixture")
        replacement = self.history_git("rev-parse", "HEAD").decode().strip()
        self.history_git("checkout", "--detach", "-q", original)
        self.history_git("replace", original, replacement)
        self.assertEqual(path.read_bytes(), before)
        self.assertTrue(self.check_independent_history()["historical_checkout_verified"])

    def test_new_tool_and_changed_source_are_visible_without_advancing_qualification(self):
        value = self.check()
        self.assertTrue(value["target_checkout_verified"])
        self.assertEqual((value["historical_handler_count"], value["target_handler_count"]), (1, 2))
        self.assertEqual(value["target_handlers_missing_from_historical_inventory"], ["weight_bellman_plan"])
        self.assertEqual(value["source_drift"]["target_only"], ["src/mcp/weight_bellman.rs"])
        self.assertEqual(value["source_drift"]["changed"], ["src/mcp/server.rs"])
        self.assertEqual(value["native_production_handler_count"], 0)
        for key in ("target_behavior_qualified", "production_activated",
                    "whole_runtime_replaced", "old_stack_removal_qualified"):
            self.assertIs(value[key], False)

    def test_snapshot_alone_does_not_claim_live_target_readback(self):
        self.assertFalse(inspect_target(self.root)["target_checkout_verified"])

    def test_resealed_omitted_tool_is_rejected_against_actual_target_server(self):
        self.snapshot["tools"].pop()
        self.write_snapshot()
        with self.assertRaisesRegex(ValueError, "target handler list"):
            self.check()

    def test_resealed_omitted_source_cannot_reconstruct_the_target_git_tree(self):
        self.snapshot["source_files"] = [row for row in self.snapshot["source_files"]
                                          if row["path"] != "src/mcp/weight_bellman.rs"]
        self.write_snapshot()
        with self.assertRaisesRegex(ValueError, "reconstruct"):
            self.check()

    def test_complete_source_closure_rejects_an_added_unregistered_owner(self):
        (self.target / "src/extra.rs").write_text("pub fn hidden() {}\n")
        with self.assertRaisesRegex(ValueError, "extra.rs"):
            self.check()

    def test_complete_source_closure_rejects_nonregular_entries(self):
        os.mkfifo(self.target / "src/unregistered-owner")
        with self.assertRaisesRegex(ValueError, "nonregular production source entry"):
            self.check()

    def test_current_target_changes_do_not_inherit_old_parity(self):
        path = self.target / "src/mcp/weight_bellman.rs"
        path.write_text("pub fn solve() { panic!(); }\n")
        with self.assertRaisesRegex(ValueError, "weight_bellman.rs"):
            self.check()

    def test_dependency_declarations_are_part_of_target_identity(self):
        (self.target / "Cargo.lock").write_text("version = 3\n")
        with self.assertRaisesRegex(ValueError, "Cargo.lock"):
            self.check()

    def test_executable_mode_drift_is_rejected(self):
        (self.target / "src/mcp/server.rs").chmod(0o755)
        with self.assertRaisesRegex(ValueError, "server.rs"):
            self.check()

    def test_identical_symlink_bytes_do_not_count_as_source_custody(self):
        path = self.target / "src/mcp/server.rs"
        path.rename(self.target / "server-retained.rs")
        path.symlink_to(self.target / "server-retained.rs")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.check()

    def test_snapshot_digest_is_checked_before_reading_claims(self):
        path = self.root / "native/migration_target.json"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "inventory binding"):
            self.check()

    def test_duplicate_json_fields_are_rejected_even_with_updated_digest(self):
        raw = json.dumps(self.snapshot).encode()
        self.write_snapshot(b'{"tools":[], ' + raw[1:])
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            self.check()

    def test_flags_cannot_substitute_for_actual_migrated_call_sites(self):
        self.inventory["legacy_tool_handlers"][0]["status"] = "ported"
        self.write_snapshot()
        with self.assertRaisesRegex(ValueError, "unqualified"):
            self.check()

    def test_invalid_paths_duplicates_and_non_integer_sizes_are_rejected(self):
        original = copy.deepcopy(self.snapshot)
        for replacement in ("../escape", "/src/escape", "src/../escape", "src/./escape", "src//escape"):
            with self.subTest(path=replacement):
                self.snapshot = copy.deepcopy(original)
                self.snapshot["source_files"][0]["path"] = replacement
                self.write_snapshot()
                with self.assertRaises(ValueError):
                    self.check()
        self.snapshot = copy.deepcopy(original)
        self.snapshot["source_files"].append(self.snapshot["source_files"][0])
        self.write_snapshot()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()
        self.snapshot = copy.deepcopy(original)
        self.snapshot["source_files"][0]["bytes"] = True
        self.write_snapshot()
        with self.assertRaisesRegex(ValueError, "source identity"):
            self.check()

    def test_require_complete_returns_two_even_with_verified_current_source(self):
        run = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/check_hia_native_target.py"),
                              "--root", str(self.root), "--target-root", str(self.target),
                              "--require-complete"], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 2, run.stderr)
        value = json.loads(run.stdout)
        self.assertEqual(value["completion_check"], "INCOMPLETE")
        self.assertTrue(value["target_checkout_verified"])


    def target_git(self, *arguments):
        return subprocess.run(
            ["git", "-C", str(self.target), "-c", "user.name=HIA current source fixture",
             "-c", "user.email=hia-current-source-fixture@invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *arguments],
            capture_output=True, check=True).stdout

    def write_current_epoch(self):
        raw = (json.dumps(self.current_snapshot, indent=2) + "\n").encode()
        (self.root / "native/migration_current_target.json").write_bytes(raw)
        self.current_epoch["current_target"] = {
            "path": "native/migration_current_target.json",
            "sha256": hashlib.sha256(raw).hexdigest()}
        (self.root / "native/migration_current_epoch.json").write_text(
            json.dumps(self.current_epoch, indent=2) + "\n")

    def current_production_fixture(self):
        self.independent_history()
        self.frozen_bytes = {
            name: (self.root / name).read_bytes()
            for name in ("native/migration.json", "native/migration_target.json")}
        (self.target / "src/mcp/current_owner.rs").write_text("pub fn current_owner() {}\n")
        server = self.target / "src/mcp/server.rs"
        server.write_text(server.read_text()
                          + '#[tool(description = "current")]\nasync fn weight_current_epoch() {}\n')
        self.target_git("init", "-q", "--template=")
        self.target_git("add", "--", ".")
        self.target_git("commit", "-qm", "Independent current production source")
        files = actual_sources(self.target)
        self.current_snapshot = copy.deepcopy(self.snapshot)
        self.current_snapshot.update(
            target_commit=self.target_git("rev-parse", "HEAD").decode().strip(),
            target_tree=self.target_git("rev-parse", "HEAD^{tree}").decode().strip(),
            target_src_tree=source_tree(files), source_files=list(files.values()),
            tools=["view", "weight_bellman_plan", "weight_current_epoch"])
        self.current_epoch = {
            "schema": "hepta.runtime.hia-current-production-source-epoch.v1",
            "epoch": 1, "target_ref": "refs/heads/main",
            "current_target": {},
            "frozen_target": copy.deepcopy(self.inventory["migration_target"]),
            "behavior_evidence_transfer": False}
        self.write_current_epoch()

    def check_current_production(self):
        return inspect_target(self.root, target_root=self.target,
                              historical_root=self.history, current_production=True)

    def test_explicit_current_epoch_retains_frozen_authority_and_does_not_transfer_behavior(self):
        self.current_production_fixture()
        value = self.check_current_production()
        self.assertTrue(value["current_production_git_identity_verified"])
        self.assertTrue(value["historical_checkout_verified"])
        self.assertEqual(value["target_commit"], self.current_snapshot["target_commit"])
        self.assertEqual(value["current_production_source_epoch"], 1)
        self.assertEqual(value["frozen_behavior_target"]["target_commit"], self.snapshot["target_commit"])
        self.assertEqual(value["frozen_behavior_target"]["sha256"],
                         self.inventory["migration_target"]["sha256"])
        self.assertEqual(value["target_handler_count"], 3)
        self.assertEqual(value["native_production_handler_count"], 0)
        for name, raw in self.frozen_bytes.items():
            self.assertEqual((self.root / name).read_bytes(), raw)
        for key in ("behavior_evidence_transferred", "target_behavior_qualified",
                    "production_activated", "whole_runtime_replaced", "old_stack_removal_qualified"):
            self.assertIs(value[key], False)

    def test_original_target_branch_remains_bound_to_its_frozen_source(self):
        self.current_production_fixture()
        with self.assertRaisesRegex(ValueError, "migration target checkout differs"):
            self.check_independent_history()

    def test_current_epoch_requires_actual_separate_current_and_historical_checkouts(self):
        self.current_production_fixture()
        with self.assertRaisesRegex(ValueError, "requires independent"):
            inspect_target(self.root, current_production=True)
        with self.assertRaisesRegex(ValueError, "requires independent"):
            inspect_target(self.root, target_root=self.target, current_production=True)
        with self.assertRaisesRegex(ValueError, "must be an independent"):
            inspect_target(self.root, target_root=self.root, historical_root=self.history,
                           current_production=True)

    def test_missing_current_epoch_does_not_fall_back_to_frozen_target(self):
        self.current_production_fixture()
        (self.root / "native/migration_current_epoch.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.check_current_production()

    def test_current_snapshot_and_frozen_binding_both_remain_authenticated(self):
        self.current_production_fixture()
        path = self.root / "native/migration_current_target.json"
        before = path.read_bytes()
        path.write_bytes(before + b" ")
        with self.assertRaisesRegex(ValueError, "inventory binding"):
            self.check_current_production()
        path.write_bytes(before)
        self.current_epoch["frozen_target"]["sha256"] = "0" * 64
        self.write_current_epoch()
        with self.assertRaisesRegex(ValueError, "retain the frozen"):
            self.check_current_production()

    def test_current_source_epoch_cannot_claim_behavior_transfer_or_another_ref(self):
        self.current_production_fixture()
        before = copy.deepcopy(self.current_epoch)
        for key, value in (("behavior_evidence_transfer", True), ("epoch", True),
                           ("epoch", 0), ("target_ref", "refs/heads/candidate")):
            with self.subTest(key=key, value=value):
                self.current_epoch = copy.deepcopy(before)
                self.current_epoch[key] = value
                self.write_current_epoch()
                with self.assertRaisesRegex(ValueError, "invalid current production source epoch"):
                    self.check_current_production()

    def test_current_commit_identity_is_required_for_an_identical_tree(self):
        self.current_production_fixture()
        self.target_git("commit", "--allow-empty", "-qm", "Different commit with unchanged source")
        with self.assertRaisesRegex(ValueError, "current production checkout commit"):
            self.check_current_production()

    def test_resealed_current_tree_and_omitted_source_do_not_override_real_git_identity(self):
        self.current_production_fixture()
        before = copy.deepcopy(self.current_snapshot)
        self.current_snapshot["target_tree"] = "0" * 40
        self.write_current_epoch()
        with self.assertRaisesRegex(ValueError, "current production checkout tree"):
            self.check_current_production()
        self.current_snapshot = copy.deepcopy(before)
        self.current_snapshot["source_files"] = [
            row for row in self.current_snapshot["source_files"]
            if row["path"] != "src/mcp/current_owner.rs"]
        self.current_snapshot["target_src_tree"] = source_tree(
            {row["path"]: row for row in self.current_snapshot["source_files"]})
        self.write_current_epoch()
        with self.assertRaisesRegex(ValueError, "migration target checkout differs"):
            self.check_current_production()
        # Removing the omitted working file too cannot forge the real Git tree.
        (self.target / "src/mcp/current_owner.rs").unlink()
        with self.assertRaisesRegex(ValueError, "current production checkout src tree"):
            self.check_current_production()

    def test_current_replacement_objects_do_not_rebind_the_independent_checkout(self):
        self.current_production_fixture()
        original = self.current_snapshot["target_commit"]
        path = self.target / "src/mcp/current_owner.rs"
        path.write_text("pub fn forged_owner() {}\n")
        self.target_git("add", "--", "src/mcp/current_owner.rs")
        self.target_git("commit", "-qm", "Replacement source object")
        replacement = self.target_git("rev-parse", "HEAD").decode().strip()
        self.target_git("checkout", "--detach", "-q", original)
        self.target_git("replace", original, replacement)
        self.assertTrue(self.check_current_production()["current_production_git_identity_verified"])

    def test_current_epoch_keeps_full_working_source_and_dependency_checks(self):
        self.current_production_fixture()
        for name in ("src/mcp/current_owner.rs", "Cargo.toml", "Cargo.lock"):
            with self.subTest(path=name):
                path = self.target / name
                before = path.read_bytes()
                path.write_bytes(before + b"\n")
                with self.assertRaisesRegex(ValueError, "migration target checkout differs"):
                    self.check_current_production()
                path.write_bytes(before)
        (self.target / "src/unregistered.rs").write_text("pub fn hidden() {}\n")
        with self.assertRaisesRegex(ValueError, "unregistered.rs"):
            self.check_current_production()

    def test_current_epoch_keeps_old_unqualified_handler_rejection(self):
        self.current_production_fixture()
        self.inventory["legacy_tool_handlers"][0]["status"] = "ported"
        self.write_snapshot()
        with self.assertRaisesRegex(ValueError, "unqualified historical handler"):
            self.check_current_production()

    def test_current_epoch_require_complete_still_returns_two(self):
        self.current_production_fixture()
        run = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/check_hia_native_target.py"),
             "--root", str(self.root), "--target-root", str(self.target),
             "--historical-root", str(self.history), "--current-production", "--require-complete"],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 2, run.stderr)
        value = json.loads(run.stdout)
        self.assertEqual(value["completion_check"], "INCOMPLETE")
        self.assertTrue(value["current_production_git_identity_verified"])
        self.assertIs(value["target_behavior_qualified"], False)


if __name__ == "__main__":
    unittest.main()
