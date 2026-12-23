"""Data-only controls for the create-only declared manager staging writer."""
from __future__ import annotations
import argparse
import copy
import errno
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from unittest import mock
sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import stage_declared_manager as stage
import test_declared_live_qualification as fixtures
from live_input_common import decode, digest, pin, wire
import declared_live_input_contract as contract
import declared_live_selection as selection

POLICY_FIXTURE = None


def row(path):
    return {"path": str(path), **pin(path.read_bytes())}


def save(path, value):
    raw = value if type(value) is bytes else wire(value)
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(raw)
    path.chmod(0o400)
    return row(path)


class ManagerStagingControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = POLICY_FIXTURE.read_bytes()
        if pin(raw) != {"bytes": 1226,
            "sha256": "f12cc6101e7f932e45f69f8c1783975a05c19a716d8c6292b7a6545b98cd17d5"}:
            raise ValueError("original inert policy fixture differs")
        cls.manifest = decode(raw)
        cls.material = {}
        for name in stage.POLICY_NAMES:
            ref = cls.manifest[name]
            path = Path(ref["path"])
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 2 << 20:
                raise ValueError("bounded ordinary inert policy data required")
            data = path.read_bytes()
            if digest(data) != ref["sha256"] or len(data) != before.st_size:
                raise ValueError("complete original inert policy data differs")
            cls.material[name] = data

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="declared-staging-data-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.n = 0

    def fixture(self):
        self.n += 1
        root = self.root / str(self.n)
        root.mkdir(mode=0o700)
        selected = root / "selection"
        selected.mkdir(mode=0o700)
        policy = root / "policy"
        policy.mkdir(mode=0o700)
        domain_path = root / "domain.json"
        f = fixtures.records(str(domain_path))
        config = copy.deepcopy(f["config"])
        old = config.pop("hia_worker_terminal")
        host = config["hosts"][f["profile"]["host"]]
        host["allowed_read_path_prefixes"].remove(old["manifest"].rsplit("/", 1)[0])
        inputs = {}
        for name in ("subject", "profile", "ledger", "entry"):
            inputs[name] = save(selected / (name + ".json"), f[name])
        inputs["config"] = save(selected / "runtime-config.json", config)
        domain = save(domain_path, f["domain_raw"])
        author = {"schema": "hepta.hia.native-read-declared-live-input-author.v1",
            "phase": "SOURCE_INPUTS_PREPARED", "passed": True, "source_after": True,
            "cleanup_errors": [], "helper_core": contract.CORE,
            "runtime_checker_source": contract.RUNTIME,
            "independent_evidence_domain": {**domain, "mode": 0o400},
            "declared_source": f["domain"],
            "selection": {Path(value["path"]).name: {**value, "mode": 0o400}
                          for value in inputs.values()}}
        for name in ("native_worker_executed", "journal_initialized", "lease_acquired",
                     "live_read_qualified", "live_release_qualified",
                     "manager_success_qualified", "whole_worker_release_qualified"):
            author[name] = False
        inputs["author"] = save(root / "AUTHOR.json", author)
        manifest = copy.deepcopy(self.manifest)
        material = {}
        for name, raw in self.material.items():
            material[name] = save(policy / name, raw)
            manifest[name] = {key: material[name][key] for key in ("path", "sha256")}
        manifest_ref = save(policy / "manifest.json", manifest)
        return {"schema": stage.PLAN_SCHEMA, "output": str(root / "manager-success"),
            "evidence_domain": domain, "inputs": inputs,
            "policy": {"manifest": manifest_ref, "files": material},
            "driver_sources": {name: row(path) for name, path in stage.DRIVERS.items()}}

    def replace_input(self, plan, name, value, *, rebind_author=True):
        plan["inputs"][name] = save(Path(plan["inputs"][name]["path"]), value)
        if rebind_author and name != "author":
            author = decode(Path(plan["inputs"]["author"]["path"]).read_bytes())
            author["selection"][Path(plan["inputs"][name]["path"]).name] = {
                **plan["inputs"][name], "mode": 0o400}
            self.replace_input(plan, "author", author, rebind_author=False)

    def refused(self, plan):
        with self.assertRaises((ValueError, KeyError, OSError)):
            stage.stage(plan)
        self.assertFalse((Path(plan["output"]) / "STAGING.json").exists())

    def test_actual_data_writer_preserves_inputs_and_exact_configuration_inverse(self):
        plan = self.fixture()
        before = {value["path"]: Path(value["path"]).read_bytes()
                  for value in plan["inputs"].values()}
        result = stage.stage(plan)
        self.assertTrue(result["passed"])
        output = Path(plan["output"])
        staged = decode((output / "STAGING.json").read_bytes())
        local = {name: Path(value["path"]).read_bytes()
                 for name, value in plan["inputs"].items()}
        local.update(config=(output / "runtime-config.json").read_bytes(),
                     success_manifest=(output / "success-manifest.original.json").read_bytes(),
                     staging=(output / "STAGING.json").read_bytes())
        selected = selection.DeclaredLiveSelection(
            Path(plan["evidence_domain"]["path"]).read_bytes(), plan["evidence_domain"])
        selected.check_staging(local, decode(local["config"]), decode(local["profile"]),
                               local["ledger"], stage.protocol)
        self.assertTrue(staged["source_before_after_equal"])
        for name in stage.FALSE_FIELDS:
            self.assertIs(staged[name], False)
        self.assertEqual(before, {path: Path(path).read_bytes() for path in before})
        self.assertEqual(len(staged["configuration_changes"]), 2)
        self.assertIs(staged["policy_compilation_replayed"], False)

    def test_independent_domain_pin_is_not_taken_from_authored_report(self):
        plan = self.fixture()
        plan["evidence_domain"]["sha256"] = "0" * 64
        self.refused(plan)

    def test_original_author_must_be_complete_current_and_data_only(self):
        changes = (("passed", False), ("source_after", False),
            ("runtime_checker_source", {"commit": "0" * 40, "tree": "1" * 40}),
            ("cleanup_errors", [{"retained": "fixture failure"}]),
            ("lease_acquired", True), ("schema", "legacy-author"))
        for key, value in changes:
            with self.subTest(field=key):
                plan = self.fixture()
                author = decode(Path(plan["inputs"]["author"]["path"]).read_bytes())
                author[key] = value
                self.replace_input(plan, "author", author)
                self.refused(plan)

    def test_rebound_entry_still_requires_the_original_subject_and_limits(self):
        for name, value in (("subject_sha256", "0" * 64), ("profile", "legacy"),
                            ("limits", {})):
            with self.subTest(field=name):
                plan = self.fixture()
                entry = decode(Path(plan["inputs"]["entry"]["path"]).read_bytes())
                entry[name] = value
                self.replace_input(plan, "entry", entry)
                self.refused(plan)

    def test_complete_config_rebinding_cannot_change_existing_authority(self):
        plan = self.fixture()
        config = decode(Path(plan["inputs"]["config"]["path"]).read_bytes())
        host = config["hosts"][config["hia_native_read"]["host"]]
        host["ssh_target"] = "different-fixture-authority"
        self.replace_input(plan, "config", config)
        self.refused(plan)

    def test_existing_terminal_or_duplicate_prefix_is_not_silently_replaced(self):
        for mutation in ("terminal", "prefix"):
            with self.subTest(mutation=mutation):
                plan = self.fixture()
                config = decode(Path(plan["inputs"]["config"]["path"]).read_bytes())
                if mutation == "terminal":
                    config["hia_worker_terminal"] = {"unreviewed": True}
                else:
                    prefixes = config["hosts"][config["hia_native_read"]["host"]]["allowed_read_path_prefixes"]
                    prefixes.append(prefixes[0])
                self.replace_input(plan, "config", config)
                self.refused(plan)

    def test_complete_manifest_rebinding_refuses_unknown_or_changed_policy(self):
        for field, value in (("schema", "legacy"), ("profile", "different"),
                            ("compiler_sha256", "0" * 64), ("ambient_context", True),
                            ("whole_stack_closure", True)):
            with self.subTest(field=field):
                plan = self.fixture()
                manifest = decode(Path(plan["policy"]["manifest"]["path"]).read_bytes())
                manifest[field] = value
                plan["policy"]["manifest"] = save(
                    Path(plan["policy"]["manifest"]["path"]), manifest)
                self.refused(plan)

    def test_all_five_original_policy_members_are_required(self):
        for name in stage.POLICY_NAMES:
            with self.subTest(name=name):
                plan = self.fixture()
                del plan["policy"]["files"][name]
                self.refused(plan)

    def test_changed_policy_image_cannot_be_rebound_as_the_original(self):
        plan = self.fixture()
        image = plan["policy"]["files"]["policy_image"]
        plan["policy"]["files"]["policy_image"] = save(Path(image["path"]), b"changed data")
        manifest = decode(Path(plan["policy"]["manifest"]["path"]).read_bytes())
        manifest["policy_image"]["sha256"] = plan["policy"]["files"]["policy_image"]["sha256"]
        plan["policy"]["manifest"] = save(Path(plan["policy"]["manifest"]["path"]), manifest)
        self.refused(plan)

    def test_existing_output_is_preserved_without_replacement(self):
        plan = self.fixture()
        stage.stage(plan)
        output = Path(plan["output"])
        before = {p.name: p.read_bytes() for p in output.iterdir()}
        with self.assertRaisesRegex(ValueError, "preserve prior attempts"):
            stage.stage(plan)
        self.assertEqual(before, {p.name: p.read_bytes() for p in output.iterdir()})

    def test_unknown_plan_and_incomplete_driver_closure_refuse(self):
        for mutation in ("driver", "origin", "unknown"):
            with self.subTest(mutation=mutation):
                plan = self.fixture()
                if mutation == "driver":
                    del plan["driver_sources"]["stage_declared_manager.py"]
                elif mutation == "origin":
                    plan["driver_sources"]["stage_declared_manager.py"]["path"] += ".other"
                else:
                    plan["agent_context"] = {"implicit_semantics": True}
                self.refused(plan)

    def test_original_publication_error_survives_and_never_creates_success_report(self):
        plan = self.fixture()
        original = stage.publish_staging
        error = OSError(errno.EIO, "source fixture final report publication")
        def fail_final(path, raw):
            if Path(path).name == "STAGING.json":
                raise error
            return original(path, raw)
        with mock.patch.object(stage, "publish_staging", side_effect=fail_final):
            with self.assertRaises(OSError) as found:
                stage.stage(plan)
        self.assertIs(found.exception, error)
        output = Path(plan["output"])
        self.assertFalse((output / "STAGING.json").exists())
        failure = decode((output / "FAILED.json").read_bytes())
        self.assertIs(failure["passed"], False)
        for name in stage.FALSE_FIELDS:
            self.assertIs(failure[name], False)

    def test_symlink_ancestor_refuses_before_creating_any_output_directory(self):
        plan = self.fixture()
        actual = self.root / "unselected-parent"
        actual.mkdir(mode=0o700)
        alias = self.root / "alias"
        alias.symlink_to(actual, target_is_directory=True)
        plan["output"] = str(alias / "must-not-exist")
        self.refused(plan)
        self.assertEqual(list(actual.iterdir()), [])

    def test_input_close_failure_precedes_success_publication(self):
        plan = self.fixture()
        original = stage.Capture.close
        error = OSError(errno.EIO, "original author input close")
        def fail_close(value):
            was_open = value.fd is not None
            original(value)
            if was_open and value.path == plan["inputs"]["author"]["path"]:
                raise error
        with mock.patch.object(stage.Capture, "close", new=fail_close):
            with self.assertRaises(OSError) as found:
                stage.stage(plan)
        self.assertIs(found.exception, error)
        output = Path(plan["output"])
        self.assertFalse((output / "STAGING.json").exists())
        self.assertFalse(decode((output / "FAILED.json").read_bytes())["passed"])

    def test_complete_file_plan_is_recaptured_until_all_input_owners_close(self):
        plan = self.fixture()
        plan_row = save(self.root / "PLAN.json", plan)
        result = stage.stage_from_plan(plan_row)
        self.assertTrue(result["passed"])
        report = decode((Path(plan["output"]) / "STAGING.json").read_bytes())
        self.assertEqual(report["original_plan_capture"], {**plan_row, "mode": 0o400})
        self.assertIs(report["input_captures_closed"], True)
        self.assertIs(report["source_before_after_equal"], True)
        self.assertTrue(all(report[name] is False for name in stage.FALSE_FIELDS))

    def test_last_plan_recheck_failure_precedes_success_publication(self):
        plan = self.fixture()
        plan_row = save(self.root / "PLAN.json", plan)
        original_check = stage.Capture.check
        original_write = stage.write_new
        written = []
        error = OSError(errno.EIO, "original plan final recheck")
        def remember_write(path, raw, mode=0o400):
            result = original_write(path, raw, mode)
            written.append(Path(path).name)
            return result
        def fail_check(value):
            original_check(value)
            if value.path == plan_row["path"] and "runtime-config.json" in written:
                raise error
        with mock.patch.object(stage, "write_new", side_effect=remember_write), \
                mock.patch.object(stage.Capture, "check", new=fail_check):
            with self.assertRaises(OSError) as found:
                stage.stage_from_plan(plan_row)
        self.assertIs(found.exception, error)
        output = Path(plan["output"])
        self.assertFalse((output / "STAGING.json").exists())
        self.assertFalse(decode((output / "FAILED.json").read_bytes())["passed"])

    def test_plan_close_failure_precedes_success_publication(self):
        plan = self.fixture()
        plan_row = save(self.root / "PLAN.json", plan)
        original_close = stage.Capture.close
        original_write = stage.write_new
        written = []
        error = OSError(errno.EIO, "original plan final close")
        def remember_write(path, raw, mode=0o400):
            result = original_write(path, raw, mode)
            written.append(Path(path).name)
            return result
        def fail_close(value):
            was_open = value.fd is not None
            original_close(value)
            if was_open and value.path == plan_row["path"] and "runtime-config.json" in written:
                raise error
        with mock.patch.object(stage, "write_new", side_effect=remember_write), \
                mock.patch.object(stage.Capture, "close", new=fail_close):
            with self.assertRaises(OSError) as found:
                stage.stage_from_plan(plan_row)
        self.assertIs(found.exception, error)
        output = Path(plan["output"])
        self.assertFalse((output / "STAGING.json").exists())
        self.assertFalse(decode((output / "FAILED.json").read_bytes())["passed"])

    def test_real_pending_write_sync_failure_cannot_publish_final_name(self):
        plan = self.fixture()
        output = Path(plan["output"])
        pending = output / ".STAGING.pending"
        original = stage.os.fsync
        error = OSError(errno.EIO, "original pending file sync")
        fired = []
        def fail_sync(fd):
            info = stage.os.fstat(fd)
            if not fired and pending.exists() and stat.S_ISREG(info.st_mode):
                selected = pending.stat()
                if (info.st_dev, info.st_ino) == (selected.st_dev, selected.st_ino):
                    fired.append(True)
                    raise error
            return original(fd)
        with mock.patch.object(stage.os, "fsync", side_effect=fail_sync):
            with self.assertRaises(OSError) as found:
                stage.stage(plan)
        self.assertIs(found.exception, error)
        self.assertEqual(fired, [True])
        self.assertTrue(pending.is_file())
        self.assertFalse((output / "STAGING.json").exists())
        self.assertFalse(decode((output / "FAILED.json").read_bytes())["passed"])

    def test_real_pending_parent_close_failure_cannot_publish_final_name(self):
        plan = self.fixture()
        output = Path(plan["output"])
        pending = output / ".STAGING.pending"
        original = stage.os.close
        error = OSError(errno.EIO, "original pending directory close")
        fired = []
        def fail_close(fd):
            info = stage.os.fstat(fd)
            inject = False
            if not fired and pending.exists() and stat.S_ISDIR(info.st_mode):
                selected = output.stat()
                inject = (info.st_dev, info.st_ino) == (selected.st_dev, selected.st_ino)
            original(fd)
            if inject:
                fired.append(True)
                raise error
        with mock.patch.object(stage.os, "close", side_effect=fail_close):
            with self.assertRaises(OSError) as found:
                stage.stage(plan)
        self.assertIs(found.exception, error)
        self.assertEqual(fired, [True])
        self.assertTrue(pending.is_file())
        self.assertFalse((output / "STAGING.json").exists())
        self.assertFalse(decode((output / "FAILED.json").read_bytes())["passed"])

    def test_atomic_final_publication_never_replaces_existing_file(self):
        plan = self.fixture()
        output = Path(plan["output"])
        output.mkdir(mode=0o700)
        final = output / "STAGING.json"
        original = b"existing final must survive\n"
        save(final, original)
        candidate = wire({"source_data": "new pending"})
        with self.assertRaises(FileExistsError):
            stage.publish_staging(final, candidate)
        self.assertEqual(final.read_bytes(), original)
        self.assertEqual((output / ".STAGING.pending").read_bytes(), candidate)


def main():
    global POLICY_FIXTURE
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--policy-fixture", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    POLICY_FIXTURE = Path(args.policy_fixture)
    started = time.monotonic()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ManagerStagingControls)
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    report = {"schema": "hepta.declared-manager-staging.source-controls.v1",
        "passed": result.wasSuccessful() and not result.skipped, "tests": result.testsRun,
        "errors": len(result.errors), "failures": len(result.failures), "skips": len(result.skipped),
        "elapsed_seconds": time.monotonic() - started,
        "synthetic_author_inputs": True, "original_policy_bytes_read_only": True,
        "runtime_executed": False, "native_worker_executed": False,
        "manager_invoked": False, "lease_acquired": False, "live_qualified": False}
    with Path(args.output).open("xb") as output:
        output.write(wire(report))
    print(wire(report).decode(), end="")
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
