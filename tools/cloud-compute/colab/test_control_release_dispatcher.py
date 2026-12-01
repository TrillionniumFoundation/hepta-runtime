"""Manufactured routing controls; no real accounts, provider calls or allocations."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import unittest

import release_dispatcher as dispatch
import test_release_dispatcher as fixtures


class ControlReleaseDispatcherTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ReleaseDispatcherTests("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.original = copy.deepcopy(self.fixture.mapping)
        self.control_root = self.fixture.root / "manage-control"
        source = self.original["releases"]["v5"]
        shutil.copytree(Path(source["directory"]), self.control_root)
        manage = self.control_root / "manage_colab.py"
        manage.write_bytes(manage.read_bytes() + b"\n# manufactured control variant\n")
        self.control = {
            "schema": "hepta-colab-control-release-v1", "label": "manage-v1",
            "base_job_release": "v5",
            "base_job_release_sha256": dispatch._identity_digest("hepta.colab.job-release.v1", source),
            "directory": str(self.control_root), "python": source["python"],
            "python_sha256": source["python_sha256"], "runner_sha256": source["runner_sha256"],
            "files": {path.relative_to(self.control_root).as_posix(): fixtures.sha(path)
                      for path in self.control_root.rglob("*.py")}}
        self.envelope = {"schema": 2, "job_registry": self.original, "control": self.control}
        self.save()

    def save(self):
        unsigned = {name: value for name, value in self.control.items() if name != "sha256"}
        self.control["sha256"] = dispatch._identity_digest("hepta.colab.control-closure.v1", unsigned)
        self.fixture.write_json("release-map.json", self.envelope)

    def plan(self, argv):
        return self.fixture.plan(["account-a", *argv])

    def refused(self, argv, code):
        with self.assertRaisesRegex(dispatch.DispatchError, "^" + code + "$"):
            self.plan(argv)

    def test_manage_only_uses_control_and_needs_no_job_ledger(self):
        shutil.rmtree(self.fixture.state / "jobs")
        for args in (["readiness"], ["reconcile", "--key", "retained-key"], ["--help"]):
            with self.subTest(args=args):
                plan = self.plan(["manage", *args])
                self.assertEqual((plan.release, plan.reason), ("manage-v1", "current_manage_control"))
                self.assertEqual(Path(plan.command[5]).parent, self.control_root)
                self.assertEqual(plan.command[6:], tuple(["account-a", "manage", *args]))
        self.assertFalse(self.fixture.ledger.path.exists())

    def test_authorize_and_every_run_help_keep_original_current(self):
        shutil.rmtree(self.fixture.state / "jobs")
        for args in (["authorize"], ["run", "--help"], ["run", "submit", "--help"]):
            with self.subTest(args=args):
                plan = self.plan(args)
                self.assertEqual((plan.release, plan.reason), ("v5", "current_non_job_command"))
                self.assertEqual(Path(plan.command[5]).parent, self.fixture.root / "v5")

    def test_old_and_new_job_routing_and_ledger_bytes_are_unchanged(self):
        job = self.fixture.submit()
        before = self.fixture.snapshot(), fixtures.sha(self.fixture.ledger.path)
        commands = [["run", "inspect-key", "--key", "original-key"],
                    ["run", "submit", "--key", "original-key", "--code-file", str(self.fixture.code)]]
        commands += [["run", verb, "--job-id", job["job_id"], *extra] for verb, extra in (
            ("run", []), ("status", ["--local"]), ("cancel", []),
            ("read", ["--offset", "0"]), ("fetch", ["--artifact", "result.json",
                                                   "--destination", str(self.fixture.root / "output")]))]
        for args in commands:
            with self.subTest(command=args[1]):
                plan = self.plan(args)
                self.assertEqual((plan.release, plan.reason), ("v4", "original_runner"))
                self.assertEqual(plan.command[6:], tuple(["account-a", *args]))
        plan = self.plan(["run", "submit", "--key", "new-key", "--code-file", str(self.fixture.code)])
        self.assertEqual((plan.release, plan.reason), ("v5", "verified_key_absent"))
        self.assertEqual((self.fixture.snapshot(), fixtures.sha(self.fixture.ledger.path)), before)

    def test_schema1_behavior_and_old_parser_fail_closed_on_schema2(self):
        with self.assertRaisesRegex(dispatch.DispatchError, "^DISPATCH_RELEASE_MAP_INVALID$"):
            dispatch._release_map(self.envelope)
        self.fixture.write_json("release-map.json", self.original)
        plan = self.plan(["manage", "readiness"])
        self.assertEqual((plan.release, plan.reason), ("v5", "current_non_job_command"))

    def test_original_runner_registry_still_rejects_ambiguity(self):
        base = self.original["releases"]["v5"]
        older = self.original["releases"]["v4"]
        older["runner_sha256"] = base["runner_sha256"]
        older["files"]["remote_runner.py"] = base["runner_sha256"]
        self.save()
        self.refused(["manage", "readiness"], "DISPATCH_RELEASE_MAP_AMBIGUOUS")

    def test_unknown_schema_or_extra_envelope_fields_are_rejected(self):
        original = copy.deepcopy(self.envelope)
        for schema in (True, 2.0, 3, "2"):
            with self.subTest(schema=repr(schema)):
                changed = copy.deepcopy(original)
                changed["schema"] = schema
                self.fixture.write_json("release-map.json", changed)
                self.refused(["manage", "readiness"], "DISPATCH_ROUTING_ENVELOPE_INVALID")
        for target in ("top", "control", "registry", "release"):
            with self.subTest(extra=target):
                changed = copy.deepcopy(original)
                node = changed if target == "top" else changed["control"] if target == "control" else (
                    changed["job_registry"] if target == "registry" else
                    changed["job_registry"]["releases"]["v5"])
                node["unexpected"] = True
                self.fixture.write_json("release-map.json", changed)
                self.refused(["manage", "readiness"], "DISPATCH_ROUTING_ENVELOPE_INVALID")

    def test_base_release_interpreter_and_runner_are_compatibility_bound(self):
        original = copy.deepcopy(self.control)
        cases = [("base_job_release", "v4"), ("base_job_release_sha256", "0" * 64),
                 ("python", str(self.fixture.root / "other-python")),
                 ("python_sha256", "0" * 64), ("runner_sha256", "0" * 64),
                 ("label", "v5")]
        for key, value in cases:
            with self.subTest(field=key):
                self.control.clear()
                self.control.update(copy.deepcopy(original))
                self.control[key] = value
                self.save()
                self.refused(["manage", "readiness"], "DISPATCH_CONTROL_BINDING_INVALID")

    def test_all_compatibility_modules_including_resources_keep_original_sha(self):
        original = copy.deepcopy(self.control)
        for name in dispatch.CONTROL_BINDING_FILES:
            with self.subTest(module=name):
                self.control.clear()
                self.control.update(copy.deepcopy(original))
                self.control["files"][name] = "0" * 64
                self.save()
                self.refused(["manage", "readiness"], "DISPATCH_CONTROL_BINDING_INVALID")

    def test_control_closure_digest_and_actual_source_are_checked(self):
        self.control["sha256"] = "0" * 64
        self.fixture.write_json("release-map.json", self.envelope)
        self.refused(["manage", "readiness"], "DISPATCH_CONTROL_CLOSURE_INVALID")
        self.save()
        path = self.control_root / "manage_colab.py"
        path.write_bytes(path.read_bytes() + b"\n# changed after freeze\n")
        self.refused(["manage", "readiness"], "DISPATCH_RELEASE_HASH_MISMATCH")

    def test_unselected_control_file_corruption_does_not_reroute_old_job(self):
        self.fixture.submit()
        (self.control_root / "manage_colab.py").write_text("corrupt control code")
        self.assertEqual(self.plan(["run", "inspect-key", "--key", "original-key"]).release, "v4")
        self.refused(["manage", "readiness"], "DISPATCH_RELEASE_HASH_MISMATCH")

    def test_directory_alias_and_parent_child_overlap_are_refused(self):
        for directory in (self.fixture.root / "v5", self.fixture.root,
                          self.fixture.root / "v5" / "nested"):
            with self.subTest(directory=directory.name):
                self.control["directory"] = str(directory)
                self.save()
                self.refused(["manage", "readiness"], "DISPATCH_CONTROL_DIRECTORY_AMBIGUOUS")

    def test_complete_source_closure_and_no_cli_override_remain_enforced(self):
        extra = self.control_root / "unmanifested.py"
        extra.write_text("raise RuntimeError('not admitted')")
        self.refused(["manage", "readiness"], "DISPATCH_RELEASE_UNMANIFESTED_CODE")
        extra.unlink()
        for flag in ("--profile", "--state-dir", "--expected-account"):
            with self.subTest(flag=flag):
                self.refused(["manage", "readiness", flag, str(self.fixture.root)],
                             "ACCOUNT_IDENTITY_OVERRIDE_DENIED")
        with self.assertRaisesRegex(dispatch.DispatchError, "^DISPATCH_ARGUMENTS_INVALID$"):
            dispatch._parse(["--control-directory", str(self.control_root), "account-a", "manage", "readiness"])


if __name__ == "__main__":
    unittest.main()
