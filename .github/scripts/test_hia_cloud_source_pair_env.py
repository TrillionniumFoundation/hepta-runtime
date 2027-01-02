#!/usr/bin/env python3
"""Finite environment admission checks; no generator or native product."""
from __future__ import annotations
import contextlib, importlib.util, io, json, os, pathlib, sys, tempfile, time, unittest
from unittest import mock
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import local_qualification as qualification
# Run the original seven controls against their complete retained driver.
# The successor source projection has a separate current-source control below.
spec = importlib.util.spec_from_file_location("cloud_pair_current", ROOT / ".github/scripts/hia_cloud_source_pair.py")
current_driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(current_driver)
HISTORICAL_DRIVER_BLOB = "b424929c1b3064c1813dd1ec1193807a76a15d97"
historical_raw = current_driver.git(ROOT, "cat-file", "blob", HISTORICAL_DRIVER_BLOB)
assert len(historical_raw) == 54438
assert current_driver.pin(historical_raw)["sha256"] == "88865fe02507d765b66f1e8076f9edef758b5ce5eb2261bd5349ad644820a1cf"
assert current_driver.blob(historical_raw) == HISTORICAL_DRIVER_BLOB
driver = type(sys)("cloud_pair_retained_b424929")
exec(compile(historical_raw, "git:" + HISTORICAL_DRIVER_BLOB, "exec", dont_inherit=True), driver.__dict__)
BASE = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
# Complete pre-migration source retained by the full-history generation checkout.
MIGRATION_EXPORTER_BLOB = "7ac1cf4b0d2a9118ade8cf45f39931422ae0cac6"
class CloudEnvironmentTests(unittest.TestCase):
    def test_exact_observed_key_projection(self):
        given = {**BASE, "LD_LIBRARY_PATH": "/observed/library", "PKG_CONFIG_PATH": "/observed/pkg",
                 "UNRELATED_LITERAL": "preserved", "LD_PRELOAD": "/unexpected/preload"}
        with mock.patch.dict(os.environ, given, clear=True):
            actual, removed = driver.command_environment()
            self.assertEqual(dict(os.environ), given)
        self.assertEqual(removed, ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
        self.assertEqual(actual, {k:v for k,v in given.items() if k not in removed})
    def test_original_guard_rejects_observed_environment(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                                         "PKG_CONFIG_PATH": "/observed/pkg"}, clear=True):
            with self.assertRaisesRegex(qualification.QualificationError, "LD_LIBRARY_PATH, PKG_CONFIG_PATH"):
                qualification.safe_env(ROOT)
    def test_projected_environment_passes_original_guard(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                                         "PKG_CONFIG_PATH": "/observed/pkg"}, clear=True):
            actual, removed = driver.command_environment()
        with mock.patch.dict(os.environ, actual, clear=True):
            admitted = qualification.safe_env(ROOT)
        self.assertEqual(removed, ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
        self.assertNotIn("LD_LIBRARY_PATH", admitted)
        self.assertNotIn("PKG_CONFIG_PATH", admitted)
    def test_other_override_remains_refused(self):
        with mock.patch.dict(os.environ, {**BASE, "LD_PRELOAD": "/unexpected/preload"}, clear=True):
            actual, removed = driver.command_environment()
        self.assertEqual(removed, [])
        with mock.patch.dict(os.environ, actual, clear=True):
            with self.assertRaisesRegex(qualification.QualificationError, "LD_PRELOAD"):
                qualification.safe_env(ROOT)
    def test_actual_child_receives_projected_environment(self):
        code = "import json,os;print(json.dumps({k:os.environ.get(k) for k in ('LD_LIBRARY_PATH','PKG_CONFIG_PATH','UNRELATED_LITERAL')}))"
        with tempfile.TemporaryDirectory() as directory:
            destination = pathlib.Path(directory)
            with mock.patch.dict(os.environ, {**BASE, "LD_LIBRARY_PATH": "/observed/library",
                    "PKG_CONFIG_PATH": "/observed/pkg", "UNRELATED_LITERAL": "preserved"}, clear=True):
                raw = driver.run_command([sys.executable, "-I", "-B", "-c", code],
                                         ROOT, destination, "environment-child", time.monotonic()+10, 5)
            self.assertEqual(json.loads(raw), {"LD_LIBRARY_PATH": None,
                             "PKG_CONFIG_PATH": None, "UNRELATED_LITERAL": "preserved"})
            report = json.loads((destination/"commands/environment-child/COMMAND.json").read_bytes())
            self.assertEqual(report["removed_setup_python_environment_keys"], ["LD_LIBRARY_PATH", "PKG_CONFIG_PATH"])
            self.assertEqual(report["returncode"], 0)
            self.assertFalse(report["timed_out"])

    def test_arm_source_projection_preserves_complete_original_code(self):
        import ast
        raw = driver.git(ROOT, "cat-file", "blob", MIGRATION_EXPORTER_BLOB)
        after = driver.project_arm_sources(raw)
        before_tree, after_tree = ast.parse(raw), ast.parse(after)
        def choices(tree):
            return ast.literal_eval(next(n.value.args[0] for n in tree.body if isinstance(n, ast.Assign)
                and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == "HEPTA_SOURCES"))
        self.assertEqual(choices(after_tree), choices(before_tree) | {driver.CORE})
        prefix = b"HEPTA_SOURCES = frozenset({\n"
        added = prefix + ('    "' + driver.CORE + '",\n').encode()
        self.assertEqual(after.replace(added, prefix, 1), raw)
    def test_arm_source_projection_refuses_mutated_preimages(self):
        raw = driver.git(ROOT, "cat-file", "blob", MIGRATION_EXPORTER_BLOB)
        cases = [raw + b"\n", raw.replace(driver.OLD_CORE.encode(), b"0"*40, 1),
                 driver.project_arm_sources(raw)]
        for changed in cases:
            with self.subTest(digest=driver.pin(changed)):
                with self.assertRaisesRegex(RuntimeError, "full preimage differs"):
                    driver.project_arm_sources(changed)


# Preserve both successor controls against their complete retained factory.
RETAINED_SUCCESSOR_DRIVER_BLOB = "df9523977bd82d6e90cca13b58ffcf8d1029464d"
retained_successor_raw = current_driver.git(ROOT, "cat-file", "blob", RETAINED_SUCCESSOR_DRIVER_BLOB)
assert len(retained_successor_raw) == 54411
assert current_driver.pin(retained_successor_raw)["sha256"] == "da3d99f6ea2704dda18b1846266c85fdec74de451cdbe0c7718f2783d87564be"
assert current_driver.blob(retained_successor_raw) == RETAINED_SUCCESSOR_DRIVER_BLOB
retained_successor_driver = type(sys)("cloud_pair_retained_df952397")
exec(compile(retained_successor_raw, "git:" + RETAINED_SUCCESSOR_DRIVER_BLOB, "exec", dont_inherit=True),
     retained_successor_driver.__dict__)

class SuccessorSourceIdentityTests(unittest.TestCase):
    def test_successor_projection_preserves_the_complete_current_sources(self):
        current_driver = retained_successor_driver
        import ast
        raw = current_driver.git(ROOT, "cat-file", "blob", "d57b2634fccb554db35361461cc5d3d35c075cb3")
        after = current_driver.project_arm_sources(raw)
        before_tree, after_tree = ast.parse(raw), ast.parse(after)
        def selection(tree):
            return next(n for n in tree.body if isinstance(n, ast.Assign)
                and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == "HEPTA_SOURCES")
        old_node, new_node = selection(before_tree), selection(after_tree)
        self.assertEqual(ast.literal_eval(new_node.value.args[0]),
                         ast.literal_eval(old_node.value.args[0]) | {current_driver.CORE})
        after_tree.body[after_tree.body.index(new_node)] = old_node
        self.assertEqual(ast.dump(before_tree), ast.dump(after_tree))
        prefix = b"HEPTA_SOURCES = frozenset({\n"
        added = prefix + ('    "' + current_driver.CORE + '",\n').encode()
        self.assertEqual(after.replace(added, prefix, 1), raw)
        qualifier = current_driver.git(ROOT, "cat-file", "blob", "4522d105cde3c32794a908f43f87ec5825dc7b9a")
        qualified = current_driver.project_arm_qualification(qualifier, raw, after)
        old = ("        EXPORTER: " + repr(current_driver.pin(raw)["sha256"]) + ",\n").encode()
        new = ("        EXPORTER: " + repr(current_driver.pin(after)["sha256"]) + ",\n").encode()
        self.assertEqual(qualifier.count(old), 1)
        self.assertEqual(qualified, qualifier.replace(old, new, 1))
        self.assertEqual(qualified.replace(new, old, 1), qualifier)

    def test_successor_projection_refuses_modified_current_preimages(self):
        current_driver = retained_successor_driver
        raw = current_driver.git(ROOT, "cat-file", "blob", "d57b2634fccb554db35361461cc5d3d35c075cb3")
        self.assertIn(current_driver.OLD_CORE.encode(), raw)
        for changed in (raw + b"\n", raw.replace(current_driver.OLD_CORE.encode(), b"0" * 40, 1),
                        current_driver.project_arm_sources(raw)):
            with self.subTest(sha256=current_driver.pin(changed)["sha256"]):
                with self.assertRaisesRegex(RuntimeError, "full preimage differs"):
                    current_driver.project_arm_sources(changed)


RETAINED_CURRENT_SOURCE = '9e435ebd6971759a70a109badce109fcdc6f5354'
RETAINED_CURRENT_FACTORY = {'bytes': 56446, 'sha256': 'f99534b70f01bdade8172f6a5678a9b8247de72350c416cea070fd08d8ac862d', 'git_blob': 'baa1f6c7b9c1c3fa2492d534b1dd459759b2616a'}

class CurrentBaseSourceIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # These four original projections remain the actual f178 -> Core2135 preimage controls.
        # The explicit same-Core source controls below run against the new selected source.
        global current_driver
        original = current_driver
        raw = original.git(ROOT, "show", RETAINED_CURRENT_SOURCE + ":.github/scripts/hia_cloud_source_pair.py")
        if {**original.pin(raw), "git_blob": original.blob(raw)} != RETAINED_CURRENT_FACTORY:
            raise RuntimeError("complete retained current-projection factory differs")
        retained = type(sys)("retained_9e_current_projection_factory")
        retained.__file__ = str(ROOT / ".github/scripts/hia_cloud_source_pair.py")
        exec(compile(raw, "retained-9e-factory", "exec", dont_inherit=True), retained.__dict__)
        cls.original_driver = original
        current_driver = retained

    @classmethod
    def tearDownClass(cls):
        global current_driver
        current_driver = cls.original_driver

    def current_sources(self):
        exporter = current_driver.git(ROOT, "show", current_driver.BASE + ":" + current_driver.ARM_EXPORTER)
        qualifier = current_driver.git(ROOT, "show", current_driver.BASE + ":" + current_driver.ARM_QUALIFICATION)
        self.assertEqual(current_driver.pin(exporter), current_driver.ARM_EXPORTER_PIN)
        self.assertEqual(current_driver.pin(qualifier), current_driver.ARM_QUALIFICATION_PIN)
        return exporter, qualifier

    def test_current_base_projection_preserves_complete_sources(self):
        import ast
        raw, qualifier = self.current_sources()
        after = current_driver.project_arm_sources(raw)
        before_tree, after_tree = ast.parse(raw), ast.parse(after)
        def selection(tree):
            return next(n for n in tree.body if isinstance(n, ast.Assign)
                and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id == "HEPTA_SOURCES")
        old_node, new_node = selection(before_tree), selection(after_tree)
        self.assertEqual(ast.literal_eval(new_node.value.args[0]),
                         ast.literal_eval(old_node.value.args[0]) | {current_driver.CORE})
        after_tree.body[after_tree.body.index(new_node)] = old_node
        self.assertEqual(ast.dump(before_tree), ast.dump(after_tree))
        prefix = b"HEPTA_SOURCES = frozenset({\n"
        added = prefix + ('    "' + current_driver.CORE + '",\n').encode()
        self.assertEqual(after.replace(added, prefix, 1), raw)
        qualified = current_driver.project_arm_qualification(qualifier, raw, after)
        old = ("        EXPORTER: " + repr(current_driver.pin(raw)["sha256"]) + ",\n").encode()
        new = ("        EXPORTER: " + repr(current_driver.pin(after)["sha256"]) + ",\n").encode()
        self.assertEqual(qualifier.count(old), 1)
        self.assertEqual(qualified, qualifier.replace(old, new, 1))
        self.assertEqual(qualified.replace(new, old, 1), qualifier)

    def test_current_base_exporter_mutations_are_refused(self):
        raw, qualifier = self.current_sources()
        self.assertIn(current_driver.OLD_CORE.encode(), raw)
        for changed in (raw + b"\n", raw.replace(current_driver.OLD_CORE.encode(), b"0" * 40, 1),
                        current_driver.project_arm_sources(raw)):
            with self.subTest(sha256=current_driver.pin(changed)["sha256"]):
                with self.assertRaisesRegex(RuntimeError, "ARM exporter full preimage differs"):
                    current_driver.project_arm_sources(changed)

    def test_current_base_qualification_mutations_are_refused(self):
        raw, qualifier = self.current_sources()
        after = current_driver.project_arm_sources(raw)
        qualified = current_driver.project_arm_qualification(qualifier, raw, after)
        for changed_qualifier, changed_exporter in (
                (qualifier + b"\n", raw), (qualified, raw),
                (qualifier, raw + b"\n"), (qualifier, after)):
            with self.subTest(qualifier=current_driver.pin(changed_qualifier),
                              exporter=current_driver.pin(changed_exporter)):
                with self.assertRaisesRegex(RuntimeError, "complete preimage differs"):
                    current_driver.project_arm_qualification(changed_qualifier, changed_exporter, after)

    def test_current_projection_refuses_retained_preimages(self):
        raw, qualifier = self.current_sources()
        after = current_driver.project_arm_sources(raw)
        for oid in (MIGRATION_EXPORTER_BLOB, "d57b2634fccb554db35361461cc5d3d35c075cb3"):
            historical = current_driver.git(ROOT, "cat-file", "blob", oid)
            with self.subTest(blob=oid):
                with self.assertRaisesRegex(RuntimeError, "ARM exporter full preimage differs"):
                    current_driver.project_arm_sources(historical)
                with self.assertRaisesRegex(RuntimeError, "complete preimage differs"):
                    current_driver.project_arm_qualification(qualifier, historical, after)
        historical_qualifier = current_driver.git(
            ROOT, "cat-file", "blob", "4522d105cde3c32794a908f43f87ec5825dc7b9a")
        with self.assertRaisesRegex(RuntimeError, "complete preimage differs"):
            current_driver.project_arm_qualification(historical_qualifier, raw, after)


class SourceControlConcurrencyTests(unittest.TestCase):
    LABELS = ("current-registration-controls", "reviewed-source-refusal-controls",
              "arm-source-qualification-controls", "arm-exporter-controls")
    INERT = r"""
import pathlib, sys, time, unittest
root = pathlib.Path(sys.argv[1])
index = int(sys.argv[2])
mode = sys.argv[3]
class InertControl(unittest.TestCase):
    def test_original_command_lifecycle(self):
        (root / ("ready-" + str(index))).write_text(str(index), encoding="ascii")
        deadline = time.monotonic() + 2
        while not any(n != index and (root / ("ready-" + str(n))).exists() for n in range(4)):
            if time.monotonic() >= deadline:
                self.fail("the two scheduling slots did not overlap")
            time.sleep(0.002)
        time.sleep(0.03)
        if mode == "timeout":
            time.sleep(10)
        self.assertNotEqual(mode, "fail", "intentional inert failure")
        print("completed-" + str(index), flush=True)
if mode == "wrong-count":
    InertControl.test_second_natural_control = lambda self: None
unittest.main(argv=[sys.argv[0]], verbosity=2)
"""
    def run_inert(self, directory, modes, seconds=3):
        root = pathlib.Path(directory)
        output = root / "evidence"
        commands = [(label, ["-c", self.INERT, str(root), str(index), mode])
                    for index, (label, mode) in enumerate(zip(self.LABELS, modes))]
        deadline = time.monotonic() + seconds
        trace = io.StringIO()
        try:
            with mock.patch.dict(current_driver.CONTROL_COUNTS, {label: 1 for label in self.LABELS}), \
                    contextlib.redirect_stdout(trace):
                current_driver.run_source_control_commands(root, output, commands, deadline)
        finally:
            (root / "schedule.jsonl").write_text(trace.getvalue(), encoding="utf-8")
        return output

    def read_commands(self, directory):
        root = pathlib.Path(directory) / "evidence" / "commands"
        return {label: json.loads((root / label / "COMMAND.json").read_bytes())
                for label in self.LABELS}

    def test_four_real_commands_overlap_and_all_original_results_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            output = self.run_inert(directory, ("ok",) * 4)
            rows = self.read_commands(directory)
            events = [json.loads(line) for line in
                      (pathlib.Path(directory) / "schedule.jsonl").read_text().splitlines()]
            self.assertEqual([event["sequence"] for event in events], list(range(9)))
            configured = events[0]
            self.assertEqual(configured["event"], "configured")
            self.assertEqual(configured["maximum_concurrent_commands"], 2)
            self.assertEqual(configured["submission_order"],
                             [self.LABELS[1], self.LABELS[0], self.LABELS[2], self.LABELS[3]])
            active, started, finished, maximum = set(), set(), set(), 0
            for event in events[1:]:
                self.assertEqual(event["schema"], "hepta.runtime.source-control-schedule.v1")
                self.assertEqual(event["absolute_deadline"], configured["absolute_deadline"])
                label = event["label"]
                self.assertIn(label, self.LABELS)
                if event["event"] == "started":
                    self.assertNotIn(label, started)
                    started.add(label)
                    active.add(label)
                    maximum = max(maximum, len(active))
                    self.assertLessEqual(len(active), 2)
                else:
                    self.assertEqual(event["event"], "finished")
                    self.assertIn(label, active)
                    active.remove(label)
                    self.assertNotIn(label, finished)
                    finished.add(label)
                    self.assertEqual(event["status"], "COMPLETED")
                    self.assertGreaterEqual(event["elapsed_seconds"], 0)
            self.assertFalse(active)
            self.assertEqual(started, set(self.LABELS))
            self.assertEqual(finished, set(self.LABELS))
            self.assertEqual(maximum, 2)
            for index, label in enumerate(self.LABELS):
                with self.subTest(label=label):
                    self.assertEqual(rows[label]["returncode"], 0)
                    self.assertFalse(rows[label]["timed_out"])
                    self.assertEqual(rows[label]["maximum_seconds"], 180)
                    self.assertEqual(rows[label]["argv"][1:3], ["-I", "-B"])
                    self.assertIn(("completed-" + str(index)).encode(),
                                  (output / "commands" / label / "stdout").read_bytes())
                    self.assertIn(b"Ran 1 test in ",
                                  (output / "commands" / label / "stderr").read_bytes())

    def test_one_failed_group_still_waits_for_the_other_three_original_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, self.LABELS[0]):
                self.run_inert(directory, ("fail", "ok", "ok", "ok"))
            rows = self.read_commands(directory)
            self.assertEqual([rows[label]["returncode"] for label in self.LABELS], [1, 0, 0, 0])
            for index, label in enumerate(self.LABELS[1:], 1):
                self.assertIn(("completed-" + str(index)).encode(),
                    (pathlib.Path(directory) / "evidence/commands" / label / "stdout").read_bytes())

    def test_every_failed_exit_and_wrong_natural_count_is_propagated(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuntimeError) as failure:
                self.run_inert(directory, ("fail", "wrong-count", "fail", "ok"))
            for label in self.LABELS[:3]:
                self.assertIn(label, str(failure.exception))
            rows = self.read_commands(directory)
            self.assertEqual([rows[label]["returncode"] for label in self.LABELS], [1, 0, 1, 0])
            self.assertFalse(any(row["timed_out"] for row in rows.values()))

    def test_same_absolute_deadline_bounds_all_four_real_commands(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
                current_driver.subprocess, "run", wraps=current_driver.subprocess.run) as process:
            started = time.monotonic()
            with self.assertRaises(RuntimeError):
                self.run_inert(directory, ("timeout",) * 4, seconds=0.2)
            self.assertLess(time.monotonic() - started, 3)
            rows = self.read_commands(directory)
            self.assertEqual(set(rows), set(self.LABELS))
            launched = set()
            for call in process.call_args_list:
                argv = call.args[0]
                self.assertEqual(argv[-1], "timeout")
                self.assertGreater(call.kwargs["timeout"], 0)
                self.assertLessEqual(call.kwargs["timeout"], 0.2)
                launched.add(self.LABELS[int(argv[-2])])
            self.assertEqual(len(launched), len(process.call_args_list))
            for label, row in rows.items():
                self.assertEqual(row["timed_out"], label in launched)
                if label not in launched:
                    self.assertEqual(row["stdout"]["bytes"], 0)
                    self.assertEqual(row["stderr"]["bytes"], 0)
            self.assertTrue(all(row["returncode"] is None for row in rows.values()))
            self.assertTrue(all(row["maximum_seconds"] == 180 for row in rows.values()))

    def test_expired_deadline_starts_no_subprocess_and_does_not_gain_a_new_window(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(current_driver.subprocess, "run") as process:
            with self.assertRaisesRegex(RuntimeError, "original source control groups failed"):
                self.run_inert(directory, ("ok",) * 4, seconds=-1)
            process.assert_not_called()
            rows = self.read_commands(directory)
            self.assertTrue(all(row["returncode"] is None for row in rows.values()))

    def test_successful_count_checks_still_require_final_before_deadline(self):
        commands = [(label, ["unused.py"]) for label in self.LABELS]
        for observed, accepted in ((9.0, True), (10.0, False), (11.0, False)):
            with self.subTest(observed=observed), \
                    mock.patch.object(current_driver, "run_command") as run, \
                    mock.patch.object(current_driver, "check_control_output") as check, \
                    mock.patch.object(current_driver.time, "monotonic", return_value=observed):
                if accepted:
                    current_driver.run_source_control_commands(ROOT, ROOT, commands, 10.0)
                else:
                    with self.assertRaisesRegex(RuntimeError, "deadline exhausted"):
                        current_driver.run_source_control_commands(ROOT, ROOT, commands, 10.0)
                self.assertEqual(run.call_count, 4)
                self.assertEqual(check.call_count, 4)
                self.assertEqual({call.args[3] for call in run.call_args_list}, set(self.LABELS))
                self.assertTrue(all(call.args[4:] == (10.0, 180) for call in run.call_args_list))

    def test_preparation_precedes_exact_four_group_handoff_and_failure_stops_it(self):
        for fail in (False, True):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory) / "runtime"
                output = pathlib.Path(directory) / "evidence"
                seen = []
                def git(_, *args):
                    return (("8dadd4d2a2beb46cbe730bfeca941320ffdcf712" if args[-1] == "HEAD"
                             else "1f0a999685fd85e853d28cb5774e5f025bd49c38") + "\n").encode()
                def prepare(argv, cwd, destination, label, deadline, cap):
                    self.assertEqual(label, "original-historical-source-preparation")
                    self.assertEqual(cap, 90)
                    self.assertEqual(deadline, 123.0)
                    self.assertIn("--prepare-historical-fixture", argv)
                    seen.append("preparation")
                    if fail:
                        raise RuntimeError("original preparation failed")
                def groups(cwd, destination, commands, deadline):
                    self.assertEqual(seen, ["preparation"])
                    self.assertEqual(deadline, 123.0)
                    self.assertEqual([label for label, _ in commands], list(self.LABELS))
                    self.assertEqual(commands[0][1], ["scripts/test_hia_current_source_registry.py", "-v"])
                    self.assertEqual(commands[1][1], [
                        current_driver.REGISTRY_AUTHOR.replace("integrate_source.py", "source_controls.py"),
                        "--historical-fixture", str(output.parent / "historical-source-fixture/MANIFEST.json")])
                    self.assertEqual(commands[2][1], ["tests/test_hia_arm64_github_qualification.py", "-v"])
                    self.assertEqual(commands[3][1], ["tests/test_hia_arm64_subject_export.py", "-v"])
                    seen.append("all-four")
                with mock.patch.object(current_driver, "git", side_effect=git), \
                        mock.patch.object(current_driver, "run_command", side_effect=prepare), \
                        mock.patch.object(current_driver, "run_source_control_commands", side_effect=groups) as group:
                    if fail:
                        with self.assertRaisesRegex(RuntimeError, "original preparation failed"):
                            current_driver.child_source_controls(root, root, output, 123.0)
                        group.assert_not_called()
                        self.assertFalse((output / "SOURCE_CONTROLS.json").exists())
                    else:
                        current_driver.child_source_controls(root, root, output, 123.0)
                        receipt = json.loads((output / "SOURCE_CONTROLS.json").read_bytes())
                        self.assertEqual(receipt["outer_control_counts"], dict(zip(self.LABELS, (20, 18, 105, 117))))
                        self.assertEqual(receipt["historical_predecessor_controls"], 16)
                        self.assertFalse(receipt["native_or_mcp_qualified"])
                        self.assertIsNone(receipt["final_tuple"])

    def test_duplicate_or_missing_labels_cannot_launch_a_partial_control_set(self):
        for labels in (self.LABELS[:3], self.LABELS[:3] + (self.LABELS[0],),
                       self.LABELS[:3] + ("unreviewed-group",)):
            with self.subTest(labels=labels), mock.patch.object(current_driver, "run_command") as run:
                with self.assertRaisesRegex(RuntimeError, "source control command labels differ"):
                    current_driver.run_source_control_commands(
                        ROOT, ROOT, [(label, []) for label in labels], time.monotonic() + 1)
                run.assert_not_called()

if __name__ == "__main__":
    unittest.main(verbosity=2)
