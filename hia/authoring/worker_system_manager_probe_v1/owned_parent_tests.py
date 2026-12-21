# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Owned-parent refusal controls; no systemd execution or host policy changes."""
import contextlib
import copy
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("parent_component_legacy", Path(__file__).with_name("source_tests.py"))
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)
probe = legacy.probe
TOKEN = "1" * 32


def fixtures():
    ready, config, running, directory, stream = legacy.ready_fixture()
    config.update(unit="hia-system-manager-component-" + TOKEN + ".service",
                  owned_parent_slice="hianative" + TOKEN + ".slice")
    path = "/" + config["owned_parent_slice"]
    ready["context"]["cgroup_path"] = path + "/" + config["unit"]
    ready["owned_parent"] = {"schema": "hia.system-manager.owned-parent.v1",
        "name": config["owned_parent_slice"], "path": path,
        "boundary": dict(ready["cgroup_boundary"], path=path, device=31, inode=7900)}
    props = dict(Id=config["owned_parent_slice"], LoadState="loaded", ActiveState="active",
        SubState="active", ControlGroup=path, InvocationID="b" * 32, StopWhenUnneeded="no",
        FragmentPath="", SourcePath="", DropInPaths="", Transient="no")
    return ready, config, props


class ParentScopeTests(unittest.TestCase):
    def test_synthesized_unstarted_slice_requires_no_actual_cgroup(self):
        _, config, props = fixtures()
        initial = dict(props, ActiveState="inactive", SubState="dead", ControlGroup="", InvocationID="")
        missing = FileNotFoundError(errno.ENOENT, "original path absent")
        with mock.patch.object(probe, "open_cgroup", side_effect=missing):
            self.assertEqual(probe.verify_unstarted_parent(initial, config)["path_open_errno"], errno.ENOENT)
        with mock.patch.object(probe, "open_cgroup", return_value=71), \
                mock.patch.object(probe.os, "close") as close:
            with self.assertRaises(probe.Refusal):
                probe.verify_unstarted_parent(initial, config)
            close.assert_called_once_with(71)
        with mock.patch.object(probe, "open_cgroup", side_effect=PermissionError(errno.EACCES, "denied")):
            with self.assertRaises(PermissionError):
                probe.verify_unstarted_parent(initial, config)

    def test_unstarted_slice_refuses_prior_activation_or_configuration(self):
        for key, value in (("InvocationID", "b" * 32), ("ControlGroup", "/existing.slice"),
                           ("FragmentPath", "/run/systemd/system/owned.slice"),
                           ("SourcePath", "/source"), ("DropInPaths", "/dropin.conf"),
                           ("Transient", "yes"), ("ActiveState", "active"), ("SubState", "active"),
                           ("StopWhenUnneeded", "yes"), ("LoadState", "not-found")):
            _, config, props = fixtures()
            initial = dict(props, ActiveState="inactive", SubState="dead", ControlGroup="", InvocationID="")
            initial[key] = value
            with self.subTest(key=key), mock.patch.object(probe, "open_cgroup") as acquire:
                with self.assertRaises(probe.Refusal):
                    probe.verify_unstarted_parent(initial, config)
                acquire.assert_not_called()

    def test_parent_selection_is_explicit_and_bound_to_the_service_token(self):
        _, config, _ = fixtures()
        args = probe.unit_command(config, Path("/runtime"), Path("/output"))
        self.assertEqual(args.count("--slice"), 1)
        self.assertEqual(args[args.index("--slice") + 1], config["owned_parent_slice"])
        config.pop("owned_parent_slice")
        self.assertNotIn("--slice", probe.unit_command(config, Path("/runtime"), Path("/output")))

    def test_parent_names_cannot_select_existing_or_foreign_hierarchies(self):
        for value in (None, True, "system.slice", "../system.slice", "hianative-" + TOKEN + ".slice",
                      "hianative" + "2" * 32 + ".slice", "hianative" + TOKEN + ".slice/child"):
            _, config, _ = fixtures()
            config["owned_parent_slice"] = value
            with self.subTest(value=value), self.assertRaises(probe.Refusal):
                probe.unit_command(config, Path("/runtime"), Path("/output"))

    def test_parent_never_adopts_a_new_invocation(self):
        _, config, props = fixtures()
        self.assertEqual(probe.verify_parent_slice(props, config, allow_initial=True), "b" * 32)
        with self.assertRaises(probe.Refusal):
            probe.verify_parent_slice(props, config)
        with self.assertRaises(probe.Refusal):
            probe.verify_parent_slice(props, config, "c" * 32)

    def test_each_retained_parent_property_is_required(self):
        for key in probe.SLICE_PROPERTIES:
            _, config, props = fixtures()
            props.pop(key)
            with self.subTest(key=key), self.assertRaises(probe.Refusal):
                probe.verify_parent_slice(props, config, "b" * 32)
        for key, value in (("Id", "foreign.slice"), ("LoadState", "not-found"),
                           ("ActiveState", "inactive"), ("SubState", "dead"),
                           ("ControlGroup", "/system.slice"), ("StopWhenUnneeded", "yes"),
                           ("InvocationID", "")):
            _, config, props = fixtures()
            props[key] = value
            with self.subTest(key=key), self.assertRaises(probe.Refusal):
                probe.verify_parent_slice(props, config, "b" * 32)

    def test_live_parent_acquisition_uses_the_actual_supervisor_boundary(self):
        ready, config, props = fixtures()
        marker = types.SimpleNamespace()
        with mock.patch.object(probe, "OriginalCgroup", return_value=marker) as acquire:
            self.assertIs(probe.bind_parent_scope(ready, config, props), marker)
        acquire.assert_called_once_with({"context": {"cgroup_path": props["ControlGroup"]},
                                         "cgroup_boundary": ready["owned_parent"]["boundary"]})
        self.assertEqual(marker.parent_invocation, "b" * 32)

    def test_live_membership_cannot_move_to_sibling_or_nested_unit(self):
        for suffix in ("/other.service", "/nested/other.service", "", "/../escaped.service"):
            ready, config, props = fixtures()
            ready["context"]["cgroup_path"] = props["ControlGroup"] + suffix
            with self.subTest(suffix=suffix), mock.patch.object(probe, "OriginalCgroup") as acquire:
                with self.assertRaises(probe.Refusal):
                    probe.bind_parent_scope(ready, config, props)
                acquire.assert_not_called()

    def test_parent_readiness_cannot_change_schema_name_path_or_boundary(self):
        for key, value in (("schema", "foreign"), ("name", "foreign.slice"), ("path", "/foreign.slice")):
            ready, config, props = fixtures()
            ready["owned_parent"][key] = value
            with self.subTest(key=key), mock.patch.object(probe, "OriginalCgroup") as acquire:
                with self.assertRaises(probe.Refusal):
                    probe.bind_parent_scope(ready, config, props)
                acquire.assert_not_called()
        for key, value in (("path", "/foreign.slice"), ("mount_options", ["rw"]),
                           ("events", {"populated": "0"}), ("write_open_errno", None)):
            ready, config, props = fixtures()
            ready["owned_parent"]["boundary"][key] = value
            with self.subTest(key=key), mock.patch.object(probe, "OriginalCgroup") as acquire:
                with self.assertRaises(probe.Refusal):
                    probe.bind_parent_scope(ready, config, props)
                acquire.assert_not_called()

    def test_zero_population_requires_the_retained_original_object(self):
        _, config, props = fixtures()
        observed = {"state": "retained_empty_original", "events": {"populated": "0"}}
        pin = types.SimpleNamespace(parent_invocation="b" * 32,
                                    observe_terminal=mock.Mock(return_value=observed))
        callback = mock.Mock()
        self.assertIs(probe.observe_parent_zero(pin, props, config, callback), observed)
        pin.observe_terminal.assert_called_once_with(record=callback)
        for value in ({"state": "removed_original_kernel_object"},
                      {"state": "retained_empty_original", "events": {"populated": "1"}},
                      {"state": "retained_empty_original", "events": {"populated": 0}}):
            pin.observe_terminal.return_value = value
            with self.subTest(value=value), self.assertRaises(probe.Refusal):
                probe.observe_parent_zero(pin, props, config, callback)

    def test_replaced_manager_is_refused_before_reading_parent_events(self):
        _, config, props = fixtures()
        pin = types.SimpleNamespace(parent_invocation="c" * 32, observe_terminal=mock.Mock())
        with self.assertRaises(probe.Refusal):
            probe.observe_parent_zero(pin, props, config, mock.Mock())
        pin.observe_terminal.assert_not_called()

    def test_stopped_parent_requires_original_kernel_removal_and_inactive_manager(self):
        _, config, props = fixtures()
        inactive = dict(props, ActiveState="inactive", SubState="dead", ControlGroup="", InvocationID="")
        removed = {"state": "removed_original_kernel_object"}
        pin = types.SimpleNamespace(parent_invocation="b" * 32,
                                    observe_terminal=mock.Mock(return_value=removed))
        callback = mock.Mock()
        observed = probe.observe_parent_removed(pin, inactive, config, callback)
        self.assertEqual(observed, {"original_cgroup": removed, "manager_representation": "synthesized_inactive"})
        pin.observe_terminal.assert_called_once_with(record=callback)
        self.assertEqual(probe.observe_parent_removed(pin, dict(inactive, InvocationID="b" * 32),
            config, callback)["manager_representation"], "inactive_original_invocation")
        pin.observe_terminal.return_value = {"state": "retained_empty_original", "events": {"populated": "0"}}
        with self.assertRaises(probe.Refusal):
            probe.observe_parent_removed(pin, inactive, config, callback)
        for key, value in (("InvocationID", "c" * 32), ("ControlGroup", "/replacement.slice"),
                           ("ActiveState", "active"), ("SubState", "active"), ("LoadState", "not-found"),
                           ("FragmentPath", "/run/foreign.slice"), ("SourcePath", "/foreign"),
                           ("DropInPaths", "/foreign.conf"), ("Transient", "yes")):
            pin.observe_terminal.reset_mock()
            with self.subTest(key=key), self.assertRaises(probe.Refusal):
                probe.observe_parent_removed(pin, dict(inactive, **{key: value}), config, callback)
            pin.observe_terminal.assert_not_called()

    def test_complete_parent_properties_refuse_omission_duplicate_and_nonzero_exit(self):
        _, config, props = fixtures()
        raw = "".join(key + "=" + value + "\n" for key, value in props.items()).encode()
        with mock.patch.object(probe, "command", return_value=({"exit": 0, "timed_out": False}, raw)):
            self.assertEqual(probe.show_parent(config, Path("/output"), {}, "parent"), props)
        for output, code in ((raw + b"Id=foreign\n", 0), (raw.split(b"\n", 1)[1], 0), (raw, 1)):
            with self.subTest(code=code, raw=output), mock.patch.object(probe, "command",
                    return_value=({"exit": code, "timed_out": False}, output)):
                with self.assertRaises(probe.Refusal):
                    probe.show_parent(config, Path("/output"), {}, "parent")

    def test_parent_terminal_samples_are_separate_complete_and_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {"terminal_observations": [{"original": True}]}
            for index in range(2):
                probe.record_parent_terminal_observation(root, report, {"read": index, "populated": "0"})
            self.assertEqual(report["terminal_observations"], [{"original": True}])
            for row in report["parent_terminal_observations"]:
                raw = (root / row["file"]).read_bytes()
                self.assertEqual(probe.sha(raw), row["sha256"])
                self.assertEqual(len(raw), row["bytes"])
            with self.assertRaises(probe.Refusal):
                probe.record_parent_terminal_observation(root, report, {"read": 3})
            with self.assertRaises(probe.Refusal):
                probe.record_parent_terminal_observation(root, {}, {"large": "x" * 32768})

    def test_ready_digest_binds_the_parent_scope_before_native_acknowledgement(self):
        ready, _, _ = fixtures()
        first = probe.binding_ack(ready, probe.sha(json.dumps(ready, sort_keys=True).encode()))
        changed = copy.deepcopy(ready)
        changed["owned_parent"]["boundary"]["inode"] += 1
        second = probe.binding_ack(changed, probe.sha(json.dumps(changed, sort_keys=True).encode()))
        self.assertNotEqual(first, second)

    def test_driver_requires_live_binding_two_zero_reads_and_original_cleanup(self):
        for scenario in ("zero", "removed", "replacement", "preexisting", "cleanup-live", "cleanup-replaced",
                         "cleanup-retained", "cleanup-foreign"):
            ready_base, config, parent_props = fixtures()
            original, _, _, _, _, service_props = legacy.fixtures()
            record, boundary = ready_base["context"], ready_base["cgroup_boundary"]
            first = dict(service_props, Description="Hepta component experiment " + TOKEN,
                         SubState="running", MainPID="31", ExecMainCode="0",
                         ControlGroup=record["cgroup_path"])
            exited = dict(first, SubState="exited", MainPID="0", ExecMainCode="1", ControlGroup="")
            child = mock.Mock(initial={"directory": {"device": 31, "inode": 6880}})
            child.observe_terminal.return_value = {"state": "removed_original_kernel_object"}
            parent = mock.Mock(initial={"directory": {"device": 31, "inode": 7900}})
            parent_reads = []

            def terminal(*, record):
                parent_reads.append(1)
                if len(parent_reads) == 3 and scenario in ("cleanup-live", "cleanup-replaced"):
                    record({"refusal": scenario})
                    raise probe.Refusal("original parent still live or replaced")
                observed = {"state": "retained_empty_original", "events": {"populated": "0"}}
                if scenario == "removed":
                    observed = {"state": "removed_original_kernel_object"}
                if len(parent_reads) == 4 and scenario != "cleanup-retained":
                    observed = {"state": "removed_original_kernel_object"}
                record({"actual_fixture_read": observed})
                return observed

            parent.observe_terminal.side_effect = terminal
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                runtime = root / "runtime"
                runtime.mkdir()
                output = root / "output"
                ready = {}

                def service(_unit, _output, _report, name, **kwargs):
                    if name in ("unit-before", "unit-after-stop"):
                        return {"LoadState": "not-found"}
                    if name == "unit-observation-0":
                        ready.update(copy.deepcopy(ready_base),
                                     config_sha256=probe.sha((output / "CONFIG.json").read_bytes()))
                        probe.save(output / "SUPERVISOR_READY.json", ready)
                        return first
                    if name == "unit-live-bound":
                        self.assertFalse((output / "ORIGINAL_BOUND.json").exists())
                        return first
                    if name == "unit-observation-1":
                        ack = json.loads((output / "ORIGINAL_BOUND.json").read_text())
                        probe.save(output / "SUPERVISOR.json", {**ready, "early_binding": ack,
                            "status": "COMPONENT_EXECUTED", "original_wait_complete": True,
                            "cleanup_errors": []})
                        return exited
                    if name in ("unit-retained", "unit-before-cleanup"):
                        return exited
                    raise AssertionError(name)

                def parent_show(_config, _output, _report, name, **kwargs):
                    if name == "parent-before":
                        return parent_props if scenario == "preexisting" else dict(parent_props,
                            ActiveState="inactive", SubState="dead", ControlGroup="", InvocationID="")
                    if name == "parent-after-stop":
                        return dict(parent_props, ActiveState="inactive", SubState="dead", ControlGroup="",
                                    InvocationID="c" * 32 if scenario == "cleanup-foreign" else "")
                    if name in ("parent-live", "parent-live-bound"):
                        self.assertFalse((output / "ORIGINAL_BOUND.json").exists())
                    if scenario == "replacement" and name in ("parent-retained", "parent-before-cleanup"):
                        return dict(parent_props, InvocationID="c" * 32)
                    return parent_props

                with mock.patch.dict(os.environ, {"RUNNER_TEMP": str(root), "ImageOS": "ubuntu24"}), \
                        mock.patch.object(probe, "hosted_admission"), \
                        mock.patch.object(probe, "bind_sources", return_value={"fixture": "unchanged"}), \
                        mock.patch.object(probe, "host_policy", return_value={"apparmor_enabled": "Y",
                            "restrict_unprivileged_userns": "1"}), \
                        mock.patch.object(probe, "context", return_value=original), \
                        mock.patch.object(probe, "process_identity", return_value=probe.expected_process_identity(record)), \
                        mock.patch.object(probe.os, "getuid", return_value=1001), \
                        mock.patch.object(probe.os, "getgid", return_value=1001), \
                        mock.patch.object(probe.uuid, "uuid4", return_value=types.SimpleNamespace(hex=TOKEN)), \
                        mock.patch.object(probe.time, "sleep"), \
                        mock.patch.object(probe, "OriginalCgroup", side_effect=[child, parent]), \
                        mock.patch.object(probe, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")), \
                        mock.patch.object(probe, "show", side_effect=service), \
                        mock.patch.object(probe, "show_parent", side_effect=parent_show), \
                        mock.patch.object(probe, "command", return_value=({"exit": 0, "timed_out": False}, b"")) as execute, \
                        contextlib.redirect_stdout(io.StringIO()):
                    result = probe.driver(runtime, "d" * 40, output, owned_parent=True)
                report = json.loads((output / "REPORT.json").read_text())
                self.assertEqual(result, int(scenario != "zero"), report.get("error"))
                self.assertTrue(all(report[name] is False for name in probe.flags()))
                names = [call.args[3] for call in execute.call_args_list]
                if scenario == "zero":
                    self.assertEqual(parent.observe_terminal.call_count, 4)
                    self.assertEqual(len(report["parent_terminal_observations"]), 2)
                    self.assertIn("parent_cleanup_observation", report)
                    self.assertIn("parent_removal_observation", report)
                    self.assertEqual(report["original_parent_after_cleanup"]["manager_representation"],
                                     "synthesized_inactive")
                    self.assertTrue(report["actual_owned_parent_zero_population_observed"])
                    self.assertTrue(report["original_parent_cleanup_complete"])
                    self.assertLess(names.index("stop-owned-unit"), names.index("stop-owned-parent"))
                elif scenario == "preexisting":
                    self.assertEqual(names, [])
                elif scenario == "replacement":
                    self.assertNotIn("stop-owned-parent", names)
                    self.assertNotIn("original_parent_cleanup_complete", report)
                elif scenario in ("cleanup-live", "cleanup-replaced"):
                    self.assertIn("stop-owned-unit", names)
                    self.assertNotIn("stop-owned-parent", names)
                    self.assertNotIn("original_parent_cleanup_complete", report)
                    self.assertEqual(len(report["parent_terminal_observations"]), 2)
                    self.assertIn("parent_cleanup_observation", report)
                elif scenario in ("cleanup-retained", "cleanup-foreign"):
                    self.assertIn("stop-owned-parent", names)
                    self.assertNotIn("original_parent_cleanup_complete", report)
                    self.assertTrue(report["actual_owned_parent_zero_population_observed"])
                    self.assertEqual(parent.observe_terminal.call_count, 4 if scenario == "cleanup-retained" else 3)
                else:
                    self.assertNotIn("actual_owned_parent_zero_population_observed", report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
