#!/usr/bin/env python3
"""Finite metadata controls for the additional source gate; no host or project."""
from __future__ import annotations
import ast
import copy
import importlib.util
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
spec = importlib.util.spec_from_file_location("_additional_gate_controls", HERE / "hia_main_source_controls.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

def formal_reader():
    path = ROOT / "scripts/hia_release_formal.py"
    tree = ast.parse(path.read_bytes(), str(path))
    chosen = [node for node in tree.body if isinstance(node, ast.FunctionDef)
              and node.name in ("original_path", "admit_owner")]
    if len(chosen) != 2:
        raise ValueError("two unchanged formal metadata functions required")
    def original_regular(path, limit=16 << 20):
        return gate.regular(path, limit)[0]
    namespace = {"require": gate.require, "regular": original_regular,
                 "pin": lambda raw: {k: gate.pin(raw)[k] for k in ("bytes", "sha256")},
                 "release": types.SimpleNamespace(decode=gate.decode),
                 "Path": Path, "stat": stat, "os": os}
    exec(compile(ast.Module(body=chosen, type_ignores=[]), str(path), "exec"), namespace)
    return types.SimpleNamespace(admit_owner=namespace["admit_owner"])

def shortpin(raw):
    return {key: gate.pin(raw)[key] for key in ("bytes", "sha256")}

class AdditionalSourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-main-gate-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = gate.decode((HERE / "hia_main_source_controls.json").read_bytes())
        self.deadline = time.monotonic() + 20

    def put(self, name, raw=b"original\n", mode=0o600):
        path = self.root / name
        gate.write_new(path, raw, mode)
        return path

    def config_file(self, data):
        return self.put("config.json", gate.encode(data))

    def events(self):
        return {"schema": gate.SCHEMA + ".events", "exit_code": 0, "error": None,
                "events": [{"event": event, "id": "__main__.Sample.test_ok", "at_ns": index + 1}
                           for index, event in enumerate(("start", "success", "stop"))]}

    def observe_process(self, script, events):
        return subprocess.run([sys.executable, "-I", "-B", str(HERE / "hia_main_source_controls.py"),
                               "--observe", str(script), "--events", str(events)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=10).returncode

    def archive(self, members):
        path = self.root / "source.tar"
        with tarfile.open(path, "w") as writer:
            for name, kind, body in members:
                item = tarfile.TarInfo(name)
                item.type = kind
                item.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
                if kind == tarfile.SYMTYPE:
                    item.linkname = "../foreign"
                if kind == tarfile.REGTYPE:
                    item.size = len(body)
                    writer.addfile(item, io.BytesIO(body))
                else:
                    writer.addfile(item)
        return path

    def entries(self):
        return {"hia/a.py": {"mode": "100644", "git_blob": gate.pin(b"data\n")["git_blob"]}}

    def owner_fixture(self):
        runtime = self.root / "runtime"
        core = self.root / "core"
        output = self.root / "generation"
        runtime.mkdir();core.mkdir();output.mkdir()
        implementation = runtime / "scripts/hia_release_formal_owner.py"
        gate.write_new(implementation, b"# inert metadata fixture; never executed\n", 0o644)
        factory_path = runtime / ".github/scripts/hia_cloud_source_pair.py"
        gate.write_new(factory_path, b"# inert metadata fixture; never executed\n", 0o644)
        factory = types.SimpleNamespace(__file__=str(factory_path))
        source_rows = {"scripts/hia_release_formal_owner.py": shortpin(implementation.read_bytes())}
        owners = []
        for index, action in enumerate(("generate", "controls", "source-controls"), 1):
            number = format(index, "03d")
            paths = {key: "owners/" + number + suffix for key, suffix in (
                ("request", ".request.json"), ("receipt", ".json"), ("stdout", ".stdout"), ("stderr", ".stderr"))}
            deadline_ns = 1000000000000 + index * 200000000000
            command = [sys.executable, "-I", "-B", str(factory_path),
                       "--child", action, "--runtime", str(runtime), "--core", str(core),
                       "--output-parent", str(output), "--deadline-ns", str(deadline_ns)]
            script = ("set -euo pipefail\n" + gate.shlex.join(command) + "\n").encode()
            row = {"index": index, "name": "Prospective cloud " + action, "env": {},
                   "script": "steps/" + number + ".sh",
                   "stdout": "logs/" + number + ".stdout", "stderr": "logs/" + number + ".stderr",
                   "run": shortpin(script), "returncode": 0, "error": None,
                   "interrupted": False, "leader_reaped": True, "observed_echild": True,
                   "group_remaining": False, "elapsed_seconds": 0.1}
            gate.write_new(output / row["script"], script)
            streams = {}
            for fd, name in enumerate(("stdout", "stderr"), 3):
                path = output / row[name]
                gate.write_new(path, b"actual inert output\n" if name == "stdout" else b"")
                st = path.stat()
                streams[name] = {"fd": fd, "dev": st.st_dev, "ino": st.st_ino,
                                 "mode": st.st_mode, "size": 0, "nlink": st.st_nlink}
                gate.write_new(output / paths[name], b"")
            parent, supervisor, leader = 200, 300 + index, 400 + index
            started_ns = deadline_ns - 1000000000
            request = {"schema": "hepta.runtime.release-formal-step-owner.v1",
                       "command": ["/usr/bin/bash", "-e", str(output / row["script"])],
                       "cwd": str(runtime), "script": {"path": str(output / row["script"]), **shortpin(script)},
                       "streams": streams, "parent_pid": parent, "started_ns": started_ns,
                       "deadline_ns": deadline_ns, "cleanup_seconds": 3,
                       "implementation": {"path": str(implementation), **shortpin(implementation.read_bytes())},
                       "receipt_path": str(output / paths["receipt"])}
            request_raw = gate.encode(request)
            identity = {"pid": leader, "ppid": supervisor, "pgid": supervisor,
                        "sid": supervisor, "start_ticks": 90 + index}
            result = {"schema": request["schema"], "status": "OWNED_FORMAL_STEP_COMPLETED",
                      "supervisor_pid": supervisor, "parent_pid": parent, "qualification_pid": leader,
                      "qualification_started": True, "returncode": 0,
                      "exit_observed_before_deadline": True, "timed_out": False,
                      "interrupted_signals": [], "subreaper_enabled": True, "event_overflow": False,
                      "direct_and_adopted_children": [identity], "owner_error": None,
                      "historical_descendant_inventory_complete": False,
                      "receipt_authorizes_execution": False,
                      "cleanup": {"complete": True, "observed_echild": True, "leader_reaped": True,
                                  "deadline_exceeded": False, "errors": [], "remaining_direct_children": [],
                                  "elapsed_ns": 100},
                      "request_sha256": shortpin(request_raw)["sha256"],
                      "implementation": request["implementation"], "script": request["script"],
                      "deadline_ns": deadline_ns, "cleanup_seconds": 3,
                      "events": [
                          {"kind": "qualification_started", "pid": leader, "monotonic_ns": started_ns + 1},
                          {"kind": "owned_child_observed", **identity, "monotonic_ns": started_ns + 2},
                          {"kind": "qualification_exit_observed", "pid": leader,
                           "si_code": os.CLD_EXITED, "si_status": 0, "monotonic_ns": started_ns + 3},
                          {"kind": "owned_child_reaped", "pid": leader, "start_ticks": identity["start_ticks"],
                           "returncode": 0, "monotonic_ns": started_ns + 4}]}
            result_raw = gate.encode(result)
            gate.write_new(output / paths["request"], request_raw)
            gate.write_new(output / paths["receipt"], result_raw)
            row["owner"] = {**paths, "supervisor_pid": supervisor, "supervisor_returncode": 0,
                            "request_pin": shortpin(request_raw), "receipt_pin": shortpin(result_raw)}
            owners.append(row)
        return formal_reader(), factory, runtime, core, output, {"owners": owners}, source_rows

    def rewrite_record(self, fixture, index, kind, update):
        output, report = fixture[4], fixture[5]
        row = report["owners"][index]
        path = output / row["owner"][kind]
        value = gate.decode(path.read_bytes())
        update(value)
        raw = gate.encode(value)
        path.write_bytes(raw)
        row["owner"][kind + "_pin"] = shortpin(raw)

    def test_exact_nine_suites_preserve_133_and_nested16(self):
        config, _ = gate.checked_config(HERE / "hia_main_source_controls.json")
        self.assertEqual(sum(config["suite_counts"].values()), 133)
        self.assertEqual(sum(map(len, config["suite_ids"].values())), 149)
        self.assertEqual(config["suite_counts"]["historical-main20"], 20)
        self.assertEqual(config["owner_seconds"], 180)
        self.assertEqual(config["cleanup_seconds"], 3)

    def test_float_count_does_not_equal_original_integer(self):
        self.config["suite_counts"]["historical-main20"] = 20.0
        with self.assertRaises(ValueError):
            gate.checked_config(self.config_file(self.config))

    def test_duplicate_method_id_is_refused(self):
        ids = self.config["suite_ids"]["source-witness"]
        ids[-1] = ids[0]
        with self.assertRaises(ValueError):
            gate.checked_config(self.config_file(self.config))

    def test_source_pin_cannot_escape_current_tree(self):
        value = next(iter(self.config["source_pins"].values()))
        self.config["source_pins"]["../foreign"] = value
        with self.assertRaises(ValueError):
            gate.checked_config(self.config_file(self.config))

    def test_complete_source_pin_detects_changed_bytes(self):
        path = self.put("a", b"aaa", 0o644)
        expected = {**gate.pin(b"aaa"), "mode": 0o644}
        self.assertEqual(gate.checked_source(self.root, "a", expected), b"aaa")
        path.write_bytes(b"bbb")
        with self.assertRaises(ValueError):
            gate.checked_source(self.root, "a", expected)

    def test_hardlink_and_symlink_inputs_are_refused(self):
        path = self.put("a")
        os.link(path, self.root / "hard")
        with self.assertRaises(ValueError):
            gate.regular(path)
        (self.root / "hard").unlink()
        (self.root / "alias").symlink_to(path)
        with self.assertRaises(ValueError):
            gate.regular(self.root / "alias")

    def test_missing_inventory_root_is_not_empty_success(self):
        with self.assertRaises(FileNotFoundError):
            gate.tree_inventory(self.root / "missing", self.deadline)

    def test_same_bytes_replacement_changes_complete_inventory(self):
        path = self.put("a")
        before = gate.tree_inventory(self.root, self.deadline)
        replacement = self.put("replacement", path.read_bytes())
        os.replace(replacement, path)
        self.assertNotEqual(gate.tree_inventory(self.root, self.deadline), before)

    def test_read_time_mutation_is_refused(self):
        path = self.put("a", b"original")
        actual_read = os.read
        changed = []
        def mutate(fd, amount):
            raw = actual_read(fd, amount)
            if raw and not changed:
                changed.append(True);path.write_bytes(b"mutation")
            return raw
        with mock.patch.object(gate.os, "read", side_effect=mutate):
            with self.assertRaises(ValueError):
                gate.regular(path)

    def test_private_new_modes_are_exact_under_restrictive_umask(self):
        previous = os.umask(0o077)
        try:
            path = self.put("source", b"x", 0o644)
        finally:
            os.umask(previous)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_new_output_never_overwrites_existing_original(self):
        path = self.put("a")
        with self.assertRaises(FileExistsError):
            gate.write_new(path, b"new")
        self.assertEqual(path.read_bytes(), b"original\n")

    def test_git_tree_rejects_alias_modes_duplicates_and_traversal(self):
        oid = gate.pin(b"x")["git_blob"]
        good = f"100644 blob {oid}\thia/a\0".encode()
        self.assertEqual(list(gate.tree_entries(good, "hia")), ["hia/a"])
        for raw in (good + good, good.replace(b"100644", b"120000"),
                    good.replace(b"hia/a", b"hia/../a")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                gate.tree_entries(raw, "hia")

    def test_actual_git_archive_preserves_full_bytes_and_modes(self):
        repo = self.root / "repo";repo.mkdir()
        env = gate.git_environment()
        def git(*args):
            return subprocess.run(["git", "-C", str(repo), *args], env=env, check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10).stdout
        git("init", "-q")
        gate.write_new(repo / "hia/a", b"ordinary\n", 0o644)
        gate.write_new(repo / "hia/sub/b", b"executable\n", 0o755)
        git("add", "hia")
        env.update(GIT_AUTHOR_NAME="Metadata fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                   GIT_COMMITTER_NAME="Metadata fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")
        git("commit", "-qm", "inert metadata only")
        entries = gate.tree_entries(git("ls-tree", "-r", "-z", "HEAD", "--", "hia"), "hia")
        archive = self.root / "source.tar"
        git("-c", "tar.umask=0022", "archive", "--format=tar", "--output=" + str(archive), "HEAD", "hia")
        rows = gate.unpack_exact_tar(archive, self.root / "copy", entries, self.deadline)
        self.assertEqual(set(rows), set(entries))
        self.assertEqual((self.root / "copy/hia/a").read_bytes(), b"ordinary\n")
        self.assertEqual(stat.S_IMODE((self.root / "copy/hia/sub/b").stat().st_mode), 0o755)

    def test_tar_rejects_unlisted_empty_directory(self):
        archive = self.archive([("hia", tarfile.DIRTYPE, b""), ("hia/a.py", tarfile.REGTYPE, b"data\n"),
                                ("hia/extra", tarfile.DIRTYPE, b"")])
        with self.assertRaises(ValueError):
            gate.unpack_exact_tar(archive, self.root / "copy", self.entries(), self.deadline)

    def test_tar_rejects_foreign_body_and_duplicate_member(self):
        for index, members in enumerate((
            [("hia", tarfile.DIRTYPE, b""), ("hia/a.py", tarfile.REGTYPE, b"evil\n")],
            [("hia", tarfile.DIRTYPE, b""), ("hia/a.py", tarfile.REGTYPE, b"data\n"),
             ("hia/a.py", tarfile.REGTYPE, b"data\n")])):
            with self.subTest(index=index):
                archive = self.archive(members)
                with self.assertRaises(ValueError):
                    gate.unpack_exact_tar(archive, self.root / ("copy" + str(index)), self.entries(), self.deadline)
                archive.unlink()

    def test_tar_rejects_symlink_and_missing_directory_headers(self):
        for index, members in enumerate((
            [("hia", tarfile.DIRTYPE, b""), ("hia/a.py", tarfile.SYMTYPE, b"")],
            [("hia/a.py", tarfile.REGTYPE, b"data\n")])):
            archive = self.archive(members)
            with self.subTest(index=index), self.assertRaises(ValueError):
                gate.unpack_exact_tar(archive, self.root / ("copy" + str(index)), self.entries(), self.deadline)
            archive.unlink()

    def test_expired_git_deadline_records_zero_launch_and_empty_streams(self):
        with mock.patch.object(gate.subprocess, "run") as launch:
            with self.assertRaises(ValueError):
                gate.git_read(self.root, ["status"], self.root / "out", "expired", time.monotonic() - 1)
        launch.assert_not_called()
        directory = self.root / "out/git/expired"
        result = gate.decode((directory / "RESULT.json").read_bytes())
        self.assertIsNone(result["returncode"])
        self.assertFalse(result["timed_out"])
        self.assertTrue(result["error"].startswith("ValueError:"))
        self.assertEqual((directory / "stdout").read_bytes(), b"")

    def test_git_timeout_preserves_original_partial_streams(self):
        timeout = subprocess.TimeoutExpired(["git"], 0.1, output=b"partial", stderr=b"diagnostic")
        with mock.patch.object(gate.subprocess, "run", side_effect=timeout):
            with self.assertRaises(subprocess.TimeoutExpired):
                gate.git_read(self.root, ["status"], self.root / "out", "timeout", self.deadline)
        directory = self.root / "out/git/timeout"
        result = gate.decode((directory / "RESULT.json").read_bytes())
        self.assertTrue(result["timed_out"])
        self.assertEqual((directory / "stdout").read_bytes(), b"partial")
        self.assertEqual((directory / "stderr").read_bytes(), b"diagnostic")

    def test_original_unittest_observation_preserves_real_success(self):
        script = self.put("original.py", b"import unittest\nclass Sample(unittest.TestCase):\n def test_ok(self): self.assertEqual(2+2,4)\nif __name__=='__main__': unittest.main()\n")
        events = self.root / "events.json"
        self.assertEqual(self.observe_process(script, events), 0)
        gate.admit_events(events.read_bytes(), ["__main__.Sample.test_ok"], 1)
        self.assertEqual(len(gate.decode(events.read_bytes())["events"]), 3)

    def test_original_unittest_failure_is_not_transformed_to_success(self):
        script = self.put("original.py", b"import unittest\nclass Sample(unittest.TestCase):\n def test_ok(self): self.fail('original failure')\nif __name__=='__main__': unittest.main()\n")
        events = self.root / "events.json"
        self.assertEqual(self.observe_process(script, events), 1)
        with self.assertRaises(ValueError):
            gate.admit_events(events.read_bytes(), ["__main__.Sample.test_ok"], 1)

    def test_original_skip_cannot_supply_a_passing_method(self):
        script = self.put("original.py", b"import unittest\nclass Sample(unittest.TestCase):\n @unittest.skip('inert')\n def test_ok(self): pass\nif __name__=='__main__': unittest.main()\n")
        events = self.root / "events.json"
        self.assertEqual(self.observe_process(script, events), 0)
        with self.assertRaises(ValueError):
            gate.admit_events(events.read_bytes(), ["__main__.Sample.test_ok"], 1)

    def test_event_reader_rejects_boolean_exit_duplicate_missing_and_reversed_time(self):
        original = self.events()
        gate.admit_events(gate.encode(original), ["__main__.Sample.test_ok"], 1)
        mutations = []
        value = copy.deepcopy(original);value["exit_code"] = False;mutations.append(value)
        value = copy.deepcopy(original);value["events"].append(value["events"][0]);mutations.append(value)
        value = copy.deepcopy(original);value["events"].pop();mutations.append(value)
        value = copy.deepcopy(original);value["events"][-1]["at_ns"] = 1;mutations.append(value)
        for index, value in enumerate(mutations):
            with self.subTest(index=index), self.assertRaises(ValueError):
                gate.admit_events(gate.encode(value), ["__main__.Sample.test_ok"], 1)

    def test_nine_original_invocations_retain_closed_caps_and_separate_views(self):
        specs = gate.suite_plan(Path("/runtime"), Path("/core"), Path("/work"), Path("/history"))
        self.assertEqual(tuple(s[0] for s in specs), gate.SOURCE_SUITES)
        self.assertEqual([s[3] for s in specs], [180,60,60,60,60,180,180,180,180])
        self.assertTrue(str(specs[0][1]).startswith("/work/main0445/"))
        self.assertTrue(str(specs[7][1]).startswith("/work/inverse0625/"))
        self.assertEqual(specs[5][2], ["--hepta-source", "/core"])

    def test_every_future_is_collected_after_one_original_failure(self):
        specs = gate.suite_plan(Path("/runtime"), Path("/core"), Path("/work"), Path("/history"))
        completed = []
        def original(factory, root, output, spec, deadline, config):
            self.assertEqual(deadline, self.deadline)
            time.sleep(0.002)
            completed.append(spec[0])
            if spec[0] == "historical-main20":
                raise ValueError("original failure")
            return {"label": spec[0]}
        with mock.patch.object(gate, "run_suite", side_effect=original):
            results, errors = gate.run_all_suites(None, self.root, self.root, specs, self.deadline, {})
        self.assertEqual(set(completed), set(gate.SOURCE_SUITES))
        self.assertEqual(len(results), 8)
        self.assertEqual(errors, [{"label":"historical-main20","error":"ValueError: original failure"}])

    def test_event_scope_is_each_lifecycle_and_full_set_not_cross_method_sort(self):
        first = self.events()
        other = copy.deepcopy(first["events"])
        for index, event in enumerate(other):
            event["id"] = "__main__.Sample.test_before"
            event["at_ns"] = index + 4
        first["events"].extend(other)
        admitted = gate.admit_events(gate.encode(first),
            ["__main__.Sample.test_before", "__main__.Sample.test_ok"], 2)
        self.assertEqual([event["id"] for event in admitted["events"][::3]],
                         ["__main__.Sample.test_ok", "__main__.Sample.test_before"])

    def test_original_owner_full_protocol_and_actual_stream_identity_admit(self):
        fixture = self.owner_fixture()
        result = gate.admit_original_owners(*fixture)
        self.assertEqual([r["action"] for r in result], ["generate", "controls", "source-controls"])
        self.assertTrue(all(len(r["files"]) == 7 for r in result))

    def test_owner_truthy_success_and_incomplete_cleanup_are_refused(self):
        fixture = self.owner_fixture()
        original = (fixture[4] / fixture[5]["owners"][0]["owner"]["receipt"]).read_bytes()
        for field, value in (("returncode", False), ("timed_out", True), ("exit_observed_before_deadline", False)):
            self.rewrite_record(fixture, 0, "receipt", lambda row: row.update({field: value}))
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate.admit_original_owners(*fixture)
            path = fixture[4] / fixture[5]["owners"][0]["owner"]["receipt"]
            path.write_bytes(original);fixture[5]["owners"][0]["owner"]["receipt_pin"] = shortpin(original)
        self.rewrite_record(fixture, 0, "receipt", lambda row: row["cleanup"].update(complete=False))
        with self.assertRaises(ValueError):
            gate.admit_original_owners(*fixture)

    def test_complete_owner_swap_does_not_change_action_identity(self):
        fixture = self.owner_fixture()
        owners = fixture[5]["owners"]
        owners[0], owners[2] = owners[2], owners[0]
        with self.assertRaises(ValueError):
            gate.admit_original_owners(*fixture)

    def test_rehashed_different_script_is_not_original_factory_action(self):
        fixture = self.owner_fixture()
        row = fixture[5]["owners"][0]
        script = b"set -euo pipefail\ntrue\n"
        (fixture[4] / row["script"]).write_bytes(script)
        row["run"] = shortpin(script)
        self.rewrite_record(fixture, 0, "request", lambda value: value.update(script={"path":str(fixture[4]/row["script"]),**shortpin(script)}))
        request = gate.decode((fixture[4] / row["owner"]["request"]).read_bytes())
        self.rewrite_record(fixture, 0, "receipt", lambda value: value.update(
            script=request["script"], request_sha256=row["owner"]["request_pin"]["sha256"]))
        with self.assertRaisesRegex(ValueError, "exact factory command"):
            gate.admit_original_owners(*fixture)

    def test_replaced_original_stream_with_same_bytes_is_refused(self):
        fixture = self.owner_fixture()
        path = fixture[4] / fixture[5]["owners"][0]["stdout"]
        fresh = self.put("stream-replacement", path.read_bytes())
        os.replace(fresh, path)
        with self.assertRaisesRegex(ValueError, "descriptor was replaced"):
            gate.admit_original_owners(*fixture)

    def test_receipt_from_another_request_is_refused(self):
        fixture = self.owner_fixture()
        self.rewrite_record(fixture, 0, "receipt", lambda value: value.update(request_sha256="0"*64))
        with self.assertRaises(ValueError):
            gate.admit_original_owners(*fixture)

    def test_dependency_manifest_uses_actual_generated_full_bytes(self):
        runtime = self.root / "runtime";core = self.root / "core"
        runtime.mkdir();core.mkdir()
        domains = []
        for directory, names in ((runtime, gate.RUNTIME_DYNAMIC_INPUTS), (core, gate.CORE_DYNAMIC_INPUTS)):
            rows = {}
            for name in names:
                raw = name.encode()
                gate.write_new(directory/name, raw, 0o644)
                rows[name] = {**shortpin(raw), "actual_git_blob":gate.pin(raw)["git_blob"], "mode":"100644"}
            domains.append(rows)
        result = gate.dynamic_dependencies(runtime, core, *domains)
        self.assertEqual(len(result["core"]), 1)
        (core/gate.CORE_DYNAMIC_INPUTS[0]).write_bytes(b"foreign")
        with self.assertRaises(ValueError):
            gate.dynamic_dependencies(runtime, core, *domains)

    def report(self):
        return {"schema":gate.SCHEMA,"status":"PASS_ADDITIONAL_MAIN_SOURCE_CONTROLS",
                "runtime":"0"*40,"elapsed_seconds":0.1,"error":None,"closure":[]}

    def test_final_flush_deadline_refuses_prepared_success(self):
        report = self.report()
        class Late(io.StringIO):
            def flush(inner):
                time.sleep(0.03)
        with mock.patch.object(sys, "stdout", Late()):
            result = gate.publish_report(self.root, report, time.monotonic()+0.02, time.monotonic())
        self.assertEqual(result, 1)
        self.assertEqual(gate.decode((self.root/"PUBLICATION_ERROR.json").read_bytes())["status"], "FAIL")

    def test_final_flush_cannot_mutate_original_stream(self):
        stream = self.put("stream", b"before")
        class Mutate(io.StringIO):
            def flush(inner):
                stream.write_bytes(b"after!")
        with mock.patch.object(sys, "stdout", Mutate()):
            result = gate.publish_report(self.root, self.report(), self.deadline, time.monotonic())
        self.assertEqual(result, 1)
        self.assertIn("changed during final output", (self.root/"PUBLICATION_ERROR.json").read_text())

    def test_final_complete_evidence_readback_can_close(self):
        self.put("stream", b"retained")
        with mock.patch.object(sys, "stdout", io.StringIO()):
            result = gate.publish_report(self.root, self.report(), self.deadline, time.monotonic())
        self.assertEqual(result, 0)
        self.assertFalse((self.root/"PUBLICATION_ERROR.json").exists())

    def test_workflow_keeps_added_stage_before_original_always_artifact(self):
        raw = (ROOT/".github/workflows/hia-cloud-source-pair.yml").read_text()
        invoke = "      - name: Check additional current witnesses and retained main source controls\n"
        retain = "      - name: Retain every original owner, source row and generated output\n"
        self.assertEqual(raw.count(invoke), 1)
        self.assertLess(raw.index(invoke), raw.index(retain))
        self.assertIn("timeout-minutes: 15", raw)
        block = raw[raw.index(invoke):raw.index(retain)]
        self.assertIn("python -I -B runtime/.github/scripts/hia_main_source_controls.py", block)
        self.assertNotIn("continue-on-error", block)
        self.assertIn("set -euo pipefail", block)
        self.assertIn('tee "$RUNNER_TEMP/hia-cloud-pair/additional-source-controls.log"', block)

if __name__ == "__main__":
    unittest.main(verbosity=2)
