"""Small carrier controls only; never execute the original source26 or Worker."""
from pathlib import Path
import copy
import hashlib
import json
import os
import signal
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hia_joint_source26_hosted as h
import hia_joint_source26_owner as owner


class HostedSource26Controls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="source26-controller-only-")
        self.root = Path(self.temp.name).resolve()

    def tearDown(self):
        self.temp.cleanup()

    def context(self):
        return {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": h.REPOSITORY,
            "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/" + h.BRANCH,
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": "12", "GITHUB_SHA": "a" * 40}

    def ordinary(self, name="sample", raw=b"complete bytes\x00\xff", mode=0o644):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def test_exact_context_and_all_wrong_contexts(self):
        h.check_context(self.context())
        for key, value in (("GITHUB_ACTIONS", "false"), ("GITHUB_REPOSITORY", "x/y"),
                ("GITHUB_EVENT_NAME", "workflow_dispatch"), ("GITHUB_REF", "refs/heads/main"),
                ("GITHUB_RUN_ATTEMPT", "2"), ("GITHUB_RUN_ID", ""), ("GITHUB_SHA", "a" * 39)):
            with self.subTest(key=key):
                changed = self.context()
                changed[key] = value
                with self.assertRaises(h.Refusal):
                    h.check_context(changed)

    def test_new_resource_guards_are_explicit_and_complete(self):
        value = {"memory": {"MemAvailable": h.MIN_MEMORY}, "disk": {"free": h.MIN_DISK}}
        h.check_resources(value)
        for section, key in (("memory", "MemAvailable"), ("disk", "free")):
            changed = copy.deepcopy(value)
            changed[section][key] -= 1
            with self.assertRaises(h.Refusal):
                h.check_resources(changed)

    def test_full_regular_bytes_modes_and_git_identity(self):
        raw = b"all bytes including chunks\0" * 50000
        path = self.ordinary(raw=raw, mode=0o755)
        row = h.file_record(path)
        self.assertEqual(row["bytes"], len(raw))
        self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(row["git_blob"], hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
        self.assertEqual(row["mode"], "0755")
        self.assertEqual(set(row["native9"]), set(h.FIELDS))

    def test_symlink_and_hardlink_rejected(self):
        path = self.ordinary()
        symlink = self.root / "link"
        symlink.symlink_to(path)
        with self.assertRaises(h.Refusal):
            h.file_record(symlink)
        symlink.unlink()
        hardlink = self.root / "hard"
        os.link(path, hardlink)
        for item in (path, hardlink):
            with self.assertRaises(h.Refusal):
                h.file_record(item)

    def test_directory_symlink_rejected(self):
        source = self.root / "source"
        source.mkdir()
        (source / "escape").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(h.Refusal):
            h.frame(source)

    def test_atomic_replacement_with_same_bytes_changes_physical_frame(self):
        path = self.ordinary()
        before = h.file_record(path)
        replacement = self.ordinary("replacement", path.read_bytes())
        os.replace(replacement, path)
        after = h.file_record(path)
        self.assertEqual(h.portable({"x": before}), h.portable({"x": after}))
        self.assertNotEqual(before, after)

    def test_mid_read_mutation_is_rejected(self):
        path = self.ordinary(raw=b"a" * 100)
        real_read = os.read
        changed = False
        def read(fd, size):
            nonlocal changed
            block = real_read(fd, size)
            if block and not changed:
                changed = True
                path.write_bytes(b"b" * 100)
            return block
        with mock.patch.object(h.os, "read", side_effect=read):
            with self.assertRaises(h.Refusal):
                h.file_record(path)

    def test_complete_frame_and_mode_changes_are_retained(self):
        first = self.ordinary("a")
        self.ordinary("b", b"second")
        before = h.frame(self.root)
        self.assertEqual(set(before), {"a", "b"})
        first.chmod(0o755)
        after = h.frame(self.root)
        self.assertNotEqual(before, after)
        self.assertNotEqual(h.portable(before), h.portable(after))

    def test_git_source_requires_entire_blob_mode_domain(self):
        row = h.file_record(self.ordinary())
        raw = ("100644 blob " + row["git_blob"] + "\thia/a\0").encode()
        h.check_git_source({"a": row}, raw)
        for changed in (raw.replace(b"100644", b"100755"), raw + raw,
                raw.replace(row["git_blob"].encode(), b"f" * 40), raw.replace(b"hia/a", b"hia/b"), b""):
            with self.assertRaises(h.Refusal):
                h.check_git_source({"a": row}, changed)

    def test_cloud_exclusion_is_unique_exact_and_reversible(self):
        before = b"name: fixture\non:\n  push:\n    paths:\n      - x\n"
        insertion = ("  push:\n    branches-ignore:\n      - '" + h.BRANCH + "'\n    paths:\n").encode()
        after = before.replace(b"  push:\n    paths:\n", insertion)
        self.assertEqual(h.cloud_inverse(after), before)
        for value in (before, after + insertion, after.replace(h.BRANCH.encode(), b"other")):
            with self.assertRaises(h.Refusal):
                h.cloud_inverse(value)

    def test_carrier_delta_never_allows_product_modifications(self):
        raw = ("".join("A\t" + name + "\n" for name in h.ADDED_PATHS) + "M\t" + h.CLOUD + "\n").encode()
        h.validate_delta(raw)
        for changed in (raw + b"M\thia/authoring/current_registry_source_v2/source_controls.py\n",
                raw.replace(("A\t" + h.WORKFLOW).encode(), ("M\t" + h.WORKFLOW).encode()),
                raw + raw, raw.replace(("M\t" + h.CLOUD + "\n").encode(), b"")):
            with self.assertRaises(h.Refusal):
                h.validate_delta(changed)

    def test_original_entry_and_deadlines_are_not_selectable(self):
        source, fixture, donor = self.root / "hia", self.root / "history", self.root / "donor"
        self.assertEqual(h.source26_command("python", source, fixture), ["python", "-I", "-B",
            str(source / "authoring/current_registry_source_v2/source_controls.py"),
            "--historical-fixture", str(fixture / "MANIFEST.json")])
        self.assertEqual(h.fixture_command("python", source, fixture, donor), ["python", "-I", "-B",
            str(source / "authoring/current_registry_source_v2/integrate_source.py"), "--source", str(source),
            "--prepare-historical-fixture", str(fixture), "--historical-git-root", str(donor)])
        self.assertEqual((h.SOURCE_SECONDS, h.FIXTURE_SECONDS, h.GIT_SECONDS, h.CLEANUP_SECONDS), (9000, 90, 30, 3))

    def test_complete_nested_and_outer_counts_required(self):
        complete = b"Ran 16 tests in 2.0s\n\nOK\nouter ok\nRan 26 tests in 3.0s\n\nOK\n"
        self.assertTrue(h.suite_completion(complete)["passed"])
        for bad in (complete.replace(b"16 tests", b"15 tests"), complete.replace(b"26 tests", b"21 tests"),
                complete + b"FAILED (failures=1)\n", complete.replace(b"OK\nouter", b"OK (skipped=1)\nouter"),
                complete.split(b"outer")[0], complete + b"Ran 26 tests in 3.0s\nOK\n"):
            self.assertFalse(h.suite_completion(bad)["passed"])

    def test_environment_has_no_credential_or_loader_overrides(self):
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN":"secret", "GH_TOKEN":"secret", "GIT_SSH_COMMAND":"bad",
                "PYTHONPATH":"bad", "LD_PRELOAD":"bad", "SSH_AUTH_SOCK":"bad"}):
            env = h.clean_env(self.root)
        for key in ("GITHUB_TOKEN", "GH_TOKEN", "GIT_SSH_COMMAND", "PYTHONPATH", "LD_PRELOAD", "SSH_AUTH_SOCK"):
            self.assertNotIn(key, env)
        self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/dev/null")

    def test_complete_manifest_and_all_old_workflows_are_locked(self):
        raw = (HERE / "hia_joint_source26_inputs.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), h.INPUTS_SHA256)
        manifest = json.loads(raw)
        self.assertEqual(len(manifest["hia"]), 5075)
        self.assertEqual(sum(x["bytes"] for x in manifest["hia"].values()), 279607652)
        self.assertEqual(len(manifest["top_level_methods"]), 26)
        self.assertEqual(manifest["nested_predecessor_methods"], 16)
        raw = (HERE / "hia_joint_source26_old_workflows.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), h.AUDIT_SHA256)
        audit = json.loads(raw)
        self.assertEqual(len(audit["workflows"]), 32)
        self.assertEqual(sum(x["identity"]["bytes"] for x in audit["workflows"]), 437270)
        self.assertTrue(all(x["new_branch_push_eligible"] is False for x in audit["workflows"]))
        self.assertEqual(sum(x["edit"] == "byte identical" for x in audit["workflows"]), 31)

    def test_success_and_failure_owner_keep_full_streams(self):
        for code in (0, 7):
            out = self.root / ("exit" + str(code))
            result = owner.run(out, "control", [sys.executable, "-I", "-B", "-c",
                "import sys;sys.stdout.write('out');sys.stderr.write('err');raise SystemExit("+str(code)+")"],
                5, cwd=self.root, env=h.clean_env(self.root))
            self.assertEqual(result["passed"], code == 0)
            self.assertEqual(result["returncode"], code)
            self.assertTrue(result["echild"] and result["leader_reaped"])
            self.assertFalse(result["remaining_owned"] or result["group_remaining"])
            self.assertEqual((out / "control.stdout").read_bytes(), b"out")
            self.assertEqual((out / "control.stderr").read_bytes(), b"err")

    def test_timeout_reaps_term_resistant_child_and_grandchild(self):
        out = self.root / "timeout"
        child = "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)"
        code = ("import signal,subprocess,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
                "p=subprocess.Popen([sys.executable,'-I','-B','-c'," + repr(child) + "]);"
                "print(p.pid,flush=True);time.sleep(60)")
        result = owner.run(out, "control", [sys.executable, "-I", "-B", "-c", code],
                           1, cwd=self.root, env=h.clean_env(self.root))
        self.assertTrue(result["timed_out"])
        self.assertFalse(result["passed"])
        self.assertTrue(result["leader_reaped"] and result["echild"])
        self.assertFalse(result["remaining_owned"] or result["group_remaining"])
        self.assertIn(signal.SIGKILL, [x["signal"] for x in result["signals"]])
        grandchild = int((out / "control.stdout").read_text().strip())
        self.assertIn(str(grandchild), json.loads((out / "control.json").read_text())["known_birth_ticks"])
        self.assertFalse(Path('/proc', str(grandchild)).exists())

    def test_an_existing_stage_cannot_be_replayed(self):
        out = self.root / "existing"
        out.mkdir()
        (out / "control.started.json").write_text('{}')
        with mock.patch.object(owner.subprocess, "Popen", side_effect=AssertionError("must not spawn")):
            with self.assertRaises(RuntimeError):
                owner.run(out, "control", ["unused"], 1, cwd=self.root, env={})

    def test_complete_outside_copy_is_exact_independent_and_create_only(self):
        carrier, target = self.root / "carrier", self.root / "runtime"
        (carrier / "nested").mkdir(parents=True)
        target.mkdir()
        (carrier / "nested/complete.bin").write_bytes(b"binary\x00\xff" * 140000)
        (carrier / "nested/complete.bin").chmod(0o755)
        (carrier / "empty").write_bytes(b"")
        (carrier / "empty").chmod(0o644)
        names = ["empty", "nested/complete.bin"]
        before = h.outside_frame(carrier, names)
        expected = h.portable(before)
        copied = h.copy_outside_sources(carrier, target, expected, before)
        self.assertEqual(h.portable(copied), expected)
        self.assertEqual(h.outside_frame(carrier, names), before)
        for name in names:
            self.assertEqual((target / name).read_bytes(), (carrier / name).read_bytes())
            self.assertNotEqual((copied[name]["native9"]["st_dev"], copied[name]["native9"]["st_ino"]),
                                (before[name]["native9"]["st_dev"], before[name]["native9"]["st_ino"]))
        with self.assertRaises(FileExistsError):
            h.copy_outside_sources(carrier, target, expected, before)
        manifest = json.loads((HERE / "hia_joint_source26_inputs.json").read_bytes())
        self.assertEqual(len(manifest["outside_hia"]), 43)
        self.assertEqual(manifest["materialized_outside_hia"], sorted(manifest["outside_hia"]))
        self.assertIn("config/hia-source-pair.json", manifest["outside_hia"])
        self.assertIn("config/hia-product-ancestry.json", manifest["outside_hia"])
        domain = manifest["hia"]["authoring/public_process_list_page_native_v1/SOURCE_DOMAIN.json"]
        self.assertEqual(manifest["pagination_source_domain"], {key: domain[key] for key in ("bytes", "sha256")})

    def test_outside_copy_rejects_noncanonical_missing_and_aliased_sources(self):
        carrier = self.root / "carrier"
        carrier.mkdir()
        (carrier / "a").write_bytes(b"same complete source")
        for names in [[""], ["."], ["../a"], ["/a"], ["a", "a"], ["d/../a"], ["d//a"], ["a/"], [0]]:
            with self.subTest(names=names), self.assertRaises(h.Refusal):
                h.outside_frame(carrier, names)
        with self.assertRaises(FileNotFoundError):
            h.outside_frame(carrier, ["missing"])
        (carrier / "actual").mkdir()
        (carrier / "actual/b").write_bytes(b"inside actual directory")
        (carrier / "alias").symlink_to(carrier / "actual", target_is_directory=True)
        with self.assertRaises(h.Refusal):
            h.outside_frame(carrier, ["alias/b"])
        (carrier / "link").symlink_to(carrier / "a")
        with self.assertRaises(h.Refusal):
            h.outside_frame(carrier, ["link"])
        os.link(carrier / "a", carrier / "hard")
        for name in ("a", "hard"):
            with self.subTest(name=name), self.assertRaises(h.Refusal):
                h.outside_frame(carrier, [name])

    def test_outside_copy_rejects_wrong_pins_and_mid_copy_change_and_retains_after_identity(self):
        carrier = self.root / "carrier"
        carrier.mkdir()
        path = carrier / "a"
        path.write_bytes(b"a" * 100)
        path.chmod(0o644)
        before = h.outside_frame(carrier, ["a"])
        expected = h.portable(before)
        for key, value in (("sha256", "f" * 64), ("bytes", 101), ("mode", "0755")):
            target = self.root / ("wrong-" + key)
            target.mkdir()
            wrong = copy.deepcopy(expected)
            wrong["a"][key] = value
            with self.subTest(key=key), self.assertRaises(h.Refusal):
                h.copy_outside_sources(carrier, target, wrong, before)
            self.assertEqual(list(target.iterdir()), [])
        target = self.root / "mutated"
        target.mkdir()
        real_write = os.write
        changed = False
        def write(fd, block):
            nonlocal changed
            count = real_write(fd, block)
            if not changed:
                changed = True
                path.write_bytes(b"b" * 100)
            return count
        with mock.patch.object(h.os, "write", side_effect=write), self.assertRaises(h.Refusal):
            h.copy_outside_sources(carrier, target, expected, before)
        self.assertTrue(changed)
        before = h.outside_frame(carrier, ["a"])
        expected = h.portable(before)
        target = self.root / "complete"
        target.mkdir()
        copied = h.copy_outside_sources(carrier, target, expected, before)
        (target / "a").write_bytes((target / "a").read_bytes())
        after = h.outside_frame(target, ["a"])
        self.assertEqual(h.portable(after), expected)
        self.assertNotEqual(copied, after)


if __name__ == "__main__":
    unittest.main(verbosity=2)
