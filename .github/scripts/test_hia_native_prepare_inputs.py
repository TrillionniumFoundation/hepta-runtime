"""Actual owned overlap, captured-source and original Debian-package controls."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PATH = ROOT / ".github/scripts/hia_native_prepare_inputs.py"
owner = types.ModuleType("hia_native_input_controls_owner")
owner.__file__ = str(PATH)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), owner.__dict__)
PREPARATION = ROOT / owner.PREPARATION
preparation = owner.compile_module("hia_native_input_controls_preparation", PREPARATION, PREPARATION.read_bytes())
TOOLCHAIN = ROOT / owner.TOOLCHAIN
toolchain = owner.compile_module("hia_native_input_controls_toolchain", TOOLCHAIN, TOOLCHAIN.read_bytes())


class InputOwnershipControls(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory(prefix="hia-input-owner-control-")
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()

    def command(self, code):
        return [sys.executable, "-I", "-B", "-c", code]

    def run_owned(self, source, packages, *, seconds=5):
        return owner.own_inputs(preparation,
            [("source", self.command(source), None), ("packages", self.command(packages), self.root)],
            self.evidence, work_seconds=seconds)

    def test_actual_children_must_overlap_before_either_can_finish(self):
        def child(own, other):
            return ("from pathlib import Path; import time; "
                    f"Path({str(self.root / own)!r}).write_text('ready'); "
                    "limit=time.monotonic()+3\n"
                    f"while not Path({str(self.root / other)!r}).exists():\n"
                    " if time.monotonic()>=limit: raise SystemExit(8)\n"
                    " time.sleep(.01)\n")
        result = self.run_owned(child("source-ready", "package-ready"), child("package-ready", "source-ready"))
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["returncodes"], {"source": 0, "packages": 0})
        self.assertTrue(result["cleanup"]["complete"] and result["cleanup"]["observed_echild"])
        self.assertEqual(result["cleanup"]["remaining_children"], [])
        started = [x for x in result["events"] if x["kind"] == "started"]
        ended = [x for x in result["events"] if x["kind"] == "reaped"]
        self.assertEqual({x["name"] for x in started}, {"source", "packages"})
        self.assertLess(max(x["at_ns"] for x in started), min(x["at_ns"] for x in ended))

    def test_failed_source_cancels_the_other_session_and_reaps_its_descendant(self):
        marker = self.root / "descendant-pid"
        descendant = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)"
        packages = ("import subprocess,sys,time; from pathlib import Path; "
                    f"p=subprocess.Popen([sys.executable,'-I','-B','-c',{descendant!r}],start_new_session=True); "
                    f"Path({str(marker)!r}).write_text(str(p.pid)); time.sleep(30)")
        source = ("from pathlib import Path; import time\n"
                  f"while not Path({str(marker)!r}).exists(): time.sleep(.01)\n"
                  "raise SystemExit(7)\n")
        result = self.run_owned(source, packages)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["returncodes"]["source"], 7)
        self.assertTrue(result["cleanup"]["complete"], result)
        self.assertTrue(result["cleanup"]["observed_echild"])
        self.assertEqual(result["cleanup"]["remaining_children"], [])
        with self.assertRaises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)

    def test_actual_deadline_cancels_both_children_without_claiming_pass(self):
        result = self.run_owned("import time; time.sleep(30)", "import time; time.sleep(30)", seconds=.1)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("bound", result["error"])
        self.assertTrue(result["cleanup"]["complete"], result)
        self.assertTrue(all(value is not None and value != 0 for value in result["returncodes"].values()))

    def test_second_launch_failure_cleans_up_the_actual_first_child(self):
        result = owner.own_inputs(preparation, [
            ("source", self.command("import time; time.sleep(30)"), None),
            ("packages", [str(self.root / "missing-package-command")], self.root)], self.evidence)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["cleanup"]["complete"], result)
        self.assertTrue(result["cleanup"]["observed_echild"])
        self.assertEqual(result["cleanup"]["remaining_children"], [])
        self.assertNotEqual(result["returncodes"]["source"], 0)

    def test_original_signal_handler_is_restored_after_owned_cancellation(self):
        original = signal.getsignal(signal.SIGTERM)
        marker = self.root / "package-started"
        packages = f"from pathlib import Path; import time; Path({str(marker)!r}).write_text('ready'); time.sleep(30)"
        source = ("from pathlib import Path; import os,signal,time\n"
                  f"while not Path({str(marker)!r}).exists(): time.sleep(.01)\n"
                  "os.kill(os.getppid(),signal.SIGTERM); time.sleep(30)\n")
        result = self.run_owned(source, packages)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["interrupted_signal"], signal.SIGTERM)
        self.assertTrue(result["cleanup"]["complete"], result)
        self.assertEqual(signal.getsignal(signal.SIGTERM), original)

    def test_larger_budget_and_extra_child_are_refused_before_launch(self):
        with mock.patch.object(preparation, "Owner") as constructor:
            for seconds in (0, -1, 901, True):
                with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                    self.run_owned("pass", "pass", seconds=seconds)
            with self.assertRaisesRegex(ValueError, "exactly"):
                owner.own_inputs(preparation, [("source", self.command("pass"), None)], self.evidence)
            constructor.assert_not_called()


class InputSourceControls(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory(prefix="hia-input-source-control-")
        self.addCleanup(self.workspace.cleanup)
        self.base = Path(self.workspace.name)
        self.source = self.base / "source"
        self.source.mkdir()
        for name in owner.INPUTS:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
            path.chmod(0o644)
        # Read the actual immutable commit through its existing object database;
        # no fixture commit, staging or source repository mutation is needed.
        gitdir = owner.git(ROOT, "rev-parse", "--absolute-git-dir").decode().strip()
        (self.source / ".git").write_text("gitdir: " + gitdir + "\n")
        self.head = owner.source_head(ROOT)

    def test_complete_committed_helpers_load_and_terminal_readback_matches(self):
        _prepare, _toolchain, terminal, identity = owner.load_sources(self.source, self.head)
        terminal()
        self.assertEqual(set(identity), set(owner.INPUTS))
        self.assertEqual(_prepare.Owner.__name__, "Owner")
        self.assertEqual(_toolchain.SCHEMA, "hepta.runtime.native-invocation-binutils.v1")

    def test_actual_foreign_source_or_head_is_refused_before_apt(self):
        with self.assertRaisesRegex(ValueError, "HEAD"):
            owner.load_sources(self.source, "0" * 40)
        path = self.source / owner.TOOLCHAIN
        path.write_bytes(path.read_bytes() + b"\n# foreign\n")
        with self.assertRaisesRegex(ValueError, "committed|toolchain"):
            owner.load_sources(self.source, self.head)

    def test_same_bytes_new_inode_mode_and_parent_aba_are_each_refused(self):
        _p, _t, terminal, _identity = owner.load_sources(self.source, self.head)
        path = self.source / owner.TOOLCHAIN
        raw = path.read_bytes()
        replacement = self.source / "replacement"
        replacement.write_bytes(raw)
        replacement.chmod(0o644)
        os.replace(replacement, path)
        with self.assertRaisesRegex(ValueError, "physical directory"):
            terminal()
        _p, _t, terminal, _identity = owner.load_sources(self.source, self.head)
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "physical directory"):
            terminal()
        path.chmod(0o644)
        _p, _t, terminal, _identity = owner.load_sources(self.source, self.head)
        scripts = self.source / ".github/scripts"
        retained = self.source / ".github/retained"
        scripts.rename(retained)
        retained.rename(scripts)
        with self.assertRaisesRegex(ValueError, "physical directory"):
            terminal()

    def test_reachable_source_symlink_is_rejected(self):
        path = self.source / owner.TOOLCHAIN
        raw = path.read_bytes()
        target = self.base / "same-source"
        target.write_bytes(raw)
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises((ValueError, OSError)):
            owner.load_sources(self.source, self.head)

    def timestamp_pyc(self, name):
        import importlib._bootstrap_external as external
        path = self.source / name
        marker = self.base / "poison-executed"
        code = compile("from pathlib import Path\nPath(" + repr(str(marker)) + ").write_text('poison')\n",
                       str(path), "exec")
        cache = Path(importlib.util.cache_from_source(str(path)))
        cache.parent.mkdir(exist_ok=True)
        cache.write_bytes(external._code_to_timestamp_pyc(code, int(path.stat().st_mtime), path.stat().st_size))
        cache_bytes = cache.read_bytes()
        source_bytes = path.read_bytes()
        unsafe = ("import importlib.util\n"
                  f"s=importlib.util.spec_from_file_location('actual_cached_control',{str(path)!r})\n"
                  "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n")
        subprocess.run([sys.executable, "-I", "-B", "-c", unsafe], check=True, timeout=5)
        self.assertEqual(marker.read_text(), "poison")
        marker.unlink()
        safe = ("import types; from pathlib import Path\n"
                f"p=Path({str(PATH)!r});m=types.ModuleType('actual_captured_control');m.__file__=str(p)\n"
                "exec(compile(p.read_bytes(),str(p),'exec'),m.__dict__)\n"
                f"a,b,terminal,record=m.load_sources(Path({str(self.source)!r}),{self.head!r})\n"
                "terminal();assert a.Owner.__name__=='Owner';assert callable(b.finish_pack)\n")
        subprocess.run([sys.executable, "-I", "-B", "-c", safe], check=True, timeout=5)
        self.assertFalse(marker.exists())
        self.assertEqual(cache.read_bytes(), cache_bytes)
        self.assertEqual(path.read_bytes(), source_bytes)

    def test_valid_preparation_pyc_is_ignored_by_actual_fresh_source_loader(self):
        self.timestamp_pyc(owner.PREPARATION)

    def test_valid_toolchain_pyc_is_ignored_by_actual_fresh_source_loader(self):
        self.timestamp_pyc(owner.TOOLCHAIN)

    def test_foreign_loaded_module_is_refused(self):
        with mock.patch.dict(sys.modules, {"hia_native_inputs_original_preparation": types.ModuleType("foreign")}):
            with self.assertRaisesRegex(ValueError, "foreign"):
                owner.load_sources(self.source, self.head)

    def test_output_alias_retained_namespace_and_existing_output_are_refused(self):
        roots = dict(source=self.source, qualification=self.base / "qualified", packages=self.base / "packages",
                     evidence=self.base / "evidence", profile=self.base / "profile.json")
        owner.independent_destinations(**roots)
        for change in ({"packages": roots["qualification"] / "packages"},
                       {"packages": self.base / "qualified.workflow207"}, {"profile": self.source / "profile"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                owner.independent_destinations(**{**roots, **change})
        roots["packages"].mkdir()
        with self.assertRaises(ValueError):
            owner.independent_destinations(**roots)


class SplitPackageControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory(prefix="hia-input-deb-fixture-")
        cls.base = Path(cls.workspace.name)
        cls.template = cls.base / "archives"
        cls.template.mkdir()
        cls.packages = {}
        for name in sorted(toolchain.REQUIRED):
            root = cls.base / name
            (root / "DEBIAN").mkdir(parents=True)
            (root / "DEBIAN/control").write_text("Package: " + name + "\nVersion: 1.0-fixture\nArchitecture: all\n"
                "Maintainer: Qualification <fixture@example.invalid>\nDescription: never installed input archive\n")
            (root / "payload").write_bytes(b"complete controlled bytes\n")
            subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(root), str(cls.template / (name + ".deb"))],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            cls.packages[name] = {"version": "1.0-fixture", "architecture": "all"}

    @classmethod
    def tearDownClass(cls):
        cls.workspace.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-input-deb-case-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.commands = []
        self.original_run = subprocess.run

    def process(self, command, **kwargs):
        self.commands.append(command)
        if command[0] == "sudo":
            return subprocess.CompletedProcess(command, 0)
        if command[:2] == ["apt-get", "download"]:
            self.copy_archives(kwargs["cwd"])
            return subprocess.CompletedProcess(command, 0)
        return self.original_run(command, **kwargs)

    def copy_archives(self, output):
        for path in self.template.iterdir():
            shutil.copyfile(path, output / path.name)

    def test_serial_default_and_explicit_split_produce_identical_original_manifest(self):
        with mock.patch.object(toolchain, "ephemeral_runner"), \
             mock.patch.object(toolchain, "installed_packages", return_value=self.packages), \
             mock.patch.object(toolchain.subprocess, "run", side_effect=self.process):
            serial = self.root / "serial"
            serial_digest = toolchain.pack(ROOT, serial, "same-invocation")
            self.assertEqual([row for row in self.commands if row[0] == "sudo"], [
                ["sudo", "apt-get", "update"],
                ["sudo", "apt-get", "install", "--only-upgrade", "--no-install-recommends", "-y", *sorted(self.packages)]])
            self.commands.clear()
            split = self.root / "split"
            capture = toolchain.prepare_pack(ROOT, split, "same-invocation")
            self.assertFalse(any(row[:2] == ["apt-get", "download"] for row in self.commands))
            self.assertEqual(toolchain.download_command(capture), ["apt-get", "download", *[
                name + ":all=1.0-fixture" for name in sorted(self.packages)]])
            self.copy_archives(split)
            split_digest = toolchain.finish_pack(capture)
            self.assertEqual(serial_digest, split_digest)
            self.assertEqual((serial / "manifest.json").read_bytes(), (split / "manifest.json").read_bytes())
            self.assertEqual(toolchain.verify(ROOT, serial, "same-invocation", serial_digest),
                             toolchain.verify(ROOT, split, "same-invocation", split_digest))

    def test_replaced_download_directory_is_refused_even_with_identical_archives(self):
        with mock.patch.object(toolchain, "ephemeral_runner"), \
             mock.patch.object(toolchain, "installed_packages", return_value=self.packages), \
             mock.patch.object(toolchain.subprocess, "run", side_effect=self.process):
            output = self.root / "packages"
            capture = toolchain.prepare_pack(ROOT, output, "run")
            output.rename(self.root / "retained")
            output.mkdir(mode=0o755)
            self.copy_archives(output)
            with self.assertRaisesRegex(ValueError, "directory changed"):
                toolchain.finish_pack(capture)
            self.assertFalse((output / "manifest.json").exists())

    def test_package_metadata_or_installed_version_drift_keeps_original_refusal(self):
        with mock.patch.object(toolchain, "ephemeral_runner"), \
             mock.patch.object(toolchain, "installed_packages", return_value=self.packages) as installed, \
             mock.patch.object(toolchain.subprocess, "run", side_effect=self.process):
            output = self.root / "packages"
            capture = toolchain.prepare_pack(ROOT, output, "run")
            self.copy_archives(output)
            installed.return_value = {**self.packages, "unrelated": {"version": "changed", "architecture": "all"}}
            with self.assertRaisesRegex(ValueError, "producer package or source"):
                toolchain.finish_pack(capture)
            self.assertFalse((output / "manifest.json").exists())

    def test_download_directory_aba_is_refused_after_all_package_bytes_return(self):
        with mock.patch.object(toolchain, "ephemeral_runner"), \
             mock.patch.object(toolchain, "installed_packages", return_value=self.packages), \
             mock.patch.object(toolchain.subprocess, "run", side_effect=self.process):
            output = self.root / "packages"
            capture = toolchain.prepare_pack(ROOT, output, "run")
            self.copy_archives(output)
            original_fields = toolchain.package_fields
            changed = False
            def metadata(path):
                nonlocal changed
                if not changed:
                    changed = True
                    output.rename(self.root / "retained")
                    (self.root / "retained").rename(output)
                return original_fields(path)
            with mock.patch.object(toolchain, "package_fields", side_effect=metadata):
                with self.assertRaisesRegex(ValueError, "directory or complete names"):
                    toolchain.finish_pack(capture)
            self.assertTrue(changed)
            self.assertFalse((output / "manifest.json").exists())

    def test_pre_cold_producer_readback_refuses_changed_actual_tool_identity(self):
        with mock.patch.object(toolchain, "ephemeral_runner"), \
             mock.patch.object(toolchain, "installed_packages", return_value=self.packages), \
             mock.patch.object(toolchain.subprocess, "run", side_effect=self.process):
            output = self.root / "packages"
            digest = toolchain.pack(ROOT, output, "run")
            original = toolchain.verify_producer(ROOT, output, "run", digest)
            changed = {name: dict(row) for name, row in original["tools"].items()}
            changed["as"]["sha256"] = "0" * 64
            with mock.patch.object(toolchain, "tool_identities", return_value=changed):
                with self.assertRaisesRegex(ValueError, "producer assembler bytes"):
                    toolchain.verify_producer(ROOT, output, "run", digest)


if __name__ == "__main__":
    unittest.main(verbosity=2)
