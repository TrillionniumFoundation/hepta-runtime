"""Source/data controls only; no native, Rust, retained workload or archived program runs."""
from __future__ import annotations
import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import continuation_identity as identity
import batch_continuation_profile as profile
SOURCE = HERE / "original"
ACTUAL = HERE.parent / "runtime-r8-original900-v1/actual-run"


def originals():
    return {name: (SOURCE / path).read_bytes() for name, path in profile.MEMBERS.items()}


def api_fixture():
    env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "TrillionniumFoundation/hepta-runtime",
           "GITHUB_RUN_ID": "99900001", "GITHUB_RUN_ATTEMPT": "2",
           "GITHUB_SHA": "a" * 40, "RUNNER_NAME": "unit-runner"}
    row = {"id": 123456, "name": "Exact original batch unit fixture", "run_id": 99900001,
           "run_attempt": 2, "head_sha": "a" * 40, "status": "in_progress", "conclusion": None,
           "runner_id": 4455, "runner_name": "unit-runner",
           "started_at": "2026-12-04T12:00:00Z", "completed_at": None,
           "run_url": "https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/actions/runs/99900001"}
    return env, {"total_count": 1, "jobs": [row]}, row["name"]


def original_guard():
    raw = originals()["compare_batch_write_wide_retained"]
    body = profile.source_function(raw, "current_invocation")
    namespace = {"os": os, "require": identity.require, "exact": identity.exact}
    exec(compile(body, str(SOURCE / profile.MEMBERS["compare_batch_write_wide_retained"]), "exec"), namespace)
    return namespace["current_invocation"]


class CurrentIdentityControls(unittest.TestCase):
    def setUp(self):
        self.env, self.jobs, self.name = api_fixture()
        self.current = identity.verify_current_api(self.jobs, self.env, self.env["GITHUB_SHA"], self.name)

    def test_complete_actual_job_identity(self):
        self.assertEqual(self.current["invocation"], "99900001-2")
        self.assertEqual(self.current["job"], 123456)
        self.assertEqual(self.current["runner_name"], "unit-runner")

    def test_wrong_run_attempt_head_runner_and_terminal_refuse(self):
        for key, value in (("run_id", 99900002), ("run_attempt", 1), ("head_sha", "b" * 40),
                           ("runner_name", "elsewhere"), ("status", "completed"), ("conclusion", "success")):
            jobs = copy.deepcopy(self.jobs)
            jobs["jobs"][0][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                identity.verify_current_api(jobs, self.env, self.env["GITHUB_SHA"], self.name)

    def test_missing_duplicate_truncated_api_refuse(self):
        for jobs in ({"total_count": 0, "jobs": []},
                     {"total_count": 2, "jobs": self.jobs["jobs"] * 2},
                     {"total_count": 2, "jobs": self.jobs["jobs"]}):
            with self.subTest(jobs=jobs), self.assertRaises(ValueError):
                identity.verify_current_api(jobs, self.env, self.env["GITHUB_SHA"], self.name)

    def test_wrong_repository_nonactions_checkout_refuse(self):
        for key, value in (("GITHUB_REPOSITORY", "other/repo"), ("GITHUB_ACTIONS", "false"),
                           ("GITHUB_RUN_ATTEMPT", "0"), ("GITHUB_RUN_ID", "../1")):
            env = dict(self.env, **{key: value})
            with self.subTest(field=key), self.assertRaises(ValueError):
                identity.verify_current_api(self.jobs, env, env["GITHUB_SHA"], self.name)
        with self.assertRaises(ValueError):
            identity.verify_current_api(self.jobs, self.env, "c" * 40, self.name)

    def test_original_guard_still_rejects_producer_as_current(self):
        guard = original_guard()
        before = dict(os.environ)
        with mock.patch.dict(os.environ, self.env):
            with self.assertRaisesRegex(ValueError, "another CI invocation"):
                guard("47239181793-1")
            guard("99900001-2")
        self.assertEqual(dict(os.environ), before)

    def continuation(self):
        origin = {"native_invocation": "47239181793-1",
                  "original_native_invocation_rewritten": False, "current_environment_overridden": False,
                  "original_recipe_success_inherited": False, "native_files": {"unit-only": "a"}}
        return {"identity": self.current}, origin, {"native_files": {"unit-only": "a"}}

    def test_new_guard_checks_current_without_rewriting_source_invocation(self):
        current, origin, physical = self.continuation()
        old = copy.deepcopy((current, origin, physical))
        with mock.patch.dict(os.environ, self.env):
            result = identity.admit_source_invocation("47239181793-1", current, origin, physical, original_guard())
        self.assertEqual(result["producer_invocation"], "47239181793-1")
        self.assertEqual(result["execution_invocation"], "99900001-2")
        self.assertFalse(result["old_same_run_consumer_claimed_pass"])
        self.assertEqual((current, origin, physical), old)

    def test_new_guard_rejects_wrong_producer_current_and_seal(self):
        for variant in ("producer", "current", "seal", "inherited", "same"):
            current, origin, physical = self.continuation()
            invocation = "47239181793-1"
            if variant == "producer": invocation = "47239181792-1"
            if variant == "current": current["identity"] = dict(current["identity"], invocation="99900002-1")
            if variant == "seal": physical["native_files"] = {"unit-only": "b"}
            if variant == "inherited": origin["original_recipe_success_inherited"] = True
            if variant == "same": current["identity"] = dict(current["identity"], invocation=invocation)
            with self.subTest(variant=variant), mock.patch.dict(os.environ, self.env), self.assertRaises(ValueError):
                identity.admit_source_invocation(invocation, current, origin, physical, original_guard())

    def test_json_duplicates_and_nonfinite_refuse(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                identity.unique(raw)

    def test_current_identity_redirect_is_refused_before_another_request(self):
        observed = []
        def build(handler):
            observed.append(handler)
            class Opener:
                def open(self, request, timeout):
                    return handler.redirect_request(request, None, 302, "redirect", {},
                                                    "https://unrelated.invalid/forbidden")
            return Opener()
        with mock.patch.object(identity.urllib.request, "build_opener", side_effect=build):
            with self.assertRaisesRegex(ValueError, "redirects are forbidden"):
                identity.capture_current(self.env, self.env["GITHUB_SHA"], self.name, "unit-token-not-real")
        self.assertEqual(len(observed), 1)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_request_does_not_replace_existing_timer(self):
        old = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, lambda *_: None)
        signal.setitimer(signal.ITIMER_REAL, 30)
        try:
            with self.assertRaisesRegex(ValueError, "existing alarm"):
                with identity.request_deadline(15):
                    self.fail("existing alarm replaced")
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 29)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)

    def test_request_absolute_timer_interrupts_blocking_work(self):
        old = signal.getsignal(signal.SIGALRM)
        import time
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            with identity.request_deadline(0.04):
                time.sleep(0.2)
        self.assertLess(time.monotonic() - start, 0.2)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), old)


class ActualFixedProofControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.authority, _ = identity.load_authority(HERE / "authority.json")
        cls.proof = {}
        for name in ("terminal-jobs.json", "final-phase.json"):
            wanted = cls.authority["proof_files"][name]
            matches = [p for p in ACTUAL.glob("*.json")
                       if p.stat().st_size == wanted["bytes"] and
                       hashlib.sha256(p.read_bytes()).hexdigest() == wanted["sha256"]]
            if len(matches) != 1:
                raise AssertionError((name, matches))
            cls.proof[name] = matches[0].read_bytes()
        with zipfile.ZipFile(ACTUAL / "collector-original/15831513625.zip") as z:
            for name, member in {"reader-owner.json": "seal/reader-execution/owner.json",
                                 "seal-phase.json": "seal/report.json",
                                 "transport-phase.json": "transport/report.json",
                                 "complete-semantic-values.json.gz": "seal/complete-semantic-values.json.gz"}.items():
                cls.proof[name] = z.read(member)
        with zipfile.ZipFile(ACTUAL / "collector-original/15830659827.zip") as z:
            cls.proof["transport-map.json"] = z.read("transport.json")
            cls.native_report = identity.unique(z.read("payload/original-native-report.json"))

    def test_all_actual_complete_fixed_proof(self):
        result = identity.verify_origin(self.authority, self.proof)
        self.assertEqual(result["complete_statements"], 144)
        self.assertEqual(result["complete_reader_values"], 84)
        self.assertEqual(result["complete_payload_files"], 87339)
        self.assertEqual(result["collector"]["whole_job_seconds"], 877)
        self.assertFalse(result["original_recipe_success_inherited"])

    def test_each_complete_proof_byte_change_refuses(self):
        for name, raw in self.proof.items():
            proof = dict(self.proof, **{name: raw[:-1] + bytes([raw[-1] ^ 1])})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "full bytes"):
                identity.verify_origin(self.authority, proof)

    def test_missing_or_extra_proof_refuses(self):
        proof = dict(self.proof)
        proof.pop("reader-owner.json")
        with self.assertRaisesRegex(ValueError, "namespace"):
            identity.verify_origin(self.authority, proof)
        with self.assertRaisesRegex(ValueError, "namespace"):
            identity.verify_origin(self.authority, dict(self.proof, **{"unbound.json": b"{}"}))

    def test_all_twelve_import_files_equal_actual_native_report(self):
        rows = identity.unique((HERE / "original-import-closure.json").read_bytes())
        self.assertEqual(len(rows), 12)
        for row in rows:
            raw = identity.held_read(SOURCE / row["path"], {k: row[k] for k in ("bytes", "sha256")})
            self.assertEqual(self.native_report["source_sha256"][row["path"]], identity.pin(raw)["sha256"])

    def test_frozen_authority_change_refuses_before_proof(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "authority.json"
            path.write_bytes((HERE / "authority.json").read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "authority whole SHA"):
                identity.load_authority(path)


class PhysicalBoundaryControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-batch-continuation-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.parent = self.root / "parent"
        self.parent.mkdir()
        self.file = self.parent / "file"
        self.file.write_bytes(b"complete original bytes\n")
        self.pin = identity.pin(self.file.read_bytes())

    def test_complete_regular_input(self):
        self.assertEqual(identity.held_read(self.file, self.pin), b"complete original bytes\n")

    def test_fifo_symlink_and_hardlink_refuse(self):
        fifo = self.parent / "fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            identity.held_read(fifo)
        link = self.parent / "link"
        link.symlink_to(self.file)
        with self.assertRaises(OSError):
            identity.held_read(link)
        os.link(self.file, self.parent / "hardlink")
        with self.assertRaises(ValueError):
            identity.held_read(self.file)

    def test_named_parent_swap_refuses_without_writing_outside(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o751)
        (outside / "file").write_bytes(self.file.read_bytes())
        original_mode = outside.stat().st_mode
        read = os.read
        swapped = False
        def swap(fd, count):
            nonlocal swapped
            data = read(fd, count)
            if not swapped:
                swapped = True
                self.parent.rename(self.root / "retained-parent")
                self.parent.symlink_to(outside, target_is_directory=True)
            return data
        with mock.patch.object(identity.os, "read", swap), self.assertRaises(ValueError):
            identity.held_read(self.file)
        self.assertEqual(outside.stat().st_mode, original_mode)
        self.assertEqual((outside / "file").read_bytes(), b"complete original bytes\n")

    def test_same_bytes_leaf_replacement_refuses(self):
        read = os.read
        replaced = False
        def replace(fd, count):
            nonlocal replaced
            data = read(fd, count)
            if not replaced:
                replaced = True
                new = self.parent / "new"
                new.write_bytes(data)
                new.replace(self.file)
            return data
        with mock.patch.object(identity.os, "read", replace), self.assertRaises(ValueError):
            identity.held_read(self.file)

    def test_cancelled_read_closes_owned_fds_and_preserves_existing(self):
        owned = os.open(self.file, os.O_RDONLY)
        try:
            before = set(os.listdir("/proc/self/fd"))
            with mock.patch.object(identity.os, "read", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    identity.held_read(self.file)
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)
            self.assertEqual(os.read(owned, 100), self.file.read_bytes())
        finally:
            os.close(owned)

    def test_create_only_private_write_and_readonly_mode(self):
        with profile.held_directory(self.parent) as fd:
            profile.write_member(fd, "private.py", b"x = 1\n")
            with self.assertRaises(FileExistsError):
                profile.write_member(fd, "private.py", b"x = 2\n")
        self.assertEqual((self.parent / "private.py").read_bytes(), b"x = 1\n")
        self.assertEqual(stat.S_IMODE((self.parent / "private.py").stat().st_mode), 0o400)

    def test_held_output_parent_swap_cannot_touch_external_mode_or_file(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o751)
        saved = outside.stat().st_mode
        with self.assertRaises(ValueError):
            with profile.held_directory(self.parent) as fd:
                self.parent.rename(self.root / "retained-parent")
                self.parent.symlink_to(outside, target_is_directory=True)
                profile.write_member(fd, "owned.py", b"whole bytes\n")
        self.assertEqual(outside.stat().st_mode, saved)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual((self.root / "retained-parent/owned.py").read_bytes(), b"whole bytes\n")

    def test_wrong_full_pin_refuses(self):
        with self.assertRaises(ValueError):
            identity.held_read(self.file, dict(self.pin, sha256="0" * 64))


class SourceBindingControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-batch-private-functions-")
        self.addCleanup(self.temporary.cleanup)
        self.private = Path(self.temporary.name).resolve()
        self.raw = originals()
        generated, self.deltas = profile.derive_functions(self.raw)
        for name, raw in generated.items():
            (self.private / name).write_bytes(raw)
        self.calls = []
        self.selection = types.SimpleNamespace(
            source=SOURCE, output=self.private.parent, private=self.private, c=identity,
            originals=self.raw, active_bindings=0, ready=True,
            verify=lambda: True,
            admit=lambda inv, guard: self.calls.append((inv, guard)),
            command=lambda name, value: value,
        )

    def test_five_exact_private_functions_inverse_and_original_guard_unchanged(self):
        self.assertEqual(len(self.deltas), 5)
        generated, deltas = profile.derive_functions(self.raw)
        for row in deltas:
            raw = profile.source_function(self.raw[row["module"]], row["function"])
            self.assertEqual(generated[row["member"]].replace(row["after"].encode(), row["before"].encode()), raw)
        self.assertNotIn("current_invocation", [row["function"] for row in deltas])
        self.assertNotIn("test_batch_write_retained_wide", [row["module"] for row in deltas])

    def test_unknown_function_preimage_refuses(self):
        raw = dict(self.raw)
        raw["compare_batch_write_original"] = raw["compare_batch_write_original"].replace(
            b"    def execute(name, command, cwd=None):", b"    def execute(name, command, cwd = None):")
        with self.assertRaises(ValueError):
            profile.derive_functions(raw)

    def test_actual_twelve_module_binding_preserves_other_bodies(self):
        saved = {name: sys.modules.get(name) for name in profile.MEMBERS}
        with mock.patch("subprocess.Popen", side_effect=AssertionError("no workload permitted")):
            with profile.bind(self.selection) as selected:
                changed = {(module, name) for module, name, _, _ in profile.EDITS}
                for module, raw in self.raw.items():
                    compiled = compile(raw, str(SOURCE / profile.MEMBERS[module]), "exec", dont_inherit=True)
                    names = {n.name for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef)}
                    for code in compiled.co_consts:
                        if type(code) is types.CodeType and code.co_name in names:
                            if (module, code.co_name) in changed or (module, code.co_name) == ("hia_native_batch_write_pipeline", "original_command"):
                                continue
                            self.assertEqual(profile.code_identity(getattr(selected[module], code.co_name).__code__),
                                             profile.code_identity(code))
                self.assertEqual(self.selection.active_bindings, 1)
        self.assertEqual(self.selection.active_bindings, 0)
        for name, value in saved.items():
            self.assertIs(sys.modules.get(name), value)

    def test_missing_private_source_refuses_before_function_execution(self):
        (self.private / self.deltas[0]["member"]).unlink()
        with self.assertRaises(FileNotFoundError):
            with profile.bind(self.selection):
                self.fail("missing private source accepted")

    def test_unmaterialized_binding_refuses(self):
        self.selection.ready = False
        with self.assertRaisesRegex(ValueError, "must exist"):
            with profile.bind(self.selection):
                self.fail("unmaterialized function source admitted")

    def test_other_owner_sys_path_entry_survives(self):
        added = str(self.private / "other-owner")
        try:
            with profile.bind(self.selection):
                sys.path.insert(0, added)
            self.assertIn(added, sys.path)
        finally:
            sys.path.remove(added)

    def test_unknown_module_alias_change_refuses_and_restores(self):
        name = "hia_native_batch_write_pipeline"
        before = sys.modules.get(name)
        with self.assertRaisesRegex(ValueError, "owned module alias"):
            with profile.bind(self.selection):
                sys.modules[name] = types.ModuleType(name)
        self.assertIs(sys.modules.get(name), before)

    def test_primary_error_preserved_if_alias_cleanup_also_refuses(self):
        class First(ValueError):
            def add_note(self, note):
                raise AssertionError("override must not replace original")
        first = First("first refusal")
        with self.assertRaises(First) as caught:
            with profile.bind(self.selection):
                sys.modules["hia_native_batch_write_pipeline"] = types.ModuleType("foreign")
                raise first
        self.assertIs(caught.exception, first)
        self.assertTrue(any("restoration also refused" in note for note in first.__notes__))

    def test_unknown_existing_function_code_refuses(self):
        with profile.bind(self.selection):
            # A second binding cannot use an already selected module as old source.
            other = copy.copy(self.selection)
            other.active_bindings = 0
            with self.assertRaises(ValueError):
                with profile.bind(other):
                    self.fail("selected functions passed as original")
        self.assertEqual(self.selection.active_bindings, 0)

    def test_code_identity_includes_nested_filename(self):
        first = compile("def f():\n def nested():\n  return 1\n return nested\n", "old.py", "exec").co_consts[0]
        constants = list(first.co_consts)
        at = next(i for i, value in enumerate(constants) if type(value) is types.CodeType)
        constants[at] = constants[at].replace(co_filename="new.py")
        altered = first.replace(co_consts=tuple(constants))
        self.assertEqual(first, altered)
        self.assertNotEqual(profile.code_identity(first), profile.code_identity(altered))

    def test_selected_function_code_change_refuses_and_restores_aliases(self):
        saved = {name: sys.modules.get(name) for name in profile.MEMBERS}
        with self.assertRaisesRegex(ValueError, "selected function identity changed"):
            with profile.bind(self.selection) as selected:
                fn = selected["compare_batch_write_wide_retained"].current_invocation
                fn.__code__ = fn.__code__.replace(co_filename="foreign.py")
        for name, module in saved.items():
            self.assertIs(sys.modules.get(name), module)

    def test_selected_module_constant_change_refuses(self):
        with self.assertRaisesRegex(ValueError, "selected module namespace changed"):
            with profile.bind(self.selection) as selected:
                selected["test_batch_write_retained_wide"].CONTROLS = ("invented",)

    def test_private_function_change_does_not_hide_first_error(self):
        first = OSError("first owned refusal")
        with self.assertRaises(OSError) as caught:
            with profile.bind(self.selection) as selected:
                fn = selected["compare_batch_write_wide_retained"].current_invocation
                fn.__code__ = fn.__code__.replace(co_filename="foreign.py")
                raise first
        self.assertIs(caught.exception, first)
        self.assertTrue(any("selected function identity" in n for n in first.__notes__))


class ExplicitCommandControls(unittest.TestCase):
    def setUp(self):
        self.selection = types.SimpleNamespace(
            source=SOURCE, private=Path("/tmp/exact-unit-batch/batch-continuation-v1"),
            c=identity, origin={"native_invocation": "47239181793-1"},
            selection_pin={"sha256": "5" * 64}, calls=[], ensure=lambda: None)

    def command(self, role):
        module, _ = profile.ROLES[role]
        flag = "--wide-invocation" if role == "original" else "--invocation"
        return [sys.executable, "-I", "-B", str(SOURCE / profile.MEMBERS[module]),
                "--root", str(SOURCE), "--output", "/tmp/exact-unit-batch/result",
                flag, "47239181793-1"]

    def test_three_actual_commands_keep_all_original_options(self):
        for role in profile.ROLES:
            old = self.command(role)
            new = profile.Selection.command(self.selection, role, old)
            self.assertEqual(new[:3], old[:3])
            self.assertEqual(new[4:9], ["--continuation", str(self.selection.private / "selection.json"),
                                       "--continuation-sha256", "5" * 64, "--"])
            self.assertEqual(new[9:], old[4:])
            self.assertEqual(old, self.command(role))

    def test_nonselected_commands_are_same_object(self):
        value = ["rustc", "-Vv"]
        self.assertIs(profile.Selection.command(self.selection, "rustc-version", value), value)

    def test_changed_producer_script_or_option_refuses(self):
        for role in profile.ROLES:
            for changed in ("invocation", "script", "duplicate"):
                command = self.command(role)
                if changed == "invocation": command[-1] = "99900001-2"
                if changed == "script": command[3] = "/tmp/another.py"
                if changed == "duplicate": command += command[-2:]
                with self.subTest(role=role, changed=changed), self.assertRaises(ValueError):
                    profile.Selection.command(self.selection, role, command)

    def test_readonly_or_escaped_guard_cannot_authorize_execution(self):
        for execution, active in ((False, 1), (True, 0)):
            selection = types.SimpleNamespace(execution=execution, active_bindings=active)
            with self.assertRaises(ValueError):
                profile.Selection.admit(selection, "47239181793-1", original_guard())

    def test_child_explicit_prefix_is_required_before_any_load(self):
        with mock.patch.object(profile.Selection, "reopen", side_effect=AssertionError("must not load")):
            with self.assertRaises(ValueError):
                profile.child_main("wide", ["arbitrary.py", "--root", str(SOURCE)])

    def test_wrapper_contains_full_bound_profile_and_explicit_role(self):
        raw = profile.bootstrap("wide", {"bytes": 12345, "sha256": "4" * 64})
        self.assertIn(b"before.st_size != 12345", raw)
        self.assertIn(("4" * 64).encode(), raw)
        self.assertIn(b"module.child_main('wide', list(sys.argv))", raw)
        ast.parse(raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
