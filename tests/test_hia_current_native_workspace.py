#!/usr/bin/env python3
"""Refuse substituted inputs and incomplete installed workspace observations.

The owner rows and workspace compiler fixture are unexecuted boundary controls.
Separate Linux controls execute a tiny exit-only ELF to check real descriptor
sealing and mutation behavior. Neither set qualifies an installed HIA image,
native compiler or MCP campaign; that remains the installed acceptance.
"""
import copy
import errno
import fcntl
import importlib
import importlib.util
import json
import os
import platform
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("current_native_workspace", ROOT / "tests/hia_current_native_workspace.py")
workspace = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(workspace)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def unexecuted_elf():
    raw = bytearray(120)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", raw, 16, 2, 62)
    struct.pack_into("<Q", raw, 32, 64)
    struct.pack_into("<HH", raw, 54, 56, 1)
    struct.pack_into("<I", raw, 64, 1)
    return bytes(raw)


def trace(entry):
    return ('123 execve("/usr/bin/prlimit", ["/usr/bin/prlimit", "--cpu=10:10"], 0x1) = 0\n'
            '123 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3\n'
            '123 execve(' + json.dumps(entry) + ', [' + json.dumps(entry) + ', "--core-json"], 0x1) = 0\n').encode()


class CurrentNativeWorkspaceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-workspace-controls-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.runtime, self.source, self.installation = (self.root / name for name in ("runtime", "source", "installed"))
        for path in (self.runtime, self.source, self.installation):
            path.mkdir()
        destination = self.runtime / Path(workspace.MANIFEST).parent
        shutil.copytree(ROOT / Path(workspace.MANIFEST).parent, destination)
        self.manifest = self.runtime / workspace.MANIFEST
        self.inputs, self.workload, self.frozen = workspace.read_inputs(self.runtime, self.manifest)
        self.image = unexecuted_elf()
        self.executable = self.installation / workspace.EXECUTABLE
        self.executable.write_bytes(self.image)
        self.executable.chmod(0o500)
        self.package = self.root / "unexecuted-control.hiapack"
        self.package.write_bytes(b"unexecuted package identity fixture\n")
        self.sources = {}
        for name in workspace.SOURCES:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("unexecuted source control " + name).encode())
            self.sources[name] = workspace.read_file(path, 8192)[1]
        self.descriptor = {
            "schema": "hepta.hia.installed-workspace-toolchain.v1", "executable": workspace.EXECUTABLE,
            "target": "x86_64-unknown-linux-gnu", "workspace_schema": "hepta.hia.core-workspace.v1",
            "input": "stdin", "default_output": "ELF relocatable object",
            "core_json_arguments": ["--core-json"], "core_json_output": "stdout",
            "mandatory_native_core_admission": True,
            "agent_import": {"tool": "hia_candidate", "change_kind": "import", "format": "core-json"},
            "agent_catalog_changed": False, "adoption_authority": False,
            "executable_sha256": workspace.pin(self.image)["sha256"],
            "package_sha256": workspace.pin(self.package.read_bytes())["sha256"],
            "sources": {name: row["sha256"] for name, row in self.sources.items()},
        }
        self.descriptor_path = self.installation / workspace.DESCRIPTOR
        self.descriptor_path.write_bytes(encoded(self.descriptor))
        self.descriptor_path.chmod(0o400)
        self.selected = {"package": str(self.package), "package_sha256": self.descriptor["package_sha256"],
                         "members": {workspace.EXECUTABLE: workspace.pin(self.image)}}
        self.output = self.root / "compiler-observations"
        self.capture_count = 0

    def capture_fixture(self, command, output, label, *, cwd, env, timeout, packet):
        """Retain synthetic owner rows; never execute the control ELF."""
        self.capture_count += 1
        self.assertEqual((cwd, env, timeout), (output, {"PATH": "", "LANG": "C", "LC_ALL": "C"}, 20))
        entry = command[-2]
        self.assertEqual(Path(entry).read_bytes(), self.image)
        descriptor = int(entry.rsplit("/", 1)[1])
        self.assertEqual(fcntl.fcntl(descriptor, workspace.F_GET_SEALS) & workspace.EXECUTION_SEALS,
                         workspace.EXECUTION_SEALS)
        self.assertEqual(os.fstat(descriptor).st_nlink, 0)
        self.assertTrue(entry.startswith("/proc/" + str(os.getpid()) + "/fd/"))
        self.assertEqual(command, workspace.compiler_command(output / (label + ".trace"), entry))
        # Deliberately not valid Core: this adapter must transport exact bytes,
        # leaving native admission to the real compiler and public import.
        code = dict(workspace.CASES)[label.removeprefix("workspace-")]
        stdout = ("  exact unparsed " + label + " stdout\n").encode() if code == 0 else b""
        row = {"argv": list(command), "timeout_seconds": timeout, "automatic_retry": False,
               "exit_code": code, "owner_exit_code": 0, "timed_out": False, "output_finalized": True,
               "stdin": workspace.pin(packet), "stdout": workspace.pin(stdout), "stderr": workspace.pin(b""),
               "owner": {"owned_tree_empty": True, "closure_proof": "waitpid_echild"}}
        for name, raw in (("stdout", stdout), ("stderr", b""), ("stdin", packet),
                          ("trace", trace(entry)), ("command.json", encoded(row))):
            (output / (label + "." + name)).write_bytes(raw)
        if code:
            raise ValueError(label + " failed; original captures are retained")
        return row

    def compile_fixture(self, capture=None):
        return workspace.compile_installed(runtime=self.runtime, source=self.source,
            installation=self.installation, selected=self.selected, manifest=self.manifest,
            output=self.output, capture_owned=capture or self.capture_fixture)

    def parent_fixture(self):
        inputs, build = self.compile_fixture()
        build["disabled_host_paths"] = sorted(name + "." + attribute
            for name, attributes in workspace.HOST_PATHS.items() for attribute in attributes)
        calls = []
        def append(tool, arguments, result=None):
            if tool not in ("hia_describe", "hia_read", "hia_inspect"):
                arguments = {**arguments, "request_key": "fixture/" + str(len(calls))}
            row = {"tool": tool, "arguments": arguments,
                   "response": {"status": "completed", "result": result or {}}}
            calls.append(row)
            return row
        def artifact(text):
            result = {"sha256": workspace.pin(text.encode())["sha256"]}
            append("hia_artifact", {"source": {"kind": "utf8", "text": text}}, {"artifact": result})
            return result
        for name in ("baseline_program", "candidate_program"):
            workload = artifact(workspace.exact(inputs["workload"]))
            append("hia_context", {"workload": workload})
            program = artifact(inputs[name])
            append("hia_candidate", {"change": {"kind": "import", "format": "core-json", "source": program}})
        for tool in sorted(workspace.TOOLS - {row["tool"] for row in calls}):
            append(tool, {})
        keyed = [{"tool": row["tool"], "request_key": row["arguments"]["request_key"],
                  "response": workspace.pin(workspace.exact(row["response"]).encode())}
                 for row in calls if "request_key" in row["arguments"]]
        jobs = {"unexecuted-control-job": workspace.pin(b"unchanged history control")}
        parent = {"checks": {"installed_workspace_original_eleven_tools_adopt_and_rollback": True,
                            "installed_workspace_restart_all_original_keys_without_new_job": True,
                            "installed_workspace_original_native_refusals": True},
            "workspace_build": build, "distribution_inputs": [self.selected],
            "workspace_scenario": {"calls": calls, "scenario": {
                "evaluation": {"outcome": "improved", "planned_workload_complete": True},
                "baseline_build": {"native_artifact": {"sha256": "a" * 64}},
                "rollback": {"active_artifact": {"sha256": "a" * 64}}}},
            "restart_replay": {"jobs_before_and_after": jobs},
            "workspace_restart_replay": {"original_keyed_responses": keyed, "jobs_before_and_after": jobs}}
        return parent

    def test_whole_frozen_inputs_and_explicit_path_are_required(self):
        self.assertEqual(len(self.inputs), 5)
        self.assertEqual(len(self.workload["cases"]), 256)
        with self.assertRaises(ValueError):
            workspace.read_inputs(self.runtime, self.root / "alternate-manifest.json")
        manifest = json.loads(self.manifest.read_bytes())
        baseline = self.runtime / manifest["inputs"]["baseline"]["path"]
        baseline.write_bytes(b"changed project")
        with self.assertRaises(ValueError):
            workspace.read_inputs(self.runtime, self.manifest)
        manifest["inputs"]["baseline"].update(workspace.pin(baseline.read_bytes()))
        self.manifest.write_bytes(encoded(manifest))
        with self.assertRaisesRegex(ValueError, "complete frozen workspace manifest"):
            workspace.read_inputs(self.runtime, self.manifest)

    def test_redirected_and_oversized_physical_inputs_are_rejected(self):
        path = self.root / "copy"
        path.symlink_to(self.package)
        with self.assertRaises(ValueError):
            workspace.read_file(path, 8192)
        alias = self.root / "alias"
        alias.symlink_to(self.installation, target_is_directory=True)
        with self.assertRaises(ValueError):
            workspace.read_file(alias / workspace.EXECUTABLE, 8192)
        with self.assertRaises(ValueError):
            workspace.read_file(self.package, 1)
        with self.assertRaises(ValueError):
            workspace.read_file(self.executable, 8192, mode=0o400)

    def test_complete_descriptor_refuses_coherent_metadata_drift(self):
        executable = workspace.read_file(self.executable, 8192)[1]
        package = workspace.read_file(self.package, 8192)[1]
        workspace.installed_descriptor(encoded(self.descriptor), executable, package, self.sources)
        for field, value in (("mandatory_native_core_admission", False), ("mandatory_native_core_admission", 1),
                             ("core_json_arguments", []), ("agent_catalog_changed", True),
                             ("adoption_authority", True), ("executable_sha256", "0" * 64),
                             ("package_sha256", "0" * 64), ("sources", {}), ("unexpected", True)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                workspace.installed_descriptor(encoded({**self.descriptor, field: value}), executable, package, self.sources)
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}'):
            with self.assertRaises(ValueError):
                workspace.document(raw)

    def test_native_elf_requires_exact_isa_and_no_host_interpreter(self):
        workspace.native_elf(self.image)
        for offset, value in ((18, 183), (54, 55), (56, 0), (64, 3)):
            raw = bytearray(self.image)
            raw[offset] = value
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                workspace.native_elf(bytes(raw))
        with self.assertRaises(ValueError):
            workspace.native_elf(self.image[:-1])

    def test_native_trace_refuses_host_reads_children_and_second_execution(self):
        entry = "/proc/123/fd/8"
        good = trace(entry)
        self.assertEqual(workspace.native_trace(good, entry)["native_file_opens_or_children"], 0)
        for suffix in (b'123 open("source", O_RDONLY) = 3\n',
                       b'123 openat(AT_FDCWD, "source", O_RDONLY) = 3\n',
                       b'123 openat2(AT_FDCWD, "source", {flags=O_RDONLY}, 24) = 3\n',
                       b'123 creat("source", 0600) = 3\n',
                       b'123 clone(child_stack=NULL) = 456\n', b'123 clone3({}, 88) = -1\n',
                       b'123 fork() = 456\n', b'123 vfork() = 456\n',
                       b'123 execve("/usr/bin/python3", [], 0x1) = 0\n',
                       b'123 execveat(8, "", [], 0x1, AT_EMPTY_PATH) = 0\n'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                workspace.native_trace(good + suffix, entry)
        for raw in (good.replace(b"= 0\n", b"= -1 EPERM\n", 1), good.splitlines()[0] + b"\n"):
            with self.assertRaises(ValueError):
                workspace.native_trace(raw, entry)

    def test_disabled_loaded_and_later_imported_host_paths_restore_cleanly(self):
        package = types.ModuleType("hepta")
        package.__path__ = []
        module = types.ModuleType("hepta.hia_core_workspace_json_native")
        original = lambda: "available before and after"
        module.link_workspace = original
        with mock.patch.dict(sys.modules, {"hepta": package, module.__name__: module}):
            with workspace.disabled_host_workspace() as selected:
                self.assertIn(module.__name__ + ".link_workspace", selected)
                with self.assertRaisesRegex(AssertionError, "replaced host"):
                    module.link_workspace()
                with self.assertRaisesRegex(AssertionError, "replaced host"):
                    importlib.import_module("hepta.hia_core_module_graph_native")
            self.assertIs(module.link_workspace, original)
            self.assertEqual(module.link_workspace(), "available before and after")

    def test_original_owner_receives_real_held_file_and_exact_frozen_stdin(self):
        selected, report = self.compile_fixture()
        self.assertEqual(self.capture_count, 4)
        self.assertEqual(selected["baseline_program"], "  exact unparsed workspace-baseline stdout\n")
        self.assertEqual(selected["candidate_program"], "  exact unparsed workspace-candidate stdout\n")
        self.assertEqual(selected["workload"], self.workload)
        self.assertEqual(report["fixture"], self.frozen)
        self.assertEqual(report["package"]["sha256"], self.selected["package_sha256"])
        workspace.require_execution_image(report["execution_image"], report["executable"])
        self.assertEqual(json.loads(Path(report["binding_record"]["path"]).read_bytes())["execution_image"],
                         report["execution_image"])
        for row in report["commands"]:
            self.assertFalse(Path(row["execution"]["native_entry"]).exists())
            self.assertEqual(Path(row["stdin"]["path"]).read_bytes(), self.inputs[row["name"]])

    def test_mismatched_installed_member_is_rejected_before_owner(self):
        self.selected["members"][workspace.EXECUTABLE]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "complete admitted release member"):
            self.compile_fixture()
        self.assertEqual(self.capture_count, 0)

    def test_failed_owner_keeps_original_files_and_never_imports_partial_stdout(self):
        def fail(*args, **kwargs):
            self.capture_fixture(*args, **kwargs)
            raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])
        with self.assertRaises(subprocess.TimeoutExpired):
            self.compile_fixture(fail)
        self.assertEqual(self.capture_count, 1)
        for name in ("input-binding.json", "workspace-baseline.stdin", "workspace-baseline.stdout",
                     "workspace-baseline.command.json"):
            self.assertTrue((self.output / name).is_file())

    def test_expected_refusal_cannot_mask_success_wrong_exit_or_owner_cancellation(self):
        original_output = self.output
        for variant in ("unexpected-success", "wrong-exit", "cancelled", "foreign-error"):
            self.output = original_output.with_name("refusal-" + variant)
            def changed(*args, **kwargs):
                try:
                    return self.capture_fixture(*args, **kwargs)
                except ValueError:
                    output, label = args[1:3]
                    path = output / (label + ".command.json")
                    row = json.loads(path.read_bytes())
                    if variant == "unexpected-success":
                        row["exit_code"] = 0
                    elif variant == "wrong-exit":
                        row["exit_code"] = 1
                    elif variant == "cancelled":
                        row["owner"]["cancelled"] = True
                    path.write_bytes(encoded(row))
                    if variant == "unexpected-success":
                        return row
                    if variant == "foreign-error":
                        raise ValueError("unrelated owner failure")
                    raise
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                self.compile_fixture(changed)

    def test_input_mutated_during_owner_is_rejected_at_terminal_readback(self):
        def changed(*args, **kwargs):
            row = self.capture_fixture(*args, **kwargs)
            if self.capture_count == 1:
                (self.source / workspace.SOURCES[0]).write_bytes(b"changed original source")
            return row
        with self.assertRaises(ValueError):
            self.compile_fixture(changed)

    def test_complete_record_rereads_actual_files_and_keeps_original_key_set(self):
        parent = self.parent_fixture()
        workspace.require_completed(parent, self.frozen)
        # Persisted JSON changes physical tuples into lists; identity remains
        # byte-for-byte equal across the original subprocess report boundary.
        workspace.require_completed(json.loads(encoded(parent)), json.loads(encoded(self.frozen)))

    def test_missing_tools_imports_workload_adoption_or_replay_are_refused(self):
        parent = self.parent_fixture()
        variants = []
        value = copy.deepcopy(parent)
        value["checks"]["installed_workspace_restart_all_original_keys_without_new_job"] = False
        variants.append(value)
        value = copy.deepcopy(parent)
        value["workspace_build"]["commands"].pop()
        variants.append(value)
        value = copy.deepcopy(parent)
        value["checks"]["installed_workspace_original_native_refusals"] = False
        variants.append(value)
        for tool in ("hia_emit", "hia_candidate", "hia_context"):
            value = copy.deepcopy(parent)
            value["workspace_scenario"]["calls"] = [row for row in value["workspace_scenario"]["calls"] if row["tool"] != tool]
            variants.append(value)
        for tool, field, replacement in (("hia_candidate", "change", {"kind": "import", "format": "assembly"}),
                                         ("hia_context", "workload", {"sha256": "0" * 64})):
            value = copy.deepcopy(parent)
            next(row for row in value["workspace_scenario"]["calls"] if row["tool"] == tool)["arguments"][field] = replacement
            variants.append(value)
        value = copy.deepcopy(parent)
        value["workspace_scenario"]["scenario"]["evaluation"]["outcome"] = "unknown"
        variants.append(value)
        value = copy.deepcopy(parent)
        value["workspace_scenario"]["scenario"]["rollback"]["active_artifact"] = {"sha256": "b" * 64}
        variants.append(value)
        value = copy.deepcopy(parent)
        value["workspace_restart_replay"]["original_keyed_responses"].pop()
        variants.append(value)
        value = copy.deepcopy(parent)
        value["workspace_restart_replay"]["jobs_before_and_after"] = {}
        variants.append(value)
        for index, changed in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(ValueError):
                workspace.require_completed(changed, self.frozen)

    def test_changed_command_owner_stream_or_package_cannot_reuse_success(self):
        parent = self.parent_fixture()
        for field, replacement in (("timeout_seconds", 21), ("exit_code", False),
                                   ("timed_out", True), ("output_finalized", False),
                                   ("argv", ["/usr/bin/python3"]), ("owner", {"owned_tree_empty": False})):
            changed = copy.deepcopy(parent)
            changed["workspace_build"]["commands"][0]["command"][field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                workspace.require_completed(changed, self.frozen)
        changed = copy.deepcopy(parent)
        changed["workspace_build"]["package"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            workspace.require_completed(changed, self.frozen)
        stream = Path(parent["workspace_build"]["commands"][0]["stdout"]["path"])
        stream.write_bytes(stream.read_bytes() + b"changed")
        with self.assertRaises(ValueError):
            workspace.require_completed(parent, self.frozen)

    def test_closed_sealed_descriptor_is_rejected_before_original_owner(self):
        original = workspace.compiler_command
        def close_entry(trace_path, entry):
            command = original(trace_path, entry)
            os.close(int(entry.rsplit("/", 1)[1]))
            return command
        with mock.patch.object(workspace, "compiler_command", close_entry):
            with self.assertRaisesRegex(ValueError, "execution descriptor is unavailable"):
                self.compile_fixture()
        self.assertEqual(self.capture_count, 0)

    def test_changed_installed_inode_cannot_change_owner_execution_bytes(self):
        inode = self.executable.stat().st_ino
        def mutate(*args, **kwargs):
            self.executable.chmod(0o700)
            self.executable.write_bytes(self.image[:-1] + b"\xff")
            self.executable.chmod(0o500)
            self.assertEqual(self.executable.stat().st_ino, inode)
            # This checks the actual held sealed bytes, even though the owner
            # report itself is a synthetic control and performs no HIA work.
            return self.capture_fixture(*args, **kwargs)
        with self.assertRaisesRegex(ValueError, "execution descriptor physical identity changed"):
            self.compile_fixture(mutate)
        self.assertEqual(self.capture_count, 1)

    def test_missing_or_changed_execution_custody_cannot_reuse_success(self):
        parent = self.parent_fixture()
        variants = []
        for key in ("execution_image", "binding_record"):
            changed = copy.deepcopy(parent)
            del changed["workspace_build"][key]
            variants.append(changed)
        for seals in (0, 7, True):
            changed = copy.deepcopy(parent)
            changed["workspace_build"]["execution_image"]["image"]["seals"] = seals
            variants.append(changed)
        for field in ("image_before", "image_after"):
            changed = copy.deepcopy(parent)
            del changed["workspace_build"]["commands"][0][field]
            variants.append(changed)
        changed = copy.deepcopy(parent)
        image = changed["workspace_build"]["execution_image"]
        image["entry"] += "0"
        for row in changed["workspace_build"]["commands"]:
            row["image_before"] = copy.deepcopy(image)
            row["image_after"] = copy.deepcopy(image)
            row["execution"]["native_entry"] = image["entry"]
            row["command"]["argv"][-2] = image["entry"]
        variants.append(changed)
        for index, changed in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(ValueError):
                workspace.require_completed(changed, self.frozen)
        binding = Path(parent["workspace_build"]["binding_record"]["path"])
        binding.chmod(0o600)
        value = json.loads(binding.read_bytes())
        value["execution_image"]["image"]["seals"] = 7
        binding.write_bytes(encoded(value))
        binding.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "original sealed input binding changed"):
            workspace.require_completed(parent, self.frozen)

    def test_workflow_runs_the_explicit_case_and_both_cli_parsers_accept_it(self):
        workflow = (ROOT / ".github/workflows/hia-current-native-campaign.yml").read_text()
        self.assertIn('--workspace-inputs "$GITHUB_WORKSPACE/' + workspace.MANIFEST + '"', workflow)
        self.assertIn("test_hia_current_native_workspace", workflow)
        for name in ("hia_current_native_acceptance.py", "hia_current_native_campaign.py"):
            result = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "tests" / name), "--help"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn(b"--workspace-inputs", result.stdout)



def exit_elf(code):
    """Actual static x86_64 ELF: exit(code), with no file access or children."""
    machine = b"\xb8\x3c\0\0\0\xbf" + struct.pack("<I", code) + b"\x0f\x05"
    raw = bytearray(120 + len(machine))
    raw[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16,
                     2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x400000, 0x400000, len(raw), len(raw), 4096)
    raw[120:] = machine
    return bytes(raw)


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64",
                     "actual execution custody requires Linux x86_64")
class SealedExecutionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-sealed-execution-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.path = self.root / "installed"
        self.raw = exit_elf(41)
        self.path.write_bytes(self.raw)
        self.path.chmod(0o500)
        self.captured = workspace.read_file(self.path, 8192, mode=0o500)[1]

    def sealed(self):
        return workspace.sealed_installed_executable(self.path, self.raw, self.captured)

    def run_entry(self, entry):
        return subprocess.run([entry], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=5, env={"PATH": "", "LANG": "C", "LC_ALL": "C"}).returncode

    def assert_closed(self, descriptors):
        self.assertTrue(descriptors)
        for descriptor in descriptors:
            with self.assertRaises(OSError) as error:
                os.fstat(descriptor)
            self.assertEqual(error.exception.errno, errno.EBADF)

    def test_real_original_command_executes_the_same_fully_sealed_image(self):
        with self.sealed() as (entry, record, recheck):
            descriptor = int(entry.rsplit("/", 1)[1])
            self.assertEqual(fcntl.fcntl(descriptor, workspace.F_GET_SEALS), workspace.EXECUTION_SEALS)
            self.assertEqual(Path(entry).read_bytes(), self.raw)
            trace_path = self.root / "actual.trace"
            command = workspace.compiler_command(trace_path, entry)
            observed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=20, cwd=self.root, env={"PATH": "", "LANG": "C", "LC_ALL": "C"})
            self.assertEqual((observed.returncode, observed.stdout, observed.stderr), (41, b"", b""))
            self.assertEqual(workspace.native_trace(trace_path.read_bytes(), entry),
                             {"execve": 2, "native_entry": entry, "native_file_opens_or_children": 0})
            self.assertEqual(record, recheck())
        self.assertFalse(Path(entry).exists())

    def test_real_seals_deny_write_grow_and_shrink_without_changing_executable_bytes(self):
        completed, refused = False, False
        try:
            with self.sealed() as (entry, record, _):
                descriptor = int(entry.rsplit("/", 1)[1])
                for operation in (lambda: os.write(descriptor, b"x"),
                                  lambda: os.ftruncate(descriptor, len(self.raw) + 1),
                                  lambda: os.ftruncate(descriptor, len(self.raw) - 1)):
                    with self.assertRaises(OSError) as error:
                        operation()
                    self.assertEqual(error.exception.errno, errno.EPERM)
                    self.assertEqual(Path(entry).read_bytes(), self.raw)
                self.assertEqual(fcntl.fcntl(descriptor, workspace.F_GET_SEALS), workspace.EXECUTION_SEALS)
                self.assertEqual(self.run_entry(entry), 41)
                observed = workspace.identity(os.fstat(descriptor))
                completed = True
        except ValueError as error:
            # Linux may update mtime/ctime before a sealed write is refused.
            # Keep the production full-identity rejection in that case.
            self.assertEqual(str(error), "installed workspace: execution descriptor physical identity changed")
            refused = True
        self.assertTrue(completed)
        self.assertEqual(observed[:6], tuple(record["image"]["physical"][:6]))
        self.assertEqual(refused, observed != tuple(record["image"]["physical"]))
        self.assertFalse(Path(entry).exists())

    def test_same_inode_mutation_executes_changed_ordinary_fd_but_never_sealed_bytes(self):
        ordinary = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, ordinary)
        ordinary_entry = "/proc/" + str(os.getpid()) + "/fd/" + str(ordinary)
        inode = self.path.stat().st_ino
        self.assertEqual(self.run_entry(ordinary_entry), 41)
        with self.assertRaisesRegex(ValueError, "execution descriptor physical identity changed"):
            with self.sealed() as (entry, _, recheck):
                self.path.chmod(0o700)
                self.path.write_bytes(exit_elf(42))
                self.path.chmod(0o500)
                self.assertEqual(self.path.stat().st_ino, inode)
                self.assertEqual(self.run_entry(ordinary_entry), 42)
                self.assertEqual(self.run_entry(entry), 41)
                with self.assertRaises(ValueError):
                    recheck()
        self.assertFalse(Path(entry).exists())

    def test_mutation_before_freeze_never_yields_an_executable(self):
        self.path.chmod(0o700)
        self.path.write_bytes(exit_elf(42))
        self.path.chmod(0o500)
        with self.assertRaisesRegex(ValueError, "execution descriptor physical identity changed"):
            with self.sealed():
                self.fail("changed installation reached execution")

    def test_actual_incomplete_seals_are_rejected_and_closed(self):
        actual_create, actual_fcntl = os.memfd_create, fcntl.fcntl
        descriptors, masks = [], []
        def create(*args):
            descriptor = actual_create(*args)
            descriptors.append(descriptor)
            return descriptor
        def incomplete(descriptor, operation, *args):
            result = (actual_fcntl(descriptor, operation, 7) if operation == workspace.F_ADD_SEALS
                      else actual_fcntl(descriptor, operation, *args))
            if operation == workspace.F_GET_SEALS:
                masks.append(result)
            return result
        with mock.patch.object(workspace.os, "memfd_create", create), \
             mock.patch.object(workspace.fcntl, "fcntl", incomplete):
            with self.assertRaisesRegex(ValueError, "complete installed bytes or seals"):
                with self.sealed():
                    self.fail("writeable execution image was accepted")
        self.assertEqual(masks, [7])
        self.assert_closed(descriptors)

    def test_short_writes_are_completed_but_zero_write_fails_without_fallback(self):
        actual_write, actual_create = os.write, os.memfd_create
        with mock.patch.object(workspace.os, "write", lambda fd, raw: actual_write(fd, raw[:7])):
            with self.sealed() as (entry, _, recheck):
                self.assertEqual(Path(entry).read_bytes(), self.raw)
                self.assertEqual(self.run_entry(entry), 41)
                recheck()
        descriptors = []
        def create(*args):
            descriptor = actual_create(*args)
            descriptors.append(descriptor)
            return descriptor
        with mock.patch.object(workspace.os, "memfd_create", create), \
             mock.patch.object(workspace.os, "write", return_value=0):
            with self.assertRaisesRegex(ValueError, "copy did not advance"):
                with self.sealed():
                    self.fail("incomplete image reached execution")
        self.assert_closed(descriptors)

    def test_seal_failure_closes_both_descriptors_without_ordinary_execution_fallback(self):
        actual_open, actual_create, actual_fcntl = os.open, os.memfd_create, fcntl.fcntl
        descriptors = []
        def opened(*args):
            descriptor = actual_open(*args)
            descriptors.append(descriptor)
            return descriptor
        def created(*args):
            descriptor = actual_create(*args)
            descriptors.append(descriptor)
            return descriptor
        def fail(descriptor, operation, *args):
            if operation == workspace.F_ADD_SEALS:
                raise OSError(errno.EPERM, "control refuses sealing")
            return actual_fcntl(descriptor, operation, *args)
        with mock.patch.object(workspace.os, "open", opened), \
             mock.patch.object(workspace.os, "memfd_create", created), \
             mock.patch.object(workspace.fcntl, "fcntl", fail):
            with self.assertRaises(OSError):
                with self.sealed():
                    self.fail("sealing failure used an ordinary installed file")
        self.assertEqual(len(descriptors), 2)
        self.assert_closed(descriptors)

    def test_closed_descriptor_cannot_execute_or_pass_readback(self):
        with self.assertRaisesRegex(ValueError, "execution descriptor is unavailable"):
            with self.sealed() as (entry, _, recheck):
                os.close(int(entry.rsplit("/", 1)[1]))
                self.assertFalse(Path(entry).exists())
                # posix_spawn does not allocate Popen stdout/stderr pipes that
                # could themselves reuse the deliberately closed fd number.
                with self.assertRaises(FileNotFoundError):
                    os.posix_spawn(entry, [entry], {"PATH": "", "LANG": "C", "LC_ALL": "C"})
                with self.assertRaisesRegex(ValueError, "execution descriptor is unavailable"):
                    recheck()
        self.assertFalse(Path(entry).exists())

    def test_reused_descriptor_is_rejected_without_closing_foreign_file(self):
        foreign_path = self.root / "foreign"
        foreign_path.write_bytes(b"foreign descriptor control")
        replaced = None
        try:
            with self.assertRaisesRegex(ValueError, "execution descriptor physical identity changed"):
                with self.sealed() as (entry, _, _):
                    replaced = int(entry.rsplit("/", 1)[1])
                    other = os.open(foreign_path, os.O_RDONLY | os.O_CLOEXEC)
                    try:
                        os.dup2(other, replaced)
                    finally:
                        os.close(other)
            self.assertEqual(os.pread(replaced, 1024, 0), b"foreign descriptor control")
        finally:
            if replaced is not None:
                os.close(replaced)

    def test_returned_record_cannot_modify_private_readback_expectations(self):
        with self.sealed() as (_, record, recheck):
            original = copy.deepcopy(record)
            record["image"]["seals"] = 0
            record["installed"]["sha256"] = "0" * 64
            observed = recheck()
            self.assertEqual(observed, original)
            observed["image"]["physical"][5] = 1
            self.assertEqual(recheck(), original)


if __name__ == "__main__":
    unittest.main()
