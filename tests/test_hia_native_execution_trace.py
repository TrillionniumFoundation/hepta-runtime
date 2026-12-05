#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Trace custody controls, including a real compiled non-HIA control fixture."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "native_execution_trace", Path(__file__).with_name("hia_native_execution_trace.py"))
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)


class TraceReadbackTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.path = self.root / "trace"
        self.entry = self.root / "entry"
        self.lines = [f'101 execve("{self.entry}", ["fixture"], 0x0 /* 0 vars */) = 0\n',
            '102 execveat(5, "", ["child"], 0x0 /* 0 vars */, AT_EMPTY_PATH <unfinished ...>\n',
            '102 <... execveat resumed>) = 0\n', '102 +++ exited with 0 +++\n',
            '101 --- SIGCHLD {si_signo=SIGCHLD, si_pid=102} ---\n', '101 +++ exited with 0 +++\n']

    def parse(self, lines=None, **kwargs):
        self.path.write_text("".join(self.lines if lines is None else lines))
        return observer.trace_summary(self.path, self.entry, expected_pid=101, **kwargs)

    def test_split_descriptor_call_and_actual_terminal_pids_are_bound(self):
        result = self.parse(required_pids=[102])
        self.assertEqual((result["execve"], result["execveat"], result["executed_processes"]), (1, 1, 2))
        with self.assertRaisesRegex(RuntimeError, "retained native owner"):
            self.parse(required_pids=[999])

    def test_foreign_path_execution_and_descriptor_flag_spoof_are_refused(self):
        replacements = [
            '102 execve("/usr/bin/python3", ["python3"], 0x0) = 0\n',
            '102 execveat(5, "/tmp/not-empty", ["child"], 0x0, AT_EMPTY_PATH) = 0\n',
            '102 execveat(5, "", ["AT_EMPTY_PATH"], 0x0, 0) = 0\n']
        for row in replacements:
            with self.subTest(row=row), self.assertRaises(RuntimeError):
                self.parse([self.lines[0], row, *self.lines[3:]])

    def test_unmatched_resumes_truncation_and_missing_terminals_are_refused(self):
        cases = [self.lines[0:1] + self.lines[2:], self.lines[:-1],
                 self.lines[:3] + self.lines[4:], self.lines[:2] + self.lines[3:],
                 self.lines[:-1] + [self.lines[-1].rstrip("\n")]]
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                self.parse(rows)

    def test_trace_symlink_and_duplicate_receipt_keys_are_refused(self):
        self.path.write_text("".join(self.lines))
        link = self.root / "link"
        link.symlink_to(self.path)
        with self.assertRaisesRegex(RuntimeError, "symlinks"):
            observer.trace_summary(link, self.entry)
        self.path.write_text('{"status":"PASS","status":"HOLD"}')
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            observer.read_json(self.path)

    def observation_fixture(self):
        self.entry.write_bytes(b"non-executable custody fixture")
        directory = self.root / "observation"
        directory.mkdir()
        trace = directory / "execution.trace"
        trace.write_text("".join([*self.lines[:3],
            '103 execveat(7, "", ["fixture-leader"], 0x0, AT_EMPTY_PATH) = 0\n',
            '103 +++ exited with 0 +++\n', *self.lines[3:]]))
        (directory / "stdout").write_bytes(b"fixture result")
        (directory / "stderr").write_bytes(b"")
        row = {"schema": observer.SCHEMA, "status": "OBSERVED_NATIVE_EXECUTION_PASS",
               "source_commit": "1" * 40, "stage": "cold", "argv": [str(self.entry)],
               "trace_argv": observer.command([str(self.entry)], directory),
               "environment": dict(observer.ENVIRONMENT), "returncode": 0, "pid": 101,
               "observed_entry_process_terminal": True, "observer_timeout": False,
               "observer_termination_requests": [], "observer": observer.pin(observer.__file__),
               "whole_stack_native": False, "entry": observer.pin(self.entry),
               "stdout": observer.pin(directory / "stdout"), "stderr": observer.pin(directory / "stderr"),
               "trace_raw": observer.pin(trace), "trace": observer.trace_summary(trace, self.entry)}
        (directory / "observation.json").write_text(json.dumps(row))
        return directory, row

    def test_owner_pid_budget_flags_and_exact_extent_are_bound(self):
        directory, row = self.observation_fixture()
        owner = self.root / "owner"
        words = [int.from_bytes(b"HIACOR01", "little"), 0, 102, 101, 1000, 180000001000,
                 180, 3000000000, 103, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 2000,
                 3000002000, 0, 1, 3000, 0, 4096, 16384, 65536, 1, 0, 0, 0]
        owner.write_bytes(struct.pack("<32Q", *words))
        expected = {"expected_argv": row["argv"], "expected_entry": row["entry"]}
        observer.admit_execution(directory, source="1" * 40, stage="cold", owner_receipt=owner, **expected)
        for index, value in [(3, 999), (6, 181), (5, 180000001001), (12, 0), (18, 1)]:
            changed = words.copy()
            changed[index] = value
            owner.write_bytes(struct.pack("<32Q", *changed))
            with self.subTest(index=index), self.assertRaisesRegex(RuntimeError, "native owner"):
                observer.admit_execution(directory, source="1" * 40, stage="cold", owner_receipt=owner, **expected)

    def test_self_reported_entry_and_full_argv_cannot_replace_trusted_inputs(self):
        directory, row = self.observation_fixture()
        original = json.loads(json.dumps(row))
        expected = {"expected_argv": [str(self.entry)], "expected_entry": observer.pin(self.entry)}
        observer.admit_execution(directory, source="1" * 40, stage="cold", **expected)
        foreign = self.root / "foreign-entry"
        foreign.write_bytes(self.entry.read_bytes())
        for argv in ([str(foreign)], [str(self.entry), "--source", "/foreign/source"],
                     [str(self.entry), "--timeout-seconds", "181"]):
            row = {**original, "argv": argv, "trace_argv": observer.command(argv, directory)}
            (directory / "observation.json").write_text(json.dumps(row))
            with self.subTest(argv=argv), self.assertRaisesRegex(RuntimeError, "trusted invocation"):
                observer.admit_execution(directory, source="1" * 40, stage="cold", **expected)
        self.entry.write_bytes(b"different purported ELF at the same selected path")
        row = {**original, "entry": observer.pin(self.entry)}
        (directory / "observation.json").write_text(json.dumps(row))
        with self.assertRaisesRegex(RuntimeError, "independently admitted tool"):
            observer.admit_execution(directory, source="1" * 40, stage="cold", **expected)

    def test_real_audit_rejection_cannot_leak_an_open_evidence_descriptor(self):
        source = Path(observer.__file__).absolute()
        helper = source.with_name("hia_native_helper_mcp_integration.py")
        self.path.write_bytes(b"audit descriptor fixture")
        code = r'''
import errno, importlib.util, os, sys
loaded = []
for index, path in enumerate(sys.argv[1:3]):
    spec = importlib.util.spec_from_file_location("audit_control_" + str(index), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    loaded.append(module)
blocked = []
def audit(event, args):
    if event == "open" and type(args[0]) is int:
        blocked.append(args[0])
        raise PermissionError("real audit fdopen refusal")
sys.addaudithook(audit)
for index, module in enumerate(loaded):
    try:
        if index == 0:
            module.pin(sys.argv[3])
        else:
            module.ordinary_bytes(sys.argv[3], 1024)
    except PermissionError as error:
        assert str(error) == "real audit fdopen refusal"
    else:
        raise AssertionError("audit hook did not reject fdopen")
    assert len(blocked) == index + 1
    try:
        os.fstat(blocked[-1])
    except OSError as error:
        assert error.errno == errno.EBADF
    else:
        raise AssertionError("evidence descriptor leaked after audit refusal")
print("two real fdopen audit refusals closed both original descriptors")
'''
        result = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(source), str(helper), str(self.path)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("closed both original descriptors", result.stdout)


class ActualExternalObserverControls(unittest.TestCase):
    """The C fixture tests tracing only; it is never a HIA qualification product."""
    @classmethod
    def setUpClass(cls):
        retained = os.environ.get("HIA_NATIVE_EXECUTION_CONTROL_EVIDENCE")
        cls.temporary = None if retained else tempfile.TemporaryDirectory()
        cls.root = Path(retained if retained else cls.temporary.name).resolve()
        if retained:
            cls.root.mkdir(mode=0o700, exist_ok=False)
        cls.source = cls.root / "external-observer-control.c"
        cls.entry = cls.root / "external-observer-control"
        cls.source.write_text(r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc != 2) return 64;
  if (!strcmp(argv[1], "--child")) return 0;
  if (!strcmp(argv[1], "--failure")) return 7;
  if (!strcmp(argv[1], "--sleep")) { sleep(10); return 0; }
  int source = open(argv[0], O_RDONLY), image = memfd_create("trace-control", MFD_CLOEXEC);
  if (source < 0 || image < 0) return 65;
  char buffer[4096]; ssize_t size;
  while ((size = read(source, buffer, sizeof buffer)) > 0)
    if (write(image, buffer, size) != size) return 66;
  close(source);
  int child = fork();
  if (child == 0) {
    char *args[] = {"trace-control-child", "--child", NULL};
    char *env[] = {NULL};
    execveat(image, "", args, env, AT_EMPTY_PATH);
    _exit(67);
  }
  int status = 0;
  if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 68;
  const char data[] = "external control only\n";
  int output = open(argv[1], O_WRONLY|O_CREAT|O_EXCL, 0600);
  if (output < 0 || write(output, data, sizeof data - 1) != sizeof data - 1) return 69;
  close(output);
  return write(1, data, sizeof data - 1) == sizeof data - 1 ? 0 : 70;
}
''')
        subprocess.run(["/usr/bin/cc", "-Wall", "-Wextra", "-Werror", str(cls.source),
                        "-o", str(cls.entry)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        if cls.temporary is not None:
            cls.temporary.cleanup()

    def test_real_detached_trace_is_admitted_then_source_result_and_log_tampering_refused(self):
        output, result = self.root / "success", self.root / "result"
        expected = {"expected_argv": [str(self.entry), str(result)], "expected_entry": observer.pin(self.entry)}
        row = observer.observe([str(self.entry), str(result)], directory=output,
            source="1" * 40, stage="cold", timeout=10, result=result)
        self.assertEqual(row["returncode"], 0)
        admitted = observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **expected)
        self.assertFalse(admitted["whole_stack_native"])
        self.assertEqual(admitted["trace"]["execveat"], 1)
        with self.assertRaisesRegex(RuntimeError, "another source"):
            observer.admit_execution(output, source="2" * 40, stage="cold", expected_result=result, **expected)
        changed = {**expected, "expected_argv": [str(self.entry), str(result), "--foreign-source"]}
        with self.assertRaisesRegex(RuntimeError, "trusted invocation"):
            observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **changed)
        raw = result.read_bytes()
        result.write_bytes(b"substituted result")
        with self.assertRaisesRegex(RuntimeError, "result bytes"):
            observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **expected)
        result.write_bytes(raw)
        trace = output / "execution.trace"
        trace.write_bytes(trace.read_bytes() + b'999 execve("/bin/sh", [], 0x0) = 0\n')
        with self.assertRaisesRegex(RuntimeError, "foreign path"):
            observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **expected)

    def test_real_valid_elf_substitution_is_refused_by_independent_entry_identity(self):
        entry, output, result = self.root / "substituted-entry", self.root / "substituted-execution", self.root / "substituted-result"
        expected = observer.pin(self.entry)
        entry.write_bytes(self.entry.read_bytes() + b"different valid ELF custody control\n")
        entry.chmod(0o700)
        argv = [str(entry), str(result)]
        row = observer.observe(argv, directory=output, source="1" * 40, stage="prebuild", timeout=10, result=result)
        self.assertEqual(row["returncode"], 0)
        self.assertGreater(row["trace"]["execveat"], 0)
        with self.assertRaisesRegex(RuntimeError, "independently admitted tool"):
            observer.admit_execution(output, source="1" * 40, stage="prebuild", expected_argv=argv,
                                     expected_entry=expected, expected_result=result)

    def test_real_failure_and_observer_timeout_preserve_actual_terminal_receipts(self):
        for name, argument, timeout, expected in [
                ("failure", "--failure", 10, 7), ("timeout", "--sleep", 0.1, -15)]:
            directory = self.root / name
            with self.subTest(name=name), self.assertRaises(Exception):
                observer.observe([str(self.entry), argument], directory=directory,
                    source="1" * 40, stage="cold", timeout=timeout)
            row = json.loads((directory / "observation.json").read_bytes())
            self.assertEqual(row["status"], "HOLD")
            self.assertEqual(row["returncode"], expected)
            self.assertTrue(row["observed_entry_process_terminal"])
            self.assertEqual(row["observer_timeout"], name == "timeout")
            self.assertIn("stdout", row)
            self.assertIn("stderr", row)


class PrivateObserverProfileControls(unittest.TestCase):
    """Synthetic metadata/readback controls; no native image or privilege grant."""

    def setUp(self):
        from copy import deepcopy
        from unittest import mock
        self.copy = deepcopy
        self.mock = mock
        self.helper = observer.privilege_helper()
        for name in ("prepare", "set_capability", "capture", "revoke"):
            guard = mock.patch.object(self.helper, name,
                side_effect=AssertionError("data-only control cannot execute or grant privileges"))
            guard.start()
            self.addCleanup(guard.stop)
        guard = mock.patch.object(subprocess, "Popen",
            side_effect=AssertionError("data-only control cannot start a process"))
        guard.start()
        self.addCleanup(guard.stop)

    @staticmethod
    def process(pid, *, ppid, tracer=0, caps=0, nnp=0, seccomp=0, group=None, ticks=12345):
        group = pid if group is None else group
        status = (f"Pid:\t{pid}\nTgid:\t{pid}\nPPid:\t{ppid}\nTracerPid:\t{tracer}\n"
                  f"Uid:\t1001\t1001\t1001\t1001\nGid:\t1001\t1001\t1001\t1001\n"
                  f"CapInh:\t0000000000000000\nCapPrm:\t{caps:016x}\nCapEff:\t{caps:016x}\n"
                  f"CapBnd:\t0000000000080000\nCapAmb:\t0000000000000000\n"
                  f"NoNewPrivs:\t{nnp}\nSeccomp:\t{seccomp}\n")
        tail = ["S", str(ppid), str(group), str(group)] + ["0"] * 15 + [str(ticks)]
        value = f"{pid} (synthetic metadata only) " + " ".join(tail)
        return {"stat_before": value, "stat_after": value, "status": status}

    def fixture(self):
        helper = self.helper
        directory = Path("/__hia_data_only__/native-trace-observer")
        def file(path, *, inode, uid=1001, mode=0o100500, digest="a", caps=""):
            return {"path": str(path), "pin": {"bytes": 4096, "sha256": digest * 64},
                    "physical": [1, inode, mode, uid, uid, 1, 4096, 10, 10],
                    "capability_hex": caps}
        cap = struct.pack("<5I", 0x02000001, 1 << 19, 0, 0, 0).hex()
        system = file(helper.SYSTEM_STRACE, inode=11, uid=0, mode=0o100755)
        copied = file(directory / "strace", inode=12, caps=cap)
        lease_file = file(directory / "lease.json", inode=13, mode=0o100600, digest="b")
        helper_file = file(helper.__file__, inode=14, mode=0o100644, digest="c")
        sudo = file(helper.SUDO, inode=15, uid=0, mode=0o104755, digest="d")
        setcap = file(helper.SETCAP, inode=16, uid=0, mode=0o100755, digest="e")
        kernel = {"sysname": "Linux", "release": "synthetic", "version": "data-only", "machine": "x86_64"}
        caller = self.process(301, ppid=1)
        source = {"bytes": 2048, "sha256": "f" * 64}
        lease = {"schema": helper.SCHEMA, "observer": source, "helper": helper_file["pin"],
                 "uid": 1001, "gid": 1001, "caller": caller, "kernel": kernel,
                 "system_strace": system, "private_strace": copied,
                 "setup_tools": {"sudo": sudo, "setcap": setcap},
                 "product_executed": False, "whole_stack_native": False}
        physical = [1, 10, 0o40700, 1001, 1001]
        profile = {"lease": lease_file, "definition": lease, "directory_physical": physical}
        files = {item["path"]: item for item in (system, copied, lease_file, helper_file, sudo, setcap)}
        entry = file("/__hia_data_only__/native-entry", inode=17, mode=0o100755, digest="1")
        native = self.process(302, ppid=301, tracer=304, nnp=1, seccomp=2)
        native["executable"] = {name: entry[name] for name in ("path", "pin", "physical")}
        tracer = self.process(304, ppid=1, caps=1 << 19, group=302)
        record = {"schema": "hepta.runtime.actual-tracer-privileges.v2", "native_pid": 302,
                  "boot_id": "12345678-1234-1234-1234-123456789abc", "caller": caller,
                  "native": native, "tracer": tracer, "tracer_pidfd_opened": True,
                  "tracer_image_identity": helper.tracer_image_identity(profile),
                  "qualified_scope": helper.QUALIFIED_SCOPE, "absolute_proof": False}
        # Trusted inputs and observed snapshots must not share mutable objects.
        return {"directory": directory, "source": self.copy(source), "lease": self.copy(lease),
                "files": self.copy(files), "profile": self.copy(profile), "entry": self.copy(entry),
                "record": self.copy(record), "kernel": self.copy(kernel), "physical": list(physical)}

    def selected(self, data, *, late_lease=False, late_directory=False):
        from contextlib import ExitStack
        helper, mock = self.helper, self.mock
        lease_reads, directory_reads = 0, 0
        def record(path, **kwargs):
            nonlocal lease_reads
            result = self.copy(data["files"][str(Path(path).absolute())])
            if Path(path).name == "lease.json":
                lease_reads += 1
                if late_lease and lease_reads > 1:
                    result["physical"][1] += 1
            return result
        def directory(path):
            nonlocal directory_reads
            directory_reads += 1
            result = list(data["physical"])
            if late_directory and directory_reads > 1:
                result[1] += 1
            return result
        with ExitStack() as stack:
            for context in (
                mock.patch.object(Path, "exists", return_value=True),
                mock.patch.object(Path, "is_symlink", return_value=False),
                mock.patch.object(Path, "iterdir", return_value=iter([
                    data["directory"] / "strace", data["directory"] / "lease.json"])),
                mock.patch.object(helper, "private_directory", side_effect=directory),
                mock.patch.object(helper, "file_record", side_effect=record),
                mock.patch.object(helper, "load_json", return_value=self.copy(data["lease"])),
                mock.patch.object(helper, "kernel_identity", return_value=data["kernel"]),
                mock.patch.object(helper.os, "geteuid", return_value=1001),
                mock.patch.object(helper.os, "getegid", return_value=1001),
            ):
                stack.enter_context(context)
            return helper.selected(data["directory"].parent / "data-execution", data["source"])

    def test_only_ptrace_effective_permitted_file_capabilities_are_admitted(self):
        for raw in (struct.pack("<5I", 0x02000001, 1 << 19, 0, 0, 0),
                    struct.pack("<6I", 0x03000001, 1 << 19, 0, 0, 0, 0)):
            self.helper.require_ptrace_capability(raw)
        for raw in (b"", struct.pack("<5I", 0x02000001, (1 << 19) | (1 << 21), 0, 0, 0),
                    struct.pack("<5I", 0x02000001, 1 << 19, 1 << 19, 0, 0),
                    struct.pack("<5I", 0x02000000, 1 << 19, 0, 0, 0),
                    struct.pack("<6I", 0x03000001, 1 << 19, 0, 0, 0, 1001)):
            with self.subTest(raw=raw.hex()), self.assertRaises(RuntimeError):
                self.helper.require_ptrace_capability(raw)

    def test_file_metadata_rejects_setid_writable_foreign_and_multiple_link_inputs(self):
        from types import SimpleNamespace
        base = {"st_mode": 0o100500, "st_nlink": 1, "st_uid": 1001, "st_size": 4096}
        self.helper.validate_file_metadata(SimpleNamespace(**base), uid=1001)
        for delta in ({"st_mode": 0o104500}, {"st_mode": 0o102500}, {"st_mode": 0o100522},
                      {"st_mode": 0o40700}, {"st_nlink": 2}, {"st_uid": 1002}, {"st_size": 0}):
            with self.subTest(delta=delta), self.assertRaises(RuntimeError):
                self.helper.validate_file_metadata(SimpleNamespace(**{**base, **delta}), uid=1001)
        self.helper.validate_file_metadata(
            SimpleNamespace(st_mode=0o104755, st_nlink=2, st_uid=0, st_size=4096),
            uid=1001, system=True, allow_setuid=True)

    def test_selected_profile_accepts_complete_data_and_rejects_changed_copy(self):
        data = self.fixture()
        self.assertEqual(self.selected(data), data["profile"])
        for field, index, replacement in (("pin", "sha256", "2" * 64),
                                          ("physical", 0, 2), ("physical", 1, 22),
                                          ("physical", 2, 0o104500), ("capability_hex", None, "")):
            changed = self.copy(data)
            copied = changed["files"][str(data["directory"] / "strace")]
            if index is None:
                copied[field] = replacement
            else:
                copied[field][index] = replacement
            with self.subTest(field=field, index=index), self.assertRaises(RuntimeError):
                self.selected(changed)

    def test_selected_profile_rejects_changed_helper_observer_kernel_or_caller(self):
        data = self.fixture()
        for target in ("helper", "observer", "kernel", "caller"):
            changed = self.copy(data)
            if target == "helper":
                changed["files"][str(Path(self.helper.__file__).absolute())]["pin"]["sha256"] = "3" * 64
            elif target == "observer":
                changed["lease"]["observer"]["sha256"] = "3" * 64
            elif target == "kernel":
                changed["lease"]["kernel"]["release"] = "foreign"
            else:
                changed["lease"]["caller"]["status"] = changed["lease"]["caller"]["status"].replace(
                    "CapEff:\t0000000000000000", "CapEff:\t0000000000080000")
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                self.selected(changed)

    def test_selected_profile_rejects_schema_claims_setup_and_terminal_reread_changes(self):
        data = self.fixture()
        for target in ("schema", "extra", "product", "setup"):
            changed = self.copy(data)
            if target == "schema":
                changed["lease"]["schema"] = "foreign"
            elif target == "extra":
                changed["lease"]["undeclared"] = True
            elif target == "product":
                changed["lease"]["whole_stack_native"] = True
            else:
                changed["files"][str(self.helper.SETCAP)]["pin"]["sha256"] = "4" * 64
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                self.selected(changed)
        for kwargs in ({"late_lease": True}, {"late_directory": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(RuntimeError):
                self.selected(data, **kwargs)

    def test_capture_data_binds_actual_identity_privileges_and_native_entry(self):
        data = self.fixture()
        self.helper.validate_capture(data["record"], data["profile"], data["entry"], 302)
        cases = [
            ("native", "CapEff:\t0000000000000000", "CapEff:\t0000000000080000"),
            ("native", "CapPrm:\t0000000000000000", "CapPrm:\t0000000000080000"),
            ("native", "NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("native", "Seccomp:\t2", "Seccomp:\t0"),
            ("native", "TracerPid:\t304", "TracerPid:\t305"),
            ("tracer", "CapEff:\t0000000000080000", "CapEff:\t0000000000280000"),
            ("tracer", "CapAmb:\t0000000000000000", "CapAmb:\t0000000000080000"),
            ("tracer", "Uid:\t1001\t1001\t1001\t1001", "Uid:\t1002\t1002\t1002\t1002"),
        ]
        for who, old, new in cases:
            changed = self.copy(data["record"])
            self.assertIn(old, changed[who]["status"])
            changed[who]["status"] = changed[who]["status"].replace(old, new)
            with self.subTest(who=who, old=old), self.assertRaises(RuntimeError):
                self.helper.validate_capture(changed, data["profile"], data["entry"], 302)
        for target in ("pidfd", "native_image", "process_group", "start_ticks"):
            changed = self.copy(data["record"])
            if target == "pidfd":
                changed["tracer_pidfd_opened"] = False
            elif target == "native_image":
                changed["native"]["executable"]["pin"]["sha256"] = "5" * 64
            elif target == "process_group":
                changed["tracer"]["stat_before"] = changed["tracer"]["stat_before"].replace(" 302 302 ", " 999 999 ")
                changed["tracer"]["stat_after"] = changed["tracer"]["stat_before"]
            else:
                changed["tracer"]["stat_after"] = changed["tracer"]["stat_after"].removesuffix("12345") + "12346"
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                self.helper.validate_capture(changed, data["profile"], data["entry"], 302)

    def test_tcb_inference_cannot_claim_direct_image_readback_or_absolute_proof(self):
        data = self.fixture()
        binding = data["record"]["tracer_image_identity"]
        self.assertEqual(binding["method"], "not_direct_procfs_image_readback")
        self.assertFalse(binding["absolute_proof"])
        for target in ("method", "absolute", "scope", "assumptions", "private_bytes", "lease"):
            changed = self.copy(data["record"])
            if target == "method":
                changed["tracer_image_identity"]["method"] = "direct_procfs_image_readback"
            elif target == "absolute":
                changed["absolute_proof"] = True
            elif target == "scope":
                changed["qualified_scope"] = "WHOLE_STACK_ABSOLUTE_PROOF"
            elif target == "assumptions":
                changed["tracer_image_identity"]["assumptions"] = []
            elif target == "private_bytes":
                changed["tracer_image_identity"]["private_strace"]["pin"]["sha256"] = "6" * 64
            else:
                changed["tracer_image_identity"]["lease"]["physical"][1] += 1
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                self.helper.validate_capture(changed, data["profile"], data["entry"], 302)

    def test_missing_privilege_fields_or_receipt_are_rejected(self):
        data = self.fixture()
        for field in ("native", "tracer", "caller", "boot_id", "tracer_pidfd_opened", "tracer_image_identity"):
            changed = self.copy(data["record"])
            del changed[field]
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.helper.validate_capture(changed, data["profile"], data["entry"], 302)
        case = TraceReadbackTests("test_owner_pid_budget_flags_and_exact_extent_are_bound")
        case.setUp()
        self.addCleanup(case.doCleanups)
        directory, row = case.observation_fixture()
        profile = data["profile"]
        row.update(private_tracer=profile, private_tracer_required=True, tracer_terminal_observed=True,
                   qualified_scope=self.helper.QUALIFIED_SCOPE,
                   tracer_image_identity_method=self.helper.TRACER_IDENTITY_METHOD, absolute_proof=False)
        with self.mock.patch.object(observer, "private_tracer", return_value=profile):
            row["trace_argv"] = observer.command(row["argv"], directory)
            for missing_file in (False, True):
                path = directory / "privileges.json"
                if not missing_file:
                    path.write_text("{}")
                elif path.exists():
                    path.unlink()
                (directory / "observation.json").write_text(json.dumps(row))
                with self.subTest(missing_file=missing_file), self.assertRaises((RuntimeError, FileNotFoundError)):
                    observer.admit_execution(directory, source="1" * 40, stage="cold",
                        expected_argv=row["argv"], expected_entry=row["entry"])

    def test_new_privilege_profile_never_accepts_an_opaque_or_nonempty_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "trace"
            entry = Path(temporary) / "entry"
            for argument in ('0x7fbc0ba50860', '"not-empty"'):
                path.write_text(f'101 execve("{entry}", ["entry"], 0x0) = 0\n'
                                f'102 execveat(25, {argument}, 0x0, 0x0, AT_EMPTY_PATH) = 0\n'
                                '102 +++ exited with 4 +++\n101 +++ exited with 0 +++\n')
                with self.subTest(argument=argument), self.assertRaisesRegex(RuntimeError, "empty-path"):
                    observer.trace_summary(path, entry, expected_pid=101)

    def test_required_private_observer_cannot_fall_back_to_system(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            entry, output = root / "not-executable", root / "not-launched"
            entry.write_bytes(b"\x7fELF\x02" + b"\0" * 59)
            with self.assertRaisesRegex(RuntimeError, "required private tracer cannot fall back"):
                observer.observe([str(entry)], directory=output, source="1" * 40,
                                 stage="cold", timeout=10, private_required=True)
            self.assertFalse((output / "stdout").exists())
            self.assertFalse((output / "execution.trace").exists())


class RejectedCaptureDataControls(unittest.TestCase):
    """Failure-observation controls using records and mocked effects only."""

    process = staticmethod(PrivateObserverProfileControls.process)
    fixture = PrivateObserverProfileControls.fixture

    def setUp(self):
        from copy import deepcopy
        from unittest import mock
        self.copy, self.mock = deepcopy, mock
        self.helper = observer.privilege_helper()
        for name in ("prepare", "set_capability", "revoke"):
            guard = mock.patch.object(self.helper, name,
                side_effect=AssertionError("data-only control cannot grant privileges"))
            guard.start()
            self.addCleanup(guard.stop)
        guard = mock.patch.object(subprocess, "Popen",
            side_effect=AssertionError("data-only control cannot start a process"))
        guard.start()
        self.addCleanup(guard.stop)

    def capture_environment(self, data, *, fail_process=None, late_ticks=False):
        from contextlib import ExitStack, contextmanager
        from types import SimpleNamespace

        @contextmanager
        def environment():
            events = []
            child = SimpleNamespace(pid=302, poll=lambda: None)
            def process(pid, *, executable=False):
                events.append(("process", pid, executable))
                if pid == fail_process:
                    raise RuntimeError("synthetic pre-record refusal")
                who = {302: "native", 304: "tracer", 301: "caller"}[pid]
                return self.copy(data["record"][who])
            def proc(path):
                if str(path) == "/proc/sys/kernel/random/boot_id":
                    return data["record"]["boot_id"]
                self.assertEqual(str(path), "/proc/304/stat")
                value = data["record"]["tracer"]["stat_before"]
                return value.removesuffix("12345") + "12346" if late_ticks else value
            with ExitStack() as stack:
                for context in (
                    self.mock.patch.object(self.helper, "process_record", side_effect=process),
                    self.mock.patch.object(self.helper, "proc_text", side_effect=proc),
                    self.mock.patch.object(self.helper.os, "getpid", return_value=301),
                    self.mock.patch.object(self.helper.os, "pidfd_open",
                        side_effect=lambda pid, flags: events.append(("pidfd", pid, flags)) or 700),
                    self.mock.patch.object(self.helper.os, "close",
                        side_effect=lambda fd: events.append(("close", fd))),
                    self.mock.patch.object(self.helper.time, "monotonic", return_value=100.0),
                    self.mock.patch.object(self.helper.time, "sleep",
                        side_effect=AssertionError("this data control permits no retry")),
                ):
                    stack.enter_context(context)
                yield child, events
        return environment()

    def test_original_guard_rejection_retains_the_complete_unmodified_record(self):
        base = self.fixture()
        for who, old, new in (
            ("native", "NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("native", "CapEff:\t0000000000000000", "CapEff:\t0000000000080000"),
            ("tracer", "Uid:\t1001\t1001\t1001\t1001", "Uid:\t1002\t1002\t1002\t1002"),
            ("tracer", "CapPrm:\t0000000000080000", "CapPrm:\t0000000000000000"),
        ):
            data = self.copy(base)
            data["record"][who]["status"] = data["record"][who]["status"].replace(old, new)
            rejected = {}
            with self.subTest(who=who, field=old), self.capture_environment(data) as (child, events):
                with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                    self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=rejected)
            self.assertEqual(rejected, {"record": data["record"]})
            self.assertEqual([event for event in events if event[0] == "close"], [("close", 700)])
            self.assertEqual([event[1] for event in events if event[0] == "process"], [302, 304, 301])

    def test_success_and_the_legacy_signature_do_not_create_rejected_evidence(self):
        data = self.fixture()
        for enabled in (False, True):
            rejected = {}
            with self.subTest(enabled=enabled), self.capture_environment(data) as (child, events):
                kwargs = {"rejected": rejected} if enabled else {}
                actual, descriptor = self.helper.capture(child, data["entry"], data["profile"], 1000, **kwargs)
                self.assertEqual(actual, data["record"])
                self.assertEqual(descriptor, 700)
                self.assertFalse(any(event[0] == "close" for event in events))
            self.assertEqual(rejected, {})

    def test_failure_before_a_complete_record_does_not_invent_evidence(self):
        data = self.fixture()
        for pid in (302, 304, 301):
            rejected = {}
            with self.subTest(pid=pid), self.capture_environment(data, fail_process=pid) as (child, events):
                with self.assertRaisesRegex(RuntimeError, "synthetic pre-record refusal"):
                    self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=rejected)
            self.assertEqual(rejected, {})
            expected = [] if pid == 302 else [("close", 700)]
            self.assertEqual([event for event in events if event[0] == "close"], expected)

    def test_a_prior_oserror_sample_is_not_reused_after_an_incomplete_attempt(self):
        data, rejected = self.fixture(), {}
        with self.capture_environment(data) as (child, events):
            real_process = self.helper.process_record.side_effect
            native_calls = 0
            def process(pid, *, executable=False):
                nonlocal native_calls
                if pid == 302:
                    native_calls += 1
                    if native_calls == 2:
                        raise RuntimeError("second attempt stopped before record assembly")
                return real_process(pid, executable=executable)
            def proc(path):
                if str(path) == "/proc/sys/kernel/random/boot_id":
                    return data["record"]["boot_id"]
                self.assertEqual(str(path), "/proc/304/stat")
                raise OSError("synthetic original post-sample procfs error")
            with self.mock.patch.object(self.helper, "process_record", side_effect=process), \
                 self.mock.patch.object(self.helper, "proc_text", side_effect=proc), \
                 self.mock.patch.object(self.helper.time, "sleep") as delay:
                with self.assertRaisesRegex(RuntimeError, "second attempt stopped"):
                    self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=rejected)
                delay.assert_called_once_with(0.002)
            self.assertEqual(native_calls, 2)
            self.assertEqual(rejected, {})
            self.assertEqual([event for event in events if event[0] == "close"], [("close", 700)])

    def test_post_pidfd_identity_refusal_keeps_a_sample_without_admission(self):
        data, rejected = self.fixture(), {}
        with self.capture_environment(data, late_ticks=True) as (child, events):
            with self.assertRaisesRegex(RuntimeError, "attached tracer identity changed"):
                self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=rejected)
        self.assertEqual(rejected, {"record": data["record"]})
        self.assertEqual([event for event in events if event[0] == "close"], [("close", 700)])

    def test_rejected_slot_error_cannot_mask_the_original_error_or_skip_close(self):
        data = self.fixture()
        data["record"]["native"]["status"] = data["record"]["native"]["status"].replace(
            "NoNewPrivs:\t1", "NoNewPrivs:\t0")
        with self.capture_environment(data) as (child, events):
            class BrokenSlot(dict):
                def __setitem__(slot, name, value):
                    events.append(("slot_write", name, events[-1] == ("close", 700)))
                    raise MemoryError("synthetic rejected-slot error")
            with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=BrokenSlot())
            self.assertEqual(events[-2:], [("close", 700), ("slot_write", "record", True)])

    def test_complete_diagnostic_records_source_and_raw_sample_without_authority(self):
        data = self.fixture()
        row = {"status": "HOLD", "observer": data["source"],
               "error": {"type": "RuntimeError", "message": "original refusal"}}
        before = self.copy(data)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observer.retain_rejected_capture(row, root, {"record": data["record"]},
                                             data["profile"], data["entry"])
            actual = observer.read_json(root / "privileges-rejected.json")
            self.assertEqual(actual["sample"], data["record"])
            self.assertEqual(actual["expected_native_entry"], data["entry"])
            self.assertEqual(actual["source"], {"observer": data["source"],
                "helper": data["profile"]["definition"]["helper"], "lease": data["profile"]["lease"]})
            self.assertEqual(actual["original_error"], row["error"])
            self.assertEqual(actual["process_reads_added"], 0)
            self.assertFalse(actual["sample_atomic"])
            for item in (actual, row["rejected_privilege_capture"]):
                self.assertEqual(item["status"], "REJECTED")
                self.assertEqual(item["scope"], "DIAGNOSTIC_DATA_ONLY")
                for key in ("capture_admitted", "execution_authority", "terminal_authority", "absolute_proof"):
                    self.assertIs(item[key], False)
            self.assertTrue(row["rejected_privilege_capture"]["publication_complete"])
            self.assertEqual(row["rejected_privilege_capture"]["pin"],
                             observer.pin(root / "privileges-rejected.json"))
            self.assertFalse((root / "privileges.json").exists())
        self.assertEqual(data, before)
        self.assertEqual(row["status"], "HOLD")

    def test_diagnostic_serialization_write_and_pin_errors_keep_original_failure(self):
        data = self.fixture()
        for target in ("serialization", "write", "pin"):
            row = {"status": "HOLD", "observer": data["source"],
                   "error": {"type": "RuntimeError", "message": "original refusal"}}
            error_before = self.copy(row["error"])
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temporary:
                if target == "serialization":
                    guard = self.mock.patch.object(observer.json, "dumps", side_effect=TypeError("synthetic serialization"))
                elif target == "write":
                    guard = self.mock.patch.object(Path, "open", side_effect=OSError("synthetic publication error"))
                else:
                    guard = self.mock.patch.object(observer, "pin", side_effect=RuntimeError("synthetic pin refusal"))
                with guard:
                    observer.retain_rejected_capture(row, Path(temporary), {"record": data["record"]},
                                                     data["profile"], data["entry"])
            self.assertEqual(row["error"], error_before)
            self.assertEqual(row["status"], "HOLD")
            evidence = row["rejected_privilege_capture"]
            self.assertEqual(evidence["status"], "REJECTED")
            self.assertFalse(evidence["publication_complete"])
            self.assertFalse(evidence["capture_admitted"])
            self.assertIn("diagnostic_error_type", evidence)

    def test_rejected_receipt_is_refused_even_if_its_status_is_changed_to_pass(self):
        for value in ({}, None, {"status": "REJECTED", "publication_complete": True}):
            row = {"status": "OBSERVED_NATIVE_EXECUTION_PASS", "rejected_privilege_capture": value}
            with self.subTest(value=value), self.mock.patch.object(observer, "read_json", return_value=row):
                with self.assertRaisesRegex(RuntimeError, "rejected privilege capture cannot become"):
                    observer.admit_execution("/__hia_data_only__/not-executed", source="1" * 40, stage="cold",
                        expected_argv=["/__hia_data_only__/entry"],
                        expected_entry={"bytes": 64, "sha256": "2" * 64})

    def test_observer_publishes_rejection_only_after_original_cleanup_even_if_json_fails(self):
        from types import SimpleNamespace
        data = self.fixture()
        original_dump, original_retain = json.dumps, observer.retain_rejected_capture
        for serialization_failure in (False, True):
            events, original_error = [], RuntimeError("original capture rejection")
            child = SimpleNamespace(pid=302, returncode=None)
            child.poll = lambda: child.returncode
            def wait(timeout=None):
                events.append(("wait", child.returncode))
                return child.returncode
            child.wait = wait
            def started(*args, **kwargs):
                events.append(("spawn_mock_only",))
                return child
            def failed_capture(actual_child, entry, profile, deadline, *, rejected=None):
                self.assertIs(actual_child, child)
                rejected["record"] = self.copy(data["record"])
                events.append(("capture_rejected",))
                raise original_error
            def kill(pid, sig):
                self.assertEqual(pid, 302)
                events.append(("signal_mock_only", sig))
                child.returncode = -int(sig)
            def publication(*args):
                self.assertTrue(any(event[0] == "wait" for event in events))
                self.assertEqual(child.returncode, -15)
                events.append(("diagnostic_publication",))
                return original_retain(*args)
            def dumps(value, *args, **kwargs):
                if serialization_failure and isinstance(value, dict) and value.get("schema") == "hepta.runtime.rejected-tracer-capture.v1":
                    raise TypeError("synthetic rejected-diagnostic serialization")
                return original_dump(value, *args, **kwargs)
            with self.subTest(serialization_failure=serialization_failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                entry = root / "nonexecutable-data"
                # Existing header-only data shape; Popen and all signal effects
                # are mocked. This does not construct or execute a native image.
                entry.write_bytes(b"\x7fELF\x02" + b"\0" * 59)
                output = root / "observation"
                with self.mock.patch.object(observer, "private_tracer", return_value=data["profile"]), \
                     self.mock.patch.object(observer, "privilege_helper", return_value=self.helper), \
                     self.mock.patch.object(self.helper, "require_native_entry", return_value=data["entry"]), \
                     self.mock.patch.object(self.helper, "capture", side_effect=failed_capture), \
                     self.mock.patch.object(observer.subprocess, "Popen", side_effect=started), \
                     self.mock.patch.object(observer.os, "killpg", side_effect=kill), \
                     self.mock.patch.object(observer.signal, "signal", return_value=observer.signal.SIG_DFL), \
                     self.mock.patch.object(observer, "retain_rejected_capture", side_effect=publication), \
                     self.mock.patch.object(observer.json, "dumps", side_effect=dumps):
                    with self.assertRaises(RuntimeError) as raised:
                        observer.observe([str(entry)], directory=output, source="1" * 40,
                                         stage="cold", timeout=360, private_required=True)
                    self.assertIs(raised.exception, original_error)
                row = observer.read_json(output / "observation.json")
                self.assertEqual(row["error"], {"type": "RuntimeError", "message": "original capture rejection"})
                self.assertEqual(row["status"], "HOLD")
                self.assertEqual(row["observer_termination_requests"], ["SIGTERM"])
                self.assertEqual(row["returncode"], -15)
                self.assertTrue(row["observed_entry_process_terminal"])
                self.assertFalse(row["tracer_terminal_observed"])
                self.assertEqual(row["rejected_privilege_capture"]["publication_complete"], not serialization_failure)
                self.assertFalse((output / "privileges.json").exists())
                self.assertEqual(events[-1], ("diagnostic_publication",))



class RejectedCandidateTerminalControls(unittest.TestCase):
    """Only mocked pidfd/process effects; no privileges, C, loader or execution."""

    process = staticmethod(PrivateObserverProfileControls.process)
    fixture = PrivateObserverProfileControls.fixture
    capture_environment = RejectedCaptureDataControls.capture_environment

    def setUp(self):
        RejectedCaptureDataControls.setUp(self)
        for name in ("dup", "pidfd_open"):
            guard = self.mock.patch.object(self.helper.os, name,
                side_effect=AssertionError("candidate data control cannot open a real process fd"))
            guard.start()
            self.addCleanup(guard.stop)
        guard = self.mock.patch.object(self.helper, "terminal",
            side_effect=AssertionError("candidate data control cannot poll a real process fd"))
        guard.start()
        self.addCleanup(guard.stop)

    def refused_data(self):
        data = self.fixture()
        data["record"]["native"]["status"] = data["record"]["native"]["status"].replace(
            "NoNewPrivs:\t1", "NoNewPrivs:\t0")
        return data

    def candidate_environment(self, data, *, fail_process=None, late_ticks=False,
                              duplicate_error=False, close_error=None):
        from contextlib import contextmanager
        import errno

        @contextmanager
        def environment():
            with self.capture_environment(data, fail_process=fail_process,
                                          late_ticks=late_ticks) as (child, events):
                owned = set()
                def duplicate(descriptor):
                    self.assertEqual(descriptor, 700)
                    events.append(("dup", descriptor))
                    if duplicate_error:
                        raise OSError(errno.EMFILE, "synthetic duplicate limit")
                    self.assertNotIn(701, owned)
                    owned.add(701)
                    return 701
                def close(descriptor):
                    events.append(("close", descriptor))
                    self.assertIn(descriptor, (700, 701))
                    if descriptor == 701:
                        self.assertIn(descriptor, owned, "duplicate closed more than once")
                        owned.remove(descriptor)
                    if descriptor == close_error:
                        # Linux close reports an error after retiring the fd.
                        raise OSError(errno.EINTR, "synthetic retired-close error")
                with self.mock.patch.object(self.helper.os, "dup", side_effect=duplicate), \
                     self.mock.patch.object(self.helper.os, "close", side_effect=close):
                    yield child, events, owned
        return environment()

    def test_original_refusal_keeps_only_candidate_terminal_and_closes_in_order(self):
        data, slot = self.refused_data(), self.helper.RejectedCaptureSlot()
        with self.candidate_environment(data) as (child, events, owned):
            with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=slot)
            self.assertEqual(slot["record"], data["record"])
            self.assertEqual([event for event in events if event[0] in ("dup", "close")],
                             [("dup", 700), ("close", 700)])
            with self.mock.patch.object(self.helper, "terminal", return_value=True) as poll:
                slot.candidate.observe(103.0)
                poll.assert_called_once_with(701, 103.0)
            slot.candidate.close()
            slot.candidate.close()
            self.assertEqual(owned, set())
            evidence = slot.candidate.snapshot()
        self.assertIs(evidence["candidate_terminal"], True)
        self.assertEqual(evidence["candidate_pid_from_original_sample"], 304)
        self.assertEqual(evidence["status"], "REJECTED")
        self.assertEqual(evidence["scope"], "DIAGNOSTIC_DATA_ONLY")
        self.assertTrue(evidence["duplicate_close_succeeded"])
        for key in ("pidfd_actual_tracer_identity_proved", "tracer_terminal_authority",
                    "signal_authority", "admission_authority", "absolute_proof"):
            self.assertIs(evidence[key], False)
        self.assertEqual([event for event in events if event[0] == "close"],
                         [("close", 700), ("close", 701)])

    def test_success_and_legacy_rejection_do_not_duplicate_or_invent_evidence(self):
        for success in (False, True):
            for use_slot in (False, True):
                if not success and use_slot:
                    continue
                data = self.fixture() if success else self.refused_data()
                slot = self.helper.RejectedCaptureSlot() if use_slot else {}
                with self.subTest(success=success, use_slot=use_slot), \
                     self.candidate_environment(data) as (child, events, owned):
                    if success:
                        record, descriptor = self.helper.capture(
                            child, data["entry"], data["profile"], 1000, rejected=slot)
                        self.assertEqual(record, data["record"])
                        self.assertEqual(descriptor, 700)
                        self.assertFalse(any(event[0] == "close" for event in events))
                    else:
                        with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                            self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=slot)
                    if use_slot:
                        self.assertIsNone(slot.candidate.snapshot())
                        slot.candidate.close()
                    self.assertFalse(any(event[0] == "dup" for event in events))
                    self.assertEqual(owned, set())

    def test_partial_capture_cannot_claim_a_tracer_identity_or_a_complete_sample(self):
        for failed_pid in (302, 304, 301):
            data, slot = self.fixture(), self.helper.RejectedCaptureSlot()
            with self.subTest(pid=failed_pid), \
                 self.candidate_environment(data, fail_process=failed_pid) as (child, events, owned):
                with self.assertRaisesRegex(RuntimeError, "synthetic pre-record refusal"):
                    self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=slot)
                self.assertNotIn("record", slot)
                slot.candidate.close()
                self.assertEqual(owned, set())
                evidence = slot.candidate.snapshot()
            if failed_pid == 302:
                self.assertIsNone(evidence)
                self.assertFalse(any(event[0] in ("dup", "close") for event in events))
            else:
                self.assertIsNone(evidence["candidate_pid_from_original_sample"])
                self.assertIsNone(evidence["candidate_terminal"])
                self.assertFalse(evidence["pidfd_actual_tracer_identity_proved"])
                self.assertEqual([event for event in events if event[0] == "close"],
                                 [("close", 700), ("close", 701)])

    def test_duplicate_failure_preserves_the_original_refusal_and_original_close(self):
        data, slot = self.refused_data(), self.helper.RejectedCaptureSlot()
        original = RuntimeError("original capture guard")
        with self.candidate_environment(data, duplicate_error=True) as (child, events, owned), \
             self.mock.patch.object(self.helper, "validate_capture", side_effect=original):
            with self.assertRaises(RuntimeError) as raised:
                self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=slot)
            self.assertIs(raised.exception, original)
            slot.candidate.close()
            self.assertEqual(owned, set())
        evidence = slot.candidate.snapshot()
        self.assertTrue(evidence["retention_attempted"])
        self.assertFalse(evidence["duplicate_acquired"])
        self.assertFalse(evidence["duplicate_close_attempted"])
        self.assertIsNone(evidence["candidate_terminal"])
        self.assertEqual([event for event in events if event[0] == "close"], [("close", 700)])
        self.assertEqual(evidence["errors"][0]["stage"], "duplicate_or_metadata")

    def test_collector_failures_before_and_after_duplicate_do_not_leak_or_replace_refusal(self):
        actual_retain = self.helper.RejectedCandidateTerminal.retain
        for after_duplicate, broken_error_collector in ((False, False), (True, False), (False, True), (True, True)):
            data, slot = self.refused_data(), self.helper.RejectedCaptureSlot()
            original = RuntimeError("original guard remains")
            def broken(candidate, descriptor, record):
                if after_duplicate:
                    actual_retain(candidate, descriptor, record)
                raise MemoryError("synthetic collector failure")
            actual_note_error = self.helper.RejectedCandidateTerminal.note_error
            def note_error(candidate, stage, error):
                if broken_error_collector:
                    raise MemoryError("synthetic error collector failure")
                return actual_note_error(candidate, stage, error)
            with self.subTest(after_duplicate=after_duplicate, broken_error_collector=broken_error_collector), \
                 self.candidate_environment(data) as (child, events, owned), \
                 self.mock.patch.object(self.helper, "validate_capture", side_effect=original), \
                 self.mock.patch.object(self.helper.RejectedCandidateTerminal, "retain", broken), \
                 self.mock.patch.object(self.helper.RejectedCandidateTerminal, "note_error", note_error):
                with self.assertRaises(RuntimeError) as raised:
                    self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=slot)
                self.assertIs(raised.exception, original)
                slot.candidate.close()
                self.assertEqual(owned, set())
            expected = [("close", 700)] + ([("close", 701)] if after_duplicate else [])
            self.assertEqual([event for event in events if event[0] == "close"], expected)

    def test_rejected_record_sink_failure_happens_after_original_close_and_keeps_fd_ownership(self):
        data, slot = self.refused_data(), self.helper.RejectedCaptureSlot()
        with self.candidate_environment(data) as (child, events, owned):
            def broken(actual, name, value):
                events.append(("slot_write", name))
                raise MemoryError("synthetic rejected-record collector")
            with self.mock.patch.object(self.helper.RejectedCaptureSlot, "__setitem__", broken):
                with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                    self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=slot)
            self.assertEqual(events[-2:], [("close", 700), ("slot_write", "record")])
            self.assertNotIn("record", slot)
            slot.candidate.close()
            self.assertEqual(owned, set())
        self.assertEqual(events[-1], ("close", 701))

    def test_poll_and_close_errors_are_reported_without_retrying_numeric_descriptors(self):
        for failure in ("poll", "original_close", "duplicate_close", "close_metadata"):
            data, slot = self.refused_data(), self.helper.RejectedCaptureSlot()
            close_error = {"original_close": 700, "duplicate_close": 701}.get(failure)
            with self.subTest(failure=failure), \
                 self.candidate_environment(data, close_error=close_error) as (child, events, owned):
                with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                    self.helper.capture(child, data["entry"], data["profile"], 1000, rejected=slot)
                if failure == "poll":
                    effect = OSError(9, "synthetic poll refusal")
                    with self.mock.patch.object(self.helper, "terminal", side_effect=effect):
                        slot.candidate.observe(103.0)
                else:
                    with self.mock.patch.object(self.helper, "terminal", return_value=False):
                        slot.candidate.observe(103.0)
                if failure == "close_metadata":
                    class BrokenMetadata(dict):
                        def __setitem__(actual, name, value):
                            if name in ("duplicate_close_attempted", "duplicate_close_succeeded"):
                                raise MemoryError("synthetic post-close metadata failure")
                            return dict.__setitem__(actual, name, value)
                    slot.candidate._row = BrokenMetadata(slot.candidate._row)
                slot.candidate.close()
                slot.candidate.close()
                self.assertEqual(owned, set())
            evidence = slot.candidate.snapshot()
            self.assertIs(evidence["candidate_terminal"], None if failure == "poll" else False)
            self.assertEqual(sum(event == ("close", 700) for event in events), 1)
            self.assertEqual(sum(event == ("close", 701) for event in events), 1)
            stage = {"poll": "terminal_poll", "original_close": "original_descriptor_close",
                     "duplicate_close": "duplicate_close", "close_metadata": "close_metadata"}[failure]
            self.assertIn(stage, [item["stage"] for item in evidence["errors"]])
            self.assertEqual(evidence["duplicate_close_succeeded"], failure not in ("duplicate_close", "close_metadata"))
            self.assertFalse(evidence["pidfd_actual_tracer_identity_proved"])

    def test_candidate_terminal_never_grants_admission_even_after_status_tampering(self):
        for value in (None, {}, {"candidate_terminal": True, "pidfd_actual_tracer_identity_proved": True}):
            row = {"status": "OBSERVED_NATIVE_EXECUTION_PASS", "rejected_candidate_terminal": value}
            with self.subTest(value=value), self.mock.patch.object(observer, "read_json", return_value=row):
                with self.assertRaisesRegex(RuntimeError, "rejected candidate terminal evidence cannot"):
                    observer.admit_execution("/__hia_data_only__/not-executed", source="1" * 40, stage="cold",
                        expected_argv=["/__hia_data_only__/entry"],
                        expected_entry={"bytes": 64, "sha256": "2" * 64})

    def observer_case(self, *, second_failure=None):
        from types import SimpleNamespace
        from contextlib import ExitStack
        data, events, owned = self.fixture(), [], set()
        original = RuntimeError("original candidate-only capture refusal")
        child = SimpleNamespace(pid=302, returncode=None)
        child.poll = lambda: child.returncode
        child.wait = lambda timeout=None: events.append(("wait", timeout)) or child.returncode
        real_close, real_dump = os.close, json.dumps
        def close(descriptor):
            if descriptor in (700, 701):
                events.append(("close", descriptor))
                if descriptor == 701:
                    self.assertIn(descriptor, owned)
                    owned.remove(descriptor)
            else:
                real_close(descriptor)
        def duplicate(descriptor):
            self.assertEqual(descriptor, 700)
            events.append(("dup", descriptor))
            owned.add(701)
            return 701
        def capture(actual_child, entry, profile, deadline, *, rejected=None):
            self.assertIs(actual_child, child)
            rejected.candidate.retain(700, data["record"])
            close(700)
            rejected["record"] = self.copy(data["record"])
            events.append(("refused",))
            raise original
        def kill(pid, number):
            events.append(("signal", pid, int(number)))
            self.assertEqual(pid, child.pid)
            child.returncode = -int(number)
        def terminal(descriptor, deadline):
            events.append(("candidate_poll", descriptor, deadline))
            self.assertEqual(descriptor, 701)
            if second_failure == "poll":
                raise OSError(9, "synthetic candidate poll failure")
            return True
        def dumps(value, *args, **kwargs):
            if second_failure == "save" and isinstance(value, dict) and value.get("error"):
                raise TypeError("synthetic final observation serialization")
            return real_dump(value, *args, **kwargs)
        signal_calls = 0
        def signal_handler(number, handler):
            nonlocal signal_calls
            signal_calls += 1
            if second_failure == "signal_restore" and signal_calls == 7:
                raise RuntimeError("synthetic final handler restoration failure")
            return observer.signal.SIG_DFL
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            entry = root / "nonexecutable-data"
            entry.write_bytes(b"\x7fELF\x02" + b"\0" * 59)
            output = root / "observation"
            with ExitStack() as stack:
                for context in (
                    self.mock.patch.object(observer, "private_tracer", return_value=data["profile"]),
                    self.mock.patch.object(observer, "privilege_helper", return_value=self.helper),
                    self.mock.patch.object(self.helper, "require_native_entry", return_value=data["entry"]),
                    self.mock.patch.object(self.helper, "capture", side_effect=capture),
                    self.mock.patch.object(observer.subprocess, "Popen", return_value=child),
                    self.mock.patch.object(observer.os, "killpg", side_effect=kill),
                    self.mock.patch.object(observer.signal, "signal", side_effect=signal_handler),
                    self.mock.patch.object(self.helper.os, "dup", side_effect=duplicate),
                    self.mock.patch.object(self.helper.os, "close", side_effect=close),
                    self.mock.patch.object(self.helper, "terminal", side_effect=terminal),
                    self.mock.patch.object(self.helper.time, "monotonic", return_value=100.0),
                    self.mock.patch.object(observer.json, "dumps", side_effect=dumps),
                ):
                    stack.enter_context(context)
                if second_failure == "publication":
                    stack.enter_context(self.mock.patch.object(observer, "retain_rejected_capture",
                        side_effect=MemoryError("synthetic second diagnostic failure")))
                if second_failure in ("candidate_collector", "candidate_and_error_collector"):
                    def broken_observe(candidate, deadline):
                        events.append(("candidate_observe_refused", deadline))
                        raise MemoryError("synthetic candidate observer collector failure")
                    stack.enter_context(self.mock.patch.object(
                        self.helper.RejectedCandidateTerminal, "observe", broken_observe))
                    if second_failure == "candidate_and_error_collector":
                        def broken_error_collector(candidate, stage, error):
                            events.append(("candidate_error_collector_refused", stage))
                            raise MemoryError("synthetic candidate error collector failure")
                        stack.enter_context(self.mock.patch.object(
                            self.helper.RejectedCandidateTerminal, "note_error", broken_error_collector))
                with self.assertRaises(RuntimeError) as raised:
                    observer.observe([str(entry)], directory=output, source="1" * 40,
                                     stage="cold", timeout=360, private_required=True)
                self.assertIs(raised.exception, original)
                self.assertEqual(owned, set())
            row = observer.read_json(output / "observation.json")
        return row, events

    def test_observer_uses_only_original_cleanup_deadline_and_never_signals_the_candidate(self):
        row, events = self.observer_case()
        self.assertEqual([event for event in events if event[0] == "signal"], [("signal", 302, 15)])
        self.assertEqual([event for event in events if event[0] == "candidate_poll"],
                         [("candidate_poll", 701, 103.0)])
        self.assertEqual([event for event in events if event[0] == "close"],
                         [("close", 700), ("close", 701)])
        kinds = [event[0] for event in events]
        self.assertLess(kinds.index("wait"), kinds.index("candidate_poll"))
        self.assertEqual(row["status"], "HOLD")
        self.assertEqual(row["returncode"], -15)
        self.assertTrue(row["observed_entry_process_terminal"])
        self.assertFalse(row["tracer_terminal_observed"])
        self.assertTrue(row["rejected_candidate_terminal"]["candidate_terminal"])
        self.assertFalse(row["rejected_candidate_terminal"]["pidfd_actual_tracer_identity_proved"])
        self.assertEqual(row["error"]["message"], "original candidate-only capture refusal")

    def test_secondary_poll_publication_and_save_errors_do_not_leak_or_mask_original_failure(self):
        for failure in ("poll", "publication", "save", "signal_restore",
                        "candidate_collector", "candidate_and_error_collector"):
            with self.subTest(failure=failure):
                row, events = self.observer_case(second_failure=failure)
            self.assertEqual([event for event in events if event[0] == "signal"], [("signal", 302, 15)])
            self.assertEqual([event for event in events if event[0] == "close"],
                             [("close", 700), ("close", 701)])
            self.assertEqual(row["status"], "HOLD")
            self.assertFalse(row["tracer_terminal_observed"])
            if failure == "poll":
                evidence = row["rejected_candidate_terminal"]
                self.assertIsNone(evidence["candidate_terminal"])
                self.assertTrue(evidence["duplicate_close_succeeded"])
                self.assertEqual([event[2] for event in events if event[0] == "candidate_poll"], [103.0, 100.0])
                self.assertIn("terminal_poll", [item["stage"] for item in evidence["errors"]])
            if failure in ("candidate_collector", "candidate_and_error_collector"):
                self.assertNotIn("cleanup_error_types", row)
                self.assertEqual([event[1] for event in events if event[0] == "candidate_observe_refused"],
                                 [103.0, 100.0])
                self.assertIsNone(row["rejected_candidate_terminal"]["candidate_terminal"])
                self.assertFalse(row["rejected_candidate_terminal"]["tracer_terminal_authority"])
                self.assertFalse(row["rejected_candidate_terminal"]["signal_authority"])
                self.assertFalse(row["rejected_candidate_terminal"]["admission_authority"])
                kinds = [event[0] for event in events]
                self.assertLess(kinds.index("wait"), kinds.index("candidate_observe_refused"))
                self.assertLess(kinds.index("candidate_observe_refused"), len(kinds) - 1)



class MeasuredRejectedAttachmentControls(unittest.TestCase):
    """Nine new data/mock controls; existing forty methods and C bytes are unchanged."""

    process = staticmethod(PrivateObserverProfileControls.process)
    fixture = PrivateObserverProfileControls.fixture

    def setUp(self):
        RejectedCandidateTerminalControls.setUp(self)
        self.real_terminal = observer.privilege_helper().terminal

    def binding_data(self):
        data = self.fixture()
        for name, pid in (("native", 302), ("tracer", 304)):
            data["record"][name]["status"] += f"NSpid:\t{pid}\n"
        return data

    def binding_environment(self, data, *, issue=None, refused=False):
        from contextlib import ExitStack, contextmanager
        from types import SimpleNamespace

        @contextmanager
        def environment():
            events, owned, clock = [], set(), [100.0]
            child = SimpleNamespace(pid=302, returncode=None)
            child.poll = lambda: child.returncode
            child.wait = lambda timeout=None: events.append(("wait", timeout)) or child.returncode
            counts = {"native": 0, "fdinfo": 0, "namespace": 0, "fstat": 0}
            original = self.copy(data)
            if refused:
                original["record"]["native"]["status"] = original["record"]["native"]["status"].replace(
                    "NoNewPrivs:\t1", "NoNewPrivs:\t0")
            real_close, real_fstat, real_stat, real_readlink = os.close, os.fstat, os.stat, os.readlink
            def duplicate(descriptor):
                self.assertEqual(descriptor, 700)
                self.assertNotIn(701, owned)
                events.append(("dup", descriptor))
                owned.add(701)
                return 701
            def close(descriptor):
                if descriptor not in (700, 701):
                    return real_close(descriptor)
                events.append(("close", descriptor))
                if descriptor == 701:
                    self.assertIn(701, owned)
                    owned.remove(701)
            def metadata(inode, mode=0o100600):
                return SimpleNamespace(st_dev=1, st_ino=inode, st_mode=mode, st_uid=1001,
                    st_gid=1001, st_nlink=1, st_size=0, st_mtime_ns=10, st_ctime_ns=10)
            def fstat(descriptor):
                if descriptor != 701:
                    return real_fstat(descriptor)
                self.assertIn(701, owned)
                counts["fstat"] += 1
                events.append(("fstat", descriptor))
                return metadata(72 if issue == "fd_identity" and counts["fstat"] >= 2 else 71)
            def proc_stat(path, *args, **kwargs):
                if str(path) == "/proc":
                    return metadata(2, 0o40555)
                return real_stat(path, *args, **kwargs)
            def link(path, *args, **kwargs):
                name = str(path)
                if name == "/proc/self":
                    counts["namespace"] += 1
                    return "999" if issue == "foreign_proc" else "301"
                if name == "/proc/self/ns/pid":
                    return "pid:[92]" if issue == "pid_namespace" and counts["namespace"] > 1 else "pid:[91]"
                if name == "/proc/self/ns/mnt":
                    return "mnt:[94]" if issue == "mount_namespace" and counts["namespace"] > 1 else "mnt:[93]"
                return real_readlink(path, *args, **kwargs)
            def proc(path):
                name = str(path)
                events.append(("proc", name))
                if name == "/proc/sys/kernel/random/boot_id":
                    return original["record"]["boot_id"]
                if name == "/proc/304/stat":
                    return original["record"]["tracer"]["stat_before"]
                self.assertEqual(name, "/proc/self/fdinfo/701")
                counts["fdinfo"] += 1
                if issue == "read_error":
                    raise OSError(13, "synthetic observation refusal")
                if issue == "read_memory":
                    raise MemoryError("synthetic observation collection")
                if issue == "late_deadline":
                    clock[0] = 103.0
                if issue == "pid_reuse" and counts["fdinfo"] == 2:
                    return "pos:\t0\nflags:\t02000002\nPid:\t-1\nNSpid:\t-1\n"
                if issue == "zero_pid":
                    return "Pid:\t0\nNSpid:\t0\n"
                if issue == "duplicate_pid":
                    return "Pid:\t304\nPid:\t304\nNSpid:\t304\n"
                if issue == "missing_nspid":
                    return "Pid:\t304\n"
                if issue == "fd_namespace":
                    return "Pid:\t304\nNSpid:\t305\n"
                return "pos:\t0\nflags:\t02000002\nPid:\t304\nNSpid:\t304\n"
            def process(pid, *, executable=False):
                events.append(("process", pid, executable))
                value = self.copy(original["record"][{301: "caller", 302: "native", 304: "tracer"}[pid]])
                if pid == 302 and not executable:
                    counts["native"] += 1
                    if issue == "native_birth":
                        value["stat_before"] = value["stat_before"].removesuffix("12345") + "12346"
                        value["stat_after"] = value["stat_before"]
                    if issue == "detach" and counts["native"] == 2:
                        value["status"] = value["status"].replace("TracerPid:\t304", "TracerPid:\t0")
                    if issue == "other_tracer" and counts["native"] == 2:
                        value["status"] = value["status"].replace("TracerPid:\t304", "TracerPid:\t305")
                    if issue == "native_namespace":
                        value["status"] = value["status"].replace("NSpid:\t302", "NSpid:\t303")
                    if issue == "truncated_stat":
                        value["stat_after"] = "302 (truncated)"
                if pid == 304 and not executable and issue == "tracer_birth":
                    value["stat_before"] = value["stat_before"].removesuffix("12345") + "12346"
                    value["stat_after"] = value["stat_before"]
                return value
            with ExitStack() as stack:
                for context in (
                    self.mock.patch.object(self.helper.os, "dup", side_effect=duplicate),
                    self.mock.patch.object(self.helper.os, "close", side_effect=close),
                    self.mock.patch.object(self.helper.os, "fstat", side_effect=fstat),
                    self.mock.patch.object(self.helper.os, "stat", side_effect=proc_stat),
                    self.mock.patch.object(self.helper.os, "readlink", side_effect=link),
                    self.mock.patch.object(self.helper.os, "getpid", return_value=301),
                    self.mock.patch.object(self.helper.os, "pidfd_open",
                        side_effect=lambda pid, flags: events.append(("pidfd", pid, flags)) or 700),
                    self.mock.patch.object(self.helper, "process_record", side_effect=process),
                    self.mock.patch.object(self.helper, "proc_text", side_effect=proc),
                    self.mock.patch.object(self.helper.time, "monotonic", side_effect=lambda: clock[0]),
                    self.mock.patch.object(self.helper.time, "sleep",
                        side_effect=AssertionError("binding may not sleep or retry")),
                    self.mock.patch.object(self.helper.signal, "getsignal",
                        return_value=self.helper.signal.SIG_IGN if issue == "sigchld" else self.helper.signal.SIG_DFL),
                ):
                    stack.enter_context(context)
                yield SimpleNamespace(child=child, events=events, owned=owned, clock=clock,
                                      counts=counts, data=original)
                self.assertEqual(owned, set(), "mocked duplicate leaked")

        return environment()

    def mock_poll(self, context, returned):
        from contextlib import ExitStack, contextmanager
        from types import SimpleNamespace

        @contextmanager
        def polling():
            def register(descriptor, mask):
                context.events.append(("register", descriptor, mask))
            def poll(milliseconds):
                context.events.append(("poll", milliseconds))
                return self.copy(returned)
            with ExitStack() as stack:
                stack.enter_context(self.mock.patch.object(self.helper, "terminal", self.real_terminal))
                stack.enter_context(self.mock.patch.object(self.helper.select, "poll",
                    return_value=SimpleNamespace(register=register, poll=poll)))
                yield
        return polling()

    def retain_and_measure(self, context, *, deadline=102.0, record=None):
        candidate = self.helper.RejectedCandidateTerminal()
        record = context.data["record"] if record is None else record
        candidate.retain(700, record)
        self.helper.os.close(700)
        candidate.measure_attachment(context.child, context.data["entry"], record, deadline)
        return candidate

    def test_stable_relation_needs_a_separate_same_fd_terminal_witness(self):
        with self.binding_environment(self.binding_data()) as context:
            candidate = self.retain_and_measure(context)
            bound = candidate.snapshot()["measured_attachment"]
            self.assertTrue(bound["binding_observed"])
            self.assertEqual(bound["identity_label"], "attached_tracer_at_measured_binding")
            self.assertFalse(bound["relation_sampled_atomically"])
            self.assertIsNone(bound["terminal_observed_on_same_bound_pidfd"])
            with self.mock_poll(context, [(701, self.helper.select.POLLIN | self.helper.select.POLLHUP)]):
                candidate.observe(103.0)
            row = candidate.snapshot()
            candidate.close()
            bound = row["measured_attachment"]
            self.assertTrue(bound["terminal_observed_on_same_bound_pidfd"])
            self.assertEqual(bound["terminal_witness"]["descriptor"], 701)
            self.assertEqual(bound["terminal_witness"]["events"],
                             [[701, self.helper.select.POLLIN | self.helper.select.POLLHUP]])
            self.assertEqual(bound["terminal_witness"]["deadline"], 103.0)
            self.assertEqual(row["status"], "REJECTED")
            self.assertFalse(row["tracer_terminal_authority"])
            self.assertFalse(row["pidfd_actual_tracer_identity_proved"])
            self.assertFalse(bound["admission_authority"])
            self.assertFalse(bound["signal_authority"])
            self.assertEqual([x for x in context.events if x[0] == "close"], [("close", 700), ("close", 701)])

    def test_recycled_numeric_pid_cannot_rebind_an_old_held_pidfd(self):
        with self.binding_environment(self.binding_data(), issue="pid_reuse") as context:
            candidate = self.retain_and_measure(context)
            self.assertFalse(candidate.snapshot()["measured_attachment"]["binding_observed"])
            with self.mock_poll(context, [(701, self.helper.select.POLLIN)]):
                candidate.observe(103.0)
            row = candidate.snapshot()
            candidate.close()
            self.assertTrue(row["candidate_terminal"])
            self.assertIsNone(row["measured_attachment"]["terminal_observed_on_same_bound_pidfd"])
            self.assertEqual(context.counts["fdinfo"], 2)
            self.assertFalse(any(x[0] == "pidfd" for x in context.events))

    def test_changed_native_birth_attachment_and_tracer_birth_stay_unknown(self):
        for issue in ("native_birth", "detach", "other_tracer", "tracer_birth"):
            with self.subTest(issue=issue), self.binding_environment(self.binding_data(), issue=issue) as context:
                candidate = self.retain_and_measure(context)
                row = candidate.snapshot()["measured_attachment"]
                candidate.close()
                self.assertFalse(row["binding_observed"])
                self.assertIsNone(row["terminal_observed_on_same_bound_pidfd"])
                self.assertLessEqual(context.counts["native"], 2)
                self.assertFalse(any(x[0] == "pidfd" for x in context.events))

    def test_namespace_fdinfo_and_truncated_fields_fail_closed_without_retries(self):
        for issue in ("foreign_proc", "pid_namespace", "mount_namespace", "zero_pid",
                      "duplicate_pid", "missing_nspid", "fd_namespace", "native_namespace",
                      "truncated_stat", "fd_identity"):
            with self.subTest(issue=issue), self.binding_environment(self.binding_data(), issue=issue) as context:
                candidate = self.retain_and_measure(context)
                row = candidate.snapshot()["measured_attachment"]
                candidate.close()
                self.assertFalse(row["binding_observed"])
                self.assertIsNone(row["terminal_observed_on_same_bound_pidfd"])
                self.assertLessEqual(context.counts["fdinfo"], 2)

    def test_ended_candidate_missing_birth_and_nondefault_reaping_never_gain_identity(self):
        for issue in ("already_terminal", "missing_record", "reaped_child", "sigchld",
                      "entry_pin", "original_pid"):
            with self.subTest(issue=issue), self.binding_environment(
                    self.binding_data(), issue="sigchld" if issue == "sigchld" else None) as context:
                candidate = self.helper.RejectedCandidateTerminal()
                candidate.retain(700, context.data["record"])
                self.helper.os.close(700)
                if issue == "already_terminal":
                    with self.mock_poll(context, [(701, self.helper.select.POLLIN)]):
                        candidate.observe(100.0)
                if issue == "reaped_child":
                    context.child.returncode = 0
                if issue == "entry_pin":
                    context.data["entry"]["pin"]["sha256"] = "9" * 64
                if issue == "original_pid":
                    context.data["record"]["native_pid"] = 999
                candidate.measure_attachment(context.child, context.data["entry"],
                    None if issue == "missing_record" else context.data["record"], 102.0)
                row = candidate.snapshot()["measured_attachment"]
                candidate.close()
                self.assertFalse(row["binding_observed"])
                self.assertEqual(context.counts["fdinfo"], 0)
                self.assertIsNone(row["terminal_observed_on_same_bound_pidfd"])

    def test_terminal_witness_cannot_select_another_descriptor_or_reopen_by_pid(self):
        for issue in ("other_poll_fd", "changed_held_descriptor", "invalid_poll_mask"):
            with self.subTest(issue=issue), self.binding_environment(self.binding_data()) as context:
                candidate = self.retain_and_measure(context)
                self.assertTrue(candidate.snapshot()["measured_attachment"]["binding_observed"])
                if issue == "changed_held_descriptor":
                    candidate._binding_descriptor = 702
                mask = self.helper.select.POLLIN
                if issue == "invalid_poll_mask":
                    mask |= self.helper.select.POLLNVAL
                with self.mock_poll(context, [(702 if issue == "other_poll_fd" else 701, mask)]):
                    candidate.observe(103.0)
                row = candidate.snapshot()
                candidate.close()
                self.assertTrue(row["candidate_terminal"])
                self.assertIsNone(row["measured_attachment"]["terminal_observed_on_same_bound_pidfd"])
                self.assertFalse(any(x[0] == "pidfd" for x in context.events))
                self.assertEqual([x for x in context.events if x[0] == "register"],
                                 [("register", 701, self.helper.select.POLLIN)])

    def test_original_capture_and_cleanup_deadlines_are_not_extended(self):
        for issue in ("expired", "late_deadline"):
            with self.subTest(issue=issue), self.binding_environment(
                    self.binding_data(), issue=issue) as context:
                candidate = self.retain_and_measure(context, deadline=99.0 if issue == "expired" else 102.0)
                row = candidate.snapshot()["measured_attachment"]
                self.assertFalse(row["binding_observed"])
                if issue == "expired":
                    self.assertEqual(context.counts["fdinfo"], 0)
                with self.mock_poll(context, []):
                    candidate.observe(context.clock[0])
                self.assertEqual([x[1] for x in context.events if x[0] == "poll"], [0])
                candidate.close()
        with self.binding_environment(self.binding_data()) as context:
            candidate = self.retain_and_measure(context)
            before = len(context.events)
            candidate.measure_attachment(context.child, context.data["entry"], context.data["record"], 999.0)
            self.assertEqual(len(context.events), before, "a second favorable sampling attempt occurred")
            candidate.close()

    def test_capture_opt_in_preserves_original_refusal_close_order_and_collector_errors(self):
        for issue in (None, "read_error", "read_memory"):
            with self.subTest(issue=issue), self.binding_environment(
                    self.binding_data(), issue=issue, refused=True) as context:
                slot = self.helper.RejectedCaptureSlot()
                with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                    self.helper.capture(context.child, context.data["entry"], context.data["profile"], 1000,
                        rejected=slot, measure_rejected_binding=True)
                row = slot.candidate.snapshot()
                slot.candidate.close()
                self.assertEqual([x for x in context.events if x[0] == "close"],
                                 [("close", 700), ("close", 701)])
                close_index = context.events.index(("close", 700))
                fd_reads = [i for i, x in enumerate(context.events)
                            if x[0] == "proc" and x[1] == "/proc/self/fdinfo/701"]
                if fd_reads:
                    self.assertLess(close_index, min(fd_reads))
                self.assertEqual(row["measured_attachment"]["binding_observed"], issue is None)
                self.assertEqual(row["status"], "REJECTED")

    def test_explicit_producer_opt_in_does_not_turn_rejected_evidence_into_admission(self):
        from types import SimpleNamespace
        helper = self.helper
        with tempfile.TemporaryDirectory() as temporary, \
             self.binding_environment(self.binding_data(), refused=True) as context:
            root = Path(temporary)
            entry = root / "nonexecutable-metadata"
            entry.write_bytes(b"\x7fELF\x02" + b"\0" * 59)
            output = root / "observation"
            def kill(pid, sig):
                self.assertEqual(pid, 302)
                context.events.append(("signal", pid, int(sig)))
                context.child.returncode = -int(sig)
            with self.mock.patch.object(observer, "private_tracer", return_value=context.data["profile"]), \
                 self.mock.patch.object(observer, "privilege_helper", return_value=helper), \
                 self.mock.patch.object(helper, "require_native_entry", return_value=context.data["entry"]), \
                 self.mock.patch.object(observer.subprocess, "Popen", return_value=context.child), \
                 self.mock.patch.object(observer.os, "killpg", side_effect=kill), \
                 self.mock.patch.object(observer.signal, "signal", return_value=observer.signal.SIG_DFL), \
                 self.mock.patch.object(observer, "retain_rejected_capture"), \
                 self.mock_poll(context, [(701, helper.select.POLLIN)]):
                with self.assertRaisesRegex(RuntimeError, "actual native/tracer UID, capability"):
                    observer.observe([str(entry)], directory=output, source="1" * 40,
                        stage="cold", timeout=360, private_required=True, measure_rejected_binding=True)
            row = observer.read_json(output / "observation.json")
            self.assertTrue(row["rejected_tracer_binding_requested"])
            bound = row["rejected_candidate_terminal"]["measured_attachment"]
            self.assertTrue(bound["binding_observed"])
            self.assertTrue(bound["terminal_observed_on_same_bound_pidfd"])
            self.assertFalse(row["tracer_terminal_observed"])
            self.assertEqual(row["status"], "HOLD")
            self.assertEqual([x[1] for x in context.events if x[0] == "signal"], [302])
            row["status"] = "OBSERVED_NATIVE_EXECUTION_PASS"
            with self.mock.patch.object(observer, "read_json", return_value=row):
                with self.assertRaisesRegex(RuntimeError, "rejected candidate terminal evidence cannot"):
                    observer.admit_execution("/__hia_data_only__/unused", source="1" * 40, stage="cold",
                        expected_argv=["/__hia_data_only__/entry"],
                        expected_entry={"bytes": 64, "sha256": "2" * 64})
            with self.mock.patch.object(observer, "private_tracer", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "measured rejected binding requires"):
                    observer.observe([str(entry)], directory=root / "no-private", source="1" * 40,
                        stage="cold", timeout=360, measure_rejected_binding=True)
        with self.mock.patch.object(observer.sys, "argv", ["observer", "--output", "/__hia_data_only__/out",
                "--source-commit", "1" * 40, "--stage", "cold", "--require-private-tracer",
                "--measure-rejected-tracer-binding", "--", "/__hia_data_only__/entry"]), \
             self.mock.patch.object(observer, "observe", return_value={"status": "HOLD", "returncode": None}) as called, \
             self.mock.patch("builtins.print"):
            observer.main()
            self.assertIs(called.call_args.kwargs["measure_rejected_binding"], True)


if __name__ == "__main__":
    unittest.main()
