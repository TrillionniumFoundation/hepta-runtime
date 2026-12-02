#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual non-dumpable execution controls; the C fixture is never a HIA product."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "selected_native_execution_trace", Path(__file__).with_name("hia_native_execution_trace.py"))
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)


class ActualAuthorizedTraceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        retained = os.environ.get("HIA_NATIVE_AUTHORIZED_TRACE_EVIDENCE")
        cls.temporary = None if retained else tempfile.TemporaryDirectory()
        cls.root = Path(retained if retained else cls.temporary.name).resolve()
        if retained:
            cls.root.mkdir(mode=0o700, exist_ok=False)
        cls.account = observer.trace_account()
        cls.extra_key = "HIA_NATIVE_TRACE_CONTROL_EXTRA"
        outer = patch.dict(os.environ, {cls.extra_key: "must not enter the native target"})
        outer.start()
        cls.addClassCleanup(outer.stop)
        authority = subprocess.run(["/usr/bin/sudo", "-n", "-l", "/usr/bin/strace"],
                                   capture_output=True, timeout=10)
        (cls.root / "authority.stdout").write_bytes(authority.stdout)
        (cls.root / "authority.stderr").write_bytes(authority.stderr)
        if authority.returncode:
            raise RuntimeError("existing noninteractive strace authority is unavailable")
        cls.source = cls.root / "undumpable-control.c"
        cls.entry = cls.root / "undumpable-control"
        cls.source.write_text(r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static int ordinary(unsigned long uid, unsigned long gid) {
  if (uid == 0 || gid == 0 || getuid() != uid || geteuid() != uid ||
      getgid() != gid || getegid() != gid) return 0;
  FILE *f = fopen("/proc/self/status", "r");
  if (!f) return 0;
  char line[4096]; int seen = 0;
  while (fgets(line, sizeof line, f)) {
    if (!strncmp(line, "CapEff:", 7) || !strncmp(line, "CapPrm:", 7) ||
        !strncmp(line, "CapAmb:", 7)) {
      if (strtoull(line + 7, NULL, 16) != 0) { fclose(f); return 0; }
      seen++;
    }
  }
  fclose(f); return seen == 3;
}
int main(int argc, char **argv) {
  if (argc != 5) return 64;
  unsigned long uid = strtoul(argv[3], NULL, 10), gid = strtoul(argv[4], NULL, 10);
  if (!ordinary(uid, gid)) return 65;
  if (!strcmp(argv[1], "--child")) return 0;
  if (!strcmp(argv[1], "--sleep")) {
    pid_t child = fork();
    if (child < 0) return 77;
    if (child == 0) { sleep(20); return 0; }
    FILE *pids = fopen(argv[2], "wx");
    if (!pids) return 78;
    fprintf(pids, "%ld %ld\n", (long)getpid(), (long)child);
    fclose(pids); sleep(20); return 0;
  }
  if (strcmp(argv[1], "--run")) return 66;
  int count = 0;
  for (char **e = environ; *e; e++) {
    if (strcmp(*e, "PATH=") && strcmp(*e, "LANG=C") &&
        strcmp(*e, "LC_ALL=C") && strcmp(*e, "TZ=UTC")) {
      const char *end = strchr(*e, '=');
      fprintf(stderr, "unexpected environment key: %.*s\n", (int)(end ? (size_t)(end - *e) : strlen(*e)), *e);
      return 67;
    }
    count++;
  }
  if (count != 4) return 68;
  int source = open(argv[0], O_RDONLY), image = memfd_create("owned-trace-control", MFD_CLOEXEC);
  if (source < 0 || image < 0) return 69;
  char buffer[4096]; ssize_t size;
  while ((size = read(source, buffer, sizeof buffer)) > 0)
    if (write(image, buffer, size) != size) return 70;
  close(source);
  pid_t child = fork();
  if (child < 0) return 71;
  if (child == 0) {
    if (prctl(PR_SET_DUMPABLE, 0L) || prctl(PR_GET_DUMPABLE) != 0) _exit(72);
    char *args[] = {"owned-trace-control", "--child", "unused", argv[3], argv[4], NULL};
    char *environment[] = {NULL};
    execveat(image, "", args, environment, AT_EMPTY_PATH);
    _exit(73);
  }
  int status = 0;
  if (waitpid(child, &status, 0) != child || status != 0) return 74;
  const char data[] = "ordinary uid/gid; zero capabilities; exact environment; non-dumpable descriptor execution\n";
  int output = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (output < 0 || write(output, data, sizeof data - 1) != sizeof data - 1) return 75;
  close(output);
  return write(1, data, sizeof data - 1) == sizeof data - 1 ? 0 : 76;
}
''')
        compiled = subprocess.run(["/usr/bin/cc", "-Wall", "-Wextra", "-Werror", str(cls.source),
                                   "-o", str(cls.entry)], capture_output=True)
        (cls.root / "compiler.stdout").write_bytes(compiled.stdout)
        (cls.root / "compiler.stderr").write_bytes(compiled.stderr)
        compiled.check_returncode()

    @classmethod
    def tearDownClass(cls):
        if cls.temporary is not None:
            cls.temporary.cleanup()

    def argv(self, mode, result):
        return [str(self.entry), mode, str(result), str(self.account["uid"]), str(self.account["gid"])]

    def test_actual_opaque_path_is_refused_and_authorized_trace_preserves_target_authority(self):
        ordinary = self.root / "ordinary"
        original_result = self.root / "ordinary-result"
        with self.assertRaisesRegex(RuntimeError, "empty-path descriptors"):
            observer.observe(self.argv("--run", original_result), directory=ordinary,
                             source="1" * 40, stage="cold", timeout=10, result=original_result)
        old = observer.read_json(ordinary / "observation.json")
        self.assertEqual(old["returncode"], 0)
        self.assertEqual(old["status"], "HOLD")
        directory, result = self.root / "authorized", self.root / "authorized-result"
        argv = self.argv("--run", result)
        row = observer.observe(argv, directory=directory, source="1" * 40, stage="cold",
                               timeout=10, result=result, authorized_tracer=True)
        self.assertEqual(row["status"], "OBSERVED_NATIVE_EXECUTION_PASS")
        self.assertEqual(row["trace_account"], self.account)
        self.assertNotEqual(row["pid"], row["supervisor_pid"])
        self.assertIn(self.extra_key, row["trace_environment_removed"])
        expected = {"source": "1" * 40, "stage": "cold", "expected_argv": argv,
                    "expected_entry": observer.pin(self.entry), "expected_result": result}
        # Receipt readback can occur in a later stage with fewer caller keys.
        # It must use the retained removal names, not the reader's environment.
        extra = os.environ.pop(self.extra_key)
        try:
            observer.admit_execution(directory, **expected)
        finally:
            os.environ[self.extra_key] = extra
        original = (directory / "observation.json").read_bytes()
        changes = [{"trace_account": {**self.account, "uid": 0}},
                   {"supervisor_pid": row["pid"]}, {"supervisor_returncode": False},
                   {"observed_supervisor_terminal": False}, {"trace_tools": {}},
                   {"environment": {**observer.ENVIRONMENT, "PATH": "/usr/bin"}},
                   {"trace_environment_removed": row["trace_environment_removed"] + ["PATH"]},
                   {"trace_environment_removed": ["PATH=/usr/bin"]}]
        for changed in changes:
            (directory / "observation.json").write_text(json.dumps({**row, **changed}))
            with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                observer.admit_execution(directory, **expected)
        (directory / "observation.json").write_bytes(original)
        observer.admit_execution(directory, **expected)

    def test_actual_authorized_timeout_retains_a_terminal_supervisor_and_refuses_acceptance(self):
        directory, result = self.root / "timeout", self.root / "unused-result"
        with self.assertRaises(Exception):
            observer.observe(self.argv("--sleep", result), directory=directory,
                source="1" * 40, stage="cold", timeout=1, authorized_tracer=True)
        row = observer.read_json(directory / "observation.json")
        self.assertEqual(row["status"], "HOLD")
        self.assertTrue(row["observer_timeout"])
        self.assertTrue(row["observed_supervisor_terminal"])
        self.assertIsNotNone(row["supervisor_returncode"])
        self.assertNotIn("observer_cleanup_errors", row)
        pids = [int(value) for value in result.read_text().split()]
        self.assertEqual(len(pids), 2)
        self.assertEqual(len(set(pids)), 2)
        self.assertTrue(all(pid > 1 for pid in pids))
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and any(Path("/proc", str(pid)).exists() for pid in pids):
            time.sleep(0.01)
        self.assertTrue(all(not Path("/proc", str(pid)).exists() for pid in pids),
                        "authorized observer left an entry or its forked child")


if __name__ == "__main__":
    unittest.main()
