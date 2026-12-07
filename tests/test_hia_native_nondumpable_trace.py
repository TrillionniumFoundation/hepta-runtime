#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual non-HIA controls for privileged tracing of ordinary non-dumpable children.

Run this file as the ordinary GitHub runner. Only --root-observe is invoked via
sudo, in a dedicated process. No product, account, capability or system ptrace
configuration is installed or changed.
"""
from __future__ import annotations

from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import unittest

SPEC = importlib.util.spec_from_file_location(
    "native_execution_trace", Path(__file__).with_name("hia_native_execution_trace.py"))
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)

C_SOURCE = r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static int compare_gid(const void *a, const void *b) {
  gid_t x = *(const gid_t *)a, y = *(const gid_t *)b;
  return (x > y) - (x < y);
}
static int record(const char *label) {
  uid_t r, e, s; gid_t gr, ge, gs, groups[256];
  if (getresuid(&r, &e, &s) || getresgid(&gr, &ge, &gs)) return 71;
  int count = getgroups(256, groups);
  if (count < 0) return 72;
  qsort(groups, (size_t)count, sizeof(gid_t), compare_gid);
  const char *names[] = {"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"};
  unsigned long long caps[] = {~0ULL, ~0ULL, ~0ULL, ~0ULL};
  FILE *status = fopen("/proc/self/status", "r");
  if (!status) return 73;
  char line[4096], key[64]; unsigned long long value;
  while (fgets(line, sizeof line, status)) {
    if (sscanf(line, "%63s %llx", key, &value) == 2)
      for (int i = 0; i < 4; ++i)
        if (!strcmp(key, names[i])) caps[i] = value;
  }
  fclose(status);
  int environment_count = 0;
  for (char **p = environ; *p; ++p) ++environment_count;
  if (environment_count != 4 || !getenv("PATH") || strcmp(getenv("PATH"), "")
      || !getenv("LANG") || strcmp(getenv("LANG"), "C")
      || !getenv("LC_ALL") || strcmp(getenv("LC_ALL"), "C")
      || !getenv("TZ") || strcmp(getenv("TZ"), "UTC")) return 74;
  printf("{\"label\":\"%s\",\"pid\":%ld,\"uid\":[%u,%u,%u],\"gid\":[%u,%u,%u],\"groups\":[",
         label, (long)getpid(), r, e, s, gr, ge, gs);
  for (int i = 0; i < count; ++i) printf("%s%u", i ? "," : "", groups[i]);
  printf("],\"capabilities\":[%llu,%llu,%llu,%llu],\"dumpable\":%d,"
         "\"environment_verified\":true,\"limits\":[",
         caps[0], caps[1], caps[2], caps[3], prctl(PR_GET_DUMPABLE));
  const int resources[] = {RLIMIT_CPU, RLIMIT_AS, RLIMIT_STACK, RLIMIT_NOFILE,
                           RLIMIT_NPROC, RLIMIT_FSIZE, RLIMIT_CORE};
  for (unsigned i = 0; i < sizeof resources / sizeof resources[0]; ++i) {
    struct rlimit limit;
    if (getrlimit(resources[i], &limit)) return 75;
    printf("%s[%llu,%llu]", i ? "," : "",
           (unsigned long long)limit.rlim_cur, (unsigned long long)limit.rlim_max);
  }
  printf("]}\n");
  return fflush(stdout) == 0 ? 0 : 76;
}
int main(int argc, char **argv) {
  if (argc != 2 && argc != 3) return 64;
  if (!strcmp(argv[1], "--child") || !strcmp(argv[1], "--sleep")) {
    int code = record("after-exec");
    if (code) return code;
    if (!strcmp(argv[1], "--sleep")) sleep(10);
    return 0;
  }
  if (strcmp(argv[1], "--normal") && strcmp(argv[1], "--hang")
      && strcmp(argv[1], "--ignore-term") && strcmp(argv[1], "--replace-output")) return 65;
  if (!strcmp(argv[1], "--ignore-term") && signal(SIGTERM, SIG_IGN) == SIG_ERR) return 78;
  int code = record("entry");
  if (code) return code;
  if (!strcmp(argv[1], "--replace-output")) {
    if (argc != 3) return 79;
    char moved[PATH_MAX], receipt[PATH_MAX], trace[PATH_MAX];
    if (snprintf(moved, sizeof moved, "%s.moved", argv[2]) >= (int)sizeof moved
        || snprintf(receipt, sizeof receipt, "%s/observation.json", argv[2]) >= (int)sizeof receipt
        || snprintf(trace, sizeof trace, "%s/execution.trace", argv[2]) >= (int)sizeof trace) return 80;
    if (rename(argv[2], moved) || mkdir(argv[2], 0700)
        || symlink("../sentinel", receipt) || symlink("../sentinel", trace)) return 81;
  }
  int source = open(argv[0], O_RDONLY), image = memfd_create("nondumpable-control", MFD_CLOEXEC);
  if (source < 0 || image < 0) return 66;
  char buffer[4096]; ssize_t size;
  while ((size = read(source, buffer, sizeof buffer)) > 0)
    if (write(image, buffer, size) != size) return 67;
  if (size < 0 || close(source)) return 68;
  pid_t child = fork();
  if (child == 0) {
    if (prctl(PR_SET_DUMPABLE, 0) || prctl(PR_GET_DUMPABLE) != 0) _exit(69);
    code = record("non-dumpable");
    if (code) _exit(code);
    char *args[] = {"native-control-child",
                    (!strcmp(argv[1], "--hang") || !strcmp(argv[1], "--ignore-term")) ? "--sleep" : "--child", NULL};
    execveat(image, "", args, environ, AT_EMPTY_PATH);
    _exit(70);
  }
  int status;
  if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 77;
  return 0;
}
'''

def root_observe(arguments):
    directory, entry, mode, timeout, user, limits = arguments
    limits = json.loads(limits)
    code = 0
    error = None
    try:
        native_argv = [entry, mode] + ([directory] if mode == "--replace-output" else [])
        observer.observe(native_argv, directory=Path(directory), source="1" * 40,
                         stage="cold", timeout=float(timeout), trace_user=user, trace_limits=limits)
    except BaseException as exc:
        code, error = 1, {"type": type(exc).__name__, "message": str(exc)}
    children = Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()
    print(json.dumps({"root_pid": os.getpid(), "returncode": code, "error": error,
                      "remaining_children": children, "credentials": observer.process_credentials()},
                     sort_keys=True))
    return code


class NonDumpableTraceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.getuid() == 0:
            raise RuntimeError("controls must start as the original ordinary runner")
        cls.user = pwd.getpwuid(os.getuid()).pw_name
        cls.profile = observer.trace_user_identity(cls.user)
        cls.credentials = observer.process_credentials()
        cls.limits = observer.native_limits()
        cls.root = Path(os.environ["HIA_NONDUMPABLE_TRACE_CONTROL_EVIDENCE"]).absolute()
        cls.root.mkdir(mode=0o700, exist_ok=False)
        cls.source, cls.entry = cls.root / "control.c", cls.root / "control"
        cls.source.write_text(C_SOURCE)
        result = subprocess.run(["/usr/bin/cc", "-Wall", "-Wextra", "-Werror",
                                 str(cls.source), "-o", str(cls.entry)], capture_output=True)
        (cls.root / "compile.stdout").write_bytes(result.stdout)
        (cls.root / "compile.stderr").write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        cls.expected_entry = observer.pin(cls.entry)
        (cls.root / "caller.json").write_text(json.dumps({
            "profile": cls.profile, "credentials": cls.credentials, "native_limits": cls.limits,
            "entry": cls.expected_entry,
            "observer": observer.pin(observer.__file__), "control_source": observer.pin(cls.source),
            "scope": "external non-HIA tracing control; not a product qualification"},
            indent=2, sort_keys=True) + "\n")

    def root_run(self, name, mode, timeout):
        directory = self.root / name
        argv = ["/usr/bin/sudo", "-n", "--", sys.executable, "-I", "-B",
                str(Path(__file__).absolute()), "--root-observe",
                str(directory), str(self.entry), mode, str(timeout), self.user, json.dumps(self.limits, sort_keys=True)]
        result = subprocess.run(argv, capture_output=True, timeout=timeout + 15)
        (self.root / (name + ".observer.stdout")).write_bytes(result.stdout)
        (self.root / (name + ".observer.stderr")).write_bytes(result.stderr)
        (self.root / (name + ".invocation.json")).write_text(
            json.dumps({"argv": argv, "returncode": result.returncode}, indent=2) + "\n")
        self.assertEqual(result.stderr, b"")
        terminal = json.loads(result.stdout)
        self.assertEqual(terminal["remaining_children"], [])
        self.assertEqual(terminal["credentials"]["uid"], [0, 0, 0, 0])
        if mode == "--replace-output":
            directory = directory.with_name(directory.name + ".moved")
        row = observer.read_json(directory / "observation.json")
        self.assertEqual(row["trace_user"], self.profile)
        self.assertEqual(row["native_limits"], self.limits)
        self.assertEqual(row["observer_pid"], terminal["root_pid"])
        self.assertTrue(row["tracer_cleanup"]["all_children_reaped"])
        self.assertEqual(row["tracer_cleanup"]["remaining_children"], [])
        self.assertEqual(row["tracer_cleanup"]["cleanup_seconds"], 3)
        self.assertTrue(row["tracer_cleanup"]["within_budget"])
        self.assertEqual(row["tracer_cleanup"]["deadline_ns"] - row["tracer_cleanup"]["started_ns"], 3000000000)
        self.assertLessEqual(row["tracer_cleanup"]["finished_ns"], row["tracer_cleanup"]["deadline_ns"])
        self.assertTrue(row["observed_entry_process_terminal"])
        for path in (directory, *(directory / name for name in
                ("stdout", "stderr", "execution.trace", "observation.json"))):
            value = path.stat()
            self.assertEqual((value.st_uid, value.st_gid), (0, self.profile["gid"]))
        return directory, row, terminal

    def credentials_from_native(self, directory, *, require_original_limits=None):
        records = [json.loads(line) for line in (directory / "stdout").read_bytes().splitlines()]
        self.assertEqual([row["label"] for row in records], ["entry", "non-dumpable", "after-exec"])
        for row in records:
            self.assertEqual(row["uid"], [self.profile["uid"]] * 3)
            self.assertEqual(row["gid"], [self.profile["gid"]] * 3)
            self.assertEqual(row["groups"], self.credentials["groups"])
            self.assertEqual(row["capabilities"], [0, 0, 0, 0])
            self.assertTrue(row["environment_verified"])
            if require_original_limits is not None:
                self.assertEqual(row["limits"], require_original_limits)
        self.assertEqual(records[1]["dumpable"], 0)
        self.assertEqual(records[1]["pid"], records[2]["pid"])
        return records

    def test_actual_non_dumpable_original_refusal_and_explicit_privileged_capture(self):
        ordinary = self.root / "ordinary"
        with self.assertRaisesRegex(RuntimeError, "empty-path descriptors"):
            observer.observe([str(self.entry), "--normal"], directory=ordinary, source="1" * 40,
                             stage="cold", timeout=10)
        old = observer.read_json(ordinary / "observation.json")
        self.assertEqual((old["status"], old["returncode"], old["observer_timeout"]), ("HOLD", 0, False))
        old_records = self.credentials_from_native(ordinary)
        self.assertRegex((ordinary / "execution.trace").read_text(), r"execveat\([0-9]+, 0x[0-9a-f]+,")
        directory, row, terminal = self.root_run("privileged", "--normal", 10)
        self.assertEqual(terminal["returncode"], 0)
        new_records = self.credentials_from_native(directory, require_original_limits=old_records[0]["limits"])
        self.assertEqual(new_records[0]["pid"], row["pid"])
        self.assertEqual(row["trace"]["entry_pid"], row["pid"])
        self.assertEqual(row["trace"]["execveat"], 1)
        self.assertEqual(row["tracer_cleanup"]["termination_requests"], [])
        expected = {"expected_argv": [str(self.entry), "--normal"], "expected_entry": self.expected_entry}
        admitted = observer.admit_execution(directory, source="1" * 40, stage="cold",
                                             expected_trace_user=self.user, expected_trace_limits=self.limits, **expected)
        self.assertFalse(admitted["whole_stack_native"])
        with self.assertRaisesRegex(RuntimeError, "independently selected observer mode"):
            observer.admit_execution(directory, source="1" * 40, stage="cold", **expected)
        with self.assertRaisesRegex(RuntimeError, "non-root account"):
            observer.admit_execution(directory, source="1" * 40, stage="cold",
                                     expected_trace_user="root", expected_trace_limits=self.limits, **expected)
        # Mutate a separate ordinary-owned custody copy; preserve all original evidence.
        copied = self.root / "tampered"
        copied.mkdir()
        for name in ("stdout", "stderr", "execution.trace"):
            (copied / name).write_bytes((directory / name).read_bytes())
        base = dict(row)
        (copied / "observation.json").write_text(json.dumps(base) + "\n")
        observer.admit_execution(copied, source="1" * 40, stage="cold",
                                 expected_trace_user=self.user, expected_trace_limits=self.limits, **expected)
        # A fixed replacement can equal this runner's actual limit. Change the
        # captured pair itself so this remains a real custody mutation on every
        # host, including runners whose original limits are [1024, 1048576].
        changed_limits = {name: pair.copy() for name, pair in self.limits.items()}
        soft, hard = changed_limits["RLIMIT_NOFILE"]
        if soft != 0:
            changed_limits["RLIMIT_NOFILE"][0] = 0
        elif hard != 0:
            changed_limits["RLIMIT_NOFILE"][0] = 1
        else:
            changed_limits["RLIMIT_NOFILE"][1] = 1
        self.assertNotEqual(changed_limits, self.limits)
        changes = [{"trace_user": {**self.profile, "uid": 0}},
                   {"native_limits": {}},
                   {"native_limits": changed_limits},
                   {"trace_user": {**self.profile, "groups": []}},
                   {"trace_argv": observer.command(expected["expected_argv"], copied)},
                   {"tracer_cleanup": {**row["tracer_cleanup"], "all_children_reaped": False}},
                   {"tracer_cleanup": {**row["tracer_cleanup"], "remaining_children": [999]}},
                   {"tracer_cleanup": {**row["tracer_cleanup"], "deadline_ns": row["tracer_cleanup"]["deadline_ns"] + 1}},
                   {"tracer_cleanup": {**row["tracer_cleanup"], "termination_requests": ["SIGKILL"]}},
                   {"observer_credentials": {**row["observer_credentials"], "uid": [0, self.profile["uid"], 0, 0]}}]
        for index, mutation in enumerate(changes):
            (copied / "observation.json").write_text(json.dumps({**base, **mutation}) + "\n")
            with self.subTest(mutation=index), self.assertRaises(RuntimeError):
                observer.admit_execution(copied, source="1" * 40, stage="cold",
                                         expected_trace_user=self.user, expected_trace_limits=self.limits, **expected)

    def test_actual_privileged_timeout_leaves_no_native_or_root_tracer_child(self):
        for name, mode in (("timeout", "--hang"), ("timeout-ignore-term", "--ignore-term")):
            with self.subTest(mode=mode):
                directory, row, terminal = self.root_run(name, mode, 0.3)
                self.assertEqual(terminal["returncode"], 1)
                self.assertEqual(row["status"], "HOLD")
                self.assertTrue(row["observer_timeout"])
                self.assertNotEqual(row["returncode"], 0)
                self.assertIn("SIGTERM", row["observer_termination_requests"])
                if mode == "--ignore-term":
                    self.assertIn("SIGKILL", row["observer_termination_requests"])
                    self.assertEqual(row["returncode"], -9)
                for item in row["tracer_cleanup"]["reaped"]:
                    self.assertFalse(Path("/proc", str(item["pid"])).exists())
                self.assertFalse(Path("/proc", str(row["pid"])).exists())

    def test_actual_native_directory_replacement_cannot_redirect_privileged_writes(self):
        sentinel = self.root / "sentinel"
        original = b"private control sentinel; no external files\n"
        sentinel.write_bytes(original)
        before = sentinel.stat()
        directory, row, terminal = self.root_run("directory-replacement", "--replace-output", 10)
        self.assertEqual(terminal["returncode"], 1)
        self.assertEqual(row["status"], "HOLD")
        self.assertIn("directory was replaced", row["error"]["message"])
        self.assertEqual(sentinel.read_bytes(), original)
        following = sentinel.stat()
        self.assertEqual((following.st_ino, following.st_uid, following.st_gid, following.st_mode),
                         (before.st_ino, before.st_uid, before.st_gid, before.st_mode))
        replacement = self.root / "directory-replacement"
        self.assertEqual(replacement.stat().st_uid, self.profile["uid"])
        for name in ("observation.json", "execution.trace"):
            self.assertTrue((replacement / name).is_symlink())
        self.assertEqual(row["returncode"], 0)
        self.assertEqual(row["trace"]["execveat"], 1)
        self.assertEqual(row["tracer_cleanup"]["termination_requests"], [])


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--root-observe":
        raise SystemExit(root_observe(sys.argv[2:]))
    unittest.main()
