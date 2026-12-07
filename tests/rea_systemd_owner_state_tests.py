#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""An active systemd snapshot cannot make an exited original owner live."""
import ast
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src/mcp/runtime/jobs.rs").read_text()
STATUS = re.search(r'const STATUS_CODE: &str = r#"(.*?)"#;', SOURCE, re.S).group(1)
FUNCTIONS = {"process_identity", "valid_owner", "process_uid", "publication_pending",
             "lifecycle_snapshot", "lifecycle_observations", "one_status"}
OWNER_AST = ast.Module(body=[node for node in ast.parse(STATUS).body
                            if isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS],
                      type_ignores=[])
assert {node.name for node in OWNER_AST.body} == FUNCTIONS


def status_owner(pid, expected, *, route=None, terminal=None):
    """Execute the actual status functions against a stale systemctl observation."""
    request = {"job_id": "owned-systemd-fixture", "launch_nonce": "a" * 32,
               "terminal_publication_protocol": 1}
    started = {**request, "supervisor_pid": pid, "supervisor_uid": os.geteuid(),
               "supervisor_identity": expected, "invocation_id": "b" * 32}
    props = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running",
             "InvocationID": started["invocation_id"], "ExecMainPID": str(pid),
             "Description": "Hepta Runtime job owned-systemd-fixture " + "a" * 32}
    calls = []

    def systemctl(argv, **kwargs):
        calls.append(argv)
        if argv[:4] != ["systemctl", "--user", "show", "owned-systemd-unit"]:
            raise AssertionError(argv)
        return SimpleNamespace(returncode=0, stdout="".join(key + "=" + value + "\n"
                                                          for key, value in props.items()), stderr="")

    query = {"job_id": request["job_id"], "unit": "owned-systemd-unit"}
    if route:
        query[route] = True
    namespace = {"os": os, "pathlib": __import__("pathlib"), "sys": sys,
                 "subprocess": SimpleNamespace(run=systemctl, PIPE=subprocess.PIPE,
                                                SubprocessError=subprocess.SubprocessError),
                 "q": query,
                 "read_json": lambda name: {"request.json": request,
                                             "launch.json": {"backend": "systemd"}}[name],
                 "read_terminal_status": lambda _: terminal,
                 "read_owner_binding": lambda: started}
    exec(compile(OWNER_AST, "actual-STATUS-systemd-owner", "exec"), namespace)
    return namespace, calls


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open")
                     and hasattr(signal, "pidfd_send_signal"), "Linux atomic child custody required")
class SystemdOwnerStateTests(unittest.TestCase):
    def setUp(self):
        self.child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                                       "import time; time.sleep(30)"], stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.fd = os.pidfd_open(self.child.pid, 0)
        namespace, _ = status_owner(self.child.pid, None)
        self.identity = namespace["process_identity"](self.child.pid, require_live=True)
        self.assertIsNotNone(self.identity)

    def make_exited_unreaped(self):
        signal.pidfd_send_signal(self.fd, signal.SIGKILL)
        self.assertTrue(select.select([self.fd], [], [], 3)[0])
        fields = Path(f"/proc/{self.child.pid}/stat").read_text().rsplit(") ", 1)[1].split()
        self.assertEqual(fields[0], "Z")

    def observation(self, route=None, terminal=None):
        namespace, calls = status_owner(self.child.pid, self.identity, route=route, terminal=terminal)
        # Identity survives until the parent reaps; liveness is the missing fact.
        self.assertEqual(namespace["process_identity"](self.child.pid), self.identity)
        return namespace["one_status"](), calls

    def test_live_owner_retains_direct_and_hia_observations(self):
        status, calls = self.observation()
        self.assertEqual(status["state"], "running")
        self.assertEqual(len(calls), 1)
        facts, _ = self.observation("hia_status_lifecycle_facts")
        self.assertEqual(facts["_hia_lifecycle"]["facts"][3], 1)
        raw, _ = self.observation("hia_status_lifecycle_owner")
        observed = raw["_hia_lifecycle"]["observations"]
        self.assertEqual(observed["observed_kind"], self.identity["kind"])
        self.assertEqual(observed["observed_identity"], self.identity["value"])

    def test_direct_status_refuses_exited_owner_under_stale_active_unit(self):
        self.make_exited_unreaped()
        status, _ = self.observation()
        self.assertEqual(status["state"], "owner_unknown")
        self.assertIs(status["status_authoritative"], False)
        self.assertIs(status["automatic_retry"], False)

    def test_hia_lifecycle_facts_do_not_report_exited_owner_as_matching(self):
        self.make_exited_unreaped()
        status, _ = self.observation("hia_status_lifecycle_facts")
        # 1 is matching/live; 2 is observed missing or mismatched, not completed.
        self.assertEqual(status["_hia_lifecycle"]["facts"][3], 2)

    def test_hia_lifecycle_owner_does_not_receive_exited_identity_as_live(self):
        self.make_exited_unreaped()
        status, _ = self.observation("hia_status_lifecycle_owner")
        observed = status["_hia_lifecycle"]["observations"]
        self.assertEqual(observed["starter_identity"], self.identity["value"])
        self.assertIsNone(observed["observed_kind"])
        self.assertIsNone(observed["observed_identity"])

    def test_confirmed_terminal_receipt_still_precedes_process_observation(self):
        self.make_exited_unreaped()
        terminal = {"state": "succeeded", "exit_code": 0,
                    "terminal_publication_confirmed": True}
        for route in (None, "hia_status_lifecycle_facts", "hia_status_lifecycle_owner"):
            with self.subTest(route=route):
                status, calls = self.observation(route, terminal)
                self.assertIs(status, terminal)
                self.assertEqual(calls, [])

    def tearDown(self):
        try:
            signal.pidfd_send_signal(self.fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            os.close(self.fd)
            self.child.wait(timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
