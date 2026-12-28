#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inert Pair8 input and owner controls. No SSH, Runtime or image execution."""
from copy import deepcopy
from contextlib import redirect_stderr
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "tests/hia_pair8_mcp_integration.py"
spec = importlib.util.spec_from_file_location("pair8_controls", DRIVER)
q = importlib.util.module_from_spec(spec)
exec(compile(DRIVER.read_bytes(), str(DRIVER), "exec"), q.__dict__)


class AdmissionControls(unittest.TestCase):
    def test_cli_requires_explicit_private_profile_permission_root_and_binary(self):
        args = ["--runtime", "/inert/runtime", "--runtime-source", "/inert/source", "--hepta", "/inert/hepta",
                "--output", "/inert/output", "--expected-runtime-source", "a" * 40,
                "--expected-hepta-source", "b" * 40, "--expected-runtime-binary-sha256", "c" * 64,
                "--environment-profile", q.ENVIRONMENT, "--private-local-root", "/inert",
                "--allow-private-local-sshd"]
        parser = q.argument_parser()
        self.assertFalse(parser.parse_args(args).allow_disposable_sshd)
        for bad in (args[:-1], args[:-3] + args[-1:], args[:-5] + args[-3:], args[:-7] + args[-5:],
                    args + ["--existing-dev-ssh-target", "other"], args + ["--allow-disposable-sshd"],
                    args + ["--environment-profile", "existing-dev-ssh-v1"], args + ["--object", "other"]):
            with self.subTest(bad=bad), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(bad)

    def test_git_bytes_survive_hidden_index_change_and_refuse_redirect(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            file = root / "control.py"
            file.write_bytes(b"# inert\n")

            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

            git("init", "-q", "--template=", "--initial-branch=fixture")
            git("add", file.name)
            git("-c", "user.name=control", "-c", "user.email=control@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "inert fixture")
            head = git("rev-parse", "HEAD")
            self.assertEqual(q.reviewed_inputs(root, head, [file.name])[file.name], file.read_bytes())
            git("update-index", "--assume-unchanged", file.name)
            file.write_bytes(b"# changed\n")
            with self.assertRaisesRegex(RuntimeError, "differs from Git"):
                q.reviewed_inputs(root, head, [file.name])
            file.rename(root / "different")
            file.symlink_to("different")
            with self.assertRaisesRegex(RuntimeError, "redirected"):
                q.reviewed_inputs(root, head, [file.name])

    def test_research_projection_and_worker_config_leave_default_unselected(self):
        raw = {name: (ROOT / name).read_bytes() for name in (q.PAIR, q.CATALOG, q.CONTRACT)}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            projection = q.project_pair(root, raw)
            pair = json.loads((projection / "config/hia-source-pair.json").read_bytes())
            self.assertEqual(pair["hepta_source_sha"], "93bea8ccc50e7114404e6299920811e754cd39bd")
            self.assertFalse(pair["production_activated"])
            self.assertEqual(pair["catalog_sha256"], q.digest(raw[q.CATALOG]))
            config = q.configuration(root, root, root, "inert", pair["default_worker_installation"])
            self.assertFalse(config["hosts"]["loopback"]["allow_detached_fallback"])
            self.assertEqual(set(config["hia_worker"]), set(pair["default_worker_installation"]) | {
                "host", "python_executable", "working_directory", "state_root", "artifact_roots",
                "timeout_seconds", "memory_max_bytes"})


class ReadControls(unittest.TestCase):
    def setUp(self):
        tools = "describe read artifact artifact artifact context artifact candidate artifact candidate verify read read read"
        self.rows = [dict(tool="hia_" + t, arguments={}, response=dict(status="completed", result={}))
                     for t in tools.split()]
        self.a, self.b = b"original", b"candidate"
        base, candidate = [dict(sha256=q.digest(x)) for x in (self.a, self.b)]
        self.proof = dict(base_sha256=base["sha256"], candidate_sha256=candidate["sha256"])
        data = json.dumps(self.proof).encode()
        evidence = dict(sha256=q.digest(data))
        self.rows[5]["response"]["result"]["context"] = "inert"
        self.rows[7]["response"]["result"]["candidate"] = base
        self.rows[9]["response"]["result"]["candidate"] = candidate
        args = dict(context="inert", base_program=base, candidate=candidate)
        self.rows[10]["arguments"] = args
        self.rows[10]["response"]["result"]["checks"] = [dict(claim="behavior_equivalence",
            subject=deepcopy(args), status="proved", evidence_artifact=evidence)]
        for row, ref, raw in zip(self.rows[-3:], (evidence, base, candidate), (data, self.a, self.b)):
            row["arguments"]["artifact"] = ref
            row["response"]["result"] = dict(artifact=deepcopy(ref), content=raw.decode(),
                                               encoding="utf8", next_cursor=None)

    def test_required_read_pages_and_evidence_must_match_the_selected_pair(self):
        q.validate_reads(self.rows, self.a, self.b, self.proof)
        for n, key, changed in ((11, "content", "{}"), (12, "artifact", {}), (13, "next_cursor", "more"),
                                (12, "content", "candidate"), (13, "encoding", "base64")):
            rows = deepcopy(self.rows)
            rows[n]["response"]["result"][key] = changed
            with self.subTest(n=n, key=key), self.assertRaises(RuntimeError):
                q.validate_reads(rows, self.a, self.b, self.proof)
        with self.assertRaises(RuntimeError):
            q.validate_reads(self.rows, self.b, self.a, self.proof)

    def test_refuted_unbound_or_unrequested_operations_are_not_inputs(self):
        for field, changed in (("status", "refuted"), ("subject", dict(context="other", candidate={})),
                               ("evidence_artifact", {})):
            rows = deepcopy(self.rows)
            rows[10]["response"]["result"]["checks"][0][field] = changed
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                q.validate_reads(rows, self.a, self.b, self.proof)
        self.rows[3]["tool"] = "hia_emit"
        with self.assertRaisesRegex(RuntimeError, "sequence"):
            q.validate_reads(self.rows, self.a, self.b, self.proof)

    def test_replay_rejects_replacement_owner_changed_reply_and_changed_terminal(self):
        owners = [dict(owner=f"job{i:02}", nonce=str(i)) for i in range(14)]
        ids = [row["owner"] for row in owners]
        for change in ("inventory", "reply", "nonce", "extra"):
            support, custody, transport = Mock(), Mock(), Mock()
            support.job_ids.side_effect = [ids[1:] if change == "inventory" else ids,
                                           ids + ["replacement"] if change == "extra" else ids]
            transport.call.side_effect = [{}] if change == "reply" else [r["response"] for r in self.rows]
            if change == "nonce":
                custody.validate_terminal.side_effect = RuntimeError("changed nonce")
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                q.verify_replay(support, custody, transport, None, self.rows, owners)
            if change == "inventory":
                transport.call.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
