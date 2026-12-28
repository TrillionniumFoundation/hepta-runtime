#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inert controls for the separately selected Pair8 package. No SSH or execution."""
from contextlib import redirect_stderr
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    path = ROOT / "tests" / (name + ".py")
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


q, op = map(load, ("hia_pair8_mcp_integration", "hia_pair8_operator_package"))


class API:
    @staticmethod
    def encoded(value):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()

    decode_json = staticmethod(json.loads)


class OperatorPackage(unittest.TestCase):
    def setUp(self):
        self.workspace = Path("/inert/private/output/operator")
        self.private = Path("/inert/private/output.private/operator")
        self.target = "ssh://inert@127.0.0.1:40500"
        self.config = q.configuration(Path("/inert/source"), self.workspace, self.private, self.target, {})
        self.host = self.config["hosts"]["loopback"]
        self.host["ssh_config_file"] = str(self.private / "ssh/ssh_config")
        self.path = self.workspace / "issued.json"
        self.raw = b'{"proof":{"machine_queries":[{"result":"unsat"}]}}\n'
        self.pin = op.digest(self.raw)
        self.args = op.arguments(self.config, self.path, self.pin, "issued")

    def test_explicit_private_only_source_pair(self):
        args = ["--runtime", "binary", "--runtime-source", "runtime", "--hepta", "hepta",
                "--output", "output", "--private-local-root", "private", "--expected-runtime-source", "a"*40,
                "--expected-hepta-source", "b"*40, "--expected-runtime-binary-sha256", "c"*64,
                "--environment-profile", q.ENVIRONMENT, "--allow-private-local-sshd"]
        parser = q.argument_parser()
        self.assertIs(parser.parse_args(args).operator_package, False)
        self.assertIs(parser.parse_args(args).worker_package_review, False)
        self.assertIs(parser.parse_args(args+["--worker-package-review"]).worker_package_review, True)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(args+["--worker-package-review", "--operator-package"])
        self.assertNotIn(q.WORKER_PAIR, q.INPUTS)
        worker = json.loads((ROOT / q.WORKER_PAIR).read_bytes())
        self.assertIs(worker["production_activated"], False)
        self.assertEqual(worker["hepta_source_sha"], "f68c664c60a8bcae03153f36d8aabfc41290cd5d")
        self.assertEqual(worker["default_worker_installation"]["worker_sha256"],
                         "65b63bacd77d8eaec99cb1116901703895506955dcd1130acf2cb217445025ef")
        self.assertIs(parser.parse_args(args + ["--operator-package"]).operator_package, True)
        for bad in (args[:-1], args + ["--target", "another"], args + ["--executable", "other"],
                    args + ["--operator-package-file", "external"], args + ["--allow-disposable-sshd"]):
            with self.subTest(args=bad), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(bad + ["--operator-package"])
        self.assertNotIn(q.OPERATOR_PAIR, q.INPUTS)
        self.assertNotIn(q.OPERATOR_HELPER, q.INPUTS)
        selected = json.loads((ROOT / q.OPERATOR_PAIR).read_bytes())
        self.assertIs(selected["production_activated"], False)
        self.assertEqual(selected["hepta_source_sha"], "221e5f3717945c52a911c1997aaa79b3f1468fb1")
        self.assertEqual(selected["default_worker_installation"]["worker_sha256"],
                         "b2b8cb1353cf1faee7afad89749210060e2de3c2c3bb385e38f5324fc8b85824")

    def test_command_only_rechecks_named_file_under_private_loopback(self):
        self.assertEqual(self.args["args"], ["-B", "-E", "-s", "-m", "hepta", "--bootstrap",
            "recheck-pair8-package", str(self.path), "--expected-sha256", self.pin])
        self.assertEqual(self.args["executable"], sys.executable)
        self.assertEqual(self.args["env"], {})
        self.assertEqual(self.args["host"], "loopback")
        self.assertNotIn("stdin", self.args)
        for key, value in (("ssh_target", "ssh://inert@192.0.2.1:40500"), ("ssh_target", "ssh://root@127.0.0.1:40500"),
                           ("ssh_target", "ssh://inert@127.0.0.1:65536"), ("ssh_target", "ssh://inert@127.0.0.1:1023"),
                           ("ssh_config_file", "/inert/other"), ("allow_detached_fallback", True),
                           ("platform", "macos"), ("execution_mode", "isolated")):
            config = deepcopy(self.config)
            config["hosts"]["loopback"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                op.arguments(config, self.path, self.pin, "issued")
        for path, name, pin in ((self.path, "arbitrary", self.pin), (self.path, "issued", self.pin.upper()),
                                (self.private / "issued.json", "issued", self.pin)):
            with self.assertRaises(RuntimeError):
                op.arguments(self.config, path, pin, name)
        self.config["hia_worker"]["python_executable"] = "/inert/other"
        with self.assertRaises(RuntimeError):
            op.arguments(self.config, self.path, self.pin, "issued")

    def test_package_is_an_opaque_artifact_with_no_authority(self):
        ref = dict(sha256=self.pin)
        upload = dict(artifact=ref, byte_length=str(len(self.raw)),
                      content_admitted_as_program=False, execution_authority_granted=False)
        read = dict(artifact=ref, content=self.raw.decode(), encoding="utf8", next_cursor=None)
        rows = [dict(tool="hia_" + key, arguments={}, response=dict(status="completed", result={}))
                for key in ("describe", "read", "artifact", "read")]
        rows[2]["arguments"] = dict(source=dict(kind="utf8", text=self.raw.decode()), artifact_profile="profile")
        rows[2]["response"]["result"] = upload
        rows[3]["arguments"] = dict(artifact=ref)
        rows[3]["response"]["result"] = read
        op.validate_pages(API, rows, self.raw, "profile")
        for index, key, value in ((2, "byte_length", len(self.raw)), (2, "content_admitted_as_program", 0),
                                  (2, "execution_authority_granted", True), (3, "next_cursor", "more"),
                                  (3, "artifact", {}), (3, "content", "{}"), (3, "encoding", "base64")):
            bad = deepcopy(rows)
            bad[index]["response"]["result"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                op.validate_pages(API, bad, self.raw, "profile")
        for index, key, value in ((2, "source", {}), (3, "cursor", None)):
            bad = deepcopy(rows)
            bad[index]["arguments"][key] = value
            with self.assertRaises(RuntimeError):
                op.validate_pages(API, bad, self.raw, "profile")
        with self.assertRaises(RuntimeError):
            op.validate_pages(API, rows[1:], self.raw, "profile")

    def test_modified_proof_uses_its_own_pin_and_exact_refusal(self):
        issued, changed = op.controls(API, self.raw, {"ok": True})
        self.assertEqual(issued, ("issued", self.raw, {"ok": True}))
        self.assertEqual(changed[1], self.raw.replace(b"unsat", b"sat"))
        self.assertEqual(changed[2]["code"], "E_HIA_PAIR8_PACKAGE")
        self.assertFalse(changed[2]["ok"])
        pin = op.digest(changed[1])
        args = op.arguments(self.config, self.workspace / "changed-proof.json", pin, changed[0])
        self.assertNotEqual(pin, self.pin)
        self.assertEqual(args["args"][-1], pin)
        self.assertNotEqual(args["idempotency_key"], self.args["idempotency_key"])
        with self.assertRaises(RuntimeError):
            op.controls(API, changed[1], {})

    def test_initial_and_reused_owner_match_entire_request(self):
        args = self.args
        body = {k: v for k, v in args.items() if k != "idempotency_key"}
        binding = op.digest(API.encoded(dict(body, stdin=None)))
        owner = dict(id="review", host="loopback", ssh_target=self.target, execution_mode="operator",
                     cwd=args["cwd"], args=args["args"], env_keys=[], executable=args["executable"],
                     request_digest=binding, request_fingerprint=int(binding[:16], 16),
                     launch_state="launched", launch_error=None, system_jobctl=False,
                     unit="hepta-runtime-job-review", idempotency_key=args["idempotency_key"],
                     remote_job_dir=self.host["remote_state_dir"] + "/jobs/review")
        launch = dict(job=owner, reused=False, audit_recorded=True)
        self.assertEqual(op.validate_owner(API, self.config, args, launch, None), owner)
        previous = {"owner": owner}
        replay = dict(launch, reused=True, retried_launch=False, launch=None)
        self.assertEqual(op.validate_owner(API, self.config, args, replay, previous), owner)
        for bad in (launch, dict(replay, retried_launch=True), dict(replay, launch={}),
                    dict(replay, audit_recorded=1), dict(replay, job=dict(owner, created_unix_ms=11))):
            with self.assertRaises(RuntimeError):
                op.validate_owner(API, self.config, args, bad, previous)
        for key, value in (("request_digest", "f"*64), ("args", []), ("launch_state", "pending"),
                           ("env_keys", ["ENV"]), ("ssh_target", "another"), ("request_fingerprint", -1)):
            with self.assertRaises(RuntimeError):
                op.validate_owner(API, self.config, args, dict(launch, job=dict(owner, **{key:value})), None)
        with self.assertRaises(RuntimeError):
            op.validate_owner(API, self.config, dict(args, cpu_quota_percent=200), launch, None)

    def test_durable_success_and_rejection_are_different(self):
        nonce = "c"*32
        status = dict(job_id="review", state="succeeded", launch_nonce=nonce, terminal_publication_protocol=1,
            exit_code=0, automatic_retry=False, terminal_publication_confirmed=True, cancelled=False,
            timed_out=False, output_complete=True, output_durable=True, audit_recorded=True,
            log_synced=dict(stdout=True, stderr=True), log_truncated=dict(stdout=False, stderr=False),
            log_errors=dict(stdout=None, stderr=None),
            log_bytes=dict(stdout=dict(seen=11, stored=11), stderr=dict(seen=0, stored=0)))
        op.terminal(API, status, "review", nonce, 0, 11)
        failed = dict(status, state="failed", exit_code=2)
        op.terminal(API, failed, "review", nonce, 2, 11)
        for key, value in (("state", "failed"), ("exit_code", False), ("terminal_publication_confirmed", 1),
                           ("audit_recorded", False), ("output_durable", False), ("launch_nonce", "a"*32),
                           ("log_synced", dict(stdout=1, stderr=True)), ("automatic_retry", True)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                op.terminal(API, dict(status, **{key:value}), "review", nonce, 0, 11)
        for code, length in ((0, 11), (2, 10), (1, 11), (True, 11)):
            with self.assertRaises(RuntimeError):
                op.terminal(API, failed, "review", nonce, code, length)

    def test_worker_inherits_only_review_pins_and_bound_upload(self):
        pins = json.loads((ROOT/q.WORKER_PAIR).read_bytes())["default_worker_installation"]
        profile = self.config["hia_worker"]
        profile.update(pins)
        authority = dict(schema="hepta.hia.agent.artifact-profile.v1", inline_utf8_characters=65536,
                         max_path_bytes=8*1024**2, path_root_count=1,
                         path_roots_sha256=op.digest(API.encoded(profile["artifact_roots"])),
                         symlink_capture=False, path_authority="administrator configured roots only")
        artifact_profile = dict(id="hia-artifact-v1", sha256=op.digest(API.encoded(authority)))
        expected = dict(ok=True, status="verified", package_sha256=self.pin, package_bytes=len(self.raw),
                        claims=op.CLAIMS, execution_authority=False, release_qualified=False)
        for seq, (name, data, receipt) in enumerate(op.controls(API, self.raw, expected), 1):
            ref = dict(id="a-"+"e"*32, uri="hia://artifacts/"+"f"*32, sha256=op.digest(data))
            key = f"pair8-worker-package/{seq}/call"
            args = dict(catalog_sha256=pins["catalog_sha256"], request_key=key,
                        artifact_profile=artifact_profile, source=dict(kind="utf8", text=data.decode()))
            upload = dict(tool="hia_artifact", arguments=args)
            digest = op.digest(API.encoded(upload))
            upload["response"] = dict(contract_version="hepta.hia.agent-native.v1", status="completed",
                request_id="r-"+digest, result=dict(artifact=ref, byte_length=str(len(data)),
                    content_admitted_as_program=False, execution_authority_granted=False))
            path = self.workspace / (name+".json")
            command, report = op.worker_command(API, self.config, path, name, data, receipt, upload)
            self.assertEqual(command["args"][4], "hepta.hia_agent_worker")
            self.assertNotIn("--bootstrap", command["args"])
            self.assertNotIn(str(path), command["args"])
            self.assertEqual(command["args"][-3:], ["--expected-package-sha256", ref["sha256"], "--request-json-stdin"])
            self.assertEqual(command["env"], {})
            self.assertEqual(command["host"], "loopback")
            payload = json.loads(command["stdin"])
            self.assertEqual(payload["artifact"], ref)
            self.assertEqual(payload["upload_request_key"], key)
            self.assertEqual(payload["installation"], pins)
            self.assertEqual(payload.pop("request_sha256"), op.digest(API.encoded(payload)))
            self.assertEqual(report["request_sha256"], op.digest(API.encoded(payload)))
            self.assertEqual(report["upload_request_sha256"], digest)
            self.assertIs(report["execution_authority"], False)
            self.assertEqual(report["status"], "verified" if seq == 1 else "rejected")
            if seq == 1:
                self.assertEqual(report["review"], expected)
            else:
                self.assertNotIn("review", report)
                self.assertEqual(report["code"], "E_HIA_PAIR8_PACKAGE")
            for bad in (dict(upload, arguments=dict(args, request_key="other")),
                        dict(upload, arguments=dict(args, source={})), dict(upload, tool="hia_verify"),
                        dict(upload, response=dict(upload["response"], request_id="other"))):
                with self.assertRaises(RuntimeError):
                    op.worker_command(API, self.config, path, name, data, receipt, bad)

    def test_worker_owner_count_and_mode_are_mandatory(self):
        phase = dict(calls=[{}]*6, original_owners=[dict(owner=j) for j in "abcdef"],
                     worker_package_verification=False, worker_opaque_artifact_only=True)
        support = Mock()
        for selected in (True, False):
            with self.assertRaises(RuntimeError):
                op.run(support, API, None, None, None, self.config, self.workspace, phase, (), worker_review=selected)
        support.generic_call.assert_not_called()

    def test_unexpected_owner_stops_before_process_start(self):
        phase = dict(calls=[{}]*4, original_owners=[dict(owner=j) for j in "abcd"])
        support = Mock()
        support.job_ids.return_value = list("abcde")
        with self.assertRaises(RuntimeError):
            op.run(support, API, None, None, None, self.config, self.workspace, phase, ())
        support.generic_call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
