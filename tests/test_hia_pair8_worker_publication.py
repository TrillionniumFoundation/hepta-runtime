#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inert admission and integrity controls. No SSH, Runtime, or native image launch."""
from contextlib import redirect_stderr
from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().with_name(name+".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return sha256(data).hexdigest()


q = load("hia_pair8_mcp_integration")
driver = load("hia_pair8_worker_publication")
api = SimpleNamespace(decode_json=json.loads, encoded=encoded)


class Controls(unittest.TestCase):
    def test_explicit_only_and_original_scenarios(self):
        args = ["--runtime", "/inert/rt", "--runtime-source", "/inert/source", "--hepta", "/inert/hepta",
                "--output", "/inert/output", "--private-local-root", "/inert",
                "--expected-runtime-source", "a"*40, "--expected-hepta-source", "b"*40,
                "--expected-runtime-binary-sha256", "c"*64, "--environment-profile", q.ENVIRONMENT,
                "--allow-private-local-sshd"]
        parser = q.argument_parser()
        flag = "--worker-checked-publication"
        self.assertEqual(q.scenario(parser.parse_args(args)), (q.PAIR, q.INPUTS))
        for selector, pair in (("--operator-package", q.OPERATOR_PAIR), ("--worker-package-review", q.WORKER_PAIR)):
            self.assertEqual(q.scenario(parser.parse_args(args+[selector])),
                             (pair, (*q.INPUTS, pair, q.OPERATOR_HELPER)))
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(args+[flag, selector])
        self.assertEqual(q.scenario(parser.parse_args(args+[flag])),
                         (q.PUBLICATION_PAIR, (*q.INPUTS, q.PUBLICATION_PAIR, q.OPERATOR_HELPER, q.PUBLICATION_HELPER)))
        for bad in (args[:-1], args+["--expected-core-receipt-sha256", "f"*64],
                    args+["--worker-state-root", "/other"], args+["--execute"], args+["--existing-dev-ssh-target", "host"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(bad+[flag])
        path = Path(__file__).resolve().parents[1]/q.PUBLICATION_PAIR
        pair = json.loads(path.read_bytes())
        self.assertIs(pair["production_activated"], False)
        self.assertEqual(pair["tool_count"], 12)
        self.assertEqual(pair["hepta_source_sha"], "13b28c2ba8c200857fb09fb52980a4f213642c78")
        self.assertEqual(pair["default_worker_installation"]["worker_sha256"], "df92cd3af494cd68053e29da6513d0a1830ed7aef407e9e0fc0ef31f9c17f560")

    def test_missing_cleanup_replay_or_changed_owner_never_publishes(self):
        reviews = [dict(owner=dict(id="original"))]
        phase = dict(worker_package_verification=True, reviewers=reviews, replayed_reviewers=deepcopy(reviews))
        checks = dict(private_ssh_closed_before_client_build=True, operator_package_fixture_closed=True,
                      package_restart_retained_six_workers_two_worker_reviews=True,
                      restart_exact_responses_original_owners_no_new_jobs=True)
        report = dict(checks=checks, worker_package=phase)
        with patch.object(driver, "_publish") as publish:
            for name in checks:
                broken = deepcopy(report)
                broken["checks"][name] = 1
                with self.subTest(name=name), self.assertRaises(RuntimeError):
                    driver.run(api, None, None, None, None, broken, {})
            phase["replayed_reviewers"][0]["owner"]["id"] = "replacement"
            with self.assertRaises(RuntimeError):
                driver.run(api, None, None, None, None, report, {})
            publish.assert_not_called()

    def test_expected_scope_comes_from_discovery_and_original_terminals(self):
        pins = dict(worker_sha256="1"*64)
        manifest = encoded(dict(installation=pins, resources=dict(checked_release=dict(sha256="2"*64))))
        ref = dict(sha256=digest(manifest))
        rows = [{} for _ in range(14)]
        rows[0] = dict(response=dict(result=dict(manifest=ref)))
        rows[1] = dict(response=dict(result=dict(artifact=ref, encoding="utf8", content=manifest.decode(),
                                                  next_cursor=None)))
        args = dict(subject=dict(kind="core"), claims=["core_admission","behavior_equivalence"],
                    context=dict(sha256="3"*64))
        request = digest(encoded(dict(tool="hia_verify", arguments=args)))
        proof = dict(verification_receipt=dict(sha256="4"*64))
        rows[10] = dict(tool="hia_verify", arguments=args,
                        response=dict(status="completed", request_id="r-"+request, result=proof))
        rows[11] = dict(response=dict(result=dict(content=encoded(dict(verification_sha256="5"*64)).decode())))
        expected = dict(package_sha256="6"*64, subject_sha256={})
        outcome = dict(review=expected, status="verified", installation=pins,
                       request_sha256="7"*64, upload_request_sha256="8"*64, package_sha256="6"*64)
        original = dict(outcome=outcome, report_sha256="9"*64)
        result = driver.expected_evidence(api, rows, pins, expected, original)
        self.assertEqual(result["core_verification"]["request_sha256"], request)
        self.assertEqual(result["checked_release_sha256"], "2"*64)
        self.assertEqual(result["review_sha256"], "9"*64)
        for key in ("release_qualified", "execution_authority", "loaded_bytes_bound", "deployment_authority"):
            self.assertIs(result[key], False)
            with self.assertRaises(RuntimeError):
                driver.same(api, {**result,key:0}, result)
        for index, field, value in ((1, "content", "{}"), (1, "next_cursor", "page")):
            broken = deepcopy(rows)
            broken[index]["response"]["result"][field] = value
            with self.assertRaises(RuntimeError):
                driver.expected_evidence(api, broken, pins, expected, original)
        rows[10]["response"]["request_id"] = "r-"+"0"*64
        with self.assertRaises(RuntimeError):
            driver.expected_evidence(api, rows, pins, expected, original)


if __name__ == "__main__":
    unittest.main()
