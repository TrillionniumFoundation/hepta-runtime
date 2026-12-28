#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admission and refusal controls. No SSH, subprocess, linker or native image."""
from contextlib import redirect_stderr
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest


def module(name):
    path = Path(__file__).resolve().with_name(name+".py")
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), value.__dict__)
    return value


driver = module("hia_pair8_mcp_integration")
native = module("hia_pair8_native_refinement")
api = SimpleNamespace(encoded=lambda x: json.dumps(x, sort_keys=True, separators=(",",":")).encode(),
                      decode_json=json.loads)


class NativeAdmission(unittest.TestCase):
    def test_explicit_only_and_independent_pins(self):
        parser = driver.argument_parser()
        args = ["--runtime","/inert/rt","--runtime-source","/inert/source","--hepta","/inert/hepta",
                "--output","/inert/output","--private-local-root","/inert","--expected-runtime-source","a"*40,
                "--expected-hepta-source","b"*40,"--expected-runtime-binary-sha256","c"*64,
                "--environment-profile",driver.ENVIRONMENT,"--allow-private-local-sshd"]
        flag = "--worker-native-refinement"
        for index, old in enumerate(("", "--operator-package","--worker-package-review","--worker-checked-publication")):
            selected, inputs = driver.scenario(parser.parse_args(args+([old] if index else [])))
            self.assertNotIn(driver.NATIVE_PAIR, inputs)
            self.assertNotIn(driver.NATIVE_HELPER, inputs)
            self.assertNotEqual(selected, driver.NATIVE_PAIR)
        self.assertEqual(driver.scenario(parser.parse_args(args+[flag])),
                         (driver.NATIVE_PAIR, (*driver.INPUTS, driver.NATIVE_PAIR, driver.OPERATOR_HELPER,
                                               driver.PUBLICATION_HELPER, driver.NATIVE_HELPER)))
        for bad in (args[:-1],args+["--worker-checked-publication"],args+["--worker-package-review"],
                    args+["--operator-package"],args+["--execute"],args+["--worker-state-root","/other"],
                    args+["--allow-disposable-sshd"],args+["--target","remote"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(bad+[flag])
        data = json.loads((Path(__file__).resolve().parents[1]/driver.NATIVE_PAIR).read_bytes())
        self.assertIs(data["production_activated"], False)
        self.assertEqual(data["hepta_source_sha"], "f28961aebb93b4eedc4ccf6534a79ef09e1e5b6e")
        self.assertEqual(data["selfhost_support_sha256"], "d5e16338c88172333dafc26a6a89fa8f48be07f593c50b2d4bb483ef2c8dc595")
        self.assertEqual(data["default_worker_installation"]["worker_sha256"],
                         "b764de12f8c1b724053854add92c95a456f93a3f520d1dfe70e0eece41f03615")

    def test_native_evidence_is_separate_and_non_executable(self):
        sha = lambda obj: native.digest(api.encoded(obj))
        pins = dict(worker_sha256="0"*64, backend_sha256="1"*64, catalog_sha256="2"*64)
        review = dict(package_sha256="3"*64, subject_sha256=dict(image="4"*64))
        worker = dict(checked_release_available=False, installation=pins)
        linker, producer, queries = "5"*64, "6"*64, [str(i)*64 for i in range(5)]
        select = dict(profile=native.SERVICE, linker_sha256=linker, producer_sha256=producer,
                      package_sha256=review["package_sha256"], worker_evidence_sha256=sha(worker))
        identities = dict(pins, backend_sha256=sha(dict(ordinary=pins,selection=select)))
        body = dict(schema="hepta.hia.pair8-native-refinement.v1", profile=native.SERVICE, method=native.METHOD,
            installation=identities, selection=select, subject_sha256=review["subject_sha256"],
            core_receipt_sha256="a"*64, build_receipt_sha256="b"*64, refinement_receipt_sha256="c"*64,
            required_claims_checked=list(native.CLAIMS), machine_query_sha256=queries,
            checked_release_profile="hia-checked-release-v1", checked_release_available=False,
            outstanding=["adoption","baseline_equivalence","future_calls","loaded_bytes"],
            native_build_receipt_checked=True, evaluation_baseline_bound=False, loaded_bytes_bound=False,
            native_execution_observed=False, slot_adopted=False, execution_authority=False,
            deployment_authority=False, release_qualified=False)
        def validate(value):
            native.check_result(api, review, worker, value, pins, linker, producer, queries)
        validate(body)
        for key in ("checked_release_available","execution_authority","deployment_authority","slot_adopted",
                    "release_qualified","native_execution_observed","loaded_bytes_bound","evaluation_baseline_bound"):
            for fake in (True,0):
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    validate(dict(body, **{key:fake}))
        for mutate in (lambda v:v.update(installation=pins),lambda v:v.update(build_receipt_sha256="c"*64),
                       lambda v:v["machine_query_sha256"].pop(), lambda v:v["required_claims_checked"].pop(),
                       lambda v:v["selection"].update(linker_sha256="f"*64),
                       lambda v:v["selection"].update(worker_evidence_sha256="f"*64),
                       lambda v:v["subject_sha256"].update(image="0"*64),lambda v:v.update(outstanding=[])):
            bad = deepcopy(body)
            mutate(bad)
            with self.assertRaises(RuntimeError):
                validate(bad)

    def test_cleanup_and_original_evidence_are_mandatory(self):
        with self.assertRaises(RuntimeError):
            native.verify_ordinary(api, None, None, {"checks":{"private_ssh_closed_before_client_build":1}}, {}, None)
        for n in (0,14,21,23):
            with self.subTest(rows=n), self.assertRaises(RuntimeError):
                native._ordinary(api, [{}]*n, {})
        with self.assertRaises(RuntimeError):
            native.issue_and_recheck(api, None, None, None, None,
                                     {"checks":{"private_ssh_closed_before_client_build":False}}, {})


if __name__ == "__main__":
    unittest.main()
