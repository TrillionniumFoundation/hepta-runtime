# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Opt-in controls. No actual transport, Worker, linker or solver."""
from contextlib import redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import unittest

import importlib.util
from types import SimpleNamespace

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

scalar = module("hia_pair8_scalar_v9")


class ScalarAdmission(unittest.TestCase):
    def test_explicit_only_preserves_all_older_pairs(self):
        parser = driver.argument_parser()
        args = ["--runtime","/inert/rt","--runtime-source","/inert/source","--hepta","/inert/hepta",
                "--output","/inert/output","--private-local-root","/inert","--expected-runtime-source","a"*40,
                "--expected-hepta-source","b"*40,"--expected-runtime-binary-sha256","c"*64,
                "--environment-profile",driver.ENVIRONMENT,"--allow-private-local-sshd"]
        flag = "--worker-scalar-v9"
        for mode in ("", "--operator-package","--worker-package-review","--worker-checked-publication",
                     "--worker-native-refinement"):
            selected, inputs = driver.scenario(parser.parse_args(args+([mode] if mode else [])))
            self.assertNotIn(driver.V9_PAIR, inputs)
            self.assertNotIn(driver.V9_HELPER, inputs)
            self.assertNotEqual(selected, driver.V9_PAIR)
            if mode:
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    parser.parse_args(args+[mode,flag])
        self.assertEqual(driver.scenario(parser.parse_args(args+[flag])),
            (driver.V9_PAIR, (*driver.INPUTS, driver.V9_PAIR, driver.OPERATOR_HELPER,
                               driver.PUBLICATION_HELPER, driver.NATIVE_HELPER, driver.V9_HELPER)))
        for bad in (args[:-1], args+["--execute"], args+["--target","remote"], args+["--allow-disposable-sshd"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(bad+[flag])
        base = Path(__file__).resolve().parents[1]
        prior = json.loads((base / driver.NATIVE_PAIR).read_bytes())
        selected = json.loads((base / driver.V9_PAIR).read_bytes())
        self.assertEqual(selected, dict(prior, hepta_source_sha="eb7e69615c0e1ff69a407d1ca4516ad9808f4aef",
            selfhost_support_sha256="604b3c1c997db1fb46bbe9f4d82279f4bb87f2eff967a58bc2d7de9ad69eff47",
            default_worker_installation=dict(prior["default_worker_installation"],
                worker_sha256="fb7ff436b17f34431e571f49838a0eafaf3f5d6b54f737bc887718fb5445e3e2")))
        self.assertIs(selected["production_activated"], False)

    def test_scope_and_typed_claims_survive_comparison(self):
        report = dict(ok=True, complete=True, subject=dict(core_sha256="a"*64),
            elapsed_seconds=1, obligations=[dict(name="entry", expected="sat", result="sat",
                query_sha256="b"*64, solver_timeout_ms=1000, elapsed_seconds=0.1)])
        updated = deepcopy(report)
        updated.update(elapsed_seconds=2)
        updated["obligations"][0].update(solver_timeout_ms=500, elapsed_seconds=0.2)
        native.same(api, scalar.identity(report), scalar.identity(updated))
        for change in (lambda r:r.update(ok=1), lambda r:r.update(complete=False),
                       lambda r:r["subject"].update(core_sha256="c"*64),
                       lambda r:r["obligations"][0].update(result="unknown"),
                       lambda r:r["obligations"][0].update(query_sha256="d"*64),
                       lambda r:r["obligations"].clear()):
            other = deepcopy(updated)
            change(other)
            with self.assertRaises(RuntimeError):
                native.same(api, scalar.identity(report), scalar.identity(other))

    def test_missing_or_early_material_is_not_a_worker_proof(self):
        for length in (14, 22, 31, 33):
            with self.assertRaises(RuntimeError):
                scalar._records(api, native, [{}]*length, {})
        checks = dict(private_ssh_closed_before_client_build=True,
                      ordinary_worker_supplied_v9_elf_independent_client_proof=True,
                      explicit_v9_worker_profile_receipt_and_five_query_reads=True,
                      restart_exact_responses_original_owners_no_new_jobs=True)
        for key in checks:
            for invalid in (False, 1):
                with self.assertRaises(RuntimeError):
                    scalar.verify(api, None, native, None, dict(checks=dict(checks,**{key:invalid})), {}, None)
