# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Opt-in controls. No actual transport, Worker, linker or solver."""
from contextlib import redirect_stderr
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


baseline = module("hia_pair8_baseline")


class BaselineAdmission(unittest.TestCase):
    def test_explicit_only_preserves_all_older_pairs(self):
        parser = driver.argument_parser()
        args = ["--runtime","/inert/rt","--runtime-source","/inert/source","--hepta","/inert/hepta",
                "--output","/inert/output","--private-local-root","/inert","--expected-runtime-source","a"*40,
                "--expected-hepta-source","b"*40,"--expected-runtime-binary-sha256","c"*64,
                "--environment-profile",driver.ENVIRONMENT,"--allow-private-local-sshd"]
        flag = "--worker-frozen-baseline"
        self.assertIn(flag,parser.format_help())
        for mode in ("", "--operator-package","--worker-package-review","--worker-checked-publication",
                     "--worker-native-refinement","--worker-scalar-v9"):
            selected, inputs = driver.scenario(parser.parse_args(args+([mode] if mode else [])))
            self.assertNotIn(driver.BASELINE_PAIR, inputs)
            self.assertNotIn(driver.BASELINE_HELPER, inputs)
            self.assertNotEqual(selected, driver.BASELINE_PAIR)
            if mode:
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    parser.parse_args(args+[mode,flag])
        self.assertEqual(driver.scenario(parser.parse_args(args+[flag])),
            (driver.BASELINE_PAIR, (*driver.INPUTS, driver.BASELINE_PAIR, driver.OPERATOR_HELPER,
                               driver.PUBLICATION_HELPER, driver.NATIVE_HELPER, driver.V9_HELPER, driver.BASELINE_HELPER)))
        for bad in (args[:-1], args+["--execute"], args+["--target","remote"], args+["--allow-disposable-sshd"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(bad+[flag])
        base = Path(__file__).resolve().parents[1]
        prior = json.loads((base / driver.V9_PAIR).read_bytes())
        selected = json.loads((base / driver.BASELINE_PAIR).read_bytes())
        self.assertEqual(selected, dict(prior, hepta_source_sha="ad61c55263e033cf19234b91b07d6ec60f0ba11a",
            selfhost_support_sha256="e5cb0a864786ce75c2e38c101626c45bce3230f320f3b46a4331c138ba8bb192",
            default_worker_installation=dict(prior["default_worker_installation"],
                worker_sha256="4994274e95a5e070eeb89d994b037ca4371532ddfaf58e2fe4d63c294f39e1d2")))
        self.assertIs(selected["production_activated"], False)

    def test_no_subset_or_active_fixture_can_authorize_recheck(self):
        for count in (14,22,32,44,51,53):
            with self.assertRaises(RuntimeError):
                baseline._records(api,native,scalar,[{}]*count,{})
        flags = dict(private_ssh_closed_before_client_build=True,operator_package_fixture_closed=True,
            original_core_and_worker_review_required_for_static_publication=True,
            restart_exact_responses_original_owners_no_new_jobs=True,
            frozen_baseline_equivalence_and_v9_worker_originals=True,
            worker_v3_matches_exact_client_elf_and_query_bytes=True,
            local_pair8_native_build_receipt_and_refinement_replayed=True,wrong_native_receipt_pins_refused=True)
        for name in flags:
            for bad in (False, 1):
                report = dict(checks=dict(flags,**{name:bad}))
                with self.assertRaises(RuntimeError):
                    baseline.recheck(api,None,native,scalar,None,None,None,report,{})

    def test_only_exact_subjects_can_close_the_baseline_obligation(self):
        prior = dict(schema="hepta.hia.pair8-native-refinement.v1",
            outstanding=["adoption","baseline_equivalence","future_calls","loaded_bytes"],
            evaluation_baseline_bound=False,loaded_bytes_bound=False,execution_authority=False,
            deployment_authority=False,release_qualified=False,checked_release_available=False,
            native_execution_observed=False,slot_adopted=False,installation={"worker_sha256":"a"*64},
            subject_sha256=dict(base="b"*64,candidate="c"*64,image="d"*64,object="e"*64),
            build_receipt_sha256="1"*64,refinement_receipt_sha256="2"*64)
        binding = dict(baseline_core_sha256="b"*64,specialist_candidate_core_sha256="c"*64,
            ordinary_context_sha256="3"*64,baseline_image_sha256="4"*64,baseline_object_sha256="5"*64,
            execution_authority=False,eligibility_only=True)
        specialist = dict(core_sha256="c"*64,context=dict(sha256="6"*64),native_artifact=dict(sha256="d"*64),
                          object_sha256="e"*64,installation=prior["installation"])
        result = baseline._decision(api,native,prior,binding,specialist)
        self.assertIs(result["evaluation_baseline_bound"],True)
        self.assertIs(result["evaluation_performed"],False)
        self.assertEqual(result["outstanding"],["adoption","future_calls","loaded_bytes"])
        self.assertIn("baseline_equivalence",prior["outstanding"])
        self.assertNotIn("specialist_context_sha256",binding)
        for key in ("execution_authority","loaded_bytes_bound","deployment_authority","native_execution_observed",
                    "checked_release_available","slot_adopted","release_qualified","evaluation_baseline_bound"):
            for bad in (True,0):
                with self.assertRaises(RuntimeError):
                    baseline._decision(api,native,dict(prior,**{key:bad}),binding,specialist)
        for key,value in (("baseline_core_sha256","c"*64),("specialist_candidate_core_sha256","b"*64),
                          ("ordinary_context_sha256","6"*64),("baseline_image_sha256","d"*64),
                          ("baseline_object_sha256","e"*64),("execution_authority",0),("eligibility_only",1)):
            with self.assertRaises(RuntimeError):
                baseline._decision(api,native,prior,dict(binding,**{key:value}),specialist)
        for key,value in (("installation",{}),("core_sha256","b"*64),("object_sha256","4"*64),
                          ("native_artifact",dict(sha256="1"*64))):
            with self.assertRaises(RuntimeError):
                baseline._decision(api,native,prior,binding,dict(specialist,**{key:value}))


if __name__ == "__main__":
    unittest.main()
