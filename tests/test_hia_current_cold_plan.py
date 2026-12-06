#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact public cold-plan transport controls; no native execution is claimed."""
from hashlib import sha256
import copy
import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "hia_source_derived_distribution", ROOT / "hia_source_derived_distribution.py")
reader = importlib.util.module_from_spec(SPEC)
exec(compile((ROOT / "hia_source_derived_distribution.py").read_bytes(),
             str(ROOT / "hia_source_derived_distribution.py"), "exec"), reader.__dict__)


class CurrentColdPlanTests(unittest.TestCase):
    def setUp(self):
        raw = (ROOT / "fixtures/hia_cold_plan_catalogs_v95.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "e0abcfb70265af7d3f98242479265223c7c227cef069c49d46531e4cdee3c113")
        self.fixture = json.loads(raw)
        self.current = self.contract("current_479890")
        self.legacy = self.contract("legacy_479882")
        self.source = {"commit": "0cff1c9db17c6c4e1caa0888946126414b21793b",
                       "tree": "1772cb77becaa5a77f045919cb69ee84584741a6"}
        self.distribution = {"commit": "3468b306640f490e3b673a44117db00fc349d7ae",
                             "tree": "d9b1d9b6d6fbaa40a9bf1c4bd676b39f82855598"}

    def contract(self, name):
        row = self.fixture["profiles"][name]
        return {"profile": row["profile"],
                "native_cold_qualification": copy.deepcopy(row["native_cold_qualification"])}

    def admit(self, value):
        reader.native_contract(value, source=self.source, distribution=self.distribution)

    def test_complete_current_contract_and_original_legacy_contract(self):
        self.admit(self.current)
        reader.native_contract(self.legacy)
        self.assertEqual(self.current["profile"], self.legacy["profile"])
        self.assertFalse(self.fixture["qualification_claimed"])
        self.assertEqual({row["id"] for row in self.fixture["changes"]},
                         {"base", "reference-names", "reference-core"})

    def test_each_endpoint_field_and_partial_identity_is_required(self):
        for target in ("source", "distribution"):
            for key in ("commit", "tree"):
                for operation in ("replace", "remove"):
                    with self.subTest(target=target, key=key, operation=operation):
                        inputs = {"source": copy.deepcopy(self.source),
                                  "distribution": copy.deepcopy(self.distribution)}
                        if operation == "replace":
                            inputs[target][key] = "a" * 40
                        else:
                            del inputs[target][key]
                        with self.assertRaisesRegex(RuntimeError, "both complete public"):
                            reader.native_contract(self.current, **inputs)
        for inputs in ({}, {"source": self.source}, {"distribution": self.distribution}):
            with self.subTest(inputs=inputs), self.assertRaises(RuntimeError):
                reader.native_contract(self.current, **inputs)

    def test_current_endpoints_cannot_select_the_old_same_named_profile(self):
        with self.assertRaisesRegex(RuntimeError, "complete reviewed native contract"):
            self.admit(self.legacy)
        changed = copy.deepcopy(self.current)
        changed["profile"] = "unknown-profile"
        with self.assertRaisesRegex(RuntimeError, "complete reviewed native contract"):
            self.admit(changed)

    def test_every_complete_phase_row_is_bound(self):
        for index in range(60):
            for key, value in (("id", "unreviewed-phase"), ("family", "unreviewed-family"),
                               ("kind", "unreviewed-kind"), ("label", "unreviewed-label"),
                               ("plan_sha256", "a" * 64)):
                with self.subTest(phase=index, field=key):
                    changed = copy.deepcopy(self.current)
                    changed["native_cold_qualification"]["phase_plan_catalog"][index][key] = value
                    with self.assertRaisesRegex(RuntimeError, "complete reviewed native contract"):
                        self.admit(changed)

    def test_equal_node_totals_and_downgraded_totals_do_not_choose_the_contract(self):
        for decrease in (1, 9):
            with self.subTest(decrease=decrease):
                changed = copy.deepcopy(self.current)
                rows = changed["native_cold_qualification"]["phase_plan_catalog"]
                rows[0]["node_count"] += 1
                rows[1]["node_count"] -= decrease
                with self.assertRaisesRegex(RuntimeError, "complete reviewed native contract"):
                    self.admit(changed)

    def test_order_extra_fields_scope_and_scheduler_are_bound(self):
        def phases(native):
            native["phase_plan_catalog"].reverse()
        def checks(native):
            native["checks"].reverse()
        mutations = [phases, checks,
            lambda n: n.update(unreviewed=True),
            lambda n: n.update(all_input_correctness_proved=True),
            lambda n: n.update(runtime="other runtime"),
            lambda n: n.update(qualification_wall_limit_seconds=181),
            lambda n: n.update(cleanup_wall_limit_seconds=4),
            lambda n: n["scheduler"].update(phase_workers=3),
            lambda n: n["phase_plan_catalog"][0].update(node_count=True)]
        for index, mutate in enumerate(mutations):
            with self.subTest(change=index):
                changed = copy.deepcopy(self.current)
                mutate(changed["native_cold_qualification"])
                with self.assertRaises(RuntimeError):
                    self.admit(changed)


if __name__ == "__main__":
    unittest.main()
