#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Transport selector controls; synthetic identities grant no qualification."""
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "hia_source_derived_distribution_registry", ROOT / "hia_source_derived_distribution.py")
reader = importlib.util.module_from_spec(SPEC)
exec(compile((ROOT / "hia_source_derived_distribution.py").read_bytes(),
             str(ROOT / "hia_source_derived_distribution.py"), "exec"), reader.__dict__)


class ColdPlanRegistryTests(unittest.TestCase):
    def setUp(self):
        self.original = copy.deepcopy(reader.CURRENT_COLD_PLAN)
        self.other = copy.deepcopy(self.original)
        self.other["source"] = {"commit": "a" * 40, "tree": "b" * 40}
        self.other["distribution"] = {"commit": "c" * 40, "tree": "d" * 40}
        self.authority = b'{"paths":["synthetic-a","synthetic-b"]}\n'
        self.other["native_source_authority"] = {
            "bytes": len(self.authority), "sha256": sha256(self.authority).hexdigest(), "paths": 2}
        self.scope = patch.object(reader, "CURRENT_COLD_PLANS", (self.original, self.other))
        self.scope.start()
        self.addCleanup(self.scope.stop)

    def select(self, source, distribution):
        return reader.current_cold_plan(source, distribution)

    def test_each_complete_pair_selects_only_its_own_authority(self):
        for selected in (self.original, self.other):
            with self.subTest(source=selected["source"]):
                self.assertIs(self.select(selected["source"], selected["distribution"]), selected)

    def test_two_individually_known_endpoints_cannot_be_mixed(self):
        for first, second in ((self.original, self.other), (self.other, self.original)):
            with self.subTest(first=first["source"]), self.assertRaisesRegex(RuntimeError, "both complete public"):
                self.select(first["source"], second["distribution"])

    def test_a_known_commit_or_tree_cannot_select_a_partial_or_changed_pair(self):
        for selected in (self.original, self.other):
            for endpoint in ("source", "distribution"):
                for field in ("commit", "tree"):
                    for mutation in ("missing", "unknown", "other", "extra"):
                        value = {name: copy.deepcopy(selected[name]) for name in ("source", "distribution")}
                        if mutation == "missing":
                            del value[endpoint][field]
                        elif mutation == "extra":
                            value[endpoint]["unreviewed"] = True
                        else:
                            value[endpoint][field] = ("e" * 40 if mutation == "unknown" else
                                (self.other if selected is self.original else self.original)[endpoint][field])
                        with self.subTest(endpoint=endpoint, field=field, mutation=mutation), \
                                self.assertRaisesRegex(RuntimeError, "both complete public"):
                            self.select(**value)

    def test_shared_source_does_not_merge_separate_distributions(self):
        successor = copy.deepcopy(self.other)
        successor["source"] = copy.deepcopy(self.original["source"])
        with patch.object(reader, "CURRENT_COLD_PLANS", (self.original, successor)):
            self.assertIs(self.select(self.original["source"], self.original["distribution"]), self.original)
            self.assertIs(self.select(successor["source"], successor["distribution"]), successor)
            with self.assertRaisesRegex(RuntimeError, "both complete public"):
                self.select(self.other["source"], successor["distribution"])

    def test_duplicate_authority_is_refused_instead_of_choosing_first(self):
        with patch.object(reader, "CURRENT_COLD_PLANS", (self.original, copy.deepcopy(self.original))):
            with self.assertRaisesRegex(RuntimeError, "both complete public"):
                self.select(self.original["source"], self.original["distribution"])

    def test_unknown_endpoints_preserve_the_original_legacy_boundary(self):
        self.assertIsNone(self.select(None, None))
        self.assertIsNone(self.select({"commit": "1" * 40, "tree": "2" * 40},
                                     {"commit": "3" * 40, "tree": "4" * 40}))
        raw = (ROOT / "fixtures/hia_cold_plan_catalogs_v95.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "e0abcfb70265af7d3f98242479265223c7c227cef069c49d46531e4cdee3c113")
        fixtures = json.loads(raw)["profiles"]
        legacy = fixtures["legacy_479882"]
        reader.native_contract({name: copy.deepcopy(legacy[name])
                                for name in ("profile", "native_cold_qualification")})
        current = fixtures["current_479890"]
        with self.assertRaisesRegex(RuntimeError, "cold node total differs"):
            reader.native_contract({name: copy.deepcopy(current[name])
                                    for name in ("profile", "native_cold_qualification")})

    def test_complete_authority_bytes_and_count_are_independent_requirements(self):
        reader.current_source_authority(self.authority, {"synthetic-a": 1, "synthetic-b": 2}, self.other)
        for raw, sources in ((self.authority[:-1], {"synthetic-a": 1, "synthetic-b": 2}),
                             (self.authority + b" ", {"synthetic-a": 1, "synthetic-b": 2}),
                             (self.authority, {"synthetic-a": 1}),
                             (self.authority, {"synthetic-a": 1, "synthetic-b": 2, "extra": 3})):
            with self.subTest(size=len(raw), count=len(sources)), \
                    self.assertRaisesRegex(RuntimeError, "complete reviewed bytes"):
                reader.current_source_authority(raw, sources, self.other)

    def test_phase_contract_is_bound_to_the_selected_pair(self):
        raw = (ROOT / "fixtures/hia_cold_plan_catalogs_v95.json").read_bytes()
        row = json.loads(raw)["profiles"]["current_479890"]
        contract = {name: copy.deepcopy(row[name]) for name in ("profile", "native_cold_qualification")}
        reader.native_contract(contract, source=self.other["source"], distribution=self.other["distribution"])
        changed = copy.deepcopy(self.other)
        changed["native_canonical_sha256"] = "f" * 64
        with patch.object(reader, "CURRENT_COLD_PLANS", (self.original, changed)):
            with self.assertRaisesRegex(RuntimeError, "complete reviewed native contract"):
                reader.native_contract(contract, source=changed["source"], distribution=changed["distribution"])
            reader.native_contract(contract, source=self.original["source"],
                                   distribution=self.original["distribution"])


class PublishedColdPlanTests(unittest.TestCase):
    def test_current_tuple_and_installed_candidate_bind_one_complete_plan(self):
        common = json.loads((ROOT.parent / ".github/hia-common-source-tuple.json").read_bytes())["current"]
        candidate = json.loads((ROOT.parent / ".github/hia-current-native-candidate.json").read_bytes())["hepta"]
        source = {name: common["hepta_source"][name] for name in ("commit", "tree")}
        distribution = {name: common["bootstrap_distribution"][name] for name in ("commit", "tree")}
        self.assertEqual(common["bootstrap_distribution"]["parent"], source["commit"])
        self.assertEqual({name: candidate[name] for name in ("commit", "tree")}, distribution)
        self.assertEqual(candidate["catalog_sha256"], common["hepta_source"]["catalog_sha256"])
        selected = reader.current_cold_plan(source, distribution)
        self.assertIs(selected, reader.UNIFIED_INSTALLATION_COLD_PLAN)
        self.assertEqual(selected["native_source_authority"], {
            "bytes": 115145,
            "sha256": "1f30383fb4fe89048a101bad22135d5bee8a5aeec080f05ec9911e6c3a837c48",
            "paths": 1911,
        })
        fixture = json.loads((ROOT / "fixtures/hia_cold_plan_catalogs_v95.json").read_bytes())["profiles"]["current_479890"]
        reader.native_contract({name: fixture[name] for name in ("profile", "native_cold_qualification")},
                               source=source, distribution=distribution)
        for retained in (reader.CURRENT_COLD_PLAN, reader.SERVICE_SOURCE_COLD_PLAN):
            with self.subTest(retained=retained["source"]["commit"]):
                self.assertIs(reader.current_cold_plan(retained["source"], retained["distribution"]),
                              retained)

    def test_three_public_authorities_keep_their_complete_original_contracts(self):
        plans = (reader.CURRENT_COLD_PLAN, reader.SERVICE_SOURCE_COLD_PLAN,
                 reader.UNIFIED_INSTALLATION_COLD_PLAN)
        self.assertEqual(reader.CURRENT_COLD_PLANS, plans)
        fixture = json.loads((ROOT / "fixtures/hia_cold_plan_catalogs_v95.json").read_bytes())["profiles"]["current_479890"]
        for selected in plans:
            with self.subTest(source=selected["source"]["commit"]):
                self.assertIs(reader.current_cold_plan(selected["source"], selected["distribution"]),
                              selected)
                reader.native_contract({name: copy.deepcopy(fixture[name])
                                        for name in ("profile", "native_cold_qualification")},
                                       source=selected["source"], distribution=selected["distribution"])

    def test_all_public_cross_pairs_are_refused(self):
        for first in reader.CURRENT_COLD_PLANS:
            for second in reader.CURRENT_COLD_PLANS:
                if first is second:
                    continue
                with self.subTest(source=first["source"]["commit"],
                                  distribution=second["distribution"]["commit"]), \
                        self.assertRaisesRegex(RuntimeError, "both complete public"):
                    reader.current_cold_plan(first["source"], second["distribution"])

    def test_known_public_commit_or_tree_cannot_admit_partial_or_changed_endpoints(self):
        for selected in reader.CURRENT_COLD_PLANS:
            for endpoint in ("source", "distribution"):
                for field in ("commit", "tree"):
                    for mutation in ("missing", "unknown", "extra"):
                        value = {name: copy.deepcopy(selected[name])
                                 for name in ("source", "distribution")}
                        if mutation == "missing":
                            del value[endpoint][field]
                        elif mutation == "extra":
                            value[endpoint]["unreviewed"] = True
                        else:
                            value[endpoint][field] = "e" * 40
                        with self.subTest(source=selected["source"]["commit"], endpoint=endpoint,
                                          field=field, mutation=mutation), \
                                self.assertRaisesRegex(RuntimeError, "both complete public"):
                            reader.current_cold_plan(**value)


if __name__ == "__main__":
    unittest.main()
