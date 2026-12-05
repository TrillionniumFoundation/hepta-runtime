#!/usr/bin/env python3
"""Refuse mixed current candidates and unqualified installed parents."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "campaign", ROOT / "tests/hia_current_native_campaign.py")
campaign = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(campaign)


class CurrentNativeCampaignTests(unittest.TestCase):
    def setUp(self):
        self.native = (ROOT / "src/mcp/hia_tool_catalog.json").read_bytes()
        self.deploy = (ROOT / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes()
        self.selection = {"commit": "1" * 40, "tree": "2" * 40,
                          "catalog_sha256": campaign.pin(self.native)["sha256"]}
        self.document = {"schema": campaign.SCHEMA, "profile": campaign.PROFILE,
                         "target": "linux-x86_64", "hepta": self.selection}
        self.sources = {"runtime": {"commit": "3" * 40}, "hepta": {"commit": "1" * 40}}
        self.parent = {"schema": "hepta.runtime.current-native-installed-consumer.v2",
            "status": "PASS", "cleanup_errors": [], "sources": self.sources,
            "checks": {"current_mode8_and_complete_installed_profile_retained": True},
            "worker_installation_admission": {"schema": "hepta.runtime.current-mode8-installation.v1"},
            "legacy_runtime_catalog_identical": True,
            "native_catalog_sha256": self.selection["catalog_sha256"],
            "legacy_runtime_catalog_sha256": self.selection["catalog_sha256"]}

    def test_complete_current_profile_and_catalog_are_admitted(self):
        self.assertEqual(campaign.candidate(self.document), self.selection)
        result = campaign.catalogs(self.selection, self.native, self.native, self.deploy)
        self.assertEqual(len(result["tools"]), 11)
        campaign.acceptance_parent(self.parent, self.sources, self.selection["catalog_sha256"])

    def test_historical_missing_foreign_and_short_pins_are_rejected(self):
        for field, bad in (("schema", "historical"), ("profile", "add_only_F_D"),
                           ("target", "linux-aarch64"), ("hepta", None)):
            with self.subTest(field=field):
                document = copy.deepcopy(self.document)
                document[field] = bad
                with self.assertRaises(ValueError):
                    campaign.candidate(document)
        for field in self.selection:
            for bad in (None, "", "1" * 7, "A" * len(self.selection[field])):
                with self.subTest(field=field, bad=bad):
                    document = copy.deepcopy(self.document)
                    document["hepta"][field] = bad
                    with self.assertRaises(ValueError):
                        campaign.candidate(document)
        document = copy.deepcopy(self.document)
        document["historical_fallback"] = True
        with self.assertRaises(ValueError):
            campaign.candidate(document)

    def test_json_rejects_duplicate_and_nonfinite_identity_fields(self):
        for raw in (b'{"commit":"one","commit":"two"}', b'{"sha256":NaN}',
                    b'{"hepta":{"tree":"one","tree":"two"}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                campaign.read_json(raw)

    def test_semantically_equal_catalog_bytes_are_not_a_shared_identity(self):
        reencoded = json.dumps(json.loads(self.native), separators=(",", ":")).encode()
        self.assertNotEqual(reencoded, self.native)
        with self.assertRaises(ValueError):
            campaign.catalogs(self.selection, self.native, reencoded, self.deploy)
        with self.assertRaises(ValueError):
            campaign.catalogs({**self.selection, "catalog_sha256": "0" * 64},
                              self.native, self.native, self.deploy)

    def test_deployment_schema_and_every_tool_must_match(self):
        original = json.loads(self.deploy)
        variants = []
        for field, value in (("catalog_sha256", "0" * 64), ("schema", "old"), ("tool_count", True)):
            changed = copy.deepcopy(original)
            changed[field] = value
            variants.append(changed)
        changed = copy.deepcopy(original)
        changed["tools"][0]["description"] += " changed"
        variants.append(changed)
        changed = copy.deepcopy(original)
        changed["tools"].pop()
        variants.append(changed)
        for value in variants:
            with self.subTest(value=campaign.pin(json.dumps(value).encode())["sha256"]):
                with self.assertRaises(ValueError):
                    campaign.catalogs(self.selection, self.native, self.native,
                                      json.dumps(value).encode())

    def test_duplicate_or_additional_tools_are_rejected_even_with_matching_pins(self):
        original = json.loads(self.native)
        for add in (False, True):
            value = copy.deepcopy(original)
            if add:
                value["tools"].append(copy.deepcopy(value["tools"][0]))
            else:
                value["tools"][-1] = copy.deepcopy(value["tools"][0])
            raw = json.dumps(value).encode()
            selected = {**self.selection, "catalog_sha256": campaign.pin(raw)["sha256"]}
            with self.subTest(add=add), self.assertRaises(ValueError):
                campaign.catalogs(selected, raw, raw, self.deploy)

    def test_parent_cannot_relabel_catalogs_source_or_cleanup(self):
        variants = []
        for field, value in (("status", "HOLD"), ("schema", "old"),
                            ("schema", "hepta.runtime.current-native-installed-consumer.v1"),
                            ("checks", {}), ("worker_installation_admission", {}),
                            ("cleanup_errors", ["listener still alive"]),
                            ("legacy_runtime_catalog_identical", 1),
                            ("native_catalog_sha256", "0" * 64),
                            ("legacy_runtime_catalog_sha256", "0" * 64),
                            ("sources", {"runtime": {"commit": "9" * 40}})):
            changed = copy.deepcopy(self.parent)
            changed[field] = value
            variants.append(changed)
        for value in variants:
            with self.subTest(parent=value), self.assertRaises(ValueError):
                campaign.acceptance_parent(value, self.sources, self.selection["catalog_sha256"])


class CurrentNativeCampaignContractDigestTests(unittest.TestCase):
    def setUp(self):
        self.native = (ROOT / "src/mcp/hia_tool_catalog.json").read_bytes()
        self.deploy = (ROOT / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes()
        self.selection = {"commit": "1" * 40, "tree": "2" * 40,
                          "catalog_sha256": campaign.pin(self.native)["sha256"]}

    def frozen_contract(self):
        def load(name, filename):
            path = ROOT / "deploy" / filename
            spec = importlib.util.spec_from_file_location(name, path)
            module = importlib.util.module_from_spec(spec)
            # Exercise the original generator bytes, without a cached substitute.
            exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
            return module
        contract = load("current_campaign_tool_contract", "mcp_tool_contract.py")
        with mock.patch.dict(sys.modules, {"mcp_tool_contract": contract}):
            generator = load("current_campaign_hia_catalog", "hia_mcp_catalog.py")
        frozen = generator.freeze()
        contract.ToolContract(frozen).verify_integrity()
        return contract, frozen

    def test_original_freeze_and_distinct_digest_domains_are_admitted(self):
        contract, frozen = self.frozen_contract()
        self.assertEqual(campaign.read_json(self.deploy), frozen)
        contract.ToolContract(campaign.read_json(self.deploy)).verify_integrity()
        self.assertNotEqual(frozen["catalog_sha256"], self.selection["catalog_sha256"])
        result = campaign.catalogs(self.selection, self.native, self.native, self.deploy)
        self.assertEqual(result["native"], campaign.pin(self.native))
        self.assertEqual(result["runtime"], campaign.pin(self.native))
        self.assertEqual(result["deployment"], campaign.pin(self.deploy))
        self.assertEqual(result["contract_catalog_sha256"], frozen["catalog_sha256"])

    def test_source_contract_and_file_digests_cannot_be_substituted(self):
        _, frozen = self.frozen_contract()
        for digest in (self.selection["catalog_sha256"], campaign.pin(self.deploy)["sha256"]):
            changed = copy.deepcopy(frozen)
            changed["catalog_sha256"] = digest
            with self.subTest(contract_digest=digest), self.assertRaises(ValueError):
                campaign.catalogs(self.selection, self.native, self.native, json.dumps(changed).encode())
        for digest in (frozen["catalog_sha256"], campaign.pin(self.deploy)["sha256"]):
            with self.subTest(source_digest=digest), self.assertRaises(ValueError):
                campaign.catalogs({**self.selection, "catalog_sha256": digest},
                                  self.native, self.native, self.deploy)

    def test_rehashed_complete_definition_drift_is_rejected(self):
        contract, frozen = self.frozen_contract()
        for field in ("description", "title", "inputSchema", "outputSchema", "annotation",
                      "annotation_bool_as_int", "schema_bool_as_int", "extra_tool_field"):
            changed = copy.deepcopy(frozen)
            tool = changed["tools"][0]
            if field in ("description", "title"):
                tool[field] += " changed"
            elif field in ("inputSchema", "outputSchema"):
                tool[field]["x-contract-drift"] = True
            elif field == "annotation":
                tool["annotations"]["idempotentHint"] = not tool["annotations"]["idempotentHint"]
            elif field == "annotation_bool_as_int":
                tool["annotations"]["readOnlyHint"] = int(tool["annotations"]["readOnlyHint"])
                self.assertEqual(tool, frozen["tools"][0])
            elif field == "schema_bool_as_int":
                tool["inputSchema"]["additionalProperties"] = int(tool["inputSchema"]["additionalProperties"])
                self.assertEqual(tool, frozen["tools"][0])
            else:
                tool["unexpected_extension"] = {"changed": True}
            # An attacker can recompute a consistent self-hash. Bind it to the
            # complete source-derived contract, including exact JSON types.
            changed["catalog_sha256"] = hashlib.sha256(contract.canonical(
                sorted(changed["tools"], key=lambda row: row["name"]))).hexdigest()
            self.assertNotEqual(changed["catalog_sha256"], frozen["catalog_sha256"])
            with self.subTest(field=field), self.assertRaises(ValueError):
                campaign.catalogs(self.selection, self.native, self.native, json.dumps(changed).encode())

    def test_canonical_tool_order_remains_irrelevant(self):
        contract, frozen = self.frozen_contract()
        changed = copy.deepcopy(frozen)
        changed["tools"].reverse()
        contract.ToolContract(changed).verify_integrity()
        result = campaign.catalogs(self.selection, self.native, self.native, json.dumps(changed).encode())
        self.assertEqual(result["contract_catalog_sha256"], frozen["catalog_sha256"])


if __name__ == "__main__":
    unittest.main()
