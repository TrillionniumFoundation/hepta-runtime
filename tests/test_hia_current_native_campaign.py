#!/usr/bin/env python3
"""Refuse mixed current candidates and unqualified installed parents."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest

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
        self.parent = {"schema": "hepta.runtime.current-native-installed-consumer.v1",
            "status": "PASS", "cleanup_errors": [], "sources": self.sources,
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


    def test_first_milestone_requires_actual_fresh_agent_and_both_current_slot_executions(self):
        acceptance_pin = {"sha256": "f" * 64, "bytes": 12345}
        names = ("real_fresh_agent", "agent_candidate_reexecutes_after_service_restart",
                 "agent_candidate_live_loaded_memory_bytes_proved",
                 "current_candidate_executes_after_restart_before_rollback",
                 "current_baseline_executes_after_actual_rollback")
        parent = {"schema": "hepta.runtime.current-native-fresh-agent.v1", "status": "PASS",
                  "cleanup_errors": [], "sources": self.sources, "parent": acceptance_pin,
                  "claims": {**{name: True for name in names}, "worker_evaluate_live_mapping_proved": False},
                  "checks": {"same_release_installed_checker_admitted_before_model": True}}
        campaign.fresh_agent_parent(parent, self.sources, acceptance_pin)
        for field in names:
            changed = copy.deepcopy(parent)
            changed["claims"][field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                campaign.fresh_agent_parent(changed, self.sources, acceptance_pin)
        for mutation in ("parent", "checker", "actor", "cleanup", "source"):
            changed = copy.deepcopy(parent)
            if mutation == "parent":
                changed["parent"]["sha256"] = "0" * 64
            elif mutation == "checker":
                changed["checks"] = {}
            elif mutation == "actor":
                changed["claims"]["worker_evaluate_live_mapping_proved"] = True
            elif mutation == "cleanup":
                changed["cleanup_errors"] = ["unreaped"]
            else:
                changed["sources"] = {}
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                campaign.fresh_agent_parent(changed, self.sources, acceptance_pin)

    def test_scripted_acceptance_cannot_be_relabelled_as_first_milestone(self):
        with self.assertRaises(ValueError):
            campaign.fresh_agent_parent(self.parent, self.sources, {"sha256": "f" * 64, "bytes": 12345})
        self.assertEqual(campaign.ACCEPTANCE_OBSERVER_SECONDS, 43200)
        self.assertEqual(campaign.LIFECYCLE_OBSERVER_SECONDS, 8100)
        self.assertEqual(campaign.FRESH_AGENT_OBSERVER_SECONDS, 180 + 1800 + 180)



    def test_reused_depot_requires_complete_original_physical_bytes_and_modes(self):
        for mutation in (None, "bytes", "mode", "directory_mode", "missing", "extra", "symlink", "recorded_mode"):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                depot = root / "depot"
                depot.mkdir()
                member = depot / "hia-fixture"
                member.write_bytes(b"original native image")
                member.chmod(0o500)
                expected = {"hia-fixture": {**campaign.pin(member.read_bytes()), "mode": 0o500}}
                modes = {"hia-fixture": 0o500}
                if mutation == "bytes":
                    member.chmod(0o600)
                    member.write_bytes(b"substituted native image")
                    member.chmod(0o500)
                elif mutation == "mode":
                    member.chmod(0o400)
                elif mutation == "missing":
                    member.unlink()
                elif mutation == "extra":
                    (depot / "unadmitted").write_bytes(b"new")
                elif mutation == "symlink":
                    other = root / "other"
                    other.write_bytes(member.read_bytes())
                    member.unlink()
                    member.symlink_to(other)
                elif mutation == "recorded_mode":
                    modes["hia-fixture"] = 0o400
                depot.chmod(0o700 if mutation == "directory_mode" else 0o500)
                try:
                    if mutation is None:
                        campaign.reread_depot(depot, expected, modes, 0o500)
                    else:
                        with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                            campaign.reread_depot(depot, expected, modes, 0o500)
                finally:
                    depot.chmod(0o700)

    def test_pass_status_without_original_full_checks_is_not_a_reusable_parent(self):
        spec = importlib.util.spec_from_file_location("lifecycle_parent_controls",
            ROOT / "tests/hia_current_native_lifecycle.py")
        lifecycle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lifecycle)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            raw = json.dumps(self.parent).encode()
            path.write_bytes(raw)
            public = types.SimpleNamespace(ordinary=lambda path, limit: path.read_bytes())
            with self.assertRaises(ValueError):
                campaign.read_original_acceptance(path, campaign.pin(raw)["sha256"], self.sources,
                    self.native, ROOT, None, None, public, lifecycle)
            with self.assertRaises(ValueError):
                campaign.read_original_acceptance(path, "0" * 64, self.sources,
                    self.native, ROOT, None, None, public, lifecycle)


if __name__ == "__main__":
    unittest.main()
