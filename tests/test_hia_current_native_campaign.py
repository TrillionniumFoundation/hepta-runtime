"""Refuse mixed source, installation and parent identities at the campaign boundary.

Synthetic receipts exercise sequencing/refusal only; no native execution is
claimed by these controls. Actual consumers run in the dedicated CI campaign.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import subprocess
import tempfile
from types import SimpleNamespace
import unittest


def module(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


campaign = module("hia_current_native_campaign")
lifecycle = module("hia_current_native_lifecycle")
RUNTIME, HEPTA = "a" * 40, "b" * 40
CATALOG = (Path(__file__).resolve().parents[1] / "src/mcp/hia_tool_catalog.json").read_bytes()


def published_tools():
    rows = [{"title": row["name"].replace("_", " ").upper(), **row}
            for row in json.loads(CATALOG)["tools"]]
    return rows + [{"name": name} for name in ("request_history", "request_archive", "usage_stats")]


def parent():
    return {"schema": "hepta.runtime.current-native-installed-consumer.v1", "status": "PASS",
        "sources": {"runtime": {"commit": RUNTIME}, "hepta": {"commit": HEPTA}},
        "checks": dict.fromkeys(lifecycle.PARENT_CHECKS, True), "cleanup_errors": [],
        "tools_list": published_tools(), "native_catalog_sha256": campaign.digest(CATALOG),
        "legacy_runtime_catalog_sha256": campaign.digest(CATALOG), "legacy_runtime_catalog_identical": True,
        "claims": {"production_activated": False, "general_runtime_136_handlers_replaced": False},
        "original_native_jobs": {"one": {"observed": {"terminal_publication_confirmed": True}}},
        "installed_binding": {"roles": {"actual-role": campaign.pin(b"installed")}},
        "distribution_inputs": [{"package_sha256": campaign.digest(b"whole package")}]
    }


def child(value, raw, path):
    return {"schema": "hepta.runtime.current-native-published-job-lifecycle.v1", "status": "PASS",
        "sources": copy.deepcopy(value["sources"]), "parent": {"path": str(path), **campaign.pin(raw)},
        "cleanup_errors": [], "installed_binding": copy.deepcopy(value["installed_binding"]),
        "distribution": copy.deepcopy(value["distribution_inputs"][0]),
        "checks": {**dict.fromkeys(campaign.LIFECYCLE_CHECKS, True),
            "original_full_launch_producer_with_installed_images": {
                "pairs": 114, "rows": 228, "oracle_sha256": lifecycle.LAUNCH_ORACLE_SHA256},
            "original_full_cancel_producer_with_installed_images": {"cases": 79, "invalid_native_frames": 8}},
        "claims": {"actual_public_rpc_cancellation_after_publication": True,
            "actual_installed_native_durable_cancellation": True,
            "actual_public_same_key_crash_recovery": True,
            "production_activated": False, "whole_worker_qualified": False}}


class SourceAdmissionControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-campaign-source-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.catalog = b'{"tools":[]}'
        self.contract = {"schema": "hepta.runtime.current-native-source.v1", "target": "linux-x86_64",
            "hepta_source": {"commit": HEPTA, "tree": "c" * 40, "catalog_sha256": campaign.digest(self.catalog)}}
        for name, raw in ((campaign.CONTRACT, json.dumps(self.contract).encode()), (campaign.CATALOG, self.catalog)):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        self.git("init", "-q")
        self.git("config", "user.name", "HIA refusal control")
        self.git("config", "user.email", "control@example.invalid")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "Synthetic source-admission fixture")
        self.head = self.git("rev-parse", "HEAD").decode().strip()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.PIPE)

    def test_actual_tracked_source_and_catalog_are_admitted_without_qualification(self):
        row = campaign.select_source(self.root, self.head)
        self.assertEqual(row["runtime_source"]["commit"], self.head)
        self.assertEqual(row["hepta_source"], self.contract["hepta_source"])
        self.assertEqual(row["catalog"], campaign.pin(self.catalog))
        self.assertFalse(row["qualification_executed"])

    def test_agent_reader_selects_the_same_single_source_contract(self):
        self.assertEqual(campaign.PIN_PATH, campaign.CONTRACT)
        self.assertEqual(campaign.candidate(self.contract), self.contract["hepta_source"])
        legacy = {"schema": "hepta.runtime.current-native-candidate.v1",
                  "profile": "committed_seven_roots_and_derived_native_frontend",
                  "target": "linux-x86_64", "hepta": self.contract["hepta_source"]}
        with self.assertRaises(ValueError):
            campaign.candidate(legacy)

    def test_other_head_changed_catalog_and_linked_contract_are_refused(self):
        with self.assertRaises(ValueError):
            campaign.select_source(self.root, RUNTIME)
        catalog = self.root / campaign.CATALOG
        catalog.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            campaign.select_source(self.root, self.head)
        catalog.write_bytes(self.catalog)
        path = self.root / campaign.CONTRACT
        raw = path.read_bytes()
        path.unlink()
        other = self.root / "same-contract"
        other.write_bytes(raw)
        path.symlink_to(other)
        with self.assertRaises(ValueError):
            campaign.select_source(self.root, self.head)

    def test_duplicate_incomplete_and_historical_distribution_contracts_are_refused(self):
        for value in ({**self.contract, "bootstrap_distribution": None},
                      {**self.contract, "target": "other"},
                      {**self.contract, "hepta_source": {**self.contract["hepta_source"], "commit": "main"}}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                campaign.contract(json.dumps(value).encode())
        with self.assertRaises(ValueError):
            campaign.contract(b'{"schema":"x","schema":"y"}')
        for raw in (b'{"x":1e999}', b'{"x":[-1e999]}', b'{"x":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                campaign.strict_json(raw)

    def test_timestamp_valid_foreign_bytecode_cannot_replace_compared_observer(self):
        source = self.root / "tests/selected_observer.py"
        source.parent.mkdir()
        source.write_bytes(b'identity = "SOURCE"\n')
        self.git("add", "tests/selected_observer.py")
        self.git("commit", "-q", "-m", "Selected observer fixture")
        head = self.git("rev-parse", "HEAD").decode().strip()
        # Both payloads have equal length and timestamps. An ordinary loader
        # accepts this cache, while the campaign executes only compared bytes.
        source.write_bytes(b'identity = "CACHED"\n')
        stamp = source.stat()
        py_compile.compile(str(source), doraise=True)
        source.write_bytes(b'identity = "SOURCE"\n')
        os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        cached = importlib.util.spec_from_file_location("cached_control", source)
        loaded = importlib.util.module_from_spec(cached)
        cached.loader.exec_module(loaded)
        self.assertEqual(loaded.identity, "CACHED")
        selected = campaign.load_observer(self.root, head, "selected_observer.py")
        self.assertEqual(selected.identity, "SOURCE")



class ListingControls(unittest.TestCase):
    def test_actual_published_schema_and_annotation_rows_match_frozen_catalog(self):
        result = campaign.validate_listing(published_tools(), CATALOG)
        self.assertEqual(result["source_catalog"], campaign.pin(CATALOG))
        self.assertEqual(result["tool_count"], 11)
        self.assertTrue(result["all_published_names_unique"])

    def test_foreign_schema_types_annotations_titles_and_names_are_refused(self):
        for kind in ("input-schema", "output-schema", "bool-as-int", "annotation-type",
                     "description", "title", "duplicate", "missing", "order", "foreign-hia"):
            with self.subTest(kind=kind):
                rows = published_tools()
                if kind == "input-schema":
                    rows[1]["inputSchema"]["properties"]["catalog_sha256"]["pattern"] = ".*"
                elif kind == "output-schema":
                    rows[0]["outputSchema"]["properties"]["status"]["enum"].append("foreign")
                elif kind == "bool-as-int":
                    rows[0]["inputSchema"]["additionalProperties"] = 0
                elif kind == "annotation-type":
                    rows[0]["annotations"]["readOnlyHint"] = 0
                elif kind == "description":
                    rows[0]["description"] += " changed"
                elif kind == "title":
                    rows[0]["title"] = "foreign"
                elif kind == "duplicate":
                    rows.append(copy.deepcopy(rows[0]))
                elif kind == "missing":
                    rows.pop(0)
                elif kind == "order":
                    rows[0], rows[1] = rows[1], rows[0]
                else:
                    rows.append({"name": "hia_unreviewed"})
                with self.assertRaises(ValueError):
                    campaign.validate_listing(rows, CATALOG)


class AgentCatalogControls(unittest.TestCase):
    def test_three_complete_catalogs_are_required(self):
        selected = {"catalog_sha256": campaign.digest(CATALOG)}
        deployment = {"schema": "hepta-native-tool-contract-v1", "tool_count": 11,
                      "catalog_sha256": selected["catalog_sha256"],
                      "tools": published_tools()[:11]}
        raw = json.dumps(deployment).encode()
        observed = campaign.catalogs(selected, CATALOG, CATALOG, raw)
        self.assertEqual(len(observed["tools"]), 11)
        with self.assertRaises(ValueError):
            campaign.catalogs(selected, CATALOG, CATALOG + b"\n", raw)
        for mutation in ("schema", "count", "title", "tool_schema", "schema_bool_as_integer",
                         "annotation_bool_as_integer", "missing", "duplicate"):
            changed = copy.deepcopy(deployment)
            if mutation == "schema":
                changed["schema"] = "foreign"
            elif mutation == "count":
                changed["tool_count"] = True
            elif mutation == "title":
                changed["tools"][0]["title"] = "foreign"
            elif mutation == "tool_schema":
                changed["tools"][0]["inputSchema"] = {"type": "null"}
            elif mutation == "schema_bool_as_integer":
                changed["tools"][0]["inputSchema"]["additionalProperties"] = 0
            elif mutation == "annotation_bool_as_integer":
                changed["tools"][0]["annotations"]["readOnlyHint"] = 1
            elif mutation == "missing":
                changed["tools"].pop()
            else:
                changed["tools"][-1] = copy.deepcopy(changed["tools"][0])
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                campaign.catalogs(selected, CATALOG, CATALOG, json.dumps(changed).encode())

    def test_agent_parent_retains_source_catalog_and_cleanup_binding(self):
        value = parent()
        campaign.acceptance_parent(value, value["sources"], campaign.digest(CATALOG))
        for field, changed in (("status", "HOLD"), ("cleanup_errors", ["unreaped"]),
                               ("sources", {}), ("native_catalog_sha256", "0" * 64),
                               ("legacy_runtime_catalog_identical", False), ("error", {})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                campaign.acceptance_parent({**value, field: changed}, value["sources"],
                                           campaign.digest(CATALOG))


class SequencingControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-campaign-sequence-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.calls = []
        self.receipt = parent()
        self.mutation = None
        self.fail_parent = False

    def invoke(self, command, output, label, **kwargs):
        self.calls.append((command, label, kwargs))
        self.assertIsNone(kwargs["timeout"])
        self.assertEqual(command[1:3], ["-I", "-B"])
        self.assertNotIn("--allow-disposable-sshd", command)
        path = output / label / "report.json"
        path.parent.mkdir()
        if label == "acceptance":
            if self.fail_parent:
                raise RuntimeError("actual parent failed")
            path.write_text(json.dumps(self.receipt))
        else:
            parent_path = output / "acceptance/report.json"
            raw = parent_path.read_bytes()
            self.assertEqual(command[command.index("--parent-report-sha256") + 1], campaign.digest(raw))
            value = child(self.receipt, raw, parent_path)
            if self.mutation:
                self.mutation(value, parent_path)
            path.write_text(json.dumps(value))

    def run_profiles(self):
        return campaign.run_profiles(self.root / "runtime", self.root / "hepta", self.root,
            RUNTIME, HEPTA, {"SSH_AUTH_SOCK": "/owned/socket"}, "ssh://owner@127.0.0.1:1234",
            SimpleNamespace(capture_owned=self.invoke), lifecycle, lambda: None, CATALOG)

    def test_parent_precedes_lifecycle_with_exact_receipt_and_one_existing_endpoint(self):
        result = self.run_profiles()
        self.assertEqual([row[1] for row in self.calls], ["acceptance", "lifecycle"])
        first, second = self.calls
        self.assertEqual(first[0][first[0].index("--ssh-target") + 1], "ssh://owner@127.0.0.1:1234")
        self.assertEqual(first[2]["env"], second[2]["env"])
        self.assertEqual(result["installed_binding"], self.receipt["installed_binding"])

    def test_changed_published_schema_never_launches_lifecycle(self):
        self.receipt["tools_list"][0]["inputSchema"]["additionalProperties"] = 0
        with self.assertRaisesRegex(ValueError, "actual MCP listing changed"):
            self.run_profiles()
        self.assertEqual([row[1] for row in self.calls], ["acceptance"])

    def test_failed_parent_never_launches_lifecycle(self):
        self.fail_parent = True
        with self.assertRaises(RuntimeError):
            self.run_profiles()
        self.assertEqual([row[1] for row in self.calls], ["acceptance"])

    def test_unreconciled_parent_never_launches_lifecycle(self):
        self.receipt["original_native_jobs"]["one"]["observed"]["terminal_publication_confirmed"] = False
        with self.assertRaises(ValueError):
            self.run_profiles()
        self.assertEqual([row[1] for row in self.calls], ["acceptance"])

    def test_parent_rewrite_during_lifecycle_is_refused(self):
        self.mutation = lambda value, path: path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "receipt changed"):
            self.run_profiles()

    def test_different_installed_roles_in_child_are_refused(self):
        self.mutation = lambda value, path: value.update(installed_binding={"other": "image"})
        with self.assertRaisesRegex(ValueError, "identities"):
            self.run_profiles()

    def test_child_cleanup_failure_is_not_success(self):
        self.mutation = lambda value, path: value.update(cleanup_errors=["original job unresolved"])
        with self.assertRaisesRegex(ValueError, "did not pass"):
            self.run_profiles()

    def test_partial_component_controls_cannot_satisfy_complete_lifecycle(self):
        self.mutation = lambda value, path: value["checks"].update(
            original_full_launch_producer_with_installed_images={"pairs": 1, "rows": 2})
        with self.assertRaisesRegex(ValueError, "omitted"):
            self.run_profiles()


if __name__ == "__main__":
    unittest.main()
