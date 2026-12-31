#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit ordinary Mac catalog controls; no Worker or native invocation."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
_parser = argparse.ArgumentParser(add_help=False)
_parser.add_argument("--implementation-root", type=Path, default=ROOT)
_options, _remaining = _parser.parse_known_args()
IMPLEMENTATION = _options.implementation_root.resolve(strict=True)
_cache = tempfile.TemporaryDirectory(prefix="hia-macos-catalog-source-")
sys.pycache_prefix = _cache.name
sys.path[:0] = [str(IMPLEMENTATION / "deploy"), str(IMPLEMENTATION / "scripts")]
import hia_mcp_catalog as catalog
import sync_hia_catalog as sync
from mcp_tool_contract import ToolContract, canonical

MODE = "macos-arm64-scalar-executable"
MAC_PATH = Path("src/mcp/hia_tool_catalog_macos_arm64_scalar_v1.json")
DEPLOY_PATH = Path("deploy/contracts/hepta-hia-agent-macos-arm64-scalar-v1.json")
RAW = (ROOT / MAC_PATH).read_bytes()
VALUE = json.loads(RAW)
NAMES = {"hia_describe", "hia_artifact", "hia_read", "hia_scalar_slot"}


def worker():
    return {"hia_worker": {
        "host": "mac", "python_executable": "/opt/hia/python/bin/python3",
        "working_directory": "/opt/hia/Core", "state_root": "/var/hia/state",
        "artifact_roots": ["/var/hia/artifacts"],
        "worker_sha256": "1" * 64, "backend_sha256": "2" * 64,
        "catalog_sha256": hashlib.sha256(RAW).hexdigest(),
        "timeout_seconds": 120, "memory_max_bytes": 1073741824,
        "execution_mode": MODE, "macos_clang": "/usr/bin/clang",
        "macos_sdk": "/Library/Developer/SDKs/MacOSX.sdk"}}


class ExplicitMacCatalogTests(unittest.TestCase):
    def test_selected_four_tools_use_complete_source_definitions(self):
        tools = catalog.registered_tools_from_catalog(VALUE, execution_mode=MODE)
        expected = [{**row, "title": row["name"].replace("_", " ").upper()} for row in VALUE["tools"]]
        self.assertEqual(canonical(tools), canonical(expected))
        self.assertEqual({row["name"] for row in tools}, NAMES)
        ToolContract(catalog.freeze_catalog(VALUE, execution_mode=MODE)).verify_integrity()

    def test_selected_author_derives_an_independent_closed_contract(self):
        actual = sync.deployment_bytes(RAW, execution_mode=MODE)
        expected = catalog.freeze_catalog(VALUE, execution_mode=MODE)
        self.assertEqual(canonical(json.loads(actual)), canonical(expected))
        self.assertEqual(len(expected["tools"]), 4)
        self.assertEqual(VALUE["execution_declaration"]["limits"]["max_generation"], (1 << 63) - 1)

    def test_default_and_c703_contracts_keep_their_original_bytes(self):
        for profile, relative, count in (
                ("default", "deploy/contracts/hepta-hia-agent-native-v1.json", 12),
                ("c703-native-v1", "deploy/contracts/hepta-hia-agent-c703-native-v1.json", 11)):
            tools = catalog.registered_tools(profile)
            self.assertEqual(len(tools), count)
            if profile == "default":
                self.assertEqual(canonical(catalog.freeze(profile)),
                                 canonical(json.loads((IMPLEMENTATION / relative).read_bytes())))
            self.assertNotIn("hia_scalar_slot", {row["name"] for row in tools})
        self.assertEqual(canonical(catalog.freeze()),
                         canonical(catalog.freeze(execution_mode=None)))

    def test_unknown_or_mixed_modes_are_refused(self):
        for mode in ("", "macos", "linux", "c703-native-v1", True, 1):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                catalog.catalog_path("default", execution_mode=mode)
            with self.subTest(author_mode=mode), self.assertRaises(ValueError):
                sync._selection(mode)
        with self.assertRaises(ValueError):
            catalog.registered_tools_from_catalog(VALUE, "c703-native-v1", execution_mode=MODE)

    def test_four_tool_catalog_is_never_inferred_from_its_shape(self):
        with self.assertRaises(ValueError):
            catalog.registered_tools_from_catalog(VALUE)
        default = json.loads((IMPLEMENTATION / "src/mcp/hia_tool_catalog.json").read_bytes())
        with self.assertRaises(ValueError):
            catalog.registered_tools_from_catalog(default, execution_mode=MODE)

    def test_explicit_declaration_and_exact_names_cannot_be_rebound(self):
        for mutate in (
                lambda v: v.update(execution_mode="other"),
                lambda v: v.pop("execution_declaration"),
                lambda v: v["execution_declaration"].update(execution_mode="other"),
                lambda v: v["execution_declaration"].update(registry_grants_execution=0),
                lambda v: v["execution_declaration"].update(registry_grants_execution=True),
                lambda v: v["execution_declaration"].update(host={"system": "Linux", "machine": "arm64"}),
                lambda v: v["tools"].append(copy.deepcopy(v["tools"][0])),
                lambda v: v["tools"][0].update(name="hia_context"),
                lambda v: v["execution_declaration"]["agent"].update(catalog_tools=list(reversed(sorted(NAMES))))):
            changed = copy.deepcopy(VALUE); mutate(changed)
            with self.subTest(changed=changed.get("execution_mode")), self.assertRaises(ValueError):
                catalog.registered_tools_from_catalog(changed, execution_mode=MODE)

    def test_native_listing_requires_the_selected_complete_family(self):
        selected = catalog.registered_tools(execution_mode=MODE)
        self.assertEqual(catalog.verify_native({"result": {"tools": selected}}, execution_mode=MODE), selected)
        for value in ({"tools": selected, "nextCursor": None},
                      {"tools": selected[:-1]},
                      {"tools": [*selected, {"name": "hia_context"}]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                catalog.verify_native(value, execution_mode=MODE)

    def test_same_named_default_tools_cannot_replace_mac_schemas(self):
        selected = catalog.registered_tools(execution_mode=MODE)
        defaults = {tool["name"]: tool for tool in catalog.registered_tools()}
        for name in ("hia_describe", "hia_artifact", "hia_read"):
            changed = [copy.deepcopy(defaults[name]) if row["name"] == name else row for row in selected]
            if canonical(defaults[name]) == canonical(next(row for row in selected if row["name"] == name)):
                self.assertEqual(catalog.verify_native(changed, execution_mode=MODE), selected)
            else:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    catalog.verify_native(changed, execution_mode=MODE)

    def test_nested_schema_boolean_is_not_an_equal_integer(self):
        selected = catalog.registered_tools(execution_mode=MODE)
        for index in range(len(selected)):
            changed = copy.deepcopy(selected)
            changed[index]["outputSchema"]["additionalProperties"] = 0
            with self.subTest(index=index), self.assertRaises(ValueError):
                catalog.verify_native(changed, execution_mode=MODE)

    def test_worker_triplet_is_explicit_and_complete(self):
        catalog.verify_worker_profiles([worker()], execution_mode=MODE)
        for key in ("execution_mode", "macos_clang", "macos_sdk"):
            changed = worker(); changed["hia_worker"].pop(key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                catalog.verify_worker_profiles([changed], execution_mode=MODE)

    def test_worker_rejects_mixed_profiles_and_other_owner_selections(self):
        for key in ("selfhost_module_profile", "worker_release_manifest", "native_helpers_manifest",
                    "unreviewed_future_profile"):
            changed = worker(); changed["hia_worker"][key] = "unselected"
            with self.subTest(key=key), self.assertRaises(ValueError):
                catalog.verify_worker_profiles([changed], execution_mode=MODE)
        for key in ("hia_native_read", "hia_legacy_observation", "hia_worker_terminal"):
            changed = worker(); changed[key] = {}
            with self.subTest(owner=key), self.assertRaises(ValueError):
                catalog.verify_worker_profiles([changed], execution_mode=MODE)

    def test_worker_catalog_and_tool_paths_are_bound(self):
        changed = worker(); changed["hia_worker"]["catalog_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            catalog.verify_worker_profiles([changed], execution_mode=MODE)
        for key in ("macos_clang", "macos_sdk"):
            for path in ("clang", "/tmp/../clang", "/tmp/./clang", "//tmp/clang", ""):
                changed = worker(); changed["hia_worker"][key] = path
                with self.subTest(key=key, path=path), self.assertRaises(ValueError):
                    catalog.verify_worker_profiles([changed], execution_mode=MODE)

    def test_writer_changes_only_the_explicit_pair_and_check_is_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); runtime = root / "Runtime"; core = root / "Core"
            source = core / sync.MACOS_SOURCE_CATALOG
            source.parent.mkdir(parents=True); source.write_bytes(RAW)
            before = {}
            for relative in (sync.RUNTIME_CATALOG, sync.DEPLOY_CONTRACT):
                path = runtime / relative; path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((IMPLEMENTATION / relative).read_bytes())
                before[relative] = (path.read_bytes(), path.stat())
            written = sync.synchronize(runtime, hepta_root=core, write=True, execution_mode=MODE)
            self.assertEqual(set(written["changed"]), {str(MAC_PATH), str(DEPLOY_PATH)})
            self.assertEqual(written["tool_count"], 4)
            self.assertFalse(written["source_revision_checked"])
            self.assertEqual((runtime / MAC_PATH).read_bytes(), RAW)
            checked = sync.synchronize(runtime, hepta_root=core, execution_mode=MODE)
            self.assertEqual(checked["changed"], [])
            for relative, prior in before.items():
                path = runtime / relative
                self.assertEqual((path.read_bytes(), path.stat()), prior)

    def test_writer_has_no_default_catalog_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / "Core/docs").mkdir(parents=True)
            (root / "Core" / sync.SOURCE_CATALOG).write_bytes(
                (IMPLEMENTATION / sync.RUNTIME_CATALOG).read_bytes())
            with self.assertRaises(FileNotFoundError):
                sync.synchronize(root / "Runtime", hepta_root=root / "Core",
                                 write=True, execution_mode=MODE)
            self.assertFalse((root / "Runtime").exists())
        with self.assertRaises(ValueError):
            sync.synchronize(ROOT, write=True, execution_mode=MODE)

    def test_author_refuses_duplicate_and_non_json_members(self):
        duplicate = b'{"schema":null,' + RAW.lstrip()[1:]
        for raw in (duplicate, RAW.replace(b'"tools":', b'"not_json":NaN,"tools":', 1)):
            with self.subTest(raw=raw[:30]), self.assertRaises(ValueError):
                sync.deployment_bytes(raw, execution_mode=MODE)

    def test_selection_paths_and_discovery_do_not_grant_execution(self):
        self.assertEqual(sync._selection(None),
                         (sync.SOURCE_CATALOG, sync.RUNTIME_CATALOG, sync.DEPLOY_CONTRACT))
        self.assertEqual(sync._selection(MODE),
                         (sync.MACOS_SOURCE_CATALOG, MAC_PATH, DEPLOY_PATH))
        declaration = VALUE["execution_declaration"]
        self.assertIs(declaration["registry_grants_execution"], False)
        self.assertIsNone(declaration["limits"]["address_space_bytes"])
        self.assertIn("Linux address-space guarantees", declaration["unsupported"])


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], *_remaining])
