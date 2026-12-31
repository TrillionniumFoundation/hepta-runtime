#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Closed v2/v3 dispatch controls using inert original package fixtures.

No Runtime binary, service, SSH, Worker or proof runs in these controls.
The original fixture suites remain separate and unchanged.
"""
from __future__ import annotations

import contextlib
import copy
import json
import os
import subprocess
import sys
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load_source(relative, name):
    path = ROOT / relative
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


consumer = load_source("deploy/release_package.py", "_domain_consumer")
v2 = load_source("tests/test_private_release_package.py", "_domain_v2_fixtures")
v3 = load_source("tests/test_hia_operator_release_package.py", "_domain_v3_fixtures")


class PackageDomainControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v2.PrivateReleasePackageTests.setUpClass()
        cls.addClassCleanup(v2.PrivateReleasePackageTests.tearDownClass)
        v3.PrivateReleasePackageTests.setUpClass()
        cls.addClassCleanup(v3.PrivateReleasePackageTests.tearDownClass)

    @contextlib.contextmanager
    def case(self, domain):
        fixture = domain.PrivateReleasePackageTests(
            "test_actual_archive_extracts_complete_members_and_executable_modes")
        fixture.setUp()
        try:
            yield fixture
        finally:
            fixture.doCleanups()

    def admit(self, case):
        return consumer.verify_release(case.bundle, case.manifest, case.expected, case.binary)

    def update_embedded_pair(self, case, mutate):
        path = "deploy/contracts/hia-release-pair.json"
        value = json.loads((case.bundle / path).read_bytes())
        mutate(value)
        case.replace_payload(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())

    def test_original_domains_select_distinct_scopes(self):
        for domain, expected in ((v2, "hepta.runtime.selected-private-release.v1"),
                                 (v3, "hepta.runtime.selected-private-release.v2")):
            with self.subTest(domain=expected), self.case(domain) as case:
                result = self.admit(case)
                self.assertEqual(result["schema"], expected)
                self.assertFalse(result["publisher_authenticated"])
                self.assertFalse(result["build_execution_verified"])
                self.assertFalse(result["native_or_mcp_qualified"])
                self.assertFalse(result["production_activated"])

    def test_original_v2_without_v3_declaration_remains_standalone(self):
        with self.case(v2) as case:
            path = "deploy/contracts/hia-release-pair.json"
            (case.bundle / path).unlink()
            case.rewrite_manifest(lambda value: value["files"].pop(path))
            result = self.admit(case)
            self.assertEqual(result["schema"], "hepta.runtime.selected-private-release.v1")
            self.assertFalse(result["build_execution_verified"])
            self.assertFalse(result["native_or_mcp_qualified"])



    def test_original_v2_checker_without_module_projection_keeps_legacy_admission(self):
        # Complete original pre-projection checker bytes, retained from the
        # actual source before this additive module-registry integration.
        legacy = "#!/usr/bin/env python3\n# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0\n\"\"\"Check the selected source pair and, explicitly, its default Worker identity.\n\nThis reads the actual installed source bytes. It does not install a service,\nselect an optional producer, or transfer old qualification to a new source.\n\"\"\"\nfrom __future__ import annotations\n\nimport argparse\nimport hashlib\nimport json\nimport os\nfrom pathlib import Path\nimport re\nimport subprocess\nimport sys\n\nsys.path.insert(0, str(Path(__file__).resolve().parent))\nfrom sync_hia_catalog import synchronize, _unique_object, _invalid_constant\n\nROOT = Path(__file__).resolve().parents[1]\nPAIR = Path(\"config/hia-source-pair.json\")\nPIN_FIELDS = {\"worker_sha256\", \"backend_sha256\", \"catalog_sha256\"}\n\n\ndef read_pair(path):\n    value = json.loads(Path(path).read_bytes(), object_pairs_hook=_unique_object,\n                       parse_constant=_invalid_constant)\n    if (not isinstance(value, dict) or value.get(\"schema\") != \"hepta.runtime.source-pair.v1\"\n            or value.get(\"hepta_repository\") != \"TrillionniumFoundation/Hepta\"\n            or not isinstance(value.get(\"hepta_source_sha\"), str)\n            or re.fullmatch(r\"[0-9a-f]{40}\", value[\"hepta_source_sha\"]) is None\n            or type(value.get(\"tool_count\")) is not int or value[\"tool_count\"] != 12\n            or type(value.get(\"catalog_bytes\")) is not int or value[\"catalog_bytes\"] <= 0\n            or value.get(\"production_activated\") is not False):\n        raise ValueError(\"invalid current HIA source-pair identity or scope\")\n    for field in (\"catalog_sha256\", \"selfhost_support_sha256\", \"language_registry_sha256\"):\n        if not isinstance(value.get(field), str) or re.fullmatch(r\"[0-9a-f]{64}\", value[field]) is None:\n            raise ValueError(\"invalid source-pair digest: \" + field)\n    identities = value.get(\"default_worker_installation\")\n    if (not isinstance(identities, dict) or set(identities) != PIN_FIELDS\n            or any(not isinstance(pin, str) or re.fullmatch(r\"[0-9a-f]{64}\", pin) is None\n                   for pin in identities.values())\n            or identities[\"catalog_sha256\"] != value[\"catalog_sha256\"]):\n        raise ValueError(\"default Worker identity is not bound to the selected catalog\")\n    return value\n\n\ndef validate_worker_identity(raw, pair):\n    observed = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)\n    if observed != pair[\"default_worker_installation\"]:\n        raise ValueError(\"actual default Worker/backend/catalog identity differs from the selected source pair\")\n    return observed\n\n\ndef check_pair(hepta_root, *, runtime_root=ROOT, observe_default_worker=False):\n    runtime_root, hepta_root = Path(runtime_root).resolve(), Path(hepta_root).resolve()\n    pair = read_pair(runtime_root / PAIR)\n    result = synchronize(runtime_root, hepta_root=hepta_root,\n                         expected_hepta_sha=pair[\"hepta_source_sha\"])\n    if result[\"catalog_sha256\"] != pair[\"catalog_sha256\"]:\n        raise ValueError(\"selected source-pair catalog differs from the exact cross-repository catalog\")\n    if (hepta_root / \"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json\").stat().st_size != pair[\"catalog_bytes\"]:\n        raise ValueError(\"selected source-pair catalog length differs\")\n    for field, name in ((\"selfhost_support_sha256\", \"HIA_SELFHOST_CORE_SUPPORT.json\"),\n                        (\"language_registry_sha256\", \"HIA_LANGUAGE_REGISTRY.json\")):\n        if hashlib.sha256((hepta_root / \"docs\" / name).read_bytes()).hexdigest() != pair[field]:\n            raise ValueError(\"selected source-pair document differs: \" + name)\n    observed = None\n    if observe_default_worker:\n        if any(key.startswith(\"HEPTA_HIA_\") for key in os.environ):\n            raise ValueError(\"default Worker observation refuses inherited HIA selections\")\n        command = [sys.executable, \"-B\", \"-E\", \"-s\", \"-m\", \"hepta.hia_agent_worker\",\n                   \"--installation-manifest\"]\n        worker = subprocess.run(command, cwd=hepta_root, capture_output=True,\n                                check=False, timeout=45)\n        if worker.returncode != 0:\n            raise ValueError(\"actual default Worker discovery failed: \" + worker.stderr.decode(\"utf-8\", \"replace\"))\n        observed = validate_worker_identity(worker.stdout, pair)\n    return {\"schema\": \"hepta.runtime.source-pair-check.v1\", \"status\": \"SOURCE_PAIR_CHECKED\",\n            **result, \"default_worker_observed\": observe_default_worker,\n            \"default_worker_installation\": observed, \"native_or_mcp_qualified\": False,\n            \"production_activated\": False}\n\n\ndef main(argv=None):\n    parser = argparse.ArgumentParser(description=__doc__)\n    parser.add_argument(\"--hepta-root\", type=Path, required=True)\n    parser.add_argument(\"--observe-default-worker\", action=\"store_true\")\n    args = parser.parse_args(argv)\n    try:\n        result = check_pair(args.hepta_root, observe_default_worker=args.observe_default_worker)\n    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:\n        print(\"HIA source pair refused: \" + str(error), file=sys.stderr)\n        return 1\n    print(json.dumps(result, sort_keys=True))\n    return 0\n\n\nif __name__ == \"__main__\":\n    raise SystemExit(main())\n".encode("utf8")
        self.assertEqual(consumer.digest(legacy), "fc17f29658b08fc1859af3739af2b71f13d574d30c4fcc5711250f2ccfb5eff3")
        with self.case(v2) as case:
            case.replace_payload("scripts/check_hia_source_pair.py", legacy)
            removed = ("deploy/contracts/hia-release-pair.json", *v2.package.MODULE_SOURCE_PAYLOAD)
            for path in removed:
                (case.bundle / path).unlink()
            case.rewrite_manifest(lambda value: [value["files"].pop(path) for path in removed])
            result = self.admit(case)
            self.assertEqual(result["schema"], "hepta.runtime.selected-private-release.v1")
            self.assertFalse(result["build_execution_verified"])
            self.assertFalse(result["native_or_mcp_qualified"])

    def test_current_v2_module_projection_cannot_be_partially_removed(self):
        removals = [(path,) for path in v2.package.MODULE_SOURCE_PAYLOAD]
        removals.append(v2.package.MODULE_SOURCE_PAYLOAD)
        for paths in removals:
            with self.subTest(paths=paths), self.case(v2) as case:
                for path in paths:
                    (case.bundle / path).unlink()
                case.rewrite_manifest(lambda value: [value["files"].pop(path) for path in paths])
                with self.assertRaisesRegex(consumer.ReleaseRefused,
                                            "module source projection input set is incomplete"):
                    self.admit(case)

    def test_current_v2_registry_cannot_be_rehashed_away_from_selected_pair(self):
        with self.case(v2) as case:
            path = "src/mcp/hia_core_language_registry.json"
            case.replace_payload(path, (case.bundle / path).read_bytes() + b" ")
            with self.assertRaisesRegex(consumer.ReleaseRefused,
                                        "module source registry differs"):
                self.admit(case)

    def test_v2_rehashed_foreign_core_declaration_refused_by_both_entries(self):
        with self.case(v2) as case:
            self.update_embedded_pair(case, lambda value: value["core"].update(commit="1" * 40))
            with self.assertRaisesRegex(v2.package.ReleaseRefused,
                                        "differs from selected Core source"):
                case.verify()
            with self.assertRaisesRegex(consumer.ReleaseRefused,
                                        "differs from selected Core source"):
                self.admit(case)

    def test_v2_embedded_declaration_keeps_closed_shape_and_scope(self):
        mutations = {
            "schema": lambda value: value.update(schema="hepta.runtime.release-pair.v2"),
            "profile": lambda value: value.update(profile="other"),
            "repository": lambda value: value["core"].update(repository="other/Hepta"),
            "tree": lambda value: value["core"].update(tree="bad"),
            "extra_core": lambda value: value["core"].update(installed=True),
            "runtime": lambda value: value["runtime"].update(revision="main"),
            "build": lambda value: value["build"].update(features="all"),
            "budget": lambda value: value["qualification"].update(cold_seconds=181),
            "extra": lambda value: value.update(qualified=True),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label), self.case(v2) as case:
                self.update_embedded_pair(case, mutate)
                with self.assertRaises(consumer.ReleaseRefused):
                    self.admit(case)

    def test_schema_relabel_does_not_translate_evidence(self):
        for domain, label in ((v2, consumer.SCHEMA), (v3, consumer.STANDALONE_SCHEMA)):
            with self.subTest(label=label), self.case(domain) as case:
                case.rewrite_manifest(lambda value: value.update(schema=label))
                with self.assertRaises(consumer.ReleaseRefused):
                    self.admit(case)

    def test_malformed_v3_never_attempts_standalone(self):
        with self.case(v3) as case:
            case.rewrite_manifest(lambda value: value.pop("qualification"))
            with patch.object(consumer, "_standalone_action",
                              side_effect=AssertionError("v3 attempted standalone fallback")) as call:
                with self.assertRaises(consumer.ReleaseRefused):
                    self.admit(case)
                call.assert_not_called()

    def test_unknown_domain_calls_neither_consumer(self):
        with self.case(v2) as case:
            case.rewrite_manifest(lambda value: value.update(schema="unknown"))
            with patch.object(consumer, "_standalone_action") as standalone, \
                 patch.object(consumer, "_verify_v3_release") as full:
                with self.assertRaisesRegex(consumer.ReleaseRefused, "unsupported private release"):
                    self.admit(case)
                standalone.assert_not_called()
                full.assert_not_called()

    def test_selected_client_cannot_change_domain(self):
        for domain, label in ((v2, "hepta.runtime.selected-private-release.v2"),
                              (v3, "hepta.runtime.selected-private-release.v1")):
            with self.subTest(label=label), self.case(domain) as case:
                result = copy.deepcopy(self.admit(case))
                result["schema"] = label
                with self.assertRaises(consumer.ReleaseRefused):
                    consumer.load_http_client(case.bundle, result)

    def test_duplicate_schema_is_rejected_before_dispatch(self):
        with self.case(v2) as case:
            original = case.manifest.read_bytes()
            case.manifest.write_bytes(
                b'{"schema":"hepta.core-runtime.private-release.v3",' + original.lstrip()[1:])
            case.expected = consumer.digest(case.manifest.read_bytes())
            with patch.object(consumer, "_standalone_action") as standalone, \
                 patch.object(consumer, "_verify_v3_release") as full:
                with self.assertRaisesRegex(consumer.ReleaseRefused, "duplicate JSON"):
                    self.admit(case)
                standalone.assert_not_called()
                full.assert_not_called()

    def test_same_bytes_new_manifest_identity_is_refused_after_v2_dispatch(self):
        with self.case(v2) as case:
            original = consumer._standalone_action
            def replace_after(action):
                selected = original(action)
                replacement = case.manifest.with_name("manifest-replacement.json")
                replacement.write_bytes(case.manifest.read_bytes())
                replacement.chmod(case.manifest.stat().st_mode & 0o777)
                os.replace(replacement, case.manifest)
                return selected
            with patch.object(consumer, "_standalone_action", side_effect=replace_after):
                with self.assertRaisesRegex(consumer.ReleaseRefused,
                                            "selected manifest changed during domain admission"):
                    self.admit(case)


    def test_selected_recovery_uses_captured_source_in_both_domains(self):
        for domain in (v2, v3):
            with self.subTest(domain=domain.__name__), self.case(domain) as case:
                selection = self.admit(case)
                poison = types.ModuleType("operator_recovery")
                poison.SCHEMA = "unreviewed ambient module"
                with patch.dict(sys.modules, {"operator_recovery": poison,
                                             "_selected_operator_recovery": poison}):
                    actual = consumer.load_operator_recovery(case.bundle, selection)
                self.assertIsNot(actual, poison)
                self.assertEqual(actual.SCHEMA, "hepta.operator.independent-recovery.v1")
                self.assertTrue(callable(actual.capture_recovery))
                self.assertTrue(callable(actual.recheck_recovery))
                self.assertEqual(selection, self.admit(case))

    def test_source_recovery_loader_ignores_valid_bytecode_without_admitting_it(self):
        import importlib._bootstrap_external as bytecode
        for domain in (v2, v3):
            with self.subTest(domain=domain.__name__), self.case(domain) as case:
                path = case.bundle / "deploy/operator_recovery.py"
                cache = path.parent / "__pycache__"
                cache.mkdir()
                code = compile("raise RuntimeError('UNREVIEWED_RECOVERY_CACHE_EXECUTED')",
                               str(path), "exec")
                payload = bytecode._code_to_timestamp_pyc(
                    code, int(path.stat().st_mtime), path.stat().st_size)
                (cache / ("operator_recovery." + sys.implementation.cache_tag + ".pyc")).write_bytes(payload)
                actual = consumer.load_operator_recovery(case.bundle)
                self.assertEqual(actual.SCHEMA, "hepta.operator.independent-recovery.v1")
                # An explicit package still rejects this undeclared object.
                with self.assertRaises(ValueError):
                    self.admit(case)

    def test_selected_recovery_rejects_same_bytes_new_source_object(self):
        original = consumer.captured_module
        for domain in (v2, v3):
            with self.subTest(domain=domain.__name__), self.case(domain) as case:
                selection = self.admit(case)
                def replace_source(root, name, relative, raw, dependencies=None):
                    actual = original(root, name, relative, raw, dependencies)
                    if relative == "deploy/operator_recovery.py":
                        path = case.bundle / relative
                        replacement = path.with_name(path.name + ".replacement")
                        replacement.write_bytes(path.read_bytes())
                        replacement.chmod(path.stat().st_mode & 0o777)
                        replacement.replace(path)
                    return actual
                with patch.object(consumer, "captured_module", side_effect=replace_source):
                    with self.assertRaisesRegex(ValueError, "recovery source changed during load"):
                        consumer.load_operator_recovery(case.bundle, selection)

    def test_selected_recovery_rejects_same_bytes_new_manifest_object(self):
        original = consumer.captured_module
        for domain in (v2, v3):
            with self.subTest(domain=domain.__name__), self.case(domain) as case:
                selection = self.admit(case)
                def replace_manifest(root, name, relative, raw, dependencies=None):
                    actual = original(root, name, relative, raw, dependencies)
                    if relative == "deploy/operator_recovery.py":
                        replacement = case.manifest.with_name("manifest.replacement")
                        replacement.write_bytes(case.manifest.read_bytes())
                        replacement.chmod(case.manifest.stat().st_mode & 0o777)
                        replacement.replace(case.manifest)
                    return actual
                with patch.object(consumer, "captured_module", side_effect=replace_manifest):
                    with self.assertRaisesRegex(ValueError, "recovery manifest changed during load"):
                        consumer.load_operator_recovery(case.bundle, selection)

    def test_selected_recovery_domain_relabel_fails_before_capture(self):
        for domain, foreign in ((v2, "hepta.runtime.selected-private-release.v2"),
                                (v3, "hepta.runtime.selected-private-release.v1")):
            with self.subTest(domain=domain.__name__), self.case(domain) as case:
                selection = self.admit(case)
                selection["schema"] = foreign
                with patch.object(consumer, "captured_module", wraps=consumer.captured_module) as captured:
                    with self.assertRaises(ValueError):
                        consumer.load_operator_recovery(case.bundle, selection)
                self.assertFalse(any(call.args[2] == "deploy/operator_recovery.py"
                                     for call in captured.call_args_list))

    def test_retained_v2_upgrade_without_recovery_keeps_its_separate_scope(self):
        original = (ROOT / "tests/fixtures/operator_upgrade_without_recovery.py").read_bytes()
        self.assertEqual(consumer.digest(original),
                         "af057d7a4947d17e079b9c0ac0f52557d4b5eaed2b0ba47b6632f75fc750f16e")
        with self.case(v2) as case:
            case.replace_payload("deploy/upgrade-operator-user.py", original)
            relative = "deploy/operator_recovery.py"
            (case.bundle / relative).unlink()
            case.rewrite_manifest(lambda value: value["files"].pop(relative))
            selection = self.admit(case)
            self.assertEqual(selection["schema"], "hepta.runtime.selected-private-release.v1")
            self.assertFalse(selection["build_execution_verified"])
            self.assertFalse(selection["native_or_mcp_qualified"])
            with self.assertRaisesRegex(ValueError, "lacks the recovery source"):
                consumer.load_operator_recovery(case.bundle, selection)
            completed = subprocess.run(
                [sys.executable, "-I", "-B", str(case.bundle / "deploy/release_package.py"),
                 "--manifest", str(case.manifest), "--expected-manifest-sha256", case.expected,
                 "--check-client-import"], cwd=case.work, env={"PATH": "/no-external-commands"},
                capture_output=True, timeout=30)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            observed = json.loads(completed.stdout)
            self.assertTrue(observed["client_import_checked"])
            self.assertFalse(observed["recovery_import_checked"])
            self.assertFalse(observed["production_activated"])


if __name__ == "__main__":
    unittest.main()
