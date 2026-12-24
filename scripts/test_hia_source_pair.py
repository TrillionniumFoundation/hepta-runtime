#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-pair refusal controls; synthetic observations grant no qualification."""
from copy import deepcopy
import hashlib
import importlib.util
from importlib._bootstrap_external import _code_to_timestamp_pyc
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_hia_source_pair as source_pair
from check_hia_source_pair import ROOT, PAIR, read_pair, validate_worker_identity
from sync_hia_catalog import DEPLOY_CONTRACT, RUNTIME_CATALOG, SOURCE_CATALOG
from sync_hia_module_sources import PROVIDER, RELEASE_PAIR, RUNTIME_REGISTRY, SOURCE_REGISTRY


class SourcePairControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-source-pair-")
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "pair.json"
        self.pair = json.loads((ROOT / PAIR).read_bytes())

    def write(self, value):
        self.path.write_text(json.dumps(value))
        return self.path

    def test_current_manifest_keeps_exact_source_and_default_owner_scope(self):
        selected = read_pair(ROOT / PAIR)
        self.assertEqual(selected, self.pair)
        self.assertEqual(validate_worker_identity(json.dumps(selected["default_worker_installation"]),
                                                 selected), selected["default_worker_installation"])

    def test_missing_or_cross_catalog_worker_identity_is_refused(self):
        for field in ("worker_sha256", "backend_sha256", "catalog_sha256"):
            value = deepcopy(self.pair["default_worker_installation"])
            value.pop(field)
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
            value[field] = "0" * 64
            with self.subTest(changed=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
        optional = {**self.pair["default_worker_installation"], "native_helpers_sha256": "f" * 64}
        with self.assertRaises(ValueError):
            validate_worker_identity(json.dumps(optional), self.pair)

    def test_ambiguous_or_relaxed_source_and_scope_are_refused(self):
        mutations = (("hepta_source_sha", "main"), ("hepta_source_sha", "A" * 40),
                     ("hepta_repository", "another/repository"), ("tool_count", True),
                     ("catalog_bytes", True), ("catalog_bytes", 0),
                     ("production_activated", True), ("production_activated", 0),
                     ("selfhost_support_sha256", None), ("language_registry_sha256", "f" * 63))
        for field, wrong in mutations:
            value = deepcopy(self.pair)
            value[field] = wrong
            with self.subTest(field=field, wrong=wrong), self.assertRaises(ValueError):
                read_pair(self.write(value))
        value = deepcopy(self.pair)
        value["default_worker_installation"]["catalog_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            read_pair(self.write(value))

    def test_duplicate_members_and_non_json_constants_are_refused(self):
        self.path.write_text('{"schema":"one","schema":"two"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_pair(self.path)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_worker_identity('{"worker_sha256":"a","worker_sha256":"b"}', self.pair)
        with self.assertRaisesRegex(ValueError, "non-JSON"):
            validate_worker_identity('{"worker_sha256":NaN}', self.pair)

    def source_pair_fixture(self, worker_before_print=""):
        """Create a complete synthetic Git source pair; pins are inert fixture values."""
        root = Path(self.temporary.name).resolve()
        runtime, core = root / "runtime", root / "Hepta"
        pair = deepcopy(self.pair)

        def write(dest, raw):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)

        catalog = (ROOT / RUNTIME_CATALOG).read_bytes()
        registry = (ROOT / RUNTIME_REGISTRY).read_bytes()
        support = b"{}\n"
        pair["selfhost_support_sha256"] = hashlib.sha256(support).hexdigest()
        write(core / SOURCE_CATALOG, catalog)
        write(core / SOURCE_REGISTRY, registry)
        write(core / "docs/HIA_SELFHOST_CORE_SUPPORT.json", support)
        write(core / ".gitignore", b"__pycache__/\n")
        write(core / "hepta/__init__.py", b"")
        worker = core / "hepta/hia_agent_worker.py"
        receipt = "print(" + repr(json.dumps(pair["default_worker_installation"])) + ")\n"
        write(worker, (worker_before_print + receipt).encode())

        def git(*args):
            return subprocess.run(["git", "-C", str(core), *args], capture_output=True,
                                  check=True, text=True, timeout=15).stdout.strip()

        git("init", "--quiet")
        git("add", "--all")
        git("-c", "user.name=Source-pair fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Synthetic pair")
        pair["hepta_source_sha"] = git("rev-parse", "HEAD")
        release = json.loads((ROOT / RELEASE_PAIR).read_bytes())
        release["core"]["commit"] = pair["hepta_source_sha"]
        release["core"]["tree"] = git("rev-parse", "HEAD^{tree}")
        for name in (RUNTIME_CATALOG, DEPLOY_CONTRACT, RUNTIME_REGISTRY, PROVIDER):
            write(runtime / name, (ROOT / name).read_bytes())
        write(runtime / PAIR, json.dumps(pair).encode())
        write(runtime / RELEASE_PAIR, json.dumps(release).encode())
        return runtime, core, worker, receipt

    def test_default_worker_observation_refuses_ignored_stale_bytecode_execution(self):
        runtime, core, worker, receipt = self.source_pair_fixture()
        marker = Path(self.temporary.name) / "stale-cache-ran"
        # Match the real source timestamp and size, without changing any tracked
        # bytes. -B is a no-write switch, not a no-read switch for this cache.
        code = compile("from pathlib import Path\nPath(" + repr(str(marker)) +
                       ").write_text('stale')\n" + receipt, str(worker), "exec")
        cache = Path(importlib.util.cache_from_source(str(worker)))
        cache.parent.mkdir()
        cache.write_bytes(_code_to_timestamp_pyc(code, int(worker.stat().st_mtime), worker.stat().st_size))
        result = source_pair.check_pair(core, runtime_root=runtime, observe_default_worker=True)
        self.assertTrue(result["default_worker_observed"])
        self.assertFalse(result["native_or_mcp_qualified"])
        self.assertFalse(marker.exists(), "default Worker observation executed an ignored bytecode cache")

    def test_default_worker_source_change_during_observation_refuses_success(self):
        runtime, core, worker, _ = self.source_pair_fixture(
            "from pathlib import Path\nPath('docs/HIA_SELFHOST_CORE_SUPPORT.json').write_bytes(b'{}\\n ')\n")
        with self.assertRaisesRegex(ValueError, "source bytes differ from the pinned blob"):
            source_pair.check_pair(core, runtime_root=runtime, observe_default_worker=True)

    def test_pair_refuses_post_inspection_same_byte_support_symlink(self):
        runtime, core, _, _ = self.source_pair_fixture()
        support = core / "docs/HIA_SELFHOST_CORE_SUPPORT.json"
        outside = Path(self.temporary.name) / "outside-support.json"
        outside.write_bytes(support.read_bytes())
        original = source_pair.synchronize

        def interleave(*args, **kwargs):
            result = original(*args, **kwargs)
            support.unlink()
            support.symlink_to(outside)
            return result

        with patch.object(source_pair, "synchronize", side_effect=interleave):
            with self.assertRaisesRegex(ValueError, "no-follow descriptor admission failed"):
                source_pair.check_pair(core, runtime_root=runtime)

    def assert_worker_source_bindings(self, runtime_root):
        pair = read_pair(runtime_root / PAIR)
        core = pair["hepta_source_sha"]
        release = json.loads((runtime_root / "deploy/contracts/hia-release-pair.json").read_bytes())
        self.assertEqual(release["core"]["repository"], pair["hepta_repository"])
        self.assertEqual(release["core"]["commit"], core)
        profile_path = runtime_root / "hia/authoring/worker_terminal_failure_v1/source_profiles.py"
        profiles = types.ModuleType("_worker_source_pair_controls")
        profiles.__file__ = str(profile_path)
        exec(compile(profile_path.read_bytes(), str(profile_path), "exec"), profiles.__dict__)
        for name in (profiles.CURRENT, profiles.SYSTEM_MANAGER,
                     profiles.SYSTEM_MANAGER_SUDO_N, profiles.SYSTEM_MANAGER_INSTALLED):
            self.assertEqual(profiles.selected(name)["core"], core, name)
        for name, count in (("hia-worker-terminal-native.yml", 2),
                            ("hia-worker-installed-manager.yml", 1)):
            workflow = (runtime_root / ".github/workflows" / name).read_text()
            refs = re.findall(
                r"(?m)^[ \t]+repository: TrillionniumFoundation/Hepta\n"
                r"[ \t]+ref: ([0-9a-f]{40})[ \t]*$", workflow)
            self.assertEqual(refs, [core] * count, name)
            if name == "hia-worker-installed-manager.yml":
                expected = re.findall(r"(?m)^[ \t]+EXPECTED_CORE: ([0-9a-f]{40})[ \t]*$", workflow)
                self.assertEqual(expected, [core], name + " installation input")

    def test_worker_profiles_and_both_original_workflows_share_the_selected_pair(self):
        self.assert_worker_source_bindings(ROOT)

    def test_worker_binding_drift_cannot_relabel_a_different_source_as_current(self):
        names = (
            PAIR.as_posix(),
            "deploy/contracts/hia-release-pair.json",
            "hia/authoring/worker_terminal_failure_v1/source_profiles.py",
            ".github/workflows/hia-worker-terminal-native.yml",
            ".github/workflows/hia-worker-installed-manager.yml",
        )
        originals = {name: (ROOT / name).read_bytes() for name in names}
        core = self.pair["hepta_source_sha"]
        for mutation in ("pair", "release", "current-profile", "installed-profile",
                         "ordinary-workflow", "installed-workflow", "installed-environment",
                         "self-repinned-dependents"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                    prefix="hia-worker-pair-drift-") as directory:
                root = Path(directory)
                changed = dict(originals)
                if mutation == "pair":
                    value = json.loads(changed[names[0]])
                    value["hepta_source_sha"] = "0" * 40
                    changed[names[0]] = json.dumps(value).encode()
                if mutation in ("release", "self-repinned-dependents"):
                    value = json.loads(changed[names[1]])
                    value["core"]["commit"] = "0" * 40
                    changed[names[1]] = json.dumps(value).encode()
                if mutation in ("current-profile", "self-repinned-dependents"):
                    self.assertEqual(changed[names[2]].count(core.encode()), 1)
                    changed[names[2]] = changed[names[2]].replace(core.encode(), b"0" * 40)
                if mutation == "installed-profile":
                    changed[names[2]] += (
                        '\nSOURCE_PROFILES[SYSTEM_MANAGER_INSTALLED]["core"] = "' +
                        "0" * 40 + '"\n').encode()
                for name, selected in ((names[3], "ordinary-workflow"),
                                       (names[4], "installed-workflow")):
                    if mutation in (selected, "self-repinned-dependents"):
                        changed[name] = changed[name].replace(
                            ("ref: " + core).encode(), ("ref: " + "0" * 40).encode(), 1)
                if mutation == "installed-environment":
                    changed[names[4]] = changed[names[4]].replace(
                        ("EXPECTED_CORE: " + core).encode(), ("EXPECTED_CORE: " + "0" * 40).encode(), 1)
                for name, raw in changed.items():
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(raw)
                with self.assertRaises(AssertionError):
                    self.assert_worker_source_bindings(root)


if __name__ == "__main__":
    unittest.main()
