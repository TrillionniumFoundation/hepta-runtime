# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Offline source-pair controls; no worker or Rust execution is claimed."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from sync_hia_catalog import (DEPLOY_CONTRACT, ROOT, RUNTIME_CATALOG, SOURCE_CATALOG,
                              deployment_bytes, synchronize)


class CatalogSynchronizationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-catalog-sync-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.runtime = self.root / "runtime"
        self.hepta = self.root / "Hepta"
        self.raw = (ROOT / RUNTIME_CATALOG).read_bytes()
        self.source = self.hepta / SOURCE_CATALOG
        self.catalog = self.runtime / RUNTIME_CATALOG
        self.contract = self.runtime / DEPLOY_CONTRACT
        for path, raw in ((self.source, self.raw), (self.catalog, self.raw),
                          (self.contract, deployment_bytes(self.raw))):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        self.protected = {
            self.runtime / "src/mcp/hia_tool_catalog_c703_native_v1.json": b"frozen-c703\n",
            self.runtime / "src/mcp/hia_tool_catalog_retained_6b680_v1.json": b"retained-owner\n",
            self.runtime / "deploy/contracts/hepta-hia-c703-native-v1.json": b"frozen-deploy\n",
        }
        for path, raw in self.protected.items():
            path.write_bytes(raw)

    def snapshot(self):
        return {path: (path.read_bytes(), path.stat().st_mtime_ns)
                for path in (self.catalog, self.contract, *self.protected) if path.exists()}

    def write_source(self, catalog):
        self.source.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")

    def pin_source(self):
        def git(*args):
            return subprocess.run(["git", "-C", str(self.hepta), *args],
                                  capture_output=True, text=True, check=True).stdout.strip()
        git("init", "--quiet")
        git("add", "--all")
        git("-c", "user.name=Catalog fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Synthetic source fixture")
        return git("rev-parse", "HEAD")

    def test_exact_pair_and_local_check_leave_every_byte_and_mtime_unchanged(self):
        before = self.snapshot()
        result = synchronize(self.runtime, hepta_root=self.hepta)
        self.assertTrue(result["cross_repository_checked"])
        self.assertFalse(result["source_revision_checked"])
        self.assertIsNone(result["hepta_source_sha"])
        self.assertEqual(result["catalog_sha256"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(result["tool_count"], 12)
        self.assertFalse(synchronize(self.runtime)["cross_repository_checked"])
        self.assertEqual(self.snapshot(), before)

    def test_new_upstream_input_cannot_pass_a_locally_consistent_old_contract(self):
        changed = json.loads(self.raw)
        candidate = next(tool for tool in changed["tools"] if tool["name"] == "hia_candidate")
        candidate["inputSchema"]["properties"]["change"]["oneOf"][0]["properties"][
            "format"]["enum"].append("unreviewed-source-format")
        self.write_source(changed)
        before = self.snapshot()
        synchronize(self.runtime)
        with self.assertRaisesRegex(ValueError, "HIA catalog drift"):
            synchronize(self.runtime, hepta_root=self.hepta)
        self.assertEqual(self.snapshot(), before)

    def test_whitespace_only_source_drift_is_not_hidden_by_json_equality(self):
        self.source.write_bytes(self.raw + b"\n")
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "src/mcp/hia_tool_catalog.json"):
            synchronize(self.runtime, hepta_root=self.hepta)
        self.assertEqual(self.snapshot(), before)

    def test_changed_generated_deployment_contract_fails_even_when_source_matches(self):
        self.contract.write_bytes(self.contract.read_bytes() + b"\n")
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "deploy/contracts/hepta-hia-agent-native-v1.json"):
            synchronize(self.runtime, hepta_root=self.hepta)
        self.assertEqual(self.snapshot(), before)

    def test_missing_generated_contract_is_failure_without_implicit_regeneration(self):
        self.contract.unlink()
        with self.assertRaisesRegex(ValueError, "HIA catalog drift"):
            synchronize(self.runtime, hepta_root=self.hepta)
        self.assertFalse(self.contract.exists())

    def test_write_updates_only_default_catalog_and_contract_then_is_idempotent(self):
        old = (ROOT / "src/mcp/hia_tool_catalog_retained_6b680_v1.json").read_bytes()
        self.assertNotEqual(old, self.raw)
        self.catalog.write_bytes(old)
        self.contract.write_bytes(deployment_bytes(old))
        protected_before = {path: (path.read_bytes(), path.stat().st_mtime_ns)
                            for path in self.protected}
        result = synchronize(self.runtime, hepta_root=self.hepta, write=True)
        self.assertEqual(result["changed"], [str(RUNTIME_CATALOG), str(DEPLOY_CONTRACT)])
        self.assertEqual(self.catalog.read_bytes(), self.source.read_bytes())
        self.assertEqual(self.contract.read_bytes(), deployment_bytes(self.raw))
        self.assertEqual({path: (path.read_bytes(), path.stat().st_mtime_ns)
                          for path in self.protected}, protected_before)
        before = self.snapshot()
        self.assertEqual(synchronize(self.runtime, hepta_root=self.hepta, write=True)["changed"], [])
        synchronize(self.runtime, hepta_root=self.hepta)
        self.assertEqual(self.snapshot(), before)

    def test_partial_duplicate_and_unknown_tool_families_fail_before_writing(self):
        for mutation in ("partial", "duplicate", "unknown"):
            with self.subTest(mutation=mutation):
                catalog = json.loads(self.raw)
                if mutation == "partial":
                    catalog["tools"].pop()
                elif mutation == "duplicate":
                    catalog["tools"][-1] = catalog["tools"][0]
                else:
                    catalog["tools"][-1]["name"] = "hia_unreviewed"
                self.write_source(catalog)
                before = self.snapshot()
                with self.assertRaisesRegex(ValueError, "allowlist differ"):
                    synchronize(self.runtime, hepta_root=self.hepta, write=True)
                self.assertEqual(self.snapshot(), before)

    def test_duplicate_members_and_non_json_numbers_fail_before_writing(self):
        for raw, message in ((b'{"tools":[],"tools":[]}', "duplicate JSON member"),
                             (b'{"tools":[],"number":NaN}', "non-JSON numeric constant")):
            with self.subTest(raw=raw):
                self.source.write_bytes(raw)
                before = self.snapshot()
                with self.assertRaisesRegex(ValueError, message):
                    synchronize(self.runtime, hepta_root=self.hepta, write=True)
                self.assertEqual(self.snapshot(), before)

    def test_source_pin_is_exact_and_clean_and_wrong_revision_fails(self):
        pin = self.pin_source()
        result = synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)
        self.assertTrue(result["source_revision_checked"])
        self.assertTrue(result["source_bytes_checked"])
        self.assertEqual(result["hepta_source_sha"], pin)
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "source revision differs"):
            synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha="0" * 40)
        self.assertEqual(self.snapshot(), before)

    def test_pinned_tracked_and_untracked_source_changes_are_refused(self):
        pin = self.pin_source()
        self.source.write_bytes(self.raw + b"\n")
        with self.assertRaisesRegex(ValueError, "checkout is dirty"):
            synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)
        self.source.write_bytes(self.raw)
        (self.hepta / "unreviewed_worker.py").write_text("pass\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "checkout is dirty"):
            synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)

    def test_clean_index_cannot_hide_catalog_bytes_different_from_pinned_blob(self):
        pin = self.pin_source()
        subprocess.run(["git", "-C", str(self.hepta), "update-index", "--assume-unchanged",
                        str(SOURCE_CATALOG)], capture_output=True, check=True)
        self.source.write_bytes(self.raw + b"\n")
        with self.assertRaisesRegex(ValueError, "catalog bytes differ from the pinned source blob"):
            synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)

    def worker_source(self):
        source = self.hepta / "hepta/hia_agent_worker.py"
        source.parent.mkdir(exist_ok=True)
        source.write_bytes(b"VALUE = 1\n")
        return source

    def source_git(self, *arguments):
        return subprocess.run(["git", "-C", str(self.hepta), *arguments],
                              capture_output=True, text=True, check=True).stdout.strip()

    def test_index_flags_cannot_hide_changed_non_catalog_source(self):
        source = self.worker_source()
        pin = self.pin_source()
        original = source.read_bytes()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                source.write_bytes(original)
                self.source_git("update-index", "--" + flag, "hepta/hia_agent_worker.py")
                source.write_bytes(b"VALUE = 2\n")
                self.assertEqual(self.source_git("status", "--porcelain=v1"), "")
                before = self.snapshot()
                with self.assertRaisesRegex(ValueError, "source bytes differ from the pinned blob"):
                    synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)
                self.assertEqual(self.snapshot(), before)
                self.source_git("update-index", "--no-" + flag, "hepta/hia_agent_worker.py")

    def test_unmodified_index_flags_do_not_change_actual_source_identity(self):
        self.worker_source()
        pin = self.pin_source()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.source_git("update-index", "--" + flag, "hepta/hia_agent_worker.py")
                result = synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)
                self.assertTrue(result["source_bytes_checked"])
                self.source_git("update-index", "--no-" + flag, "hepta/hia_agent_worker.py")

    def test_hidden_executable_mode_change_is_refused(self):
        source = self.worker_source()
        pin = self.pin_source()
        self.source_git("config", "core.fileMode", "false")
        source.chmod(0o755)
        self.assertEqual(self.source_git("status", "--porcelain=v1"), "")
        with self.assertRaisesRegex(ValueError, "source mode differs from the pinned tree"):
            synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)

    def test_hidden_symlink_cannot_stand_in_for_the_tracked_worker(self):
        source = self.worker_source()
        pin = self.pin_source()
        self.source_git("update-index", "--assume-unchanged", "hepta/hia_agent_worker.py")
        retained = self.root / "outside-worker.py"
        retained.write_bytes(source.read_bytes())
        source.unlink()
        os.symlink(retained, source)
        self.assertEqual(self.source_git("status", "--porcelain=v1"), "")
        with self.assertRaisesRegex(ValueError, "source must be a regular file"):
            synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)

    def test_unpinned_write_requires_source_and_revision_requires_explicit_source(self):
        for kwargs in ({"write": True}, {"expected_hepta_sha": "0" * 40}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, "--hepta-root is required"):
                synchronize(self.runtime, **kwargs)
        for pin in ("main", "HEAD", "A" * 40, "0" * 39, "0" * 41):
            with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, "40 lowercase"):
                synchronize(self.runtime, hepta_root=self.hepta, expected_hepta_sha=pin)


if __name__ == "__main__":
    unittest.main()
