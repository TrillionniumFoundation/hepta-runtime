#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Preserve original workloads and fail closed at the real installed-lane boundary."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
F6_HEAD = "f6acf5aa334bfe6d1559974fd4249819c4142932"
R8D_HEAD = "8d022609af0639757fbc181db44ae14fdff642cf"
F914_HEAD = "914bba13ff5a34ce9e0f8c9a34321254bfa4fb1d"
# Independent originals: F6 workflow blob 1a046500e10b94120c94a1f1806741ebaea3a49f,
# Runtime 8d original common-native and native-helper-contract workflows.
BASELINES = {
  "cold": [
    [
      "Select the isolated development output",
      "eceed21260c5ef1869e2902ec6a23125f9f50c72800cc154b0b33716e8b35ae8"
    ],
    [
      "inputs",
      "a5a40cd0c16b0edcbc58168b39163441c1ffb76374a72d1212d776e6fa9b8890"
    ],
    [
      "source_controls",
      "4b916b1bcfbfc08c4c2c582be84f281edba7d49a0343cac07b0bf469a1114da8"
    ],
    [
      "vm_component_build",
      "c33bad7358f09f5fc8eadf2df5cf7243ad50c73de561af498e45c0938929fd58"
    ],
    [
      "vm_component_boundaries",
      "30ec7dcef9e8a8913be090259b3447e5303a47bc97083a381e74f8e9accd43af"
    ],
    [
      "source_capture",
      "1ec7f89a6572b2404b37e8b79e2cb9b05ef96812bfebcb3eb47549f82e421c45"
    ],
    [
      "tracing",
      "a020350812e313205f097b23466e589188dc29e50dba259723c29976d828f845"
    ],
    [
      "preseed",
      "9f4a2fcc7a9ebf4f4f626e691cb851f878c4ff6d53a158d80d8f722f9ad4181c"
    ],
    [
      "preparation",
      "e782a8db81194b8fd7f3f37430e4c1f2cbc65ae294ecff1aef0398344536efef"
    ],
    [
      "preparation_products",
      "e21fa410437cde3d9771a45bf50d82c74d336131cb81f77dbc5bf54ba9645db4"
    ],
    [
      "construction",
      "629b14133d9c4fbe4fae0f9e38fd1d952fe142c140ed9d6285ab50ecf9d450b7"
    ],
    [
      "frontend_images",
      "95c6f125aabbcfea3cf39099ccefed97b520394d3510ca7c0b04da536d865e08"
    ],
    [
      "source_export",
      "2ce5045ff88b177dba96e8ae3ff6a30d2af1a0cafde9f7a8d06a71363abac63b"
    ],
    [
      "cold",
      "b3289681228e307d6e25174e1cb3674487e25cff9b9e549ab4d8b72969440695"
    ],
    [
      "current_readback",
      "31095ff7eb19c85f036210b297033a66c74b82699f3aa1f2cd1518633c9ad2e8"
    ],
    [
      "Preserve actual step outcomes and retained failures",
      "7f00d9f365dd192d584364dc0bef45c8ce2e3acb93bf8283d8711843aff8a5a0"
    ]
  ],
  "historical": [
    [
      "Preserve candidate source identities",
      "351e03ed00f184676e12bbc8a07b1f2dada35d2c81b96788da30af0be0974a7d"
    ],
    [
      "dependencies",
      "7b7a42c10525937a954b361b93752f0db02f160eedd01ec0dac5fe34bca2b464"
    ],
    [
      "source_controls",
      "771a964c3bccb4819bc6d8c471bf98c204e51475db57cc4bd9711dc3c46481e8"
    ],
    [
      "Install pinned Runtime toolchain",
      "07962b5f1e0f41ba502f9cb0616345990e5411dfd8a9f536a79a11ec18e1a410"
    ],
    [
      "build",
      "4fcb28074fd552770fe0e36f034165d85aefd4aa861390e02285a286f337cab7"
    ],
    [
      "cold",
      "5d6dab25ce41edbb68e49a2df4c8371bbf1265a4640104e42223220688d57ca9"
    ],
    [
      "language",
      "1940ee4c55d6b30a722e65422fe332ed745f1c876935e636e624c968c4ba509a"
    ],
    [
      "integration",
      "eae2c7cb1ea24dfb91b2ec0e746352184c721a310fbc1e8f33a71d62301fbdbe"
    ],
    [
      "Preserve original stage outcomes",
      "e23369d399e81ff9fe60e87ce8dd8385c0eec034a0de2acd833df5aa12d271f2"
    ]
  ],
  "provider": [
    [
      "Retain original source identity",
      "0e6151617554867d1539e5219bf9d9274b4cf8c62411d9863bae5884ca85d77f"
    ],
    [
      "Install pinned Rust toolchain",
      "fc90030b107819315488456aab1df268f76dba8003db8b97adca483341fc5c01"
    ],
    [
      "Check original source formatting",
      "ede1e058e40d7c41ce2cfc933e1580f26c467900a3df92ba3fc2aa0ac5e2dd85"
    ],
    [
      "HIA provider and schema controls with all features",
      "91f22f095c54e5b3b928154725677c3326a60c526881ffd7cc878a9dffe678e0"
    ],
    [
      "HIA provider and schema controls without remote filesystem",
      "07233fa29b5b95e5ed9d046bcb9d153dfc511135be76f4281ee8370078dfd312"
    ],
    [
      "Confirm tested source remains unchanged",
      "8aedf1fd3f2d14380e81ae9e9c42e5ceb6dd41595e765c5c051415f91f74ce30"
    ]
  ]
}

def read(name):
    return yaml.safe_load((WORKFLOWS / name).read_text())

def bodies(job):
    return [(step.get("id") or step.get("name"), sha256(step["run"].encode()).hexdigest())
            for step in job["steps"] if "run" in step]

class InstalledWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = read("hia-installed-native-worker.yml")
        self.cold = self.workflow["jobs"]["native-cold"]
        self.installed = self.workflow["jobs"]["installed-worker"]

    def test_all_sixteen_original_cold_run_bodies_and_original_twenty_minutes_are_preserved(self):
        actual = bodies(self.cold)
        cursor = 0
        self.assertEqual(len(BASELINES["cold"]), 16)
        for expected in BASELINES["cold"]:
            cursor = actual.index(tuple(expected), cursor) + 1
        self.assertEqual(self.cold["timeout-minutes"], 20)
        self.assertEqual(self.cold["env"]["HIA_EXPECTED_HEAD"], F6_HEAD)
        for step in self.cold["steps"]:
            if step.get("id") in {"cold", "construction"}:
                self.assertNotIn("continue-on-error", step)
        original_ids = {name for name, _ in BASELINES["cold"]}
        original = [step for step in self.cold["steps"] if (step.get("id") or step.get("name")) in original_ids]
        self.assertTrue(all(step.get("shell") == "bash" for step in original))

    def test_historical_pair_keeps_all_original_bodies_but_cannot_claim_current_runtime(self):
        baseline = read("hia-common-native-integration.yml")
        job = baseline["jobs"]["common-native"]
        self.assertEqual(baseline["env"]["RUNTIME_BASELINE_SHA"], R8D_HEAD)
        self.assertEqual(baseline["env"]["HEPTA_SOURCE_SHA"], F914_HEAD)
        self.assertIn("historical", baseline["name"].lower())
        actual = bodies(job)
        cursor = 0
        for expected in BASELINES["historical"]:
            cursor = actual.index(tuple(expected), cursor) + 1
        checkout = next(step for step in job["steps"] if step.get("name") == "Checkout frozen R8d historical baseline")
        self.assertEqual(checkout["with"]["ref"], "${{ env.RUNTIME_BASELINE_SHA }}")
        scope = next(step for step in job["steps"] if step.get("name", "").startswith("Mark the original results"))
        self.assertIn("'current_runtime_qualified': False", scope["run"])
        self.assertIn("'current_catalog_compatibility_qualified': False", scope["run"])
        self.assertIn("does not qualify the triggering Runtime", scope["run"])

    def test_current_provider_both_feature_workloads_and_dynamic_checkout_are_unchanged(self):
        job = read("hia-native-helper-contract.yml")["jobs"]["hia-helper-contract"]
        self.assertEqual(bodies(job), [tuple(row) for row in BASELINES["provider"]])
        self.assertEqual(job["timeout-minutes"], 45)
        self.assertEqual(job["steps"][0]["with"]["ref"], "${{ github.event.pull_request.head.sha || github.sha }}")

    def test_current_installed_path_has_no_success_skips_or_continue_on_error(self):
        self.assertEqual(self.installed["needs"], "native-cold")
        self.assertEqual(self.installed["if"], "${{ always() }}")
        self.assertEqual(self.installed["env"]["HEPTA_SOURCE_SHA"], F6_HEAD)
        self.assertEqual(self.installed["env"]["TRANSFER_SHA256"], "${{ needs.native-cold.outputs.transfer_sha256 }}")
        def walk(value):
            if isinstance(value, dict):
                self.assertNotIn("continue-on-error", value)
                for nested in value.values():
                    walk(nested)
            elif isinstance(value, list):
                for nested in value:
                    walk(nested)
        walk(self.workflow)
        selected = {step.get("id"): step for step in self.installed["steps"] if step.get("id")}
        for name in ("prerequisite", "source", "dependencies", "source_controls", "admission", "store", "build", "integration"):
            self.assertIn(name, selected)
            self.assertNotIn("if", selected[name])
        self.assertIn("tests/hia_installed_worker_mcp_integration.py", selected["integration"]["run"])
        self.assertNotIn("tests/hia_native_helper_mcp_integration.py", selected["integration"]["run"])
        self.assertIn("--cold-report", selected["integration"]["run"])
        self.assertIn("--store-package", selected["integration"]["run"])
        self.assertIn("--allow-disposable-sshd", selected["integration"]["run"])

    def test_missing_failed_or_skipped_original_cold_fails_before_installation(self):
        step = next(step for step in self.installed["steps"] if step.get("id") == "prerequisite")
        for outcome, digest in (("failure", "a" * 64), ("skipped", ""), ("cancelled", "a" * 64), ("success", "")):
            with self.subTest(outcome=outcome, digest=digest), tempfile.TemporaryDirectory() as directory:
                environment = dict(os.environ, RUNNER_TEMP=directory, COLD_JOB_RESULT=outcome, TRANSFER_SHA256=digest)
                actual = subprocess.run(["/usr/bin/bash", "-e", "-c", step["run"]], env=environment,
                                        capture_output=True, timeout=3)
                self.assertNotEqual(actual.returncode, 0)
                receipt = json.loads((Path(directory) / "hia-installed-stage/cold-prerequisite.json").read_bytes())
                self.assertIs(receipt["passed"], False)

    def test_original_cold_success_with_digest_only_admits_the_next_stage(self):
        step = next(step for step in self.installed["steps"] if step.get("id") == "prerequisite")
        with tempfile.TemporaryDirectory() as directory:
            environment = dict(os.environ, RUNNER_TEMP=directory, COLD_JOB_RESULT="success", TRANSFER_SHA256="a" * 64)
            actual = subprocess.run(["/usr/bin/bash", "-e", "-c", step["run"]], env=environment,
                                    capture_output=True, timeout=3)
            self.assertEqual(actual.returncode, 0, actual.stderr.decode())
            receipt = json.loads((Path(directory) / "hia-installed-stage/cold-prerequisite.json").read_bytes())
            self.assertIs(receipt["passed"], True)
            self.assertIs(receipt["copied_files_are_new_cold_execution"], False)
            self.assertNotIn("installed_worker_qualified", receipt)

    def test_all_original_and_new_shell_bodies_parse_without_execution(self):
        for job in self.workflow["jobs"].values():
            for step in job["steps"]:
                if "run" in step:
                    with self.subTest(step=step.get("name")):
                        checked = subprocess.run(["/usr/bin/bash", "-n"], input=step["run"].encode(),
                                                 capture_output=True, timeout=3)
                        self.assertEqual(checked.returncode, 0, checked.stderr.decode())

if __name__ == "__main__":
    unittest.main()
