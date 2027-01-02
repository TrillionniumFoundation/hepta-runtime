#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the original ancestry author against complete and missing Git parents."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
AUTHOR = "scripts/generate_hia_product_ancestry.py"
DRIVER = "tests/hia_scalar_call_mcp_integration.py"
CAPSULE = "config/hia-product-ancestry.json"
PAIR = "config/hia-source-pair.json"


class ProductAncestryCheckoutTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="hia-parent-checkout-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        self.environment.update(
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_SYSTEM=os.devnull,
            GIT_TERMINAL_PROMPT="0",
            GIT_NO_LAZY_FETCH="1",
            GIT_NO_REPLACE_OBJECTS="1",
        )
        self.inputs = {name: (ROOT / name).read_bytes()
                       for name in (AUTHOR, DRIVER, CAPSULE, PAIR)}
        for name, raw in self.inputs.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
        self.git("init", "--quiet", "--initial-branch=fixture")
        self.seed = json.loads(self.inputs[CAPSULE])
        # Validate that the selected fixture carries actual retained raw bytes.
        first = self.seed["commits"][0]
        raw = base64.b64decode(first["raw_commit_base64"], validate=True)
        self.assertEqual(len(raw), first["bytes"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), first["sha256"])
        self.assertEqual(self.git("hash-object", "-t", "commit", "--stdin",
                                  request=raw).strip().decode(),
                         self.seed["anchor_commit"])

    def git(self, *args, request=None):
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(self.root), *args],
            input=request, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=self.environment, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout

    def prefix(self, *, count, present):
        tree = self.git("hash-object", "-w", "-t", "tree", "--stdin",
                        request=b"").strip().decode()
        parent = self.seed["anchor_commit"]
        records = []
        for index in range(count):
            raw = (
                f"tree {tree}\nparent {parent}\n"
                "author Checkout fixture <fixture@example.invalid> 1700000000 +0000\n"
                "committer Checkout fixture <fixture@example.invalid> 1700000000 +0000\n"
                f"\nSynthetic parent prefix {index}\n"
            ).encode()
            oid = self.git("hash-object", "-t", "commit", "--stdin",
                           request=raw).strip().decode()
            records.append((oid, raw))
            parent = oid
        for oid, raw in records[-present:]:
            self.assertEqual(self.git("hash-object", "-w", "-t", "commit", "--stdin",
                                      request=raw).strip().decode(), oid)
        self.git("update-ref", "refs/heads/fixture", parent)
        self.head = parent

    def object_bytes(self):
        directory = self.root / ".git/objects"
        return {path.relative_to(directory).as_posix(): path.read_bytes()
                for path in directory.rglob("*") if path.is_file()}

    def run_author(self, mode):
        before = self.object_bytes()
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(self.root / AUTHOR),
             "--runtime-source", str(self.root), mode],
            cwd=self.root, env=self.environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25,
        )
        self.assertEqual(self.object_bytes(), before)
        self.assertEqual(self.git("rev-parse", "HEAD").strip().decode(), self.head)
        self.assertFalse((self.root / ".git/shallow").exists())
        for path in (AUTHOR, DRIVER, PAIR):
            self.assertEqual((self.root / path).read_bytes(), self.inputs[path])
        return result

    def test_missing_parent_prefix_is_refused_without_changing_the_seed(self):
        # A depth-three checkout can expose the new HEAD while omitting the
        # intervening objects needed to reach an older, verified capsule.
        self.prefix(count=5, present=3)
        result = self.run_author("--write")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"no local raw parent path reaches the verified seed",
                      result.stderr)
        self.assertEqual((self.root / CAPSULE).read_bytes(), self.inputs[CAPSULE])

    def test_complete_parent_prefix_runs_the_unmodified_author_and_check(self):
        self.prefix(count=9, present=9)
        result = self.run_author("--write")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "CURRENT")
        self.assertTrue(report["changed"])
        self.assertFalse(report["git_objects_written"])
        self.assertFalse(report["network_fetches"])
        document = json.loads((self.root / CAPSULE).read_bytes())
        self.assertEqual(document["anchor_commit"], self.head)
        self.assertEqual(document["required_ancestor"], self.seed["required_ancestor"])
        self.assertEqual(len(document["commits"]), len(self.seed["commits"]) + 9)
        for mode in ("--check", "--write"):
            checked = self.run_author(mode)
            self.assertEqual(checked.returncode, 0, checked.stderr.decode())
            self.assertFalse(json.loads(checked.stdout)["changed"])

    def test_generator_checkout_supplies_history_without_changing_owner_limits(self):
        workflow = retained_full_history_workflow()
        generate = workflow["jobs"]["generate"]
        checkout = generate["steps"][0]["with"]
        self.assertEqual(checkout["ref"], "${{ github.sha }}")
        self.assertEqual(checkout["path"], "runtime")
        self.assertEqual(checkout["fetch-depth"], 0)
        self.assertIs(checkout["persist-credentials"], False)
        self.assertEqual(generate["timeout-minutes"], 15)
        self.assertEqual(workflow["jobs"]["source-pair-identity"]["steps"][0]
                         ["with"]["fetch-depth"], 3)

# Preserve the complete original full-history profile and its original assertions.
LEGACY_WORKFLOW = "name: Current-main Runtime and Core source pairing\n\non:\n  push:\n    branches: ['integration/hia-runtime-core648-source-pair-a79e-r1', 'integration/hia-runtime-unified-core-source-pair-a79e-r1', 'codex/hia-runtime-frozen-main-pair-a79e-r1', 'codex/hia-runtime-core-main-d5d9-a79e-r1']\n\npermissions:\n  contents: read\n\nconcurrency:\n  group: hia-cloud-pair-${{ github.sha }}-${{ github.run_attempt }}\n  cancel-in-progress: false\n\njobs:\n  generate:\n    if: contains(github.event.head_commit.message, '[hia-cloud-generate]')\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n    env:\n      PYTHONDONTWRITEBYTECODE: '1'\n    steps:\n      - name: Checkout exact prospective Runtime generation parent\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          ref: ${{ github.sha }}\n          path: runtime\n          fetch-depth: 0\n          persist-credentials: false\n      - name: Checkout complete immutable ordinary Core source\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          repository: TrillionniumFoundation/Hepta\n          ref: 43f93b153cf2342e11b0e041eac1078a9b9d2107\n          path: Core\n          persist-credentials: false\n      - name: Checkout the exact retained historical source donor\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          repository: TrillionniumFoundation/hepta-runtime\n          ref: 8dadd4d2a2beb46cbe730bfeca941320ffdcf712\n          path: historical\n          fetch-depth: 1\n          persist-credentials: false\n      - name: Install original qualification Python\n        uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065\n        with:\n          python-version: '3.14'\n      - name: Install declared source qualification dependencies\n        run: |\n          set -euo pipefail\n          python -m pip install setuptools==78.1.1 wheel==0.46.3 z3-solver==4.15.4.0 jsonschema==4.26.0 PyYAML==6.0.3\n          mkdir -m 700 \"$RUNNER_TEMP/hia-cloud-pair\"\n          python --version > \"$RUNNER_TEMP/hia-cloud-pair/python.txt\"\n          git --version > \"$RUNNER_TEMP/hia-cloud-pair/git.txt\"\n      - name: Check exact observed environment projection and unchanged rejection guard\n        run: |\n          set -euo pipefail\n          python -I -B runtime/.github/scripts/test_hia_cloud_source_pair_env.py \\\n            2>&1 | tee \"$RUNNER_TEMP/hia-cloud-pair/environment-controls.log\"\n      - name: Check original ancestry author with incomplete and complete parents\n        run: |\n          set -euo pipefail\n          python -I -B runtime/.github/scripts/test_hia_cloud_source_pair_ancestry.py \\\n            2>&1 | tee \"$RUNNER_TEMP/hia-cloud-pair/ancestry-controls.log\"\n      - name: Run explicit public generators with original lifecycle owner\n        env:\n          EXPECTED_RUNTIME: ${{ github.sha }}\n        run: |\n          set -euo pipefail\n          python -I -B -c 'import ast,pathlib; ast.parse(pathlib.Path(\"runtime/.github/scripts/hia_cloud_source_pair.py\").read_bytes())'\n          python -I -B runtime/.github/scripts/hia_cloud_source_pair.py \\\n            --runtime \"$GITHUB_WORKSPACE/runtime\" --core \"$GITHUB_WORKSPACE/Core\" \\\n            --output-parent \"$RUNNER_TEMP/hia-cloud-pair\" --expected-runtime \"$EXPECTED_RUNTIME\" \\\n            2>&1 | tee \"$RUNNER_TEMP/hia-cloud-pair/driver.log\"\n      - name: Retain every original owner, source row and generated output\n        if: always()\n        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02\n        with:\n          name: hia-cloud-source-generation-${{ github.sha }}-${{ github.run_attempt }}\n          path: ${{ runner.temp }}/hia-cloud-pair\n          include-hidden-files: true\n          if-no-files-found: error\n          retention-days: 14\n\n  source-pair-identity:\n    if: contains(github.event.head_commit.message, '[hia-cloud-qualify]')\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - name: Checkout the immutable generated Runtime child\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          ref: ${{ github.sha }}\n          persist-credentials: false\n          fetch-depth: 3\n      - name: Check actual child, selected ordinary Core pairing and original ancestry\n        env:\n          EXPECTED_RUNTIME: ${{ github.sha }}\n          EXPECTED_PARENT: ${{ github.event.before }}\n        run: |\n          set -euo pipefail\n          mkdir -m 700 \"$RUNNER_TEMP/hia-cloud-identity\"\n          python3 -I -B - <<'PY'\n          import json,os,pathlib,subprocess\n          def git(*args):\n              return subprocess.check_output([\"git\",\"--no-replace-objects\",*args]).decode().strip()\n          pair=json.loads(pathlib.Path(\"config/hia-source-pair.json\").read_bytes())\n          release=json.loads(pathlib.Path(\"deploy/contracts/hia-release-pair.json\").read_bytes())\n          formal=json.loads(pathlib.Path(\"deploy/contracts/hia-release-formal.json\").read_bytes())\n          expected=\"43f93b153cf2342e11b0e041eac1078a9b9d2107\"\n          assert git(\"rev-parse\",\"HEAD\")==os.environ[\"EXPECTED_RUNTIME\"]\n          assert git(\"show\",\"-s\",\"--format=%P\",\"HEAD\")==os.environ[\"EXPECTED_PARENT\"]\n          assert pair[\"hepta_source_sha\"]==release[\"core\"][\"commit\"]==formal[\"core_commit\"]==expected\n          assert release[\"core\"][\"tree\"]==\"54ff8596c8e6d1920bb710c76d644c3f48133bd4\"\n          assert pair[\"production_activated\"] is False\n          result={\"runtime\":git(\"rev-parse\",\"HEAD\"),\"tree\":git(\"rev-parse\",\"HEAD^{tree}\"),\n                  \"parent\":os.environ[\"EXPECTED_PARENT\"],\"core\":expected,\"final_tuple\":None,\n                  \"retained_23_author_gate_executed\":False,\"complete_201_17_installation_executed\":False}\n          destination=pathlib.Path(os.environ[\"RUNNER_TEMP\"])/\"hia-cloud-identity/PAIR_IDENTITY.json\"\n          destination.write_text(json.dumps(result,sort_keys=True,indent=2)+\"\\n\")\n          print(json.dumps(result,sort_keys=True))\n          PY\n          python3 -I -B scripts/generate_hia_product_ancestry.py \\\n            --runtime-source \"$GITHUB_WORKSPACE\" --check \\\n            2>&1 | tee \"$RUNNER_TEMP/hia-cloud-identity/ancestry.log\"\n      - name: Retain actual prospective pair identity\n        if: always()\n        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02\n        with:\n          name: hia-cloud-pair-identity-${{ github.sha }}-${{ github.run_attempt }}\n          path: ${{ runner.temp }}/hia-cloud-identity\n          if-no-files-found: error\n          retention-days: 14\n  common:\n    needs: source-pair-identity\n    uses: ./.github/workflows/hia-common-native-integration.yml\n  explicit:\n    needs: source-pair-identity\n    uses: ./.github/workflows/hia-explicit-product-integration.yml\n  audited:\n    needs: source-pair-identity\n    uses: ./.github/workflows/hia-audited-candidate-integration.yml\n  current-module:\n    needs: source-pair-identity\n    uses: ./.github/workflows/hia-current-module-core.yml\n\n  arm64-retained:\n    needs: source-pair-identity\n    uses: ./.github/workflows/hia-arm64-retained-subjects.yml\n  macos-rust:\n    needs: source-pair-identity\n    uses: ./.github/workflows/hia-macos-runtime-ci.yml\n  upstream-router:\n    needs: source-pair-identity\n    uses: ./.github/workflows/cloud-compute.yml\n"
FETCH_STEP = "      - name: Fetch and verify the exact retained source-control history\n        env:\n          EXPECTED_RUNTIME: ${{ github.sha }}\n        run: |\n          set -euo pipefail\n          git -C runtime -c http.sslVerify=true fetch --no-tags --no-recurse-submodules \\\n            --no-auto-maintenance --no-write-fetch-head --depth=1 \\\n            https://github.com/TrillionniumFoundation/hepta-runtime.git \\\n            db57d18fba2ea3b3cee3cc5a97ab5467a6d32d2f \\\n            cfc3efb85d459b3f10464d5a12ea23b17c3f4140 \\\n            aee6d010728ff90bca162b042bac357a3e1e6d80 \\\n            2>&1 | tee \"$RUNNER_TEMP/hia-cloud-pair/checkout-fetch.log\"\n          python -I -B runtime/.github/scripts/hia_cloud_checkout.py \\\n            --runtime \"$GITHUB_WORKSPACE/runtime\" --expected-runtime \"$EXPECTED_RUNTIME\" \\\n            --output \"$RUNNER_TEMP/hia-cloud-pair/checkout-profile.json\" \\\n            2>&1 | tee \"$RUNNER_TEMP/hia-cloud-pair/checkout-profile.log\"\n"


def retained_full_history_workflow():
    raw = LEGACY_WORKFLOW.encode()
    if len(raw) != 7298 or hashlib.sha256(raw).hexdigest() != "91521fefde6c3c6600b218e730d919a1cb358365334f3f96f5cf2079e90fa8b4":
        raise RuntimeError("retained full-history workflow bytes differ")
    return yaml.safe_load(raw)


# Retained source inputs are read from the actual b5ef tree. These are historical
# assertions; they never stand in for the current merged profile below.
RETAINED_B5 = "b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b"
RETAINED_B5_SOURCES = {'.github/scripts/hia_cloud_source_pair.py': {'bytes': 55367, 'sha256': '69f42cb5bf190c25c3d6ecc86c24e1b1dd16fba60c9c4a275fe4bc8143f68184', 'git_blob': '82ec12503d627754583ecc9c232fceefb979985b'}, '.github/scripts/hia_cloud_checkout.py': {'bytes': 18017, 'sha256': '6a467e56d3b5e979129e149a01f52aa1d3c032d15d2a3e0c71efda45316fe9ef', 'git_blob': '2d35ce379c22b9777160894e0752d5090b0850bf'}, '.github/workflows/hia-cloud-source-pair.yml': {'bytes': 8304, 'sha256': 'bd860a158986c1c6c930eeaec7e1b2fe12f803aa5ab1d8d2a5072c77a4e3367f', 'git_blob': 'e1a77389e8706928e14b55d6d7d57461f3527b24'}}


def retained_b5_source(path):
    if path not in RETAINED_B5_SOURCES:
        raise RuntimeError("unlisted retained source input")
    expected = RETAINED_B5_SOURCES[path]
    environment = {
        "PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0",
    }
    def read(*args):
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(ROOT), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=environment, timeout=10)
        if result.returncode != 0:
            raise RuntimeError("retained b5ef Git source unavailable")
        return result.stdout
    row = read("ls-tree", "-z", RETAINED_B5, "--", path)
    if row != ("100644 blob " + expected["git_blob"] + "\t" + path + "\0").encode():
        raise RuntimeError("retained b5ef tree/path binding differs")
    raw = read("cat-file", "blob", expected["git_blob"])
    actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
              "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if actual != expected:
        raise RuntimeError("retained b5ef complete source bytes differ")
    return raw


class ExactCheckoutProfileTests(unittest.TestCase):
    def setUp(self):
        import importlib.util
        from copy import deepcopy
        from unittest import mock
        spec = importlib.util.spec_from_file_location("_exact_checkout_controls", ROOT / ".github/scripts/hia_cloud_checkout.py")
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)
        self.helper.CONFIG = self.helper.LEGACY_CONFIG
        self.helper.PROFILE = self.helper.LEGACY_PROFILE
        self.deepcopy, self.mock = deepcopy, mock

    def fixture(self, count=5, present=5):
        fixture = ProductAncestryCheckoutTests("test_complete_parent_prefix_runs_the_unmodified_author_and_check")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prefix(count=count, present=present)
        return fixture

    def historical(self):
        capsule = json.loads((ROOT / CAPSULE).read_bytes())
        by_oid = {row["oid"]:base64.b64decode(row["raw_commit_base64"],validate=True) for row in capsule["commits"]}
        commits = {oid:by_oid[oid] for oid in self.helper.CONFIG["historical_order"]}
        files = {}
        for row in self.helper.CONFIG["files"]:
            result = subprocess.run(["git","--no-replace-objects","-C",str(ROOT),"cat-file","blob",row["git_blob"]],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,
                env={**os.environ,"GIT_NO_LAZY_FETCH":"1","GIT_NO_REPLACE_OBJECTS":"1","GIT_OPTIONAL_LOCKS":"0"})
            self.assertEqual(result.returncode,0,result.stderr.decode())
            files[row["git_blob"]] = result.stdout
        return commits, files

    def test_current_exact_profile_inverts_to_complete_legacy_workflow(self):
        raw = retained_b5_source(".github/workflows/hia-cloud-source-pair.yml")
        text = raw.decode()
        self.assertEqual(self.helper.pin(raw),self.helper.CONFIG["workflow_pin"])
        self.assertEqual(text.count(FETCH_STEP),1)
        self.assertEqual(text.count("          fetch-depth: 5\n"),1)
        added_branch = ", '"+self.helper.CONFIG["factory"]["BRANCH"]+"'"
        self.assertEqual(self.helper.CONFIG["factory"]["BRANCH"], "codex/hia-runtime-exact-checkout-core43-a79e-r1")
        self.assertEqual(text.count(added_branch),1)
        reverted = text.replace(added_branch,"",1).replace(FETCH_STEP,"",1).replace("          fetch-depth: 5\n","          fetch-depth: 0\n",1)
        self.assertEqual(reverted,LEGACY_WORKFLOW)
        workflow = yaml.safe_load(raw)
        generate = workflow["jobs"]["generate"]
        self.assertEqual(generate["timeout-minutes"],15)
        self.assertEqual(generate["steps"][0]["with"]["fetch-depth"],5)
        self.assertEqual(generate["steps"][0]["with"]["ref"],"${{ github.sha }}")
        self.assertIs(generate["steps"][0]["with"]["persist-credentials"],False)
        names = [row["name"] for row in generate["steps"]]
        self.assertLess(names.index("Fetch and verify the exact retained source-control history"),
                        names.index("Check exact observed environment projection and unchanged rejection guard"))

    def test_all_five_actual_historical_blobs_and_three_commits_are_bound(self):
        commits, files = self.historical()
        self.assertEqual(len(self.helper.verify_history(commits,files)),3)
        self.assertEqual(len(files),5)

    def test_each_missing_historical_commit_is_rejected(self):
        commits, files = self.historical()
        for oid in commits:
            with self.subTest(oid=oid), self.assertRaisesRegex(RuntimeError,"complete historical"):
                self.helper.verify_history({key:raw for key,raw in commits.items() if key!=oid},files)

    def test_each_missing_historical_blob_is_rejected(self):
        commits, files = self.historical()
        for oid in files:
            with self.subTest(oid=oid), self.assertRaisesRegex(RuntimeError,"complete historical"):
                self.helper.verify_history(commits,{key:raw for key,raw in files.items() if key!=oid})

    def test_each_changed_historical_blob_is_rejected(self):
        commits, files = self.historical()
        for oid in files:
            changed = {**files,oid:files[oid]+b"\n"}
            with self.subTest(oid=oid), self.assertRaisesRegex(RuntimeError,"historical blob"):
                self.helper.verify_history(commits,changed)

    def test_historical_raw_tree_parent_and_size_pins_are_required(self):
        commits, files = self.historical()
        for oid in commits:
            for field,value in (("tree","0"*40),("parents",["0"*40]),("bytes",1)):
                config = self.deepcopy(self.helper.CONFIG)
                config["fixed_commits"][oid][field] = value
                with self.subTest(oid=oid,field=field), self.mock.patch.object(self.helper,"CONFIG",config), \
                        self.assertRaisesRegex(RuntimeError,"fixed original commit"):
                    self.helper.verify_history(commits,files)

    def test_each_historical_tree_path_mode_and_blob_are_checked(self):
        rows = [("100644 blob "+r["git_blob"]+"\t"+r["path"]+"\0").encode() for r in self.helper.CONFIG["files"]]
        self.helper.verify_path_rows(rows)
        for index,raw in enumerate(rows):
            for changed in (raw.replace(b"100644",b"100755",1),raw.replace(b"\t",b"\tforeign/",1),raw.replace(b" blob ",b" tree ",1)):
                with self.subTest(index=index), self.assertRaisesRegex(RuntimeError,"mapping"):
                    self.helper.verify_path_rows(rows[:index]+[changed]+rows[index+1:])

    def test_five_complete_prefix_commits_run_original_author_and_check(self):
        fixture = self.fixture()
        for mode in ("--write","--check"):
            result = fixture.run_author(mode)
            self.assertEqual(result.returncode,0,result.stderr.decode())
        value = json.loads((fixture.root / CAPSULE).read_bytes())
        self.assertEqual(value["anchor_commit"],fixture.head)
        self.assertEqual(len(value["commits"]),len(fixture.seed["commits"])+5)

    def test_missing_fifth_prefix_keeps_original_author_rejection(self):
        fixture = self.fixture(present=4)
        result = fixture.run_author("--write")
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b"no local raw parent path reaches the verified seed",result.stderr)
        self.assertEqual((fixture.root / CAPSULE).read_bytes(),fixture.inputs[CAPSULE])

    def test_exact_prefix_edges_and_raw_bytes_are_checked(self):
        fixture = self.fixture()
        raws, order, cursor = {}, [], fixture.head
        for _ in range(5):
            raw = fixture.git("cat-file","commit",cursor)
            raws[cursor] = raw; order.append(cursor)
            cursor = self.helper.parse_commit(raw,cursor)["parents"][0]
        config = self.deepcopy(self.helper.CONFIG)
        config["prefix_order"],config["capsule_anchor"] = order[2:],cursor
        config["fixed_commits"] = {oid:self.helper.parse_commit(raws[oid],oid) for oid in order[2:]}
        with self.mock.patch.object(self.helper,"CONFIG",config):
            self.assertEqual(len(self.helper.verify_prefix(raws,order[0],order[1])),5)
            for oid in order:
                with self.subTest(missing=oid),self.assertRaisesRegex(RuntimeError,"five exact"):
                    self.helper.verify_prefix({k:v for k,v in raws.items() if k!=oid},order[0],order[1])
                with self.subTest(changed=oid),self.assertRaisesRegex(RuntimeError,"identity"):
                    self.helper.verify_prefix({**raws,oid:raws[oid]+b"\n"},order[0],order[1])
            with self.assertRaises(RuntimeError):
                self.helper.verify_prefix(raws,order[0],order[2])

    def test_exact_shallow_set_preserves_original_order_and_rejects_extra_bytes(self):
        order = [self.helper.CONFIG["prefix_order"][-1],*self.helper.CONFIG["historical_order"]]
        for values in (order,list(reversed(order)),order[1:]+order[:1]):
            raw = ("\n".join(values)+"\n").encode()
            self.assertEqual(self.helper.verify_shallow(raw),values)
        bad = [("\n".join(order[:-1])+"\n").encode(),("\n".join(order+[order[0]])+"\n").encode(),
               ("\n".join(order[:-1]+["0"*40])+"\n").encode(),("\r\n".join(order)+"\r\n").encode(),
               ("\n".join(order)+"\n\n").encode()]
        for raw in bad:
            with self.subTest(raw=raw),self.assertRaises(RuntimeError): self.helper.verify_shallow(raw)

    def test_factory_requires_same_core_old_core_branch_and_one_parent(self):
        raw = retained_b5_source(".github/scripts/hia_cloud_source_pair.py")
        actual = self.helper.factory_constants(raw)
        for field in ("CORE","OLD_CORE","CORE_TREE","BRANCH"):
            changed = raw.replace(str(actual[field]).encode(),("foreign-"+str(actual[field])).encode())
            with self.subTest(field=field),self.assertRaises(RuntimeError): self.helper.factory_constants(changed)
        with self.assertRaises(RuntimeError):
            self.helper.factory_constants(raw+b"\nBASE = '"+actual["BASE"].encode()+b"'\n")

    def test_normal_git_depth_five_then_three_historical_fetches_preserve_real_boundaries(self):
        with tempfile.TemporaryDirectory(prefix="hia-real-shallow-transport-") as directory:
            base = Path(directory).resolve(); donor=base/"donor"; checkout=base/"checkout"
            donor.mkdir()
            env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1",GIT_NO_LAZY_FETCH="1",GIT_TERMINAL_PROMPT="0")
            def git(root,*args,request=None,success=True):
                result=subprocess.run(["git","--no-replace-objects","-C",str(root),*args],input=request,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=20)
                if success:self.assertEqual(result.returncode,0,result.stderr.decode())
                return result
            git(donor,"init","--quiet","--initial-branch=fixture")
            tree=git(donor,"hash-object","-w","-t","tree","--stdin",request=b"").stdout.strip().decode()
            ids,raws=[],{}
            for index in range(15):
                raw=(f"tree {tree}\n"+(f"parent {ids[-1]}\n" if ids else "")+
                     "author Source transport fixture <fixture@example.invalid> 1700000000 +0000\n"
                     "committer Source transport fixture <fixture@example.invalid> 1700000000 +0000\n\n"+
                     f"Independent bounded Git fixture {index}\n").encode()
                oid=git(donor,"hash-object","-w","-t","commit","--stdin",request=raw).stdout.strip().decode()
                ids.append(oid);raws[oid]=raw
            git(donor,"update-ref","refs/heads/fixture",ids[-1])
            git(base,"clone","--quiet","--no-local","--no-hardlinks","--depth=5","--branch=fixture","--single-branch","--no-tags",donor.as_uri(),str(checkout))
            selected=[ids[1],ids[4],ids[7]]
            options=("fetch","--quiet","--no-tags","--no-recurse-submodules","--no-auto-maintenance","--no-write-fetch-head","--depth=1",donor.as_uri())
            git(checkout,*options,*selected[:2])
            self.assertNotEqual(git(checkout,"cat-file","-e",selected[2]+"^{commit}",success=False).returncode,0)
            config=self.deepcopy(self.helper.CONFIG)
            config["prefix_order"],config["capsule_anchor"]=list(reversed(ids[10:13])),ids[9]
            config["historical_order"]=selected
            config["fixed_commits"]={oid:self.helper.parse_commit(raws[oid],oid) for oid in config["prefix_order"]+selected}
            with self.mock.patch.object(self.helper,"CONFIG",config):
                with self.assertRaises(RuntimeError):
                    self.helper.verify_shallow((checkout/".git/shallow").read_bytes())
                git(checkout,*options,selected[2])
                original=(checkout/".git/shallow").read_bytes()
                self.helper.verify_shallow(original)
                prefix={oid:git(checkout,"cat-file","commit",oid).stdout for oid in reversed(ids[10:15])}
                self.helper.verify_prefix(prefix,ids[14],ids[13])
                self.assertEqual((checkout/".git/shallow").read_bytes(),original)
            self.assertEqual(git(checkout,"rev-parse","HEAD").stdout.strip().decode(),ids[-1])

    def test_metadata_source_alias_and_writable_rejections_keep_the_file(self):
        import time
        with tempfile.TemporaryDirectory(prefix="hia-checkout-input-") as directory:
            root=Path(directory).resolve();source=root/"input";source.write_bytes(b"original")
            original=self.helper.read_source(source,time.monotonic()+10)
            linked=root/"linked";os.link(source,linked)
            with self.assertRaises(RuntimeError):self.helper.read_source(source,time.monotonic()+10)
            linked.unlink(); alias=root/"alias";alias.symlink_to(source)
            with self.assertRaises(RuntimeError):self.helper.read_source(alias,time.monotonic()+10)
            source.chmod(0o666)
            with self.assertRaises(RuntimeError):self.helper.read_source(source,time.monotonic()+10)
            self.assertEqual(source.read_bytes(),original[0])

    def test_metadata_deadline_expires_before_opening_a_missing_input(self):
        import time
        with self.assertRaisesRegex(RuntimeError,"deadline"):
            self.helper.read_source(Path("/nonexistent-exact-checkout-input"),time.monotonic()-1)


    def test_dangling_git_overlay_paths_are_explicitly_refused(self):
        with tempfile.TemporaryDirectory(prefix="hia-checkout-overlay-") as directory:
            root=Path(directory).resolve()
            self.helper.refuse_overlays(root)
            for name in ("objects/info/alternates","info/grafts"):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True)
                path.symlink_to(root/"missing-original")
                self.assertFalse(path.exists())
                with self.subTest(path=name),self.assertRaisesRegex(RuntimeError,"alternate or grafted"):
                    self.helper.refuse_overlays(root)
                path.unlink()


# This complete packet contains eight actual raw Git commits already admitted
# independently. Only the two future head/M commits below are inert fixtures.
import ast
import copy
from contextlib import contextmanager

MERGE_PACKET = json.loads('{"api_reconstruction":false,"core":null,"graph":{"extra_parent":"0445f8a66ccfb0612674092d86076587739156a1","parents":{"0445f8a66ccfb0612674092d86076587739156a1":["36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793"],"0625f5ce50d15d9442e49bd4a8ef78227c1c9793":["56bb94b318e343605c54b333685af245fb81ef29"],"36c55cb9092473eef5ebecd9b2eca7b02cceea27":["b718ae768519f9e02fa16c65e9174d4e3141a8e6"],"4875b2c97140f4762d3c02b24c19e52dfd374ef3":["bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09"],"56bb94b318e343605c54b333685af245fb81ef29":["0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1"],"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b":["ffcb70b875efc203fd1bbcb6e7b18950c98583c7"],"b718ae768519f9e02fa16c65e9174d4e3141a8e6":["07017c8578e863e016431debe4cc2fb9c3916233"],"ffcb70b875efc203fd1bbcb6e7b18950c98583c7":["4875b2c97140f4762d3c02b24c19e52dfd374ef3"]},"shallow_prefix":["4875b2c97140f4762d3c02b24c19e52dfd374ef3","b718ae768519f9e02fa16c65e9174d4e3141a8e6","56bb94b318e343605c54b333685af245fb81ef29"]},"head":null,"merge":null,"objects":[{"base64":"dHJlZSA0YmI1NWI2ZmQ5MTUzOTUyNDdhYjE0YWI0ZmIwMWFkYTZjN2YzMmNmCnBhcmVudCBmZmNiNzBiODc1ZWZjMjAzZmQxYmJjYjZlN2IxODk1MGM5ODU4M2M3CmF1dGhvciBRaWFuIFFJIDwxMDIxNTkyNDArUHJvZkhlcHRhQHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg3Nzk5NCAtMDUwMApjb21taXR0ZXIgUWlhbiBRSSA8MTAyMTU5MjQwK1Byb2ZIZXB0YUB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4Nzc5OTQgLTA1MDAKClB1Ymxpc2ggb3JkaW5hcnkgQ29yZTQzIFJ1bnRpbWUgZXhhY3QtY2hlY2tvdXQgc291cmNlIHBhaXIgW2hpYS1jbG91ZC1xdWFsaWZ5XQ==","bytes":334,"oid":"b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b","origins":[{"git_blob":"11ff415469102e4102d4c61bbd868f25cce4252a"}],"parents":["ffcb70b875efc203fd1bbcb6e7b18950c98583c7"],"sha256":"2b19365771a4dcaf01168febf47ff0dec491d41e721b4cf0788d7c32d316c6d0","tree":"4bb55b6fd915395247ab14ab4fb01ada6c7f32cf"},{"base64":"dHJlZSBiZDMyNzQyNWMzNzExN2I1ZDgyNDk5ZDMzNjkzNTA5ZDAwMDJlNzQ1CnBhcmVudCA0ODc1YjJjOTcxNDBmNDc2MmQzYzAyYjI0YzE5ZTUyZGZkMzc0ZWYzCmF1dGhvciBRaWFuIFFJIDwxMDIxNTkyNDArUHJvZkhlcHRhQHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg3NjY4MCAtMDUwMApjb21taXR0ZXIgUWlhbiBRSSA8MTAyMTU5MjQwK1Byb2ZIZXB0YUB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4NzY2ODAgLTA1MDAKCmNpKGhpYSk6IGdlbmVyYXRlIHRoZSBDb3JlNDMgUnVudGltZSBwYWlyIGZyb20gZXhhY3Qgc291cmNlIGNoZWNrb3V0IFtoaWEtY2xvdWQtZ2VuZXJhdGVdCgpCaW5kIEJBU0UgYW5kIFNFRURfUEFSRU5UIHRvIHRoZSBhY3R1YWwgZXhhY3QtY2hlY2tvdXQgbWFpbnRlbmFuY2UgY29tbWl0IDQ4NzViMmM5NzE0MGY0NzYyZDNjMDJiMjRjMTllNTJkZmQzNzRlZjMuIFRoZSBzZWxlY3RlZCBDb3JlIHJlbWFpbnMgNDNmOTNiMTUzY2YyMzQyZTExYjBlMDQxZWFjMTA3OGE5YjlkMjEwNyB3aXRoIHRyZWUgNTRmZjg1OTZjOGU2ZDE5MjBiYjcxMGM3NmQ2NDRjM2Y0ODEzM2JkNC4KClVzZSB0aGUgaW5kZXBlbmRlbnQgY29kZXgvaGlhLXJ1bnRpbWUtZXhhY3QtY2hlY2tvdXQtY29yZTQzLWE3OWUtcjEgYnJhbmNoLiBSdW4gdGhlIG9yaWdpbmFsIHRocmVlIHNvdXJjZSBvd25lcnMgYW5kIGFsbCBzb3VyY2UgZ3VhcmRzIHVuZGVyIHRoZWlyIHVuY2hhbmdlZCBidWRnZXRzLCBmb2xsb3dpbmcgdGhlIGV4YWN0IGZpdmUtY29tbWl0IHByZWZpeCBhbmQgdGhyZWUgaGlzdG9yaWNhbCBzb3VyY2UtY29udHJvbCBmZXRjaGVzLiBQcmVzZXJ2ZSBjb21wbGV0ZSBhY3F1aXNpdGlvbiBsb2dzLCByYXcgc291cmNlIHNuYXBzaG90cyBhbmQgb3duZXIgb3V0cHV0cy4KClRoZSBiY2I5IHByb3ZpZGVyIGNhbmNlbGxhdGlvbiBzdGF5cyBmYWlsZWQ7IGxvY2FsIG1ldGFkYXRhIGNvbnRyb2xzIGFuZCBvbGRlciBwcm9kdWN0IGV2aWRlbmNlIGFyZSBub3Qgc3VjY2Vzc29yIHF1YWxpZmljYXRpb24uIFRoZSBnZW5lcmF0ZWQgUnVudGltZSBjaGlsZCByZXF1aXJlcyBpdHMgb3duIGV4YWN0LXRyZWUgcmV2aWV3IGFuZCBvcmRpbmFyeSB3b3JrZmxvd3Mu","bytes":1125,"oid":"ffcb70b875efc203fd1bbcb6e7b18950c98583c7","origins":[{"path":"/tmp/hia-runtime-main-integration-r72/originals/b5ef-ancestry.json","pin":{"bytes":233873,"git_blob":"3291afb5e0f2fd7cce54ea0bf204c5f0908a7746","sha256":"26735970afeaac14f0baf824851a6a3c124a43bb59241c38d6096debc6826aae"}}],"parents":["4875b2c97140f4762d3c02b24c19e52dfd374ef3"],"sha256":"3ae9bfdeb06db4464dfbde27b089556795fb8a04826f5d13b21cff2146350d85","tree":"bd327425c37117b5d82499d33693509d0002e745"},{"base64":"dHJlZSAxMjI1MzgwNzZmNmZlNjBlN2RmZTczZTEzNjIzMjQwMjViMjk3OTJkCnBhcmVudCBiY2I5YWE3YjVhYWNjMjFkNGExNDI2OWVjMGI3MjUyN2ZiMzNmYTA5CmF1dGhvciBRaWFuIFFJIDwxMDIxNTkyNDArUHJvZkhlcHRhQHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg3NjYzMyAtMDUwMApjb21taXR0ZXIgUWlhbiBRSSA8MTAyMTU5MjQwK1Byb2ZIZXB0YUB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4NzY2MzMgLTA1MDAKCmNpKGhpYSk6IGFjcXVpcmUgdGhlIGV4YWN0IFJ1bnRpbWUgZ2VuZXJhdGlvbiBzb3VyY2UgaGlzdG9yeQoKUmVwbGFjZSB0aGUgZnVsbC1oaXN0b3J5IFJ1bnRpbWUgY2hlY2tvdXQgd2l0aCB0aGUgZml2ZSBhY3R1YWwgcHJlZGVjZXNzb3IgY29tbWl0cyBhbmQgdGhyZWUgZXhwbGljaXRseSBwaW5uZWQgaGlzdG9yaWNhbCBzb3VyY2UtY29udHJvbCBjb21taXRzLiBLZWVwIHRoZSBvcmlnaW5hbCBzb3VyY2UtZ2VuZXJhdGlvbiBvd25lcnMsIHNvdXJjZSBzbmFwc2hvdHMsIGRlcGVuZGVuY3kgdmVyc2lvbnMsIDE1LW1pbnV0ZSB3b3JrZmxvdywgNTcwLXNlY29uZCB3aG9sZSBidWRnZXQgYW5kIDE4MC1zZWNvbmQgb3duZXIgYnVkZ2V0cy4KCkFkZCBhIHJlYWQtb25seSBjaGVja291dCBtZXRhZGF0YSB2ZXJpZmllciBhbmQgcHJlc2VydmUgdGhlIGNvbXBsZXRlIG9yaWdpbmFsIGFuY2VzdHJ5IGNvbnRyb2xzIGFsb25nc2lkZSBzaXh0ZWVuIGV4YWN0LWFjcXVpc2l0aW9uIGNvbnRyb2xzLiBUaGUgZm9ydHkgYm91bmRlZCBtZXRhZGF0YSB0ZXN0cyBwYXNzZWQgb24gdGhlaXIgZGVjbGFyZWQgbG9jYWwgUHl0aG9uIDMuMTIuMTYgZml4dHVyZTsgdGhpcyBpcyBub3QgYSBwcm9kdWN0LCB3b3JrZXIsIGRldmljZSBvciByZWxlYXNlIHF1YWxpZmljYXRpb24uCgpSZXRhaW4gdGhlIG9yaWdpbmFsIGJjYjkgd29ya2Zsb3cgY2FuY2VsbGF0aW9uIGFuZCBpdHMgc3VjY2Vzc2Z1bCBpbm5lciBzb3VyY2UtZ2VuZXJhdGlvbiBldmlkZW5jZSB3aXRob3V0IHRyYW5zZmVycmluZyB0aGVpciBzdGF0dXMuIFByZXBhcmUgb25seSB0aGUgaW5kZXBlbmRlbnQgY29kZXgvaGlhLXJ1bnRpbWUtZXhhY3QtY2hlY2tvdXQtY29yZTQzLWE3OWUtcjEgYnJhbmNoOyBkbyBub3QgYWx0ZXIgdGhlIG9sZCBicmFuY2ggb3IgYW55IHNlY3VyaXR5LXBvbGljeSBleGVjdXRpb24gcmFuZ2VzLg==","bytes":1204,"oid":"4875b2c97140f4762d3c02b24c19e52dfd374ef3","origins":[{"path":"/tmp/hia-runtime-main-integration-r72/originals/b5ef-ancestry.json","pin":{"bytes":233873,"git_blob":"3291afb5e0f2fd7cce54ea0bf204c5f0908a7746","sha256":"26735970afeaac14f0baf824851a6a3c124a43bb59241c38d6096debc6826aae"}}],"parents":["bcb9aa7b5aacc21d4a14269ec0b72527fb33fa09"],"sha256":"aa38eb52111770b4fd4354a435740b2b396f236566a0faf53fe86603e394d486","tree":"122538076f6fe60e7dfe73e1362324025b29792d"},{"base64":"dHJlZSBkZTM2M2NhYjU4MGQ2MTE1YjkwMjlkMmI4NjcyMjhkNjJkYTAzMmY1CnBhcmVudCAzNmM1NWNiOTA5MjQ3M2VlZjVlYmVjZDliMmVjYTdiMDJjY2VlYTI3CnBhcmVudCAwNjI1ZjVjZTUwZDE1ZDk0NDJlNDliZDRhOGVmNzgyMjdjMWM5NzkzCmF1dGhvciBRaWFuIFFJIDwxMDIxNTkyNDArUHJvZkhlcHRhQHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg4NjUwNyAtMDUwMApjb21taXR0ZXIgUWlhbiBRSSA8MTAyMTU5MjQwK1Byb2ZIZXB0YUB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4ODY1MDcgLTA1MDAKCk1lcmdlIGN1cnJlbnQgUnVudGltZSBzb3VyY2UgY29udHJvbHMgd2l0aCBhdWRpdGVkIEhJQSBkaXNjb3ZlcnkgYW5kIGNsZWFudXAgZml4ZXMKCkludGVncmF0ZSBtYWluIDA2MjVmNWMgd2hpbGUgcmV0YWluaW5nIHRoZSBkMzc1IENvcmUgc291cmNlIHBhaXIsIGRpc2NvdmVyeSByZXRlbnRpb24gZml4ZXMsIG9yaWdpbmFsIGRpYWdub3N0aWMgY2xlYW51cCwgYW5kIHNvdXJjZS1yZWZ1c2FsIGNvbnRyb2xzLiBSZXNvbHZlIHRoZSByZWdpc3RyeSBhbmQgc291cmNlLXJlbGF0aW9uIGNvbmZsaWN0cyB0aHJvdWdoIHRoZSBvcmlnaW5hbCBhdXRob3JzLgoKSW5kZXBlbmRlbnRseSByZWNvbnN0cnVjdGVkIGFsbCA0MCBjaGFuZ2VkIHBhdGhzIGFuZCB0aGUgY29tcGxldGUgZGUzNjNjYWIgdHJlZS4gVGhlIG9yaWdpbmFsIGZ1bGwgc291cmNlIGNvbnRyb2xzIHBhc3NlZCAyMCBvdXRlciB0ZXN0cyB3aXRoIGFsbCAxNiBwcmVkZWNlc3NvciBjb250cm9scyBpbmNsdWRlZC4gUHJlc2VydmUgdGhlIGludGVycnVwdGVkIGxvY2FsIHdyYXBwZXIgYW5kIG1ldGFkYXRhIGxvYWRlciBmYWlsdXJlIGluIHRoZSBhdWRpdCBldmlkZW5jZTsgbmF0aXZlLCBNYWMgYW5kIHJlbGVhc2UgcXVhbGlmaWNhdGlvbiByZW1haW4gc2VwYXJhdGUu","bytes":945,"oid":"0445f8a66ccfb0612674092d86076587739156a1","origins":[{"path":"/tmp/hia-runtime-0445-actual-git-objects-3d277954/git-objects.json","record":"commit.raw"}],"parents":["36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793"],"sha256":"a8d6c0fed7c5f2f619749d71aa4bd48713079857c2465e5d4dbdb6c1162cc5b5","tree":"de363cab580d6115b9029d2b867228d62da032f5"},{"base64":"dHJlZSAwNzIwMWRkMDgxYTg0NjZhN2Y5OWEwYmMyZjk5ZGRmYWY0MTI0MDk2CnBhcmVudCBiNzE4YWU3Njg1MTlmOWUwMmZhMTZjNjVlOTE3NGQ0ZTMxNDFhOGU2CmF1dGhvciBRaWFuIFFJIDwxMDIxNTkyNDArUHJvZkhlcHRhQHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg3Njk5NSAtMDUwMApjb21taXR0ZXIgUWlhbiBRSSA8MTAyMTU5MjQwK1Byb2ZIZXB0YUB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4NzY5OTUgLTA1MDAKClByZXNlcnZlIHJldGlyZW1lbnQgY2xlYW51cCBhbmQgcmV0YWluIGJvdW5kZWQgQVJNIHRpbWluZyBkaWFnbm9zdGljcwoKRXh0cmEgZGlhZ25vc3RpYyBmYWlsdXJlcyBtdXN0IG5vdCBpbnRlcnJ1cHQgdGhlIG9yaWdpbmFsIHVuaXR0ZXN0IGNsZWFudXAgb3IgaGlkZSB0aGUgcHJpbWFyeSBmYWlsdXJlLiBJc29sYXRlIG9yZGluYXJ5IGRpYWdub3N0aWMgZXhjZXB0aW9ucywgcmV0YWluIG9yaWdpbmFsIGVycm9ycyBhbmQgZXhlcmNpc2UgdGhlIHJlYWwgUnVzdCBlbnRyeSBwb2ludCB3aXRoIGZpdmUgcHJvY2Vzcy1mcmVlIFB5dGhvbiBjb250cm9scy4KClJldGFpbiBhIGJvdW5kZWQgdGltaW5nLW9ubHkgcHJvamVjdGlvbiBmcm9tIGZpeGVkIEFSTSBwcm9kdWNlciBqb3VybmFsIHBhdGhzIHNvIGZhaWxlZCBvcmlnaW5hbCBydW5zIGNhbiBiZSBkaWFnbm9zZWQgd2l0aG91dCByZXRhaW5pbmcgcmVxdWVzdCBwYXlsb2FkcyBvciBjaGFuZ2luZyBwcm9kdWNlciByZXF1ZXN0cywgYnVkZ2V0cywgY2xlYW51cCBvciBxdWFsaWZpY2F0aW9uIHByZWRpY2F0ZXMuIFByZXNlcnZlIGFsbCA0OCBvcmlnaW5hbCBjb2xsZWN0b3IgY29udHJvbHMgYW5kIGFkZCBleHBsaWNpdCBtYWxmb3JtZWQsIHRydW5jYXRlZCBhbmQgY3VzdG9keSBjYXNlcy4KClJlZnJlc2ggdGhlIG9yaWdpbmFsIGFuY2VzdHJ5IGF1dGhvciBvdXRwdXQgZm9yIHRoZSBkaXJlY3QgcGFyZW50IGI3MTguIFRoZSBzaXgtZmlsZSBzb3VyY2UgY2xvc3VyZSBwYXNzZXMgMjgwIG9yaWdpbmFsIFB5dGhvbiAzLjE0IGNvbnRyb2xzIGFuZCBmaXZlIGF1dGhvci9yZWdpc3RyeSBjaGVja3MuIFRoZSBmb3VyLWZpbGUgY2xlYW51cCBjYW5kaWRhdGUgYWxzbyBwYXNzZXMgaXRzIGFjdHVhbCBSdXN0IHJlZ3Jlc3Npb24uIFRoZXNlIHJlc3VsdHMgZG8gbm90IHF1YWxpZnkgdGhlIG9yaWdpbmFsIGZ1bGwgUnVzdCBtYXRyaXgsIHJlc29sdmUgdGhlIEFSTSB0aW1lb3V0LCBvciBhY3RpdmF0ZSBhIG5hdGl2ZSBwcm9kdWN0Lg==","bytes":1267,"oid":"36c55cb9092473eef5ebecd9b2eca7b02cceea27","origins":[{"path":"/tmp/hia-root-runtime-merge0625-review-3d277954/files/config/hia-product-ancestry.json","pin":{"bytes":178915,"git_blob":"3c1dd485722eef53d8baaaa396e2908e09ad936a","sha256":"e587defd6aed72e3f8fe8f09f9b17e6b36d50f4d1c6fc794a1910fc911e7aa40"}},{"path":"/tmp/hia-runtime-0445-actual-git-objects-3d277954/git-objects.json","record":"parent-36c55.raw"}],"parents":["b718ae768519f9e02fa16c65e9174d4e3141a8e6"],"sha256":"ae56d2bcf015a591d442a10516152c3d6e081a972fffd8ce0a8de71de9cf4819","tree":"07201dd081a8466a7f99a0bc2f99ddfaf4124096"},{"base64":"dHJlZSBhY2E5MmFkZDNmNTYzMzhiOGE1MzQzMjBkNzM5YjMyZmU1MGUwNzIwCnBhcmVudCA1NmJiOTRiMzE4ZTM0MzYwNWM1NGIzMzM2ODVhZjI0NWZiODFlZjI5CmF1dGhvciBISUEgYXVkaXQgPGhpYS1hdWRpdEB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4Njc1MzAgLTA1MDAKY29tbWl0dGVyIEhJQSBhdWRpdCA8aGlhLWF1ZGl0QHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg2NzUzMCAtMDUwMAoKUmV0YWluIGJvdW5kZWQgaXNzdWVkIFBoeXNpY2FsRmlsZSBieXRlIHdpdG5lc3NlcyB3aXRoIGNvbXBsZXRlIG9yaWdpbmFsIGNvbnRyb2xzCg==","bytes":322,"oid":"0625f5ce50d15d9442e49bd4a8ef78227c1c9793","origins":[{"path":"/tmp/hia-runtime-0445-actual-git-objects-3d277954/git-objects.json","record":"parent-0625f5.raw"}],"parents":["56bb94b318e343605c54b333685af245fb81ef29"],"sha256":"3063e59d2e9f4f978c77018e7ad7f0d87a9164c3a0849d0aadfc10ccd50a45d8","tree":"aca92add3f56338b8a534320d739b32fe50e0720"},{"base64":"dHJlZSBiZmNlMmQyZDE4YWIyMDU3M2JhYjhmNDZkNjA1OWIxMzMzNjg1Y2UxCnBhcmVudCAwNzAxN2M4NTc4ZTg2M2UwMTY0MzFkZWJlNGNjMmZiOWMzOTE2MjMzCmF1dGhvciBRaWFuIFFJIDwxMDIxNTkyNDArUHJvZkhlcHRhQHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg3MTYyMiAtMDUwMApjb21taXR0ZXIgUWlhbiBRSSA8MTAyMTU5MjQwK1Byb2ZIZXB0YUB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4NzE2MjIgLTA1MDAKCkFsaWduIEhJQSBzb3VyY2UgcGFpciB3aXRoIGQzNzUgQ29yZSBhbmQgcmVnZW5lcmF0ZSBleGFjdCBzb3VyY2UgY2xvc3VyZQoKUmVnZW5lcmF0ZSB0aGUgb3JpZ2luYWwgc291cmNlLXBhaXIsIHJlZ2lzdHJ5LCBhbmNlc3RyeSBhbmQgQVJNIGNvbnN1bWVyIGJpbmRpbmdzIGFnYWluc3QgdGhlIHB1Ymxpc2hlZCBDb3JlIHRyZWUuIEFjY2VwdCB0aGUgZXhhY3QgY3VycmVudCBmb3JtYWwgd29ya2Zsb3cgdHJpZ2dlciBzaGFwZSB3aGlsZSByZXRhaW5pbmcgYWxsIG9yaWdpbmFsIHByb2ZpbGVzIGFuZCByZWplY3Rpb24gY29udHJvbHMuCgpQcmVzZXJ2ZSBjb21wbGV0ZSBzb3VyY2UgcmVmdXNhbCBhbmQgcHJlZGVjZXNzb3IgY29udHJvbHMsIGFsbCBvcmlnaW5hbCBkZWFkbGluZXMsIGFuZCBzb3VyY2Utb25seSBxdWFsaWZpY2F0aW9uIHNjb3BlLiBUaGUgY29tcGxldGUgb3JpZ2luYWwgcmVjb3ZlcnkgYW5kIDU3NCB0ZXN0IGludm9jYXRpb25zIHBhc3NlZDsgbmF0aXZlLCBpbnN0YWxsZWQtc2VydmljZSBhbmQgcHJvZHVjdCBxdWFsaWZpY2F0aW9uIHJlbWFpbiBzZXBhcmF0ZSBnYXRlcy4=","bytes":821,"oid":"b718ae768519f9e02fa16c65e9174d4e3141a8e6","origins":[{"path":"/tmp/hia-root-runtime-merge0625-review-3d277954/files/config/hia-product-ancestry.json","pin":{"bytes":178915,"git_blob":"3c1dd485722eef53d8baaaa396e2908e09ad936a","sha256":"e587defd6aed72e3f8fe8f09f9b17e6b36d50f4d1c6fc794a1910fc911e7aa40"}}],"parents":["07017c8578e863e016431debe4cc2fb9c3916233"],"sha256":"7539eeea9630fbe545e4726fee36203d02d5e5ca14c5e79f85de506ad7f9f446","tree":"bfce2d2d18ab20573bab8f46d6059b1333685ce1"},{"base64":"dHJlZSA3NWJjNTk0Njk1YzA0ODNjOWUwZDQ2Y2E4ZjRjZGRiMmEyNmI1Y2E3CnBhcmVudCAwMjEwZDBmZmMxNzRiOWFjMDk1ZDBiMzBmYzc4YTlhNzhhYzVkOGMxCmF1dGhvciBISUEgYXVkaXQgPGhpYS1hdWRpdEB1c2Vycy5ub3JlcGx5LmdpdGh1Yi5jb20+IDE3OTg4NjczNDUgLTA1MDAKY29tbWl0dGVyIEhJQSBhdWRpdCA8aGlhLWF1ZGl0QHVzZXJzLm5vcmVwbHkuZ2l0aHViLmNvbT4gMTc5ODg2NzM0NSAtMDUwMAoKUmVjb3ZlciBleGFjdCByZXF1ZXN0LWhpc3RvcnkgRzMgYmFzZWxpbmUgc291cmNlIGZyb20gcHJlc2VydmVkIG9yaWdpbmFsIGlucHV0cwo=","bytes":320,"oid":"56bb94b318e343605c54b333685af245fb81ef29","origins":[{"path":"/tmp/hia-runtime-main0625-review-r71/main/config/hia-product-ancestry.json","pin":{"bytes":176998,"git_blob":"86fb79b256499c384ec2b3444b2bba53541c3cb7","sha256":"cf3df6ee0cfc4c8820e343e0c44f5c037bbaabc97658677c4d803ff27bec623a"}}],"parents":["0210d0ffc174b9ac095d0b30fc78a9a78ac5d8c1"],"sha256":"6eef5390883766175e9b0ad8769fda6d1eac9ef0733e0094f02cf495fbb4264e","tree":"75bc594695c0483c9e0d46ca8f4cddb2a26b5ca7"}],"prefix_order":["b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b","ffcb70b875efc203fd1bbcb6e7b18950c98583c7","4875b2c97140f4762d3c02b24c19e52dfd374ef3","0445f8a66ccfb0612674092d86076587739156a1","36c55cb9092473eef5ebecd9b2eca7b02cceea27","0625f5ce50d15d9442e49bd4a8ef78227c1c9793","b718ae768519f9e02fa16c65e9174d4e3141a8e6","56bb94b318e343605c54b333685af245fb81ef29"],"schema":"hia.exact-ten-prefix-actual-raw.v1"}')
CURRENT_BINDING = {'CORE': '2135f4db66a556ada97772935cb3075f4bfb8227', 'CORE_TREE': 'e1f7449b8b458d88412c97a2b0d1f4129397ff42', 'OLD_CORE': '43f93b153cf2342e11b0e041eac1078a9b9d2107', 'BRANCH': 'codex/hia-runtime-main0445-scheduler-a79e-r1'}
ADDITIONAL_STAGE = '      - name: Check additional current witnesses and retained main source controls\n        env:\n          EXPECTED_RUNTIME: ${{ github.sha }}\n        run: |\n          set -euo pipefail\n          python -I -B runtime/.github/scripts/hia_main_source_controls.py \\\n            --runtime "$GITHUB_WORKSPACE/runtime" --core "$GITHUB_WORKSPACE/Core" \\\n            --generation "$RUNNER_TEMP/hia-cloud-pair/source-pair-generation" \\\n            --output "$RUNNER_TEMP/hia-cloud-pair/main-source-controls" \\\n            --expected-runtime "$EXPECTED_RUNTIME" \\\n            2>&1 | tee "$RUNNER_TEMP/hia-cloud-pair/additional-source-controls.log"\n'



RETAINED_9E = '9e435ebd6971759a70a109badce109fcdc6f5354'
RETAINED_9E_SOURCES = {'.github/scripts/hia_cloud_source_pair.py': {'bytes': 56446, 'sha256': 'f99534b70f01bdade8172f6a5678a9b8247de72350c416cea070fd08d8ac862d', 'git_blob': 'baa1f6c7b9c1c3fa2492d534b1dd459759b2616a'}, '.github/workflows/hia-cloud-source-pair.yml': {'bytes': 8989, 'sha256': 'ea6bdb5ece7aba812ad6337fa695137cfc3067d5de7d3cb71bc1296d6567a5c1', 'git_blob': '4e43ac2025e4534d9fc162f15b00c1780fe64c0e'}, '.github/scripts/hia_cloud_checkout.py': {'bytes': 29579, 'sha256': '2eb54be3496b12a800c02967bad3abee2cf1685e56b4d52671bf99348d2c9612', 'git_blob': '01607d48c42773ab8c43c5e23c20ebf5ca5220d2'}}

def retained_9e_source(path):
    expected = RETAINED_9E_SOURCES.get(path)
    if expected is None:
        raise RuntimeError("unlisted retained 9e source")
    env = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
    def command(*args):
        result = subprocess.run(["git", "--no-replace-objects", "-C", str(ROOT), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=10)
        if result.returncode != 0:
            raise RuntimeError("retained 9e source read failed")
        return result.stdout
    row = command("ls-tree", "-z", RETAINED_9E, "--", path)
    if row != ("100644 blob " + expected["git_blob"] + "\t" + path + "\0").encode():
        raise RuntimeError("retained 9e indexed source differs")
    raw = command("cat-file", "blob", expected["git_blob"])
    actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
              "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if actual != expected:
        raise RuntimeError("retained 9e full source differs")
    return raw

class _RetainedHelperBytes:
    def read_bytes(self):
        return retained_b5_source(".github/scripts/hia_cloud_checkout.py")


OLD = _RetainedHelperBytes()
FILE = ROOT / ".github/scripts/hia_cloud_checkout.py"
D = {"__name__": "_merge_checkout_controls", "__file__": str(FILE)}
exec(compile(retained_9e_source(".github/scripts/hia_cloud_checkout.py"), "retained-9e:" + str(FILE), "exec"), D)
packet = MERGE_PACKET
fixed = {row["oid"]: base64.b64decode(row["base64"], validate=True)
         for row in packet["objects"]}


def current_workflow_projection(raw, helper):
    helper["require"](helper["pin"](raw) == helper["CONFIG"]["workflow_pin"],
                      "current workflow complete bytes differ")
    helper["require"](helper["CONFIG"]["factory"] == CURRENT_BINDING,
                      "current Core/old-Core/branch binding differs")
    text = raw.decode("utf-8")
    addition = ", '" + CURRENT_BINDING["BRANCH"] + "'"
    helper["require"](text.count(addition) == 1
                      and text.count(ADDITIONAL_STAGE) == 1,
                      "exact new branch and additional source stage required")
    helper["require"](text.count(CURRENT_BINDING["CORE"]) == 2
                      and text.count(CURRENT_BINDING["CORE_TREE"]) == 1,
                      "all current Core workflow literals required")
    reverted = text.replace(addition, "", 1).replace(ADDITIONAL_STAGE, "", 1)
    reverted = reverted.replace(CURRENT_BINDING["CORE"],
                                helper["LEGACY_CONFIG"]["factory"]["CORE"])
    reverted = reverted.replace(CURRENT_BINDING["CORE_TREE"],
                                helper["LEGACY_CONFIG"]["factory"]["CORE_TREE"])
    helper["require"](reverted.encode() == retained_b5_source(
        ".github/workflows/hia-cloud-source-pair.yml"),
        "complete workflow inverse to retained b5ef differs")
    return reverted.encode()


def fixture(parents,label):
    raw=('tree 4bb55b6fd915395247ab14ab4fb01ada6c7f32cf\n'+''.join('parent '+p+'\n' for p in parents)+
         'author Inert Fixture <inert@example.invalid> 0 +0000\ncommitter Inert Fixture <inert@example.invalid> 0 +0000\n\nMETADATA FIXTURE ONLY '+label).encode()
    oid=hashlib.sha1(b'commit '+str(len(raw)).encode()+b'\0'+raw).hexdigest();return oid,raw
def pair(parents=None,seed_extra=None):
    cfg=D['CONFIG'];m,mraw=fixture(parents or [cfg['prefix_order'][0],cfg['merge_graph']['extra_parent']],'M')
    h,hraw=fixture([m]+(seed_extra or []),'seed');return {**fixed,m:mraw,h:hraw},h,m
RAWS,HEAD,MERGE=pair();shallow=('\n'.join(D['CONFIG']['merge_graph']['shallow_prefix']+D['CONFIG']['historical_order'])+'\n').encode()
@contextmanager
def configure(config=None,profile=None):
    a,b=D['CONFIG'],D['PROFILE']
    if config is not None:D['CONFIG']=config
    if profile is not None:D['PROFILE']=profile
    try:yield
    finally:D['CONFIG'],D['PROFILE']=a,b
class MergeCheckoutProfileTests(unittest.TestCase):
    def test_actual_eight_raws_and_inert_head_merge_are_complete(self):
        result=D['selected_prefix'](RAWS,HEAD,MERGE);self.assertEqual(len(result),10);self.assertEqual(result[1]['parents'],[packet['prefix_order'][0],packet['graph']['extra_parent']])
    def test_exact_six_shallow_boundaries(self):self.assertEqual(set(D['selected_shallow'](shallow)),set(shallow.decode().splitlines()))
    def test_legacy_five_prefix_remains_original(self):
        cfg=copy.deepcopy(D['LEGACY_CONFIG']);capsule=json.loads((ROOT / CAPSULE).read_bytes());raws={r['oid']:base64.b64decode(r['raw_commit_base64'],validate=True) for r in capsule['commits'] if r['oid'] in cfg['prefix_order']}
        m,mraw=fixture([cfg['prefix_order'][0]],'oldM');h,hraw=fixture([m],'oldseed');raws.update({h:hraw,m:mraw})
        with configure(cfg,D['LEGACY_PROFILE']):
            self.assertEqual(len(D['selected_prefix'](raws,h,m)),5)
            raw=('\n'.join([cfg['prefix_order'][-1]]+cfg['historical_order'])+'\n').encode();self.assertEqual(len(D['selected_shallow'](raw)),4)
    def test_old_verifiers_history_reader_and_budgets_unchanged(self):
        original={n.name:ast.dump(n,include_attributes=False) for n in ast.parse(OLD.read_bytes()).body if isinstance(n,ast.FunctionDef)}
        current={n.name:ast.dump(n,include_attributes=False) for n in ast.parse(FILE.read_bytes()).body if isinstance(n,ast.FunctionDef)}
        self.assertEqual([k for k in original if original[k]!=current[k]],['main'])
        self.assertEqual(D['CONFIG']['historical_order'],D['LEGACY_CONFIG']['historical_order']);self.assertEqual(D['CONFIG']['files'],D['LEGACY_CONFIG']['files'])
    def test_reordered_merge_parents_rejected(self):
        r,h,m=pair(list(reversed([packet['prefix_order'][0],packet['graph']['extra_parent']])))
        with self.assertRaises(RuntimeError):D['selected_prefix'](r,h,m)
    def test_third_merge_parent_rejected(self):
        r,h,m=pair([packet['prefix_order'][0],packet['graph']['extra_parent'],'0'*40])
        with self.assertRaises(RuntimeError):D['selected_prefix'](r,h,m)
    def test_different_second_merge_parent_rejected(self):
        r,h,m=pair([packet['prefix_order'][0],'0'*40])
        with self.assertRaises(RuntimeError):D['selected_prefix'](r,h,m)
    def test_extra_seed_parent_rejected(self):
        r,h,m=pair(seed_extra=[packet['graph']['extra_parent']])
        with self.assertRaises(RuntimeError):D['selected_prefix'](r,h,m)
    def test_missing_and_extra_raw_commits_rejected(self):
        for oid in RAWS:
            with self.subTest(oid=oid):
                r=dict(RAWS);del r[oid]
                with self.assertRaises(RuntimeError):D['selected_prefix'](r,HEAD,MERGE)
        with self.assertRaises(RuntimeError):D['selected_prefix']({**RAWS,'0'*40:b'extra'},HEAD,MERGE)
    def test_each_raw_commit_byte_drift_rejected(self):
        for oid in RAWS:
            with self.subTest(oid=oid):
                with self.assertRaises(RuntimeError):D['selected_prefix']({**RAWS,oid:RAWS[oid]+b'\n'},HEAD,MERGE)
    def test_legacy_prefix_cannot_be_merge_profile(self):
        with self.assertRaises(RuntimeError):D['verify_prefix'](RAWS,HEAD,MERGE)
    def test_unknown_profile_refused(self):
        with configure(profile='unknown'):
            with self.assertRaises(RuntimeError):D['selected_prefix'](RAWS,HEAD,MERGE)
            with self.assertRaises(RuntimeError):D['selected_shallow'](shallow)
    def test_prefix_and_parent_identity_collision_rejected(self):
        with self.assertRaises(RuntimeError):D['selected_prefix'](RAWS,HEAD,HEAD)
    def test_shallow_missing_duplicate_extra_or_wrong_boundary_rejected(self):
        rows=shallow.splitlines()
        for r in (rows[:-1],rows+[rows[0]],rows+['0'.encode()*40],rows[:-1]+[b'0'*40]):
            with self.subTest(rows=r):
                with self.assertRaises(RuntimeError):D['selected_shallow'](b'\n'.join(r)+b'\n')
    def test_shallow_terminator_and_shape_rejected(self):
        for raw in (shallow[:-1],shallow+b'\n',shallow.replace(b'\n',b'\r\n'),shallow.decode()):
            with self.subTest(value=repr(raw)):
                with self.assertRaises(RuntimeError):D['selected_shallow'](raw)
mutations={
 'unknown_configuration_field':lambda c:c.update(extra=True),
 'unknown_prefix':lambda c:c['prefix_order'].append('0'*40),
 'reordered_prefix':lambda c:c['prefix_order'].reverse(),
 'changed_parent_graph':lambda c:c['merge_graph']['parents'][packet['prefix_order'][0]].reverse() or c['merge_graph']['parents'][packet['prefix_order'][0]].append('0'*40),
 'changed_capsule_anchor':lambda c:c.update(capsule_anchor='0'*40),
 'changed_shallow_frontier':lambda c:c['merge_graph']['shallow_prefix'].reverse(),
 'extra_fixed_commit':lambda c:c['fixed_commits'].update({'0'*40:{}}),
 'changed_historical_order':lambda c:c['historical_order'].reverse(),
 'changed_historical_blob':lambda c:c['files'][0].update(sha256='0'*64),
 'changed_historical_commit':lambda c:c['fixed_commits'][c['historical_order'][0]].update(bytes=1),
}
def refusal(fn):
    def test(self):
        c=copy.deepcopy(D['CONFIG']);fn(c)
        with configure(c):
            with self.assertRaises(RuntimeError):D['selected_prefix'](RAWS,HEAD,MERGE)
    return test
for name,fn in mutations.items():setattr(MergeCheckoutProfileTests,'test_refuse_'+name,refusal(fn))



class CurrentCheckoutBindingsTests(unittest.TestCase):
    def test_current_workflow_has_complete_b5ef_and_full_history_inverses(self):
        raw = retained_9e_source(".github/workflows/hia-cloud-source-pair.yml")
        retained = current_workflow_projection(raw, D)
        original_branch = ", '" + D["LEGACY_CONFIG"]["factory"]["BRANCH"] + "'"
        self.assertEqual(retained.decode().count(FETCH_STEP), 1)
        reverted = retained.decode().replace(original_branch, "", 1).replace(FETCH_STEP, "", 1)
        reverted = reverted.replace("          fetch-depth: 5\n", "          fetch-depth: 0\n", 1)
        self.assertEqual(reverted, LEGACY_WORKFLOW)
        workflow = yaml.safe_load(raw)
        generate = workflow["jobs"]["generate"]
        self.assertEqual(generate["timeout-minutes"], 15)
        self.assertEqual(generate["steps"][0]["with"]["fetch-depth"], 5)
        self.assertIs(generate["steps"][0]["with"]["persist-credentials"], False)
        names = [item["name"] for item in generate["steps"]]
        self.assertLess(names.index("Run explicit public generators with original lifecycle owner"),
                        names.index("Check additional current witnesses and retained main source controls"))
        self.assertLess(names.index("Check additional current witnesses and retained main source controls"),
                        names.index("Retain every original owner, source row and generated output"))

    def test_rehashed_workflow_cannot_change_stage_branch_core_or_original_body(self):
        raw = retained_9e_source(".github/workflows/hia-cloud-source-pair.yml")
        branch = (", '" + CURRENT_BINDING["BRANCH"] + "'").encode()
        changes = [
            raw.replace(ADDITIONAL_STAGE.encode(), b"", 1),
            raw.replace(ADDITIONAL_STAGE.encode(), ADDITIONAL_STAGE.encode() * 2, 1),
            raw.replace(branch, branch * 2, 1),
            raw.replace(CURRENT_BINDING["CORE"].encode(), b"0" * 40, 1),
            raw.replace(CURRENT_BINDING["CORE_TREE"].encode(), b"0" * 40, 1),
            raw.replace(b"timeout-minutes: 15", b"timeout-minutes: 16", 1),
            raw.replace(b"persist-credentials: false", b"persist-credentials: true", 1),
            raw.replace(b"--no-write-fetch-head", b"--write-fetch-head", 1),
        ]
        for changed in changes:
            with self.subTest(sha256=hashlib.sha256(changed).hexdigest()):
                self.assertNotEqual(changed, raw)
                cfg = copy.deepcopy(D["CONFIG"]); cfg["workflow_pin"] = D["pin"](changed)
                with configure(cfg):
                    with self.assertRaises(RuntimeError):
                        current_workflow_projection(changed, D)

    def test_current_factory_requires_exact_core_branch_and_parent_equality(self):
        raw = retained_9e_source(".github/scripts/hia_cloud_source_pair.py")
        values = D["factory_constants"](raw)
        self.assertEqual({key: values[key] for key in CURRENT_BINDING}, CURRENT_BINDING)
        for key in CURRENT_BINDING:
            changed = raw.replace(repr(values[key]).encode(), repr("foreign-" + values[key]).encode())
            if changed == raw:
                changed = raw.replace(('"' + values[key] + '"').encode(),
                                      ('"foreign-' + values[key] + '"').encode())
            self.assertNotEqual(changed, raw)
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                D["factory_constants"](changed)
        changed = raw + b"\nBASE = '" + values["BASE"].encode() + b"'\n"
        with self.assertRaises(RuntimeError):
            D["factory_constants"](changed)

    def test_retained_git_source_reader_requires_exact_row_bytes_and_zero_return(self):
        from unittest import mock
        from types import SimpleNamespace
        path = ".github/workflows/hia-cloud-source-pair.yml"
        original = retained_b5_source(path)
        expected = RETAINED_B5_SOURCES[path]
        row = ("100644 blob " + expected["git_blob"] + "\t" + path + "\0").encode()
        def response(raw, code=0):
            return SimpleNamespace(returncode=code, stdout=raw, stderr=b"")
        with mock.patch.object(subprocess, "run", side_effect=[response(row), response(original)]) as call:
            self.assertEqual(retained_b5_source(path), original)
            self.assertEqual(call.call_count, 2)
            for args, kwargs in call.call_args_list:
                self.assertEqual(args[0][:4], ["git", "--no-replace-objects", "-C", str(ROOT)])
                self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")
                self.assertEqual(kwargs["timeout"], 10)
        cases = [
            [response(row, 1)],
            [response(row.replace(b"100644", b"100755", 1))],
            [response(row.replace(b"\t", b"\tforeign/", 1))],
            [response(row), response(original + b"\n")],
            [response(row), response(original, 1)],
        ]
        for records in cases:
            with self.subTest(records=len(records)), mock.patch.object(subprocess, "run", side_effect=records):
                with self.assertRaises(RuntimeError):
                    retained_b5_source(path)

    def test_unlisted_retained_input_is_refused_before_any_git_call(self):
        from unittest import mock
        with mock.patch.object(subprocess, "run", side_effect=AssertionError("unexpected Git")):
            with self.assertRaisesRegex(RuntimeError, "unlisted"):
                retained_b5_source("foreign")

    def test_legacy_configuration_stays_distinct_from_current_merge(self):
        self.assertEqual(D["PROFILE"], D["MERGE_PROFILE"])
        self.assertNotEqual(D["PROFILE"], D["LEGACY_PROFILE"])
        self.assertIsNot(D["CONFIG"], D["LEGACY_CONFIG"])
        self.assertEqual(D["LEGACY_CONFIG"]["factory"]["CORE"],
                         "43f93b153cf2342e11b0e041eac1078a9b9d2107")
        self.assertEqual(D["CONFIG"]["factory"]["OLD_CORE"],
                         D["LEGACY_CONFIG"]["factory"]["CORE"])
        self.assertEqual(D["CONFIG"]["factory"], CURRENT_BINDING)
        self.assertEqual(D["CONFIG"]["files"], D["LEGACY_CONFIG"]["files"])
        self.assertEqual(D["CONFIG"]["historical_order"], D["LEGACY_CONFIG"]["historical_order"])


if __name__ == "__main__":
    unittest.main()
