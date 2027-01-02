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


class ExactCheckoutProfileTests(unittest.TestCase):
    def setUp(self):
        import importlib.util
        from copy import deepcopy
        from unittest import mock
        spec = importlib.util.spec_from_file_location("_exact_checkout_controls", ROOT / ".github/scripts/hia_cloud_checkout.py")
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)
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
        raw = (ROOT / ".github/workflows/hia-cloud-source-pair.yml").read_bytes()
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
        raw = (ROOT / ".github/scripts/hia_cloud_source_pair.py").read_bytes()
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


if __name__ == "__main__":
    unittest.main()
