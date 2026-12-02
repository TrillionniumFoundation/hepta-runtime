"""Source contract for the current exact-HEAD and PR-merge Rust CI lanes.

These offline assertions check workflow configuration, not a GitHub runner or
native-runtime execution result. Runtime behavior has its own Rust regressions.
"""

from pathlib import Path
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import textwrap
from types import SimpleNamespace
import unittest

from local_qualification import CHECKS, NEXTEST_VERSION, RUST_VERSION


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
COMMON_WORKFLOW = WORKFLOW.with_name("hia-common-native-integration.yml")
COMMON_TUPLE = WORKFLOW.parents[1] / "hia-common-source-tuple.json"
COMMON_SELECTOR = WORKFLOW.parents[1] / "scripts/hia_common_candidate.py"
GUARD_SUITES = (
    "test_runtime_ci_contract.py",
    "test_source_byte_boundary.py",
    "test_qualification_path_fence.py",
    "test_local_qualification.py",
)


class RuntimeCiContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = WORKFLOW.read_text(encoding="utf-8")
        cls.lanes = {}
        for job in ("runtime-head-ci", "runtime-merge-ci"):
            match = re.search(
                rf"^  {job}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
                cls.source,
                re.MULTILINE | re.DOTALL,
            )
            if match is None:
                raise AssertionError(f"required CI lane missing: {job}")
            cls.lanes[job] = match.group(1)

    def test_main_and_hia_branches_trigger_push_and_pull_request_ci(self):
        for event in ("push", "pull_request"):
            match = re.search(
                rf"^  {event}:\n    branches:\n((?:      .*\n)+)",
                self.source,
                re.MULTILINE,
            )
            self.assertIsNotNone(match, event)
            self.assertIn("      - main\n", match.group(1), event)
            self.assertIn("      - 'hia/**'\n", match.group(1), event)
        self.assertNotIn("continue-on-error: true", self.source)

    def test_head_is_checkout_bound_before_rust(self):
        source = self.lanes["runtime-head-ci"]
        self.assertIn("persist-credentials: false", source)
        self.assertIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", source)
        identity = 'test "$(git rev-parse HEAD)" = "$EXPECTED_HEAD_SHA"'
        self.assertIn(identity, source)
        self.assertLess(source.index(identity), source.index("- name: Install pinned Rust toolchain"))

    def test_merge_is_independently_checkout_bound(self):
        source = self.lanes["runtime-merge-ci"]
        self.assertIn("if: github.event_name == 'pull_request'", source)
        self.assertIn("persist-credentials: false", source)
        self.assertIn("ref: ${{ github.sha }}", source)
        identity = 'test "$(git rev-parse HEAD)" = "$EXPECTED_MERGE_SHA"'
        self.assertIn(identity, source)
        self.assertIn('test "$EXPECTED_MERGE_SHA" != "$EXPECTED_HEAD_SHA"', source)
        self.assertLess(source.index(identity), source.index("- name: Install pinned Rust toolchain"))

    def test_each_lane_keeps_locked_feature_matrix_and_isolated_tests(self):
        self.assertEqual(RUST_VERSION, "1.95.0")
        self.assertEqual(NEXTEST_VERSION, "0.9.137")
        for name, source in self.lanes.items():
            with self.subTest(lane=name):
                commands = " ".join(source.replace("\\\n", " ").split())
                for required in (
                    "runs-on: ubuntu-24.04",
                    f"rustup toolchain install {RUST_VERSION} --profile minimal",
                    f"rustup component add rustfmt clippy --toolchain {RUST_VERSION}",
                    f"cargo install --locked --version '={NEXTEST_VERSION}' cargo-nextest",
                    "cargo fmt --all -- --check",
                    "cargo build --locked --all-features --release --bins --examples",
                ):
                    self.assertIn(required, commands)
                for feature in ("--all-features", "--no-default-features"):
                    self.assertIn(f"cargo check --locked --all-targets {feature}", commands)
                    self.assertIn(f"cargo clippy --locked --all-targets {feature} -- -D warnings", commands)
                    self.assertIn(
                        f"cargo nextest run --locked --all-targets {feature} "
                        "--test-threads 1 --retries 0 --no-fail-fast",
                        commands,
                    )

    def test_guard_regressions_run_in_each_lane(self):
        for lane, source in self.lanes.items():
            for name in GUARD_SUITES:
                with self.subTest(lane=lane, suite=name):
                    command = f"/usr/bin/python3 -B -m unittest discover -s scripts -p '{name}' -v"
                    self.assertEqual(source.count(command), 1)

    def test_local_runner_keeps_both_feature_modes_and_zero_retries(self):
        commands = [command for _name, command in CHECKS]
        for feature in ("--all-features", "--no-default-features"):
            self.assertIn(("cargo", "check", "--locked", "--all-targets", feature), commands)
            self.assertIn(("cargo", "clippy", "--locked", "--all-targets", feature, "--", "-D", "warnings"), commands)
            self.assertIn(
                ("cargo", "nextest", "run", "--locked", "--all-targets", feature,
                 "--test-threads", "1", "--retries", "0", "--no-fail-fast"),
                commands,
            )
        self.assertFalse(any(command[:2] == ("cargo", "test") for command in commands))


class CommonNativeCandidateContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = COMMON_WORKFLOW.read_text(encoding="utf-8")
        name = "      - name: Require both finalized native source and distribution commit pins\n"
        if cls.source.count(name) != 1:
            raise AssertionError("one original candidate pin admission step is required")
        cls.pin_step = cls.source.split(name, 1)[1].split("\n      - name: ", 1)[0]
        cls.pin_script = textwrap.dedent(cls.pin_step.split("        run: |\n", 1)[1])
        spec = importlib.util.spec_from_file_location("hia_common_candidate", COMMON_SELECTOR)
        cls.selector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.selector)

    def tuple_contract(self, source="1" * 40, distribution="2" * 40,
                       catalog_sha=None):
        return {"schema": "hepta.runtime.common-native-source-tuple.v1", "target": "linux-x86_64",
            "current": {"hepta_source": {"commit": source, "tree": "3" * 40,
                "catalog_sha256": catalog_sha or hashlib.sha256(b"catalog").hexdigest()},
                "bootstrap_distribution": {"commit": distribution, "tree": "4" * 40,
                    "parent": source} if distribution else None},
            "historical_references": [{"hepta_source_commit": "5" * 40,
                "bootstrap_distribution_commit": "6" * 40}]}

    def run_pin_gate(self, event, requested_source, requested_distribution,
                     frozen_source="1" * 40, frozen_distribution="2" * 40,
                     catalog_sha=None, expected_runtime=None):
        with tempfile.TemporaryDirectory(prefix="hia-candidate-pins-") as temporary:
            root = Path(temporary)
            (root / ".github/scripts").mkdir(parents=True)
            (root / "src/mcp").mkdir(parents=True)
            (root / "src/mcp/hia_tool_catalog.json").write_bytes(b"catalog")
            (root / ".github/scripts/hia_common_candidate.py").write_bytes(COMMON_SELECTOR.read_bytes())
            (root / ".github/hia-common-source-tuple.json").write_text(json.dumps(
                self.tuple_contract(frozen_source, frozen_distribution, catalog_sha)), encoding="utf-8")
            def git(*args):
                return subprocess.check_output(("git", "-C", str(root), *args), stderr=subprocess.PIPE)
            git("init", "--quiet")
            git("add", ".github", "src")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "--quiet", "--message", "Source tuple fixture")
            runtime = git("rev-parse", "HEAD").decode().strip()
            (root / "hia-common-stage").mkdir()
            output = root / "github-env"
            env = dict(os.environ, HIA_TRIGGER_EVENT=event,
                       REQUESTED_SOURCE_SHA=requested_source,
                       REQUESTED_DISTRIBUTION_SHA=requested_distribution,
                       RUNTIME_SOURCE_SHA=expected_runtime or runtime,
                       GITHUB_WORKSPACE=str(root), RUNNER_TEMP=str(root), GITHUB_ENV=str(output))
            result = subprocess.run(("/bin/bash", "--noprofile", "--norc", "-c", self.pin_script),
                                    cwd=root, env=env, capture_output=True, text=True,
                                    timeout=5, check=False)
            self.assertFalse((root / "unexpected-execution").exists())
            self.admission = json.loads((root / "hia-common-stage/source-tuple-admission.json").read_bytes())
            written = output.read_text(encoding="utf-8") if output.exists() else ""
            return result, written

    def test_unified_and_source_integration_pushes_reach_common_qualification(self):
        trigger = self.source.split("  push:\n", 1)[1].split("  pull_request:\n", 1)[0]
        for branch in ("codex/hia-native-helper-runtime-*", "codex/hia-three-loop-*",
                       "codex/hia-runtime-unified-*", "codex/hia-native-final-integration-*"):
            self.assertIn(f"      - '{branch}'\n", trigger)
        self.assertIn("      - main\n", trigger)
        self.assertIn("      - 'codex/hia-*'\n", trigger)
        pull_request = self.source.split("  pull_request:\n", 1)[1].split("  workflow_dispatch:\n", 1)[0]
        for path in (".github/hia-common-source-tuple.json", ".github/scripts/hia_common_candidate.py",
                     ".github/workflows/hia-runtime-native.yml", ".github/workflows/hia-runtime-original-shard.yml",
                     "src/**", "native/**", "scripts/**", "tests/**", "Cargo.toml", "Cargo.lock"):
            self.assertIn(f"      - '{path}'\n", pull_request)

    def test_manual_inputs_are_required_data_and_admitted_before_checkout(self):
        inputs = self.source.split("  workflow_dispatch:\n", 1)[1].split("\npermissions:", 1)[0]
        for name in ("source_sha", "distribution_sha"):
            self.assertIn("required: true", inputs.split(f"      {name}:\n", 1)[1])
            self.assertIn(f"REQUESTED_{'SOURCE' if name == 'source_sha' else 'DISTRIBUTION'}_SHA: "
                          "${{ inputs." + name + " }}", self.pin_step)
        self.assertEqual(inputs.count("required: true"), 2)
        self.assertEqual(inputs.count("type: string"), 2)
        self.assertNotIn("default:", inputs)
        self.assertNotIn("${{", self.pin_script)
        self.assertLess(self.source.index("        id: pins\n"),
                        self.source.index("      - name: Checkout the frozen Hepta source F\n"))

    def test_manual_dispatch_publishes_only_its_two_exact_pins(self):
        result, written = self.run_pin_gate("workflow_dispatch", "a" * 40, "b" * 40)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, f"HEPTA_SOURCE_SHA={'a' * 40}\n"
                         f"HEPTA_BOOTSTRAP_DISTRIBUTION_SHA={'b' * 40}\n")
        self.assertEqual(self.admission["selection"]["classification"], "explicit_manual_tuple")
        self.assertFalse(self.admission["qualification_executed"])
        self.assertEqual(self.admission["installed_acceptance"]["status"], "NOT_RUN")

    def test_missing_or_noncanonical_manual_pins_never_fall_back(self):
        invalid = ("", "a" * 39, "a" * 41, "A" * 40, "main",
                   "a" * 40 + "\nUNREVIEWED=1", "$(touch unexpected-execution)",
                   "`touch unexpected-execution`")
        for value in invalid:
            for source, distribution in ((value, "b" * 40), ("a" * 40, value)):
                with self.subTest(source=source, distribution=distribution):
                    result, written = self.run_pin_gate("workflow_dispatch", source, distribution)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("HOLD:", result.stderr)
                    self.assertEqual(written, "")
        result, written = self.run_pin_gate("workflow_dispatch", "a" * 40, "a" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(written, "")

    def test_automatic_events_preserve_the_frozen_tuple(self):
        for event in ("push", "pull_request"):
            with self.subTest(event=event):
                result, written = self.run_pin_gate(event, "$(touch unexpected-execution)", "b" * 40)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(written, f"HEPTA_SOURCE_SHA={'1' * 40}\n"
                                 f"HEPTA_BOOTSTRAP_DISTRIBUTION_SHA={'2' * 40}\n")
                result, written = self.run_pin_gate(event, "a" * 40, "b" * 40,
                                                   frozen_source="1" * 40,
                                                   frozen_distribution="1" * 40)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(written, "")

    def test_missing_current_distribution_cannot_fall_back_to_historical_or_manual_pins(self):
        for event in ("push", "pull_request"):
            with self.subTest(event=event):
                result, written = self.run_pin_gate(event, "5" * 40, "6" * 40,
                                                   frozen_distribution=None)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(written, "")
                self.assertEqual(self.admission["status"], "HOLD")
                self.assertEqual(self.admission["selection"]["classification"], "current_candidate")
                self.assertEqual(self.admission["selection"]["hepta_source"]["commit"], "1" * 40)
                self.assertIsNone(self.admission["selection"]["bootstrap_distribution"])
                self.assertIn("current_source_has_no_published_bootstrap_distribution",
                              self.admission["blockers"])

    def test_catalog_difference_and_absent_distribution_are_both_retained(self):
        result, written = self.run_pin_gate("push", "", "", frozen_distribution=None,
                                           catalog_sha="7" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(written, "")
        self.assertEqual(set(self.admission["blockers"]), {
            "current_source_has_no_published_bootstrap_distribution",
            "current_hepta_and_runtime_catalog_bytes_differ"})

    def test_manual_historical_tuple_has_distinct_scope(self):
        result, _ = self.run_pin_gate("workflow_dispatch", "5" * 40, "6" * 40,
                                     frozen_distribution=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.admission["selection"]["classification"], "historical_reference")
        self.assertEqual(self.admission["installed_acceptance"]["status"], "NOT_RUN")

    def test_wrong_runtime_commit_refuses_before_selecting_dependencies(self):
        result, written = self.run_pin_gate("push", "", "", expected_runtime="8" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(written, "")
        self.assertIsNone(self.admission["selection"])

    def test_current_distribution_requires_reviewed_tree_and_exact_source_parent(self):
        for field, value in (("tree", None), ("parent", "8" * 40), ("commit", "1" * 40)):
            with self.subTest(field=field):
                document = self.tuple_contract()
                document["current"]["bootstrap_distribution"][field] = value
                with self.assertRaises(ValueError):
                    self.selector.contract(json.dumps(document))

    def test_checked_in_current_and_historical_sources_are_independent(self):
        document = self.selector.contract(COMMON_TUPLE.read_bytes())
        current = document["current"]["hepta_source"]["commit"]
        self.assertTrue(all(row["hepta_source_commit"] != current
                            for row in document["historical_references"]))

    def test_identity_admission_cannot_claim_installed_execution(self):
        self.assertIn('"installed_native_qualified": False', self.source)
        self.assertIn('"current_candidate_qualified": all(value == "success"', self.source)
        self.assertIn('selection.get("classification") == "current_candidate"', self.source)
        self.assertIn("--distribution-root", self.source)
        self.assertIn("source-tuple-checkouts.json", self.source)

    def test_actual_distribution_parent_and_checked_out_trees_are_required(self):
        with tempfile.TemporaryDirectory(prefix="hia-candidate-checkouts-") as temporary:
            root = Path(temporary)
            runtime, hepta, distribution = (root / name for name in ("runtime", "hepta", "distribution"))
            def git(where, *args):
                return subprocess.check_output(("git", "-C", str(where),
                    "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args),
                    stderr=subprocess.PIPE).decode().strip()
            for folder, catalog in ((runtime, "src/mcp/hia_tool_catalog.json"),
                                    (distribution, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")):
                (folder / catalog).parent.mkdir(parents=True)
                (folder / catalog).write_bytes(b"catalog")
                git(folder, "init", "--quiet")
                git(folder, "add", ".")
                git(folder, "commit", "--quiet", "--message", "Source fixture")
            source_commit = git(distribution, "rev-parse", "HEAD")
            git(distribution, "worktree", "add", "--quiet", "--detach", str(hepta), source_commit)
            (distribution / "added-bootstrap").write_bytes(b"bootstrap")
            git(distribution, "add", "added-bootstrap")
            git(distribution, "commit", "--quiet", "--message", "Distribution fixture")
            distribution_commit = git(distribution, "rev-parse", "HEAD")
            selection = {"schema": "hepta.runtime.common-native-tuple-admission.v1", "status": "ADMITTED",
                "runtime_source": self.selector.identity(runtime, git(runtime, "rev-parse", "HEAD")),
                "selection": {"classification": "current_candidate",
                    "hepta_source": {**self.selector.identity(hepta, source_commit),
                        "catalog_sha256": hashlib.sha256(b"catalog").hexdigest()},
                    "bootstrap_distribution": {**self.selector.identity(distribution, distribution_commit),
                        "parent": source_commit}},
                "runtime_catalog_sha256": hashlib.sha256(b"catalog").hexdigest(),
                "tuple_contract_sha256": "9" * 64, "installed_acceptance": {"status": "NOT_RUN"}}
            selection_path = root / "selection.json"
            selection_path.write_text(json.dumps(selection), encoding="utf-8")
            args = SimpleNamespace(selection=selection_path, runtime_source=runtime,
                hepta=hepta, distribution_root=distribution, output=root / "verified.json")
            self.assertEqual(self.selector.verify(args), 0)
            actual = json.loads(args.output.read_bytes())
            self.assertEqual(actual["bootstrap_distribution"]["parent"], source_commit)
            self.assertFalse(actual["qualification_executed"])
            self.assertEqual(actual["installed_acceptance"]["status"], "NOT_RUN")
            for kind in ("wrong_tree", "grandchild"):
                with self.subTest(kind=kind):
                    bad = json.loads(json.dumps(selection))
                    if kind == "wrong_tree":
                        bad["selection"]["hepta_source"]["tree"] = "1" * 40
                    else:
                        git(distribution, "commit", "--quiet", "--allow-empty", "--message", "Extra child")
                        bad["selection"]["bootstrap_distribution"]["commit"] = git(distribution, "rev-parse", "HEAD")
                    selection_path.write_text(json.dumps(bad), encoding="utf-8")
                    args.output = root / (kind + ".json")
                    with self.assertRaises(ValueError):
                        self.selector.verify(args)
                    self.assertFalse(args.output.exists())


    def generated_catalog_fixture(self, root, generated=b"catalog", fail=False):
        runtime, source = root / "runtime", root / "hepta"
        for folder in (runtime, source):
            folder.mkdir()
        (runtime / "src/mcp").mkdir(parents=True)
        (runtime / "src/mcp/hia_tool_catalog.json").write_bytes(b"catalog")
        (source / "tools").mkdir()
        (source / "docs").mkdir()
        (source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").write_bytes(b"catalog")
        (source / "docs/HIA_AGENT_NATIVE_RUNTIME_CONTRACT.md").write_text("source contract")
        (source / "tools/hia_retained_proof_method.py").write_text("CATALOG = " + repr(generated) + "\n")
        author = (
            "from pathlib import Path\n"
            "from tools.hia_retained_proof_method import CATALOG\n"
            "root = Path(__file__).resolve().parents[1]\n"
            "assert (root/'docs/HIA_AGENT_NATIVE_RUNTIME_CONTRACT.md').read_text() == 'source contract'\n"
            "(root/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').write_bytes(CATALOG)\n"
            "(root/'docs/author-only-output').write_text('isolated')\n"
        )
        if fail:
            author += "raise RuntimeError('fixture author failure')\n"
        (source / "tools/generate_hia_agent_native_contract.py").write_text(author)
        def git(where, *arguments):
            return subprocess.check_output(("git", "-C", str(where),
                "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *arguments),
                stderr=subprocess.PIPE).decode().strip()
        for folder in (runtime, source):
            git(folder, "init", "--quiet")
            git(folder, "add", ".")
            git(folder, "commit", "--quiet", "--message", "Catalog fixture")
        source_identity = self.selector.identity(source, git(source, "rev-parse", "HEAD"))
        runtime_identity = self.selector.identity(runtime, git(runtime, "rev-parse", "HEAD"))
        selection = {"status": "ADMITTED", "runtime_source": runtime_identity,
            "runtime_catalog_sha256": hashlib.sha256(b"catalog").hexdigest(),
            "selection": {"hepta_source": {**source_identity,
                "catalog_sha256": hashlib.sha256(b"catalog").hexdigest()}}}
        selected = root / "selection.json"
        selected.write_text(json.dumps(selection))
        return SimpleNamespace(selection=selected, runtime_source=runtime, hepta=source,
                               output=root / "generation.json")

    def test_generator_reproduces_catalog_without_mutating_either_checkout(self):
        with tempfile.TemporaryDirectory(prefix="hia-generator-matched-") as temporary:
            args = self.generated_catalog_fixture(Path(temporary))
            self.assertEqual(self.selector.catalog(args), 0)
            report = json.loads(args.output.read_bytes())
            self.assertEqual(report["status"], "BYTES_MATCHED")
            self.assertEqual(report["catalog_sha256"], hashlib.sha256(b"catalog").hexdigest())
            self.assertEqual(set(report["author_inputs_sha256"]), set(self.selector.CATALOG_AUTHOR_INPUTS))
            self.assertFalse(report["qualification_executed"])
            self.assertFalse(report["installed_acceptance"])
            for checkout in (args.hepta, args.runtime_source):
                self.assertEqual(self.selector.git(checkout, "status", "--porcelain"), b"")
            self.assertFalse((args.hepta / "docs/author-only-output").exists())

    def test_generator_drift_and_execution_failure_are_retained_holds(self):
        for generated, fail, reason in ((b"foreign", False, "generated catalog bytes differ"),
                                        (b"catalog", True, "catalog generator failed")):
            with self.subTest(generated=generated, fail=fail):
                with tempfile.TemporaryDirectory(prefix="hia-generator-held-") as temporary:
                    args = self.generated_catalog_fixture(Path(temporary), generated, fail)
                    self.assertEqual(self.selector.catalog(args), 1)
                    report = json.loads(args.output.read_bytes())
                    self.assertEqual(report["status"], "HOLD")
                    self.assertTrue(any(reason in item for item in report["blockers"]))
                    self.assertFalse(report["qualification_executed"])

    def test_modified_author_source_is_refused_before_execution(self):
        with tempfile.TemporaryDirectory(prefix="hia-generator-modified-") as temporary:
            args = self.generated_catalog_fixture(Path(temporary))
            (args.hepta / "tools/hia_retained_proof_method.py").write_text("raise RuntimeError('unbound')\n")
            self.assertEqual(self.selector.catalog(args), 1)
            report = json.loads(args.output.read_bytes())
            self.assertEqual(report["status"], "HOLD")
            self.assertTrue(any("modified tracked source" in item for item in report["blockers"]))
            self.assertNotIn("author_inputs_sha256", report)

    def test_catalog_generation_is_required_before_runtime_and_native_builds(self):
        generation = self.source.index("- name: Reproduce the shared catalog from the exact source generator")
        self.assertLess(self.source.index("- name: Install external qualification prerequisites"), generation)
        self.assertLess(generation, self.source.index("- name: Build the exact Runtime candidate"))
        prebuild = self.source.split("      - name: Construct all native qualification tools", 1)[1]
        prebuild = prebuild.split("\n      - name: ", 1)[0]
        self.assertIn("steps.catalog.outcome == 'success'", prebuild)
        self.assertIn("CATALOG_OUTCOME: ${{ steps.catalog.outcome }}", self.source)
        self.assertIn('"DISTRIBUTION", "CATALOG", "DEPENDENCIES"', self.source)

    def test_selected_tuple_keeps_distribution_execution_and_budget_gates(self):
        for required in (
            "ref: ${{ env.HEPTA_SOURCE_SHA }}",
            "ref: ${{ env.HEPTA_BOOTSTRAP_DISTRIBUTION_SHA }}",
            "cmp src/mcp/hia_tool_catalog.json hia-source/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
            '--expected-hepta-source "$HEPTA_SOURCE_SHA"',
            '--expected-distribution "$HEPTA_BOOTSTRAP_DISTRIBUTION_SHA"',
            "Actual sixty-phase native cold replay with unchanged 180 plus 3 budget",
            '"cold_wall_seconds": 180, "cold_cleanup_seconds": 3',
            '"ordinary_release_wall_seconds": 1800',
            "--timeout-seconds 1800",
            "ActualExternalObserverControls -v",
        ):
            self.assertIn(required, self.source)
        self.assertNotIn("continue-on-error: true", self.source)

    def test_authorized_observer_is_explicit_and_requires_actual_controls(self):
        controls = self.source.split("        id: execution_controls\n", 1)[1].split("\n      - name: ", 1)[0]
        self.assertIn("ActualExternalObserverControls -v", controls)
        self.assertIn("python -I -B tests/test_hia_native_authorized_trace.py -v", controls)
        self.assertIn("HIA_NATIVE_AUTHORIZED_TRACE_EVIDENCE:", controls)
        self.assertEqual(self.source.count("--authorized-tracer"), 4)
        for stage in ("prebuild", "cold", "post", "release"):
            self.assertIn('--source-commit "$HEPTA_SOURCE_SHA" --stage ' + stage + " --authorized-tracer", self.source)
        prebuild = self.source.split("        id: prebuild\n", 1)[1].split("\n      - name: ", 1)[0]
        self.assertIn("steps.execution_controls.outcome == 'success'", prebuild)


if __name__ == "__main__":
    unittest.main()
