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
                     catalog_sha=None, expected_runtime=None, profile=None,
                     installed_candidate=None):
        with tempfile.TemporaryDirectory(prefix="hia-candidate-pins-") as temporary:
            root = Path(temporary)
            (root / ".github/scripts").mkdir(parents=True)
            (root / "src/mcp").mkdir(parents=True)
            (root / "src/mcp/hia_tool_catalog.json").write_bytes(b"catalog")
            (root / ".github/scripts/hia_common_candidate.py").write_bytes(COMMON_SELECTOR.read_bytes())
            document = self.tuple_contract(frozen_source, frozen_distribution, catalog_sha)
            if profile is not None:
                document["schema"] = "hepta.runtime.common-native-source-tuple.v2"
                document["profile"] = profile
                if installed_candidate is None:
                    installed_candidate = {"schema": "hepta.runtime.current-native-candidate.v1",
                        "profile": self.selector.CURRENT_PROFILE, "target": "linux-x86_64",
                        "hepta": {"commit": frozen_distribution, "tree": "4" * 40,
                            "catalog_sha256": document["current"]["hepta_source"]["catalog_sha256"]}}
                if installed_candidate is not False:
                    (root / self.selector.CURRENT_CANDIDATE_PATH).write_text(
                        json.dumps(installed_candidate), encoding="utf-8")
            (root / ".github/hia-common-source-tuple.json").write_text(
                json.dumps(document), encoding="utf-8")
            def git(*args):
                return subprocess.check_output(("git", "-C", str(root), *args), stderr=subprocess.PIPE)
            git("init", "--quiet")
            git("add", ".github", "src")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "--quiet", "--message", "Source tuple fixture")
            runtime = git("rev-parse", "HEAD").decode().strip()
            (root / "hia-common-stage").mkdir()
            output = root / "github-env"
            route_output = root / "github-output"
            env = dict(os.environ, HIA_TRIGGER_EVENT=event,
                       REQUESTED_SOURCE_SHA=requested_source,
                       REQUESTED_DISTRIBUTION_SHA=requested_distribution,
                       RUNTIME_SOURCE_SHA=expected_runtime or runtime,
                       GITHUB_WORKSPACE=str(root), RUNNER_TEMP=str(root), GITHUB_ENV=str(output),
                       GITHUB_OUTPUT=str(route_output))
            result = subprocess.run(("/bin/bash", "--noprofile", "--norc", "-c", self.pin_script),
                                    cwd=root, env=env, capture_output=True, text=True,
                                    timeout=5, check=False)
            self.assertFalse((root / "unexpected-execution").exists())
            self.admission = json.loads((root / "hia-common-stage/source-tuple-admission.json").read_bytes())
            written = output.read_text(encoding="utf-8") if output.exists() else ""
            self.route_output = route_output.read_text() if route_output.exists() else ""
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


    def test_explicit_current_profile_requires_the_matching_installed_definition(self):
        profile = self.selector.CURRENT_PROFILE
        for event in ("push", "pull_request", "workflow_dispatch"):
            with self.subTest(event=event):
                result, written = self.run_pin_gate(event, "1" * 40, "2" * 40, profile=profile)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.admission["selection"]["qualification_profile"], profile)
                self.assertIn("qualification_profile=" + profile + "\n", self.route_output)
                self.assertIn("HEPTA_BOOTSTRAP_DISTRIBUTION_SHA=" + "2" * 40, written)
                self.assertEqual(self.admission["current_candidate_binding"]["candidate"]["hepta"],
                    {"commit": "2" * 40, "tree": "4" * 40,
                     "catalog_sha256": hashlib.sha256(b"catalog").hexdigest()})
                self.assertFalse(self.admission["qualification_executed"])

    def test_current_profile_rejects_missing_or_inconsistent_installed_candidate(self):
        base = {"schema": "hepta.runtime.current-native-candidate.v1",
            "profile": self.selector.CURRENT_PROFILE, "target": "linux-x86_64",
            "hepta": {"commit": "2" * 40, "tree": "4" * 40,
                "catalog_sha256": hashlib.sha256(b"catalog").hexdigest()}}
        result, written = self.run_pin_gate("push", "", "", frozen_distribution=None,
            profile=self.selector.CURRENT_PROFILE, installed_candidate=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(written, "")
        self.assertEqual(self.route_output, "")
        self.assertIn("current_source_has_no_published_bootstrap_distribution", self.admission["blockers"])
        bad = [("missing", False)]
        for field in ("commit", "tree", "catalog_sha256"):
            document = json.loads(json.dumps(base))
            document["hepta"][field] = "9" * (64 if field == "catalog_sha256" else 40)
            bad.append((field, document))
        for field in ("schema", "profile", "target"):
            document = json.loads(json.dumps(base))
            document[field] = "unreviewed"
            bad.append((field, document))
        document = json.loads(json.dumps(base))
        document["extra"] = "unreviewed"
        bad.append(("extra", document))
        for name, document in bad:
            with self.subTest(field=name):
                result, written = self.run_pin_gate("push", "", "",
                    profile=self.selector.CURRENT_PROFILE, installed_candidate=document)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(written, "")
                self.assertEqual(self.route_output, "")
                self.assertEqual(self.admission["status"], "HOLD")

    def test_current_profile_cannot_relabel_historical_or_unlisted_manual_pairs(self):
        for source, distribution, expected_kind in (
                ("5" * 40, "6" * 40, "historical_reference"),
                ("a" * 40, "b" * 40, "explicit_manual_tuple")):
            with self.subTest(classification=expected_kind):
                result, _ = self.run_pin_gate("workflow_dispatch", source, distribution,
                    profile=self.selector.CURRENT_PROFILE, installed_candidate=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.admission["selection"]["classification"], expected_kind)
                self.assertEqual(self.admission["selection"]["qualification_profile"],
                                 self.selector.LEGACY_PROFILE)
                self.assertNotIn("current_candidate_binding", self.admission)
                self.assertIn("qualification_profile=" + self.selector.LEGACY_PROFILE,
                              self.route_output)

    def test_unknown_or_implicit_current_profile_is_not_admitted(self):
        document = self.tuple_contract()
        document["schema"] = "hepta.runtime.common-native-source-tuple.v2"
        for profile in (None, self.selector.LEGACY_PROFILE, "current", True):
            with self.subTest(profile=profile):
                if profile is None:
                    document.pop("profile", None)
                else:
                    document["profile"] = profile
                with self.assertRaises(ValueError):
                    self.selector.contract(json.dumps(document))
        document["schema"] = "hepta.runtime.common-native-source-tuple.v1"
        document["profile"] = self.selector.CURRENT_PROFILE
        with self.assertRaises(ValueError):
            self.selector.contract(json.dumps(document))

    def test_current_route_keeps_the_original_campaign_and_separate_legacy_budgets(self):
        jobs = {}
        for name in ("select-profile", "common-native", "common-current"):
            match = re.search(rf"^  {name}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
                              self.source, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(match)
            jobs[name] = match.group(1)
        self.assertIn("timeout-minutes: 90", jobs["common-native"])
        self.assertIn("qualification_profile == '" + self.selector.LEGACY_PROFILE + "'",
                      jobs["common-native"])
        self.assertIn("tests/hia_native_bootstrap_distribution.py", jobs["common-native"])
        self.assertIn("qualification_profile == '" + self.selector.CURRENT_PROFILE + "'",
                      jobs["common-current"])
        self.assertNotIn("tests/hia_native_bootstrap_distribution.py", jobs["common-current"])
        for required in ("timeout-minutes: 360", "timeout-minutes: 330",
                         "tests/hia_current_native_campaign.py",
                         "test_hia_current_native_acceptance", "test_hia_current_native_lifecycle",
                         "test_hia_native_complete_transport.py", "source-tuple-checkouts.json",
                         '--expected-hepta-source "$HEPTA_BOOTSTRAP_DISTRIBUTION_SHA"',
                         '--hepta "$GITHUB_WORKSPACE/hia-source"'):
            self.assertIn(required, jobs["common-current"])
        self.assertIn('--github-output "${GITHUB_OUTPUT:-}"', jobs["select-profile"])
        self.assertNotIn("continue-on-error:", self.source)

    def test_current_checkout_binding_rereads_both_definitions_and_actual_delivery_catalog(self):
        with tempfile.TemporaryDirectory(prefix="hia-current-tuple-checkouts-") as temporary:
            root = Path(temporary)
            runtime, source, distribution = (root / name for name in ("runtime", "source", "distribution"))
            def git(where, *args):
                return subprocess.check_output(("git", "-C", str(where),
                    "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args),
                    stderr=subprocess.PIPE).decode().strip()
            catalog_path = "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
            (distribution / catalog_path).parent.mkdir(parents=True)
            (distribution / catalog_path).write_bytes(b"catalog")
            git(distribution, "init", "--quiet")
            git(distribution, "add", ".")
            git(distribution, "commit", "--quiet", "--message", "Current F")
            source_sha = git(distribution, "rev-parse", "HEAD")
            git(distribution, "worktree", "add", "--quiet", "--detach", str(source), source_sha)
            (distribution / "derived-native-frontend").write_bytes(b"derived")
            git(distribution, "add", ".")
            git(distribution, "commit", "--quiet", "--message", "Actual sole-parent D")
            distribution_sha = git(distribution, "rev-parse", "HEAD")
            source_id = self.selector.identity(source, source_sha)
            distribution_id = self.selector.identity(distribution, distribution_sha)
            catalog_sha = hashlib.sha256(b"catalog").hexdigest()
            document = {"schema": "hepta.runtime.common-native-source-tuple.v2",
                "profile": self.selector.CURRENT_PROFILE, "target": "linux-x86_64",
                "current": {"hepta_source": {**source_id, "catalog_sha256": catalog_sha},
                    "bootstrap_distribution": {**distribution_id, "parent": source_sha}},
                "historical_references": []}
            installed = {"schema": "hepta.runtime.current-native-candidate.v1",
                "profile": self.selector.CURRENT_PROFILE, "target": "linux-x86_64",
                "hepta": {**distribution_id, "catalog_sha256": catalog_sha}}
            (runtime / "src/mcp").mkdir(parents=True)
            (runtime / ".github").mkdir()
            (runtime / self.selector.CATALOG_PATH).write_bytes(b"catalog")
            (runtime / self.selector.CONTRACT_PATH).write_text(json.dumps(document))
            (runtime / self.selector.CURRENT_CANDIDATE_PATH).write_text(json.dumps(installed))
            git(runtime, "init", "--quiet")
            git(runtime, "add", ".")
            git(runtime, "commit", "--quiet", "--message", "Both current definitions")
            runtime_sha = git(runtime, "rev-parse", "HEAD")
            selected_path = root / "selection.json"
            choose = SimpleNamespace(runtime_source=runtime, expected_runtime_source=runtime_sha,
                event="push", source="", distribution="", github_env=root / "env",
                github_output=root / "outputs", output=selected_path)
            self.assertEqual(self.selector.select(choose), 0)
            admission = json.loads(selected_path.read_bytes())
            args = SimpleNamespace(selection=selected_path, runtime_source=runtime,
                hepta=source, distribution_root=distribution, output=root / "verified.json")
            self.assertEqual(self.selector.verify(args), 0)
            checked = json.loads(args.output.read_bytes())
            self.assertEqual(checked["qualification_profile"], self.selector.CURRENT_PROFILE)
            self.assertEqual(checked["bootstrap_distribution"]["parent"], source_sha)
            self.assertFalse(checked["qualification_executed"])
            for kind in ("profile", "legacy_profile", "classification", "tuple_digest", "candidate_digest",
                         "candidate_source", "distribution_catalog"):
                with self.subTest(kind=kind):
                    changed = json.loads(json.dumps(admission))
                    if kind == "profile":
                        changed["selection"]["qualification_profile"] = "unreviewed"
                    elif kind == "legacy_profile":
                        changed["selection"]["qualification_profile"] = self.selector.LEGACY_PROFILE
                    elif kind == "classification":
                        changed["selection"]["classification"] = "historical_reference"
                    elif kind == "tuple_digest":
                        changed["tuple_contract_sha256"] = "9" * 64
                    elif kind == "candidate_digest":
                        changed["current_candidate_binding"]["sha256"] = "9" * 64
                    elif kind == "candidate_source":
                        (runtime / self.selector.CURRENT_CANDIDATE_PATH).write_text("{}")
                    else:
                        (distribution / catalog_path).write_bytes(b"foreign")
                    selected_path.write_text(json.dumps(changed))
                    args.output = root / (kind + ".json")
                    with self.assertRaises(ValueError):
                        self.selector.verify(args)
                    self.assertFalse(args.output.exists())
                    if kind == "candidate_source":
                        git(runtime, "restore", "--", self.selector.CURRENT_CANDIDATE_PATH)
                    elif kind == "distribution_catalog":
                        git(distribution, "restore", "--", catalog_path)

            # A committed foreign catalog with coherent D pins must still fail
            # after identity and sole-parent checks have both succeeded.
            git(distribution, "checkout", "--quiet", "--detach", source_sha)
            (distribution / catalog_path).write_bytes(b"foreign committed catalog")
            git(distribution, "add", ".")
            git(distribution, "commit", "--quiet", "--message", "Foreign catalog sole child")
            foreign_sha = git(distribution, "rev-parse", "HEAD")
            foreign_id = self.selector.identity(distribution, foreign_sha)
            document["current"]["bootstrap_distribution"] = {**foreign_id, "parent": source_sha}
            installed["hepta"] = {**foreign_id, "catalog_sha256": catalog_sha}
            (runtime / self.selector.CONTRACT_PATH).write_text(json.dumps(document))
            (runtime / self.selector.CURRENT_CANDIDATE_PATH).write_text(json.dumps(installed))
            git(runtime, "add", ".")
            git(runtime, "commit", "--quiet", "--message", "Coherent pins for rejected foreign D")
            choose.expected_runtime_source = git(runtime, "rev-parse", "HEAD")
            choose.output = root / "foreign-selection.json"
            self.assertEqual(self.selector.select(choose), 0)
            args.selection = choose.output
            args.output = root / "foreign-verified.json"
            with self.assertRaisesRegex(ValueError, "delivered current distribution catalog differs"):
                self.selector.verify(args)
            self.assertFalse(args.output.exists())


if __name__ == "__main__":
    unittest.main()
