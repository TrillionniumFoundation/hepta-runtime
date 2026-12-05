"""CI source contracts and complete current cold transport controls.

These offline fixtures exercise workflow configuration, actual shell commands
and archive transport. They do not qualify a GitHub runner or a native product.
Runtime behavior and original native owners retain their independent gates.
"""

from pathlib import Path
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest import mock

from local_qualification import CHECKS, NEXTEST_VERSION, RUST_VERSION


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
COMMON_WORKFLOW = WORKFLOW.with_name("hia-common-native-integration.yml")
COMMON_TUPLE = WORKFLOW.parents[1] / "hia-common-source-tuple.json"
COMMON_SELECTOR = WORKFLOW.parents[1] / "scripts/hia_common_candidate.py"
CURRENT_WORKFLOW = WORKFLOW.with_name("hia-current-public-build.yml")
CURRENT_DRIVER = WORKFLOW.parents[1] / "scripts/hia_current_public_build.py"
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


class CurrentPublicTransportTests(unittest.TestCase):
    """Exercise real archive bytes; native qualification stays with its owner.

    Only compiler/source admission is replaced in these transport fixtures.
    The workflow must separately execute the real cold and CurrentServiceCompiler.
    """

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("current_public_transport", CURRENT_DRIVER)
        cls.driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.driver)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-transport-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source, self.artifact = self.root / "cold", self.root / "artifact"
        self.source.mkdir(mode=0o750)
        (self.source / "empty").mkdir(mode=0o711)
        (self.source / "data").mkdir(mode=0o750)
        for name, body, mode in (
            ("cold.json", b'{"fixture":"transport-only"}\n', 0o640),
            ("data/payload", b"\x00\xffHIA\r\n\x00", 0o640),
            (".hidden", b"complete hidden evidence\n", 0o600),
            ("runner", b"#!/bin/sh\nexit 0\n", 0o500),
            ("data/" + "long" * 40, b"long original path", 0o644),
            ("data/a:b\nname", b"Unix original name", 0o640),
            ("zero", b"", 0o600),
        ):
            (self.source / name).write_bytes(body)
            (self.source / name).chmod(mode)
        self.identity = {"runtime_commit": "a" * 40, "runtime_tree": "b" * 40,
            "service_profile": {"bytes": 7, "sha256": "c" * 64}, "service_commit": "d" * 40}
        self.identity_mock = mock.patch.object(self.driver, "runtime_identity",
            side_effect=lambda *_: copy.deepcopy(self.identity)).start()
        self.reader_mock = mock.patch.object(self.driver, "verify_service",
            return_value={"fixture": "original-reader-boundary-only"}).start()
        self.addCleanup(mock.patch.stopall)

    def pack(self):
        self.digest = self.driver.pack(self.root, "a" * 40, self.root, self.source,
                                       self.artifact, "123-1")
        self.document = self.driver.decode((self.artifact / self.driver.MANIFEST).read_bytes())
        self.original = self.root / "original"
        self.source.rename(self.original)
        self.entries = []
        with tarfile.open(self.artifact / self.driver.ARCHIVE, "r:") as archive:
            for member in archive.getmembers():
                self.entries.append((copy.deepcopy(member),
                    archive.extractfile(member).read() if member.isfile() else None))

    def rewrite(self, *, document=None, entries=None, trailing=b""):
        document = copy.deepcopy(document or self.document)
        if entries is not None:
            with tarfile.open(self.artifact / self.driver.ARCHIVE, "w:", format=tarfile.PAX_FORMAT) as archive:
                for member, body in entries:
                    archive.addfile(member, io.BytesIO(body) if body is not None else None)
        if trailing:
            with (self.artifact / self.driver.ARCHIVE).open("ab") as stream:
                stream.write(trailing)
        document["archive"] = self.driver.file_pin(self.artifact / self.driver.ARCHIVE)
        raw = self.driver.canonical(document)
        (self.artifact / self.driver.MANIFEST).write_bytes(raw)
        self.digest = self.driver.sha(raw)

    def restore(self, **changes):
        kwargs = dict(runtime=self.root, expected="a" * 40, service=self.root,
            artifact=self.artifact, output=self.source, invocation="123-1",
            expected_transport=self.digest, admission=self.root / "consumer-reader")
        kwargs.update(changes)
        return self.driver.restore(**kwargs)

    def test_complete_actual_tar_roundtrip_keeps_bytes_paths_modes_and_empty_directories(self):
        self.pack()
        result = self.restore()
        self.assertEqual(self.driver.snapshot(self.source), self.driver.snapshot(self.original))
        self.assertEqual(result["status"], "RESTORED_AND_ORIGINAL_COMPILER_ADMITTED")
        self.assertFalse(result["qualification_granted_by_transport"])
        self.assertEqual(self.reader_mock.call_count, 2)
        self.assertEqual(self.reader_mock.call_args.args[2], self.source / "cold.json")
        self.assertEqual(self.document["source_members_excluded"], [])

    def test_wrong_run_root_runtime_profile_or_job_digest_refuses_before_restore(self):
        self.pack()
        for key, value in (("invocation", "123-2"), ("source_root", str(self.root / "other")),
                           ("identity", dict(self.identity, runtime_commit="e" * 40)),
                           ("identity", dict(self.identity, service_profile={"sha256": "f" * 64})),
                           ("source_members_excluded", [".hidden"]),
                           ("qualification_granted_by_transport", True)):
            with self.subTest(field=key, value=value):
                self.rewrite(document=dict(self.document, **{key: value}))
                with self.assertRaises(ValueError):
                    self.restore()
                self.assertFalse(self.source.exists())
        self.rewrite()
        with self.assertRaisesRegex(ValueError, "job output"):
            self.restore(expected_transport="0" * 64)

    def test_duplicate_extra_missing_file_and_missing_empty_directory_refuse(self):
        self.pack()
        extra = tarfile.TarInfo("undeclared-cache")
        for entries in (self.entries + [self.entries[-1]], self.entries + [(extra, b"")],
                        [(m, b) for m, b in self.entries if m.name != "zero"],
                        [(m, b) for m, b in self.entries if m.name != "empty"]):
            with self.subTest(members=[m.name for m, _ in entries]):
                self.rewrite(entries=entries)
                with self.assertRaisesRegex(ValueError, "duplicate, extra or missing"):
                    self.restore()
                self.assertFalse(self.source.exists())

    def test_links_special_types_and_archive_modes_refuse(self):
        self.pack()
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE,
                     tarfile.GNUTYPE_SPARSE, "mode", "pax"):
            entries = copy.deepcopy(self.entries)
            for member, _ in entries:
                if member.name != "runner":
                    continue
                if kind == "mode":
                    member.mode = 0o700
                elif kind == "pax":
                    member.pax_headers["unreviewed"] = "metadata"
                else:
                    member.type = kind
                    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                        member.linkname = "data/payload"
            with self.subTest(kind=kind):
                self.rewrite(entries=entries)
                with self.assertRaises(ValueError):
                    self.restore()
                self.assertFalse(self.source.exists())

    def test_altered_payload_refuses_even_if_archive_and_manifest_are_resealed(self):
        self.pack()
        entries = [(m, b"x" * len(b) if m.name == "data/payload" else b) for m, b in self.entries]
        self.rewrite(entries=entries)
        with self.assertRaisesRegex(ValueError, "cold file bytes differ"):
            self.restore()
        self.assertEqual(self.reader_mock.call_count, 1)

    def test_unsafe_paths_and_untyped_modes_refuse(self):
        self.pack()
        for path in ("../escape", "/absolute", "./alias", "a//b", "."):
            document = copy.deepcopy(self.document)
            document["source"]["files"][path] = document["source"]["files"].pop("zero")
            with self.subTest(path=path):
                self.rewrite(document=document)
                with self.assertRaises(ValueError):
                    self.restore()
                self.assertFalse(self.source.exists())
        document = copy.deepcopy(self.document)
        document["source"]["files"]["runner"]["mode"] = True
        self.rewrite(document=document)
        with self.assertRaisesRegex(ValueError, "file identity"):
            self.restore()

    def test_unknown_transport_files_and_trailing_archive_bytes_refuse(self):
        self.pack()
        (self.artifact / "unexpected").write_bytes(b"undeclared")
        with self.assertRaisesRegex(ValueError, "extra or missing files"):
            self.restore()
        (self.artifact / "unexpected").unlink()
        for trailing in (b"hidden payload", b"\0" * tarfile.RECORDSIZE):
            with self.subTest(trailing=trailing[:20]):
                self.rewrite(entries=self.entries, trailing=trailing)
                with self.assertRaisesRegex(ValueError, "trailing data"):
                    self.restore()

    def test_duplicate_json_fields_and_nonfinite_numbers_refuse(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.driver.decode(raw)

    def test_source_links_and_special_permissions_refuse_before_sealing(self):
        for kind in ("symbolic", "hard", "fifo", "mode", "root_mode"):
            with self.subTest(kind=kind):
                path = self.source / "bad"
                if kind == "symbolic":
                    path.symlink_to("zero")
                elif kind == "hard":
                    os.link(self.source / "zero", path)
                elif kind == "fifo":
                    os.mkfifo(path)
                elif kind == "mode":
                    path.write_bytes(b"bad mode")
                    path.chmod(0o1644)
                else:
                    self.source.chmod(0o1750)
                with self.assertRaises(ValueError):
                    self.driver.pack(self.root, "a" * 40, self.root, self.source,
                                     self.artifact, "123-1")
                self.assertFalse(self.artifact.exists())
                if path.exists() or path.is_symlink():
                    path.unlink()
                self.source.chmod(0o750)

    def test_source_or_runtime_changes_at_original_reader_boundary_refuse(self):
        self.pack()
        def change(*_):
            (self.source / "zero").write_bytes(b"changed during original reader")
            return {"fixture": "changed"}
        self.reader_mock.side_effect = change
        with self.assertRaisesRegex(ValueError, "terminal original-reader boundary"):
            self.restore()
        shutil.rmtree(self.source)
        self.reader_mock.side_effect = None
        self.identity_mock.side_effect = [copy.deepcopy(self.identity), dict(self.identity, runtime_tree="f" * 40)]
        with self.assertRaisesRegex(ValueError, "terminal original-reader boundary"):
            self.restore()


class CurrentPublicCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = CURRENT_WORKFLOW.read_text(encoding="utf-8")
        spec = importlib.util.spec_from_file_location("current_public_commands", CURRENT_DRIVER)
        cls.driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.driver)

    @classmethod
    def script(cls, name):
        block = cls.source.split("      - name: " + name + "\n", 1)[1].split("\n      - name: ", 1)[0]
        return textwrap.dedent(block.split("        run: |\n", 1)[1])

    def test_two_dependent_jobs_preserve_original_separate_budgets_and_same_run_artifact(self):
        jobs = re.findall(r"^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|\Z)",
                          self.source.split("\njobs:\n", 1)[1], re.MULTILINE | re.DOTALL)
        self.assertEqual([name for name, _ in jobs], ["service-cold", "current-graph"])
        for _, job in jobs:
            self.assertEqual(re.findall(r"^    timeout-minutes: (\d+)$", job, re.MULTILINE), ["15"])
            self.assertNotIn("continue-on-error", job)
        self.assertIn("    needs: service-cold\n", jobs[1][1])
        artifact = "current325-cold-${{ env.RUNTIME_SOURCE_SHA }}-${{ github.run_id }}-${{ github.run_attempt }}"
        self.assertEqual(self.source.count("name: " + artifact + "\n"), 2)
        self.assertNotIn("run-id:", self.source)
        self.assertNotIn("--reuse-manifests", self.source)

    def test_actual_workflow_commands_select_the_bound_profile_and_propagate_failures(self):
        commands = (
            ("Construct a fresh fixed development bootstrap from d3e", "bootstrap"),
            ("Execute the complete current default graph with all members freshly compiled", "graph"),
        )
        with tempfile.TemporaryDirectory(prefix="hia-current-command-") as temporary:
            root = Path(temporary)
            (root / "bin").mkdir()
            (root / "current325-build").mkdir()
            wrapper = root / "bin/python"
            wrapper.write_text("#!" + sys.executable + "\nimport json, os, sys\n"
                "with open(os.environ['COMMAND_RECORD'], 'a') as stream: stream.write(json.dumps(sys.argv[1:])+'\\n')\n"
                "print('original-command-fixture')\nsys.exit(int(os.environ['COMMAND_EXIT']))\n")
            wrapper.chmod(0o700)
            record = root / "commands.jsonl"
            environment = dict(os.environ, PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                RUNNER_TEMP=str(root), GITHUB_WORKSPACE=str(root), COMMAND_RECORD=str(record),
                RUNTIME_SOURCE_SHA="a" * 40, INVOCATION="123-1", LINKER_PROFILE_SHA256="b" * 64)
            for name, kind in commands:
                for status in (0, 17):
                    with self.subTest(kind=kind, status=status):
                        result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c", self.script(name)],
                            env=dict(environment, COMMAND_EXIT=str(status)), cwd=root,
                            capture_output=True, text=True, timeout=5, check=False)
                        self.assertEqual(result.returncode, status, result.stderr)
                        self.assertIn("original-command-fixture", result.stdout)
                        arguments = json.loads(record.read_text().splitlines()[-1])
                        self.assertEqual(arguments[:4], ["-I", "-B",
                            "runtime/.github/scripts/hia_current_public_build.py", "with-linker"])
                        options = dict(zip(arguments[4::2], arguments[5::2]))
                        build = "current-graph" if kind == "graph" else "legacy-bootstrap"
                        expected = {"--runtime": str(root / "runtime"), "--expected-runtime": "a" * 40,
                            "--output": str(root / "current325-build/linker-profile"), "--invocation": "123-1",
                            "--linker-sha256": "b" * 64, "--kind": kind,
                            "--legacy": str(root / "legacy-compiler"),
                            "--build-output": str(root / "current325-build" / build),
                            "--receipt": str(root / "current325-build" / (build + ".command.json"))}
                        if kind == "graph":
                            expected.update({"--bootstrap": str(root / "current325-build/legacy-bootstrap/bootstrap"),
                                "--service": str(root / "service-compiler"),
                                "--cold": str(root / "current325-cold/cold.json")})
                        self.assertEqual(options, expected)

    def test_all_multiline_workflow_scripts_are_actual_valid_bash(self):
        blocks = re.findall(r"^        run: \|\n((?:          .*\n|\n)+)", self.source, re.MULTILINE)
        self.assertGreaterEqual(len(blocks), 9)
        for block in blocks:
            result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-n"],
                input=textwrap.dedent(block), capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrong_exact_runtime_refuses_before_any_source_module_import(self):
        with tempfile.TemporaryDirectory(prefix="hia-current-identity-") as temporary:
            root = Path(temporary)
            subprocess.run(["git", "-C", str(root), "init", "--quiet"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "--quiet",
                "--message", "Fixture"], check=True)
            with self.assertRaisesRegex(ValueError, "not the selected commit"):
                self.driver.runtime_identity(root, "0" * 40)

    def test_original_reader_subprocess_keeps_isolation_recheck_and_stderr_refusal(self):
        with tempfile.TemporaryDirectory(prefix="hia-current-reader-") as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            fixture = root / "scripts/public_hia_service_compiler.py"
            fixture.write_text("import sys\nclass CurrentServiceCompiler:\n"
                " def __init__(self, runtime, source, cold, area):\n"
                "  assert sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode\n"
                "  assert cold.read_bytes() == b'complete fixture'\n"
                "  self.identity = {'fixture': 'original constructor called'}\n"
                " def _recheck(self):\n  self.identity['terminal_recheck'] = True\n")
            cold = root / "cold.json"
            cold.write_bytes(b"complete fixture")
            result = self.driver.verify_service(root, root, cold, root / "admission")
            self.assertTrue(result["terminal_recheck"])
            cold.write_bytes(b"altered fixture")
            with self.assertRaisesRegex(ValueError, "original CurrentServiceCompiler refused"):
                self.driver.verify_service(root, root, cold, root / "refused")
            self.assertIn(b"AssertionError", (root / "refused/reader.stderr").read_bytes())

    def test_index_hidden_runtime_bytes_and_modes_cannot_change_selected_inputs(self):
        with tempfile.TemporaryDirectory(prefix="hia-current-git-bytes-") as temporary:
            root = Path(temporary)
            path = root / "input.py"
            path.write_bytes(b"selected source\n")
            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), "-c", "user.name=Fixture",
                    "-c", "user.email=fixture@example.invalid", *args], stderr=subprocess.PIPE).decode().strip()
            git("init", "--quiet")
            git("add", "input.py")
            git("commit", "--quiet", "--message", "Original input")
            head = git("rev-parse", "HEAD")
            self.assertEqual(self.driver.committed_file(root, head, "input.py")["sha256"],
                             hashlib.sha256(b"selected source\n").hexdigest())
            git("update-index", "--assume-unchanged", "input.py")
            path.write_bytes(b"altered source\n")
            self.assertEqual(git("status", "--porcelain", "--untracked-files=no"), "")
            with self.assertRaisesRegex(ValueError, "physical Runtime input differs"):
                self.driver.committed_file(root, head, "input.py")
            path.write_bytes(b"selected source\n")
            path.chmod(0o755)
            with self.assertRaisesRegex(ValueError, "physical Runtime input differs"):
                self.driver.committed_file(root, head, "input.py")


class CurrentPublicLinkerTests(unittest.TestCase):
    """Real local ELF/tools; only the unrelated Runtime source reader is a fixture."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("current_public_linker", CURRENT_DRIVER)
        cls.driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.driver)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-linker-control-")
        self.root = Path(self.temporary.name).resolve()
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.writable)
        self.identity = {"runtime_commit": "a" * 40, "fixture": "source reader only"}
        patcher = mock.patch.object(self.driver, "runtime_identity", return_value=self.identity)
        self.identity_mock = patcher.start()
        self.addCleanup(patcher.stop)
        self.profile = self.root / "profile with spaces"
        self.digest = self.driver.configure_linker(self.root, "a" * 40, self.profile, "123-1")
        self.document = self.driver.decode((self.profile / self.driver.LINKER_MANIFEST).read_bytes())
        self.real = Path(self.document["private_linker"]["resolved_path"])
        self.linker = self.profile / "inputs/bin/ld"

    def writable(self):
        for parent, names, _ in os.walk(self.root, followlinks=False):
            Path(parent).chmod(0o700)
            for name in names:
                path = Path(parent) / name
                if not path.is_symlink():
                    path.chmod(0o700)

    def verify(self, invocation="123-1", digest=None):
        return self.driver.verify_linker(self.root, "a" * 40, self.profile, invocation,
                                        digest or self.digest)

    def assemble(self, source, output):
        assembly = output.with_suffix(".S")
        obj = output.with_suffix(".o")
        assembly.write_bytes(source)
        subprocess.run(["/usr/bin/as", "--64", "-o", str(obj), str(assembly)],
                       capture_output=True, timeout=10, check=True)
        subprocess.run(["/usr/bin/ld", "-nostdlib", "--build-id=none", "-z", "noexecstack",
                        "-e", "_start", "-o", str(output), str(obj)],
                       capture_output=True, timeout=10, check=True)
        return output

    def fixture_runtime(self, status=0, mutate=None):
        runtime = self.root / "runtime"
        (runtime / "scripts").mkdir(parents=True, exist_ok=True)
        record = self.root / "original-child.json"
        source = ("import json, os, sys\nfrom pathlib import Path\n"
                  "record = {'argv': sys.argv, 'environment': dict(os.environ), "
                  "'cwd': os.getcwd(), 'pid': os.getpid(), 'isolated': sys.flags.isolated, "
                  "'no_site': sys.flags.no_site, 'bytecode_disabled': sys.dont_write_bytecode}\n"
                  "Path(" + repr(str(record)) + ").write_text(json.dumps(record, sort_keys=True))\n")
        if mutate:
            source += ("target = Path(" + repr(str(mutate)) + ")\n"
                       "target.chmod(0o755)\n"
                       "with target.open('ab') as stream: stream.write(b'changed during original command')\n")
        source += "raise SystemExit(" + repr(status) + ")\n"
        for name in ("hia_native_build.py", "hia_native_runtime_mcp_build.py"):
            (runtime / "scripts" / name).write_text(source)
        for name in ("legacy", "bootstrap", "service"):
            (self.root / name).mkdir(exist_ok=True)
        (self.root / "cold.json").write_text("{}\n")
        return runtime, record

    def run_original(self, runtime, kind, label):
        receipt = self.root / (label + ".receipt.json")
        result = self.driver.run_with_linker(runtime, "a" * 40, self.profile, "123-1", self.digest,
            kind, self.root / "legacy", self.root / "bootstrap" if kind == "graph" else None,
            self.root / "service" if kind == "graph" else None,
            self.root / "cold.json" if kind == "graph" else None, self.root / (label + ".build"), receipt)
        return result, receipt

    def test_profile_binds_complete_real_tool_and_original_paths_modes_and_versions(self):
        document = self.verify()
        self.assertEqual(document["private_linker"]["file"], document["original_linker"]["file"])
        self.assertEqual(self.real.read_bytes(), Path(document["original_linker"]["resolved_path"]).read_bytes())
        self.assertEqual(document["private_linker"]["mode"], 0o555)
        self.assertEqual(document["driver"]["mode"], 0o555)
        self.assertEqual(document["driver"]["version_output"], document["original_linker"]["version_output"])
        self.assertEqual([path.name for path in self.linker.parent.iterdir()], ["ld"])
        self.assertEqual(document["construction"][0]["argv"][0], document["assembler"]["resolved_path"])
        self.assertEqual(document["construction"][1]["argv"][0], str(self.real))
        self.assertTrue(all(item["returncode"] == 0 for item in document["construction"]))
        self.assertFalse(document["qualification_granted_by_configuration"])

    def test_native_exec_forwards_argv_envp_and_the_same_pid_without_a_shell(self):
        observer = self.root / "argv env observer"
        self.assemble(b""".intel_syntax noprefix
.section .text
.global _start
_start:
    mov r13, QWORD PTR [rsp]
    lea r12, [rsp+8]
    mov eax, 39
    syscall
    push r13
    push rax
    mov rsi, rsp
    mov edx, 16
    mov edi, 1
    mov eax, 1
    syscall
    add rsp, 16
    xor r14d, r14d
.Lnext:
    mov rsi, QWORD PTR [r12]
    add r12, 8
    test rsi, rsi
    jnz .Lstring
    inc r14d
    cmp r14d, 2
    jb .Lnext
    xor edi, edi
    mov eax, 60
    syscall
.Lstring:
    xor edx, edx
.Llength:
    cmp BYTE PTR [rsi+rdx], 0
    lea rdx, [rdx+1]
    jne .Llength
    mov edi, 1
    mov eax, 1
    syscall
    jmp .Lnext
.section .note.GNU-stack,"",@progbits
""", observer)
        shim = self.assemble(self.driver.linker_source(observer), self.root / "native ld shim")
        arguments = ["", "path with spaces", "--hash-style=both", "line\nbreak", "\u03bb"]
        environment = {"CONTROL_ENV": "value with spaces\nand newline", "EMPTY": "", "PATH": "/nonexistent"}
        with subprocess.Popen([str(shim), *arguments], env=environment, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as process:
            stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0)
            self.assertEqual(stderr, b"")
            self.assertEqual(int.from_bytes(stdout[:8], "little"), process.pid)
        count = int.from_bytes(stdout[8:16], "little")
        strings = stdout[16:].split(b"\0")[:-1]
        self.assertEqual(count, len(arguments) + 2)
        self.assertEqual(strings[:count], list(map(os.fsencode,
            [str(observer), "--hash-style=gnu", *arguments])))
        self.assertEqual(set(strings[count:]), {os.fsencode(key + "=" + value)
                                              for key, value in environment.items()})

    def test_original_explicit_hash_style_wins_and_space_arguments_remain_distinct(self):
        assembly = self.root / "original shared object.S"
        obj = self.root / "original shared object.o"
        assembly.write_text(".text\n.globl retained_symbol\nretained_symbol:\n ret\n"
                            '.section .note.GNU-stack,"",@progbits\n')
        subprocess.run(["/usr/bin/as", "--64", "-o", str(obj), str(assembly)],
                       capture_output=True, timeout=10, check=True)
        for flag, sysv in (([], False), (["--hash-style=both"], True)):
            with self.subTest(original_flag=flag):
                output = self.root / ("both layout.so" if sysv else "gnu layout.so")
                result = subprocess.run([str(self.linker), "-shared", "--build-id=none", *flag,
                    "-o", str(output), str(obj)], capture_output=True, timeout=10, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                sections = subprocess.check_output(["/usr/bin/readelf", "--wide", "--sections", str(output)],
                                                   timeout=10).decode()
                self.assertRegex(sections, r"\s\.gnu\.hash\s")
                self.assertEqual(re.search(r"\s\.hash\s", sections) is not None, sysv)
        self.verify()

    def test_missing_or_non_native_system_tool_is_refused_before_profile_creation(self):
        invalid = self.root / "not a native linker"
        invalid.write_text("#!/bin/sh\nprintf 'GNU ld fixture\\n'\n")
        invalid.chmod(0o755)
        for tool in (self.root / "missing linker", invalid):
            with self.subTest(tool=tool):
                output = self.root / "refused configuration"
                with mock.patch.object(self.driver, "SYSTEM_LINKER", tool):
                    with self.assertRaises((ValueError, FileNotFoundError)):
                        self.driver.configure_linker(self.root, "a" * 40, output, "123-1")
                self.assertFalse(output.exists())

    def test_real_linker_driver_and_modes_are_physically_rechecked(self):
        for target, change in ((self.real, "bytes"), (self.linker, "bytes"),
                               (self.real, "mode"), (self.linker, "mode")):
            with self.subTest(target=target.name, change=change):
                original = target.read_bytes()
                target.chmod(0o755)
                if change == "bytes":
                    target.write_bytes(original + b"altered complete tool bytes")
                    target.chmod(0o555)
                with self.assertRaisesRegex(ValueError, "complete private linker input changed"):
                    self.verify()
                target.chmod(0o755)
                target.write_bytes(original)
                target.chmod(0o555)
                self.verify()

    def test_missing_real_tool_refuses_and_exec_failure_returns_127(self):
        self.real.parent.chmod(0o755)
        self.real.unlink()
        self.real.parent.chmod(0o555)
        result = subprocess.run([str(self.linker), "--version"], capture_output=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 127)
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink_noncanonical_path_and_extra_input_are_refused(self):
        alias = self.root / "profile alias"
        alias.symlink_to(self.profile, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.driver.verify_linker(self.root, "a" * 40, alias, "123-1", self.digest)
        with self.assertRaises(ValueError):
            self.driver.configure_linker(self.root, "a" * 40, self.profile / ".." / "other", "123-1")
        self.linker.parent.chmod(0o755)
        extra = self.linker.parent / "as"
        extra.symlink_to("/usr/bin/as")
        self.linker.parent.chmod(0o555)
        with self.assertRaises(ValueError):
            self.verify()
        self.linker.parent.chmod(0o755)
        extra.unlink()
        extra.write_bytes(b"unexpected PATH tool")
        self.linker.parent.chmod(0o555)
        with self.assertRaises(ValueError):
            self.verify()

    def test_source_run_digest_and_unknown_manifest_fields_refuse(self):
        with self.assertRaisesRegex(ValueError, "source, invocation or configuration differs"):
            self.verify(invocation="123-2")
        with self.assertRaisesRegex(ValueError, "manifest differs"):
            self.verify(digest="0" * 64)
        self.identity_mock.return_value = {"runtime_commit": "b" * 40}
        with self.assertRaisesRegex(ValueError, "source, invocation or configuration differs"):
            self.verify()
        self.identity_mock.return_value = self.identity
        document = dict(self.document, unknown_field="not admitted")
        manifest = self.profile / self.driver.LINKER_MANIFEST
        manifest.chmod(0o644)
        raw = self.driver.canonical(document)
        manifest.write_bytes(raw)
        manifest.chmod(0o444)
        with self.assertRaisesRegex(ValueError, "profile fields differ"):
            self.verify(digest=hashlib.sha256(raw).hexdigest())

    def test_actual_original_commands_preserve_flags_arguments_environment_and_exit(self):
        for kind in ("bootstrap", "graph"):
            for status in (0, 17):
                with self.subTest(kind=kind, status=status):
                    runtime, observed = self.fixture_runtime(status)
                    result, receipt = self.run_original(runtime, kind, kind + str(status))
                    self.assertEqual(result, status)
                    child = json.loads(observed.read_text())
                    name = "hia_native_build.py" if kind == "bootstrap" else "hia_native_runtime_mcp_build.py"
                    arguments = [str(runtime / "scripts" / name)]
                    if kind == "bootstrap":
                        arguments += ["--hepta", str(self.root / "legacy"), "--build-root",
                                      str(self.root / (kind + str(status) + ".build"))]
                    else:
                        arguments += ["--source", str(runtime), "--hepta", str(self.root / "legacy"),
                            "--bootstrap", str(self.root / "bootstrap"), "--service-hepta",
                            str(self.root / "service"), "--service-cold", str(self.root / "cold.json"),
                            "--output", str(self.root / (kind + str(status) + ".build"))]
                    self.assertEqual(child["argv"], arguments)
                    self.assertEqual(child["isolated"], 1)
                    self.assertEqual(child["no_site"], int(kind == "bootstrap"))
                    self.assertTrue(child["bytecode_disabled"])
                    self.assertEqual(child["cwd"], os.getcwd())
                    environment = dict(os.environ)
                    environment["PATH"] = str(self.profile / "inputs/bin") + os.pathsep + environment.get("PATH", "")
                    self.assertEqual(child["environment"], environment)
                    record = json.loads(receipt.read_text())
                    flags = ["-I", "-S", "-B"] if kind == "bootstrap" else ["-I", "-B"]
                    self.assertEqual(record["command"], [sys.executable, *flags, *arguments])
                    self.assertEqual(record["returncode"], status)
                    self.assertTrue(record["terminal_linker_readback"])
                    self.assertEqual(record["private_linker"]["file"], self.document["original_linker"]["file"])
                    self.assertFalse(record["qualification_granted_by_configuration"])

    def test_terminal_real_tool_mutation_refuses_even_after_successful_original_child(self):
        runtime, observed = self.fixture_runtime(mutate=self.real)
        with self.assertRaisesRegex(ValueError, "complete private linker input changed"):
            self.run_original(runtime, "bootstrap", "terminal-mutation")
        self.assertTrue(observed.exists())
        record = json.loads((self.root / "terminal-mutation.receipt.json").read_text())
        self.assertEqual(record["returncode"], 0)
        self.assertFalse(record["terminal_linker_readback"])
        self.assertEqual(record["terminal_error"]["type"], "ValueError")


if __name__ == "__main__":
    unittest.main()
