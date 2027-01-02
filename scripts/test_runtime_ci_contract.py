"""Source contract for the current exact-HEAD and PR-merge Rust CI lanes.

These offline assertions check workflow configuration, not a GitHub runner or
native-runtime execution result. Runtime behavior has its own Rust regressions.
"""

import ast
import copy
import json
from pathlib import Path
import sys
import textwrap
import re
import unittest

from local_qualification import CHECKS, NEXTEST_VERSION, REQUIRED_QUALIFICATION_FILES, RUST_VERSION


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"
GUARD_SUITES = (
    "test_runtime_ci_contract.py",
    "test_source_byte_boundary.py",
    "test_qualification_path_fence.py",
    "test_local_qualification.py",
    "test_sync_hia_catalog.py",
    "test_hia_rewrite_coverage.py",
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

    def test_main_push_and_pull_request_trigger_ci(self):
        for event in ("push", "pull_request"):
            match = re.search(
                rf"^  {event}:\n    branches:\n((?:      .*\n)+)",
                self.source,
                re.MULTILINE,
            )
            self.assertIsNotNone(match, event)
            self.assertIn("      - main\n", match.group(1), event)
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
        self.assertIn("needs: runtime-merge-source-binding", source)
        self.assertIn('test "$(git rev-parse HEAD^1)" = "$EXPECTED_BASE_SHA"', source)
        self.assertIn('test "$(git rev-parse HEAD^2)" = "$EXPECTED_HEAD_SHA"', source)
        self.assertIn('test "$(git rev-parse HEAD^{tree})" = "$EXPECTED_TREE_SHA"', source)
        self.assertLess(source.index(identity), source.index("- name: Install pinned Rust toolchain"))

    def test_merge_binding_freezes_raw_commit_before_each_independent_lane(self):
        match = re.search(r"^  runtime-merge-source-binding:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
                          self.source, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match)
        source = match.group(1)
        for value in ("ref: ${{ github.sha }}", "fetch-depth: 2", "persist-credentials: false",
                      "EVENT_BASE_SHA: ${{ github.event.pull_request.base.sha }}",
                      "scripts/runtime_ci_source_binding.py", "merge-source-binding.json",
                      "if-no-files-found: error"):
            self.assertIn(value, source)
        self.assertNotIn("cargo check", source)
        for name in ("runtime-pending-native-merge-ci", "runtime-pending-native-v2-merge-ci"):
            lane = re.search(rf"^  {name}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
                             self.source, re.MULTILINE | re.DOTALL).group(1)
            self.assertIn("needs: runtime-merge-source-binding", lane)
            self.assertIn("base_sha: ${{ needs.runtime-merge-source-binding.outputs.base_sha }}", lane)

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
            with self.subTest(lane=lane, gate="generated HIA catalog"):
                self.assertEqual(source.count("/usr/bin/python3 -B scripts/sync_hia_catalog.py --check"), 1)
            with self.subTest(lane=lane, gate="current HIA rewrite coverage"):
                self.assertEqual(source.count("/usr/bin/python3 -B scripts/check_hia_rewrite_coverage.py"), 1)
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

    def test_native_pending_candidate_has_independent_full_source_lanes(self):
        reusable = WORKFLOW.with_name("hia-pending-native.yml").read_text(encoding="utf-8")
        for name in ("runtime-pending-native-head-ci", "runtime-pending-native-merge-ci"):
            match = re.search(
                rf"^  {name}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
                self.source, re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, name)
            source = match.group(1)
            self.assertIn("uses: ./.github/workflows/hia-pending-native.yml", source)
            if name.endswith("head-ci"):
                self.assertIn("source_sha: ${{ github.event.pull_request.head.sha || github.sha }}", source)
                self.assertIn("head_sha: ${{ github.event.pull_request.head.sha || github.sha }}", source)
            else:
                self.assertIn("if: github.event_name == 'pull_request'", source)
                self.assertIn("source_sha: ${{ github.sha }}", source)
                self.assertIn("head_sha: ${{ github.event.pull_request.head.sha }}", source)
                self.assertIn("base_sha: ${{ needs.runtime-merge-source-binding.outputs.base_sha }}", source)
                self.assertIn("prospective_merge: true", source)
        self.assertIn("HEPTA_HIA_PENDING_VIEW_PROFILE: native-pending-v1", reusable)
        self.assertIn("persist-credentials: false", reusable)
        self.assertIn("ref: ${{ inputs.source_sha }}", reusable)
        self.assertIn('test "$(git rev-parse HEAD)" = "$EXPECTED_SOURCE_SHA"', reusable)
        self.assertIn('test "$(git rev-parse HEAD^1)" = "$EXPECTED_BASE_SHA"', reusable)
        self.assertIn('test "$(git rev-parse HEAD^2)" = "$EXPECTED_HEAD_SHA"', reusable)
        commands = " ".join(reusable.replace("\\\n", " ").split())
        for required in (
            "runs-on: ubuntu-24.04", "timeout-minutes: 150",
            f"rustup toolchain install {RUST_VERSION} --profile minimal",
            f"rustup component add rustfmt clippy --toolchain {RUST_VERSION}",
            f"cargo install --locked --version '={NEXTEST_VERSION}' cargo-nextest",
            "/usr/bin/python3 -I -B scripts/test_hia_pending_native_build.py -v",
            "cargo fmt --all -- --check",
            "cargo build --locked --all-features --release --bins --examples",
        ):
            self.assertIn(required, commands)
        for feature in ("--all-features", "--no-default-features"):
            self.assertIn(f"cargo check --locked --all-targets {feature}", commands)
            self.assertIn(f"cargo clippy --locked --all-targets {feature} -- -D warnings", commands)
            self.assertIn(
                f"cargo nextest run --locked --all-targets {feature} "
                "--test-threads 1 --retries 0 --no-fail-fast", commands,
            )
        for name in GUARD_SUITES:
            self.assertIn(f"/usr/bin/python3 -B -m unittest discover -s scripts -p '{name}' -v", commands)
        self.assertNotIn("continue-on-error:", reusable)
        self.assertNotRegex(commands, r"cargo nextest run[^\n]* (?:-E|--filter-expr) ")


    def _native_pending_v2_release_source(self, reusable, collector):
        """Require the real wrapper step and its unchanged original Cargo call."""
        expected_step = "      - name: Build candidate release binaries and examples\n        env:\n          EXPECTED_SOURCE_SHA: ${{ inputs.source_sha }}\n          EXPECTED_HEAD_SHA: ${{ inputs.head_sha }}\n        run: |\n          set -euo pipefail\n          /usr/bin/python3 -I -B scripts/collect_hia_request_history_v2_build.py build \\\n            --source-root \"$GITHUB_WORKSPACE\" --expected-source \"$EXPECTED_SOURCE_SHA\" \\\n            --expected-head \"$EXPECTED_HEAD_SHA\" \\\n            --budget \"$RUNNER_TEMP/runtime-history-v2-job-budget/BUDGET.json\" \\\n            --out \"$RUNNER_TEMP/runtime-history-v2-release-build\"\n\n"
        steps = re.findall(
            r"^      - name: Build candidate release binaries and examples\n.*?(?=^      - name:|\Z)",
            reusable, re.MULTILINE | re.DOTALL,
        )
        self.assertEqual(len(steps), 1, "exactly one mandatory release build step")
        self.assertEqual(steps[0].rstrip("\n"), expected_step.rstrip("\n"))
        self.assertEqual(reusable.count("scripts/collect_hia_request_history_v2_build.py build"), 1)
        try:
            tree = ast.parse(collector)
        except SyntaxError as error:
            self.fail("collector source is not valid Python: " + str(error))
        bindings = [
            node for node in tree.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "BUILD_ARGV"
                    for target in node.targets)
        ]
        self.assertEqual(len(bindings), 1, "one top-level original Cargo argv")
        self.assertEqual(len(bindings[0].targets), 1)
        try:
            argv = ast.literal_eval(bindings[0].value)
        except (ValueError, TypeError) as error:
            self.fail("original Cargo argv must be a literal: " + str(error))
        self.assertEqual(argv, [
            "cargo", "build", "--locked", "--all-features", "--release", "--bins", "--examples",
        ])
        assignments = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == "BUILD_ARGV"
        ]
        self.assertEqual(len(assignments), 1, "the original argv cannot be rebound")
        children = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "child_main"]
        self.assertEqual(len(children), 1)
        child = children[0]
        expected_args = ast.parse("def child_main(request_path, expected_pin): pass").body[0].args
        self.assertEqual(ast.dump(child.args, include_attributes=False),
                         ast.dump(expected_args, include_attributes=False))
        expected_call = ast.parse(
            "command(root, private, commands, 'original-release-build', BUILD_ARGV, deadline)"
        ).body[0]
        owned = [node for node in child.body if isinstance(node, ast.Try)]
        self.assertEqual(len(owned), 1, "one direct owned build/evidence body")
        actual = [node for node in owned[0].body
                  if ast.dump(node, include_attributes=False) == ast.dump(expected_call, include_attributes=False)]
        self.assertEqual(len(actual), 1, "the original Cargo command must execute directly in the owned body")
        calls = [node for node in ast.walk(child)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "command"
                 and len(node.args) >= 4 and isinstance(node.args[3], ast.Constant)
                 and node.args[3].value == "original-release-build"]
        self.assertEqual(len(calls), 1, "one original release invocation")
        self.assertFalse(any(isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
                             and node.id == "command" for node in ast.walk(child)),
                         "the build child cannot replace the command helper")

    def test_native_pending_v2_candidate_has_independent_full_source_lanes(self):
        reusable = WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8")
        for name in ("runtime-pending-native-v2-head-ci", "runtime-pending-native-v2-merge-ci"):
            match = re.search(
                rf"^  {name}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
                self.source, re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, name)
            source = match.group(1)
            self.assertIn("uses: ./.github/workflows/hia-pending-native-v2.yml", source)
            if name.endswith("head-ci"):
                self.assertIn("source_sha: ${{ github.event.pull_request.head.sha || github.sha }}", source)
                self.assertIn("head_sha: ${{ github.event.pull_request.head.sha || github.sha }}", source)
            else:
                self.assertIn("if: github.event_name == 'pull_request'", source)
                self.assertIn("source_sha: ${{ github.sha }}", source)
                self.assertIn("head_sha: ${{ github.event.pull_request.head.sha }}", source)
                self.assertIn("base_sha: ${{ needs.runtime-merge-source-binding.outputs.base_sha }}", source)
                self.assertIn("prospective_merge: true", source)
        self.assertIn("HEPTA_HIA_PENDING_VIEW_PROFILE: native-pending-v2", reusable)
        self.assertIn("persist-credentials: false", reusable)
        self.assertIn("ref: ${{ inputs.source_sha }}", reusable)
        self.assertIn('test "$(git rev-parse HEAD)" = "$EXPECTED_SOURCE_SHA"', reusable)
        self.assertIn('test "$(git rev-parse HEAD^1)" = "$EXPECTED_BASE_SHA"', reusable)
        self.assertIn('test "$(git rev-parse HEAD^2)" = "$EXPECTED_HEAD_SHA"', reusable)
        commands = " ".join(reusable.replace("\\\n", " ").split())
        for required in (
            "runs-on: ubuntu-24.04", "timeout-minutes: 150",
            f"rustup toolchain install {RUST_VERSION} --profile minimal",
            f"rustup component add rustfmt clippy --toolchain {RUST_VERSION}",
            f"cargo install --locked --version '={NEXTEST_VERSION}' cargo-nextest",
            "/usr/bin/python3 -I -B scripts/test_hia_pending_native_build.py -v",
            "cargo fmt --all -- --check",
        ):
            self.assertIn(required, commands)
        collector = (WORKFLOW.parents[2] / "scripts/collect_hia_request_history_v2_build.py").read_text(encoding="utf-8")
        self._native_pending_v2_release_source(reusable, collector)
        for feature in ("--all-features", "--no-default-features"):
            self.assertIn(f"cargo check --locked --all-targets {feature}", commands)
            self.assertIn(f"cargo clippy --locked --all-targets {feature} -- -D warnings", commands)
            self.assertIn(
                f"cargo nextest run --locked --all-targets {feature} "
                "--test-threads 1 --retries 0 --no-fail-fast", commands,
            )
        for name in GUARD_SUITES:
            self.assertIn(f"/usr/bin/python3 -B -m unittest discover -s scripts -p '{name}' -v", commands)
        self.assertNotIn("continue-on-error:", reusable)
        self.assertNotRegex(commands, r"cargo nextest run[^\n]* (?:-E|--filter-expr) ")

    def test_native_pending_v2_release_missing_optional_or_commented_step_is_rejected(self):
        reusable = WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8")
        collector = (WORKFLOW.parents[2] / "scripts/collect_hia_request_history_v2_build.py").read_text(encoding="utf-8")
        self._native_pending_v2_release_source(reusable, collector)
        line = "          /usr/bin/python3 -I -B scripts/collect_hia_request_history_v2_build.py build \\\n"
        self.assertEqual(reusable.count(line), 1)
        variants = (
            reusable.replace(line, "", 1),
            reusable.replace(line, line.replace("/usr/bin/python3", "# /usr/bin/python3"), 1),
            reusable.replace("      - name: Build candidate release binaries and examples\n",
                             "      - name: Build candidate release binaries and examples\n        if: success()\n", 1),
        )
        for index, changed in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(AssertionError):
                self._native_pending_v2_release_source(changed, collector)

    def test_native_pending_v2_release_missing_commented_or_mutated_argv_is_rejected(self):
        reusable = WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8")
        collector = (WORKFLOW.parents[2] / "scripts/collect_hia_request_history_v2_build.py").read_text(encoding="utf-8")
        self._native_pending_v2_release_source(reusable, collector)
        line = "BUILD_ARGV = ['cargo', 'build', '--locked', '--all-features', '--release', '--bins', '--examples']\n"
        self.assertEqual(collector.count(line), 1)
        variants = (
            collector.replace(line, "", 1),
            collector.replace(line, "# " + line, 1),
            collector.replace(line, line.replace("'--release', ", ""), 1),
            collector.replace(line, line.replace("'--all-features'", "'--no-default-features'"), 1),
        )
        for index, changed in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(AssertionError):
                self._native_pending_v2_release_source(reusable, changed)

    def test_native_pending_v2_release_missing_conditional_or_commented_call_is_rejected(self):
        reusable = WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8")
        collector = (WORKFLOW.parents[2] / "scripts/collect_hia_request_history_v2_build.py").read_text(encoding="utf-8")
        self._native_pending_v2_release_source(reusable, collector)
        line = "        command(root, private, commands, 'original-release-build', BUILD_ARGV, deadline)\n"
        self.assertEqual(collector.count(line), 1)
        variants = (
            collector.replace(line, "", 1),
            collector.replace(line, "        # " + line.lstrip(), 1),
            collector.replace(line, "        if False:\n    " + line, 1),
            collector.replace(line, line.replace("BUILD_ARGV", "['cargo', 'build']"), 1),
        )
        for index, changed in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(AssertionError):
                self._native_pending_v2_release_source(reusable, changed)

    def test_current_coverage_inputs_cannot_be_omitted(self):
        root = WORKFLOW.parents[2]
        for name in ("scripts/check_hia_rewrite_coverage.py", "scripts/test_hia_rewrite_coverage.py"):
            with self.subTest(source=name):
                self.assertIn(name, REQUIRED_QUALIFICATION_FILES)
                self.assertTrue((root / name).is_file())


class NativeReadLaunchCiContractTests(unittest.TestCase):
    TEST = "tests/test_hia_native_read_launch_transport.py"
    DECODER = "src/mcp/runtime/hia_native_read_launch_transport.py"
    LINUX = "/usr/bin/python3 -I -S -B " + TEST + " -v"
    MAC = "python -I -S -B " + TEST + " -v"

    @classmethod
    def setUpClass(cls):
        cls.main = WORKFLOW.read_text(encoding="utf-8")
        cls.pending = {name: WORKFLOW.with_name(name).read_text(encoding="utf-8")
                       for name in ("hia-pending-native.yml", "hia-pending-native-v2.yml")}
        cls.mac = WORKFLOW.with_name("hia-macos-runtime-ci.yml").read_text(encoding="utf-8")

    def _block(self, source, name, step=False):
        prefix = "      - name: " if step else "  "
        suffix = "" if step else ":"
        end = r"^      - name:" if step else r"^  [a-zA-Z0-9_-]+:"
        found = re.findall(rf"^{re.escape(prefix + name + suffix)}\n(.*?)(?={end}|\Z)",
                           source, re.MULTILINE | re.DOTALL)
        self.assertEqual(len(found), 1, name)
        return found[0]

    def _linux(self, source):
        self.assertEqual(source.count(self.LINUX), 1)
        self.assertEqual(len(re.findall(rf"^[ \t]+{re.escape(self.LINUX)}[ \t]*$",
                                        source, re.MULTILINE)), 1)
        self.assertLess(source.index(self.LINUX), source.index("- name: Format"))
        blocks = re.findall(r"^      - name: [^\n]+\n(.*?)(?=^      - name:|\Z)",
                            source, re.MULTILINE | re.DOTALL)
        selected = [block for block in blocks if self.LINUX in block]
        self.assertEqual(len(selected), 1)
        self.assertIn("run: |", selected[0])
        self.assertIn("set -euo pipefail", selected[0])
        self.assertNotRegex(selected[0], r"(?m)^\s+(?:if|continue-on-error):")

    def _assignment(self, tree, name):
        values = [node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)]
        self.assertEqual(len(values), 1, name)
        return ast.dump(values[0], include_attributes=False)

    def _expression(self, text):
        return ast.dump(ast.parse(text, mode="eval").body, include_attributes=False)

    def _mac(self, source):
        for event in ("push", "pull_request"):
            trigger = self._block(source, event)
            self.assertIn("    paths:\n", trigger)
            self.assertEqual(trigger.count("      - '" + self.TEST + "'"), 1)
        rust = self._block(source, "rust")
        self.assertIn("features: [all-features, no-default-features]", rust)
        step = self._block(rust, "Validate NativeRead launch decoding boundaries", True)
        self.assertEqual(rust.count(self.MAC), 1)
        self.assertIn("        id: native_launch_controls\n", step)
        self.assertIn("set -euo pipefail", step)
        self.assertIn(self.MAC + ' 2>&1 | tee "$RUNNER_TEMP/hia-macos-rust/native-read-launch-controls.log"', step)
        self.assertNotRegex(step, r"(?m)^\s+(?:if|continue-on-error):")
        self.assertLess(rust.index(self.MAC), rust.index("- name: Check original Rust formatting"))
        final = self._block(rust, "Recheck every tracked source byte and original stage outcome", True)
        self.assertIn("        if: always()\n", final)
        binding = "NATIVE_LAUNCH_CONTROLS: $" + "{{ steps.native_launch_controls.outcome }}"
        self.assertEqual(final.count(binding), 1)
        scripts = re.findall(r"python -I -B - <<'PY'\n(.*?)^\s*PY\s*$",
                             final, re.MULTILINE | re.DOTALL)
        self.assertEqual(len(scripts), 1)
        tree = ast.parse(textwrap.dedent(scripts[0]))
        expected = "{name.lower(): os.environ[name] for name in ('SOURCE_BEFORE', 'TOOLCHAIN', 'MACOS_CATALOG_CONTROLS', 'NATIVE_LAUNCH_CONTROLS', 'FMT', 'CHECK', 'CLIPPY', 'NEXTEST', 'RELEASE')}"
        self.assertEqual(self._assignment(tree, "outcomes"), self._expression(expected))
        self.assertEqual(self._assignment(tree, "required"),
                         self._expression("{name: 'success' for name in outcomes}"))
        self.assertEqual(self._assignment(tree, "passed"),
                         self._expression("before == after and outcomes == required"))
        overrides = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                     and any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                             and t.value.id == "required" for t in node.targets)]
        expected_override = ast.parse("required['release'] = 'skipped'").body[0]
        self.assertEqual([ast.dump(node, include_attributes=False) for node in overrides],
                         [ast.dump(expected_override, include_attributes=False)])

        guard = ast.parse("if features == 'no-default-features':\n    required['release'] = 'skipped'\n").body[0]
        self.assertIn(ast.dump(guard, include_attributes=False),
                      [ast.dump(node, include_attributes=False) for node in tree.body])
        exit_node = ast.parse("raise SystemExit(0 if passed else 1)").body[0]
        self.assertEqual(ast.dump(tree.body[-1], include_attributes=False),
                         ast.dump(exit_node, include_attributes=False))
        retained = self._block(rust, "Retain complete original logs and source inventories", True)
        self.assertIn("        if: always()\n", retained)
        self.assertIn("path: $" + "{{ runner.temp }}/hia-macos-rust/", retained)

    def test_decoder_runs_once_before_format_in_each_linux_lane(self):
        for name in ("runtime-head-ci", "runtime-merge-ci"):
            with self.subTest(lane=name):
                self._linux(self._block(self.main, name))
        for name, source in self.pending.items():
            with self.subTest(lane=name):
                self._linux(self._block(source, "pending-native"))

    def test_local_runner_schedules_same_decoder_and_requires_both_sources(self):
        entry = (sys.executable, "-I", "-S", "-B", self.TEST, "-v")
        commands = [command for _name, command in CHECKS]
        self.assertEqual(commands.count(entry), 1)
        self.assertLess(commands.index(entry),
                        commands.index(("cargo", "fmt", "--all", "--", "--check")))
        root = WORKFLOW.parents[2]
        for name in (self.TEST, self.DECODER):
            with self.subTest(source=name):
                self.assertEqual(REQUIRED_QUALIFICATION_FILES.count(name), 1)
                self.assertTrue((root / name).is_file())

    def test_mac_matrix_requires_decoder_outcome_and_retains_log(self):
        self._mac(self.mac)

    def test_linux_missing_duplicate_late_or_optional_decoder_is_rejected(self):
        original = self._block(self.main, "runtime-head-ci")
        line = "          " + self.LINUX + "\n"
        self.assertEqual(original.count(line), 1)
        variants = [
            original.replace(line, "", 1),
            original.replace(line, line + line, 1),
            original.replace(line, "", 1) + "\n" + line,
            original.replace(line, line.replace(" -S ", " "), 1),
            original.replace("      - name: Local qualification guard regressions\n",
                             "      - name: Local qualification guard regressions\n        if: success()\n", 1),
        ]
        for index, changed in enumerate(variants):
            with self.subTest(case=index):
                self.assertNotEqual(changed, original)
                with self.assertRaises(AssertionError):
                    self._linux(changed)

    def test_mac_missing_trigger_or_outcome_and_success_bypass_are_rejected(self):
        original = self.mac
        binding = "          NATIVE_LAUNCH_CONTROLS: $" + "{{ steps.native_launch_controls.outcome }}\n"
        variants = [
            original.replace("      - '" + self.TEST + "'\n", "", 1),
            original.replace(self.MAC, self.MAC.replace(" -S ", " "), 1),
            original.replace(binding, "", 1),
            original.replace("'NATIVE_LAUNCH_CONTROLS', ", "", 1),
            original.replace("passed = before == after and outcomes == required",
                             "required['native_launch_controls'] = 'skipped'\n          passed = before == after and outcomes == required", 1),
            original.replace("passed = before == after and outcomes == required",
                             "passed = before == after", 1),
            original.replace("raise SystemExit(0 if passed else 1)", "raise SystemExit(0)", 1),
            original.replace("path: $" + "{{ runner.temp }}/hia-macos-rust/",
                             "path: $" + "{{ runner.temp }}/unrelated/", 1),
        ]
        for index, changed in enumerate(variants):
            with self.subTest(case=index):
                self.assertNotEqual(changed, original)
                with self.assertRaises(AssertionError):
                    self._mac(changed)




class MacScalarCatalogCiContractTests(unittest.TestCase):
    TEST = "tests/hia_macos_scalar_catalog_tests.py"
    COMMAND = "/usr/bin/python3 -I -S -B " + TEST + " -v"
    MAC_STEP = "Validate the explicit macOS scalar catalog and default boundaries"
    MAC_LOG = ' 2>&1 | tee "$RUNNER_TEMP/hia-macos-rust/macos-scalar-catalog-controls.log"'
    DEPENDENCIES = (
        TEST,
        "deploy/hia_mcp_catalog.py",
        "deploy/mcp_tool_contract.py",
        "scripts/sync_hia_catalog.py",
        "deploy/contracts/hepta-hia-agent-macos-arm64-scalar-v1.json",
        "deploy/contracts/hepta-hia-agent-native-v1.json",
        "deploy/contracts/hepta-hia-agent-c703-native-v1.json",
    )

    @classmethod
    def setUpClass(cls):
        cls.main = WORKFLOW.read_text(encoding="utf-8")
        cls.pending = {
            name: WORKFLOW.with_name(name).read_text(encoding="utf-8")
            for name in ("hia-pending-native.yml", "hia-pending-native-v2.yml")
        }
        cls.mac = WORKFLOW.with_name("hia-macos-runtime-ci.yml").read_text(encoding="utf-8")

    def _block(self, source, name, step=False):
        return NativeReadLaunchCiContractTests._block(self, source, name, step)

    def _linux_catalog(self, source):
        self.assertEqual(source.count(self.COMMAND), 1)
        executable = r"^          " + re.escape(self.COMMAND) + r"[ \t]*$"
        self.assertEqual(len(re.findall(executable, source, re.MULTILINE)), 1)
        blocks = re.findall(
            r"^      - name: [^\n]+\n(.*?)(?=^      - name:|\Z)",
            source, re.MULTILINE | re.DOTALL,
        )
        selected = [block for block in blocks if self.COMMAND in block]
        self.assertEqual(len(selected), 1)
        self.assertIn("        run: |\n", selected[0])
        self.assertIn("          set -euo pipefail\n", selected[0])
        self.assertNotRegex(selected[0], r"(?m)^        (?:if|continue-on-error):")
        self.assertLess(source.index(self.COMMAND), source.index("- name: Format"))

    def _mac_catalog(self, source):
        # Keep the complete original NativeRead/source/outcome contract.
        native = NativeReadLaunchCiContractTests(
            "test_mac_matrix_requires_decoder_outcome_and_retains_log"
        )
        native._mac(source)
        for event in ("push", "pull_request"):
            trigger = self._block(source, event)
            for dependency in self.DEPENDENCIES:
                self.assertEqual(trigger.count("      - '" + dependency + "'\n"), 1)
        rust = self._block(source, "rust")
        step = self._block(rust, self.MAC_STEP, True)
        self.assertEqual(rust.count(self.COMMAND), 1)
        self.assertIn("        id: macos_catalog_controls\n", step)
        self.assertIn("        run: |\n", step)
        self.assertIn("          set -euo pipefail\n", step)
        self.assertEqual(step.count("          " + self.COMMAND + self.MAC_LOG + "\n"), 1)
        self.assertNotRegex(step, r"(?m)^        (?:if|continue-on-error):")
        self.assertLess(rust.index(self.MAC_STEP), rust.index("- name: Check original Rust formatting"))
        final = self._block(
            rust, "Recheck every tracked source byte and original stage outcome", True
        )
        binding = "          MACOS_CATALOG_CONTROLS: $" + "{{ steps.macos_catalog_controls.outcome }}\n"
        self.assertEqual(final.count(binding), 1)

    def test_catalog_runs_once_before_format_in_every_linux_lane(self):
        for name in ("runtime-head-ci", "runtime-merge-ci"):
            with self.subTest(lane=name):
                self._linux_catalog(self._block(self.main, name))
        for name, source in self.pending.items():
            with self.subTest(lane=name):
                self._linux_catalog(self._block(source, "pending-native"))

    def test_mac_catalog_is_mandatory_in_both_feature_configurations(self):
        self._mac_catalog(self.mac)

    def test_linux_removed_duplicate_optional_or_late_catalog_is_rejected(self):
        original = self._block(self.main, "runtime-head-ci")
        self._linux_catalog(original)
        line = "          " + self.COMMAND + "\n"
        variants = (
            original.replace(line, "", 1),
            original.replace(line, line + line, 1),
            original.replace(line, line.replace(" -S ", " "), 1),
            original.replace(line, "", 1) + "\n" + line,
            original.replace(
                "      - name: Local qualification guard regressions\n",
                "      - name: Local qualification guard regressions\n        if: success()\n", 1,
            ),
        )
        for index, changed in enumerate(variants):
            with self.subTest(case=index):
                self.assertNotEqual(changed, original)
                with self.assertRaises(AssertionError):
                    self._linux_catalog(changed)

    def test_mac_removed_trigger_command_outcome_or_required_success_is_rejected(self):
        original = self.mac
        self._mac_catalog(original)
        line = "          " + self.COMMAND + self.MAC_LOG + "\n"
        binding = "          MACOS_CATALOG_CONTROLS: $" + "{{ steps.macos_catalog_controls.outcome }}\n"
        variants = (
            original.replace("      - '" + self.TEST + "'\n", "", 1),
            original.replace(line, "", 1),
            original.replace(line, line.replace(" -S ", " "), 1),
            original.replace(
                "      - name: " + self.MAC_STEP + "\n",
                "      - name: " + self.MAC_STEP + "\n        if: success()\n", 1,
            ),
            original.replace(binding, "", 1),
            original.replace("'MACOS_CATALOG_CONTROLS', ", "", 1),
            original.replace(
                "passed = before == after and outcomes == required",
                "required['macos_catalog_controls'] = 'skipped'\n"
                "          passed = before == after and outcomes == required", 1,
            ),
        )
        for index, changed in enumerate(variants):
            with self.subTest(case=index):
                self.assertNotEqual(changed, original)
                with self.assertRaises(AssertionError):
                    self._mac_catalog(changed)



class RequestUsageNativeCiContractTests(unittest.TestCase):
    PROFILE = "  HEPTA_HIA_USAGE_PROFILE: native-usage-v1\n"
    COMMAND = "/usr/bin/python3 -I -B scripts/test_hia_request_usage_native_build.py -v"
    FILES = ('build.rs', 'src/mcp/runtime/request_archive_index.rs', 'src/mcp/runtime/request_usage_native.rs', 'src/mcp/runtime/request_usage_native_pins.rs', 'src/mcp/runtime/request_usage_native_tests.rs', 'src/mcp/runtime/request_usage_projection_tests.rs', 'src/mcp/runtime/request_usage_projection_v1_x86_64.bin', 'hia/native/request_usage_projection_v1.hepta', 'hia/scripts/generate_hia_request_usage_projection_v1.py', 'scripts/test_hia_request_usage_native_build.py', '.github/workflows/hia-pending-native-v2.yml', 'scripts/check_hia_request_usage_policy_matrix.py')

    def _native_usage(self, source):
        environment = re.search(r"^env:\n(.*?)(?=^\S|\Z)", source,
                                re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(environment)
        self.assertEqual(source.count("HEPTA_HIA_USAGE_PROFILE"), 1)
        self.assertIn(self.PROFILE, environment.group(1))
        self.assertEqual(source.count(self.COMMAND), 1)
        self.assertEqual(len(re.findall(r"^          " + re.escape(self.COMMAND) + r"$",
                                        source, re.MULTILINE)), 1)
        blocks = re.findall(r"^      - name: [^\n]+\n(.*?)(?=^      - name:|\Z)",
                            source, re.MULTILINE | re.DOTALL)
        selected = [block for block in blocks if self.COMMAND in block]
        self.assertEqual(len(selected), 1)
        self.assertIn("        run: |\n", selected[0])
        self.assertIn("          set -euo pipefail\n", selected[0])
        self.assertNotRegex(selected[0], r"(?m)^\s+(?:if|continue-on-error):")
        self.assertLess(source.index(self.COMMAND), source.index("- name: Format"))

    def test_usage_is_enabled_in_the_existing_full_native_matrix(self):
        source = WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8")
        self._native_usage(source)
        original = RuntimeCiContractTests("test_native_pending_v2_candidate_has_independent_full_source_lanes")
        original.setUpClass()
        original.test_native_pending_v2_candidate_has_independent_full_source_lanes()

    def test_all_usage_sources_and_the_real_selector_are_required_locally(self):
        root = WORKFLOW.parents[2]
        for name in self.FILES:
            with self.subTest(source=name):
                self.assertEqual(REQUIRED_QUALIFICATION_FILES.count(name), 1)
                self.assertTrue((root / name).is_file())
        commands = [command for _name, command in CHECKS]
        selector = (sys.executable, "-I", "-B", "scripts/test_hia_request_usage_native_build.py", "-v")
        self.assertEqual(commands.count(selector), 1)
        self.assertLess(commands.index(selector),
                        commands.index(("cargo", "fmt", "--all", "--", "--check")))

    def test_removed_reference_duplicate_optional_or_late_usage_admission_is_rejected(self):
        source = WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8")
        line = "          " + self.COMMAND + "\n"
        variants = (
            source.replace(self.PROFILE, "", 1),
            source.replace(self.PROFILE, self.PROFILE.replace("native-usage-v1", "reference"), 1),
            source.replace(self.PROFILE, self.PROFILE + self.PROFILE, 1),
            source.replace(line, "", 1),
            source.replace(line, line + line, 1),
            source.replace(line, "", 1) + line,
            source.replace("      - name: Candidate build admission and qualification guard regressions\n",
                           "      - name: Candidate build admission and qualification guard regressions\n        if: success()\n", 1),
        )
        for index, changed in enumerate(variants):
            with self.subTest(case=index):
                self.assertNotEqual(changed, source)
                with self.assertRaises(AssertionError):
                    self._native_usage(changed)


    def _policy_matrix(self, source):
        command = '/usr/bin/python3 -I -B scripts/check_hia_request_usage_policy_matrix.py --output "$RUNNER_TEMP/hia-usage-policy-matrix"'
        self.assertEqual(source.count(command), 1)
        self.assertEqual(len(re.findall(r"^          " + re.escape(command) + r"$", source, re.MULTILINE)), 1)
        blocks = re.findall(r"^      - name: [^\n]+\n(.*?)(?=^      - name:|\Z)", source, re.MULTILINE | re.DOTALL)
        selected = [block for block in blocks if command in block]
        self.assertEqual(len(selected), 1)
        self.assertIn("        run: |\n", selected[0])
        self.assertIn("          set -euo pipefail\n", selected[0])
        self.assertNotRegex(selected[0], r"(?m)^\s+(?:if|continue-on-error):")
        self.assertLess(source.index("- name: Test without remote filesystem in isolated processes"), source.index(command))
        self.assertLess(source.index(command), source.index("- name: Build candidate release binaries and examples"))

    def test_independent_usage_policies_follow_the_complete_no_default_build(self):
        self._policy_matrix(WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8"))

    def test_missing_duplicate_optional_or_moved_policy_matrix_is_rejected(self):
        source = WORKFLOW.with_name("hia-pending-native-v2.yml").read_text(encoding="utf-8")
        line = "          " + '/usr/bin/python3 -I -B scripts/check_hia_request_usage_policy_matrix.py --output "$RUNNER_TEMP/hia-usage-policy-matrix"' + "\n"
        variants = (
            source.replace(line, "", 1),
            source.replace(line, line + line, 1),
            source.replace(line, "", 1) + line,
            source.replace("      - name: Independent usage overflow and assertion policies\n", "      - name: Independent usage overflow and assertion policies\n        if: success()\n", 1),
        )
        for index, changed in enumerate(variants):
            with self.subTest(case=index):
                self.assertNotEqual(changed, source)
                with self.assertRaises(AssertionError):
                    self._policy_matrix(changed)

    def _usage_dependency_fixture(self):
        from check_hia_request_usage_policy_matrix import TARGET_TRIPLE
        repo, target = Path("/tmp/hia-policy-source"), Path("/tmp/hia-policy-target")
        root = "path+file:///tmp/hia-policy-source#hepta-runtime@0.1.0"
        packages = [{"id": root, "name": "hepta-runtime", "manifest_path": str(repo / "Cargo.toml")}]
        nodes = [{"id": root, "deps": []}]
        events = []
        for name, version, features in (
            ("anyhow", "1.0.104", ["default", "std"]),
            ("serde_json", "1.0.151", ["alloc", "default", "float_roundtrip", "raw_value", "std"]),
            ("sha2", "0.11.0", ["alloc", "default", "oid"]),
        ):
            package_id = "registry+https://github.com/rust-lang/crates.io-index#" + name + "@" + version
            library = {"name": name, "kind": ["lib"], "crate_types": ["lib"],
                       "src_path": "/registry/" + name + "/lib.rs", "edition": "2021"}
            packages.append({"id": package_id, "name": name, "version": version, "targets": [library]})
            nodes.append({"id": package_id, "features": features})
            nodes[0]["deps"].append({"name": name, "pkg": package_id,
                                     "dep_kinds": [{"kind": None, "target": None}]})
            events.append({"reason": "compiler-artifact", "package_id": package_id, "target": library,
                           "features": features, "profile": {"test": False}, "executable": None,
                           "filenames": [str(target / TARGET_TRIPLE / "debug" / ("lib" + name + ".rlib"))]})
        events.append({"reason": "build-finished", "success": True})
        return repo, target, {"packages": packages, "resolve": {"root": root, "nodes": nodes}}, events

    def test_usage_dependencies_distinguish_build_host_and_target_root_libraries(self):
        from check_hia_request_usage_policy_matrix import dependency_specs, select_dependency_artifacts
        repo, target, metadata, events = self._usage_dependency_fixture()
        host = copy.deepcopy(events[1])
        host["features"] = ["default", "std"]
        host["filenames"] = [str(target / "debug/deps/libserde_json-build-host.rlib")]
        wire = ("\n".join(json.dumps(row) for row in [host, *events]) + "\n").encode()
        selected = dependency_specs(metadata, repo)
        actual = select_dependency_artifacts(wire, selected, target)
        self.assertEqual(set(actual), {"anyhow", "serde_json", "sha2"})
        for name, value in actual.items():
            self.assertEqual(value["artifact"]["package_id"], selected[name]["package_id"])
            self.assertEqual(value["artifact"]["features"], selected[name]["features"])
            self.assertEqual(Path(value["library"]).name, "lib" + name + ".rlib")

    def test_usage_dependency_feature_identity_target_and_completion_mismatches_are_rejected(self):
        from check_hia_request_usage_policy_matrix import dependency_specs, select_dependency_artifacts
        repo, target, metadata, events = self._usage_dependency_fixture()
        selected = dependency_specs(metadata, repo)
        variants = []
        changed = copy.deepcopy(events); changed[1]["features"] = ["default", "std"]; variants.append(changed)
        changed = copy.deepcopy(events); changed[0]["package_id"] += "-different"; variants.append(changed)
        changed = copy.deepcopy(events); changed[2]["filenames"] = ["/tmp/other-target/libsha2.rlib"]; variants.append(changed)
        changed = copy.deepcopy(events); changed[-1]["success"] = False; variants.append(changed)
        variants.extend((copy.deepcopy(events[:-1]), [*copy.deepcopy(events), copy.deepcopy(events[0])]))
        for index, changed in enumerate(variants):
            with self.subTest(artifact=index), self.assertRaises(RuntimeError):
                select_dependency_artifacts(("\n".join(json.dumps(row) for row in changed) + "\n").encode(), selected, target)
        duplicate = copy.deepcopy(metadata)
        duplicate["resolve"]["nodes"][0]["deps"].append(copy.deepcopy(duplicate["resolve"]["nodes"][0]["deps"][0]))
        wrong_root = copy.deepcopy(metadata); wrong_root["packages"][0]["manifest_path"] = "/tmp/other/Cargo.toml"
        for changed in (duplicate, wrong_root):
            with self.assertRaises(RuntimeError):
                dependency_specs(changed, repo)

if __name__ == "__main__":
    unittest.main()
