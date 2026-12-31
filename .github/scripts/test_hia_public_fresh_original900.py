#!/usr/bin/env python3
"""Temporary-source and real owner controls; no HIA qualification is simulated."""
import importlib.util
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("_public9979_controls", HERE / "hia_public_fresh_original900.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
ROOT = HERE.parents[1]

CONTROLLER_EDITS = [
  [
    "def native_command(python, roots, output):",
    "def legacy_default_command(python, roots, output):"
  ],
  [
    "\ndef prepare(roots, output, python):",
    "\nFRESH_PROFILE = \"native/public_hia_service_compiler_1419_fresh_v1.json\"\nORIGINAL_PROFILE = \"native/public_hia_service_compiler_1419_v1.json\"\nAUTHOR_DIRECTORY = \"current-service-profile-author\"\n\n\ndef unique_pairs(pairs):\n    result = {}\n    for name, value in pairs:\n        require(name not in result, \"duplicate fresh author metadata key\")\n        result[name] = value\n    return result\n\n\ndef document(raw):\n    def constant(value):\n        raise ValueError(\"nonfinite fresh author metadata number: \" + value)\n    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=constant)\n\n\ndef author_inventory(root):\n    root = Path(root)\n    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),\n            \"canonical fresh author product directory required\")\n    paths = []\n    for path in root.rglob(\"*\"):\n        info = path.lstat()\n        require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),\n                \"nonordinary fresh author product\")\n        if stat.S_ISREG(info.st_mode):\n            require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022\n                    and info.st_nlink == 1 and info.st_size <= (64 << 20) + 96,\n                    \"original bounded nine-field author custody required\")\n            paths.append(path)\n    require(0 < len(paths) <= 8192, \"complete bounded fresh author inventory required\")\n    return {path.relative_to(root).as_posix(): captured(path) for path in sorted(paths)}\n\n\ndef profile_author_command(python, roots, output):\n    return [python, \"-I\", \"-B\",\n            str(roots[\"runtime\"] / \"hia/scripts/public_hia_service_compiler.py\"),\n            \"--runtime\", str(roots[\"runtime\"] / \"hia\"), \"--hepta\", str(roots[\"core\"]),\n            \"--cold\", str(output / \"core-cold.json\"),\n            \"--output\", str(output / AUTHOR_DIRECTORY), \"--author-profile\",\n            \"--expected-hepta-commit\", SOURCES[\"core\"][0],\n            \"--expected-hepta-tree\", SOURCES[\"core\"][1],\n            \"--g3-baseline\", str(output / \"modular-chain\"),\n            \"--g3-generations\", str(output / \"recursive-bool-chain\")]\n\n\ndef profile_author_snapshot(roots, output):\n    \"\"\"Retain real original-author products; the compiler still admits them fully.\"\"\"\n    root = output / AUTHOR_DIRECTORY\n    before = author_inventory(root)\n    required = {\"candidate-profile.json\", \"public_hia_service_compiler.json\", \"PROFILE_AUTHOR.json\"}\n    require(required <= set(before), \"complete original author outputs are missing\")\n    raw = {name: (root / name).read_bytes() for name in required}\n    require(raw[\"candidate-profile.json\"] == raw[\"public_hia_service_compiler.json\"],\n            \"published profile differs from actual admitted candidate\")\n    original = document((roots[\"runtime\"] / \"hia\" / ORIGINAL_PROFILE).read_bytes())\n    expected = document(encoded(original))\n    cold = document((output / \"core-cold.json\").read_bytes())\n    expected[\"baseline\"] = pin_file(output / \"modular-chain/chain.json\")\n    expected[\"generations\"] = pin_file(output / \"recursive-bool-chain/chain.json\")\n    expected[\"cold\"][\"report\"] = pin_file(output / \"core-cold.json\")\n    expected[\"cold\"][\"qualification\"] = pin_file(Path(cold[\"nested_report\"]))\n    require(raw[\"public_hia_service_compiler.json\"] == encoded(expected),\n            \"fresh original author changed a fixed field or selected another producer\")\n    report = document(raw[\"PROFILE_AUTHOR.json\"])\n    require(type(report) is dict and set(report) == {\n                \"schema\", \"status\", \"profile\", \"source_identity\", \"compiler_custody_inputs\",\n                \"target_executed\", \"whole_public_runtime_qualified\", \"production_activated\"}\n            and report[\"schema\"] == \"hepta.runtime.current-service-compiler-profile-author.v2\"\n            and report[\"status\"] == \"COMPLETE_CURRENT_COLD_AND_G3_PROFILE_ADMITTED\"\n            and report[\"profile\"] == pin_file(root / \"public_hia_service_compiler.json\")\n            and report[\"source_identity\"] == dict(zip((\"commit\", \"tree\"), SOURCES[\"core\"]))\n            and all(report[name] is False for name in\n                    (\"target_executed\", \"whole_public_runtime_qualified\", \"production_activated\")),\n            \"complete original fresh-author receipt or scope differs\")\n    authority = report[\"compiler_custody_inputs\"]\n    require(type(authority) is dict\n            and authority.get(\"schema\") == \"hepta.runtime.current-service-compiler-custody.v2\"\n            and authority.get(\"mode\") == \"cold-b3-and-recursive-bool-g3.v1\"\n            and authority.get(\"source_identity\") == report[\"source_identity\"]\n            and authority.get(\"profile\") == pin_file(root / \"candidate-profile.json\")\n            and authority.get(\"baseline\") == expected[\"baseline\"]\n            and authority.get(\"generations\") == expected[\"generations\"]\n            and authority.get(\"original_owned_process_budgets\") == CHILD_BUDGETS\n            and authority.get(\"owner_memory_bytes\") == 256 << 20\n            and authority.get(\"owner_stack_bytes\") == 8 << 20\n            and authority.get(\"all_original_16_stages_160_calls_admitted\") is True\n            and authority.get(\"whole_public_runtime_qualified\") is False\n            and authority.get(\"production_activated\") is False,\n            \"complete original author compiler custody differs\")\n    require(author_inventory(root) == before, \"fresh author bytes, nine fields or inventory changed\")\n    return {\"root\": str(root), \"files\": before,\n            \"candidate\": pin_file(root / \"candidate-profile.json\"),\n            \"profile\": pin_file(root / \"public_hia_service_compiler.json\"),\n            \"author_report\": pin_file(root / \"PROFILE_AUTHOR.json\"),\n            \"source_recipe\": pin_file(roots[\"runtime\"] / \"hia\" / FRESH_PROFILE),\n            \"consumer_full_admission_required\": True,\n            \"native_qualification_transferred\": False}\n\n\ndef native_command(python, roots, output):\n    command = legacy_default_command(python, roots, output)\n    command[command.index(\"--service-compiler-profile\") + 1] = FRESH_PROFILE\n    command += [\"--current-public-compiler\",\n                \"--expected-runtime-commit\", SOURCES[\"runtime\"][0],\n                \"--expected-runtime-tree\", SOURCES[\"runtime\"][1],\n                \"--expected-hepta-commit\", SOURCES[\"core\"][0],\n                \"--expected-hepta-tree\", SOURCES[\"core\"][1]]\n    return command\n\n\ndef prepare(roots, output, python):"
  ],
  [
    "        command = native_command(python, roots, output)\n        report[\"command\"] = command",
    "        formal = load_formal(roots[\"runtime\"])\n        report[\"profile_author_command\"] = profile_author_command(python, roots, output)\n        report[\"active_owner\"] = \"profile-author-original900\"\n        save(output / \"native-invocation.json\", report)\n        report[\"profile_author_owner\"] = execute(formal, roots[\"runtime\"],\n            output / \"commands/profile-author-original900\", \"complete-fresh-original-profile-author\",\n            report[\"profile_author_command\"], deadline)\n        authored_before = profile_author_snapshot(roots, output)\n        report[\"fresh_profile_author\"] = authored_before\n        command = native_command(python, roots, output)\n        report[\"active_owner\"] = \"native-original900\"\n        report[\"command\"] = command"
  ],
  [
    "        formal = load_formal(roots[\"runtime\"])\n        row = execute(formal, roots[\"runtime\"], output / \"commands/native-original900\",",
    "        row = execute(formal, roots[\"runtime\"], output / \"commands/native-original900\","
  ],
  [
    "        require(before == after, \"complete source changed during native construction\")",
    "        require(before == after, \"complete source changed during native construction\")\n        require(profile_author_snapshot(roots, output) == authored_before,\n                \"fresh original author product custody changed during construction\")"
  ],
  [
    "        step = output / \"commands/native-original900/owners/000.json\"",
    "        active_owner = report.get(\"active_owner\", \"native-original900\")\n        require(active_owner in (\"profile-author-original900\", \"native-original900\"), \"unknown original owner stage\")\n        step = output / \"commands\" / active_owner / \"owners/000.json\""
  ],
  [
    "              \"returncode\": None, \"timed_out\": False, \"source_unchanged\": False}",
    "              \"returncode\": None, \"timed_out\": False, \"source_unchanged\": False,\n              \"construction_mode\": \"explicit-current-public-with-fresh-original-author\",\n              \"legacy_default_graph_qualified\": False,\n              \"current_authority_and_helper_qualification_transferred\": False}"
  ],
  [
    ".github/scripts/hia_public_9979_original900.py",
    ".github/scripts/hia_public_fresh_original900.py"
  ],
  [
    ".github/scripts/test_hia_public_9979_original900.py",
    ".github/scripts/test_hia_public_fresh_original900.py"
  ],
  [
    ".github/workflows/hia-public-9979-original900.yml",
    ".github/workflows/hia-public-fresh-original900.yml"
  ],
  [
    "    \"runtime\": (\"9979c0fc0ef6404120f31d13a9b6d51718d37ca8\", \"c77fa5010c9f406d5a99a86e99f30ef8c050389e\"),",
    "    \"runtime\": (\"6b67ab37a706ec0a3d9494ff5f1f040916070e68\", \"348db65e1a878ebb63df4182c41e545bc8621ccd\"),"
  ],
  [
    "\"schema\": \"hepta.audit.fresh-public9979-prerequisites.v1\"",
    "\"schema\": \"hepta.audit.fresh-current-public-prerequisites.v2\""
  ],
  [
    "    require(type(report) is dict and set(report) == {",
    "    require(type(report) is dict and encoded(report) == raw[\"PROFILE_AUTHOR.json\"] and set(report) == {"
  ],
  [
    "            and report[\"profile\"] == pin_file(root / \"public_hia_service_compiler.json\")",
    "            and encoded(report[\"profile\"]) == encoded(pin_file(root / \"public_hia_service_compiler.json\"))"
  ],
  [
    "            and authority.get(\"profile\") == pin_file(root / \"candidate-profile.json\")\n            and authority.get(\"baseline\") == expected[\"baseline\"]\n            and authority.get(\"generations\") == expected[\"generations\"]\n            and authority.get(\"original_owned_process_budgets\") == CHILD_BUDGETS\n            and authority.get(\"owner_memory_bytes\") == 256 << 20\n            and authority.get(\"owner_stack_bytes\") == 8 << 20",
    "            and encoded(authority.get(\"profile\")) == encoded(pin_file(root / \"candidate-profile.json\"))\n            and encoded(authority.get(\"baseline\")) == encoded(expected[\"baseline\"])\n            and encoded(authority.get(\"generations\")) == encoded(expected[\"generations\"])\n            and encoded(authority.get(\"original_owned_process_budgets\")) == encoded(CHILD_BUDGETS)\n            and type(authority.get(\"owner_memory_bytes\")) is int\n            and authority[\"owner_memory_bytes\"] == 256 << 20\n            and type(authority.get(\"owner_stack_bytes\")) is int\n            and authority[\"owner_stack_bytes\"] == 8 << 20"
  ]
]


class SchedulingControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.area = Path(self.temporary.name).resolve()
        self.repo = self.area / "repo"
        self.repo.mkdir()
        self.command("init", "-q")
        self.command("config", "user.name", "Inert Fixture")
        self.command("config", "user.email", "fixture@example.invalid")
        (self.repo / "a.txt").write_bytes(b"original bytes\n")
        (self.repo / ".gitignore").write_bytes(b"__pycache__/\n")
        for item in (self.repo / "a.txt", self.repo / ".gitignore"):
            item.chmod(0o644)
        self.command("add", "a.txt", ".gitignore")
        self.command("commit", "-qm", "inert source")
        self.expected = tuple(self.command("rev-parse", ref).decode().strip() for ref in ("HEAD", "HEAD^{tree}"))

    def command(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], stderr=subprocess.PIPE)

    def test_complete_source_copy_and_native_identity(self):
        retained = self.area / "source"
        first = gate.snapshot(self.repo, self.expected, retained)
        self.assertEqual(first, gate.snapshot(self.repo, self.expected))
        self.assertEqual(set(first["files"]), {"a.txt", ".gitignore"})
        self.assertEqual((retained / "files/a.txt").read_bytes(), b"original bytes\n")
        self.assertEqual(len(first["files"]["a.txt"]["native9"]), 9)

    def test_hidden_index_change_still_checks_complete_bytes(self):
        self.command("update-index", "--assume-unchanged", "a.txt")
        (self.repo / "a.txt").write_bytes(b"modified bytes\n")
        self.assertEqual(self.command("status", "--porcelain=v1"), b"")
        with self.assertRaisesRegex(ValueError, "tracked source bytes"):
            gate.snapshot(self.repo, self.expected)

    def test_full_mode_change_is_refused(self):
        (self.repo / "a.txt").chmod(0o600)
        with self.assertRaisesRegex(ValueError, "exact Git mode"):
            gate.snapshot(self.repo, self.expected)

    def test_hardlinked_source_is_refused(self):
        os.link(self.repo / "a.txt", self.area / "hardlink")
        with self.assertRaisesRegex(ValueError, "single-link"):
            gate.snapshot(self.repo, self.expected)

    def test_symlink_source_is_refused(self):
        path = self.repo / "a.txt"
        path.rename(self.area / "other")
        path.symlink_to(self.area / "other")
        with self.assertRaisesRegex(ValueError, "canonical"):
            gate.captured(path)

    def test_same_bytes_replacement_during_read_is_refused(self):
        path = self.repo / "a.txt"
        original_read = os.read
        changed = False
        def read(fd, size):
            nonlocal changed
            result = original_read(fd, size)
            if not changed:
                changed = True
                replacement = self.area / "replacement"
                replacement.write_bytes(path.read_bytes())
                replacement.replace(path)
            return result
        with patch.object(gate.os, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "changed during complete capture"):
                gate.captured(path)

    def test_ignored_project_bytecode_is_refused(self):
        (self.repo / "__pycache__").mkdir()
        (self.repo / "__pycache__/a.pyc").write_bytes(b"inert cache")
        with self.assertRaisesRegex(ValueError, "cached project bytecode"):
            gate.snapshot(self.repo, self.expected)

    def test_different_commit_is_refused(self):
        with self.assertRaisesRegex(ValueError, "commit/tree differs"):
            gate.snapshot(self.repo, ("0" * 40, self.expected[1]))

    def controller_fixture(self):
        for name in (".github/scripts/hia_public_fresh_original900.py",
                     ".github/scripts/test_hia_public_fresh_original900.py",
                     ".github/workflows/hia-public-fresh-original900.yml"):
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"# inert scheduling source\n")
        self.command("add", ".github")
        self.command("commit", "-qm", "inert controller")
        return self.command("rev-parse", "HEAD").decode().strip()

    def test_scheduling_source_is_exactly_committed_and_rechecked(self):
        commit = self.controller_fixture()
        path = self.repo / ".github/scripts/hia_public_fresh_original900.py"
        with patch.object(gate, "__file__", str(path)), patch.dict(os.environ, {"GITHUB_SHA": commit}):
            first = gate.controller_identity(self.area / "controller-capture")
            self.assertEqual(first, gate.controller_identity())
            self.assertEqual(len(first["files"]), 3)
            path.write_bytes(b"# changed scheduling source\n")
            with self.assertRaisesRegex(ValueError, "committed Git blob"):
                gate.controller_identity()

    def test_wrong_actual_workflow_head_is_refused(self):
        self.controller_fixture()
        path = self.repo / ".github/scripts/hia_public_fresh_original900.py"
        with patch.object(gate, "__file__", str(path)), patch.dict(os.environ, {"GITHUB_SHA": "0" * 40}):
            with self.assertRaisesRegex(ValueError, "actual workflow scheduling source differs"):
                gate.controller_identity()

    def test_original_full_default_command_has_no_member_reuse(self):
        roots = {name: self.area / name for name in gate.SOURCES}
        argv = gate.legacy_default_command(sys.executable, roots, self.area / "output")
        self.assertEqual(argv[:4], [sys.executable, "-I", "-S", "-B"])
        self.assertEqual(argv[argv.index("--service-compiler-profile") + 1], "native/public_hia_service_compiler_1419_v1.json")
        self.assertEqual(argv[argv.index("--service-external-sources") + 1], "native/public_hia_service_current_1419_sources.json")
        self.assertIn("--service-g3-baseline", argv)
        self.assertIn("--service-g3-generations", argv)
        self.assertNotIn("--reuse-manifests", argv)
        self.assertNotIn("--current-public-compiler", argv)
        self.assertEqual(gate.NATIVE_SECONDS, 900)
        self.assertEqual(gate.CHILD_BUDGETS, {"wall_seconds": 20, "CPU_seconds": 10, "cleanup_seconds": 3})

    def test_current_command_binds_the_fresh_profile_and_both_exact_tuples(self):
        roots = {name: self.area / name for name in gate.SOURCES}
        output = self.area / "output"
        argv = gate.native_command(sys.executable, roots, output)
        self.assertEqual(argv[:4], [sys.executable, "-I", "-S", "-B"])
        self.assertEqual(argv.count("--current-public-compiler"), 1)
        self.assertEqual(argv[argv.index("--service-compiler-profile") + 1], gate.FRESH_PROFILE)
        self.assertEqual(argv[argv.index("--hepta") + 1], str(roots["legacy"]))
        self.assertEqual(argv[argv.index("--service-hepta") + 1], str(roots["core"]))
        for option, value in (("--expected-runtime-commit", gate.SOURCES["runtime"][0]),
                              ("--expected-runtime-tree", gate.SOURCES["runtime"][1]),
                              ("--expected-hepta-commit", gate.SOURCES["core"][0]),
                              ("--expected-hepta-tree", gate.SOURCES["core"][1])):
            self.assertEqual(argv.count(option), 1)
            self.assertEqual(argv[argv.index(option) + 1], value)
        self.assertNotIn("--reuse-manifests", argv)
        self.assertNotIn("--authority-image-profile", argv)
        self.assertNotIn("--service-helper-image-profile", argv)

    def test_original_profile_author_has_all_fresh_original_inputs(self):
        roots = {name: self.area / name for name in gate.SOURCES}
        output = self.area / "output"
        argv = gate.profile_author_command(sys.executable, roots, output)
        self.assertEqual(argv[:4], [sys.executable, "-I", "-B",
            str(roots["runtime"] / "hia/scripts/public_hia_service_compiler.py")])
        self.assertIn("--author-profile", argv)
        for option, value in (("--cold", output / "core-cold.json"),
                              ("--output", output / gate.AUTHOR_DIRECTORY),
                              ("--g3-baseline", output / "modular-chain"),
                              ("--g3-generations", output / "recursive-bool-chain")):
            self.assertEqual(argv[argv.index(option) + 1], str(value))
        self.assertEqual(argv[argv.index("--expected-hepta-commit") + 1], gate.SOURCES["core"][0])
        self.assertEqual(argv[argv.index("--expected-hepta-tree") + 1], gate.SOURCES["core"][1])
        self.assertNotIn("--compiler-profile", argv)
        self.assertNotIn("--reuse-manifests", argv)

    def test_author_and_graph_share_the_original_absolute_deadline(self):
        tree = ast.parse(Path(gate.__file__).read_bytes())
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "native")
        calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "execute"]
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(isinstance(call.args[-1], ast.Name)
                            and call.args[-1].id == "deadline" for call in calls))
        deadlines = [node for node in ast.walk(function) if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == "deadline" for target in node.targets)]
        self.assertEqual(len(deadlines), 1)
        self.assertEqual(ast.unparse(deadlines[0].value), "started + NATIVE_SECONDS")
        snapshots = [node for node in ast.walk(function) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Name) and node.func.id in ("snapshot", "profile_author_snapshot")]
        self.assertTrue(snapshots)
        self.assertTrue(all(node.lineno > deadlines[0].lineno for node in snapshots))
        self.assertEqual(gate.NATIVE_SECONDS, 900)
        self.assertEqual(gate.CHILD_BUDGETS, {"wall_seconds": 20, "CPU_seconds": 10, "cleanup_seconds": 3})

    def test_complete_original_controller_source_remains_exactly_invertible(self):
        text = Path(gate.__file__).read_text()
        for before, after in reversed(CONTROLLER_EDITS):
            self.assertEqual(text.count(after), 1)
            text = text.replace(after, before, 1)
        raw = text.encode()
        self.assertEqual(len(raw), 18853)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "630c7646ece96d7df92e1c74ad16c18ce523cedccea994cdebf9fbb1d964fa1f")

    def author_fixture(self):
        folder = self.area / ("metadata-fixture-" + str(len(list(self.area.glob("metadata-fixture-*")))))
        folder.mkdir()
        roots = {name: folder / name for name in gate.SOURCES}
        for root in roots.values():
            root.mkdir()
        output = folder / "output"
        output.mkdir()
        for name in ("modular-chain", "recursive-bool-chain"):
            (output / name).mkdir()
            (output / name / "chain.json").write_bytes(b'{"scope":"synthetic metadata only"}\n')
        nested = output / "qualification.json"
        nested.write_bytes(b'{"scope":"synthetic metadata only"}\n')
        (output / "core-cold.json").write_bytes(gate.encoded({"nested_report": str(nested)}))
        original = (ROOT / "hia" / gate.ORIGINAL_PROFILE).read_bytes()
        profile = gate.document(original)
        original_path = roots["runtime"] / "hia" / gate.ORIGINAL_PROFILE
        original_path.parent.mkdir(parents=True)
        original_path.write_bytes(original)
        recipe = roots["runtime"] / "hia" / gate.FRESH_PROFILE
        recipe.write_bytes((ROOT / "hia" / gate.FRESH_PROFILE).read_bytes())
        profile["baseline"] = gate.pin_file(output / "modular-chain/chain.json")
        profile["generations"] = gate.pin_file(output / "recursive-bool-chain/chain.json")
        profile["cold"]["report"] = gate.pin_file(output / "core-cold.json")
        profile["cold"]["qualification"] = gate.pin_file(nested)
        author = output / gate.AUTHOR_DIRECTORY
        author.mkdir()
        candidate = author / "candidate-profile.json"
        published = author / "public_hia_service_compiler.json"
        candidate.write_bytes(gate.encoded(profile))
        published.write_bytes(candidate.read_bytes())
        identity = dict(zip(("commit", "tree"), gate.SOURCES["core"]))
        authority = {
            "schema": "hepta.runtime.current-service-compiler-custody.v2",
            "mode": "cold-b3-and-recursive-bool-g3.v1", "source_identity": identity,
            "profile": gate.pin_file(candidate), "baseline": profile["baseline"],
            "generations": profile["generations"], "original_owned_process_budgets": dict(gate.CHILD_BUDGETS),
            "owner_memory_bytes": 256 << 20, "owner_stack_bytes": 8 << 20,
            "all_original_16_stages_160_calls_admitted": True,
            "whole_public_runtime_qualified": False, "production_activated": False,
            "fixture_scope": "synthetic metadata only; no source or native admission",
        }
        report = {"schema": "hepta.runtime.current-service-compiler-profile-author.v2",
                  "status": "COMPLETE_CURRENT_COLD_AND_G3_PROFILE_ADMITTED",
                  "profile": gate.pin_file(published), "source_identity": identity,
                  "compiler_custody_inputs": authority, "target_executed": False,
                  "whole_public_runtime_qualified": False, "production_activated": False}
        report_path = author / "PROFILE_AUTHOR.json"
        report_path.write_bytes(gate.encoded(report))
        (author / "admission").mkdir()
        (author / "admission/complete.json").write_bytes(b'{"scope":"synthetic metadata only"}\n')
        return roots, output, author, report, report_path

    def test_fresh_author_metadata_retains_complete_files_and_nine_fields(self):
        roots, output, author, report, report_path = self.author_fixture()
        actual = gate.profile_author_snapshot(roots, output)
        self.assertEqual(set(actual["files"]), {"candidate-profile.json",
            "public_hia_service_compiler.json", "PROFILE_AUTHOR.json", "admission/complete.json"})
        self.assertTrue(all(len(row["native9"]) == 9 for row in actual["files"].values()))
        self.assertEqual(actual["author_report"], gate.pin_file(report_path))
        self.assertIs(actual["consumer_full_admission_required"], True)
        self.assertIs(actual["native_qualification_transferred"], False)
        self.assertEqual(actual, gate.profile_author_snapshot(roots, output))

    def test_author_report_canonical_and_duplicate_keys_are_checked(self):
        for mode in ("noncanonical", "duplicate"):
            with self.subTest(mode=mode):
                roots, output, author, report, report_path = self.author_fixture()
                if mode == "noncanonical":
                    report_path.write_bytes(json.dumps(report).encode())
                else:
                    raw = report_path.read_bytes()
                    report_path.write_bytes(raw.replace(b'{\n', b'{\n  "status": "duplicate",\n', 1))
                with self.assertRaises(ValueError):
                    gate.profile_author_snapshot(roots, output)

    def test_author_receipt_flags_and_exact_integer_custody_cannot_change(self):
        for key in ("target_executed", "whole_public_runtime_qualified", "production_activated"):
            for value in (True, 0):
                with self.subTest(key=key, value=value):
                    roots, output, author, report, report_path = self.author_fixture()
                    report[key] = value
                    report_path.write_bytes(gate.encoded(report))
                    with self.assertRaises(ValueError):
                        gate.profile_author_snapshot(roots, output)
        for key in ("owner_memory_bytes", "owner_stack_bytes"):
            roots, output, author, report, report_path = self.author_fixture()
            authority = report["compiler_custody_inputs"]
            authority[key] = float(authority[key])
            report_path.write_bytes(gate.encoded(report))
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.profile_author_snapshot(roots, output)
        roots, output, author, report, report_path = self.author_fixture()
        report["compiler_custody_inputs"]["original_owned_process_budgets"]["cleanup_seconds"] = 3.0
        report_path.write_bytes(gate.encoded(report))
        with self.assertRaises(ValueError):
            gate.profile_author_snapshot(roots, output)

    def test_old_producer_paths_and_fixed_profile_edits_are_refused(self):
        for mode in ("old-path", "fixed-field"):
            roots, output, author, report, report_path = self.author_fixture()
            published = author / "public_hia_service_compiler.json"
            profile = gate.document(published.read_bytes())
            if mode == "old-path":
                profile["baseline"] = gate.document((ROOT / "hia" / gate.ORIGINAL_PROFILE).read_bytes())["baseline"]
            else:
                profile["source_capacity"] += 1
            for name in ("candidate-profile.json", "public_hia_service_compiler.json"):
                (author / name).write_bytes(gate.encoded(profile))
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "fixed field or selected another producer"):
                gate.profile_author_snapshot(roots, output)

    def test_candidate_and_publication_cannot_supply_different_bytes(self):
        roots, output, author, report, report_path = self.author_fixture()
        path = author / "candidate-profile.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "actual admitted candidate"):
            gate.profile_author_snapshot(roots, output)

    def test_same_bytes_inode_change_during_author_read_is_refused(self):
        roots, output, author, report, report_path = self.author_fixture()
        original = gate.author_inventory
        calls = 0
        def change_after_capture(root):
            nonlocal calls
            result = original(root)
            calls += 1
            if calls == 1:
                replacement = author / "replacement"
                replacement.write_bytes(report_path.read_bytes())
                replacement.replace(report_path)
            return result
        with patch.object(gate, "author_inventory", side_effect=change_after_capture):
            with self.assertRaisesRegex(ValueError, "nine fields or inventory changed"):
                gate.profile_author_snapshot(roots, output)
        self.assertEqual(calls, 2)

    def test_special_or_multiply_linked_author_products_are_refused(self):
        for kind in ("symlink", "hardlink", "fifo"):
            roots, output, author, report, report_path = self.author_fixture()
            bad = author / "special"
            if kind == "symlink":
                bad.symlink_to(report_path)
            elif kind == "hardlink":
                os.link(report_path, bad)
            else:
                os.mkfifo(bad)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                gate.profile_author_snapshot(roots, output)

    def test_all_original_author_outputs_are_required(self):
        for name in ("candidate-profile.json", "public_hia_service_compiler.json", "PROFILE_AUTHOR.json"):
            roots, output, author, report, report_path = self.author_fixture()
            (author / name).unlink()
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "outputs are missing"):
                gate.profile_author_snapshot(roots, output)

    def test_real_retained_owner_success(self):
        formal = gate.load_formal(ROOT)
        row = gate.execute(formal, self.repo, self.area / "owned", "inert success",
                           [sys.executable, "-I", "-B", "-c", "print('inert complete')"], time.monotonic() + 2)
        self.assertEqual(row["returncode"], 0)
        self.assertTrue(row["observed_echild"])
        self.assertFalse(row["group_remaining"])

    def test_real_retained_owner_failure_is_refused(self):
        formal = gate.load_formal(ROOT)
        with self.assertRaisesRegex(ValueError, "command/owner refused"):
            gate.execute(formal, self.repo, self.area / "failed", "inert failure",
                         [sys.executable, "-I", "-B", "-c", "raise SystemExit(7)"], time.monotonic() + 2)
        receipt = json.loads((self.area / "failed/owners/000.json").read_bytes())
        self.assertEqual(receipt["returncode"], 7)
        self.assertTrue(receipt["cleanup"]["observed_echild"])

    def test_real_retained_owner_timeout_reaps_other_session_descendant(self):
        formal = gate.load_formal(ROOT)
        script = "import os,time; p=os.fork(); os.setsid() if p==0 else None; time.sleep(20)"
        with self.assertRaisesRegex(ValueError, "command/owner refused"):
            gate.execute(formal, self.repo, self.area / "timeout", "inert descendant timeout",
                         [sys.executable, "-I", "-B", "-c", script], time.monotonic() + 0.2)
        receipt = json.loads((self.area / "timeout/owners/000.json").read_bytes())
        self.assertTrue(receipt["timed_out"])
        self.assertTrue(receipt["cleanup"]["complete"])
        self.assertTrue(receipt["cleanup"]["observed_echild"])
        self.assertGreaterEqual(len(receipt["direct_and_adopted_children"]), 2)
        self.assertEqual(receipt["cleanup"]["remaining_direct_children"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
