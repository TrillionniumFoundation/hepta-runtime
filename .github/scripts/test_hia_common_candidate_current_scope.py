#!/usr/bin/env python3
"""Finite source-selector controls over explicitly synthetic Git repositories.

The fixtures create their own Git objects and index bytes. Only Git read commands
run; no repository publication, native product, MCP, SSH, or campaign runs here.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib._bootstrap_external
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import zlib


SOURCE = Path(os.environ.get("HIA_SELECTOR_CONTROL_SOURCE",
                            Path(__file__).with_name("hia_common_candidate.py")))
SOURCE_RAW = SOURCE.read_bytes()
SELECTOR = ".github/scripts/hia_common_candidate.py"
CONTRACT = ".github/hia-common-source-tuple.json"
CANDIDATE = ".github/hia-current-native-candidate.json"
CATALOG = "src/mcp/hia_tool_catalog.json"
UNSELECTED = "tests/unselected_runtime_sentinel.py"
PROFILE = "committed-seven-roots-thirteen-delivery-v1"
SCOPE = "hepta.runtime.current-selector-input-scope.v1"
CATALOG_RAW = b'{"fixture":"not a real tool catalog"}\n'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def object_id(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def fixture_repository(root, files, *, parents=(), inherited=None):
    """Write tiny synthetic loose objects and index; never call git add/commit."""
    root.mkdir()
    (root / ".git/objects").mkdir(parents=True)
    (root / ".git/refs/heads").mkdir(parents=True)
    (root / ".git/config").write_bytes(
        b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n")
    objects = dict(inherited or {})
    paths, leaves = {}, {}
    for name, raw in sorted(files.items()):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o644)
        blob = object_id("blob", raw)
        objects[blob] = ("blob", raw)
        paths[name] = ("100644", blob)
        child = leaves
        parts = name.split("/")
        for part in parts[:-1]:
            child = child.setdefault(part, {})
        child[parts[-1]] = blob

    def tree(rows):
        items = []
        for name, value in rows.items():
            directory = isinstance(value, dict)
            key = tree(value) if directory else value
            mode = b"40000" if directory else b"100644"
            items.append((name.encode() + (b"/" if directory else b""),
                          mode + b" " + name.encode() + b"\0" + bytes.fromhex(key)))
        raw = b"".join(row[1] for row in sorted(items))
        key = object_id("tree", raw)
        objects[key] = ("tree", raw)
        return key

    tree_id = tree(leaves)
    commit_raw = ("tree " + tree_id + "\n"
                  + "".join("parent " + parent + "\n" for parent in parents)
                  + "author Finite Fixture <fixture@invalid> 1700000000 +0000\n"
                  + "committer Finite Fixture <fixture@invalid> 1700000000 +0000\n\n"
                  + "synthetic metadata, no product qualification\n").encode()
    commit_id = object_id("commit", commit_raw)
    objects[commit_id] = ("commit", commit_raw)
    for key, (kind, raw) in objects.items():
        path = root / ".git/objects" / key[:2] / key[2:]
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(zlib.compress(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw))
    (root / ".git/HEAD").write_bytes(b"ref: refs/heads/fixture\n")
    (root / ".git/refs/heads/fixture").write_text(commit_id + "\n")
    entries = []
    for name, (_, blob) in sorted(paths.items()):
        info = (root / name).stat()
        words = (info.st_ctime_ns // 10**9, info.st_ctime_ns % 10**9,
                 info.st_mtime_ns // 10**9, info.st_mtime_ns % 10**9,
                 info.st_dev, info.st_ino, stat.S_IFREG | 0o644,
                 info.st_uid, info.st_gid, info.st_size)
        raw_name = name.encode()
        entry = (struct.pack(">10I", *(word & 0xffffffff for word in words))
                 + bytes.fromhex(blob) + struct.pack(">H", len(raw_name)) + raw_name + b"\0")
        entry += b"\0" * (-len(entry) % 8)
        entries.append(entry)
    index = b"DIRC" + struct.pack(">II", 2, len(entries)) + b"".join(entries)
    (root / ".git/index").write_bytes(index + hashlib.sha1(index).digest())
    return {"root": root, "commit": commit_id, "tree": tree_id, "objects": objects}


def captured_module(root):
    path = root / SELECTOR
    module = types.ModuleType("finite_current_selector")
    module.__file__ = str(path)
    module.__package__ = ""
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


class CurrentSelectorControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="current-selector-finite-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.counter = 0
        self.f = fixture_repository(self.base / "F", {
            "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": CATALOG_RAW,
            "fixture-source.txt": b"synthetic source\n",
        })
        self.d = fixture_repository(self.base / "D", {
            "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": CATALOG_RAW,
            "fixture-source.txt": b"synthetic source\n",
            "native/fixture-delivery.txt": b"not a real distribution\n",
        }, parents=(self.f["commit"],), inherited=self.f["objects"])
        self.r, self.module = self.make_runtime("R")

    def contract(self, version=2):
        current = {
            "hepta_source": {"commit": self.f["commit"], "tree": self.f["tree"],
                             "catalog_sha256": digest(CATALOG_RAW)},
            "bootstrap_distribution": {"commit": self.d["commit"], "tree": self.d["tree"],
                                       "parent": self.f["commit"]},
        }
        if version == 2:
            current["distribution_profile"] = PROFILE
        return {"schema": f"hepta.runtime.common-native-source-tuple.v{version}",
                "target": "linux-x86_64", "current": current, "historical_references": []}

    def make_runtime(self, name, *, version=2, transform=None):
        contract = self.contract(version)
        if transform:
            transform(contract)
        candidate = {"schema": "hepta.runtime.current-native-candidate.v1",
                     "profile": "committed_seven_roots_and_derived_native_frontend",
                     "target": "linux-x86_64", "hepta": {
                         "commit": self.d["commit"], "tree": self.d["tree"],
                         "catalog_sha256": digest(CATALOG_RAW)}}
        repo = fixture_repository(self.base / name, {
            SELECTOR: SOURCE_RAW, CONTRACT: encode(contract), CANDIDATE: encode(candidate),
            CATALOG: CATALOG_RAW, UNSELECTED: b"raise AssertionError('not executable input')\n",
        })
        return repo, captured_module(repo["root"])

    def output(self, stem):
        self.counter += 1
        return self.base / f"{stem}-{self.counter}.json"

    def select(self, repo=None, module=None, *, event="push", source="", distribution=""):
        repo, module = repo or self.r, module or self.module
        output, environment = self.output("selection"), self.output("environment")
        args = types.SimpleNamespace(runtime_source=str(repo["root"]),
                                     expected_runtime_source=repo["commit"], event=event,
                                     source=source, distribution=distribution,
                                     github_env=str(environment), output=str(output))
        with contextlib.redirect_stderr(io.StringIO()):
            status = module.select(args)
        return status, json.loads(output.read_bytes()), output, environment

    def verify(self, selection, repo=None, module=None):
        repo, module = repo or self.r, module or self.module
        output = self.output("verified")
        args = types.SimpleNamespace(selection=str(selection), runtime_source=str(repo["root"]),
                                     hepta=str(self.f["root"]), distribution_root=str(self.d["root"]),
                                     output=str(output))
        status = module.verify(args)
        return status, json.loads(output.read_bytes())

    def selected(self):
        status, report, path, environment = self.select()
        self.assertEqual(status, 0, report)
        return report, path, environment

    @contextlib.contextmanager
    def forbid_unselected_reads(self):
        calls = []
        old_open, old_io, old_os = open, io.open, os.open
        def guarded(function):
            def wrapped(path, *args, **kwargs):
                if isinstance(path, (str, bytes, os.PathLike)):
                    text = os.fsdecode(path)
                    if text.endswith("unselected_runtime_sentinel.py"):
                        calls.append(text)
                        raise AssertionError("unselected content read")
                return function(path, *args, **kwargs)
            return wrapped
        with mock.patch("builtins.open", guarded(old_open)), mock.patch.object(io, "open", guarded(old_io)), \
                mock.patch.object(os, "open", guarded(old_os)):
            yield calls
        self.assertEqual(calls, [])

    def test_v2_select_and_verify_actual_git_metadata(self):
        report, path, env = self.selected()
        self.assertEqual(report["status"], "ADMITTED")
        self.assertEqual(report["runtime_source_scope"]["schema"], SCOPE)
        self.assertFalse(report["runtime_source_scope"]["whole_runtime_physical_inventory"])
        self.assertEqual(set(report["runtime_source_scope"]["files"]), {SELECTOR, CONTRACT, CANDIDATE, CATALOG})
        self.assertIn("HIA_DISTRIBUTION_PROFILE=" + PROFILE, env.read_text())
        status, checked = self.verify(path)
        self.assertEqual(status, 0)
        self.assertEqual(checked["runtime_source_scope"], report["runtime_source_scope"])
        self.assertFalse(checked["qualification_executed"])

    def test_v2_dirty_unselected_source_never_read(self):
        (self.r["root"] / UNSELECTED).write_bytes(b"changed unselected content\n")
        with self.forbid_unselected_reads():
            report, path, _ = self.selected()
            self.assertEqual(self.verify(path)[0], 0)
        self.assertEqual(report["runtime_source_scope"]["complete_git_tree_metadata"]["tracked_entries"], 5)

    def test_v2_never_calls_runtime_legacy_identity(self):
        original = self.module.identity
        seen = []
        def identity(root, expected):
            seen.append(Path(root))
            self.assertNotEqual(Path(root), self.r["root"])
            return original(root, expected)
        with mock.patch.object(self.module, "identity", identity):
            _, path, _ = self.selected()
            self.verify(path)
        self.assertEqual(seen, [self.f["root"], self.d["root"]])

    def test_v2_missing_scope_refuses_without_legacy_fallback(self):
        report, path, _ = self.selected()
        del report["runtime_source_scope"]
        path.write_bytes(encode(report))
        with mock.patch.object(self.module, "identity", side_effect=AssertionError("identity fallback")):
            with self.assertRaisesRegex(ValueError, "scope"):
                self.verify(path)

    def test_v2_deleted_profile_cannot_downgrade_selection(self):
        report, path, _ = self.selected()
        del report["selection"]["distribution_profile"]
        path.write_bytes(encode(report))
        with self.assertRaisesRegex(ValueError, "selection"):
            self.verify(path)

    def test_v2_unknown_trigger_cannot_reclassify_admission(self):
        report, path, _ = self.selected()
        report["trigger_event"] = "workflow_run"
        path.write_bytes(encode(report))
        with self.assertRaisesRegex(ValueError, "trigger"):
            self.verify(path)

    def test_v2_current_manual_exact_pair_remains_current(self):
        status, report, path, _ = self.select(event="workflow_dispatch", source=self.f["commit"],
                                            distribution=self.d["commit"])
        self.assertEqual(status, 0, report)
        self.assertEqual(report["selection"]["classification"], "current_candidate")
        self.assertEqual(self.verify(path)[0], 0)

    def test_v2_explicit_manual_other_pair_keeps_original_classification(self):
        original_f = self.f
        self.f = fixture_repository(self.base / "other-F", {
            "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": CATALOG_RAW,
            "fixture-source.txt": b"another explicit manual source\n",
        })
        self.d = fixture_repository(self.base / "other-D", {
            "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": CATALOG_RAW,
            "fixture-source.txt": b"another explicit manual source\n",
            "native/fixture-delivery.txt": b"another synthetic distribution\n",
        }, parents=(self.f["commit"],), inherited=self.f["objects"])
        self.assertNotEqual(original_f["commit"], self.f["commit"])
        status, report, path, _ = self.select(event="workflow_dispatch", source=self.f["commit"],
                                            distribution=self.d["commit"])
        self.assertEqual(status, 0, report)
        self.assertEqual(report["selection"]["classification"], "explicit_manual_tuple")
        self.assertNotIn("distribution_profile", report["selection"])
        self.assertEqual(self.verify(path)[0], 0)

    def test_v2_unknown_contract_field_is_rejected(self):
        repo, module = self.make_runtime("unknown-contract", transform=lambda value: value.update(extra=True))
        status, report, _, _ = self.select(repo, module)
        self.assertEqual(status, 1)
        self.assertEqual(report["status"], "HOLD")

    def test_v2_selected_tamper_is_rejected(self):
        for name in (CONTRACT, CANDIDATE, CATALOG):
            with self.subTest(name=name):
                path = self.r["root"] / name
                before = path.read_bytes()
                path.write_bytes(before + b" ")
                status, report, _, _ = self.select()
                self.assertEqual(status, 1, report)
                self.assertIn("committed complete blob", " ".join(report["blockers"]))
                path.write_bytes(before)

    def test_v2_executed_selector_bytes_are_checked(self):
        (self.r["root"] / SELECTOR).write_bytes(SOURCE_RAW + b"\n")
        status, report, _, _ = self.select()
        self.assertEqual(status, 1, report)
        self.assertIn("committed complete blob", " ".join(report["blockers"]))

    def test_v2_selected_missing_is_rejected(self):
        (self.r["root"] / CANDIDATE).unlink()
        status, report, _, _ = self.select()
        self.assertEqual(status, 1, report)

    def test_v2_selected_symlink_is_rejected(self):
        path = self.r["root"] / CATALOG
        preserved = self.base / "catalog-retained"
        path.rename(preserved)
        path.symlink_to(preserved)
        status, report, _, _ = self.select()
        self.assertEqual(status, 1, report)

    def test_v2_selected_hardlink_is_rejected(self):
        os.link(self.r["root"] / CATALOG, self.base / "extra-catalog-link")
        status, report, _, _ = self.select()
        self.assertEqual(status, 1, report)

    def test_v2_selected_mode_is_rejected(self):
        (self.r["root"] / CATALOG).chmod(0o600)
        status, report, _, _ = self.select()
        self.assertEqual(status, 1, report)

    def test_v2_root_symlink_argument_is_rejected(self):
        alias = self.base / "runtime-alias"
        alias.symlink_to(self.r["root"], target_is_directory=True)
        status, report, _, _ = self.select(dict(self.r, root=alias))
        self.assertEqual(status, 1, report)

    def test_v2_root_redirect_after_canonical_check_is_rejected(self):
        original = self.module.current_metadata
        moved = False
        def metadata(*args):
            nonlocal moved
            result = original(*args)
            if not moved:
                moved = True
                retained = self.base / "retained-R"
                self.r["root"].rename(retained)
                self.r["root"].symlink_to(retained, target_is_directory=True)
            return result
        with mock.patch.object(self.module, "current_metadata", metadata):
            with self.assertRaises(OSError):
                self.module.capture_current_runtime_inputs(self.r["root"], self.r["commit"])

    def test_v2_current_input_unknown_path_refuses_before_open(self):
        with mock.patch.object(os, "open", side_effect=AssertionError("unselected open")):
            with self.assertRaisesRegex(ValueError, "outside"):
                self.module.current_input(self.r["root"], UNSELECTED,
                                          {"kind": "blob", "mode": "100644"}, {})

    def test_v2_terminal_recheck_detects_last_read_mutating_earlier_file(self):
        original = self.module.current_input
        count = 0
        def read(*args):
            nonlocal count
            result = original(*args)
            count += 1
            if count == 8:
                target = self.r["root"] / CONTRACT
                raw = target.read_bytes()
                target.write_bytes(raw + b" ")
            return result
        with mock.patch.object(self.module, "current_input", read):
            with self.assertRaisesRegex(ValueError, "changed|physical"):
                self.module.capture_current_runtime_inputs(self.r["root"], self.r["commit"])

    def test_v2_terminal_recheck_detects_metadata_window_replacement(self):
        original = self.module.current_metadata
        count = 0
        def metadata(*args):
            nonlocal count
            result = original(*args)
            count += 1
            if count == 2:
                target = self.r["root"] / CATALOG
                replacement = self.base / "same-bytes-catalog"
                replacement.write_bytes(target.read_bytes())
                replacement.chmod(0o644)
                os.replace(replacement, target)
            return result
        with mock.patch.object(self.module, "current_metadata", metadata):
            with self.assertRaisesRegex(ValueError, "changed|physical"):
                self.module.capture_current_runtime_inputs(self.r["root"], self.r["commit"])

    def test_v2_same_bytes_physical_copy_has_same_portable_binding(self):
        report, path, _ = self.selected()
        copied = self.base / "R-copy"
        shutil.copytree(self.r["root"], copied)
        module = captured_module(copied)
        repo = dict(self.r, root=copied)
        self.assertNotEqual((self.r["root"] / CATALOG).stat().st_ino,
                            (copied / CATALOG).stat().st_ino)
        self.assertEqual(self.verify(path, repo, module)[1]["runtime_source_scope"],
                         report["runtime_source_scope"])

    def test_v2_fresh_script_ignores_valid_timestamp_bytecode(self):
        source = self.r["root"] / SELECTOR
        marker = self.base / "bytecode-executed"
        cache = Path(importlib.util.cache_from_source(str(source)))
        cache.parent.mkdir()
        code = compile(f"from pathlib import Path\nPath({str(marker)!r}).write_text('BAD')\nraise SystemExit(88)\n",
                       str(source), "exec")
        info = source.stat()
        raw = importlib._bootstrap_external._code_to_timestamp_pyc(code, int(info.st_mtime), info.st_size)
        self.assertEqual(struct.unpack("<II", raw[8:16]), (int(info.st_mtime) & 0xffffffff, info.st_size))
        cache.write_bytes(raw)
        output, env = self.output("fresh-result"), self.output("fresh-env")
        result = subprocess.run([sys.executable, "-I", "-B", str(source), "select",
                                 "--runtime-source", str(self.r["root"]), "--expected-runtime-source", self.r["commit"],
                                 "--event", "push", "--github-env", str(env), "--output", str(output)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(marker.exists())
        self.assertEqual(json.loads(output.read_bytes())["status"], "ADMITTED")

    def test_v2_runtime_git_calls_only_metadata_or_two_selected_objects(self):
        old = self.module.subprocess.check_output
        calls = []
        def run(command, **kwargs):
            if command[3] == str(self.r["root"]):
                operations = tuple(command[4:])
                calls.append(operations)
                permitted = {
                    ("rev-parse", "HEAD"), ("rev-parse", self.r["commit"] + "^{tree}"),
                    ("ls-tree", "-r", "-z", self.r["commit"]),
                    ("show", self.r["commit"] + ":" + CONTRACT),
                    ("show", self.r["commit"] + ":" + CATALOG),
                }
                self.assertIn(operations, permitted)
                self.assertEqual(kwargs["timeout"], 30)
                self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
                self.assertEqual(kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")
                self.assertEqual(kwargs["env"]["GIT_NO_REPLACE_OBJECTS"], "1")
            return old(command, **kwargs)
        with mock.patch.object(self.module.subprocess, "check_output", run):
            _, path, _ = self.selected()
            self.verify(path)
        self.assertTrue(calls)

    def test_v2_current_git_refuses_unknown_commands_before_process(self):
        attempts = (("status", "--porcelain"), ("diff",), ("show", self.r["commit"] + ":" + UNSELECTED),
                    ("show", "HEAD:" + CONTRACT), ("ls-tree", "-r", "-z", "HEAD"))
        for arguments in attempts:
            with self.subTest(arguments=arguments):
                with mock.patch.object(self.module.subprocess, "check_output", side_effect=AssertionError("process")):
                    with self.assertRaisesRegex(ValueError, "metadata|selected"):
                        self.module.current_git(self.r["root"], *arguments)

    def test_v1_select_and_verify_keep_original_identity_status(self):
        repo, module = self.make_runtime("legacy", version=1)
        old = module.subprocess.check_output
        calls = []
        def run(command, **kwargs):
            if command[3] == str(repo["root"]):
                calls.append(tuple(command[4:]))
            return old(command, **kwargs)
        with mock.patch.object(module.subprocess, "check_output", run):
            status, report, path, _ = self.select(repo, module)
            self.assertEqual(status, 0, report)
            self.assertNotIn("runtime_source_scope", report)
            self.assertEqual(self.verify(path, repo, module)[0], 0)
        self.assertEqual(calls.count(("status", "--porcelain", "--untracked-files=no")), 2)

    def test_v1_dirty_tracked_source_still_rejected(self):
        repo, module = self.make_runtime("legacy-dirty", version=1)
        (repo["root"] / UNSELECTED).write_bytes(b"modified tracked legacy fixture\n")
        status, report, _, _ = self.select(repo, module)
        self.assertEqual(status, 1, report)
        self.assertIn("modified tracked source", " ".join(report["blockers"]))

    def test_v1_cannot_accept_injected_current_scope(self):
        repo, module = self.make_runtime("legacy-scope", version=1)
        status, report, path, _ = self.select(repo, module)
        self.assertEqual(status, 0, report)
        report["runtime_source_scope"] = {"schema": SCOPE}
        path.write_bytes(encode(report))
        with self.assertRaisesRegex(ValueError, "legacy"):
            self.verify(path, repo, module)

    def test_file_descriptors_close_after_success_and_refusal(self):
        before = set(os.listdir("/proc/self/fd"))
        self.module.capture_current_runtime_inputs(self.r["root"], self.r["commit"])
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)
        (self.r["root"] / CATALOG).unlink()
        with self.assertRaises(OSError):
            self.module.capture_current_runtime_inputs(self.r["root"], self.r["commit"])
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)



class CurrentSelectorRootControls(unittest.TestCase):
    """Explicit root-label controls using only the owned synthetic Git trees."""
    setUp = CurrentSelectorControls.setUp
    contract = CurrentSelectorControls.contract
    make_runtime = CurrentSelectorControls.make_runtime
    output = CurrentSelectorControls.output
    select = CurrentSelectorControls.select
    verify = CurrentSelectorControls.verify
    selected = CurrentSelectorControls.selected
    forbid_unselected_reads = CurrentSelectorControls.forbid_unselected_reads

    def arguments(self, selection, *, repo=None, hepta=None, distribution=None):
        repo = repo or self.r
        return types.SimpleNamespace(
            selection=str(selection), runtime_source=str(repo["root"]),
            hepta=str(hepta if hepta is not None else self.f["root"]),
            distribution_root=str(distribution if distribution is not None else self.d["root"]),
            output=str(self.output("root-verified")))

    def refuse_before_identity(self, selection, **roots):
        with mock.patch.object(self.module, "identity", side_effect=AssertionError("legacy identity reached")), \
                self.forbid_unselected_reads():
            with self.assertRaises(ValueError):
                self.module.verify(self.arguments(selection, **roots))

    def test_original_workflow_nested_f_and_d_layout_is_accepted(self):
        f = self.r["root"] / "hia-frozen-source"
        d = self.r["root"] / "hia-source"
        self.f["root"].rename(f)
        self.d["root"].rename(d)
        self.f["root"], self.d["root"] = f, d
        with self.forbid_unselected_reads():
            _, selected, _ = self.selected()
            status, result = self.verify(selected)
        self.assertEqual(status, 0)
        boundary = result["hepta_source_root_boundary"]
        self.assertEqual(boundary["commits"], [self.r["commit"], self.f["commit"], self.d["commit"]])
        self.assertEqual([row["path"] for row in boundary["roots"]["hepta"]], [str(f), str(d)])
        self.assertTrue(boundary["runtime_tracked_names_excluded"])

    def test_original_r1_manual_runtime_alias_reaches_legacy_identity(self):
        original_path = SOURCE.parents[2] / "docs/evidence/hia-current-source-root-boundary-20261204-b1359/ORIGINAL-SELECTOR.py"
        original = original_path.read_bytes()
        self.assertEqual(digest(original), "3d6cd72874841bad0f165adbf192bffb7edb2a8b190922e53243e7ab839d1984")
        candidate = {"schema": "hepta.runtime.current-native-candidate.v1",
                     "profile": "committed_seven_roots_and_derived_native_frontend",
                     "target": "linux-x86_64", "hepta": {
                         "commit": self.d["commit"], "tree": self.d["tree"], "catalog_sha256": digest(CATALOG_RAW)}}
        repo = fixture_repository(self.base / "R1-original", {
            SELECTOR: original, CONTRACT: encode(self.contract()), CANDIDATE: encode(candidate),
            CATALOG: CATALOG_RAW, UNSELECTED: b"synthetic unselected original input\n"})
        module = captured_module(repo["root"])
        status, report, path, _ = self.select(repo, module, event="workflow_dispatch",
                                            source=self.f["commit"], distribution=repo["commit"])
        self.assertEqual(status, 0, report)
        actual, reached = module.identity, []
        def intercepted(root, expected):
            if Path(root) == repo["root"]:
                reached.append(expected)
                # Stop at the original call boundary. No Runtime status or
                # unselected source read is performed, even in this fixture.
                raise RuntimeError("original mislabeled Runtime legacy boundary")
            return actual(root, expected)
        with mock.patch.object(module, "identity", intercepted):
            with self.assertRaisesRegex(RuntimeError, "original mislabeled Runtime"):
                module.verify(self.arguments(path, repo=repo, distribution=repo["root"]))
        self.assertEqual(reached, [repo["commit"]])

    def test_manual_distribution_cannot_use_runtime_commit(self):
        status, report, path, _ = self.select(event="workflow_dispatch",
                                            source=self.f["commit"], distribution=self.r["commit"])
        self.assertEqual(status, 0, report)
        self.refuse_before_identity(path, distribution=self.r["root"])

    def test_manual_source_cannot_use_runtime_commit(self):
        status, report, path, _ = self.select(event="workflow_dispatch",
                                            source=self.r["commit"], distribution=self.d["commit"])
        self.assertEqual(status, 0, report)
        self.refuse_before_identity(path, hepta=self.r["root"])

    def test_equal_f_d_commits_remain_rejected_at_selection(self):
        status, report, _, environment = self.select(event="workflow_dispatch",
                                                     source=self.f["commit"], distribution=self.f["commit"])
        self.assertEqual(status, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertFalse(environment.exists())

    def test_distinct_commit_labels_do_not_allow_runtime_root_aliases(self):
        _, path, _ = self.selected()
        self.refuse_before_identity(path, hepta=self.r["root"])
        self.refuse_before_identity(path, distribution=self.r["root"])

    def test_hepta_root_cannot_contain_runtime(self):
        _, path, _ = self.selected()
        self.refuse_before_identity(path, hepta=self.base)
        self.refuse_before_identity(path, distribution=self.base)

    def test_equal_or_containing_f_d_roots_refuse_before_legacy_reads(self):
        _, path, _ = self.selected()
        nested = self.f["root"] / "nested-D"
        nested.mkdir()
        for f, d in ((self.f["root"], self.f["root"]),
                     (self.f["root"], nested), (nested, self.f["root"])):
            with self.subTest(f=f, d=d):
                self.refuse_before_identity(path, hepta=f, distribution=d)

    def test_runtime_tracked_subtree_cannot_be_a_hepta_checkout(self):
        _, path, _ = self.selected()
        self.refuse_before_identity(path, hepta=self.r["root"] / "tests")

    def test_hepta_root_symlink_refuses_before_legacy_reads(self):
        _, path, _ = self.selected()
        alias = self.base / "F-alias"
        alias.symlink_to(self.f["root"], target_is_directory=True)
        self.refuse_before_identity(path, hepta=alias)

    def test_hepta_ancestor_symlink_refuses_before_legacy_reads(self):
        _, path, _ = self.selected()
        parent = self.base / "nested-parent"
        parent.mkdir()
        f = parent / "F"
        self.f["root"].rename(f)
        alias = self.base / "parent-alias"
        alias.symlink_to(parent, target_is_directory=True)
        self.refuse_before_identity(path, hepta=alias / "F")

    def test_terminal_same_contents_directory_replacement_is_refused(self):
        _, path, _ = self.selected()
        actual = self.module.identity
        replaced = []
        def identity(root, expected):
            result = actual(root, expected)
            if Path(root) == self.d["root"] and not replaced:
                moved = self.f["root"].with_name("retained-F")
                self.f["root"].rename(moved)
                shutil.copytree(moved, self.f["root"])
                self.assertEqual((moved / "fixture-source.txt").read_bytes(),
                                 (self.f["root"] / "fixture-source.txt").read_bytes())
                replaced.append(True)
            return result
        with mock.patch.object(self.module, "identity", identity), self.forbid_unselected_reads():
            with self.assertRaisesRegex(ValueError, "root boundary changed"):
                self.module.verify(self.arguments(path))
        self.assertEqual(replaced, [True])

    def test_final_metadata_mutation_still_cannot_escape_selected_file_seal(self):
        _, path, _ = self.selected()
        actual = self.module.current_metadata
        calls = []
        def metadata(root, expected):
            result = actual(root, expected)
            calls.append(True)
            # Initial Runtime capture calls metadata twice; the added root
            # admission metadata is the third. Preserve this concrete window.
            if len(calls) == 3:
                target = self.r["root"] / CATALOG
                changed = self.base / "same-byte-catalog"
                changed.write_bytes(target.read_bytes())
                changed.chmod(0o644)
                os.replace(changed, target)
            return result
        with mock.patch.object(self.module, "current_metadata", metadata):
            with self.assertRaisesRegex(ValueError, "changed"):
                self.module.verify(self.arguments(path))
        self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
