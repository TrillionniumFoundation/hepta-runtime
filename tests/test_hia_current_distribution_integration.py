"""Tiny real Git and captured-import controls, without target execution.

Every ELF-shaped fixture is inert byte data. Local Git reads/index creation and
one fresh Python raw-loader child are the only subprocesses. These controls do
not attest a produced Hepta delivery, construction, cold run, Worker or MCP.
"""
from __future__ import annotations

import ast
import copy
from hashlib import sha1, sha256
import importlib.util
from importlib._bootstrap_external import _code_to_timestamp_pyc
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib


ROOT = Path(__file__).resolve().parents[1]
GIT = shutil.which("git")


def loaded(path, name):
    specification = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(specification)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


fixtures = loaded(ROOT / "tests/test_hia_current_bootstrap_distribution.py", "finite_manifest_fixtures")
reader = fixtures.reader
encoded = fixtures.encoded


def whole(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


class TinyGit:
    """Construct a finite local fixture directly from complete Git objects.

    This does not use git add/commit or publish any repository/ref. read-tree
    materializes only the local index so the production clean-status check is
    exercised against an actual Git checkout, not a mocked subprocess.
    """
    def __init__(self, path, inherited=None):
        if GIT is None:
            raise RuntimeError("real Git is required by the finite reader controls")
        self.root = Path(path)
        self.root.mkdir()
        self.gitdir = self.root / ".git"
        (self.gitdir / "objects").mkdir(parents=True)
        (self.gitdir / "refs/heads").mkdir(parents=True)
        (self.gitdir / "HEAD").write_text("ref: refs/heads/fixture\n")
        (self.gitdir / "config").write_text(
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tfilemode = true\n")
        if inherited is not None:
            for path in (inherited.gitdir / "objects").rglob("*"):
                if path.is_file():
                    target = self.gitdir / "objects" / path.relative_to(inherited.gitdir / "objects")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())
        self.files = {}

    def object(self, kind, raw):
        data = kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw
        digest = sha1(data).hexdigest()
        path = self.gitdir / "objects" / digest[:2] / digest[2:]
        path.parent.mkdir(exist_ok=True)
        if not path.exists():
            path.write_bytes(zlib.compress(data))
        return digest

    def tree(self, rows):
        groups = {}
        direct = {}
        for path, value in rows.items():
            first, slash, suffix = path.partition("/")
            if slash:
                groups.setdefault(first, {})[suffix] = value
            else:
                mode, raw = value
                direct[first] = (mode, self.object("blob", raw))
        for name, children in groups.items():
            direct[name] = ("40000", self.tree(children))
        raw = b""
        for name, (mode, digest) in sorted(direct.items(), key=lambda item:
                item[0] + ("/" if item[1][0] == "40000" else "")):
            raw += mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(digest)
        return self.object("tree", raw)

    def commit(self, files, *, parents=()):
        for old in set(self.files) - set(files):
            (self.root / old).unlink()
        for name, (mode, raw) in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o755 if mode == "100755" else 0o644)
        self.files = copy.deepcopy(files)
        tree = self.tree(files)
        raw = ("tree " + tree + "\n" + "".join("parent " + value + "\n" for value in parents)
               + "author Finite Fixture <fixture@example.invalid> 1 +0000\n"
               + "committer Finite Fixture <fixture@example.invalid> 1 +0000\n\n"
               + "Synthetic read-only admission fixture; no native qualification\n").encode()
        commit = self.object("commit", raw)
        (self.gitdir / "refs/heads/fixture").write_text(commit + "\n")
        subprocess.run([GIT, "--no-replace-objects", "-C", str(self.root), "read-tree", "HEAD"],
                       check=True, capture_output=True, timeout=10)
        self.identity = {"commit": commit, "tree": tree}
        return self.identity


class Repositories:
    def __init__(self, base):
        self.base = Path(base)
        data = fixtures.fixture()
        native = {name: ("finite source: " + name + "\n").encode() for name in data["source_rows"]}
        names = sorted(set(native) | {reader.AUTHORITY, reader.CONTRACT, reader.CAPTURE_TABLE})
        native[reader.AUTHORITY] = encoded({"schema": "hepta.hia.native-source-authority.v1", "paths": names})
        table = b"HIATBS01" + struct.pack("<3Q", 1, len(names), 0)
        for name in names:
            raw = name.encode()
            table += struct.pack("<Q", len(raw)) + raw + bytes((-len(raw)) % 8)
        native[reader.CAPTURE_TABLE] = table
        native[reader.CONTRACT] = encoded({
            "schema": "hepta.hia.selfhost-core-support.v1", "profile": "finite-native-v2-fixture",
            "source_identity": {"files": {name: sha256(raw).hexdigest() for name, raw in native.items()}},
            "native_cold_qualification": {"schema": "hepta.hia.selfhost-cold-replay.v2"}})
        self.native = native
        self.catalog = b'{"finite_transport_fixture":true}\n'
        files = {name: ("100644", raw) for name, raw in native.items()}
        files["docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"] = ("100644", self.catalog)
        files["tools/generate_hia_cold_qualification_driver.py"] = ("100644", data["reference_author"])
        for name, raw in data["products"].items():
            prefix = reader.BOOTSTRAP if name in (*reader.ROOT_NAMES, reader.ENTRY) else reader.FRONTEND
            files[prefix + "/bin/" + name] = ("100755", raw)
        original_bootstrap = encoded(data["original_manifest"])
        old_frontend = copy.deepcopy(data["frontend"])
        old_frontend["bootstrap"]["manifest"] = reader.pin(original_bootstrap)
        files[reader.BOOTSTRAP + "/manifest.json"] = ("100644", original_bootstrap)
        files[reader.FRONTEND + "/manifest.json"] = ("100644", encoded(old_frontend))
        files[reader.FRONTEND + "/sources.hiasxm"] = ("100644", data["frontend_sources_raw"])
        self.F = TinyGit(self.base / "F")
        source = self.F.commit(files)
        current_bootstrap = copy.deepcopy(data["bootstrap"])
        current_bootstrap["source"] = {"repository": "TrillionniumFoundation/Hepta", **source}
        current_bootstrap["source_manifest"] = reader.pin(reader.source_manifest(
            {name: reader.pin(raw) for name, raw in native.items()}))
        current_frontend = copy.deepcopy(data["frontend"])
        current_frontend["bootstrap"]["manifest"] = reader.pin(encoded(current_bootstrap))
        delivery = copy.deepcopy(files)
        delivery[reader.BOOTSTRAP + "/manifest.json"] = ("100644", encoded(current_bootstrap))
        delivery[reader.FRONTEND + "/manifest.json"] = ("100644", encoded(current_frontend))
        self.D = TinyGit(self.base / "D", self.F)
        self.D.commit(delivery, parents=[source["commit"]])
        self.R = TinyGit(self.base / "R")
        self.runtime_files = {}
        for name in ("hia_current_bootstrap_distribution.py", "hia_current_native_execution_chain.py",
                     "hia_native_bootstrap_distribution.py", "hia_native_execution_chain.py",
                     "hia_native_helper_mcp_integration.py", "hia_native_execution_trace.py"):
            self.runtime_files["tests/" + name] = ("100644", (ROOT / "tests" / name).read_bytes())
        for name in ("hia_common_candidate.py", "hia_current_distribution_selector_relation.json",
                     "hia_current_distribution_chain_relation.json"):
            self.runtime_files[".github/scripts/" + name] = ("100644", (ROOT / ".github/scripts" / name).read_bytes())
        self.refresh_runtime()

    def refresh_runtime(self, *, document=None, candidate=None, extra=None):
        if document is None:
            document = {"schema": reader.TUPLE_SCHEMA, "target": "linux-x86_64",
                "current": {"distribution_profile": reader.PROFILE,
                    "hepta_source": {**self.F.identity, "catalog_sha256": sha256(self.catalog).hexdigest()},
                    "bootstrap_distribution": {**self.D.identity, "parent": self.F.identity["commit"]}},
                "historical_references": [{"hepta_source_commit": "5" * 40,
                                            "bootstrap_distribution_commit": "6" * 40}]}
        if candidate is None:
            candidate = {"schema": "hepta.runtime.current-native-candidate.v1",
                         "profile": reader.CANDIDATE_PROFILE, "target": "linux-x86_64",
                         "hepta": {**self.D.identity, "catalog_sha256": sha256(self.catalog).hexdigest()}}
        self.document, self.candidate = document, candidate
        self.runtime_files[".github/hia-common-source-tuple.json"] = ("100644", encoded(document))
        self.runtime_files[".github/hia-current-native-candidate.json"] = ("100644", encoded(candidate))
        self.runtime_files["src/mcp/hia_tool_catalog.json"] = ("100644", self.catalog)
        if extra:
            self.runtime_files.update(extra)
        self.R.commit(self.runtime_files)
        self.reader = loaded(self.R.root / "tests/hia_current_bootstrap_distribution.py", "selected_current_reader")
        self.selector = loaded(self.R.root / ".github/scripts/hia_common_candidate.py", "selected_current_selector")
        self.chain = loaded(self.R.root / "tests/hia_current_native_execution_chain.py", "selected_current_chain")

    def arguments(self):
        return (self.F.root, self.D.root, self.F.identity["commit"], self.D.identity["commit"])

    def options(self):
        return {"runtime_source": self.R.root, "expected_runtime_source": self.R.identity["commit"]}

    def select(self, label="selection", *, event="push", source="", distribution=""):
        args = SimpleNamespace(runtime_source=self.R.root, expected_runtime_source=self.R.identity["commit"],
                               event=event, source=source, distribution=distribution,
                               github_env=self.base / (label + ".env"), output=self.base / (label + ".json"))
        return self.selector.select(args), args, json.loads(args.output.read_bytes())


class GitAdmissionControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-git-finite-")
        self.addCleanup(self.temporary.cleanup)
        self.repos = Repositories(self.temporary.name)

    def test_actual_trees_full_admission_staging_and_reopening(self):
        r = self.repos
        binding, sources = r.reader.admit_distribution(*r.arguments(), **r.options())
        self.assertEqual(set(sources), set(r.native))
        self.assertEqual(binding["source"], r.F.identity)
        self.assertEqual(binding["distribution"], r.D.identity)
        self.assertEqual(len(binding["delivery_members"]), 13)
        self.assertFalse(binding["qualification_executed"])
        staged = r.reader.stage_distribution(*r.arguments(), r.base / "stage", **r.options())
        reopened, following_sources = r.reader.admit_staged_distribution(
            *r.arguments(), r.base / "stage", **r.options())
        self.assertEqual(staged, reopened)
        self.assertEqual(sources, following_sources)
        self.assertFalse(staged["whole_native_qualified"])

    def test_actual_sole_parent_is_required_even_with_matching_selectors(self):
        r = self.repos
        r.D.commit(r.D.files, parents=[])
        r.refresh_runtime()
        with self.assertRaisesRegex(ValueError, "sole direct child"):
            r.reader.admit_distribution(*r.arguments(), **r.options())

    def test_actual_extra_delivery_file_is_refused(self):
        r = self.repos
        changed = {**r.D.files, "unexpected.txt": ("100644", b"undeclared")}
        r.D.commit(changed, parents=[r.F.identity["commit"]])
        r.refresh_runtime()
        with self.assertRaisesRegex(ValueError, "added or removed"):
            r.reader.admit_distribution(*r.arguments(), **r.options())

    def test_committed_manifest_byte_change_is_refused(self):
        r = self.repos
        changed = copy.deepcopy(r.D.files)
        path = reader.BOOTSTRAP + "/manifest.json"
        manifest = json.loads(changed[path][1])
        manifest["source"]["tree"] = "7" * 40
        changed[path] = ("100644", encoded(manifest))
        r.D.commit(changed, parents=[r.F.identity["commit"]])
        r.refresh_runtime()
        with self.assertRaisesRegex(ValueError, "exact F"):
            r.reader.admit_distribution(*r.arguments(), **r.options())

    def test_physical_source_mode_and_same_bytes_symlink_are_refused(self):
        r = self.repos
        path = r.F.root / reader.CONTRACT
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "POSIX mode"):
            r.reader.admit_distribution(*r.arguments(), **r.options())
        path.chmod(0o644)
        old = path.read_bytes()
        path.unlink()
        target = r.base / "same-bytes"
        target.write_bytes(old)
        path.symlink_to(target)
        with self.assertRaises((ValueError, OSError)):
            r.reader.admit_distribution(*r.arguments(), **r.options())

    def test_runtime_candidate_cannot_select_a_different_delivery(self):
        r = self.repos
        candidate = copy.deepcopy(r.candidate)
        candidate["hepta"]["commit"] = "8" * 40
        r.refresh_runtime(candidate=candidate)
        with self.assertRaisesRegex(ValueError, "two committed selectors"):
            r.reader.admit_distribution(*r.arguments(), **r.options())
        code, args, report = r.select()
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertFalse(args.github_env.exists())

    def test_current_selection_and_actual_checkout_verification(self):
        r = self.repos
        code, args, report = r.select()
        self.assertEqual(code, 0)
        self.assertEqual(args.github_env.read_text(),
            "HEPTA_SOURCE_SHA=" + r.F.identity["commit"] + "\n"
            + "HEPTA_BOOTSTRAP_DISTRIBUTION_SHA=" + r.D.identity["commit"] + "\n"
            + "HIA_DISTRIBUTION_PROFILE=" + reader.PROFILE + "\n")
        self.assertFalse(report["qualification_executed"])
        checked = r.base / "checked.json"
        self.assertEqual(r.selector.verify(SimpleNamespace(selection=args.output, runtime_source=r.R.root,
            hepta=r.F.root, distribution_root=r.D.root, output=checked)), 0)
        result = json.loads(checked.read_bytes())
        self.assertEqual(result["status"], "IDENTITIES_MATCHED")
        self.assertFalse(result["qualification_executed"])
        tampered = json.loads(args.output.read_bytes())
        tampered["current_native_candidate"]["sha256"] = "9" * 64
        args.output.write_bytes(encoded(tampered))
        with self.assertRaisesRegex(ValueError, "candidate binding"):
            r.selector.verify(SimpleNamespace(selection=args.output, runtime_source=r.R.root,
                hepta=r.F.root, distribution_root=r.D.root, output=r.base / "wrong.json"))

    def test_missing_current_distribution_is_hold_and_never_uses_history(self):
        r = self.repos
        document = copy.deepcopy(r.document)
        document["current"]["bootstrap_distribution"] = None
        r.refresh_runtime(document=document)
        code, args, report = r.select(source="5" * 40, distribution="6" * 40)
        self.assertEqual(code, 1)
        self.assertEqual(report["blockers"], ["current_source_has_no_published_bootstrap_distribution"])
        self.assertEqual(report["selection"]["classification"], "current_candidate")
        self.assertIsNone(report["selection"]["bootstrap_distribution"])
        self.assertFalse(args.github_env.exists())

    def test_historical_schema_keeps_exact_two_line_environment(self):
        r = self.repos
        document = copy.deepcopy(r.document)
        document["schema"] = "hepta.runtime.common-native-source-tuple.v1"
        del document["current"]["distribution_profile"]
        r.refresh_runtime(document=document)
        code, args, report = r.select()
        self.assertEqual(code, 0)
        self.assertEqual(args.github_env.read_text(), "HEPTA_SOURCE_SHA=" + r.F.identity["commit"]
            + "\nHEPTA_BOOTSTRAP_DISTRIBUTION_SHA=" + r.D.identity["commit"] + "\n")
        self.assertNotIn("distribution_profile", report["selection"])
        self.assertNotIn("current_native_candidate", report)

    def test_manual_historical_selection_does_not_inherit_current_profile(self):
        code, args, report = self.repos.select(event="workflow_dispatch", source="5" * 40, distribution="6" * 40)
        self.assertEqual(code, 0)
        self.assertEqual(report["selection"]["classification"], "historical_reference")
        self.assertNotIn("distribution_profile", report["selection"])
        self.assertNotIn("HIA_DISTRIBUTION_PROFILE", args.github_env.read_text())

    def test_captured_chain_initialization_and_real_terminal_mutation(self):
        r = self.repos
        execution = r.chain.CurrentExecution(r.R.root, r.R.identity["commit"])
        self.assertEqual(execution.distribution_reader.PROFILE, reader.PROFILE)
        execution.verify()
        path = r.R.root / "tests/hia_native_execution_trace.py"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "physical identity"):
            execution.verify()

    def test_all_complete_dependencies_are_checked_before_first_import(self):
        r = self.repos
        path = "tests/hia_native_execution_trace.py"
        r.refresh_runtime(extra={path: ("100644", r.runtime_files[path][1] + b"\n")})
        with patch.object(r.chain.CurrentExecution, "load") as imports:
            with self.assertRaisesRegex(ValueError, "retained execution authority"):
                r.chain.CurrentExecution(r.R.root, r.R.identity["commit"])
        imports.assert_not_called()

    def test_fresh_process_ignores_valid_timestamp_size_dependency_pyc(self):
        r = self.repos
        marker = r.base / "evil-cache-executed"
        for name in ("hia_current_bootstrap_distribution.py", "hia_native_helper_mcp_integration.py",
                     "hia_native_execution_trace.py"):
            path = r.R.root / "tests" / name
            cache = Path(importlib.util.cache_from_source(str(path)))
            cache.parent.mkdir(exist_ok=True)
            raw = path.read_bytes()
            code = compile("open(" + repr(str(marker)) + ", 'w').write('untrusted cache')\n"
                           "raise RuntimeError('valid timestamp pyc executed')\n", str(path), "exec")
            cache.write_bytes(_code_to_timestamp_pyc(code, int(path.stat().st_mtime), len(raw)))
            header = cache.read_bytes()[:16]
            self.assertEqual(header[:4], importlib.util.MAGIC_NUMBER)
            self.assertEqual(struct.unpack("<III", header[4:]),
                             (0, int(path.stat().st_mtime) & 0xffffffff, len(raw)))
        code = """
import importlib.util,json,pathlib,sys
root=pathlib.Path(sys.argv[1]); path=root/'tests/hia_current_native_execution_chain.py'
spec=importlib.util.spec_from_file_location('finite_raw_current_chain',path)
module=importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(),str(path),'exec'),module.__dict__)
reader=module.CurrentExecution(root,sys.argv[2]); reader.verify()
print(json.dumps({'profile':reader.distribution_reader.PROFILE,'qualification_executed':False}))
"""
        child = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(r.R.root), r.R.identity["commit"]],
                               capture_output=True, timeout=10, check=False)
        self.assertEqual(child.returncode, 0, child.stderr.decode())
        self.assertFalse(marker.exists())
        self.assertEqual(json.loads(child.stdout), {"profile": reader.PROFILE, "qualification_executed": False})

    def test_incomplete_execution_receipts_cannot_become_a_chain_pass(self):
        r = self.repos
        with self.assertRaisesRegex(RuntimeError, "complete distribution and prebuild execution chain"):
            r.chain.admit_chain(**r.options(), hepta=r.F.root, source=r.F.identity["commit"],
                distribution=r.D.root, distribution_commit=r.D.identity["commit"], staging=None,
                toolchain=None, prebuild_execution=None, cold_report=None, cold_execution=None,
                post=None, post_execution=None)


class WholeSourceRelations(unittest.TestCase):
    def test_complete_selector_forward_inverse_has_exact_retained_body(self):
        path = ROOT / ".github/scripts/hia_common_candidate.py"
        relation = json.loads(path.with_name("hia_current_distribution_selector_relation.json").read_bytes())
        raw = path.read_bytes()
        # Complete new selected-input/root-boundary body first maps to the
        # retained current selector. The original relation and all its original
        # assertions below then map that exact endpoint to the historical body.
        scope_relation = json.loads(path.with_name(
            "hia_current_distribution_selector_scope_relation.json").read_bytes())
        self.assertEqual(scope_relation["schema"],
                         "hepta.runtime.current-distribution-selector-scope-relation.v1")
        self.assertEqual(scope_relation["previous_relation"], {
            "path": ".github/scripts/hia_current_distribution_selector_relation.json",
            **whole(path.with_name("hia_current_distribution_selector_relation.json").read_bytes())})
        self.assertEqual(whole(raw), scope_relation["current"])
        scoped_original = raw.decode()
        for edit in reversed(scope_relation["edits"]):
            self.assertEqual(scoped_original.count(edit["after"]), edit["count"])
            scoped_original = scoped_original.replace(edit["after"], edit["before"])
        self.assertEqual(whole(scoped_original.encode()), scope_relation["old"])
        self.assertEqual(scope_relation["old"], relation["current"])
        scoped_forward = scoped_original
        for edit in scope_relation["edits"]:
            self.assertEqual(scoped_forward.count(edit["before"]), edit["count"])
            scoped_forward = scoped_forward.replace(edit["before"], edit["after"])
        self.assertEqual(scoped_forward.encode(), raw)
        raw = scoped_original.encode()
        self.assertEqual(whole(raw), relation["current"])
        original = raw.decode()
        for edit in reversed(relation["edits"]):
            self.assertEqual(original.count(edit["after"]), edit["count"])
            original = original.replace(edit["after"], edit["before"])
        self.assertEqual(whole(original.encode()), relation["old"])
        forward = original
        for edit in relation["edits"]:
            self.assertEqual(forward.count(edit["before"]), edit["count"])
            forward = forward.replace(edit["before"], edit["after"])
        self.assertEqual(forward.encode(), raw)

    def test_three_complete_chain_methods_keep_original_native_contracts(self):
        relation = json.loads((ROOT / ".github/scripts/hia_current_distribution_chain_relation.json").read_bytes())
        original = (ROOT / relation["historical"]["path"]).read_bytes()
        current = (ROOT / relation["current"]["path"]).read_bytes()
        for raw, row in ((original, relation["historical"]), (current, relation["current"])):
            self.assertEqual(whole(raw), {key: row[key] for key in ("bytes", "sha256", "blob")})
        body = original.decode().split(relation["historical_functions_start"], 1)
        transformed = relation["historical_functions_start"] + body[1]
        retained = transformed
        for edit in relation["transforms"]:
            self.assertEqual(transformed.count(edit["before"]), edit["count"])
            transformed = transformed.replace(edit["before"], edit["after"])
        candidate = textwrap.indent(transformed, " " * relation["qualifying_indentation"])
        self.assertIn(candidate, current.decode())
        recovered = textwrap.dedent(candidate)
        for edit in reversed(relation["transforms"]):
            self.assertEqual(recovered.count(edit["after"]), edit["count"])
            recovered = recovered.replace(edit["after"], edit["before"])
        self.assertEqual(recovered, retained)
        for path, row in relation["legacy_sources"].items():
            self.assertEqual(whole((ROOT / path).read_bytes()), row)


if __name__ == "__main__":
    unittest.main()
