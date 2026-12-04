"""Small real filesystem controls for the current source transport boundary."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("hia_source_transport", ROOT / ".github/scripts/hia_native_prepare_transport.py")
transport = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transport)


class SourceTransportControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-source-transport-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.source.mkdir(mode=0o700)
        (self.source / "empty").mkdir(mode=0o750)
        (self.source / "nested").mkdir(mode=0o751)
        (self.source / "nested/entry.py").write_bytes(b"fixture program; never executed\n")
        (self.source / "nested/entry.py").chmod(0o755)
        (self.source / "same-content").write_bytes(b"fixture program; never executed\n")
        (self.source / "same-content").chmod(0o640)
        (self.source / ".hidden").write_bytes(b"all hidden source bytes retained\x00\xff")
        (self.source / "empty-file").touch()
        self.artifact = self.base / "artifact"
        self.output = self.base / "received"

    def packed(self):
        return transport.pack_tree(self.source, self.artifact)

    def rewrite_zip(self, edit):
        original = self.artifact / transport.OBJECTS
        modified = self.base / "modified.zip"
        with zipfile.ZipFile(original) as source, zipfile.ZipFile(modified, "x") as output:
            for index, info in enumerate(source.infolist()):
                raw = source.read(info.filename)
                info, raw = edit(index, info, raw)
                output.writestr(info, raw)
        original.unlink()
        modified.rename(original)

    def test_exact_roundtrip_keeps_every_byte_mode_hidden_file_and_empty_directory(self):
        before = transport.tree_inventory(self.source)
        inventory, archive = self.packed()
        self.assertEqual(inventory, before)
        self.assertEqual(archive, transport.identity(self.artifact / transport.OBJECTS))
        with zipfile.ZipFile(self.artifact / transport.OBJECTS) as stream:
            self.assertEqual(len(stream.infolist()), len(inventory["files"]) - 1)
        transport.unpack_tree(self.artifact / transport.OBJECTS, inventory, self.output)
        self.assertEqual(transport.tree_inventory(self.output), before)
        first = (self.output / "nested/entry.py").stat()
        second = (self.output / "same-content").stat()
        self.assertNotEqual(first.st_ino, second.st_ino, "shared source objects must become independent regular files")
        self.assertEqual((self.output / ".hidden").read_bytes(), (self.source / ".hidden").read_bytes())

    def test_unknown_missing_or_duplicated_archive_object_is_refused_before_writing(self):
        inventory, _ = self.packed()
        path = self.artifact / transport.OBJECTS
        with zipfile.ZipFile(path, "a") as archive:
            archive.writestr("../unbound", b"outside")
        with self.assertRaisesRegex(ValueError, "entry domain"):
            transport.unpack_tree(path, inventory, self.output)
        self.assertFalse(self.output.exists())
        self.assertFalse((self.base / "unbound").exists())

    def test_archive_link_metadata_is_refused_before_writing(self):
        inventory, _ = self.packed()
        def change(index, info, raw):
            if index == 0:
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            return info, raw
        self.rewrite_zip(change)
        with self.assertRaisesRegex(ValueError, "ordinary content object"):
            transport.unpack_tree(self.artifact / transport.OBJECTS, inventory, self.output)
        self.assertFalse(self.output.exists())

    def test_changed_complete_object_bytes_cannot_match_the_manifest(self):
        inventory, _ = self.packed()
        def change(index, info, raw):
            if raw:
                raw = bytes((raw[0] ^ 1,)) + raw[1:]
            return info, raw
        self.rewrite_zip(change)
        with self.assertRaisesRegex(ValueError, "source object differs"):
            transport.unpack_tree(self.artifact / transport.OBJECTS, inventory, self.output)

    def test_invalid_path_directory_domain_and_special_mode_are_refused(self):
        inventory, _ = self.packed()
        for field in ("escape", "file-directory", "parent", "mode"):
            value = copy.deepcopy(inventory)
            if field == "escape":
                value["files"]["../outside"] = next(iter(value["files"].values()))
            elif field == "file-directory":
                value["directories"]["same-content"] = 0o700
            elif field == "parent":
                del value["directories"]["nested"]
            else:
                value["files"]["same-content"]["mode"] = 0o4755
            with self.subTest(field=field), self.assertRaises(ValueError):
                transport.unpack_tree(self.artifact / transport.OBJECTS, value, self.output)
            self.assertFalse(self.output.exists())

    def test_pack_refuses_source_aliases_and_unexpected_special_files(self):
        (self.source / "alias").symlink_to(self.source / "nested/entry.py")
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            self.packed()
        (self.source / "alias").unlink()
        os.mkfifo(self.source / "pipe")
        with self.assertRaisesRegex(ValueError, "ordinary file"):
            self.packed()
        self.assertFalse(self.artifact.exists())

    def test_transport_refuses_existing_or_nested_destinations(self):
        inventory, _ = self.packed()
        with self.assertRaisesRegex(ValueError, "fresh transport"):
            transport.unpack_tree(self.artifact / transport.OBJECTS, inventory, self.source)
        with self.assertRaisesRegex(ValueError, "independent received-source"):
            transport.unpack_tree(self.artifact / transport.OBJECTS, inventory, self.artifact / "nested")

    def test_read_time_growth_is_detected_and_never_gets_an_identity(self):
        target = self.source / "same-content"
        class GrowWhileCopying(io.BytesIO):
            def write(self, raw):
                with target.open("ab") as stream:
                    stream.write(b"changed during source read")
                return super().write(raw)
        with self.assertRaisesRegex(ValueError, "grew during read"):
            transport.identity(target, copy_to=GrowWhileCopying())

    def test_multi_chunk_source_content_is_transported_completely(self):
        raw = bytes(range(256)) * 9000 + b"final whole-file suffix"
        (self.source / "multi-chunk").write_bytes(raw)
        inventory, _ = self.packed()
        transport.unpack_tree(self.artifact / transport.OBJECTS, inventory, self.output)
        self.assertEqual((self.output / "multi-chunk").read_bytes(), raw)
        self.assertEqual(inventory["files"]["multi-chunk"]["sha256"], hashlib.sha256(raw).hexdigest())

    def test_duplicate_json_and_execution_relabelling_are_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate transport JSON"):
            transport.json_read(b'{"status":"PASS","status":"FAIL"}')
        value = dict(historical_admission_only=True, current_workflow_qualified=False,
                     current_product_qualified=False, historical_pass_relabelled=False, native_or_rust_executed=False)
        transport.source_only(value)
        for key in value:
            changed = dict(value)
            changed[key] = not changed[key]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "cannot qualify runtime"):
                transport.source_only(changed)


class InvocationTransportControls(unittest.TestCase):
    """Exercise complete invocation admission with visibly synthetic gate receipts.

    These receipts test the transport protocol only. Actual original-source and
    native gate execution remains required by the workflow.
    """
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-source-invocation-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "current"
        spec = importlib.util.spec_from_file_location("hia_fixture_current_prepare", ROOT / ".github/scripts/hia_native_prepare.py")
        self.reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.reader)
        mapping = json.loads((ROOT / self.reader.MAP).read_bytes())
        cwd = json.loads((ROOT / self.reader.OPERATOR_CWD_MAP).read_bytes())
        main = json.loads((ROOT / self.reader.MAIN_PRODUCT_MAP).read_bytes())
        launch = json.loads((ROOT / self.reader.LAUNCH_PRODUCT_MAP).read_bytes())
        names = [self.reader.URI_SOURCE_MAP, *self.reader.URI_SOURCE_FILES,
                 self.reader.OWNER_CONTROLS_WORKFLOW_RELATION,
                 self.reader.OWNER_REFERENCE, self.reader.TUPLE_SOURCE_MAP, self.reader.TUPLE_SUCCESSOR_MAP,
                 self.reader.INSTALLED_SELECTOR,
                 self.reader.LAUNCH_PRODUCT_MAP, *self.reader.LAUNCH_PRODUCT_FILES,
                 self.reader.MAIN_PRODUCT_MAP, *main["files"], self.reader.OPERATOR_CWD_MAP, *cwd["files"], *mapping["files"], self.reader.SELF, self.reader.MAP, self.reader.PRODUCT_MAP,
                 self.reader.HELPER_PRODUCT_MAP, transport.SELF,
                 self.reader.CATALOG, self.reader.CATALOG_REFERENCE,
                 self.reader.CATALOG_TESTS, self.reader.CATALOG_TESTS_REFERENCE,
                 "src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"]
        for name in names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        # Retain the frozen parent-directory domains in this synthetic source.
        # Selected inputs above always carry their actual complete bytes.
        for directory, entries in launch["directory_entries"].items():
            parent = self.source / directory
            parent.mkdir(parents=True, exist_ok=True)
            for name in entries:
                path = parent / name
                if not path.exists():
                    path.write_bytes(b"")
        subprocess.run(["git", "init", "-q", str(self.source)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(["git", "-C", str(self.source), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.source), "-c", "user.name=Source transport fixture",
                        "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Fixture inputs"], check=True)
        self.head = subprocess.check_output(["git", "-C", str(self.source), "rev-parse", "HEAD"]).decode().strip()
        self.qualification = self.base / "qualification"
        mapped, self.mapping_evidence = self.reader.mapped_paths(self.qualification)
        self.reader.normalize_source(self.source, mapped, self.mapping_evidence)
        self.qualification.mkdir(mode=0o700)
        script = self.qualification / transport.READER
        script.parent.mkdir(parents=True)
        script.write_text("def verify_materialized(root):\n    assert (root / 'fixture-input').read_bytes() == b'fixture only'\n    return {'status': 'FIXTURE_SOURCE_VERIFIED', 'native_gate_executed': False}\n")
        (self.qualification / "fixture-input").write_bytes(b"fixture only")
        (self.qualification / "empty-directory").mkdir(mode=0o750)
        self.artifact = self.base / "artifact"
        self.native = self.base / "native"
        self.native.mkdir()
        (self.native / "native-build.json").write_text('{"fixture_only": true}\n')
        cold = self.native / "compiler-cold.cold"
        cold.mkdir()
        owner = dict(schema="hepta.hia.selfhost-process-owner.v1", status="OWNED_PROCESS_COMPLETED", returncode=0,
            qualification_seconds=180, cleanup_seconds=3, subreaper_enabled=True, exit_observed_before_deadline=True,
            timed_out=False, event_overflow=False, interrupted_signals=[], cleanup=dict(attempted=True, complete=True,
                leader_reaped=True, observed_echild=True, deadline_exceeded=False, remaining_direct_children=[], errors=[]))
        raw = json.dumps(owner, sort_keys=True).encode()
        (cold / "process-owner.json").write_bytes(raw)
        report = dict(status="COLD_SELFHOST_REPLAY_PASS", returncode=0, qualification_wall_limit_seconds=180,
            cleanup_wall_limit_seconds=3, process_owner=dict(owner, receipt_sha256=hashlib.sha256(raw).hexdigest(), supervisor_returncode=0))
        (self.native / "compiler-cold.json").write_text(json.dumps(report))
        self.evidence = self.base / "preparation"
        self.evidence.mkdir()
        self.result = dict(status="CURRENT_PREPARATION_PASS", current_source_head=self.head, invocation="fixture-1",
            prepare_returncode=0, cold_original_seconds=180, cold_original_cleanup_seconds=3,
            guards=[dict(name=name, returncode=0) for name in self.reader.CONTROL_NAMES], source_transport=dict(returncode=0),
            cold_barrier=self.reader.cold_owner_ready(self.native), cleanup=dict(complete=True, observed_echild=True, errors=[], remaining_children=[]),
            fixture_only=True)
        self.write_result()
        (self.mapping_evidence / "historical-reader-result.json").write_text(json.dumps(dict(status="PASS", returncode=0,
            cleanup=dict(complete=True, observed_echild=True), current_workflow_qualified=False, historical_pass_relabelled=False,
            fixture_only=True)))
        self.args = types.SimpleNamespace(source=self.source, qualification_source=self.qualification, output=self.artifact)
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            transport.pack(self.args)
        self.args = types.SimpleNamespace(source=self.source, qualification_source=self.qualification, source_transport=self.artifact,
            evidence=self.evidence, output=self.native, invocation="fixture-1", github_output=self.base / "github-output")

    def write_result(self):
        (self.evidence / "preparation-result.json").write_text(json.dumps(self.result))

    def sealed(self):
        digest = transport.seal(self.args, self.reader, self.head)
        shutil.rmtree(self.qualification)
        return types.SimpleNamespace(source=self.source, output=self.qualification, artifact=self.artifact,
            expected_sha256=digest, prepared_sha256=transport.identity(self.native / "native-build.json")["sha256"], invocation="fixture-1")

    def test_complete_invocation_roundtrip_executes_the_retained_source_verifier(self):
        before = transport.tree_inventory(self.qualification)
        args = self.sealed()
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(transport.restore(args), 0)
        self.assertEqual(transport.tree_inventory(self.qualification), before)
        receipt = json.loads(self.qualification.with_name(self.qualification.name + ".transport.json").read_bytes())
        self.assertEqual(receipt["original_materialized_source_verification"]["status"], "FIXTURE_SOURCE_VERIFIED")
        self.assertFalse(receipt["current_product_qualified"])
        self.assertFalse(receipt["historical_pass_relabelled"])

    def test_different_invocation_or_native_build_is_refused_before_output(self):
        args = self.sealed()
        for name, value in (("invocation", "fixture-2"), ("prepared_sha256", "0" * 64)):
            changed = copy.copy(args)
            setattr(changed, name, value)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "another invocation"):
                transport.restore(changed)
            self.assertFalse(self.qualification.exists())

    def test_current_source_drift_is_refused_without_unpacking(self):
        args = self.sealed()
        path = self.source / "src/mcp/runtime/jobs.rs"
        path.write_bytes(path.read_bytes() + b"\n// unbound input\n")
        with self.assertRaisesRegex(ValueError, "fresh producer"):
            transport.restore(args)
        self.assertFalse(self.qualification.exists())

    def test_an_incomplete_guard_or_unreaped_owner_cannot_produce_a_seal(self):
        self.result["guards"][3]["returncode"] = 1
        self.write_result()
        with self.assertRaisesRegex(ValueError, "complete fresh source preparation"):
            transport.seal(self.args, self.reader, self.head)
        self.assertFalse((self.artifact / transport.SEAL).exists())
        self.result["guards"][3]["returncode"] = 0
        self.result["cleanup"]["observed_echild"] = False
        self.write_result()
        with self.assertRaisesRegex(ValueError, "complete fresh source preparation"):
            transport.seal(self.args, self.reader, self.head)

    def test_completed_native_code_without_the_original_cold_receipt_cannot_seal(self):
        (self.native / "compiler-cold.json").unlink()
        with self.assertRaisesRegex(ValueError, "complete fresh source preparation"):
            transport.seal(self.args, self.reader, self.head)
        self.assertFalse((self.artifact / transport.SEAL).exists())

    def test_changed_source_after_pack_and_changed_pack_after_seal_are_refused(self):
        target = self.qualification / "fixture-input"
        target.write_bytes(b"changed source")
        with self.assertRaisesRegex(ValueError, "input relation"):
            transport.seal(self.args, self.reader, self.head)
        target.write_bytes(b"fixture only")
        args = self.sealed()
        pack = self.artifact / transport.PACK
        pack.write_bytes(pack.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "complete source pack differs"):
            transport.restore(args)
        self.assertFalse(self.qualification.exists())


if __name__ == "__main__":
    unittest.main()

