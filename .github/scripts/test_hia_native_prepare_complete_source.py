"""Actual complete current-source custody controls, independent of retained domains."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("hia_actual_complete_prepare", ROOT / ".github/scripts/hia_native_prepare.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)
CURRENT_CONTROLS = (
    "test_migration_target.py", "test_evidence_snapshot.py", "test_native_pipeline.py",
    "test_public_routes_projection.py", "test_batch_recipe_routing.py",
    "test_shell_process_spawn_capture.py", "test_batch_public_source.py",
    "test_batch_input_source_union.py",
)
NATIVE_PARTITIONS = ("storage", "batch_planning", "batch_effects", "text", "shell",
                    "view_components", "view", "json", "execution", "config", "system",
                    "public", "audit", "session")
ORIGINAL_PARTITIONS = ("bytes", "state", "services", "json", "config", "system",
                       "batch", "storage", "public", "audit", "session")


class CompleteCurrentSourceControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-complete-current-source-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.relation = json.loads((ROOT / prepare.COMPLETE_SOURCE_MAP).read_bytes())
        names = set(self.relation["files"]) | set(self.relation["retained_authorities"])
        names.update((prepare.COMPLETE_SOURCE_MAP, prepare.COMPLETE_SOURCE_READER,
                      prepare.SELF, prepare.UNION_MAP))
        for name in names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        (self.source / "native").mkdir()
        (self.source / "native/control.hepta").write_bytes(b"actual complete source fixture; not executed\n")
        self.docs = sorted(n for n, row in self.relation["files"].items()
                           if row["domain"] == "excluded-documentation")
        self.selected = sorted(set(self.relation["files"]) - set(self.docs))

    def admit(self):
        return prepare._union_source_inputs(self.source)

    def test_complete_54_inputs_and_68_endpoints_are_physically_bound(self):
        restored, relation, receipt = self.admit()
        self.assertEqual(relation, self.relation)
        self.assertEqual(len(relation["files"]), 54)
        self.assertEqual(set(restored), set(self.selected))
        self.assertEqual(len(restored), 50)
        self.assertEqual(len(receipt["observed_forward_and_inverse_endpoints"]), 54)
        self.assertEqual(sum(len(v) for v in receipt["observed_forward_and_inverse_endpoints"].values()), 68)
        self.assertEqual(receipt["complete_source_tuple"],
                         {n: r["current"] for n, r in relation["files"].items()})
        self.assertEqual(receipt["profile"], "current-complete-documentation")
        self.assertTrue(receipt["current_source_observed"])
        self.assertTrue(receipt["excluded_documentation_observed"])
        self.assertEqual(len(receipt["removed_from_private_projection"]), 12)
        self.assertTrue(receipt["historical_admission_only"])
        for name in ("current_product_qualified", "current_workflow_qualified",
                     "historical_pass_relabelled", "production_activated"):
            self.assertFalse(receipt[name])
        for name in relation["files"]:
            self.assertEqual(len(receipt["physical_file_identities"][name]), 9)
        for value in receipt["physical_parent_identities"].values():
            self.assertEqual(len(value), 9)

    def test_original_domain_never_claims_unobserved_documentation(self):
        for name in self.docs:
            (self.source / name).unlink()
        restored, _, receipt = self.admit()
        self.assertEqual(receipt["profile"], "current-original-domain")
        self.assertFalse(receipt["excluded_documentation_observed"])
        self.assertEqual(receipt["unobserved_excluded_paths"], self.docs)
        self.assertEqual(set(receipt["observed_forward_and_inverse_endpoints"]), set(self.selected))
        self.assertEqual(set(restored), set(self.selected))
        for name in self.docs:
            self.assertIsNone(receipt["complete_source_tuple"][name])

    def test_complete_copy_removes_only_declared_private_members(self):
        restored = self.admit()[0]
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "historical", self.base / "evidence"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertFalse(receipt["native_or_rust_executed"])
        expected = dict(before)
        for name, raw in restored.items():
            if raw is None:
                del expected[name]
                self.assertFalse((output / name).exists())
            else:
                expected[name] = {**prepare.pin(raw), "mode": before[name]["mode"]}
                self.assertEqual((output / name).read_bytes(), raw)
        self.assertEqual(prepare.snapshot(output), expected)
        self.assertEqual(prepare.snapshot(self.source), before)

    def test_projected_original_tuple_does_not_claim_current_execution(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        prepare.normalize_source(self.source, output, evidence)
        restored, _, receipt = prepare._union_source_inputs(output)
        self.assertEqual(receipt["profile"], "already-projected-original-inputs")
        self.assertFalse(receipt["current_source_observed"])
        self.assertIsNone(receipt["current_product_source_commit"])
        self.assertFalse(receipt["excluded_documentation_observed"])
        self.assertFalse(receipt["current_product_qualified"])
        self.assertIsNone(prepare.historical_products(output)[1]["current_product_source_commit"])
        self.assertIsNone(prepare.historical_scoped_proofs(output)[1]["current_binding_source_commit"])
        for name, raw in restored.items():
            self.assertEqual((output / name).read_bytes() if (output / name).exists() else None, raw)

    def test_every_current_byte_and_mode_change_is_refused(self):
        for name in self.relation["files"]:
            path = self.source / name
            original, mode = path.read_bytes(), path.stat().st_mode & 0o777
            with self.subTest(name=name, kind="bytes"):
                path.write_bytes(original + b"\nunknown complete source\n")
                with self.assertRaises(ValueError):
                    self.admit()
                path.write_bytes(original)
            with self.subTest(name=name, kind="mode"):
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    self.admit()
                path.chmod(mode)

    def test_each_changed_member_cannot_mix_with_original_tuple(self):
        restored = self.admit()[0]
        for name, previous in restored.items():
            path = self.source / name
            current = path.read_bytes()
            if previous == current:
                continue
            with self.subTest(name=name):
                if previous is None:
                    path.unlink()
                else:
                    path.write_bytes(previous)
                with self.assertRaises(ValueError):
                    self.admit()
                path.write_bytes(current)
                path.chmod(self.relation["files"][name]["current"]["mode"])

    def test_each_partial_documentation_tuple_is_refused(self):
        for name in self.docs:
            target = self.source / name
            raw = target.read_bytes()
            target.unlink()
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "partial excluded documentation"):
                self.admit()
            target.write_bytes(raw)
            target.chmod(0o644)

    def test_self_described_map_and_payload_cannot_change_together(self):
        target = self.source / "src/mcp/server.rs"
        target.write_bytes(target.read_bytes() + b"\nunknown\n")
        changed = json.loads(json.dumps(self.relation))
        changed["files"]["src/mcp/server.rs"]["current"] = {**prepare.pin(target.read_bytes()), "mode": 0o644}
        (self.source / prepare.COMPLETE_SOURCE_MAP).write_text(json.dumps(changed))
        with self.assertRaisesRegex(ValueError, "complete frozen current source relation changed"):
            self.admit()

    def test_all_retained_authority_bytes_and_modes_remain_fixed(self):
        for name in self.relation["retained_authorities"]:
            target = self.source / name
            raw, mode = target.read_bytes(), target.stat().st_mode & 0o777
            with self.subTest(name=name, kind="bytes"):
                target.write_bytes(raw + b"\n")
                with self.assertRaises(ValueError):
                    self.admit()
                target.write_bytes(raw)
            with self.subTest(name=name, kind="mode"):
                target.chmod(0o600)
                with self.assertRaises(ValueError):
                    self.admit()
                target.chmod(mode)

    def test_reader_and_relation_identity_modes_and_aliases_are_refused(self):
        for name in (prepare.COMPLETE_SOURCE_READER, prepare.COMPLETE_SOURCE_MAP):
            target = self.source / name
            raw = target.read_bytes()
            for kind in ("bytes", "mode", "hardlink"):
                with self.subTest(name=name, kind=kind):
                    if kind == "bytes":
                        target.write_bytes(raw + b"\n")
                    elif kind == "mode":
                        target.chmod(0o600)
                    else:
                        link = self.base / "hard-link"
                        os.link(target, link)
                    with self.assertRaises(ValueError):
                        self.admit()
                    if kind == "hardlink":
                        link.unlink()
                    target.write_bytes(raw)
                    target.chmod(0o644)
        alias = self.base / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(ValueError):
            prepare._union_source_inputs(alias)

    def test_missing_new_relation_cannot_fall_back_to_an_older_current_tuple(self):
        (self.source / prepare.COMPLETE_SOURCE_MAP).unlink()
        with self.assertRaises(ValueError):
            prepare.historical_products(self.source)

    def test_first_map_root_swap_is_refused_with_same_original_leaf(self):
        replacement = self.base / "replacement"
        shutil.copytree(self.source, replacement, copy_function=shutil.copy2)
        saved = self.base / "saved"
        target = self.source / prepare.COMPLETE_SOURCE_MAP
        before = prepare._union_identity(target)
        real_open = os.open
        touched = []
        def swap(name, flags, *args, **kwargs):
            if name == Path(prepare.COMPLETE_SOURCE_MAP).name and "dir_fd" in kwargs and not touched:
                self.source.rename(saved)
                replacement.rename(self.source)
                try:
                    fd = real_open(name, flags, *args, **kwargs)
                    touched.append({"fd": os.fstat(fd).st_ino, "path": target.lstat().st_ino})
                    return fd
                finally:
                    self.source.rename(replacement)
                    saved.rename(self.source)
            return real_open(name, flags, *args, **kwargs)
        with patch.object(os, "open", swap), self.assertRaisesRegex(ValueError, "parent changed"):
            self.admit()
        self.assertEqual(len(touched), 1)
        self.assertEqual(touched[0]["fd"], before[1])
        self.assertNotEqual(touched[0]["path"], before[1])
        self.assertEqual(prepare._union_identity(target), before)

    def test_wrong_actual_map_descriptor_is_refused_and_closed(self):
        self.wrong_descriptor(prepare.COMPLETE_SOURCE_MAP)

    def test_wrong_actual_source_descriptor_is_refused_and_closed(self):
        self.wrong_descriptor("src/mcp/server.rs")

    def wrong_descriptor(self, member):
        target = self.source / member
        before = prepare._union_identity(target)
        alternative = self.base / "same-byte-alternative"
        shutil.copy2(target, alternative)
        real_open = os.open
        touched = []
        def wrong(name, flags, *args, **kwargs):
            if name == Path(member).name and "dir_fd" in kwargs and not touched:
                fd = real_open(alternative, flags)
                touched.append({"fd": fd, "inode": os.fstat(fd).st_ino})
                return fd
            return real_open(name, flags, *args, **kwargs)
        with patch.object(os, "open", wrong), self.assertRaisesRegex(ValueError, "opened file identity differs"):
            self.admit()
        self.assertEqual(len(touched), 1)
        self.assertNotEqual(touched[0]["inode"], before[1])
        self.assertEqual(prepare._union_identity(target), before)
        with self.assertRaises(OSError):
            os.fstat(touched[0]["fd"])

    def test_source_leaf_replacement_after_open_is_refused(self):
        target = self.source / "src/mcp/server.rs"
        alternative = self.base / "same-byte-leaf"
        shutil.copy2(target, alternative)
        real_open = os.open
        touched = []
        def replace(name, flags, *args, **kwargs):
            fd = real_open(name, flags, *args, **kwargs)
            if name == "server.rs" and "dir_fd" in kwargs and not touched:
                touched.append(os.fstat(fd).st_ino)
                alternative.replace(target)
            return fd
        with patch.object(os, "open", replace), self.assertRaisesRegex(ValueError, "opened file identity differs|opened file changed"):
            self.admit()
        self.assertEqual(len(touched), 1)
        self.assertNotEqual(touched[0], target.lstat().st_ino)

    def test_root_and_parent_roundtrip_moves_cannot_hide_same_leaf(self):
        target = self.source / "src/mcp/server.rs"
        for parent in (self.source / "src/mcp", self.source):
            before = prepare._union_identity(target)
            real_open = os.open
            touched = []
            def moved(name, flags, *args, **kwargs):
                fd = real_open(name, flags, *args, **kwargs)
                if name == "server.rs" and "dir_fd" in kwargs and not touched:
                    saved = parent.with_name(parent.name + ".moved")
                    parent.rename(saved)
                    saved.rename(parent)
                    touched.append(name)
                return fd
            with self.subTest(parent=str(parent)), patch.object(os, "open", moved), self.assertRaisesRegex(ValueError, "parent changed"):
                self.admit()
            self.assertEqual(touched, ["server.rs"])
            self.assertEqual(prepare._union_identity(target), before)

    def test_terminal_full_source_and_receipt_relabelling_are_refused(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        prepare.normalize_source(self.source, output, evidence)
        target = self.source / "native/control.hepta"
        original = target.read_bytes()
        target.write_bytes(original + b"late input")
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)
        target.write_bytes(original)
        receipt = evidence / "source-map.json"
        value = json.loads(receipt.read_bytes())
        value["complete_source_relation"]["current_product_qualified"] = True
        receipt.write_text(json.dumps(value))
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)

    def test_removed_or_extra_output_member_is_refused(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        prepare.normalize_source(self.source, output, evidence)
        removed = next(n for n in self.selected if self.relation["files"][n]["historical_input"] is None)
        target = output / removed
        target.write_bytes((self.source / removed).read_bytes())
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)
        target.unlink()
        (output / "native/unbound.hepta").write_bytes(b"unbound")
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)

    def test_actual_current_controls_and_partitions_are_complete(self):
        self.assertEqual(prepare.CONTROL_NAMES, CURRENT_CONTROLS)
        workflow = (self.source / ".github/workflows/hia-runtime-native.yml").read_text()
        block = re.search(r"^  native:\n(.*?)(?=^  [A-Za-z_]|\Z)", workflow, re.M | re.S)[1]
        groups = re.search(r"^        group: \[([^\]]+)\]$", block, re.M)[1]
        self.assertEqual(tuple(x.strip() for x in groups.split(",")), NATIVE_PARTITIONS)
        originals = re.findall(r"^  original_([a-z]+):$", workflow, re.M)
        self.assertEqual(tuple(n for n in originals if n not in ("collect", "controls")), ORIGINAL_PARTITIONS)
        self.assertIn("python3 -I -B runtime/.github/scripts/hia_native_prepare_controls.py -v", workflow)
        self.assertIn("python3 -I -B runtime/.github/scripts/test_hia_native_prepare_transport.py -v", workflow)

    def test_current_supervisor_executes_all_eight_controls_before_transport(self):
        fixture = self.base / "current-eight.py"
        fixture.write_text("""from pathlib import Path
import sys,time
root=Path(sys.argv[1]); action=sys.argv[2]
if action=='producer':
    deadline=time.monotonic()+8
    while not (root/'guard-8').exists():
        if time.monotonic()>deadline: raise RuntimeError('eighth current guard missing')
        time.sleep(.005)
elif action=='transport':
    assert all((root/('guard-'+str(i))).exists() for i in range(1,9))
    (root/'transport').touch()
else:
    number=int(action)
    assert all((root/('guard-'+str(i))).exists() for i in range(1,number))
    (root/('guard-'+str(number))).touch()
""")
        command = [sys.executable, "-I", "-B", str(fixture), str(self.base)]
        guards = [(name, command + [str(i)]) for i, name in enumerate(prepare.CONTROL_NAMES, 1)]
        evidence = self.base / "current-eight-evidence"
        code = prepare.supervise(command + ["producer"], guards, lambda: {"fixture_only": True},
                                 evidence, {"fixture_only": True},
                                 source_transport=command + ["transport"])
        self.assertEqual(code, 0)
        receipt = json.loads((evidence / "preparation-result.json").read_bytes())
        self.assertEqual([row["name"] for row in receipt["guards"]], list(CURRENT_CONTROLS))
        self.assertEqual([row["returncode"] for row in receipt["guards"]], [0] * 8)
        self.assertEqual(receipt["source_transport"]["returncode"], 0)
        self.assertTrue(receipt["cleanup"]["complete"])
        self.assertTrue(receipt["cleanup"]["observed_echild"])
        self.assertLess(receipt["cleanup"]["elapsed_seconds"], 3)
        self.assertTrue((self.base / "transport").exists())



if __name__ == "__main__":
    unittest.main()
