"""Current complete-source relation controls; retained methods live unchanged."""
from pathlib import Path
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
spec = importlib.util.spec_from_file_location("hia_current_union_prepare", ROOT / ".github/scripts/hia_native_prepare.py")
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


class CurrentUnionSourceControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-current-union-controls-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.relation = json.loads((ROOT / prepare.UNION_MAP).read_bytes())
        names = set(self.relation["files"]) | set(self.relation["retained_authorities"])
        names.update((prepare.UNION_MAP, prepare.SELF, prepare.CATALOG,
                      prepare.CATALOG_REFERENCE, prepare.CATALOG_TESTS,
                      prepare.CATALOG_TESTS_REFERENCE))
        for name in names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        (self.source / "native").mkdir()
        (self.source / "native/control.hepta").write_bytes(b"complete inventory control; not executed\n")

    def test_complete_current_inverse_and_forward_match_unchanged_authorities(self):
        restored, relation, receipt = prepare._union_source_inputs(self.source)
        self.assertEqual(len(restored), 12)
        self.assertEqual(relation, self.relation)
        self.assertEqual(receipt["complete_source_tuple"],
                         {name: row["current"] for name, row in relation["files"].items()})
        self.assertTrue(relation["scope"]["historical_admission_only"])
        for key in ("current_product_qualified", "current_workflow_qualified",
                    "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation["scope"][key])
        workflow = prepare.historical_workflows(self.source)
        products, product_receipt = prepare.historical_products(self.source)
        self.assertEqual({**workflow, **products}, restored)
        self.assertEqual(set(products), {"src/mcp/mod.rs", "src/mcp/server.rs", "src/mcp/runtime/jobs.rs"})
        self.assertFalse(product_receipt["current_product_qualified"])
        self.assertFalse(product_receipt["production_activated"])
        for name, row in relation["files"].items():
            raw = (self.source / name).read_bytes()
            self.assertEqual(prepare.pin(restored[name]), {k: row["historical_input"][k]
                for k in ("bytes", "sha256", "git_blob")})
            self.assertEqual(prepare.pin(prepare._union_inverse(raw, row, base=True)),
                             {k: row["source_base"][k] for k in ("bytes", "sha256", "git_blob")})

    def test_actual_eight_controls_fourteen_native_and_eleven_original_partitions(self):
        self.assertEqual(prepare.CONTROL_NAMES, CURRENT_CONTROLS)
        workflow = (self.source / ".github/workflows/hia-runtime-native.yml").read_text()
        block = re.search(r"^  native:\n(.*?)(?=^  [A-Za-z_]|\Z)", workflow, re.M | re.S)[1]
        group = re.search(r"^        group: \[([^\]]+)\]$", block, re.M)[1]
        self.assertEqual(tuple(part.strip() for part in group.split(",")), NATIVE_PARTITIONS)
        originals = re.findall(r"^  original_([a-z]+):$", workflow, re.M)
        self.assertEqual(tuple(n for n in originals if n not in ("collect", "controls")), ORIGINAL_PARTITIONS)
        expected = {"archive_controls": "5", "prepare": "15", "native": "15",
                    "native_collect": "15", "original_collect": "15",
                    "original_controls": "15", "qualify": "60"}
        for name, budget in expected.items():
            block = re.search(r"^  " + name + r":\n(.*?)(?=^  [A-Za-z_]|\Z)",
                              workflow, re.M | re.S)[1]
            self.assertEqual(re.findall(r"^    timeout-minutes: (.+)$", block, re.M), [budget])
        self.assertIn("python3 -I -B runtime/.github/scripts/hia_native_prepare_controls.py -v", workflow)
        self.assertIn("python3 -I -B runtime/.github/scripts/test_hia_native_prepare_transport.py -v", workflow)

    def test_every_current_source_unknown_byte_and_mode_is_refused(self):
        for name in self.relation["files"]:
            target = self.source / name
            original, mode = target.read_bytes(), target.stat().st_mode & 0o777
            with self.subTest(name=name, kind="bytes"):
                target.write_bytes(original + b"\nunknown complete input\n")
                with self.assertRaisesRegex(ValueError, "current union source tuple differs"):
                    prepare._union_source_inputs(self.source)
                target.write_bytes(original)
            with self.subTest(name=name, kind="mode"):
                target.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "current union source tuple differs"):
                    prepare._union_source_inputs(self.source)
                target.chmod(mode)

    def test_each_changed_member_cannot_mix_current_and_historical_tuples(self):
        restored = prepare._union_source_inputs(self.source)[0]
        changed = 0
        for name, previous in restored.items():
            target = self.source / name
            current = target.read_bytes()
            if current == previous:
                continue
            changed += 1
            with self.subTest(name=name):
                target.write_bytes(previous)
                with self.assertRaisesRegex(ValueError, "current union source tuple differs"):
                    prepare._union_source_inputs(self.source)
                target.write_bytes(current)
        self.assertGreaterEqual(changed, 3)

    def test_self_described_current_pin_and_map_edits_cannot_change_together(self):
        name = "src/mcp/server.rs"
        target = self.source / name
        target.write_bytes(target.read_bytes() + b"\nunknown source\n")
        mapping = dict(self.relation)
        mapping["files"][name]["current"] = {**prepare.pin(target.read_bytes()), "mode": 0o644}
        (self.source / prepare.UNION_MAP).write_text(json.dumps(mapping))
        with self.assertRaisesRegex(ValueError, "complete frozen union input relation changed"):
            prepare._union_source_inputs(self.source)

    def test_retained_authorities_and_missing_current_relation_are_refused(self):
        for name in self.relation["retained_authorities"]:
            target = self.source / name
            original = target.read_bytes()
            with self.subTest(name=name):
                target.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "complete retained union authority changed"):
                    prepare._union_source_inputs(self.source)
                target.write_bytes(original)
        target = self.source / prepare.UNION_MAP
        target.unlink()
        with self.assertRaises(ValueError):
            prepare.historical_workflows(self.source)
        with self.assertRaises(ValueError):
            prepare.historical_products(self.source)

    def test_current_relation_mode_and_source_alias_are_refused(self):
        target = self.source / prepare.UNION_MAP
        target.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "complete frozen union input relation changed"):
            prepare._union_source_inputs(self.source)
        target.chmod(0o644)
        alias = self.base / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(ValueError):
            prepare._union_source_inputs(alias)

    def test_complete_inventory_and_terminal_map_relabel_are_refused(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertFalse(receipt["native_or_rust_executed"])
        addition = output / "native/unbound.hepta"
        addition.write_bytes(b"not present in the complete source")
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)
        addition.unlink()
        target = evidence / "source-map.json"
        mapping = json.loads(target.read_bytes())
        mapping["product_input_relation"]["current_product_qualified"] = True
        target.write_text(json.dumps(mapping))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)

    def test_terminal_current_source_byte_and_mode_drift_are_refused(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        prepare.normalize_source(self.source, output, evidence)
        target = self.source / "native/control.hepta"
        original = target.read_bytes()
        target.write_bytes(original + b"late change")
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)
        target.write_bytes(original)
        target.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)

    def test_leaf_replacement_during_complete_admission_is_refused(self):
        original_regular = prepare._union_regular
        touched = []
        def replace_after_read(root, name, opened):
            result = original_regular(root, name, opened)
            if name == "src/mcp/server.rs" and not touched:
                target = root / name
                new = target.with_name(target.name + ".replacement")
                shutil.copy2(target, new)
                new.replace(target)
                touched.append(name)
            return result
        with patch.object(prepare, "_union_regular", replace_after_read):
            with self.assertRaisesRegex(ValueError, "union input changed during complete admission"):
                prepare._union_source_inputs(self.source)
        self.assertEqual(touched, ["src/mcp/server.rs"])

    def test_parent_and_root_replacement_cannot_hide_behind_identical_leaf_identities(self):
        original_regular = prepare._union_regular
        for parent in (self.source / "src/mcp", self.source):
            touched = []
            def move_after_read(root, name, opened):
                result = original_regular(root, name, opened)
                if name == "src/mcp/server.rs" and not touched:
                    leaf = root / name
                    before = prepare._union_identity(leaf)
                    moved = parent.with_name(parent.name + ".moved")
                    parent.rename(moved)
                    moved.rename(parent)
                    self.assertEqual(prepare._union_identity(leaf), before)
                    touched.append(name)
                return result
            with self.subTest(parent=str(parent)), patch.object(prepare, "_union_regular", move_after_read):
                with self.assertRaisesRegex(ValueError, "union input parent changed during complete admission"):
                    prepare._union_source_inputs(self.source)
            self.assertEqual(touched, ["src/mcp/server.rs"])

    def test_first_map_root_swap_is_refused_even_when_original_leaf_returns(self):
        replacement = self.base / "replacement"
        shutil.copytree(self.source, replacement, copy_function=shutil.copy2)
        saved = self.base / "saved-root"
        target = self.source / prepare.UNION_MAP
        before = prepare._union_identity(target)
        real_open = prepare.os.open
        touched = []
        def swap_for_first_map(name, flags, *args, **kwargs):
            if name == Path(prepare.UNION_MAP).name and "dir_fd" in kwargs and not touched:
                self.source.rename(saved)
                replacement.rename(self.source)
                try:
                    fd = real_open(name, flags, *args, **kwargs)
                    touched.append({"fd_inode": os.fstat(fd).st_ino,
                                    "visible_inode": target.lstat().st_ino})
                    return fd
                finally:
                    self.source.rename(replacement)
                    saved.rename(self.source)
            return real_open(name, flags, *args, **kwargs)
        with patch.object(prepare.os, "open", swap_for_first_map):
            with self.assertRaisesRegex(ValueError, "union input parent changed during complete admission"):
                prepare._union_source_inputs(self.source)
        self.assertEqual(len(touched), 1)
        self.assertEqual(touched[0]["fd_inode"], before[1])
        self.assertNotEqual(touched[0]["visible_inode"], before[1])
        self.assertEqual(prepare._union_identity(target), before)

    def test_actual_map_file_descriptor_cannot_differ_from_unchanged_path(self):
        target = self.source / prepare.UNION_MAP
        before = prepare._union_identity(target)
        alternate = self.base / "same-byte-map"
        shutil.copy2(target, alternate)
        real_open = prepare.os.open
        touched = []
        def wrong_file_descriptor(name, flags, *args, **kwargs):
            if name == Path(prepare.UNION_MAP).name and "dir_fd" in kwargs and not touched:
                fd = real_open(alternate, flags)
                touched.append({"fd": fd, "inode": os.fstat(fd).st_ino})
                return fd
            return real_open(name, flags, *args, **kwargs)
        with patch.object(prepare.os, "open", wrong_file_descriptor):
            with self.assertRaisesRegex(ValueError, "union opened file identity differs"):
                prepare._union_source_inputs(self.source)
        self.assertEqual(len(touched), 1)
        self.assertNotEqual(touched[0]["inode"], before[1])
        self.assertEqual(prepare._union_identity(target), before)
        with self.assertRaises(OSError):
            os.fstat(touched[0]["fd"])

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
