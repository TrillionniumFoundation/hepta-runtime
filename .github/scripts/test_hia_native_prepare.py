"""Real current scheduling, process-ownership and historical-input controls."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import py_compile
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = ROOT / ".github/scripts/hia_native_prepare.py"
spec = importlib.util.spec_from_file_location("hia_current_prepare", LAUNCHER)
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)

FIXTURE = r'''
from pathlib import Path
import hashlib,json,os,signal,subprocess,sys,time
root=Path(sys.argv[1]); action=sys.argv[2]; mode=sys.argv[3]
def wait(name):
    limit=time.monotonic()+8
    while not (root/name).exists():
        if time.monotonic()>limit: raise RuntimeError('fixture event missing: '+name)
        time.sleep(.005)
def ready(complete):
    owner={'schema':'hepta.hia.selfhost-process-owner.v1','status':'OWNED_PROCESS_COMPLETED',
        'returncode':0,'qualification_seconds':180,'cleanup_seconds':3,
        'subreaper_enabled':True,'exit_observed_before_deadline':True,
        'timed_out':False,'event_overflow':False,'interrupted_signals':[],
        'cleanup':{'attempted':True,'complete':complete,'leader_reaped':complete,
                   'observed_echild':complete,'deadline_exceeded':False,
                   'remaining_direct_children':[] if complete else [999999], 'errors':[]}}
    owner_raw=json.dumps(owner,sort_keys=True).encode()
    folder=root/'native/compiler-cold.cold'; folder.mkdir(parents=True,exist_ok=True)
    (folder/'process-owner.json').write_bytes(owner_raw)
    report={'status':'COLD_SELFHOST_REPLAY_PASS','returncode':0,
        'qualification_wall_limit_seconds':180,'cleanup_wall_limit_seconds':3,
        'process_owner':dict(owner,receipt_sha256=hashlib.sha256(owner_raw).hexdigest(),supervisor_returncode=0)}
    (root/'native/compiler-cold.json').write_text(json.dumps(report))
if action=='producer':
    if mode=='prepare-failure': sys.exit(23)
    if mode in ('missing-cold','transport-missing-cold'): sys.exit(0)
    if mode=='observation-failure':
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        (root/'producer.pid').write_text(str(os.getpid()))
        while True: time.sleep(.02)
    if mode=='cancel':
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        child=subprocess.Popen([sys.executable,'-I','-B',__file__,str(root),'descendant',mode],start_new_session=True)
        (root/'producer.pid').write_text(str(os.getpid()))
        while True: time.sleep(.02)
    ready(False); (root/'cold-pending').touch(); wait('release-cold')
    ready(True); (root/'cold-reaped').touch()
    wait('guard-1'); (root/'native-done').touch()
elif action=='descendant':
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    (root/'descendant.pid').write_text(str(os.getpid()))
    while True: time.sleep(.02)
elif action=='transport':
    assert all((root/('guard-'+str(i))).exists() for i in range(1,7))
    (root/'transport-ran').touch()
    if mode=='transport-failure': sys.exit(17)
else:
    number=int(action)
    if number==1 and mode in ('success','guard-failure'):
        assert (root/'cold-reaped').exists(), 'guard ran before cold cleanup'
        assert not (root/'native-done').exists(), 'guard did not overlap native work'
    (root/('guard-'+str(number))).touch()
    if mode=='guard-failure' and number==3: sys.exit(9)
'''

HARNESS = '''
from pathlib import Path
import importlib.util,sys,time
spec=importlib.util.spec_from_file_location('current_prepare',sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
root=Path(sys.argv[2]); mode=sys.argv[3]
if mode=='observation-failure':
    def broken_observer():
        deadline=time.monotonic()+3
        while not (root/'producer.pid').exists():
            if time.monotonic()>deadline: raise RuntimeError('fixture child not ready')
            time.sleep(.005)
        raise PermissionError('controlled proc observation failure')
    module.proc_table=broken_observer
base=[sys.executable,'-I','-B',str(root/'fixture.py'),str(root)]
guards=[('control-'+str(i),base+[str(i),mode]) for i in range(1,7)]
raise SystemExit(module.supervise(base+['producer',mode],guards,
    lambda:module.cold_owner_ready(root/'native'),root/'evidence',{'fixture_only':True},
    source_transport=base+['transport',mode] if mode.startswith('transport-') else None))
'''


class HistoricalInputControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-current-prepare-source-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        mapping = json.loads((ROOT / prepare.MAP).read_bytes())
        product = json.loads((ROOT / prepare.PRODUCT_MAP).read_bytes())
        helper = json.loads((ROOT / prepare.HELPER_PRODUCT_MAP).read_bytes())
        cwd = json.loads((ROOT / prepare.OPERATOR_CWD_MAP).read_bytes())
        main = json.loads((ROOT / prepare.MAIN_PRODUCT_MAP).read_bytes())
        for name in [prepare.MAIN_PRODUCT_MAP, *main["files"], prepare.OPERATOR_CWD_MAP, *cwd["files"], *mapping["files"], prepare.MAP, prepare.SELF, prepare.PRODUCT_MAP,
                     prepare.HELPER_PRODUCT_MAP, *product["files"], *helper["files"],
                     prepare.CATALOG, prepare.CATALOG_REFERENCE,
                     prepare.CATALOG_TESTS, prepare.CATALOG_TESTS_REFERENCE]:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        environment_files, _ = prepare.historical_environment_inputs(ROOT)
        for name, previous in environment_files.items():
            if previous is not None and (self.source / name).is_file():
                (self.source / name).write_bytes(previous)
        # Keep the existing retained/legacy controls on their original preimages
        # even when this test is invoked from the separately frozen helper tree.
        restored, _ = prepare.historical_products(ROOT)
        for name, previous in restored.items():
            (self.source / name).write_bytes(previous)
        (self.source / "native").mkdir()
        (self.source / "native/fixture.hepta").write_text("fixture source; never executed\n")

    def test_complete_inverse_keeps_qualification_budgets_and_all_six_controls(self):
        original = prepare.historical_workflows(ROOT)
        native = original[".github/workflows/hia-runtime-native.yml"]
        self.assertEqual(prepare.pin(native), {
            "bytes": 33371, "git_blob": "8f3fe74f12b87effdbaab768166c46093adf5477",
            "sha256": "eb1e77d1512dbc119f093ca09d66d94f71f4aa20072eeee563c888fdac90beda"})
        block = native.decode().split("      - name: Verify source coverage and evidence snapshot controls\n", 1)[1]
        block = block.split("      - name:", 1)[0]
        self.assertEqual(tuple(re.findall(r"/tests/hia_native/(test_[a-z_]+\.py)", block)), prepare.CONTROL_NAMES)
        def budgets(workflow):
            jobs = workflow.split(b"\njobs:\n", 1)[1]
            result = {}
            for match in re.finditer(
                    rb"^  ([A-Za-z_][A-Za-z0-9_-]*):[^\n]*\n(.*?)(?=^  [A-Za-z_]|\Z)",
                    jobs, re.M | re.S):
                limits = re.findall(rb"^    timeout-minutes: ([^\n]+)$", match[2], re.M)
                self.assertLessEqual(len(limits), 1)
                result[match[1].decode()] = limits[0] if limits else None
            return result
        for name, old in original.items():
            current = (ROOT / name).read_bytes()
            expected = budgets(old)
            if name == ".github/workflows/hia-runtime-native.yml":
                self.assertEqual({key: expected[key] for key in ("prepare", "native", "native_collect")},
                                 {"prepare": b"15", "native": b"15", "native_collect": b"15"})
                # All three original job budgets remain enforced, including
                # setup and retention. Additional archive controls have 5.
                expected.update(archive_controls=b"5")
            self.assertEqual(budgets(current), expected, name)
        self.assertIn(b'path: ${{ runner.temp }}/hia-runtime-native/\n',
                      (ROOT / ".github/workflows/hia-runtime-native.yml").read_bytes())

    def test_mapping_retains_all_bytes_and_modes_without_execution_claim(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "historical-input", self.base / "mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertTrue(receipt["historical_admission_only"])
        self.assertFalse(receipt["current_workflow_qualified"])
        self.assertFalse(receipt["historical_pass_relabelled"])
        self.assertEqual((output / "native/fixture.hepta").read_bytes(),
                         (self.source / "native/fixture.hepta").read_bytes())
        self.assertNotEqual((output / ".github/workflows/hia-runtime-native.yml").read_bytes(),
                            (self.source / ".github/workflows/hia-runtime-native.yml").read_bytes())

    def test_unknown_workflow_edit_is_refused(self):
        path = self.source / ".github/workflows/hia-runtime-native.yml"
        original = path.read_bytes()
        native_limit = (b"    name: Complete native partition (${{ matrix.group }})\n"
                        b"    needs: prepare\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15\n")
        for before, after in (
                (b"timeout-minutes: 15", b"timeout-minutes: 16"),
                (native_limit, native_limit.replace(b"15\n", b"16\n")),
                (b"needs: [prepare, native]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 15",
                 b"needs: [prepare, native]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 16"),
                (native_limit, native_limit.replace(b"15\n", b"${{ matrix.group == 'system' && 20 || 15 }}\n")),
                (b"    timeout-minutes: 5\n", b"    timeout-minutes: 6\n")):
            with self.subTest(budget=before):
                self.assertIn(before, original)
                path.write_bytes(original.replace(before, after, 1))
                with self.assertRaisesRegex(ValueError, "workflow.*differs"):
                    prepare.historical_workflows(self.source)
                path.write_bytes(original)

    def test_complete_product_pair_unknown_and_mixed_inputs_are_refused(self):
        restored, relation = prepare.historical_products(self.source)
        self.assertEqual(relation["source_pair"], "retained-6a4b29a")
        self.assertEqual(relation["current_product_source_commit"], "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62")
        self.assertEqual(relation["relation_current_product_source_commit"], "544f9b8fbea31129151d8503cb3d91e8b0d7ee75")
        self.assertFalse(relation["current_product_qualified"])
        self.assertFalse(relation["production_activated"])
        self.assertEqual(set(restored), {"src/mcp/runtime/jobs.rs", "src/mcp/server.rs"})
        target = self.source / "src/mcp/runtime/jobs.rs"
        target.write_bytes(target.read_bytes() + b"\n// unreviewed current source\n")
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.historical_products(self.source)

    def test_frozen_product_pair_restores_the_complete_original_bytes(self):
        product = json.loads((self.source / prepare.PRODUCT_MAP).read_bytes())
        for name, row in product["files"].items():
            target = self.source / name
            raw = target.read_bytes()
            for edit in row["edits"]:
                raw = raw.replace(edit["historical"].encode(), edit["current"].encode())
            self.assertEqual({**prepare.pin(raw), "mode": target.stat().st_mode & 0o777}, row["current"])
            target.write_bytes(raw)
        restored, relation = prepare.historical_products(self.source)
        self.assertEqual(relation["source_pair"], "frozen-current-544f9b8")
        self.assertEqual(relation["current_product_source_commit"], "544f9b8fbea31129151d8503cb3d91e8b0d7ee75")
        self.assertEqual(relation["relation_current_product_source_commit"], relation["current_product_source_commit"])
        output, evidence = self.base / "historical-input", self.base / "mapping"
        prepare.normalize_source(self.source, output, evidence)
        prepare.verify_source_map(self.source, output, evidence)
        for name, previous in restored.items():
            self.assertEqual((output / name).read_bytes(), previous)
            self.assertNotEqual((self.source / name).read_bytes(), previous)
        (self.source / "src/mcp/runtime/jobs.rs").write_bytes(restored["src/mcp/runtime/jobs.rs"])
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.historical_products(self.source)

    def test_product_and_self_described_current_pin_cannot_change_together(self):
        map_path = self.source / prepare.PRODUCT_MAP
        product = json.loads(map_path.read_bytes())
        for name, row in product["files"].items():
            target = self.source / name
            raw = target.read_bytes()
            for edit in row["edits"]:
                raw = raw.replace(edit["historical"].encode(), edit["current"].encode())
            target.write_bytes(raw)
        target = self.source / "src/mcp/runtime/jobs.rs"
        original = target.read_bytes()
        changed = original + b"\n// unknown product code is not the frozen Git source\n"
        target.write_bytes(changed)
        row = product["files"]["src/mcp/runtime/jobs.rs"]
        row["current"] = {**prepare.pin(changed), "mode": target.stat().st_mode & 0o777}
        row["edits"].append({"historical": original.decode(), "current": changed.decode(), "count": 1})
        map_path.write_text(json.dumps(product))
        self.assertEqual(product["current_product_source_commit"], "544f9b8fbea31129151d8503cb3d91e8b0d7ee75")
        with self.assertRaisesRegex(ValueError, "complete frozen production input relation changed"):
            prepare.historical_products(self.source)

    def test_current_source_mode_and_historical_extra_file_are_refused(self):
        output, evidence = self.base / "historical-input", self.base / "mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = self.source / "native/fixture.hepta"
        mode = path.stat().st_mode & 0o777
        path.chmod(0o600 if mode != 0o600 else 0o644)
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)
        path.chmod(mode)
        (output / "native/unbound.hepta").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)

    def test_source_alias_and_relabelled_mapping_are_refused(self):
        alias = self.base / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "ordinary current source"):
            prepare.normalize_source(alias, self.base / "out", self.base / "evidence")
        output, evidence = self.base / "historical-input", self.base / "mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        receipt = json.loads(path.read_bytes())
        receipt["current_workflow_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "scope or identity"):
            prepare.verify_source_map(self.source, output, evidence)


class CatalogInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)

    def test_current_catalog_changes_only_inside_the_historical_source_copy(self):
        current = (self.source / prepare.CATALOG).read_bytes()
        previous = (self.source / prepare.CATALOG_REFERENCE).read_bytes()
        self.assertNotEqual(current, previous)
        output, evidence = self.base / "catalog-input", self.base / "catalog-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual((self.source / prepare.CATALOG).read_bytes(), current)
        self.assertEqual((output / prepare.CATALOG).read_bytes(), previous)
        self.assertEqual((output / prepare.CATALOG_TESTS).read_bytes(),
                         (self.source / prepare.CATALOG_TESTS_REFERENCE).read_bytes())
        relation = receipt["catalog_input_relation"]
        self.assertEqual(relation["source_profile"], "current-native")
        self.assertEqual(relation["only_catalog_difference"], "/transport/protocol")
        self.assertEqual(relation["current_catalog"], prepare.CATALOG_CURRENT_PIN)
        self.assertEqual(relation["historical_input_catalog"], prepare.CATALOG_REFERENCE_PIN)
        self.assertTrue(relation["historical_admission_only"])
        for name in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[name])

    def test_original_reference_catalog_is_a_distinct_exact_profile(self):
        previous = (self.source / prepare.CATALOG_REFERENCE).read_bytes()
        (self.source / prepare.CATALOG).write_bytes(previous)
        previous_tests = (self.source / prepare.CATALOG_TESTS_REFERENCE).read_bytes()
        (self.source / prepare.CATALOG_TESTS).write_bytes(previous_tests)
        restored, relation = prepare.historical_catalog(self.source)
        self.assertEqual(restored, {prepare.CATALOG: previous, prepare.CATALOG_TESTS: previous_tests})
        self.assertEqual(relation["source_profile"], "historical-reference-d022649")
        self.assertIsNone(relation["only_catalog_difference"])
        self.assertEqual(relation["current_catalog"], prepare.CATALOG_REFERENCE_PIN)

    def test_schema_transport_and_unknown_catalog_bytes_are_refused_before_copy(self):
        path = self.source / prepare.CATALOG
        original = path.read_bytes()
        for mutation in ("schema", "transport", "unknown"):
            with self.subTest(mutation=mutation):
                value = json.loads(original)
                if mutation == "schema":
                    value["tools"][0]["name"] = "unreviewed_tool"
                elif mutation == "transport":
                    value["transport"]["protocol"] = "unreviewed transport"
                changed = json.dumps(value).encode() if mutation != "unknown" else original + b"\n"
                path.write_bytes(changed)
                output, evidence = self.base / "refused-input", self.base / "refused-mapping"
                with self.assertRaisesRegex(ValueError, "two exact frozen profiles"):
                    prepare.normalize_source(self.source, output, evidence)
                self.assertFalse(output.exists())
                self.assertFalse(evidence.exists())
                path.write_bytes(original)

    def test_current_and_reference_catalog_cannot_drift_together(self):
        for name in (prepare.CATALOG, prepare.CATALOG_REFERENCE):
            path = self.source / name
            path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "historical catalog fixture changed"):
            prepare.historical_catalog(self.source)

    def test_catalog_modes_and_redirected_files_are_refused(self):
        for name in (prepare.CATALOG, prepare.CATALOG_REFERENCE,
                     prepare.CATALOG_TESTS, prepare.CATALOG_TESTS_REFERENCE):
            path = self.source / name
            original = path.read_bytes()
            with self.subTest(name=name, kind="mode"):
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    prepare.historical_catalog(self.source)
                path.chmod(0o644)
            with self.subTest(name=name, kind="symlink"):
                target = self.base / "redirected-catalog"
                target.write_bytes(original)
                path.unlink()
                path.symlink_to(target)
                with self.assertRaises(ValueError):
                    prepare.historical_catalog(self.source)
                path.unlink()
                path.write_bytes(original)

    def test_partial_catalog_control_pairs_and_changed_control_fixture_are_refused(self):
        for name, fixture in ((prepare.CATALOG, prepare.CATALOG_REFERENCE),
                              (prepare.CATALOG_TESTS, prepare.CATALOG_TESTS_REFERENCE)):
            path = self.source / name
            original = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes((self.source / fixture).read_bytes())
                with self.assertRaisesRegex(ValueError, "catalog and control source tuple differs"):
                    prepare.historical_catalog(self.source)
                path.write_bytes(original)
        path = self.source / prepare.CATALOG_TESTS_REFERENCE
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "historical catalog controls fixture changed"):
            prepare.historical_catalog(self.source)

    def test_catalog_receipt_relabelling_and_terminal_source_drift_are_refused(self):
        output, evidence = self.base / "catalog-input", self.base / "catalog-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        receipt = json.loads(original)
        receipt["catalog_input_relation"]["source_profile"] = "historical-reference-d022649"
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)
        catalog = self.source / prepare.CATALOG
        catalog.write_bytes(catalog.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)


class HelperProductInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.helper = json.loads((self.source / prepare.HELPER_PRODUCT_MAP).read_bytes())
        self.original = {}
        for name, row in self.helper["files"].items():
            target = self.source / name
            raw = self.original[name] = target.read_bytes()
            self.assertEqual({**prepare.pin(raw), "mode": target.stat().st_mode & 0o777},
                             row["historical_input"])
            for edit in row["edits"]:
                before, after = edit["historical"].encode(), edit["current"].encode()
                self.assertEqual(raw.count(before), edit["count"])
                raw = raw.replace(before, after)
            self.assertEqual({**prepare.pin(raw), "mode": target.stat().st_mode & 0o777}, row["current"])
            target.write_bytes(raw)

    def test_complete_helper_tuple_restores_original_bytes_and_modes(self):
        before = prepare.snapshot(self.source)
        restored, relation = prepare.historical_products(self.source)
        self.assertEqual(restored, self.original)
        self.assertEqual(relation["source_pair"], "frozen-current-9d6f0f2")
        self.assertEqual(relation["current_product_source_commit"],
                         "9d6f0f2ffbe70753aa35a5961c0c0b37350f105c")
        self.assertEqual(relation["historical_input_commit"],
                         "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62")
        self.assertEqual(set(relation["complete_source_tuple"]), set(self.original))
        self.assertTrue(relation["historical_admission_only"])
        for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[claim])
        output, evidence = self.base / "helper-historical-input", self.base / "helper-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        for name, previous in self.original.items():
            self.assertEqual((output / name).read_bytes(), previous)
            self.assertEqual((output / name).stat().st_mode & 0o777,
                             self.helper["files"][name]["historical_input"]["mode"])

    def test_each_partial_helper_tuple_is_refused(self):
        for name, original in self.original.items():
            with self.subTest(name=name):
                target = self.source / name
                current = target.read_bytes()
                target.write_bytes(original)
                try:
                    with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                        prepare.historical_products(self.source)
                finally:
                    target.write_bytes(current)

    def test_helper_registration_cannot_use_legacy_pair_as_fallback(self):
        legacy = json.loads((self.source / prepare.PRODUCT_MAP).read_bytes())
        for name, row in legacy["files"].items():
            raw = self.original[name]
            for edit in row["edits"]:
                raw = raw.replace(edit["historical"].encode(), edit["current"].encode())
            (self.source / name).write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.historical_products(self.source)

    def test_each_unknown_helper_source_and_mode_is_refused(self):
        for name in self.original:
            target = self.source / name
            current, mode = target.read_bytes(), target.stat().st_mode & 0o777
            with self.subTest(name=name, change="bytes"):
                target.write_bytes(current + b"\n// not the frozen helper source\n")
                with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                    prepare.historical_products(self.source)
                target.write_bytes(current)
            with self.subTest(name=name, change="mode"):
                target.chmod(0o600 if mode != 0o600 else 0o644)
                try:
                    with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                        prepare.historical_products(self.source)
                finally:
                    target.chmod(mode)

    def test_helper_source_and_self_described_map_cannot_change_together(self):
        name = "src/mcp/mod.rs"
        target = self.source / name
        changed = target.read_bytes() + b"\n// unknown registration\n"
        target.write_bytes(changed)
        row = self.helper["files"][name]
        row["current"] = {**prepare.pin(changed), "mode": target.stat().st_mode & 0o777}
        row["edits"] = [{"historical": self.original[name].decode(),
                         "current": changed.decode(), "count": 1}]
        (self.source / prepare.HELPER_PRODUCT_MAP).write_text(json.dumps(self.helper))
        with self.assertRaisesRegex(ValueError, "complete frozen helper input relation changed"):
            prepare.historical_products(self.source)

    def test_helper_selection_still_authenticates_the_legacy_relation(self):
        target = self.source / prepare.PRODUCT_MAP
        target.write_bytes(target.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "complete frozen production input relation changed"):
            prepare.historical_products(self.source)

    def test_helper_terminal_readback_refuses_drift_and_receipt_relabelling(self):
        output, evidence = self.base / "helper-historical-input", self.base / "helper-mapping"
        prepare.normalize_source(self.source, output, evidence)
        target = self.source / "src/mcp/mod.rs"
        current = target.read_bytes()
        target.write_bytes(current + b"\n// changed after source mapping\n")
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.verify_source_map(self.source, output, evidence)
        target.write_bytes(current)
        path = evidence / "source-map.json"
        receipt = json.loads(path.read_bytes())
        receipt["product_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)


    def test_operator_cwd_pair_restores_exact_previous_source_without_requalifying_it(self):
        before = prepare.snapshot(self.source)
        restored, relation = prepare.historical_operator_cwd(self.source)
        self.assertEqual(relation["source_pair"], "current-21f9ebb")
        self.assertEqual(set(restored),
                         {"src/mcp/runtime/config.rs", "src/mcp/runtime/config_tests.rs"})
        output, evidence = self.base / "cwd-input", self.base / "cwd-evidence"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(receipt["operator_cwd_input_relation"], relation)
        self.assertTrue(relation["historical_admission_only"])
        for key in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[key])
        for name, old in restored.items():
            self.assertEqual((output / name).read_bytes(), old)
            self.assertNotEqual((self.source / name).read_bytes(), old)
        self.assertIn(b"operator_initial_cwd_allowlist_is_admitted_and_execution_enforced",
                      (self.source / "src/mcp/runtime/config_tests.rs").read_bytes())

    def test_operator_cwd_retained_pair_remains_an_exact_separate_profile(self):
        restored, _ = prepare.historical_operator_cwd(self.source)
        for name, old in restored.items():
            (self.source / name).write_bytes(old)
        again, relation = prepare.historical_operator_cwd(self.source)
        self.assertEqual(again, restored)
        self.assertEqual(relation["source_pair"], "retained-79cd6ac")
        self.assertEqual(relation["current_product_source_commit"],
                         "79cd6acdc6a412152a8fc80cc12097d1122a57f0")
        self.assertEqual(relation["relation_current_product_source_commit"],
                         "21f9ebb2758e807a925170317cea5ad3c9c6bf25")

    def test_operator_cwd_partial_source_test_pairs_are_refused(self):
        restored, _ = prepare.historical_operator_cwd(self.source)
        for name, old in restored.items():
            with self.subTest(name=name):
                target = self.source / name
                current = target.read_bytes()
                target.write_bytes(old)
                with self.assertRaisesRegex(ValueError, "operator cwd source tuple"):
                    prepare.historical_operator_cwd(self.source)
                target.write_bytes(current)

    def test_operator_cwd_each_unknown_source_mode_and_alias_is_refused(self):
        restored, _ = prepare.historical_operator_cwd(self.source)
        for name in restored:
            target = self.source / name
            current = target.read_bytes()
            mode = target.stat().st_mode & 0o777
            with self.subTest(name=name, kind="bytes"):
                target.write_bytes(current + b"\n// unknown policy\n")
                with self.assertRaisesRegex(ValueError, "operator cwd source tuple"):
                    prepare.historical_operator_cwd(self.source)
                target.write_bytes(current)
            with self.subTest(name=name, kind="mode"):
                target.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "operator cwd source tuple"):
                    prepare.historical_operator_cwd(self.source)
                target.chmod(mode)
            with self.subTest(name=name, kind="alias"):
                alternate = self.base / "redirected-config"
                alternate.write_bytes(current)
                target.unlink()
                target.symlink_to(alternate)
                with self.assertRaisesRegex(ValueError, "ordinary source file"):
                    prepare.historical_operator_cwd(self.source)
                target.unlink()
                target.write_bytes(current)
                target.chmod(mode)
                alternate.unlink()

    def test_operator_cwd_unknown_source_and_self_described_map_cannot_change_together(self):
        relation_path = self.source / prepare.OPERATOR_CWD_MAP
        original = relation_path.read_bytes()
        relation = json.loads(original)
        name = "src/mcp/runtime/config.rs"
        target = self.source / name
        current = target.read_bytes()
        changed = current + b"\n// unreviewed admission widening\n"
        target.write_bytes(changed)
        relation["files"][name]["current"] = {
            **prepare.pin(changed), "mode": target.stat().st_mode & 0o777}
        relation["files"][name]["edits"][0]["current"] += "\n// forged inverse\n"
        relation_path.write_text(json.dumps(relation))
        with self.assertRaisesRegex(ValueError, "complete frozen operator cwd input relation changed"):
            prepare.historical_operator_cwd(self.source)
        target.write_bytes(current)
        relation_path.write_bytes(original)

    def test_operator_cwd_terminal_readback_refuses_changes_after_capture(self):
        from unittest import mock
        original = prepare.regular
        target = self.source / "src/mcp/runtime/config.rs"
        current = target.read_bytes()
        count = 0
        def raced(root, name):
            nonlocal count
            result = original(root, name)
            if str(name) == "src/mcp/runtime/config.rs":
                count += 1
                if count == 1:
                    target.write_bytes(current + b"\n// terminal drift\n")
            return result
        try:
            with mock.patch.object(prepare, "regular", side_effect=raced):
                with self.assertRaisesRegex(ValueError, "operator cwd source changed at terminal readback"):
                    prepare.historical_operator_cwd(self.source)
        finally:
            target.write_bytes(current)

    def test_operator_cwd_receipt_relabelling_and_postcopy_drift_are_refused(self):
        output, evidence = self.base / "cwd-input", self.base / "cwd-evidence"
        prepare.normalize_source(self.source, output, evidence)
        target = self.source / "src/mcp/runtime/config_tests.rs"
        current = target.read_bytes()
        target.write_bytes(current + b"\n// changed controls after capture\n")
        with self.assertRaisesRegex(ValueError, "operator cwd source tuple"):
            prepare.verify_source_map(self.source, output, evidence)
        target.write_bytes(current)
        path = evidence / "source-map.json"
        receipt = json.loads(path.read_bytes())
        receipt["operator_cwd_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)


class CurrentProcessControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-current-prepare-process-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "fixture.py").write_text(FIXTURE)
        (self.root / "harness.py").write_text(HARNESS)
        self.child = None
        self.pidfds = []
        self.addCleanup(self.cleanup)

    def cleanup(self):
        if self.child is not None and self.child.poll() is None:
            self.child.send_signal(signal.SIGTERM)
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=3)
        for descriptor in self.pidfds:
            try:
                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.close(descriptor)

    def start(self, mode):
        self.child = subprocess.Popen([sys.executable, "-I", "-B", str(self.root / "harness.py"),
                                       str(LAUNCHER), str(self.root), mode], stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, start_new_session=True)

    def wait_file(self, name):
        deadline = time.monotonic() + 8
        while not (self.root / name).exists():
            if self.child.poll() is not None or time.monotonic() >= deadline:
                stdout, stderr = self.child.communicate(timeout=3)
                self.fail("missing fixture " + name + ": " + repr((stdout, stderr)))
            time.sleep(0.01)

    def finish(self, expected):
        stdout, stderr = self.child.communicate(timeout=10)
        self.assertEqual(self.child.returncode, expected, repr((stdout, stderr)))
        result = json.loads((self.root / "evidence/preparation-result.json").read_bytes())
        self.assertTrue(result["cleanup"]["complete"], result)
        self.assertTrue(result["cleanup"]["observed_echild"])
        self.assertEqual(result["cleanup"]["remaining_children"], [])
        self.assertLess(result["cleanup"]["elapsed_seconds"], 3)
        return result

    def release_cold(self):
        self.wait_file("cold-pending")
        self.assertIsNone(prepare.cold_owner_ready(self.root / "native"))
        time.sleep(0.08)
        self.assertFalse((self.root / "guard-1").exists(), "source controls overlapped unreaped cold owner")
        (self.root / "release-cold").touch()

    def test_unreaped_cold_is_exclusive_then_all_six_controls_overlap_images(self):
        self.start("success")
        self.release_cold()
        result = self.finish(0)
        self.assertEqual(result["status"], "CURRENT_PREPARATION_PASS")
        self.assertEqual(len(result["guards"]), 6)
        self.assertEqual([row["returncode"] for row in result["guards"]], [0] * 6)
        self.assertTrue((self.root / "native-done").exists())
        self.assertGreaterEqual(result["guards"][0]["started_at_ns"], result["cold_barrier"]["observed_at_ns"])

    def test_prepare_failure_retains_every_control_and_never_passes(self):
        self.start("prepare-failure")
        result = self.finish(1)
        self.assertEqual(result["prepare_returncode"], 23)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(len(result["guards"]), 6)
        self.assertTrue(result["failed_producer_cleanup"]["complete"])

    def test_successful_process_without_original_cold_receipt_is_refused(self):
        self.start("missing-cold")
        result = self.finish(1)
        self.assertEqual(result["prepare_returncode"], 0)
        self.assertIsNone(result["cold_barrier"])
        self.assertEqual(len(result["guards"]), 6)

    def test_failed_control_preserves_other_controls_and_rejects_success(self):
        self.start("guard-failure")
        self.release_cold()
        result = self.finish(1)
        self.assertEqual(result["prepare_returncode"], 0)
        self.assertEqual([row["returncode"] for row in result["guards"]], [0, 0, 9, 0, 0, 0])
        self.assertEqual(result["status"], "FAIL")

    def test_source_transport_runs_after_all_original_controls(self):
        self.start("transport-success")
        self.release_cold()
        result = self.finish(0)
        self.assertEqual(len(result["guards"]), 6)
        self.assertEqual(result["source_transport"]["returncode"], 0)
        self.assertGreaterEqual(result["source_transport"]["started_at_ns"], result["guards"][-1]["finished_at_ns"])
        self.assertTrue((self.root / "transport-ran").exists())

    def test_source_transport_failure_cannot_publish_a_success(self):
        self.start("transport-failure")
        self.release_cold()
        result = self.finish(1)
        self.assertEqual(result["source_transport"]["returncode"], 17)
        self.assertEqual(result["status"], "FAIL")

    def test_missing_cold_never_launches_transport_or_waits_for_it(self):
        self.start("transport-missing-cold")
        result = self.finish(1)
        self.assertIsNone(result["cold_barrier"])
        self.assertIsNone(result["source_transport"])
        self.assertEqual(len(result["guards"]), 6)
        self.assertFalse((self.root / "transport-ran").exists())

    def test_cancellation_reaps_term_ignoring_descendant_in_another_session(self):
        self.start("cancel")
        for name in ("producer.pid", "descendant.pid"):
            self.wait_file(name)
            self.pidfds.append(os.pidfd_open(int((self.root / name).read_text())))
        self.child.send_signal(signal.SIGTERM)
        result = self.finish(128 + signal.SIGTERM)
        self.assertEqual(result["interrupted_signal"], signal.SIGTERM)
        self.assertEqual(result["guards"], [])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any(row.get("signal") == signal.SIGKILL for row in result["events"]))
        for descriptor in self.pidfds:
            with self.assertRaises(ProcessLookupError):
                signal.pidfd_send_signal(descriptor, 0)

    def test_observation_failure_still_reaps_direct_child_and_retains_failed_receipt(self):
        self.start("observation-failure")
        self.wait_file("producer.pid")
        descriptor = os.pidfd_open(int((self.root / "producer.pid").read_text()))
        self.pidfds.append(descriptor)
        stdout, stderr = self.child.communicate(timeout=10)
        self.assertEqual(self.child.returncode, 1, repr((stdout, stderr)))
        result = json.loads((self.root / "evidence/preparation-result.json").read_bytes())
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["error"]["type"], "PermissionError")
        self.assertFalse(result["cleanup"]["complete"])
        self.assertTrue(result["cleanup"]["observed_echild"])
        self.assertTrue(any("controlled proc observation failure" in error for error in result["cleanup"]["errors"]))
        self.assertTrue(any(row.get("signal") == signal.SIGKILL for row in result["events"]))
        with self.assertRaises(ProcessLookupError):
            signal.pidfd_send_signal(descriptor, 0)


class CompleteSnapshotControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-complete-snapshot-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "native/deep/further").mkdir(parents=True)
        (self.root / "native/deep/further/main.hepta").write_bytes(b"whole source\0\xff" * 100001)
        (self.root / "native/deep/further/main.hepta").chmod(0o751)
        (self.root / "native/empty").touch()
        (self.root / "Cargo.toml").write_bytes(b"root source\n")
        (self.root / "native/__pycache__").mkdir()
        (self.root / "native/__pycache__/ignored").write_bytes(b"original excluded cache")
        (self.root / "native/ignored.pyc").write_bytes(b"original excluded bytecode")
        (self.root / "native/ordinary.pyc").mkdir()
        (self.root / "native/ordinary.pyc/included.hepta").write_bytes(b"original included descendant")

    def legacy(self):
        return {name: {**prepare.pin(raw), "mode": mode}
                for name in prepare.file_names(self.root)
                for raw, mode in [prepare.regular(self.root, name)]}

    def test_exact_original_domain_bytes_modes_and_large_streams(self):
        os.link(self.root / "native/empty", self.root / "native/retained-hardlink")
        expected = self.legacy()
        self.assertEqual(prepare.snapshot(self.root), expected)
        self.assertIn("native/ordinary.pyc/included.hepta", expected)
        self.assertNotIn("native/ignored.pyc", expected)
        self.assertNotIn("native/__pycache__/ignored", expected)

    def test_each_scan_reads_changed_bytes_instead_of_reusing_metadata(self):
        before = prepare.snapshot(self.root)
        path = self.root / "native/deep/further/main.hepta"
        metadata = path.stat()
        raw = path.read_bytes()
        path.write_bytes(b"X" + raw[1:])
        os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
        after = prepare.snapshot(self.root)
        self.assertEqual(after, self.legacy())
        self.assertNotEqual(before, after)

    def test_symlinked_file_directory_or_selected_root_cannot_redirect_bytes(self):
        for relative, target in (("native/alias", "empty"), ("native/dir-alias", "deep"),
                                 ("scripts", "native")):
            link = self.root / relative
            link.symlink_to(target)
            with self.subTest(relative=relative), self.assertRaises((ValueError, OSError)):
                prepare.snapshot(self.root)
            link.unlink()

    def test_fifo_is_refused_without_waiting_for_a_writer(self):
        path = self.root / "native/fifo"
        os.mkfifo(path)
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "ordinary source file"):
            prepare.snapshot(self.root)
        self.assertLess(time.monotonic() - started, 1)


class MainCompositionInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.names = prepare.MAIN_PRODUCT_FILES
        self.current = {name: (self.source / name).read_bytes() for name in self.names}
        self.previous, self.relation = prepare.historical_main_composition(self.source)

    def restore_current(self):
        for name, raw in self.current.items():
            (self.source / name).write_bytes(raw)
            (self.source / name).chmod(0o644)

    def test_current_tuple_preserves_actual_main_and_only_maps_historical_input(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "main-input", self.base / "main-evidence"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(receipt["schema"], "hepta.runtime.native-preparation-source-map.v6")
        self.assertEqual(receipt["main_composition_input_relation"], self.relation)
        self.assertEqual(self.relation["source_pair"], "current-b304384")
        for name in self.names:
            self.assertEqual((self.source / name).read_bytes(), self.current[name])
            self.assertEqual((output / name).read_bytes(), self.previous[name])
            self.assertNotEqual(self.current[name], self.previous[name])
        self.assertTrue(self.relation["historical_admission_only"])
        for key in ("current_product_qualified", "current_workflow_qualified",
                    "historical_pass_relabelled", "production_activated"):
            self.assertFalse(self.relation[key])

    def test_whole_retained_tuple_is_an_explicit_separate_profile(self):
        for name, raw in self.previous.items():
            (self.source / name).write_bytes(raw)
        previous, relation = prepare.historical_main_composition(self.source)
        self.assertEqual(previous, self.previous)
        self.assertEqual(relation["source_pair"], "retained-bb07377")
        self.assertEqual(relation["current_product_source_commit"],
                         "bb0737776df39df6348e33ae2ed18a8bd6f16c16")
        self.assertEqual(relation["relation_current_product_source_commit"],
                         "b304384adc70cfd61b542732d1d5f886f573deef")
        self.assertFalse(relation["current_product_qualified"])

    def test_all_thirty_partial_current_retained_tuples_are_refused(self):
        for selected in range(1, (1 << len(self.names)) - 1):
            self.restore_current()
            for index, name in enumerate(self.names):
                if selected & (1 << index):
                    (self.source / name).write_bytes(self.previous[name])
            with self.subTest(selected=selected):
                with self.assertRaisesRegex(ValueError, "complete frozen relation"):
                    prepare.historical_main_composition(self.source)

    def test_each_unknown_source_byte_mode_and_alias_is_refused(self):
        for name in self.names:
            path = self.source / name
            with self.subTest(name=name, kind="bytes"):
                path.write_bytes(self.current[name] + b"\n")
                with self.assertRaisesRegex(ValueError, "complete frozen relation"):
                    prepare.historical_main_composition(self.source)
                path.write_bytes(self.current[name])
            with self.subTest(name=name, kind="mode"):
                path.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "complete frozen relation"):
                    prepare.historical_main_composition(self.source)
                path.chmod(0o644)
            with self.subTest(name=name, kind="symlink"):
                target = self.base / "aliased-main-source"
                target.write_bytes(self.current[name])
                path.unlink()
                path.symlink_to(target)
                with self.assertRaises(ValueError):
                    prepare.historical_main_composition(self.source)
                path.unlink()
                path.write_bytes(self.current[name])

    def test_unknown_source_and_self_described_relation_cannot_change_together(self):
        name = self.names[0]
        target = self.source / name
        target.write_bytes(self.current[name] + b"\n// unreviewed source\n")
        path = self.source / prepare.MAIN_PRODUCT_MAP
        value = json.loads(path.read_bytes())
        value["files"][name]["current"] = {**prepare.pin(target.read_bytes()), "mode": 0o644}
        value["files"][name]["edits"].append({"historical": self.current[name].decode(),
            "current": target.read_text(), "count": 1})
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "complete frozen main-composition input relation changed"):
            prepare.historical_main_composition(self.source)

    def test_relation_mode_and_parent_alias_are_refused(self):
        path = self.source / prepare.MAIN_PRODUCT_MAP
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "complete frozen main-composition input relation changed"):
            prepare.historical_main_composition(self.source)
        path.chmod(0o644)
        parent = self.source / "src/mcp"
        held = self.base / "mcp-held"
        parent.rename(held)
        parent.symlink_to(held, target_is_directory=True)
        with self.assertRaises(ValueError):
            prepare.historical_main_composition(self.source)

    def test_every_source_and_relation_byte_or_mode_drift_after_capture_is_refused(self):
        reader = prepare._main_source_content
        for target_name in (prepare.MAIN_PRODUCT_MAP, *self.names):
            target = self.source / target_name
            original, original_mode = target.read_bytes(), target.stat().st_mode & 0o777
            for kind in ("bytes", "mode"):
                changed = False
                def capture(root, name):
                    nonlocal changed
                    value = reader(root, name)
                    if not changed and name == self.names[-1]:
                        changed = True
                        if kind == "bytes":
                            target.write_bytes(original + b"\n")
                        else:
                            target.chmod(0o600)
                    return value
                with self.subTest(name=target_name, kind=kind):
                    with mock.patch.object(prepare, "_main_source_content", capture):
                        with self.assertRaisesRegex(ValueError, "terminal readback"):
                            prepare.historical_main_composition(self.source)
                    self.assertTrue(changed)
                    target.write_bytes(original)
                    target.chmod(original_mode)

    def test_ancestor_rename_and_return_cannot_hide_behind_original_file_bytes(self):
        reader = prepare._main_source_content
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if not changed and name == self.names[-1]:
                changed = True
                parent = self.source / "src/mcp"
                held = self.source / "src/mcp-held"
                parent.rename(held)
                held.rename(parent)
            return value
        with mock.patch.object(prepare, "_main_source_content", capture):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                prepare.historical_main_composition(self.source)
        self.assertTrue(changed)
        self.assertEqual({name: (self.source / name).read_bytes() for name in self.names}, self.current)

    def test_added_directory_member_after_capture_is_refused(self):
        reader = prepare._main_source_content
        changed = False
        def capture(root, name):
            nonlocal changed
            value = reader(root, name)
            if not changed and name == self.names[-1]:
                changed = True
                (self.source / "src/mcp/unbound-new-source").write_bytes(b"unbound")
            return value
        with mock.patch.object(prepare, "_main_source_content", capture):
            with self.assertRaisesRegex(ValueError, "terminal readback"):
                prepare.historical_main_composition(self.source)
        self.assertTrue(changed)

    def test_invalid_tuple_is_refused_before_any_historical_copy_is_created(self):
        (self.source / self.names[0]).write_bytes(self.previous[self.names[0]])
        output, evidence = self.base / "refused-input", self.base / "refused-evidence"
        with self.assertRaisesRegex(ValueError, "complete frozen relation"):
            prepare.normalize_source(self.source, output, evidence)
        self.assertFalse(output.exists())
        self.assertFalse(evidence.exists())

    def test_relation_receipt_relabelling_and_historical_output_drift_are_refused(self):
        output, evidence = self.base / "main-input", self.base / "main-evidence"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        value = json.loads(original)
        value["main_composition_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)
        target = output / self.names[0]
        target.write_bytes(target.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "complete inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)


class SourceModuleCacheControls(unittest.TestCase):
    """Real valid caches execute under the old loader but not these two imports."""

    def cached_module(self, selected):
        temporary = tempfile.TemporaryDirectory(prefix="hia-source-module-cache-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        source = base / "source"
        names = (prepare.SELF, ".github/scripts/hia_native_prepare_transport.py")
        for name in names:
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        target = source / selected
        original = target.read_bytes()
        original_stat = target.stat()
        marker = base / "cache-executed"
        poison = ("from pathlib import Path\nPath(" + repr(str(marker))
                  + ").write_text('cached code executed')\nCACHE_EXECUTED = True\n").encode()
        self.assertLess(len(poison) + 2, len(original))
        poison += b"#" + b"x" * (len(original) - len(poison) - 2) + b"\n"
        target.write_bytes(poison)
        os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        cache = Path(py_compile.compile(str(target), doraise=True,
                     invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP))
        target.write_bytes(original)
        os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        cache_raw = cache.read_bytes()
        magic, flags, timestamp, size = struct.unpack("<4sIII", cache_raw[:16])
        self.assertEqual(magic, importlib.util.MAGIC_NUMBER)
        self.assertEqual((flags, timestamp, size),
                         (0, int(target.stat().st_mtime) & 0xffffffff, len(original)))
        old = subprocess.run([sys.executable, "-I", "-B", "-c", """
import importlib.util, sys
spec = importlib.util.spec_from_file_location('old_cached_transport_boundary', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
assert module.CACHE_EXECUTED is True
""", str(target)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(old.returncode, 0, old.stderr.decode())
        self.assertTrue(marker.is_file(), "the old loader must actually execute the poisoned cache")
        marker.unlink()
        return base, source, target, original, cache, cache_raw, marker

    def run_captured_source(self, selected, bootstrap, operation):
        base, source, target, original, cache, cache_raw, marker = self.cached_module(selected)
        evidence = base / "source-evidence"
        evidence.mkdir()
        inventory = json.dumps({"current_files": prepare.snapshot(source)}, sort_keys=True).encode()
        (evidence / "source-files.json").write_bytes(inventory)
        command = """
from pathlib import Path
import hashlib, json, sys, types
path, source, evidence, marker = map(Path, sys.argv[1:5])
module = types.ModuleType('actual_captured_source_bootstrap')
module.__file__ = str(path)
exec(compile(path.read_bytes(), str(path), 'exec'), module.__dict__)
""" + operation + """
assert not marker.exists(), 'captured source import executed cached code'
print('ACTUAL_CAPTURED_SOURCE_EXECUTED_WITHOUT_TIMESTAMP_CACHE')
"""
        result = subprocess.run([sys.executable, "-I", "-B", "-c", command,
                                 str(ROOT / bootstrap), str(source), str(evidence), str(marker)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"ACTUAL_CAPTURED_SOURCE_EXECUTED_WITHOUT_TIMESTAMP_CACHE", result.stdout)
        self.assertFalse(marker.exists())
        self.assertEqual(target.read_bytes(), original)
        self.assertEqual(cache.read_bytes(), cache_raw, "the control must not remove or invalidate the cache")

    def test_preparation_seal_import_executes_inventory_bound_bytes_not_valid_transport_cache(self):
        self.run_captured_source(".github/scripts/hia_native_prepare_transport.py", prepare.SELF, """
raw = (evidence / 'source-files.json').read_bytes()
loaded, terminal = module._load_source_transport(source, {'source_inventory': module.pin(raw)}, evidence)
assert loaded.SELF == '.github/scripts/hia_native_prepare_transport.py'
assert callable(loaded.seal) and not hasattr(loaded, 'CACHE_EXECUTED')
terminal()
try:
    module._load_source_transport(source, {'source_inventory': module.pin(raw + b'changed')}, evidence)
except ValueError as error:
    assert 'verified source map' in str(error)
else:
    raise AssertionError('unbound source inventory was admitted')
""")

    def test_transport_bootstrap_executes_complete_bytes_not_valid_preparation_cache(self):
        self.run_captured_source(prepare.SELF, ".github/scripts/hia_native_prepare_transport.py", """
loaded = module.load_prepare(source)
assert loaded.SELF == '.github/scripts/hia_native_prepare.py'
assert callable(loaded.verify_source_map) and not hasattr(loaded, 'CACHE_EXECUTED')
""")


class EnvironmentSourceControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.names = prepare.ENVIRONMENT_PRODUCT_FILES
        self.relation = json.loads((ROOT / prepare.ENVIRONMENT_PRODUCT_MAP).read_bytes())
        helpers = json.loads((ROOT / prepare.HELPER_PRODUCT_MAP).read_bytes())
        for name in (prepare.ENVIRONMENT_PRODUCT_MAP, *self.names, *helpers['files'], *prepare.MAIN_PRODUCT_FILES):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        self.new = {name: (self.source / name).read_bytes() for name in self.names}
        self.old, self.admission = prepare.historical_environment_inputs(self.source)

    def set_tuple(self, selected):
        for name in self.names:
            raw = self.new[name] if name in selected else self.old[name]
            path = self.source / name
            if raw is None:
                if path.exists():
                    path.unlink()
            else:
                path.write_bytes(raw)
                path.chmod(0o644)

    def assert_refused(self):
        with self.assertRaises(ValueError):
            prepare.historical_environment_inputs(self.source)

    def test_current_complete_inverse_and_forward_have_separate_physical_identity(self):
        self.assertEqual(set(self.old), set(self.names))
        self.assertIsNone(self.old[prepare.ENVIRONMENT_ADDED_FILE])
        self.assertEqual(self.admission['source_profile'], 'current-8ae0d76')
        self.assertEqual(self.admission['current_product_source_commit'], prepare.ENVIRONMENT_CURRENT_COMMIT)
        self.assertEqual(self.admission['historical_input_commit'], prepare.ENVIRONMENT_PREVIOUS_COMMIT)
        for name, raw in self.old.items():
            if raw is None:
                self.assertEqual(self.admission['historical_input_files'][name], {'absent': True})
                self.assertNotEqual(self.admission['current_files'][name], {'absent': True})
            else:
                self.assertEqual({**prepare.pin(raw), 'mode': 0o644}, self.relation['files'][name]['historical_input'])
            self.assertEqual((self.source / name).read_bytes(), self.new[name])
        for key in ('current_product_qualified', 'current_workflow_qualified', 'historical_pass_relabelled', 'production_activated'):
            self.assertIs(self.admission[key], False)

    def test_retained_nine_files_and_true_absence_are_distinct_exact_profile(self):
        self.set_tuple(set())
        old, admission = prepare.historical_environment_inputs(self.source)
        self.assertEqual(old, self.old)
        self.assertEqual(admission['source_profile'], 'retained-0a7727e')
        self.assertEqual(admission['current_files'][prepare.ENVIRONMENT_ADDED_FILE], {'absent': True})
        parent = admission['physical_input_custody'][prepare.ENVIRONMENT_ADDED_FILE]
        self.assertIsNone(parent['file'])
        self.assertNotIn(Path(prepare.ENVIRONMENT_ADDED_FILE).name, parent['parents'][-1]['names'])

    def test_every_one_of_1022_partial_source_tuples_is_refused(self):
        self.set_tuple(set())
        previous = 0
        checked = 0
        for number in range(1, 1 << len(self.names)):
            selected = number ^ (number >> 1)
            delta = previous ^ selected
            index = delta.bit_length() - 1
            name = self.names[index]
            path = self.source / name
            raw = self.new[name] if selected & (1 << index) else self.old[name]
            if raw is None:
                path.unlink()
            else:
                path.write_bytes(raw)
                path.chmod(0o644)
            previous = selected
            if selected == (1 << len(self.names)) - 1:
                continue
            self.assert_refused()
            checked += 1
        self.assertEqual(checked, 1022)

    def test_added_missing_and_empty_are_not_the_current_file(self):
        path = self.source / prepare.ENVIRONMENT_ADDED_FILE
        path.unlink()
        self.assert_refused()
        path.write_bytes(b'')
        self.assert_refused()

    def test_empty_added_file_cannot_stand_for_historical_absence(self):
        self.set_tuple(set())
        path = self.source / prepare.ENVIRONMENT_ADDED_FILE
        path.write_bytes(b'')
        self.assert_refused()

    def test_every_unknown_complete_source_is_refused(self):
        for name in self.names:
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(self.new[name] + b'\n// unreviewed whole source\n')
                self.assert_refused()
                path.write_bytes(self.new[name])

    def test_each_file_mode_is_part_of_the_complete_tuple(self):
        for name in self.names:
            with self.subTest(name=name):
                path = self.source / name
                path.chmod(0o600)
                self.assert_refused()
                path.chmod(0o644)

    def test_each_file_symbolic_link_is_refused(self):
        alternate = self.base / 'redirected'
        for name in self.names:
            with self.subTest(name=name):
                path = self.source / name
                alternate.write_bytes(self.new[name])
                path.unlink()
                path.symlink_to(alternate)
                self.assert_refused()
                path.unlink()
                path.write_bytes(self.new[name])

    def test_parent_directory_symbolic_link_is_refused(self):
        path = self.source / 'src/mcp/runtime'
        alternate = self.base / 'redirected-runtime'
        path.rename(alternate)
        path.symlink_to(alternate, target_is_directory=True)
        self.assert_refused()

    def test_self_described_relation_cannot_admit_changed_source(self):
        name = 'src/mcp/runtime/jobs.rs'
        path = self.source / name
        changed = self.new[name] + b'\n// invented current revision\n'
        path.write_bytes(changed)
        relation = json.loads((self.source / prepare.ENVIRONMENT_PRODUCT_MAP).read_bytes())
        relation['files'][name]['current'] = {**prepare.pin(changed), 'mode': 0o644}
        relation['files'][name]['edits'] = [{'historical': self.old[name].decode(), 'current': changed.decode(), 'count': 1}]
        (self.source / prepare.ENVIRONMENT_PRODUCT_MAP).write_text(json.dumps(relation))
        with self.assertRaisesRegex(ValueError, 'complete frozen explicit-environment input relation'):
            prepare.historical_environment_inputs(self.source)

    def test_relation_scope_and_mode_tampering_are_refused(self):
        path = self.source / prepare.ENVIRONMENT_PRODUCT_MAP
        raw = path.read_bytes()
        relation = json.loads(raw)
        relation['current_product_qualified'] = True
        path.write_text(json.dumps(relation))
        self.assert_refused()
        path.write_bytes(raw)
        path.chmod(0o400)
        self.assert_refused()

    def mutate_after_capture(self, mutation):
        original = prepare._environment_capture
        count = 0
        def captured(source):
            nonlocal count
            result = original(source)
            count += 1
            if count == 1:
                mutation()
            return result
        with mock.patch.object(prepare, '_environment_capture', side_effect=captured):
            with self.assertRaisesRegex(ValueError, 'terminal readback'):
                prepare.historical_environment_inputs(self.source)

    def test_same_bytes_file_replacement_after_capture_is_refused(self):
        path = self.source / self.names[0]
        def mutate():
            alternate = path.with_name(path.name + '.replacement')
            alternate.write_bytes(path.read_bytes())
            alternate.chmod(path.stat().st_mode & 0o7777)
            os.replace(alternate, path)
        self.mutate_after_capture(mutate)

    def test_same_bytes_relation_replacement_after_capture_is_refused(self):
        path = self.source / prepare.ENVIRONMENT_PRODUCT_MAP
        def mutate():
            alternate = path.with_name(path.name + '.replacement')
            alternate.write_bytes(path.read_bytes())
            alternate.chmod(0o644)
            os.replace(alternate, path)
        self.mutate_after_capture(mutate)

    def test_write_restore_and_restored_mtime_do_not_hide_aba(self):
        path = self.source / self.names[0]
        raw, before = path.read_bytes(), path.stat()
        def mutate():
            path.write_bytes(raw + b'changed')
            path.write_bytes(raw)
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.mutate_after_capture(mutate)

    def test_directory_rename_aba_is_refused(self):
        path = self.source / 'src/mcp/runtime'
        alternate = self.source / 'src/mcp/runtime-other'
        def mutate():
            path.rename(alternate)
            alternate.rename(path)
        self.mutate_after_capture(mutate)

    def test_added_absence_create_delete_aba_is_refused(self):
        self.set_tuple(set())
        path = self.source / prepare.ENVIRONMENT_ADDED_FILE
        def mutate():
            path.write_bytes(b'not empty-as-absence')
            path.unlink()
        self.mutate_after_capture(mutate)

    def test_added_absence_capture_refuses_new_directory_member(self):
        self.set_tuple(set())
        path = self.source / 'src/mcp/runtime/new-unbound.rs'
        self.mutate_after_capture(lambda: path.write_bytes(b'new member'))

    def test_missing_relation_cannot_fall_back_through_any_current_file(self):
        (self.source / prepare.ENVIRONMENT_PRODUCT_MAP).unlink()
        for selected in self.names:
            with self.subTest(selected=selected):
                self.set_tuple({selected})
                with self.assertRaisesRegex(ValueError, 'missing its complete relation'):
                    prepare._environment_inputs_for_mapping(self.source)

    def test_current_helper_and_main_require_the_entire_new_tuple(self):
        path = self.source / 'src/mcp/runtime/operator.rs'
        path.write_bytes(self.old['src/mcp/runtime/operator.rs'])
        for operation in (prepare.historical_products, prepare.historical_main_composition):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(ValueError, 'complete ten-file relation'):
                    operation(self.source)

    def test_missing_relation_and_mutated_new_auxiliary_file_cannot_use_old_domain(self):
        (self.source / prepare.ENVIRONMENT_PRODUCT_MAP).unlink()
        self.set_tuple(set())
        for name in self.names:
            if name in (prepare.ENVIRONMENT_ADDED_FILE, 'src/mcp/runtime/jobs.rs',
                        'src/mcp/hia_provider.rs', 'src/mcp/hia_provider_tests.rs'):
                continue
            with self.subTest(name=name):
                path = self.source / name
                path.write_bytes(self.new[name] + b'\n// not an exact new or old pin\n')
                with self.assertRaisesRegex(ValueError, 'unreviewed source cannot use the original domain'):
                    prepare._environment_inputs_for_mapping(self.source)
                path.write_bytes(self.old[name])

    def test_full_normalization_keeps_current_sources_and_removes_only_added_preimage(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(receipt['schema'], 'hepta.runtime.native-preparation-source-map.v7')
        self.assertEqual(receipt['explicit_environment_input_relation']['source_profile'], 'current-8ae0d76')
        self.assertFalse((output / prepare.ENVIRONMENT_ADDED_FILE).exists())
        product = receipt['product_input_relation']
        main = receipt['main_composition_input_relation']
        self.assertEqual(product['source_pair'], 'frozen-current-9d6f0f2')
        self.assertEqual(main['source_pair'], 'current-b304384')
        self.assertNotEqual(product['physical_current_files']['src/mcp/runtime/jobs.rs'],
                            product['composition_input_files']['src/mcp/runtime/jobs.rs'])
        self.assertNotEqual(main['physical_current_files']['src/mcp/hia_provider.rs'],
                            main['composition_input_files']['src/mcp/hia_provider.rs'])
        for name, row in product['historical_input_files'].items():
            self.assertEqual({**prepare.pin((output / name).read_bytes()), 'mode': 0o644}, row)
        for name, row in main['historical_input_files'].items():
            self.assertEqual({**prepare.pin((output / name).read_bytes()), 'mode': 0o644}, row)
        self.assertIs(receipt['native_or_rust_executed'], False)

    def test_retained_exact_profile_still_replays_both_original_inverse_layers(self):
        self.set_tuple(set())
        output, evidence = self.base / 'retained', self.base / 'mapping'
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(receipt['explicit_environment_input_relation']['source_profile'], 'retained-0a7727e')
        self.assertEqual(receipt['product_input_relation']['source_pair'], 'frozen-current-9d6f0f2')
        self.assertEqual(receipt['main_composition_input_relation']['source_pair'], 'current-b304384')
        self.assertFalse((output / prepare.ENVIRONMENT_ADDED_FILE).exists())

    def test_restored_added_file_or_empty_substitute_is_refused(self):
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        prepare.normalize_source(self.source, output, evidence)
        path = output / prepare.ENVIRONMENT_ADDED_FILE
        for raw in (b'', self.new[prepare.ENVIRONMENT_ADDED_FILE]):
            with self.subTest(bytes=len(raw)):
                path.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, 'complete inventory changed'):
                    prepare.verify_source_map(self.source, output, evidence)
                path.unlink()

    def test_schema_downgrade_and_environment_receipt_relabelling_are_refused(self):
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / 'source-map.json'
        raw = path.read_bytes()
        for mutation in ('schema', 'profile', 'claim', 'delete'):
            with self.subTest(mutation=mutation):
                receipt = json.loads(raw)
                if mutation == 'schema':
                    receipt['schema'] = 'hepta.runtime.native-preparation-source-map.v6'
                elif mutation == 'profile':
                    receipt['explicit_environment_input_relation']['source_profile'] = 'retained-0a7727e'
                elif mutation == 'claim':
                    receipt['explicit_environment_input_relation']['current_product_qualified'] = True
                else:
                    del receipt['explicit_environment_input_relation']
                path.write_text(json.dumps(receipt))
                with self.assertRaises(ValueError):
                    prepare.verify_source_map(self.source, output, evidence)
                path.write_bytes(raw)

    def test_same_bytes_current_replacement_after_mapping_invalidates_receipt(self):
        output, evidence = self.base / 'mapped', self.base / 'mapping'
        prepare.normalize_source(self.source, output, evidence)
        path = self.source / 'src/mcp/runtime/operator.rs'
        alternate = self.base / 'same-source-bytes'
        alternate.write_bytes(path.read_bytes())
        alternate.chmod(0o644)
        os.replace(alternate, path)
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)

    def test_original_test_method_bodies_have_no_changes(self):
        import ast
        source = Path(__file__).read_text()
        methods = {node.name: ast.get_source_segment(source, node)
                   for node in ast.walk(ast.parse(source))
                   if isinstance(node, ast.FunctionDef) and node.name in ORIGINAL_TEST_METHOD_NAMES}
        canonical = json.dumps(methods, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(len(methods), 55)
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), ORIGINAL_TEST_METHODS_SHA256)


ORIGINAL_TEST_METHODS_SHA256 = 'd7eb15cb4bbd5c4cf731bb6fea094fb6c4d796bcd4d54496ec28178ece247f0e'

ORIGINAL_TEST_METHOD_NAMES = ('test_added_directory_member_after_capture_is_refused', 'test_all_thirty_partial_current_retained_tuples_are_refused', 'test_ancestor_rename_and_return_cannot_hide_behind_original_file_bytes', 'test_cancellation_reaps_term_ignoring_descendant_in_another_session', 'test_catalog_modes_and_redirected_files_are_refused', 'test_catalog_receipt_relabelling_and_terminal_source_drift_are_refused', 'test_complete_helper_tuple_restores_original_bytes_and_modes', 'test_complete_inverse_keeps_qualification_budgets_and_all_six_controls', 'test_complete_product_pair_unknown_and_mixed_inputs_are_refused', 'test_current_and_reference_catalog_cannot_drift_together', 'test_current_catalog_changes_only_inside_the_historical_source_copy', 'test_current_source_mode_and_historical_extra_file_are_refused', 'test_current_tuple_preserves_actual_main_and_only_maps_historical_input', 'test_each_partial_helper_tuple_is_refused', 'test_each_scan_reads_changed_bytes_instead_of_reusing_metadata', 'test_each_unknown_helper_source_and_mode_is_refused', 'test_each_unknown_source_byte_mode_and_alias_is_refused', 'test_every_source_and_relation_byte_or_mode_drift_after_capture_is_refused', 'test_exact_original_domain_bytes_modes_and_large_streams', 'test_failed_control_preserves_other_controls_and_rejects_success', 'test_fifo_is_refused_without_waiting_for_a_writer', 'test_frozen_product_pair_restores_the_complete_original_bytes', 'test_helper_registration_cannot_use_legacy_pair_as_fallback', 'test_helper_selection_still_authenticates_the_legacy_relation', 'test_helper_source_and_self_described_map_cannot_change_together', 'test_helper_terminal_readback_refuses_drift_and_receipt_relabelling', 'test_invalid_tuple_is_refused_before_any_historical_copy_is_created', 'test_mapping_retains_all_bytes_and_modes_without_execution_claim', 'test_missing_cold_never_launches_transport_or_waits_for_it', 'test_observation_failure_still_reaps_direct_child_and_retains_failed_receipt', 'test_operator_cwd_each_unknown_source_mode_and_alias_is_refused', 'test_operator_cwd_pair_restores_exact_previous_source_without_requalifying_it', 'test_operator_cwd_partial_source_test_pairs_are_refused', 'test_operator_cwd_receipt_relabelling_and_postcopy_drift_are_refused', 'test_operator_cwd_retained_pair_remains_an_exact_separate_profile', 'test_operator_cwd_terminal_readback_refuses_changes_after_capture', 'test_operator_cwd_unknown_source_and_self_described_map_cannot_change_together', 'test_original_reference_catalog_is_a_distinct_exact_profile', 'test_partial_catalog_control_pairs_and_changed_control_fixture_are_refused', 'test_preparation_seal_import_executes_inventory_bound_bytes_not_valid_transport_cache', 'test_prepare_failure_retains_every_control_and_never_passes', 'test_product_and_self_described_current_pin_cannot_change_together', 'test_relation_mode_and_parent_alias_are_refused', 'test_relation_receipt_relabelling_and_historical_output_drift_are_refused', 'test_schema_transport_and_unknown_catalog_bytes_are_refused_before_copy', 'test_source_alias_and_relabelled_mapping_are_refused', 'test_source_transport_failure_cannot_publish_a_success', 'test_source_transport_runs_after_all_original_controls', 'test_successful_process_without_original_cold_receipt_is_refused', 'test_symlinked_file_directory_or_selected_root_cannot_redirect_bytes', 'test_transport_bootstrap_executes_complete_bytes_not_valid_preparation_cache', 'test_unknown_source_and_self_described_relation_cannot_change_together', 'test_unknown_workflow_edit_is_refused', 'test_unreaped_cold_is_exclusive_then_all_six_controls_overlap_images', 'test_whole_retained_tuple_is_an_explicit_separate_profile')

if __name__ == "__main__":
    unittest.main()
