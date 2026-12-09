"""Real current scheduling, process-ownership and historical-input controls."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest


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
        for name in [*mapping["files"], prepare.MAP, prepare.SELF, prepare.PRODUCT_MAP,
                     prepare.HELPER_PRODUCT_MAP, prepare.AUDIT_PRODUCT_MAP, prepare.CLOSURE_PRODUCT_MAP,
                     prepare.CATALOG_PROFILE_MAP, prepare.RUNTIME_REFERENCE_MAP,
                     *product["files"], *helper["files"],
                     prepare.CATALOG, prepare.CATALOG_REFERENCE,
                     prepare.CATALOG_TESTS, prepare.CATALOG_TESTS_REFERENCE]:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        # Keep the existing retained/legacy controls on their original preimages
        # even when this test is invoked from the separately frozen helper tree.
        restored, _ = prepare.historical_products(ROOT)
        for name, previous in restored.items():
            (self.source / name).write_bytes(previous)
        # These existing controls keep the original native catalog/control
        # pair. The closure successor is exercised as a separate exact tuple.
        catalog_profiles = json.loads((ROOT / prepare.CATALOG_PROFILE_MAP).read_bytes())
        for name, row in catalog_profiles["profiles"]["current-native"]["files"].items():
            fixture = prepare.CATALOG_REFERENCE if name == prepare.CATALOG else prepare.CATALOG_TESTS_REFERENCE
            raw = (self.source / fixture).read_bytes()
            for edit in row["edits"]:
                self.assertEqual(raw.count(edit["historical"].encode()), edit["count"])
                raw = raw.replace(edit["historical"].encode(), edit["current"].encode())
            self.assertEqual({**prepare.pin(raw), "mode": 0o644}, row["current"])
            (self.source / name).write_bytes(raw)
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
        workflow = (ROOT / ".github/workflows/hia-runtime-native.yml").read_text()
        archive = workflow.split("  archive_controls:\n", 1)[1].split("  prepare:\n", 1)[0]
        preparation = workflow.split("  prepare:\n", 1)[1].split("  native:\n", 1)[0]
        self.assertIn("    needs: archive_controls\n", preparation)
        self.assertNotIn("continue-on-error:", archive)
        self.assertNotIn("if:", archive)
        self.assertNotIn("if:", preparation.split("    steps:", 1)[0])
        for command in (
                "python3 -I -B runtime/.github/scripts/test_hia_native_prepare.py -v",
                "python3 -I -B runtime/.github/scripts/test_hia_native_prepare_transport.py -v",
                "python3 -I -S -B runtime/tests/hia_native/test_ssh_proxy_build.py -v",
                "python3 -I -S -B runtime/tests/hia_native/test_ssh_proxy_stage.py -v"):
            self.assertEqual(workflow.count(command), 1)
            self.assertIn(command, archive)
            self.assertNotIn(command, preparation)
        checkout = preparation.split("          sparse-checkout: |\n", 1)[1].split("      - name:", 1)[0]
        self.assertIn("          sparse-checkout: |\n" + checkout, archive)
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
                with self.assertRaisesRegex(ValueError, "exact frozen profiles"):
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


class AuditProductInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.mapping = json.loads((self.source / prepare.AUDIT_PRODUCT_MAP).read_bytes())
        self.original = {}
        for name, row in self.mapping["files"].items():
            path = self.source / name
            raw = self.original[name] = path.read_bytes()
            for edit in row["edits"]:
                before, after = edit["historical"].encode(), edit["current"].encode()
                self.assertEqual(raw.count(before), edit["count"])
                raw = raw.replace(before, after)
            path.write_bytes(raw)

    def test_audit_tuple_maps_and_reads_back_the_complete_original_input(self):
        output, evidence = self.base / "audit-historical-input", self.base / "audit-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["product_input_relation"]
        self.assertEqual(relation["current_product_source_commit"], prepare.AUDIT_PRODUCT_COMMIT)
        self.assertTrue(relation["historical_admission_only"])
        self.assertFalse(relation["current_product_qualified"])
        for name, original in self.original.items():
            self.assertEqual((output / name).read_bytes(), original)
            self.assertEqual(relation["current_files"][name], self.mapping["files"][name]["current"])

    def test_audit_jobs_cannot_fall_back_to_the_legacy_server_tuple(self):
        (self.source / "src/mcp/server.rs").write_bytes(self.original["src/mcp/server.rs"])
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.historical_products(self.source)

    def test_audit_source_and_its_self_described_pin_cannot_change_together(self):
        name = "src/mcp/runtime/jobs.rs"
        path = self.source / name
        changed = path.read_bytes() + b"\n// unreviewed audit source\n"
        path.write_bytes(changed)
        self.mapping["files"][name]["current"] = {**prepare.pin(changed), "mode": 0o644}
        (self.source / prepare.AUDIT_PRODUCT_MAP).write_text(json.dumps(self.mapping))
        with self.assertRaisesRegex(ValueError, "complete frozen audit input relation changed"):
            prepare.historical_products(self.source)


class ClosureProductInputControls(unittest.TestCase):
    """Bind the observed launch-error/liveness successor without upgrading claims."""

    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.mapping = json.loads((self.source / prepare.CLOSURE_PRODUCT_MAP).read_bytes())
        self.original = {}
        for name, row in self.mapping["files"].items():
            path = self.source / name
            raw = self.original[name] = path.read_bytes()
            for edit in row["edits"]:
                before, after = edit["historical"].encode(), edit["current"].encode()
                self.assertEqual(raw.count(before), edit["count"])
                raw = raw.replace(before, after)
            self.assertEqual({**prepare.pin(raw), "mode": 0o644}, row["current"])
            path.write_bytes(raw)
        for name in (prepare.CATALOG, prepare.CATALOG_TESTS):
            selected = ROOT / name
            if {key: prepare.pin((ROOT / prepare.CATALOG).read_bytes())[key]
                    for key in ("bytes", "sha256")} == prepare.TYPED_CATALOG_CURRENT_PIN:
                # These seven unchanged controls exercise the preceding closure
                # catalog tuple. The new complete typed tuple has its own controls.
                selected = ROOT / "authoring/typed_workspace_catalog_v3/public_base" / name
                expected = {
                    "src/mcp/hia_tool_catalog.json": {
                        "bytes": 233995,
                        "sha256": "faa057a2318d88a0b4cd296f3eaf315c3a1dbbfd98909dc63c8bfa78a8398e74"},
                    "src/mcp/hia_contract_tests.rs": {
                        "bytes": 14837,
                        "sha256": "bc53e3c83feb844c7b3b7bc3955239c82af4e34612f828e8ac4960d65542bcad"},
                }
                self.assertEqual({key: prepare.pin(selected.read_bytes())[key]
                                  for key in ("bytes", "sha256")}, expected[name])
            shutil.copy2(selected, self.source / name)

    def test_observed_closure_tuple_round_trips_all_original_bytes_and_modes(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "closure-input", self.base / "closure-map"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        relation = receipt["product_input_relation"]
        self.assertEqual(relation["current_product_source_commit"], prepare.CLOSURE_PRODUCT_COMMIT)
        self.assertEqual(relation["source_pair"], "frozen-current-1bd43bd")
        self.assertEqual(relation["historical_input_commit"], "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62")
        self.assertTrue(relation["historical_admission_only"])
        for name, original in self.original.items():
            self.assertEqual((output / name).read_bytes(), original)
            self.assertEqual((output / name).stat().st_mode & 0o777, 0o644)
        for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[claim])

    def test_each_historical_member_mixed_into_closure_tuple_is_refused(self):
        for name, original in self.original.items():
            path = self.source / name
            current = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(original)
                try:
                    with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                        prepare.historical_products(self.source)
                finally:
                    path.write_bytes(current)

    def test_unknown_closure_bytes_and_modes_remain_refused(self):
        for name in self.original:
            path = self.source / name
            current = path.read_bytes()
            with self.subTest(name=name, changed="bytes"):
                path.write_bytes(current + b"\n// unfrozen successor\n")
                with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                    prepare.historical_products(self.source)
                path.write_bytes(current)
            with self.subTest(name=name, changed="mode"):
                path.chmod(0o600)
                try:
                    with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                        prepare.historical_products(self.source)
                finally:
                    path.chmod(0o644)

    def test_closure_source_and_self_described_pin_cannot_change_together(self):
        name = "src/mcp/runtime/jobs.rs"
        path = self.source / name
        changed = path.read_bytes() + b"\n// unreviewed successor\n"
        path.write_bytes(changed)
        self.mapping["files"][name]["current"] = {**prepare.pin(changed), "mode": 0o644}
        (self.source / prepare.CLOSURE_PRODUCT_MAP).write_text(json.dumps(self.mapping))
        with self.assertRaisesRegex(ValueError, "complete frozen closure input relation changed"):
            prepare.historical_products(self.source)

    def test_closure_keeps_all_prior_relations_authenticated(self):
        for name in (prepare.PRODUCT_MAP, prepare.HELPER_PRODUCT_MAP, prepare.AUDIT_PRODUCT_MAP):
            path = self.source / name
            original = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(original + b"\n")
                try:
                    with self.assertRaisesRegex(ValueError, "complete frozen .* input relation changed"):
                        prepare.historical_products(self.source)
                finally:
                    path.write_bytes(original)

    def test_closure_catalog_and_controls_cannot_be_mixed_with_prior_profiles(self):
        mapping = json.loads((self.source / prepare.CATALOG_PROFILE_MAP).read_bytes())
        old = mapping["profiles"]["current-native"]["files"]
        for name, row in old.items():
            fixture = prepare.CATALOG_REFERENCE if name == prepare.CATALOG else prepare.CATALOG_TESTS_REFERENCE
            raw = (self.source / fixture).read_bytes()
            for edit in row["edits"]:
                raw = raw.replace(edit["historical"].encode(), edit["current"].encode())
            path = self.source / name
            current = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(raw)
                try:
                    with self.assertRaisesRegex(ValueError, "catalog and control source tuple differs"):
                        prepare.historical_catalog(self.source)
                finally:
                    path.write_bytes(current)

    def test_closure_catalog_cannot_replace_its_bound_relation(self):
        path = self.source / prepare.CATALOG_PROFILE_MAP
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "complete frozen catalog profile relation changed"):
            prepare.historical_catalog(self.source)


class NativeGraphInputControls(unittest.TestCase):
    """Use the whole real graph and its original reader, including refusals."""

    SSH_PROFILE = "e1acd91"

    def setUp(self):
        HistoricalInputControls.setUp(self)
        (self.source / "native/fixture.hepta").unlink()
        binding_raw = (ROOT / prepare.NATIVE_BINDING).read_bytes()
        # Keep every existing assertion below on its complete old 1,554-source
        # current-catalog input. The new public graph has separate controls.
        public_successor = any(prepare.pin(binding_raw) == profile["binding"]
                               for profile in prepare.NATIVE_PUBLIC_PROFILES.values())
        replacements = {}
        if public_successor:
            binding_raw = (ROOT / (prepare.NATIVE_PUBLIC_PRIOR_ROOT + prepare.NATIVE_BINDING)).read_bytes()
            self.assertEqual(prepare.pin(binding_raw), prepare.NATIVE_BINDING_CURRENT_PIN)
            replacements = json.loads((ROOT / prepare.NATIVE_PUBLIC_MAP).read_bytes())["replacement_files"]
        binding = json.loads(binding_raw)
        profile = json.loads((ROOT / prepare.NATIVE_INODE_PROFILE).read_bytes())
        prefix = "tests/hia_native/historical_public58/"
        names = set(binding["sources"]) | {
            prepare.NATIVE_BINDING, prepare.NATIVE_INODE_PROFILE,
            prefix + "inode_source_projection.py", prefix + "inode_projection_controls.py",
        } | set(profile["entry_originals"]) | set(profile["current_native_sources"]) \
            | set(prepare.NATIVE_SSH_PROFILES[self.SSH_PROFILE])
        names.update(prefix + "inode_projection_source/" + name for name in profile["fixture_files"])
        for name in sorted(names):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            selected = (prepare.NATIVE_PUBLIC_PRIOR_ROOT + name
                        if public_successor and name in (prepare.NATIVE_BINDING, prepare.NATIVE_PRIOR_BUILDER)
                        else name)
            if name in replacements:
                selected = replacements[name]["fixture"]
            shutil.copy2(ROOT / selected, target)

    def test_complete_current_graph_supplies_the_unchanged_inode_reader(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "native-input", self.base / "native-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["native_graph_input_relation"]
        self.assertEqual(relation["complete_prior_bound_sources"], 1539)
        self.assertEqual(relation["current_native_sources"], 300)
        self.assertEqual(relation["historical_input_native_sources"], 296)
        self.assertEqual(relation["current_non_hia_implementation_sources"], 2)
        self.assertEqual(relation["historical_input_non_hia_implementation_sources"], 0)
        self.assertEqual(relation["reviewed_ssh_source_profile"], self.SSH_PROFILE)
        self.assertEqual(set(relation["excluded_current_native_files"]),
                         set(prepare.NATIVE_SSH_PROFILES[self.SSH_PROFILE]) | {prepare.NATIVE_CATALOG_MEMBER})
        for name in relation["excluded_current_native_files"]:
            self.assertTrue((self.source / name).is_file())
            self.assertFalse((output / name).exists())
        # The original regression copied the C/assembly carrier while excluding
        # only its HIA inputs. Inspect the physical copy, not just its receipt.
        self.assertEqual(sorted(path.name for path in (self.source / "native").glob("*.c")),
                         ["ssh_proxy_fdpass_linux.c"])
        self.assertEqual(sorted(path.name for path in (self.source / "native").glob("*.S")),
                         ["ssh_proxy_fdpass_linux.S"])
        self.assertEqual([path for path in (output / "native").rglob("*")
                          if path.is_file() and path.suffix not in
                          {".hepta", ".json", ".md", ".txt", ".pseudo"}], [])
        # Execute the frozen reader itself from the physical historical copy.
        # Its original 1,539 source checks, native domain and modes all apply.
        command = (
            "from pathlib import Path; import json,sys,types; "
            "root=Path(sys.argv[1]); "
            "path=root/'tests/hia_native/historical_public58/inode_source_projection.py'; "
            "module=types.ModuleType('unchanged_inode_input_control'); module.__file__=str(path); "
            "exec(compile(path.read_bytes(),str(path),'exec'),module.__dict__); "
            "profile,current,retained=module.admit(root); "
            "print(json.dumps({'current':len(current),'retained':len(retained),"
            "'native':len(profile['current_native_sources'])},sort_keys=True))"
        )
        result = subprocess.run([sys.executable, "-I", "-B", "-c", command, str(output)],
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {"current": 1539, "retained": 1420, "native": 296})
        self.assertEqual(result.stderr, b"")
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertFalse(relation["current_product_qualified"])
        self.assertFalse(relation["historical_pass_relabelled"])
        self.assertFalse(relation["production_activated"])
        # The full inventory retains omitted current sources as evidence.
        inventory = json.loads((evidence / "source-files.json").read_bytes())
        self.assertEqual(inventory["current_files"], before)
        self.assertEqual(inventory["historical_input_files"], prepare.snapshot(output))

    def test_unknown_missing_and_mixed_native_members_are_refused(self):
        for suffix in (".hepta", ".c", ".S", ".rs", ".py", ".cpp", ".o", ".hia", ".hiaasm", ""):
            extra = self.source / ("native/unreviewed" + suffix)
            extra.write_bytes(b"unreviewed source\n")
            try:
                with self.subTest(unknown=suffix), self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                    prepare.historical_native_graph(self.source)
            finally:
                extra.unlink()
        for name in prepare.NATIVE_SSH_PROFILES[self.SSH_PROFILE]:
            path = self.source / name
            raw = path.read_bytes()
            with self.subTest(missing=name):
                path.unlink()
                try:
                    refusal = ("reviewed SSH native source tuple changed" if name.endswith("diagnostics.hepta")
                               else "unknown or mixed members")
                    with self.assertRaisesRegex(ValueError, refusal):
                        prepare.historical_native_graph(self.source)
                finally:
                    path.write_bytes(raw)
                    path.chmod(0o644)
        path = self.source / "native/ssh_proxy_inventory.hepta"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "reviewed SSH native source tuple changed"):
            prepare.historical_native_graph(self.source)

    def test_complete_carrier_bytes_and_modes_are_checked_before_exclusion(self):
        for name in ("native/ssh_proxy_fdpass_linux.c", "native/ssh_proxy_fdpass_linux.S"):
            path = self.source / name
            original = path.read_bytes()
            for changed in (bytes([original[0] ^ 1]) + original[1:], original + b"\n"):
                with self.subTest(name=name, bytes=len(changed)):
                    path.write_bytes(changed)
                    try:
                        with self.assertRaisesRegex(ValueError, "reviewed SSH native source tuple changed"):
                            prepare.historical_native_graph(self.source)
                    finally:
                        path.write_bytes(original)
            path.chmod(0o600)
            try:
                with self.subTest(mode=name), self.assertRaisesRegex(
                        ValueError, "reviewed SSH native source tuple changed"):
                    prepare.historical_native_graph(self.source)
            finally:
                path.chmod(0o644)

    def test_no_ssh_profile_requires_all_carrier_inputs_to_be_absent(self):
        originals = {name: (self.source / name).read_bytes()
                     for name in prepare.NATIVE_SSH_PROFILES[self.SSH_PROFILE]}
        for name in originals:
            (self.source / name).unlink()
        _, excluded, relation = prepare.historical_native_graph(self.source)
        self.assertEqual(relation["reviewed_ssh_source_profile"], "none")
        self.assertEqual(relation["current_native_sources"], 297)
        self.assertEqual(relation["current_non_hia_implementation_sources"], 0)
        self.assertEqual(set(excluded), {prepare.NATIVE_CATALOG_MEMBER})
        for name in ("native/ssh_proxy_fdpass_linux.c", "native/ssh_proxy_fdpass_linux.S"):
            path = self.source / name
            path.write_bytes(originals[name])
            path.chmod(0o644)
            try:
                with self.subTest(residual=name), self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                    prepare.historical_native_graph(self.source)
            finally:
                path.unlink()

    def test_original_successor_and_restored_builder_modes_are_all_checked(self):
        names = (
            "native/config_directory_owner_span.hepta",
            prepare.NATIVE_PRIOR_BUILDER,
            "native/config_validation_span_hia_catalog_v1_composition.json",
            prepare.NATIVE_PRIOR_ROOT + prepare.NATIVE_PRIOR_BUILDER,
            "native/ssh_proxy_diagnostics.hepta",
        )
        for name in names:
            with self.subTest(name=name):
                path = self.source / name
                mode = path.stat().st_mode & 0o777
                path.chmod(0o755 if name == prepare.NATIVE_PRIOR_BUILDER else 0o600)
                try:
                    with self.assertRaises(ValueError):
                        prepare.historical_native_graph(self.source)
                finally:
                    path.chmod(mode)

    def test_changed_source_authority_and_relation_relabelling_are_refused(self):
        for name in (prepare.NATIVE_BINDING, prepare.NATIVE_INODE_PROFILE,
                     prepare.NATIVE_CATALOG_HELPER, prepare.NATIVE_CATALOG_MEMBER):
            path = self.source / name
            raw = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(raw + b"\n")
                try:
                    with self.assertRaises(ValueError):
                        prepare.historical_native_graph(self.source)
                finally:
                    path.write_bytes(raw)
        output, evidence = self.base / "native-input", self.base / "native-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        receipt = json.loads(path.read_bytes())
        receipt["native_graph_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)


class PublicHiaServiceInputControls(unittest.TestCase):
    """Keep the new complete source tuple distinct from every historical gate."""

    SSH_PROFILE = NativeGraphInputControls.SSH_PROFILE

    def setUp(self):
        NativeGraphInputControls.setUp(self)
        binding_raw = (ROOT / prepare.NATIVE_BINDING).read_bytes()
        profiles = [name for name, profile in prepare.NATIVE_PUBLIC_PROFILES.items()
                    if prepare.pin(binding_raw) == profile["binding"]]
        self.assertEqual(len(profiles), 1)
        self.public_profile = profiles[0]
        binding = json.loads(binding_raw)
        names = set(binding["sources"]) | {prepare.NATIVE_BINDING}
        for name in sorted(names):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        if self.public_profile in {"public-runtime-closure-1bd43bd", "public-runtime-clock-cache-v1", "public-host-processes-v1", "public-host-processes-current-v1", "public-typed-workspace-catalog-v3"}:
            # The public binding includes its current catalog; pair it with
            # the controls from that same admitted catalog profile.
            shutil.copy2(ROOT / prepare.CATALOG_TESTS, self.source / prepare.CATALOG_TESTS)
        if self.public_profile == "public-typed-workspace-catalog-v3":
            # The typed catalog binds the complete current server tuple. Supply
            # its actual main-convergence and reference inputs together, rather
            # than a current catalog attached to a partial historical fixture.
            names = set(prepare.RUNTIME_MAIN_CONVERGENCE_CURRENT_PINS) | {
                prepare.RUNTIME_MAIN_CONVERGENCE_MAP,
                prepare.RUNTIME_REFERENCE_PROFILE,
                prepare.RUNTIME_REFERENCE_MAP,
                prepare.RUNTIME_COMPATIBILITY_MAP,
            }
            names.update(prepare.MIGRATION_PRIOR_PINS)
            names.update(prepare.MIGRATION_REFERENCE_ROOT + name
                         for name in prepare.MIGRATION_PRIOR_PINS)
            names.update(prepare.RUNTIME_REFERENCE_ROOT + name for name in
                         set(prepare.RUNTIME_REFERENCE_PRIOR_PINS)
                         | set(prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS))
            for name in sorted(names):
                target = self.source / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / name, target)
        mapping = json.loads((self.source / prepare.NATIVE_PUBLIC_MAP).read_bytes())
        self.added_native = set(mapping["native_implementation_additions"])
        self.replacements = mapping["replacement_files"]
        self.process_list_additions = set()
        if self.public_profile in {"public-process-list-v1", "public-process-list-service-host-v1",
                                   "public-runtime-closure-1bd43bd", "public-runtime-clock-cache-v1", "public-host-processes-v1", "public-host-processes-current-v1", "public-typed-workspace-catalog-v3"}:
            self.process_list_additions = {
                "authoring/public_process_v1/author_frontend.py",
                "authoring/public_process_v1/author_integration.py",
                "authoring/public_process_v1/author_list_gateway.py",
                "authoring/public_process_v1/list_gateway.pseudo",
                "authoring/public_process_v1/list_registry_bridge.S",
                "authoring/public_process_v1/public_registry_carrier.S",
                "authoring/public_process_v1/record_io_bridge.S",
                "native/public_process_list_frontend.hepta",
                "native/public_process_list_frontend_composition.json",
                "native/public_process_list_gateway_v1.hepta",
                "native/public_process_list_gateway_v1_composition.json",
                "native/public_process_list_registry_v1.hepta",
                "native/public_process_list_rows_v1.hepta",
                "native/public_process_original_errno_v1.hepta",
                "native/public_process_params_v1.hepta",
                "native/public_process_record_io_v1.hepta",
                "native/public_process_record_v1.hepta",
                "scripts/public_process_list_build.py",
            }
            self.assertTrue(self.process_list_additions <= set(mapping["additions"]))
        self.service_host_changes = set()
        if self.public_profile in {"public-process-list-service-host-v1", "public-runtime-closure-1bd43bd",
                                   "public-runtime-clock-cache-v1", "public-host-processes-v1", "public-host-processes-current-v1", "public-typed-workspace-catalog-v3"}:
            self.service_host_changes = {
                "authoring/public_service_status_v1/author_gateway.py",
                "authoring/public_service_status_v1/gateway.pseudo",
                "native/public_service_gateway.hepta",
                "native/public_service_gateway_composition.json",
            }
            self.assertTrue(self.service_host_changes <= set(mapping["additions"]))
        self.closure_native_additions = set()
        if self.public_profile in {"public-runtime-closure-1bd43bd", "public-runtime-clock-cache-v1", "public-host-processes-v1", "public-host-processes-current-v1", "public-typed-workspace-catalog-v3"}:
            self.closure_native_additions = {
                "native/config_validation_span_native_jobs_current_catalog_v2.hepta",
                "native/jobs_audit_inode_append_intent.hepta",
            }
            self.assertTrue(self.closure_native_additions <= set(mapping["additions"]))
        self.clock_source_changes = set()
        if self.public_profile in {"public-runtime-clock-cache-v1", "public-host-processes-v1", "public-host-processes-current-v1", "public-typed-workspace-catalog-v3"}:
            self.clock_source_changes = {
                "native/host_processes_linux.hepta",
                "native/host_processes_linux_composition.json",
                "native/host_processes_linux_clock_composition.json",
            }
            self.assertTrue(self.clock_source_changes <= set(mapping["additions"]))
            self.assertEqual(set(self.replacements), {
                "scripts/hia_native_runtime_mcp_build.py", "src/mcp/hia_tool_catalog.json",
                "scripts/hia_native_build.py"})
        self.host_processes_additions = set()
        if self.public_profile in {"public-host-processes-v1", "public-host-processes-current-v1", "public-typed-workspace-catalog-v3"}:
            # Cover every new source in the complete bound relation, including
            # retained authoring inputs and these exact preparation controls.
            old_binding = json.loads((ROOT / "authoring/host_processes_public/retained_admission/native/runtime_mcp_sources.json").read_bytes())
            self.host_processes_additions = set(binding["sources"]) - set(old_binding["sources"])
            self.assertTrue(self.host_processes_additions <= set(mapping["additions"]))
            self.assertTrue({
                "native/public_host_processes_frontend.hepta",
                "native/public_host_processes_config_v1.hepta",
                "scripts/public_host_processes_build.py",
                ".github/scripts/test_hia_native_prepare.py",
            } <= self.host_processes_additions)
        self.assertEqual(self.added_native, {
            'native/config_identity_native_jobs.hepta',
            'native/config_json_span_native_jobs.hepta',
            'native/config_validation_span_native_jobs.hepta',
            'native/config_validation_span_native_jobs_current_catalog.hepta',
            'native/host_processes_call.hepta',
            'native/host_processes_config.hepta',
            'native/host_processes_config_native_jobs.hepta',
            'native/host_processes_linux.hepta',
            'native/host_processes_params.hepta',
            'native/host_processes_result.hepta',
            'native/host_processes_result_error.hepta',
            'native/host_processes_result_pretty.hepta',
            'native/host_processes_wire.hepta',
            'native/mcp_service_inherited_controller_state_v1.hepta',
            'native/public_hia_raw_config_digest_v1.hepta',
            'native/public_hia_worker_frontend_v1.hepta',
            'native/public_hia_worker_gateway_v1.hepta',
            'native/public_hia_worker_result_v1.hepta',
            'native/public_service_frontend.hepta',
            'native/public_service_gateway.hepta',
            'native/public_service_params.hepta',
            'native/public_service_pretty.hepta',
            'native/public_service_wire.hepta',
            'native/rea_profiles_value_native_jobs.hepta',
            'native/service_status_capture_io.hepta',
            'native/service_status_command.hepta',
            'native/service_status_controller.hepta',
            'native/service_status_observation.hepta',
        } | {name for name in self.process_list_additions if name.endswith(".hepta")}
          | self.closure_native_additions
          | {name for name in self.host_processes_additions
             if name.startswith("native/") and name.endswith(".hepta")})

    def test_complete_successor_physical_projection_preserves_every_original_domain(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "public-native-input", self.base / "public-native-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        if self.public_profile == "public-typed-workspace-catalog-v3":
            self.assertEqual(receipt["main_convergence_input_relation"]["schema"],
                             "hepta.runtime.typed-catalog-main-convergence-observation.v1")
            self.assertEqual(receipt["runtime_compatibility_input_relation"][
                "complete_original_reference_domain"], 131)
        relation = receipt["native_graph_input_relation"]
        self.assertEqual(relation["source_profile"], "current-public-hia-service-v1")
        self.assertEqual(relation["public_extension_prior_source_count"], 1554)
        self.assertEqual(relation["complete_prior_bound_sources"], 1539)
        self.assertEqual(relation["historical_input_native_sources"], 296)
        self.assertEqual(relation["current_native_sources"], 300 + len(self.added_native))
        self.assertEqual(relation["current_non_hia_implementation_sources"], 2)
        self.assertEqual(relation["historical_input_non_hia_implementation_sources"], 0)
        self.assertEqual(set(relation["excluded_current_native_files"]), self.added_native
                         | set(prepare.NATIVE_SSH_PROFILES[self.SSH_PROFILE]) | {prepare.NATIVE_CATALOG_MEMBER})
        self.assertEqual({path.relative_to(output).as_posix() for path in (output / "native").glob("*.hepta")},
                         set(json.loads((self.source / prepare.NATIVE_INODE_PROFILE).read_bytes())["current_native_sources"]))
        for name in relation["excluded_current_native_files"]:
            self.assertTrue((self.source / name).is_file())
            self.assertFalse((output / name).exists())
        for name, replacement in self.replacements.items():
            expected = replacement["prior"]
            if self.public_profile == "public-typed-workspace-catalog-v3" and name == prepare.CATALOG:
                # The complete Runtime tuple applies its final reference-131
                # catalog after the public graph's intermediate preimage.
                expected = {key: prepare.CATALOG_REFERENCE_PIN[key]
                            for key in ("bytes", "sha256")}
            self.assertEqual({key: prepare.pin((output / name).read_bytes())[key]
                              for key in ("bytes", "sha256")}, expected)
            self.assertEqual({key: prepare.pin((self.source / name).read_bytes())[key]
                              for key in ("bytes", "sha256")}, replacement["current"])
        self.assertEqual([path for path in (output / "native").rglob("*") if path.is_file()
                          and path.suffix not in prepare.NATIVE_DATA_SUFFIXES | {".hepta"}], [])
        command = (
            "from pathlib import Path; import json,sys,types; root=Path(sys.argv[1]); "
            "path=root/'tests/hia_native/historical_public58/inode_source_projection.py'; "
            "module=types.ModuleType('unchanged_current_public_inode_reader'); module.__file__=str(path); "
            "exec(compile(path.read_bytes(),str(path),'exec'),module.__dict__); "
            "profile,current,retained=module.admit(root); "
            "print(json.dumps({'current':len(current),'retained':len(retained),"
            "'native':len(profile['current_native_sources'])},sort_keys=True))")
        result = subprocess.run([sys.executable, "-I", "-B", "-c", command, str(output)],
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {"current": 1539, "retained": 1420, "native": 296})
        self.assertEqual(prepare.snapshot(self.source), before)
        for name in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[name])

    def test_source_relation_and_complete_new_members_cannot_be_substituted(self):
        prepare.historical_native_graph(self.source)
        for name in (prepare.NATIVE_BINDING, prepare.NATIVE_PUBLIC_HELPER, prepare.NATIVE_PUBLIC_MAP,
                     *sorted(self.process_list_additions),
                     *sorted(self.closure_native_additions), *sorted(self.clock_source_changes),
                     *sorted(self.host_processes_additions),
                     *sorted(self.service_host_changes - {"native/public_service_gateway.hepta"}),
                     "native/public_hia_worker_gateway_v1.hepta", "native/public_service_gateway.hepta",
                     'native/config_json_span_native_jobs.hepta',
                     'native/config_validation_span_native_jobs_current_catalog.hepta',
                     'native/config_identity_native_jobs.hepta',
                     'native/rea_profiles_value_native_jobs.hepta',
                     *self.replacements,
                     *(replacement["fixture"] for replacement in self.replacements.values())):
            path = self.source / name
            raw = path.read_bytes()
            try:
                path.write_bytes(raw + b"\n")
                with self.subTest(changed=name), self.assertRaises(ValueError):
                    prepare.historical_native_graph(self.source)
            finally:
                path.write_bytes(raw)
        path = self.source / "native/public_hia_worker_gateway_v1.hepta"
        path.chmod(0o600)
        try:
            with self.assertRaises(ValueError):
                prepare.historical_native_graph(self.source)
        finally:
            path.chmod(0o644)
        # Original helpers differ only in MAP_PIN. The closure helper also
        # verifies the source registration, so replacing only its map line
        # must remain a refusal and cannot create a reviewed helper identity.
        path = self.source / prepare.NATIVE_PUBLIC_HELPER
        helper_raw = path.read_bytes()
        selected = prepare.NATIVE_PUBLIC_PROFILES[self.public_profile]
        selected_map = {key: selected["map"][key] for key in ("bytes", "sha256")}
        selected_line = ("MAP_PIN = " + repr(selected_map) + "\n").encode()
        self.assertEqual(helper_raw.count(selected_line), 1)
        for name, profile in prepare.NATIVE_PUBLIC_PROFILES.items():
            if name == self.public_profile:
                continue
            alternate_map = {key: profile["map"][key] for key in ("bytes", "sha256")}
            alternate_line = ("MAP_PIN = " + repr(alternate_map) + "\n").encode()
            alternate = helper_raw.replace(selected_line, alternate_line)
            if {"public-runtime-closure-1bd43bd", "public-runtime-clock-cache-v1", "public-host-processes-v1", "public-host-processes-current-v1", "public-typed-workspace-catalog-v3"}.isdisjoint(
                    {self.public_profile, name}):
                self.assertEqual(prepare.pin(alternate), profile["helper"])
            else:
                self.assertNotEqual(prepare.pin(alternate), selected["helper"])
            try:
                path.write_bytes(alternate)
                with self.subTest(mixed_profile=name), self.assertRaisesRegex(
                        ValueError, "complete reviewed public source relation changed"):
                    prepare.historical_native_graph(self.source)
            finally:
                path.write_bytes(helper_raw)
        for name in (prepare.NATIVE_BINDING, prepare.NATIVE_PUBLIC_HELPER,
                     prepare.NATIVE_PUBLIC_MAP, *sorted(self.process_list_additions),
                     *sorted(self.service_host_changes), *sorted(self.closure_native_additions),
                     *sorted(self.clock_source_changes), *sorted(self.host_processes_additions)):
            path = self.source / name
            raw = path.read_bytes()
            mode = path.stat().st_mode & 0o777
            try:
                path.chmod(0o600)
                with self.subTest(mode=name), self.assertRaises(ValueError):
                    prepare.historical_native_graph(self.source)
            finally:
                path.chmod(mode)
            try:
                path.unlink()
                with self.subTest(missing=name):
                    if name == prepare.NATIVE_BINDING:
                        # Preserve the existing, explicitly unqualified small
                        # scheduling fixture; it admits no historical graph.
                        restored, excluded, relation = prepare.historical_native_graph(self.source)
                        self.assertEqual((restored, excluded), ({}, {}))
                        self.assertEqual(relation["source_profile"], "no-native-source-binding")
                        self.assertTrue(relation["historical_admission_only"])
                        self.assertFalse(relation["current_product_qualified"])
                    else:
                        with self.assertRaises((ValueError, FileNotFoundError)):
                            prepare.historical_native_graph(self.source)
            finally:
                path.write_bytes(raw)
                path.chmod(mode)
        unknown = self.source / "native/unreviewed_public_input.S"
        unknown.write_bytes(b"unknown native carrier\n")
        try:
            with self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                prepare.historical_native_graph(self.source)
        finally:
            unknown.unlink()
        prepare.historical_native_graph(self.source)


class MigrationTargetInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        for name in prepare.MIGRATION_PRIOR_PINS:
            for path in (name, prepare.MIGRATION_REFERENCE_ROOT + name):
                target = self.source / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / path, target)
        # Keep the original main tuple under its existing tests. Source-only
        # registration annotations have separate closure controls below.
        migration = "native/migration.json"
        value = json.loads((self.source / (prepare.MIGRATION_REFERENCE_ROOT + migration)).read_bytes())
        value["migration_target"]["sha256"] = prepare.MIGRATION_CURRENT_PINS["native/migration_target.json"]["sha256"]
        raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
        self.assertEqual(prepare.pin(raw), prepare.MIGRATION_CURRENT_PINS[migration])
        (self.source / migration).write_bytes(raw)

    def test_current_main_and_retained_pairs_supply_exact_original_bytes(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "migration-input", self.base / "migration-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["migration_target_input_relation"]
        self.assertEqual(relation["source_profile"], "main-0d64964")
        for name, expected in prepare.MIGRATION_PRIOR_PINS.items():
            previous = (self.source / (prepare.MIGRATION_REFERENCE_ROOT + name)).read_bytes()
            self.assertEqual((output / name).read_bytes(), previous)
            self.assertEqual(prepare.pin(previous), expected)
            self.assertNotEqual((self.source / name).read_bytes(), previous)
        self.assertEqual(prepare.snapshot(self.source), before)
        for name in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[name])
        for name in prepare.MIGRATION_PRIOR_PINS:
            (self.source / name).write_bytes((output / name).read_bytes())
        _, retained = prepare.historical_migration_target(self.source)
        self.assertEqual(retained["source_profile"], "retained-d3d75c3")

    def test_mixed_unknown_and_changed_reference_pairs_are_refused(self):
        for name in prepare.MIGRATION_PRIOR_PINS:
            path = self.source / name
            current = path.read_bytes()
            reference = self.source / (prepare.MIGRATION_REFERENCE_ROOT + name)
            for changed in (reference.read_bytes(), current + b"\n"):
                with self.subTest(name=name, sha256=hashlib.sha256(changed).hexdigest()):
                    path.write_bytes(changed)
                    try:
                        with self.assertRaisesRegex(ValueError, "migration source tuple differs"):
                            prepare.historical_migration_target(self.source)
                    finally:
                        path.write_bytes(current)
            old = reference.read_bytes()
            reference.write_bytes(old + b"\n")
            try:
                with self.assertRaisesRegex(ValueError, "original migration fixture changed"):
                    prepare.historical_migration_target(self.source)
            finally:
                reference.write_bytes(old)

    def test_modes_missing_pair_and_relabelled_receipt_are_refused(self):
        for name in prepare.MIGRATION_PRIOR_PINS:
            path = self.source / name
            path.chmod(0o600)
            try:
                with self.assertRaises(ValueError):
                    prepare.historical_migration_target(self.source)
            finally:
                path.chmod(0o644)
        path = self.source / "native/migration_target.json"
        raw = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "source pair is incomplete"):
            prepare.historical_migration_target(self.source)
        path.write_bytes(raw)
        path.chmod(0o644)
        output, evidence = self.base / "migration-input", self.base / "migration-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        receipt = json.loads(path.read_bytes())
        receipt["migration_target_input_relation"]["historical_pass_relabelled"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)


class RuntimeReferenceInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        names = [prepare.RUNTIME_REFERENCE_PROFILE]
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            names.extend((name, prepare.RUNTIME_REFERENCE_ROOT + name))
        for name in names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        # The preceding pending-owner tuple remains independently exercised.
        mapping = json.loads((self.source / prepare.RUNTIME_REFERENCE_MAP).read_bytes())
        for name, row in mapping["profiles"]["runtime-reference-pending-owner"]["files"].items():
            raw = (self.source / (prepare.RUNTIME_REFERENCE_ROOT + name)).read_bytes()
            for edit in row["edits"]:
                self.assertEqual(raw.count(edit["historical"].encode()), edit["count"])
                raw = raw.replace(edit["historical"].encode(), edit["current"].encode())
            self.assertEqual(prepare.pin(raw), prepare.RUNTIME_REFERENCE_CURRENT_PINS[name])
            (self.source / name).write_bytes(raw)

    def test_complete_reference_tuple_preserves_current_and_original_sources(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "reference-input", self.base / "reference-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["runtime_reference_input_relation"]
        self.assertEqual(relation["source_profile"], "current-pending-owner")
        self.assertEqual(relation["complete_original_reference_domain"], 131)
        profile = json.loads((self.source / prepare.RUNTIME_REFERENCE_PROFILE).read_bytes())
        for name, expected in prepare.RUNTIME_REFERENCE_PRIOR_PINS.items():
            self.assertEqual(prepare.pin((output / name).read_bytes()), expected)
            self.assertEqual(expected, profile["current_inputs"].get(
                name, profile["original_runtime_files"].get(name)))
            self.assertEqual((output / name).read_bytes(),
                             (self.source / (prepare.RUNTIME_REFERENCE_ROOT + name)).read_bytes())
            self.assertNotEqual((output / name).read_bytes(), (self.source / name).read_bytes())
        self.assertEqual(prepare.snapshot(self.source), before)
        for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[claim])
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            (self.source / name).write_bytes((output / name).read_bytes())
        _, old = prepare.historical_runtime_references(self.source)
        self.assertEqual(old["source_profile"], "retained-reference131")

    def test_every_mixed_or_changed_current_reference_is_refused(self):
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            path = self.source / name
            raw = path.read_bytes()
            original = (self.source / (prepare.RUNTIME_REFERENCE_ROOT + name)).read_bytes()
            for changed in (original, raw + b"\n"):
                with self.subTest(name=name, sha256=hashlib.sha256(changed).hexdigest()):
                    path.write_bytes(changed)
                    try:
                        with self.assertRaisesRegex(ValueError, "runtime reference source tuple differs"):
                            prepare.historical_runtime_references(self.source)
                    finally:
                        path.write_bytes(raw)
            path.chmod(0o755)
            try:
                with self.assertRaisesRegex(ValueError, "runtime reference source tuple differs"):
                    prepare.historical_runtime_references(self.source)
            finally:
                path.chmod(0o644)

    def test_original_authority_fixture_and_partial_tuple_are_refused(self):
        names = [prepare.RUNTIME_REFERENCE_PROFILE]
        names.extend(prepare.RUNTIME_REFERENCE_ROOT + name for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS)
        for name in names:
            path = self.source / name
            raw = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(raw + b"\n")
                try:
                    with self.assertRaises(ValueError):
                        prepare.historical_runtime_references(self.source)
                finally:
                    path.write_bytes(raw)
                path.chmod(0o600)
                try:
                    with self.assertRaises(ValueError):
                        prepare.historical_runtime_references(self.source)
                finally:
                    path.chmod(0o644)
        path = self.source / "src/mcp/runtime/config_tests.rs"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "runtime reference source tuple is incomplete"):
            prepare.historical_runtime_references(self.source)

    def test_reference_receipt_relabelling_and_terminal_drift_are_refused(self):
        output, evidence = self.base / "reference-input", self.base / "reference-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        receipt = json.loads(original)
        receipt["runtime_reference_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)
        target = self.source / "src/mcp/runtime/config.rs"
        target.write_bytes(target.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "runtime reference source tuple differs"):
            prepare.verify_source_map(self.source, output, evidence)


class ClosureReferenceInputControls(unittest.TestCase):
    """Observed closure annotations and provider bytes retain their old domains."""

    def setUp(self):
        RuntimeReferenceInputControls.setUp(self)
        for name in prepare.MIGRATION_PRIOR_PINS:
            for selected in (name, prepare.MIGRATION_REFERENCE_ROOT + name):
                target = self.source / selected
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / selected, target)
        migration = "native/migration.json"
        if prepare.pin((self.source / migration).read_bytes()) == prepare.MIGRATION_HOST_PROCESSES_PINS[migration]:
            original = (ROOT / "authoring/host_processes_public/retained_admission" / migration).read_bytes()
            self.assertEqual(prepare.pin(original), prepare.MIGRATION_CLOSURE_PINS[migration])
            (self.source / migration).write_bytes(original)
        retained, _ = prepare.historical_runtime_main_convergence(ROOT)
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            target = self.source / name
            shutil.copy2(ROOT / name, target)
            if name in retained:
                target.write_bytes(retained[name])

    def test_exact_closure_references_roundtrip_without_production_qualification(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "closure-input", self.base / "closure-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        for key, expected, reference_root, domain in (
                ("migration_target_input_relation", "runtime-closure-1bd43bd",
                 prepare.MIGRATION_REFERENCE_ROOT, prepare.MIGRATION_PRIOR_PINS),
                ("runtime_reference_input_relation", "current-closure-1bd43bd",
                 prepare.RUNTIME_REFERENCE_ROOT, prepare.RUNTIME_REFERENCE_PRIOR_PINS)):
            relation = receipt[key]
            self.assertEqual(relation["source_profile"], expected)
            for name, pin in domain.items():
                self.assertEqual(prepare.pin((output / name).read_bytes()), pin)
                self.assertEqual((output / name).read_bytes(),
                                 (self.source / (reference_root + name)).read_bytes())
            for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
                self.assertFalse(relation[claim])
        self.assertEqual(prepare.snapshot(self.source), before)
        original = json.loads((output / "native/migration.json").read_bytes())
        current = json.loads((self.source / "native/migration.json").read_bytes())
        self.assertEqual(len(current["legacy_tool_handlers"]), 125)
        for old, new in zip(original["legacy_tool_handlers"], current["legacy_tool_handlers"]):
            self.assertEqual({key: new[key] for key in old}, old)
            self.assertEqual(new["status"], "not_ported")
            self.assertIsNone(new["native_owner"])

    def test_mixed_original_reference_members_bytes_and_modes_are_refused(self):
        for reader, reference_root, domain in (
                (prepare.historical_migration_target, prepare.MIGRATION_REFERENCE_ROOT,
                 prepare.MIGRATION_PRIOR_PINS),
                (prepare.historical_runtime_references, prepare.RUNTIME_REFERENCE_ROOT,
                 prepare.RUNTIME_REFERENCE_PRIOR_PINS)):
            for name in domain:
                path = self.source / name
                raw = path.read_bytes()
                for replacement in ((self.source / (reference_root + name)).read_bytes(), raw + b"\n"):
                    try:
                        path.write_bytes(replacement)
                        with self.subTest(reader=reader.__name__, path=name), self.assertRaises(ValueError):
                            reader(self.source)
                    finally:
                        path.write_bytes(raw)
                try:
                    path.chmod(0o600)
                    with self.subTest(mode=name), self.assertRaises(ValueError):
                        reader(self.source)
                finally:
                    path.chmod(0o644)

    def test_reference_relation_and_its_endpoint_cannot_self_authorize_changes(self):
        path = self.source / prepare.RUNTIME_REFERENCE_MAP
        original = path.read_bytes()
        mapping = json.loads(original)
        name = "src/mcp/hia_provider.rs"
        provider = self.source / name
        changed = provider.read_bytes() + b"\n"
        provider.write_bytes(changed)
        row = mapping["profiles"]["runtime-reference-closure-1bd43bd"]["files"][name]
        row["current"] = {**prepare.pin(changed), "mode": 0o644}
        row["edits"][-1]["current"] += "\n"
        path.write_text(json.dumps(mapping))
        with self.assertRaisesRegex(ValueError, "complete reviewed runtime reference relation changed"):
            prepare.historical_runtime_references(self.source)

    def test_source_registration_cannot_claim_production_or_public_qualification(self):
        path = self.source / "native/migration.json"
        original = path.read_bytes()
        for field in ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified"):
            value = json.loads(original)
            value[field] = True
            path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
            with self.subTest(field=field), self.assertRaises(ValueError):
                prepare.historical_migration_target(self.source)
        value = json.loads(original)
        next(row for row in value["legacy_tool_handlers"] if row["source_registered"])[
            "source_registration"]["public_qualified"] = True
        path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
        with self.assertRaises(ValueError):
            prepare.historical_migration_target(self.source)


class HostProcessesMigrationInputControls(unittest.TestCase):
    """The new registration tuple has no authority to change replacement claims."""

    def setUp(self):
        HistoricalInputControls.setUp(self)
        for name in prepare.MIGRATION_PRIOR_PINS:
            for selected in (name, prepare.MIGRATION_REFERENCE_ROOT + name):
                target = self.source / selected
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / selected, target)
            self.assertEqual(prepare.pin((self.source / name).read_bytes()),
                             prepare.MIGRATION_HOST_PROCESSES_PINS[name])

    def test_current_registration_retains_the_complete_original_production_obligations(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "host-processes-input", self.base / "host-processes-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["migration_target_input_relation"]
        self.assertEqual(relation["source_profile"], "public-host-processes-v1")
        for name, expected in prepare.MIGRATION_PRIOR_PINS.items():
            self.assertEqual(prepare.pin((output / name).read_bytes()), expected)
            self.assertEqual((output / name).read_bytes(),
                             (self.source / (prepare.MIGRATION_REFERENCE_ROOT + name)).read_bytes())
        value = json.loads((self.source / "native/migration.json").read_bytes())
        registration = value["current_source_registration"]
        self.assertEqual(registration, prepare.HOST_PROCESSES_SOURCE_REGISTRATION)
        self.assertEqual((registration["declaration_count"], registration["source_registered_route_count"],
                          registration["source_unregistered_route_count"]), (136, 36, 100))
        original = json.loads((output / "native/migration.json").read_bytes())
        self.assertEqual(len(value["legacy_tool_handlers"]), 125)
        for old, new in zip(original["legacy_tool_handlers"], value["legacy_tool_handlers"]):
            self.assertEqual({key: new[key] for key in old}, old)
            self.assertEqual(new["status"], "not_ported")
            self.assertIsNone(new["native_owner"])
        host = next(row for row in value["legacy_tool_handlers"] if row["name"] == "host_processes")
        self.assertTrue(host["source_registered"])
        self.assertEqual(host["source_registration"]["owner_slot"], 126)
        self.assertEqual(host["source_registration"]["tool_selector"], 44)
        self.assertFalse(host["source_registration"]["public_qualified"])
        for name in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[name])
        self.assertEqual(prepare.snapshot(self.source), before)

    def test_annotation_qualification_drift_and_mixed_historical_inputs_are_refused(self):
        path = self.source / "native/migration.json"
        original = path.read_bytes()
        candidates = [original + b"\n", (self.source / (prepare.MIGRATION_REFERENCE_ROOT + "native/migration.json")).read_bytes()]
        for field in ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified"):
            value = json.loads(original)
            value[field] = True
            candidates.append((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
        value = json.loads(original)
        value["current_source_registration"]["source_registered_route_count"] = 136
        candidates.append((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
        value = json.loads(original)
        next(row for row in value["legacy_tool_handlers"] if row["name"] == "host_processes")["source_registration"]["public_qualified"] = True
        candidates.append((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
        for changed in candidates:
            try:
                path.write_bytes(changed)
                with self.subTest(identity=prepare.pin(changed)), self.assertRaises(ValueError):
                    prepare.historical_migration_target(self.source)
            finally:
                path.write_bytes(original)
        for name in prepare.MIGRATION_HOST_PROCESSES_PINS:
            path = self.source / name
            try:
                path.chmod(0o600)
                with self.subTest(mode=name), self.assertRaises(ValueError):
                    prepare.historical_migration_target(self.source)
            finally:
                path.chmod(0o644)
        prepare.historical_migration_target(self.source)

    def test_current_registration_receipt_cannot_relabel_historical_success(self):
        output, evidence = self.base / "host-processes-input", self.base / "host-processes-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        for field in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            value = json.loads(original)
            value["migration_target_input_relation"][field] = True
            path.write_text(json.dumps(value))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "source-map current identity changed"):
                prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)
        prepare.verify_source_map(self.source, output, evidence)


class HistoricalReaderDiagnosticControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-reader-diagnostic-")
        self.addCleanup(self.temp.cleanup)
        self.evidence = Path(self.temp.name)
        self.path = self.evidence / "historical-reader.stderr"

    def test_original_failure_is_visible_with_full_retained_identity(self):
        raw = b"ValueError: complete current native domain changed\n"
        self.path.write_bytes(raw)
        message = prepare.historical_reader_failure(self.evidence, 23)
        self.assertIn("exit 23", message)
        self.assertIn(raw.decode(), message)
        self.assertIn(hashlib.sha256(raw).hexdigest(), message)
        self.assertIn(str(self.path), message)
        self.assertEqual(self.path.read_bytes(), raw)

    def test_large_failure_is_bounded_without_changing_the_retained_bytes(self):
        raw = b"omitted-prefix\n" + b"x" * 20000 + b"\xff terminal failure\n"
        self.path.write_bytes(raw)
        message = prepare.historical_reader_failure(self.evidence, 1)
        self.assertNotIn("omitted-prefix", message)
        self.assertIn("showing the final 16384 bytes", message)
        self.assertIn("terminal failure", message)
        self.assertIn(hashlib.sha256(raw).hexdigest(), message)
        self.assertLess(len(message), 17000)
        self.assertEqual(self.path.read_bytes(), raw)

    def test_diagnostic_does_not_follow_an_unrelated_file(self):
        target = self.evidence / "other.stderr"
        target.write_bytes(b"other log")
        self.path.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "ordinary source file required"):
            prepare.historical_reader_failure(self.evidence, 1)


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


if __name__ == "__main__":
    unittest.main()
