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
                     prepare.HELPER_PRODUCT_MAP, prepare.FUSION_PRODUCT_MAP, prepare.JOINT_PRODUCT_MAP,
                     *product["files"], *helper["files"], *prepare.JOINT_EXTRA_INPUTS,
                     prepare.CATALOG, prepare.CATALOG_REFERENCE,
                     prepare.CATALOG_TESTS, prepare.CATALOG_TESTS_REFERENCE,
                     prepare.SCOPED_PROOF_MAP,
                     *json.loads((ROOT / prepare.SCOPED_PROOF_MAP).read_bytes())["files"]]:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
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



class ScopedProofInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)

    def test_current_binding_and_all_historical_bytes_are_separate(self):
        before = prepare.snapshot(self.source)
        restored, relation = prepare.historical_scoped_proofs(self.source)
        self.assertEqual(relation["source_profile"], "installation-bound-current")
        self.assertEqual(set(restored), {"src/mcp/hia_provider.rs",
            "src/mcp/hia_provider_tests.rs", "src/mcp/hia_scoped_proof_fixture.json"})
        self.assertIn(b"proof-native-selection.v1", (self.source / "src/mcp/hia_provider.rs").read_bytes())
        self.assertNotIn(b"proof-native-selection.v1", restored["src/mcp/hia_provider.rs"])
        output, evidence = self.base / "proof-input", self.base / "proof-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(receipt["scoped_proof_input_relation"], relation)
        for name, previous in restored.items():
            self.assertEqual((output / name).read_bytes(), previous)
            self.assertNotEqual((self.source / name).read_bytes(), previous)
        self.assertTrue(relation["historical_admission_only"])
        for name in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[name])

    def test_complete_retained_tuple_keeps_its_original_identity(self):
        restored, _ = prepare.historical_scoped_proofs(self.source)
        for name, previous in restored.items():
            (self.source / name).write_bytes(previous)
        again, relation = prepare.historical_scoped_proofs(self.source)
        self.assertEqual(again, restored)
        self.assertEqual(relation["source_profile"], "retained-5171da5")
        self.assertEqual(relation["current_binding_source_commit"],
                         "5171da56e656575880b914be2e50e2716ffd6111")
        self.assertEqual(relation["relation_current_binding_source_commit"],
                         "5bd5434015f94ac19bf2860bfc78f625914dc1fe")

    def test_every_mixed_or_unknown_proof_source_is_refused_before_copy(self):
        restored, _ = prepare.historical_scoped_proofs(self.source)
        for name, previous in restored.items():
            path = self.source / name
            current = path.read_bytes()
            for mutation in (previous, current + b"\n"):
                with self.subTest(name=name, mutation="retained" if mutation == previous else "unknown"):
                    path.write_bytes(mutation)
                    output, evidence = self.base / "refused-input", self.base / "refused-mapping"
                    with self.assertRaisesRegex(ValueError, "scoped-proof tuple"):
                        prepare.normalize_source(self.source, output, evidence)
                    self.assertFalse(output.exists())
                    self.assertFalse(evidence.exists())
                    path.write_bytes(current)

    def test_scoped_proof_modes_and_redirected_files_are_refused(self):
        relation = json.loads((self.source / prepare.SCOPED_PROOF_MAP).read_bytes())
        for name in relation["files"]:
            path = self.source / name
            raw = path.read_bytes()
            path.chmod(0o600)
            with self.subTest(name=name, kind="mode"):
                with self.assertRaisesRegex(ValueError, "scoped-proof tuple"):
                    prepare.historical_scoped_proofs(self.source)
            path.chmod(0o644)
            target = self.base / "redirected-proof"
            target.write_bytes(raw)
            path.unlink()
            path.symlink_to(target)
            with self.subTest(name=name, kind="symlink"):
                with self.assertRaisesRegex(ValueError, "ordinary source"):
                    prepare.historical_scoped_proofs(self.source)
            path.unlink()
            path.write_bytes(raw)

    def test_source_and_self_described_proof_relation_cannot_change_together(self):
        path = self.source / "src/mcp/hia_provider.rs"
        changed = path.read_bytes() + b"\n// unreviewed provider\n"
        path.write_bytes(changed)
        map_path = self.source / prepare.SCOPED_PROOF_MAP
        relation = json.loads(map_path.read_bytes())
        relation["files"]["src/mcp/hia_provider.rs"]["current"] = {**prepare.pin(changed), "mode": 0o644}
        map_path.write_text(json.dumps(relation))
        with self.assertRaisesRegex(ValueError, "complete scoped-proof input relation changed"):
            prepare.historical_scoped_proofs(self.source)

    def test_proof_receipt_relabelling_and_retained_byte_drift_are_refused(self):
        output, evidence = self.base / "proof-input", self.base / "proof-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        receipt = json.loads(original)
        receipt["scoped_proof_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)
        target = output / "src/mcp/hia_provider.rs"
        target.write_bytes(target.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "inventory changed"):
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

# Complete actual documentation bytes for the original sparse checkout tests.
# Every decoded byte, mode and Git blob is checked against the frozen relation.
FUSION_DOC_FIXTURES = {
    "docs/PERSISTENT_TERMINALS.md": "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",
    "docs/PTY_AUDIT_EXECUTOR.md": "H4sIAAAAAAACA21WS2/jNhC+81cQyNV2gQI99bQNCjSHLYLd3mOaHFncUKR2SMVRfn2/IanE2eSUSCLn8T1mfKPvibPPhWLRhXjy0QRtFueLpmeyS/EpKvXfSHp+O3icy/qQi+Fy3LWHC/tCeDDRtRc2pExHzWkplPXM9OTTksOq2URVRvKsfazB5IpN0xxIcvXcZp4puqydZ7IF1/AFt7TJa7Qjp4hgvcDEB/W3sWO/o62J+mIQY0hc78ycLOW8v3hH+kc69RQTKnuu2a9jDj6Qkpctc+JVnwyzR/MHDRgy1eBZJ2sXZnIaHWaJLKnoGQj5eNa//7HPZFN0imlKhfS3+1t9WtyZykF/Qb/Su8PtChzjxRKchGBC2VSjzyuqe20SH5mMa7VRMKteIuNvIVfDcQoBgS6JHw9K/ZXK+ApiTBc9yj2ES5dIbqeHJQBU0DIb6YGeKv+pNnEKyT5KE3NKoTat2nemYnzMurbP/ty0YoW2nR5TLjudAbSwCEBi8WXdoVZBxLRDxU94NNO8q31kYm+Cf0EFpxU6qck2XUxLBoc++jzWjEi0IJ9b2JwCbWyfKl6iKN2RFjB8XGpGXUWKuLcmWgpBupKj1jSwRrBdg/ecHlJFVBxTLpEgVyCEPJsCfZXRlHfR/2ySDMLLWhEmt0/DsNWGgipeFXO14GKoyTrnrTfp+vZN/oPxYWGkbmDXDFdYP4LLQJDRhHJ3KhPMWOX8ALUmRgFHoXEwIVNz4yPRLGdKmlC0xbnC67GdODRnv6p2c0o6gZmnhmDvZQGztZhsJmodXQmF/eSLf0LAO/RHzImbKEFarWJjTez120drdaggaQsYz+QO+t/00Tq7bt3NsP6l6wrp0OEIoMqq7Uj2UaiU+0+IpdTNjf5GZ+7izDbNpNQRsyA/yLBqCEKAkArno3iOrZeO4Ziuu/mTOVmHXCUealJNTQaagY033MYUXAMOKgnvR0+pahBIfu1IdWCaIaQwgXPwPOUmw1Jf9zK6nngRrcXXCtrA2MlZ9TYh9iANd2gYwAEoa4HP4KfS3ZuppIlbuc5ThN7JP+KhVuCrPZCjeuNT/zUJyseB0wvFK5/VkQJgw6qkfrwG+474veK3OdKBMAwVyG0jM9CfCFVTkFG4ZNGXGvxzgX20cU7Ybg7NixVZY+Y1KCNyM96epjpXov7+/R8NSTQIIJcvDizhX6G4AZfbSunId0lcba1f+NuEvYGmJNG7odPsvc2j5qfGY8PMxx9ktz24+6D4Oj5l1ssc6SOjYrRq9OaHFRqu3ns/MWTiX1kbMapX4TTX5vi246oXhHYUgjGNLQGgAdxzBbDPCSjgE8pu79R7SSHCSdbRQKZyMyXshDp6QGTzO+AIZLYR8+mS15u9uofqFj7oOwzoLkU1B2NxAmVeIA/jMO7xiJ8gXYP9Yke5MVN3YqM+nvd5hcOndmSnkPQneK5oRrcvaS+O/np7/wFWWcPRdpW+wsX0cwFc+/6Tpv4YENaxJUDDEgrCE05gS/kQULbMVKlWtID2RB2Vo+c5eIsQGI/EEgFTzgzoQm3LqWUGL26xHXSsPugNSpoMAPbNrX28Yt0CEbzLaWFg1mKo/wF24VjKDgoAAA==",
    "docs/REQUEST_AUDIT_DIAGNOSTIC_WRITER.md": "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",
    "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json": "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"
}


def fusion_documentation_fixture(name, relation):
    import base64, gzip, io
    expected = relation["files"][name]["current"]
    prepare.require(name in prepare.FUSION_DOCS and expected["bytes"] <= 1 << 20,
                    "bounded frozen documentation fixture required")
    compressed = base64.b64decode(FUSION_DOC_FIXTURES[name], validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        raw = stream.read(expected["bytes"] + 1)
        prepare.require(len(raw) == expected["bytes"] and not stream.read(1),
                        "complete documentation fixture byte bound differs")
    prepare.require({**prepare.pin(raw), "mode": 0o644} == expected,
                    "complete documentation fixture differs from frozen Git bytes")
    return raw



class CompleteFusionProductInputControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-fusion-complete-relation-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.relation = json.loads((ROOT / prepare.FUSION_PRODUCT_MAP).read_bytes())
        workflow = json.loads((ROOT / prepare.MAP).read_bytes())
        helper = json.loads((ROOT / prepare.HELPER_PRODUCT_MAP).read_bytes())
        names = {*self.relation["files"], *workflow["files"], *helper["files"], prepare.MAP,
                 prepare.PRODUCT_MAP, prepare.HELPER_PRODUCT_MAP, prepare.FUSION_PRODUCT_MAP, prepare.SELF}
        for name in sorted(names):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if name in prepare.FUSION_DOCS and not (ROOT / name).exists():
                target.write_bytes(fusion_documentation_fixture(name, self.relation))
                target.chmod(0o644)
            else:
                shutil.copy2(ROOT / name, target)
        self.current = {name: (self.source / name).read_bytes() for name in self.relation["files"]}

    def inverse(self):
        return prepare.fusion_projection(self.source)

    def test_documentation_fixtures_match_all_complete_frozen_current_bytes(self):
        self.assertEqual(set(FUSION_DOC_FIXTURES), set(prepare.FUSION_DOCS))
        for name in prepare.FUSION_DOCS:
            self.assertEqual(fusion_documentation_fixture(name, self.relation), self.current[name])

    def test_complete_39_inverse_matches_exact_native_boundary_before_original_inverse(self):
        before = prepare.snapshot(self.source)
        inverse, receipt = self.inverse()
        self.assertEqual(len(inverse), 35)
        self.assertEqual(receipt["profile"], "complete-fusion-39")
        self.assertEqual(receipt["observed_member_count"], 39)
        self.assertTrue(receipt["excluded_documentation_observed"])
        self.assertTrue(receipt["complete_forward_and_inverse_checked"])
        self.assertEqual(sum(value is None for value in inverse.values()), 12)
        for name, value in inverse.items():
            expected = self.relation["files"][name]["native"]
            self.assertEqual({**prepare.pin(value), "mode": 0o644} if value is not None else None, expected)
        products, relation = prepare.historical_products(self.source)
        self.assertEqual(relation["source_pair"], "fusion-c304650-via-native-491884")
        self.assertEqual(relation["native_boundary_relation"]["source_pair"], "frozen-current-9d6f0f2")
        self.assertEqual(relation["historical_input_commit"], "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62")
        self.assertEqual(set(products), {"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"})
        self.assertEqual(prepare.snapshot(self.source), before)
        for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[claim])

    def test_original_35_domain_explicitly_excludes_all_four_documentation_members(self):
        for name in prepare.FUSION_DOCS:
            (self.source / name).unlink()
        inverse, receipt = self.inverse()
        self.assertEqual(len(inverse), 35)
        self.assertEqual(receipt["profile"], "original-domain-fusion-35")
        self.assertEqual(receipt["observed_member_count"], 35)
        self.assertFalse(receipt["excluded_documentation_observed"])
        self.assertEqual(set(receipt["excluded_original_domain"]), set(prepare.FUSION_DOCS))
        self.assertTrue(set(prepare.FUSION_DOCS).isdisjoint(receipt["observed_members"]))

    def test_each_partial_fusion_member_is_refused_before_legacy_fallback(self):
        inverse, _ = self.inverse()
        for name, previous in inverse.items():
            with self.subTest(name=name):
                target = self.source / name
                if previous is None:
                    target.unlink()
                else:
                    target.write_bytes(previous)
                try:
                    with self.assertRaises(ValueError):
                        prepare.historical_products(self.source)
                finally:
                    target.write_bytes(self.current[name])
                    target.chmod(0o644)

    def test_each_unknown_member_or_mode_refuses_complete_tuple(self):
        for name in self.relation["files"]:
            target = self.source / name
            with self.subTest(name=name, change="bytes"):
                target.write_bytes(self.current[name] + b"\n// unknown fusion member\n")
                with self.assertRaises(ValueError):
                    self.inverse()
                target.write_bytes(self.current[name])
            with self.subTest(name=name, change="mode"):
                target.chmod(0o600)
                try:
                    with self.assertRaises(ValueError):
                        self.inverse()
                finally:
                    target.chmod(0o644)

    def test_each_partial_documentation_profile_refuses(self):
        for name in prepare.FUSION_DOCS:
            with self.subTest(name=name):
                target = self.source / name
                target.unlink()
                try:
                    with self.assertRaisesRegex(ValueError, "part of its excluded documentation tuple"):
                        self.inverse()
                finally:
                    target.write_bytes(self.current[name])
                    target.chmod(0o644)

    def test_product_and_self_described_relation_cannot_change_together(self):
        name = "src/mcp/runtime/jobs.rs"
        changed = self.current[name] + b"\n// unreviewed fusion tuple\n"
        (self.source / name).write_bytes(changed)
        self.relation["files"][name]["current"] = {**prepare.pin(changed), "mode": 0o644}
        self.relation["files"][name]["native_to_current_edits"] = []
        (self.source / prepare.FUSION_PRODUCT_MAP).write_text(json.dumps(self.relation))
        with self.assertRaisesRegex(ValueError, "complete frozen fusion relation changed"):
            prepare.historical_products(self.source)

    def test_complete_projection_removes_only_declared_new_files_in_private_output(self):
        before = prepare.snapshot(self.source)
        inverse, _ = self.inverse()
        products, _ = prepare.historical_products(self.source)
        output, evidence = self.base / "historical", self.base / "evidence"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(len(prepare.snapshot(output)), len(before) - 12)
        for name, previous in inverse.items():
            target = output / name
            if previous is None:
                self.assertFalse(target.exists())
            else:
                self.assertEqual(target.read_bytes(), products.get(name, previous))
        self.assertTrue(all(not (output / name).exists() for name in prepare.FUSION_DOCS))
        retained, relation = prepare.historical_products(output)
        legacy = json.loads((self.source / prepare.PRODUCT_MAP).read_bytes())
        self.assertEqual(set(retained), set(legacy["files"]))
        self.assertEqual(retained, {name: products[name] for name in legacy["files"]})
        self.assertIsNone(relation["current_product_source_commit"])
        self.assertEqual(relation["native_boundary_relation"]["source_pair"], "retained-6a4b29a")
        self.assertFalse(relation["fusion_input_relation"]["complete_forward_and_inverse_checked"])

    def test_deleted_member_cannot_reappear_in_private_projection(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        prepare.normalize_source(self.source, output, evidence)
        target = output / "src/mcp/runtime/jobs_inventory_capture.rs"
        target.write_bytes(self.current["src/mcp/runtime/jobs_inventory_capture.rs"])
        with self.assertRaisesRegex(ValueError, "source-map complete inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)

    def test_any_current_or_excluded_documentation_drift_is_refused_at_terminal_readback(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        prepare.normalize_source(self.source, output, evidence)
        for name in ("src/mcp/runtime/jobs_inventory_capture.rs", "docs/PERSISTENT_TERMINALS.md"):
            with self.subTest(name=name):
                target = self.source / name
                target.write_bytes(self.current[name] + b"\nchanged after admission\n")
                try:
                    with self.assertRaises(ValueError):
                        prepare.verify_source_map(self.source, output, evidence)
                finally:
                    target.write_bytes(self.current[name])

    def test_receipt_cannot_claim_unobserved_docs_or_product_qualification(self):
        output, evidence = self.base / "historical", self.base / "evidence"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        for field, value in (("current_product_qualified", True), ("profile", "unqualified-substitute")):
            receipt = json.loads(original)
            receipt["product_input_relation"]["fusion_input_relation"][field] = value
            path.write_text(json.dumps(receipt))
            with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
                prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)

    def test_symlink_ancestor_and_hardlink_members_are_refused(self):
        target = self.source / "src/mcp/runtime/jobs.rs"
        alias = self.base / "linked-member.rs"
        os.link(target, alias)
        try:
            with self.assertRaisesRegex(ValueError, "ordinary bounded fusion member"):
                self.inverse()
        finally:
            alias.unlink()
        parent = target.parent
        renamed = parent.with_name("runtime-original")
        parent.rename(renamed)
        parent.symlink_to(renamed, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            self.inverse()

    def test_held_file_fd_detects_content_change_during_its_complete_read(self):
        from unittest import mock
        target = self.source / "src/mcp/runtime/jobs.rs"
        inode = target.stat().st_ino
        original_fstat = os.fstat
        calls = 0
        def changing(descriptor):
            nonlocal calls
            info = original_fstat(descriptor)
            if info.st_ino == inode:
                calls += 1
                if calls == 2:
                    target.write_bytes(self.current["src/mcp/runtime/jobs.rs"] + b"\nchanged\n")
                    return original_fstat(descriptor)
            return info
        with mock.patch.object(prepare.os, "fstat", side_effect=changing):
            with self.assertRaisesRegex(ValueError, "fusion member changed during complete read"):
                prepare.fusion_regular(self.source, "src/mcp/runtime/jobs.rs")
        self.assertGreaterEqual(calls, 2)

    def test_held_directory_fd_detects_parent_swap_even_when_old_leaf_is_unchanged(self):
        from unittest import mock
        target = self.source / "src/mcp/runtime/jobs.rs"
        inode = target.stat().st_ino
        original_fstat = os.fstat
        changed = False
        def swapping(descriptor):
            nonlocal changed
            info = original_fstat(descriptor)
            if info.st_ino == inode and not changed:
                changed = True
                parent = target.parent
                parent.rename(parent.with_name("runtime-retained"))
                parent.mkdir()
                target.write_bytes(self.current["src/mcp/runtime/jobs.rs"])
            return info
        with mock.patch.object(prepare.os, "fstat", side_effect=swapping):
            with self.assertRaisesRegex(ValueError, "fusion ancestor"):
                prepare.fusion_regular(self.source, "src/mcp/runtime/jobs.rs")
        self.assertTrue(changed)


class FusionProductInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.fusion = json.loads((self.source / prepare.FUSION_PRODUCT_MAP).read_bytes())
        self.original = {}
        for name, row in self.fusion["files"].items():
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

    def test_complete_fusion_tuple_preserves_original_bytes_modes_and_scope(self):
        before = prepare.snapshot(self.source)
        restored, relation = prepare.historical_products(self.source)
        self.assertEqual(restored, self.original)
        self.assertEqual(relation["source_pair"], "frozen-current-e842026")
        self.assertEqual(relation["current_product_source_commit"],
                         "e842026c51466fbdd19ae55c7a6212119f4a764d")
        self.assertEqual(set(relation["complete_source_tuple"]), set(self.original))
        self.assertTrue(relation["historical_admission_only"])
        for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[claim])
        output, evidence = self.base / "fusion-historical-input", self.base / "fusion-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        for name, previous in self.original.items():
            self.assertEqual((output / name).read_bytes(), previous)
            self.assertEqual((output / name).stat().st_mode & 0o777,
                             self.fusion["files"][name]["historical_input"]["mode"])

    def test_mixed_helper_and_fusion_tuple_is_refused(self):
        helper = json.loads((self.source / prepare.HELPER_PRODUCT_MAP).read_bytes())
        for name, row in helper["files"].items():
            if row["current"] == self.fusion["files"][name]["current"]:
                continue
            target = self.source / name
            current = target.read_bytes()
            previous = self.original[name]
            for edit in row["edits"]:
                previous = previous.replace(edit["historical"].encode(), edit["current"].encode())
            target.write_bytes(previous)
            try:
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                    prepare.historical_products(self.source)
            finally:
                target.write_bytes(current)

    def test_unknown_fusion_bytes_or_mode_are_refused(self):
        for name in self.original:
            target = self.source / name
            current, mode = target.read_bytes(), target.stat().st_mode & 0o777
            target.write_bytes(current + b"\n// unreviewed fusion source\n")
            with self.subTest(name=name, change="bytes"), self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                prepare.historical_products(self.source)
            target.write_bytes(current)
            target.chmod(0o600)
            try:
                with self.subTest(name=name, change="mode"), self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                    prepare.historical_products(self.source)
            finally:
                target.chmod(mode)

    def test_fusion_source_and_self_described_relation_cannot_change_together(self):
        name = "src/mcp/runtime/jobs.rs"
        target = self.source / name
        changed = target.read_bytes() + b"\n// unreviewed publication\n"
        target.write_bytes(changed)
        row = self.fusion["files"][name]
        row["current"] = {**prepare.pin(changed), "mode": target.stat().st_mode & 0o777}
        row["edits"] = [{"historical": self.original[name].decode(),
                         "current": changed.decode(), "count": 1}]
        (self.source / prepare.FUSION_PRODUCT_MAP).write_text(json.dumps(self.fusion))
        with self.assertRaisesRegex(ValueError, "complete frozen fusion input relation changed"):
            prepare.historical_products(self.source)

    def test_fusion_terminal_readback_refuses_drift_and_relabelling(self):
        output, evidence = self.base / "fusion-historical-input", self.base / "fusion-mapping"
        prepare.normalize_source(self.source, output, evidence)
        target = self.source / "src/mcp/server.rs"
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



class JointProductInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.joint = json.loads((self.source / prepare.JOINT_PRODUCT_MAP).read_bytes())
        self.original = {}
        for name, row in self.joint["files"].items():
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

    def test_all_seven_joint_inputs_preserve_the_original_reference_domain(self):
        before = prepare.snapshot(self.source)
        restored, relation = prepare.historical_products(self.source)
        self.assertEqual(restored, self.original)
        self.assertEqual(len(restored), 7)
        self.assertEqual(set(relation["complete_source_tuple"]), set(self.original))
        self.assertEqual(relation["source_pair"], "frozen-current-482afde")
        self.assertEqual(relation["historical_input_commit"], "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62")
        self.assertTrue(relation["historical_admission_only"])
        for name in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[name])
        output, evidence = self.base / "joint-historical-input", self.base / "joint-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        for name, raw in self.original.items():
            self.assertEqual((output / name).read_bytes(), raw)
            self.assertEqual((output / name).stat().st_mode & 0o777,
                             self.joint["files"][name]["historical_input"]["mode"])

    def test_each_mixed_or_unknown_joint_byte_and_mode_is_refused(self):
        for name, old in self.original.items():
            target = self.source / name
            current, mode = target.read_bytes(), target.stat().st_mode & 0o777
            for raw in (old, current + b"\n// unreviewed joint input\n"):
                with self.subTest(name=name, change="bytes"):
                    target.write_bytes(raw)
                    with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                        prepare.historical_products(self.source)
                    target.write_bytes(current)
            target.chmod(0o600)
            try:
                with self.subTest(name=name, change="mode"), self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                    prepare.historical_products(self.source)
            finally:
                target.chmod(mode)

    def test_joint_inputs_cannot_fall_back_to_a_smaller_helper_relation(self):
        helper = json.loads((self.source / prepare.HELPER_PRODUCT_MAP).read_bytes())
        for name, row in helper["files"].items():
            raw = self.original[name]
            for edit in row["edits"]:
                raw = raw.replace(edit["historical"].encode(), edit["current"].encode())
            (self.source / name).write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.historical_products(self.source)

    def test_joint_source_and_its_self_described_relation_cannot_change_together(self):
        name = "src/mcp/hia_tool_catalog.json"
        target = self.source / name
        changed = target.read_bytes() + b"\n"
        target.write_bytes(changed)
        row = self.joint["files"][name]
        row["current"] = {**prepare.pin(changed), "mode": target.stat().st_mode & 0o777}
        row["edits"] = [{"historical": self.original[name].decode(),
                         "current": changed.decode(), "count": 1}]
        (self.source / prepare.JOINT_PRODUCT_MAP).write_text(json.dumps(self.joint))
        with self.assertRaisesRegex(ValueError, "complete frozen joint input relation changed"):
            prepare.historical_products(self.source)

    def test_joint_terminal_source_drift_and_qualification_relabelling_are_refused(self):
        output, evidence = self.base / "joint-historical-input", self.base / "joint-mapping"
        prepare.normalize_source(self.source, output, evidence)
        target = self.source / "src/main.rs"
        current = target.read_bytes()
        target.write_bytes(current + b"\n")
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.verify_source_map(self.source, output, evidence)
        target.write_bytes(current)
        path = evidence / "source-map.json"
        receipt = json.loads(path.read_bytes())
        receipt["product_input_relation"]["current_product_qualified"] = True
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


if __name__ == "__main__":
    unittest.main()
