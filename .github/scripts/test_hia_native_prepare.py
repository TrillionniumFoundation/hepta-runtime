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
                     prepare.HELPER_PRODUCT_MAP, prepare.AUDIT_PRODUCT_MAP, prepare.OWNER_LOSS_PRODUCT_MAP,
                     *product["files"], *helper["files"],
                     prepare.CATALOG, prepare.CATALOG_REFERENCE, prepare.CATALOG_SUCCESSOR_MAP,
                     prepare.CATALOG_TESTS, prepare.CATALOG_TESTS_REFERENCE]:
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
        if prepare.pin((self.source / prepare.CATALOG).read_bytes())["sha256"] == prepare.CATALOG_SUCCESSOR_PIN["sha256"]:
            # Keep all seven original assertions on their complete native pair.
            _, retained, _ = prepare.current_catalog_inputs(self.source)
            for name, raw in retained.items():
                (self.source / name).write_bytes(raw)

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


class SuccessorCatalogInputControls(unittest.TestCase):
    """The complete runtime-session pair has its own explicit input relation."""

    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.current = {name: (self.source / name).read_bytes()
                        for name in (prepare.CATALOG, prepare.CATALOG_TESTS)}
        self.historical, self.retained, _ = prepare.current_catalog_inputs(self.source)

    def test_complete_current_pair_restores_both_retained_stages_without_relabelling(self):
        before = prepare.snapshot(self.source)
        historical, retained, relation = prepare.current_catalog_inputs(self.source)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(historical, self.historical)
        self.assertEqual(retained, self.retained)
        self.assertEqual(relation["source_profile"], "runtime-session-catalog-v1")
        self.assertEqual(relation["source_relation"], prepare.CATALOG_SUCCESSOR_MAP_PIN)
        self.assertEqual(relation["current_catalog"], prepare.CATALOG_SUCCESSOR_PIN)
        self.assertEqual(relation["current_contract_controls"], prepare.CATALOG_SUCCESSOR_TESTS_PIN)
        self.assertEqual(relation["retained_native_catalog"], prepare.CATALOG_CURRENT_PIN)
        self.assertEqual(relation["retained_native_contract_controls"], prepare.CATALOG_TESTS_CURRENT_PIN)
        self.assertEqual(relation["only_catalog_difference"], "/transport/protocol")
        self.assertTrue(relation["complete_two_stage_inverses_checked"])
        for flag in ("current_product_qualified", "current_workflow_qualified",
                     "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[flag])
        output, evidence = self.base / "successor-catalog-input", self.base / "successor-catalog-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        for name, raw in self.current.items():
            self.assertEqual((self.source / name).read_bytes(), raw)
            self.assertEqual((output / name).read_bytes(), historical[name])

    def test_all_six_mixed_complete_catalog_control_pairs_are_refused(self):
        profiles = (self.current, self.retained, self.historical)
        for catalog_at, catalog in enumerate(profiles):
            for controls_at, controls in enumerate(profiles):
                if catalog_at == controls_at:
                    continue
                with self.subTest(catalog=catalog_at, controls=controls_at):
                    try:
                        (self.source / prepare.CATALOG).write_bytes(catalog[prepare.CATALOG])
                        (self.source / prepare.CATALOG_TESTS).write_bytes(controls[prepare.CATALOG_TESTS])
                        with self.assertRaises(ValueError):
                            prepare.historical_catalog(self.source)
                    finally:
                        for name, raw in self.current.items():
                            (self.source / name).write_bytes(raw)

    def test_every_complete_input_mode_and_redirect_is_bound(self):
        names = (prepare.CATALOG, prepare.CATALOG_TESTS, prepare.CATALOG_REFERENCE,
                 prepare.CATALOG_TESTS_REFERENCE, prepare.CATALOG_SUCCESSOR_MAP)
        for name in names:
            path = self.source / name
            original = path.read_bytes()
            for mutation in ("bytes", "mode", "symlink"):
                with self.subTest(name=name, mutation=mutation):
                    target = self.base / "redirected-successor-input"
                    try:
                        if mutation == "bytes":
                            path.write_bytes(original + b"\n")
                        elif mutation == "mode":
                            path.chmod(0o600)
                        else:
                            target.write_bytes(original)
                            path.unlink()
                            path.symlink_to(target)
                        with self.assertRaises(ValueError):
                            prepare.historical_catalog(self.source)
                    finally:
                        if path.is_symlink():
                            path.unlink()
                        path.write_bytes(original)
                        path.chmod(0o644)

    def test_frozen_relation_rejects_self_described_scope_and_edit_changes(self):
        path = self.source / prepare.CATALOG_SUCCESSOR_MAP
        original = path.read_bytes()
        for mutation in ("qualification", "source", "edit", "unknown", "whitespace"):
            with self.subTest(mutation=mutation):
                changed = json.loads(original)
                if mutation == "qualification":
                    changed["current_product_qualified"] = True
                elif mutation == "source":
                    changed["current_product_source_commit"] = "0" * 40
                elif mutation == "edit":
                    changed["files"][prepare.CATALOG]["successor_edits"][0]["current"] += "\n"
                elif mutation == "unknown":
                    changed["unreviewed"] = True
                try:
                    path.write_bytes(original + b" " if mutation == "whitespace" else json.dumps(changed).encode())
                    with self.assertRaisesRegex(ValueError, "complete frozen successor catalog relation changed"):
                        prepare.historical_catalog(self.source)
                finally:
                    path.write_bytes(original)

    def test_changed_current_bytes_and_matching_declared_pins_are_not_authority(self):
        map_path = self.source / prepare.CATALOG_SUCCESSOR_MAP
        original_map = map_path.read_bytes()
        for name in self.current:
            path = self.source / name
            changed = self.current[name] + b"\n"
            mapping = json.loads(original_map)
            mapping["files"][name]["current"] = {**prepare.pin(changed), "mode": 0o644}
            with self.subTest(name=name):
                try:
                    path.write_bytes(changed)
                    map_path.write_text(json.dumps(mapping))
                    with self.assertRaises(ValueError):
                        prepare.historical_catalog(self.source)
                finally:
                    path.write_bytes(self.current[name])
                    map_path.write_bytes(original_map)

    def test_current_and_historical_fixtures_cannot_drift_together(self):
        for name, fixture in ((prepare.CATALOG, prepare.CATALOG_REFERENCE),
                              (prepare.CATALOG_TESTS, prepare.CATALOG_TESTS_REFERENCE)):
            path, reference = self.source / name, self.source / fixture
            original, original_reference = path.read_bytes(), reference.read_bytes()
            with self.subTest(name=name):
                try:
                    path.write_bytes(original + b"\n")
                    reference.write_bytes(original_reference + b"\n")
                    with self.assertRaises(ValueError):
                        prepare.historical_catalog(self.source)
                finally:
                    path.write_bytes(original)
                    reference.write_bytes(original_reference)

    def test_terminal_readback_rejects_source_map_and_receipt_drift(self):
        output, evidence = self.base / "successor-catalog-input", self.base / "successor-catalog-mapping"
        prepare.normalize_source(self.source, output, evidence)
        for name in (prepare.CATALOG_TESTS, prepare.CATALOG_SUCCESSOR_MAP):
            path = self.source / name
            original = path.read_bytes()
            with self.subTest(source=name):
                try:
                    path.write_bytes(original + b"\n")
                    with self.assertRaises(ValueError):
                        prepare.verify_source_map(self.source, output, evidence)
                finally:
                    path.write_bytes(original)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        for field, replacement in (("source_profile", "current-native"), ("current_product_qualified", True)):
            with self.subTest(receipt_field=field):
                receipt = json.loads(original)
                receipt["catalog_input_relation"][field] = replacement
                try:
                    path.write_text(json.dumps(receipt))
                    with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
                        prepare.verify_source_map(self.source, output, evidence)
                finally:
                    path.write_bytes(original)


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


class OwnerLossProductInputControls(unittest.TestCase):
    """The new source tuple supplies original inputs without reusing a pass."""

    def setUp(self):
        HistoricalInputControls.setUp(self)
        self.mapping = json.loads((self.source / prepare.OWNER_LOSS_PRODUCT_MAP).read_bytes())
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

    def test_complete_owner_loss_tuple_restores_and_reads_back_original_inputs(self):
        before = prepare.snapshot(self.source)
        restored, relation = prepare.historical_products(self.source)
        self.assertEqual(restored, self.original)
        self.assertEqual(prepare.snapshot(self.source), before)
        self.assertEqual(relation["relation"], prepare.OWNER_LOSS_PRODUCT_MAP_PIN)
        self.assertEqual(relation["current_product_source_commit"], prepare.OWNER_LOSS_PRODUCT_COMMIT)
        self.assertTrue(relation["historical_admission_only"])
        for flag in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[flag])
        output, evidence = self.base / "owner-historical-input", self.base / "owner-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        for name, expected in self.original.items():
            self.assertEqual((output / name).read_bytes(), expected)

    def test_every_complete_source_and_mode_is_bound(self):
        for name in self.mapping["files"]:
            path = self.source / name
            raw, mode = path.read_bytes(), path.stat().st_mode & 0o777
            for change in ("bytes", "mode"):
                with self.subTest(name=name, change=change):
                    try:
                        if change == "bytes":
                            path.write_bytes(raw + b"\n// unknown source\n")
                        else:
                            path.chmod(0o600)
                        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                            prepare.historical_products(self.source)
                    finally:
                        path.write_bytes(raw)
                        path.chmod(mode)

    def test_prior_status_or_mixed_helper_tuple_cannot_select_new_profile(self):
        name = "src/mcp/runtime/jobs.rs"
        path = self.source / name
        raw = path.read_bytes()
        predecessor = raw
        for edit in reversed(self.mapping["files"][name]["edits"][-2:]):
            predecessor = predecessor.replace(edit["current"].encode(), edit["historical"].encode())
        self.assertEqual(prepare.pin(predecessor)["sha256"],
                         "e821b57be6c4860c3a7e887dee34c4530add9bc112f5d15cd3640838208b3690")
        path.write_bytes(predecessor)
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.historical_products(self.source)
        path.write_bytes(raw)
        for other in ("src/mcp/mod.rs", "src/mcp/server.rs"):
            target = self.source / other
            current = target.read_bytes()
            with self.subTest(name=other):
                try:
                    target.write_bytes(self.original[other])
                    with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
                        prepare.historical_products(self.source)
                finally:
                    target.write_bytes(current)

    def test_identity_only_callers_cannot_be_replaced_by_broad_liveness_gating(self):
        path = self.source / "src/mcp/runtime/jobs.rs"
        original = path.read_bytes()
        changed = original
        for before, after in (
            (b"def process_identity(pid, *, require_live=False):", b"def process_identity(pid):"),
            (b"if require_live and fields[0] in", b"if fields[0] in"),
            (b"actual = process_identity(pid, require_live=True)", b"actual = process_identity(pid)"),
        ):
            self.assertEqual(changed.count(before), 1)
            changed = changed.replace(before, after, 1)
        path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.historical_products(self.source)
        path.write_bytes(original)
        prepare.historical_products(self.source)

    def test_new_source_and_self_described_relation_cannot_change_together(self):
        name = "src/mcp/runtime/jobs.rs"
        path = self.source / name
        changed = path.read_bytes() + b"\n// unreviewed owner behavior\n"
        path.write_bytes(changed)
        self.mapping["files"][name]["current"] = {**prepare.pin(changed), "mode": 0o644}
        (self.source / prepare.OWNER_LOSS_PRODUCT_MAP).write_text(json.dumps(self.mapping))
        with self.assertRaisesRegex(ValueError, "complete frozen owner-loss input relation changed"):
            prepare.historical_products(self.source)

    def test_new_selection_still_authenticates_all_three_retained_relations(self):
        for name in (prepare.PRODUCT_MAP, prepare.HELPER_PRODUCT_MAP, prepare.AUDIT_PRODUCT_MAP):
            path = self.source / name
            raw = path.read_bytes()
            with self.subTest(path=name):
                try:
                    path.write_bytes(raw + b"\n")
                    with self.assertRaisesRegex(ValueError, "complete frozen .* input relation changed"):
                        prepare.historical_products(self.source)
                finally:
                    path.write_bytes(raw)

    def test_terminal_readback_refuses_source_drift_and_qualification_relabelling(self):
        output, evidence = self.base / "owner-historical-input", self.base / "owner-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = self.source / "src/mcp/runtime/jobs.rs"
        raw = path.read_bytes()
        path.write_bytes(raw + b"\n// changed after mapping\n")
        with self.assertRaisesRegex(ValueError, "complete frozen input relations"):
            prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(raw)
        path = evidence / "source-map.json"
        receipt = json.loads(path.read_bytes())
        receipt["product_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)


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
        if prepare.pin((ROOT / prepare.CATALOG).read_bytes())["sha256"] == prepare.CATALOG_SUCCESSOR_PIN["sha256"]:
            # This complete 1,554-source fixture retains its original catalog
            # and the exact accompanying controls, including every old assertion.
            _, retained, _ = prepare.current_catalog_inputs(ROOT)
            self.assertEqual((self.source / prepare.CATALOG).read_bytes(), retained[prepare.CATALOG])
            (self.source / prepare.CATALOG_TESTS).write_bytes(retained[prepare.CATALOG_TESTS])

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
        catalog_successor = prepare.pin(binding_raw) == prepare.NATIVE_PUBLIC_PROFILES[
            "public-runtime-session-catalog-v1"]["binding"]
        if catalog_successor:
            # Keep these original controls on the complete preceding public
            # tuple. The catalog successor has its own controls below.
            binding_raw = (ROOT / (prepare.NATIVE_PUBLIC_CATALOG_PRIOR_ROOT + prepare.NATIVE_BINDING)).read_bytes()
        profiles = [name for name, profile in prepare.NATIVE_PUBLIC_PROFILES.items()
                    if prepare.pin(binding_raw) == profile["binding"]]
        self.assertEqual(len(profiles), 1)
        self.public_profile = profiles[0]
        binding = json.loads(binding_raw)
        names = set(binding["sources"]) | {prepare.NATIVE_BINDING}
        for name in sorted(names):
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            selected = (prepare.NATIVE_PUBLIC_CATALOG_PRIOR_ROOT + name
                        if catalog_successor and name in (prepare.NATIVE_BINDING, prepare.NATIVE_PUBLIC_HELPER,
                                                          prepare.NATIVE_PUBLIC_MAP) else name)
            if catalog_successor and name == prepare.CATALOG:
                selected = prepare.NATIVE_PUBLIC_PRIOR_ROOT + name
            shutil.copy2(ROOT / selected, target)
        mapping = json.loads((self.source / prepare.NATIVE_PUBLIC_MAP).read_bytes())
        self.added_native = set(mapping["native_implementation_additions"])
        self.replacements = mapping["replacement_files"]
        self.process_list_additions = set()
        if self.public_profile in {"public-process-list-v1", "public-process-list-service-host-v1"}:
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
        if self.public_profile == "public-process-list-service-host-v1":
            self.service_host_changes = {
                "authoring/public_service_status_v1/author_gateway.py",
                "authoring/public_service_status_v1/gateway.pseudo",
                "native/public_service_gateway.hepta",
                "native/public_service_gateway_composition.json",
            }
            self.assertTrue(self.service_host_changes <= set(mapping["additions"]))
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
        } | {name for name in self.process_list_additions if name.endswith(".hepta")})

    def test_complete_successor_physical_projection_preserves_every_original_domain(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "public-native-input", self.base / "public-native-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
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
            self.assertEqual({key: prepare.pin((output / name).read_bytes())[key]
                              for key in ("bytes", "sha256")}, replacement["prior"])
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
        # Exact but mismatched reviewed helpers cannot cross public profiles.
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
            if name == "public-runtime-session-catalog-v1":
                # This profile also adds an explicit catalog replacement. Keep
                # the original three map-pin negatives and add its whole helper.
                alternate = (ROOT / prepare.NATIVE_PUBLIC_HELPER).read_bytes()
            self.assertEqual(prepare.pin(alternate), profile["helper"])
            try:
                path.write_bytes(alternate)
                with self.subTest(mixed_profile=name), self.assertRaisesRegex(
                        ValueError, "complete reviewed public source relation changed"):
                    prepare.historical_native_graph(self.source)
            finally:
                path.write_bytes(helper_raw)
        for name in (prepare.NATIVE_BINDING, prepare.NATIVE_PUBLIC_HELPER,
                     prepare.NATIVE_PUBLIC_MAP, *sorted(self.process_list_additions),
                     *sorted(self.service_host_changes)):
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


class PublicRuntimeCatalogInputControls(unittest.TestCase):
    """Bind the current catalog while preserving every complete old graph."""

    SSH_PROFILE = NativeGraphInputControls.SSH_PROFILE

    def setUp(self):
        PublicHiaServiceInputControls.setUp(self)
        self.prior_binding = json.loads((self.source / prepare.NATIVE_BINDING).read_bytes())
        raw = (ROOT / prepare.NATIVE_BINDING).read_bytes()
        self.profile = prepare.NATIVE_PUBLIC_PROFILES["public-runtime-session-catalog-v1"]
        self.assertEqual(prepare.pin(raw), self.profile["binding"])
        self.binding = json.loads(raw)
        for name in sorted(set(self.binding["sources"]) | {prepare.NATIVE_BINDING, prepare.CATALOG_TESTS}):
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, path)
        self.helper = self.module(self.source / prepare.NATIVE_PUBLIC_HELPER, "current_public_catalog_control")
        self.mapping = self.helper.relation(self.source)

    @staticmethod
    def module(path, name):
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
        return module

    def test_normal_author_replays_the_complete_new_tuple_and_keeps_all_business_sources(self):
        author = self.module(ROOT / "authoring/runtime_session_catalog_v1/author.py", "public_catalog_author_control")
        prior = {name: (self.source / (author.PREVIOUS_ROOT + name)).read_bytes()
                 for name in (author.MAP, author.HELPER, author.BINDING)}
        catalog = (self.source / author.CATALOG).read_bytes()
        relation = (self.source / author.CATALOG_RELATION).read_bytes()
        mapping, helper, fixtures = author.render(prior, catalog, relation)
        self.assertEqual(mapping, (self.source / author.MAP).read_bytes())
        self.assertEqual(helper, (self.source / author.HELPER).read_bytes())
        for name, raw in fixtures.items():
            self.assertEqual((self.source / name).read_bytes(), raw)
        self.assertEqual(self.helper.bind_sources(self.source), (self.source / author.BINDING).read_bytes())
        self.assertEqual(len(self.prior_binding["sources"]), 1849)
        self.assertEqual(len(self.binding["sources"]), 1854)
        self.assertEqual(set(self.binding["sources"]) - set(self.prior_binding["sources"]),
                         {*fixtures, author.CATALOG_RELATION})
        changed = {name for name in self.prior_binding["sources"]
                   if self.prior_binding["sources"][name] != self.binding["sources"][name]}
        self.assertEqual(changed, {author.CATALOG, author.MAP, author.HELPER})
        self.assertFalse(any(name.startswith("native/") for name in changed))
        for name in prior:
            changed_prior = dict(prior)
            changed_prior[name] += b"\n"
            with self.subTest(prior=name), self.assertRaises(ValueError):
                author.render(changed_prior, catalog, relation)
        for changed_catalog, changed_relation in ((catalog + b"\n", relation), (catalog, relation + b"\n")):
            with self.assertRaises(ValueError):
                author.render(prior, changed_catalog, changed_relation)

    def test_complete_physical_projection_keeps_catalog_restoration_in_its_own_domain(self):
        before = prepare.snapshot(self.source)
        restored, _, direct = prepare.historical_native_graph(self.source)
        self.assertNotIn(prepare.CATALOG, restored)
        self.assertEqual(direct["source_profile"], "current-public-runtime-session-catalog-v1")
        output, evidence = self.base / "catalog-public-input", self.base / "catalog-public-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["native_graph_input_relation"]
        self.assertEqual(relation["public_extension_prior_source_count"], 1554)
        self.assertEqual(relation["complete_prior_bound_sources"], 1539)
        self.assertEqual(relation["historical_input_native_sources"], 296)
        self.assertEqual(relation["historical_input_non_hia_implementation_sources"], 0)
        self.assertEqual(relation["current_native_sources"], 300 + len(self.mapping["native_implementation_additions"]))
        self.assertEqual(relation["current_non_hia_implementation_sources"], 2)
        owner = relation["public_extension_catalog_input"]
        self.assertEqual(owner["source_relation"], prepare.CATALOG_SUCCESSOR_MAP_PIN)
        self.assertEqual(owner["outer_restoration_owner"], "historical_catalog")
        self.assertFalse(owner["catalog_restored_here"])
        self.assertEqual(receipt["catalog_input_relation"]["source_profile"], "runtime-session-catalog-v1")
        self.assertEqual((output / prepare.CATALOG).read_bytes(), (self.source / prepare.CATALOG_REFERENCE).read_bytes())
        self.assertEqual((output / prepare.CATALOG_TESTS).read_bytes(),
                         (self.source / prepare.CATALOG_TESTS_REFERENCE).read_bytes())
        self.assertEqual(prepare.snapshot(self.source), before)
        command = (
            "from pathlib import Path; import json,sys,types; root=Path(sys.argv[1]); "
            "path=root/'tests/hia_native/historical_public58/inode_source_projection.py'; "
            "module=types.ModuleType('original_catalog_public_inode_reader'); module.__file__=str(path); "
            "exec(compile(path.read_bytes(),str(path),'exec'),module.__dict__); "
            "profile,current,retained=module.admit(root); "
            "print(json.dumps({'current':len(current),'retained':len(retained),"
            "'native':len(profile['current_native_sources'])},sort_keys=True))")
        result = subprocess.run([sys.executable, "-I", "-B", "-c", command, str(output)],
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {"current": 1539, "retained": 1420, "native": 296})
        for flag in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[flag])

    def test_the_unchanged_complete_public_checker_executes_on_all_original_sources(self):
        before = prepare.snapshot(self.source)

        def original_reader(view):
            self.assertEqual(len(json.loads((view / self.helper.BINDING).read_bytes())["sources"]), 1554)
            for name, row in self.mapping["replacement_files"].items():
                self.assertEqual(self.helper.identity((view / name).read_bytes()), row["prior"])
            code = (
                "import sys,json; from pathlib import Path; root=Path(sys.argv[1]); "
                "sys.path.insert(0,str(root/'scripts')); import public_nine_build as p; "
                "r=p.source_check(root); print(json.dumps({'sources':len(r['files']),"
                "'manifest':r['manifest_sha256']},sort_keys=True))")
            result = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(view)],
                                    capture_output=True, timeout=180)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(result.stderr, b"")
            observed = json.loads(result.stdout)
            self.assertEqual(observed, {"sources": 1554, "manifest": self.helper.PRIOR_BINDING_PIN["sha256"]})
            return observed

        self.helper.verify_prior(self.source, original_reader)
        self.assertEqual(prepare.snapshot(self.source), before)

    def test_complete_catalog_and_retained_profiles_reject_changed_bytes_modes_and_links(self):
        names = (prepare.CATALOG, prepare.CATALOG_SUCCESSOR_MAP,
                 prepare.NATIVE_PUBLIC_PRIOR_ROOT + prepare.CATALOG,
                 *(prepare.NATIVE_PUBLIC_CATALOG_PRIOR_ROOT + name for name in
                   (prepare.NATIVE_BINDING, prepare.NATIVE_PUBLIC_HELPER, prepare.NATIVE_PUBLIC_MAP)))
        for name in names:
            path = self.source / name
            original = path.read_bytes()
            for mutation in ("bytes", "mode", "symlink"):
                with self.subTest(name=name, mutation=mutation):
                    try:
                        if mutation == "bytes":
                            path.write_bytes(original + b"\n")
                        elif mutation == "mode":
                            path.chmod(0o600)
                        else:
                            target = self.base / "redirected-public-catalog-input"
                            target.write_bytes(original)
                            path.unlink()
                            path.symlink_to(target)
                        with self.assertRaises(ValueError):
                            self.helper.verify_current(self.source)
                    finally:
                        if path.is_symlink():
                            path.unlink()
                        path.write_bytes(original)
                        path.chmod(0o644)
        unknown = self.source / "native/unreviewed_runtime_catalog.S"
        try:
            unknown.write_bytes(b"unreviewed implementation\n")
            with self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                prepare.historical_native_graph(self.source)
        finally:
            unknown.unlink()
        self.helper.verify_current(self.source)

    def test_new_catalog_never_uses_a_mixed_or_complete_preceding_public_profile(self):
        names = (prepare.NATIVE_BINDING, prepare.NATIVE_PUBLIC_HELPER, prepare.NATIVE_PUBLIC_MAP)
        current = {name: (self.source / name).read_bytes() for name in names}
        previous = {name: (self.source / (prepare.NATIVE_PUBLIC_CATALOG_PRIOR_ROOT + name)).read_bytes()
                    for name in names}
        for old_members in range(1, 8):
            with self.subTest(preceding_members=old_members):
                try:
                    for at, name in enumerate(names):
                        (self.source / name).write_bytes(previous[name] if old_members & (1 << at) else current[name])
                    with self.assertRaises(ValueError):
                        prepare.historical_native_graph(self.source)
                finally:
                    for name, raw in current.items():
                        (self.source / name).write_bytes(raw)
        prepare.historical_native_graph(self.source)

    def test_terminal_source_drift_and_catalog_or_native_qualification_relabelling_are_refused(self):
        output, evidence = self.base / "catalog-public-input", self.base / "catalog-public-mapping"
        prepare.normalize_source(self.source, output, evidence)
        for name in (prepare.CATALOG, prepare.CATALOG_SUCCESSOR_MAP,
                     prepare.NATIVE_PUBLIC_CATALOG_PRIOR_ROOT + prepare.NATIVE_PUBLIC_MAP):
            path = self.source / name
            original = path.read_bytes()
            try:
                path.write_bytes(original + b"\n")
                with self.subTest(source=name), self.assertRaises(ValueError):
                    prepare.verify_source_map(self.source, output, evidence)
            finally:
                path.write_bytes(original)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        for part in ("catalog_input_relation", "native_graph_input_relation"):
            try:
                receipt = json.loads(original)
                receipt[part]["current_product_qualified"] = True
                path.write_text(json.dumps(receipt))
                with self.subTest(receipt=part), self.assertRaisesRegex(ValueError, "source-map current identity changed"):
                    prepare.verify_source_map(self.source, output, evidence)
            finally:
                path.write_bytes(original)


class MigrationTargetInputControls(unittest.TestCase):
    def setUp(self):
        HistoricalInputControls.setUp(self)
        for name in prepare.MIGRATION_PRIOR_PINS:
            for path in (name, prepare.MIGRATION_REFERENCE_ROOT + name):
                target = self.source / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / path, target)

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
    PROFILE = "current-pending-owner"
    CURRENT_PROVIDER = False

    def setUp(self):
        HistoricalInputControls.setUp(self)
        names = [prepare.RUNTIME_REFERENCE_PROFILE]
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            names.extend((name, prepare.RUNTIME_REFERENCE_ROOT + name))
        for name in names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        # Keep the original four controls on their exact pending-owner tuple.
        # The later provider has its own complete profile and runs them again.
        provider = "src/mcp/hia_provider.rs"
        fixture = ROOT / (provider if self.CURRENT_PROVIDER else prepare.RUNTIME_REFERENCE_PENDING_PROVIDER)
        raw = fixture.read_bytes()
        expected = prepare.RUNTIME_REFERENCE_SOURCE_PROFILES[self.PROFILE][provider]
        self.assertEqual({**prepare.pin(raw), "mode": fixture.stat().st_mode & 0o777},
                         {**expected, "mode": 0o644})
        (self.source / provider).write_bytes(raw)

    def test_complete_reference_tuple_preserves_current_and_original_sources(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "reference-input", self.base / "reference-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["runtime_reference_input_relation"]
        self.assertEqual(relation["source_profile"], self.PROFILE)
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


class ProofTransitionRuntimeReferenceInputControls(RuntimeReferenceInputControls):
    PROFILE = "current-proof-transition-v1"
    CURRENT_PROVIDER = True

    def test_each_retained_profile_keeps_its_own_complete_identity(self):
        provider = "src/mcp/hia_provider.rs"
        original = {name: (self.source / name).read_bytes()
                    for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS}
        _, current = prepare.historical_runtime_references(self.source)
        self.assertEqual(current["source_profile"], self.PROFILE)
        (self.source / provider).write_bytes((ROOT / prepare.RUNTIME_REFERENCE_PENDING_PROVIDER).read_bytes())
        _, pending = prepare.historical_runtime_references(self.source)
        self.assertEqual(pending["source_profile"], "current-pending-owner")
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            (self.source / name).write_bytes((self.source / (prepare.RUNTIME_REFERENCE_ROOT + name)).read_bytes())
        _, retained = prepare.historical_runtime_references(self.source)
        self.assertEqual(retained["source_profile"], "retained-reference131")
        for relation in (current, pending, retained):
            self.assertEqual(relation["complete_original_reference_domain"], 131)
            self.assertFalse(relation["current_product_qualified"])
        for name, raw in original.items():
            (self.source / name).write_bytes(raw)
        (self.source / provider).chmod(0o600)
        with self.assertRaisesRegex(ValueError, "runtime reference source tuple differs"):
            prepare.historical_runtime_references(self.source)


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
