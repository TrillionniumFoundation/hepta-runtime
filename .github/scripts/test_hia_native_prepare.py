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
                     prepare.HELPER_PRODUCT_MAP, *product["files"], *helper["files"]]:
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
    "docs/PTY_AUDIT_EXECUTOR.md": "H4sIAAAAAAAC/21WS2/jNhC+81cQyNV2gQI99bQNCjSHLYLd3mOaHFncUKR2SMVRfn2/IanE2eSUSCLn8T1mfKPvibPPhWLRhXjy0QRtFueLpmeyS/EpKvXfSHp+O3icy/qQi+Fy3LWHC/tCeDDRtRc2pExHzWkplPXM9OTTksOq2URVRvKsfazB5IpN0xxIcvXcZp4puqydZ7IF1/AFt7TJa7Qjp4hgvcDEB/W3sWO/o62J+mIQY0hc78ycLOW8v3hH+kc69RQTKnuu2a9jDj6Qkpctc+JVnwyzR/MHDRgy1eBZJ2sXZnIaHWaJLKnoGQj5eNa//7HPZFN0imlKhfS3+1t9WtyZykF/Qb/Su8PtChzjxRKchGBC2VSjzyuqe20SH5mMa7VRMKteIuNvIVfDcQoBgS6JHw9K/ZXK+ApiTBc9yj2ES5dIbqeHJQBU0DIb6YGeKv+pNnEKyT5KE3NKoTat2nemYnzMurbP/ty0YoW2nR5TLjudAbSwCEBi8WXdoVZBxLRDxU94NNO8q31kYm+Cf0EFpxU6qck2XUxLBoc++jzWjEi0IJ9b2JwCbWyfKl6iKN2RFjB8XGpGXUWKuLcmWgpBupKj1jSwRrBdg/ecHlJFVBxTLpEgVyCEPJsCfZXRlHfR/2ySDMLLWhEmt0/DsNWGgipeFXO14GKoyTrnrTfp+vZN/oPxYWGkbmDXDFdYP4LLQJDRhHJ3KhPMWOX8ALUmRgFHoXEwIVNz4yPRLGdKmlC0xbnC67GdODRnv6p2c0o6gZmnhmDvZQGztZhsJmodXQmF/eSLf0LAO/RHzImbKEFarWJjTez120drdaggaQsYz+QO+t/00Tq7bt3NsP6l6wrp0OEIoMqq7Uj2UaiU+0+IpdTNjf5GZ+7izDbNpNQRsyA/yLBqCEKAkArno3iOrZeO4Ziuu/mTOVmHXCUealJNTQaagY033MYUXAMOKgnvR0+pahBIfu1IdWCaIaQwgXPwPOUmw1Jf9zK6nngRrcXXCtrA2MlZ9TYh9iANd2gYwAEoa4HP4KfS3ZuppIlbuc5ThN7JP+KhVuCrPZCjeuNT/zUJyseB0wvFK5/VkQJgw6qkfrwG+474veK3OdKBMAwVyG0jM9CfCFVTkFG4ZNGXGvxzgX20cU7Ybg7NixVZY+Y1KCNyM96epjpXov7+/R8NSTQIIJcvDizhX6G4AZfbSunId0lcba1f+NuEvYGmJNG7odPsvc2j5qfGY8PMxx9ktz24+6D4Oj5l1ssc6SOjYrRq9OaHFRqu3ns/MWTiX1kbMapX4TTX5vi246oXhHYUgjGNLQGgAdxzBbDPCSjgE8pu79R7SSHCSdbRQKZyMyXshDp6QGTzO+AIZLYR8+mS15u9uofqFj7oOwzoLkU1B2NxAmVeIA/jMO7xiJ8gXYP9Yke5MVN3YqM+nvd5hcOndmSnkPQneK5oRrcvaS+O/np7/wFWWcPRdpW+wsX0cwFc+/6Tpv4YENaxJUDDEgrCE05gS/kQULbMVKlWtID2RB2Vo+c5eIsQGI/EEgFTzgzoQm3LqWUGL26xHXSsPugNSpoMAPbNrX28Yt0CEbzLaWFg1mKo/wF24VjKDgoAAA==",
    "docs/REQUEST_AUDIT_DIAGNOSTIC_WRITER.md": "H4sIAAAAAAAC/2VXTZPrthG881eg6h1ykeTdlVYf8WnzbFe2yqk4ybN9lEBwKKEWAmgA3F3516dnQEpUcnpPWhKY6e7paX1R//j6i2qsPvqQsjXqI9pMUdkUnM42+Kr6diLVxdD0hj/L86mvk4m2xoNdpHcb+uQueDVkUik3FKPCkxkv5lMk3eAfnSs625ypUaTNSeWojfVHRe/k80K99I3NkzqS0i4F1URtPfH7ZKOqQ+8bPoDfqf7oqcd1F29OMfhSgs7q5ZfX8qCOlhJOVm3v3FhWZztSJvROzozUhkjqFFxTaRUJR6asAtrPSTV91LV1NqOzEN/Qq24ZGm5Lm9xrp0JHUVBSJzQZKfcR1S6q6ssX9TI8Eu3Reu3m9qyPhGduUFbVC+Cz77qgZgMK8zkG53BLn0rbqkd/2h/xyfqUNf6I/8lZHzaf1H/+/vL0vK4Oj63ePjeb3Wr9YJpm97R+Xj+1m+Uj6W3T1rvVrtmul7tWN6sH/dhuN091s62paVttNnrZmsOi+lvAeUYnSqq15R7AAP7u0JtxVR7PyRMHaltCN++0R/GtPR6UPmqutNIeFWcwhVbx8AUntdLV2LMeOI84IMTLQv3ODZVvR3k0NukaF+E08O7l/zPlyTJ7V8QFClsU5+kD5b/TPBEqalSoE8X3wtKH9U34WFQvQmQkRzrxLaW92SCzkTK+vNPZnOZj5WDPQVRKR7SAzyKIavm8fHp+UFzhavm0et4qr6FiuR4C5Pkx4dw5ysJ/iBnjpVagQ9WXjOPuiNyZeres14B1pald7fDvZtm2ZtO0682uXi3X2+aBTK21aZcPjXlcbZvNw+Pz06Z93Kwf1iASI2vTVWq44EieIobbheOR+621ecPgptRH+l4xCQFP+ZCHuQc3vhAxZyKoCh78GQ0QSj9XiIZ+TIjMIh466aQO/KR2+07buC/4U/NX1WKkCeW9Tu7DvIFTm07C3U3ht0n4SxqnTUpRRWZ9mbtZNXGmaVc8xHyi1KxCi4YuMJ4I+iIf5JPU3ZDTlzKvr8zQGXIdbO9wNt1+AGwR00EdQXmSQ7/+/Dq1wOAJBzXWaHa3YqAztqIzrEwxqWJVjXLwsiQ6Abzbx93TnPlXv377ab4tnqVgKPLYDFgYBwbAFk8hVM1f88sVfUKFRoYE5lCUfdbsUAv1leGLGOAQz6hgdMwzUIFlzIXHicvKWDFChxwv+0S+OVwds/gryogCCwqHHYeuE3Z6L01+nKwp1JW2q6IHSJo9AiUadApK+jOE83tZLaA45r6DHKwDUzM+1ybQ6qEgGTJDgDpWoFCrOoY3HDW1bw//j6wml4RzlcN0DYw+Ph92j1SWFtXPeM2xs6EIhpVbz1Mt34HE00NplAM+nuFqi7IN9f8sK1X3GFdsDWDdAUO8NUwCS6O1nxNZMJn0afGaP1bQxlyW2cA+l8SvmKAdJcOv6Tfqu4V6xWu82Q6t69PpoIYapdHCDMr7vkJZBR3r34FbkjmOtYXi4+Ves+pu4f3fslsUE5Et3PFiN7jH2VoOojNWB2tz8C7Q5IJ5Eyu93lGcYtBFn4bZwVlwpDStBTpFNEiJcc72DEXgTp7VC9qw2Wpn/ywsjLZRYUzO2hecje4yTzxapXOXL3cl/DhArYwL7OAT0t6D0XXv0I9MgWwlA1B7QH/j+4dpJMEtNQOGpQeVL9S/ZER0M1Zvi6lp9hWWMAKJefPhA452lCEqmhaw3aijmreJOIZUUeCBRMrwcNlq8I9BoGWnVLc1NT1uJuPm4OQsQ/A542MMuRLn5BJeYxo4oUc/NlYl6nRk629jODNV7JtdWd5T2KQWlPCDTW/XsRsJEm/jMioTQoRCNDY7RMyqx9vOieaw8cdV+4EOcakH8H/A421ri6EVT/4Nkzp+U1YCVkGZwSAJLhJdiRtWRoLt8m4OfWbfz/fpFeNP4hcWWwcTmHl+YHkNu6R8KFKe7px7WRcDL7JOM0lKfEnxeHxhToTX6RMH3Psl/iaWgmWo3tFqc3XnsgD42DeiTunK9Fin/upg38IbwiGPBkJL7z1vJLi0JLNDTVDBnsdwzw8fJJmpcw+ZlnhUMfhXsdzEKqEG38DDgYkk3hvLk/EsozDggvRV8V2MbtfL5hYvvXqJjuYE6bOnYE8FiVeFgxL6EKhOot9E1SD2+dGFGoVcCeSFxO/wMkmWsyFCQGc9Jz1Pn0zT7QeKrERpl0evJnWMoe8kLoNndlPEkXgMwu5hHDDo6yB0fyd87XnZ39rfT6PEorscuBTSOU3DPy/JuSwkCe+8liFXnvIxAgOWFPpoaC7kIuHNi8/XPbYQ8CHTc/zBbpTsPYhtHtpWLOn62Q+xfMKqVJL0mW48lgzM2VcN4RNw8A+cSn6JMWqyJtI07/rBahCFeaXgqh//+VOx7pFSjgWDb8hmrtKJnZCh1TVo6DPnH91wQCm6LGkZD5SAI8PCyJcAxX6PpcfonGCj1YeOXixae6awRTlDlhd0Sw9DmnNuDNTIOfyzYWypBoBVyhiBc+IBRxdDzeI3qUwkOiw5c1grVFJACGxMiIQ+sf8BVQjk65jZgRbk/t0AWjUq+S6Isjwx4IiTnfxwgw7GpHcp4N4Sj+wRsCg/bfFjBMNmWJMQlDqR4wg4SHzYJjyMsHLGuZVca6+ZmH+Ng54uQO3qiLIW4o4S4K4z/2+WTQv94vJ5E3icB2z4BxDJe+PKGwFDYf8FsuhtGxwQAAA=",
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



class FusionProductInputControls(unittest.TestCase):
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

    def test_complete_63_inverse_matches_exact_native_boundary_before_original_inverse(self):
        before = prepare.snapshot(self.source)
        inverse, receipt = self.inverse()
        self.assertEqual(len(inverse), 59)
        self.assertEqual(receipt["profile"], "complete-fusion-63")
        self.assertEqual(receipt["observed_member_count"], 63)
        self.assertTrue(receipt["excluded_documentation_observed"])
        self.assertTrue(receipt["complete_forward_and_inverse_checked"])
        self.assertEqual(sum(value is None for value in inverse.values()), 14)
        for name, value in inverse.items():
            expected = self.relation["files"][name]["native"]
            self.assertEqual({**prepare.pin(value), "mode": 0o644} if value is not None else None, expected)
        products, relation = prepare.historical_products(self.source)
        self.assertEqual(relation["source_pair"], "fusion-f51b136-via-native-491884")
        self.assertEqual(relation["native_boundary_relation"]["source_pair"], "frozen-current-9d6f0f2")
        self.assertEqual(relation["historical_input_commit"], "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62")
        self.assertEqual(set(products), {"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"})
        self.assertEqual(prepare.snapshot(self.source), before)
        for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[claim])

    def test_original_59_domain_explicitly_excludes_all_four_documentation_members(self):
        for name in prepare.FUSION_DOCS:
            (self.source / name).unlink()
        inverse, receipt = self.inverse()
        self.assertEqual(len(inverse), 59)
        self.assertEqual(receipt["profile"], "original-domain-fusion-59")
        self.assertEqual(receipt["observed_member_count"], 59)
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
        self.assertEqual(len(prepare.snapshot(output)), len(before) - 14)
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
