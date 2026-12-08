"""Complete-source controls for the current HIA Worker catalog successor."""
from pathlib import Path
import importlib.util
import json
import os
import py_compile
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import hia_native_current_catalog as profile
from public_inode_build import verify_base
from public_nine_build import MEMBERS, source_check


class CurrentHiaCatalogSourceTests(unittest.TestCase):
    @staticmethod
    def native_controls():
        path = ROOT / "tests/hia_native/current_hia_catalog_native.py"
        value = importlib.util.module_from_spec(importlib.util.spec_from_file_location("_catalog_controls_test", path))
        exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), value.__dict__)
        return value

    def test_complete_source_derivation_and_default_member(self):
        value = profile.verify_current(ROOT)
        self.assertEqual(value["catalog"], profile.CATALOG_PIN)
        self.assertEqual([row for row in MEMBERS if row[0] == "validation"],
                         [("validation", "config_validation_span_hia_catalog_v1", "history.v1")])
        before = (ROOT / profile.OLD_SOURCE).read_bytes()
        generated, changes = profile.derive_source(before)
        self.assertEqual(generated, (ROOT / profile.NEW_SOURCE).read_bytes())
        self.assertEqual(len(changes), 9)
        self.assertEqual({change["function"] for change in changes}, {"f57"})
        self.assertEqual(profile.identity(before), profile.OLD_SOURCE_PIN)

    def test_complete_previous_readers_and_current_source_binding(self):
        report = source_check(ROOT)
        self.assertEqual(report["current_hia_catalog"]["profile"], profile.PROFILE)
        self.assertEqual(report["files"][profile.CATALOG], profile.CATALOG_PIN)
        self.assertGreaterEqual(len(report["files"]), profile.PRIOR_SOURCE_COUNT + 10)

    def test_previous_validator_and_builder_reject_unrelated_changes(self):
        for name, derive in [(profile.OLD_SOURCE, profile.derive_source),
                             (profile.PRIOR_BUILDER, profile.derive_builder)]:
            raw = (ROOT / name).read_bytes()
            for changed in [raw[:-1], raw + b"\n", b" " + raw[1:], raw.replace(b"f57", b"f58", 1)]:
                if changed == raw:
                    continue
                with self.subTest(source=name, pin=profile.identity(changed)), self.assertRaises(ValueError):
                    derive(changed)

    def test_current_profile_refuses_bad_catalog_source_and_metadata(self):
        required = [profile.OLD_SOURCE, profile.NEW_SOURCE, profile.COMPOSITION,
                    profile.CATALOG, profile.PRIOR_BUILDER, profile.PRIOR_MANIFEST,
                    "scripts/public_nine_build.py", profile.AUTHOR_ROOT + "/author.py",
                    *profile.ORIGINAL_CONTROLS]
        with tempfile.TemporaryDirectory(prefix="hia-catalog-current-controls-") as folder:
            root = Path(folder).resolve()
            for name in required:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            self.assertEqual(profile.verify_current(root)["catalog"], profile.CATALOG_PIN)
            mutations = [
                (profile.CATALOG, lambda raw: raw + b"\n"),
                (profile.CATALOG, lambda raw: raw[:-1]),
                (profile.CATALOG, lambda raw: raw.replace(b"hia_describe", b"hia_describE", 1)),
                (profile.NEW_SOURCE, lambda raw: raw + b"\n"),
                (profile.NEW_SOURCE, lambda raw: (ROOT / profile.OLD_SOURCE).read_bytes()),
                (profile.OLD_SOURCE, lambda raw: raw + b"\n"),
                (profile.PRIOR_MANIFEST, lambda raw: raw + b"\n"),
                ("scripts/public_nine_build.py", lambda raw: raw + b"\n"),
                (profile.COMPOSITION, lambda raw: raw.replace(profile.CURRENT_DIGEST.encode(), profile.OLD_DIGEST.encode())),
                (profile.AUTHOR_ROOT + "/author.py", lambda raw: raw + b"\n"),
            ]
            for name, mutate in mutations:
                path = root / name
                old = path.read_bytes()
                changed = mutate(old)
                self.assertNotEqual(old, changed)
                try:
                    path.write_bytes(changed)
                    with self.subTest(source=name), self.assertRaises(ValueError):
                        profile.verify_current(root)
                finally:
                    path.write_bytes(old)
            path = root / profile.CATALOG
            raw = path.read_bytes()
            path.unlink()
            path.symlink_to(ROOT / profile.CATALOG)
            with self.assertRaises(ValueError):
                profile.verify_current(root)
            path.unlink()
            path.write_bytes(raw)
            self.assertEqual(profile.verify_current(root)["catalog"], profile.CATALOG_PIN)

    def test_whole_prior_domain_refuses_unrelated_old_source_change(self):
        original = json.loads((ROOT / profile.PRIOR_MANIFEST).read_bytes())
        required = set(original["sources"]) | set(profile.source_paths()) | {"native/runtime_mcp_sources.json"}
        with tempfile.TemporaryDirectory(prefix="hia-catalog-prior-controls-") as folder:
            root = Path(folder).resolve()
            for name in required:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, path)
            # A valid current literal must not mask any unrelated historical edit.
            selected = "native/config_json_span.hepta"
            path = root / selected
            raw = path.read_bytes()
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(ValueError, "source identity differs"):
                profile.verify_prior(root, verify_base)

    def test_private_snapshot_keeps_original_ssh_source_mode_admission(self):
        from hia_native_ssh_direct_build import sources
        with tempfile.TemporaryDirectory(prefix="hia-catalog-original-modes-") as folder:
            view = Path(folder).resolve()
            previous = os.umask(0o077)
            try:
                profile.materialize_prior(ROOT, view)
            finally:
                os.umask(previous)
            # This is the unmodified SSH source reader used by the real build.
            self.assertEqual(sources(view), sources(ROOT))
            self.assertTrue(os.access(view / "authoring/public_binary_inode/assembler/as", os.X_OK))

    def test_native_control_loader_uses_admitted_buffer_despite_real_valid_pyc(self):
        controls = self.native_controls()
        cached = b"VALUE = 'cached'\ndef f(x: int) -> int:\n    return -x\n"
        source = b"VALUE = 'source'\ndef f(x: int) -> int:\n    return x \n"
        self.assertEqual(len(cached), len(source))
        with tempfile.TemporaryDirectory(prefix="hia-catalog-pyc-control-") as folder:
            path = Path(folder) / "probe.py"
            path.write_bytes(cached)
            stamp = 1600000000000000000
            os.utime(path, ns=(stamp, stamp))
            py_compile.compile(str(path), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            path.write_bytes(source)
            os.utime(path, ns=(stamp, stamp))
            spec = importlib.util.spec_from_file_location("_catalog_cached_probe", path)
            stale = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(stale)
            self.assertEqual((stale.VALUE, stale.f(3)), ("cached", -3))
            try:
                loaded = controls.load("_catalog_owned_probe", path, source)
                self.assertEqual((loaded.VALUE, loaded.f(3)), ("source", 3))
                self.assertIs(loaded.f.__annotations__["x"], int)
                self.assertIs(loaded.f.__annotations__["return"], int)
                path.write_bytes(b"raise RuntimeError('replaced after admission')\n")
                loaded = controls.load("_catalog_owned_probe", path, source)
                self.assertEqual((loaded.VALUE, loaded.f(3)), ("source", 3))
            finally:
                sys.modules.pop("_catalog_owned_probe", None)

    def test_public_list_is_complete_and_unknown_tool_remains_blocked(self):
        controls = self.native_controls()
        names = [tool["name"] for tool in json.loads((ROOT / profile.CATALOG).read_bytes())["tools"]]
        listing = [dict(name=name) for name in names + ["retained_" + str(index) for index in range(113)]]
        valid = dict(exit_code=0, initialized=True,
                     tools_list_response=dict(jsonrpc="2.0", id=2, result=dict(tools=listing)),
                     call_response=dict(jsonrpc="2.0", id=3, error=dict(code=-32602, message="Unknown tool")))
        result = controls.public_catalog_admission(valid, names)
        self.assertEqual(result["catalog_admission_status"], "PASS")
        self.assertEqual(result["public_worker_dispatch_status"], "BLOCKED_UNKNOWN_TOOL")
        self.assertFalse(result["public_worker_dispatch_qualified"])
        import copy
        mutations = []
        missing = copy.deepcopy(valid)
        missing["tools_list_response"]["result"]["tools"] = []
        mutations.append(missing)
        missing = copy.deepcopy(valid)
        missing["tools_list_response"]["result"]["tools"][0]["name"] = "hia_unknown"
        mutations.append(missing)
        failed = copy.deepcopy(valid)
        failed["tools_list_response"]["error"] = dict(code=-32603, message="failed")
        mutations.append(failed)
        no_dispatch = copy.deepcopy(valid)
        no_dispatch["call_response"] = dict(jsonrpc="2.0", id=3, result={})
        mutations.append(no_dispatch)
        for value in mutations:
            with self.assertRaises(AssertionError):
                controls.public_catalog_admission(value, names)


if __name__ == "__main__":
    unittest.main(verbosity=2)
