#!/usr/bin/env python3
"""Independent consumer contract controls; these fixtures are not native qualification."""
import base64
import copy
import csv
import fcntl
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("loaded", ROOT / "tests/hia_current_native_loaded.py")
loaded = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(loaded)


class ReleaseContractControls(unittest.TestCase):
    def original(self):
        expected = {"source": {"head": "a" * 40, "tree": "b" * 40},
                    "compiler_sha256": "c" * 64, "cold_report_sha256": "d" * 64,
                    "native_package_sha256": "e" * 64, "native_wheel_sha256": "f" * 64,
                    "native_installation_root": "/qualified/native-store/exact-digest"}
        release = {"schema": loaded.RELEASE_SCHEMA, "source": expected["source"],
                   "compiler": {"sha256": expected["compiler_sha256"]},
                   "cold_report": {"sha256": expected["cold_report_sha256"]},
                   "native_package": {"store": {"sha256": expected["native_package_sha256"]},
                                      "wheel": {"sha256": expected["native_wheel_sha256"]},
                                      "installation_root": expected["native_installation_root"]},
                   "reference_companion": {"installation_root": "/qualified/checker",
                       "site_packages": ["/qualified/checker/lib/site-packages"],
                       "installed_files": [{"path": "/qualified/checker/library"}],
                       "installed_records": [{"path": "/qualified/checker/RECORD"}]},
                   "solver": {"distribution": "z3-solver", "version": "4.15.4.0", "libraries": [{}]}}
        return release, expected

    def test_complete_same_release_contract_admits(self):
        release, expected = self.original()
        root, site = loaded.release_binding(release, expected)
        self.assertTrue(site.is_relative_to(root))

    def test_other_source_cold_compiler_native_package_or_unpinned_solver_refuses(self):
        for mutation in ("source", "compiler", "cold_report", "store", "wheel", "solver",
                         "dso_missing", "no_record", "no_files", "two_sites", "outside_site",
                         "native_installation"):
            release, expected = self.original()
            if mutation == "source":
                release["source"] = {"head": "1" * 40, "tree": "2" * 40}
            elif mutation in ("compiler", "cold_report"):
                release[mutation]["sha256"] = "0" * 64
            elif mutation in ("store", "wheel"):
                release["native_package"][mutation]["sha256"] = "0" * 64
            elif mutation == "native_installation":
                release["native_package"]["installation_root"] = "/other/native-store/exact-digest"
            elif mutation == "solver":
                release["solver"]["version"] = "4.15.4.1"
            elif mutation == "dso_missing":
                release["solver"]["libraries"] = []
            elif mutation == "no_record":
                release["reference_companion"]["installed_records"] = []
            elif mutation == "no_files":
                release["reference_companion"]["installed_files"] = []
            elif mutation == "two_sites":
                release["reference_companion"]["site_packages"].append("/source")
            else:
                release["reference_companion"]["site_packages"] = ["/source"]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                loaded.release_binding(release, expected)

    def test_slot_observation_rejects_a_foreign_release_before_import_or_state_access(self):
        with self.assertRaisesRegex(ValueError, "another native installation"):
            loaded.slot_snapshot({
                "slot_store": {"read_only_observer": True, "release": "/foreign/native"},
                "expected": {"native_installation_root": "/accepted/native"}})

    def wheel(self, changed=False, directory=True, duplicate=False):
        files = {"z3/__init__.py": b"value = 3\n",
                 "z3_solver-4.15.4.0.data/data/bin/z3": b"native-fixture",
                 "z3_solver-4.15.4.0.dist-info/METADATA": b"Version: 4.15.4.0\n"}
        record = "z3_solver-4.15.4.0.dist-info/RECORD"
        rows = []
        for name, raw in files.items():
            digest = "sha256=" + base64.urlsafe_b64encode(sha256(raw).digest()).rstrip(b"=").decode()
            rows.append([name, digest, str(len(raw))])
        rows.append([record, "", ""])
        out = io.StringIO()
        csv.writer(out, lineterminator="\n").writerows(rows)
        files[record] = out.getvalue().encode()
        if changed:
            files["z3/__init__.py"] += b"# changed"
        target = io.BytesIO()
        with zipfile.ZipFile(target, "w") as archive:
            if directory:
                entry = zipfile.ZipInfo("z3")
                entry.create_system = 3
                entry.external_attr = (stat.S_IFDIR | 0o755) << 16
                archive.writestr(entry, b"")
            for name, raw in files.items():
                archive.writestr(name, raw)
            if duplicate:
                archive.writestr("z3/__init__.py", files["z3/__init__.py"])
        return target.getvalue(), files

    def test_real_wheel_directory_shape_and_script_spread_are_preserved(self):
        raw, expected = self.wheel()
        files = loaded.wheel_files(raw)
        self.assertEqual(files, expected)
        with tempfile.TemporaryDirectory() as temporary:
            root, site = Path(temporary), Path(temporary) / "site"
            capture = {}
            for name, data in files.items():
                target = root / "bin/z3" if ".data/data/bin/" in name else site / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                capture[target] = data
            loaded.installed_wheel(files, root, site, capture)
            capture[root / "bin/z3"] = b"changed"
            with self.assertRaises(ValueError):
                loaded.installed_wheel(files, root, site, capture)

    def test_modified_or_duplicate_wheel_files_cannot_become_custody(self):
        for options in ({"changed": True}, {"duplicate": True}):
            raw, _ = self.wheel(**options)
            with self.subTest(options=options), self.assertRaises(ValueError):
                loaded.wheel_files(raw)

    def test_both_complete_installed_records_and_their_exact_union_are_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, site = Path(temporary), Path(temporary) / "site"
            capture, wheels, records = {}, [], []
            for package in ("hepta", "z3"):
                member = package + "/__init__.py"
                record = package + "-1.dist-info/RECORD"
                raw = (package + " bytes").encode()
                digest = "sha256=" + base64.urlsafe_b64encode(sha256(raw).digest()).rstrip(b"=").decode()
                out = io.StringIO()
                csv.writer(out, lineterminator="\n").writerows([
                    [member, digest, str(len(raw))], [record, "", ""]])
                files = {member: raw, record: out.getvalue().encode()}
                wheels.append(files)
                records.append({"path": str(site / record)})
                for name, data in files.items():
                    path = site / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                    capture[path] = data
            entries = [{"path": str(path)} for path in capture]
            loaded.installed_record_inventory(*wheels, records, entries, site, root, capture)
            for mutation in ("missing_record", "duplicate_record", "unowned_file", "omitted_file", "corrupt_record"):
                changed_records, changed_entries, changed_capture = copy.deepcopy(records), copy.deepcopy(entries), dict(capture)
                if mutation == "missing_record":
                    changed_records.pop()
                elif mutation == "duplicate_record":
                    changed_records[-1] = copy.deepcopy(changed_records[0])
                elif mutation == "unowned_file":
                    path = site / "unclaimed"
                    path.write_bytes(b"not owned by either wheel")
                    changed_capture[path] = path.read_bytes()
                    changed_entries.append({"path": str(path)})
                elif mutation == "omitted_file":
                    changed_entries = [row for row in changed_entries if not row["path"].endswith("hepta/__init__.py")]
                else:
                    path = Path(records[-1]["path"])
                    changed_capture[path] = changed_capture[path].replace(b"sha256=", b"sha512=", 1)
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    loaded.installed_record_inventory(*wheels, changed_records, changed_entries, site, root, changed_capture)

    def test_captured_python_bytes_ignore_changed_disk_and_refuse_producer_imports(self):
        with tempfile.TemporaryDirectory() as temporary:
            site = Path(temporary)
            path = site / "hepta/checker.py"
            path.parent.mkdir()
            path.write_text("raise RuntimeError('substituted disk')\n")
            source = b"answer = 42\n"
            loader = loaded.CapturedPackages(site, {"hepta/checker.py": source, "hepta/__init__.py": b""})
            module = types.ModuleType("hepta.checker")
            module.__file__ = str(path)
            loader.exec_module(module)
            self.assertEqual(module.answer, 42)
            loader.files["hepta/checker.py"] = b"def f(value: int) -> int: return value\n"
            loader.exec_module(module)
            self.assertEqual(module.f.__annotations__, {"value": int, "return": int})
            self.assertEqual(loader.get_resource_reader("hepta").files(), site / "hepta")
            for name in ("tools.check_hia_safe_core", "hepta.hia_program_native", "hepta.hia_agent_worker",
                         "hepta.unadmitted"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    loader.find_spec(name)

    def test_actual_import_refuses_each_native_producer_even_when_captured(self):
        import importlib
        names = ("hepta.hia_program_native", "hepta.hia_machine_x64",
                 "hepta.hia_machine_elf", "hepta.hia_native_byte_abi")
        with tempfile.TemporaryDirectory() as temporary:
            site = Path(temporary)
            files = {"hepta/__init__.py": b""}
            files.update({name.replace(".", "/") + ".py": b"producer_loaded = True\n" for name in names})
            loader = loaded.CapturedPackages(site, files)
            saved = {key: value for key, value in sys.modules.items()
                     if key == "hepta" or key.startswith("hepta.")}
            original_meta = sys.meta_path[:]
            try:
                for key in saved:
                    del sys.modules[key]
                sys.meta_path.insert(0, loader)
                for name in names:
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        importlib.import_module(name)
            finally:
                sys.meta_path[:] = original_meta
                for key in list(sys.modules):
                    if key == "hepta" or key.startswith("hepta."):
                        del sys.modules[key]
                sys.modules.update(saved)

    def test_file_custody_rejects_changed_bytes_mode_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input"
            path.write_bytes(b"actual")
            path.chmod(0o600)
            value = {"path": str(path), "mode": 0o600, **loaded.pin(b"actual")}
            loaded.file_pin(value, {})
            for mutation in ("bytes", "mode", "symlink"):
                changed = copy.deepcopy(value)
                if mutation == "bytes":
                    changed["sha256"] = "0" * 64
                elif mutation == "mode":
                    changed["mode"] = 0o644
                else:
                    link = Path(temporary) / "link"
                    link.symlink_to(path)
                    changed["path"] = str(link)
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    loaded.file_pin(changed, {})

    def test_special_mode_bits_cannot_change_before_or_after_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "member"
            path.write_bytes(b"same installed bytes")
            expected = {"path": str(path), "mode": 0o755, **loaded.pin(path.read_bytes())}
            for mode in (0o4755, 0o2755, 0o1755):
                path.chmod(0o755)
                capture = loaded.Capture()
                loaded.file_pin(expected, capture)
                path.chmod(mode)
                self.assertEqual(path.stat().st_mode & 0o7777, mode)
                with self.subTest(mode=oct(mode), phase="admission"), self.assertRaises(ValueError):
                    loaded.file_pin(expected, loaded.Capture())
                with self.subTest(mode=oct(mode), phase="unchanged"), self.assertRaises(ValueError):
                    loaded.unchanged(capture)


class SuppliedTripleControls(unittest.TestCase):
    def original(self):
        core, obj, final = b"exact-core", b"exact-object", b"exact-final"
        candidate = {"id": "core", "sha256": sha256(core).hexdigest()}
        artifact = {"id": "code", "sha256": sha256(final).hexdigest()}
        object_ref = {"id": "object", "sha256": sha256(obj).hexdigest()}
        context = {"id": "context", "sha256": "b" * 64}
        checked = types.SimpleNamespace(sha256="c" * 64, as_dict=lambda: {"functions": [{
            "name": "transform", "params": [{"name": "input", "type": "u8"}],
            "returns": ["u8"], "effects": []}]})
        build = {"schema": "hepta.hia.agent.build.v1", "candidate": candidate, "context": context,
                 "native_artifact": artifact, "core_sha256": checked.sha256, "output_kind": "shared",
                 "foreign_buffer_exports": [], "object_sha256": object_ref["sha256"], "object_artifact": object_ref,
                 "native_build": {"core_sha256": checked.sha256, "object_sha256": object_ref["sha256"],
                                  "artifact_sha256": artifact["sha256"]}}
        request = {"phase": "candidate_after_restart", "actor": "independent_installed_consumer",
                   "worker_live_mapping_proved": False, "selection": {"operation": "hia_adopt",
                       "response": {"active_artifact": artifact}}, "candidate": candidate,
                   "native_artifact": artifact, "object_artifact": object_ref, "context": context, "build": build}
        return request, checked, core, obj, final

    def test_exact_mcp_selected_three_inputs_are_admitted(self):
        loaded.machine_subject(*self.original())

    def test_cross_context_stale_slot_wrong_input_and_broader_actor_claims_refuse(self):
        for mutation in ("phase", "actor", "worker", "active", "core", "object", "final", "context",
                         "build_core", "build_final", "foreign_buffer", "kind"):
            request, checked, core, obj, final = self.original()
            if mutation == "phase":
                request["phase"] = "historical_replay"
            elif mutation == "actor":
                request["actor"] = "worker"
            elif mutation == "worker":
                request["worker_live_mapping_proved"] = True
            elif mutation == "active":
                request["selection"]["response"]["active_artifact"] = {"id": "old"}
            elif mutation == "core":
                core += b"x"
            elif mutation == "object":
                obj += b"x"
            elif mutation == "final":
                final += b"x"
            elif mutation == "context":
                request["context"] = {"id": "other"}
            elif mutation == "build_core":
                request["build"]["core_sha256"] = "0" * 64
            elif mutation == "build_final":
                request["build"]["native_build"]["artifact_sha256"] = "0" * 64
            elif mutation == "foreign_buffer":
                request["build"]["foreign_buffer_exports"] = [["transform", 4096]]
            else:
                request["build"]["output_kind"] = "object"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                loaded.machine_subject(request, checked, core, obj, final)

    def test_complete_workload_cannot_be_replaced_by_subset_or_boolean_inputs(self):
        cases = [{"function": "transform", "arguments": [x],
                  "expected": {"status": "returned", "values": [(x + 17) & 255]}} for x in range(256)]
        workload = {"schema": "hepta.hia.agent.workload.v1", "cases": cases,
                    "warmup_iterations": 0, "repetitions": 1}
        self.assertEqual(len(loaded.closed_workload(workload)), 256)
        for mutation in ("subset", "wrong_expected", "duplicate", "boolean", "repeat"):
            changed = copy.deepcopy(workload)
            if mutation == "subset":
                changed["cases"].pop()
            elif mutation == "wrong_expected":
                changed["cases"][0]["expected"]["values"] = [18]
            elif mutation == "duplicate":
                changed["cases"][1] = changed["cases"][0]
            elif mutation == "boolean":
                changed["cases"][0]["arguments"] = [False]
            else:
                changed["repetitions"] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                loaded.closed_workload(changed)

    def test_fresh_independent_proof_must_bind_every_machine_input(self):
        request, checked, _, obj, final = self.original()
        value = {"ok": True, "complete": True, "status": "smt_validated",
                 "validation_mode": "independent_supplied_bytes", "checker": {"producer_reemission_used": False},
                 "subject": {"core_sha256": checked.sha256, "object_sha256": sha256(obj).hexdigest(),
                             "final_image_sha256": sha256(final).hexdigest(), "entry_symbol": "transform",
                             "foreign_buffer_exports": []}}
        loaded.semantic_result(value, checked, obj, final)
        for field, bad in (("ok", False), ("complete", False), ("status", "unknown"),
                           ("validation_mode", "reemitted"), ("checker", {"producer_reemission_used": True}),
                           ("subject", {**value["subject"], "object_sha256": "0" * 64})):
            changed = {**value, field: bad}
            with self.subTest(field=field), self.assertRaises(ValueError):
                loaded.semantic_result(changed, checked, obj, final)

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux sealing is required")
    def test_real_sealed_snapshot_is_immutable_and_byte_exact(self):
        raw = b"exact machine snapshot"
        fd = loaded.sealed_image(raw)
        try:
            self.assertEqual(os.pread(fd, len(raw) + 1, 0), raw)
            self.assertEqual(fcntl.fcntl(fd, getattr(fcntl, "F_GET_SEALS", 1034)) & 15, 15)
            with self.assertRaises(OSError):
                os.write(fd, b"mutation")
            with self.assertRaises(OSError):
                os.ftruncate(fd, 0)
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
