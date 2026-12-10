"""Original current Rust bytes remain separate from retained comparison inputs."""
from pathlib import Path
import importlib.util
import json
import os
import shutil
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "retained_convergence_controls", ROOT / ".github/scripts/test_hia_native_prepare.py")
original = importlib.util.module_from_spec(spec)
spec.loader.exec_module(original)
prepare = original.prepare


class MainConvergenceControls(unittest.TestCase):
    def setUp(self):
        original.HistoricalInputControls.setUp(self)
        names = {prepare.RUNTIME_MAIN_CONVERGENCE_MAP,
                 prepare.RUNTIME_REFERENCE_PROFILE, prepare.RUNTIME_REFERENCE_MAP,
                 prepare.RUNTIME_COMPATIBILITY_MAP, prepare.CATALOG, prepare.CATALOG_TESTS,
                 *prepare.RUNTIME_MAIN_CONVERGENCE_CURRENT_PINS}
        names.update(prepare.RUNTIME_REFERENCE_ROOT + name for name in (
            *prepare.RUNTIME_REFERENCE_PRIOR_PINS, *prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS))
        for name in names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)

    def test_complete_current_tuple_replays_both_directions_and_preserves_actual_source(self):
        before = prepare.snapshot(self.source)
        retained, observation = prepare.historical_runtime_main_convergence(self.source)
        self.assertEqual(set(retained), set(prepare.RUNTIME_MAIN_CONVERGENCE_CURRENT_PINS))
        self.assertEqual(observation["current_files"], prepare.RUNTIME_MAIN_CONVERGENCE_CURRENT_PINS)
        self.assertEqual(observation["historical_data_files"], prepare.RUNTIME_MAIN_CONVERGENCE_PRIOR_PINS)
        for name, raw in retained.items():
            self.assertEqual({**prepare.pin(raw), "mode": 0o644},
                             prepare.RUNTIME_MAIN_CONVERGENCE_PRIOR_PINS[name])
        output, evidence = self.base / "retained-input", self.base / "retained-evidence"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual(receipt["main_convergence_input_relation"], observation)
        self.assertEqual(prepare.snapshot(self.source), before)
        for name, expected in {**prepare.RUNTIME_REFERENCE_PRIOR_PINS,
                               **prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS}.items():
            self.assertEqual(prepare.pin((output / name).read_bytes()), expected)
        for name in ("current_product_qualified", "historical_pass_relabelled",
                     "native_or_rust_executed", "production_activated"):
            self.assertFalse(observation[name])
        for key in ("product_input_relation", "runtime_reference_input_relation",
                    "runtime_compatibility_input_relation"):
            self.assertEqual(receipt[key]["comparison_source_scope"],
                             "verified_retained_512bf0a_data_only")
            self.assertEqual(receipt[key]["actual_current_source_observation"], observation)

    def test_complete_prior_tuple_keeps_the_original_independent_reader_path(self):
        retained, _ = prepare.historical_runtime_main_convergence(self.source)
        for name, raw in retained.items():
            (self.source / name).write_bytes(raw)
        self.assertEqual(prepare.historical_runtime_main_convergence(self.source), ({}, None))
        for reader in (prepare.historical_products, prepare.historical_runtime_references,
                       prepare.historical_runtime_compatibility):
            _, review = reader(self.source)
            self.assertNotIn("actual_current_source_observation", review)
            self.assertFalse(review["current_product_qualified"])

    def test_every_changed_member_mixed_with_prior_and_all_unknown_modes_are_refused(self):
        retained, _ = prepare.historical_runtime_main_convergence(self.source)
        for name in prepare.RUNTIME_MAIN_CONVERGENCE_CURRENT_PINS:
            path = self.source / name
            current = path.read_bytes()
            changes = [current + b"\n"]
            if retained[name] != current:
                changes.append(retained[name])
            for changed in changes:
                with self.subTest(name=name, changed=len(changed)):
                    try:
                        path.write_bytes(changed)
                        with self.assertRaises(ValueError):
                            prepare.historical_runtime_main_convergence(self.source)
                    finally:
                        path.write_bytes(current)
            try:
                path.chmod(0o600)
                with self.subTest(mode=name), self.assertRaises(ValueError):
                    prepare.historical_runtime_main_convergence(self.source)
            finally:
                path.chmod(0o644)

    def test_missing_symlink_and_hardlink_members_are_refused(self):
        for name in prepare.RUNTIME_MAIN_CONVERGENCE_CURRENT_PINS:
            path = self.source / name
            raw = path.read_bytes()
            outside = self.base / "outside"
            outside.write_bytes(raw)
            try:
                path.unlink()
                with self.subTest(missing=name), self.assertRaises(ValueError):
                    prepare.historical_runtime_main_convergence(self.source)
                path.symlink_to(outside)
                with self.subTest(symlink=name), self.assertRaises((ValueError, OSError)):
                    prepare.historical_runtime_main_convergence(self.source)
                path.unlink()
                os.link(outside, path)
                with self.subTest(hardlink=name), self.assertRaises(ValueError):
                    prepare.historical_runtime_main_convergence(self.source)
            finally:
                path.unlink(missing_ok=True)
                path.write_bytes(raw)
                outside.unlink()

    def test_relation_and_self_described_current_hash_cannot_authorize_new_bytes(self):
        path = self.source / prepare.RUNTIME_MAIN_CONVERGENCE_MAP
        raw = path.read_bytes()
        for field in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            changed = json.loads(raw)
            changed[field] = True
            try:
                path.write_text(json.dumps(changed))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    prepare.historical_runtime_main_convergence(self.source)
            finally:
                path.write_bytes(raw)
        name = "src/main.rs"
        changed = (self.source / name).read_bytes() + b"\n"
        (self.source / name).write_bytes(changed)
        relation = json.loads(raw)
        relation["files"][name]["current"] = {**prepare.pin(changed), "mode": 0o644}
        path.write_text(json.dumps(relation))
        with self.assertRaises(ValueError):
            prepare.historical_runtime_main_convergence(self.source)

    def test_same_bytes_new_inode_and_relabelled_receipt_fail_terminal_verification(self):
        output, evidence = self.base / "retained-input", self.base / "retained-evidence"
        prepare.normalize_source(self.source, output, evidence)
        receipt_path = evidence / "source-map.json"
        raw_receipt = receipt_path.read_bytes()
        receipt = json.loads(raw_receipt)
        receipt["main_convergence_input_relation"]["current_product_qualified"] = True
        receipt_path.write_text(json.dumps(receipt))
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)
        receipt_path.write_bytes(raw_receipt)
        path = self.source / "src/main.rs"
        replacement = path.with_suffix(".new")
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(0o644)
        os.replace(replacement, path)
        with self.assertRaises(ValueError):
            prepare.verify_source_map(self.source, output, evidence)


    def test_descriptor_open_refuses_fifo_replacement_without_blocking(self):
        path = self.source / "src/main.rs"
        raw = path.read_bytes()
        real_open = os.open
        observed = []

        def redirected_open(name, flags, *args, **kwargs):
            if name == "main.rs" and kwargs.get("dir_fd") is not None:
                observed.append(flags)
                path.unlink()
                os.mkfifo(path)
            return real_open(name, flags, *args, **kwargs)

        try:
            with mock.patch.object(prepare.os, "open", side_effect=redirected_open):
                with self.assertRaises(ValueError):
                    prepare._convergence_take(self.source, "src/main.rs")
            self.assertEqual(len(observed), 1)
            self.assertTrue(observed[0] & os.O_NOFOLLOW)
            self.assertTrue(observed[0] & os.O_NONBLOCK)
        finally:
            path.unlink()
            path.write_bytes(raw)
            path.chmod(0o644)


class PublicControlDataHistoryControls(unittest.TestCase):
    SSH_PROFILE = original.PublicHiaServiceInputControls.SSH_PROFILE

    def setUp(self):
        original.PublicHiaServiceInputControls.setUp(self)
        # These controls exercise the retained control-pair reader, whose full
        # binding predates the new source registration. Restore that complete
        # tuple only in this private fixture and check every resulting byte.
        # The current registration has its separate full preparation controls.
        profile = prepare.NATIVE_PUBLIC_PROFILES["public-host-processes-current-v1"]
        mapping = json.loads((self.source / prepare.NATIVE_PUBLIC_MAP).read_bytes())
        binding = json.loads((self.source / prepare.NATIVE_BINDING).read_bytes())
        for name, row in prepare.PUBLIC_MAIN_CONTROL_RELATION.items():
            mapping["additions"][name] = row["prior"]
            binding["sources"][name] = {key: row["prior"][key]
                                         for key in ("bytes", "sha256")}
        encode = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
        map_raw = encode(mapping)
        self.assertEqual(prepare.pin(map_raw), profile["map"])
        helper_path = self.source / prepare.NATIVE_PUBLIC_HELPER
        helper_raw = helper_path.read_bytes()
        selected = prepare.NATIVE_PUBLIC_PROFILES[self.public_profile]
        current_map = {key: selected["map"][key] for key in ("bytes", "sha256")}
        prior_map = {key: profile["map"][key] for key in ("bytes", "sha256")}
        current_line = ("MAP_PIN = " + repr(current_map) + "\n").encode()
        prior_line = ("MAP_PIN = " + repr(prior_map) + "\n").encode()
        self.assertEqual(helper_raw.count(current_line), 1)
        helper_raw = helper_raw.replace(current_line, prior_line)
        self.assertEqual(prepare.pin(helper_raw), profile["helper"])
        for name, expected in ((prepare.NATIVE_PUBLIC_MAP, profile["map"]),
                               (prepare.NATIVE_PUBLIC_HELPER, profile["helper"])):
            binding["sources"][name] = {key: expected[key] for key in ("bytes", "sha256")}
        binding["public_hia_service_extension"]["source_relation"] = prior_map
        binding_raw = encode(binding)
        self.assertEqual(prepare.pin(binding_raw), profile["binding"])
        control_name = ".github/scripts/test_hia_native_prepare.py"
        control_raw = (self.source / control_name).read_bytes()
        added_profiles = (b',\n                                   "public-host-processes-registration-06ed5b2", '
                          b'"public-host-processes-registration-controls-v1"')
        if added_profiles in control_raw:
            self.assertEqual(control_raw.count(added_profiles), 7)
            control_raw = control_raw.replace(added_profiles, b"")
        self.assertEqual({**prepare.pin(control_raw), "mode": 0o644},
                         prepare.PUBLIC_MAIN_CONTROL_RELATION[control_name]["current"])
        for name, raw in ((prepare.NATIVE_PUBLIC_MAP, map_raw),
                          (prepare.NATIVE_PUBLIC_HELPER, helper_raw),
                          (prepare.NATIVE_BINDING, binding_raw), (control_name, control_raw)):
            path = self.source / name
            path.write_bytes(raw)
            path.chmod(0o644)

    def test_complete_public_control_pair_keeps_original_binding_and_actual_capture(self):
        before = prepare.snapshot(self.source)
        restored, observation = prepare._public_control_predecessor(self.source)
        self.assertEqual(set(restored), set(prepare.PUBLIC_MAIN_CONTROL_RELATION))
        for name, raw in restored.items():
            self.assertEqual({**prepare.pin(raw), "mode": 0o644},
                             prepare.PUBLIC_MAIN_CONTROL_RELATION[name]["prior"])
        mapped, _, report = prepare.historical_native_graph(self.source)
        self.assertEqual(report["actual_current_control_observation"], observation)
        self.assertEqual(report["actual_current_bound_sources"], 2072)
        self.assertEqual(report["comparison_source_scope"],
                         "verified_retained_512bf0a_public_control_data_only")
        self.assertEqual(prepare.snapshot(self.source), before)
        for name, raw in restored.items():
            self.assertEqual(mapped[name], raw)
        for claim in ("native_or_rust_executed", "current_product_qualified",
                      "historical_pass_relabelled", "production_activated"):
            self.assertFalse(observation[claim])
        for name, raw in restored.items():
            (self.source / name).write_bytes(raw)
        self.assertEqual(prepare._public_control_predecessor(self.source), ({}, None))

    def test_public_control_pair_mixed_unknown_modes_and_aliases_are_refused(self):
        retained, _ = prepare._public_control_predecessor(self.source)
        for name in retained:
            path = self.source / name
            current = path.read_bytes()
            for raw in (retained[name], current + b"\n"):
                try:
                    path.write_bytes(raw)
                    with self.subTest(name=name, bytes=len(raw)), self.assertRaises(ValueError):
                        prepare._public_control_predecessor(self.source)
                finally:
                    path.write_bytes(current)
            try:
                path.chmod(0o600)
                with self.subTest(mode=name), self.assertRaises(ValueError):
                    prepare._public_control_predecessor(self.source)
            finally:
                path.chmod(0o644)
            outside = self.base / "public-control-outside"
            outside.write_bytes(current)
            try:
                path.unlink()
                path.symlink_to(outside)
                with self.subTest(symlink=name), self.assertRaises((ValueError, OSError)):
                    prepare._public_control_predecessor(self.source)
                path.unlink()
                os.link(outside, path)
                with self.subTest(hardlink=name), self.assertRaises(ValueError):
                    prepare._public_control_predecessor(self.source)
            finally:
                path.unlink(missing_ok=True)
                path.write_bytes(current)
                path.chmod(0o644)
                outside.unlink()

    def test_public_control_projection_rejects_terminal_same_bytes_source_replacement(self):
        original_reader = prepare._historical_native_graph
        path = self.source / ".github/workflows/ci.yml"

        def replace_actual_after_read(view):
            result = original_reader(view)
            replacement = path.with_suffix(".new")
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o644)
            os.replace(replacement, path)
            return result

        with mock.patch.object(prepare, "_historical_native_graph", side_effect=replace_actual_after_read):
            with self.assertRaisesRegex(ValueError, "current physical source changed"):
                prepare.historical_native_graph(self.source)

    def test_public_control_projection_preserves_unknown_native_refusal(self):
        path = self.source / "native/unregistered_current_implementation.hepta"
        path.write_text("unknown current native source; never executed\n")
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            prepare.historical_native_graph(self.source)


    def test_same_size_and_mode_never_replace_complete_source_bytes(self):
        path = self.source / "native/public_hia_worker_gateway_v1.hepta"
        raw = path.read_bytes()
        mode = path.stat().st_mode & 0o777
        changed = bytes([raw[0] ^ 1]) + raw[1:]
        self.assertEqual(len(changed), len(raw))
        self.assertNotEqual(changed, raw)
        try:
            path.write_bytes(changed)
            path.chmod(mode)
            self.assertEqual(path.stat().st_size, len(raw))
            self.assertEqual(path.stat().st_mode & 0o777, mode)
            with self.assertRaisesRegex(ValueError, "complete comparison source differs"):
                prepare.historical_native_graph(self.source)
        finally:
            path.write_bytes(raw)
            path.chmod(mode)

    def _late(self, mutate):
        selected=prepare._public_control_predecessor
        descriptor=prepare._convergence_take
        calls=[]
        first=[]
        def late(source):
            result=selected(source)
            calls.append(source)
            if len(calls)==1:
                first.append(result)
            if len(calls)==2:
                replacement=mutate(source,first[0])
                if replacement is not None:
                    return replacement
            return result
        try:
            with mock.patch.object(prepare,'_public_control_predecessor',side_effect=late):
                with self.assertRaises(ValueError):
                    prepare.historical_native_graph(self.source)
            self.assertEqual(len(calls),2)
        finally:
            prepare._convergence_take=descriptor

    def test_terminal_pair_callback_cannot_change_previously_read_native_bytes(self):
        path=self.source/'native/public_hia_worker_gateway_v1.hepta'
        raw=path.read_bytes()
        def mutate(source,first):
            self.assertEqual(source,self.source)
            path.write_bytes(raw+b'\n')
        try:
            self._late(mutate)
        finally:
            path.write_bytes(raw)

    def test_terminal_pair_callback_cannot_replace_previously_read_native_inode(self):
        path=self.source/'native/public_hia_worker_gateway_v1.hepta'
        raw=path.read_bytes()
        def mutate(source,first):
            replacement=path.with_suffix('.late')
            replacement.write_bytes(raw);replacement.chmod(0o644)
            os.replace(replacement,path)
        self._late(mutate)

    def test_terminal_pair_callback_cannot_rebind_descriptor_reader(self):
        selected=prepare._convergence_take
        def mutate(source,first):
            prepare._convergence_take=lambda root,name:selected(root,name)
        self._late(mutate)

    def test_terminal_pair_callback_cannot_relabel_captured_review(self):
        def mutate(source,first):
            first[1]['current_product_qualified']=True
            return first
        self._late(mutate)


if __name__ == "__main__":
    unittest.main()
