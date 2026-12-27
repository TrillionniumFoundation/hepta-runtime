#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Platform/configuration controls; fixtures grant no kernel or Worker qualification."""
import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve(strict=True).parent
ROOT = HERE.parents[1]

def load(name, path):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True, optimize=0),
         value.__dict__)
    return value

platform = load("_tested_worker_platform", HERE / "platform.py")
contract_controls = load("_original_immutable_contract_fixture", HERE / "test_contract.py")
PROFILE = platform.PLATFORM["profile"]

def base_configuration(value, prefix="/home/test/new-platform"):
    return {
        "state_dir": prefix + "/controller",
        "hosts": {"worker": {
            "ssh_target": "explicit-worker", "platform": "linux", "execution_mode": "operator",
            "remote_state_dir": prefix + "/transport", "allow_execute": True,
            "allow_job_network": True, "allow_detached_fallback": False,
            "allowed_read_path_prefixes": ["/etc/hepta-worker-connected-verity", prefix + "/inputs"],
        }},
        "hia_worker": {
            "host": "worker", "python_executable": value["tools"]["python"]["path"],
            "state_root": prefix + "/worker", "working_directory": "/opt/hepta-core",
            "worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64,
            "worker_release_manifest": prefix + "/inputs/release.json",
            "worker_release_sha256": "4" * 64,
            "worker_release_ledger_config": prefix + "/inputs/ledger.json",
            "worker_release_ledger_sha256": "5" * 64,
        },
        "hia_worker_terminal": {
            "profile": platform.PLATFORM["terminal_profile"],
            "manifest": prefix + "/inputs/terminal.json", "manifest_sha256": "6" * 64,
        },
    }

def selected(base=None, value=None, profile=PROFILE):
    value = contract_controls.fixture() if value is None else value
    base = base_configuration(value) if base is None else base
    path = "/etc/hepta-worker-connected-verity/" + value["deployment"] + "/manifest.json"
    return platform.selected_configuration(base, value, path,
        platform.pin(platform.canonical(value))["sha256"], profile)

class PlatformDescriptionControls(unittest.TestCase):
    def test_configuration_and_matrix_consume_one_closed_description(self):
        value = platform.description(PROFILE)
        self.assertEqual(platform.support_matrix(PROFILE)["platform"], value)
        config, _ = selected()
        self.assertEqual(config[value["runtime_field"]]["mode"], value["mode"])
        self.assertFalse(value["automatic_fallback"])
        self.assertFalse(value["configuration_qualifies_worker"])
        self.assertFalse(value["configuration_qualifies_release_binary_consumer"])

    def test_description_is_copied_and_cannot_change_the_platform(self):
        value = platform.description(PROFILE)
        value["mode"] = "sealed-v1"
        value["recovery"]["new_start_after_unknown"] = True
        self.assertEqual(platform.description(PROFILE)["mode"], "connected-fsverity-v1")
        self.assertFalse(platform.description(PROFILE)["recovery"]["new_start_after_unknown"])

    def test_unknown_or_implicit_profile_is_rejected(self):
        for value in (None, "", "ubuntu", "auto", "sealed-v1", "ubuntu-22.04"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                platform.description(value)

    def test_support_keeps_old_failure_and_cross_boot_separate(self):
        value = platform.support_matrix(PROFILE)
        self.assertFalse(value["cross_boot_recovery"])
        self.assertEqual(value["legacy_memfd_qualification"], "separate-original-failure-preserved")
        self.assertTrue(value["platform"]["legacy_memfd"]["generic_api_unchanged"])
        self.assertFalse(value["platform"]["legacy_memfd"]["ubuntu_24_04_disconnected_memfd_qualified"])

    def test_installed_description_cli_needs_no_git_or_native_execution(self):
        result = subprocess.run([sys.executable, "-I", "-B", str(HERE / "platform.py"),
                                 "describe", "--profile", PROFILE],
                                env={**os.environ, "PATH": "/no-external-commands"},
                                capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), platform.support_matrix(PROFILE))

class ConfigurationControls(unittest.TestCase):
    def test_only_existing_optional_runtime_field_is_added(self):
        value = contract_controls.fixture()
        base = base_configuration(value)
        before = platform.canonical(base)
        config, roots = selected(base, value)
        self.assertEqual(platform.canonical(base), before)
        self.assertEqual(set(config) - set(base), {"hia_worker_connected_verity"})
        restored = copy.deepcopy(config); restored.pop("hia_worker_connected_verity")
        self.assertEqual(restored, base)
        self.assertEqual(len(roots), 3)
        self.assertEqual(set(config["hia_worker_connected_verity"]), {"mode", "manifest", "manifest_sha256"})

    def test_existing_selection_including_null_is_not_rewritten(self):
        for previous in (None, {}, {"mode": "sealed-v1"}, {"mode": "connected-fsverity-v1"}):
            base = base_configuration(contract_controls.fixture())
            base["hia_worker_connected_verity"] = previous
            before = platform.canonical(base)
            with self.subTest(previous=previous), self.assertRaises(ValueError):
                selected(base)
            self.assertEqual(platform.canonical(base), before)

    def test_other_execution_entries_are_refused(self):
        for name in ("hia_native_read", "android_scalar"):
            base = base_configuration(contract_controls.fixture()); base[name] = {}
            with self.subTest(name=name), self.assertRaises(ValueError):
                selected(base)
        for name in ("execution_mode", "linux_owned", "macos_clang", "macos_sdk"):
            base = base_configuration(contract_controls.fixture()); base["hia_worker"][name] = "selected"
            with self.subTest(name=name), self.assertRaises(ValueError):
                selected(base)

    def test_original_terminal_profile_is_not_silently_upgraded(self):
        for profile in ("same-boot-native-terminal-development-v1",
                        "same-boot-system-manager-installed-gateway-development-v1", None):
            base = base_configuration(contract_controls.fixture())
            base["hia_worker_terminal"]["profile"] = profile
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                selected(base)

    def test_nonoperator_nondurable_or_nonlinux_host_is_refused(self):
        for update in ({"platform": "macos"}, {"execution_mode": "isolated"},
                       {"allow_execute": False}, {"allow_job_network": False},
                       {"allow_detached_fallback": True}):
            base = base_configuration(contract_controls.fixture()); base["hosts"]["worker"].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                selected(base)

    def test_operator_authority_is_not_misrepresented_as_a_path_sandbox(self):
        for name in ("protected_path_prefixes", "protected_argument_substrings",
                     "denied_executables", "allowed_cwd_prefixes", "allowed_dangerous_executables"):
            base = base_configuration(contract_controls.fixture()); base["hosts"]["worker"][name] = ["/"]
            with self.subTest(name=name), self.assertRaises(ValueError):
                selected(base)

    def test_missing_tool_or_runtime_source_domain_is_refused(self):
        for field in ("tools", "runtime_sources"):
            value = contract_controls.fixture()
            base = base_configuration(value)
            value[field].pop(next(iter(value[field])))
            with self.subTest(field=field), self.assertRaises(ValueError):
                selected(base=base, value=value)

    def test_other_distribution_or_mode_is_refused(self):
        for update in ({"id": "debian"}, {"version_id": "22.04"}):
            value = contract_controls.fixture(); value["distribution"].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                selected(value=value)
        value = contract_controls.fixture(); value["mode"] = "sealed-v1"
        with self.assertRaises(ValueError):
            selected(value=value)

    def test_missing_or_unreadable_manifest_and_wrong_python_are_refused(self):
        for update in ({"allowed_read_path_prefixes": []},
                       {"allowed_read_path_prefixes": ["/etc/different"]}):
            base = base_configuration(contract_controls.fixture()); base["hosts"]["worker"].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                selected(base)
        base = base_configuration(contract_controls.fixture()); base["hia_worker"]["python_executable"] = "/other"
        with self.assertRaises(ValueError):
            selected(base)

    def test_release_ledger_and_terminal_pins_cannot_be_omitted(self):
        for field in ("worker_release_manifest", "worker_release_sha256",
                      "worker_release_ledger_config", "worker_release_ledger_sha256"):
            base = base_configuration(contract_controls.fixture()); del base["hia_worker"][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                selected(base)
        base = base_configuration(contract_controls.fixture()); base["hia_worker_terminal"]["manifest_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            selected(base)

    def test_new_namespaces_cannot_alias_each_other_or_immutable_inputs(self):
        base = base_configuration(contract_controls.fixture())
        base["state_dir"] = base["hia_worker"]["state_root"]
        with self.assertRaises(ValueError):
            selected(base)
        base = base_configuration(contract_controls.fixture())
        base["hia_worker"]["worker_release_manifest"] = base["hia_worker"]["state_root"] + "/release.json"
        with self.assertRaises(ValueError):
            selected(base)

    def test_duplicate_and_nonfinite_json_are_refused(self):
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                platform.parse(raw)

class InputAndPublicationControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="worker-platform-")
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def test_actual_input_bytes_and_nine_fields_are_retained(self):
        path = self.root / "input"; path.write_bytes(b"bounded input"); path.chmod(0o600)
        value = platform.Inputs(time.monotonic() + 10)
        try:
            self.assertEqual(value.read(path, platform.pin(path.read_bytes())["sha256"]), b"bounded input")
            self.assertEqual(set(value.items[0]["physical"]), set(platform.FIELDS))
            value.check()
        finally:
            value.close()

    def test_symlink_and_hardlink_inputs_are_refused(self):
        path = self.root / "input"; path.write_bytes(b"bounded"); path.chmod(0o600)
        linked = self.root / "symlink"; linked.symlink_to(path)
        value = platform.Inputs(time.monotonic() + 10)
        with self.assertRaises(OSError):
            value.read(linked, platform.pin(path.read_bytes())["sha256"])
        os.link(path, self.root / "hardlink")
        with self.assertRaises(ValueError):
            value.read(path, platform.pin(path.read_bytes())["sha256"])
        value.close()

    def test_same_bytes_replacement_is_refused_while_held(self):
        path = self.root / "input"; path.write_bytes(b"same"); path.chmod(0o600)
        value = platform.Inputs(time.monotonic() + 10)
        value.read(path, platform.pin(path.read_bytes())["sha256"])
        new = self.root / "new"; new.write_bytes(b"same"); new.chmod(0o600)
        os.replace(new, path)
        with self.assertRaises(ValueError):
            value.close()
        self.assertEqual(value.items, [])

    def test_changed_bytes_and_wrong_digest_are_refused(self):
        path = self.root / "input"; path.write_bytes(b"before"); path.chmod(0o600)
        value = platform.Inputs(time.monotonic() + 10)
        with self.assertRaises(ValueError):
            value.read(path, "1" * 64)
        value.read(path, platform.pin(path.read_bytes())["sha256"])
        path.write_bytes(b"after!")
        with self.assertRaises(ValueError):
            value.close()

    def test_existing_namespace_and_dangling_name_are_not_reused(self):
        directory = self.root / "old"; directory.mkdir()
        file = self.root / "file"; file.write_bytes(b"old")
        dangling = self.root / "dangling"; dangling.symlink_to(self.root / "missing")
        for path in (directory, file, dangling):
            with self.subTest(path=path), self.assertRaises(ValueError):
                platform.fresh_path(str(path))
        platform.fresh_path(str(self.root / "new" / "child"))
        self.assertFalse((self.root / "new").exists())

    def test_publication_is_create_only_and_does_not_change_input(self):
        output = self.root / "result"
        value = {"original": "preserved"}
        platform.publish(output, value, {"status": "SELECTION_INPUTS_VERIFIED"}, time.monotonic() + 10)
        self.assertEqual(json.loads((output / "runtime.json").read_bytes()), value)
        self.assertEqual(stat.S_IMODE((output / "runtime.json").stat().st_mode), 0o600)
        before = (output / "runtime.json").read_bytes()
        with self.assertRaises(FileExistsError):
            platform.publish(output, {}, {}, time.monotonic() + 10)
        self.assertEqual((output / "runtime.json").read_bytes(), before)

class AdmissionOrderingControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="worker-platform-order-")
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.manifest = contract_controls.fixture()
        self.base = base_configuration(self.manifest, str(self.root / "namespaces"))
        (self.root / "namespaces/inputs").mkdir(parents=True)
        for path_key, sha_key in (
                ("worker_release_manifest", "worker_release_sha256"),
                ("worker_release_ledger_config", "worker_release_ledger_sha256")):
            target = Path(self.base["hia_worker"][path_key]); target.write_bytes(b"fixture authority")
            target.chmod(0o600)
            self.base["hia_worker"][sha_key] = platform.pin(target.read_bytes())["sha256"]
        target = Path(self.base["hia_worker_terminal"]["manifest"]); target.write_bytes(b"fixture terminal")
        target.chmod(0o600)
        self.base["hia_worker_terminal"]["manifest_sha256"] = platform.pin(target.read_bytes())["sha256"]
        self.base_path = self.root / "base.json"
        self.base_path.write_bytes(platform.canonical(self.base)); self.base_path.chmod(0o600)
        self.output = self.root / "configured"
        self.events = []
        self.consumer = types.SimpleNamespace(verify_release=lambda *_: {"scope": "inert package fixture"})
        self.package_stub = lambda *_: (self.consumer, {"files": {}}, {}, {"scope": "inert package fixture"})
        self.manifest_path = "/etc/hepta-worker-connected-verity/" + self.manifest["deployment"] + "/manifest.json"

    def run_config(self, installation=None, package=None, publish=None):
        def preflight(*_):
            self.assertFalse(self.output.exists())
            self.events.extend(("manifest", "kernel", "eight-tools", "named-manager"))
            return self.manifest, {"scope": "mocked source-control preflight; not kernel qualification"}
        actual_publish = platform.publish
        def publishing(*args):
            self.assertEqual(self.events, ["manifest", "kernel", "eight-tools", "named-manager"])
            return actual_publish(*args)
        with mock.patch.object(platform, "package_admission", side_effect=package or self.package_stub), \
             mock.patch.object(platform, "installation_admission", side_effect=installation or preflight), \
             mock.patch.object(platform, "publish", side_effect=publish or publishing):
            return platform.configure(profile=PROFILE, package_root=str(self.root / "package"),
                package_sha256="a" * 64, installation_manifest=self.manifest_path,
                installation_sha256="b" * 64, base_config=str(self.base_path),
                base_sha256=platform.pin(self.base_path.read_bytes())["sha256"], output=str(self.output))

    def test_successful_source_control_orders_admission_before_first_write(self):
        before = self.base_path.read_bytes()
        result = self.run_config()
        self.assertEqual(result["status"], "PASS_EXPLICIT_PLATFORM_CONFIGURATION")
        self.assertEqual(result["closure_errors"], [])
        self.assertFalse(result["worker_qualified"])
        self.assertFalse(result["installed_rust_consumer_qualified"])
        self.assertEqual(self.base_path.read_bytes(), before)
        self.assertEqual(json.loads((self.output / "runtime.json").read_bytes())["hia_worker_connected_verity"]["mode"],
                         platform.PLATFORM["mode"])
        self.assertEqual(json.loads((self.output / "PLATFORM_SELECTION.json").read_bytes())["status"],
                         "SELECTION_INPUTS_VERIFIED")
        self.assertTrue(all(not Path(path).exists() for path in result["fresh_namespaces"]))

    def test_missing_package_refuses_before_platform_probe_or_output(self):
        def failure(*_):
            raise FileNotFoundError("selected package manifest missing")
        result = self.run_config(package=failure)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(self.events, [])
        self.assertFalse(self.output.exists())

    def test_kernel_or_tool_preflight_failure_never_writes_config(self):
        for reason in ("manifest missing", "kernel version differs", "tool bytes differ", "named manager absent"):
            def failure(*_):
                raise ValueError(reason)
            with self.subTest(reason=reason):
                result = self.run_config(installation=failure)
                self.assertEqual(result["status"], "FAIL")
                self.assertFalse(self.output.exists())

    def test_existing_worker_namespace_is_observed_not_migrated(self):
        old = Path(self.base["hia_worker"]["state_root"]); old.mkdir()
        marker = old / "UNKNOWN"; marker.write_bytes(b"retain original effect")
        result = self.run_config()
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(self.output.exists())
        self.assertEqual(marker.read_bytes(), b"retain original effect")

    def test_package_change_at_final_check_prevents_publication(self):
        self.consumer.verify_release = lambda *_: {"scope": "changed"}
        result = self.run_config()
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(self.output.exists())

    def test_partial_publication_is_reported_failed_and_preserved(self):
        def failure(*args):
            self.output.mkdir(); (self.output / "partial").write_bytes(b"retained")
            raise OSError("publication failure")
        result = self.run_config(publish=failure)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["published_output_may_exist"])
        self.assertEqual((self.output / "partial").read_bytes(), b"retained")

if __name__ == "__main__":
    unittest.main()
