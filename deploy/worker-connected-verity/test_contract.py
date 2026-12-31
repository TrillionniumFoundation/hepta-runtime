#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Source/contract controls. Kernel execution is a separate privileged VM gate."""
import copy
import importlib.util
import json
import os
import stat
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve(strict=True).parent
ROOT = HERE.parents[1]

def load_module(name, filename):
    module = types.ModuleType(name)
    module.__file__ = str(filename)
    exec(compile(filename.read_bytes(), str(filename), "exec", dont_inherit=True, optimize=0),
         module.__dict__)
    return module

policy = load_module("_verity_contract_policy", HERE / "policy.py")

IMAGE_PATH = ROOT / "src/mcp/runtime/hia_worker_verity_image_v1.py"
image = load_module("_verity_contract_controls", IMAGE_PATH)

def fixture():
    deployment = "contract-control"
    root = "/opt/hepta-worker-connected-verity/" + deployment + "/images"
    pins = {name: {"bytes": len((ROOT/name).read_bytes()), "sha256": policy.sha((ROOT/name).read_bytes())}
            for name in policy.SOURCE_PATHS}
    def pin(path, raw=b"test source\n"):
        return {"path": path, "bytes": len(raw), "sha256": policy.sha(raw)}
    tools = {role: pin("/usr/bin/verity-test-" + role) for role in policy.ROLES}
    for role, path in (("systemd", "/usr/lib/systemd/systemd"),
                       ("executor", "/usr/lib/systemd/systemd-executor"),
                       ("apparmor_parser", "/usr/sbin/apparmor_parser")):
        tools[role]["path"] = path
    digest = "a" * 64
    info = {"st_dev": 1, "st_ino": 21, "st_uid": 0, "st_gid": 0, "st_mode": 0o100555,
            "st_nlink": 1, "st_size": 976, "st_mtime_ns": 100000000000000001,
            "st_ctime_ns": 100000000000000002}
    config = "/etc/hepta-worker-connected-verity/" + deployment
    contract_pin = pins["src/mcp/runtime/hia_worker_verity_image_v1.py"]
    return {
        "schema": image.MANIFEST_SCHEMA, "mode": image.MODE, "deployment": deployment,
        "uid": 1000, "gid": 1000, "boot_id": "12345678-1234-1234-1234-123456789abc",
        "initial_user_namespace": "user:[4026531837]",
        "profile": "hepta-connected-verity-" + deployment, "image_root": root,
        "images": [{"path": root + "/" + digest + ".elf", "bytes": 976, "sha256": digest,
                    "physical": info, "verity": {"algorithm": 1, "digest": "b" * 64, "block_size": 4096}}],
        "runtime_sources": pins, "tools": tools,
        "distribution": {"id": "ubuntu", "version_id": "24.04", "kernel": "6.8.0-test",
                         "systemd": "255.4-test", "apparmor": "4.0.1-test"},
        "original_policy": pin("/etc/apparmor.d/unprivileged_userns"),
        "manager_template": pin("/usr/lib/systemd/system/user@.service"),
        "policy": pin("/etc/apparmor.d/hepta-connected-verity-" + deployment),
        "dropin": pin("/etc/systemd/system/user@1000.service.d/70-hepta-connected-verity-" + deployment + ".conf"),
        "installed_support": {
            "image_contract": {"path": config + "/image_contract.py", **contract_pin},
            "preflight": pin(config + "/preflight.py", (HERE/"preflight.py").read_bytes())}
    }

def capture(value=None):
    value = fixture() if value is None else value
    raw = image.canonical(value)
    info = {"st_dev": 1, "st_ino": 31, "st_uid": 0, "st_gid": 0, "st_mode": 0o100444,
            "st_nlink": 1, "st_size": len(raw), "st_mtime_ns": 100000000000000003,
            "st_ctime_ns": 100000000000000004}
    return {"path": "/etc/hepta-worker-connected-verity/" + value["deployment"] + "/manifest.json",
            "bytes": len(raw), "sha256": image.digest(raw), "physical": info,
            "manifest_json": raw.decode()}

class ImmutableContractControls(unittest.TestCase):
    def test_canonical_capture_keeps_large_integer_identity(self):
        original = fixture()
        self.assertEqual(image.validate_capture(capture(original)), original)
        self.assertEqual(image.parse(image.canonical(original)), original)

    def test_duplicate_or_nonfinite_json_is_rejected(self):
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                image.parse(raw)

    def test_wrong_protocol_or_unknown_manifest_field_is_rejected(self):
        for update in ({"mode":"sealed-v1"}, {"schema":"old"}, {"fallback":True}):
            value = fixture()
            value.update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                image.validate_capture(capture(value))

    def test_mutable_linked_or_nonroot_image_is_rejected(self):
        for update in ({"st_mode":0o100755}, {"st_nlink":2}, {"st_uid":1000},
                       {"st_gid":1000}, {"st_ino":0}, {"st_size":977}):
            value = fixture()
            value["images"][0]["physical"].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                image.validate_capture(capture(value))

    def test_image_path_digest_and_extent_cannot_be_substituted(self):
        for update in ({"path":"/tmp/image"}, {"sha256":"0"*64}, {"bytes":True},
                       {"bytes":183}, {"bytes":(1<<20)+1}):
            value = fixture()
            value["images"][0].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                image.validate_capture(capture(value))

    def test_unknown_or_mutated_verity_descriptor_is_rejected(self):
        for update in ({"algorithm":2}, {"algorithm":True}, {"digest":"0"*64},
                       {"block_size":1024}, {"signature":"claimed"}):
            value = fixture()
            value["images"][0]["verity"].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                image.validate_capture(capture(value))

    def test_duplicate_and_unordered_images_are_rejected(self):
        value = fixture()
        value["images"].append(copy.deepcopy(value["images"][0]))
        with self.assertRaises(ValueError):
            image.validate_capture(capture(value))
        second = copy.deepcopy(value["images"][0])
        second["sha256"] = "9" * 64
        second["path"] = value["image_root"] + "/" + second["sha256"] + ".elf"
        value["images"][1] = second
        with self.assertRaises(ValueError):
            image.validate_capture(capture(value))

    def test_manifest_bytes_and_physical_record_are_both_required(self):
        for mutate in (
            lambda x: x.update(sha256="c"*64),
            lambda x: x.update(manifest_json=x["manifest_json"]+" "),
            lambda x: x["physical"].update(st_nlink=2),
            lambda x: x["physical"].update(st_mode=0o100644),
            lambda x: x["physical"].update(st_uid=1000),
            lambda x: x.update(path="/tmp/manifest.json"),
        ):
            value = capture()
            mutate(value)
            with self.assertRaises(ValueError):
                image.validate_capture(value)

    def test_preflight_contract_cannot_differ_from_compiled_image_source(self):
        value = fixture()
        value["installed_support"]["image_contract"]["sha256"] = "c"*64
        with self.assertRaises(ValueError):
            image.validate_capture(capture(value))

    def test_policy_tool_alias_and_platform_substitution_are_rejected(self):
        for mutate in (
            lambda x: x["tools"]["executor"].update(path=x["tools"]["python"]["path"]),
            lambda x: x["tools"].pop("dbus"),
            lambda x: x["distribution"].update(version_id="22.04"),
            lambda x: x.update(profile="unconfined"),
            lambda x: x["dropin"].update(path="/etc/systemd/system/user@1001.service.d/other.conf"),
        ):
            value = fixture()
            mutate(value)
            with self.assertRaises(ValueError):
                image.validate_capture(capture(value))

    def test_initial_and_exact_private_mapping_have_distinct_root_views(self):
        manifest = fixture()
        initial = {"boot_id":manifest["boot_id"], "user_namespace":manifest["initial_user_namespace"],
                   "uid_map":"0 0 4294967295\n", "gid_map":"0 0 4294967295\n"}
        self.assertEqual(image._view_ids(manifest, initial, time.monotonic()+2, True), (0,0))
        private = {**initial, "user_namespace":"user:[42]", "uid_map":"1000 1000 1\n", "gid_map":"1000 1000 1\n"}
        with mock.patch.object(image, "_text", return_value="65534\n"):
            self.assertEqual(image._view_ids(manifest, private, time.monotonic()+2), (65534,65534))

    def test_wrong_boot_owner_extent_and_capture_namespace_are_rejected(self):
        value = fixture()
        context = {"boot_id":value["boot_id"], "user_namespace":"user:[42]",
                   "uid_map":"1000 1000 1\n", "gid_map":"1000 1000 1\n"}
        for update, initial in (({"boot_id":"another"},False),
                                ({"uid_map":"0 1000 1\n"},False),
                                ({"gid_map":"1000 1000 2\n"},False), ({},True)):
            with self.subTest(update=update), self.assertRaises(ValueError):
                image._view_ids(value, {**context, **update}, time.monotonic()+2, initial)

class InputPhysicalControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-verity-contract-")
        self.root = Path(self.temp.name)
        self.path = self.root/"input"
        self.raw = b"complete bytes\n"
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.pin = {"path":str(self.path), "bytes":len(self.raw), "sha256":policy.sha(self.raw)}

    def tearDown(self):
        self.temp.cleanup()

    def capture(self, filename=None):
        return policy.capture(str(filename or self.path), self.pin, os.getuid(), time.monotonic()+2)

    def test_complete_regular_input_is_captured_with_exact_nine_fields(self):
        result = self.capture()
        self.assertEqual(result["physical"], policy.physical(self.path.stat()))
        self.assertEqual(result["sha256"], self.pin["sha256"])
        self.assertEqual(set(result["physical"]), set(policy.FIELDS))

    def test_final_symlink_and_ancestor_symlink_are_refused(self):
        alias = self.root/"alias"
        alias.symlink_to(self.path)
        with self.assertRaises(OSError):
            self.capture(alias)
        directory = self.root/"directory"
        directory.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.capture(directory/"input")

    def test_hardlinked_input_is_refused(self):
        os.link(self.path, self.root/"other")
        with self.assertRaises(ValueError):
            self.capture()

    def test_same_bytes_name_replacement_is_refused_and_closes_descriptors(self):
        replacement = self.root/"replacement"
        replacement.write_bytes(self.raw)
        replacement.chmod(0o600)
        read = os.read
        changed = False
        def replace_after_read(descriptor, count):
            nonlocal changed
            raw = read(descriptor,count)
            if raw and not changed:
                changed = True
                os.replace(replacement,self.path)
            return raw
        before = len(os.listdir("/proc/self/fd"))
        with mock.patch.object(policy.os,"read",side_effect=replace_after_read):
            with self.assertRaisesRegex(ValueError,"changed while held|name changed"):
                self.capture()
        self.assertEqual(len(os.listdir("/proc/self/fd")),before)

    def test_wrong_complete_digest_and_deadline_are_refused(self):
        self.pin["sha256"] = "c"*64
        with self.assertRaisesRegex(ValueError,"bytes differ"):
            self.capture()
        with self.assertRaises(TimeoutError):
            policy.capture(str(self.path),self.pin,os.getuid(),time.monotonic()-1)

class ExplicitPolicyControls(unittest.TestCase):
    def provision(self):
        observed = fixture()
        return {"schema":policy.SCHEMA,"mode":policy.MODE,"deployment":observed["deployment"],
            "account":{"uid":1000,"gid":1000,"name":"hepta"},
            "runtime":{"root":str(ROOT),"commit":"a"*40,"tree":"b"*40},
            "runtime_sources":{name:{"path":str(ROOT/name),**pin}
                               for name,pin in observed["runtime_sources"].items()},
            "images":[{"path":"/tmp/selected-entry","bytes":976,"sha256":"a"*64}],
            "tools":observed["tools"],"distribution":observed["distribution"],
            "original_policy":observed["original_policy"],"manager_template":observed["manager_template"]}

    def test_profile_grants_only_the_fixed_tools_and_exact_image_paths(self):
        value = self.provision()
        policy.validate(value)
        text = policy.render_profile(value).decode()
        execute = [line.strip() for line in text.splitlines() if line.endswith('" ix,')]
        expected = {value["tools"][role]["path"] for role in policy.EXEC_ROLES}
        expected.add(policy.locations(value)["images"]+"/"+"a"*64+".elf")
        self.assertEqual(set(execute), {'"'+path+'" ix,' for path in expected})
        self.assertEqual(len(execute),len(expected))
        self.assertFalse(any("*" in line or "memfd:" in line for line in execute))
        self.assertEqual([line.strip() for line in text.splitlines() if "capability" in line],
                         ["capability sys_admin,"])
        self.assertEqual(text.count('  "/" r,'),1)
        self.assertIn("audit deny change_profile,",text)

    def test_only_named_instance_dropin_selects_mode_without_start_or_stop(self):
        value = self.provision()
        text = policy.render_dropin(value).decode()
        self.assertIn("AppArmorProfile=hepta-connected-verity-contract-control",text)
        self.assertIn(" -I -B ",text)
        self.assertIn(" --before-manager\n",text)
        self.assertNotIn("ProtectControlGroups=",text)
        self.assertNotIn("ExecStart=",text)
        self.assertNotIn("systemctl",text)

    def test_policy_syntax_and_alternate_mode_cannot_enter_manifest_paths(self):
        for update in ({"deployment":"escape\nprofile other"},
                       {"mode":"sealed-v1"}, {"mode":"connected-exec-v2"}):
            value = self.provision()
            value.update(update)
            with self.assertRaises(ValueError):
                policy.render_profile(value)


class UserManagerBaselineControls(unittest.TestCase):
    BASELINE = {"ProtectControlGroups": "no", "NoNewPrivileges": "no",
                "Delegate": "yes", "Restart": "no", "KillMode": "mixed"}

    def setUp(self):
        self.preflight = load_module("_verity_manager_preflight_controls", HERE / "preflight.py")
        self.installer = load_module("_verity_manager_install_controls", HERE / "install.py")
        self.manifest = fixture()
        self.properties = {"ActiveState": "active", "MainPID": "817",
                           "AppArmorProfile": self.manifest["profile"], **self.BASELINE}
        self.proc_status = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t0\n"
        self.proc_stat = "817 (systemd) " + " ".join(["S", "1", "817"] + ["0"] * 16 + ["4242"])

    def observe(self, properties=None, status=None, after=None, label=None):
        values = self.properties if properties is None else properties
        result = {"returncode": 0, "stdout": "".join(k + "=" + v + "\n" for k, v in values.items()),
                  "stderr": ""}
        texts = [self.proc_stat, self.proc_status if status is None else status,
                 self.manifest["profile"] + " (enforce)" if label is None else label,
                 self.proc_stat if after is None else after]
        with mock.patch.object(self.preflight, "command", return_value=result) as command, \
             mock.patch.object(self.preflight, "os_text", side_effect=texts):
            observed = self.preflight.manager_observation(self.manifest, time.monotonic() + 2)
        self.assertIn("user@1000.service", command.call_args.args[0])
        return observed

    def test_active_noble_manager_baseline_is_observed_without_changing_it(self):
        observed = self.observe()
        self.assertEqual(observed["pid"], 817)
        self.assertEqual(observed["proc_status"], self.proc_status)
        self.assertEqual(observed["profile"], self.manifest["profile"] + " (enforce)")
        self.assertEqual(policy.PROPERTIES, self.BASELINE)

    def test_manager_property_changes_and_missing_fields_are_refused(self):
        other = {"ProtectControlGroups": "yes", "NoNewPrivileges": "yes",
                 "Delegate": "no", "Restart": "always", "KillMode": "control-group"}
        for key, value in other.items():
            with self.subTest(key=key, case="changed"), self.assertRaisesRegex(ValueError, "manager isolation"):
                self.observe({**self.properties, key: value})
            missing = dict(self.properties)
            del missing[key]
            with self.subTest(key=key, case="missing"), self.assertRaisesRegex(ValueError, "property set"):
                self.observe(missing)

    def test_manager_process_identity_must_match_its_exact_daemon_baseline(self):
        for status in (
            self.proc_status.replace("NoNewPrivs:\t0", "NoNewPrivs:\t1"),
            self.proc_status.replace("Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t0\t0\t0"),
            self.proc_status.replace("Gid:\t1000\t1000\t1000\t1000", "Gid:\t0\t0\t0\t0"),
        ):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "manager identity"):
                self.observe(status=status)
        with self.assertRaisesRegex(ValueError, "incarnation changed"):
            self.observe(after=self.proc_stat.rsplit(" ", 1)[0] + " 4243")
        with self.assertRaisesRegex(ValueError, "manager label differs"):
            self.observe(label="unconfined")

    def test_inactive_manager_installation_guard_uses_the_same_baseline(self):
        value = ExplicitPolicyControls().provision()
        fields = {"ActiveState": "inactive", "SubState": "dead", "MainPID": "0", **self.BASELINE}
        def query(values):
            def run(argv):
                self.assertIn("user@1000.service", argv)
                return {"argv": argv, "returncode": 0,
                        "stdout": "".join(k + "=" + v + "\n" for k, v in values.items()), "stderr": ""}
            return run
        self.assertEqual(self.installer.manager_inactive(value, query(fields))["properties"], fields)
        for key, changed in (("ProtectControlGroups", "yes"), ("NoNewPrivileges", "yes"),
                             ("Delegate", "no"), ("Restart", "always"), ("KillMode", "control-group")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "manager isolation"):
                self.installer.manager_inactive(value, query({**fields, key: changed}))
        for update in ({"ActiveState": "active"}, {"SubState": "running"}, {"MainPID": "817"}):
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, "not inactive"):
                self.installer.manager_inactive(value, query({**fields, **update}))

    def test_named_profile_dropin_does_not_reconfigure_daemon_or_worker_properties(self):
        rendered = policy.render_dropin(ExplicitPolicyControls().provision()).decode()
        for name in self.BASELINE:
            self.assertNotIn(name + "=", rendered)
        self.assertIn("AppArmorProfile=hepta-connected-verity-contract-control", rendered)
        self.assertNotIn("ExecStart=", rendered)
        self.assertNotIn("systemctl", rendered)


class ManagerPrestartCapabilityControls(unittest.TestCase):
    def setUp(self):
        self.preflight = load_module("_verity_prestart_capability_controls", HERE / "preflight.py")
        self.manifest = fixture()
        self.cap = 1 << 35
        self.before = {"pid": 817, "parent": 1, "start_ticks": 4242,
                       "uid": [1000] * 3, "gid": [1000] * 3,
                       "profile": self.manifest["profile"] + " (enforce)",
                       "user_namespace": self.manifest["initial_user_namespace"],
                       "cgroup": "0::/user.slice/user-1000.slice/user@1000.service\n",
                       "no_new_privileges": 0,
                       "capabilities": {"CapInh": self.cap, "CapPrm": self.cap,
                                        "CapEff": self.cap, "CapAmb": self.cap,
                                        "CapBnd": (1 << 41) - 1}}
        self.after = copy.deepcopy(self.before)
        for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            self.after["capabilities"][key] = 0

    def invoke(self, before=None, after=None, prctl=0, capset=0):
        before = copy.deepcopy(self.before if before is None else before)
        after = copy.deepcopy(self.after if after is None else after)
        library = mock.Mock()
        library.prctl.return_value = prctl
        def clear(header, data):
            self.assertEqual(header._obj.version, 0x20080522)
            self.assertEqual(header._obj.pid, 0)
            self.assertEqual([(row.effective, row.permitted, row.inheritable) for row in data],
                             [(0, 0, 0), (0, 0, 0)])
            return capset
        library.capset.side_effect = clear
        trace = {}
        with mock.patch.object(self.preflight, "manager_prestart_credentials",
                               side_effect=[before, after]) as observe, \
             mock.patch.object(self.preflight.ctypes, "CDLL", return_value=library):
            self.preflight.drop_manager_prestart_capabilities(self.manifest, time.monotonic() + 2, trace)
        library.prctl.assert_called_once_with(47, 4, 0, 0, 0)
        library.capset.assert_called_once()
        self.assertEqual(observe.call_count, 2)
        return trace

    def observed_credentials(self, changes=None, threads=None, uid=None, gid=None):
        status = ("Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
                  "NoNewPrivs:\t0\n" + "".join(key + ":\t" + format(value, "016x") + "\n"
                                                for key, value in self.before["capabilities"].items()))
        values = {"/proc/self/status": status,
                  "/proc/self/attr/current": self.before["profile"] + "\n",
                  "/proc/sys/kernel/random/boot_id": self.manifest["boot_id"] + "\n",
                  "/proc/self/uid_map": "0 0 4294967295\n",
                  "/proc/self/gid_map": "0 0 4294967295\n",
                  "/proc/self/stat": "817 (python) " + " ".join(["S", "1", "817"] + ["0"] * 16 + ["4242"]),
                  "/proc/self/cgroup": self.before["cgroup"]}
        values.update(changes or {})
        with mock.patch.object(self.preflight, "os_text", side_effect=lambda p: values[p]), \
             mock.patch.object(self.preflight.os, "getpid", return_value=817), \
             mock.patch.object(self.preflight.os, "getresuid", return_value=(1000,)*3 if uid is None else uid), \
             mock.patch.object(self.preflight.os, "getresgid", return_value=(1000,)*3 if gid is None else gid), \
             mock.patch.object(self.preflight.os, "readlink", return_value=self.manifest["initial_user_namespace"]), \
             mock.patch.object(self.preflight.os, "listdir", return_value=["817"] if threads is None else threads):
            return self.preflight.manager_prestart_credentials(self.manifest, time.monotonic() + 2)

    def test_actual_credential_fields_are_captured_before_any_change(self):
        self.assertEqual(self.observed_credentials(), self.before)

    def test_wrong_prestart_identity_namespace_profile_and_threads_are_refused(self):
        for changes in (
            {"/proc/self/attr/current": "unconfined\n"},
            {"/proc/sys/kernel/random/boot_id": "different-boot\n"},
            {"/proc/self/uid_map": "1000 1000 1\n"},
            {"/proc/self/gid_map": "1000 1000 1\n"},
            {"/proc/self/status": "Uid:\t0\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.observed_credentials(changes)
        for kwargs in ({"threads": ["817", "818"]}, {"uid": (1000, 0, 1000)}, {"gid": (1000, 0, 1000)}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.observed_credentials(**kwargs)

    def test_only_calling_thread_sets_are_zeroed_and_identity_is_preserved(self):
        trace = self.invoke()
        self.assertEqual(trace["scope"], "preflight-calling-thread-only")
        self.assertEqual(trace["before"], self.before)
        self.assertEqual(trace["after"], self.after)
        self.assertEqual([x["operation"] for x in trace["operations"]],
                         ["PR_CAP_AMBIENT_CLEAR_ALL", "capset-zero-current-thread-v3"])

    def test_zero_capability_prestart_is_also_valid(self):
        trace = self.invoke(before=self.after)
        self.assertEqual(trace["before"], trace["after"])

    def test_other_inherited_capabilities_are_rejected_before_any_syscall(self):
        for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            before = copy.deepcopy(self.before)
            before["capabilities"][key] |= 1 << 10
            with self.subTest(key=key), \
                 mock.patch.object(self.preflight, "manager_prestart_credentials", return_value=before), \
                 mock.patch.object(self.preflight.ctypes, "CDLL") as library:
                with self.assertRaisesRegex(ValueError, "unexpected pre-start inherited capability"):
                    self.preflight.drop_manager_prestart_capabilities(self.manifest, time.monotonic()+2, {})
                library.assert_not_called()

    def test_failed_removal_refuses_instead_of_running_original_capture(self):
        for operation in ("prctl", "capset"):
            library = mock.Mock()
            library.prctl.return_value = -1 if operation == "prctl" else 0
            library.capset.return_value = -1
            trace = {}
            with self.subTest(operation=operation), \
                 mock.patch.object(self.preflight, "manager_prestart_credentials", return_value=self.before) as observe, \
                 mock.patch.object(self.preflight.ctypes, "CDLL", return_value=library):
                with self.assertRaisesRegex(ValueError, "capability removal failed"):
                    self.preflight.drop_manager_prestart_capabilities(self.manifest, time.monotonic()+2, trace)
                self.assertEqual(observe.call_count, 1)
                if operation == "prctl":
                    library.capset.assert_not_called()
                self.assertEqual(trace["operations"][-1]["returncode"], -1)

    def test_residual_capability_or_changed_identity_and_bounding_set_is_refused(self):
        changes = [
            lambda x: x["capabilities"].update(CapEff=1),
            lambda x: x["capabilities"].update(CapBnd=0),
            lambda x: x.update(uid=[0]*3),
            lambda x: x.update(user_namespace="user:[42]"),
            lambda x: x.update(profile="unconfined"),
            lambda x: x.update(parent=2),
            lambda x: x.update(start_ticks=4243),
        ]
        for change in changes:
            after = copy.deepcopy(self.after)
            change(after)
            with self.subTest(after=after), self.assertRaises(ValueError):
                self.invoke(after=after)

    def test_original_preflight_deadline_applies_between_removal_calls(self):
        library = mock.Mock()
        library.prctl.return_value = 0
        with mock.patch.object(self.preflight, "manager_prestart_credentials", return_value=self.before), \
             mock.patch.object(self.preflight.ctypes, "CDLL", return_value=library), \
             mock.patch.object(self.preflight.time, "monotonic", side_effect=[0, 2]):
            with self.assertRaisesRegex(ValueError, "preflight20 expired"):
                self.preflight.drop_manager_prestart_capabilities(self.manifest, 1, {})
        library.prctl.assert_called_once()
        library.capset.assert_not_called()

if __name__ == "__main__":
    unittest.main()
