#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Closed policy-input and execution-scope controls; no kernel policy changes."""
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import policy

def sample_manifest():
    def item(path):
        return {"path": path, "bytes": 7, "sha256": "a"*64}
    paths = {"python": "/usr/bin/python3.12", "systemd": "/usr/lib/systemd/systemd",
             "executor": "/usr/lib/systemd/systemd-executor", "systemctl": "/usr/bin/systemctl",
             "systemd_run": "/usr/bin/systemd-run", "apparmor_parser": "/usr/sbin/apparmor_parser",
             "dpkg_query": "/usr/bin/dpkg-query", "dbus": "/usr/bin/dbus-daemon"}
    root = "/home/hepta/task/reviewed/Runtime"
    return {"schema": policy.SCHEMA, "selection": policy.SELECTION,
            "task_id": "test-sealed-001",
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "account": {"uid": 1000, "gid": 1000, "name": "hepta"},
            "runtime": {"root": root, "commit": "1"*40, "tree": "2"*40},
            "tools": {k: item(v) for k,v in paths.items()},
            "sources": {k: item(root+"/"+k) for k in policy.SOURCE_PATHS},
            "images": [item("/home/hepta/task/reviewed/worker.elf")],
            "distribution": {"id": "ubuntu", "version_id": "24.04",
                             "systemd": "255.4-1ubuntu8.19",
                             "apparmor": "4.0.1really4.0.1-0ubuntu0.24.04.9",
                             "kernel": "6.8.0-155-generic"},
            "original_policy": item("/etc/apparmor.d/unprivileged_userns"),
            "manager_template": item("/usr/lib/systemd/system/user@.service")}

class PolicyInputs(unittest.TestCase):
    def rejects(self, change):
        obj = sample_manifest()
        change(obj)
        with self.assertRaises(policy.Refused):
            policy.validate(obj)

    def test_explicit_valid_manifest_and_exact_digest(self):
        obj = sample_manifest()
        raw = json.dumps(obj).encode()
        self.assertEqual(policy.load_manifest(raw, hashlib.sha256(raw).hexdigest()), obj)
        with self.assertRaises(policy.Refused):
            policy.load_manifest(raw, "b"*64)

    def test_duplicate_json_key_is_rejected_even_with_matching_digest(self):
        raw = b'{"schema":"one","schema":"two"}'
        with self.assertRaisesRegex(policy.Refused, "duplicate"):
            policy.load_manifest(raw, hashlib.sha256(raw).hexdigest())

    def test_unknown_field_is_not_ignored(self):
        self.rejects(lambda m: m.update(fallback=True))

    def test_default_or_other_selection_does_not_gain_permission(self):
        self.rejects(lambda m: m.update(selection="sealed-v1"))

    def test_root_and_boolean_account_are_refused(self):
        for uid in (0, True, "1000"):
            with self.subTest(uid=uid):
                self.rejects(lambda m: m["account"].update(uid=uid))

    def test_policy_syntax_in_task_name_is_refused(self):
        for text in ("test-*", "test\nprofile bypass", "../test-task"):
            with self.subTest(text=text):
                self.rejects(lambda m: m.update(task_id=text))

    def test_source_closure_cannot_be_reduced_or_moved(self):
        first = policy.SOURCE_PATHS[0]
        self.rejects(lambda m: m["sources"].pop(first))
        self.rejects(lambda m: m["sources"][first].update(path="/tmp/jobs.rs"))

    def test_tool_alias_or_policy_glob_is_refused(self):
        self.rejects(lambda m: m["tools"].update(dbus=copy.deepcopy(m["tools"]["python"])))
        for path in ("/usr/bin/python*", "/usr/bin/@{OTHER}"):
            with self.subTest(path=path):
                self.rejects(lambda m: m["tools"]["python"].update(path=path))

    def test_images_are_bounded_unique_and_digest_bound(self):
        self.rejects(lambda m: m.update(images=[]))
        self.rejects(lambda m: m["images"].append(copy.deepcopy(m["images"][0])))
        self.rejects(lambda m: m["images"][0].update(sha256="a"*63))
        self.rejects(lambda m: m["images"][0].update(bytes=True))

    def test_policy_never_executes_every_disconnected_object(self):
        obj = sample_manifest()
        text = policy.render_profile(obj, "a"*64).decode()
        loc = policy.locations(obj)
        self.assertIn("audit capability sys_admin,", text)
        self.assertIn("audit deny change_profile,", text)
        self.assertIn("allow userns,", text)
        self.assertIn("attach_disconnected.path="+loc["disconnected"]+"/", text)
        executions = [line.strip() for line in text.splitlines() if line.endswith(" ix,")]
        expected = {'"'+obj["tools"][r]["path"]+'" ix,' for r in policy.EXECUTABLE_ROLES}
        expected.add('"'+loc["disconnected"]+'/memfd:hepta-selected-worker-entry" ix,')
        self.assertEqual(set(executions), expected)
        self.assertNotIn("ux,", text)
        self.assertNotIn("pix /**", text)
        self.assertNotIn("flags=(unconfined)", text)

    def test_dropin_selects_one_manager_without_weakening_worker_options(self):
        obj = sample_manifest()
        text = policy.render_dropin(obj, "a"*64).decode()
        loc = policy.locations(obj)
        self.assertEqual(loc["manager_unit"], "user@1000.service")
        self.assertIn("AppArmorProfile="+loc["profile_name"], text)
        self.assertIn("--before-manager", text)
        for key in ("ProtectControlGroups", "NoNewPrivileges", "Delegate", "ExecStart="):
            self.assertNotIn(key, text)

    def test_other_distribution_or_original_profile_path_is_refused(self):
        self.rejects(lambda m: m["distribution"].update(version_id="22.04"))
        self.rejects(lambda m: m["original_policy"].update(path="/etc/apparmor.d/other"))


    def test_root_directory_read_is_the_only_policy_delta(self):
        text = policy.render_profile(sample_manifest(), "a"*64).decode()
        root_read = '  "/" r,\n'
        previous_without_root_read = "# Explicit sealed Worker installation; original policy is unchanged.\n# Administrator manifest SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nabi <abi/4.0>,\nprofile hepta-sealed-test-sealed-001 flags=(attach_disconnected.path=/run/hepta-worker-sealed/test-sealed-001/disconnected/) {\n  audit deny capability,\n  audit deny change_profile,\n  allow network,\n  allow signal,\n  allow dbus,\n  allow file rwlkm /**,\n  allow unix,\n  allow mqueue,\n  allow ptrace,\n  allow userns,\n  \"/usr/bin/dbus-daemon\" ix,\n  \"/usr/bin/dpkg-query\" ix,\n  \"/usr/bin/python3.12\" ix,\n  \"/usr/bin/systemctl\" ix,\n  \"/usr/bin/systemd-run\" ix,\n  \"/usr/lib/systemd/systemd\" ix,\n  \"/usr/lib/systemd/systemd-executor\" ix,\n  \"/run/hepta-worker-sealed/test-sealed-001/disconnected/memfd:hepta-selected-worker-entry\" ix,\n}\n"
        self.assertEqual(text.count(root_read), 1)
        prior_capability = "  audit capability sys_admin,\n"
        self.assertEqual(text.count(prior_capability), 1)
        previous = text.replace(prior_capability, "  audit deny capability,\n", 1)
        self.assertEqual(previous.replace(root_read, "", 1), previous_without_root_read)
        self.assertNotIn('  "/" ix,', text)


    def test_user_namespace_mapping_capability_is_closed(self):
        obj = sample_manifest()
        rendered = policy.render_profile(obj, "a"*64).decode()
        capabilities = [line.strip() for line in rendered.splitlines()
                        if "capability" in line and not line.lstrip().startswith("#")]
        self.assertEqual(capabilities, ["audit capability sys_admin,"])
        self.assertIn("audit deny change_profile,", rendered)
        self.assertNotIn("capability setuid", rendered)
        self.assertNotIn("capability setgid", rendered)
        self.assertNotIn("capability,", rendered)
        for field in ("capability", "capabilities", "ambient_capabilities"):
            with self.subTest(field=field):
                self.rejects(lambda manifest: manifest.update({field: ["all"]}))

if __name__ == "__main__":
    unittest.main()
