"""Finite source/staging admission controls; no root installation is performed."""
import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

path = Path(__file__).with_name("hia_installed_terminal_install.py")
spec = importlib.util.spec_from_file_location("gateway_stager", path)
stager = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), stager.__dict__)


def fixture():
    package = {}
    for name in stager.FILES:
        raw = ("# finite source control for " + name + "\n").encode()
        package[name] = {"bytes": len(raw), "sha256": stager.digest(raw),
                         "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                         "data_base64": base64.b64encode(raw).decode()}
    return {"schema": stager.SCHEMA, "boot_id": "01234567-89ab-cdef-0123-456789abcdef",
            "machine_identity_sha256": "a" * 64, "runtime_commit": "b" * 40,
            "runtime_tree": "c" * 40, "core_commit": "d" * 40,
            "runtime_source": "/home/hepta/task/material/unified-terminal-r1/Runtime",
            "operator_uid": 1000, "operator_gid": 1000,
            "administrator_uid": 1001, "administrator_gid": 1001, "package": package}


def admit(value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    return stager.decode(raw, len(raw), stager.digest(raw))


class StagingControls(unittest.TestCase):
    def test_complete_selected_source_bytes_are_preserved(self):
        value = fixture()
        request, package = admit(value)
        self.assertEqual(request, value)
        for name, raw in package.items():
            self.assertEqual(raw, base64.b64decode(value["package"][name]["data_base64"]))

    def test_truncation_substitution_and_wrong_source_blob_are_rejected(self):
        value = fixture()
        raw = json.dumps(value).encode()
        for selected, length, pin in ((raw[:-1], len(raw), stager.digest(raw)),
                                     (raw + b" ", len(raw), stager.digest(raw)),
                                     (raw, len(raw), "0" * 64), (raw, True, stager.digest(raw))):
            with self.subTest(length=length, pin=pin):
                with self.assertRaises(ValueError): stager.decode(selected, length, pin)
        for key, replacement in (("bytes", 1), ("sha256", "0" * 64),
                                 ("git_blob", "0" * 40), ("data_base64", "ISEh!")):
            changed = copy.deepcopy(value)
            changed["package"]["gateway.py"][key] = replacement
            with self.subTest(field=key):
                with self.assertRaises(ValueError): admit(changed)

    def test_authority_namespace_unknown_fields_and_duplicates_are_rejected(self):
        for key, replacement in (("operator_uid", True), ("administrator_uid", 1000),
                                 ("runtime_source", "/home/hepta/task/material/unified-terminal-r1/../outside"),
                                 ("runtime_source", "/etc"), ("boot_id", "not-a-boot"),
                                 ("runtime_commit", "main"), ("unknown", "value")):
            value = fixture()
            value[key] = replacement
            with self.subTest(field=key, value=replacement):
                with self.assertRaises(ValueError): admit(value)
        raw = json.dumps(fixture()).encode()
        raw = raw[:-1] + b', "operator_uid":1000}'
        with self.assertRaises(ValueError): stager.decode(raw, len(raw), stager.digest(raw))

    def test_actual_git_objects_bind_both_production_files_and_selected_tree(self):
        with tempfile.TemporaryDirectory(prefix="hia-staging-source-", dir="/dev/shm") as temporary:
            root = Path(temporary)
            def git(*args):
                result = subprocess.run(["/usr/bin/git", "-C", str(root), *args],
                                        capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                return result.stdout.decode().strip()
            value = fixture()
            source = root / "deploy" / "worker-manager-gateway"
            source.mkdir(parents=True)
            for name, entry in value["package"].items():
                (source / name).write_bytes(base64.b64decode(entry["data_base64"]))
            git("init", "-q")
            git("add", "deploy")
            git("-c", "user.name=Finite Source Control", "-c", "user.email=control@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "private production source binding control")
            value.update(runtime_source=str(root), operator_uid=os.getuid(),
                         runtime_commit=git("rev-parse", "HEAD"), runtime_tree=git("rev-parse", "HEAD^{tree}"))
            observed = stager.source_admission(value)
            self.assertEqual(observed["tree"], value["runtime_tree"])
            for key in ("runtime_tree", "runtime_commit"):
                changed = copy.deepcopy(value)
                changed[key] = "0" * 40
                with self.subTest(field=key):
                    with self.assertRaises(ValueError): stager.source_admission(changed)
            changed = copy.deepcopy(value)
            changed["package"]["gateway.py"]["git_blob"] = "0" * 40
            with self.assertRaises(ValueError): stager.source_admission(changed)


if __name__ == "__main__":
    unittest.main()
