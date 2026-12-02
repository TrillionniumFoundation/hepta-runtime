"""Compare complete audit-file custody across the retained Shell source lineages.

These controls use inert physical files and the real readers and mutation recipes.
They execute no HIA, retained executable, Rust reference or qualification corpus.
"""
from pathlib import Path
import copy
import hashlib
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
PREDECESSOR = ROOT / "authoring/runtime_hia_frontier_integration_v1/72fcc720/incoming/tests/hia_native/shell_capture_file_io.py"
PREDECESSOR_SHA256 = "cf49024873d129ebad2f767680eb4711c0f0460fd212e41d41f67a2ef84d793b"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class ShellCaptureLineageControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = PREDECESSOR.read_bytes()
        if hashlib.sha256(raw).hexdigest() != PREDECESSOR_SHA256:
            raise ValueError("complete retained Shell source changed")
        cls.old = load("shell_lineage_predecessor", PREDECESSOR)
        cls.current = load("shell_capture_file_io", Path(__file__).with_name("shell_capture_file_io.py"))
        cls.prepare = load("shell_lineage_current_prepare", Path(__file__).with_name("shell_capture_prepare_io.py"))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="shell-source-lineage-control-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name, raw in (("effects.bin", b"complete\x00effects\xff\n"),
                          ("entries.bin", b"complete\x00entries\xfe\n")):
            path = self.root / name
            path.write_bytes(raw)
            path.chmod(0o600)
        self.current_receipt = dict(uid=os.getuid(), gid=os.getgid(),
                                    audit_files=self.current.audit_files_snapshot(self.root))
        self.old_receipt = dict(uid=os.getuid(), gid=os.getgid(), audit_files={
            name: self.old.audit_origin(self.root / name)
            for name in ("effects.bin", "entries.bin")})

    def readers(self, current=None, old=None):
        return ((self.current.verify_audit_files, self.current_receipt if current is None else current),
                (self.old.verify_audit_origins, self.old_receipt if old is None else old))

    def admit_both(self):
        for reader, receipt in self.readers():
            self.assertEqual(reader(self.root, receipt), receipt["audit_files"])

    def refuse_both(self, current=None, old=None):
        for reader, receipt in self.readers(current, old):
            with self.subTest(reader=reader.__name__), self.assertRaises((ValueError, OSError)):
                reader(self.root, receipt)

    def test_complete_original_receipts_admit(self):
        self.admit_both()

    def test_new_transport_inodes_keep_complete_producer_identity(self):
        retained = self.root / "retained-producer"
        retained.mkdir()
        for name in ("effects.bin", "entries.bin"):
            path = self.root / name
            path.rename(retained / name)
            shutil.copyfile(retained / name, path)
            path.chmod(0o600)
            self.assertNotEqual(path.stat().st_ino, (retained / name).stat().st_ino)
        self.admit_both()

    def test_transported_permission_change_is_refused(self):
        (self.root / "effects.bin").chmod(0o400)
        self.refuse_both()

    def test_each_full_payload_is_binding(self):
        for name in ("effects.bin", "entries.bin"):
            with self.subTest(member=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                self.refuse_both()
                path.write_bytes(original)
        self.admit_both()

    def test_final_extent_is_independent_of_content_hash(self):
        current, old = copy.deepcopy(self.current_receipt), copy.deepcopy(self.old_receipt)
        for receipt in (current, old):
            receipt["audit_files"]["entries.bin"]["stat"]["size"] += 1
        self.refuse_both(current, old)

    def test_two_recorded_audit_files_cannot_alias(self):
        current, old = copy.deepcopy(self.current_receipt), copy.deepcopy(self.old_receipt)
        for receipt in (current, old):
            source = receipt["audit_files"]["effects.bin"]["stat"]
            target = receipt["audit_files"]["entries.bin"]["stat"]
            target["device"], target["inode"] = source["device"], source["inode"]
        self.refuse_both(current, old)

    def test_actual_hard_link_is_refused(self):
        (self.root / "entries.bin").unlink()
        os.link(self.root / "effects.bin", self.root / "entries.bin")
        self.refuse_both()

    def test_equal_byte_symbolic_link_is_refused(self):
        path = self.root / "entries.bin"
        path.rename(self.root / "retained-entries")
        path.symlink_to("retained-entries")
        self.refuse_both()

    def test_missing_audit_member_is_refused(self):
        current, old = copy.deepcopy(self.current_receipt), copy.deepcopy(self.old_receipt)
        for receipt in (current, old):
            del receipt["audit_files"]["entries.bin"]
        self.refuse_both(current, old)

    def test_unknown_identity_member_is_refused(self):
        current, old = copy.deepcopy(self.current_receipt), copy.deepcopy(self.old_receipt)
        for receipt in (current, old):
            receipt["audit_files"]["entries.bin"]["stat"]["invented"] = 0
        self.refuse_both(current, old)

    def test_boolean_is_not_an_inode(self):
        current, old = copy.deepcopy(self.current_receipt), copy.deepcopy(self.old_receipt)
        for receipt in (current, old):
            receipt["audit_files"]["entries.bin"]["stat"]["inode"] = True
        self.refuse_both(current, old)

    def alias_recipe(self, module, name, case):
        folder = self.root / "cases" / case
        folder.mkdir(parents=True)
        for member in ("effects.bin", "entries.bin"):
            shutil.copyfile(self.root / member, folder / member)
            (folder / member).chmod(0o600)
        receipt = dict(uid=os.getuid(), gid=os.getgid(),
                       audit_files=self.current.audit_files_snapshot(folder))
        origin = receipt["audit_files"]["entries.bin"]["stat"]
        fd = dict(fd=4, stat=copy.deepcopy(origin), link_hex=os.fsencode(folder / "entries.bin").hex(),
                  fdinfo_hex=("pos:\t0\nflags:\t02000001\nino:\t" + str(origin["inode"]) + "\nmnt_id:\t1\n").encode().hex())
        observation = dict(initial=dict(fds=[copy.deepcopy(fd)]),
                           requests=[dict(process=dict(fds=[copy.deepcopy(fd)]))])
        prefix = "cases/" + case + "/"
        baseline = {prefix + "execution.json": self.current.packed(receipt),
                    prefix + "observation.json": self.current.packed(observation)}
        report = dict(recorded_directory=str(self.root),
                      files={path: self.current.pin(raw) for path, raw in baseline.items()})
        baseline["report.json"] = self.current.packed(report)
        changed = module.mutation(name, baseline)
        self.assertEqual(set(changed), set(baseline))
        result = self.current.decoded(changed[prefix + "execution.json"])
        observed = self.current.decoded(changed[prefix + "observation.json"])
        source = result["audit_files"]["effects.bin"]["stat"]
        target = result["audit_files"]["entries.bin"]["stat"]
        self.assertEqual((source["device"], source["inode"]), (target["device"], target["inode"]))
        for snapshot in [observed["initial"]] + [row["process"] for row in observed["requests"]]:
            self.assertEqual(snapshot["fds"][0]["stat"]["inode"], source["inode"])
            self.assertEqual(self.current.fdinfo(bytes.fromhex(snapshot["fds"][0]["fdinfo_hex"]))["inode"], source["inode"])
        final = self.current.decoded(changed["report.json"])
        for path in (prefix + "execution.json", prefix + "observation.json"):
            self.assertEqual(final["files"][path], self.current.pin(changed[path]))
        with self.assertRaisesRegex(ValueError, "audit files share identity"):
            self.current.verify_audit_files(folder, result)
        self.assertEqual(module.mutation(name, baseline), changed)

    def test_file_alias_control_reconstructs_complete_mutation(self):
        self.alias_recipe(self.current, "audit_alias", "create_new")

    def test_prepare_alias_control_reconstructs_complete_mutation(self):
        self.alias_recipe(self.prepare, "audit_file_alias", "new_capture")


if __name__ == "__main__":
    unittest.main()
