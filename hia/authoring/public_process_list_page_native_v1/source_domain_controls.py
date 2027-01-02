"""Pure source/data controls for the complete pagination admission domain."""
from pathlib import Path
import argparse
import hashlib
import os
import stat
import tempfile
import types
import unittest

BASE_API = "authoring/postfork_process_wait_v1/source_domain.py"
BASE_API_PIN = {"bytes": 20546, "sha256": "863b3e2cb3ce8a78bd35b354f1fe0bdc352a5da12bf8500db1b864c3d306ab31"}
HERE = "authoring/public_process_list_page_native_v1/"
SOURCE = None
API = None
DOMAIN = None


def load_sources(source):
    raw = (source / BASE_API).read_bytes()
    if {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} != BASE_API_PIN:
        raise ValueError("original physical source API differs")
    api = types.ModuleType("pagination_original_source_api")
    api.__file__ = str(source / BASE_API)
    exec(compile(raw, api.__file__, "exec", dont_inherit=True), api.__dict__)
    if api.read(source, BASE_API) != raw:
        raise ValueError("original physical source API changed")
    return api, api.module(source, HERE + "source_domain.py")


class PaginationSourceDomainControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = DOMAIN.admit(SOURCE, API)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="pagination-domain-", dir=SOURCE.parent.parent)
        self.base = Path(self.temporary.name)
        self.hia = self.base / "runtime" / "hia"
        self.hia.mkdir(parents=True)
        self.originals = {}
        for source_path, (raw, identity) in self.original.rows.items():
            target = self.hia.parent / source_path.relative_to(SOURCE.parent)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(stat.S_IMODE(identity["st_mode"]))
            self.originals[target] = (raw, stat.S_IMODE(identity["st_mode"]))

    def tearDown(self):
        self.temporary.cleanup()

    def restore(self, path):
        if path.exists() or path.is_symlink():
            path.unlink()
        raw, mode = self.originals[path]
        path.write_bytes(raw)
        path.chmod(mode)

    def rejected(self):
        with self.assertRaises((ValueError, OSError)):
            DOMAIN.admit(self.hia, API)

    def test_complete_domain_and_all_full_predecessors(self):
        captured = DOMAIN.admit(self.hia, API)
        composition = API.decode((self.hia / DOMAIN.COMPOSITION).read_bytes())
        self.assertEqual(tuple(captured.inverses), DOMAIN.PRODUCTION_FILES)
        for row in composition["changed_existing"]:
            raw = captured.inverses[row["path"]]
            self.assertEqual({k: API.record(raw)[k] for k in ("bytes", "sha256", "git_blob")}, row["before"])
        self.assertEqual(len(captured.rows), len(DOMAIN.OUTSIDE_FILES) + len(DOMAIN.CANONICAL_FILES) + 2)
        captured.recheck()

    def test_every_outside_file_requires_every_original_byte(self):
        for name in DOMAIN.OUTSIDE_FILES:
            with self.subTest(path=name):
                path = self.hia.parent / name
                raw = path.read_bytes()
                path.write_bytes(raw + b"\n")
                self.rejected()
                self.restore(path)

    def test_each_canonical_and_packaged_source_requires_complete_equality(self):
        for name in DOMAIN.CANONICAL_FILES:
            packaged = DOMAIN.CANONICAL_PACKAGES[name]
            for path in (self.hia / name, self.hia.parent / packaged):
                with self.subTest(path=str(path)):
                    path.write_bytes(path.read_bytes()[:-1])
                    self.rejected()
                    self.restore(path)

    def test_mode_symlink_hardlink_and_missing_files_are_rejected(self):
        path = self.hia.parent / DOMAIN.OUTSIDE_FILES[0]
        path.chmod(0o600)
        self.rejected()
        self.restore(path)
        raw, mode = self.originals[path]
        peer = self.base / "peer"
        peer.write_bytes(raw)
        peer.chmod(mode)
        for operation in (lambda: path.symlink_to(peer), lambda: os.link(peer, path), lambda: None):
            path.unlink()
            operation()
            self.rejected()
            if path.exists() or path.is_symlink():
                path.unlink()
            path.write_bytes(raw)
            path.chmod(mode)

    def test_declaration_types_paths_and_false_qualification_are_bound(self):
        path = self.hia / DOMAIN.DOMAIN
        original = path.read_bytes()
        for name in DOMAIN.FALSE_FLAGS:
            for invalid in (True, 0, 0.0, None):
                with self.subTest(flag=name, invalid=invalid):
                    value = API.decode(original)
                    value[name] = invalid
                    path.write_bytes(API.encode(value))
                    self.rejected()
        for kind in ("missing", "extra", "escape", "record_bool", "duplicate_json"):
            value = API.decode(original)
            name = DOMAIN.OUTSIDE_FILES[0]
            if kind == "missing":
                del value["outside_files"][name]
            elif kind == "extra":
                value["outside_files"]["extra.rs"] = value["outside_files"][name]
            elif kind == "escape":
                value["outside_files"]["../outside.rs"] = value["outside_files"].pop(name)
            elif kind == "record_bool":
                value["outside_files"][name]["bytes"] = True
            changed = API.encode(value)
            if kind == "duplicate_json":
                changed = b'{"schema": "duplicate",' + original[1:]
            path.write_bytes(changed)
            self.rejected()
        path.write_bytes(original)

    def test_after_admission_byte_equal_replacement_is_rejected(self):
        captured = DOMAIN.admit(self.hia, API)
        path = self.hia.parent / DOMAIN.OUTSIDE_FILES[0]
        replacement = path.with_name(path.name + ".replacement")
        raw, mode = self.originals[path]
        replacement.write_bytes(raw)
        replacement.chmod(mode)
        replacement.replace(path)
        with self.assertRaises(ValueError):
            captured.recheck()
        self.assertEqual(path.read_bytes(), raw)
        DOMAIN.admit(self.hia, API).recheck()

    def test_original_hia_fixture_gets_only_independent_fixed_outside_files(self):
        target = self.base / "copy" / "source"
        target.mkdir(parents=True)
        for name in (DOMAIN.DOMAIN, DOMAIN.COMPOSITION, *DOMAIN.CANONICAL_FILES):
            original = self.hia / name
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(original.read_bytes())
            path.chmod(stat.S_IMODE(original.stat().st_mode))
        copied = DOMAIN.copy_runtime_fixture(self.hia, target, API)
        copied.recheck()
        self.assertEqual(set(copied.inverses), set(DOMAIN.PRODUCTION_FILES))
        self.assertEqual({p.relative_to(target.parent).as_posix() for p in target.parent.rglob("*")
                          if p.is_file() and target not in p.parents}, set(DOMAIN.OUTSIDE_FILES))
        with self.assertRaises(FileExistsError):
            DOMAIN.copy_runtime_fixture(self.hia, target, API)

    def test_composition_cannot_relabel_sources_inverses_or_qualification(self):
        path = self.hia / DOMAIN.COMPOSITION
        original = path.read_bytes()
        for kind in ("missing_inverse", "changed_before", "changed_after", "native", "qualified", "pending"):
            value = API.decode(original)
            if kind == "missing_inverse":
                value["changed_existing"][0]["replacements"].pop()
            elif kind in ("changed_before", "changed_after"):
                value["changed_existing"][0][kind.removeprefix("changed_")]["sha256"] = "0" * 64
            elif kind == "pending":
                value["unchanged_pending_pin"]["sha256"] = "0" * 64
            else:
                value["native_executed" if kind == "native" else "qualified"] = True
            path.write_bytes(API.encode(value))
            self.rejected()
        path.write_bytes(original)
        DOMAIN.admit(self.hia, API).recheck()


    def test_format_history_successor_restores_complete_ed586_domain(self):
        value = API.decode((self.hia / DOMAIN.DOMAIN).read_bytes())
        composition = API.decode((self.hia / DOMAIN.COMPOSITION).read_bytes())
        bodies = {name: (self.hia.parent / name).read_bytes() for name in DOMAIN.OUTSIDE_FILES}
        previous_domain, previous_bodies, previous_composition = DOMAIN.source_predecessor(
            API, value, bodies, composition)
        self.assertEqual(DOMAIN.pin(API.encode(previous_domain)), DOMAIN.PREDECESSOR_DOMAIN_PIN)
        self.assertEqual(DOMAIN.pin(API.encode(previous_composition)), DOMAIN.PREDECESSOR_COMPOSITION_PIN)
        self.assertEqual(tuple(previous_bodies), DOMAIN.PREDECESSOR_OUTSIDE_FILES)
        self.assertEqual(len(previous_bodies), 41)
        self.assertEqual(len(previous_domain["canonical_files"]), 3)
        for name, expected in previous_domain["outside_files"].items():
            self.assertEqual(API.record(previous_bodies[name], expected["mode"]), expected)
        self.assertEqual(tuple(composition["source_successor"]["added_sources"]),
                         DOMAIN.SOURCE_SUCCESSOR_ADDED_FILES)
        DOMAIN.admit(self.hia, API).recheck()

    def test_format_history_successor_rejects_inverse_and_authority_mutations(self):
        value = API.decode((self.hia / DOMAIN.DOMAIN).read_bytes())
        raw = (self.hia / DOMAIN.COMPOSITION).read_bytes()
        bodies = {name: (self.hia.parent / name).read_bytes() for name in DOMAIN.OUTSIDE_FILES}
        for mutation in ("commit", "tree", "missing", "inverse", "before", "after", "extra", "new", "scope"):
            changed = API.decode(raw)
            row = changed["source_successor"]
            if mutation in ("commit", "tree"):
                row["predecessor_" + mutation] = "0" * 40
            elif mutation == "missing":
                row["changed_existing"].pop()
            elif mutation == "inverse":
                row["changed_existing"][0]["replacements"].pop()
            elif mutation in ("before", "after"):
                row["changed_existing"][0][mutation]["sha256"] = "0" * 64
            elif mutation == "extra":
                row["predecessor_extra_sources"]["extra.rs"] = dict(next(iter(row["predecessor_extra_sources"].values())))
            elif mutation == "new":
                del row["added_sources"][DOMAIN.SOURCE_SUCCESSOR_ADDED_FILES[0]]
            else:
                changed["changed_existing"][0]["before"]["sha256"] = "0" * 64
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                DOMAIN.source_predecessor(API, value, bodies, changed)
        for flag in DOMAIN.FALSE_FLAGS:
            for wrong in (True, 0, 0.0, None):
                changed = API.decode(raw)
                changed["source_successor"][flag] = wrong
                with self.subTest(flag=flag, wrong=wrong), self.assertRaises(ValueError):
                    DOMAIN.source_predecessor(API, value, bodies, changed)

    def test_format_history_successor_rechecks_all_full_current_bodies(self):
        value = API.decode((self.hia / DOMAIN.DOMAIN).read_bytes())
        composition = API.decode((self.hia / DOMAIN.COMPOSITION).read_bytes())
        bodies = {name: (self.hia.parent / name).read_bytes() for name in DOMAIN.OUTSIDE_FILES}
        for name in DOMAIN.OUTSIDE_FILES:
            changed = dict(bodies)
            changed[name] += b"\n"
            with self.subTest(path=name), self.assertRaises(ValueError):
                DOMAIN.source_predecessor(API, value, changed, composition)
        for name in DOMAIN.OUTSIDE_FILES:
            changed = dict(bodies)
            del changed[name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                DOMAIN.source_predecessor(API, value, changed, composition)
        DOMAIN.admit(self.hia, API).recheck()


def main():
    global SOURCE, API, DOMAIN
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    SOURCE = args.source.resolve(strict=True)
    API, DOMAIN = load_sources(SOURCE)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PaginationSourceDomainControls)
    if suite.countTestCases() != 11:
        raise ValueError("complete pagination source control count differs")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
