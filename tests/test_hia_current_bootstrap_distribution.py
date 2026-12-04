"""Finite pure-data and real-file controls; no native image is executed."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest

PATH = Path(__file__).with_name("hia_current_bootstrap_distribution.py")
SPEC = importlib.util.spec_from_file_location("current_distribution_controlled_source", PATH)
reader = importlib.util.module_from_spec(SPEC)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), reader.__dict__)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def elf(payload):
    raw = bytearray(64)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", raw, 18, 62)
    struct.pack_into("<Q", raw, 32, 64)
    struct.pack_into("<HH", raw, 54, 56, 0)
    return bytes(raw) + payload


def fixture():
    shared_sha, root_policy = b"finite-sha-image", b"finite-driver-policy"
    native_policy, subprocess_policy = b"finite-entry-policy", b"finite-subprocess-policy"
    products = {name: elf(name.encode()) for name in (*reader.ROOT_NAMES, reader.ENTRY)}
    products["hia-cold-qualification-driver"] = elf(root_policy + shared_sha)
    products["hia-subprocess-wheel"] = elf(subprocess_policy)
    companion_order = [*reader.ROOT_NAMES, reader.ENTRY, "hia-subprocess-wheel"]
    checksums = [reader.pin(products[name])["sha256"] for name in companion_order]
    entry = elf(b"")
    products["hia-native-distribution"] = (
        entry + bytes(832 - len(entry)) + b"".join(bytes.fromhex(value) for value in checksums)
        + b"non-policy" + native_policy + shared_sha)
    names = set(reader.FRONTEND_SOURCE_NAMES) | {"examples/hia_bootstrap/cold_qualification_driver.hepta"}
    source_bytes = {name: ("finite source: " + name + "\n").encode() for name in names}
    source_rows = {name: reader.pin(raw) for name, raw in source_bytes.items()}
    identity = {"commit": "1" * 40, "tree": "2" * 40}
    reference_author = b"finite independent reference author\n"
    historical_source = {"repository": "TrillionniumFoundation/Hepta",
                         "commit": "3" * 40, "tree": "4" * 40}
    executable_rows = {name: {"path": "bin/" + name, **reader.pin(products[name])}
                       for name in (*reader.ROOT_NAMES, reader.ENTRY)}
    bootstrap = {
        "schema": "hepta.hia.native-bootstrap-distribution.v1", "target": "linux-x86_64",
        "source": {"repository": "TrillionniumFoundation/Hepta", **identity},
        "source_manifest": reader.pin(reader.source_manifest(source_rows)),
        "executables": executable_rows,
        "historical_initial_root_source": historical_source,
        "historical_initial_root_inputs": {name: reader.pin(products[name]) for name in reader.ROOT_NAMES},
        "construction": {
            "additional_trust_roots": 0, "all_seven_current_roots_source_rebuilt_equal": True,
            "bootstrap_executable_count": 8, "eighth_entry_source_rebuilt_equal": True,
            "original_root_count": 7, "scope": "original_seven_stage_native_construction_only",
            "whole_cold_qualified": False, "whole_native_delivery_qualified": False,
            "reports": {name: {"path": "/finite/" + name + "/report.json",
                               **reader.pin(("finite " + name).encode())}
                        for name in ("construction", "preparation", "preseed")}},
        "current_root_derivation": {
            "independent_complete_byte_comparison": True,
            "independent_reference_author": {
                "path": "/finite/tools/generate_hia_cold_qualification_driver.py",
                **reader.pin(reference_author)},
            "name": "hia-cold-qualification-driver",
            "native_packer": {"path": "/finite/cold_qualification_driver_packer-v1.tool",
                              **reader.pin(b"finite packer")},
            "policy": reader.pin(root_policy), "product": reader.pin(products["hia-cold-qualification-driver"]),
            "sha256_flat": reader.pin(shared_sha),
            "source_path": "examples/hia_bootstrap/cold_qualification_driver.hepta",
            "source": source_rows["examples/hia_bootstrap/cold_qualification_driver.hepta"],
            "whole_cold_qualification_claimed": False}}
    original = copy.deepcopy(bootstrap)
    original["source"] = historical_source
    native_sources = {name: source_rows[name] for name in reader.FRONTEND_SOURCE_NAMES}
    frontend_sources = reader.source_manifest(native_sources)
    frontend = {
        "schema": "hepta.hia.native-distribution-frontend.v1", "target": "linux-x86_64",
        "entry_protocol": "hepta.hia.native-distribution-build.v1",
        "cold_only_protocol": "hepta.hia.native-distribution-cold.v1",
        "bootstrap": {"manifest": reader.pin(encoded(bootstrap)),
                      "executables": {name: reader.pin(products[name])
                                      for name in (*reader.ROOT_NAMES, reader.ENTRY)}},
        "executables": {name: {"path": "bin/" + name, "mode": 0o500, **reader.pin(products[name])}
                        for name in reader.PRODUCTS},
        "construction": {
            "method": "seven-seed-native-assembly-projector-backend-packer",
            "root_names": list(reader.ROOT_NAMES), "root_count": 7,
            "bootstrap_publication_count_unchanged": 8, "additional_trust_roots": 0,
            "independent_rebuilds": 2, "complete_product_bytes_equal": True,
            "native_packer_and_binder_executed": True,
            "target_or_successor_compiler_used_for_compilation": False,
            "source_and_inputs_unchanged": True,
            "receipts": [reader.pin(b"finite first report"), reader.pin(b"finite second report")]},
        "entry_binding": {"order": companion_order, "sha256": checksums, "table_offset": 832},
        "native_policy": reader.pin(native_policy), "native_sha": reader.pin(shared_sha),
        "subprocess_policy": reader.pin(subprocess_policy),
        "native_sources": native_sources,
        "source_manifest": {"path": "sources.hiasxm", **reader.pin(frontend_sources)},
        "whole_cold_qualified": False, "whole_native_distribution_qualified": False}
    return {"identity": identity, "source_rows": source_rows, "original_manifest": original,
            "bootstrap": bootstrap, "frontend": frontend, "frontend_sources_raw": frontend_sources,
            "products": products, "reference_author": reference_author}


def validate(data, *, refresh_bootstrap=False):
    if refresh_bootstrap:
        data["frontend"]["bootstrap"]["manifest"] = reader.pin(encoded(data["bootstrap"]))
    return reader.validate_manifests(
        identity=data["identity"], source_rows=data["source_rows"],
        original_manifest=data["original_manifest"], bootstrap_raw=encoded(data["bootstrap"]),
        frontend_raw=encoded(data["frontend"]), frontend_sources_raw=data["frontend_sources_raw"],
        products=data["products"], reference_author=data["reference_author"])


class ManifestControls(unittest.TestCase):
    def test_complete_finite_declared_images_are_read_only(self):
        data = fixture()
        first, second = validate(data)
        self.assertEqual(first, data["bootstrap"])
        self.assertEqual(second, data["frontend"])
        self.assertFalse(first["construction"]["whole_native_delivery_qualified"])
        self.assertFalse(second["whole_native_distribution_qualified"])

    def test_same_schema_historical_six_field_shape_is_refused(self):
        data = fixture()
        data["bootstrap"] = {key: data["bootstrap"][key] for key in ("schema", "target", "source", "executables")}
        data["bootstrap"].update(source_files={}, evidence={})
        with self.assertRaises(ValueError):
            validate(data, refresh_bootstrap=True)

    def test_missing_and_extra_top_level_fields_are_refused(self):
        for field in ("bootstrap", "frontend", "original_manifest"):
            for mode in ("missing", "extra"):
                with self.subTest(field=field, mode=mode):
                    data = fixture()
                    if mode == "missing":
                        del data[field]["target"]
                    else:
                        data[field]["unbound"] = True
                    with self.assertRaises(ValueError):
                        validate(data, refresh_bootstrap=True)

    def test_wrong_source_parent_tree_and_repository_are_refused(self):
        for field, value in (("commit", "5" * 40), ("tree", "6" * 40), ("repository", "elsewhere/repository")):
            data = fixture()
            data["bootstrap"]["source"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(data, refresh_bootstrap=True)

    def test_complete_source_manifest_is_recomputed(self):
        data = fixture()
        data["source_rows"][next(iter(data["source_rows"]))]["sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            validate(data)

    def test_historical_initial_roots_cannot_be_relabelled(self):
        for name in ("historical_initial_root_source", "historical_initial_root_inputs"):
            data = fixture()
            if name.endswith("source"):
                data["bootstrap"][name]["commit"] = "6" * 40
            else:
                data["bootstrap"][name][reader.ROOT_NAMES[0]]["sha256"] = "7" * 64
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(data, refresh_bootstrap=True)

    def test_every_committed_root_and_fixed_path_is_required(self):
        for name in reader.ROOT_NAMES:
            data = fixture()
            data["original_manifest"]["executables"][name]["sha256"] = "7" * 64
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(data)
        data = fixture()
        data["bootstrap"]["executables"][reader.ENTRY]["path"] = "bin/another"
        with self.assertRaises(ValueError):
            validate(data, refresh_bootstrap=True)

    def test_every_bootstrap_image_is_complete(self):
        for name in (*reader.ROOT_NAMES, reader.ENTRY):
            data = fixture()
            data["products"][name] += b"x"
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(data)

    def test_bootstrap_counts_and_later_qualification_flags_are_strict(self):
        variants = {"additional_trust_roots": 1, "bootstrap_executable_count": True,
                    "original_root_count": 8, "whole_cold_qualified": True,
                    "whole_native_delivery_qualified": True,
                    "all_seven_current_roots_source_rebuilt_equal": 1}
        for key, value in variants.items():
            data = fixture()
            data["bootstrap"]["construction"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(data, refresh_bootstrap=True)

    def test_prior_report_declarations_are_closed_and_typed(self):
        for row in ({}, {"bytes": True, "sha256": "1" * 64, "path": "/finite/report"},
                    {"bytes": 1, "sha256": "0" * 64, "path": "/finite/report"},
                    {"bytes": 1, "sha256": "1" * 64, "path": "/finite/../report"}):
            data = fixture()
            data["bootstrap"]["construction"]["reports"]["preseed"] = row
            with self.subTest(row=row), self.assertRaises(ValueError):
                validate(data, refresh_bootstrap=True)

    def test_reference_author_complete_bytes_and_driver_source_are_bound(self):
        data = fixture()
        data["reference_author"] += b"x"
        with self.assertRaises(ValueError):
            validate(data)
        data = fixture()
        data["bootstrap"]["current_root_derivation"]["source_path"] = "examples/another.hepta"
        with self.assertRaises(ValueError):
            validate(data, refresh_bootstrap=True)

    def test_driver_policy_and_sha_images_are_bound(self):
        for key in ("policy", "sha256_flat", "product"):
            data = fixture()
            data["bootstrap"]["current_root_derivation"][key]["sha256"] = "8" * 64
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(data, refresh_bootstrap=True)

    def test_frontend_protocols_and_later_qualification_are_strict(self):
        for key, value in (("entry_protocol", "wrong"), ("cold_only_protocol", "wrong"),
                           ("whole_cold_qualified", True), ("whole_native_distribution_qualified", True)):
            data = fixture()
            data["frontend"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(data)

    def test_frontend_protected_mode_path_and_full_image_are_bound(self):
        for key, value in (("mode", 0o755), ("mode", True), ("path", "bin/another"), ("sha256", "9" * 64)):
            data = fixture()
            data["frontend"]["executables"][reader.PRODUCTS[0]][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                validate(data)

    def test_frontend_original_construction_scope_is_unchanged(self):
        for key, value in (("root_count", True), ("independent_rebuilds", 1),
                           ("additional_trust_roots", 1), ("complete_product_bytes_equal", 1),
                           ("target_or_successor_compiler_used_for_compilation", True),
                           ("source_and_inputs_unchanged", False)):
            data = fixture()
            data["frontend"]["construction"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(data)

    def test_frontend_requires_exactly_two_prior_receipt_pins(self):
        for receipts in ([], [reader.pin(b"one")], [reader.pin(b"one")] * 3):
            data = fixture()
            data["frontend"]["construction"]["receipts"] = receipts
            with self.subTest(count=len(receipts)), self.assertRaises(ValueError):
                validate(data)

    def test_companion_order_and_all_nine_digests_are_bound(self):
        for field in ("order", "sha256"):
            for index in range(9):
                data = fixture()
                data["frontend"]["entry_binding"][field][index] = "wrong"
                with self.subTest(field=field, index=index), self.assertRaises(ValueError):
                    validate(data)

    def test_companion_table_requires_actual_bytes_and_integer_offset(self):
        for offset in (True, 175, 1000000):
            data = fixture()
            data["frontend"]["entry_binding"]["table_offset"] = offset
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                validate(data)
        data = fixture()
        raw = bytearray(data["products"]["hia-native-distribution"])
        raw[832] ^= 1
        data["products"]["hia-native-distribution"] = bytes(raw)
        data["frontend"]["executables"]["hia-native-distribution"].update(reader.pin(bytes(raw)))
        with self.assertRaises(ValueError):
            validate(data)

    def test_full_native_and_subprocess_policy_tails_are_required(self):
        for name in ("native_policy", "native_sha", "subprocess_policy"):
            data = fixture()
            data["frontend"][name]["sha256"] = "a" * 64
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(data)

    def test_frontend_binds_complete_fourteen_source_inventory(self):
        for operation in ("remove", "add", "change"):
            data = fixture()
            rows = data["frontend"]["native_sources"]
            key = sorted(rows)[0]
            if operation == "remove":
                del rows[key]
            elif operation == "add":
                rows["examples/additional.hepta"] = reader.pin(b"another")
                data["source_rows"]["examples/additional.hepta"] = rows["examples/additional.hepta"]
            else:
                rows[key] = reader.pin(b"changed")
            data["frontend_sources_raw"] = reader.source_manifest(rows)
            data["frontend"]["source_manifest"].update(reader.pin(data["frontend_sources_raw"]))
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                validate(data)

    def test_source_manifest_header_order_and_trailing_bytes_are_strict(self):
        raw = fixture()["frontend_sources_raw"]
        for changed in (b"other000" + raw[8:], raw + b"x", raw[:24] + struct.pack("<Q", 1) + raw[32:]):
            with self.subTest(pin=reader.pin(changed)), self.assertRaises(ValueError):
                reader.parse_source_manifest(changed)

    def test_non_x86_or_hosted_interpreter_header_is_refused(self):
        raw = bytearray(elf(b""))
        struct.pack_into("<H", raw, 18, 183)
        with self.assertRaises(ValueError):
            reader.elf_header(bytes(raw), "wrong-machine")
        raw = bytearray(elf(bytes(56)))
        struct.pack_into("<HH", raw, 54, 56, 1)
        struct.pack_into("<I", raw, 64, 3)
        with self.assertRaises(ValueError):
            reader.elf_header(bytes(raw), "interpreter")


class SelectorAndTreeControls(unittest.TestCase):
    def selection(self):
        catalog = b'{"fixture":"not a production catalog"}'
        source = {"commit": "1" * 40, "tree": "2" * 40, "catalog_sha256": reader.pin(catalog)["sha256"]}
        delivery = {"commit": "5" * 40, "tree": "6" * 40, "parent": source["commit"]}
        document = {"schema": reader.TUPLE_SCHEMA, "target": "linux-x86_64",
                    "current": {"hepta_source": source, "bootstrap_distribution": delivery,
                                "distribution_profile": reader.PROFILE},
                    "historical_references": [{"hepta_source_commit": "3" * 40,
                                               "bootstrap_distribution_commit": "4" * 40}]}
        candidate = {"schema": "hepta.runtime.current-native-candidate.v1",
                     "profile": reader.CANDIDATE_PROFILE, "target": "linux-x86_64",
                     "hepta": {"commit": delivery["commit"], "tree": delivery["tree"],
                               "catalog_sha256": source["catalog_sha256"]}}
        return document, candidate, catalog

    def trees(self):
        first = {name: ("100755" if "/bin/" in name else "100644", "blob", "1" * 40)
                 for name in reader.DELIVERY_FILES}
        first["outside.txt"] = ("100644", "blob", "2" * 40)
        second = dict(first)
        second[reader.BOOTSTRAP + "/manifest.json"] = ("100644", "blob", "3" * 40)
        second[reader.FRONTEND + "/manifest.json"] = ("100644", "blob", "4" * 40)
        return first, second

    def test_explicit_current_two_selectors_agree(self):
        document, candidate, catalog = self.selection()
        source, delivery = reader.validate_runtime_selection(document, candidate, catalog)
        self.assertEqual(source, document["current"]["hepta_source"])
        self.assertEqual(delivery, document["current"]["bootstrap_distribution"])

    def test_legacy_or_implicit_current_profile_is_refused(self):
        for operation in ("legacy", "missing", "wrong", "null"):
            document, candidate, catalog = self.selection()
            if operation == "legacy":
                document["schema"] = "hepta.runtime.common-native-source-tuple.v1"
            elif operation == "missing":
                del document["current"]["distribution_profile"]
            else:
                document["current"]["distribution_profile"] = None if operation == "null" else "another-profile"
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                reader.validate_runtime_selection(document, candidate, catalog)

    def test_missing_delivery_and_wrong_parent_tree_catalog_are_refused(self):
        for operation in ("missing", "parent", "tree", "catalog", "same"):
            document, candidate, catalog = self.selection()
            if operation == "missing":
                document["current"]["bootstrap_distribution"] = None
            elif operation == "parent":
                document["current"]["bootstrap_distribution"]["parent"] = "9" * 40
            elif operation == "tree":
                candidate["hepta"]["tree"] = "9" * 40
            elif operation == "catalog":
                catalog += b"x"
            else:
                document["current"]["bootstrap_distribution"]["commit"] = "1" * 40
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                reader.validate_runtime_selection(document, candidate, catalog)

    def test_extra_fields_zero_ids_and_duplicate_history_are_refused(self):
        for operation in ("extra", "zero", "duplicate"):
            document, candidate, catalog = self.selection()
            if operation == "extra":
                document["current"]["unbound"] = True
            elif operation == "zero":
                document["current"]["hepta_source"]["commit"] = "0" * 40
            else:
                document["historical_references"] *= 2
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                reader.validate_runtime_selection(document, candidate, catalog)

    def test_duplicate_json_and_nonfinite_numbers_are_refused(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                reader.read_json(raw)

    def test_exact_thirteen_delivery_delta_is_accepted(self):
        first, second = self.trees()
        reader.validate_tree_delta(first, second)

    def test_extra_diff_added_removed_mode_and_changed_root_are_refused(self):
        for operation in ("outside", "add", "remove", "mode", "root", "same-manifest"):
            first, second = self.trees()
            if operation == "outside":
                second["outside.txt"] = ("100644", "blob", "9" * 40)
            elif operation == "add":
                second["unexpected"] = ("100644", "blob", "9" * 40)
            elif operation == "remove":
                del second[reader.DELIVERY_FILES[0]]
            elif operation == "mode":
                name = reader.FRONTEND + "/bin/" + reader.PRODUCTS[0]
                second[name] = ("100644", "blob", "9" * 40)
            elif operation == "root":
                name = reader.BOOTSTRAP + "/bin/" + reader.ROOT_NAMES[0]
                second[name] = ("100755", "blob", "9" * 40)
            else:
                second[reader.BOOTSTRAP + "/manifest.json"] = first[reader.BOOTSTRAP + "/manifest.json"]
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                reader.validate_tree_delta(first, second)


class PhysicalControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-distribution-files-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "source"
        self.root.mkdir()
        (self.root / "directory").mkdir()
        self.path = self.root / "directory/file"
        self.path.write_bytes(b"complete original")
        self.path.chmod(0o644)

    def capture(self):
        value = reader.Capture()
        raw = value.read(self.root, "directory/file")
        self.assertEqual(raw, b"complete original")
        return value

    def test_actual_complete_file_and_git_mode_are_bound(self):
        capture = reader.Capture()
        raw = self.path.read_bytes()
        tree = {"directory/file": reader.blob_identity(raw, "100644")}
        self.assertEqual(capture.read(self.root, "directory/file", tree=tree), raw)
        capture.finish()

    def test_wrong_complete_git_bytes_and_posix_modes_are_refused(self):
        tree = {"directory/file": reader.blob_identity(b"other", "100644")}
        with self.assertRaises(ValueError):
            reader.Capture().read(self.root, "directory/file", tree=tree)
        self.path.chmod(0o600)
        tree["directory/file"] = reader.blob_identity(self.path.read_bytes(), "100644")
        with self.assertRaises(ValueError):
            reader.Capture().read(self.root, "directory/file", tree=tree)

    def test_symlink_hardlink_and_fifo_are_refused(self):
        (self.root / "link").symlink_to(self.path)
        os.link(self.path, self.root / "hard")
        for name in ("link", "hard", "directory/file"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                reader.Capture().read(self.root, name)
        os.mkfifo(self.root / "fifo")
        with self.assertRaises(ValueError):
            reader.Capture().read(self.root, "fifo")

    def test_terminal_byte_change_and_mtime_restoration_are_refused(self):
        original = self.path.stat()
        capture = self.capture()
        self.path.write_bytes(b"changed original")
        os.utime(self.path, ns=(original.st_atime_ns, original.st_mtime_ns))
        with self.assertRaises(ValueError):
            capture.finish()

    def test_actual_byte_aba_with_restored_mtime_is_refused(self):
        original = self.path.stat()
        capture = self.capture()
        self.path.write_bytes(b"changed")
        self.path.write_bytes(b"complete original")
        os.utime(self.path, ns=(original.st_atime_ns, original.st_mtime_ns))
        with self.assertRaises(ValueError):
            capture.finish()

    def test_same_bytes_inode_replacement_is_refused(self):
        capture = self.capture()
        replacement = self.root / "directory/replacement"
        replacement.write_bytes(self.path.read_bytes())
        replacement.chmod(0o644)
        replacement.replace(self.path)
        with self.assertRaises(ValueError):
            capture.finish()

    def test_terminal_mode_change_is_refused(self):
        capture = self.capture()
        self.path.chmod(0o400)
        with self.assertRaises(ValueError):
            capture.finish()

    def test_directory_add_delete_aba_is_refused(self):
        capture = self.capture()
        temporary = self.root / "directory/transient"
        temporary.write_bytes(b"temporary")
        temporary.unlink()
        with self.assertRaises(ValueError):
            capture.finish()

    def test_directory_rename_aba_is_refused(self):
        capture = self.capture()
        original = self.root / "directory"
        moved = self.root / "moved"
        original.rename(moved)
        moved.rename(original)
        with self.assertRaises(ValueError):
            capture.finish()

    def test_ancestor_redirection_is_refused(self):
        capture = self.capture()
        original = self.root / "directory"
        moved = self.root / "moved"
        original.rename(moved)
        original.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(ValueError):
            capture.finish()

    def test_sibling_output_creation_preserves_source_observation(self):
        capture = self.capture()
        output = self.base / "ordinary-sibling-output"
        output.mkdir()
        (output / "receipt").write_bytes(b"outside source")
        capture.finish()

    def test_empty_bounded_and_later_changed_earlier_files(self):
        empty = self.root / "directory/empty"
        empty.write_bytes(b"")
        capture = reader.Capture()
        self.assertEqual(capture.read(self.root, "directory/empty"), b"")
        with self.assertRaises(ValueError):
            reader.Capture().read(self.root, "directory/file", maximum=2)
        capture.read(self.root, "directory/file")
        empty.write_bytes(b"late")
        with self.assertRaises(ValueError):
            capture.finish()

    def test_success_and_rejection_close_file_descriptors(self):
        fdroot = Path("/proc/self/fd")
        if not fdroot.exists():
            self.skipTest("Linux procfs descriptor observation is not present")
        before = len(list(fdroot.iterdir()))
        for _ in range(20):
            self.capture().finish()
        with self.assertRaises(ValueError):
            reader.Capture().read(self.root, "directory/file", maximum=1)
        self.assertEqual(len(list(fdroot.iterdir())), before)

    def test_publish_is_exclusive_and_uses_actual_protected_mode(self):
        path = self.root / "published"
        reader.publish(path, b"full publication", 0o400)
        self.assertEqual(path.read_bytes(), b"full publication")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        with self.assertRaises(ValueError):
            reader.publish(path, b"replacement", 0o400)

    def make_staging(self):
        output = self.base / "staging"
        output.mkdir()
        (output / "bootstrap").mkdir()
        (output / "source").mkdir()
        products = {name: ("finite " + name).encode() for name in (*reader.ROOT_NAMES, reader.ENTRY)}
        binding = {"executables": {name: {"path": "bin/" + name, **reader.pin(raw)}
                                   for name, raw in products.items()}}
        for name, raw in products.items():
            reader.publish(output / reader.ENTRY if name == reader.ENTRY
                           else output / "bootstrap" / name, raw, 0o500)
        source = b"finite native source"
        reader.publish(output / "source/source.hepta", source, 0o400)
        return output, binding, {"source.hepta": reader.pin(source)["sha256"]}

    def test_staged_complete_files_modes_and_terminal_custody(self):
        output, binding, sources = self.make_staging()
        actual, capture = reader.staged_bytes(output, binding, sources)
        self.assertEqual(actual["entry"], str(output / reader.ENTRY))
        capture.finish()
        path = output / "source/source.hepta"
        path.chmod(0o600)
        path.write_bytes(b"late change")
        with self.assertRaises(ValueError):
            capture.finish()

    def test_staged_extra_or_missing_file_and_mode_are_refused(self):
        output, binding, sources = self.make_staging()
        extra = output / "unlisted"
        extra.write_bytes(b"not declared")
        with self.assertRaises(ValueError):
            reader.staged_bytes(output, binding, sources)
        extra.unlink()
        target = output / "source/source.hepta"
        target.chmod(0o600)
        with self.assertRaises(ValueError):
            reader.staged_bytes(output, binding, sources)
        target.unlink()
        with self.assertRaises(ValueError):
            reader.staged_bytes(output, binding, sources)


if __name__ == "__main__":
    unittest.main(verbosity=2)
