"""Boundary controls for explicit current native service selection."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from unittest import mock

path = Path(__file__).with_name("hia_current_native_service_profile.py")
spec = importlib.util.spec_from_file_location("service_profile", path)
profile = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), profile.__dict__)


def fixture():
    document = copy.deepcopy(profile.FIXED_FIELDS)
    document["source_files"] = dict(profile.SOURCE_SHA256)
    document["files"] = {name: hashlib.sha256(name.encode()).hexdigest()
                         for name in (*profile.PRODUCTS, profile.EXTENSION)}
    document["original_products"] = {name: hashlib.sha256(name.encode()).hexdigest()
                                     for name in profile.ORIGINAL_PRODUCTS}
    members = {name: {"bytes": 123, "sha256": digest}
               for name, digest in {**document["files"], **document["original_products"]}.items()}
    members[profile.PROFILE_FILE] = {"bytes": 123, "sha256": "1" * 64}
    return document, members


class ServiceSelectionTests(unittest.TestCase):
    def test_original_selection_does_not_read_or_alias_versioned_product(self):
        self.assertEqual(profile.service_name(profile.ORIGINAL), "hia-mcp-service")
        with mock.patch.object(profile, "source_tuple", side_effect=AssertionError("unexpected read")):
            self.assertIsNone(profile.admit(profile=profile.ORIGINAL, selected=None, source=None,
                                            manifest=None, binding=None))

    def test_unknown_profile_is_refused_before_input_read(self):
        for value in ("", "latest", "job-control", None, True, "original-14 "):
            with self.subTest(value=value), self.assertRaises(ValueError):
                profile.service_name(value)

    def test_exact_versioned_profile_selects_separate_product(self):
        value, members = fixture()
        self.assertIs(profile.validate_profile(value, members), value)
        self.assertEqual(profile.service_name(profile.JOB_CONTROL), "hia-mcp-service-jobs-v1")
        self.assertEqual(len(profile.SOURCE_SHA256), 74)

    def test_every_missing_or_extra_fixed_field_is_refused(self):
        original, members = fixture()
        for key in original:
            value = copy.deepcopy(original)
            del value[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                profile.validate_profile(value, members)
        original["unknown"] = "ignored"
        with self.assertRaises(ValueError):
            profile.validate_profile(original, members)

    def test_original_name_cannot_be_substituted_into_versioned_profile(self):
        value, members = fixture()
        value["selected_executable"] = "hia-mcp-service"
        with self.assertRaises(ValueError):
            profile.validate_profile(value, members)

    def test_counts_and_boolean_fields_have_exact_types(self):
        original, members = fixture()
        for key, value in (("public_tool_count", True), ("original_public_tool_count", 14.0),
                           ("original_catalog_replaced", 0), ("controller_role_names", tuple(
                               profile.FIXED_FIELDS["controller_role_names"]))):
            altered = copy.deepcopy(original)
            altered[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                profile.validate_profile(altered, members)

    def test_each_complete_source_pin_is_required(self):
        original, members = fixture()
        for name in profile.SOURCE_SHA256:
            altered = copy.deepcopy(original)
            altered["source_files"][name] = "0" * 64
            with self.subTest(name=name), self.assertRaises(ValueError):
                profile.validate_profile(altered, members)
        original["source_files"]["extra.hepta"] = "0" * 64
        with self.assertRaises(ValueError):
            profile.validate_profile(original, members)

    def test_each_original_and_versioned_product_is_bound(self):
        original, members = fixture()
        for field in ("files", "original_products"):
            for name in original[field]:
                altered = copy.deepcopy(original)
                altered[field][name] = "0" * 64
                with self.subTest(field=field, name=name), self.assertRaises(ValueError):
                    profile.validate_profile(altered, members)
                missing = copy.deepcopy(original)
                del missing[field][name]
                with self.assertRaises(ValueError):
                    profile.validate_profile(missing, members)

    def test_missing_package_member_or_profile_is_refused(self):
        value, members = fixture()
        for name in members:
            changed = dict(members)
            del changed[name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                profile.validate_profile(value, changed)

    def test_mixed_controller_role_set_is_refused(self):
        value, members = fixture()
        value["controller_role_names"] = value["controller_role_names"][:-1]
        with self.assertRaises(ValueError):
            profile.validate_profile(value, members)

    def test_duplicate_json_and_nonfinite_numbers_are_refused(self):
        for raw in (b'{"contract":"x","contract":"y"}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                profile.read_json(raw)

    def test_another_source_commit_or_tree_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for head, tree in (("0" * 40, profile.D11[1]), (profile.D11[0], "0" * 40)):
                with mock.patch.object(profile.subprocess, "check_output",
                        return_value=head + "\n" + tree + "\n" + str(root) + "\n"):
                    with self.assertRaises(ValueError):
                        profile.source_tuple(root)

    def test_exact_source_identity_remains_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            with mock.patch.object(profile.subprocess, "check_output",
                    return_value="\n".join((*profile.D11, str(root))) + "\n") as command:
                self.assertEqual(profile.source_tuple(root),
                                 {"commit": profile.D11[0], "tree": profile.D11[1]})
                self.assertIn("--no-replace-objects", command.call_args.args[0])

    def test_real_file_read_binds_full_tail_and_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "input"
            path.write_bytes(b"whole-input-tail")
            path.chmod(0o600)
            raw, record = profile.read_file(path, 64, 0o600)
            self.assertEqual(raw, b"whole-input-tail")
            self.assertEqual(record["identity"]["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(record["identity"]["ino"], path.stat().st_ino)
            self.assertEqual(record["identity"]["nlink"], 1)

    def test_real_alias_hardlink_mode_and_extent_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / "input"
            path.write_bytes(b"input")
            path.chmod(0o600)
            alias = root / "alias"
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                profile.read_file(alias, 64)
            alias.unlink()
            os.link(path, alias)
            with self.assertRaises(ValueError):
                profile.read_file(path, 64)
            alias.unlink()
            with self.assertRaises(ValueError):
                profile.read_file(path, 4)
            path.chmod(0o620)
            with self.assertRaises(ValueError):
                profile.read_file(path, 64)

    def test_terminal_byte_change_is_refused(self):
        self.terminal_change(lambda path: path.write_bytes(b"second"))

    def test_terminal_same_bytes_new_inode_is_refused(self):
        def replace(path):
            raw = path.read_bytes()
            path.unlink()
            path.write_bytes(raw)
            path.chmod(0o600)
        self.terminal_change(replace)

    def terminal_change(self, change):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "input"
            path.write_bytes(b"first!")
            path.chmod(0o600)
            _, record = profile.read_file(path, 64, 0o600)
            source = {"commit": profile.D11[0], "tree": profile.D11[1]}
            admission = {"schema": "hepta.runtime.current-native-service-selection.v1",
                "profile": profile.JOB_CONTROL, "source_directory": str(path.parent),
                "source": source, "inputs": {str(path): record}}
            with mock.patch.object(profile, "source_tuple", return_value=source):
                profile.recheck(admission)
                change(path)
                with self.assertRaises(ValueError):
                    profile.recheck(admission)

    def test_exact_sixteen_unique_descriptors_are_required(self):
        originals = [{"name": "original_" + str(i)} for i in range(14)]
        additions = [{"name": name, "inputSchema": {"type": "object"}}
                     for name in sorted(profile.EXTRA_TOOLS)]
        listing = originals + additions
        admission = {"tools": [row["name"] for row in listing],
                     "additional_tool_descriptors": copy.deepcopy(additions)}
        with mock.patch.object(profile, "recheck") as reread:
            profile.validate_listing(listing, admission)
            reread.assert_called_once_with(admission)
            for changed in (listing[:-1], listing + [listing[0]],
                            [*listing[:-1], listing[0]]):
                with self.assertRaises(ValueError):
                    profile.validate_listing(changed, admission)
            changed = copy.deepcopy(listing)
            changed[-1]["inputSchema"] = {"type": "array"}
            with self.assertRaises(ValueError):
                profile.validate_listing(changed, admission)


    def test_boolean_descriptor_value_cannot_be_replaced_by_number(self):
        self.descriptor_type_change("additionalProperties", False, (0, 0.0))

    def test_numeric_descriptor_value_cannot_be_replaced_by_boolean(self):
        self.descriptor_type_change("minProperties", 1, (True, 1.0))

    def descriptor_type_change(self, field, expected, replacements):
        originals = [{"name": "original_" + str(i)} for i in range(14)]
        additions = [{"name": name, "inputSchema": {
            "type": "object", "properties": {"nested": {
                "type": "object", field: expected}}}}
            for name in sorted(profile.EXTRA_TOOLS)]
        listing = originals + additions
        admission = {"tools": [row["name"] for row in listing],
                     "additional_tool_descriptors": copy.deepcopy(additions)}
        with mock.patch.object(profile, "recheck"):
            profile.validate_listing(listing, admission)
            for replacement in replacements:
                changed = copy.deepcopy(listing)
                changed[-1]["inputSchema"]["properties"]["nested"][field] = replacement
                with self.subTest(field=field, replacement=replacement), self.assertRaises(ValueError):
                    profile.validate_listing(changed, admission)


if __name__ == "__main__":
    unittest.main()
