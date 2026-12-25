# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Regression controls for current declarations and retained native ownership."""
from contextlib import redirect_stderr, redirect_stdout
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_hia_rewrite_coverage as coverage


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


class CurrentRewriteCoverageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-current-rewrite-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = b"fn owner() -> (u64) effects() entry(b0)\nb0():\nend\n"
        self.registration = {
            "schema": "hepta.runtime.native-source-registration.v1",
            "frontend": "native/frontend.hepta",
            "frontend_identity": coverage.identity(b"frontend source\n"),
            "declaration_count": 2,
            "source_registered_route_count": 1,
            "source_unregistered_route_count": 1,
            "registered_tools": ["view"], "unregistered_tools": ["workdir"],
            "routes": [{"name": "view", "owner_source": "native/view.hepta",
                        "owner_source_identity": coverage.identity(self.source),
                        "packed_capability": False, "public_qualified": False}],
        }
        self.write(coverage.SERVER, b'#[tool(description = "read")] async fn view() {}\n'
                   b'#[tool(description = "cd")] async fn workdir() {}\n')
        self.write("hia/native/view.hepta", self.source)
        self.write("hia/native/frontend.hepta", b"frontend source\n")
        self.publish()

    def write(self, name, raw):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def publish(self):
        projection = coverage.production_declaration_projection(
            (self.root / coverage.SERVER).read_bytes(), self.registration)
        self.write(coverage.REGISTRY, encoded({"source_registration": self.registration,
                   coverage.CURRENT_DECLARATIONS: projection}))
        binding = {"identity": coverage.identity(encoded(self.registration)),
                   **{field: self.registration[field] for field in
                      ("declaration_count", "source_registered_route_count", "source_unregistered_route_count")}}
        self.write(coverage.MIGRATION, encoded({"current_source_registration": binding,
                   coverage.CURRENT_DECLARATIONS: coverage.production_declaration_binding(projection)}))

    def test_new_production_tools_are_included_without_changing_historical_registry(self):
        original = (self.root / coverage.REGISTRY).read_bytes()
        with (self.root / coverage.SERVER).open("ab") as stream:
            stream.write(b'#[tool(description = "slot")] async fn hia_slot_status() {}\n'
                         b'#[tool(description = "retire")] async fn process_retire_unobserved() {}\n')
        with self.assertRaisesRegex(ValueError, "projection is absent or stale"):
            coverage.audit(self.root)
        result = coverage.audit(self.root, check_current_projection=False)
        self.assertEqual(result["current_declaration_count"], 4)
        self.assertEqual(result["registry_declaration_count"], 2)
        self.assertEqual(result["current_registered_route_count"], 1)
        self.assertEqual(result["current_unregistered_route_count"], 3)
        self.assertEqual(result["current_tools_missing_from_registry"],
                         ["hia_slot_status", "process_retire_unobserved"])
        self.assertFalse(result["source_registration_complete"])
        self.assertFalse(result["installed_service_observed"])
        self.assertEqual((self.root / coverage.REGISTRY).read_bytes(), original)

    def test_rust_comments_strings_and_nested_descriptions_cannot_create_tools(self):
        source = br'''// #[tool()] async fn line_comment() {}
/* outer /* #[tool()] async fn nested_comment() {} */ still outer */
const NOTE: &str = r##"#[tool()] async fn raw_string() {}"##;
const BYTES: &[u8] = br#"#[tool()] async fn byte_string() {}"#;
const ESC: &str = "escaped \" #[tool()] async fn string_text() {}";
fn borrow<'a>(input: &'a str) { let c = ']'; }
#[tool(description = r###"brackets )] and fake #[tool()] async fn fake() {}"###,
       input_schema = call("view"), annotations(read_only_hint = true))]
pub(crate) async fn view() {}
'''
        self.assertEqual(coverage.declared_tools(source), ["view"])

    def test_unknown_attribute_layout_or_duplicate_handler_is_refused(self):
        for raw in (b'#[tool(name = "external")] async fn internal() {}',
                    b'#[tool] async fn hidden() {} #[tool()] async fn view() {}',
                    b'#[cfg_attr(feature="on", tool())] async fn hidden() {} #[tool()] async fn view() {}',
                    b'#[foreign::tool()] async fn hidden() {} #[tool()] async fn view() {}',
                    b'#[tool()] async fn r#type() {}',
                    b'#[tool()] fn sync_tool() {}',
                    b'#[tool()] async fn view() {} #[tool()] async fn view() {}',
                    b'/* unterminated', b'const S: &str = r#"unterminated'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                coverage.declared_tools(raw)

    def test_rmcp_qualified_tool_is_included(self):
        self.assertEqual(coverage.declared_tools(
            b'#[tool()] async fn view() {} #[rmcp::tool()] async fn workdir() {}'),
            ["view", "workdir"])

    def test_changed_frontend_is_refused_before_coverage_is_reported(self):
        self.write("hia/native/frontend.hepta", b"changed frontend\n")
        with self.assertRaisesRegex(ValueError, "frontend source identity differs"):
            coverage.audit(self.root)

    def test_removed_production_tool_remains_visible(self):
        self.write(coverage.SERVER, b'#[tool()] async fn view() {}')
        self.publish()
        result = coverage.audit(self.root)
        self.assertEqual(result["registry_tools_absent_from_current_source"], ["workdir"])
        self.assertFalse(result["source_registration_complete"])

    def test_changed_direct_owner_and_symlink_owner_are_refused(self):
        owner = self.root / "hia/native/view.hepta"
        owner.write_bytes(self.source + b"\n")
        with self.assertRaisesRegex(ValueError, "source identity differs"):
            coverage.audit(self.root)
        owner.unlink()
        self.write("hia/native/other.hepta", self.source)
        owner.symlink_to("other.hepta")
        with self.assertRaisesRegex(ValueError, "regular physical file"):
            coverage.audit(self.root)

    def test_duplicate_json_fields_and_inconsistent_counts_are_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            coverage.document(b'{"value": 1, "value": 2}')
        for key in ("declaration_count", "source_registered_route_count", "source_unregistered_route_count"):
            original = copy.deepcopy(self.registration)
            self.registration[key] += 1
            self.publish()
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "registry count"):
                coverage.audit(self.root)
            self.registration = original

    def test_forged_migration_binding_and_duplicate_routes_are_refused(self):
        self.write(coverage.MIGRATION, encoded({"current_source_registration": {}}))
        with self.assertRaisesRegex(ValueError, "bind the complete"):
            coverage.audit(self.root)
        self.registration["routes"] *= 2
        self.publish()
        with self.assertRaisesRegex(ValueError, "duplicate route name"):
            coverage.audit(self.root)

    def test_packed_source_and_true_public_flag_do_not_qualify_production(self):
        self.registration["routes"][0].update(owner_source=None, packed_capability=True,
                                               public_qualified=True)
        self.publish()
        result = coverage.audit(self.root)
        self.assertEqual(result["packed_routes_requiring_composition_qualification"], ["view"])
        self.assertEqual(result["direct_source_identity_verified_tools"], [])
        self.assertTrue(result["public_qualification_flags"]["view"])
        self.assertFalse(result["production_replacement_qualified_by_this_check"])
        self.assertFalse(result["old_stack_removal_qualified_by_this_check"])

    def test_source_change_during_complete_observation_is_refused(self):
        original = coverage.capture
        calls = {}
        def changing(root, name):
            calls[name] = calls.get(name, 0) + 1
            raw = original(root, name)
            return raw + b"\n" if name == coverage.SERVER and calls[name] == 2 else raw
        with patch.object(coverage, "capture", side_effect=changing), self.assertRaisesRegex(ValueError, "changed during complete"):
            coverage.audit(self.root)

    def test_complete_source_registration_still_does_not_claim_activation(self):
        self.write(coverage.SERVER, b'#[tool()] async fn view() {}')
        self.registration.update(declaration_count=1, unregistered_tools=[], source_unregistered_route_count=0)
        self.publish()
        result = coverage.audit(self.root)
        self.assertTrue(result["source_registration_complete"])
        self.assertFalse(result["installed_service_observed"])
        self.assertFalse(result["old_stack_removal_qualified_by_this_check"])

    def test_cli_distinguishes_valid_inventory_incomplete_coverage_and_invalid_source(self):
        args = ["--runtime-root", str(self.root)]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(coverage.main(args), 0)
            self.assertEqual(coverage.main([*args, "--require-source-complete"]), 2)
            (self.root / coverage.SERVER).unlink()
            self.assertEqual(coverage.main(args), 1)

    def test_current_declaration_refresh_preserves_retained_registration_and_is_idempotent(self):
        retained = copy.deepcopy(self.registration)
        with (self.root / coverage.SERVER).open("ab") as stream:
            stream.write(b'#[tool()] async fn hia_slot_status() {}\n')
        result = coverage.write_current_declarations(self.root)
        self.assertTrue(result["current_declaration_projection_checked"])
        self.assertEqual(result["current_declaration_count"], 3)
        self.assertEqual(result["current_unregistered_route_count"], 2)
        self.assertEqual(result["current_production_declarations"]["unregistered_tools"],
                         ["hia_slot_status", "workdir"])
        self.assertFalse(result["source_registration_complete"])
        manifest = coverage.document((self.root / coverage.REGISTRY).read_bytes())
        self.assertEqual(manifest["source_registration"], retained)
        before = {name: ((self.root / name).read_bytes(), (self.root / name).stat().st_mtime_ns)
                  for name in (coverage.REGISTRY, coverage.MIGRATION)}
        coverage.write_current_declarations(self.root)
        self.assertEqual(before, {name: ((self.root / name).read_bytes(),
                                        (self.root / name).stat().st_mtime_ns) for name in before})

    def test_missing_or_promoted_current_projection_and_wrong_binding_are_refused(self):
        for mutation in ("missing", "count", "scope", "bool_as_number", "binding", "added_field"):
            self.publish()
            manifest = coverage.document((self.root / coverage.REGISTRY).read_bytes())
            migration = coverage.document((self.root / coverage.MIGRATION).read_bytes())
            current = manifest[coverage.CURRENT_DECLARATIONS]
            if mutation == "missing":
                del manifest[coverage.CURRENT_DECLARATIONS]
            elif mutation == "count":
                current["source_registered_route_count"] += 1
            elif mutation == "scope":
                current["production_replacement_qualified"] = True
            elif mutation == "bool_as_number":
                current["installed_service_observed"] = 0
            elif mutation == "binding":
                migration[coverage.CURRENT_DECLARATIONS]["identity"]["sha256"] = "0" * 64
            else:
                current["qualified"] = True
            self.write(coverage.REGISTRY, encoded(manifest))
            self.write(coverage.MIGRATION, encoded(migration))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                coverage.audit(self.root)

    def test_refresh_refuses_changed_retained_owner_without_writing_manifests(self):
        before = {name: (self.root / name).read_bytes()
                  for name in (coverage.REGISTRY, coverage.MIGRATION)}
        self.write("hia/native/view.hepta", b"changed owner\n")
        with self.assertRaisesRegex(ValueError, "source identity differs"):
            coverage.write_current_declarations(self.root)
        self.assertEqual(before, {name: (self.root / name).read_bytes() for name in before})


if __name__ == "__main__":
    unittest.main()
