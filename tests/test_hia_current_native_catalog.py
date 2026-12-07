"""Exact source-catalog controls for the installed native MCP endpoint."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

PATH = Path(__file__).with_name("hia_current_native_acceptance.py")
SPEC = importlib.util.spec_from_file_location("current_native_catalog", PATH)
consumer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(consumer)

NAMES = ['hia_describe','hia_artifact','hia_read','hia_context','hia_inspect','hia_candidate','hia_verify','hia_emit','hia_evaluate','hia_adopt','hia_rollback']


def fixture():
    catalog = {"tools": [
        {"name": name, "description": "source " + name,
         "inputSchema": {"type": "object", "additionalProperties": False},
         "outputSchema": {"type": "object", "required": ["status"]},
         "annotations": {"readOnlyHint": name == "hia_describe", "openWorldHint": False}}
        for name in NAMES]}
    listing = [{**copy.deepcopy(row), "title": row["name"].replace("_", " ").upper()}
               for row in catalog["tools"]]
    listing += [{"name": name, "inputSchema": {"type": "object"}}
                for name in sorted(consumer.AUDIT_TOOLS)]
    return listing, catalog


class NativeCatalogControls(unittest.TestCase):
    def test_complete_catalog_and_reordered_pages_are_admitted(self):
        listing, catalog = fixture()
        self.assertEqual(consumer.validate_native_tools(listing, catalog), set(NAMES))
        self.assertEqual(consumer.validate_native_tools(list(reversed(listing)), catalog), set(NAMES))

    def test_missing_extra_and_duplicate_routes_are_refused(self):
        listing, catalog = fixture()
        for changed in [listing[:-1], listing + [{"name": "shell"}],
                        listing + [copy.deepcopy(listing[0])],
                        listing[:-1] + [copy.deepcopy(listing[0])]]:
            with self.subTest(names=[row["name"] for row in changed]), self.assertRaises(ValueError):
                consumer.validate_native_tools(changed, catalog)

    def test_each_model_facing_definition_field_is_bound(self):
        listing, catalog = fixture()
        for field in ("title", "description", "inputSchema", "outputSchema", "annotations"):
            changed = copy.deepcopy(listing)
            changed[0][field] = {} if isinstance(changed[0][field], dict) else "changed"
            with self.subTest(field=field), self.assertRaises(ValueError):
                consumer.validate_native_tools(changed, catalog)
        changed = copy.deepcopy(listing)
        changed[0]["unreviewed"] = True
        with self.assertRaises(ValueError):
            consumer.validate_native_tools(changed, catalog)

    def test_malformed_rows_and_replaced_route_are_refused(self):
        listing, catalog = fixture()
        for invalid in (None, [], {}, {"name": None}, {"name": "unexpected"}):
            changed = copy.deepcopy(listing)
            changed[0] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                consumer.validate_native_tools(changed, catalog)

    def test_checked_in_catalog_matches_the_native_projector_contract(self):
        # Hepta's McpCatalogNativeTests.compare checks actual native output
        # against this exact projection; consume this candidate's real catalog.
        path = Path(__file__).resolve().parents[1] / "src/mcp/hia_tool_catalog.json"
        catalog = json.loads(path.read_bytes())
        listing = [{"title": row["name"].replace("_", " ").upper(), **copy.deepcopy(row)}
                   for row in catalog["tools"]]
        listing += [{"name": name} for name in sorted(consumer.AUDIT_TOOLS)]
        self.assertEqual(consumer.validate_native_tools(listing, catalog), set(NAMES))
        altered = copy.deepcopy(catalog)
        altered["tools"][0]["title"] = "not derived"
        with self.assertRaises(ValueError):
            consumer.validate_native_tools(listing, altered)

    def test_source_catalog_must_be_complete_and_unique(self):
        listing, catalog = fixture()
        for rows in (catalog["tools"][:-1], catalog["tools"] + [catalog["tools"][0]],
                     catalog["tools"][:-1] + [{"name": "hia_unreviewed"}]):
            with self.assertRaises(ValueError):
                consumer.validate_native_tools(listing, {"tools": rows})


if __name__ == "__main__":
    unittest.main()

