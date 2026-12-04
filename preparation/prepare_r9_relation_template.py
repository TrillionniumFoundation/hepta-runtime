#!/usr/bin/env python3
"""Prepare a reviewable R9 relation-author template; requires a future frozen D20 input."""
from pathlib import Path
import argparse
import ast
import base64
import copy
import gzip
import hashlib
import importlib.util
import io
import json

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
ROOT = parser.parse_args().root.resolve(strict=True)
LEDGER = "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"
AUTHOR = ROOT / "generate_r8_shell_rebuild_relation_v6.py"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def save(name, value):
    (ROOT / name).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


raw = AUTHOR.read_bytes()
require(pin(raw)["git_blob"] == "97c8cc3ea5fbe64304662e5e2017dda484af7793", "original author changed")
spec = importlib.util.spec_from_file_location("original_relation_author", AUTHOR)
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)
previous_input = copy.deepcopy(author.INPUT)
handoff = json.loads((ROOT / "exact-r8-handoff.json").read_bytes())
base_reader = (ROOT / "base-reader.py").read_text()
base_test = (ROOT / "base-test.py").read_text()
r8_reader = (ROOT / "final-reader.py").read_text()
r8_test = (ROOT / "final-test.py").read_text()
require(pin(r8_reader.encode())["git_blob"] == "921f73913d8682f033e16c64faf5b6943b3b0c65", "exact final R8 reader changed")
require(pin(r8_test.encode())["git_blob"] == "a0107aae1f6ff1041f1343c30e0e34c542b4b6e5", "exact final R8 test changed")
functional_reader, _ = author.replace_exact(base_reader, previous_input["functional_consumer_successor"]["exact_edits"])
require(pin(functional_reader.encode()) == previous_input["functional_consumer_successor"]["after"], "original functional reader successor differs")
r8_assignments = {name: author.assignment_value(r8_reader, name)
                  for name in handoff["additional_derived_reader_pin_assignments"]}
recovered = functional_reader
for name, value in r8_assignments.items():
    recovered = author.replace_assignment(recovered, name, value)
recovered, _ = author.replace_exact(recovered, [(row["before"], row["after"]) for row in handoff["reader_substitutions"]])
require(recovered == r8_reader, "complete final R8 functional inheritance not reproduced")
functional_test, _ = author.replace_exact(base_test, previous_input["test_fixture_successor"]["exact_edits"])
recovered, _ = author.replace_exact(functional_test, [(row["before"], row["after"]) for row in handoff["test_substitutions"]])
require(recovered == r8_test, "complete final R8 original fixture not reproduced")

old_documents = author.assignment_value(r8_test, "FUSION_DOC_FIXTURES")
require(len(old_documents) == 8 and LEDGER in old_documents, "exact eight-document domain differs")
old_encoded = old_documents[LEDGER]
old_raw = gzip.decompress(base64.b64decode(old_encoded, validate=True))
new_raw = (ROOT / "success/REA_6_8_0_LEDGER_R9_CANDIDATE.json").read_bytes()
require(old_raw == (ROOT / "success/previous-ledger.json").read_bytes(), "old complete compressed ledger fixture differs")
require(pin(old_raw)["git_blob"] == "76c58a01cf0698b87a0616cee1f2d5cca7c3ed14", "old ledger pin differs")
require(pin(new_raw)["git_blob"] == "3b9b39a8e9a60f7fc154160fa33cb30e88696633", "new original-derived ledger differs")
buf = io.BytesIO()
with gzip.GzipFile(filename="", fileobj=buf, mode="wb", compresslevel=9, mtime=0) as stream:
    stream.write(new_raw)
new_encoded = base64.b64encode(buf.getvalue()).decode()
require(old_encoded != new_encoded and r8_test.count(old_encoded) == 1, "unique fixture substitution required")
fixture_only_test = r8_test.replace(old_encoded, new_encoded)
require(fixture_only_test.count(new_encoded) == 1 and fixture_only_test.replace(new_encoded, old_encoded) == r8_test,
        "whole-test documentation fixture inverse differs")
new_documents = author.assignment_value(fixture_only_test, "FUSION_DOC_FIXTURES")
require(new_documents == dict(old_documents, **{LEDGER: new_encoded}), "another complete fixture changed")
require(gzip.decompress(base64.b64decode(new_documents[LEDGER], validate=True)) == new_raw, "new compressed fixture lost complete bytes")
def function_bodies(text):
    return {node.name: ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(text))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
require(function_bodies(fixture_only_test) == function_bodies(r8_test), "fixture update changed a function")
fixture = {"schema": "hepta.runtime.r9-ledger-document-fixture-successor.v1",
           "path": ".github/scripts/test_hia_native_prepare.py", "key": LEDGER,
           "previous_document": pin(old_raw), "current_document": pin(new_raw),
           "previous_encoded": old_encoded, "current_encoded": new_encoded,
           "previous_full_test": pin(r8_test.encode()), "fixture_only_full_test": pin(fixture_only_test.encode()),
           "other_seven_complete_encoded_fixtures_unchanged": True,
           "all_function_ASTs_unchanged": True,
           "full_before_after_inverse_equal": True,
           "new_original_195_controls_executed": False}
save("r9-ledger-fixture-successor.json", fixture)
(ROOT / "r8-test-with-only-r9-ledger-fixture.py").write_text(fixture_only_test)

text = raw.decode()
input_line = next(line for line in text.splitlines(keepends=True) if line.startswith("INPUT = "))
require(text.count(input_line) == 1, "single original literal input required")
text = text.replace(input_line, "INPUT = None  # Replaced only by the complete frozen D20 input before execution.\n")
changes = [
    ('hepta.runtime.r8-shell-rebuild-regular-final-source-relation-controls.v6',
     'hepta.runtime.r9-d20-final-source-relation-controls.v1'),
    ('hepta.runtime.r8-shell-rebuild-regular-final-relation-complete-packet.v6',
     'hepta.runtime.r9-d20-final-relation-complete-packet.v1'),
    ('require(len(overlay_names) == 18, "exact reviewed shell, rebuild, regular materializer, projection and U16 tuple product paths required")',
     'require(len(overlay_names) == 27, "exact reviewed R8 product, eight race fixes, new ledger and D20 tuple product paths required")'),
    ('require(len(rows) == 133 and len(selected) == 125 and len(deleted) == 57\n                and len(unchanged) == 115 and len(excluded) == 8',
     'require(len(rows) == 136 and len(selected) == 128 and len(deleted) == 60\n                and len(unchanged) == 109 and len(excluded) == 8'),
    ('("all 126 changed paths", "all 133 changed paths")', '("all 126 changed paths", "all 136 changed paths")'),
    ('("all 118 selected paths", "all 125 selected paths")', '("all 118 selected paths", "all 128 selected paths")'),
    ('("len(files) == 126 and len(selected) == 118", "len(files) == 133 and len(selected) == 125")',
     '("len(files) == 126 and len(selected) == 118", "len(files) == 136 and len(selected) == 128")'),
    ('("complete-fusion-126", "complete-fusion-133")', '("complete-fusion-126", "complete-fusion-136")'),
    ('("original-domain-fusion-118", "original-domain-fusion-125")', '("original-domain-fusion-118", "original-domain-fusion-128")'),
    ('("test_complete_126_inverse", "test_complete_133_inverse")', '("test_complete_126_inverse", "test_complete_136_inverse")'),
    ('("test_original_118_domain", "test_original_125_domain")', '("test_original_118_domain", "test_original_128_domain")'),
    ('("len(inverse), 118", "len(inverse), 125")', '("len(inverse), 118", "len(inverse), 128")'),
    ("('receipt[\"observed_member_count\"], 126', 'receipt[\"observed_member_count\"], 133')",
     "('receipt[\"observed_member_count\"], 126', 'receipt[\"observed_member_count\"], 136')"),
    ("('receipt[\"observed_member_count\"], 118', 'receipt[\"observed_member_count\"], 125')",
     "('receipt[\"observed_member_count\"], 118', 'receipt[\"observed_member_count\"], 128')"),
    ('("sum(value is None for value in inverse.values()), 52", "sum(value is None for value in inverse.values()), 57")',
     '("sum(value is None for value in inverse.values()), 52", "sum(value is None for value in inverse.values()), 60")'),
    ('("len(before) - 52", "len(before) - 57")', '("len(before) - 52", "len(before) - 60")'),
    ('require(len(full_before) == 152, "complete source control member set differs")',
     'require(len(full_before) == 155, "complete source control member set differs")'),
    ('original_inputs=original_inputs, full_paths=133, original_domain_paths=125,',
     'original_inputs=original_inputs, full_paths=136, original_domain_paths=128,'),
    ('metadata_only_change=False, new_functional_consumer_change=True)',
     'metadata_only_change=False, inherited_reviewed_R7_to_R8_functional_change=True,\n            new_functional_consumer_change_relative_to_R8=False)'),
    ('    args = parser.parse_args()\n    require(sys.flags.isolated',
     '    args = parser.parse_args()\n    require(isinstance(INPUT, dict) and INPUT.get("schema") == "hepta.runtime.r9-d20-final-relation-author-input.v1",\n            "complete frozen D20 source input is required; a template is not executable qualification")\n    require(sys.flags.isolated'),
]
text, substitutions = author.replace_exact(text, changes)
reader_anchor = '        reader = load_module(source / READER, "before_exact_r7_prepare")\n'
reader_extra = '''        previous_r8 = INPUT["previous_r8_final_consumer"]
        reconstructed_r8 = functional_reader
        for name, value in previous_r8["assignments"].items():
            if name == "FUSION_RELATION_PAGE_PATHS":
                value = tuple(value)
            reconstructed_r8 = replace_assignment(reconstructed_r8, name, value)
        reconstructed_r8, _ = replace_exact(reconstructed_r8, previous_r8["reader_changes"])
        require(pin(reconstructed_r8.encode()) == previous_r8["reader_pin"],
                "the complete final R8 consumer functionality was not inherited")
        result["complete_previous_R8_consumer_reproduced"] = previous_r8["reader_pin"]
'''
require(text.count(reader_anchor) == 1, "single reader inheritance insertion required")
text = text.replace(reader_anchor, reader_extra + reader_anchor)
test_anchor = '        new_test, test_substitutions = replace_exact(functional_test, test_changes)\n        normalized = new_test\n'
test_extra = '''        reconstructed_r8_test, _ = replace_exact(functional_test, previous_r8["test_changes"])
        require(pin(reconstructed_r8_test.encode()) == previous_r8["test_pin"],
                "the complete final R8 tests were not inherited")
        new_test, test_substitutions = replace_exact(functional_test, test_changes)
        fixture = INPUT["ledger_fixture_successor"]
        require(fixture["key"] == "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"
                and fixture["previous_full_test"] == previous_r8["test_pin"]
                and fixture["current_document"] == pin(read(source / fixture["key"])[0])
                and new_test.count(fixture["previous_encoded"]) == 1,
                "one exact complete ledger documentation fixture successor required")
        new_test = new_test.replace(fixture["previous_encoded"], fixture["current_encoded"])
        require(new_test.count(fixture["current_encoded"]) == 1,
                "unique complete new ledger fixture required")
        normalized = new_test.replace(fixture["current_encoded"], fixture["previous_encoded"])
'''
require(text.count(test_anchor) == 1, "single complete test fixture insertion required")
text = text.replace(test_anchor, test_extra)
old_fixture_assert = '''        require(assignment_value(new_test, "FUSION_DOC_FIXTURES") == assignment_value(old_test_raw.decode(), "FUSION_DOC_FIXTURES"),
                "original eight complete compressed documentation fixtures changed")
'''
new_fixture_assert = '''        previous_docs = assignment_value(old_test_raw.decode(), "FUSION_DOC_FIXTURES")
        require(len(previous_docs) == 8 and previous_docs[fixture["key"]] == fixture["previous_encoded"]
                and pin(gzip.decompress(base64.b64decode(fixture["previous_encoded"], validate=True))) == fixture["previous_document"],
                "complete original ledger fixture preimage differs")
        expected_docs = dict(previous_docs, **{fixture["key"]: fixture["current_encoded"]})
        require(assignment_value(new_test, "FUSION_DOC_FIXTURES") == expected_docs
                and gzip.decompress(base64.b64decode(fixture["current_encoded"], validate=True)) == read(source / fixture["key"])[0],
                "one complete ledger successor or another unchanged documentation fixture differs")
        result["complete_ledger_fixture_successor"] = fixture
        result["other_seven_compressed_documentation_fixtures_unchanged"] = True
'''
require(text.count(old_fixture_assert) == 1, "single original documentation assertion required")
text = text.replace(old_fixture_assert, new_fixture_assert)
ast.parse(text)
(ROOT / "generate_r9_final_source_relation_v1.py.template").write_text(text)
previous_r8 = {"commit": "6f91f697f1025281f428267b1a871d46bc71fdec",
               "tree": "16636b86ff8632d18444d9ff1b61c54b88cd8726",
               "reader_pin": pin(r8_reader.encode()), "test_pin": pin(r8_test.encode()),
               "assignments": r8_assignments,
               "reader_changes": [[r["before"], r["after"]] for r in handoff["reader_substitutions"]],
               "test_changes": [[r["before"], r["after"]] for r in handoff["test_substitutions"]]}
save("r9-previous-functional-source-proof.json", previous_r8)
required_keys = {node.slice.value for node in ast.walk(ast.parse(raw))
                 if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name)
                 and node.value.id == "INPUT" and isinstance(node.slice, ast.Constant)}
pending = {key: copy.deepcopy(previous_input[key]) for key in required_keys}
pending["prior_R8_author_and_handoff"] = {
    "author": pin(raw), "input_schema": previous_input["schema"],
    "complete_handoff_git_blob": "fad12d99b12007d345194f49abc2843427ddefa1",
    "actual_control_packet_git_blob": "a0f8a88c441da31e3b42aad0fad5231fa3656c6a",
    "inherited_functionality_only_not_new_qualification": True,
}
pending.update(schema="hepta.runtime.r9-d20-final-relation-author-input.v1",
               product_commit=None, product_tree=None, product_parent="7e85dbfa7aff2c99fad1c2cb31ea9f7c9ee9d9d7",
               current_tuple=None, previous_r8_final_consumer=previous_r8, ledger_fixture_successor=fixture,
               expected={"old_paths":126,"paths":136,"selected":128,"excluded":8,"deleted":60,
                         "unchanged":109,"source_files":155,"derived":6})
pending["pending_exact_D20_and_product_binding"] = True
pending["overlay"] = None
pending["native_comparison"] = None
save("r9-pending-input-template.json", pending)
save("r9-author-template-preparation.json",
     {"schema":"hepta.runtime.r9-relation-author-template-preparation.v1",
      "original_author":pin(raw),"new_author_template":pin(text.encode()),
      "exact_substitutions":substitutions,"previous_R8_reader_and_test_whole_bytes_reproduced":True,
      "ledger_fixture_successor":fixture,"original_195_modules_counts":[42,16,42,16,12,21,12,26,8],
      "original_module_seconds":60,"original_outer_seconds":300,
      "actual_original_195_executed":False,"pending_D20_input":True,
      "product_includes_derived_files":False,"production_activated":False})
print(json.dumps({"previous_R8_whole_reader_and_test_equal":True,
                  "template":pin(text.encode()),"fixture_only_test":pin(fixture_only_test.encode()),
                  "only_one_complete_documentation_fixture_changed":True,
                  "all_function_ASTs_unchanged":True,"original_195_executed":False,
                  "pending_frozen_D20":True},sort_keys=True))

