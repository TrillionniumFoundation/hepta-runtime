"""Independent read-only review of the frozen runtime main-source capture tuple."""
from pathlib import Path
from hashlib import sha1, sha256
import ast
import importlib.util
import json
import subprocess
import sys
from unittest.mock import patch

ROOT = Path("<private-main-capture-worktree>")
HIA = ROOT / "hia"
EVIDENCE = Path("<audit-workspace>/audit-evidence/runtime/main-relation-capture")
OUTPUT = Path("<audit-workspace>/audit-evidence/verifier/runtime-main-capture-review.json")
BASE = "9a042852ff48fb647700f5f722293edf68d71ef2"


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def original(name):
    return subprocess.check_output(["git", "show", BASE + ":hia/" + name], cwd=ROOT)


def exact_pin(raw, expected):
    actual = pin(raw)
    return all(actual[key] == value for key, value in expected.items())


def module(name):
    path = HIA / name
    spec = importlib.util.spec_from_file_location("independent_" + path.stem, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def replay(current, changes, prior_pin):
    old = current.decode()
    for row in reversed(changes):
        assert row.get("count", 1) == 1 and old.count(row["after"]) == 1
        old = old.replace(row["after"], row["before"], 1)
    assert exact_pin(old.encode(), prior_pin)
    forward = old
    for row in changes:
        assert forward.count(row["before"]) == 1
        forward = forward.replace(row["before"], row["after"], 1)
    assert forward.encode() == current
    return old.encode()


regen = json.loads((EVIDENCE / "REGENERATION.json").read_bytes())
gates = json.loads((EVIDENCE / "ASSERTION_GATES.json").read_bytes())
assert regen["source_parent_commit"] == BASE == gates["source_parent"]
assert gates["source_before"] == gates["source_after"]
assert set(regen["generated"]) == set(gates["source_before"])
assert len(regen["generated"]) == 13
changed = subprocess.check_output(["git", "diff", "--name-only", BASE], cwd=ROOT, text=True).splitlines()
assert set(changed) == {"hia/" + name for name in regen["generated"]}
for name, expected in gates["source_before"].items():
    assert exact_pin((HIA / name).read_bytes(), expected), name
    assert exact_pin((HIA / name).read_bytes(), regen["generated"][name]), name

logs = []
for row in gates["commands"]:
    raw = Path(row["log"]).read_bytes()
    assert len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"]
    assert row["returncode"] == 0 and not row["timed_out"]
    if "tests" in row:
        assert (b"Ran " + str(row["tests"]).encode() + b" tests in ") in raw
        assert raw.rstrip().endswith(b"OK") and b" ... skipped " not in raw
    logs.append({key: row[key] for key in
                 ("name", "log", "bytes", "sha256", "returncode", "timed_out")})
assert sum(row.get("tests", 0) for row in gates["commands"]) == gates["tests"] == 217
assert not gates["current_product_qualified"] and not gates["whole_inherited_archive_300_second_job"]

capture_name = "tests/test_hia_source_capture.py"
previous_text = original(capture_name).decode()
current_text = (HIA / capture_name).read_text()
def tests(text):
    return {node.name: ast.get_source_segment(text, node) for node in ast.walk(ast.parse(text))
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")}
prior_tests, now_tests = tests(previous_text), tests(current_text)
assert len(prior_tests) == 15 and len(now_tests) == 22
assert all(now_tests[name] == text for name, text in prior_tests.items())

relation_name = "authoring/main_runtime_composition/rust_inputs.json"
prior_relation = json.loads(original(relation_name))
current_relation = json.loads((HIA / relation_name).read_bytes())
old_without_reader = {k: v for k, v in prior_relation.items() if k != "reader"}
new_without_reader = {k: v for k, v in current_relation.items() if k != "reader"}
assert old_without_reader == new_without_reader
assert exact_pin((HIA / "authoring/main_runtime_composition/read_relation.py").read_bytes(),
                 current_relation["reader"])

program_name = "authoring/main_runtime_composition/ADMISSION_PROGRAMS.json"
prior_programs = json.loads(original(program_name))
programs = json.loads((HIA / program_name).read_bytes())
assert set(prior_programs["files"]) == set(programs["files"]) and len(programs["files"]) == 7
restored = {}
for name, row in programs["files"].items():
    assert row["prior"] == prior_programs["files"][name]["prior"], name
    raw = (HIA / name).read_bytes()
    assert exact_pin(raw, row["current"])
    restored[name] = pin(replay(raw, row["changes"], row["prior"]))
assert programs["historical_qualification_transferred"] is False

config_name = "authoring/public_observation_composition/author_configuration.py"
config_prior = replay((HIA / config_name).read_bytes(),
                      regen["configuration_relation"]["changes"], regen["configuration_relation"]["prior"])

binding_name = "native/runtime_mcp_sources.json"
old_binding = json.loads(original(binding_name))
binding = json.loads((HIA / binding_name).read_bytes())
assert set(binding["sources"]) == set(old_binding["sources"]) and len(binding["sources"]) == 2612
changed_source_pins = sorted(name for name in binding["sources"]
                             if binding["sources"][name] != old_binding["sources"][name])
assert set(changed_source_pins) <= set(regen["generated"])
assert all(name not in changed for name in (
    "hia/native/migration.json", "hia/native/README.md",
    "hia/native/public_observation_config_validation.hepta"))

compose = module("authoring/main_runtime_composition/compose.py")
prepare = module(".github/scripts/hia_native_prepare.py")
configuration = module(config_name)
literal = compose.CAPTURE_REGULAR_SOURCE
literal_tree = ast.parse(literal)
literal_fn = next(node for node in literal_tree.body if isinstance(node, ast.FunctionDef))
for name in (".github/scripts/hia_native_prepare.py", config_name):
    tree = ast.parse((HIA / name).read_text())
    actual = next(node for node in tree.body
                  if isinstance(node, ast.FunctionDef) and node.name == "_main_capture_regular")
    assert ast.dump(actual, include_attributes=False) == ast.dump(literal_fn, include_attributes=False)
assert prepare.regular is prepare._main_capture_regular
assert configuration.regular is configuration._main_capture_regular

calls = []
real = compose._capture_regular
def observe(root, name, **options):
    calls.append(name)
    return real(root, name, **options)
with patch.object(compose, "_capture_regular", observe):
    selected, relation = compose.reader(HIA)
assert calls == ["authoring/main_runtime_composition/rust_inputs.json",
                 "authoring/main_runtime_composition/read_relation.py"]

config_calls = []
real_config = configuration._main_capture_regular
def observe_config(root, name, **options):
    config_calls.append(name)
    return real_config(root, name, **options)
with patch.object(configuration, "_main_capture_regular", observe_config):
    selected_config = configuration._main_config_reader(HIA)
assert config_calls == calls and selected_config is not None

verified_programs = compose.verify_programs(HIA)
owner = module("scripts/hia_native_public_source.py")
current_binding = owner.verify_current(HIA)
assert current_binding["current_product_qualified"] is False
for name, expected in gates["source_before"].items():
    assert exact_pin((HIA / name).read_bytes(), expected)

report = {
    "schema": "hepta.audit.runtime-main-source-capture-independent-review.v1",
    "passed": True, "source_parent": BASE, "changed_files": gates["source_before"],
    "exact_13_physical_pins_before_after": True,
    "original_15_capture_test_method_bytes_unchanged": True,
    "original_prepare_and_transport_test_files_unchanged": True,
    "source_domain_count": 2612, "source_domain_names_unchanged": True,
    "changed_source_pins": changed_source_pins,
    "main_rust_relation_changed_only_reader_pin": True,
    "same_seven_original_admission_targets_full_inverse_and_forward": restored,
    "configuration_full_original_inverse_and_forward": pin(config_prior),
    "generated_helper_ast_equals_single_author_literal": True,
    "actual_prepare_regular_binding_selects_new_helper": True,
    "actual_configuration_regular_binding_selects_new_helper": True,
    "observed_compose_bootstrap_captures": calls,
    "observed_configuration_bootstrap_captures": config_calls,
    "original_complete_program_verification": verified_programs,
    "original_current_binding_verification": current_binding,
    "original_217_assertion_gate_logs_physically_rechecked": logs,
    "independent_reexecution_of_the_217_tests": False,
    "new_300s_whole_job_qualification": False, "native_product_qualification_transferred": False,
    "limits": [
        "Descriptor capture preserves the existing uid/link/mode policies; no new directory sandbox.",
        "The unchanged original regular function is historical source evidence, not the active reader.",
        "Generated active helpers and six original open cuts require their explicit physical controls.",
        "No adversarial filesystem/kernel deadline guarantee or atomic multi-file snapshot is claimed.",
    ],
}
with OUTPUT.open("x") as stream:
    json.dump(report, stream, indent=2, sort_keys=True)
    stream.write("\n")
print(json.dumps({"passed": True, "report": str(OUTPUT), "bytes": OUTPUT.stat().st_size,
                  "sha256": sha256(OUTPUT.read_bytes()).hexdigest(), "assertion_tests": 217,
                  "whole_300_second_gate_qualified": False}))
