"""Independent complete-source provider/convergence review; no native gate."""
import ast
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path("<audit-workspace>/runtime-convergence-39e-rtp")
HIA = ROOT / "hia"
REF = "3a017a709f8a25617926f67b849d47432bb946b3"
PARENT = "39e1f996e666b732466a0f33ccd184ec3e6d5bf4"
TREE = "308ee5c106da56636fe570f0b94f9a9ee56c5198"
OUT = Path("<audit-workspace>/audit-evidence/verifier/runtime-provider-convergence-review.json")
ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"}
sys.dont_write_bytecode = True

def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], env=ENV,
                          capture_output=True, check=True).stdout

def raw_at(ref, name):
    return git("show", ref + ":hia/" + name)

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}

def complete(raw):
    return {**pin(raw), "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def require(value, why):
    if not value:
        raise AssertionError(why)

def restore(raw, row):
    require(pin(raw) == {key: row["current"][key] for key in ("bytes", "sha256")}, "current whole pin")
    text = raw.decode()
    for change in reversed(row["changes"]):
        require(type(change["count"]) is int and change["count"] > 0, "positive fixed replacement count")
        require(change["before"] != change["after"], "real fixed replacement")
        require(text.count(change["after"]) == change["count"], "inverse exact count")
        text = text.replace(change["after"], change["before"])
    prior = text.encode()
    require(pin(prior) == {key: row["prior"][key] for key in ("bytes", "sha256")}, "prior whole pin")
    for change in row["changes"]:
        require(text.count(change["before"]) == change["count"], "forward exact count")
        text = text.replace(change["before"], change["after"])
    require(text.encode() == raw, "complete forward equality")
    return prior

def functions(raw, tests=False):
    tree = ast.parse(raw)
    lines = raw.splitlines(keepends=True)
    result = {}
    if tests:
        for cls in tree.body:
            if isinstance(cls, ast.ClassDef):
                for item in cls.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                        result[cls.name + "." + item.name] = b"".join(lines[item.lineno - 1:item.end_lineno])
    else:
        for item in tree.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                result[item.name] = b"".join(lines[item.lineno - 1:item.end_lineno])
    return result

before = {"head": git("rev-parse", "HEAD").decode().strip(),
          "tree": git("rev-parse", "HEAD^{tree}").decode().strip(),
          "parent": git("rev-parse", "HEAD^").decode().strip(),
          "status": git("status", "--porcelain", "--untracked-files=all").decode()}
require(before == {"head": REF, "tree": TREE, "parent": PARENT, "status": ""}, "exact clean candidate required")
provider_name = "authoring/ssh_master_async/current_compiler_provider.py"
provider_raw = (HIA / provider_name).read_bytes()
prior_provider_raw = raw_at(PARENT, provider_name)
current_functions, prior_functions = functions(provider_raw), functions(prior_provider_raw)
require(set(current_functions) - set(prior_functions) == {"main_source_predecessor"}, "only intended function added")
require(set(prior_functions) <= set(current_functions), "no removed provider function")
changed_functions = [name for name in prior_functions if current_functions[name] != prior_functions[name]]
require(changed_functions == ["capture_binding_predecessor"], "only intended function changed")
preserved_function_pins = {name: pin(raw) for name, raw in prior_functions.items()
                           if name not in changed_functions}
spec = importlib.util.spec_from_file_location("audit_converged_provider", HIA / provider_name)
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)
relation = json.loads((HIA / api.CAPTURE_RELATION).read_bytes())
proof = relation["main_source_capture"]
require(proof["current_product_qualified"] is False and proof["historical_qualification_transferred"] is False,
        "new data relation cannot qualify execution")
require(set(proof["files"]) == set(api.MAIN_CAPTURE_MEMBERS) and len(proof["files"]) == 6,
        "exact six-member current main domain")
main_rows = {}
for name, row in proof["files"].items():
    current = (HIA / name).read_bytes()
    require(complete(current) == row["current"], "complete current Git+SHA main pin")
    previous = restore(current, row)
    require(complete(previous) == row["prior"], "complete original Git+SHA main pin")
    require(previous == raw_at(PARENT, name), "inverse must equal actual 39e parent bytes")
    require(api.main_source_predecessor(name, current) == previous, "production inverse agrees")
    try:
        api.main_source_predecessor(name, bytes([current[0] ^ 1]) + current[1:])
    except ValueError:
        pass
    else:
        raise AssertionError("third main source accepted")
    main_rows[name] = {"current": complete(current), "prior": complete(previous),
                       "whole_forward_and_inverse_verified": True,
                       "equals_actual_parent": True, "same_size_third_source_refused": True}

provider_relation_name = api.PROVIDER_RELATION
provider_relation = json.loads((HIA / provider_relation_name).read_bytes())
parent_relation = json.loads(raw_at(PARENT, provider_relation_name))
require(set(provider_relation["files"]) == set(parent_relation["files"]) == set(api.PROVIDER_REPLACEMENTS),
        "unchanged provider original domain")
provider_rows = {}
for name, row in provider_relation["files"].items():
    old = parent_relation["files"][name]
    require(row["prior"] == old["prior"] and row["changes"][:len(old["changes"])] == old["changes"],
            "old exact provider inverse relation retained")
    current = (HIA / name).read_bytes()
    previous = restore(current, row)
    old_previous = restore(raw_at(PARENT, name), old)
    require(previous == old_previous, "complete provider historical target remains identical")
    provider_rows[name] = {"current": pin(current), "prior": pin(previous),
                          "original_changes": len(old["changes"]), "current_changes": len(row["changes"]),
                          "unchanged_original_target": True}

binding_raw = (HIA / "native/runtime_mcp_sources.json").read_bytes()
binding = json.loads(binding_raw)
parent_binding = json.loads(raw_at(PARENT, "native/runtime_mcp_sources.json"))
require(set(binding["sources"]) == set(parent_binding["sources"]) and len(binding["sources"]) == 2617,
        "actual 39e source name domain retained")
older_raw = api.capture_binding_predecessor(binding_raw)
oldest_raw = api.binding_predecessor(binding_raw)
older, oldest = json.loads(older_raw), json.loads(oldest_raw)
require(pin(older_raw) == api.CAPTURE_PRIOR_BINDING and len(older["sources"]) == 2609,
        "original 2609 full binding hash")
require(pin(oldest_raw) == api.PRIOR_BINDING and len(oldest["sources"]) == 2594,
        "original 2594 full binding hash")
composition = "native/public_observation_config_validation_composition.json"
require(binding["current_catalog_validator"]["composition_identity"] == pin((HIA / composition).read_bytes()),
        "current derived identity equals actual current composition")
require(older["current_catalog_validator"]["composition_identity"] ==
        {key: main_rows[composition]["prior"][key] for key in ("bytes", "sha256")},
        "prior derived identity equals full inverse composition")
altered = json.loads(binding_raw)
altered["current_catalog_validator"]["composition_identity"] = older["current_catalog_validator"]["composition_identity"]
try:
    api.capture_binding_predecessor(api.encode(altered))
except ValueError:
    relabel_refused = True
else:
    raise AssertionError("prior identity relabelled as current was accepted")

unchanged = {}
fixed_names = (set(api.SELECTION_ADDITIONS) | set(api.NEW_SOURCES) - {api.SELF}
               | {api.HERE + "/" + name for name in api.ORIGINALS})
for name in sorted(fixed_names):
    actual, old = (HIA / name).read_bytes(), raw_at(PARENT, name)
    require(actual == old, "7d/fc5e/native control physical source changed: " + name)
    unchanged[name] = complete(actual)
for name, fixed in api.ORIGINALS.items():
    require(pin((HIA / api.HERE / name).read_bytes()) == api.expected(fixed), "original native program hard pin")
prior_api_tree, current_api_tree = ast.parse(prior_provider_raw), ast.parse(provider_raw)
def assignments(tree):
    return {target.id: ast.dump(node.value, include_attributes=False)
            for node in tree.body if isinstance(node, ast.Assign)
            for target in node.targets if isinstance(target, ast.Name)}
prior_assign, current_assign = assignments(prior_api_tree), assignments(current_api_tree)
require(set(current_assign) - set(prior_assign) == {"MAIN_CAPTURE_MEMBERS"}, "only intended constant added")
require({name for name in prior_assign if prior_assign[name] != current_assign[name]} == {"CAPTURE_RELATION_PIN"},
        "all original deadlines/compiler pins/sets retained")
test_name = "tests/test_hia_source_capture.py"
prior_tests, current_tests = functions(raw_at(PARENT, test_name), True), functions((HIA / test_name).read_bytes(), True)
require(len(prior_tests) == 13 and len(current_tests) == 25, "declared source controls")
for name, body in prior_tests.items():
    require(current_tests[name] == body, "original 39e test body changed")
admission_name = "authoring/main_runtime_composition/ADMISSION_PROGRAMS.json"
admission = json.loads((HIA / admission_name).read_bytes())
old_admission = json.loads(raw_at(PARENT, admission_name))
require(set(admission["files"]) == set(old_admission["files"]), "admission program original domain")
admission_targets = {}
for name, row in admission["files"].items():
    old = old_admission["files"][name]
    require(row["prior"] == old["prior"], "admission original target changed")
    require(row["changes"][:len(old["changes"])] == old["changes"], "admission predecessor relation lost")
    previous = restore((HIA / name).read_bytes(), row)
    old_previous = restore(raw_at(PARENT, name), old)
    require(previous == old_previous, "complete admission prior source changed")
    admission_targets[name] = row["prior"]
after = {"head": git("rev-parse", "HEAD").decode().strip(),
         "tree": git("rev-parse", "HEAD^{tree}").decode().strip(),
         "parent": git("rev-parse", "HEAD^").decode().strip(),
         "status": git("status", "--porcelain", "--untracked-files=all").decode()}
require(after == before, "source changed during review")
report = {
    "schema": "hia-audit.runtime-provider-convergence-review.v1", "passed": True,
    "source_before": before, "source_after": after,
    "provider": complete(provider_raw), "changed_original_functions": changed_functions,
    "new_function": "main_source_predecessor", "preserved_original_functions": preserved_function_pins,
    "main_source_relations": main_rows, "provider_historical_relations": provider_rows,
    "current_binding": pin(binding_raw), "source_domain": [2617, 2609, 2594],
    "complete_original_2609_binding": pin(older_raw), "complete_original_2594_binding": pin(oldest_raw),
    "current_composition_bound_to_actual_bytes": True,
    "prior_composition_bound_to_complete_inverse": True,
    "relabelled_prior_composition_refused": relabel_refused,
    "unchanged_campaign_and_original_control_files": unchanged,
    "unchanged_original_deadline_seconds": api.ORIGINAL_LIMIT_SECONDS,
    "unchanged_original_39e_capture_methods": {name: pin(raw) for name, raw in prior_tests.items()},
    "source_capture_methods_total": len(current_tests),
    "retained_admission_original_targets": admission_targets,
    "native_campaigns_rerun": False, "original_suite_bodies_rerun": False,
    "full_300_second_qualification_claimed": False,
    "new_native_or_installed_qualification_claimed": False,
    "scope": "Independent actual original APIs + whole-byte source relations, fixed domains and same-size/relabel negative controls; not a runtime/native gate."
}
raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
with OUT.open("xb") as stream:
    stream.write(raw)
print(json.dumps({"passed": True, "path": str(OUT), **pin(raw)}))
